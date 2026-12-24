"""Safely builds unified diff drafts inside an isolated directory without touching remotes."""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path, PurePosixPath

from bounty_bot.ai.groq_client import FileEdit, TriageDraft
from bounty_bot.models import BountyCandidate, DraftPR
from bounty_bot.security.secret_guard import assert_safe_for_output

_FORBIDDEN_PREFIXES = (".git/", ".github/workflows/", ".env")


class PatchBuildError(ValueError):
    """Raised when a proposed edit violates path safety or draft constraints."""


def safe_slug(issue_key: str) -> str:
    """Convert `owner/repo#123` into a safe flat filename stem."""
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", issue_key).strip("_")


def validate_edit_path(raw_path: str) -> PurePosixPath:
    """Ensure proposed edits stay strictly inside allowed relative repository paths."""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/"):
        msg = f"Absolute or empty edit path rejected: {raw_path!r}"
        raise PatchBuildError(msg)

    rel = PurePosixPath(cleaned)
    if ".." in rel.parts:
        msg = f"Path traversal rejected: {raw_path!r}"
        raise PatchBuildError(msg)

    posix_str = rel.as_posix()
    for prefix in _FORBIDDEN_PREFIXES:
        if posix_str == prefix.rstrip("/") or posix_str.startswith(prefix):
            msg = f"Sensitive target path rejected: {raw_path!r}"
            raise PatchBuildError(msg)
    return rel


def build_draft_patch(
    *,
    candidate: BountyCandidate,
    triage: TriageDraft,
    repo_dir: Path,
    drafts_dir: Path,
    max_files: int = 3,
    runtime_secrets: dict[str, str] | None = None,
) -> DraftPR:
    """Generate a sanitized unified diff and draft metadata JSON under `drafts/`."""
    if len(triage.proposed_edits) > max_files:
        msg = f"Too many edited files ({len(triage.proposed_edits)} > {max_files})"
        raise PatchBuildError(msg)

    diff_chunks: list[str] = []
    changed_files: list[str] = []

    for edit in triage.proposed_edits:
        rel = validate_edit_path(edit.path)
        target_path = (repo_dir / Path(*rel.parts)).resolve()
        if not target_path.is_relative_to(repo_dir.resolve()):
            msg = f"Resolved path escapes repository sandbox: {edit.path!r}"
            raise PatchBuildError(msg)

        old_text = ""
        if target_path.exists() and target_path.is_file():
            old_text = target_path.read_text(encoding="utf-8", errors="replace")
        elif edit.action == "modify":
            msg = f"Cannot modify missing file: {edit.path!r}"
            raise PatchBuildError(msg)

        assert_safe_for_output(
            edit.content,
            runtime_secrets=runtime_secrets,
            context=f"draft-edit:{rel.as_posix()}",
        )

        # Write edit inside the isolated temporary repo copy so verifier can check it.
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(edit.content, encoding="utf-8")

        diff_lines = list(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                edit.content.splitlines(keepends=True),
                fromfile=f"a/{rel.as_posix()}",
                tofile=f"b/{rel.as_posix()}",
            )
        )
        if diff_lines:
            diff_chunks.append("".join(diff_lines))
            changed_files.append(rel.as_posix())

    unified_diff = "\n".join(diff_chunks)
    pr_title = (triage.pr_title or f"fix: address #{candidate.issue_number}").strip()
    pr_body = (
        triage.pr_body.strip()
        or f"Draft fix prepared for #{candidate.issue_number}: {triage.summary}"
    )

    # Never save secrets or unapproved wallets in drafts/.
    assert_safe_for_output(unified_diff, runtime_secrets=runtime_secrets, context="draft-diff")
    assert_safe_for_output(pr_title, runtime_secrets=runtime_secrets, context="draft-pr-title")
    assert_safe_for_output(pr_body, runtime_secrets=runtime_secrets, context="draft-pr-body")

    drafts_dir.mkdir(parents=True, exist_ok=True)
    stem = safe_slug(candidate.issue_key)
    patch_file = drafts_dir / f"{stem}.patch"
    meta_file = drafts_dir / f"{stem}.json"

    patch_file.write_text(unified_diff, encoding="utf-8")

    draft = DraftPR(
        issue_key=candidate.issue_key,
        branch_name=f"fix/issue-{candidate.issue_number}",
        pr_title=pr_title,
        pr_body=pr_body,
        changed_files=changed_files,
        patch_path=str(patch_file),
        secret_scan_passed=True,
        summary=triage.summary,
        risk_notes=triage.risk_notes,
    )
    meta_file.write_text(
        json.dumps(draft.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return draft


def apply_edits_preview(edits: list[FileEdit], repo_dir: Path) -> list[str]:
    """Validate edit paths without modifying disk."""
    return [validate_edit_path(edit.path).as_posix() for edit in edits]
