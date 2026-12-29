"""Safely builds unified diff drafts inside an isolated directory without touching remotes."""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from bounty_bot.ai.groq_client import FileEdit, TriageDraft
from bounty_bot.ai.prompt_rules import format_pr_body
from bounty_bot.models import BountyCandidate, DraftPR
from bounty_bot.security.secret_guard import assert_safe_for_output

_FORBIDDEN_PREFIXES = (
    ".git/",
    ".github/workflows/",
    ".github/actions/",
    ".env",
    ".gitleaks.toml",
    "SECURITY.md",
)
_FORBIDDEN_SUFFIXES = (".pem", ".key", ".p12", ".pfx")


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
    if posix_str.lower().endswith(_FORBIDDEN_SUFFIXES):
        msg = f"Sensitive key/certificate path rejected: {raw_path!r}"
        raise PatchBuildError(msg)
    return rel


def _match_eol(text: str, *, use_crlf: bool) -> str:
    lf = text.replace("\r\n", "\n").replace("\r", "\n")
    return lf.replace("\n", "\r\n") if use_crlf else lf


def _format_unified_diff(old_text: str, new_text: str, rel_posix: str, *, is_new: bool) -> str:
    """Generate a strict git-apply-compatible unified diff preserving EOL and trailing newlines."""
    old_lines = old_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    fromfile = "/dev/null" if is_new else f"a/{rel_posix}"
    tofile = f"b/{rel_posix}"

    raw_diff = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=fromfile,
            tofile=tofile,
        )
    )
    if not raw_diff:
        return ""

    fixed: list[str] = []
    for line in raw_diff:
        if line.endswith("\n"):
            fixed.append(line)
        else:
            fixed.append(line + "\n")
            fixed.append("\\ No newline at end of file\n")
    return "".join(fixed)


def verify_patch_applies(patch_text: str, repo_dir: Path) -> tuple[bool, str]:
    """Run `git apply --check` when git is available to guarantee patch applies cleanly."""
    if not patch_text.strip():
        return True, "empty-patch"
    git_bin = shutil.which("git")
    if git_bin is None or not (repo_dir / ".git").exists():
        return True, "git-check-skipped"

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".patch", encoding="utf-8", newline="", delete=False
    ) as tf:
        tf.write(patch_text)
        patch_path = Path(tf.name)
    try:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(patch_path.parent),
            "GIT_TERMINAL_PROMPT": "0",
        }
        completed = subprocess.run(  # noqa: S603
            [git_bin, "apply", "--check", str(patch_path)],
            cwd=repo_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if completed.returncode == 0:
            return True, "ok"
        err = (completed.stderr or completed.stdout).strip()[:240]
        return False, err
    except (subprocess.SubprocessError, OSError) as exc:
        return False, type(exc).__name__
    finally:
        patch_path.unlink(missing_ok=True)


def _apply_replacements(old_text: str, edit: FileEdit, *, use_crlf: bool) -> str:
    """Apply exact single-occurrence search/replace blocks cleanly (fail-closed if ambiguous)."""
    updated = old_text
    for idx, block in enumerate(edit.replacements, start=1):
        search_norm = _match_eol(block.search, use_crlf=use_crlf)
        replace_norm = _match_eol(block.replace, use_crlf=use_crlf)
        matches = updated.count(search_norm)
        if matches != 1:
            msg = (
                f"Search/replace block #{idx} in {edit.path!r} matched {matches} times "
                "(expected exactly 1)"
            )
            raise PatchBuildError(msg)
        updated = updated.replace(search_norm, replace_norm, 1)
    return updated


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
    pending_writes: list[tuple[Path, str]] = []

    for edit in triage.proposed_edits:
        rel = validate_edit_path(edit.path)
        target_path = (repo_dir / Path(*rel.parts)).resolve()
        if not target_path.is_relative_to(repo_dir.resolve()):
            msg = f"Resolved path escapes repository sandbox: {edit.path!r}"
            raise PatchBuildError(msg)

        is_new = False
        old_text = ""
        if target_path.exists() and target_path.is_file():
            if edit.action == "create":
                msg = f"Refusing to overwrite existing file with action='create': {edit.path!r}"
                raise PatchBuildError(msg)
            old_text = target_path.read_bytes().decode("utf-8", errors="replace")
        elif edit.action in {"modify", "patch"}:
            msg = f"Cannot modify missing file: {edit.path!r}"
            raise PatchBuildError(msg)
        else:
            is_new = True

        use_crlf = "\r\n" in old_text
        if edit.replacements:
            if is_new:
                msg = f"Cannot apply search/replace blocks to new file: {edit.path!r}"
                raise PatchBuildError(msg)
            normalized_content = _apply_replacements(old_text, edit, use_crlf=use_crlf)
        elif edit.action == "patch":
            msg = f"action='patch' requires non-empty replacements for {edit.path!r}"
            raise PatchBuildError(msg)
        else:
            normalized_content = _match_eol(edit.content, use_crlf=use_crlf)

        assert_safe_for_output(
            normalized_content,
            runtime_secrets=runtime_secrets,
            context=f"draft-edit:{rel.as_posix()}",
        )

        chunk = _format_unified_diff(old_text, normalized_content, rel.as_posix(), is_new=is_new)
        if chunk:
            diff_chunks.append(chunk)
            changed_files.append(rel.as_posix())
            pending_writes.append((target_path, normalized_content))

    unified_diff = "".join(diff_chunks)
    git_apply_passed: bool | None = None
    if unified_diff:
        applies_ok, apply_msg = verify_patch_applies(unified_diff, repo_dir)
        if not applies_ok:
            msg = f"Generated patch failed git apply --check: {apply_msg}"
            raise PatchBuildError(msg)
        git_apply_passed = True if apply_msg == "ok" else None

    # Apply verified edits inside the isolated temporary repo copy so verifier can check them.
    for target_path, content in pending_writes:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(content, encoding="utf-8", newline="")

    pr_title = (triage.pr_title or f"fix: address #{candidate.issue_number}").strip()
    pr_body = format_pr_body(
        triage.pr_body,
        candidate,
        changed_files,
        summary=triage.summary,
    )

    # Never save secrets or unapproved wallets in drafts/.
    assert_safe_for_output(unified_diff, runtime_secrets=runtime_secrets, context="draft-diff")
    assert_safe_for_output(pr_title, runtime_secrets=runtime_secrets, context="draft-pr-title")
    assert_safe_for_output(pr_body, runtime_secrets=runtime_secrets, context="draft-pr-body")

    drafts_dir.mkdir(parents=True, exist_ok=True)
    stem = safe_slug(candidate.issue_key)
    patch_file = drafts_dir / f"{stem}.patch"
    meta_file = drafts_dir / f"{stem}.json"

    patch_file.write_text(unified_diff, encoding="utf-8", newline="")

    draft = DraftPR(
        issue_key=candidate.issue_key,
        branch_name=f"fix/issue-{candidate.issue_number}",
        pr_title=pr_title,
        pr_body=pr_body,
        changed_files=changed_files,
        patch_path=str(patch_file),
        git_apply_passed=git_apply_passed,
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
