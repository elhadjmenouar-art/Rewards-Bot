"""Tests for patch_builder path safety, newline handling, and git apply --check."""

from __future__ import annotations

import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from bounty_bot.ai.groq_client import FileEdit, TriageDraft
from bounty_bot.models import BountyCandidate
from bounty_bot.prep.patch_builder import (
    PatchBuildError,
    build_draft_patch,
    validate_edit_path,
    verify_patch_applies,
)


def _git(repo_dir: Path, *args: str) -> None:
    git_bin = shutil.which("git")
    assert git_bin is not None
    subprocess.run([git_bin, *args], cwd=repo_dir, check=True, capture_output=True)  # noqa: S603


def _candidate() -> BountyCandidate:
    now = datetime.now(UTC)
    return BountyCandidate(
        repo_full_name="acme/demo",
        issue_number=12,
        issue_url="https://github.com/acme/demo/issues/12",
        title="Fix greeting",
        reward_usd=50.0,
        source="official_repo_bounty",
        created_at=now,
        updated_at=now,
    )


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init")
    _git(repo_dir, "config", "user.email", "test@example.com")
    _git(repo_dir, "config", "user.name", "Test User")


@pytest.mark.parametrize(
    "bad_path",
    [
        "../escape.py",
        "/etc/passwd",
        ".git/config",
        ".github/workflows/ci.yml",
        ".github/actions/my-action/action.yml",
        ".env.production",
        ".gitleaks.toml",
        "SECURITY.md",
        "certs/server.pem",
        "keys/deploy.key",
    ],
)
def test_validate_edit_path_blocks_sensitive_paths(bad_path: str) -> None:
    with pytest.raises(PatchBuildError):
        validate_edit_path(bad_path)


def test_build_draft_patch_handles_no_trailing_newline_and_crlf(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    _init_git_repo(repo_dir)

    target = repo_dir / "app.py"
    target.write_bytes(b"def greet():\r\n    return 'hi'")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "init")

    triage = TriageDraft(
        worth_pursuing=True,
        risk_level="low",
        summary="إصلاح دالة التحية",
        pr_title="fix: greet cleanly",
        pr_body="Update greeting output.",
        proposed_edits=[
            FileEdit(path="app.py", action="modify", content="def greet():\n    return 'hello'\n")
        ],
    )
    draft = build_draft_patch(
        candidate=_candidate(),
        triage=triage,
        repo_dir=repo_dir,
        drafts_dir=drafts_dir,
    )
    patch_text = Path(draft.patch_path).read_bytes().decode("utf-8")
    assert "\\ No newline at end of file" in patch_text
    assert draft.changed_files == ["app.py"]

    # Reset repo and confirm saved patch applies cleanly on a fresh checkout.
    _git(repo_dir, "checkout", "--", "app.py")
    ok, msg = verify_patch_applies(patch_text, repo_dir)
    assert ok is True, msg


def test_build_draft_patch_refuses_create_overwrite(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    repo_dir.mkdir()
    (repo_dir / "exists.py").write_text("x = 1\n", encoding="utf-8")

    triage = TriageDraft(
        worth_pursuing=True,
        risk_level="low",
        summary="إنشاء ملف موجود",
        proposed_edits=[FileEdit(path="exists.py", action="create", content="x = 2\n")],
    )
    with pytest.raises(PatchBuildError, match="overwrite existing file"):
        build_draft_patch(
            candidate=_candidate(),
            triage=triage,
            repo_dir=repo_dir,
            drafts_dir=drafts_dir,
        )


def test_build_draft_patch_creates_new_file_diff(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    _init_git_repo(repo_dir)
    (repo_dir / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo_dir, "add", "README.md")
    _git(repo_dir, "commit", "-m", "init")

    triage = TriageDraft(
        worth_pursuing=True,
        risk_level="low",
        summary="إضافة اختبار جديد",
        proposed_edits=[
            FileEdit(
                path="tests/test_new.py",
                action="create",
                content="def test_ok() -> None:\n    assert True\n",
            )
        ],
    )
    draft = build_draft_patch(
        candidate=_candidate(),
        triage=triage,
        repo_dir=repo_dir,
        drafts_dir=drafts_dir,
    )
    patch_text = Path(draft.patch_path).read_text(encoding="utf-8")
    assert "--- /dev/null" in patch_text
    assert "+++ b/tests/test_new.py" in patch_text


def test_build_draft_patch_compact_search_replace_and_ambiguity_guard(tmp_path: Path) -> None:
    from bounty_bot.ai.groq_client import SearchReplace

    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    _init_git_repo(repo_dir)
    target = repo_dir / "calc.py"
    target.write_text("def double(x):\n    return x * 2\n", encoding="utf-8")
    _git(repo_dir, "add", "calc.py")
    _git(repo_dir, "commit", "-m", "init")

    triage = TriageDraft(
        worth_pursuing=True,
        risk_level="low",
        summary="إصلاح دالة المضاعفة",
        proposed_edits=[
            FileEdit(
                path="calc.py",
                action="patch",
                replacements=[
                    SearchReplace(search="return x * 2", replace="return int(x) * 2"),
                ],
            )
        ],
    )
    draft = build_draft_patch(
        candidate=_candidate(),
        triage=triage,
        repo_dir=repo_dir,
        drafts_dir=drafts_dir,
    )
    assert draft.git_apply_passed is True
    assert "-    return x * 2" in Path(draft.patch_path).read_text(encoding="utf-8")

    # Reset and confirm ambiguous / missing snippet fails closed.
    _git(repo_dir, "checkout", "--", "calc.py")
    bad_triage = TriageDraft(
        worth_pursuing=True,
        risk_level="low",
        summary="اختبار نص مفقود",
        proposed_edits=[
            FileEdit(
                path="calc.py",
                action="patch",
                replacements=[SearchReplace(search="does_not_exist", replace="x")],
            )
        ],
    )
    with pytest.raises(PatchBuildError, match="matched 0 times"):
        build_draft_patch(
            candidate=_candidate(),
            triage=bad_triage,
            repo_dir=repo_dir,
            drafts_dir=drafts_dir,
        )


def test_format_pr_body_template() -> None:
    from bounty_bot.ai.prompt_rules import format_pr_body

    cand = _candidate()
    formatted = format_pr_body("Fix edge case in parser.", cand, ["src/parser.py"])
    assert "## Summary" in formatted
    assert "## Changes" in formatted
    assert "- `src/parser.py`" in formatted
    assert "## Verification" in formatted
    assert f"Fixes #{cand.issue_number}" in formatted
