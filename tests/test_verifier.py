"""Tests for verifier clean environment and scoped draft secret scanning."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from bounty_bot.prep.verifier import _clean_env, verify_draft_repo


def test_clean_env_scrubs_runtime_secrets(monkeypatch: object, tmp_path: Path) -> None:
    import os

    os.environ["GROQ_API_KEY"] = "gsk_supersecret"
    os.environ["TELEGRAM_BOT_TOKEN"] = "123456789:secret"
    try:
        env = _clean_env(tmp_path)
    finally:
        os.environ.pop("GROQ_API_KEY", None)
        os.environ.pop("TELEGRAM_BOT_TOKEN", None)

    assert "GROQ_API_KEY" not in env
    assert "TELEGRAM_BOT_TOKEN" not in env
    assert env["HOME"] == str(tmp_path)
    assert env["TMPDIR"] == str(tmp_path)
    assert env["PYTHONNOUSERSITE"] == "1"


def test_verify_draft_repo_scans_only_new_draft_files(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    repo_dir.mkdir()
    drafts_dir.mkdir()
    (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")

    new_patch = drafts_dir / "new.patch"
    new_meta = drafts_dir / "new.json"
    old_other = drafts_dir / "old.patch"
    new_patch.write_text("diff\n", encoding="utf-8")
    new_meta.write_text("{}\n", encoding="utf-8")
    old_other.write_text("older\n", encoding="utf-8")

    scanned_names: list[str] = []

    def fake_gitleaks(target: Path, config_path: Path | None = None) -> tuple[bool, str]:
        _ = config_path
        scanned_names.extend(sorted(p.name for p in target.iterdir()))
        return True, "gitleaks-clean"

    with (
        patch("bounty_bot.prep.verifier.shutil.which", return_value=None),
        patch("bounty_bot.prep.verifier.scan_with_gitleaks", side_effect=fake_gitleaks),
    ):
        result = verify_draft_repo(
            repo_dir=repo_dir,
            changed_files=["app.py"],
            drafts_dir=drafts_dir,
            draft_files=[new_patch, new_meta],
        )

    assert result.gitleaks_passed is True
    assert scanned_names == ["new.json", "new.patch"]
    assert "old.patch" not in scanned_names


def test_verify_draft_repo_captures_bandit_and_lint_results(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    (repo_dir / "tests").mkdir(parents=True)
    drafts_dir.mkdir()
    (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")

    def fake_run_tool(
        cmd: list[str], cwd: Path, timeout_seconds: int
    ) -> tuple[bool, int | None, str]:
        _ = (cwd, timeout_seconds)
        if cmd[0] == "ruff":
            return True, 0, ""
        if cmd[0] == "bandit":
            return False, 1, "B101 detected"
        if cmd[0] == "opengrep":
            return True, 0, ""
        if cmd[0] == "ty":
            return True, 0, ""
        if cmd[0] == "pytest":
            return True, 0, "1 passed"
        return False, 2, "unexpected"

    with (
        patch("bounty_bot.prep.verifier.shutil.which", return_value="/usr/bin/tool"),
        patch("bounty_bot.prep.verifier._run_tool", side_effect=fake_run_tool),
        patch("bounty_bot.prep.verifier.scan_with_gitleaks", return_value=(True, "ok")),
    ):
        result = verify_draft_repo(
            repo_dir=repo_dir,
            changed_files=["app.py"],
            drafts_dir=drafts_dir,
        )

    assert result.lint_passed is True
    assert result.bandit_passed is False
    assert result.security_scan_passed is True
    assert result.tests_passed is True
    assert result.gitleaks_passed is True
    assert any("bandit:" in note for note in result.notes)


def test_verify_draft_repo_runs_js_and_ts_checks(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    repo_dir.mkdir()
    drafts_dir.mkdir()
    (repo_dir / "index.js").write_text("export const x = 1;\n", encoding="utf-8")
    (repo_dir / "app.ts").write_text("export const y: number = 2;\n", encoding="utf-8")
    (repo_dir / "tsconfig.json").write_text("{}\n", encoding="utf-8")

    commands_seen: list[list[str]] = []

    def fake_run_tool(
        cmd: list[str], cwd: Path, timeout_seconds: int
    ) -> tuple[bool, int | None, str]:
        _ = (cwd, timeout_seconds)
        commands_seen.append(cmd)
        return True, 0, ""

    def fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in {"node", "tsc"} else None

    with (
        patch("bounty_bot.prep.verifier.shutil.which", side_effect=fake_which),
        patch("bounty_bot.prep.verifier._run_tool", side_effect=fake_run_tool),
        patch("bounty_bot.prep.verifier.scan_with_gitleaks", return_value=(True, "ok")),
    ):
        result = verify_draft_repo(
            repo_dir=repo_dir,
            changed_files=["index.js", "app.ts"],
            drafts_dir=drafts_dir,
        )

    assert result.lint_passed is True
    assert result.typecheck_passed is True
    assert ["node", "--check", "index.js"] in commands_seen
    assert ["/usr/bin/tsc", "--noEmit"] in commands_seen


def test_verify_draft_repo_runs_biome_opengrep_and_lychee(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    drafts_dir = tmp_path / "drafts"
    repo_dir.mkdir()
    drafts_dir.mkdir()
    (repo_dir / "app.ts").write_text("export const ok: number = 1;\n", encoding="utf-8")
    (repo_dir / "README.md").write_text("# Demo\nhttps://example.com\n", encoding="utf-8")

    commands_seen: list[list[str]] = []

    def fake_run_tool(
        cmd: list[str], cwd: Path, timeout_seconds: int
    ) -> tuple[bool, int | None, str]:
        _ = (cwd, timeout_seconds)
        commands_seen.append(cmd)
        if cmd[0].endswith("opengrep"):
            return False, 2, "failed to download rules from registry"
        return True, 0, ""

    def fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in {"biome", "opengrep", "lychee"} else None

    with (
        patch("bounty_bot.prep.verifier.shutil.which", side_effect=fake_which),
        patch("bounty_bot.prep.verifier._run_tool", side_effect=fake_run_tool),
        patch("bounty_bot.prep.verifier.scan_with_gitleaks", return_value=(True, "ok")),
    ):
        result = verify_draft_repo(
            repo_dir=repo_dir,
            changed_files=["app.ts", "README.md"],
            drafts_dir=drafts_dir,
        )

    assert result.lint_passed is True
    assert result.links_passed is True
    # Offline rule-fetch failure skips cleanly instead of false-blocking valid drafts.
    assert result.security_scan_passed is None
    assert any(cmd[0] == "biome" for cmd in commands_seen)
    assert any(cmd[0] == "lychee" for cmd in commands_seen)
    assert any("opengrep-skipped:" in note for note in result.notes)
