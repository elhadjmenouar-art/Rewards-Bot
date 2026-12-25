"""Sandboxed verification (ruff, bandit, pytest, gitleaks) with scrubbed environment."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from bounty_bot.security.secret_guard import scan_with_gitleaks


@dataclass(frozen=True)
class VerificationResult:
    """Summary of automated pre-approval checks on a draft checkout."""

    lint_passed: bool | None
    tests_passed: bool | None
    bandit_passed: bool | None
    gitleaks_passed: bool
    notes: tuple[str, ...] = ()


def _clean_env(sandbox_dir: Path) -> dict[str, str]:
    """Return a minimal environment containing ZERO API keys, tokens, or wallets."""
    sandbox_str = str(sandbox_dir)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": sandbox_str,
        "TMPDIR": sandbox_str,
        "LANG": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
    }


def _run_tool(cmd: list[str], cwd: Path, timeout_seconds: int) -> tuple[bool, str]:
    try:
        completed = subprocess.run(  # noqa: S603
            cmd,
            cwd=cwd,
            env=_clean_env(cwd.parent),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        ok = completed.returncode == 0
        msg = (completed.stdout + "\n" + completed.stderr).strip()[:300]
        return ok, msg
    except subprocess.TimeoutExpired:
        return False, f"timeout after {timeout_seconds}s"
    except OSError as exc:
        return False, str(exc)


def verify_draft_repo(
    *,
    repo_dir: Path,
    changed_files: list[str],
    drafts_dir: Path,
    draft_files: list[Path] | None = None,
    gitleaks_config: Path | None = None,
    timeout_seconds: int = 180,
) -> VerificationResult:
    """Run static checks and unit tests without exposing any runtime secrets."""
    notes: list[str] = []
    py_files = [f for f in changed_files if f.endswith(".py") and (repo_dir / f).exists()]

    lint_passed: bool | None = None
    if py_files and shutil.which("ruff"):
        lint_passed, msg = _run_tool(
            ["ruff", "check", *py_files], repo_dir, min(60, timeout_seconds)
        )
        if not lint_passed:
            notes.append(f"ruff: {msg}")

    bandit_passed: bool | None = None
    if py_files and shutil.which("bandit"):
        bandit_passed, msg = _run_tool(
            ["bandit", "-q", "-ll", *py_files],
            repo_dir,
            min(60, timeout_seconds),
        )
        if not bandit_passed:
            notes.append(f"bandit: {msg}")

    tests_passed: bool | None = None
    has_tests = (repo_dir / "tests").is_dir()
    if py_files and has_tests and shutil.which("pytest"):
        tests_passed, msg = _run_tool(["pytest", "-q"], repo_dir, timeout_seconds)
        if not tests_passed:
            notes.append(f"pytest: {msg}")

    if draft_files is not None:
        existing_files = [p for p in draft_files if p.exists() and p.is_file()]
        if existing_files:
            with tempfile.TemporaryDirectory(prefix="gitleaks_draft_") as scan_dir:
                scan_path = Path(scan_dir)
                for src in existing_files:
                    shutil.copy2(src, scan_path / src.name)
                gitleaks_passed, gl_msg = scan_with_gitleaks(scan_path, config_path=gitleaks_config)
        else:
            gitleaks_passed, gl_msg = True, "no-draft-files"
    else:
        gitleaks_passed, gl_msg = scan_with_gitleaks(drafts_dir, config_path=gitleaks_config)
    if not gitleaks_passed:
        notes.append(gl_msg)

    return VerificationResult(
        lint_passed=lint_passed,
        tests_passed=tests_passed,
        bandit_passed=bandit_passed,
        gitleaks_passed=gitleaks_passed,
        notes=tuple(notes),
    )
