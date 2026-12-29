"""Sandboxed verification (ruff, biome, bandit, opengrep, ty, tsc, lychee, pytest, gitleaks)."""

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
    typecheck_passed: bool | None = None
    security_scan_passed: bool | None = None
    links_passed: bool | None = None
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


def _run_tool(cmd: list[str], cwd: Path, timeout_seconds: int) -> tuple[bool, int | None, str]:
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
        return ok, completed.returncode, msg
    except subprocess.TimeoutExpired:
        return False, None, f"timeout after {timeout_seconds}s"
    except OSError as exc:
        return False, None, str(exc)


def _find_tsc(repo_dir: Path) -> str | None:
    local_tsc = repo_dir / "node_modules" / ".bin" / "tsc"
    if local_tsc.exists():
        return str(local_tsc)
    return shutil.which("tsc")


def _run_opengrep(
    opengrep_bin: str,
    code_files: list[str],
    repo_dir: Path,
    timeout_seconds: int,
) -> tuple[bool | None, str | None]:
    """Run Opengrep multi-language scan; return None if offline rule registry is unreachable."""
    ok, rc, msg = _run_tool(
        [
            opengrep_bin,
            "scan",
            "--config",
            "p/default",
            "--quiet",
            "--error",
            "--metrics=off",
            "--no-git-ignore",
            *code_files,
        ],
        repo_dir,
        min(90, timeout_seconds),
    )
    if ok:
        return True, None
    msg_low = msg.lower()
    if rc != 1 and any(
        hint in msg_low
        for hint in ("failed to download", "network", "connection", "resolve", "registry")
    ):
        return None, f"opengrep-skipped: {msg[:120]}"
    return False, f"opengrep: {msg}"


def verify_draft_repo(
    *,
    repo_dir: Path,
    changed_files: list[str],
    drafts_dir: Path,
    draft_files: list[Path] | None = None,
    gitleaks_config: Path | None = None,
    timeout_seconds: int = 180,
) -> VerificationResult:
    """Run static checks, type checks, security scans, link checks, and unit tests safely."""
    notes: list[str] = []
    py_files = [f for f in changed_files if f.endswith(".py") and (repo_dir / f).exists()]
    js_files = [
        f for f in changed_files if f.endswith((".js", ".mjs", ".cjs")) and (repo_dir / f).exists()
    ]
    ts_files = [f for f in changed_files if f.endswith((".ts", ".tsx")) and (repo_dir / f).exists()]
    web_files = js_files + ts_files
    md_files = [f for f in changed_files if f.endswith((".md", ".mdx")) and (repo_dir / f).exists()]
    code_files = py_files + web_files

    lint_passed: bool | None = None
    if py_files and shutil.which("ruff"):
        lint_passed, _, msg = _run_tool(
            ["ruff", "check", *py_files], repo_dir, min(60, timeout_seconds)
        )
        if not lint_passed:
            notes.append(f"ruff: {msg}")
    elif web_files and shutil.which("biome"):
        lint_passed, _, msg = _run_tool(
            ["biome", "check", "--no-errors-on-unmatched", *web_files],
            repo_dir,
            min(60, timeout_seconds),
        )
        if not lint_passed:
            notes.append(f"biome: {msg}")
    elif js_files and shutil.which("node"):
        js_ok = True
        for js_file in js_files:
            ok, _, msg = _run_tool(["node", "--check", js_file], repo_dir, min(30, timeout_seconds))
            if not ok:
                js_ok = False
                notes.append(f"node --check {js_file}: {msg}")
        lint_passed = js_ok

    bandit_passed: bool | None = None
    if py_files and shutil.which("bandit"):
        bandit_passed, _, msg = _run_tool(
            ["bandit", "-q", "-ll", *py_files],
            repo_dir,
            min(60, timeout_seconds),
        )
        if not bandit_passed:
            notes.append(f"bandit: {msg}")

    security_scan_passed: bool | None = None
    opengrep_bin = shutil.which("opengrep")
    if code_files and opengrep_bin:
        security_scan_passed, og_note = _run_opengrep(
            opengrep_bin, code_files, repo_dir, timeout_seconds
        )
        if og_note:
            notes.append(og_note)

    typecheck_passed: bool | None = None
    if py_files and shutil.which("ty"):
        typecheck_passed, _, msg = _run_tool(
            ["ty", "check", *py_files], repo_dir, min(60, timeout_seconds)
        )
        if not typecheck_passed:
            notes.append(f"ty: {msg}")
    elif ts_files and (repo_dir / "tsconfig.json").exists():
        tsc_bin = _find_tsc(repo_dir)
        if tsc_bin:
            typecheck_passed, _, msg = _run_tool(
                [tsc_bin, "--noEmit"], repo_dir, min(90, timeout_seconds)
            )
            if not typecheck_passed:
                notes.append(f"tsc: {msg}")

    links_passed: bool | None = None
    if md_files and shutil.which("lychee"):
        links_passed, _, msg = _run_tool(
            [
                "lychee",
                "--no-progress",
                "--accept",
                "200..=299,403,429",
                "--timeout",
                "10",
                "--max-retries",
                "1",
                *md_files,
            ],
            repo_dir,
            min(60, timeout_seconds),
        )
        if not links_passed:
            notes.append(f"lychee: {msg}")

    tests_passed: bool | None = None
    has_tests = (repo_dir / "tests").is_dir()
    if py_files and has_tests and shutil.which("pytest"):
        tests_passed, _, msg = _run_tool(["pytest", "-q"], repo_dir, timeout_seconds)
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
        typecheck_passed=typecheck_passed,
        security_scan_passed=security_scan_passed,
        links_passed=links_passed,
        notes=tuple(notes),
    )
