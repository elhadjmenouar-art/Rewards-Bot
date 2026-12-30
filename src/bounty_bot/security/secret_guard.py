"""Fail-closed secret scanner and redactor (pure Python + optional Gitleaks CLI)."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_REGEX_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("telegram_bot_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{35}\b")),
    ("groq_api_key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("openrouter_api_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{20,}\b")),
    ("github_pat_classic", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("github_pat_fine", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("trc20_wallet", re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")),
    ("evm_wallet", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
)

_WALLET_RULE_IDS: frozenset[str] = frozenset({"trc20_wallet", "evm_wallet"})


class SecretLeakError(RuntimeError):
    """Raised whenever outbound content, state, or drafts contain sensitive values."""


@dataclass(frozen=True)
class ScanFinding:
    """Single secret-scan finding without exposing the raw secret value."""

    rule_id: str
    fingerprint: str
    context: str


def _sha256_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def scan_text(
    text: str,
    runtime_secrets: dict[str, str] | None = None,
    *,
    allow_exact_wallets: frozenset[str] = frozenset(),
    context: str = "content",
) -> list[ScanFinding]:
    """Scan text for leaked runtime secrets, tokens, keys, and unapproved wallet strings.

    `allow_exact_wallets` should contain AT MOST the single approved wallet address
    matching the exact payout network when assembling an approved PR body.
    """
    if not text:
        return []

    if len(allow_exact_wallets) > 1:
        msg = "Refusing to allow more than one wallet address in a single output."
        raise SecretLeakError(msg)

    findings: list[ScanFinding] = []
    seen: set[tuple[str, str]] = set()

    # 1. Exact runtime secret checks (highest priority).
    for name, value in (runtime_secrets or {}).items():
        clean = value.strip()
        if len(clean) < 8:
            continue
        if clean in allow_exact_wallets and name.startswith("PAYOUT_WALLET_"):
            continue
        if clean in text:
            fp = _sha256_prefix(clean)
            key = (f"runtime:{name}", fp)
            if key not in seen:
                seen.add(key)
                findings.append(
                    ScanFinding(rule_id=f"runtime:{name}", fingerprint=fp, context=context)
                )

    # 2. Pattern-based checks catching secrets/wallets even if not in current env.
    for rule_id, pattern in _REGEX_RULES:
        for match in pattern.finditer(text):
            matched_value = match.group(0)
            if rule_id in _WALLET_RULE_IDS and matched_value in allow_exact_wallets:
                continue
            fp = _sha256_prefix(matched_value)
            key = (rule_id, fp)
            if key not in seen:
                seen.add(key)
                findings.append(ScanFinding(rule_id=rule_id, fingerprint=fp, context=context))

    return findings


def assert_safe_for_output(
    text: str,
    runtime_secrets: dict[str, str] | None = None,
    *,
    allow_exact_wallets: frozenset[str] = frozenset(),
    context: str = "content",
) -> None:
    """Fail closed if any secret or unapproved wallet appears in outbound text."""
    findings = scan_text(
        text,
        runtime_secrets=runtime_secrets,
        allow_exact_wallets=allow_exact_wallets,
        context=context,
    )
    if findings:
        summary = ", ".join(f"{f.rule_id}#{f.fingerprint}" for f in findings)
        msg = f"Secret leak blocked in {context}: {summary}"
        raise SecretLeakError(msg)


def redact_secrets(text: str, runtime_secrets: dict[str, str] | None = None) -> str:
    """Replace sensitive tokens and configured secrets with safe placeholders."""
    redacted = text
    for name, value in (runtime_secrets or {}).items():
        clean = value.strip()
        if len(clean) >= 6 and clean in redacted:
            redacted = redacted.replace(clean, f"[REDACTED:{name}]")
    for rule_id, pattern in _REGEX_RULES:
        redacted = pattern.sub(f"[REDACTED:{rule_id}]", redacted)
    return redacted


def scan_with_gitleaks(target_path: Path, config_path: Path | None = None) -> tuple[bool, str]:
    """Run Gitleaks CLI binary if installed.

    Returns (passed, message). When Gitleaks is not installed locally, returns
    (True, 'gitleaks-not-installed') so unit tests continue to run; CI installs Gitleaks
    and enforces it directly.
    """
    binary = shutil.which("gitleaks")
    if binary is None:
        return True, "gitleaks-not-installed"

    cmd = [
        binary,
        "dir",
        str(target_path),
        "--no-banner",
        "--redact",
        "--exit-code",
        "1",
    ]
    if config_path is not None and config_path.exists():
        cmd.extend(["--config", str(config_path)])

    completed = subprocess.run(  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if completed.returncode == 0:
        return True, "gitleaks-clean"
    output = (completed.stdout + "\n" + completed.stderr).strip()
    return False, f"gitleaks-failed: {output[:500]}"
