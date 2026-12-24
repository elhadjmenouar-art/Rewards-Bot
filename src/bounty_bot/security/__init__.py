"""Secret scanning, redaction, and fail-closed guards."""

from bounty_bot.security.secret_guard import (
    ScanFinding,
    SecretLeakError,
    assert_safe_for_output,
    redact_secrets,
    scan_text,
    scan_with_gitleaks,
)

__all__ = [
    "ScanFinding",
    "SecretLeakError",
    "assert_safe_for_output",
    "redact_secrets",
    "scan_text",
    "scan_with_gitleaks",
]
