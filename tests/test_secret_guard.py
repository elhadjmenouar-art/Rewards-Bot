"""Tests for fail-closed secret scanning and redaction."""

from __future__ import annotations

import pytest

from bounty_bot.security.secret_guard import (
    SecretLeakError,
    assert_safe_for_output,
    redact_secrets,
    scan_text,
)


def test_detects_runtime_and_pattern_secrets() -> None:
    fake_groq = "gsk_" + "A" * 28
    fake_openrouter = "sk-or-v1-" + "D" * 32
    fake_pat = "ghp_" + "b" * 36
    fake_tg = "123456789:" + "C" * 35

    text = f"groq={fake_groq} or={fake_openrouter} pat={fake_pat} tg={fake_tg}"
    findings = scan_text(text, runtime_secrets={"GROQ_API_KEY": fake_groq})
    rule_ids = {f.rule_id for f in findings}

    assert "runtime:GROQ_API_KEY" in rule_ids
    assert "groq_api_key" in rule_ids
    assert "openrouter_api_key" in rule_ids
    assert "github_pat_classic" in rule_ids
    assert "telegram_bot_token" in rule_ids


def test_blocks_unapproved_wallet_and_allows_single_exact_wallet() -> None:
    trc20 = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
    evm = "0x1234567890abcdef1234567890abcdef12345678"
    runtime = {
        "PAYOUT_WALLET_TRC20": trc20,
        "PAYOUT_WALLET_BEP20": evm,
    }

    with pytest.raises(SecretLeakError):
        assert_safe_for_output(f"Pay me at {trc20}", runtime_secrets=runtime)

    # Single exact approved wallet is permitted ONLY when explicitly passed.
    assert_safe_for_output(
        f"Payout (TRC20): {trc20}",
        runtime_secrets=runtime,
        allow_exact_wallets=frozenset({trc20}),
    )

    # Mixing a second wallet must fail closed immediately.
    with pytest.raises(SecretLeakError):
        assert_safe_for_output(
            f"TRC20: {trc20}, BEP20: {evm}",
            runtime_secrets=runtime,
            allow_exact_wallets=frozenset({trc20}),
        )

    with pytest.raises(SecretLeakError, match="more than one wallet"):
        scan_text(
            "text",
            runtime_secrets=runtime,
            allow_exact_wallets=frozenset({trc20, evm}),
        )


def test_redact_secrets_scrubs_sensitive_values() -> None:
    secret_val = "gsk_" + "Z" * 24
    output = redact_secrets(
        f"error with {secret_val}",
        runtime_secrets={"GROQ_API_KEY": secret_val},
    )
    assert secret_val not in output
    assert "[REDACTED:GROQ_API_KEY]" in output
