"""Tests for YAML config loading, optional BOUNTY_GITHUB_PAT, and wallet isolation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from bounty_bot.config import (
    Settings,
    WeightsConfig,
    load_scoring_config,
    load_sources_config,
)
from bounty_bot.models import PayoutNetwork


def test_real_config_files_load_cleanly() -> None:
    sources = load_sources_config(Path("config/sources.yaml"))
    scoring = load_scoring_config(Path("config/scoring.yaml"))

    assert sources.languages == ["Python", "TypeScript", "JavaScript", "Markdown"]
    assert sources.sources["opire"].enabled is True
    assert sources.sources["crypto_stablecoin_bounties"].enabled is True
    assert sources.sources["crypto_stablecoin_bounties"].require_author_association is True
    assert sources.sources["polar"].enabled is False
    assert scoring.schedule.approval_poll_interval_minutes == 60
    assert scoring.groq.max_requests_per_day <= 100
    assert scoring.groq.model_chain() == [
        "openai/gpt-oss-120b",
        "qwen/qwen3.8-27b",
        "openai/gpt-oss-20b",
    ]
    assert scoring.openrouter.enabled is True
    assert "openrouter/free" in scoring.openrouter.models
    assert all(m == "openrouter/free" or m.endswith(":free") for m in scoring.openrouter.models)


def test_openrouter_config_rejects_paid_models() -> None:
    from bounty_bot.config import OpenRouterConfig

    with pytest.raises(ValidationError, match=":free"):
        OpenRouterConfig(models=["anthropic/claude-sonnet-4.5"])


def test_weights_must_sum_to_100() -> None:
    with pytest.raises(ValidationError, match="sum to 100"):
        WeightsConfig(
            reward_value=20,
            low_competition=20,
            freshness=10,
            spec_clarity=20,
            verifiability=10,
            payout_clarity=10,
        )


def test_external_pr_disabled_without_pat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BOUNTY_GITHUB_PAT", raising=False)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy-token")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "123456")

    settings = Settings.from_env()
    assert settings.can_submit_external_pr is False
    assert settings.has_telegram is True


def test_external_pr_enabled_only_with_pat_and_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOUNTY_GITHUB_PAT", "ghp_synthetic_test_token_value_1234567890")
    monkeypatch.delenv("ENABLE_EXTERNAL_PR", raising=False)
    assert Settings.from_env().can_submit_external_pr is False

    monkeypatch.setenv("ENABLE_EXTERNAL_PR", "false")
    assert Settings.from_env().can_submit_external_pr is False

    monkeypatch.setenv("ENABLE_EXTERNAL_PR", "true")
    assert Settings.from_env().can_submit_external_pr is True


def test_wallet_for_network_never_cross_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYOUT_WALLET_TRC20", "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb")
    monkeypatch.setenv("PAYOUT_WALLET_SOLANA", "So11111111111111111111111111111111111111112")
    monkeypatch.delenv("PAYOUT_WALLET_BEP20", raising=False)
    monkeypatch.delenv("PAYOUT_WALLET_POLYGON", raising=False)
    monkeypatch.delenv("PAYOUT_WALLET_BASE", raising=False)
    monkeypatch.delenv("PAYOUT_WALLET_ARBITRUM", raising=False)

    settings = Settings.from_env()
    assert settings.wallet_for_network(PayoutNetwork.TRC20) == "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
    assert (
        settings.wallet_for_network(PayoutNetwork.SOLANA)
        == "So11111111111111111111111111111111111111112"
    )
    assert settings.wallet_for_network(PayoutNetwork.BEP20) is None
    assert settings.wallet_for_network(PayoutNetwork.POLYGON) is None
    assert settings.wallet_for_network(PayoutNetwork.BASE) is None
    assert settings.wallet_for_network(PayoutNetwork.ARBITRUM) is None
    assert settings.wallet_for_network(PayoutNetwork.UNSUPPORTED) is None
    assert settings.wallet_for_network(PayoutNetwork.UNKNOWN) is None
