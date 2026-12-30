"""Tests for OpenRouterClient strict free-only enforcement and model rotation."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest

from bounty_bot.ai.openrouter_client import OpenRouterClient
from bounty_bot.config import OpenRouterConfig
from bounty_bot.models import BountyCandidate
from bounty_bot.state_store import StateStore


def _candidate() -> BountyCandidate:
    now = datetime.now(UTC)
    return BountyCandidate(
        repo_full_name="acme/demo",
        issue_number=33,
        issue_url="https://github.com/acme/demo/issues/33",
        title="Fix null handling",
        body="Traceback...",
        reward_usd=100.0,
        source="crypto_stablecoin_bounties",
        created_at=now,
        updated_at=now,
    )


def test_openrouter_rotates_free_models_on_429_and_404(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    cfg = OpenRouterConfig(
        models=[
            "z-ai/glm-5.3:free",
            "prime-intellect/intellect-4:free",
            "openrouter/free",
        ],
        min_seconds_between_calls=0.0,
    )
    client = OpenRouterClient("sk-or-v1-" + "x" * 30, cfg, store)
    req = httpx.Request("POST", cfg.endpoint)

    r_429 = httpx.Response(429, request=req, json={"error": "rate limit"})
    r_404 = httpx.Response(404, request=req, json={"error": "not found"})
    r_ok = httpx.Response(
        200,
        request=req,
        json={
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {
                        "content": (
                            '{"worth_pursuing": true, "risk_level": "low", '
                            '"summary": "إصلاح آمن", "pr_title": "fix: guard null", '
                            '"proposed_edits": []}'
                        )
                    },
                }
            ]
        },
    )
    post_mock = MagicMock(side_effect=[r_429, r_404, r_ok])
    client._client = MagicMock(post=post_mock)  # type: ignore[assignment]
    try:
        draft = client.triage_and_draft(_candidate(), "repo context")
    finally:
        client.close()

    assert draft is not None
    assert draft.worth_pursuing is True
    assert client.last_model_used == "openrouter/free"
    assert post_mock.call_count == 3
    assert store.state.openrouter_usage.requests == 3


def test_openrouter_disables_provider_on_401(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    cfg = OpenRouterConfig(min_seconds_between_calls=0.0)
    client = OpenRouterClient("sk-or-v1-" + "y" * 30, cfg, store)

    unauth = httpx.Response(401, request=httpx.Request("POST", cfg.endpoint), json={"error": "bad"})
    post_mock = MagicMock(return_value=unauth)
    client._client = MagicMock(post=post_mock)  # type: ignore[assignment]
    try:
        draft = client.triage_and_draft(_candidate(), "repo context")
    finally:
        client.close()

    assert draft is None
    assert client.unavailable is True
    assert post_mock.call_count == 1
    assert client.last_error is not None and "http_401" in client.last_error


def test_openrouter_refuses_non_free_model_at_init(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    cfg = OpenRouterConfig.model_construct(
        enabled=True,
        endpoint="https://openrouter.ai/api/v1/chat/completions",
        models=["openai/gpt-5"],
        max_requests_per_day=10,
        max_requests_per_run=5,
        min_seconds_between_calls=0.0,
        max_context_chars=8000,
        temperature=0.1,
    )
    with pytest.raises(ValueError, match="non-free"):
        OpenRouterClient("sk-or-v1-" + "z" * 30, cfg, store)
