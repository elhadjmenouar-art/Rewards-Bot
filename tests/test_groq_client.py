"""Tests for GroqTriageClient truncation detection and bounded fallback budget."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
from groq import RateLimitError

from bounty_bot.ai.groq_client import GroqTriageClient
from bounty_bot.config import GroqConfig
from bounty_bot.models import BountyCandidate
from bounty_bot.state_store import StateStore


def _config() -> GroqConfig:
    return GroqConfig(
        model="openai/gpt-oss-120b",
        fallback_model="openai/gpt-oss-20b",
        max_requests_per_day=60,
        max_requests_per_run=10,
        max_candidates_per_run=4,
        min_seconds_between_calls=0.0,
        max_context_chars=12000,
        temperature=0.1,
    )


def _candidate() -> BountyCandidate:
    now = datetime.now(UTC)
    return BountyCandidate(
        repo_full_name="acme/demo",
        issue_number=9,
        issue_url="https://github.com/acme/demo/issues/9",
        title="Fix bug",
        body="Traceback...",
        reward_usd=50.0,
        source="opire",
        created_at=now,
        updated_at=now,
    )


def test_triage_detects_finish_reason_length_truncation(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    client = GroqTriageClient("gsk_test", _config(), store)

    truncated = SimpleNamespace(
        choices=[
            SimpleNamespace(
                finish_reason="length",
                message=SimpleNamespace(content='{"worth_pursuing": true, "sum'),
            )
        ]
    )
    ok = SimpleNamespace(
        choices=[
            SimpleNamespace(
                finish_reason="stop",
                message=SimpleNamespace(
                    content=(
                        '{"worth_pursuing": false, "risk_level": "medium", '
                        '"summary": "مهمة غير مناسبة"}'
                    )
                ),
            )
        ]
    )
    create_mock = MagicMock(side_effect=[truncated, ok])
    client.client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create_mock))
    )  # type: ignore[assignment]

    result = client.triage_and_draft(_candidate(), "repo context")
    assert result is not None
    assert result.worth_pursuing is False
    assert create_mock.call_count == 2


def test_triage_rate_limit_makes_at_most_three_attempts(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    client = GroqTriageClient("gsk_test", _config(), store)

    rate_err = RateLimitError(
        message="rate limit",
        response=httpx.Response(
            429,
            request=httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions"),
        ),
        body={},
    )
    create_mock = MagicMock(side_effect=rate_err)
    client.client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create_mock))
    )  # type: ignore[assignment]

    result = client.triage_and_draft(_candidate(), "repo context")
    assert result is None
    assert create_mock.call_count == 3
    assert client.last_error == "openai/gpt-oss-20b:rate_limit"


def test_triage_three_model_chain_omits_reasoning_for_qwen(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    cfg = GroqConfig(
        model="openai/gpt-oss-120b",
        fallback_model="qwen/qwen3.8-27b",
        fallback_models=["qwen/qwen3.8-27b", "openai/gpt-oss-20b"],
        max_requests_per_day=60,
        max_requests_per_run=10,
        max_candidates_per_run=4,
        min_seconds_between_calls=0.0,
        max_context_chars=12000,
        temperature=0.1,
    )
    client = GroqTriageClient("gsk_test", cfg, store)

    rate_err = RateLimitError(
        message="rate limit",
        response=httpx.Response(
            429,
            request=httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions"),
        ),
        body={},
    )
    ok = SimpleNamespace(
        choices=[
            SimpleNamespace(
                finish_reason="stop",
                message=SimpleNamespace(
                    content='{"worth_pursuing": true, "risk_level": "low", "summary": "مناسب"}'
                ),
            )
        ]
    )
    create_mock = MagicMock(side_effect=[rate_err, ok])
    client.client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create_mock))
    )  # type: ignore[assignment]

    result = client.triage_and_draft(_candidate(), "repo context")
    assert result is not None
    assert result.worth_pursuing is True
    assert create_mock.call_count == 2
    first_kwargs = create_mock.call_args_list[0].kwargs
    second_kwargs = create_mock.call_args_list[1].kwargs
    assert first_kwargs["model"] == "openai/gpt-oss-120b"
    assert "reasoning_effort" in first_kwargs
    assert second_kwargs["model"] == "qwen/qwen3.8-27b"
    assert "reasoning_effort" not in second_kwargs
