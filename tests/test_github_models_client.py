"""Tests for GitHubModelsClient zero-secret fallback behavior and quota guards."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import httpx

from bounty_bot.ai.github_models_client import GitHubModelsClient
from bounty_bot.config import GitHubModelsConfig
from bounty_bot.models import BountyCandidate
from bounty_bot.state_store import StateStore


def _candidate() -> BountyCandidate:
    now = datetime.now(UTC)
    return BountyCandidate(
        repo_full_name="acme/demo",
        issue_number=21,
        issue_url="https://github.com/acme/demo/issues/21",
        title="Fix null check",
        body="Traceback...",
        reward_usd=150.0,
        source="crypto_stablecoin_bounties",
        created_at=now,
        updated_at=now,
    )


def test_github_models_returns_valid_draft_and_counts_usage(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    client = GitHubModelsClient("ghs_dummy_token", GitHubModelsConfig(enabled=True), store)

    ok_resp = httpx.Response(
        200,
        request=httpx.Request("POST", "https://models.github.ai/inference/chat/completions"),
        json={
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {
                        "content": (
                            '{"worth_pursuing": true, "risk_level": "low", '
                            '"summary": "إصلاح فحص القيم الفارغة", '
                            '"pr_title": "fix: guard null input", '
                            '"proposed_edits": []}'
                        )
                    },
                }
            ]
        },
    )
    client._client = MagicMock(post=MagicMock(return_value=ok_resp))  # type: ignore[assignment]
    try:
        draft = client.triage_and_draft(_candidate(), "repo map context")
    finally:
        client.close()

    assert draft is not None
    assert draft.worth_pursuing is True
    assert store.state.github_models_usage.requests == 1


def test_github_models_marks_unavailable_on_403_or_410(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    client = GitHubModelsClient("ghs_dummy_token", GitHubModelsConfig(enabled=True), store)

    gone_resp = httpx.Response(
        410,
        request=httpx.Request("POST", "https://models.github.ai/inference/chat/completions"),
        json={"error": "gone"},
    )
    client._client = MagicMock(post=MagicMock(return_value=gone_resp))  # type: ignore[assignment]
    try:
        draft = client.triage_and_draft(_candidate(), "repo map context")
    finally:
        client.close()

    assert draft is None
    assert client.unavailable is True
    assert client.last_error is not None and "http_410" in client.last_error
