"""Tests for GitHubScout retry policy, Opire footer stripping, and bot comment scan limit."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from github import GithubException, RateLimitExceededException

from bounty_bot.config import load_sources_config
from bounty_bot.discovery.github_scout import GitHubScout, _is_retryable_github_error
from bounty_bot.models import PayoutNetwork


def test_is_retryable_github_error_skips_rate_limit_and_4xx() -> None:
    assert _is_retryable_github_error(RateLimitExceededException(403, {}, {})) is False
    assert _is_retryable_github_error(GithubException(404, {}, {})) is False
    assert _is_retryable_github_error(GithubException(422, {}, {})) is False
    assert _is_retryable_github_error(GithubException(502, {}, {})) is True
    assert _is_retryable_github_error(GithubException(503, {}, {})) is True


def test_search_issues_does_not_retry_rate_limit() -> None:
    scout = GitHubScout(load_sources_config(Path("config/sources.yaml")))
    mock_search = MagicMock(side_effect=RateLimitExceededException(403, {}, {}))
    scout.client.search_issues = mock_search  # type: ignore[method-assign]

    with pytest.raises(RateLimitExceededException):
        scout._search_issues("is:issue is:open")
    assert mock_search.call_count == 1


def test_to_candidate_strips_opire_footer_before_payout_detection() -> None:
    now = datetime.now(UTC)
    opire_footer = (
        "<details><summary>This repo is using Opire</summary>"
        "Payouts via Stripe or PayPal are documented here.</details>"
    )
    fake_issue = SimpleNamespace(
        number=55,
        html_url="https://github.com/acme/tool/issues/55",
        title="Fix CLI crash",
        body=f"Steps to reproduce: run cli\nReward: $80\n{opire_footer}",
        labels=[],
        comments=0,
        assignees=[],
        created_at=now - timedelta(days=1),
        updated_at=now,
        pull_request=None,
        repository=SimpleNamespace(
            full_name="acme/tool",
            language="Python",
            stargazers_count=100,
            archived=False,
            fork=False,
            pushed_at=now,
        ),
    )

    scout = GitHubScout(load_sources_config(Path("config/sources.yaml")))
    scout._count_competing_prs = lambda repo, num: 0  # type: ignore[method-assign]
    scout._has_trusted_bot_comment = lambda issue, logins: True  # type: ignore[method-assign]

    result = scout._to_candidate(
        fake_issue,  # type: ignore[arg-type]
        source_name="opire",
        bot_logins=[],
        require_bot_confirmation=False,
    )
    assert result is not None
    candidate, reason = result
    assert reason is None
    assert candidate.payout is not None
    assert candidate.payout.network == PayoutNetwork.UNKNOWN


def test_has_trusted_bot_comment_scans_beyond_15_comments() -> None:
    comments = [SimpleNamespace(user=SimpleNamespace(login=f"user-{i}")) for i in range(25)]
    comments.append(SimpleNamespace(user=SimpleNamespace(login="algora-pbc[bot]")))
    fake_issue = SimpleNamespace(get_comments=lambda: comments)

    scout = GitHubScout(load_sources_config(Path("config/sources.yaml")))
    assert scout._has_trusted_bot_comment(fake_issue, ["algora-pbc[bot]"]) is True  # type: ignore[arg-type]
