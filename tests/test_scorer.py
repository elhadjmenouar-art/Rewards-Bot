"""Tests for FeasibilityScorer ranking and score ordering."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from bounty_bot.config import load_scoring_config, load_sources_config
from bounty_bot.models import BountyCandidate, PayoutDetection, PayoutNetwork
from bounty_bot.scoring.scorer import FeasibilityScorer


def _candidate(issue_number: int, **overrides: object) -> BountyCandidate:
    now = datetime.now(UTC)
    data: dict[str, object] = {
        "repo_full_name": "acme/lib",
        "issue_number": issue_number,
        "issue_url": f"https://github.com/acme/lib/issues/{issue_number}",
        "title": "Fix bug",
        "body": (
            "Steps to reproduce:\n1. Call fn\nExpected behavior: works\n"
            "```py\nassert True\n```\n" + ("details " * 40)
        ),
        "labels": ["bug", "tests"],
        "language": "Python",
        "reward_usd": 150.0,
        "source": "opire",
        "trusted_bot_confirmed": True,
        "repo_stars": 200,
        "comments_count": 1,
        "competing_prs_count": 0,
        "created_at": now - timedelta(days=2),
        "updated_at": now - timedelta(days=1),
        "payout": PayoutDetection(
            network=PayoutNetwork.POLYGON,
            confidence="exact",
            matched_signals=("POLYGON",),
            should_attach_wallet=True,
        ),
    }
    data.update(overrides)
    return BountyCandidate.model_validate(data)


def test_ranks_high_value_low_competition_first() -> None:
    scorer = FeasibilityScorer(
        load_scoring_config(Path("config/scoring.yaml")),
        load_sources_config(Path("config/sources.yaml")),
    )
    strong = _candidate(1, reward_usd=200.0, competing_prs_count=0)
    weaker = _candidate(
        2,
        reward_usd=20.0,
        competing_prs_count=3,
        comments_count=18,
        body="short",
        trusted_bot_confirmed=False,
        payout=PayoutDetection(network=PayoutNetwork.UNKNOWN, confidence="none"),
    )

    ranked = scorer.rank([weaker, strong], limit=4)
    assert ranked[0].issue_number == 1
    assert strong.feasibility_score > weaker.feasibility_score


def test_prefers_verifiable_code_task_over_docs_only() -> None:
    scorer = FeasibilityScorer(
        load_scoring_config(Path("config/scoring.yaml")),
        load_sources_config(Path("config/sources.yaml")),
    )
    code_task = _candidate(
        10,
        labels=["bug", "tests"],
        body="Steps to reproduce:\nRun pytest tests/test_x.py\nExpected behavior: pass\n"
        + ("context " * 50),
    )
    docs_task = _candidate(
        11,
        labels=["docs"],
        body="Update guide section wording.\n" + ("context " * 50),
    )
    assert scorer.score(code_task) > scorer.score(docs_task)


def test_rank_with_dropped_reports_low_score_and_cap_reasons() -> None:
    scoring = load_scoring_config(Path("config/scoring.yaml"))
    assert scoring.thresholds.min_feasibility_score == 55
    scorer = FeasibilityScorer(scoring, load_sources_config(Path("config/sources.yaml")))

    strong_1 = _candidate(1, reward_usd=200.0, competing_prs_count=0)
    strong_2 = _candidate(2, reward_usd=180.0, competing_prs_count=0)
    weak = _candidate(
        3,
        reward_usd=15.0,
        competing_prs_count=3,
        comments_count=20,
        body="short",
        labels=[],
        created_at=datetime.now(UTC) - timedelta(days=59),
        trusted_bot_confirmed=False,
        payout=PayoutDetection(network=PayoutNetwork.UNKNOWN, confidence="none"),
    )

    shortlisted, dropped = scorer.rank_with_dropped([strong_1, strong_2, weak], limit=1)
    assert [c.issue_number for c in shortlisted] == [1]
    drop_map = {c.issue_number: reason for c, reason in dropped}
    assert drop_map[2] == "shortlist-cap"
    assert drop_map[3].startswith("low-feasibility-score:")
