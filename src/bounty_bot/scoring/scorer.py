"""Deterministic 0-100 feasibility scorer ranking candidates before Groq triage."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from bounty_bot.config import ScoringConfig, SourcesConfig
from bounty_bot.models import BountyCandidate, PayoutNetwork

_CLARITY_HINT_RE = re.compile(
    r"(steps to reproduce|expected behavior|acceptance criteria|```|proposed solution|traceback)",
    re.IGNORECASE,
)


class FeasibilityScorer:
    """Computes a weighted 0-100 score using reward, competition, freshness, and clarity."""

    def __init__(self, scoring: ScoringConfig, sources: SourcesConfig) -> None:
        self.scoring = scoring
        self.weights = scoring.weights
        self.thresholds = scoring.thresholds
        self.preferred_labels = {lbl.lower() for lbl in sources.preferred_labels}

    def score(self, candidate: BountyCandidate, *, now: datetime | None = None) -> float:
        """Return a clamped 0.0-100.0 feasibility score for a filtered candidate."""
        current = now or datetime.now(UTC)

        # 1. Reward value (sweet spot: $50-$250 for low-risk verifiable bounties).
        reward = candidate.reward_usd or 0.0
        if reward <= 0:
            reward_ratio = 0.0
        elif reward >= 150:
            reward_ratio = 1.0
        else:
            reward_ratio = min(1.0, reward / 150.0)
        reward_pts = reward_ratio * self.weights.reward_value

        # 2. Low competition (penalize open PRs and heavy comment threads).
        pr_penalty = min(
            1.0, candidate.competing_prs_count / max(1, self.thresholds.max_competing_prs + 1)
        )
        comment_penalty = min(1.0, candidate.comments_count / max(1, self.thresholds.max_comments))
        competition_ratio = max(0.0, 1.0 - (0.7 * pr_penalty + 0.3 * comment_penalty))
        competition_pts = competition_ratio * self.weights.low_competition

        # 3. Freshness (newer issues and active repos score higher).
        age_days = max(0, (current - candidate.created_at).days)
        age_ratio = max(0.0, 1.0 - (age_days / self.thresholds.max_issue_age_days))
        freshness_pts = age_ratio * self.weights.freshness

        # 4. Spec clarity (length, structure, code blocks, reproduction criteria).
        body = candidate.body or ""
        clarity_ratio = 0.0
        if len(body) >= 120:
            clarity_ratio += 0.35
        if len(body) >= 400:
            clarity_ratio += 0.25
        hints_found = len(_CLARITY_HINT_RE.findall(body))
        clarity_ratio += min(0.4, hints_found * 0.2)
        clarity_pts = min(1.0, clarity_ratio) * self.weights.spec_clarity

        # 5. Verifiability (strongly favor code/test/CI/bug tasks over general docs).
        label_set = {lbl.lower() for lbl in candidate.labels}
        code_test_labels = {"bug", "test", "tests", "testing", "typing", "lint", "ci"}
        docs_only_labels = {"docs", "documentation"}
        preferred_hits = len(label_set & self.preferred_labels)
        code_hits = len(label_set & code_test_labels)
        has_test_mention = bool(
            re.search(
                r"\b(pytest|vitest|jest|unittest|unit\s+tests?|ci|assert|traceback)\b",
                body,
                re.IGNORECASE,
            )
        )
        verifiability_ratio = 0.25 + preferred_hits * 0.25 + code_hits * 0.2
        if has_test_mention:
            verifiability_ratio += 0.25
        if (label_set & docs_only_labels) and not code_hits and not has_test_mention:
            verifiability_ratio = max(0.0, verifiability_ratio - 0.35)
        verifiability_pts = min(1.0, verifiability_ratio) * self.weights.verifiability

        # 6. Payout clarity (trusted bot + exact Binance-supported network; 0 for unsupported).
        if candidate.payout and candidate.payout.network == PayoutNetwork.UNSUPPORTED:
            payout_ratio = 0.0
        else:
            payout_ratio = 0.2
            if candidate.trusted_bot_confirmed:
                payout_ratio += 0.5
            if candidate.payout and candidate.payout.should_attach_wallet:
                payout_ratio += 0.3
        payout_pts = min(1.0, payout_ratio) * self.weights.payout_clarity

        total = (
            reward_pts
            + competition_pts
            + freshness_pts
            + clarity_pts
            + verifiability_pts
            + payout_pts
        )
        return round(min(100.0, max(0.0, total)), 1)

    def rank_with_dropped(
        self,
        candidates: list[BountyCandidate],
        *,
        limit: int | None = None,
        now: datetime | None = None,
    ) -> tuple[list[BountyCandidate], list[tuple[BountyCandidate, str]]]:
        """Score, split into shortlisted vs. dropped items (with exact reason)."""
        max_items = limit if limit is not None else self.scoring.groq.max_candidates_per_run
        eligible: list[BountyCandidate] = []
        dropped: list[tuple[BountyCandidate, str]] = []
        for candidate in candidates:
            value = self.score(candidate, now=now)
            candidate.feasibility_score = value
            if value >= self.thresholds.min_feasibility_score:
                eligible.append(candidate)
            else:
                dropped.append((candidate, f"low-feasibility-score:{value:.1f}"))

        eligible.sort(key=lambda c: (c.feasibility_score, c.reward_usd or 0.0), reverse=True)
        shortlisted = eligible[:max_items]
        for overflow in eligible[max_items:]:
            dropped.append((overflow, "shortlist-cap"))
        return shortlisted, dropped

    def rank(
        self,
        candidates: list[BountyCandidate],
        *,
        limit: int | None = None,
        now: datetime | None = None,
    ) -> list[BountyCandidate]:
        """Score, filter by min_feasibility_score, and sort descending."""
        shortlisted, _ = self.rank_with_dropped(candidates, limit=limit, now=now)
        return shortlisted
