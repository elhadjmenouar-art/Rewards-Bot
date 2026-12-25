"""GitHub bounty discovery client using PyGithub with conservative rate-limit handling."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from github import Auth, Github, GithubException, RateLimitExceededException
from github.Issue import Issue
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from bounty_bot.config import SourcesConfig
from bounty_bot.discovery.filters import (
    FilterDecision,
    extract_reward_usd,
    strip_opire_boilerplate,
)
from bounty_bot.models import BountyCandidate
from bounty_bot.payout.network_matcher import detect_payout_network, detect_reward_currency

logger = logging.getLogger(__name__)

_CREATED_QUALIFIER_RE = re.compile(r"\bcreated:", re.IGNORECASE)
_MAX_BOT_COMMENTS_SCAN = 50


def _is_retryable_github_error(exc: BaseException) -> bool:
    """Retry only transient GitHub 5xx/network errors, never rate limits or 4xx."""
    if isinstance(exc, RateLimitExceededException):
        return False
    if isinstance(exc, GithubException):
        status = getattr(exc, "status", None)
        return status is None or status >= 500
    return False


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def apply_freshness_qualifier(
    query: str,
    max_issue_age_days: int | None,
    *,
    now: datetime | None = None,
) -> str:
    """Append a dynamic `created:>=YYYY-MM-DD` qualifier unless already specified."""
    if max_issue_age_days is None or max_issue_age_days <= 0:
        return query
    if _CREATED_QUALIFIER_RE.search(query):
        return query
    current = now or datetime.now(UTC)
    cutoff = (current - timedelta(days=max_issue_age_days)).strftime("%Y-%m-%d")
    return f"{query.strip()} created:>={cutoff}"


class GitHubScout:
    """Queries public GitHub issues across configured bounty sources."""

    def __init__(
        self,
        sources: SourcesConfig,
        *,
        github_token: str | None = None,
        max_per_query: int = 15,
        max_issue_age_days: int | None = None,
    ) -> None:
        self.sources = sources
        self.max_per_query = max_per_query
        self.max_issue_age_days = max_issue_age_days
        auth = Auth.Token(github_token) if github_token else None
        self.client = Github(auth=auth, per_page=max_per_query, retry=1)

    @retry(
        reraise=True,
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=2, max=20),
        retry=retry_if_exception(_is_retryable_github_error),
    )
    def _search_issues(self, query: str) -> list[Issue]:
        results = self.client.search_issues(query=query, sort="updated", order="desc")
        issues: list[Issue] = []
        for idx, issue in enumerate(results):
            if idx >= self.max_per_query:
                break
            if issue.pull_request is not None:
                continue
            issues.append(issue)
        return issues

    def _count_competing_prs(self, repo_full_name: str, issue_number: int) -> int:
        """Count open PRs mentioning `#<issue_number>` (bounded & conservative)."""
        token_re = re.compile(rf"(?<!\d)#{issue_number}(?!\d)")
        query = f'repo:{repo_full_name} is:pr is:open "{issue_number}"'
        try:
            prs = self.client.search_issues(query=query, sort="updated", order="desc")
            count = 0
            for idx, pr in enumerate(prs):
                if idx >= 15:
                    break
                text = f"{pr.title or ''}\n{pr.body or ''}"
                if token_re.search(text):
                    count += 1
            return count
        except RateLimitExceededException:
            logger.warning("GitHub search rate limit hit while checking PRs for %s", repo_full_name)
            return 0
        except GithubException:
            return 0

    def _has_trusted_bot_comment(self, issue: Issue, bot_logins: list[str]) -> bool:
        if not bot_logins:
            return False
        wanted = {login.lower() for login in bot_logins}
        try:
            for idx, comment in enumerate(issue.get_comments()):
                if idx >= _MAX_BOT_COMMENTS_SCAN:
                    break
                login = (comment.user.login or "").lower() if comment.user else ""
                if login in wanted:
                    return True
        except GithubException:
            return False
        return False

    def _to_candidate(
        self,
        issue: Issue,
        *,
        source_name: str,
        bot_logins: list[str],
        require_bot_confirmation: bool,
        preliminary_filter: Callable[[BountyCandidate], FilterDecision] | None = None,
    ) -> tuple[BountyCandidate, str | None] | None:
        """Build candidate, running preliminary filter BEFORE extra API calls.

        Returns (candidate, pre_reject_reason). When pre_reject_reason is not None,
        neither bot comments nor competing PRs were fetched (saves Search API quota).
        """
        try:
            repo = issue.repository
            labels = [lbl.name for lbl in issue.labels]
            body = issue.body or ""
            title = issue.title or ""
            clean_body = strip_opire_boilerplate(body)
            reward_usd = extract_reward_usd(title, body, labels)
            reward_currency = detect_reward_currency(title, clean_body, labels)
            payout = detect_payout_network(title, clean_body, labels)
            author_assoc = str(getattr(issue, "author_association", "") or "").upper()
            candidate = BountyCandidate(
                repo_full_name=repo.full_name,
                issue_number=issue.number,
                issue_url=issue.html_url,
                title=title,
                body=body[:8000],
                labels=labels,
                language=repo.language,
                reward_usd=reward_usd,
                reward_currency=reward_currency,
                source=source_name,
                author_association=author_assoc,
                trusted_bot_confirmed=False,
                repo_stars=repo.stargazers_count,
                comments_count=issue.comments,
                competing_prs_count=0,
                assignees_count=len(issue.assignees),
                is_archived=bool(repo.archived),
                is_fork=bool(repo.fork),
                created_at=_ensure_utc(issue.created_at),
                updated_at=_ensure_utc(issue.updated_at),
                repo_pushed_at=_ensure_utc(repo.pushed_at) if repo.pushed_at else None,
                payout=payout,
            )

            # Cheap deterministic gate BEFORE any extra Search / Comments API calls.
            if preliminary_filter is not None:
                prelim = preliminary_filter(candidate)
                if not prelim.accepted:
                    return candidate, prelim.reason

            bot_confirmed = (
                self._has_trusted_bot_comment(issue, bot_logins)
                if require_bot_confirmation or bot_logins
                else False
            )
            competing_prs = self._count_competing_prs(repo.full_name, issue.number)
            candidate.trusted_bot_confirmed = bot_confirmed
            candidate.competing_prs_count = competing_prs
            return candidate, None
        except GithubException as exc:
            logger.warning("Skipping issue due to GitHub API error: %s", exc.status)
            return None

    def discover(
        self,
        *,
        should_include: Callable[[str, str], bool] | None = None,
        preliminary_filter: Callable[[BountyCandidate], FilterDecision] | None = None,
    ) -> list[BountyCandidate]:
        """Collect unique candidate bounty issues across all enabled sources."""
        candidates, _ = self.discover_with_stats(
            should_include=should_include,
            preliminary_filter=preliminary_filter,
        )
        return candidates

    def discover_with_stats(
        self,
        *,
        should_include: Callable[[str, str], bool] | None = None,
        preliminary_filter: Callable[[BountyCandidate], FilterDecision] | None = None,
    ) -> tuple[list[BountyCandidate], dict[str, object]]:
        """Discover candidates across all sources while returning per-source diagnostics."""
        seen_keys: set[str] = set()
        candidates: list[BountyCandidate] = []
        pre_rejected: list[tuple[BountyCandidate, str]] = []
        source_raw: dict[str, int] = {}
        source_skipped_seen: dict[str, int] = {}
        source_pre_rejected: dict[str, int] = {}
        source_enriched: dict[str, int] = {}
        rate_limited_sources: list[str] = []

        for source_name, cfg in self.sources.sources.items():
            if not cfg.enabled:
                continue
            source_raw[source_name] = 0
            source_skipped_seen[source_name] = 0
            source_pre_rejected[source_name] = 0
            source_enriched[source_name] = 0
            for query in cfg.queries:
                effective_query = apply_freshness_qualifier(query, self.max_issue_age_days)
                try:
                    issues = self._search_issues(effective_query)
                except RateLimitExceededException:
                    logger.warning("Rate limit reached on source %s.", source_name)
                    if source_name not in rate_limited_sources:
                        rate_limited_sources.append(source_name)
                    break
                except GithubException as exc:
                    logger.warning("Query failed for %s: %s", source_name, exc.status)
                    continue

                for issue in issues:
                    issue_key = f"{issue.repository.full_name}#{issue.number}"
                    if issue_key in seen_keys:
                        continue
                    seen_keys.add(issue_key)
                    source_raw[source_name] += 1

                    updated_iso = _ensure_utc(issue.updated_at).isoformat()
                    if should_include is not None and not should_include(issue_key, updated_iso):
                        source_skipped_seen[source_name] += 1
                        continue

                    result = self._to_candidate(
                        issue,
                        source_name=source_name,
                        bot_logins=cfg.bot_logins,
                        require_bot_confirmation=cfg.require_bot_confirmation,
                        preliminary_filter=preliminary_filter,
                    )
                    if result is None:
                        continue
                    candidate, pre_reason = result
                    if pre_reason is not None:
                        source_pre_rejected[source_name] += 1
                        pre_rejected.append((candidate, pre_reason))
                    else:
                        source_enriched[source_name] += 1
                        candidates.append(candidate)

        stats: dict[str, object] = {
            "source_raw": source_raw,
            "source_skipped_seen": source_skipped_seen,
            "source_pre_rejected": source_pre_rejected,
            "source_enriched": source_enriched,
            "pre_rejected": pre_rejected,
            "rate_limited_sources": rate_limited_sources,
        }
        return candidates, stats
