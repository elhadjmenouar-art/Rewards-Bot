"""GitHub bounty discovery client using PyGithub with conservative rate-limit handling."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime

from github import Auth, Github, GithubException, RateLimitExceededException
from github.Issue import Issue
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from bounty_bot.config import SourcesConfig
from bounty_bot.discovery.filters import extract_reward_usd
from bounty_bot.models import BountyCandidate
from bounty_bot.payout.network_matcher import detect_payout_network

logger = logging.getLogger(__name__)


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class GitHubScout:
    """Queries public GitHub issues across configured bounty sources."""

    def __init__(
        self,
        sources: SourcesConfig,
        *,
        github_token: str | None = None,
        max_per_query: int = 15,
    ) -> None:
        self.sources = sources
        self.max_per_query = max_per_query
        auth = Auth.Token(github_token) if github_token else None
        self.client = Github(auth=auth, per_page=max_per_query, retry=1)

    @retry(
        reraise=True,
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=2, max=20),
        retry=retry_if_exception_type(GithubException),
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
                if idx >= 15:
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
    ) -> BountyCandidate | None:
        try:
            repo = issue.repository
            labels = [lbl.name for lbl in issue.labels]
            body = issue.body or ""
            title = issue.title or ""
            reward_usd = extract_reward_usd(title, body, labels)
            payout = detect_payout_network(title, body, labels)
            bot_confirmed = (
                self._has_trusted_bot_comment(issue, bot_logins)
                if require_bot_confirmation or bot_logins
                else False
            )
            competing_prs = self._count_competing_prs(repo.full_name, issue.number)
            return BountyCandidate(
                repo_full_name=repo.full_name,
                issue_number=issue.number,
                issue_url=issue.html_url,
                title=title,
                body=body[:8000],
                labels=labels,
                language=repo.language,
                reward_usd=reward_usd,
                source=source_name,
                trusted_bot_confirmed=bot_confirmed,
                repo_stars=repo.stargazers_count,
                comments_count=issue.comments,
                competing_prs_count=competing_prs,
                assignees_count=len(issue.assignees),
                is_archived=bool(repo.archived),
                is_fork=bool(repo.fork),
                created_at=_ensure_utc(issue.created_at),
                updated_at=_ensure_utc(issue.updated_at),
                repo_pushed_at=_ensure_utc(repo.pushed_at) if repo.pushed_at else None,
                payout=payout,
            )
        except GithubException as exc:
            logger.warning("Skipping issue due to GitHub API error: %s", exc.status)
            return None

    def discover(
        self,
        *,
        should_include: Callable[[str, str], bool] | None = None,
    ) -> list[BountyCandidate]:
        """Collect unique candidate bounty issues across all enabled sources."""
        seen_keys: set[str] = set()
        candidates: list[BountyCandidate] = []

        for source_name, cfg in self.sources.sources.items():
            if not cfg.enabled:
                continue
            for query in cfg.queries:
                try:
                    issues = self._search_issues(query)
                except RateLimitExceededException:
                    logger.warning("Rate limit reached; stopping discovery early.")
                    return candidates
                except GithubException as exc:
                    logger.warning("Query failed for %s: %s", source_name, exc.status)
                    continue

                for issue in issues:
                    issue_key = f"{issue.repository.full_name}#{issue.number}"
                    if issue_key in seen_keys:
                        continue
                    seen_keys.add(issue_key)

                    updated_iso = _ensure_utc(issue.updated_at).isoformat()
                    if should_include is not None and not should_include(issue_key, updated_iso):
                        continue

                    candidate = self._to_candidate(
                        issue,
                        source_name=source_name,
                        bot_logins=cfg.bot_logins,
                        require_bot_confirmation=cfg.require_bot_confirmation,
                    )
                    if candidate is not None:
                        candidates.append(candidate)

        return candidates
