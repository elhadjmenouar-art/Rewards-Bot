"""Bounty discovery and deterministic anti-spam / anti-honeypot filtering."""

from bounty_bot.discovery.external_adapters import (
    AdapterResult,
    TaskBountyAdapter,
    TaskMarketAdapter,
)
from bounty_bot.discovery.filters import FilterDecision, FilterEngine, extract_reward_usd
from bounty_bot.discovery.github_scout import GitHubScout

__all__ = [
    "AdapterResult",
    "FilterDecision",
    "FilterEngine",
    "GitHubScout",
    "TaskBountyAdapter",
    "TaskMarketAdapter",
    "extract_reward_usd",
]
