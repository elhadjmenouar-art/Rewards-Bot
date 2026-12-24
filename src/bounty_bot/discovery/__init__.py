"""Bounty discovery and deterministic anti-spam / anti-honeypot filtering."""

from bounty_bot.discovery.filters import FilterDecision, FilterEngine, extract_reward_usd
from bounty_bot.discovery.github_scout import GitHubScout

__all__ = ["FilterDecision", "FilterEngine", "GitHubScout", "extract_reward_usd"]
