"""Strict Pydantic domain models for Rewards-Bot."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class PayoutNetwork(StrEnum):
    """Supported payout networks plus explicit non-attachable states."""

    TRC20 = "TRC20"
    BEP20 = "BEP20"
    POLYGON = "POLYGON"
    SOLANA = "SOLANA"
    BASE = "BASE"
    ARBITRUM = "ARBITRUM"
    UNSUPPORTED = "UNSUPPORTED"
    UNKNOWN = "UNKNOWN"


SUPPORTED_PAYOUT_NETWORKS: frozenset[PayoutNetwork] = frozenset(
    {
        PayoutNetwork.TRC20,
        PayoutNetwork.BEP20,
        PayoutNetwork.POLYGON,
        PayoutNetwork.SOLANA,
        PayoutNetwork.BASE,
        PayoutNetwork.ARBITRUM,
    }
)


class IssueStatus(StrEnum):
    """Lifecycle states enforcing human approval before any PR submission."""

    SEEN = "seen"
    REJECTED = "rejected"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    IGNORED = "ignored"
    SUBMITTED = "submitted"
    FAILED = "failed"


class PayoutDetection(BaseModel):
    """Result of deterministic payout-network detection for a bounty issue."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    network: PayoutNetwork
    confidence: str = Field(pattern=r"^(exact|ambiguous|unsupported|none)$")
    matched_signals: tuple[str, ...] = ()
    conflicting_networks: tuple[str, ...] = ()
    warning: str | None = None
    should_attach_wallet: bool = False


class BountyCandidate(BaseModel):
    """Normalized representation of a candidate open-source bounty issue."""

    model_config = ConfigDict(extra="forbid")

    repo_full_name: str
    issue_number: int = Field(gt=0)
    issue_url: str
    title: str
    body: str = ""
    labels: list[str] = Field(default_factory=list)
    language: str | None = None
    reward_usd: float | None = Field(default=None, ge=0)
    reward_currency: str = "USD"
    source: str
    author_association: str = ""
    trusted_bot_confirmed: bool = False
    repo_stars: int = Field(default=0, ge=0)
    comments_count: int = Field(default=0, ge=0)
    competing_prs_count: int = Field(default=0, ge=0)
    assignees_count: int = Field(default=0, ge=0)
    is_archived: bool = False
    is_fork: bool = False
    created_at: datetime
    updated_at: datetime
    repo_pushed_at: datetime | None = None
    feasibility_score: float = Field(default=0.0, ge=0.0, le=100.0)
    payout: PayoutDetection | None = None

    @property
    def issue_key(self) -> str:
        """Stable deduplication key for this issue."""
        return f"{self.repo_full_name}#{self.issue_number}"


class DraftPR(BaseModel):
    """Prepared PR draft saved locally before human approval."""

    model_config = ConfigDict(extra="forbid")

    issue_key: str
    branch_name: str
    pr_title: str
    pr_body: str
    changed_files: list[str] = Field(default_factory=list)
    patch_path: str
    tests_passed: bool | None = None
    lint_passed: bool | None = None
    bandit_passed: bool | None = None
    typecheck_passed: bool | None = None
    security_scan_passed: bool | None = None
    links_passed: bool | None = None
    git_apply_passed: bool | None = None
    secret_scan_passed: bool = False
    summary: str = ""
    risk_notes: str = ""


class StateRecord(BaseModel):
    """Per-issue tracking record stored inside state/state.json."""

    model_config = ConfigDict(extra="forbid")

    issue_key: str
    status: IssueStatus
    updated_at: str
    last_checked_at: str
    source: str = ""
    reward_usd: float | None = None
    payout_network: PayoutNetwork = PayoutNetwork.UNKNOWN
    feasibility_score: float = 0.0
    reason: str = ""
    pr_url: str | None = None


class PendingApproval(BaseModel):
    """Tracks a Telegram approval prompt awaiting an explicit human button press."""

    model_config = ConfigDict(extra="forbid")

    short_id: str = Field(min_length=6, max_length=24)
    nonce_hash: str = Field(min_length=64, max_length=64)
    issue_key: str
    issue_url: str
    draft_path: str
    payout_network: PayoutNetwork = PayoutNetwork.UNKNOWN
    should_attach_wallet: bool = False
    telegram_message_id: int | None = None
    status: IssueStatus = IssueStatus.PENDING_APPROVAL
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    decided_at: str | None = None


class GroqUsage(BaseModel):
    """Daily AI provider request counter persisted in state.json."""

    model_config = ConfigDict(extra="forbid")

    date: str = ""
    requests: int = Field(default=0, ge=0)


class BotState(BaseModel):
    """Top-level schema for state/state.json (contains zero secrets)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = 1
    telegram_offset: int = Field(default=0, ge=0)
    seen_issues: dict[str, StateRecord] = Field(default_factory=dict)
    pending_approvals: dict[str, PendingApproval] = Field(default_factory=dict)
    groq_usage: GroqUsage = Field(default_factory=GroqUsage)
    openrouter_usage: GroqUsage = Field(default_factory=GroqUsage)
    github_models_usage: GroqUsage = Field(default_factory=GroqUsage)
    last_scout_run: str | None = None
    last_poll_run: str | None = None
    last_scout_summary: dict[str, object] | None = None
