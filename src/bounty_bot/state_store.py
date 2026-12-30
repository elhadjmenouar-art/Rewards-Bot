"""Atomic state store enforcing deduplication, Groq quota caps, and NO Auto-Submit."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from bounty_bot.models import (
    BotState,
    IssueStatus,
    PayoutNetwork,
    PendingApproval,
    StateRecord,
)

# Terminal or active states that must not be re-scouted automatically.
_SKIP_STATUSES: frozenset[IssueStatus] = frozenset(
    {
        IssueStatus.PENDING_APPROVAL,
        IssueStatus.APPROVED,
        IssueStatus.IGNORED,
        IssueStatus.SUBMITTED,
    }
)

# Strict state transitions guaranteeing no issue jumps straight to APPROVED/SUBMITTED.
ALLOWED_TRANSITIONS: dict[IssueStatus, frozenset[IssueStatus]] = {
    IssueStatus.SEEN: frozenset({IssueStatus.REJECTED, IssueStatus.PENDING_APPROVAL}),
    IssueStatus.REJECTED: frozenset({IssueStatus.SEEN, IssueStatus.PENDING_APPROVAL}),
    IssueStatus.PENDING_APPROVAL: frozenset({IssueStatus.APPROVED, IssueStatus.IGNORED}),
    IssueStatus.APPROVED: frozenset({IssueStatus.SUBMITTED, IssueStatus.FAILED}),
    IssueStatus.IGNORED: frozenset(),
    IssueStatus.SUBMITTED: frozenset(),
    IssueStatus.FAILED: frozenset({IssueStatus.PENDING_APPROVAL, IssueStatus.IGNORED}),
}


class StateTransitionError(RuntimeError):
    """Raised when an invalid or unauthorized status transition is attempted."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _utc_today_str() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def generate_short_id() -> str:
    """Return a compact URL-safe approval ID (fits easily inside 64B callback_data)."""
    return secrets.token_hex(4)


def generate_nonce() -> str:
    """Return a cryptographically strong one-time approval nonce."""
    return secrets.token_hex(6)


def hash_nonce(raw_nonce: str) -> str:
    """Return SHA-256 hex digest of a raw approval nonce for safe public-repo storage."""
    return hashlib.sha256(raw_nonce.encode("utf-8")).hexdigest()


class StateStore:
    """Manages loading, mutating, and atomically persisting state/state.json."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.state = BotState()

    def load(self) -> BotState:
        """Load state from disk, or initialize a clean empty state if missing."""
        if not self.path.exists():
            self.state = BotState()
            return self.state
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.state = BotState.model_validate(raw)
        return self.state

    def save(self) -> None:
        """Atomically persist state JSON to avoid corruption during CI failures."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = self.state.model_dump_json(indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=self.path.parent,
            prefix=f".{self.path.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def should_process_issue(self, issue_key: str, updated_at: str) -> bool:
        """Return False if issue was already handled or unchanged since last rejection."""
        record = self.state.seen_issues.get(issue_key)
        if record is None:
            return True
        if record.status in _SKIP_STATUSES:
            return False
        if record.status in {IssueStatus.REJECTED, IssueStatus.SEEN}:
            return record.updated_at != updated_at
        return False

    def upsert_issue(
        self,
        *,
        issue_key: str,
        status: IssueStatus,
        updated_at: str,
        source: str = "",
        reward_usd: float | None = None,
        payout_network: PayoutNetwork = PayoutNetwork.UNKNOWN,
        feasibility_score: float = 0.0,
        reason: str = "",
    ) -> StateRecord:
        """Create or update an issue record while enforcing legal lifecycle transitions."""
        if status in {IssueStatus.APPROVED, IssueStatus.SUBMITTED}:
            msg = f"Status '{status}' cannot be set via upsert_issue; use approval workflow."
            raise StateTransitionError(msg)

        existing = self.state.seen_issues.get(issue_key)
        if existing is not None and status != existing.status:
            allowed = ALLOWED_TRANSITIONS.get(existing.status, frozenset())
            if status not in allowed:
                msg = f"Illegal transition for {issue_key}: {existing.status} -> {status}"
                raise StateTransitionError(msg)

        record = StateRecord(
            issue_key=issue_key,
            status=status,
            updated_at=updated_at,
            last_checked_at=_utc_now_iso(),
            source=source,
            reward_usd=reward_usd,
            payout_network=payout_network,
            feasibility_score=feasibility_score,
            reason=reason,
        )
        self.state.seen_issues[issue_key] = record
        return record

    def register_pending_approval(
        self,
        *,
        issue_key: str,
        issue_url: str,
        draft_path: str,
        updated_at: str,
        payout_network: PayoutNetwork,
        should_attach_wallet: bool,
        telegram_message_id: int | None = None,
        source: str = "",
        reward_usd: float | None = None,
        feasibility_score: float = 0.0,
    ) -> tuple[PendingApproval, str]:
        """Register an item awaiting Telegram approval; store only SHA-256 nonce_hash."""
        short_id = generate_short_id()
        while short_id in self.state.pending_approvals:
            short_id = generate_short_id()

        raw_nonce = generate_nonce()
        approval = PendingApproval(
            short_id=short_id,
            nonce_hash=hash_nonce(raw_nonce),
            issue_key=issue_key,
            issue_url=issue_url,
            draft_path=draft_path,
            payout_network=payout_network,
            should_attach_wallet=should_attach_wallet,
            telegram_message_id=telegram_message_id,
        )
        self.upsert_issue(
            issue_key=issue_key,
            status=IssueStatus.PENDING_APPROVAL,
            updated_at=updated_at,
            source=source,
            reward_usd=reward_usd,
            payout_network=payout_network,
            feasibility_score=feasibility_score,
            reason="Awaiting explicit Telegram approval",
        )
        self.state.pending_approvals[short_id] = approval
        return approval, raw_nonce

    def rollback_pending_approval(
        self,
        short_id: str,
        *,
        reason: str = "telegram-send-failed",
    ) -> None:
        """Remove an undelivered PENDING_APPROVAL entry so the issue is not stuck forever."""
        approval = self.state.pending_approvals.get(short_id)
        if approval is None:
            return
        if approval.status != IssueStatus.PENDING_APPROVAL:
            msg = f"Cannot rollback approval {short_id} with status {approval.status}"
            raise StateTransitionError(msg)

        del self.state.pending_approvals[short_id]
        record = self.state.seen_issues.get(approval.issue_key)
        if record is not None:
            record.status = IssueStatus.SEEN
            record.updated_at = ""
            record.last_checked_at = _utc_now_iso()
            record.reason = reason[:240]

    def record_human_decision(
        self,
        *,
        short_id: str,
        nonce: str,
        approved: bool,
        from_chat_id: str,
        expected_chat_id: str,
    ) -> PendingApproval:
        """Apply an explicit Telegram button decision after strict sender and nonce checks."""
        if not expected_chat_id or not hmac.compare_digest(
            str(from_chat_id).strip(), str(expected_chat_id).strip()
        ):
            msg = "Unauthorized Telegram sender for approval decision"
            raise StateTransitionError(msg)

        approval = self.state.pending_approvals.get(short_id)
        if approval is None:
            msg = f"Unknown approval ID: {short_id}"
            raise StateTransitionError(msg)

        if approval.status != IssueStatus.PENDING_APPROVAL:
            msg = f"Approval {short_id} already finalized as {approval.status}"
            raise StateTransitionError(msg)

        if not hmac.compare_digest(approval.nonce_hash, hash_nonce(nonce)):
            msg = f"Invalid approval nonce for {short_id}"
            raise StateTransitionError(msg)

        target_status = IssueStatus.APPROVED if approved else IssueStatus.IGNORED
        approval.status = target_status
        approval.decided_at = _utc_now_iso()

        record = self.state.seen_issues.get(approval.issue_key)
        if record is not None:
            record.status = target_status
            record.last_checked_at = approval.decided_at
            record.reason = "Approved via Telegram" if approved else "Ignored via Telegram"
        return approval

    def mark_submitted(self, short_id: str, pr_url: str) -> None:
        """Transition an APPROVED item to SUBMITTED after external PR creation succeeds."""
        approval = self.state.pending_approvals.get(short_id)
        if approval is None or approval.status != IssueStatus.APPROVED:
            msg = f"Cannot mark {short_id} submitted: explicit APPROVED state required"
            raise StateTransitionError(msg)

        now = _utc_now_iso()
        approval.status = IssueStatus.SUBMITTED
        approval.decided_at = approval.decided_at or now
        record = self.state.seen_issues.get(approval.issue_key)
        if record is not None:
            record.status = IssueStatus.SUBMITTED
            record.pr_url = pr_url
            record.last_checked_at = now
            record.reason = "Submitted after explicit Telegram approval"

    def mark_failed(self, short_id: str, reason: str) -> None:
        """Transition an APPROVED item to FAILED if submission fails safely."""
        approval = self.state.pending_approvals.get(short_id)
        if approval is None or approval.status != IssueStatus.APPROVED:
            msg = f"Cannot mark {short_id} failed: expected APPROVED state"
            raise StateTransitionError(msg)

        now = _utc_now_iso()
        approval.status = IssueStatus.FAILED
        record = self.state.seen_issues.get(approval.issue_key)
        if record is not None:
            record.status = IssueStatus.FAILED
            record.last_checked_at = now
            record.reason = reason[:240]

    def can_use_groq(self, max_requests_per_day: int) -> bool:
        """Return True if remaining daily Groq quota allows another request."""
        today = _utc_today_str()
        if self.state.groq_usage.date != today:
            return max_requests_per_day > 0
        return self.state.groq_usage.requests < max_requests_per_day

    def remaining_groq_requests(self, max_requests_per_day: int) -> int:
        """Return remaining Groq calls available for the current UTC day."""
        today = _utc_today_str()
        used = self.state.groq_usage.requests if self.state.groq_usage.date == today else 0
        return max(0, max_requests_per_day - used)

    def record_groq_request(self, count: int = 1) -> int:
        """Increment daily Groq request counter, resetting on UTC day rollover."""
        if count < 0:
            msg = "count must be non-negative"
            raise ValueError(msg)
        today = _utc_today_str()
        if self.state.groq_usage.date != today:
            self.state.groq_usage.date = today
            self.state.groq_usage.requests = 0
        self.state.groq_usage.requests += count
        return self.state.groq_usage.requests

    def can_use_openrouter(self, max_requests_per_day: int) -> bool:
        """Return True if remaining daily OpenRouter free-tier quota allows another call."""
        today = _utc_today_str()
        if self.state.openrouter_usage.date != today:
            return max_requests_per_day > 0
        return self.state.openrouter_usage.requests < max_requests_per_day

    def remaining_openrouter_requests(self, max_requests_per_day: int) -> int:
        """Return remaining OpenRouter free-tier calls available for the current UTC day."""
        today = _utc_today_str()
        used = (
            self.state.openrouter_usage.requests if self.state.openrouter_usage.date == today else 0
        )
        return max(0, max_requests_per_day - used)

    def record_openrouter_request(self, count: int = 1) -> int:
        """Increment daily OpenRouter free-tier request counter."""
        if count < 0:
            msg = "count must be non-negative"
            raise ValueError(msg)
        today = _utc_today_str()
        if self.state.openrouter_usage.date != today:
            self.state.openrouter_usage.date = today
            self.state.openrouter_usage.requests = 0
        self.state.openrouter_usage.requests += count
        return self.state.openrouter_usage.requests

    def can_use_github_models(self, max_requests_per_day: int) -> bool:
        """Return True if remaining daily GitHub Models fallback quota allows another call."""
        today = _utc_today_str()
        if self.state.github_models_usage.date != today:
            return max_requests_per_day > 0
        return self.state.github_models_usage.requests < max_requests_per_day

    def remaining_github_models_requests(self, max_requests_per_day: int) -> int:
        """Return remaining GitHub Models fallback calls available for the current UTC day."""
        today = _utc_today_str()
        used = (
            self.state.github_models_usage.requests
            if self.state.github_models_usage.date == today
            else 0
        )
        return max(0, max_requests_per_day - used)

    def record_github_models_request(self, count: int = 1) -> int:
        """Increment daily GitHub Models fallback request counter."""
        if count < 0:
            msg = "count must be non-negative"
            raise ValueError(msg)
        today = _utc_today_str()
        if self.state.github_models_usage.date != today:
            self.state.github_models_usage.date = today
            self.state.github_models_usage.requests = 0
        self.state.github_models_usage.requests += count
        return self.state.github_models_usage.requests

    def prune_old_rejected(
        self,
        *,
        max_age_days: int = 90,
        now: datetime | None = None,
    ) -> int:
        """Remove old REJECTED records while preserving all active/terminal human decisions."""
        from datetime import timedelta

        cutoff = (now or datetime.now(UTC)) - timedelta(days=max_age_days)
        to_delete: list[str] = []
        for issue_key, record in self.state.seen_issues.items():
            if record.status != IssueStatus.REJECTED:
                continue
            raw_ts = record.last_checked_at or record.updated_at
            if not raw_ts:
                continue
            try:
                parsed = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
            except ValueError:
                continue
            if parsed < cutoff:
                to_delete.append(issue_key)

        for key in to_delete:
            del self.state.seen_issues[key]
        return len(to_delete)

    def advance_telegram_offset(self, update_id: int) -> None:
        """Monotonically advance Telegram getUpdates offset to avoid replay."""
        next_offset = update_id + 1
        if next_offset > self.state.telegram_offset:
            self.state.telegram_offset = next_offset
