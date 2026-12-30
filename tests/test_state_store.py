"""Tests for StateStore deduplication, NO Auto-Submit transitions, and Groq quota."""

from __future__ import annotations

from pathlib import Path

import pytest

from bounty_bot.models import IssueStatus, PayoutNetwork
from bounty_bot.state_store import StateStore, StateTransitionError


def test_atomic_save_and_reload(tmp_path: Path) -> None:
    state_file = tmp_path / "state" / "state.json"
    store = StateStore(state_file)
    store.load()
    store.advance_telegram_offset(42)
    store.record_groq_request(2)
    store.save()

    reloaded = StateStore(state_file)
    state = reloaded.load()
    assert state.telegram_offset == 43
    assert state.groq_usage.requests == 2


def test_deduplication_and_reeval_on_update(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()

    assert store.should_process_issue("org/repo#1", "2026-12-01T00:00:00Z") is True

    store.upsert_issue(
        issue_key="org/repo#1",
        status=IssueStatus.REJECTED,
        updated_at="2026-12-01T00:00:00Z",
        reason="low score",
    )
    assert store.should_process_issue("org/repo#1", "2026-12-01T00:00:00Z") is False
    assert store.should_process_issue("org/repo#1", "2026-12-02T00:00:00Z") is True


def test_upsert_blocks_auto_approve_and_auto_submit(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()

    with pytest.raises(StateTransitionError, match="approval workflow"):
        store.upsert_issue(
            issue_key="org/repo#2",
            status=IssueStatus.APPROVED,
            updated_at="2026-12-01T00:00:00Z",
        )

    with pytest.raises(StateTransitionError, match="approval workflow"):
        store.upsert_issue(
            issue_key="org/repo#2",
            status=IssueStatus.SUBMITTED,
            updated_at="2026-12-01T00:00:00Z",
        )


def test_human_approval_checks_sender_nonce_and_single_use(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()

    approval, raw_nonce = store.register_pending_approval(
        issue_key="org/repo#3",
        issue_url="https://github.com/org/repo/issues/3",
        draft_path="drafts/org_repo_3.patch",
        updated_at="2026-12-01T00:00:00Z",
        payout_network=PayoutNetwork.POLYGON,
        should_attach_wallet=True,
    )
    store.save()
    persisted_json = (tmp_path / "state.json").read_text(encoding="utf-8")
    assert raw_nonce not in persisted_json
    assert len(approval.nonce_hash) == 64

    with pytest.raises(StateTransitionError, match="Unauthorized"):
        store.record_human_decision(
            short_id=approval.short_id,
            nonce=raw_nonce,
            approved=True,
            from_chat_id="999999",
            expected_chat_id="123456",
        )

    with pytest.raises(StateTransitionError, match="nonce"):
        store.record_human_decision(
            short_id=approval.short_id,
            nonce="wrongnonce00",
            approved=True,
            from_chat_id="123456",
            expected_chat_id="123456",
        )

    decided = store.record_human_decision(
        short_id=approval.short_id,
        nonce=raw_nonce,
        approved=True,
        from_chat_id="123456",
        expected_chat_id="123456",
    )
    assert decided.status == IssueStatus.APPROVED
    assert store.state.seen_issues["org/repo#3"].status == IssueStatus.APPROVED

    # Replay attempt must fail.
    with pytest.raises(StateTransitionError, match="already finalized"):
        store.record_human_decision(
            short_id=approval.short_id,
            nonce=raw_nonce,
            approved=True,
            from_chat_id="123456",
            expected_chat_id="123456",
        )

    store.mark_submitted(approval.short_id, "https://github.com/org/repo/pull/99")
    assert store.state.seen_issues["org/repo#3"].status == IssueStatus.SUBMITTED
    assert store.should_process_issue("org/repo#3", "2026-12-10T00:00:00Z") is False


def test_groq_daily_quota_guard(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()

    assert store.can_use_groq(max_requests_per_day=2) is True
    assert store.remaining_groq_requests(2) == 2

    store.record_groq_request(2)
    assert store.can_use_groq(max_requests_per_day=2) is False
    assert store.remaining_groq_requests(2) == 0


def test_telegram_offset_is_monotonic(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    store.advance_telegram_offset(10)
    assert store.state.telegram_offset == 11
    store.advance_telegram_offset(5)
    assert store.state.telegram_offset == 11


def test_rollback_pending_approval_allows_retry_and_blocks_finalized(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    approval, _ = store.register_pending_approval(
        issue_key="org/repo#44",
        issue_url="https://github.com/org/repo/issues/44",
        draft_path="drafts/org_repo_44.patch",
        updated_at="2026-12-20T00:00:00Z",
        payout_network=PayoutNetwork.UNKNOWN,
        should_attach_wallet=False,
    )
    store.rollback_pending_approval(approval.short_id, reason="telegram-send-failed")
    assert approval.short_id not in store.state.pending_approvals
    assert store.state.seen_issues["org/repo#44"].status == IssueStatus.SEEN
    assert store.should_process_issue("org/repo#44", "2026-12-20T00:00:00Z") is True

    # Approved item must never be rolled back.
    approval2, raw_nonce2 = store.register_pending_approval(
        issue_key="org/repo#45",
        issue_url="https://github.com/org/repo/issues/45",
        draft_path="drafts/org_repo_45.patch",
        updated_at="2026-12-20T00:00:00Z",
        payout_network=PayoutNetwork.UNKNOWN,
        should_attach_wallet=False,
    )
    store.record_human_decision(
        short_id=approval2.short_id,
        nonce=raw_nonce2,
        approved=True,
        from_chat_id="123456",
        expected_chat_id="123456",
    )
    with pytest.raises(StateTransitionError, match="Cannot rollback"):
        store.rollback_pending_approval(approval2.short_id)


def test_prune_old_rejected_and_github_models_usage(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    store = StateStore(tmp_path / "state.json")
    store.load()
    now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
    old_iso = (now - timedelta(days=120)).isoformat()
    recent_iso = (now - timedelta(days=5)).isoformat()

    store.upsert_issue(issue_key="org/old#1", status=IssueStatus.REJECTED, updated_at=old_iso)
    store.state.seen_issues["org/old#1"].last_checked_at = old_iso

    store.upsert_issue(issue_key="org/new#2", status=IssueStatus.REJECTED, updated_at=recent_iso)
    store.state.seen_issues["org/new#2"].last_checked_at = recent_iso

    approval, raw_nonce = store.register_pending_approval(
        issue_key="org/keep#3",
        issue_url="https://github.com/org/keep/issues/3",
        draft_path="drafts/keep.patch",
        updated_at=old_iso,
        payout_network=PayoutNetwork.BASE,
        should_attach_wallet=True,
    )
    store.record_human_decision(
        short_id=approval.short_id,
        nonce=raw_nonce,
        approved=False,
        from_chat_id="123456",
        expected_chat_id="123456",
    )
    store.state.seen_issues["org/keep#3"].last_checked_at = old_iso

    pruned = store.prune_old_rejected(max_age_days=90, now=now)
    assert pruned == 1
    assert "org/old#1" not in store.state.seen_issues
    assert "org/new#2" in store.state.seen_issues
    assert "org/keep#3" in store.state.seen_issues

    assert store.can_use_openrouter(2) is True
    store.record_openrouter_request(2)
    assert store.can_use_openrouter(2) is False
    assert store.remaining_openrouter_requests(2) == 0

    assert store.can_use_github_models(2) is True
    store.record_github_models_request(2)
    assert store.can_use_github_models(2) is False
    assert store.remaining_github_models_requests(2) == 0
