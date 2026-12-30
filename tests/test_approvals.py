"""Tests for Telegram approval buttons, callback bounds, and unauthorized rejection."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bounty_bot.models import BountyCandidate, DraftPR, IssueStatus, PayoutDetection, PayoutNetwork
from bounty_bot.state_store import StateStore
from bounty_bot.telegram.approvals import (
    build_approval_keyboard,
    build_callback_data,
    format_approval_card,
    parse_callback_data,
    process_telegram_updates,
)


class _FakeTelegramClient:
    def __init__(self, updates: list[dict[str, Any]]) -> None:
        self._updates = updates
        self.answers: list[str] = []
        self.edits: list[str] = []

    def get_updates(self, *, offset: int = 0, limit: int = 50) -> list[dict[str, Any]]:
        _ = (offset, limit)
        return self._updates

    def answer_callback_query(
        self,
        *,
        callback_query_id: str,
        text: str = "",
        show_alert: bool = False,
    ) -> None:
        _ = (callback_query_id, show_alert)
        self.answers.append(text)

    def edit_message_text(
        self,
        *,
        chat_id: str,
        message_id: int,
        text: str,
        disable_web_page_preview: bool = True,
    ) -> None:
        _ = (chat_id, message_id, disable_web_page_preview)
        self.edits.append(text)


def test_callback_data_roundtrip_and_64_byte_limit() -> None:
    data = build_callback_data("a1b2c3d4", "0123456789ab", approved=True)
    assert len(data.encode("utf-8")) <= 64
    parsed = parse_callback_data(data)
    assert parsed is not None
    assert parsed.approved is True
    assert parsed.short_id == "a1b2c3d4"
    assert parse_callback_data("invalid:payload") is None


def test_keyboard_contains_exact_arabic_approval_buttons(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    approval, raw_nonce = store.register_pending_approval(
        issue_key="org/repo#1",
        issue_url="https://github.com/org/repo/issues/1",
        draft_path="drafts/org_repo_1.patch",
        updated_at="2026-12-20T00:00:00Z",
        payout_network=PayoutNetwork.TRC20,
        should_attach_wallet=True,
    )
    markup = build_approval_keyboard(approval, raw_nonce)
    row = markup["inline_keyboard"][0]
    assert "موافق - ارفع PR" in row[0]["text"]
    assert "تجاهل" in row[1]["text"]


def test_process_updates_blocks_unauthorized_sender(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.json")
    store.load()
    approval, raw_nonce = store.register_pending_approval(
        issue_key="org/repo#2",
        issue_url="https://github.com/org/repo/issues/2",
        draft_path="drafts/org_repo_2.patch",
        updated_at="2026-12-20T00:00:00Z",
        payout_network=PayoutNetwork.BEP20,
        should_attach_wallet=True,
    )
    cb_data = build_callback_data(approval.short_id, raw_nonce, approved=True)
    fake_client = _FakeTelegramClient(
        [
            {
                "update_id": 100,
                "callback_query": {
                    "id": "cb1",
                    "from": {"id": 999999},
                    "message": {"message_id": 10, "chat": {"id": 123456}},
                    "data": cb_data,
                },
            }
        ]
    )

    decided = process_telegram_updates(
        client=fake_client,  # type: ignore[arg-type]
        state_store=store,
        expected_chat_id="123456",
    )
    assert decided == []
    assert store.state.pending_approvals[approval.short_id].status == IssueStatus.PENDING_APPROVAL
    assert store.state.telegram_offset == 101


def test_format_card_masks_wallet_and_warns_when_disabled() -> None:
    now = datetime.now(UTC)
    full_wallet = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
    candidate = BountyCandidate(
        repo_full_name="org/repo",
        issue_number=7,
        issue_url="https://github.com/org/repo/issues/7",
        title="Fix docs",
        reward_usd=150.0,
        reward_currency="USDC",
        repo_stars=240,
        source="opire",
        created_at=now,
        updated_at=now,
        feasibility_score=88.0,
        payout=PayoutDetection(
            network=PayoutNetwork.BASE,
            confidence="exact",
            matched_signals=("BASE",),
            should_attach_wallet=True,
        ),
    )
    draft = DraftPR(
        issue_key="org/repo#7",
        branch_name="fix/issue-7",
        pr_title="docs: fix typo",
        pr_body="Fixed typo",
        changed_files=["README.md"],
        patch_path="drafts/org_repo_7.patch",
        lint_passed=True,
        bandit_passed=True,
        tests_passed=None,
        git_apply_passed=True,
        secret_scan_passed=True,
        summary="Fix typo in README",
    )

    card = format_approval_card(
        candidate=candidate,
        draft=draft,
        wallet_preview=full_wallet,
        external_pr_enabled=False,
    )
    assert full_wallet not in card
    assert "💰 $150 USDC • Base" in card
    assert "📦 org/repo#7 (★ 240)" in card
    assert "https://github.com/org/repo/issues/7" in card
    assert "Lint ✅ | Bandit ✅ | Tests ⚪ | git apply ✅" in card
    assert "T9yD...uWwb" in card
    assert "معطّل" in card


def test_format_scout_summary_includes_all_sources_and_zero_state() -> None:
    from bounty_bot.telegram.approvals import format_scout_summary

    text = format_scout_summary(
        raw_total=12,
        passed_total=0,
        shortlisted_total=0,
        cards_sent=0,
        source_raw={"opire": 5, "algora_verified_orgs": 4, "official_repo_bounty": 3},
        source_passed={"opire": 0, "algora_verified_orgs": 0, "official_repo_bounty": 0},
        source_skipped_seen={"opire": 5, "algora_verified_orgs": 0, "official_repo_bounty": 0},
        top_reasons=[("low-stars:2", 4)],
        rate_limited_sources=[],
        groq_remaining_today=60,
        external_pr_enabled=False,
    )
    assert "Scouted 12 raw -> 0 passed -> 0 shortlisted" in text
    assert "opire" in text
    assert "algora_verified_orgs" in text
    assert "official_repo_bounty" in text
    assert "ENABLE_EXTERNAL_PR=false" in text


def test_classify_task_type_ar_and_unknown_network_warning() -> None:
    from bounty_bot.telegram.approvals import classify_task_type_ar

    now = datetime.now(UTC)
    bug_candidate = BountyCandidate(
        repo_full_name="org/repo",
        issue_number=11,
        issue_url="https://github.com/org/repo/issues/11",
        title="Fix crash in parser",
        labels=["bug"],
        reward_usd=80.0,
        source="opire",
        created_at=now,
        updated_at=now,
        feasibility_score=78.0,
        payout=PayoutDetection(
            network=PayoutNetwork.UNKNOWN,
            confidence="none",
            warning="لم تُذكر شبكة دفع مؤكدة صراحةً في نص القضية.",
            should_attach_wallet=False,
        ),
    )
    bug_draft = DraftPR(
        issue_key="org/repo#11",
        branch_name="fix/issue-11",
        pr_title="fix: avoid parser crash",
        pr_body="Fix crash",
        changed_files=["src/parser.py"],
        patch_path="drafts/org_repo_11.patch",
        lint_passed=True,
        bandit_passed=True,
        tests_passed=True,
        git_apply_passed=True,
        secret_scan_passed=True,
        summary="إصلاح انهيار المحلل عند القيم الفارغة في src/parser.py",
        risk_notes="تعديل محدود ومغطى بالاختبارات.",
    )
    assert classify_task_type_ar(bug_candidate, bug_draft) == "إصلاح كود"

    test_draft = bug_draft.model_copy(update={"changed_files": ["tests/test_parser.py"]})
    assert classify_task_type_ar(bug_candidate, test_draft) == "اختبار"

    only_test_candidate = bug_candidate.model_copy(
        update={"title": "Add unit coverage", "labels": ["tests"]}
    )
    assert classify_task_type_ar(only_test_candidate, test_draft) == "اختبار"

    card = format_approval_card(
        candidate=bug_candidate,
        draft=bug_draft,
        wallet_preview=None,
        external_pr_enabled=False,
    )
    assert "نوع المهمة: إصلاح كود" in card
    assert "Lint ✅ | Bandit ✅ | Tests ✅ | git apply ✅" in card
    assert "تنبيه الشبكة (" in card
    assert "CRYPTO_NETWORK_UNSPECIFIED / USD" in card
    assert "لم تُذكر شبكة دفع مؤكدة" in card
    assert "إصلاح انهيار المحلل" in card
    assert "تعديل محدود ومغطى بالاختبارات." in card
