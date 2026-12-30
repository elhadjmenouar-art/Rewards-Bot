"""Telegram inline approval buttons, strict callback verification, and card formatting."""

from __future__ import annotations

import contextlib
import hmac
import logging
import re
from dataclasses import dataclass
from typing import Any

from bounty_bot.models import BountyCandidate, DraftPR, PayoutNetwork, PendingApproval
from bounty_bot.payout.network_matcher import mask_wallet
from bounty_bot.state_store import StateStore, StateTransitionError
from bounty_bot.telegram.client import TelegramAPIError, TelegramClient

logger = logging.getLogger(__name__)

APPROVE_PREFIX = "apr"
IGNORE_PREFIX = "ign"
MAX_CALLBACK_BYTES = 64

_CALLBACK_RE = re.compile(r"^(apr|ign):([0-9a-f]{6,24}):([0-9a-f]{8,32})$")


@dataclass(frozen=True)
class ParsedCallback:
    """Validated inline keyboard callback payload."""

    approved: bool
    short_id: str
    nonce: str


def build_callback_data(short_id: str, nonce: str, *, approved: bool) -> str:
    """Build compact callback_data guaranteed to fit within Telegram's 64-byte limit."""
    prefix = APPROVE_PREFIX if approved else IGNORE_PREFIX
    payload = f"{prefix}:{short_id}:{nonce}"
    if len(payload.encode("utf-8")) > MAX_CALLBACK_BYTES:
        msg = f"callback_data exceeds {MAX_CALLBACK_BYTES} bytes"
        raise ValueError(msg)
    return payload


def parse_callback_data(raw: str) -> ParsedCallback | None:
    """Strictly parse and validate inline button callback payloads."""
    if not raw or len(raw.encode("utf-8")) > MAX_CALLBACK_BYTES:
        return None
    match = _CALLBACK_RE.match(raw.strip())
    if not match:
        return None
    prefix, short_id, nonce = match.groups()
    return ParsedCallback(approved=(prefix == APPROVE_PREFIX), short_id=short_id, nonce=nonce)


def build_approval_keyboard(approval: PendingApproval, raw_nonce: str) -> dict[str, Any]:
    """Build exact required buttons: [موافق - ارفع PR] | [تجاهل] + issue link."""
    return {
        "inline_keyboard": [
            [
                {
                    "text": "✅ موافق - ارفع PR",
                    "callback_data": build_callback_data(
                        approval.short_id, raw_nonce, approved=True
                    ),
                },
                {
                    "text": "❌ تجاهل",
                    "callback_data": build_callback_data(
                        approval.short_id, raw_nonce, approved=False
                    ),
                },
            ],
            [
                {
                    "text": "🔗 فتح الـ Issue",
                    "url": approval.issue_url,
                }
            ],
        ]
    }


def _check_icon(value: bool | None) -> str:
    if value is True:
        return "✅"
    if value is False:
        return "❌"
    return "⚪"


def _network_display_label(network_value: str) -> str:
    labels = {
        "TRC20": "TRC20",
        "BEP20": "BEP20",
        "POLYGON": "Polygon",
        "SOLANA": "Solana",
        "BASE": "Base",
        "ARBITRUM": "Arbitrum",
    }
    return labels.get(network_value, network_value)


def _trim_summary(text: str, *, max_lines: int = 3, max_chars: int = 280) -> str:
    clean_lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    joined = "\n".join(clean_lines[:max_lines]) if clean_lines else "لا يوجد ملخص إضافي."
    if len(joined) > max_chars:
        joined = joined[: max_chars - 1].rstrip() + "…"
    return joined


def classify_task_type_ar(candidate: BountyCandidate, draft: DraftPR) -> str:
    """Return a concise Arabic label describing the task category."""
    labels_lower = {lbl.strip().lower() for lbl in candidate.labels}
    title_lower = candidate.title.lower()
    files_lower = [f.lower() for f in draft.changed_files]

    if re.search(r"\b(translat|i18n|l10n|localiz)\w*", title_lower) or any(
        re.search(r"readme\.[a-z]{2}(?:-[a-z]{2})?\.md$", path) for path in files_lower
    ):
        return "توثيق وترجمة"
    if (labels_lower & {"test", "tests", "testing"}) or (
        files_lower and all("test" in path for path in files_lower)
    ):
        return "اختبار"
    if (labels_lower & {"ci", "chore", "lint", "typing"}) or any(
        path.startswith(".github/") or path.endswith((".toml", ".yaml", ".yml"))
        for path in files_lower
    ):
        return "إعدادات وCI"
    if (labels_lower & {"docs", "documentation"}) or (
        files_lower and all(path.endswith((".md", ".mdx", ".rst")) for path in files_lower)
    ):
        return "توثيق"
    if (labels_lower & {"bug", "bugfix", "fix"}) or re.search(
        r"\b(bug|fix|error|crash|regression)\b", title_lower
    ):
        return "إصلاح كود"
    if (labels_lower & {"enhancement", "feature"}) or re.search(
        r"\b(add|feat|support|implement)\b", title_lower
    ):
        return "تطوير ميزة"
    return "مهمة برمجية"


def format_network_token_label(candidate: BountyCandidate) -> str:
    """Return explicit `NETWORK / TOKEN` label for manual Binance selection."""
    token = (candidate.reward_currency or "USD").upper()
    payout = candidate.payout
    if payout is None:
        return f"CRYPTO_NETWORK_UNSPECIFIED / {token}"
    if payout.network == PayoutNetwork.UNKNOWN:
        if payout.conflicting_networks:
            return f"{', '.join(payout.conflicting_networks)} / {token}"
        return f"CRYPTO_NETWORK_UNSPECIFIED / {token}"
    if payout.network == PayoutNetwork.UNSUPPORTED:
        rails = ", ".join(payout.conflicting_networks) or "UNSUPPORTED"
        return f"{rails} / {token}"
    return f"{payout.network.value} / {token}"


def build_external_deal_keyboard(issue_url: str) -> dict[str, Any]:
    """Read-only inline button opening the external listing (zero auto-submit)."""
    return {
        "inline_keyboard": [
            [
                {
                    "text": "🔗 فتح المهمة (مراجعة يدوية)",
                    "url": issue_url,
                }
            ]
        ]
    }


def format_external_deal_card(candidate: BountyCandidate) -> str:
    """Render a read-only Arabic radar card for external crypto bounty boards."""
    token = (candidate.reward_currency or "USDC").upper()
    reward_text = f"${candidate.reward_usd:.2f}" if candidate.reward_usd is not None else "غير محدد"
    net_token = format_network_token_label(candidate)
    summary = _trim_summary(candidate.body or candidate.title, max_lines=3, max_chars=260)
    lines = [
        f"📡 رادار خارجي ({candidate.source}) • {reward_text} {token}",
        f"🌐 الشبكة / العملة: {net_token}",
        f"📝 {candidate.title}",
        f"🔗 {candidate.issue_url}",
        "",
        f"المشاركات/المنافسة: {candidate.competing_prs_count}",
        "الوصف المختصر:",
        summary,
        "",
        "🔒 قراءة فقط للاختيار اليدوي في Binance — لا إرسال تلقائي ولا إرفاق محفظة.",
    ]
    return "\n".join(lines)


def format_approval_card(
    *,
    candidate: BountyCandidate,
    draft: DraftPR,
    wallet_preview: str | None,
    external_pr_enabled: bool,
) -> str:
    """Render a scannable Arabic Telegram approval card without leaking any secret/full wallet."""
    payout = candidate.payout
    currency = candidate.reward_currency or "USD"
    reward_amount = (
        f"${candidate.reward_usd:.0f}" if candidate.reward_usd is not None else "غير محدد"
    )
    if candidate.reward_usd is not None and currency in {"USDC", "USDT"}:
        reward_badge = f"{reward_amount} {currency}"
    else:
        reward_badge = reward_amount

    net_token_label = format_network_token_label(candidate)
    if payout and payout.should_attach_wallet:
        net_label = _network_display_label(payout.network.value)
        header_network = f" • {net_label}"
        masked = mask_wallet(wallet_preview)
        payout_line = f"💳 المحفظة: {masked} (مطابقة دقيقة • {net_token_label})"
    elif payout and payout.warning:
        header_network = (
            f" • {net_token_label}"
            if payout.network == PayoutNetwork.UNSUPPORTED
            else " • شبكة غير مؤكدة"
        )
        payout_line = f"⚠️ تنبيه الشبكة ({net_token_label}): {payout.warning}"
    else:
        header_network = " • شبكة غير مؤكدة"
        payout_line = (
            f"⚠️ تنبيه الشبكة ({net_token_label}): لم تُذكر شبكة دفع مؤكدة صراحةً "
            "(لن يُرفق أي عنوان محفظة)."
        )

    task_type = classify_task_type_ar(candidate, draft)
    files_count = len(draft.changed_files)
    summary = _trim_summary(draft.summary)

    checks_parts = [
        f"Lint {_check_icon(draft.lint_passed)}",
        f"Bandit {_check_icon(draft.bandit_passed)}",
        f"Tests {_check_icon(draft.tests_passed)}",
        f"git apply {_check_icon(draft.git_apply_passed)}",
    ]
    if draft.typecheck_passed is not None:
        checks_parts.append(f"Types {_check_icon(draft.typecheck_passed)}")
    if draft.security_scan_passed is not None:
        checks_parts.append(f"Opengrep {_check_icon(draft.security_scan_passed)}")
    if draft.links_passed is not None:
        checks_parts.append(f"Links {_check_icon(draft.links_passed)}")
    checks_line = " | ".join(checks_parts)

    mode_note = (
        "🟢 الرفع الخارجي مفعّل بعد موافقتك فقط."
        if external_pr_enabled
        else (
            "🔒 الرفع الخارجي معطّل حالياً حتى إضافة BOUNTY_GITHUB_PAT "
            "وتفعيل ENABLE_EXTERNAL_PR=true."
        )
    )

    lines = [
        f"💰 {reward_badge}{header_network}  |  [{candidate.feasibility_score:.0f}/100]",
        f"📦 {candidate.repo_full_name}#{candidate.issue_number} (★ {candidate.repo_stars})",
        f"📝 {candidate.title}",
        f"🔗 {candidate.issue_url}",
        "",
        (
            f"نوع المهمة: {task_type} | المنافسة: {candidate.competing_prs_count} PR | "
            f"الملفات: {files_count}"
        ),
        "الملخص:",
        summary,
        "",
        f"الفحص: {checks_line}",
        payout_line,
    ]
    if draft.risk_notes:
        lines.append(f"⚠️ ملاحظات المخاطر: {draft.risk_notes}")
    lines.extend(["", mode_note])
    return "\n".join(lines)


def format_scout_summary(
    *,
    raw_total: int,
    passed_total: int,
    shortlisted_total: int,
    cards_sent: int,
    source_raw: dict[str, int],
    source_passed: dict[str, int],
    source_skipped_seen: dict[str, int],
    top_reasons: list[tuple[str, int]],
    rate_limited_sources: list[str],
    groq_remaining_today: int,
    external_pr_enabled: bool,
) -> str:
    """Format a concise Arabic run summary sent to Telegram on manual dispatch."""
    lines = [
        "ملخص تشغيل Bounty Scout اليدوي",
        (
            f"الإجمالي: Scouted {raw_total} raw -> "
            f"{passed_total} passed -> {shortlisted_total} shortlisted"
        ),
        f"بطاقات مرسلة للمراجعة: {cards_sent}",
        f"المتبقي من حصة Groq اليوم: {groq_remaining_today}",
        "",
        "حسب المصدر:",
    ]
    for source_name, raw_count in source_raw.items():
        skipped = source_skipped_seen.get(source_name, 0)
        passed = source_passed.get(source_name, 0)
        lines.append(f"- {source_name}: {raw_count} خام | {skipped} سابق | {passed} مقبول")

    if rate_limited_sources:
        lines.append(f"تنبيه Rate Limit: {', '.join(rate_limited_sources)}")

    if top_reasons:
        lines.append("")
        lines.append("أبرز أسباب الرفض:")
        for reason, count in top_reasons[:5]:
            lines.append(f"- {reason}: {count}")

    mode_note = (
        "الرفع الخارجي مفعّل بعد موافقتك فقط."
        if external_pr_enabled
        else "الرفع الخارجي معطّل (ENABLE_EXTERNAL_PR=false)."
    )
    lines.extend(["", mode_note])
    return "\n".join(lines)


def process_telegram_updates(
    *,
    client: TelegramClient,
    state_store: StateStore,
    expected_chat_id: str,
) -> list[PendingApproval]:
    """Poll button clicks, verify sender+nonce strictly, and return newly decided items."""
    updates = client.get_updates(offset=state_store.state.telegram_offset)
    decided: list[PendingApproval] = []

    for update in updates:
        update_id = update.get("update_id")
        if isinstance(update_id, int):
            state_store.advance_telegram_offset(update_id)

        callback = update.get("callback_query")
        if not isinstance(callback, dict):
            continue

        callback_id = str(callback.get("id", ""))
        from_user = callback.get("from") or {}
        message = callback.get("message") or {}
        chat = message.get("chat") or {}

        sender_id = str(from_user.get("id", "")).strip()
        chat_id = str(chat.get("id", "")).strip()
        raw_data = str(callback.get("data", ""))

        # Enforce both chat_id and sender_id match expected authorized chat.
        authorized = bool(
            expected_chat_id
            and hmac.compare_digest(chat_id, expected_chat_id.strip())
            and hmac.compare_digest(sender_id, expected_chat_id.strip())
        )
        if not authorized:
            logger.warning("Rejected unauthorized Telegram callback from chat=%s", chat_id)
            if callback_id:
                with contextlib.suppress(TelegramAPIError):
                    client.answer_callback_query(
                        callback_query_id=callback_id,
                        text="غير مصرح لك باتخاذ هذا القرار.",
                        show_alert=True,
                    )
            continue

        parsed = parse_callback_data(raw_data)
        if parsed is None:
            if callback_id:
                with contextlib.suppress(TelegramAPIError):
                    client.answer_callback_query(
                        callback_query_id=callback_id,
                        text="بيانات الزر غير صالحة.",
                    )
            continue

        try:
            approval = state_store.record_human_decision(
                short_id=parsed.short_id,
                nonce=parsed.nonce,
                approved=parsed.approved,
                from_chat_id=chat_id,
                expected_chat_id=expected_chat_id,
            )
        except StateTransitionError as exc:
            logger.warning("Decision rejected for %s: %s", parsed.short_id, exc)
            if callback_id:
                with contextlib.suppress(TelegramAPIError):
                    client.answer_callback_query(
                        callback_query_id=callback_id,
                        text="تمت معالجة هذا الطلب مسبقاً أو الرمز غير صالح.",
                    )
            continue

        decided.append(approval)
        ack_text = "تم تسجيل الموافقة." if parsed.approved else "تم تجاهل الفرصة."
        status_label = "موافق - قيد التنفيذ/الانتظار" if parsed.approved else "تم التجاهل"
        if callback_id:
            with contextlib.suppress(TelegramAPIError):
                client.answer_callback_query(callback_query_id=callback_id, text=ack_text)

        message_id = message.get("message_id")
        if isinstance(message_id, int):
            with contextlib.suppress(TelegramAPIError):
                client.edit_message_text(
                    chat_id=expected_chat_id,
                    message_id=message_id,
                    text=f"[{status_label}]\n{approval.issue_key}\n{approval.issue_url}",
                )

    return decided
