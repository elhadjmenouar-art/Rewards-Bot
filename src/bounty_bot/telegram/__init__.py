"""Lightweight httpx Telegram Bot API client and approval gate helpers."""

from bounty_bot.telegram.approvals import (
    ParsedCallback,
    build_approval_keyboard,
    classify_task_type_ar,
    format_approval_card,
    format_scout_summary,
    parse_callback_data,
    process_telegram_updates,
)
from bounty_bot.telegram.client import TelegramClient

__all__ = [
    "ParsedCallback",
    "TelegramClient",
    "build_approval_keyboard",
    "classify_task_type_ar",
    "format_approval_card",
    "format_scout_summary",
    "parse_callback_data",
    "process_telegram_updates",
]
