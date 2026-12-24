"""Stateless httpx client for Telegram Bot API (ideal for GitHub Actions runners)."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from bounty_bot.security.secret_guard import redact_secrets

logger = logging.getLogger(__name__)


class TelegramAPIError(RuntimeError):
    """Raised when Telegram Bot API returns an error response."""


class TelegramClient:
    """Thin synchronous wrapper over the Telegram Bot HTTP API."""

    def __init__(self, bot_token: str, *, timeout_seconds: float = 20.0) -> None:
        self._bot_token = bot_token
        self._base_url = f"https://api.telegram.org/bot{bot_token}"
        self._client = httpx.Client(timeout=timeout_seconds)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> TelegramClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @retry(
        reraise=True,
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=8),
        retry=retry_if_exception_type(httpx.TransportError),
    )
    def _post(self, method: str, payload: dict[str, Any]) -> Any:
        try:
            response = self._client.post(f"{self._base_url}/{method}", json=payload)
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPError as exc:
            safe_msg = redact_secrets(str(exc), {"TELEGRAM_BOT_TOKEN": self._bot_token})
            msg = f"Telegram HTTP error on {method}: {safe_msg}"
            raise TelegramAPIError(msg) from None

        if not data.get("ok"):
            desc = redact_secrets(
                str(data.get("description", "unknown error")),
                {"TELEGRAM_BOT_TOKEN": self._bot_token},
            )
            msg = f"Telegram API error on {method}: {desc}"
            raise TelegramAPIError(msg)
        return data.get("result")

    def send_message(
        self,
        *,
        chat_id: str,
        text: str,
        reply_markup: dict[str, Any] | None = None,
        disable_web_page_preview: bool = True,
    ) -> int:
        """Send a message and return its Telegram message_id."""
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text[:4000],
            "disable_web_page_preview": disable_web_page_preview,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        result = self._post("sendMessage", payload)
        return int(result["message_id"])

    def get_updates(self, *, offset: int = 0, limit: int = 50) -> list[dict[str, Any]]:
        """Short-poll pending Telegram updates (timeout=0 fits stateless CI cron)."""
        payload: dict[str, Any] = {
            "offset": offset,
            "limit": limit,
            "timeout": 0,
            "allowed_updates": ["callback_query"],
        }
        result = self._post("getUpdates", payload)
        return result if isinstance(result, list) else []

    def answer_callback_query(
        self,
        *,
        callback_query_id: str,
        text: str = "",
        show_alert: bool = False,
    ) -> None:
        """Acknowledge an inline button press immediately to stop client spinner."""
        self._post(
            "answerCallbackQuery",
            {
                "callback_query_id": callback_query_id,
                "text": text[:190],
                "show_alert": show_alert,
            },
        )

    def edit_message_text(
        self,
        *,
        chat_id: str,
        message_id: int,
        text: str,
        disable_web_page_preview: bool = True,
    ) -> None:
        """Update an approval card after decision so inline buttons are cleared."""
        self._post(
            "editMessageText",
            {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text[:4000],
                "disable_web_page_preview": disable_web_page_preview,
            },
        )
