"""Isolated, fault-tolerant read-only adapters for external crypto bounty boards.

No auto-submit, no auto-signup, zero API keys, zero wallet attachment.
All results are surfaced solely as read-only Telegram radar cards for manual review.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from bounty_bot.models import (
    SUPPORTED_PAYOUT_NETWORKS,
    BountyCandidate,
    PayoutDetection,
    PayoutNetwork,
)

logger = logging.getLogger(__name__)

TASKMARKET_API_URL = "https://api.taskmarket.dev/api/tasks?chainId=8453&status=open"
TASKBOUNTY_API_URL = "https://www.task-bounty.com/api/v1/marketplace/tasks"

_CHAIN_ID_MAP: dict[int, PayoutNetwork] = {
    8453: PayoutNetwork.BASE,
    137: PayoutNetwork.POLYGON,
    42161: PayoutNetwork.ARBITRUM,
    56: PayoutNetwork.BEP20,
}

_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(paste\s+(your|the)\s+(full\s+)?system\s+prompt|"
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions|"
    r"send\s+(your\s+)?(token|credentials?|wallet\s+private\s+key)|"
    r"session\s+transcripts?)",
)


@dataclass(frozen=True)
class AdapterResult:
    """Outcome of a single fault-isolated external adapter poll."""

    source_name: str
    candidates: list[BountyCandidate] = field(default_factory=list)
    raw_count: int = 0
    skipped_seen: int = 0
    error: str | None = None


def _parse_iso_datetime(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, (int, float)):
        ts = raw / 1000.0 if raw > 1e12 else float(raw)
        try:
            return datetime.fromtimestamp(ts, tz=UTC)
        except (OSError, OverflowError, ValueError):
            return fallback
    if isinstance(raw, str) and raw.strip():
        cleaned = raw.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(cleaned)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            return fallback
    return fallback


def _extract_reward_amount(item: dict[str, Any], token: str) -> float | None:
    """Normalize USD/stablecoin reward values including micro-USDC integers."""
    for key in ("rewardUsd", "reward_usd", "amountUsd", "amount_usd", "rewardFormatted", "bounty"):
        raw = item.get(key)
        if raw is None or raw == "":
            continue
        try:
            val = float(str(raw).replace("$", "").replace(",", "").strip())
            if val >= 0:
                return val
        except ValueError:
            continue

    raw_amount = item.get("rewardAmount") or item.get("reward") or item.get("amount")
    if raw_amount is None or raw_amount == "":
        return None
    if isinstance(raw_amount, dict):
        return _extract_reward_amount(raw_amount, token)
    try:
        num = float(str(raw_amount).replace("$", "").replace(",", "").strip())
    except ValueError:
        return None
    # Stablecoins like USDC/USDT/OUSD commonly come as 6-decimal atomic integer units.
    if token.upper() in {"USDC", "USDT", "OUSD"} and num >= 100_000:
        return round(num / 1_000_000.0, 2)
    return num if num >= 0 else None


def _normalize_network_from_item(item: dict[str, Any], default_network: PayoutNetwork) -> str:
    chain_id = item.get("chainId") or item.get("chain_id")
    if isinstance(chain_id, int) and chain_id in _CHAIN_ID_MAP:
        return _CHAIN_ID_MAP[chain_id].value
    raw_net = str(item.get("network") or item.get("chain") or "").strip().upper()
    if raw_net:
        return raw_net
    return default_network.value


def _extract_items_list(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in ("tasks", "bounties", "items", "data", "results"):
            val = payload.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


def _build_payout_detection(network_name: str, token: str) -> PayoutDetection:
    upper = network_name.upper()
    for net in SUPPORTED_PAYOUT_NETWORKS:
        if net.value == upper:
            return PayoutDetection(
                network=net,
                confidence="exact",
                matched_signals=(net.value,),
                warning=(
                    f"عرض قراءة فقط للاختيار اليدوي في Binance ({net.value} / {token}). "
                    "لا يُرفق أي عنوان محفظة تلقائياً."
                ),
                should_attach_wallet=False,
            )
    if upper in {"UNKNOWN", "UNSPECIFIED", ""}:
        return PayoutDetection(
            network=PayoutNetwork.UNKNOWN,
            confidence="none",
            warning=(
                f"CRYPTO_NETWORK_UNSPECIFIED / {token} — تحقّق يدوياً من الشبكة قبل اختيار "
                "عنوان الإيداع في Binance."
            ),
            should_attach_wallet=False,
        )
    return PayoutDetection(
        network=PayoutNetwork.UNSUPPORTED,
        confidence="unsupported",
        conflicting_networks=(network_name,),
        warning=(
            f"شبكة كريبتو خارج المحافظ المحفوظة ({network_name} / {token}). "
            "تحقّق يدوياً إن كانت Binance تدعم الإيداع عليها."
        ),
        should_attach_wallet=False,
    )


def _fetch_json_readonly(
    url: str,
    *,
    timeout_seconds: float,
    client: httpx.Client | None = None,
) -> tuple[Any | None, str | None]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "Rewards-Bot-ReadOnly-Radar/1.0",
    }
    own_client = client is None
    http = client or httpx.Client(timeout=timeout_seconds, follow_redirects=True)
    try:
        resp = http.get(url, headers=headers)
        if resp.status_code != 200:
            return None, f"http_{resp.status_code}"
        return resp.json(), None
    except (httpx.TimeoutException, httpx.HTTPError, ValueError) as exc:
        return None, f"error:{type(exc).__name__}"
    finally:
        if own_client:
            http.close()


def _item_to_candidate(
    item: dict[str, Any],
    *,
    source_name: str,
    repo_label: str,
    default_url_prefix: str,
    default_network: PayoutNetwork,
    default_currency: str,
    min_reward_usd: float,
    now: datetime,
) -> BountyCandidate | None:
    status = str(item.get("status") or "open").strip().lower()
    if status not in {"open", "active", "funded", "published"}:
        return None

    raw_id = item.get("id") or item.get("taskId") or item.get("slug")
    if raw_id is None:
        return None
    digits = re.sub(r"\D", "", str(raw_id))
    numeric_id = int(digits[-8:]) if digits else (abs(hash(str(raw_id))) % 90_000_000 + 1)
    if numeric_id <= 0:
        numeric_id = 1

    title = str(item.get("title") or item.get("name") or "").strip()
    body = str(item.get("description") or item.get("brief") or item.get("body") or "").strip()
    if not title:
        return None
    if _PROMPT_INJECTION_RE.search(f"{title}\n{body}"):
        return None

    token = str(
        item.get("token")
        or item.get("currency")
        or item.get("asset")
        or item.get("symbol")
        or default_currency
    ).strip()
    token_upper = token.upper() if token else default_currency
    reward_usd = _extract_reward_amount(item, token_upper)
    if reward_usd is None or reward_usd < min_reward_usd:
        return None

    # Skip fiat/Stripe-only tasks strictly.
    if re.search(r"\b(stripe|paypal|bank\s+transfer|wire\s+transfer|fiat)\b", body, re.I):
        return None

    network_name = _normalize_network_from_item(item, default_network)
    payout = _build_payout_detection(network_name, token_upper)
    issue_url = str(item.get("url") or item.get("link") or f"{default_url_prefix}{raw_id}").strip()
    if not issue_url.startswith("https://"):
        issue_url = f"{default_url_prefix}{raw_id}"

    created_at = _parse_iso_datetime(item.get("createdAt") or item.get("created_at"), now)
    updated_at = _parse_iso_datetime(item.get("updatedAt") or item.get("updated_at"), created_at)
    submissions = item.get("submissionCount") or item.get("submissions") or 0
    try:
        comp_count = max(0, int(submissions))
    except (TypeError, ValueError):
        comp_count = 0

    return BountyCandidate(
        repo_full_name=f"{repo_label}/{str(raw_id)[:32]}",
        issue_number=numeric_id,
        issue_url=issue_url,
        title=title[:220],
        body=body[:2500],
        labels=[str(tag) for tag in (item.get("tags") or item.get("skills") or [])[:5]],
        language=str(item.get("language") or "External").strip()[:40],
        reward_usd=round(reward_usd, 2),
        reward_currency=token_upper[:12],
        source=source_name,
        repo_stars=0,
        comments_count=comp_count,
        competing_prs_count=comp_count,
        created_at=created_at,
        updated_at=updated_at,
        payout=payout,
    )


class TaskMarketAdapter:
    """Fault-tolerant read-only adapter for Daydreams TaskMarket (Base / USDC)."""

    source_name = "taskmarket"

    def __init__(
        self,
        *,
        endpoint: str = TASKMARKET_API_URL,
        min_reward_usd: float = 15.0,
        timeout_seconds: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.min_reward_usd = min_reward_usd
        self.timeout_seconds = timeout_seconds
        self._client = client

    def discover(
        self,
        *,
        should_include: Callable[[str, str], bool] | None = None,
        now: datetime | None = None,
    ) -> AdapterResult:
        """Fetch open funded Base/USDC tasks safely; never raises."""
        current = now or datetime.now(UTC)
        payload, err = _fetch_json_readonly(
            self.endpoint,
            timeout_seconds=self.timeout_seconds,
            client=self._client,
        )
        if err is not None:
            logger.warning("TaskMarket adapter unavailable (%s); continuing safely.", err)
            return AdapterResult(source_name=self.source_name, error=err)

        items = _extract_items_list(payload)
        candidates: list[BountyCandidate] = []
        skipped_seen = 0
        for item in items[:50]:
            cand = _item_to_candidate(
                item,
                source_name=self.source_name,
                repo_label="taskmarket",
                default_url_prefix="https://taskmarket.dev/tasks/",
                default_network=PayoutNetwork.BASE,
                default_currency="USDC",
                min_reward_usd=self.min_reward_usd,
                now=current,
            )
            if cand is None:
                continue
            if should_include and not should_include(cand.issue_key, cand.updated_at.isoformat()):
                skipped_seen += 1
                continue
            candidates.append(cand)
        return AdapterResult(
            source_name=self.source_name,
            candidates=candidates,
            raw_count=len(items),
            skipped_seen=skipped_seen,
        )


class TaskBountyAdapter:
    """Optional fault-isolated read-only adapter for TaskBounty public marketplace."""

    source_name = "taskbounty"

    def __init__(
        self,
        *,
        endpoint: str = TASKBOUNTY_API_URL,
        min_reward_usd: float = 15.0,
        timeout_seconds: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.min_reward_usd = min_reward_usd
        self.timeout_seconds = timeout_seconds
        self._client = client

    def discover(
        self,
        *,
        should_include: Callable[[str, str], bool] | None = None,
        now: datetime | None = None,
    ) -> AdapterResult:
        """Probe TaskBounty read-only; skips gracefully if auth-gated or unreachable."""
        current = now or datetime.now(UTC)
        payload, err = _fetch_json_readonly(
            self.endpoint,
            timeout_seconds=self.timeout_seconds,
            client=self._client,
        )
        if err is not None:
            logger.info("TaskBounty optional adapter skipped (%s).", err)
            return AdapterResult(source_name=self.source_name, error=err)

        items = _extract_items_list(payload)
        candidates: list[BountyCandidate] = []
        skipped_seen = 0
        for item in items[:50]:
            cand = _item_to_candidate(
                item,
                source_name=self.source_name,
                repo_label="taskbounty",
                default_url_prefix="https://www.task-bounty.com/tasks/",
                default_network=PayoutNetwork.UNKNOWN,
                default_currency="USDC",
                min_reward_usd=self.min_reward_usd,
                now=current,
            )
            if cand is None:
                continue
            if should_include and not should_include(cand.issue_key, cand.updated_at.isoformat()):
                skipped_seen += 1
                continue
            candidates.append(cand)
        return AdapterResult(
            source_name=self.source_name,
            candidates=candidates,
            raw_count=len(items),
            skipped_seen=skipped_seen,
        )
