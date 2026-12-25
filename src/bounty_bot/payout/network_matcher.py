"""Deterministic payout network matcher isolating TRC20, BEP20, POLYGON, SOLANA, BASE, ARBITRUM."""

from __future__ import annotations

import re

from bounty_bot.models import PayoutDetection, PayoutNetwork

# Supported networks — matched strictly without guessing or cross-chain fallback.
_SUPPORTED_PATTERNS: dict[PayoutNetwork, tuple[re.Pattern[str], ...]] = {
    PayoutNetwork.TRC20: (
        re.compile(r"\btrc[-_\s]?20\b", re.IGNORECASE),
        re.compile(r"\busdt[-_\s/]?trc[-_\s]?20\b", re.IGNORECASE),
        re.compile(r"\btron\s+(network|chain|usdt|wallet|address)\b", re.IGNORECASE),
    ),
    PayoutNetwork.BEP20: (
        re.compile(r"\bbep[-_\s]?20\b", re.IGNORECASE),
        re.compile(r"\busdt[-_\s/]?bep[-_\s]?20\b", re.IGNORECASE),
        re.compile(r"\bbsc\b", re.IGNORECASE),
        re.compile(r"\bbnb\s+(smart\s+)?chain\b", re.IGNORECASE),
    ),
    PayoutNetwork.POLYGON: (
        re.compile(r"\bpolygon\b", re.IGNORECASE),
        re.compile(r"\bmatic\b", re.IGNORECASE),
        re.compile(r"\busd[ct][-_\s/]?polygon\b", re.IGNORECASE),
        re.compile(r"\bpol\s+(network|chain)\b", re.IGNORECASE),
    ),
    PayoutNetwork.SOLANA: (
        re.compile(r"\bsolana\b", re.IGNORECASE),
        re.compile(r"\bspl[-_\s]?token\b", re.IGNORECASE),
        re.compile(r"\bsol\s+(wallet|network|chain|address)\b", re.IGNORECASE),
        re.compile(r"\busd[ct][-_\s/]?sol(?:ana)?\b", re.IGNORECASE),
    ),
    PayoutNetwork.BASE: (
        re.compile(
            r"\bbase\s+(chain|network|mainnet|l2|usdc|usdt|wallet|address)\b",
            re.IGNORECASE,
        ),
        re.compile(r"\b(?:on|or|and|via)\s+base\b", re.IGNORECASE),
        re.compile(r"\busd[ct][-_\s/]?base\b", re.IGNORECASE),
    ),
    PayoutNetwork.ARBITRUM: (
        re.compile(r"\barbitrum(?:\s+one)?\b", re.IGNORECASE),
        re.compile(r"\barb\s+(network|chain|usdc|usdt)\b", re.IGNORECASE),
        re.compile(r"\busd[ct][-_\s/]?arb(?:itrum)?\b", re.IGNORECASE),
    ),
}

# Unsupported rails / networks that must NEVER receive a saved wallet address.
_UNSUPPORTED_PATTERNS: dict[str, re.Pattern[str]] = {
    "ERC20/Ethereum": re.compile(r"\b(erc[-_\s]?20|ethereum\s+mainnet|eth\s+mainnet)\b", re.I),
    "Optimism": re.compile(r"\boptimism\b", re.I),
    "Bitcoin": re.compile(r"\b(bitcoin|btc\s+(wallet|address|lightning))\b", re.I),
    "Stripe/Fiat": re.compile(
        r"\b(stripe|paypal|transferwise|bank\s+transfer|wire\s+transfer)\b"
        r"|\bwise\s+(?:transfer|payout|payment|account)\b"
        r"|\bpaid?\s+(?:via|with|through|by)\s+wise\b",
        re.I,
    ),
}

_CURRENCY_USDC_RE = re.compile(r"\busdc\b", re.IGNORECASE)
_CURRENCY_USDT_RE = re.compile(r"\busdt\b", re.IGNORECASE)


def detect_reward_currency(
    title: str,
    body: str,
    labels: list[str] | None = None,
) -> str:
    """Detect whether the reward is denominated in USDC, USDT, or generic USD."""
    combined = "\n".join([title, " ".join(labels or ()), body])
    has_usdc = bool(_CURRENCY_USDC_RE.search(combined))
    has_usdt = bool(_CURRENCY_USDT_RE.search(combined))
    if has_usdc and not has_usdt:
        return "USDC"
    if has_usdt and not has_usdc:
        return "USDT"
    return "USD"


def detect_payout_network(
    title: str,
    body: str,
    labels: list[str] | None = None,
) -> PayoutDetection:
    """Identify the exact payout network from issue text without mixing chains.

    Rules:
    - Exactly one supported network and no conflicting network signals -> attach eligible.
    - Multiple supported networks OR supported + conflicting crypto/fiat rail -> ambiguous,
      never attach a wallet automatically.
    - Only unsupported network/rail mentioned -> UNSUPPORTED, never attach a wallet.
    - Nothing mentioned -> UNKNOWN, never attach a wallet.
    """
    combined = "\n".join([title, body, " ".join(labels or ())])

    matched_supported: dict[PayoutNetwork, list[str]] = {}
    for network, patterns in _SUPPORTED_PATTERNS.items():
        hits = [p.pattern for p in patterns if p.search(combined)]
        if hits:
            matched_supported[network] = hits

    matched_unsupported: list[str] = [
        name for name, pattern in _UNSUPPORTED_PATTERNS.items() if pattern.search(combined)
    ]

    if len(matched_supported) == 1 and not matched_unsupported:
        network = next(iter(matched_supported))
        return PayoutDetection(
            network=network,
            confidence="exact",
            matched_signals=(network.value,),
            should_attach_wallet=True,
        )

    if len(matched_supported) > 1 or (matched_supported and matched_unsupported):
        conflicts = tuple(sorted([net.value for net in matched_supported] + matched_unsupported))
        return PayoutDetection(
            network=PayoutNetwork.UNKNOWN,
            confidence="ambiguous",
            matched_signals=tuple(net.value for net in matched_supported),
            conflicting_networks=conflicts,
            warning=(
                "تم رصد شبكات دفع متعددة أو متعارضة "
                f"({', '.join(conflicts)}). لن يُرفق أي عنوان محفظة تلقائياً منعاً للخلط."
            ),
            should_attach_wallet=False,
        )

    if matched_unsupported:
        return PayoutDetection(
            network=PayoutNetwork.UNSUPPORTED,
            confidence="unsupported",
            conflicting_networks=tuple(sorted(matched_unsupported)),
            warning=(
                "تم رصد شبكة أو وسيلة دفع غير مدعومة حالياً في Binance "
                f"({', '.join(sorted(matched_unsupported))}). "
                "لن تُرفق أي محفظة (TRC20/BEP20/POLYGON/SOLANA/BASE/ARBITRUM)."
            ),
            should_attach_wallet=False,
        )

    return PayoutDetection(
        network=PayoutNetwork.UNKNOWN,
        confidence="none",
        warning=(
            "لم تُذكر شبكة دفع مؤكدة صراحةً في نص القضية "
            "(لن يُرفق أي عنوان محفظة تلقائياً؛ تحقق يدوياً)."
        ),
        should_attach_wallet=False,
    )


def mask_wallet(address: str | None) -> str:
    """Safely mask a wallet address for Telegram previews and logs."""
    if not address:
        return "غير مُعدّ"
    clean = address.strip()
    if len(clean) <= 10:
        return "***"
    return f"{clean[:4]}...{clean[-4:]}"
