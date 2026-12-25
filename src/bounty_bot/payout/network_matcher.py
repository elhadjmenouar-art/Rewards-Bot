"""Deterministic payout network matcher isolating TRC20, BEP20, and POLYGON."""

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
}

# Unsupported rails / networks that must NEVER receive a TRC20/BEP20/POLYGON address.
_UNSUPPORTED_PATTERNS: dict[str, re.Pattern[str]] = {
    "ERC20/Ethereum": re.compile(r"\b(erc[-_\s]?20|ethereum\s+mainnet|eth\s+mainnet)\b", re.I),
    "Solana": re.compile(r"\b(solana|spl[-_\s]?token|sol\s+wallet)\b", re.I),
    "Arbitrum": re.compile(r"\barbitrum\b", re.I),
    "Optimism": re.compile(r"\boptimism\b", re.I),
    "Base": re.compile(r"\bbase\s+(chain|network|mainnet|usdc)\b", re.I),
    "Bitcoin": re.compile(r"\b(bitcoin|btc\s+(wallet|address|lightning))\b", re.I),
    "Stripe/Fiat": re.compile(
        r"\b(stripe|paypal|transferwise|bank\s+transfer|wire\s+transfer)\b"
        r"|\bwise\s+(?:transfer|payout|payment|account)\b"
        r"|\bpaid?\s+(?:via|with|through|by)\s+wise\b",
        re.I,
    ),
}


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
                "تم رصد شبكة أو وسيلة دفع غير مدعومة في Binance "
                f"({', '.join(sorted(matched_unsupported))}). "
                "لن تُرفق محافظ TRC20 أو BEP20 أو POLYGON."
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
