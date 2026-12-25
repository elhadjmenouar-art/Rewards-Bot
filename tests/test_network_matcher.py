"""Tests ensuring strict separation of TRC20, BEP20, and POLYGON payout networks."""

from __future__ import annotations

from bounty_bot.models import PayoutNetwork
from bounty_bot.payout.network_matcher import detect_payout_network, mask_wallet


def test_exact_trc20_detection() -> None:
    res = detect_payout_network("Fix CLI bug", "Reward: $50 USDT (TRC20)")
    assert res.network == PayoutNetwork.TRC20
    assert res.confidence == "exact"
    assert res.should_attach_wallet is True
    assert res.warning is None


def test_exact_bep20_detection() -> None:
    res = detect_payout_network("Add unit tests", "Paid via USDT BEP20 on BNB Smart Chain")
    assert res.network == PayoutNetwork.BEP20
    assert res.confidence == "exact"
    assert res.should_attach_wallet is True


def test_exact_polygon_detection() -> None:
    res = detect_payout_network("Update docs", "Bounty paid in USDC on Polygon network")
    assert res.network == PayoutNetwork.POLYGON
    assert res.confidence == "exact"
    assert res.should_attach_wallet is True


def test_conflicting_supported_networks_block_attachment() -> None:
    res = detect_payout_network("Fix parser", "We pay in USDT TRC20 or BEP20")
    assert res.network == PayoutNetwork.UNKNOWN
    assert res.confidence == "ambiguous"
    assert res.should_attach_wallet is False
    assert "TRC20" in res.conflicting_networks
    assert "BEP20" in res.conflicting_networks


def test_supported_plus_unsupported_rail_blocks_attachment() -> None:
    res = detect_payout_network("Fix API", "Paid via Polygon or ERC20 mainnet")
    assert res.network == PayoutNetwork.UNKNOWN
    assert res.confidence == "ambiguous"
    assert res.should_attach_wallet is False


def test_unsupported_only_rail_returns_unsupported() -> None:
    res = detect_payout_network("Opire bounty", "Payouts handled via Stripe after merge")
    assert res.network == PayoutNetwork.UNSUPPORTED
    assert res.confidence == "unsupported"
    assert res.should_attach_wallet is False


def test_no_network_returns_unknown() -> None:
    res = detect_payout_network("Fix typo in README", "Small documentation fix")
    assert res.network == PayoutNetwork.UNKNOWN
    assert res.confidence == "none"
    assert res.should_attach_wallet is False


def test_mask_wallet_never_exposes_full_address() -> None:
    masked = mask_wallet("T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb")
    assert masked == "T9yD...uWwb"
    assert "14Nj9j7x" not in masked
    assert mask_wallet(None) == "غير مُعدّ"


def test_wise_english_word_does_not_false_positive() -> None:
    prose = detect_payout_network("Fix parser", "It is wise to check edge cases. Reward: $50.")
    assert prose.network == PayoutNetwork.UNKNOWN

    payout = detect_payout_network("Fix parser", "Paid via Wise transfer after merge.")
    assert payout.network == PayoutNetwork.UNSUPPORTED
    assert "Stripe/Fiat" in payout.conflicting_networks
