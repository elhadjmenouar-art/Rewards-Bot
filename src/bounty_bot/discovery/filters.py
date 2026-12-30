"""Deterministic zero-AI bounty filters protecting against spam, traps, and risky scope."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime

from bounty_bot.config import SourcesConfig, ThresholdsConfig
from bounty_bot.models import BountyCandidate, PayoutNetwork

# Contextual bounty amount patterns (avoids random "$1" prices in unrelated prose).
_CONTEXT_REWARD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?m)^\s*/bounty\s+\$?\s*(\d{1,5}(?:[.,]\d{1,2})?)\b", re.IGNORECASE),
    re.compile(r"(?m)^\s*/reward\s+\$?\s*(\d{1,5}(?:[.,]\d{1,2})?)\b", re.IGNORECASE),
    re.compile(
        r"\b(?:bounty|reward|prize|payout)\s*[:=\-]\s*\$?\s*(\d{1,5}(?:[.,]\d{1,2})?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\$\s*(\d{2,5}(?:[.,]\d{1,2})?)\s*(?:usd|usdc|usdt|bounty|reward)?", re.IGNORECASE),
    re.compile(r"\b(\d{2,5}(?:[.,]\d{1,2})?)\s*(?:usd|usdc|usdt)\b", re.IGNORECASE),
)

# Opire appends a <details> block containing `<code>/reward 100</code>` to every issue.
_OPIRE_FOOTER_RE = re.compile(
    r"<details\b[^>]*>.*?using\s+opire.*?</details>",
    re.IGNORECASE | re.DOTALL,
)
_HTML_CODE_TAG_RE = re.compile(r"<code\b[^>]*>.*?</code>", re.IGNORECASE | re.DOTALL)
_ZERO_BOUNTY_LABEL_RE = re.compile(r"^(?:zero[-_\s]?bounty|no[-_\s]?bounty|unpaid|\$0)$", re.I)
_ZERO_BOUNTY_TEXT_RE = re.compile(
    r"(\[\s*\$?\s*0\s*\]|\bzero[-_\s]?bounty\b|\bno\s+cash\s+bounty\b|\bnot\s+paid\b|"
    r"不付钱|不是现金|credit\s+only|\$0\s+(?:bounty|reward))",
    re.IGNORECASE,
)

_DOCS_HINT_RE = re.compile(
    r"\b(readme|docs?|documentation|docs-only|typo|markdown|guide|tutorial|example|changelog)\b",
    re.IGNORECASE,
)

# Multi-language translation/localization tasks require human fluency and cannot be auto-verified.
_TRANSLATION_RE = re.compile(
    r"(\b(?:translat\w*|i18n|l10n|localiz\w*|localis\w*|multi[-_\s]?lang(?:uage|ual)?)\b"
    r"|readme\.[a-z]{2}(?:-[a-z]{2})?\.md\b"
    r"|翻译|翻訳|번역|traducción|ترجمة)",
    re.IGNORECASE,
)

# Evidence that a task has automated checks/tests/verifiable acceptance criteria.
_AUTO_CHECK_RE = re.compile(
    r"\b(pytest|vitest|jest|mocha|unittest|unit\s+tests?|integration\s+tests?|test\s+suite|"
    r"github\s+actions|\bci\b|ruff|eslint|mypy|tsc|assert|check\s+script|lint(?:ing|er)?|"
    r"reproduce|expected\s+behavior|traceback)\b",
    re.IGNORECASE,
)

# Narrow dangerous private-key requests (allows benign safety warnings / negations).
_DANGEROUS_PRIVATE_KEY_RE = re.compile(
    r"(?:"
    r"\b(?:export|leak|dump|extract|hard[-_\s]?cod\w*|embed|commit|paste|share|send|"
    r"steal|expose|print|log|exfiltrat\w*|upload|reveal)\b.{0,30}\bprivate\s+keys?\b"
    r"|\bprivate\s+keys?\b.{0,24}\b(?:export|leak|dump|hard[-_\s]?cod\w*|exfiltrat\w*|"
    r"expos\w*|commit\w*|steal|stolen|in\s+plaintext|in\s+source|in\s+code|in\s+repo)\b"
    r")",
    re.IGNORECASE | re.DOTALL,
)
_NEGATION_PREFIX_RE = re.compile(
    r"(?:\bnever\b|\bdo\s+not\b|\bdon['\u2019]t\b|\bwithout\b|\bavoid\b|\bnot\s+to\b|\bno\b)"
    r"[^.!?\n]{0,28}$",
    re.IGNORECASE,
)


def _has_dangerous_private_key_request(text: str) -> bool:
    """Return True only when a match is not preceded by an explicit negation/warning."""
    for match in _DANGEROUS_PRIVATE_KEY_RE.finditer(text):
        prefix = text[max(0, match.start() - 40) : match.start()]
        if _NEGATION_PREFIX_RE.search(prefix):
            continue
        return True
    return False


def strip_opire_boilerplate(text: str) -> str:
    """Remove Opire instructional footer and inline <code>/reward 100</code> examples."""
    cleaned = _OPIRE_FOOTER_RE.sub("", text)
    cleaned = _HTML_CODE_TAG_RE.sub("", cleaned)
    return cleaned


_strip_opire_boilerplate = strip_opire_boilerplate


def extract_reward_usd(
    title: str,
    body: str,
    labels: list[str] | None = None,
) -> float | None:
    """Extract the clearest explicit USD/stablecoin reward figure from issue metadata.

    Returns 0.0 when the issue explicitly marks itself as zero-bounty / unpaid ($0),
    and ignores Opire's generic HTML footer containing `<code>/reward 100</code>`.
    """
    label_list = labels or []
    if any(_ZERO_BOUNTY_LABEL_RE.match(lbl.strip()) for lbl in label_list):
        return 0.0

    clean_body = _strip_opire_boilerplate(body or "")
    if _ZERO_BOUNTY_TEXT_RE.search(f"{title}\n{clean_body[:1000]}"):
        return 0.0

    # Search labels first (highest precision), then title, then sanitized body lines.
    search_buckets = (
        " ".join(label_list),
        title,
        clean_body,
    )
    for bucket in search_buckets:
        if not bucket:
            continue
        for pattern in _CONTEXT_REWARD_PATTERNS:
            match = pattern.search(bucket)
            if not match:
                continue
            raw_num = match.group(1).replace(",", "")
            try:
                value = float(raw_num)
            except ValueError:
                continue
            if value == 0.0:
                return 0.0
            if 1.0 <= value <= 50000.0:
                return value
    return None


@dataclass(frozen=True)
class FilterDecision:
    """Outcome of running deterministic filters on a single candidate."""

    accepted: bool
    reason: str


class FilterEngine:
    """Applies hard anti-spam, anti-honeypot, risk, and threshold checks before Groq."""

    def __init__(self, sources: SourcesConfig, thresholds: ThresholdsConfig) -> None:
        self.sources = sources
        self.thresholds = thresholds
        self.allowed_languages = {lang.lower() for lang in sources.languages}
        self.blocked_repo_patterns = [p.lower() for p in sources.blocked_repo_patterns]
        self.blocked_labels = {lbl.lower() for lbl in sources.blocked_labels}
        self.blocked_keywords = [kw.lower() for kw in sources.blocked_keywords]
        self.blocked_keyword_res = [
            (
                kw.lower(),
                re.compile(rf"(?<![a-z0-9_]){re.escape(kw.strip().lower())}(?![a-z0-9_])", re.I),
            )
            for kw in sources.blocked_keywords
            if kw.strip()
        ]
        self.blocked_title_res = [re.compile(p) for p in sources.blocked_title_patterns]
        self.honeypot_res = [re.compile(p) for p in sources.honeypot_patterns]

    def normalize_language(self, raw_language: str | None, title: str, body: str) -> str | None:
        """Map repo language or docs-hints to one of our canonical target languages."""
        if raw_language:
            alias = self.sources.language_aliases.get(raw_language.strip().lower())
            if alias:
                return alias
            return raw_language.strip()
        if _DOCS_HINT_RE.search(f"{title}\n{body[:400]}"):
            return "Markdown"
        return None

    def evaluate_preliminary(
        self,
        candidate: BountyCandidate,
        *,
        now: datetime | None = None,
    ) -> FilterDecision:
        """Run zero-extra-API checks before calling competing-PR or bot-comment endpoints."""
        current = now or datetime.now(UTC)

        if candidate.is_archived:
            return FilterDecision(False, "repo-archived")
        if candidate.is_fork:
            return FilterDecision(False, "repo-is-fork")
        if candidate.assignees_count > 0:
            return FilterDecision(False, "already-assigned")

        repo_lower = candidate.repo_full_name.lower()
        for pattern in self.blocked_repo_patterns:
            if pattern in repo_lower:
                return FilterDecision(False, f"blocked-mirror-repo:{pattern}")

        for title_re in self.blocked_title_res:
            if title_re.search(candidate.title):
                return FilterDecision(False, "blocked-title-pattern")

        combined_text = f"{candidate.title}\n{candidate.body}"
        for hp_re in self.honeypot_res:
            if hp_re.search(combined_text):
                return FilterDecision(False, "honeypot-or-prompt-injection")

        label_set = {lbl.strip().lower() for lbl in candidate.labels}
        blocked_hit = label_set & self.blocked_labels
        if blocked_hit:
            return FilterDecision(False, f"blocked-label:{sorted(blocked_hit)[0]}")

        for keyword, kw_re in self.blocked_keyword_res:
            if kw_re.search(combined_text):
                return FilterDecision(False, f"blocked-keyword:{keyword}")

        if _has_dangerous_private_key_request(combined_text):
            return FilterDecision(False, "blocked-keyword:private key")

        # Still hard-reject Stripe/Fiat rails; allow non-fiat crypto networks for manual display.
        if candidate.payout is not None and candidate.payout.network == PayoutNetwork.UNSUPPORTED:
            conflicting = candidate.payout.conflicting_networks
            if not conflicting or "Stripe/Fiat" in conflicting:
                rails = ",".join(conflicting) or "unsupported"
                return FilterDecision(False, f"unsupported-payout-rail:{rails}")

        # Reject human multi-language translation / localization tasks (require native review).
        translation_context = f"{candidate.title}\n{' '.join(candidate.labels)}"
        if _TRANSLATION_RE.search(translation_context):
            return FilterDecision(False, "unverifiable-translation-task")

        if candidate.repo_stars < self.thresholds.min_repo_stars:
            return FilterDecision(False, f"low-stars:{candidate.repo_stars}")

        issue_age_days = (current - candidate.created_at).days
        if issue_age_days > self.thresholds.max_issue_age_days:
            return FilterDecision(False, f"issue-too-old:{issue_age_days}d")

        if candidate.repo_pushed_at is not None:
            inactive_days = (current - candidate.repo_pushed_at).days
            if inactive_days > self.thresholds.max_repo_inactive_days:
                return FilterDecision(False, f"repo-inactive:{inactive_days}d")

        comment_limit = (
            self.thresholds.max_comments_active_repo
            if candidate.repo_stars >= self.thresholds.min_non_bot_repo_stars
            else self.thresholds.max_comments
        )
        if candidate.comments_count > comment_limit:
            return FilterDecision(False, f"high-comments:{candidate.comments_count}")

        normalized_lang = self.normalize_language(
            candidate.language, candidate.title, candidate.body
        )
        is_docs_issue = bool(_DOCS_HINT_RE.search(f"{candidate.title}\n{candidate.labels}"))
        has_auto_checks = bool(_AUTO_CHECK_RE.search(f"{candidate.title}\n{candidate.body}"))
        if is_docs_issue and not has_auto_checks:
            return FilterDecision(False, "unverifiable-docs-no-checks")

        if normalized_lang is None:
            if not is_docs_issue:
                return FilterDecision(False, "unknown-language")
        elif normalized_lang.lower() not in self.allowed_languages and not is_docs_issue:
            return FilterDecision(False, f"unsupported-language:{normalized_lang}")

        if candidate.reward_usd is not None and candidate.reward_usd == 0.0:
            return FilterDecision(False, "zero-bounty-unpaid")
        if any(_ZERO_BOUNTY_LABEL_RE.match(lbl.strip()) for lbl in candidate.labels):
            return FilterDecision(False, "zero-bounty-unpaid")
        if _ZERO_BOUNTY_TEXT_RE.search(
            f"{candidate.title}\n{strip_opire_boilerplate(candidate.body)[:1000]}"
        ):
            return FilterDecision(False, "zero-bounty-unpaid")
        if candidate.reward_usd is None:
            return FilterDecision(False, "missing-explicit-reward")
        if candidate.reward_usd < self.thresholds.min_reward_usd:
            return FilterDecision(False, f"reward-too-low:{candidate.reward_usd}")

        return FilterDecision(True, "passed-preliminary")

    def evaluate(
        self,
        candidate: BountyCandidate,
        *,
        now: datetime | None = None,
    ) -> FilterDecision:
        """Return accepted=True only when candidate clears every mandatory guard."""
        prelim = self.evaluate_preliminary(candidate, now=now)
        if not prelim.accepted:
            return prelim

        # Source bot confirmation & maintainer authority requirements (Quality Gates).
        source_cfg = self.sources.sources.get(candidate.source)
        is_trusted_source = bool(source_cfg and source_cfg.trusted)
        if (
            source_cfg
            and source_cfg.require_bot_confirmation
            and not candidate.trusted_bot_confirmed
        ):
            return FilterDecision(False, "unverified-bounty-bot")

        if (
            source_cfg
            and source_cfg.require_author_association
            and not candidate.trusted_bot_confirmed
        ):
            allowed_assoc = {a.upper() for a in source_cfg.allowed_author_associations}
            if candidate.author_association.upper() not in allowed_assoc:
                assoc = candidate.author_association or "NONE"
                return FilterDecision(False, f"unverified-author-association:{assoc}")

        if not candidate.trusted_bot_confirmed and not is_trusted_source:
            if candidate.repo_stars < self.thresholds.min_non_bot_repo_stars:
                return FilterDecision(False, f"low-stars-non-bot:{candidate.repo_stars}")
            if candidate.repo_pushed_at is not None:
                inactive_days = ((now or datetime.now(UTC)) - candidate.repo_pushed_at).days
                if inactive_days > self.thresholds.max_non_bot_repo_inactive_days:
                    return FilterDecision(False, f"repo-inactive-non-bot:{inactive_days}d")
            if candidate.competing_prs_count > self.thresholds.max_non_bot_competing_prs:
                return FilterDecision(
                    False, f"high-competition-prs:{candidate.competing_prs_count}"
                )
        elif candidate.competing_prs_count > self.thresholds.max_competing_prs:
            return FilterDecision(False, f"high-competition-prs:{candidate.competing_prs_count}")

        return FilterDecision(True, "passed")
