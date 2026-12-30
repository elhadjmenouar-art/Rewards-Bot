"""Configuration loaders and secret-safe runtime settings."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from bounty_bot.models import PayoutNetwork

DEFAULT_SOURCES_PATH = Path("config/sources.yaml")
DEFAULT_SCORING_PATH = Path("config/scoring.yaml")
DEFAULT_STATE_PATH = Path("state/state.json")
DEFAULT_DRAFTS_DIR = Path("drafts")


class SourceEntry(BaseModel):
    """Single bounty source configuration block."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    trusted: bool = False
    require_bot_confirmation: bool = False
    require_author_association: bool = False
    allowed_author_associations: list[str] = Field(
        default_factory=lambda: ["OWNER", "MEMBER", "COLLABORATOR"]
    )
    bot_logins: list[str] = Field(default_factory=list)
    queries: list[str] = Field(default_factory=list)


class SourcesConfig(BaseModel):
    """Validated structure for config/sources.yaml."""

    model_config = ConfigDict(extra="forbid")

    languages: list[str]
    language_aliases: dict[str, str] = Field(default_factory=dict)
    sources: dict[str, SourceEntry]
    blocked_repo_patterns: list[str] = Field(default_factory=list)
    blocked_title_patterns: list[str] = Field(default_factory=list)
    blocked_labels: list[str] = Field(default_factory=list)
    blocked_keywords: list[str] = Field(default_factory=list)
    honeypot_patterns: list[str] = Field(default_factory=list)
    preferred_labels: list[str] = Field(default_factory=list)


class ThresholdsConfig(BaseModel):
    """Deterministic hard-filter thresholds."""

    model_config = ConfigDict(extra="forbid")

    min_repo_stars: int = Field(ge=0)
    min_non_bot_repo_stars: int = Field(default=50, ge=0)
    max_issue_age_days: int = Field(gt=0)
    max_repo_inactive_days: int = Field(gt=0)
    max_non_bot_repo_inactive_days: int = Field(default=30, gt=0)
    max_competing_prs: int = Field(ge=0)
    max_non_bot_competing_prs: int = Field(default=1, ge=0)
    max_comments: int = Field(ge=0)
    max_comments_active_repo: int = Field(default=35, ge=0)
    min_reward_usd: float = Field(ge=0)
    min_feasibility_score: float = Field(ge=0, le=100)
    max_draft_files: int = Field(gt=0)
    verification_timeout_seconds: int = Field(gt=0)


class WeightsConfig(BaseModel):
    """Scoring weights that must total exactly 100."""

    model_config = ConfigDict(extra="forbid")

    reward_value: int = Field(ge=0)
    low_competition: int = Field(ge=0)
    freshness: int = Field(ge=0)
    spec_clarity: int = Field(ge=0)
    verifiability: int = Field(ge=0)
    payout_clarity: int = Field(ge=0)

    @model_validator(mode="after")
    def _validate_sum(self) -> WeightsConfig:
        total = (
            self.reward_value
            + self.low_competition
            + self.freshness
            + self.spec_clarity
            + self.verifiability
            + self.payout_clarity
        )
        if total != 100:
            msg = f"Scoring weights must sum to 100, got {total}"
            raise ValueError(msg)
        return self


class GroqConfig(BaseModel):
    """Free-tier quota guards for Groq API."""

    model_config = ConfigDict(extra="forbid")

    model: str
    fallback_model: str
    fallback_models: list[str] = Field(default_factory=list)
    max_requests_per_day: int = Field(gt=0, le=100)
    max_requests_per_run: int = Field(gt=0)
    max_candidates_per_run: int = Field(gt=0)
    min_seconds_between_calls: float = Field(ge=0)
    max_context_chars: int = Field(gt=0)
    temperature: float = Field(ge=0.0, le=2.0)

    def model_chain(self) -> list[str]:
        """Return ordered deduplicated Groq model fallback chain."""
        raw = [self.model, *self.fallback_models, self.fallback_model]
        seen: set[str] = set()
        chain: list[str] = []
        for item in raw:
            clean = item.strip()
            if clean and clean not in seen:
                seen.add(clean)
                chain.append(clean)
        return chain


class GitHubModelsConfig(BaseModel):
    """Legacy GitHub Models config retained only for backwards compatibility."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    endpoint: str = "https://models.github.ai/inference/chat/completions"
    model: str = "openai/gpt-4.1-mini"
    fallback_model: str = "openai/gpt-4.1-nano"
    max_requests_per_day: int = Field(default=80, gt=0, le=150)
    max_requests_per_run: int = Field(default=8, gt=0)
    max_context_chars: int = Field(default=12000, gt=0)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)


def is_free_openrouter_model(model_id: str) -> bool:
    """Return True strictly for `:free` variants or the official `openrouter/free` router."""
    clean = model_id.strip()
    return clean == "openrouter/free" or clean.endswith(":free")


class OpenRouterConfig(BaseModel):
    """Strict free-only OpenRouter fallback configuration (never allows paid models)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    endpoint: str = "https://openrouter.ai/api/v1/chat/completions"
    models: list[str] = Field(
        default_factory=lambda: [
            "z-ai/glm-5.3:free",
            "prime-intellect/intellect-4:free",
            "nvidia/nemotron-3-ultra-550b-a55b:free",
            "google/gemma-4-31b-it:free",
            "openrouter/free",
        ],
        min_length=1,
    )
    max_requests_per_day: int = Field(default=40, gt=0, le=200)
    max_requests_per_run: int = Field(default=10, gt=0)
    min_seconds_between_calls: float = Field(default=3.0, ge=0)
    max_context_chars: int = Field(default=16000, gt=0)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)

    @model_validator(mode="after")
    def _enforce_free_models_only(self) -> OpenRouterConfig:
        non_free = [m for m in self.models if not is_free_openrouter_model(m)]
        if non_free:
            msg = f"OpenRouter config allows ONLY ':free' or 'openrouter/free' models: {non_free}"
            raise ValueError(msg)
        return self


class ScheduleConfig(BaseModel):
    """GitHub Actions schedule settings."""

    model_config = ConfigDict(extra="forbid")

    scout_interval_hours: int = Field(gt=0)
    approval_poll_interval_minutes: int = Field(gt=0)
    draft_retention_days: int = Field(gt=0)


class ScoringConfig(BaseModel):
    """Validated structure for config/scoring.yaml."""

    model_config = ConfigDict(extra="forbid")

    thresholds: ThresholdsConfig
    weights: WeightsConfig
    groq: GroqConfig
    openrouter: OpenRouterConfig = Field(default_factory=OpenRouterConfig)
    github_models: GitHubModelsConfig = Field(default_factory=GitHubModelsConfig)
    schedule: ScheduleConfig


def _opt_secret(env_name: str) -> SecretStr | None:
    raw = os.getenv(env_name, "").strip()
    return SecretStr(raw) if raw else None


def _parse_bool(env_name: str, default: bool) -> bool:
    raw = os.getenv(env_name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class Settings(BaseModel):
    """Runtime settings loaded strictly from environment variables (never hardcoded)."""

    model_config = ConfigDict(extra="forbid")

    telegram_bot_token: SecretStr | None = None
    telegram_chat_id: str | None = None
    groq_api_key: SecretStr | None = None
    openrouter_api_key: SecretStr | None = None
    github_token: SecretStr | None = None
    bounty_github_pat: SecretStr | None = None
    payout_wallet_trc20: SecretStr | None = None
    payout_wallet_bep20: SecretStr | None = None
    payout_wallet_polygon: SecretStr | None = None
    payout_wallet_solana: SecretStr | None = None
    payout_wallet_base: SecretStr | None = None
    payout_wallet_arbitrum: SecretStr | None = None

    enable_external_pr: bool = False
    state_path: Path = DEFAULT_STATE_PATH
    drafts_dir: Path = DEFAULT_DRAFTS_DIR
    sources_path: Path = DEFAULT_SOURCES_PATH
    scoring_path: Path = DEFAULT_SCORING_PATH

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from current process environment."""
        chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip() or None
        return cls(
            telegram_bot_token=_opt_secret("TELEGRAM_BOT_TOKEN"),
            telegram_chat_id=chat_id,
            groq_api_key=_opt_secret("GROQ_API_KEY"),
            openrouter_api_key=_opt_secret("OPENROUTER_API_KEY"),
            github_token=_opt_secret("GITHUB_TOKEN"),
            bounty_github_pat=_opt_secret("BOUNTY_GITHUB_PAT"),
            payout_wallet_trc20=_opt_secret("PAYOUT_WALLET_TRC20"),
            payout_wallet_bep20=_opt_secret("PAYOUT_WALLET_BEP20"),
            payout_wallet_polygon=_opt_secret("PAYOUT_WALLET_POLYGON"),
            payout_wallet_solana=_opt_secret("PAYOUT_WALLET_SOLANA"),
            payout_wallet_base=_opt_secret("PAYOUT_WALLET_BASE"),
            payout_wallet_arbitrum=_opt_secret("PAYOUT_WALLET_ARBITRUM"),
            enable_external_pr=_parse_bool("ENABLE_EXTERNAL_PR", default=False),
        )

    @property
    def can_submit_external_pr(self) -> bool:
        """External PR creation stays disabled until BOUNTY_GITHUB_PAT is configured."""
        return bool(
            self.enable_external_pr
            and self.bounty_github_pat is not None
            and self.bounty_github_pat.get_secret_value()
        )

    @property
    def has_telegram(self) -> bool:
        """Whether Telegram bot notifications and approval polling are configured."""
        return bool(self.telegram_bot_token and self.telegram_chat_id)

    @property
    def has_groq(self) -> bool:
        """Whether Groq API triage/draft generation is configured."""
        return bool(self.groq_api_key)

    @property
    def has_openrouter(self) -> bool:
        """Whether OpenRouter free-only fallback API is configured."""
        return bool(self.openrouter_api_key)

    @property
    def has_github_models_token(self) -> bool:
        """Whether built-in GITHUB_TOKEN is present for legacy GitHub Models fallback."""
        return bool(self.github_token)

    def wallet_for_network(self, network: PayoutNetwork) -> str | None:
        """Return ONLY the wallet matching the exact network; never cross-fallback."""
        mapping: dict[PayoutNetwork, SecretStr | None] = {
            PayoutNetwork.TRC20: self.payout_wallet_trc20,
            PayoutNetwork.BEP20: self.payout_wallet_bep20,
            PayoutNetwork.POLYGON: self.payout_wallet_polygon,
            PayoutNetwork.SOLANA: self.payout_wallet_solana,
            PayoutNetwork.BASE: self.payout_wallet_base,
            PayoutNetwork.ARBITRUM: self.payout_wallet_arbitrum,
        }
        secret = mapping.get(network)
        if secret is None:
            return None
        value = secret.get_secret_value().strip()
        return value or None

    def configured_wallets(self) -> dict[PayoutNetwork, str]:
        """Return mapping of configured supported payout wallets."""
        result: dict[PayoutNetwork, str] = {}
        for network in (
            PayoutNetwork.TRC20,
            PayoutNetwork.BEP20,
            PayoutNetwork.POLYGON,
            PayoutNetwork.SOLANA,
            PayoutNetwork.BASE,
            PayoutNetwork.ARBITRUM,
        ):
            value = self.wallet_for_network(network)
            if value:
                result[network] = value
        return result

    def runtime_secret_values(self) -> dict[str, str]:
        """Return raw secret values solely for in-memory scanning/redaction."""
        candidates: dict[str, SecretStr | None] = {
            "TELEGRAM_BOT_TOKEN": self.telegram_bot_token,
            "GROQ_API_KEY": self.groq_api_key,
            "OPENROUTER_API_KEY": self.openrouter_api_key,
            "GITHUB_TOKEN": self.github_token,
            "BOUNTY_GITHUB_PAT": self.bounty_github_pat,
            "PAYOUT_WALLET_TRC20": self.payout_wallet_trc20,
            "PAYOUT_WALLET_BEP20": self.payout_wallet_bep20,
            "PAYOUT_WALLET_POLYGON": self.payout_wallet_polygon,
            "PAYOUT_WALLET_SOLANA": self.payout_wallet_solana,
            "PAYOUT_WALLET_BASE": self.payout_wallet_base,
            "PAYOUT_WALLET_ARBITRUM": self.payout_wallet_arbitrum,
        }
        return {
            name: secret.get_secret_value()
            for name, secret in candidates.items()
            if secret is not None and secret.get_secret_value()
        }


def _load_yaml_dict(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        msg = f"Expected YAML mapping in {path}"
        raise ValueError(msg)
    return data


def load_sources_config(path: Path = DEFAULT_SOURCES_PATH) -> SourcesConfig:
    """Load and validate config/sources.yaml."""
    return SourcesConfig.model_validate(_load_yaml_dict(path))


def load_scoring_config(path: Path = DEFAULT_SCORING_PATH) -> ScoringConfig:
    """Load and validate config/scoring.yaml."""
    return ScoringConfig.model_validate(_load_yaml_dict(path))
