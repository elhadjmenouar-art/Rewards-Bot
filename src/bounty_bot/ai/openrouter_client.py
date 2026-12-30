"""OpenRouter free-only fallback client with strict `:free` pricing enforcement."""

from __future__ import annotations

import json
import logging
import time

import httpx
from pydantic import ValidationError

from bounty_bot.ai.groq_client import TriageDraft, extract_json_object
from bounty_bot.ai.prompt_rules import SYSTEM_PROMPT
from bounty_bot.config import OpenRouterConfig, is_free_openrouter_model
from bounty_bot.models import BountyCandidate
from bounty_bot.security.secret_guard import redact_secrets
from bounty_bot.state_store import StateStore

logger = logging.getLogger(__name__)

# Status codes that should rotate immediately to the next `:free` model.
_ROTATE_MODEL_STATUSES = frozenset({400, 402, 404, 408, 429, 500, 502, 503, 504})
# Status codes indicating the API key itself is invalid/revoked.
_DISABLE_PROVIDER_STATUSES = frozenset({401, 403})


class OpenRouterQuotaExhaustedError(RuntimeError):
    """Raised when the local daily or per-run OpenRouter free-tier cap is reached."""


class OpenRouterClient:
    """OpenAI-compatible httpx client restricted strictly to OpenRouter `:free` models."""

    def __init__(
        self,
        api_key: str,
        config: OpenRouterConfig,
        state_store: StateStore,
        *,
        runtime_secrets: dict[str, str] | None = None,
    ) -> None:
        non_free = [m for m in config.models if not is_free_openrouter_model(m)]
        if non_free:
            msg = f"Refusing non-free OpenRouter model(s): {non_free}"
            raise ValueError(msg)

        self.config = config
        self.state_store = state_store
        self.runtime_secrets = runtime_secrets or {}
        self._client = httpx.Client(
            timeout=60.0,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "HTTP-Referer": "https://github.com/elhadjmenouar-art/Rewards-Bot",
                "X-Title": "Rewards-Bot",
            },
        )
        self._run_requests = 0
        self._last_call_monotonic = 0.0
        self.last_error: str | None = None
        self.last_model_used: str | None = None
        self.unavailable = False

    def close(self) -> None:
        """Close underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> OpenRouterClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _enforce_budget_and_pace(self) -> None:
        if self._run_requests >= self.config.max_requests_per_run:
            msg = f"Per-run OpenRouter limit reached ({self.config.max_requests_per_run})"
            raise OpenRouterQuotaExhaustedError(msg)
        if not self.state_store.can_use_openrouter(self.config.max_requests_per_day):
            msg = f"Daily OpenRouter safety cap reached ({self.config.max_requests_per_day})"
            raise OpenRouterQuotaExhaustedError(msg)

        elapsed = time.monotonic() - self._last_call_monotonic
        wait_needed = self.config.min_seconds_between_calls - elapsed
        if self._last_call_monotonic > 0 and wait_needed > 0:
            time.sleep(wait_needed)

    def _build_user_prompt(
        self,
        candidate: BountyCandidate,
        repo_context: str,
        *,
        max_context_chars: int,
    ) -> str:
        safe_title = redact_secrets(candidate.title, self.runtime_secrets)
        safe_body = redact_secrets(candidate.body[:4000], self.runtime_secrets)
        safe_ctx = redact_secrets(repo_context[:max_context_chars], self.runtime_secrets)
        return (
            "Analyze the bounty issue below and produce STRICT JSON only with keys:\n"
            '{"worth_pursuing": bool, "risk_level": "low"|"medium"|"high", '
            '"summary": str (in Arabic, 2-3 lines), "pr_title": str (in English), '
            '"pr_body": str (in English), "risk_notes": str (in Arabic), '
            '"proposed_edits": [{"path": str, "action": "patch"|"modify"|"create", '
            '"replacements": [{"search": str, "replace": str}], "content": str}]}\n\n'
            f"<untrusted_issue>\n"
            f"Repo: {candidate.repo_full_name}\n"
            f"Issue: #{candidate.issue_number}\n"
            f"Language: {candidate.language or 'Unknown'}\n"
            f"Labels: {', '.join(candidate.labels)}\n"
            f"Title: {safe_title}\n"
            f"Body:\n{safe_body}\n"
            f"</untrusted_issue>\n\n"
            f"<untrusted_repo_context>\n{safe_ctx}\n</untrusted_repo_context>"
        )

    def _call_model(
        self,
        model: str,
        user_prompt: str,
        *,
        use_json_mode: bool = True,
        use_low_reasoning: bool = False,
    ) -> tuple[str | None, str | None, int]:
        if not is_free_openrouter_model(model):
            msg = f"Refusing non-free OpenRouter model: {model}"
            raise ValueError(msg)

        self._enforce_budget_and_pace()
        self._last_call_monotonic = time.monotonic()
        self._run_requests += 1
        self.state_store.record_openrouter_request(1)

        payload: dict[str, object] = {
            "model": model,
            "temperature": self.config.temperature,
            "max_tokens": 3072,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        }
        if use_json_mode:
            payload["response_format"] = {"type": "json_object"}
        if use_low_reasoning:
            payload["reasoning"] = {"effort": "low"}

        response = self._client.post(self.config.endpoint, json=payload)
        status = response.status_code
        if status != 200:
            return None, None, status

        data = response.json()
        choices = data.get("choices") or []
        if not choices:
            return None, None, 200
        choice = choices[0]
        finish_reason = choice.get("finish_reason")
        content = (choice.get("message") or {}).get("content") or ""
        return str(content).strip(), str(finish_reason) if finish_reason else None, 200

    def triage_and_draft(
        self,
        candidate: BountyCandidate,
        repo_context: str,
    ) -> TriageDraft | None:
        """Try each configured `:free` OpenRouter model until one returns a valid draft."""
        if self.unavailable:
            return None

        self.last_error = None
        self.last_model_used = None
        prompt = self._build_user_prompt(
            candidate,
            repo_context,
            max_context_chars=self.config.max_context_chars,
        )

        for model in self.config.models:
            use_low_reasoning = model.startswith("z-ai/glm-5.3")
            try:
                content, finish_reason, status = self._call_model(
                    model,
                    prompt,
                    use_json_mode=True,
                    use_low_reasoning=use_low_reasoning,
                )
                # Retry once without optional response_format/reasoning knobs on HTTP 400.
                if status == 400:
                    content, finish_reason, status = self._call_model(
                        model,
                        prompt,
                        use_json_mode=False,
                        use_low_reasoning=False,
                    )
            except OpenRouterQuotaExhaustedError:
                raise
            except (httpx.TimeoutException, httpx.HTTPError, ValueError) as exc:
                self.last_error = f"{model}:{type(exc).__name__}"
                logger.warning(
                    "OpenRouter request error on %s: %s",
                    model,
                    redact_secrets(str(exc)[:180], self.runtime_secrets),
                )
                continue

            if status in _DISABLE_PROVIDER_STATUSES:
                self.unavailable = True
                self.last_error = f"{model}:http_{status}"
                logger.warning("OpenRouter disabled after auth error (%s)", status)
                return None

            if status in _ROTATE_MODEL_STATUSES or status != 200:
                self.last_error = f"{model}:http_{status}"
                logger.warning(
                    "OpenRouter HTTP %s on %s; rotating to next :free model", status, model
                )
                continue

            if finish_reason == "length":
                self.last_error = f"{model}:truncated"
                logger.warning("OpenRouter output truncated on %s; rotating", model)
                continue

            if not content:
                self.last_error = f"{model}:empty"
                logger.warning("OpenRouter returned empty content on %s; rotating", model)
                continue

            try:
                parsed = json.loads(extract_json_object(content))
                draft = TriageDraft.model_validate(parsed)
                self.last_model_used = model
                return draft
            except (json.JSONDecodeError, ValidationError, KeyError, IndexError) as exc:
                self.last_error = f"{model}:invalid_json"
                logger.warning("Invalid OpenRouter JSON on %s: %s", model, exc)
                continue

        return None
