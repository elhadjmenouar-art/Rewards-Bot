"""Zero-secret fallback AI client using built-in GITHUB_TOKEN (`models: read`)."""

from __future__ import annotations

import json
import logging

import httpx
from pydantic import ValidationError

from bounty_bot.ai.groq_client import _SYSTEM_PROMPT, TriageDraft, extract_json_object
from bounty_bot.config import GitHubModelsConfig
from bounty_bot.models import BountyCandidate
from bounty_bot.security.secret_guard import redact_secrets
from bounty_bot.state_store import StateStore

logger = logging.getLogger(__name__)


class GitHubModelsQuotaExhaustedError(RuntimeError):
    """Raised when the local daily or per-run GitHub Models safety cap is reached."""


class GitHubModelsClient:
    """Calls GitHub Models REST API via httpx using built-in GITHUB_TOKEN (no new secrets)."""

    def __init__(
        self,
        github_token: str,
        config: GitHubModelsConfig,
        state_store: StateStore,
        *,
        runtime_secrets: dict[str, str] | None = None,
        timeout_seconds: float = 45.0,
    ) -> None:
        self._token = github_token
        self.config = config
        self.state_store = state_store
        self.runtime_secrets = runtime_secrets or {}
        self._client = httpx.Client(timeout=timeout_seconds)
        self._run_requests = 0
        self.last_error: str | None = None
        self.last_finish_reason: str | None = None
        self.unavailable: bool = False

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubModelsClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _enforce_budget(self) -> None:
        if self._run_requests >= self.config.max_requests_per_run:
            msg = f"Per-run GitHub Models limit reached ({self.config.max_requests_per_run})"
            raise GitHubModelsQuotaExhaustedError(msg)
        if not self.state_store.can_use_github_models(self.config.max_requests_per_day):
            msg = f"Daily GitHub Models safety cap reached ({self.config.max_requests_per_day})"
            raise GitHubModelsQuotaExhaustedError(msg)

    def _build_user_prompt(
        self,
        candidate: BountyCandidate,
        repo_context: str,
        *,
        max_context_chars: int,
    ) -> str:
        safe_title = redact_secrets(candidate.title, self.runtime_secrets)
        safe_body = redact_secrets(candidate.body[:3500], self.runtime_secrets)
        safe_ctx = redact_secrets(repo_context[:max_context_chars], self.runtime_secrets)
        return (
            "Analyze the bounty issue below and produce JSON with keys:\n"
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
    ) -> str:
        self._enforce_budget()
        self._run_requests += 1
        self.state_store.record_github_models_request(1)

        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        }
        payload: dict[str, object] = {
            "model": model,
            "temperature": self.config.temperature,
            "max_tokens": 2000,
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        }
        if use_json_mode:
            payload["response_format"] = {"type": "json_object"}

        response = self._client.post(self.config.endpoint, headers=headers, json=payload)
        response.raise_for_status()
        data = response.json()
        choice = data["choices"][0]
        self.last_finish_reason = choice.get("finish_reason")
        message = choice.get("message") or {}
        return str(message.get("content") or "").strip()

    def triage_and_draft(
        self,
        candidate: BountyCandidate,
        repo_context: str,
    ) -> TriageDraft | None:
        """Fallback triage + draft generation using GitHub Models."""
        if not self.config.enabled or self.unavailable:
            return None

        attempts = (
            (self.config.model, self.config.max_context_chars, True),
            (self.config.fallback_model, min(self.config.max_context_chars, 8000), False),
        )
        self.last_error = None
        self.last_finish_reason = None

        for model, ctx_limit, use_json_mode in attempts:
            prompt = self._build_user_prompt(candidate, repo_context, max_context_chars=ctx_limit)
            try:
                raw_text = self._call_model(model, prompt, use_json_mode=use_json_mode)
                if self.last_finish_reason == "length":
                    self.last_error = f"ghm:{model}:truncated"
                    continue
                parsed = json.loads(extract_json_object(raw_text))
                return TriageDraft.model_validate(parsed)
            except GitHubModelsQuotaExhaustedError:
                raise
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                self.last_error = f"ghm:{model}:http_{status}"
                logger.warning("GitHub Models HTTP %s on %s", status, model)
                if status in {401, 403, 404, 410}:
                    # Missing `models: read` permission or endpoint retired — stop trying this run.
                    self.unavailable = True
                    return None
                continue
            except httpx.HTTPError as exc:
                self.last_error = f"ghm:{model}:{type(exc).__name__}"
                logger.warning(
                    "GitHub Models error on %s: %s",
                    model,
                    redact_secrets(str(exc)[:180], self.runtime_secrets),
                )
                continue
            except (json.JSONDecodeError, ValidationError, KeyError, IndexError) as exc:
                self.last_error = f"ghm:{model}:invalid_json"
                logger.warning("Invalid GitHub Models structured output on %s: %s", model, exc)
                continue
        return None
