"""Unified CLI entry point: scout, poll-approvals, cleanup, and status."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from bounty_bot.ai.context_packer import pack_issue_context
from bounty_bot.ai.groq_client import GroqQuotaExhaustedError, GroqTriageClient
from bounty_bot.ai.openrouter_client import OpenRouterClient, OpenRouterQuotaExhaustedError
from bounty_bot.config import Settings, load_scoring_config, load_sources_config
from bounty_bot.discovery.external_adapters import TaskBountyAdapter, TaskMarketAdapter
from bounty_bot.discovery.filters import FilterEngine
from bounty_bot.discovery.github_scout import GitHubScout
from bounty_bot.models import IssueStatus, PayoutNetwork
from bounty_bot.prep.patch_builder import PatchBuildError, build_draft_patch
from bounty_bot.prep.verifier import verify_draft_repo
from bounty_bot.scoring.scorer import FeasibilityScorer
from bounty_bot.security.secret_guard import (
    SecretLeakError,
    assert_safe_for_output,
    redact_secrets,
)
from bounty_bot.state_store import StateStore
from bounty_bot.submit.pr_submitter import submit_approved_pr
from bounty_bot.telegram.approvals import (
    build_approval_keyboard,
    build_external_deal_keyboard,
    format_approval_card,
    format_external_deal_card,
    format_scout_summary,
    process_telegram_updates,
)
from bounty_bot.telegram.client import TelegramAPIError, TelegramClient

logger = logging.getLogger("bounty_bot")


def _repo_has_ci_or_tests(repo_dir: Path) -> bool:
    """Quality Gate: confirm repo has automated tests or CI workflows before drafting."""
    if any((repo_dir / d).is_dir() for d in ("tests", "test", "__tests__", "spec")):
        return True
    wf_dir = repo_dir / ".github" / "workflows"
    return wf_dir.is_dir() and any(wf_dir.glob("*.y*ml"))


def _shallow_clone(repo_full_name: str, dest: Path) -> bool:
    """Shallow-clone a public repository read-only with zero credentials."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(dest.parent),
        "GIT_TERMINAL_PROMPT": "0",
    }
    git_bin = shutil.which("git")
    if git_bin is None:
        logger.warning("git binary not found on PATH")
        return False
    try:
        subprocess.run(  # noqa: S603
            [
                git_bin,
                "clone",
                "--depth",
                "1",
                "--filter=blob:none",
                f"https://github.com/{repo_full_name}.git",
                str(dest),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            check=True,
        )
        return True
    except (subprocess.SubprocessError, OSError) as exc:
        logger.warning("Shallow clone failed for %s: %s", repo_full_name, type(exc).__name__)
        return False


def cmd_scout(settings: Settings, *, send_summary: bool = False) -> int:
    """Discover, filter, score, draft, verify, and send Telegram approval cards (NO Auto-Submit)."""
    sources = load_sources_config(settings.sources_path)
    scoring = load_scoring_config(settings.scoring_path)
    store = StateStore(settings.state_path)
    store.load()

    runtime_secrets = settings.runtime_secret_values()
    gh_token = settings.github_token.get_secret_value() if settings.github_token else None
    scout = GitHubScout(
        sources,
        github_token=gh_token,
        max_issue_age_days=scoring.thresholds.max_issue_age_days,
    )
    filters = FilterEngine(sources, scoring.thresholds)
    scorer = FeasibilityScorer(scoring, sources)

    enriched_candidates, discover_stats = scout.discover_with_stats(
        should_include=store.should_process_issue,
        preliminary_filter=filters.evaluate_preliminary,
    )
    source_raw = dict(discover_stats["source_raw"])  # type: ignore[arg-type]
    source_skipped_seen = dict(discover_stats["source_skipped_seen"])  # type: ignore[arg-type]
    rate_limited_sources = list(discover_stats["rate_limited_sources"])  # type: ignore[arg-type]
    pre_rejected = list(discover_stats["pre_rejected"])  # type: ignore[arg-type]

    source_passed: dict[str, int] = {name: 0 for name in source_raw}
    reason_counter: Counter[str] = Counter()

    for candidate, reason in pre_rejected:
        reason_counter[reason] += 1
        store.upsert_issue(
            issue_key=candidate.issue_key,
            status=IssueStatus.REJECTED,
            updated_at=candidate.updated_at.isoformat(),
            source=candidate.source,
            reward_usd=candidate.reward_usd,
            payout_network=(
                candidate.payout.network if candidate.payout else PayoutNetwork.UNKNOWN
            ),
            reason=reason,
        )

    accepted = []
    for candidate in enriched_candidates:
        decision = filters.evaluate(candidate)
        if not decision.accepted:
            reason_counter[decision.reason] += 1
            store.upsert_issue(
                issue_key=candidate.issue_key,
                status=IssueStatus.REJECTED,
                updated_at=candidate.updated_at.isoformat(),
                source=candidate.source,
                reward_usd=candidate.reward_usd,
                payout_network=(
                    candidate.payout.network if candidate.payout else PayoutNetwork.UNKNOWN
                ),
                reason=decision.reason,
            )
            continue
        source_passed[candidate.source] = source_passed.get(candidate.source, 0) + 1
        accepted.append(candidate)

    shortlist, score_dropped = scorer.rank_with_dropped(accepted)
    for candidate, reason in score_dropped:
        reason_counter[reason] += 1
        store.upsert_issue(
            issue_key=candidate.issue_key,
            status=IssueStatus.REJECTED,
            updated_at=candidate.updated_at.isoformat(),
            source=candidate.source,
            reward_usd=candidate.reward_usd,
            payout_network=(
                candidate.payout.network if candidate.payout else PayoutNetwork.UNKNOWN
            ),
            feasibility_score=candidate.feasibility_score,
            reason=reason,
        )
    raw_total = sum(source_raw.values())
    cards_sent = 0
    summary_sent = False
    logger.info(
        "Scouted %d raw -> %d passed filters -> %d shortlisted (sources=%s)",
        raw_total,
        len(accepted),
        len(shortlist),
        source_raw,
    )

    groq_client: GroqTriageClient | None = None
    if settings.has_groq and settings.groq_api_key is not None:
        groq_client = GroqTriageClient(
            settings.groq_api_key.get_secret_value(),
            scoring.groq,
            store,
            runtime_secrets=runtime_secrets,
        )

    openrouter_client: OpenRouterClient | None = None
    if (
        scoring.openrouter.enabled
        and settings.has_openrouter
        and settings.openrouter_api_key is not None
    ):
        openrouter_client = OpenRouterClient(
            settings.openrouter_api_key.get_secret_value(),
            scoring.openrouter,
            store,
            runtime_secrets=runtime_secrets,
        )

    tg_client: TelegramClient | None = None
    if settings.has_telegram and settings.telegram_bot_token is not None:
        tg_client = TelegramClient(settings.telegram_bot_token.get_secret_value())

    gitleaks_cfg = Path(".gitleaks.toml")
    external_status: dict[str, str] = {}
    external_cards_sent = 0

    try:
        for candidate in shortlist:
            if groq_client is None and openrouter_client is None:
                logger.info(
                    "Skipping AI draft for %s (neither GROQ_API_KEY nor OPENROUTER_API_KEY set)",
                    candidate.issue_key,
                )
                continue

            with tempfile.TemporaryDirectory(prefix="bounty_prep_") as tmp_dir:
                repo_dir = Path(tmp_dir) / "repo"
                if not _shallow_clone(candidate.repo_full_name, repo_dir):
                    store.upsert_issue(
                        issue_key=candidate.issue_key,
                        status=IssueStatus.REJECTED,
                        updated_at=candidate.updated_at.isoformat(),
                        source=candidate.source,
                        reason="clone-failed",
                    )
                    continue

                source_cfg = sources.sources.get(candidate.source)
                if (
                    not candidate.trusted_bot_confirmed
                    and not (source_cfg and source_cfg.trusted)
                    and not _repo_has_ci_or_tests(repo_dir)
                ):
                    store.upsert_issue(
                        issue_key=candidate.issue_key,
                        status=IssueStatus.REJECTED,
                        updated_at=candidate.updated_at.isoformat(),
                        source=candidate.source,
                        reward_usd=candidate.reward_usd,
                        feasibility_score=candidate.feasibility_score,
                        reason="missing-ci-or-tests",
                    )
                    continue

                context, _ = pack_issue_context(
                    repo_dir,
                    issue_title=candidate.title,
                    issue_body=candidate.body,
                    max_chars=max(
                        scoring.groq.max_context_chars,
                        scoring.openrouter.max_context_chars,
                    ),
                    runtime_secrets=runtime_secrets,
                )
                triage = None
                ai_error: str | None = None
                if groq_client is not None:
                    try:
                        triage = groq_client.triage_and_draft(candidate, context)
                        if triage is None and groq_client.last_error:
                            ai_error = f"groq-error:{groq_client.last_error}"
                    except GroqQuotaExhaustedError as exc:
                        logger.warning("Groq quota exhausted; trying fallback: %s", exc)
                        ai_error = "groq-quota-exhausted"

                if (
                    triage is None
                    and openrouter_client is not None
                    and not openrouter_client.unavailable
                ):
                    logger.info(
                        "Falling back to OpenRouter (:free chain) for %s", candidate.issue_key
                    )
                    try:
                        triage = openrouter_client.triage_and_draft(candidate, context)
                        if triage is None and openrouter_client.last_error:
                            ai_error = (
                                f"{ai_error or 'groq-none'}|openrouter:"
                                f"{openrouter_client.last_error}"
                            )
                    except OpenRouterQuotaExhaustedError as exc:
                        logger.warning("OpenRouter free quota exhausted: %s", exc)
                        ai_error = f"{ai_error or 'groq-none'}|openrouter-quota-exhausted"

                if triage is None or not triage.worth_pursuing or triage.risk_level == "high":
                    reason = ai_error if triage is None and ai_error else "ai-declined-or-high-risk"
                    store.upsert_issue(
                        issue_key=candidate.issue_key,
                        status=IssueStatus.REJECTED,
                        updated_at=candidate.updated_at.isoformat(),
                        source=candidate.source,
                        reward_usd=candidate.reward_usd,
                        feasibility_score=candidate.feasibility_score,
                        reason=reason,
                    )
                    continue

                try:
                    draft = build_draft_patch(
                        candidate=candidate,
                        triage=triage,
                        repo_dir=repo_dir,
                        drafts_dir=settings.drafts_dir,
                        max_files=scoring.thresholds.max_draft_files,
                        runtime_secrets=runtime_secrets,
                    )
                except (PatchBuildError, SecretLeakError) as exc:
                    logger.warning(
                        "Draft rejected for %s: %s",
                        candidate.issue_key,
                        redact_secrets(str(exc), runtime_secrets),
                    )
                    store.upsert_issue(
                        issue_key=candidate.issue_key,
                        status=IssueStatus.REJECTED,
                        updated_at=candidate.updated_at.isoformat(),
                        source=candidate.source,
                        reason="draft-safety-rejected",
                    )
                    continue

                patch_file = Path(draft.patch_path)
                meta_file = patch_file.with_suffix(".json")
                verification = verify_draft_repo(
                    repo_dir=repo_dir,
                    changed_files=draft.changed_files,
                    drafts_dir=settings.drafts_dir,
                    draft_files=[patch_file, meta_file],
                    gitleaks_config=gitleaks_cfg if gitleaks_cfg.exists() else None,
                    timeout_seconds=scoring.thresholds.verification_timeout_seconds,
                )
                draft.lint_passed = verification.lint_passed
                draft.tests_passed = verification.tests_passed
                draft.bandit_passed = verification.bandit_passed
                draft.typecheck_passed = verification.typecheck_passed
                draft.security_scan_passed = verification.security_scan_passed
                draft.links_passed = verification.links_passed
                draft.secret_scan_passed = verification.gitleaks_passed
                if not verification.gitleaks_passed:
                    patch_file.unlink(missing_ok=True)
                    meta_file.unlink(missing_ok=True)
                    store.upsert_issue(
                        issue_key=candidate.issue_key,
                        status=IssueStatus.REJECTED,
                        updated_at=candidate.updated_at.isoformat(),
                        source=candidate.source,
                        reason="gitleaks-blocked",
                    )
                    continue

                # Persist final verification outcomes back to draft metadata on disk.
                meta_file.write_text(
                    json.dumps(draft.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )

                payout_net = candidate.payout.network if candidate.payout else PayoutNetwork.UNKNOWN
                should_attach = bool(candidate.payout and candidate.payout.should_attach_wallet)
                approval, raw_nonce = store.register_pending_approval(
                    issue_key=candidate.issue_key,
                    issue_url=candidate.issue_url,
                    draft_path=draft.patch_path,
                    updated_at=candidate.updated_at.isoformat(),
                    payout_network=payout_net,
                    should_attach_wallet=should_attach,
                    source=candidate.source,
                    reward_usd=candidate.reward_usd,
                    feasibility_score=candidate.feasibility_score,
                )

                if tg_client is not None and settings.telegram_chat_id:
                    wallet_preview = (
                        settings.wallet_for_network(payout_net) if should_attach else None
                    )
                    card = format_approval_card(
                        candidate=candidate,
                        draft=draft,
                        wallet_preview=wallet_preview,
                        external_pr_enabled=settings.can_submit_external_pr,
                    )
                    try:
                        msg_id = tg_client.send_message(
                            chat_id=settings.telegram_chat_id,
                            text=card,
                            reply_markup=build_approval_keyboard(approval, raw_nonce),
                        )
                        approval.telegram_message_id = msg_id
                        cards_sent += 1
                    except TelegramAPIError as exc:
                        logger.warning("Failed to send Telegram card: %s", exc)
                        store.rollback_pending_approval(
                            approval.short_id, reason="telegram-send-failed"
                        )
                        patch_file.unlink(missing_ok=True)
                        meta_file.unlink(missing_ok=True)

        external_adapters = (
            TaskMarketAdapter(min_reward_usd=scoring.thresholds.min_reward_usd),
            TaskBountyAdapter(min_reward_usd=scoring.thresholds.min_reward_usd),
        )
        for adapter in external_adapters:
            result = adapter.discover(should_include=store.should_process_issue)
            source_raw[result.source_name] = result.raw_count
            source_skipped_seen[result.source_name] = result.skipped_seen
            source_passed[result.source_name] = len(result.candidates)
            raw_total += result.raw_count
            external_status[result.source_name] = result.error or f"ok:{len(result.candidates)}"
            for ext_cand in result.candidates[:5]:
                if tg_client is None or not settings.telegram_chat_id:
                    continue
                if external_cards_sent >= 5:
                    break
                ext_card = redact_secrets(format_external_deal_card(ext_cand), runtime_secrets)
                try:
                    assert_safe_for_output(
                        ext_card,
                        runtime_secrets=runtime_secrets,
                        context=f"external:{ext_cand.issue_key}",
                    )
                    tg_client.send_message(
                        chat_id=settings.telegram_chat_id,
                        text=ext_card,
                        reply_markup=build_external_deal_keyboard(ext_cand.issue_url),
                    )
                    store.upsert_issue(
                        issue_key=ext_cand.issue_key,
                        status=IssueStatus.SEEN,
                        updated_at=ext_cand.updated_at.isoformat(),
                        source=ext_cand.source,
                        reward_usd=ext_cand.reward_usd,
                        payout_network=(
                            ext_cand.payout.network if ext_cand.payout else PayoutNetwork.UNKNOWN
                        ),
                        reason="external-radar-sent",
                    )
                    cards_sent += 1
                    external_cards_sent += 1
                except (TelegramAPIError, SecretLeakError) as exc:
                    logger.warning("Skipping external card %s: %s", ext_cand.issue_key, exc)
    finally:
        should_send_summary = send_summary or (
            os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch"
        )
        remaining_groq = store.remaining_groq_requests(scoring.groq.max_requests_per_day)
        top_reasons = reason_counter.most_common(5)
        if should_send_summary and tg_client is not None and settings.telegram_chat_id:
            summary_text = format_scout_summary(
                raw_total=raw_total,
                passed_total=len(accepted),
                shortlisted_total=len(shortlist),
                cards_sent=cards_sent,
                source_raw=source_raw,
                source_passed=source_passed,
                source_skipped_seen=source_skipped_seen,
                top_reasons=top_reasons,
                rate_limited_sources=rate_limited_sources,
                groq_remaining_today=remaining_groq,
                external_pr_enabled=settings.can_submit_external_pr,
            )
            try:
                tg_client.send_message(
                    chat_id=settings.telegram_chat_id,
                    text=redact_secrets(summary_text, runtime_secrets),
                )
                summary_sent = True
            except TelegramAPIError as exc:
                logger.warning("Failed to send manual scout summary: %s", exc)
        if tg_client is not None:
            tg_client.close()
        if openrouter_client is not None:
            openrouter_client.close()
        remaining_openrouter = store.remaining_openrouter_requests(
            scoring.openrouter.max_requests_per_day
        )
        store.state.last_scout_run = datetime.now(UTC).isoformat()
        store.state.last_scout_summary = {
            "raw_total": raw_total,
            "passed_total": len(accepted),
            "shortlisted_total": len(shortlist),
            "cards_sent": cards_sent,
            "external_cards_sent": external_cards_sent,
            "external_status": external_status,
            "summary_sent": summary_sent,
            "source_raw": source_raw,
            "source_skipped_seen": source_skipped_seen,
            "source_passed": source_passed,
            "rate_limited_sources": rate_limited_sources,
            "top_reasons": {k: v for k, v in top_reasons},
            "groq_remaining_today": remaining_groq,
            "openrouter_remaining_today": remaining_openrouter,
        }
        store.save()

    return 0


def cmd_poll_approvals(settings: Settings) -> int:
    """Poll Telegram decisions; submit PR ONLY after explicit approval AND opt-in PAT."""
    store = StateStore(settings.state_path)
    store.load()

    if (
        not settings.has_telegram
        or settings.telegram_bot_token is None
        or not settings.telegram_chat_id
    ):
        logger.info("Telegram credentials not configured; skipping poll.")
        return 0

    prev_offset = store.state.telegram_offset
    with TelegramClient(settings.telegram_bot_token.get_secret_value()) as tg_client:
        decided = process_telegram_updates(
            client=tg_client,
            state_store=store,
            expected_chat_id=settings.telegram_chat_id,
        )

        for approval in decided:
            if approval.status == IssueStatus.IGNORED:
                patch_path = Path(approval.draft_path)
                patch_path.unlink(missing_ok=True)
                patch_path.with_suffix(".json").unlink(missing_ok=True)
                continue

            if approval.status == IssueStatus.APPROVED:
                result = submit_approved_pr(approval=approval, settings=settings)
                if result.submitted and result.pr_url:
                    store.mark_submitted(approval.short_id, result.pr_url)
                    msg = f"تم رفع الـ PR بنجاح بعد موافقتك:\n{approval.issue_key}\n{result.pr_url}"
                elif result.reason == "external-pr-disabled-awaiting-pat":
                    msg = (
                        f"تم حفظ موافقتك على {approval.issue_key}، "
                        "لكن الرفع الخارجي معطّل حالياً حتى إضافة BOUNTY_GITHUB_PAT "
                        "وتفعيل ENABLE_EXTERNAL_PR=true."
                    )
                else:
                    store.mark_failed(approval.short_id, result.reason)
                    msg = f"تعذر رفع الـ PR لـ {approval.issue_key}: {result.reason}"
                try:
                    tg_client.send_message(chat_id=settings.telegram_chat_id, text=msg)
                except TelegramAPIError as exc:
                    logger.warning("Failed to send decision follow-up: %s", exc)

    if decided or store.state.telegram_offset != prev_offset:
        store.state.last_poll_run = datetime.now(UTC).isoformat()
        store.save()
    else:
        logger.info("No new Telegram decisions; skipping state commit.")
    return 0


def cmd_submit_approved(settings: Settings) -> int:
    """Process previously APPROVED items once BOUNTY_GITHUB_PAT and ENABLE_EXTERNAL_PR are set."""
    store = StateStore(settings.state_path)
    state = store.load()
    if not settings.can_submit_external_pr:
        logger.info("External PR submission disabled; skipping submit-approved.")
        return 0

    approved = [a for a in state.pending_approvals.values() if a.status == IssueStatus.APPROVED]
    if not approved:
        logger.info("No APPROVED items pending submission.")
        return 0

    changed = False
    for approval in approved:
        result = submit_approved_pr(approval=approval, settings=settings)
        if result.submitted and result.pr_url:
            store.mark_submitted(approval.short_id, result.pr_url)
            changed = True
        elif result.reason != "external-pr-disabled-awaiting-pat":
            store.mark_failed(approval.short_id, result.reason)
            changed = True
    if changed:
        store.save()
    return 0


def cmd_cleanup(settings: Settings) -> int:
    """Remove old drafts and prune stale REJECTED records while preserving active approvals."""
    scoring = load_scoring_config(settings.scoring_path)
    store = StateStore(settings.state_path)
    state = store.load()
    protected: set[Path] = set()
    for approval in state.pending_approvals.values():
        if approval.status in {IssueStatus.PENDING_APPROVAL, IssueStatus.APPROVED}:
            patch_path = Path(approval.draft_path)
            protected.add(patch_path.resolve())
            protected.add(patch_path.with_suffix(".json").resolve())

    cutoff = datetime.now(UTC) - timedelta(days=scoring.schedule.draft_retention_days)
    removed = 0
    if settings.drafts_dir.exists():
        for file_path in settings.drafts_dir.iterdir():
            if not file_path.is_file() or file_path.name == ".gitkeep":
                continue
            if file_path.resolve() in protected:
                continue
            mtime = datetime.fromtimestamp(file_path.stat().st_mtime, tz=UTC)
            if mtime < cutoff:
                file_path.unlink(missing_ok=True)
                removed += 1

    pruned = store.prune_old_rejected(max_age_days=scoring.thresholds.max_issue_age_days + 30)
    if pruned > 0:
        store.save()
    logger.info(
        "Removed %d expired draft files and pruned %d old rejected records.", removed, pruned
    )
    return 0


def cmd_status(settings: Settings) -> int:
    """Print safe non-secret operational summary."""
    scoring = load_scoring_config(settings.scoring_path)
    store = StateStore(settings.state_path)
    state = store.load()
    remaining_groq = store.remaining_groq_requests(scoring.groq.max_requests_per_day)
    pending = sum(
        1 for a in state.pending_approvals.values() if a.status == IssueStatus.PENDING_APPROVAL
    )
    print(
        f"seen_issues={len(state.seen_issues)} "
        f"pending_approvals={pending} "
        f"groq_remaining_today={remaining_groq} "
        f"external_pr_enabled={settings.can_submit_external_pr}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and dispatch the requested subcommand."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(prog="bounty-bot")
    parser.add_argument(
        "command",
        choices=("scout", "poll-approvals", "submit-approved", "cleanup", "status"),
        help="Workflow command to execute",
    )
    parser.add_argument(
        "--send-summary",
        action="store_true",
        help="Send a statistical run summary message to Telegram even if 0 cards were found",
    )
    args = parser.parse_args(argv)
    settings = Settings.from_env()

    if args.command == "scout":
        return cmd_scout(settings, send_summary=args.send_summary)
    if args.command == "poll-approvals":
        return cmd_poll_approvals(settings)
    if args.command == "submit-approved":
        return cmd_submit_approved(settings)
    if args.command == "cleanup":
        return cmd_cleanup(settings)
    return cmd_status(settings)


if __name__ == "__main__":
    sys.exit(main())
