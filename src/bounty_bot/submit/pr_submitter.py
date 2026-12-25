"""Human-approved external PR submitter (double-locked OFF until PAT + flag are set)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from github import Auth, Github, GithubException

from bounty_bot.config import Settings
from bounty_bot.models import DraftPR, IssueStatus, PendingApproval
from bounty_bot.security.secret_guard import SecretLeakError, assert_safe_for_output


@dataclass(frozen=True)
class SubmissionResult:
    """Result of attempting to submit an approved PR."""

    submitted: bool
    reason: str
    pr_url: str | None = None


def _parse_issue_key(issue_key: str) -> tuple[str, int]:
    repo_full_name, num_str = issue_key.rsplit("#", 1)
    return repo_full_name, int(num_str)


def _wait_for_fork_ready(gh: Github, fork_full_name: str, *, timeout_seconds: int = 20) -> bool:
    """Poll briefly until GitHub finishes asynchronous fork creation."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            fork_repo = gh.get_repo(fork_full_name)
            if fork_repo.default_branch:
                return True
        except GithubException:
            pass
        time.sleep(2)
    return False


def _load_draft(approval: PendingApproval) -> DraftPR:
    patch_path = Path(approval.draft_path)
    meta_path = patch_path.with_suffix(".json")
    if not patch_path.exists() or not meta_path.exists():
        msg = f"Draft files missing for {approval.issue_key}"
        raise FileNotFoundError(msg)
    return DraftPR.model_validate(json.loads(meta_path.read_text(encoding="utf-8")))


def _build_pr_body(
    *,
    draft: DraftPR,
    issue_number: int,
    approval: PendingApproval,
    wallet_address: str | None,
) -> str:
    lines = [
        draft.pr_body.strip(),
        "",
        f"Closes #{issue_number}",
    ]
    if approval.should_attach_wallet and wallet_address:
        lines.extend(
            [
                "",
                "### Payout Network",
                f"- Network: `{approval.payout_network.value}`",
                f"- Address: `{wallet_address}`",
            ]
        )
    return "\n".join(lines).strip()


def _run_git(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git")
    if git_bin is None:
        msg = "git executable not found on PATH"
        raise FileNotFoundError(msg)
    return subprocess.run(  # noqa: S603
        [git_bin, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=True,
    )


def submit_approved_pr(
    *,
    approval: PendingApproval,
    settings: Settings,
) -> SubmissionResult:
    """Submit a PR on an external repo ONLY after explicit approval and opt-in PAT config."""
    # Gate 1: Must hold explicit Telegram human approval.
    if approval.status != IssueStatus.APPROVED:
        return SubmissionResult(False, f"approval-required:{approval.status}")

    # Gate 2: Double-locked OFF until ENABLE_EXTERNAL_PR=true AND BOUNTY_GITHUB_PAT is set.
    if not settings.can_submit_external_pr or settings.bounty_github_pat is None:
        return SubmissionResult(False, "external-pr-disabled-awaiting-pat")

    repo_full_name, issue_number = _parse_issue_key(approval.issue_key)

    try:
        draft = _load_draft(approval)
    except (OSError, ValueError) as exc:
        return SubmissionResult(False, f"draft-load-error:{exc}")

    patch_text = Path(draft.patch_path).read_bytes().decode("utf-8")
    if not patch_text.strip():
        return SubmissionResult(False, "empty-patch")

    # Gate 3: Resolve at most ONE exact network-matched wallet address.
    wallet_address: str | None = None
    allow_wallets: frozenset[str] = frozenset()
    if approval.should_attach_wallet:
        wallet_address = settings.wallet_for_network(approval.payout_network)
        if wallet_address:
            allow_wallets = frozenset({wallet_address})

    pr_body = _build_pr_body(
        draft=draft,
        issue_number=issue_number,
        approval=approval,
        wallet_address=wallet_address,
    )

    # Gate 4: Fail-closed secret check on patch, title, and body before pushing anywhere.
    runtime_secrets = settings.runtime_secret_values()
    try:
        assert_safe_for_output(patch_text, runtime_secrets=runtime_secrets, context="pr-patch")
        assert_safe_for_output(draft.pr_title, runtime_secrets=runtime_secrets, context="pr-title")
        assert_safe_for_output(
            pr_body,
            runtime_secrets=runtime_secrets,
            allow_exact_wallets=allow_wallets,
            context="pr-body",
        )
    except SecretLeakError as exc:
        return SubmissionResult(False, f"secret-check-failed:{exc}")

    pat = settings.bounty_github_pat.get_secret_value()
    gh = Github(auth=Auth.Token(pat), retry=1)
    try:
        upstream = gh.get_repo(repo_full_name)
        issue = upstream.get_issue(issue_number)
        if issue.pull_request is not None:
            return SubmissionResult(False, "issue-is-pull-request")
        if issue.state != "open":
            return SubmissionResult(False, "issue-no-longer-open")
        if issue.assignees:
            return SubmissionResult(False, "issue-now-assigned")

        fork = gh.get_user().create_fork(upstream)
        if not _wait_for_fork_ready(gh, fork.full_name, timeout_seconds=20):
            return SubmissionResult(False, "fork-not-ready")

        base_branch = upstream.default_branch
        branch_name = draft.branch_name

        with tempfile.TemporaryDirectory(prefix="bounty_submit_") as tmp_dir:
            repo_dir = Path(tmp_dir) / "repo"
            git_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": tmp_dir,
                "GIT_TERMINAL_PROMPT": "0",
            }
            clone_url = f"https://github.com/{repo_full_name}.git"
            _run_git(
                ["clone", "--depth", "1", "-b", base_branch, clone_url, str(repo_dir)],
                Path(tmp_dir),
                git_env,
            )
            _run_git(["checkout", "-b", branch_name], repo_dir, git_env)

            patch_file = Path(tmp_dir) / "fix.patch"
            patch_file.write_text(patch_text, encoding="utf-8", newline="")
            _run_git(["apply", "--check", str(patch_file)], repo_dir, git_env)
            _run_git(["apply", str(patch_file)], repo_dir, git_env)

            _run_git(["config", "user.name", "bounty-scout-bot"], repo_dir, git_env)
            _run_git(
                ["config", "user.email", "noreply@users.noreply.github.com"], repo_dir, git_env
            )
            _run_git(["add", "-A"], repo_dir, git_env)
            _run_git(["commit", "-m", draft.pr_title], repo_dir, git_env)

            basic = base64.b64encode(f"x-access-token:{pat}".encode()).decode("ascii")
            fork_push_url = f"https://github.com/{fork.full_name}.git"
            _run_git(["remote", "add", "fork", fork_push_url], repo_dir, git_env)
            _run_git(
                [
                    "-c",
                    f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}",
                    "push",
                    "-u",
                    "fork",
                    f"HEAD:{branch_name}",
                ],
                repo_dir,
                git_env,
            )

        head_ref = f"{fork.owner.login}:{branch_name}"
        pr = upstream.create_pull(
            title=draft.pr_title,
            body=pr_body,
            head=head_ref,
            base=base_branch,
        )
        return SubmissionResult(True, "submitted", pr_url=pr.html_url)
    except (GithubException, subprocess.SubprocessError, OSError) as exc:
        return SubmissionResult(False, f"submit-error:{type(exc).__name__}")
