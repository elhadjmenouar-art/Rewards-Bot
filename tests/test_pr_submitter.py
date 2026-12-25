"""Tests guaranteeing submit_approved_pr stays double-locked OFF without approval & PAT."""

from __future__ import annotations

from pydantic import SecretStr

from bounty_bot.config import Settings
from bounty_bot.models import IssueStatus, PayoutNetwork, PendingApproval
from bounty_bot.state_store import hash_nonce
from bounty_bot.submit.pr_submitter import submit_approved_pr


def test_submit_refuses_unapproved_item() -> None:
    approval = PendingApproval(
        short_id="a1b2c3d4",
        nonce_hash=hash_nonce("0123456789ab"),
        issue_key="org/repo#1",
        issue_url="https://github.com/org/repo/issues/1",
        draft_path="drafts/org_repo_1.patch",
        payout_network=PayoutNetwork.UNKNOWN,
        status=IssueStatus.PENDING_APPROVAL,
    )
    settings = Settings(
        bounty_github_pat=SecretStr("ghp_dummy_pat_value_1234567890"),
        enable_external_pr=True,
    )
    res = submit_approved_pr(approval=approval, settings=settings)
    assert res.submitted is False
    assert res.reason.startswith("approval-required")


def test_submit_stays_disabled_without_pat_or_opt_in() -> None:
    approval = PendingApproval(
        short_id="a1b2c3d4",
        nonce_hash=hash_nonce("0123456789ab"),
        issue_key="org/repo#1",
        issue_url="https://github.com/org/repo/issues/1",
        draft_path="drafts/org_repo_1.patch",
        payout_network=PayoutNetwork.POLYGON,
        status=IssueStatus.APPROVED,
    )
    res_no_pat = submit_approved_pr(approval=approval, settings=Settings())
    assert res_no_pat.submitted is False
    assert res_no_pat.reason == "external-pr-disabled-awaiting-pat"

    res_flag_off = submit_approved_pr(
        approval=approval,
        settings=Settings(
            bounty_github_pat=SecretStr("ghp_dummy_pat_value_1234567890"),
            enable_external_pr=False,
        ),
    )
    assert res_flag_off.submitted is False
    assert res_flag_off.reason == "external-pr-disabled-awaiting-pat"


def test_submit_rejects_pull_request_target(tmp_path: object) -> None:
    import json
    from pathlib import Path
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch

    from bounty_bot.models import DraftPR

    base = Path(str(tmp_path))
    patch_file = base / "org_repo_5.patch"
    meta_file = base / "org_repo_5.json"
    patch_file.write_text("--- a/x.py\n+++ b/x.py\n", encoding="utf-8")
    draft = DraftPR(
        issue_key="org/repo#5",
        branch_name="fix/issue-5",
        pr_title="fix: x",
        pr_body="body",
        changed_files=["x.py"],
        patch_path=str(patch_file),
        secret_scan_passed=True,
    )
    meta_file.write_text(json.dumps(draft.model_dump(mode="json")), encoding="utf-8")

    approval = PendingApproval(
        short_id="a1b2c3d4",
        nonce_hash=hash_nonce("0123456789ab"),
        issue_key="org/repo#5",
        issue_url="https://github.com/org/repo/issues/5",
        draft_path=str(patch_file),
        payout_network=PayoutNetwork.BASE,
        status=IssueStatus.APPROVED,
    )
    settings = Settings(
        bounty_github_pat=SecretStr("ghp_dummy_pat_value_1234567890"),
        enable_external_pr=True,
    )
    fake_issue = SimpleNamespace(pull_request={"url": "https://..."}, state="open", assignees=[])
    fake_upstream = SimpleNamespace(get_issue=MagicMock(return_value=fake_issue))
    fake_gh = SimpleNamespace(get_repo=MagicMock(return_value=fake_upstream))

    with patch("bounty_bot.submit.pr_submitter.Github", return_value=fake_gh):
        res = submit_approved_pr(approval=approval, settings=settings)

    assert res.submitted is False
    assert res.reason == "issue-is-pull-request"
