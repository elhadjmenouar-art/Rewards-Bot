"""Tests for secret-safe context packing and path-traversal protection in patch_builder."""

from __future__ import annotations

from pathlib import Path

import pytest

from bounty_bot.ai.context_packer import pack_issue_context
from bounty_bot.prep.patch_builder import PatchBuildError, validate_edit_path


def test_context_packer_skips_secrets_and_prioritizes_mentioned(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("GROQ_API_KEY=gsk_" + "A" * 28, encoding="utf-8")
    (tmp_path / "src").mkdir()
    target = tmp_path / "src" / "parser.py"
    target.write_text("def parse():\n    return 1\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")

    fake_key = "gsk_" + "Z" * 28
    (tmp_path / "notes.md").write_text(f"leak={fake_key}\n", encoding="utf-8")

    packed, included = pack_issue_context(
        tmp_path,
        issue_title="Fix src/parser.py",
        issue_body="Bug inside src/parser.py",
        runtime_secrets={"GROQ_API_KEY": fake_key},
    )

    assert ".env" not in included
    assert included[0] == "src/parser.py"
    assert fake_key not in packed
    assert "[REDACTED:GROQ_API_KEY]" in packed


def test_validate_edit_path_blocks_traversal_and_workflows() -> None:
    assert validate_edit_path("src/app.py").as_posix() == "src/app.py"

    for bad in ("../etc/passwd", "/abs/path.py", ".git/config", ".github/workflows/ci.yml"):
        with pytest.raises(PatchBuildError):
            validate_edit_path(bad)


def test_build_repo_map_extracts_python_and_ts_symbols(tmp_path: Path) -> None:
    from bounty_bot.ai.context_packer import build_repo_map

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "math_utils.py").write_text(
        "class Calc:\n    def add(self, a: int, b: int) -> int:\n        return a + b\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "helper.ts").write_text(
        "export function formatAmount(v: number): string { return String(v); }\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("SECRET=abc\n", encoding="utf-8")

    repo_map = build_repo_map(tmp_path, max_chars=1000)
    assert "src/math_utils.py" in repo_map
    assert "Calc" in repo_map
    assert "add" in repo_map
    assert "src/helper.ts" in repo_map
    assert "formatAmount" in repo_map
    assert ".env" not in repo_map
