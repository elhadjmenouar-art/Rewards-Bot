"""Token-efficient, secret-safe context packer for Groq prompts."""

from __future__ import annotations

import re
from pathlib import Path

from bounty_bot.security.secret_guard import redact_secrets

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".next",
        "coverage",
    }
)

_SKIP_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "uv.lock",
        "poetry.lock",
    }
)

_ALLOWED_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".md", ".mdx", ".toml", ".yaml", ".yml", ".json"}
)

_SECRET_NAME_RE = re.compile(r"(\.env|secret|credential|id_rsa|\.pem$|\.key$)", re.IGNORECASE)
_PATH_MENTION_RE = re.compile(r"[\w./-]+\.(?:py|ts|tsx|js|jsx|md|mdx|yaml|yml|toml|json)")


def _is_safe_text_file(rel_path: Path) -> bool:
    if any(part in _SKIP_DIRS for part in rel_path.parts):
        return False
    name = rel_path.name
    if name in _SKIP_FILENAMES or name.startswith(".env"):
        return False
    if _SECRET_NAME_RE.search(str(rel_path)):
        return False
    return rel_path.suffix.lower() in _ALLOWED_SUFFIXES


def pack_issue_context(
    repo_dir: Path,
    *,
    issue_title: str,
    issue_body: str,
    max_chars: int = 18000,
    max_file_chars: int = 4000,
    runtime_secrets: dict[str, str] | None = None,
) -> tuple[str, list[str]]:
    """Select and redact only the most relevant repository files under `max_chars`.

    Returns (packed_context_text, included_relative_paths).
    """
    if not repo_dir.exists():
        return "", []

    mentioned = {m.lstrip("./") for m in _PATH_MENTION_RE.findall(f"{issue_title}\n{issue_body}")}
    all_files: list[tuple[int, str, Path]] = []

    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_dir)
        if not _is_safe_text_file(rel):
            continue
        rel_str = rel.as_posix()

        # Priority: explicitly mentioned files > README/contributing > tests > source files.
        lower = rel_str.lower()
        if rel_str in mentioned or path.name in mentioned:
            priority = 0
        elif lower in {"readme.md", "contributing.md", "pyproject.toml", "package.json"}:
            priority = 1
        elif "test" in lower or lower.startswith("docs/"):
            priority = 2
        else:
            priority = 3
        all_files.append((priority, rel_str, path))

    all_files.sort(key=lambda item: (item[0], len(item[1]), item[1]))

    chunks: list[str] = []
    included: list[str] = []
    used = 0

    for _, rel_str, path in all_files:
        if used >= max_chars:
            break
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(content) > max_file_chars:
            content = content[:max_file_chars] + "\n# ... [TRUNCATED]\n"

        safe_content = redact_secrets(content, runtime_secrets=runtime_secrets)
        block = f"### FILE: {rel_str}\n```\n{safe_content}\n```\n"
        if used + len(block) > max_chars and chunks:
            break
        chunks.append(block)
        included.append(rel_str)
        used += len(block)

    return "\n".join(chunks), included
