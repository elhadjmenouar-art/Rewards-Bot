"""Token-efficient, secret-safe context packer with tree-sitter/AST repo-map indexing."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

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

_CODE_SUFFIXES: frozenset[str] = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs"})
_SECRET_NAME_RE = re.compile(r"(\.env|secret|credential|id_rsa|\.pem$|\.key$)", re.IGNORECASE)
_PATH_MENTION_RE = re.compile(r"[\w./-]+\.(?:py|ts|tsx|js|jsx|md|mdx|yaml|yml|toml|json)")

_JS_TS_SYMBOL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?:(function|class|interface|type)\s+([A-Za-z_]\w*)"
    r"|(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>)",
    re.MULTILINE,
)

# Optional tree-sitter parsers (gracefully falls back to ast/regex if unavailable).
_TS_NODE_KINDS: frozenset[str] = frozenset(
    {
        "class_definition",
        "function_definition",
        "class_declaration",
        "function_declaration",
        "method_definition",
        "interface_declaration",
        "type_alias_declaration",
    }
)


def _is_safe_text_file(rel_path: Path) -> bool:
    if any(part in _SKIP_DIRS for part in rel_path.parts):
        return False
    name = rel_path.name
    if name in _SKIP_FILENAMES or name.startswith(".env"):
        return False
    if _SECRET_NAME_RE.search(str(rel_path)):
        return False
    return rel_path.suffix.lower() in _ALLOWED_SUFFIXES


def _try_tree_sitter_symbols(source: bytes, suffix: str) -> list[str] | None:
    """Extract declaration signatures via tree-sitter when grammars are installed."""
    try:
        from tree_sitter import Language, Parser

        lang_ptr: Any = None
        if suffix == ".py":
            import tree_sitter_python

            lang_ptr = tree_sitter_python.language()
        elif suffix in {".js", ".jsx", ".mjs"}:
            import tree_sitter_javascript

            lang_ptr = tree_sitter_javascript.language()
        elif suffix == ".ts":
            import tree_sitter_typescript

            lang_ptr = tree_sitter_typescript.language_typescript()
        elif suffix == ".tsx":
            import tree_sitter_typescript

            lang_ptr = tree_sitter_typescript.language_tsx()
        else:
            return None

        parser = Parser(Language(lang_ptr))
        tree = parser.parse(source)
    except Exception:
        return None

    symbols: list[str] = []

    def walk(node: Any, prefix: str = "") -> None:
        if node.type in _TS_NODE_KINDS:
            name_node = node.child_by_field_name("name")
            if name_node is not None and name_node.text:
                name = name_node.text.decode("utf-8", errors="ignore")
                line = node.start_point[0] + 1
                label = f"{prefix}{name}" if prefix else name
                kind = node.type.replace("_definition", "").replace("_declaration", "")
                symbols.append(f"L{line} {kind} {label}")
                if node.type in {"class_definition", "class_declaration"}:
                    for child in node.children:
                        walk(child, prefix=f"{label}.")
                    return
        elif node.type == "lexical_declaration":
            for child in node.children:
                if child.type == "variable_declarator":
                    name_node = child.child_by_field_name("name")
                    value_node = child.child_by_field_name("value")
                    if (
                        name_node is not None
                        and value_node is not None
                        and value_node.type == "arrow_function"
                    ):
                        name = name_node.text.decode("utf-8", errors="ignore")
                        line = child.start_point[0] + 1
                        symbols.append(f"L{line} fn {name}")
            return

        for child in node.children:
            walk(child, prefix=prefix)

    walk(tree.root_node)
    return symbols


def _fallback_symbols(text: str, suffix: str) -> list[str]:
    """Extract symbols via stdlib `ast` (Python) or regex (JS/TS) when tree-sitter is absent."""
    symbols: list[str] = []
    if suffix == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return symbols
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                symbols.append(f"L{node.lineno} class {node.name}")
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        symbols.append(f"L{item.lineno} method {node.name}.{item.name}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbols.append(f"L{node.lineno} def {node.name}")
    elif suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
        for match in _JS_TS_SYMBOL_RE.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            kind = match.group(1) or "fn"
            name = match.group(2) or match.group(3)
            if name:
                symbols.append(f"L{line} {kind} {name}")
    return symbols


def extract_file_symbols(path: Path, *, max_symbols: int = 20) -> list[str]:
    """Return compact declaration list for a source file using tree-sitter with safe fallback."""
    suffix = path.suffix.lower()
    if suffix not in _CODE_SUFFIXES:
        return []
    try:
        raw = path.read_bytes()
    except OSError:
        return []

    if len(raw) > 200_000:
        return []

    symbols = _try_tree_sitter_symbols(raw, suffix)
    if symbols is None:
        symbols = _fallback_symbols(raw.decode("utf-8", errors="ignore"), suffix)
    return symbols[:max_symbols]


def build_repo_map(
    repo_dir: Path,
    *,
    max_chars: int = 2200,
    max_files: int = 60,
    runtime_secrets: dict[str, str] | None = None,
) -> str:
    """Build a compact token-efficient symbol index across safe Python/TS/JS files."""
    if not repo_dir.exists() or max_chars <= 0:
        return ""

    code_files: list[tuple[str, Path]] = []
    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_dir)
        if not _is_safe_text_file(rel) or rel.suffix.lower() not in _CODE_SUFFIXES:
            continue
        code_files.append((rel.as_posix(), path))

    code_files.sort(key=lambda item: (len(item[0]), item[0]))

    lines: list[str] = []
    used = 0
    for rel_str, path in code_files[:max_files]:
        symbols = extract_file_symbols(path)
        if not symbols:
            continue
        entry = f"{rel_str}: " + ", ".join(symbols)
        safe_entry = redact_secrets(entry, runtime_secrets=runtime_secrets)
        if used + len(safe_entry) + 1 > max_chars and lines:
            break
        lines.append(safe_entry)
        used += len(safe_entry) + 1

    return "\n".join(lines)


def pack_issue_context(
    repo_dir: Path,
    *,
    issue_title: str,
    issue_body: str,
    max_chars: int = 12000,
    max_file_chars: int = 3500,
    include_repo_map: bool = True,
    runtime_secrets: dict[str, str] | None = None,
) -> tuple[str, list[str]]:
    """Select and redact repo-map + the most relevant repository files under `max_chars`.

    Returns (packed_context_text, included_relative_paths).
    """
    if not repo_dir.exists():
        return "", []

    chunks: list[str] = []
    included: list[str] = []
    used = 0

    if include_repo_map:
        map_budget = min(2200, max(500, max_chars // 4))
        repo_map = build_repo_map(repo_dir, max_chars=map_budget, runtime_secrets=runtime_secrets)
        if repo_map:
            map_block = f"### REPO MAP\n```\n{repo_map}\n```\n"
            chunks.append(map_block)
            used += len(map_block)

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
        if used + len(block) > max_chars and included:
            break
        chunks.append(block)
        included.append(rel_str)
        used += len(block)

    return "\n".join(chunks), included
