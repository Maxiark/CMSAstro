#!/usr/bin/env python3
"""Generate docs/knowledge_base.md and docs/call_graph.mmd directly from Python AST."""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
DOCS_DIR = REPO_ROOT / "docs"
KB_FILE = DOCS_DIR / "knowledge_base.md"
GRAPH_FILE = DOCS_DIR / "call_graph.mmd"


def format_args(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Format function parameter names and annotations into a readable signature."""
    parts: list[str] = []
    for arg in node.args.args:
        ann = f": {ast.unparse(arg.annotation)}" if arg.annotation else ""
        parts.append(f"{arg.arg}{ann}")
    ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    return f"({', '.join(parts)}){ret}"


def collect_docs() -> tuple[str, str, list[str]]:
    """Walk src/ Python files, extract classes/functions/imports, and check docstring presence."""
    kb_lines = [
        "# Библиотека знаний (Auto-Generated from AST)",
        "",
        "Файл генерируется автоматически скриптом `scripts/build_kb.py`. Не редактируйте вручную.",
        "",
    ]
    edges: set[tuple[str, str]] = set()
    missing_docs: list[str] = []

    for py_file in sorted(SRC_DIR.rglob("*.py")):
        rel = py_file.relative_to(REPO_ROOT).as_posix()
        mod_name = rel[:-3].replace("/", ".")
        tree = ast.parse(py_file.read_text("utf-8"), filename=rel)
        mod_doc = ast.get_docstring(tree) or ""

        kb_lines.append(f"## `{rel}`")
        if mod_doc:
            kb_lines.append(f"{mod_doc.splitlines()[0]}")
        kb_lines.append("")

        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
                edges.add((mod_name, node.module))
            elif isinstance(node, ast.ClassDef):
                doc = ast.get_docstring(node)
                if not doc:
                    missing_docs.append(f"{rel}:{node.lineno} class {node.name}")
                summary = (doc or "MISSING DOCSTRING").splitlines()[0]
                kb_lines.append(f"- **class `{node.name}`** — {summary}")
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not item.name.startswith("_"):
                        mdoc = ast.get_docstring(item)
                        if not mdoc:
                            missing_docs.append(f"{rel}:{item.lineno} {node.name}.{item.name}")
                        msum = (mdoc or "MISSING DOCSTRING").splitlines()[0]
                        kb_lines.append(f"  - `{item.name}{format_args(item)}` — {msum}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                doc = ast.get_docstring(node)
                if not doc:
                    missing_docs.append(f"{rel}:{node.lineno} def {node.name}")
                summary = (doc or "MISSING DOCSTRING").splitlines()[0]
                kb_lines.append(f"- **`{node.name}{format_args(node)}`** — {summary}")
        kb_lines.append("")

    graph_lines = ["graph LR"]
    if edges:
        for src_m, dst_m in sorted(edges):
            s_id = src_m.replace(".", "_")
            d_id = dst_m.replace(".", "_")
            graph_lines.append(f'  {s_id}["{src_m}"] --> {d_id}["{dst_m}"]')
    else:
        graph_lines.append('  src_core["src.core"]')
        graph_lines.append('  src_drivers["src.drivers"]')
        graph_lines.append('  src_modules["src.modules"]')

    nl = chr(10)
    return nl.join(kb_lines).strip() + nl, nl.join(graph_lines) + nl, missing_docs


def main() -> int:
    """Write or verify docs/knowledge_base.md and docs/call_graph.mmd."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if docs are stale or docstrings missing.")
    args = parser.parse_args()

    kb_text, graph_text, missing = collect_docs()
    if missing:
        for m in missing:
            print(f"MISSING DOCSTRING: {m}", file=sys.stderr)
        return 1

    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    if args.check:
        if not KB_FILE.exists() or KB_FILE.read_text("utf-8") != kb_text:
            print("ERROR: docs/knowledge_base.md is out of date. Run scripts/build_kb.py.", file=sys.stderr)
            return 1
        if not GRAPH_FILE.exists() or GRAPH_FILE.read_text("utf-8") != graph_text:
            print("ERROR: docs/call_graph.mmd is out of date. Run scripts/build_kb.py.", file=sys.stderr)
            return 1
        print("OK: Knowledge Base and Call Graph are up to date.")
        return 0

    KB_FILE.write_text(kb_text, encoding="utf-8")
    GRAPH_FILE.write_text(graph_text, encoding="utf-8")
    print(f"Generated {KB_FILE.relative_to(REPO_ROOT)} and {GRAPH_FILE.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
