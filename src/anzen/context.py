"""Collect the code around a finding so the model can follow data flow."""

from __future__ import annotations

import ast
import os

from .hardening import helper_sources, mask_strings, prepare_for_finding
from .models import Finding

MAX_FUNCTION_LINES = 150
WINDOW = 30


def _number(lines: list[str], start: int, end: int, flag: range) -> list[str]:
    out = []
    for n in range(start, end + 1):
        mark = ">>" if n in flag else "  "
        out.append(f"{mark}{n:5d} | {lines[n - 1]}")
    return out


def _python_scope(source: str, line: int) -> tuple[list[tuple[int, int]], tuple[int, int] | None]:
    """Import line ranges, and the innermost function enclosing `line` (if any)."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return [], None
    imports = [(n.lineno, n.end_lineno or n.lineno) for n in tree.body
               if isinstance(n, (ast.Import, ast.ImportFrom))]
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            end = node.end_lineno or node.lineno
            if start <= line <= end and (best is None or start >= best[0]):
                best = (start, end)
    return imports, best


def build_context(root: str, finding: Finding, mask_except: set[int] | None = None) -> str:
    """Numbered source around the finding. With mask_except, string literals are hidden
    except on those lines (Python only)."""
    try:
        with open(os.path.join(root, finding.path), encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return finding.code
    # no comments, docstrings, hidden text, or bodies of functions nothing calls
    source = prepare_for_finding(root, finding.path, raw, set(range(finding.start_line, finding.end_line + 1)))
    masking = mask_except is not None and finding.path.endswith(".py")
    if masking:
        source = mask_strings(source, mask_except)
    lines = source.splitlines()
    if not lines:
        return finding.code
    flag = range(finding.start_line, finding.end_line + 1)
    parts: list[str] = []

    span = None
    if finding.path.endswith(".py"):
        imports, func = _python_scope(source, finding.start_line)
        for a, b in imports[:40]:
            parts += _number(lines, a, b, flag)
        if parts:
            parts.append("   ...")
        if func and func[1] - func[0] < MAX_FUNCTION_LINES:
            span = func
    if span is None:
        span = (max(1, finding.start_line - WINDOW), min(len(lines), finding.end_line + WINDOW))
    parts += _number(lines, span[0], min(span[1], len(lines)), flag)
    if finding.path.endswith(".py"):
        # Show the code of project helpers the function calls, so a "sanitizer" is judged
        # by what it does rather than by its name.
        for name, rel, a, b, src in helper_sources(root, finding.path, source, span):
            parts.append(f"   --- {rel} (defines {name}) ---")
            parts += _number((mask_strings(src, set()) if masking else src).splitlines(),
                             a, b, range(0))
    return "\n".join(parts)
