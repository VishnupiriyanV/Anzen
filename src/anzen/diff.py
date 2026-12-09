"""Which lines did a change add? Parsed from `git diff --unified=0`."""

from __future__ import annotations

import re
import subprocess

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_unified_diff(diff_text: str) -> dict[str, set[int]]:
    """Map each file to the line numbers (new side) the diff adds or changes."""
    changed: dict[str, set[int]] = {}
    current: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current = None  # file deleted
            else:
                current = target[2:] if target.startswith("b/") else target
                changed.setdefault(current, set())
            continue
        if current is None:
            continue
        m = HUNK_RE.match(line)
        if m:
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            changed[current].update(range(start, start + count))
    return {path: lines for path, lines in changed.items() if lines}


def changed_lines(repo: str, base: str, head: str = "HEAD") -> dict[str, set[int]]:
    """Lines added between the merge base of `base` and `head`."""
    out = subprocess.run(
        ["git", "diff", "--unified=0", "--no-color", "--no-ext-diff", f"{base}...{head}"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return parse_unified_diff(out.stdout)
