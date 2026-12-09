"""Run Semgrep and turn its JSON into Findings."""

from __future__ import annotations

import fnmatch
import json
import os
import shutil
import subprocess

from .models import Finding

DEFAULT_CONFIGS = ["p/security-audit", "p/secrets", "p/owasp-top-ten"]
SEMGREP_SEVERITY = {"ERROR": "high", "CRITICAL": "high", "HIGH": "high",
                    "WARNING": "medium", "MEDIUM": "medium",
                    "INFO": "low", "LOW": "low"}
CHUNK = 400  # files per semgrep invocation, keeps argv well under OS limits


class ScanError(RuntimeError):
    pass


def _read_lines(root: str, rel_path: str) -> list[str]:
    try:
        with open(os.path.join(root, rel_path), encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def parse_semgrep_json(data: dict, root: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple] = set()
    file_cache: dict[str, list[str]] = {}
    for r in data.get("results", []):
        path = os.path.relpath(os.path.join(root, r["path"]), root).replace(os.sep, "/")
        start, end = r["start"]["line"], r["end"]["line"]
        key = (r["check_id"], path, start)
        if key in seen:
            continue
        seen.add(key)
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        # Semgrep's extra.lines says "requires login" for logged-out users: read the file.
        lines = file_cache.setdefault(path, _read_lines(root, path))
        code = "\n".join(lines[start - 1:end])
        cwe = meta.get("cwe", [])
        findings.append(Finding(
            rule_id=r["check_id"],
            path=path,
            start_line=start,
            end_line=end,
            severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "low"),
            message=" ".join(str(extra.get("message", "")).split()),
            code=code,
            cwe=[cwe] if isinstance(cwe, str) else list(cwe),
        ))
    findings.sort(key=lambda f: (f.path, f.start_line, f.rule_id))
    return findings


def run_semgrep(root: str, targets: list[str] | None, configs: list[str],
                timeout: int = 900) -> list[Finding]:
    """Scan `targets` (paths relative to root) or, when None, the whole root."""
    exe = shutil.which("semgrep")
    if not exe:
        raise ScanError("semgrep is not installed: pip install semgrep")
    if targets is not None and not targets:
        return []
    batches = [targets[i:i + CHUNK] for i in range(0, len(targets), CHUNK)] if targets else [["."]]
    merged: dict = {"results": []}
    for batch in batches:
        cmd = [exe, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check"]
        for c in configs:
            cmd += ["--config", c]
        cmd += ["--", *batch]
        proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=timeout)
        if proc.returncode not in (0, 1):
            raise ScanError(f"semgrep exited {proc.returncode}: {proc.stderr.strip()[-2000:]}")
        try:
            merged["results"] += json.loads(proc.stdout).get("results", [])
        except json.JSONDecodeError as e:
            raise ScanError(f"could not parse semgrep output: {e}") from e
    return parse_semgrep_json(merged, root)


def filter_to_changes(findings: list[Finding], changed: dict[str, set[int]]) -> list[Finding]:
    """Keep findings that touch at least one added line."""
    return [f for f in findings
            if any(n in changed.get(f.path, ()) for n in range(f.start_line, f.end_line + 1))]


def load_ignore_patterns(root: str, ref: str | None = None) -> list[str]:
    """Patterns from .semgrepignore. Semgrep skips that file for targets passed by name,
    which is how changed files are passed, so Anzen applies it itself.

    With `ref`, the file is read as of that commit: a pull request must not be able to
    exclude its own code by editing .semgrepignore.
    """
    if ref:
        proc = subprocess.run(["git", "show", f"{ref}:.semgrepignore"], cwd=root,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            return []
        lines = [ln.strip() for ln in proc.stdout.splitlines()]
    else:
        try:
            with open(os.path.join(root, ".semgrepignore"), encoding="utf-8") as f:
                lines = [ln.strip() for ln in f]
        except OSError:
            return []
    return [ln for ln in lines if ln and not ln.startswith(("#", "!", ":"))]


def is_ignored(path: str, patterns: list[str]) -> bool:
    for pat in patterns:
        anchored = pat.startswith("/")
        pat = pat.strip("/") if pat.endswith("/") else pat.lstrip("/")
        if not pat:
            continue
        parts = path.split("/")
        if pat in parts[:-1] and not anchored and "/" not in pat:
            return True  # directory name anywhere in the path
        if path == pat or path.startswith(pat + "/"):
            return True
        if fnmatch.fnmatch(path, pat) or (not anchored and fnmatch.fnmatch(parts[-1], pat)):
            return True
    return False
