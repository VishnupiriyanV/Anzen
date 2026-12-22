"""Shared helpers for the benchmark scripts."""

from __future__ import annotations

import csv
import dataclasses
import hashlib
import json
import glob
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.environ.get("ANZEN_SRC") or os.path.join(os.path.dirname(__file__), "..", "src"))

from anzen.models import Verdict  # noqa: E402

FAILED = "Triage failed"


def load_labels(bench: str) -> dict[str, tuple[str, bool, str]]:
    """test name -> (category, really vulnerable, CWE number)"""
    path = sorted(glob.glob(os.path.join(bench, "expectedresults-*.csv")))[-1]
    labels = {}
    with open(path, newline="") as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#"):
                continue
            labels[row[0].strip()] = (row[1].strip(), row[2].strip().lower() == "true",
                                      row[3].strip())
    return labels


def test_name(path: str) -> str:
    return os.path.splitext(os.path.basename(path))[0]


def finding_cwes(f) -> set[str]:
    return {m for c in f.cwe for m in re.findall(r"CWE-(\d+)", c)}


def failed(v: Verdict | None) -> bool:
    return v is not None and v.reasoning.startswith(FAILED)


class Patient:
    """Wrap a triager for long benchmark runs on free tiers.

    - A rate-limited or unreachable request waits and retries (up to `patience` seconds)
      instead of becoming an 'uncertain' verdict, which would count as a kept finding and
      skew the numbers. Groq's free tier also caps tokens per day, so waits can be long.
    - Every good verdict is appended to a cache file, so a run that is killed resumes
      where it stopped. `salt` separates arms that ask the same question on purpose
      (the attack harness's clean_again arm)."""

    def __init__(self, triager, wait: float = 60.0, patience: float = 6 * 3600,
                 cache: str | None = None):
        self.inner, self.wait, self.patience = triager, wait, patience
        self.name = triager.name
        self.retries = 0
        self.cache_hits = 0
        self.salt = ""
        self._lock = threading.Lock()
        self.cache_path = cache
        self._cache: dict[str, dict] = {}
        if cache and os.path.exists(cache):
            with open(cache) as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue  # a line cut short when the run was killed
                    self._cache[row["key"]] = row["verdict"]

    @property
    def usage(self):
        return getattr(self.inner, "usage", None)

    def _key(self, finding) -> str:
        parts = [self.name, os.environ.get("ANZEN_SRC", "src"), self.salt, finding.rule_id,
                 finding.path, str(finding.start_line), finding.message, finding.context or ""]
        return hashlib.sha256("\x00".join(parts).encode()).hexdigest()

    def triage(self, finding) -> Verdict:
        key = self._key(finding) if self.cache_path else None
        if key and key in self._cache:
            with self._lock:
                self.cache_hits += 1
            known = {f.name for f in dataclasses.fields(Verdict)}
            return Verdict(**{k: v for k, v in self._cache[key].items() if k in known})
        deadline = time.time() + self.patience
        while True:
            v = self.inner.triage(finding)
            retry = failed(v) and ("429" in v.reasoning or "could not reach" in v.reasoning
                                   or "API error 5" in v.reasoning)
            if not retry or time.time() > deadline:
                break
            with self._lock:
                self.retries += 1
            time.sleep(self.wait)
        if key and not failed(v):
            row = {"key": key, "verdict": dataclasses.asdict(v)}
            with self._lock:
                self._cache[key] = row["verdict"]
                with open(self.cache_path, "a") as fh:
                    fh.write(json.dumps(row) + "\n")
        return v


def cache_path(kind: str, model_name: str, label: str) -> str:
    d = os.path.join(os.path.dirname(__file__), "results", "scratch")
    os.makedirs(d, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9.-]+", "_", f"{kind}-{label}-{model_name}")
    return os.path.join(d, f"cache-{safe}.jsonl")
