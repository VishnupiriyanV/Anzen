"""Post results to a pull request with the GitHub REST API (stdlib only)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .report import SUMMARY_MARKER

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")


class GitHubError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"GitHub API {status}: {message}")
        self.status = status


class GitHub:
    def __init__(self, token: str, repo: str):
        self.token = token
        self.repo = repo

    def _call(self, method: str, path: str, body: dict | None = None):
        req = urllib.request.Request(
            f"{API}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self.token}",
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28",
                     "Content-Type": "application/json",
                     "User-Agent": "anzen-action"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raise GitHubError(e.code, e.read().decode(errors="replace")[:500]) from e

    def _paged(self, path: str) -> list:
        out, page = [], 1
        while True:
            batch = self._call("GET", f"{path}?per_page=100&page={page}")
            out += batch
            if len(batch) < 100:
                return out
            page += 1

    def upsert_summary(self, pr: int, body: str) -> None:
        """Keep one summary comment per PR, edited on every run."""
        for c in self._paged(f"/repos/{self.repo}/issues/{pr}/comments"):
            if SUMMARY_MARKER in (c.get("body") or ""):
                self._call("PATCH", f"/repos/{self.repo}/issues/comments/{c['id']}", {"body": body})
                return
        self._call("POST", f"/repos/{self.repo}/issues/{pr}/comments", {"body": body})

    def existing_markers(self, pr: int) -> str:
        return "\n".join(c.get("body") or "" for c in
                         self._paged(f"/repos/{self.repo}/pulls/{pr}/comments"))

    def post_review(self, pr: int, commit: str, comments: list[dict]) -> int:
        """Post new inline comments as one review. Returns how many were posted."""
        if not comments:
            return 0
        body = "Anzen found security issues on lines this pull request adds."
        try:
            self._call("POST", f"/repos/{self.repo}/pulls/{pr}/reviews",
                       {"commit_id": commit, "event": "COMMENT", "body": body, "comments": comments})
            return len(comments)
        except GitHubError as e:
            if e.status != 422:
                raise
        # One bad line position fails the whole review: retry one comment at a time.
        posted = 0
        for c in comments:
            try:
                self._call("POST", f"/repos/{self.repo}/pulls/{pr}/comments",
                           {"commit_id": commit, **c})
                posted += 1
            except GitHubError as e:
                if e.status != 422:
                    raise
        return posted


def pr_from_event() -> tuple[int, str, str] | None:
    """(PR number, head sha, base sha) from the Actions event payload, if this is a PR run."""
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        event = json.load(f)
    pr = event.get("pull_request")
    if not pr:
        return None
    return pr["number"], pr["head"]["sha"], pr["base"]["sha"]
