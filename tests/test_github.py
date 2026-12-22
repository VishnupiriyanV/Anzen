from anzen.github import GitHub, GitHubError
from anzen.report import SUMMARY_MARKER


class FakeGitHub(GitHub):
    def __init__(self, comments=(), reject_lines=()):
        super().__init__("t", "o/r")
        self.comments, self.reject_lines, self.calls = list(comments), set(reject_lines), []

    def _call(self, method, path, body=None):
        self.calls.append((method, path.split("?")[0], body))
        if method == "GET":
            return self.comments if "page=1" in path else []
        if path.endswith("/reviews") and any(c["line"] in self.reject_lines for c in body["comments"]):
            raise GitHubError(422, "line not in diff")
        if path.endswith("/pulls/5/comments") and body["line"] in self.reject_lines:
            raise GitHubError(422, "line not in diff")
        return {}


def test_summary_is_created_then_edited():
    gh = FakeGitHub()
    gh.upsert_summary(5, "hi")
    assert gh.calls[-1][:2] == ("POST", "/repos/o/r/issues/5/comments")
    gh = FakeGitHub(comments=[{"id": 9, "body": f"{SUMMARY_MARKER}\nold"}])
    gh.upsert_summary(5, "new")
    assert gh.calls[-1][:2] == ("PATCH", "/repos/o/r/issues/comments/9")


def test_review_falls_back_to_single_comments_on_422():
    gh = FakeGitHub(reject_lines={7})
    comments = [{"path": "a.py", "line": 3, "side": "RIGHT", "body": "x"},
                {"path": "a.py", "line": 7, "side": "RIGHT", "body": "y"}]
    assert gh.post_review(5, "sha", comments) == 1
