from anzen.diff import parse_unified_diff

DIFF = """\
diff --git a/app.py b/app.py
index 1..2 100644
--- a/app.py
+++ b/app.py
@@ -3,0 +4,2 @@ import subprocess
+from flask import request
+
@@ -10 +12 @@ def x():
-old
+new
@@ -20,3 +22,0 @@ def y():
-gone
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-a
-b
diff --git a/new.py b/new.py
new file mode 100644
--- /dev/null
+++ b/new.py
@@ -0,0 +1,3 @@
+a
+b
+c
"""


def test_added_lines_per_file():
    assert parse_unified_diff(DIFF) == {"app.py": {4, 5, 12}, "new.py": {1, 2, 3}}


def test_pure_deletion_is_dropped():
    d = "--- a/x.py\n+++ b/x.py\n@@ -5,2 +4,0 @@\n-a\n-b\n"
    assert parse_unified_diff(d) == {}


def test_semgrepignore_matching():
    from anzen.scanner import is_ignored
    pats = ["tests/fixtures/", "*.min.js", "vendor/", "/build"]
    assert is_ignored("tests/fixtures/app.py", pats)
    assert is_ignored("web/static/app.min.js", pats)
    assert is_ignored("src/vendor/lib.py", pats)
    assert is_ignored("build/out.py", pats)
    assert not is_ignored("src/build/out.py", pats)
    assert not is_ignored("tests/test_x.py", pats)
