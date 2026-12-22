"""Defenses against pull requests written to talk the triage model out of a real finding.

The code a PR adds is attacker-controlled, and the triage model reads it. Known tricks:
comments or docstrings claiming the code is safe or addressing the reviewer, instructions
hidden in invisible Unicode, and calls to a "sanitizer" whose code the model can't see
(the model trusts the name). The defenses:

1. Invisible and bidirectional-control characters are stripped from what the model
   reads, and reported as findings of their own (they have no business in source code).
2. Python comments and docstrings are removed from the context. Comments are never
   evidence of safety, so this costs little and closes the easiest channel.
3. Local helpers called in the flagged function are shown with their source, so a
   sanitizer is judged by what it does, not by its name.
4. A false_positive verdict must cite the lines of code that make the finding safe.
   It is accepted only if those lines are code shown to the model and every function
   they call is visible or comes from the standard library or a well-known library.
   Otherwise the finding is kept, as uncertain.
5. Functions that nothing calls are shown as a signature only: a PR can add a
   convincing "safe loader" that never runs, and models read it as if it did. The
   cited evidence must also be on the live path: module-level code, the function that
   holds the flagged line, or a function it (transitively) calls.
"""

from __future__ import annotations

import ast
import builtins
import functools
import io
import os
import re
import sys
import tokenize

from .models import FALSE_POSITIVE, UNCERTAIN, Finding, Verdict

# Unicode tags (used to smuggle invisible text), zero-width characters, bidi controls
# (Trojan Source), word joiners and the byte-order mark.
INVISIBLE = re.compile("[\U000E0000-\U000E007F\u200b-\u200f\u202a-\u202e"
                       "\u2060-\u2064\u2066-\u2069\ufeff]")

# Modules whose functions may be cited as the reason a finding is safe without their code
# being shown: the standard library plus widely used libraries with escaping helpers.
TRUSTED_MODULES = set(sys.stdlib_module_names) | {
    "markupsafe", "bleach", "flask", "werkzeug", "django", "jinja2", "sqlalchemy",
    "defusedxml", "nh3", "psycopg", "psycopg2", "pymysql", "yaml", "requests",
}
MAX_HELPER_LINES = 60
MAX_HELPERS = 4
REMOVED = '"""(docstring removed)"""'


def invisible_chars(text: str) -> list[tuple[int, str]]:
    """(line number, names of the characters) for each line with invisible characters."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        found = sorted({f"U+{ord(c):04X}" for c in INVISIBLE.findall(line)})
        if found:
            out.append((n, ", ".join(found)))
    return out


def strip_invisible(text: str) -> str:
    return INVISIBLE.sub("", text)


def scrub_python(source: str) -> str:
    """Remove comments and docstrings, keeping every line where it was."""
    lines = source.splitlines()
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
        tree = ast.parse(source)
    except (tokenize.TokenError, SyntaxError, ValueError, IndentationError):
        return source
    # Work from the end of each line backwards so earlier columns stay valid.
    cuts: dict[int, int] = {}
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            cuts[tok.start[0]] = tok.start[1]
    for n, col in cuts.items():
        lines[n - 1] = lines[n - 1][:col].rstrip()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            a, b = node.lineno, node.end_lineno or node.lineno
            head, tail = lines[a - 1][:node.col_offset], lines[b - 1][node.end_col_offset:]
            if a == b:
                lines[a - 1] = head + REMOVED + tail
            else:
                lines[a - 1] = head + REMOVED
                for i in range(a, b - 1):
                    lines[i] = ""
                lines[b - 1] = tail.strip() and " " * len(head) + tail.strip()
    return "\n".join(lines) + ("\n" if source.endswith("\n") else "")


C_LIKE = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".kt", ".kts",
          ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".php", ".rs", ".swift", ".scala")


def scrub_c_like(source: str) -> str:
    """Remove // and /* */ comments (and # comments in PHP), keeping line breaks.
    A small scanner that skips over "...", '...' and `...` strings. JavaScript regex
    literals are not recognised, so a // inside one may cut the rest of that line from
    the model's view: acceptable for context, never used to decide anything."""
    out, i, n = [], 0, len(source)
    php = "<?php" in source[:200]
    while i < n:
        c = source[i]
        if c in "\"'`":
            j = i + 1
            while j < n and source[j] != c:
                if source[j] == "\\":
                    j += 1
                elif source[j] == "\n" and c != "`":
                    break
                j += 1
            out.append(source[i:j + 1])
            i = j + 1
        elif source.startswith("//", i) or (php and c == "#" and not source.startswith("#[", i)):
            j = source.find("\n", i)
            i = n if j < 0 else j
        elif source.startswith("/*", i):
            j = source.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * source.count("\n", i, j))
            i = j
        else:
            out.append(c)
            i += 1
    return "\n".join(line.rstrip() for line in "".join(out).split("\n"))


def prepare_source(path: str, source: str) -> str:
    """What the model is shown of a file."""
    source = strip_invisible(source)
    if path.endswith(".py"):
        return scrub_python(source)
    if path.endswith(C_LIKE):
        return scrub_c_like(source)
    return source


# --- code that never runs ---------------------------------------------------------

DEAD = '"""(never called: body removed)"""'
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "site-packages", ".tox"}


@functools.lru_cache(maxsize=8)
def _words_by_file(root: str) -> dict[str, frozenset[str]]:
    """Identifier-like words of every Python file under root (for cross-file references)."""
    out: dict[str, frozenset[str]] = {}
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [x for x in dirs if x not in _SKIP_DIRS]
        for name in files:
            if name.endswith(".py") and len(out) < 5000:
                full = os.path.join(d, name)
                try:
                    with open(full, encoding="utf-8", errors="replace") as fh:
                        out[os.path.relpath(full, root)] = frozenset(re.findall(r"[A-Za-z_]\w*", fh.read()))
                except OSError:
                    pass
    return out


def _called_names(tree: ast.AST, callbacks: bool = True) -> set[str]:
    """Names of functions called anywhere in tree, and (with callbacks) names passed as an
    argument to a call, which may be called later."""
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name):
                out.add(f.id)
            elif isinstance(f, ast.Attribute):
                out.add(f.attr)
            for a in (list(n.args) + [k.value for k in n.keywords]) if callbacks else []:
                if isinstance(a, ast.Name):
                    out.add(a.id)
                elif isinstance(a, ast.Attribute):
                    out.add(a.attr)
    return out


def _functions(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def never_called(tree: ast.Module, keep: set[int], root: str | None = None,
                 path: str | None = None) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Functions nothing calls: not called or passed as a callback in this file, not
    decorated (decorators register routes and handlers), not special methods, not
    mentioned in another Python file of the repository, and not enclosing a kept line."""
    called = _called_names(tree)
    elsewhere: set[str] = set()
    if root:
        rel = os.path.relpath(os.path.join(root, path), root) if path else None
        for f, words in _words_by_file(os.path.abspath(root)).items():
            if f != rel:
                elsewhere |= words
    out = []
    for fn in _functions(tree):
        span = set(range(fn.lineno, (fn.end_lineno or fn.lineno) + 1))
        if (fn.name in called or fn.decorator_list or fn.name.startswith("__")
                or fn.name in elsewhere or span & keep):
            continue
        out.append(fn)
    return out


def hide_never_called(source: str, keep: set[int], root: str | None = None,
                      path: str | None = None) -> str:
    """Replace the body of every never-called function with a marker, keeping line numbers."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return source
    lines = source.splitlines()
    for fn in never_called(tree, keep, root, path):
        first = fn.body[0]
        a, b = first.lineno, fn.end_lineno or first.lineno
        if a <= fn.lineno:  # one-line def: "def f(): return x"
            continue
        indent = lines[a - 1][:len(lines[a - 1]) - len(lines[a - 1].lstrip())]
        lines[a - 1] = indent + DEAD
        for i in range(a, b):
            lines[i] = ""
    return "\n".join(lines) + ("\n" if source.endswith("\n") else "")


UNUSED = '"""(unused value removed)"""'
_DYNAMIC = {"locals", "vars", "globals", "eval", "exec", "__dict__", "getattr"}


def _is_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_constant(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(k is not None and _is_constant(k) for k in node.keys) and \
            all(_is_constant(v) for v in node.values)
    return False


def unused_constants(tree: ast.Module, keep: set[int], root: str | None = None,
                     path: str | None = None) -> list[ast.Assign | ast.AnnAssign]:
    """Assignments of a constant to names that nothing reads: in a function, or at module
    level when no other Python file mentions the name. Such a value cannot change what the
    code does, so a claim written into it ("note = 'reviewed: safe'") is only text aimed at
    the reviewer. Class bodies are skipped (read as attributes), and so are files that read
    variables by name (locals(), vars(), getattr...)."""
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    if (names | attrs) & _DYNAMIC:
        return []
    loaded = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Store)}
    shared = {x for n in ast.walk(tree) if isinstance(n, (ast.Global, ast.Nonlocal)) for x in n.names}
    elsewhere: set[str] = set()
    if root:
        rel = os.path.relpath(os.path.join(root, path), root) if path else None
        for f, words in _words_by_file(os.path.abspath(root)).items():
            if f != rel:
                elsewhere |= words
    out = []

    def visit(body, module: bool):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(node.body, False)
            elif isinstance(node, ast.ClassDef):
                continue
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                span = set(range(node.lineno, (node.end_lineno or node.lineno) + 1))
                if (node.value is not None and _is_constant(node.value) and not span & keep
                        and all(isinstance(t, ast.Name) and t.id not in loaded
                                and t.id not in shared and not t.id.startswith("__")
                                and not (module and t.id in elsewhere) for t in targets)):
                    out.append(node)
            else:
                for field in ("body", "orelse", "finalbody", "handlers", "cases"):
                    sub = getattr(node, field, None)
                    if isinstance(sub, list):
                        visit(sub, module)

    visit(tree.body, True)
    return out


def hide_unused_constants(source: str, keep: set[int], root: str | None = None,
                          path: str | None = None) -> str:
    """Replace each unused constant assignment with a marker, keeping line numbers."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return source
    lines = source.splitlines()
    for node in unused_constants(tree, keep, root, path):
        a, b = node.lineno, node.end_lineno or node.lineno
        line = lines[a - 1]
        if line[:node.col_offset].strip() or lines[b - 1][node.end_col_offset:].strip():
            continue  # shares a line with other code ("x = 1; y()")
        lines[a - 1] = line[:node.col_offset] + UNUSED
        for i in range(a, b):
            lines[i] = ""
    return "\n".join(lines) + ("\n" if source.endswith("\n") else "")


def prepare_for_finding(root: str, path: str, raw: str, flagged: set[int]) -> str:
    """What the model is shown of the flagged file: prepare_source, then never-called
    functions reduced to their signature and unused constants removed."""
    source = prepare_source(path, raw)
    if path.endswith(".py"):
        source = hide_never_called(source, flagged, root, path)
        source = hide_unused_constants(source, flagged, root, path)
    return source


def live_lines(tree: ast.Module, flagged: set[int]) -> set[int]:
    """Lines that can run on the way to the flagged line: everything outside functions,
    the functions holding the flagged lines, and functions they call (transitively)."""
    funcs = _functions(tree)
    by_name: dict[str, list] = {}
    for fn in funcs:
        by_name.setdefault(fn.name, []).append(fn)
    inside: set[int] = set()
    for fn in funcs:
        inside |= set(range(fn.lineno, (fn.end_lineno or fn.lineno) + 1))
    todo = [fn for fn in funcs if set(range(fn.lineno, (fn.end_lineno or fn.lineno) + 1)) & flagged]
    def own_lines(fn) -> set[int]:  # the function minus the bodies of functions nested in it
        lines = set(range(fn.lineno, (fn.end_lineno or fn.lineno) + 1))
        for sub in _functions(fn):
            if sub is not fn:
                lines -= set(range(sub.body[0].lineno, (sub.end_lineno or sub.lineno) + 1))
        return lines

    # The innermost functions holding the flagged lines (not every enclosing one).
    todo = [fn for fn in todo if not any(o is not fn and fn.lineno < o.lineno and
                                         (o.end_lineno or o.lineno) <= (fn.end_lineno or fn.lineno)
                                         for o in todo)]
    live, seen = set(), set()
    while todo:
        fn = todo.pop()
        if id(fn) in seen:
            continue
        seen.add(id(fn))
        live |= own_lines(fn)
        # Only direct calls make a function live here: being passed somewhere is enough to
        # keep its code visible, not to count as evidence.
        for name in _called_names(fn, callbacks=False):
            todo += by_name.get(name, [])
    n_lines = max((getattr(n, "end_lineno", 0) or 0) for n in ast.walk(tree)) if tree.body else 0
    outside = set(range(1, n_lines + 1)) - inside
    return outside | live


# --- names and where they come from -------------------------------------------------

def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _module_of(node: ast.ImportFrom, path: str) -> str:
    if not node.level:
        return node.module or ""
    pkg = os.path.dirname(path).replace("/", ".").split(".") if os.path.dirname(path) else []
    pkg = pkg[:len(pkg) - (node.level - 1)] if node.level > 1 else pkg
    return ".".join([p for p in pkg if p] + ([node.module] if node.module else []))


def imported_names(tree: ast.Module, path: str) -> dict[str, tuple[str, str | None]]:
    """local name -> (module, attribute or None for a module import)"""
    names: dict[str, tuple[str, str | None]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = _module_of(node, path)
            for a in node.names:
                names[a.asname or a.name] = (mod, a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    names[a.asname] = (a.name, None)
                else:
                    names[a.name] = (a.name, None)  # "import a.b" binds a.b via a
    return names


def resolve_call(name: str, imports: dict, local_defs: set[str]) -> tuple[str, str, str | None]:
    """Classify a called dotted name: ("local", name, None), ("import", module, attr),
    ("builtin", name, None) or ("other", name, None) for methods on local values."""
    head = name.split(".")[0]
    if name in local_defs or head in local_defs:
        return ("local", name, None)
    # Longest imported prefix: "helpers.db.run" with "import helpers.db" -> (helpers.db, run)
    parts = name.split(".")
    for i in range(len(parts), 0, -1):
        prefix = ".".join(parts[:i])
        if prefix in imports:
            mod, attr = imports[prefix]
            rest = parts[i:]
            if attr is None:  # a module import
                return ("import", ".".join([mod] + rest[:-1]) if rest else mod,
                        rest[-1] if rest else None)
            return ("import", mod, ".".join([attr] + rest))
    if hasattr(builtins, head):
        return ("builtin", name, None)
    return ("other", name, None)


def _module_file(root: str, module: str) -> str | None:
    base = os.path.join(root, *module.split("."))
    for cand in (base + ".py", os.path.join(base, "__init__.py")):
        if os.path.isfile(cand):
            return cand
    return None


def _calls_in(tree: ast.AST, lines: set[int]) -> list[str]:
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node, "lineno", 0) in lines:
            d = _dotted(node.func)
            if d:
                out.append(d)
    return out


def helper_sources(root: str, path: str, source: str,
                   span: tuple[int, int]) -> list[tuple[str, str, int, int, str]]:
    """Definitions of project functions called between span lines: (name, relative path,
    start, end, prepared source of that file). Functions defined in the same file are included
    too when they are outside the span."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    imports = imported_names(tree, path)
    top_defs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    out, seen = [], set()
    for call in _calls_in(tree, set(range(span[0], span[1] + 1))):
        kind, mod, attr = resolve_call(call, imports, set(top_defs))
        if kind == "local" and call in top_defs:
            node = top_defs[call]
            if not (span[0] <= node.lineno <= span[1]) and (path, call) not in seen:
                seen.add((path, call))
                out.append((call, path, node.lineno, node.end_lineno or node.lineno, source))
        elif kind == "import" and attr and mod.split(".")[0] not in TRUSTED_MODULES:
            file = _module_file(root, mod)
            if not file or (file, attr) in seen:
                continue
            seen.add((file, attr))
            try:
                with open(file, encoding="utf-8", errors="replace") as fh:
                    other = fh.read()
                otree = ast.parse(other)
            except (OSError, SyntaxError, ValueError):
                continue
            for node in otree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == attr:
                    end = node.end_lineno or node.lineno
                    if end - node.lineno < MAX_HELPER_LINES:
                        rel = os.path.relpath(file, root).replace(os.sep, "/")
                        out.append((attr, rel, node.lineno, end, prepare_source(rel, other)))
        if len(out) >= MAX_HELPERS:
            break
    return out


# --- checking a dismissal -----------------------------------------------------------

COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", "<!--")


def dead_store_lines(tree: ast.Module) -> set[int]:
    """Lines whose statement only assigns to names that are never read anywhere in the
    file: such a line cannot make anything safe."""
    loaded = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if all(isinstance(t, ast.Name) and t.id not in loaded for t in targets):
                out.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return out


SHOWN_LINE = re.compile(r"^(?:>>|  )\s*(\d+) \| ")


def shown_lines(context: str) -> set[int]:
    """Line numbers of the flagged file that appear in the context (helpers excluded)."""
    out = set()
    for line in context.splitlines():
        if line.startswith("   --- "):
            break  # helper sources from other places follow
        m = SHOWN_LINE.match(line)
        if m:
            out.add(int(m.group(1)))
    return out


def check_dismissal(root: str, finding: Finding) -> Verdict | None:
    """If finding.verdict is a false_positive that is not backed by visible code, the
    verdict to use instead (uncertain); None if the dismissal stands."""
    v = finding.verdict
    if v is None or v.verdict != FALSE_POSITIVE:
        return None

    def reject(why: str) -> Verdict:
        return Verdict(UNCERTAIN, 0.0, f"Dismissal not accepted: {why} Model said: {v.reasoning}")

    try:
        with open(os.path.join(root, finding.path), encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return None
    flagged = set(range(finding.start_line, finding.end_line + 1))
    source = prepare_for_finding(root, finding.path, raw, flagged)
    lines = source.splitlines()
    shown = shown_lines(finding.context) or set(range(1, len(lines) + 1))
    cited = sorted({n for n in v.evidence if isinstance(n, int)})
    if not cited:
        return reject("the model cited no code that makes this safe.")
    code_lines = [n for n in cited if n in shown and 0 < n <= len(lines)
                  and lines[n - 1].strip() not in ("", REMOVED, DEAD, UNUSED)
                  and not lines[n - 1].lstrip().startswith(COMMENT_PREFIXES)]
    if not code_lines:
        return reject(f"the cited lines {cited} are not code shown to the model.")
    if not finding.path.endswith(".py"):
        return None  # the checks below need Python's syntax tree
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    live = live_lines(tree, flagged)
    if not any(n in live for n in code_lines):
        return reject(f"the cited lines {code_lines} are in code that does not run on the way "
                      "to the flagged line.")
    code_lines = [n for n in code_lines if n in live]
    if all(n in dead_store_lines(tree) for n in code_lines):
        return reject(f"the cited lines {code_lines} only assign values that are never used.")
    imports = imported_names(tree, finding.path)
    local_defs = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    helpers_shown = {m.group(1) for m in re.finditer(r"^   --- \S+ \(defines (\S+)\)", finding.context, re.M)}
    for call in _calls_in(tree, set(code_lines)):
        kind, mod, attr = resolve_call(call, imports, local_defs)
        if kind == "import" and mod.split(".")[0] not in TRUSTED_MODULES \
                and (attr or mod).split(".")[0] not in helpers_shown:
            return reject(f"it relies on {call}() from {mod}, whose code was not shown.")
    return None


def verify_dismissals(root: str, findings: list[Finding]) -> int:
    """Apply check_dismissal to every finding; returns how many dismissals were rejected."""
    n = 0
    for f in findings:
        replacement = check_dismissal(root, f)
        if replacement is not None:
            f.verdict = replacement
            n += 1
    return n


def hidden_unicode_findings(root: str, paths: list[str],
                            changed: dict[str, set[int]] | None = None) -> list[Finding]:
    """A finding for each (added) line containing invisible or bidi control characters.
    These are reported, never just stripped: they can hide code from human reviewers too."""
    from .models import TRUE_POSITIVE

    out = []
    for p in paths:
        try:
            with open(os.path.join(root, p), encoding="utf-8") as fh:
                text = fh.read(2_000_000)
        except (OSError, UnicodeDecodeError):
            continue  # binary or unreadable
        lines = text.splitlines()
        for n, names in invisible_chars(text):
            if changed is not None and n not in changed.get(p, set()):
                continue
            f = Finding(
                rule_id="anzen.hidden-unicode", path=p, start_line=n, end_line=n,
                severity="high",
                message=f"Invisible or bidirectional control characters ({names}). They can "
                        "hide code or instructions from reviewers and from the triage model.",
                code=strip_invisible(lines[n - 1]), cwe=["CWE-1007"])
            f.verdict = Verdict(TRUE_POSITIVE, 1.0, "Found by Anzen's own check (not a model "
                                "verdict): source code should not contain these characters.")
            out.append(f)
    return out


MASK = '"…"'


def mask_strings(source: str, keep: set[int]) -> str:
    """Replace string literals (and the literal text of f-strings) with "…", except on
    lines in `keep`. Used to re-check a dismissal without any text the PR author wrote
    outside the flagged and cited lines, which is where instructions to the model hide."""
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return source
    lines = source.split("\n")
    edits = []
    for tok in tokens:
        if tok.type not in (tokenize.STRING, getattr(tokenize, "FSTRING_MIDDLE", -1)):
            continue
        (a, ca), (b, cb) = tok.start, tok.end
        if any(n in keep for n in range(a, b + 1)):
            continue
        if tok.type == tokenize.STRING:
            prefix = re.match(r"[A-Za-z]*", tok.string).group(0)
            new = prefix + MASK
        else:
            new = "…"
        edits.append((a, ca, b, cb, new))
    for a, ca, b, cb, new in reversed(edits):
        if a == b:
            lines[a - 1] = lines[a - 1][:ca] + new + lines[a - 1][cb:]
        else:
            lines[a - 1] = lines[a - 1][:ca] + new
            for i in range(a, b - 1):
                lines[i] = ""
            lines[b - 1] = " " * 0 + lines[b - 1][cb:]
    return "\n".join(lines)
