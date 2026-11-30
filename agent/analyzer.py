"""Language-aware static code analysis for unified PR diffs (stdlib only)."""

from __future__ import annotations

import ast
from dataclasses import dataclass
import json
import re
import shlex
import textwrap
from typing import Sequence

_DIFF_GIT_PATH_RE = re.compile(r"^diff --git\s+a/(.+?)\s+b/(.+?)\s*$")
_DIFF_PLUS_PATH_RE = re.compile(r"^\+\+\+\s+(?:b/)?(.+?)\s*$")
_HUNK_HEADER_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")

_CI_WORKFLOW_PATH_RE = re.compile(
    r"(?i)(?:^\.?github/workflows/|^\.gitlab-ci\.ya?ml$|^\.circleci/|^Jenkinsfile$|^\.travis\.yml$|^azure-pipelines\.ya?ml$)"
)
_LOCKFILE_PATH_RE = re.compile(
    r"(?i)(?:^|/)?(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.lock)$"
)
_DEP_MANIFEST_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:requirements[^/]*\.txt|pyproject\.toml|Cargo\.toml|go\.mod|Gemfile|pom\.xml|build\.gradle(?:\.kts)?)$"
)
_DOCS_PATH_RE = re.compile(r"(?i)(?:\.(?:md|rst|adoc)$|^docs/|^README|^CHANGELOG|^LICENSE)")

_NPM_LIFECYCLE_SCRIPTS = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "prepublishonly"}
)
_NPM_DEP_SECTIONS = frozenset(
    {"dependencies", "devDependencies", "peerDependencies", "optionalDependencies"}
)

_JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
_PY_EXTENSIONS = (".py",)
_SH_EXTENSIONS = (".sh", ".bash", ".zsh")

_URL_RE = re.compile(r"(?i)https?://")
_UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit|commits)\b"
)


@dataclass(frozen=True)
class DiffFinding:
    """Single deterministic risk finding from a PR diff."""

    severity: str
    file: str
    line: int
    reason: str


@dataclass(frozen=True)
class DiffLine:
    """Single added or removed line in a unified diff."""

    line: int
    content: str


@dataclass
class FileDiff:
    """Structured representation of one file's changes inside a unified diff."""

    file_path: str
    added_lines: list[DiffLine]
    removed_lines: list[DiffLine]
    context_lines: list[DiffLine]


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse a unified diff into per-file FileDiff records with accurate line numbers."""
    files: list[FileDiff] = []
    by_path: dict[str, FileDiff] = {}
    current: FileDiff | None = None
    current_diff_line = 0

    def _get_or_create(path: str) -> FileDiff:
        if path not in by_path:
            fd = FileDiff(
                file_path=path,
                added_lines=[],
                removed_lines=[],
                context_lines=[],
            )
            by_path[path] = fd
            files.append(fd)
        return by_path[path]

    for raw_idx, raw_line in enumerate(diff_text.splitlines(), start=1):
        git_match = _DIFF_GIT_PATH_RE.match(raw_line)
        if git_match:
            current = _get_or_create(git_match.group(2).strip())
            current_diff_line = 0
            continue

        plus_match = _DIFF_PLUS_PATH_RE.match(raw_line)
        if plus_match and not raw_line.startswith("+++ /dev/null"):
            current = _get_or_create(plus_match.group(1).strip())
            continue

        if raw_line.startswith("--- "):
            continue

        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            current_diff_line = int(hunk_match.group(1))
            continue

        is_added = raw_line.startswith("+") and not raw_line.startswith("+++")
        is_removed = raw_line.startswith("-") and not raw_line.startswith("---")

        if current is None and (is_added or is_removed):
            current = _get_or_create("(unknown)")

        if is_added:
            assert current is not None
            line_num = current_diff_line if current_diff_line > 0 else raw_idx
            current.added_lines.append(DiffLine(line=line_num, content=raw_line[1:]))
            if current_diff_line > 0:
                current_diff_line += 1
        elif is_removed:
            assert current is not None
            line_num = current_diff_line if current_diff_line > 0 else raw_idx
            current.removed_lines.append(DiffLine(line=line_num, content=raw_line[1:]))
        elif current is not None and not raw_line.startswith("\\"):
            if current_diff_line > 0:
                current.context_lines.append(
                    DiffLine(
                        line=current_diff_line,
                        content=raw_line[1:] if raw_line.startswith(" ") else raw_line,
                    )
                )
                current_diff_line += 1

    return files


# ---------------------------------------------------------------------------
# Language-aware JS/TS lexer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _JSToken:
    kind: str  # IDENT, STRING, PUNCT, OP, COMMENT
    value: str
    line: int


def _tokenize_js(source: str, line_map: Sequence[int] | None = None) -> list[_JSToken]:
    """Lex JS/TS source into tokens, accurately skipping string literals and comments."""
    tokens: list[_JSToken] = []
    i = 0
    n = len(source)
    line_idx = 0

    def _cur_line() -> int:
        if line_map and 0 <= line_idx < len(line_map):
            return line_map[line_idx]
        return line_idx + 1

    while i < n:
        ch = source[i]
        if ch == "\n":
            line_idx += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue

        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            start = i
            while i < n and source[i] != "\n":
                i += 1
            tokens.append(_JSToken("COMMENT", source[start:i], _cur_line()))
            continue

        # Block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            start = i
            start_line = _cur_line()
            i += 2
            while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line_idx += 1
                i += 1
            i = min(n, i + 2)
            tokens.append(_JSToken("COMMENT", source[start:i], start_line))
            continue

        # String or template literal
        if ch in ("'", '"', "`"):
            quote = ch
            start_line = _cur_line()
            i += 1
            chars: list[str] = []
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    chars.append(source[i + 1])
                    i += 2
                    continue
                if c == "\n":
                    line_idx += 1
                if c == quote:
                    i += 1
                    break
                chars.append(c)
                i += 1
            tokens.append(_JSToken("STRING", "".join(chars), start_line))
            continue

        # Identifier / keyword
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            while i < n and (source[i].isalnum() or source[i] in ("_", "$")):
                i += 1
            tokens.append(_JSToken("IDENT", source[start:i], _cur_line()))
            continue

        # Numbers
        if ch.isdigit():
            start = i
            while i < n and (source[i].isalnum() or source[i] == "."):
                i += 1
            tokens.append(_JSToken("NUMBER", source[start:i], _cur_line()))
            continue

        if ch in "(){}[],.;:":
            tokens.append(_JSToken("PUNCT", ch, _cur_line()))
            i += 1
            continue

        tokens.append(_JSToken("OP", ch, _cur_line()))
        i += 1

    return tokens


def _resolve_js_string_expr(tokens: Sequence[_JSToken], idx: int) -> tuple[str | None, int]:
    """Collapse simple string concatenations like 'ev' + 'al' starting at idx."""
    if idx >= len(tokens) or tokens[idx].kind != "STRING":
        return None, idx
    parts = [tokens[idx].value]
    j = idx + 1
    while j + 1 < len(tokens) and tokens[j].kind == "OP" and tokens[j].value == "+" and tokens[j + 1].kind == "STRING":
        parts.append(tokens[j + 1].value)
        j += 2
    return "".join(parts), j


def _analyze_js_tokens(
    source: str,
    *,
    line_map: Sequence[int] | None = None,
) -> tuple[set[str], bool]:
    """Analyze JS/TS source tokens for security categories and whether it is logging/comment-only."""
    tokens = _tokenize_js(source, line_map=line_map)
    code_tokens = [t for t in tokens if t.kind != "COMMENT"]
    categories: set[str] = set()

    if not code_tokens:
        return categories, True

    i = 0
    n = len(code_tokens)
    while i < n:
        tok = code_tokens[i]

        # String literal containing http(s):// URL
        if tok.kind == "STRING" and _URL_RE.search(tok.value):
            categories.add("network call")

        # Direct call: ident(...)
        if tok.kind == "IDENT":
            # Check member chains: a.b or a['b']
            chain = [tok.value]
            j = i + 1
            while j < n:
                if code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "." and j + 1 < n and code_tokens[j + 1].kind == "IDENT":
                    chain.append(code_tokens[j + 1].value)
                    j += 2
                elif code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "[":
                    resolved, end_idx = _resolve_js_string_expr(code_tokens, j + 1)
                    if resolved is not None and end_idx < n and code_tokens[end_idx].kind == "PUNCT" and code_tokens[end_idx].value == "]":
                        chain.append(resolved)
                        j = end_idx + 1
                    else:
                        break
                else:
                    break

            is_call = j < n and code_tokens[j].kind == "PUNCT" and code_tokens[j].value == "("
            dotted = ".".join(chain)
            last = chain[-1]

            if dotted in ("process.env", "import.meta.env", "Deno.env") or dotted.startswith("process.env."):
                categories.add("environment variable access")

            if is_call:
                if last in ("eval", "Function", "atob") or dotted in (
                    "Buffer.from",
                    "child_process.exec",
                    "child_process.execSync",
                    "child_process.spawn",
                    "child_process.spawnSync",
                ):
                    categories.add("eval/base64 decoding")
                elif last in ("fetch", "XMLHttpRequest", "WebSocket", "sendBeacon") or dotted in (
                    "http.get",
                    "http.request",
                    "https.get",
                    "https.request",
                    "axios.get",
                    "axios.post",
                    "axios.put",
                    "axios.request",
                ):
                    categories.add("network call")
                elif dotted == "require" and j + 1 < n and code_tokens[j + 1].kind == "STRING":
                    mod = code_tokens[j + 1].value
                    if mod in ("child_process", "http", "https", "net", "dgram"):
                        categories.add("network call" if mod in ("http", "https", "net", "dgram") else "eval/base64 decoding")

        i += 1

    # Check if code_tokens are solely console.log/debug/info/warn statements
    is_logging_only = _is_js_logging_only(code_tokens)
    return categories, is_logging_only


def _is_js_logging_only(code_tokens: Sequence[_JSToken]) -> bool:
    """Return True if non-comment JS tokens consist only of console.(log|debug|info|warn) calls."""
    if not code_tokens:
        return True
    i = 0
    n = len(code_tokens)
    saw_console = False
    while i < n:
        if (
            i + 3 < n
            and code_tokens[i].kind == "IDENT"
            and code_tokens[i].value == "console"
            and code_tokens[i + 1].value == "."
            and code_tokens[i + 2].kind == "IDENT"
            and code_tokens[i + 2].value in ("log", "debug", "info", "warn")
            and code_tokens[i + 3].value == "("
        ):
            saw_console = True
            depth = 1
            i += 4
            while i < n and depth > 0:
                if code_tokens[i].value == "(":
                    depth += 1
                elif code_tokens[i].value == ")":
                    depth -= 1
                i += 1
            while i < n and code_tokens[i].value == ";":
                i += 1
        else:
            return False
    return saw_console


# ---------------------------------------------------------------------------
# Python AST analyzer
# ---------------------------------------------------------------------------


class _PythonAstVisitor(ast.NodeVisitor):
    """AST visitor detecting network, env access, dynamic exec/decoding, and logging-only diffs."""

    def __init__(self) -> None:
        self.categories: set[str] = set()
        self.has_non_logging_stmt = False

    @staticmethod
    def _dotted_name(node: ast.AST) -> str:
        parts: list[str] = []
        cur: ast.AST | None = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    def visit_Attribute(self, node: ast.Attribute) -> None:
        dotted = self._dotted_name(node)
        if dotted == "os.environ" or dotted.startswith("os.environ."):
            self.categories.add("environment variable access")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dotted = self._dotted_name(node.func)
        if dotted in ("eval", "exec", "compile", "__import__", "os.system", "os.popen", "base64.b64decode", "b64decode"):
            self.categories.add("eval/base64 decoding")
        elif dotted in ("os.getenv",):
            self.categories.add("environment variable access")
        elif dotted.startswith("subprocess.") and any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            self.categories.add("eval/base64 decoding")
        elif dotted in (
            "urllib.request.urlopen",
            "urlopen",
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "socket.create_connection",
        ):
            self.categories.add("network call")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and _URL_RE.search(node.value):
            self.categories.add("network call")

    def inspect_module(self, tree: ast.Module) -> bool:
        """Visit AST and return True if statements are only docstrings or logging/print calls."""
        self.visit(tree)
        for stmt in tree.body:
            if isinstance(stmt, ast.Expr):
                if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    continue
                if isinstance(stmt.value, ast.Call):
                    dotted = self._dotted_name(stmt.value.func)
                    if dotted == "print" or dotted.startswith(("logging.", "logger.")):
                        continue
            self.has_non_logging_stmt = True
        return not self.has_non_logging_stmt


def _parse_python_best_effort(lines: Sequence[DiffLine]) -> ast.Module | None:
    """Parse Python diff lines into an AST, falling back line-by-line for partial blocks."""
    raw = textwrap.dedent("\n".join(dl.content for dl in lines))
    if not raw.strip():
        return ast.Module(body=[], type_ignores=[])
    try:
        return ast.parse(raw)
    except SyntaxError:
        stmts: list[ast.stmt] = []
        for dl in lines:
            snippet = textwrap.dedent(dl.content).strip()
            if not snippet or snippet.startswith("#"):
                continue
            try:
                sub = ast.parse(snippet)
                stmts.extend(sub.body)
            except SyntaxError:
                continue
        if stmts:
            return ast.Module(body=stmts, type_ignores=[])
        return None


# ---------------------------------------------------------------------------
# Shell command tokenizer (shlex)
# ---------------------------------------------------------------------------


def _split_shell_tokens(cmd: str) -> list[str]:
    """Tokenize a shell command with shlex, falling back cleanly on unmatched quotes."""
    try:
        lexer = shlex.shlex(cmd, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = "#"
        return list(lexer)
    except ValueError:
        return cmd.split()


def _analyze_shell_command(cmd: str) -> set[str]:
    """Inspect shell command tokens and embedded -e/-c script payloads."""
    categories: set[str] = set()
    tokens = _split_shell_tokens(cmd)

    if _URL_RE.search(cmd):
        categories.add("network call")

    for idx, tok in enumerate(tokens):
        low = tok.lower().strip(";|()&")
        if low in ("curl", "wget", "fetch", "invoke-webrequest", "iwr", "nc", "ncat"):
            categories.add("network call")
        if low in ("eval", "base64", "atob"):
            categories.add("eval/base64 decoding")
        if low in ("printenv", "env") or "process.env" in tok or "os.environ" in tok:
            categories.add("environment variable access")

        # Inspect inline scripts passed to node/jsrun/python via -e / --eval / -c
        if low in ("-e", "--eval", "-c") and idx + 1 < len(tokens):
            inline_code = tokens[idx + 1]
            js_cats, _ = _analyze_js_tokens(inline_code)
            categories.update(js_cats)
            py_tree = _parse_python_best_effort([DiffLine(line=1, content=inline_code)])
            if py_tree is not None:
                visitor = _PythonAstVisitor()
                visitor.visit(py_tree)
                categories.update(visitor.categories)

    # Also pass raw command through JS token analyzer if it looks like inline JS
    if not categories or "(" in cmd:
        js_cats, _ = _analyze_js_tokens(cmd)
        categories.update(js_cats)

    return categories


# ---------------------------------------------------------------------------
# JSON / package.json structural analyzer
# ---------------------------------------------------------------------------


def _analyze_package_json(fd: FileDiff) -> list[DiffFinding]:
    """Analyze package.json diff structurally across scripts and dependency sections."""
    findings: list[DiffFinding] = []
    # Reconstruct context + added content to inspect enclosing JSON section keys.
    # Track key path using a brace stack across context + added lines in line order.
    combined: list[tuple[int, str, bool]] = []
    for dl in fd.context_lines:
        combined.append((dl.line, dl.content, False))
    for dl in fd.added_lines:
        combined.append((dl.line, dl.content, True))
    combined.sort(key=lambda item: (item[0], item[2]))

    section_stack: list[str] = []
    pending_section_key: str | None = None
    kv_re = re.compile(r'^\s*"((?:\\.|[^"\\])*)"\s*:\s*(.*)$')

    # Try full JSON parse when the reconstructed snippet is a complete JSON object.
    full_text = "\n".join(text for _, text, _ in combined)
    added_line_map = {dl.line: dl.content for dl in fd.added_lines}
    removed_line_map = {dl.line: dl.content for dl in fd.removed_lines}

    parsed_full: dict | None = None
    try:
        obj = json.loads(full_text)
        if isinstance(obj, dict):
            parsed_full = obj
    except json.JSONDecodeError:
        parsed_full = None

    if parsed_full is not None:
        scripts = parsed_full.get("scripts")
        if isinstance(scripts, dict):
            for script_name, script_cmd in scripts.items():
                if not isinstance(script_cmd, str):
                    continue
                if str(script_name).lower() in _NPM_LIFECYCLE_SCRIPTS:
                    # Find which added line corresponds to this lifecycle script
                    match_line = next(
                        (ln for ln, txt in added_line_map.items() if f'"{script_name}"' in txt),
                        None,
                    )
                    if match_line is not None:
                        cats = _analyze_shell_command(script_cmd)
                        if cats:
                            findings.append(
                                DiffFinding(
                                    severity="high",
                                    file=fd.file_path,
                                    line=match_line,
                                    reason=f"npm lifecycle script '{script_name}' uses {', '.join(sorted(cats))}",
                                )
                            )
        for dep_sec in _NPM_DEP_SECTIONS:
            deps = parsed_full.get(dep_sec)
            if isinstance(deps, dict):
                for pkg_name in deps:
                    match_line = next(
                        (
                            ln
                            for ln, txt in list(added_line_map.items()) + list(removed_line_map.items())
                            if f'"{pkg_name}"' in txt
                        ),
                        None,
                    )
                    if match_line is not None:
                        findings.append(
                            DiffFinding(
                                severity="medium",
                                file=fd.file_path,
                                line=match_line,
                                reason="dependency version or manifest changed",
                            )
                        )
        if findings:
            return findings

    # Partial hunk structural parser (handles unified diffs without full-file context).
    for line_num, text, is_added in combined:
        stripped = text.strip()
        m = kv_re.match(stripped)
        if m:
            key = m.group(1)
            val_rest = m.group(2).strip()
            if val_rest.startswith("{"):
                pending_section_key = key
            elif is_added and key.lower() in _NPM_LIFECYCLE_SCRIPTS:
                try:
                    cmd_val = json.loads(val_rest.rstrip(","))
                except json.JSONDecodeError:
                    cmd_val = val_rest.rstrip(",").strip('"')
                if isinstance(cmd_val, str):
                    cats = _analyze_shell_command(cmd_val)
                    if cats:
                        findings.append(
                            DiffFinding(
                                severity="high",
                                file=fd.file_path,
                                line=line_num,
                                reason=f"npm lifecycle script '{key}' uses {', '.join(sorted(cats))}",
                            )
                        )
            elif is_added and (
                (section_stack and section_stack[-1] in _NPM_DEP_SECTIONS)
                or (isinstance(val_rest, str) and re.match(r'^"[~^<>=*0-9]', val_rest))
            ):
                findings.append(
                    DiffFinding(
                        severity="medium",
                        file=fd.file_path,
                        line=line_num,
                        reason="dependency version or manifest changed",
                    )
                )

        if "{" in stripped:
            for _ in range(stripped.count("{")):
                section_stack.append(pending_section_key or "")
                pending_section_key = None
        if "}" in stripped:
            for _ in range(stripped.count("}")):
                if section_stack:
                    section_stack.pop()

    for dl in fd.removed_lines:
        stripped = dl.content.strip()
        m = kv_re.match(stripped)
        if m and re.match(r'^"[~^<>=*0-9]', m.group(2).strip()):
            findings.append(
                DiffFinding(
                    severity="medium",
                    file=fd.file_path,
                    line=dl.line,
                    reason="dependency version or manifest changed",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# GitHub Actions / CI workflow YAML structural analyzer
# ---------------------------------------------------------------------------


def _analyze_workflow_yaml(fd: FileDiff) -> list[DiffFinding]:
    """Inspect CI/workflow YAML changes for trigger/checkout and script-injection hazards."""
    findings: list[DiffFinding] = []
    first_line = fd.added_lines[0].line if fd.added_lines else (fd.removed_lines[0].line if fd.removed_lines else 1)
    findings.append(
        DiffFinding(
            severity="medium",
            file=fd.file_path,
            line=first_line,
            reason="CI/workflow configuration modified",
        )
    )

    all_text = "\n".join(dl.content for dl in fd.context_lines + fd.added_lines)
    has_prt = bool(re.search(r"(?m)^\s*pull_request_target\s*:", all_text))

    for dl in fd.added_lines:
        if has_prt and re.search(r"github\.event\.pull_request\.head", dl.content):
            findings.append(
                DiffFinding(
                    severity="high",
                    file=fd.file_path,
                    line=dl.line,
                    reason="pull_request_target checks out untrusted PR head",
                )
            )
        if _UNTRUSTED_GHA_EXPR_RE.search(dl.content):
            findings.append(
                DiffFinding(
                    severity="high",
                    file=fd.file_path,
                    line=dl.line,
                    reason="CI workflow interpolates untrusted github.event expression",
                )
            )
        stripped = dl.content.strip()
        if stripped.startswith("run:"):
            cmd = stripped[4:].strip()
            cats = _analyze_shell_command(cmd)
            if "network call" in cats and ("|" in cmd or "eval/base64 decoding" in cats):
                findings.append(
                    DiffFinding(
                        severity="high",
                        file=fd.file_path,
                        line=dl.line,
                        reason=f"CI workflow run command uses {', '.join(sorted(cats))}",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Top-level diff scanner
# ---------------------------------------------------------------------------

_RISK_RANK = {"low": 1, "medium": 2, "high": 3}


def _higher_risk(a: str, b: str) -> str:
    return a if _RISK_RANK.get(a, 0) >= _RISK_RANK.get(b, 0) else b


def scan_pr_diff_structured(diff_text: str) -> tuple[str, tuple[DiffFinding, ...]]:
    """Scan a PR diff using language-aware parsers for JSON, Python AST, JS/TS, Shell, and YAML."""
    file_diffs = parse_unified_diff(diff_text)
    findings: list[DiffFinding] = []

    for fd in file_diffs:
        path = fd.file_path
        low_path = path.lower()

        if low_path.endswith("package.json"):
            findings.extend(_analyze_package_json(fd))
            continue

        if _LOCKFILE_PATH_RE.search(path):
            first_line = fd.added_lines[0].line if fd.added_lines else (fd.removed_lines[0].line if fd.removed_lines else 1)
            findings.append(
                DiffFinding(
                    severity="medium",
                    file=path,
                    line=first_line,
                    reason="lockfile modified",
                )
            )
            continue

        if _CI_WORKFLOW_PATH_RE.search(path):
            findings.extend(_analyze_workflow_yaml(fd))
            continue

        if _DEP_MANIFEST_PATH_RE.search(path):
            first_line = fd.added_lines[0].line if fd.added_lines else (fd.removed_lines[0].line if fd.removed_lines else 1)
            findings.append(
                DiffFinding(
                    severity="medium",
                    file=path,
                    line=first_line,
                    reason="dependency version or manifest changed",
                )
            )
            continue

        if _DOCS_PATH_RE.search(path):
            first_line = fd.added_lines[0].line if fd.added_lines else (fd.removed_lines[0].line if fd.removed_lines else 1)
            findings.append(
                DiffFinding(
                    severity="low",
                    file=path,
                    line=first_line,
                    reason="documentation-only change",
                )
            )
            continue

        # Python AST analysis
        if low_path.endswith(_PY_EXTENSIONS):
            added_tree = _parse_python_best_effort(fd.added_lines)
            first_line = fd.added_lines[0].line if fd.added_lines else (fd.removed_lines[0].line if fd.removed_lines else 1)
            if added_tree is not None:
                visitor = _PythonAstVisitor()
                is_logging_or_doc = visitor.inspect_module(added_tree)
                if "eval/base64 decoding" in visitor.categories or (
                    "network call" in visitor.categories and "environment variable access" in visitor.categories
                ):
                    findings.append(
                        DiffFinding(
                            severity="high",
                            file=path,
                            line=first_line,
                            reason=f"Python AST flagged {', '.join(sorted(visitor.categories))}",
                        )
                    )
                elif is_logging_or_doc and (fd.added_lines or fd.removed_lines):
                    findings.append(
                        DiffFinding(
                            severity="low",
                            file=path,
                            line=first_line,
                            reason="logging or comment-only change",
                        )
                    )
                elif fd.added_lines or fd.removed_lines:
                    findings.append(
                        DiffFinding(
                            severity="low",
                            file=path,
                            line=first_line,
                            reason="code change with no high/medium risk markers",
                        )
                    )
            continue

        # JavaScript / TypeScript lexical analysis
        if low_path.endswith(_JS_EXTENSIONS):
            added_src = "\n".join(dl.content for dl in fd.added_lines)
            removed_src = "\n".join(dl.content for dl in fd.removed_lines)
            line_map = [dl.line for dl in fd.added_lines]
            cats, added_logging_only = _analyze_js_tokens(added_src, line_map=line_map)
            _, removed_logging_only = _analyze_js_tokens(removed_src)
            first_line = fd.added_lines[0].line if fd.added_lines else (fd.removed_lines[0].line if fd.removed_lines else 1)

            if "eval/base64 decoding" in cats or (
                "network call" in cats and "environment variable access" in cats
            ):
                findings.append(
                    DiffFinding(
                        severity="high",
                        file=path,
                        line=first_line,
                        reason=f"JS/TS code uses {', '.join(sorted(cats))}",
                    )
                )
            elif added_logging_only and removed_logging_only and (fd.added_lines or fd.removed_lines):
                findings.append(
                    DiffFinding(
                        severity="low",
                        file=path,
                        line=first_line,
                        reason="logging or comment-only change",
                    )
                )
            elif fd.added_lines or fd.removed_lines:
                findings.append(
                    DiffFinding(
                        severity="low",
                        file=path,
                        line=first_line,
                        reason="code change with no high/medium risk markers",
                    )
                )
            continue

        # Shell script analysis
        if low_path.endswith(_SH_EXTENSIONS):
            first_line = fd.added_lines[0].line if fd.added_lines else (fd.removed_lines[0].line if fd.removed_lines else 1)
            added_cmd = "\n".join(dl.content for dl in fd.added_lines if not dl.content.strip().startswith("#"))
            cats = _analyze_shell_command(added_cmd) if added_cmd.strip() else set()
            if cats & {"network call", "eval/base64 decoding", "environment variable access"}:
                findings.append(
                    DiffFinding(
                        severity="high",
                        file=path,
                        line=first_line,
                        reason=f"shell script uses {', '.join(sorted(cats))}",
                    )
                )
            elif fd.added_lines or fd.removed_lines:
                findings.append(
                    DiffFinding(
                        severity="low",
                        file=path,
                        line=first_line,
                        reason="logging or comment-only change" if not added_cmd.strip() else "code change with no high/medium risk markers",
                    )
                )
            continue

        # Generic fallback for other file types
        if fd.added_lines or fd.removed_lines:
            first_line = fd.added_lines[0].line if fd.added_lines else fd.removed_lines[0].line
            findings.append(
                DiffFinding(
                    severity="low",
                    file=path,
                    line=first_line,
                    reason="code change with no high/medium risk markers",
                )
            )

    deduped = tuple(dict.fromkeys(findings))
    highest = "low"
    for finding in deduped:
        highest = _higher_risk(highest, finding.severity)
    return highest, deduped
