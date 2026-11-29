"""Deterministic log cleaning and pytest failure extraction."""

from dataclasses import dataclass
import re

from agent.config import DEFAULT_EXCERPT_LINES

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
)
_GITHUB_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s?"
)

_PYTEST_SESSION_RE = re.compile(r"^=+\s*(?:test session starts|FAILURES|ERRORS)\s*=+$")
_PYTEST_SHORT_SUMMARY_RE = re.compile(r"^=+\s*short test summary info\s*=+$", re.IGNORECASE)
_PYTEST_FINAL_SUMMARY_RE = re.compile(
    r"^=+\s*.*\b(?:failed|passed|errors?|skipped|xfailed|no tests ran)\b.*\bin\s+[\d.]+s\s*=+$",
    re.IGNORECASE,
)
_PYTEST_FAILED_LINE_RE = re.compile(r"^FAILED\s+(\S+)(?:\s+-\s+(.*))?$")
_PYTEST_ASSERTION_LINE_RE = re.compile(r"^E\s+(.*)$")

_JEST_FAIL_LINE_RE = re.compile(r"^\s*FAIL\s+(.+?)\s*$")
_JEST_BULLET_FAIL_RE = re.compile(r"^\s*[●×✕❯]\s+(.+?)\s*$")
_JEST_EXPECTED_RE = re.compile(r"^\s*Expected:\s*(.+)$")
_JEST_RECEIVED_RE = re.compile(r"^\s*Received:\s*(.+)$")
_JEST_TESTS_SUMMARY_RE = re.compile(r"^\s*Tests:\s+.*?\b\d+\s+failed\b.*$", re.IGNORECASE)

_ENV_TZ_RE = re.compile(r"\bTZ=([A-Za-z0-9_/+:-]+)")
_ENV_NODE_RE = re.compile(r"(?i)\bnode(?:\.js)?(?:\s+version)?[:\s]+v?(\d+\.\d+(?:\.\d+)?)\b")
_ENV_PYTHON_RE = re.compile(r"(?i)\bpython(?:\s+version)?[:\s]+(\d+\.\d+(?:\.\d+)?)\b")
_ENV_RUNNER_OS_RE = re.compile(r"\bRUNNER_OS=([A-Za-z0-9_.-]+)")


@dataclass(frozen=True)
class FailedTest:
    """Single extracted test failure entry."""

    test_id: str
    message: str


@dataclass(frozen=True)
class ParsedLog:
    """Structured result from parsing a CI job log."""

    is_pytest: bool
    failed_tests: tuple[FailedTest, ...]
    assertion_lines: tuple[str, ...]
    excerpt_lines: tuple[str, ...]
    env_hints: tuple[str, ...] = ()
    test_summary: str | None = None


def clean_log_line(line: str) -> str:
    """Strip BOM, CR, ANSI escape sequences, and leading GitHub Actions timestamps."""
    cleaned = line.rstrip("\r\n").lstrip("\ufeff")
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = _GITHUB_TIMESTAMP_RE.sub("", cleaned, count=1)
    return cleaned


def clean_log_lines(raw_log: str) -> list[str]:
    """Clean every line in a raw CI log string."""
    return [clean_log_line(line) for line in raw_log.splitlines()]


def _find_pytest_summary_index(lines: list[str]) -> int | None:
    """Find the index where the final pytest summary begins, if present."""
    for idx in range(len(lines) - 1, -1, -1):
        if _PYTEST_SHORT_SUMMARY_RE.match(lines[idx].strip()):
            return idx
    for idx in range(len(lines) - 1, -1, -1):
        if _PYTEST_FINAL_SUMMARY_RE.match(lines[idx].strip()):
            return idx
    return None


def _extract_env_hints(lines: list[str]) -> tuple[str, ...]:
    """Extract deterministic environment hints (TZ, Node, Python, RUNNER_OS) from log lines."""
    hints: list[str] = []
    seen: set[str] = set()

    def _add(hint: str) -> None:
        if hint not in seen:
            seen.add(hint)
            hints.append(hint)

    for line in lines:
        for match in _ENV_TZ_RE.finditer(line):
            _add(f"TZ={match.group(1)}")
        for match in _ENV_NODE_RE.finditer(line):
            _add(f"Node v{match.group(1)}")
        for match in _ENV_PYTHON_RE.finditer(line):
            _add(f"Python {match.group(1)}")
        for match in _ENV_RUNNER_OS_RE.finditer(line):
            _add(f"RUNNER_OS={match.group(1)}")
    return tuple(hints)


def parse_log(raw_log: str, max_excerpt_lines: int = DEFAULT_EXCERPT_LINES) -> ParsedLog:
    """Parse a raw CI log into failed tests, assertion lines, env hints, and a trimmed excerpt."""
    lines = clean_log_lines(raw_log)
    if not lines:
        return ParsedLog(
            is_pytest=False,
            failed_tests=(),
            assertion_lines=(),
            excerpt_lines=(),
            env_hints=(),
            test_summary=None,
        )

    failed_tests: list[FailedTest] = []
    seen_test_ids: set[str] = set()
    assertion_lines: list[str] = []
    is_pytest = False
    test_summary: str | None = None
    current_jest_file: str | None = None
    pending_expected: str | None = None

    for line in lines:
        stripped = line.strip()
        if (
            _PYTEST_SESSION_RE.match(stripped)
            or _PYTEST_SHORT_SUMMARY_RE.match(stripped)
            or _PYTEST_FINAL_SUMMARY_RE.match(stripped)
        ):
            is_pytest = True

        failed_match = _PYTEST_FAILED_LINE_RE.match(stripped)
        if failed_match:
            is_pytest = True
            test_id = failed_match.group(1)
            message = (failed_match.group(2) or "").strip()
            if test_id not in seen_test_ids:
                seen_test_ids.add(test_id)
                failed_tests.append(FailedTest(test_id=test_id, message=message))

        if _PYTEST_ASSERTION_LINE_RE.match(line):
            assertion_lines.append(line)

        jest_fail = _JEST_FAIL_LINE_RE.match(stripped)
        if jest_fail:
            target = jest_fail.group(1).strip()
            if ">" in target:
                current_jest_file = target.split(">", 1)[0].strip()
                if target not in seen_test_ids:
                    seen_test_ids.add(target)
                    failed_tests.append(FailedTest(test_id=target, message=""))
            else:
                current_jest_file = target

        bullet_fail = _JEST_BULLET_FAIL_RE.match(stripped)
        if bullet_fail and current_jest_file:
            test_name = bullet_fail.group(1).strip()
            test_id = f"{current_jest_file} > {test_name}"
            if test_id not in seen_test_ids:
                seen_test_ids.add(test_id)
                failed_tests.append(FailedTest(test_id=test_id, message=""))

        exp_match = _JEST_EXPECTED_RE.match(stripped)
        if exp_match:
            assertion_lines.append(stripped)
            pending_expected = exp_match.group(1).strip()

        rec_match = _JEST_RECEIVED_RE.match(stripped)
        if rec_match:
            assertion_lines.append(stripped)
            received_val = rec_match.group(1).strip()
            if failed_tests and not failed_tests[-1].message:
                msg = (
                    f"Expected: {pending_expected} | Received: {received_val}"
                    if pending_expected is not None
                    else f"Received: {received_val}"
                )
                last = failed_tests.pop()
                failed_tests.append(FailedTest(test_id=last.test_id, message=msg))
            pending_expected = None

        if _JEST_TESTS_SUMMARY_RE.match(stripped):
            test_summary = stripped

    if current_jest_file and not any(
        t.test_id == current_jest_file or t.test_id.startswith(f"{current_jest_file} > ")
        for t in failed_tests
    ):
        if current_jest_file not in seen_test_ids:
            seen_test_ids.add(current_jest_file)
            failed_tests.append(FailedTest(test_id=current_jest_file, message=""))

    if is_pytest:
        summary_idx = _find_pytest_summary_index(lines)
        cutoff = summary_idx if summary_idx is not None else len(lines)
        excerpt = lines[max(0, cutoff - max_excerpt_lines) : cutoff]
    else:
        excerpt = lines[-max_excerpt_lines:]

    return ParsedLog(
        is_pytest=is_pytest,
        failed_tests=tuple(failed_tests),
        assertion_lines=tuple(assertion_lines),
        excerpt_lines=tuple(excerpt),
        env_hints=_extract_env_hints(lines),
        test_summary=test_summary,
    )
