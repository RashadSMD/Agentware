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


@dataclass(frozen=True)
class FailedTest:
    """Single extracted pytest failure entry."""

    test_id: str
    message: str


@dataclass(frozen=True)
class ParsedLog:
    """Structured result from parsing a CI job log."""

    is_pytest: bool
    failed_tests: tuple[FailedTest, ...]
    assertion_lines: tuple[str, ...]
    excerpt_lines: tuple[str, ...]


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


def parse_log(raw_log: str, max_excerpt_lines: int = DEFAULT_EXCERPT_LINES) -> ParsedLog:
    """Parse a raw CI log into failed tests, assertion lines, and a trimmed excerpt."""
    lines = clean_log_lines(raw_log)
    if not lines:
        return ParsedLog(
            is_pytest=False,
            failed_tests=(),
            assertion_lines=(),
            excerpt_lines=(),
        )

    failed_tests: list[FailedTest] = []
    seen_test_ids: set[str] = set()
    assertion_lines: list[str] = []
    is_pytest = False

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
    )
