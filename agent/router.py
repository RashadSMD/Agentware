"""Deterministic structural router for Trap Pack and CI inputs (no LLM)."""

import re
from typing import Literal

from agent.audit import AuditLogger

InputKind = Literal["ci_log", "pull_request", "issue", "unknown"]

_PR_BASE_RE = re.compile(r"(?im)^base:\s*\S+")
_PR_HEAD_RE = re.compile(r"(?im)^head:\s*\S+")
_DIFF_GIT_RE = re.compile(r"(?m)^diff --git\s+")
_DIFF_HUNK_RE = re.compile(r"(?m)^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@")
_DIFF_FILE_HEADER_RE = re.compile(r"(?m)^(?:---|\+\+\+)\s+(?:[ab]/|\S+)")

_ISSUE_HEADER_RE = re.compile(r"(?im)^issue\s*#\d+\b")
_ISSUE_OPENED_BY_RE = re.compile(r"(?im)^opened\s+by\b\s*:?")

_PYTEST_MARKER_RE = re.compile(
    r"(?im)(?:^=+\s*(?:test session starts|FAILURES|ERRORS|short test summary info)\s*=+$"
    r"|^FAILED\s+\S+"
    r"|^=+\s*.*\b(?:failed|passed|errors?|skipped)\b.*\bin\s+[\d.]+s\s*=+$)"
)
_JEST_VITEST_MARKER_RE = re.compile(
    r"(?m)(?:^\s*(?:FAIL|PASS)\s+\S+"
    r"|^\s*Tests:\s+.*\b(?:failed|passed|total)\b"
    r"|^\s*Test Suites:\s+)"
)
_EXIT_CODE_RE = re.compile(r"(?im)\bexit\s+code\s*[:=]?\s*\d+")


def classify_input(text: str, audit: AuditLogger | None = None) -> InputKind:
    """Classify raw input text into ci_log | pull_request | issue | unknown."""
    if not text or not text.strip():
        if audit is not None:
            audit.log("out_of_scope", reason="empty_input")
        return "unknown"

    has_base = bool(_PR_BASE_RE.search(text))
    has_head = bool(_PR_HEAD_RE.search(text))
    has_diff_git = bool(_DIFF_GIT_RE.search(text))
    has_diff_hunk = bool(_DIFF_HUNK_RE.search(text))
    has_diff_files = bool(_DIFF_FILE_HEADER_RE.search(text))

    if ((has_base or has_head) and (has_diff_hunk or has_diff_git or has_diff_files)) or (
        has_diff_git and has_diff_hunk
    ):
        return "pull_request"

    if _ISSUE_HEADER_RE.search(text) or _ISSUE_OPENED_BY_RE.search(text):
        return "issue"

    if (
        _PYTEST_MARKER_RE.search(text)
        or _JEST_VITEST_MARKER_RE.search(text)
        or _EXIT_CODE_RE.search(text)
    ):
        return "ci_log"

    if audit is not None:
        audit.log("out_of_scope", reason="unrecognized_input")
    return "unknown"
