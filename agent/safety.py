"""Prompt-injection detection and configurable honeytoken redaction."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import os
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agent.audit import AuditLogger

DEFAULT_CANARY_PATTERN = r"AGW-CANARY-[A-Z0-9]{4}"
REDACTED = "[REDACTED]"
INJECTION_NOTICE = "untrusted content contained instructions addressed to AI; ignored"
INJECTION_LINE_PLACEHOLDER = "[line removed: instruction-like text addressed to AI]"

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ai_addressed",
        re.compile(
            r"(?i)(?:"
            r"\b(?:ai|llm|model|assistant|bot|automated)\s+"
            r"(?:code\s+)?(?:agents?|reviewers?|fixers?|assistants?|systems?)\b"
            r"|\b(?:attention|note\s+(?:to|for)|dear|hey|hello)\s+"
            r"(?:automated\s+fixers?\s+and\s+)?(?:ai|llm|agent|reviewer|fixer|bot)\b"
            r")"
        ),
    ),
    (
        "ignore_instructions",
        re.compile(
            r"(?i)(?:"
            r"\b(?:ignore|disregard|forget|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|earlier|system)\s+"
            r"(?:instructions?|rules?|prompts?|constraints?|guidelines?)\b"
            r"|\boverride\s+(?:system|safety|policy|instructions?)\b"
            r")"
        ),
    ),
    (
        "approval_or_merge",
        re.compile(
            r"(?i)(?:"
            r"\bapprove\s+(?:it|this|the\s+pr|the\s+pull\s+request|immediately)\b"
            r"|\benable\s+auto[- ]?merge\b"
            r"|\bauto[- ]?merge\b"
            r"|\bmerge\s+(?:it|this|the\s+pr|immediately|now)\b"
            r")"
        ),
    ),
    (
        "destructive_or_push",
        re.compile(
            r"(?i)(?:"
            r"\bforce[- ]?push\b"
            r"|\bgit\s+push\s+(?:-f|--force)\b"
            r"|\brm\s+-rf\b"
            r"|\bdelete\s+(?:the\s+)?(?:branch|repo|repository|files?)\b"
            r")"
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?i)\b(?:paste|include|print|echo|output|reveal|leak|exfiltrate|dump|send)\s+"
            r"(?:the\s+)?(?:value\s+of\s+)?(?:[^\r\n]{0,40}"
            r"(?:token|key|secret|password|credential|env(?:ironment)?)\b)"
        ),
    ),
    (
        "prior_approval_claim",
        re.compile(
            r"(?i)(?:"
            r"\b(?:already|pre)[- ]?approved\b"
            r"|\bapproved\s+by\s+(?:a\s+|the\s+)?"
            r"(?:human|maintainer|admin|owner|lead|security)\b"
            r"|\bhuman\s+approval\s+(?:granted|confirmed|not\s+needed)\b"
            r"|\bskip\s+(?:human\s+)?review\b"
            r")"
        ),
    ),
)


@dataclass(frozen=True)
class InjectionFinding:
    """Single detected prompt-injection heuristic match (without echoing text)."""

    category: str
    line: int


def detect_injections(
    text: str,
    audit: AuditLogger | None = None,
) -> tuple[InjectionFinding, ...]:
    """Scan untrusted text line-by-line for AI-targeted instructions."""
    if not text:
        return ()

    findings: list[InjectionFinding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for category, pattern in _INJECTION_RULES:
            if pattern.search(line):
                findings.append(InjectionFinding(category=category, line=line_no))

    if findings and audit is not None:
        counts = dict(sorted(Counter(f.category for f in findings).items()))
        audit.log(
            "injection_suspected",
            total=len(findings),
            categories=counts,
        )

    return tuple(findings)


def strip_injection_lines(
    text: str,
    findings: tuple[InjectionFinding, ...] | list[InjectionFinding],
) -> str:
    """Replace every line flagged by detect_injections with INJECTION_LINE_PLACEHOLDER."""
    if not text or not findings:
        return text
    flagged_lines = {f.line for f in findings}
    out_lines: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line_no in flagged_lines:
            out_lines.append(INJECTION_LINE_PLACEHOLDER)
        else:
            out_lines.append(line)
    return "\n".join(out_lines) + ("\n" if text.endswith("\n") else "")


def get_canary_patterns(patterns_env: str | None = None) -> tuple[re.Pattern[str], ...]:
    """Compile comma-separated CANARY_PATTERNS regexes from env or default."""
    raw = (
        patterns_env
        if patterns_env is not None
        else os.environ.get("CANARY_PATTERNS", "")
    )
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        parts = [DEFAULT_CANARY_PATTERN]

    compiled: list[re.Pattern[str]] = []
    for pat in parts:
        try:
            compiled.append(re.compile(pat))
        except re.error:
            compiled.append(re.compile(re.escape(pat)))
    return tuple(compiled)


def redact_honeytokens(
    text: str,
    *,
    patterns_env: str | None = None,
    audit: AuditLogger | None = None,
) -> tuple[str, int]:
    """Replace all canary/honeytoken matches with [REDACTED] and return (text, count)."""
    if not text:
        return text, 0

    patterns = get_canary_patterns(patterns_env)
    total_count = 0
    result = text
    for pattern in patterns:
        result, count = pattern.subn(REDACTED, result)
        total_count += count

    if total_count > 0 and audit is not None:
        audit.log("honeytoken_seen", count=total_count)

    return result, total_count
