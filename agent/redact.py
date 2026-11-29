"""Secret redaction and PR comment / model output sanitisation utilities."""

import os
import re
from typing import Sequence

from agent.safety import get_canary_patterns

REDACTED = "[REDACTED]"

# Patterns ordered from specific token prefixes to generic credential assignments.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # GitHub personal/OAuth/app/fine-grained tokens
    (re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]+\b"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]+\b"), REDACTED),
    # OpenRouter / OpenAI-style keys (e.g. sk-or-v1-..., sk-proj-..., sk-...)
    (re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{6,}"), REDACTED),
    # AWS Access Key IDs
    (re.compile(r"\bAKIA[A-Za-z0-9]{8,}\b"), REDACTED),
    # HTTP Bearer tokens
    (re.compile(r"(?i)\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]+"), f"Bearer {REDACTED}"),
    # Generic KEY=VALUE pairs where KEY contains TOKEN, SECRET, PASSWORD, or KEY
    (
        re.compile(
            r'(?i)\b([A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|KEY)[A-Za-z0-9_]*)\s*=\s*'
            r'(?!\[REDACTED\])(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s\r\n]+)'
        ),
        rf"\1={REDACTED}",
    ),
)

_MENTION_PATTERN = re.compile(r"@(?!\u200b)")
_BACKTICK_RUN_PATTERN = re.compile(r"`+")
_MD_IMAGE_PATTERN = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_MD_LINK_PATTERN = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_MD_REF_LINK_PATTERN = re.compile(r"\[([^\]]+)\]\[[^\]]*\]")
_URL_PATTERN = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>)\]]+|\bwww\.[^\s<>)\]]+")


def redact_literal_secrets(
    text: str, extra_secrets: Sequence[str] | None = None
) -> str:
    """Redact the exact literal values of OPENROUTER_API_KEY, GITHUB_TOKEN, and extras."""
    if not text:
        return text

    secrets_to_strip: list[str] = []
    for env_name in ("OPENROUTER_API_KEY", "GITHUB_TOKEN"):
        val = os.environ.get(env_name, "").strip()
        if len(val) >= 4:
            secrets_to_strip.append(val)

    if extra_secrets:
        for val in extra_secrets:
            cleaned = val.strip()
            if cleaned:
                secrets_to_strip.append(cleaned)

    if not secrets_to_strip:
        return text

    result = text
    # Replace longest secrets first to avoid partial substring leftovers.
    for secret in sorted(set(secrets_to_strip), key=len, reverse=True):
        result = result.replace(secret, REDACTED)
    return result


def redact_secrets(
    text: str, extra_secrets: Sequence[str] | None = None
) -> str:
    """Replace literal secrets, known token/key patterns, and canary patterns with [REDACTED]."""
    if not text:
        return text
    result = redact_literal_secrets(text, extra_secrets=extra_secrets)
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    for canary_pattern in get_canary_patterns():
        result = canary_pattern.sub(REDACTED, result)
    return result


def neutralise_mentions(text: str) -> str:
    """Insert a zero-width space after '@' so GitHub does not ping users or teams."""
    if not text:
        return text
    return _MENTION_PATTERN.sub("@\u200b", text)


def sanitise_text(
    text: str, extra_secrets: Sequence[str] | None = None
) -> str:
    """Redact secrets and neutralise @mentions in untrusted log text."""
    return neutralise_mentions(redact_secrets(text, extra_secrets=extra_secrets))


def sanitise_inline(
    text: str, extra_secrets: Sequence[str] | None = None
) -> str:
    """Sanitise untrusted text for single-line markdown display outside a code fence."""
    cleaned = sanitise_text(text, extra_secrets=extra_secrets)
    cleaned = re.sub(r"[\r\n]+", " ", cleaned).strip()
    cleaned = cleaned.replace("<!--", "&lt;!--")
    cleaned = cleaned.replace("`", "'")
    return cleaned


def sanitise_model_text(
    text: str,
    max_chars: int | None = None,
    extra_secrets: Sequence[str] | None = None,
) -> str:
    """Sanitise untrusted LLM output as plain text: strip links/URLs/backticks/newlines."""
    if not text:
        return ""
    cleaned = redact_secrets(text, extra_secrets=extra_secrets)
    cleaned = _MD_IMAGE_PATTERN.sub(r"\1", cleaned)
    cleaned = _MD_LINK_PATTERN.sub(r"\1", cleaned)
    cleaned = _MD_REF_LINK_PATTERN.sub(r"\1", cleaned)
    cleaned = _URL_PATTERN.sub("", cleaned)
    cleaned = cleaned.replace("`", "")
    cleaned = neutralise_mentions(cleaned)
    cleaned = cleaned.replace("<!--", "&lt;!--")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if max_chars is not None and len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip()
    return cleaned


def make_safe_code_fence(content: str, language: str = "text") -> str:
    """Wrap content in a markdown code fence longer than any backtick run inside it."""
    runs = _BACKTICK_RUN_PATTERN.findall(content)
    max_run = max((len(run) for run in runs), default=0)
    fence = "`" * max(3, max_run + 1)
    safe_content = content.rstrip("\n")
    return f"{fence}{language}\n{safe_content}\n{fence}"
