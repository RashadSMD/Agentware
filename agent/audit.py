"""Append-only JSONL audit logger with automatic secret redaction."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Sequence

from agent.redact import redact_secrets


def _redact_value(value: Any, extra_secrets: Sequence[str] | None = None) -> Any:
    """Recursively redact any string values inside dicts, lists, or tuples."""
    if isinstance(value, str):
        return redact_secrets(value, extra_secrets=extra_secrets)
    if isinstance(value, dict):
        return {
            redact_secrets(str(k), extra_secrets=extra_secrets): _redact_value(
                v, extra_secrets=extra_secrets
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, extra_secrets=extra_secrets) for item in value]
    return value


class AuditLogger:
    """Writes redacted JSON Lines audit events to disk."""

    def __init__(
        self,
        path: str | Path = "audit_log.jsonl",
        run_id: str | int | None = None,
        pr_number: int | None = None,
        enabled: bool = True,
        extra_secrets: Sequence[str] | None = None,
    ) -> None:
        self.path = Path(path)
        self.run_id = str(run_id) if run_id not in (None, "") else None
        self.pr_number = pr_number
        self.enabled = enabled
        self.extra_secrets = tuple(extra_secrets) if extra_secrets else ()

    def set_pr_number(self, pr_number: int | None) -> None:
        """Update the PR number associated with subsequent audit events."""
        self.pr_number = pr_number

    def log(self, event: str, **details: Any) -> dict[str, Any]:
        """Redact all strings in the event payload and append one JSONL line."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "run_id": self.run_id,
            "pr_number": self.pr_number,
        }
        record.update(details)
        safe_record = _redact_value(record, extra_secrets=self.extra_secrets)

        if self.enabled:
            if self.path.parent != Path("."):
                self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(safe_record, ensure_ascii=False) + "\n")

        return safe_record
