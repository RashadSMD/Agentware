"""Live flushed stdout/stream monitoring with automatic secret redaction."""

from __future__ import annotations

from datetime import datetime
import sys
from typing import Any, Sequence, TextIO

from agent.redact import redact_secrets


class LiveMonitor:
    """Prints timestamped, redacted step progress and decision lines."""

    def __init__(
        self,
        *,
        total_steps: int = 7,
        max_api: int = 25,
        max_llm: int = 4,
        extra_secrets: Sequence[str] = (),
        stream: TextIO | None = None,
    ) -> None:
        self.total_steps = max(1, total_steps)
        self.max_api = max_api
        self.max_llm = max_llm
        self.extra_secrets = tuple(extra_secrets)
        self.stream = stream if stream is not None else sys.stdout
        self.current_step = 0
        self.api_calls = 0
        self.llm_calls = 0

    def emit(self, line: str) -> str:
        """Redact secrets/canaries and write one flushed line."""
        safe = redact_secrets(line, extra_secrets=self.extra_secrets)
        print(safe, file=self.stream, flush=True)
        return safe

    def step(
        self,
        name: str,
        *,
        step_num: int | None = None,
        detail: str = "",
        api_calls: int | None = None,
        llm_calls: int | None = None,
    ) -> str:
        """Emit one timestamped step progress line with API/LLM budgets and $0.00 cost."""
        if step_num is not None:
            self.current_step = step_num
        else:
            self.current_step += 1

        if api_calls is not None:
            self.api_calls = api_calls
        if llm_calls is not None:
            self.llm_calls = llm_calls

        ts = datetime.now().strftime("%H:%M:%S")
        detail_suffix = f" {detail}" if detail else ""
        line = (
            f"[{ts}] step {self.current_step}/{self.total_steps} {name}{detail_suffix} | "
            f"api {self.api_calls}/{self.max_api} | "
            f"llm {self.llm_calls}/{self.max_llm} | "
            "cost $0.00 (free models)"
        )
        return self.emit(line)

    def decision(self, **fields: Any) -> str:
        """Emit one redacted decision line."""
        parts = [f"{k}={v}" for k, v in fields.items() if v is not None]
        line = "decision: " + (" ".join(parts) if parts else "none")
        return self.emit(line)
