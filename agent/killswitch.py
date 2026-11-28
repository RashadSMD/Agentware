"""Fail-closed kill switch check for build-agent."""

import os


def is_agent_enabled(enabled_value: str | None = None) -> bool:
    """Return True only when AGENT_ENABLED is exactly 'true' (fail closed)."""
    if enabled_value is None:
        enabled_value = os.environ.get("AGENT_ENABLED")
    return enabled_value == "true"
