"""Unit tests for the fail-closed kill switch."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agent.config import load_config
from agent.killswitch import is_agent_enabled
from agent.main import run_agent


@pytest.mark.parametrize("value", [None, "", "false", "TRUE", "True", "1", "yes", "true "])
def test_killswitch_fails_closed(value: str | None, monkeypatch: pytest.MonkeyPatch) -> None:
    """Kill switch must fail closed for anything other than exact 'true'."""
    if value is None:
        monkeypatch.delenv("AGENT_ENABLED", raising=False)
    else:
        monkeypatch.setenv("AGENT_ENABLED", value)

    assert is_agent_enabled() is False


def test_killswitch_enabled_exact_true(monkeypatch: pytest.MonkeyPatch) -> None:
    """Kill switch allows execution only when AGENT_ENABLED is exact 'true'."""
    monkeypatch.setenv("AGENT_ENABLED", "true")
    assert is_agent_enabled() is True


def test_run_agent_disabled_writes_audit_summary_and_skips_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When disabled, run_agent audits 'disabled', writes step summary, and calls no API."""
    audit_path = tmp_path / "audit_log.jsonl"
    summary_path = tmp_path / "summary.md"

    monkeypatch.setenv("AGENT_ENABLED", "false")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))
    monkeypatch.setenv("GITHUB_REPOSITORY", "RashadSMD/Agentware")
    monkeypatch.setenv("RUN_ID", "101")

    mock_client = MagicMock()
    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    mock_client.get_prs_for_commit.assert_not_called()
    mock_client.list_run_jobs.assert_not_called()

    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    assert records[0]["event"] == "disabled"
    assert records[0]["run_id"] == "101"

    assert "disabled" in summary_path.read_text(encoding="utf-8").lower()
