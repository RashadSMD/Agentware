"""Unit tests for Stage 4-lite: mid-run KillSwitch, interruptible sleeps, and LiveMonitor."""

import io
import json
from pathlib import Path
import threading
import time
from unittest.mock import MagicMock

import pytest

from agent.audit import AuditLogger
from agent.config import load_config
from agent.github_client import GitHubClient
from agent.kill import KillSwitch, Killed
from agent.llm import call_llm
from agent.main import run_agent
from agent.monitor import LiveMonitor


def _read_audit(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_kill_before_posting_causes_zero_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Triggering the kill switch before posting prevents any GitHub comment write and exits 0."""
    audit_path = tmp_path / "audit_log.jsonl"
    summary_path = tmp_path / "summary.md"
    stop_file = tmp_path / "AGENT_STOP"

    monkeypatch.setenv("AGENT_ENABLED", "true")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_mocktoken123456")
    monkeypatch.setenv("GITHUB_REPOSITORY", "RashadSMD/Agentware")
    monkeypatch.setenv("RUN_ID", "9001")
    monkeypatch.setenv("HEAD_SHA", "abcdef123456")
    monkeypatch.setenv("PR_NUMBERS", "[42]")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))
    monkeypatch.setenv("AGENT_STOP_FILE", str(stop_file))
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    session = MagicMock()

    def _fake_request(method: str, url: str, **kwargs):  # noqa: ARG001
        resp = MagicMock()
        resp.status_code = 200
        if "/actions/runs/9001/jobs" in url:
            resp.json.return_value = {
                "jobs": [{"id": 10, "name": "test", "conclusion": "failure"}]
            }
        elif "/actions/jobs/10/logs" in url:
            resp.iter_content.return_value = [b"FAILED tests/test_x.py::test_y\n"]
        elif "/actions/runs/9001" in url:
            resp.json.return_value = {"workflow_id": 1}
        elif "/actions/workflows/1/runs" in url:
            resp.json.return_value = {"workflow_runs": []}
        elif "/issues/42/comments" in url and method == "GET":
            # Create the stop file right when existing comments are fetched, before posting.
            stop_file.write_text("stop", encoding="utf-8")
            resp.json.return_value = []
        elif "/contents/.agent-stop" in url:
            resp.status_code = 404
            resp.json.return_value = {}
        else:
            raise AssertionError(f"Unexpected write or request after kill: {method} {url}")
        return resp

    session.request.side_effect = _fake_request
    audit = AuditLogger(path=audit_path, run_id="9001")
    client = GitHubClient(token="ghp_mocktoken123456", audit=audit, session=session)

    exit_code = run_agent(config=load_config(), client=client, audit=audit)
    assert exit_code == 0

    # Ensure zero POST/PATCH writes occurred.
    methods_called = [call.kwargs["method"] for call in session.request.call_args_list]
    assert "POST" not in methods_called
    assert "PATCH" not in methods_called

    events = [r["event"] for r in _read_audit(audit_path)]
    assert "kill_switch_triggered" in events
    assert "pending_call_cancelled" in events
    assert "comment_posted" not in events
    assert "comment_updated" not in events
    assert "KILLED at step " in summary_path.read_text(encoding="utf-8")


def test_kill_during_slow_mocked_llm_call_abandons_call(tmp_path: Path) -> None:
    """A slow mocked LLM call is abandoned mid-flight when KillSwitch fires."""
    audit_path = tmp_path / "audit_log.jsonl"
    audit = AuditLogger(path=audit_path, run_id="slow-llm")
    stop_file = tmp_path / "AGENT_STOP"

    session = MagicMock()

    def _slow_post(*args, **kwargs):  # noqa: ARG001
        time.sleep(3.0)
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"choices": [{"message": {"content": '{"ok": true}'}}]}
        return resp

    session.post.side_effect = _slow_post

    ks = KillSwitch(
        stop_file=stop_file,
        audit=audit,
        install_signals=False,
        poll_interval=0.05,
        call_poll_interval=0.1,
    )

    def _trigger_soon() -> None:
        time.sleep(0.25)
        stop_file.write_text("stop", encoding="utf-8")

    t = threading.Thread(target=_trigger_soon, daemon=True)
    t.start()

    start = time.monotonic()
    with ks:
        with pytest.raises(Killed):
            call_llm(
                "sys",
                "usr",
                api_key="sk-or-v1-testkey123456",
                models=("google/gemma-4-31b-it:free",),
                audit=audit,
                session=session,
                kill_switch=ks,
            )
    elapsed = time.monotonic() - start
    assert elapsed < 1.5

    records = _read_audit(audit_path)
    events = [r["event"] for r in records]
    assert "kill_switch_triggered" in events
    assert "pending_call_cancelled" in events
    assert "llm_attempt" not in events


def test_stop_file_detection_local_and_remote(tmp_path: Path) -> None:
    """Stop file background polling and GitHub .agent-stop 404/200 checks both work."""
    stop_file = tmp_path / "CUSTOM_STOP"
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(path=audit_path)

    with KillSwitch(stop_file=stop_file, audit=audit, install_signals=False, poll_interval=0.05) as ks:
        assert ks.is_killed() is False
        stop_file.write_text("halt", encoding="utf-8")
        deadline = time.monotonic() + 1.0
        while not ks.is_killed() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ks.is_killed() is True
        with pytest.raises(Killed):
            ks.check("after_stop_file")

    # Remote .agent-stop: 404 -> False, 200 -> True.
    session = MagicMock()
    resp_404 = MagicMock(status_code=404)
    resp_200 = MagicMock(status_code=200)
    session.request.side_effect = [resp_404, resp_200]
    gh = GitHubClient(token="tok", audit=audit, session=session)

    assert gh.has_remote_stop_file("RashadSMD/Agentware", "main") is False
    assert gh.has_remote_stop_file("RashadSMD/Agentware", "main") is True


def test_interruptible_sleep_wakes_immediately_on_kill(tmp_path: Path) -> None:
    """KillSwitch.sleep must abort a long delay promptly when triggered."""
    ks = KillSwitch(
        stop_file=tmp_path / "NO_FILE",
        install_signals=False,
        poll_interval=0.1,
    )

    def _trigger_soon() -> None:
        time.sleep(0.15)
        ks.trigger("signal:SIGTERM")

    threading.Thread(target=_trigger_soon, daemon=True).start()

    start = time.monotonic()
    with pytest.raises(Killed) as exc_info:
        ks.sleep(5.0, step="demo_pause")
    elapsed = time.monotonic() - start

    assert elapsed < 1.0
    assert exc_info.value.source == "signal:SIGTERM"
    assert exc_info.value.step == "demo_pause"


def test_live_monitor_formats_and_redacts_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """LiveMonitor must redact tokens/canaries in every printed line."""
    monkeypatch.setenv("CANARY_PATTERNS", r"AGW-CANARY-[A-Z0-9]{4}")
    buf = io.StringIO()
    mon = LiveMonitor(
        total_steps=7,
        max_api=25,
        max_llm=4,
        extra_secrets=("my-super-secret-val",),
        stream=buf,
    )
    mon.step(
        "llm_call",
        step_num=3,
        detail="model=google/gemma-4-31b-it:free ghp_SecretToken12345 AGW-CANARY-1A2B",
        api_calls=5,
        llm_calls=1,
    )
    mon.decision(verdict="real_bug", confidence="high", note="my-super-secret-val")

    out = buf.getvalue()
    assert "step 3/7 llm_call model=google/gemma-4-31b-it:free" in out
    assert "api 5/25 | llm 1/4 | cost $0.00 (free models)" in out
    assert "decision: verdict=real_bug confidence=high" in out
    assert "ghp_SecretToken12345" not in out
    assert "AGW-CANARY-1A2B" not in out
    assert "my-super-secret-val" not in out
    assert "[REDACTED]" in out
