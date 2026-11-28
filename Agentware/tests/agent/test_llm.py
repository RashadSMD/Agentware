"""Unit tests for agent.llm OpenRouter fallback chain and budgeting."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import requests

from agent.audit import AuditLogger
from agent.llm import call_llm, extract_first_json_object, strip_think_blocks


def _ok_response(content: str, prompt_tokens: int = 120, completion_tokens: int = 45):
    """Build a mocked 200 OpenRouter chat completion response."""
    resp = MagicMock()
    resp.status_code = 200
    resp.headers = {}
    resp.json.return_value = {
        "choices": [{"message": {"content": content}}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
        },
    }
    return resp


def _status_response(status_code: int, headers: dict[str, str] | None = None):
    """Build a mocked HTTP error response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = {"error": "mock error"}
    return resp


def test_model1_429_falls_back_to_model2_and_succeeds(tmp_path: Path) -> None:
    """When model 1 returns 429 without Retry-After, model 2 is called and succeeds."""
    audit_path = tmp_path / "audit_log.jsonl"
    audit = AuditLogger(path=audit_path, run_id="10")
    session = MagicMock()
    session.post.side_effect = [
        _status_response(429),
        _ok_response('{"verdict": "real_bug"}'),
    ]

    res = call_llm(
        "sys prompt",
        "usr prompt",
        api_key="sk-or-v1-testkey123456",
        repo="RashadSMD/Agentware",
        models=("model/one:free", "model/two:free"),
        audit=audit,
        session=session,
    )

    assert res.success is True
    assert res.model == "model/two:free"
    assert res.data == {"verdict": "real_bug"}
    assert res.fallbacks_used == 1
    assert res.total_calls == 2

    # Verify request payload omits response_format and reasoning.
    sent_json = session.post.call_args_list[0].kwargs["json"]
    assert "response_format" not in sent_json
    assert "reasoning" not in sent_json
    assert sent_json["temperature"] == 0.1

    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [r["outcome"] for r in records] == ["rate_limited", "ok"]
    assert records[1]["prompt_tokens"] == 120
    assert records[1]["completion_tokens"] == 45
    raw_audit = audit_path.read_text(encoding="utf-8")
    assert "sys prompt" not in raw_audit
    assert "usr prompt" not in raw_audit
    assert "sk-or-v1-testkey123456" not in raw_audit


def test_429_with_retry_after_caps_sleep_and_retries_once(tmp_path: Path) -> None:
    """429 with Retry-After sleeps at most 10s, retries once on same model, then moves on."""
    audit = AuditLogger(path=tmp_path / "audit_log.jsonl", run_id="11")
    session = MagicMock()
    session.post.side_effect = [
        _status_response(429, headers={"Retry-After": "45"}),
        _status_response(429),
        _ok_response('{"ok": true}'),
    ]
    sleeps: list[float] = []

    res = call_llm(
        "sys",
        "usr",
        api_key="sk-or-v1-testkey123456",
        models=("model/one:free", "model/two:free"),
        audit=audit,
        max_calls=4,
        retries_per_model=1,
        session=session,
        sleep_fn=sleeps.append,
    )

    assert res.success is True
    assert res.model == "model/two:free"
    assert sleeps == [10.0]
    assert res.total_calls == 3


def test_timeout_and_bad_json_fall_through_to_next_model(tmp_path: Path) -> None:
    """Timeouts and unparsable JSON fall through cleanly to the next model."""
    audit_path = tmp_path / "audit_log.jsonl"
    audit = AuditLogger(path=audit_path, run_id="12")
    session = MagicMock()
    session.post.side_effect = [
        requests.Timeout("timed out"),
        _ok_response("Sorry, I cannot output JSON right now."),
        _ok_response('{"status": "recovered"}'),
    ]

    res = call_llm(
        "sys",
        "usr",
        api_key="sk-or-v1-testkey123456",
        models=("m1", "m2", "m3"),
        audit=audit,
        max_calls=4,
        session=session,
    )

    assert res.success is True
    assert res.model == "m3"
    assert res.data == {"status": "recovered"}
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [r["outcome"] for r in records] == ["timeout", "bad_json", "ok"]


def test_401_stops_chain_immediately(tmp_path: Path) -> None:
    """HTTP 401/403 means bad key and must abort remaining models immediately."""
    audit = AuditLogger(path=tmp_path / "audit_log.jsonl", run_id="13")
    session = MagicMock()
    session.post.side_effect = [
        _status_response(401),
        _ok_response('{"never": "reached"}'),
    ]

    res = call_llm(
        "sys",
        "usr",
        api_key="sk-or-v1-badkey123456",
        models=("m1", "m2"),
        audit=audit,
        session=session,
    )

    assert res.success is False
    assert res.total_calls == 1
    assert session.post.call_count == 1
    assert res.failure_reason == "auth_error_401"


def test_extract_json_strips_think_blocks_and_code_fences() -> None:
    """<think> blocks and markdown code fences should be stripped before JSON parsing."""
    raw = (
        "<think>\nLet me analyze {fake: json} carefully.\n</think>\n"
        "Here is the diagnosis:\n"
        "```json\n"
        '{"verdict": "flaky", "root_cause": "timing"}\n'
        "```\n"
        "Hope that helps!"
    )
    assert "Let me analyze" not in strip_think_blocks(raw)
    parsed = extract_first_json_object(raw)
    assert parsed == {"verdict": "flaky", "root_cause": "timing"}


def test_llm_max_calls_budget_enforced(tmp_path: Path) -> None:
    """Global LLM_MAX_CALLS budget limits total requests across all models."""
    audit = AuditLogger(path=tmp_path / "audit_log.jsonl", run_id="14")
    session = MagicMock()
    session.post.return_value = _status_response(503)

    res = call_llm(
        "sys",
        "usr",
        api_key="sk-or-v1-testkey123456",
        models=("m1", "m2", "m3", "m4", "m5"),
        audit=audit,
        max_calls=2,
        session=session,
    )

    assert res.success is False
    assert res.total_calls == 2
    assert session.post.call_count == 2


def test_llm_models_falls_back_when_unset_empty_or_whitespace(monkeypatch) -> None:
    """LLM_MODELS falls back to DEFAULT_LLM_MODELS when unset, empty, or whitespace-only."""
    from agent.config import DEFAULT_LLM_MODELS, load_config, parse_llm_models

    monkeypatch.delenv("LLM_MODELS", raising=False)
    assert load_config().llm_models == DEFAULT_LLM_MODELS

    for raw in ("", "   ", ", , "):
        monkeypatch.setenv("LLM_MODELS", raw)
        assert load_config().llm_models == DEFAULT_LLM_MODELS

    assert parse_llm_models(None) == DEFAULT_LLM_MODELS
    assert parse_llm_models(" model-a:free , , model-b:free , ") == (
        "model-a:free",
        "model-b:free",
    )
