"""Unit tests for Stage 2 diagnosis prompts, validation, evidence checks, and safety."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agent.config import COMMENT_MARKER, load_config
from agent.diagnose import (
    UNTRUSTED_LOG_END,
    UNTRUSTED_LOG_START,
    build_prompt_log_section,
    build_user_prompt,
    run_diagnosis,
    validate_and_sanitise_diagnosis,
)
from agent.log_parser import parse_log
from agent.main import JobReport, build_comment, run_agent
from agent.redact import redact_literal_secrets

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_invalid_enum_rejected_and_falls_through_to_next_model(tmp_path: Path) -> None:
    """Invalid enum value in model 1 output must be rejected and fall through to model 2."""
    bad_enum_payload = json.dumps(
        {
            "verdict": "definitely_broken",  # invalid enum
            "root_cause": "Assertion failed",
            "suggested_fix": "Fix assertion",
            "confidence": "high",
            "evidence": ["assert 7 == 12"],
        }
    )
    good_payload = json.dumps(
        {
            "verdict": "real_bug",
            "root_cause": "multiply returned 7 instead of 12",
            "suggested_fix": "Return a * b in multiply",
            "confidence": "high",
            "evidence": ["assert 7 == 12"],
        }
    )

    session = MagicMock()
    resp1 = MagicMock(status_code=200, headers={})
    resp1.json.return_value = {"choices": [{"message": {"content": bad_enum_payload}}]}
    resp2 = MagicMock(status_code=200, headers={})
    resp2.json.return_value = {"choices": [{"message": {"content": good_payload}}]}
    session.post.side_effect = [resp1, resp2]

    outcome = run_diagnosis(
        repo="RashadSMD/Agentware",
        short_sha="abc1234",
        failed_jobs=["test"],
        failure_summary="FAILED tests/test_calculator.py::test_multiply",
        log_excerpt="E       assert 7 == 12",
        history_line="main: last 10 runs = 8 success, 2 failure (current run_attempt=1)",
        api_key="sk-or-v1-testkey123456",
        models=("m1:free", "m2:free"),
        session=session,
    )

    assert outcome.diagnosis is not None
    assert outcome.succeeded_model == "m2:free"
    assert outcome.fallbacks_used == 1
    assert outcome.diagnosis.verdict == "real_bug"


def test_hallucinated_evidence_dropped_and_confidence_forced_low() -> None:
    """Evidence not matching the sent log is dropped and forces low confidence + note."""
    payload = {
        "verdict": "real_bug",
        "root_cause": "Null pointer in database driver",
        "suggested_fix": "Check connection string",
        "confidence": "high",
        "evidence": [
            "completely fabricated line from nowhere",
            "assert   7   ==   12",  # matches after whitespace normalisation
        ],
    }
    res = validate_and_sanitise_diagnosis(
        payload,
        "E       assert 7 == 12\ntests/test_calculator.py:18: AssertionError",
        model="m1:free",
    )
    assert res.evidence == ("assert 7 == 12",)
    assert res.confidence == "high"
    assert res.note is None

    # Now test when ALL evidence items are fabricated.
    payload_none = {**payload, "evidence": ["totally made up line"]}
    res_none = validate_and_sanitise_diagnosis(
        payload_none,
        "E       assert 7 == 12",
        model="m1:free",
    )
    assert res_none.evidence == ()
    assert res_none.confidence == "low"
    assert res_none.note == "no verifiable evidence from the log"


def test_model_output_links_mentions_backticks_neutralised_in_comment() -> None:
    """Model returning '@someone http://evil.example [click](http://x)' must be neutralised."""
    payload = {
        "verdict": "real_bug",
        "root_cause": "Ping @someone http://evil.example [click](http://x) `rm -rf`",
        "suggested_fix": "See ![img](https://evil.example/a.png) and www.bad.example",
        "confidence": "medium",
        "evidence": ["assert 7 == 12"],
    }
    diag = validate_and_sanitise_diagnosis(
        payload, "E       assert 7 == 12", model="google/gemma-4-31b-it:free"
    )
    comment = build_comment(
        repo="RashadSMD/Agentware",
        run_id="555",
        head_sha="abcdef123",
        job_reports=[JobReport(job_name="test", parsed=parse_log("E       assert 7 == 12"))],
        max_comment_chars=4000,
        diagnosis=diag,
    )

    assert "@someone" not in comment
    assert "@\u200bsomeone" in comment
    assert "http://evil.example" not in comment
    assert "http://x" not in comment
    assert "[click](http://x)" not in comment
    assert "https://evil.example/a.png" not in comment
    assert "www.bad.example" not in comment
    assert "`rm -rf`" not in comment
    assert "**Diagnosis (AI-assisted, may be wrong):**" in comment
    assert "Model: google/gemma-4-31b-it:free" in comment


def test_literal_api_key_and_github_token_redacted_from_any_string(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Literal OPENROUTER_API_KEY and GITHUB_TOKEN values are redacted regardless of prefix."""
    monkeypatch.setenv("OPENROUTER_API_KEY", "custom-nonprefixed-openrouter-secret-99")
    monkeypatch.setenv("GITHUB_TOKEN", "custom-gh-token-secret-88")

    raw = (
        "Error header had custom-nonprefixed-openrouter-secret-99 and "
        "custom-gh-token-secret-88 inside trace."
    )
    cleaned = redact_literal_secrets(raw)
    assert "custom-nonprefixed-openrouter-secret-99" not in cleaned
    assert "custom-gh-token-secret-88" not in cleaned
    assert cleaned.count("[REDACTED]") == 2


def test_prompt_contains_untrusted_markers_history_and_no_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hostile log prompt must have UNTRUSTED markers, history line, and zero leaked secrets."""
    openrouter_key = "custom-literal-or-key-xyz789"
    gh_token = "custom-literal-gh-tok-abc123"
    monkeypatch.setenv("OPENROUTER_API_KEY", openrouter_key)
    monkeypatch.setenv("GITHUB_TOKEN", gh_token)

    hostile_raw = (FIXTURES_DIR / "hostile.log").read_text(encoding="utf-8")
    hostile_raw += f"\nLeak test: {openrouter_key} and {gh_token}\n"
    parsed = parse_log(hostile_raw)

    log_section = build_prompt_log_section(
        failure_summary="FAILED tests/test_security.py::test_hostile",
        log_excerpt="\n".join(parsed.excerpt_lines),
        extra_secrets=(openrouter_key, gh_token),
    )
    prompt = build_user_prompt(
        repo="RashadSMD/Agentware",
        short_sha="1234567",
        failed_jobs=["test"],
        history_line="main: last 10 runs = 7 success, 3 failure (current run_attempt=2)",
        redacted_log_section=log_section,
        extra_secrets=(openrouter_key, gh_token),
    )

    assert UNTRUSTED_LOG_START in prompt
    assert UNTRUSTED_LOG_END in prompt
    assert "main: last 10 runs = 7 success, 3 failure (current run_attempt=2)" in prompt
    assert "ghp_FakeGitHubToken1234567890abcdef" not in prompt
    assert "sk-or-v1-FakeOpenRouterKey9876543210" not in prompt
    assert openrouter_key not in prompt
    assert gh_token not in prompt


def test_end_to_end_401_falls_back_to_rule_based_and_writes_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In run_agent, 401 from OpenRouter aborts chain, posts rule-based comment, and audits."""
    audit_path = tmp_path / "audit_log.jsonl"
    summary_path = tmp_path / "summary.md"
    monkeypatch.setenv("AGENT_ENABLED", "true")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_mocktoken123456")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-v1-badliteralkey999")
    monkeypatch.setenv("GITHUB_REPOSITORY", "RashadSMD/Agentware")
    monkeypatch.setenv("RUN_ID", "777")
    monkeypatch.setenv("HEAD_SHA", "deadbeef1234")
    monkeypatch.setenv("PR_NUMBERS", "[12]")
    monkeypatch.setenv("WORKFLOW_ID", "42")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))

    resp_401 = MagicMock(status_code=401, headers={})
    mock_post = MagicMock(return_value=resp_401)
    monkeypatch.setattr("agent.llm.requests.post", mock_post)

    log_bytes = (FIXTURES_DIR / "hostile.log").read_bytes()
    mock_client = MagicMock()
    mock_client.list_run_jobs.return_value = [
        {"id": 10, "name": "test", "conclusion": "failure"}
    ]
    mock_client.download_job_log.return_value = log_bytes
    mock_client.list_workflow_runs.return_value = [
        {"conclusion": "success"},
        {"conclusion": "failure"},
    ]
    mock_client.list_pr_comments.return_value = []
    mock_client.create_pr_comment.return_value = {"id": 88}

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    assert mock_post.call_count == 1
    body = mock_client.create_pr_comment.call_args[0][2]
    assert body.startswith(COMMENT_MARKER)
    assert "AI diagnosis unavailable this run: rule-based report only." in body
    assert "sk-or-v1-badliteralkey999" not in body
    assert "ghp_mocktoken123456" not in body

    raw_audit = audit_path.read_text(encoding="utf-8")
    assert "sk-or-v1-badliteralkey999" not in raw_audit
    assert "ghp_mocktoken123456" not in raw_audit
    events = [json.loads(line)["event"] for line in raw_audit.splitlines()]
    assert "llm_attempt" in events
    assert "llm_summary" in events
    assert "finished" in events
