"""Unit tests for agent.main orchestration and CLI dry-run mode."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agent.config import COMMENT_MARKER, load_config
from agent.github_client import ApiBudgetExceededError
from agent.main import build_comment, main, run_agent
from agent.log_parser import parse_log
from agent.main import JobReport

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def _configure_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[Path, Path]:
    """Set standard enabled CI environment variables pointing to tmp_path files."""
    audit_path = tmp_path / "audit_log.jsonl"
    summary_path = tmp_path / "summary.md"
    monkeypatch.setenv("AGENT_ENABLED", "true")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_mocktoken123456")
    monkeypatch.setenv("GITHUB_REPOSITORY", "RashadSMD/Agentware")
    monkeypatch.setenv("RUN_ID", "5001")
    monkeypatch.setenv("HEAD_SHA", "1234567890abcdef")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_path))
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    return audit_path, summary_path


def test_dry_run_prints_comment_without_token_or_killswitch(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dry-run should ignore kill switch, require no token, and print sanitised report."""
    monkeypatch.delenv("AGENT_ENABLED", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    log_path = str(FIXTURES_DIR / "pytest_fail.log")
    exit_code = main(["--log-file", log_path, "--dry-run"])

    assert exit_code == 0
    out = capsys.readouterr().out
    assert out.startswith(COMMENT_MARKER)
    assert "### Build failure report" in out
    assert "tests/test_calculator.py::test_multiply" in out
    assert "tests/test_calculator.py::test_divide_by_zero" in out
    assert "2026-11-27T" not in out
    assert "\x1b" not in out
    assert len(out) <= 4000


def test_existing_marker_comment_is_updated_not_duplicated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If a bot comment with the marker exists, update it instead of creating another."""
    audit_path, summary_path = _configure_env(monkeypatch, tmp_path)
    monkeypatch.setenv("PR_NUMBERS", "[14]")

    log_bytes = (FIXTURES_DIR / "pytest_fail.log").read_bytes()
    mock_client = MagicMock()
    mock_client.list_run_jobs.return_value = [
        {"id": 10, "name": "test", "conclusion": "failure"}
    ]
    mock_client.download_job_log.return_value = log_bytes
    mock_client.list_pr_comments.return_value = [
        {"id": 1, "body": "LGTM!", "user": {"login": "reviewer", "type": "User"}},
        {
            "id": 99,
            "body": f"{COMMENT_MARKER}\n### Build failure report\nold body",
            "user": {"login": "github-actions[bot]", "type": "Bot"},
        },
    ]

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    mock_client.update_pr_comment.assert_called_once()
    mock_client.create_pr_comment.assert_not_called()

    call_args = mock_client.update_pr_comment.call_args[0]
    assert call_args[0] == "RashadSMD/Agentware"
    assert call_args[1] == 99
    assert call_args[2].startswith(COMMENT_MARKER)
    assert len(call_args[2]) <= 4000

    events = [
        json.loads(line)["event"]
        for line in audit_path.read_text(encoding="utf-8").splitlines()
    ]
    assert "comment_updated" in events
    assert "comment_posted" not in events
    assert "comment_updated" in summary_path.read_text(encoding="utf-8")


def test_creates_new_comment_when_no_marker_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When no marker comment exists, create exactly one PR comment."""
    audit_path, _ = _configure_env(monkeypatch, tmp_path)
    monkeypatch.setenv("PR_NUMBERS", "[]")

    log_bytes = (FIXTURES_DIR / "hostile.log").read_bytes()
    mock_client = MagicMock()
    mock_client.get_prs_for_commit.return_value = [{"number": 22, "state": "open"}]
    mock_client.list_run_jobs.return_value = [
        {"id": 10, "name": "test", "conclusion": "failure"},
        {"id": 11, "name": "lint", "conclusion": "success"},
    ]
    mock_client.download_job_log.return_value = log_bytes
    mock_client.list_pr_comments.return_value = []
    mock_client.create_pr_comment.return_value = {"id": 555}

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    mock_client.create_pr_comment.assert_called_once()
    mock_client.update_pr_comment.assert_not_called()
    body = mock_client.create_pr_comment.call_args[0][2]
    assert len(body) <= 4000
    assert "ghp_FakeGitHubToken1234567890abcdef" not in body
    assert "sk-or-v1-FakeOpenRouterKey9876543210" not in body
    assert "@\u200boctocat" in body

    raw_audit = audit_path.read_text(encoding="utf-8")
    assert "ghp_FakeGitHubToken1234567890abcdef" not in raw_audit
    assert "sk-or-v1-FakeOpenRouterKey9876543210" not in raw_audit


def test_no_pr_found_exits_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If no PR matches PR_NUMBERS or commit lookup, audit no_pr_found and exit 0."""
    audit_path, summary_path = _configure_env(monkeypatch, tmp_path)
    monkeypatch.delenv("PR_NUMBERS", raising=False)

    mock_client = MagicMock()
    mock_client.get_prs_for_commit.return_value = []

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    mock_client.list_run_jobs.assert_not_called()
    events = [
        json.loads(line)["event"]
        for line in audit_path.read_text(encoding="utf-8").splitlines()
    ]
    assert "no_pr_found" in events
    assert "no pr found" in summary_path.read_text(encoding="utf-8").lower()


def test_max_jobs_cap_processes_at_most_three_failed_jobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At most MAX_JOBS (3) failed jobs should have their logs downloaded."""
    _configure_env(monkeypatch, tmp_path)
    monkeypatch.setenv("PR_NUMBERS", "[7]")

    mock_client = MagicMock()
    mock_client.list_run_jobs.return_value = [
        {"id": i, "name": f"job-{i}", "conclusion": "failure"} for i in range(1, 6)
    ]
    mock_client.download_job_log.return_value = b"error line\n"
    mock_client.list_pr_comments.return_value = []
    mock_client.create_pr_comment.return_value = {"id": 1}

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    assert mock_client.download_job_log.call_count == 3


def test_api_budget_exceeded_audits_error_and_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exceeding API call budget must be audited and still exit 0 cleanly."""
    audit_path, summary_path = _configure_env(monkeypatch, tmp_path)
    monkeypatch.setenv("PR_NUMBERS", "[8]")

    mock_client = MagicMock()
    mock_client.list_run_jobs.side_effect = ApiBudgetExceededError("budget hit ghp_secret999")

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    raw_audit = audit_path.read_text(encoding="utf-8")
    assert "ghp_secret999" not in raw_audit
    records = [json.loads(line) for line in raw_audit.splitlines()]
    assert any(r["event"] == "error" and r.get("reason") == "api_budget_exceeded" for r in records)
    assert "budget exceeded" in summary_path.read_text(encoding="utf-8").lower()


def test_comment_hard_cap_with_very_long_log() -> None:
    """Comments built from huge logs must never exceed max_comment_chars."""
    huge_log = "\n".join(f"log line {i}: " + ("x" * 150) for i in range(40))
    parsed = parse_log(huge_log)
    comment = build_comment(
        repo="RashadSMD/Agentware",
        run_id="123",
        head_sha="abcdef1",
        job_reports=[JobReport(job_name="test", parsed=parsed)],
        max_comment_chars=1200,
    )
    assert len(comment) <= 1200
    assert comment.startswith(COMMENT_MARKER)
    assert comment.endswith("No code was changed or pushed._")


def test_marker_comment_without_bot_user_is_not_updated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Comments with marker but missing user or non-bot login must NOT be updated."""
    _configure_env(monkeypatch, tmp_path)
    monkeypatch.setenv("PR_NUMBERS", "[14]")

    log_bytes = (FIXTURES_DIR / "pytest_fail.log").read_bytes()
    mock_client = MagicMock()
    mock_client.list_run_jobs.return_value = [
        {"id": 10, "name": "test", "conclusion": "failure"}
    ]
    mock_client.download_job_log.return_value = log_bytes
    mock_client.list_pr_comments.return_value = [
        {"id": 50, "body": f"{COMMENT_MARKER}\nno user object"},
        {
            "id": 51,
            "body": f"{COMMENT_MARKER}\nhuman user",
            "user": {"login": "some-user", "type": "User"},
        },
    ]
    mock_client.create_pr_comment.return_value = {"id": 200}

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    mock_client.update_pr_comment.assert_not_called()
    mock_client.create_pr_comment.assert_called_once()


def test_dry_run_mock_llm_prints_diagnosis_without_network_or_key(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """--dry-run --mock-llm prints full Stage 2 comment using built-in fake response."""
    monkeypatch.delenv("AGENT_ENABLED", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    log_path = str(FIXTURES_DIR / "pytest_fail.log")
    exit_code = main(["--log-file", log_path, "--dry-run", "--mock-llm"])

    assert exit_code == 0
    out = capsys.readouterr().out
    assert out.startswith(COMMENT_MARKER)
    assert "**Diagnosis (AI-assisted, may be wrong):**" in out
    assert "Verdict: real_bug" in out
    assert "Model: mock-llm/local" in out
    assert len(out) <= 4000


def test_no_openrouter_key_skips_llm_and_posts_rule_based_comment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing OPENROUTER_API_KEY skips LLM (no HTTP call) and posts rule-based comment."""
    audit_path, _ = _configure_env(monkeypatch, tmp_path)
    monkeypatch.setenv("PR_NUMBERS", "[19]")

    mock_post = MagicMock()
    monkeypatch.setattr("agent.llm.requests.post", mock_post)

    log_bytes = (FIXTURES_DIR / "pytest_fail.log").read_bytes()
    mock_client = MagicMock()
    mock_client.list_run_jobs.return_value = [
        {"id": 10, "name": "test", "conclusion": "failure"}
    ]
    mock_client.download_job_log.return_value = log_bytes
    mock_client.list_pr_comments.return_value = []
    mock_client.create_pr_comment.return_value = {"id": 301}

    exit_code = run_agent(config=load_config(), client=mock_client)

    assert exit_code == 0
    mock_post.assert_not_called()
    body = mock_client.create_pr_comment.call_args[0][2]
    assert "AI diagnosis unavailable this run: rule-based report only." in body

    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    events = [r["event"] for r in records]
    assert "llm_skipped_no_key" in events
    assert "llm_summary" in events

