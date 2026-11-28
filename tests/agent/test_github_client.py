"""Unit tests for agent.github_client."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agent.audit import AuditLogger
from agent.github_client import ApiBudgetExceededError, GitHubClient


def _make_response(json_data=None, chunks=None):
    """Build a minimal mocked requests.Response."""
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = json_data
    if chunks is not None:
        resp.iter_content.return_value = iter(chunks)
    return resp


def test_api_call_budget_is_enforced(tmp_path: Path) -> None:
    """Client must stop with ApiBudgetExceededError when max_api_calls is reached."""
    audit_path = tmp_path / "audit_log.jsonl"
    audit = AuditLogger(path=audit_path, run_id="55")

    session = MagicMock()
    session.request.return_value = _make_response(json_data=[])

    client = GitHubClient(
        token="ghp_testtoken123456",
        audit=audit,
        max_api_calls=2,
        session=session,
    )

    client.get_prs_for_commit("owner/repo", "abc1234")
    client.list_pr_comments("owner/repo", 1)

    with pytest.raises(ApiBudgetExceededError):
        client.list_pr_comments("owner/repo", 1)

    assert session.request.call_count == 2
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [r["event"] for r in records] == ["api_call", "api_call"]
    assert records[0]["method"] == "GET"
    assert records[0]["path"] == "/repos/owner/repo/commits/abc1234/pulls"
    assert "ghp_testtoken123456" not in audit_path.read_text(encoding="utf-8")


def test_download_job_log_keeps_tail_when_exceeding_max_bytes(tmp_path: Path) -> None:
    """Logs larger than max_bytes must be trimmed to keep only the tail."""
    audit = AuditLogger(path=tmp_path / "audit_log.jsonl", run_id="55")
    session = MagicMock()
    session.request.return_value = _make_response(
        chunks=[b"A" * 80, b"B" * 40, b"TAIL_END"]
    )

    client = GitHubClient(token="tok", audit=audit, max_api_calls=5, session=session)
    data = client.download_job_log("owner/repo", 99, max_bytes=20)

    assert len(data) == 20
    assert data.endswith(b"TAIL_END")
    assert data == (b"B" * 12 + b"TAIL_END")


def test_create_pr_comment_audit_never_logs_body(tmp_path: Path) -> None:
    """api_call audit events record method and path only, never request body."""
    audit_path = tmp_path / "audit_log.jsonl"
    audit = AuditLogger(path=audit_path, run_id="77")

    session = MagicMock()
    session.request.return_value = _make_response(json_data={"id": 42})

    client = GitHubClient(token="tok", audit=audit, session=session)
    created = client.create_pr_comment("owner/repo", 9, "SECRET_BODY_CONTENT")

    assert created["id"] == 42
    raw_audit = audit_path.read_text(encoding="utf-8")
    assert "SECRET_BODY_CONTENT" not in raw_audit
    record = json.loads(raw_audit.strip())
    assert record["method"] == "POST"
    assert record["path"] == "/repos/owner/repo/issues/9/comments"
