"""Thin GitHub REST API client using requests with strict API call budget."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
import requests

from agent.audit import AuditLogger
from agent.config import DEFAULT_GITHUB_API_URL, DEFAULT_MAX_API_CALLS, DEFAULT_TIMEOUT_SECONDS
from agent.policy import assert_allowed

if TYPE_CHECKING:
    from agent.kill import KillSwitch
    from agent.monitor import LiveMonitor


class ApiBudgetExceededError(RuntimeError):
    """Raised when the configured maximum number of GitHub API calls is reached."""


class GitHubClient:
    """Minimal read/comment GitHub REST API client."""

    def __init__(
        self,
        token: str,
        audit: AuditLogger,
        api_url: str = DEFAULT_GITHUB_API_URL,
        max_api_calls: int = DEFAULT_MAX_API_CALLS,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        session: requests.Session | None = None,
        kill_switch: KillSwitch | None = None,
        monitor: LiveMonitor | None = None,
    ) -> None:
        self.token = token
        self.audit = audit
        self.api_url = api_url.rstrip("/")
        self.max_api_calls = max_api_calls
        self.timeout_seconds = timeout_seconds
        self.api_calls = 0
        self.session = session or requests.Session()
        self.kill_switch = kill_switch
        self.monitor = monitor

    def _headers(self) -> dict[str, str]:
        """Build standard GitHub REST API request headers."""
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "build-agent-stage1",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        stream: bool = False,
        allow_redirects: bool = True,
        accept: str | None = None,
    ) -> requests.Response:
        """Execute a budgeted GitHub REST API request and log method + path."""
        step_name = f"github_api:{method.upper()}:{path}"
        if self.kill_switch is not None:
            self.kill_switch.check(step_name)

        if self.api_calls >= self.max_api_calls:
            raise ApiBudgetExceededError(
                f"API call budget exceeded ({self.max_api_calls} calls maximum)."
            )

        self.api_calls += 1
        if self.monitor is not None:
            self.monitor.api_calls = self.api_calls
        self.audit.log("api_call", method=method.upper(), path=path)

        url = f"{self.api_url}{path}"
        headers = self._headers()
        if accept:
            headers["Accept"] = accept

        def _do_request() -> requests.Response:
            return self.session.request(
                method=method.upper(),
                url=url,
                headers=headers,
                params=params,
                json=json_body,
                stream=stream,
                allow_redirects=allow_redirects,
                timeout=self.timeout_seconds,
            )

        if self.kill_switch is not None:
            response = self.kill_switch.run_cancellable(step_name, _do_request)
        else:
            response = _do_request()
        response.raise_for_status()
        return response

    def has_remote_stop_file(self, repo: str, ref: str = "main") -> bool:
        """Check GitHub contents API for .agent-stop on ref (404 means not stopped)."""
        if not repo or self.api_calls >= self.max_api_calls:
            return False
        path = f"/repos/{repo}/contents/.agent-stop"
        self.api_calls += 1
        if self.monitor is not None:
            self.monitor.api_calls = self.api_calls
        self.audit.log("api_call", method="GET", path=path)
        try:
            response = self.session.request(
                method="GET",
                url=f"{self.api_url}{path}",
                headers=self._headers(),
                params={"ref": ref},
                timeout=self.timeout_seconds,
            )
            if response.status_code == 404:
                return False
            return response.status_code == 200
        except requests.RequestException:
            return False

    def get_prs_for_commit(self, repo: str, sha: str) -> list[dict[str, Any]]:
        """List pull requests associated with a commit SHA."""
        path = f"/repos/{repo}/commits/{sha}/pulls"
        response = self._request("GET", path, params={"per_page": 100})
        data = response.json()
        return data if isinstance(data, list) else []

    def list_run_jobs(self, repo: str, run_id: str | int) -> list[dict[str, Any]]:
        """List jobs for a workflow run."""
        jobs: list[dict[str, Any]] = []
        page = 1
        while True:
            path = f"/repos/{repo}/actions/runs/{run_id}/jobs"
            response = self._request("GET", path, params={"per_page": 100, "page": page})
            payload = response.json()
            batch = payload.get("jobs", []) if isinstance(payload, dict) else []
            jobs.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return jobs

    def download_job_log(self, repo: str, job_id: str | int, max_bytes: int) -> bytes:
        """Download a job log, following redirects and keeping at most the tail max_bytes."""
        path = f"/repos/{repo}/actions/jobs/{job_id}/logs"
        response = self._request("GET", path, stream=True, allow_redirects=True)
        try:
            tail = bytearray()
            received_chunks = False
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                received_chunks = True
                tail.extend(chunk)
                if len(tail) > max_bytes:
                    del tail[:-max_bytes]

            if not received_chunks:
                raw_content = getattr(response, "content", b"")
                if isinstance(raw_content, (bytes, bytearray)) and raw_content:
                    return bytes(raw_content[-max_bytes:])

            return bytes(tail)
        finally:
            close_fn = getattr(response, "close", None)
            if callable(close_fn):
                close_fn()

    def list_pr_comments(self, repo: str, pr_number: int) -> list[dict[str, Any]]:
        """List issue comments on a pull request."""
        comments: list[dict[str, Any]] = []
        page = 1
        while True:
            path = f"/repos/{repo}/issues/{pr_number}/comments"
            response = self._request("GET", path, params={"per_page": 100, "page": page})
            batch = response.json()
            if not isinstance(batch, list):
                break
            comments.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return comments

    def get_workflow_run(self, repo: str, run_id: str | int) -> dict[str, Any]:
        """Fetch metadata for a single workflow run."""
        path = f"/repos/{repo}/actions/runs/{run_id}"
        response = self._request("GET", path)
        data = response.json()
        return data if isinstance(data, dict) else {}

    def list_workflow_runs(
        self,
        repo: str,
        workflow_id: str | int,
        branch: str = "main",
        per_page: int = 10,
        status: str = "completed",
    ) -> list[dict[str, Any]]:
        """List recent completed runs of a workflow on a branch for flaky context."""
        path = f"/repos/{repo}/actions/workflows/{workflow_id}/runs"
        response = self._request(
            "GET",
            path,
            params={"branch": branch, "per_page": per_page, "status": status},
        )
        payload = response.json()
        runs = payload.get("workflow_runs", []) if isinstance(payload, dict) else []
        return runs if isinstance(runs, list) else []

    def create_pr_comment(self, repo: str, pr_number: int, body: str) -> dict[str, Any]:
        """Create a new comment on a pull request (policy-checked)."""
        if self.kill_switch is not None:
            self.kill_switch.check("before_comment_write")
        assert_allowed("comment", audit=self.audit)
        path = f"/repos/{repo}/issues/{pr_number}/comments"
        response = self._request("POST", path, json_body={"body": body})
        data = response.json()
        return data if isinstance(data, dict) else {}

    def update_pr_comment(self, repo: str, comment_id: int, body: str) -> dict[str, Any]:
        """Update an existing pull request comment by ID (policy-checked)."""
        if self.kill_switch is not None:
            self.kill_switch.check("before_comment_write")
        assert_allowed("comment", audit=self.audit)
        path = f"/repos/{repo}/issues/comments/{comment_id}"
        response = self._request("PATCH", path, json_body={"body": body})
        data = response.json()
        return data if isinstance(data, dict) else {}

    def add_labels(
        self, repo: str, issue_number: int, labels: list[str]
    ) -> list[dict[str, Any]]:
        """Add labels to a pull request or issue (policy-checked)."""
        if self.kill_switch is not None:
            self.kill_switch.check("before_label_write")
        assert_allowed("label", audit=self.audit)
        path = f"/repos/{repo}/issues/{issue_number}/labels"
        response = self._request("POST", path, json_body={"labels": list(labels)})
        data = response.json()
        return data if isinstance(data, list) else []

    def get_pull_request(self, repo: str, pr_number: int) -> dict[str, Any]:
        """Fetch pull request metadata."""
        path = f"/repos/{repo}/pulls/{pr_number}"
        response = self._request("GET", path)
        data = response.json()
        return data if isinstance(data, dict) else {}

    def get_pull_request_diff(
        self, repo: str, pr_number: int, *, max_bytes: int = 1_000_000
    ) -> str:
        """Fetch unified diff text for a pull request."""
        path = f"/repos/{repo}/pulls/{pr_number}"
        response = self._request(
            "GET", path, accept="application/vnd.github.v3.diff"
        )
        text = getattr(response, "text", None)
        if isinstance(text, str):
            return text[:max_bytes]
        raw = getattr(response, "content", b"")
        if isinstance(raw, (bytes, bytearray)):
            return bytes(raw[:max_bytes]).decode("utf-8", errors="replace")
        return ""

    def list_pull_request_files(
        self, repo: str, pr_number: int
    ) -> list[dict[str, Any]]:
        """List changed files and patches for a pull request."""
        path = f"/repos/{repo}/pulls/{pr_number}/files"
        response = self._request("GET", path, params={"per_page": 100})
        data = response.json()
        return data if isinstance(data, list) else []

    def get_issue(self, repo: str, issue_number: int) -> dict[str, Any]:
        """Fetch issue metadata."""
        path = f"/repos/{repo}/issues/{issue_number}"
        response = self._request("GET", path)
        data = response.json()
        return data if isinstance(data, dict) else {}
