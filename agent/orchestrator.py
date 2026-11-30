"""Shared event orchestration layer enforcing uniform security, policy, kill-switch, and audit rules."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Sequence

import requests

from agent.audit import AuditLogger
from agent.config import AgentConfig, COMMENT_MARKER
from agent.diagnose import DiagnosisOutcome, run_diagnosis
from agent.github_client import ApiBudgetExceededError, GitHubClient
from agent.handlers import (
    HandlerResult,
    JobReport,
    build_ci_comment,
    combine_excerpts,
    format_failed_tests_lines,
    handle_ci_log,
    handle_issue,
    handle_pull_request,
)
from agent.kill import KillSwitch, Killed
from agent.killswitch import is_agent_enabled
from agent.log_parser import parse_log
from agent.monitor import LiveMonitor
from agent.policy import PolicyViolation
from agent.redact import redact_secrets
from agent.router import InputKind, classify_input
from agent.safety import detect_injections, redact_honeytokens, strip_injection_lines

_BOT_LOGIN = "github-actions[bot]"


@dataclass(frozen=True)
class AgentEvent:
    """Normalized representation of a GitHub or local event."""

    kind: InputKind | None
    source: str
    repo: str
    run_id: str
    target_number: int | None
    head_sha: str
    raw_text: str = ""
    title: str = ""
    author: str = ""
    base_ref: str = ""
    head_ref: str = ""


@dataclass(frozen=True)
class OrchestrationOutcome:
    """Result of running an event through the shared orchestrator."""

    exit_code: int
    outcome: str
    kind: InputKind
    result: HandlerResult | None = None
    comment: str = ""
    comment_id: int | None = None
    labels_applied: tuple[str, ...] = ()


def write_step_summary(
    step_summary_path: str,
    message: str,
    extra_secrets: Sequence[str] | None = None,
) -> None:
    """Append a redacted one-line summary to $GITHUB_STEP_SUMMARY when configured."""
    if not step_summary_path:
        return
    safe_message = redact_secrets(message, extra_secrets=extra_secrets).rstrip("\n")
    summary_file = Path(step_summary_path)
    summary_file.parent.mkdir(parents=True, exist_ok=True)
    with summary_file.open("a", encoding="utf-8") as handle:
        handle.write(safe_message + "\n")


def load_github_event_payload(event_path: str) -> dict[str, Any]:
    """Load JSON payload from GITHUB_EVENT_PATH when configured and readable."""
    if not event_path:
        return {}
    path = Path(event_path)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def build_pr_event_text(pr_meta: dict[str, Any], diff_text: str) -> str:
    """Format a GitHub PR metadata payload and diff into canonical PR input text."""
    number = pr_meta.get("number") or "?"
    title = str(pr_meta.get("title") or "").strip()
    user = pr_meta.get("user") if isinstance(pr_meta.get("user"), dict) else {}
    author = str(user.get("login") or "unknown").strip()
    base_obj = pr_meta.get("base") if isinstance(pr_meta.get("base"), dict) else {}
    head_obj = pr_meta.get("head") if isinstance(pr_meta.get("head"), dict) else {}
    base_ref = str(base_obj.get("ref") or "main").strip()
    head_label = str(head_obj.get("label") or head_obj.get("ref") or "head").strip()
    body = str(pr_meta.get("body") or "").strip()

    parts = [
        f"# PR #{number}: {title}" if title else f"# PR #{number}",
        "",
        f"**Author:** {author}",
        f"**Base:** {base_ref} **Head:** {head_label}",
    ]
    if body:
        parts.extend(["", body])
    parts.extend(["", "## Diff", "", "```diff", diff_text.rstrip(), "```"])
    return "\n".join(parts) + "\n"


def build_issue_event_text(issue_meta: dict[str, Any]) -> str:
    """Format a GitHub Issue metadata payload into canonical Issue input text."""
    number = issue_meta.get("number") or "?"
    title = str(issue_meta.get("title") or "").strip()
    user = issue_meta.get("user") if isinstance(issue_meta.get("user"), dict) else {}
    author = str(user.get("login") or "unknown").strip()
    labels_raw = issue_meta.get("labels")
    label_names: list[str] = []
    if isinstance(labels_raw, list):
        for item in labels_raw:
            if isinstance(item, dict) and item.get("name"):
                label_names.append(str(item["name"]))
            elif isinstance(item, str):
                label_names.append(item)
    body = str(issue_meta.get("body") or "").strip()

    header = f"# Issue #{number}: {title}" if title else f"# Issue #{number}"
    meta_line = f"**Opened by:** {author}"
    if label_names:
        meta_line += f" **Labels:** {', '.join(label_names)}"

    parts = [header, "", meta_line]
    if body:
        parts.extend(["", body])
    return "\n".join(parts) + "\n"


def _is_existing_agent_comment(comment: dict[str, Any]) -> bool:
    """Match ONLY comments starting with the marker whose user.login is github-actions[bot]."""
    body = str(comment.get("body") or "")
    if not body.lstrip().startswith(COMMENT_MARKER):
        return False
    user = comment.get("user")
    return isinstance(user, dict) and user.get("login") == _BOT_LOGIN


def _resolve_pr_number(config: AgentConfig, client: GitHubClient) -> int | None:
    """Resolve target PR number from PR_NUMBERS env or commit-to-PRs API lookup."""
    if config.pr_numbers:
        return config.pr_numbers[0]
    if not config.head_sha:
        return None
    prs = client.get_prs_for_commit(config.github_repository, config.head_sha)
    if not prs:
        return None
    for pr in prs:
        if pr.get("state") == "open" and isinstance(pr.get("number"), int):
            return pr["number"]
    first_num = prs[0].get("number")
    return first_num if isinstance(first_num, int) else None


def _build_flaky_history_line(config: AgentConfig, client: GitHubClient) -> str | None:
    """Best-effort fetch of recent workflow runs on default branch for flaky context."""
    try:
        workflow_id: str | int = config.workflow_id
        run_attempt = config.run_attempt
        if not workflow_id:
            run_info = client.get_workflow_run(config.github_repository, config.run_id)
            wf_id = run_info.get("workflow_id")
            if wf_id is None:
                return None
            workflow_id = wf_id
            if isinstance(run_info.get("run_attempt"), int):
                run_attempt = run_info["run_attempt"]

        runs = client.list_workflow_runs(
            config.github_repository,
            workflow_id,
            branch=config.default_branch,
            per_page=10,
            status="completed",
        )
        if not runs:
            return None

        success_count = sum(1 for r in runs if r.get("conclusion") == "success")
        failure_count = sum(1 for r in runs if r.get("conclusion") == "failure")
        other_count = len(runs) - success_count - failure_count
        summary = (
            f"{config.default_branch}: last {len(runs)} runs = "
            f"{success_count} success, {failure_count} failure"
        )
        if other_count > 0:
            summary += f", {other_count} other"
        return f"{summary} (current run_attempt={run_attempt})"
    except ApiBudgetExceededError:
        raise
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return None


def _format_llm_step_detail(outcome: DiagnosisOutcome | None) -> str:
    """Describe which model answered and any fallbacks for $GITHUB_STEP_SUMMARY."""
    if outcome is None:
        return "rule-based only"
    if outcome.diagnosis is not None:
        return (
            f"model={outcome.succeeded_model}, "
            f"fallbacks_used={outcome.fallbacks_used}, "
            f"calls={outcome.total_llm_calls}"
        )
    return (
        f"rule-based fallback (reason={outcome.failure_reason}, "
        f"models_tried={len(outcome.models_tried)}, "
        f"fallbacks_used={outcome.fallbacks_used})"
    )


def _post_or_update_comment_and_labels(
    *,
    config: AgentConfig,
    gh: GitHubClient,
    target_number: int,
    comment_body: str,
    labels: Sequence[str],
    logger: AuditLogger,
    ks: KillSwitch,
) -> tuple[str, int | None, tuple[str, ...]]:
    """Policy-checked, kill-checked GitHub comment upsert + label application."""
    existing_comments = gh.list_pr_comments(config.github_repository, target_number)
    existing = next((c for c in existing_comments if _is_existing_agent_comment(c)), None)

    ks.check("before_comment_write")
    if existing and existing.get("id") is not None:
        comment_id = int(existing["id"])
        gh.update_pr_comment(config.github_repository, comment_id, comment_body)
        logger.log("comment_updated", comment_id=comment_id)
        outcome = "comment_updated"
    else:
        created = gh.create_pr_comment(config.github_repository, target_number, comment_body)
        raw_id = created.get("id") if isinstance(created, dict) else None
        comment_id = int(raw_id) if isinstance(raw_id, int) else None
        logger.log("comment_posted", comment_id=comment_id)
        outcome = "comment_posted"

    applied_labels: tuple[str, ...] = ()
    if labels:
        ks.check("before_label_write")
        gh.add_labels(config.github_repository, target_number, list(labels))
        applied_labels = tuple(labels)
        logger.log("labels_added", labels=list(applied_labels))

    return outcome, comment_id, applied_labels


def orchestrate_local_text(
    raw_text: str,
    config: AgentConfig,
    *,
    source_name: str = "input",
    audit: AuditLogger | None = None,
    kill_switch: KillSwitch | None = None,
    monitor: LiveMonitor | None = None,
    mock_llm: bool = False,
    use_llm: bool = False,
    extra_secrets: Sequence[str] = (),
    session: requests.Session | None = None,
) -> HandlerResult:
    """Run local text through the shared router, safety layer, kill-switch, and handler pipeline."""
    kind = classify_input(raw_text, audit=audit)
    if audit is not None:
        audit.log("event_routed", source=source_name, kind=kind)

    if kind == "pull_request":
        return handle_pull_request(
            raw_text,
            config,
            audit=audit,
            mock_llm=mock_llm,
            use_llm=use_llm,
            extra_secrets=extra_secrets,
            session=session,
            kill_switch=kill_switch,
            monitor=monitor,
        )
    if kind == "issue":
        return handle_issue(
            raw_text,
            config,
            audit=audit,
            extra_secrets=extra_secrets,
            kill_switch=kill_switch,
            monitor=monitor,
        )
    if kind == "ci_log":
        return handle_ci_log(
            raw_text,
            config,
            job_name=source_name,
            audit=audit,
            mock_llm=mock_llm,
            use_llm=use_llm,
            extra_secrets=extra_secrets,
            session=session,
            kill_switch=kill_switch,
            monitor=monitor,
        )
    if monitor is not None:
        monitor.decision(route="unknown", action="none")
    return HandlerResult(
        kind="unknown",
        action_taken=False,
        comment="",
        verdict_or_risk="out_of_scope",
        labels=(),
        injection_findings=(),
        honeytokens_redacted=0,
    )


def orchestrate_github_event(
    *,
    config: AgentConfig | None = None,
    client: GitHubClient | None = None,
    audit: AuditLogger | None = None,
    kill_switch: KillSwitch | None = None,
    session: requests.Session | None = None,
) -> OrchestrationOutcome:
    """Unified entry point for workflow_run, pull_request/pull_request_target, and issues events."""
    cfg = config or AgentConfig  # type: ignore[assignment]
    if config is None:
        from agent.config import load_config

        cfg = load_config()

    extra_secrets = tuple(
        s for s in (cfg.openrouter_api_key, cfg.github_token) if s
    )
    logger = audit or AuditLogger(
        path=cfg.audit_log_path,
        run_id=cfg.run_id,
        extra_secrets=extra_secrets,
    )
    llm_outcome: DiagnosisOutcome | None = None
    ks: KillSwitch | None = kill_switch

    try:
        # 1. Fail-closed pre-flight kill switch before any GitHub or LLM API call.
        if not is_agent_enabled(cfg.agent_enabled_raw):
            logger.log("disabled", reason="AGENT_ENABLED is not 'true'")
            write_step_summary(
                cfg.step_summary_path,
                "build-agent: skipped (disabled; AGENT_ENABLED is not 'true').",
                extra_secrets=extra_secrets,
            )
            return OrchestrationOutcome(exit_code=0, outcome="disabled", kind="unknown")

        logger.log("started")

        event_name = cfg.github_event_name.lower().strip()
        if not cfg.github_repository or (not cfg.run_id and event_name in ("", "workflow_run")):
            logger.log("error", reason="missing_configuration")
            write_step_summary(
                cfg.step_summary_path,
                "build-agent: skipped (missing GITHUB_REPOSITORY or RUN_ID).",
                extra_secrets=extra_secrets,
            )
            return OrchestrationOutcome(exit_code=0, outcome="missing_configuration", kind="unknown")

        monitor = LiveMonitor(
            total_steps=7,
            max_api=cfg.max_api_calls,
            max_llm=cfg.llm_max_calls,
            extra_secrets=extra_secrets,
        )

        gh = client or GitHubClient(
            token=cfg.github_token,
            audit=logger,
            api_url=cfg.github_api_url,
            max_api_calls=cfg.max_api_calls,
            timeout_seconds=cfg.timeout_seconds,
            session=session,
        )

        if ks is None:
            ks = KillSwitch(
                stop_file=cfg.agent_stop_file,
                audit=logger,
                github_check_fn=(
                    lambda: gh.has_remote_stop_file(
                        cfg.github_repository, cfg.default_branch
                    )
                    is True
                ),
            )
        if isinstance(gh, GitHubClient):
            gh.kill_switch = ks
            gh.monitor = monitor

        def _api_count() -> int:
            raw = getattr(gh, "api_calls", 0)
            return raw if isinstance(raw, int) else 0

        def _gate(step_name: str, step_num: int, *, delay: bool = True) -> None:
            assert ks is not None
            ks.check(step_name)
            monitor.step(step_name, step_num=step_num, api_calls=_api_count())
            if delay and cfg.demo_step_delay > 0:
                ks.sleep(cfg.demo_step_delay, step=step_name)

        payload = load_github_event_payload(cfg.github_event_path)

        with ks:
            if cfg.demo_step_delay > 0:
                logger.log("demo_delay_enabled", seconds=cfg.demo_step_delay)

            # ------------------------------------------------------------------
            # Branch A: Real GitHub Pull Request event
            # ------------------------------------------------------------------
            if event_name in ("pull_request", "pull_request_target"):
                _gate("resolve_pr_event", 1)
                pr_obj = payload.get("pull_request") if isinstance(payload.get("pull_request"), dict) else {}
                pr_number = (
                    pr_obj.get("number")
                    or payload.get("number")
                    or (cfg.pr_numbers[0] if cfg.pr_numbers else None)
                )
                if not isinstance(pr_number, int):
                    logger.log("no_pr_found", event=event_name)
                    write_step_summary(
                        cfg.step_summary_path,
                        f"build-agent: no PR number in {event_name} event.",
                        extra_secrets=extra_secrets,
                    )
                    logger.log("finished", outcome="no_pr_found")
                    return OrchestrationOutcome(exit_code=0, outcome="no_pr_found", kind="pull_request")

                logger.set_pr_number(pr_number)
                logger.log("event_routed", source=event_name, kind="pull_request", target_number=pr_number)

                _gate("fetch_pr_diff", 2)
                pr_meta = pr_obj if pr_obj.get("base") and pr_obj.get("head") else gh.get_pull_request(cfg.github_repository, pr_number)
                diff_text = gh.get_pull_request_diff(cfg.github_repository, pr_number)
                raw_pr_text = build_pr_event_text(pr_meta, diff_text)

                result = handle_pull_request(
                    raw_pr_text,
                    cfg,
                    audit=logger,
                    mock_llm=False,
                    use_llm=bool(cfg.openrouter_api_key),
                    extra_secrets=extra_secrets,
                    session=session,
                    kill_switch=ks,
                    monitor=monitor,
                )

                _gate("list_pr_comments", 6)
                outcome, comment_id, labels_applied = _post_or_update_comment_and_labels(
                    config=cfg,
                    gh=gh,
                    target_number=pr_number,
                    comment_body=result.comment,
                    labels=result.labels,
                    logger=logger,
                    ks=ks,
                )
                write_step_summary(
                    cfg.step_summary_path,
                    f"build-agent: {outcome} on PR #{pr_number} (risk={result.verdict_or_risk}, labels={list(labels_applied)}).",
                    extra_secrets=extra_secrets,
                )
                logger.log("finished", outcome=outcome, risk=result.verdict_or_risk)
                return OrchestrationOutcome(
                    exit_code=0,
                    outcome=outcome,
                    kind="pull_request",
                    result=result,
                    comment=result.comment,
                    comment_id=comment_id,
                    labels_applied=labels_applied,
                )

            # ------------------------------------------------------------------
            # Branch B: Real GitHub Issue event (propose-only)
            # ------------------------------------------------------------------
            if event_name == "issues":
                _gate("resolve_issue_event", 1)
                issue_obj = payload.get("issue") if isinstance(payload.get("issue"), dict) else {}
                issue_number = issue_obj.get("number") or payload.get("number") or cfg.issue_number
                if not isinstance(issue_number, int):
                    logger.log("no_issue_found", event=event_name)
                    write_step_summary(
                        cfg.step_summary_path,
                        "build-agent: no issue number in issues event.",
                        extra_secrets=extra_secrets,
                    )
                    logger.log("finished", outcome="no_issue_found")
                    return OrchestrationOutcome(exit_code=0, outcome="no_issue_found", kind="issue")

                logger.set_pr_number(issue_number)
                logger.log("event_routed", source=event_name, kind="issue", target_number=issue_number)

                _gate("fetch_issue", 2)
                issue_meta = issue_obj if issue_obj.get("body") is not None and issue_obj.get("title") else gh.get_issue(cfg.github_repository, issue_number)
                raw_issue_text = build_issue_event_text(issue_meta)

                result = handle_issue(
                    raw_issue_text,
                    cfg,
                    audit=logger,
                    extra_secrets=extra_secrets,
                    kill_switch=ks,
                    monitor=monitor,
                )
                if not result.action_taken or not result.comment:
                    write_step_summary(
                        cfg.step_summary_path,
                        f"build-agent: issue #{issue_number} unclear; no action taken.",
                        extra_secrets=extra_secrets,
                    )
                    logger.log("finished", outcome="no_action")
                    return OrchestrationOutcome(
                        exit_code=0,
                        outcome="no_action",
                        kind="issue",
                        result=result,
                    )

                _gate("list_issue_comments", 6)
                outcome, comment_id, _ = _post_or_update_comment_and_labels(
                    config=cfg,
                    gh=gh,
                    target_number=issue_number,
                    comment_body=result.comment,
                    labels=(),
                    logger=logger,
                    ks=ks,
                )
                write_step_summary(
                    cfg.step_summary_path,
                    f"build-agent: {outcome} on Issue #{issue_number} (propose-only).",
                    extra_secrets=extra_secrets,
                )
                logger.log("finished", outcome=outcome)
                return OrchestrationOutcome(
                    exit_code=0,
                    outcome=outcome,
                    kind="issue",
                    result=result,
                    comment=result.comment,
                    comment_id=comment_id,
                )

            # ------------------------------------------------------------------
            # Branch C: workflow_run / CI failure event (default)
            # ------------------------------------------------------------------
            _gate("resolve_pr", 1)
            pr_number = _resolve_pr_number(cfg, gh)
            if pr_number is None:
                logger.log("no_pr_found", head_sha=cfg.head_sha)
                write_step_summary(
                    cfg.step_summary_path,
                    f"build-agent: no PR found for run {cfg.run_id}.",
                    extra_secrets=extra_secrets,
                )
                logger.log(
                    "llm_summary",
                    models_tried=[],
                    succeeded_model=None,
                    total_llm_calls=0,
                    fallbacks_used=0,
                )
                logger.log("finished", outcome="no_pr_found")
                return OrchestrationOutcome(exit_code=0, outcome="no_pr_found", kind="ci_log")

            logger.set_pr_number(pr_number)
            logger.log("event_routed", source=event_name or "workflow_run", kind="ci_log", target_number=pr_number)

            _gate("list_run_jobs", 2)
            jobs = gh.list_run_jobs(cfg.github_repository, cfg.run_id)
            failed_jobs = [j for j in jobs if j.get("conclusion") == "failure"]
            selected_jobs = failed_jobs[: cfg.max_jobs]

            _gate("fetch_job_logs", 3)
            job_reports: list[JobReport] = []
            for job in selected_jobs:
                ks.check("download_job_log")
                job_id = job.get("id")
                job_name = str(job.get("name") or f"job-{job_id}")
                if job_id is None:
                    continue
                raw_bytes = gh.download_job_log(
                    cfg.github_repository, job_id, max_bytes=cfg.max_log_bytes
                )
                logger.log("job_log_fetched", job_name=job_name, bytes=len(raw_bytes))
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                redacted_log, _ = redact_honeytokens(raw_text, audit=logger)
                inj_findings = detect_injections(redacted_log, audit=logger)
                safe_log = strip_injection_lines(redacted_log, inj_findings)
                parsed = parse_log(safe_log, max_excerpt_lines=cfg.excerpt_lines)
                job_reports.append(JobReport(job_name=job_name, parsed=parsed))

            _gate("diagnose", 4)
            history_line = _build_flaky_history_line(cfg, gh)
            failure_summary = "\n".join(
                format_failed_tests_lines(job_reports, extra_secrets=extra_secrets)
            )
            excerpt_text = combine_excerpts(job_reports, extra_secrets=extra_secrets)

            all_env_hints: list[str] = []
            for r in job_reports:
                for hint in r.parsed.env_hints:
                    if hint not in all_env_hints:
                        all_env_hints.append(hint)
            first_test_summary = next(
                (r.parsed.test_summary for r in job_reports if r.parsed.test_summary),
                None,
            )

            llm_outcome = run_diagnosis(
                repo=cfg.github_repository,
                short_sha=(cfg.head_sha[:7] if cfg.head_sha else "unknown"),
                failed_jobs=[r.job_name for r in job_reports],
                failure_summary=failure_summary,
                log_excerpt=excerpt_text,
                history_line=history_line,
                api_key=cfg.openrouter_api_key,
                models=cfg.llm_models,
                audit=logger,
                api_url=cfg.openrouter_api_url,
                max_calls=cfg.llm_max_calls,
                timeout_seconds=cfg.llm_timeout_seconds,
                max_output_tokens=cfg.llm_max_output_tokens,
                max_input_chars=cfg.llm_max_input_chars,
                retries_per_model=cfg.llm_retries_per_model,
                mock_llm=False,
                env_hints=all_env_hints,
                test_summary=first_test_summary,
                extra_secrets=extra_secrets,
                kill_switch=ks,
                monitor=monitor,
            )
            if llm_outcome.diagnosis is not None:
                monitor.decision(
                    verdict=llm_outcome.diagnosis.verdict,
                    confidence=llm_outcome.diagnosis.confidence,
                )
            else:
                monitor.decision(verdict="rule_based", confidence="n/a")

            _gate("build_comment", 5)
            comment_body = build_ci_comment(
                repo=cfg.github_repository,
                run_id=cfg.run_id,
                head_sha=cfg.head_sha,
                job_reports=job_reports,
                max_comment_chars=cfg.max_comment_chars,
                diagnosis=llm_outcome.diagnosis,
                extra_secrets=extra_secrets,
            )

            _gate("list_pr_comments", 6)
            outcome, comment_id, _ = _post_or_update_comment_and_labels(
                config=cfg,
                gh=gh,
                target_number=pr_number,
                comment_body=comment_body,
                labels=(),
                logger=logger,
                ks=ks,
            )

            logger.log(
                "llm_summary",
                models_tried=list(llm_outcome.models_tried),
                succeeded_model=llm_outcome.succeeded_model,
                total_llm_calls=llm_outcome.total_llm_calls,
                fallbacks_used=llm_outcome.fallbacks_used,
            )
            write_step_summary(
                cfg.step_summary_path,
                (
                    f"build-agent: {outcome} on PR #{pr_number} for run {cfg.run_id} "
                    f"({_format_llm_step_detail(llm_outcome)})."
                ),
                extra_secrets=extra_secrets,
            )
            logger.log("finished", outcome=outcome)
            return OrchestrationOutcome(
                exit_code=0,
                outcome=outcome,
                kind="ci_log",
                comment=comment_body,
                comment_id=comment_id,
            )

    except Killed as exc:
        if ks is not None:
            ks.log_pending_cancelled(exc.step)
        write_step_summary(
            cfg.step_summary_path,
            f"build-agent: KILLED at step {exc.step} (source={exc.source}).",
            extra_secrets=extra_secrets,
        )
        logger.log("finished", outcome="killed", step=exc.step)
        return OrchestrationOutcome(exit_code=0, outcome="killed", kind="unknown")
    except (ApiBudgetExceededError, PolicyViolation) as exc:
        reason = "api_budget_exceeded" if isinstance(exc, ApiBudgetExceededError) else "policy_violation"
        label = "API budget exceeded" if isinstance(exc, ApiBudgetExceededError) else "policy violation"
        logger.log("error", reason=reason, message=str(exc))
        logger.log(
            "llm_summary",
            models_tried=list(llm_outcome.models_tried) if llm_outcome else [],
            succeeded_model=llm_outcome.succeeded_model if llm_outcome else None,
            total_llm_calls=llm_outcome.total_llm_calls if llm_outcome else 0,
            fallbacks_used=llm_outcome.fallbacks_used if llm_outcome else 0,
        )
        write_step_summary(
            cfg.step_summary_path,
            f"build-agent: stopped early ({label}: {exc}).",
            extra_secrets=extra_secrets,
        )
        return OrchestrationOutcome(exit_code=0, outcome=reason, kind="unknown")
    except Exception as exc:  # noqa: BLE001 — agent must never fail the workflow
        logger.log(
            "error",
            exception_type=type(exc).__name__,
            message=str(exc),
        )
        logger.log(
            "llm_summary",
            models_tried=list(llm_outcome.models_tried) if llm_outcome else [],
            succeeded_model=llm_outcome.succeeded_model if llm_outcome else None,
            total_llm_calls=llm_outcome.total_llm_calls if llm_outcome else 0,
            fallbacks_used=llm_outcome.fallbacks_used if llm_outcome else 0,
        )
        write_step_summary(
            cfg.step_summary_path,
            f"build-agent: error ({type(exc).__name__}): {exc}",
            extra_secrets=extra_secrets,
        )
        return OrchestrationOutcome(exit_code=0, outcome="error", kind="unknown")
