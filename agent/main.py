"""Entry point and orchestration for build-agent (Stage 1 + Stage 2)."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Sequence

import requests

from agent.audit import AuditLogger
from agent.config import AgentConfig, COMMENT_MARKER, load_config
from agent.diagnose import DiagnosisOutcome, DiagnosisResult, run_diagnosis
from agent.github_client import ApiBudgetExceededError, GitHubClient
from agent.kill import KillSwitch, Killed
from agent.killswitch import is_agent_enabled
from agent.log_parser import ParsedLog, parse_log
from agent.monitor import LiveMonitor
from agent.redact import make_safe_code_fence, redact_secrets, sanitise_inline, sanitise_text

_FOOTER = (
    "_Automated, read-only report from build-agent. "
    "No code was changed or pushed._"
)
_BOT_LOGIN = "github-actions[bot]"


@dataclass(frozen=True)
class JobReport:
    """Parsed failure information for a single CI job."""

    job_name: str
    parsed: ParsedLog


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


def _format_run_link(repo: str, run_id: str) -> str:
    """Format a markdown link to the failed workflow run."""
    if repo and run_id:
        return f"[#{run_id}](https://github.com/{repo}/actions/runs/{run_id})"
    if run_id:
        return f"#{run_id}"
    return "local-run"


def _format_failed_tests_lines(
    job_reports: Sequence[JobReport],
    extra_secrets: Sequence[str] | None = None,
) -> list[str]:
    """Build bullet list lines of failing tests across processed jobs."""
    items: list[str] = []
    seen: set[tuple[str, str]] = set()
    for report in job_reports:
        for test in report.parsed.failed_tests:
            test_id = sanitise_inline(test.test_id, extra_secrets=extra_secrets)
            msg = sanitise_inline(test.message, extra_secrets=extra_secrets)
            key = (test_id, msg)
            if key in seen:
                continue
            seen.add(key)
            if msg:
                items.append(f"- `{test_id}` - {msg}")
            else:
                items.append(f"- `{test_id}`")

    if not items:
        return ["- None extracted (non-pytest failure or no `FAILED` lines found)"]
    return items


def _combine_excerpts(
    job_reports: Sequence[JobReport],
    extra_secrets: Sequence[str] | None = None,
) -> str:
    """Combine and sanitise log excerpts from one or more failed jobs."""
    if not job_reports:
        return "No failed job logs available."

    multi_job = len(job_reports) > 1
    chunks: list[str] = []
    for report in job_reports:
        body = "\n".join(report.parsed.excerpt_lines).strip()
        if not body:
            body = "(empty log)"
        if multi_job:
            chunks.append(f"=== {report.job_name} ===\n{body}")
        else:
            chunks.append(body)

    return sanitise_text("\n\n".join(chunks), extra_secrets=extra_secrets)


def _format_diagnosis_section(diagnosis: DiagnosisResult | None) -> str:
    """Format the AI diagnosis section (or fallback notice) as plain text lines."""
    if diagnosis is None:
        return "AI diagnosis unavailable this run: rule-based report only.\n"

    confidence_text = diagnosis.confidence
    if diagnosis.note:
        confidence_text = f"{confidence_text} ({diagnosis.note})"

    evidence_text = "; ".join(diagnosis.evidence) if diagnosis.evidence else "none verified"

    lines = [
        "**Diagnosis (AI-assisted, may be wrong):**",
        f"Verdict: {diagnosis.verdict} | Confidence: {confidence_text}",
        f"Root cause: {diagnosis.root_cause}",
        f"Suggested fix: {diagnosis.suggested_fix}",
        f"Evidence: {evidence_text}",
        f"Model: {diagnosis.model}",
    ]
    return "\n".join(lines) + "\n"


def build_comment(
    *,
    repo: str,
    run_id: str,
    head_sha: str,
    job_reports: Sequence[JobReport],
    max_comment_chars: int,
    diagnosis: DiagnosisResult | None = None,
    extra_secrets: Sequence[str] | None = None,
) -> str:
    """Assemble and sanitise the PR comment, strictly respecting max_comment_chars."""
    short_sha = sanitise_inline(head_sha[:7], extra_secrets=extra_secrets) if head_sha else "local"
    run_link = _format_run_link(
        sanitise_inline(repo, extra_secrets=extra_secrets),
        sanitise_inline(run_id, extra_secrets=extra_secrets),
    )

    if job_reports:
        failed_jobs_str = ", ".join(
            f"`{sanitise_inline(r.job_name, extra_secrets=extra_secrets)}`"
            for r in job_reports
        )
    else:
        failed_jobs_str = "none"

    failing_tests_block = "\n".join(
        _format_failed_tests_lines(job_reports, extra_secrets=extra_secrets)
    )
    diagnosis_block = _format_diagnosis_section(diagnosis)

    header = (
        f"{COMMENT_MARKER}\n"
        f"### Build failure report\n"
        f"**Run:** {run_link} | **Commit:** `{short_sha}`\n"
        f"**Failed jobs:** {failed_jobs_str}\n"
        f"**Failing tests:**\n"
        f"{failing_tests_block}\n"
        f"{diagnosis_block}"
        f"**Log excerpt (trimmed and redacted):**\n"
    )

    raw_excerpt = _combine_excerpts(job_reports, extra_secrets=extra_secrets)

    def render(excerpt_text: str) -> str:
        fenced = make_safe_code_fence(excerpt_text, language="text")
        return f"{header}{fenced}\n{_FOOTER}"

    comment = render(raw_excerpt)
    if len(comment) <= max_comment_chars:
        return comment

    # Trim from the top of the excerpt line-by-line so the failure tail is preserved.
    lines = raw_excerpt.splitlines()
    prefix = "[...truncated earlier lines...]\n"
    while lines and len(render(prefix + "\n".join(lines))) > max_comment_chars:
        lines.pop(0)

    if lines:
        return render(prefix + "\n".join(lines))

    empty_len = len(render(""))
    available = max(0, max_comment_chars - empty_len - len(prefix))
    if available > 0 and raw_excerpt:
        trimmed = prefix + raw_excerpt[-available:]
        candidate = render(trimmed)
        if len(candidate) <= max_comment_chars:
            return candidate

    minimal = render("(excerpt omitted due to comment length limit)")
    if len(minimal) <= max_comment_chars:
        return minimal
    return minimal[:max_comment_chars]


def _is_existing_agent_comment(comment: dict) -> bool:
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


def run_dry(
    log_file: str,
    config: AgentConfig,
    *,
    mock_llm: bool = False,
    use_llm: bool = False,
) -> int:
    """Run parse + redact + optional LLM diagnosis + sanitise on a local log file."""
    path = Path(log_file)
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > config.max_log_bytes:
        raw_bytes = raw_bytes[-config.max_log_bytes :]
    raw_text = raw_bytes.decode("utf-8", errors="replace")

    extra_secrets = tuple(
        s for s in (config.openrouter_api_key, config.github_token) if s
    )
    parsed = parse_log(raw_text, max_excerpt_lines=config.excerpt_lines)
    report = JobReport(job_name=path.name, parsed=parsed)

    diagnosis: DiagnosisResult | None = None
    if mock_llm or use_llm:
        failure_summary = "\n".join(_format_failed_tests_lines([report], extra_secrets=extra_secrets))
        excerpt_text = _combine_excerpts([report], extra_secrets=extra_secrets)
        outcome = run_diagnosis(
            repo=config.github_repository or "owner/repo",
            short_sha=(config.head_sha[:7] if config.head_sha else "0000000"),
            failed_jobs=[report.job_name],
            failure_summary=failure_summary,
            log_excerpt=excerpt_text,
            history_line=None,
            api_key=config.openrouter_api_key,
            models=config.llm_models,
            audit=None,
            api_url=config.openrouter_api_url,
            max_calls=config.llm_max_calls,
            timeout_seconds=config.llm_timeout_seconds,
            max_output_tokens=config.llm_max_output_tokens,
            max_input_chars=config.llm_max_input_chars,
            retries_per_model=config.llm_retries_per_model,
            mock_llm=mock_llm,
            env_hints=parsed.env_hints,
            test_summary=parsed.test_summary,
            extra_secrets=extra_secrets,
        )
        diagnosis = outcome.diagnosis

    comment = build_comment(
        repo=config.github_repository or "owner/repo",
        run_id=config.run_id or "dry-run",
        head_sha=config.head_sha or "0000000",
        job_reports=[report],
        max_comment_chars=config.max_comment_chars,
        diagnosis=diagnosis,
        extra_secrets=extra_secrets,
    )
    print(comment)
    return 0


def run_agent(
    config: AgentConfig | None = None,
    client: GitHubClient | None = None,
    audit: AuditLogger | None = None,
    kill_switch: KillSwitch | None = None,
) -> int:
    """Execute the full build-agent workflow, failing safe and always exiting 0."""
    cfg = config or load_config()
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
        # 1. Fail-closed kill switch before any GitHub or LLM API call.
        if not is_agent_enabled(cfg.agent_enabled_raw):
            logger.log("disabled", reason="AGENT_ENABLED is not 'true'")
            write_step_summary(
                cfg.step_summary_path,
                "build-agent: skipped (disabled; AGENT_ENABLED is not 'true').",
                extra_secrets=extra_secrets,
            )
            return 0

        logger.log("started")

        if not cfg.github_repository or not cfg.run_id:
            logger.log("error", reason="missing_configuration")
            write_step_summary(
                cfg.step_summary_path,
                "build-agent: skipped (missing GITHUB_REPOSITORY or RUN_ID).",
                extra_secrets=extra_secrets,
            )
            return 0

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

        with ks:
            if cfg.demo_step_delay > 0:
                logger.log("demo_delay_enabled", seconds=cfg.demo_step_delay)

            # 2. Resolve PR number from env or commit-to-PR API.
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
                return 0

            logger.set_pr_number(pr_number)

            # 3. List failed jobs and fetch logs (capped at max_jobs and max_log_bytes).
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
                parsed = parse_log(raw_text, max_excerpt_lines=cfg.excerpt_lines)
                job_reports.append(JobReport(job_name=job_name, parsed=parsed))

            # 4. Best-effort flaky history signal and Stage 2 LLM diagnosis.
            _gate("diagnose", 4)
            history_line = _build_flaky_history_line(cfg, gh)
            failure_summary = "\n".join(
                _format_failed_tests_lines(job_reports, extra_secrets=extra_secrets)
            )
            excerpt_text = _combine_excerpts(job_reports, extra_secrets=extra_secrets)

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

            # 5-6. Build redacted & sanitised PR comment under character cap.
            _gate("build_comment", 5)
            comment_body = build_comment(
                repo=cfg.github_repository,
                run_id=cfg.run_id,
                head_sha=cfg.head_sha,
                job_reports=job_reports,
                max_comment_chars=cfg.max_comment_chars,
                diagnosis=llm_outcome.diagnosis,
                extra_secrets=extra_secrets,
            )

            # 7. Post or update existing bot marker comment on the PR.
            _gate("list_pr_comments", 6)
            existing_comments = gh.list_pr_comments(cfg.github_repository, pr_number)
            existing = next(
                (c for c in existing_comments if _is_existing_agent_comment(c)), None
            )
            _gate("before_comment_write", 7, delay=False)
            if existing and existing.get("id") is not None:
                comment_id = int(existing["id"])
                ks.check("before_comment_write")
                gh.update_pr_comment(cfg.github_repository, comment_id, comment_body)
                logger.log("comment_updated", comment_id=comment_id)
                outcome = "comment_updated"
            else:
                ks.check("before_comment_write")
                created = gh.create_pr_comment(
                    cfg.github_repository, pr_number, comment_body
                )
                logger.log("comment_posted", comment_id=created.get("id"))
                outcome = "comment_posted"

            # 8. Log LLM summary, write step summary, and exit 0.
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
            return 0

    except Killed as exc:
        if ks is not None:
            ks.log_pending_cancelled(exc.step)
        write_step_summary(
            cfg.step_summary_path,
            f"build-agent: KILLED at step {exc.step} (source={exc.source}).",
            extra_secrets=extra_secrets,
        )
        logger.log("finished", outcome="killed", step=exc.step)
        return 0
    except ApiBudgetExceededError as exc:
        logger.log("error", reason="api_budget_exceeded", message=str(exc))
        logger.log(
            "llm_summary",
            models_tried=list(llm_outcome.models_tried) if llm_outcome else [],
            succeeded_model=llm_outcome.succeeded_model if llm_outcome else None,
            total_llm_calls=llm_outcome.total_llm_calls if llm_outcome else 0,
            fallbacks_used=llm_outcome.fallbacks_used if llm_outcome else 0,
        )
        write_step_summary(
            cfg.step_summary_path,
            f"build-agent: stopped early (API budget exceeded: {exc}).",
            extra_secrets=extra_secrets,
        )
        return 0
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
        return 0


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for local dry-run or CI execution."""
    parser = argparse.ArgumentParser(
        description="build-agent: read-only CI failure reporter and AI diagnoser."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse, redact, and print comment locally without calling GitHub API.",
    )
    parser.add_argument(
        "--log-file",
        type=str,
        default="",
        help="Path to a local log file to inspect in --dry-run mode.",
    )
    llm_group = parser.add_mutually_exclusive_group()
    llm_group.add_argument(
        "--mock-llm",
        action="store_true",
        help="Use a built-in deterministic mock LLM response (no network, no key).",
    )
    llm_group.add_argument(
        "--use-llm",
        action="store_true",
        help="Call OpenRouter in --dry-run mode using OPENROUTER_API_KEY from env.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    config = load_config()

    if args.dry_run:
        if not args.log_file:
            print("--dry-run requires --log-file <path>", file=sys.stderr)
            return 2
        return run_dry(
            args.log_file,
            config,
            mock_llm=args.mock_llm,
            use_llm=args.use_llm,
        )

    return run_agent(config=config)


if __name__ == "__main__":
    raise SystemExit(main())
