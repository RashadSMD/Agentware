"""Entry point for build-agent delegating to the shared event orchestrator."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from agent.audit import AuditLogger
from agent.config import AgentConfig, load_config
from agent.diagnose import DiagnosisResult, run_diagnosis
from agent.github_client import GitHubClient
from agent.handlers import (
    JobReport,
    build_ci_comment as build_comment,
    combine_excerpts,
    format_failed_tests_lines,
)
from agent.kill import KillSwitch
from agent.log_parser import parse_log
from agent.orchestrator import orchestrate_github_event, write_step_summary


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
        failure_summary = "\n".join(format_failed_tests_lines([report], extra_secrets=extra_secrets))
        excerpt_text = combine_excerpts([report], extra_secrets=extra_secrets)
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
    """Execute the full build-agent workflow via the shared event orchestrator."""
    cfg = config or load_config()
    outcome = orchestrate_github_event(
        config=cfg,
        client=client,
        audit=audit,
        kill_switch=kill_switch,
    )
    return outcome.exit_code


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
