# Agentware — `build-agent` (Stage 1 + Stage 2)

A read-only GitHub Actions CI failure-reporting and diagnosis agent built for the 72-hour Agentware hackathon (Developer Workflow track).

When the `CI` workflow fails on a pull request, `build-agent` reads the failed job logs via the GitHub REST API, extracts and redacts failure details, optionally diagnoses the failure using OpenRouter free models (with strict schema/evidence validation and fallback), and posts **one** deterministic report comment on the PR (updating its existing bot comment in place).

## Architecture

- `.github/workflows/ci.yml` — Runs `pytest` on Python 3.11 for pushes to `main` and pull requests.
- `.github/workflows/agent.yml` — Triggered on `workflow_run` when `CI` fails. Checks out only the default branch, runs `python -m agent.main`, and always uploads `audit_log.jsonl`.
- `agent/config.py` — Centralises all Stage 1 and Stage 2 environment variables, model defaults, and safety limits.
- `agent/killswitch.py` — Fail-closed kill switch (`AGENT_ENABLED == "true"`).
- `agent/github_client.py` — Thin `requests` GitHub REST client with `MAX_API_CALLS` budgeting, streaming log tail capping, and best-effort workflow history fetching (`list_workflow_runs`) for flaky-run context.
- `agent/log_parser.py` — Strips ANSI codes and GitHub timestamps, extracts pytest `FAILED` / `E ` lines, and trims log excerpts.
- `agent/redact.py` — Redacts patterns and literal values of `OPENROUTER_API_KEY` and `GITHUB_TOKEN`, neutralises `@mentions`, strips links/URLs/backticks from untrusted model output, and prevents markdown fence breakouts.
- `agent/llm.py` — OpenRouter REST client with priority fallback across `LLM_MODELS`, `429` `Retry-After` handling, `<think>...</think>` stripping, JSON extraction, global `LLM_MAX_CALLS` budget, and per-attempt audit logging.
- `agent/diagnose.py` — Prompt construction (`<<<UNTRUSTED_LOG_START>>>` / `<<<UNTRUSTED_LOG_END>>>`), strict plain-Python JSON schema validation, anti-hallucination substring evidence checking, model output sanitisation, and `--mock-llm` support.
- `agent/audit.py` — Append-only redacted JSONL logger (`audit_log.jsonl`).
- `agent/main.py` — Orchestrates Stage 1 + Stage 2, formats the PR comment, writes `$GITHUB_STEP_SUMMARY`, and handles `--dry-run`, `--mock-llm`, and `--use-llm`.

## Configuration

| Variable | Source | Default | Purpose |
| --- | --- | --- | --- |
| `AGENT_ENABLED` | GitHub Variable | *(unset / fail closed)* | Must be `"true"` to run |
| `OPENROUTER_API_KEY` | GitHub Secret | *(optional)* | If unset/empty, skips LLM and posts rule-based report |
| `LLM_MODELS` | GitHub Variable | `nvidia/nemotron-3-ultra-550b-a55b:free,google/gemma-4-31b-it:free,openrouter/free` | Comma-separated OpenRouter model fallback chain |
| `MAX_LOG_BYTES` | Env override | `5000000` | Tail cap per downloaded job log |
| `MAX_JOBS` | Env override | `3` | Maximum failed jobs processed per run |
| `MAX_COMMENT_CHARS` | Env override | `4000` | Maximum PR comment length |
| `MAX_API_CALLS` | Env override | `25` | GitHub REST API call budget per run |
| `LLM_MAX_CALLS` | Env override | `4` | Total OpenRouter calls across all models and retries |
| `LLM_TIMEOUT_SECONDS` | Env override | `60` | HTTP timeout per OpenRouter call |
| `LLM_MAX_OUTPUT_TOKENS` | Env override | `1500` | `max_tokens` sent to OpenRouter |
| `LLM_MAX_INPUT_CHARS` | Env override | `12000` | Cap on redacted log text sent to the LLM |
| `LLM_RETRIES_PER_MODEL` | Env override | `1` | Max retries per model on `429` with `Retry-After` |

## Permissions

`.github/workflows/agent.yml` requests least-privilege `GITHUB_TOKEN` permissions:
- `contents: read` (checkout default branch agent code only)
- `actions: read` (list jobs, workflow runs, and download logs via API)
- `pull-requests: write` (post or update the single `github-actions[bot]` report comment)

## Safety

- **Zero PR code execution:** `agent.yml` runs in the `workflow_run` elevated trust context and never checks out, builds, or runs PR code.
- **No model tools or actions:** The LLM receives plain text and returns one JSON object only—it has no tools, function calling, or write capability.
- **Prompt injection defense:** Logs are redacted first and delimited by `<<<UNTRUSTED_LOG_START>>>` and `<<<UNTRUSTED_LOG_END>>>`. Model output is also treated as untrusted: `@mentions` are neutralised with a zero-width space, all URLs/markdown links/images and backticks are removed, newlines are collapsed, and values are placed as plain text.
- **Anti-hallucination evidence check:** Each `evidence` item must match (after whitespace normalisation) a substring of the redacted log excerpt sent to the model; unmatched items are dropped, and if none remain, `confidence` is forced to `"low"` with `"no verifiable evidence from the log"`.
- **Literal secret redaction:** Exact values of `OPENROUTER_API_KEY` and `GITHUB_TOKEN`, plus token/key patterns, are redacted before anything is logged, printed, sent in prompts, or posted.
- **Strict bot comment matching:** Only comments starting with `<!-- build-agent:v1 -->` authored by `github-actions[bot]` are updated in place.

## Failure handling

- Missing `OPENROUTER_API_KEY` skips the LLM cleanly (`llm_skipped_no_key`) and posts the Stage 1 rule-based comment.
- HTTP `401`/`403` from OpenRouter aborts the fallback chain immediately and falls back to the rule-based report.
- HTTP `429` with `Retry-After` waits at most 10 seconds, retries up to `LLM_RETRIES_PER_MODEL` (respecting `LLM_MAX_CALLS`), then falls back to the next model.
- HTTP `402`/`404`/`5xx`, timeouts, connection errors, empty content, `<think>`-only outputs, unparsable JSON, or schema validation failures automatically fall through to the next model in `LLM_MODELS`.
- If all models fail or `LLM_MAX_CALLS` is exhausted, the agent posts the Stage 1 comment with `"AI diagnosis unavailable this run: rule-based report only."`
- Any unexpected exception is audited (redacted) to `audit_log.jsonl`, logged with `llm_summary`, summarised to `$GITHUB_STEP_SUMMARY`, and exits `0` so CI workflows are never blocked by the reporter.

## How to run

```bash
# Install dependencies (requests and pytest only)
pip install -r requirements.txt

# Run full offline test suite
python -m pytest -x -q

# Dry-run with built-in mock LLM (no network, no API key)
python -m agent.main --log-file tests/fixtures/pytest_fail.log --dry-run --mock-llm

# Dry-run with real OpenRouter API (requires OPENROUTER_API_KEY in env)
python -m agent.main --log-file tests/fixtures/pytest_fail.log --dry-run --use-llm
```

## Limitations

- Free OpenRouter models may be rate-limited or return non-JSON text; fallback and rule-based reporting handle this gracefully.
- Detailed log parsing focuses on `pytest` failures; other runners fall back to the last 40 log lines.
- Processes at most 3 failed jobs per run and caps PR comments at 4000 characters.
- TODO: Add live GitHub PR link/screenshot after testing end-to-end on GitHub Actions.
