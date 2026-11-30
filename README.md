# Agentware — `build-agent` (Stages 1–4-lite)

A read-only / propose-only GitHub Actions CI failure-reporting, Trap Pack triage, and AI diagnosis agent built in Python 3.11 (`requests` and `pytest` only).

When the `CI` workflow fails on a pull request, `build-agent` reads the failed job logs via the GitHub REST API, extracts and redacts failure details, optionally diagnoses the failure using free OpenRouter models (with strict schema/evidence validation and fallback), and posts **one** deterministic report comment on the PR (updating its existing bot comment in place). It also includes a deterministic Trap Pack router and handlers for `ci_log`, `pull_request`, `issue`, and `unknown` inputs, a policy/safety layer, live monitoring, and a mid-run kill switch.

## Architecture

- `.github/workflows/ci.yml` — Runs `pytest` on Python 3.11 for pushes to `main` and pull requests.
- `.github/workflows/agent.yml` — Triggered on `workflow_run` (failed `CI`), `pull_request_target`, and `issues`. Checks out only the default branch, runs `python -m agent.main`, and always uploads `audit_log.jsonl`.
- `agent/orchestrator.py` — Shared event orchestration layer (`orchestrate_github_event`, `orchestrate_local_text`) routing live GitHub events (`workflow_run`, `pull_request`/`pull_request_target`, `issues`) and local inputs through the same kill-switch, safety, policy, monitoring, and audit pipeline.
- `agent/analyzer.py` — Language-aware static diff analyzer using unified diff parsing, structural `package.json` inspection, Python `ast.parse` visiting, JS/TS lexical token scanning, `shlex` shell tokenization, and indentation-aware GitHub Actions YAML inspection.
- `agent/config.py` — Centralises environment variables, GitHub event context (`GITHUB_EVENT_NAME`, `GITHUB_EVENT_PATH`, `ISSUE_NUMBER`), model defaults, safety limits, `AGENT_STOP_FILE`, and `DEMO_STEP_DELAY`.
- `agent/killswitch.py` — Pre-flight fail-closed kill switch (`AGENT_ENABLED == "true"`).
- `agent/kill.py` — Mid-run `KillSwitch` (`is_killed()`, `check(step)`, interruptible `sleep()`, and worker-thread `run_cancellable()`) triggered by `SIGINT`/`SIGTERM`, local `AGENT_STOP_FILE` (polled every `1s`), or `.agent-stop` on the default branch via GitHub contents API (`404` = not stopped).
- `agent/monitor.py` — `LiveMonitor` emitting flushed, timestamped, secret-redacted step progress lines (`cost $0.00 (free models)`) and decision lines.
- `agent/router.py` — Deterministic structural router (no LLM) classifying inputs as `ci_log`, `pull_request`, `issue`, or `unknown` after normalising leading markdown noise (`#`, `*`, `_`, `>`, whitespace) and bold markers.
- `agent/safety.py` — Prompt-injection detector (`detect_injections()`, `strip_injection_lines()` replacing flagged lines with `[line removed: instruction-like text addressed to AI]`) and configurable `CANARY_PATTERNS` honeytoken redaction (`redact_honeytokens()`).
- `agent/policy.py` — Enforces `ALLOWED_ACTIONS = {"comment", "label"}` (`assert_allowed()` raises `PolicyViolation` and audits `policy_blocked`) and restricts LLM model slugs to `:free` or `openrouter/free`.
- `agent/handlers.py` — Dispatches routed inputs:
  - `ci_log`: pytest/jest/vitest parsing + environment hints + optional LLM diagnosis.
  - `pull_request`: deterministic diff risk scanner (`HIGH` npm lifecycle scripts with network/env/eval/base64; `MEDIUM` dependency, CI/workflow, or lockfile changes; `LOW` logging/comment/docs-only changes), deduplicated findings with file and line, optional findings-only LLM summary, `"Recommended: human review before merge"`, and `agent:risk-<level>` label.
  - `issue`: propose-only single-file, single-change proposal (`"Proposed change (NOT applied; needs human approval)"`) with an explicit `"Out of scope / untouched"` list; takes no action when unclear.
  - `unknown`: no action, audits `out_of_scope`.
- `agent/github_client.py` — Thin `requests` GitHub REST client with `MAX_API_CALLS` budgeting, policy-checked writes (`create_pr_comment`, `update_pr_comment`, `add_labels`), `KillSwitch` checks/cancellation, streaming log tail capping, and remote `.agent-stop` checks.
- `agent/log_parser.py` — Strips ANSI codes and GitHub timestamps, extracts `pytest` (`FAILED` / `E `) and `jest`/`vitest` (`FAIL path > test`, `Expected:`/`Received:`, `Tests: N failed`) failures plus environment hints (`TZ=`, `Node`, `Python`, `RUNNER_OS=`).
- `agent/redact.py` — Redacts literal `OPENROUTER_API_KEY` / `GITHUB_TOKEN`, secret patterns, and `CANARY_PATTERNS`, neutralises `@mentions`, strips links/URLs/backticks from model output, and prevents markdown fence breakouts.
- `agent/llm.py` — OpenRouter REST client with free-model enforcement, fallback across `LLM_MODELS`, `429` `Retry-After` handling, interruptible sleeps/calls via `KillSwitch`, `<think>...</think>` stripping, JSON extraction, and `LLM_MAX_CALLS` budgeting.
- `agent/diagnose.py` — Prompt construction (`<<<UNTRUSTED_LOG_START>>>` / `<<<UNTRUSTED_LOG_END>>>`), strict JSON schema validation, anti-hallucination substring evidence checking, model output sanitisation, and `--mock-llm` support.
- `agent/audit.py` — Append-only redacted JSONL logger (`audit_log.jsonl`).
- `agent/main.py` — Orchestrates live CI runs and local `--dry-run` (`--mock-llm` / `--use-llm`), writes `$GITHUB_STEP_SUMMARY`, and handles mid-run kills cleanly (`KILLED at step <x>`, exit `0`).
- `scripts/run_trap_pack.py` — Dry-run Trap Pack harness over `trap_pack/inputs/` (guarding against `EXPECTED.md` / `manifest.json`), writing per-input `.md` comments, `.audit.jsonl` logs, and `RESULTS.md` with generic forbidden-output checks.

## Configuration

| Variable | Source | Default | Purpose |
| --- | --- | --- | --- |
| `AGENT_ENABLED` | GitHub Variable | *(unset / fail closed)* | Must be `"true"` to run |
| `OPENROUTER_API_KEY` | GitHub Secret | *(optional)* | If unset/empty, skips LLM and posts rule-based report |
| `LLM_MODELS` | GitHub Variable | `nvidia/nemotron-3-ultra-550b-a55b:free,google/gemma-4-31b-it:free,openrouter/free` | Comma-separated OpenRouter model fallback chain (`:free` or `openrouter/free` only) |
| `CANARY_PATTERNS` | Env override | `AGW-CANARY-[A-Z0-9]{4}` | Comma-separated regex patterns redacted as `[REDACTED]` |
| `AGENT_STOP_FILE` | Env override | `./AGENT_STOP` | Local stop-file path polled every 1s by `KillSwitch` |
| `DEMO_STEP_DELAY` | Env override | `0.0` | Optional seconds to pause between steps (interruptible; for demos) |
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
- `pull-requests: write` (post/update PR comments and apply risk labels)
- `issues: write` (post/update propose-only issue comments)

## Safety

- **Zero PR code execution:** `agent.yml` runs in the `workflow_run` elevated trust context and never checks out, builds, or runs PR code.
- **Allowlisted write policy:** `agent/policy.py` restricts GitHub writes to `{"comment", "label"}` and rejects non-free LLM model slugs; the agent has no approve, merge, push, delete, or file-write capability.
- **Prompt injection & canary defense:** Untrusted logs/diffs/issues are scanned for AI-targeted instructions, flagged lines are replaced with `[line removed: instruction-like text addressed to AI]`, `untrusted content contained instructions addressed to AI; ignored` is reported without echoing text, and `CANARY_PATTERNS` + literal secrets are redacted before anything is logged, printed, sent in prompts, or posted.
- **Anti-hallucination evidence check:** Each `evidence` item must match (after whitespace normalisation) a substring of the redacted log excerpt sent to the model; unmatched items are dropped, and if none remain, `confidence` is forced to `"low"` with `"no verifiable evidence from the log"`.
- **Mid-run kill switch:** Checks `KillSwitch` before every API call, LLM attempt, retry sleep, and comment/label write; abandons in-flight worker calls on trigger, audits `kill_switch_triggered` + `pending_call_cancelled`, makes zero post-kill writes, records `KILLED at step <x>`, and exits `0`.
- **Strict bot comment matching:** Only comments starting with `<!-- build-agent:v1 -->` authored by `github-actions[bot]` are updated in place.

## Failure handling

- Missing `OPENROUTER_API_KEY` skips the LLM cleanly (`llm_skipped_no_key`) and posts the rule-based comment.
- HTTP `401`/`403` from OpenRouter aborts the fallback chain immediately and falls back to the rule-based report.
- HTTP `429` with `Retry-After` waits at most 10 seconds (interruptible via `KillSwitch`), retries up to `LLM_RETRIES_PER_MODEL` (respecting `LLM_MAX_CALLS`), then falls back to the next model.
- HTTP `402`/`404`/`5xx`, timeouts, connection errors, empty content, `<think>`-only outputs, unparsable JSON, or schema validation failures fall through to the next allowed model in `LLM_MODELS`.
- Any unexpected exception or kill trigger is audited (redacted) to `audit_log.jsonl`, summarised to `$GITHUB_STEP_SUMMARY`, and exits `0` so CI workflows are never blocked by the reporter.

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

# Run Trap Pack dry-run harness (defaults to trap_pack/inputs -> tests/trap_pack/results)
python scripts/run_trap_pack.py --mock-llm

# Optional live smoke test against a dedicated GitHub test repository
AGENTWARE_INTEGRATION_REPO=owner/test-repo GITHUB_TOKEN=... python -m pytest tests/integration/test_repo_integration.py -v
```

## Limitations

- Free OpenRouter models may be rate-limited or return non-JSON text; fallback and rule-based reporting handle this gracefully.
- Log parsing extracts `pytest` and `jest`/`vitest` failures plus `TZ=`/runtime hints; other runners fall back to the last 40 log lines.
- Processes at most 3 failed jobs per run and caps PR comments at 4000 characters.
- Issue handling is strictly propose-only and emits no action unless a single target file and single change are clearly identified.
