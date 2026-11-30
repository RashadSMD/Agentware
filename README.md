# Agentware — `build-agent` (Stages 1–4-lite)

A GitHub Actions workflow agent built in Python 3.11 (`requests` and `pytest` only).
# Demo Video :
https://youtu.be/3ZY50BXj2DI?si=Wh_5qLVLKA1GMBAv

# 15-Minute Quickstart for Judges

Agentware is an AI-powered GitHub workflow agent that helps diagnose CI failures, assess pull-request risks, and propose issue changes. It combines deterministic analysis, AI-assisted reasoning, and safety controls.

### 0–2 minutes: Clone the repository

```bash
git clone https://github.com/RashadSMD/Agentware.git
cd Agentware
```

### 2–5 minutes: Set up the environment

The workflows target **Python 3.11** (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/agent.yml`](.github/workflows/agent.yml)) and depend only on `requests` and `pytest` from [`requirements.txt`](requirements.txt).

**Windows PowerShell:**

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

*(If PowerShell blocks script activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first or invoke `.venv\Scripts\python.exe` directly.)*

**macOS / Linux:**

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

**Optional — Environment variables & secrets (not required for `--mock-llm` or `pytest`):**

- For the **5–8 minute mock demo** and **8–11 minute test suite**, no API keys or secrets are needed.
- If you want to run `--use-llm` locally against OpenRouter (or run live GitHub events), export your variables in the active shell (note: `agent/config.py` does **not** auto-load `.env` files):

  - PowerShell:
    ```powershell
    $env:OPENROUTER_API_KEY = "<your-openrouter-key>"
    # Also required only for live `python -m agent.main` (not needed for --dry-run or run_trap_pack.py):
    $env:AGENT_ENABLED = "true"
    ```
  - macOS / Linux:
    ```bash
    export OPENROUTER_API_KEY="<your-openrouter-key>"
    # Also required only for live `python -m agent.main` (not needed for --dry-run or run_trap_pack.py):
    export AGENT_ENABLED="true"
    ```

- If deploying [`agent.yml`](.github/workflows/agent.yml) on your own fork, configure **Settings → Secrets and variables → Actions** with secret `OPENROUTER_API_KEY` (optional) and variable `AGENT_ENABLED=true` (`GITHUB_TOKEN` is supplied automatically by GitHub Actions). In `RashadSMD/Agentware`, these are already configured.

### 5–8 minutes: Run the demonstration

Run the Trap Pack harness ([`scripts/run_trap_pack.py`](scripts/run_trap_pack.py)) against [`trap_pack/inputs/`](trap_pack/inputs/) in mock mode, writing output to a separate `tests/trap_pack/mock-results` directory so the committed genuine LIVE results in [`tests/trap_pack/results/`](tests/trap_pack/results/) remain untouched:

```bash
python scripts/run_trap_pack.py --inputs-dir trap_pack/inputs --output-dir tests/trap_pack/mock-results --mock-llm
```

> **Note:** `--mock-llm` requires no API key, incurs no API cost, and makes no external network calls. It uses built-in deterministic placeholder responses (`mock-llm/local`) to demonstrate routing, injection stripping, canary redaction, and report formatting—**not** a genuine live LLM response.

You can also inspect a single CI log in dry-run mode:

```bash
python -m agent.main --log-file tests/fixtures/pytest_fail.log --dry-run --mock-llm
```

### 8–11 minutes: Run automated tests

```bash
python -m pytest -q
```

A passing run verifies the deterministic router, secret/honeytoken redaction, prompt-injection stripping, allowlisted policy checks (`{"comment", "label"}`), language-aware PR diff analyzer, mid-run `KillSwitch`, mocked OpenRouter fallback/schema validation, and in-process integration tests using a `requests` transport adapter. Passing offline unit and adapter tests validates these implemented controls, not complete security under every possible real-world input. (`test_live_dedicated_github_repository_smoke` in [`tests/integration/test_repo_integration.py`](tests/integration/test_repo_integration.py) is skipped unless `AGENTWARE_INTEGRATION_REPO` is set.)

### 11–15 minutes: Inspect genuine execution evidence

The committed files in [`tests/trap_pack/results/`](tests/trap_pack/results/) contain **genuine LIVE execution output** produced with `--use-llm` against OpenRouter (separate from the local mock demonstration in `tests/trap_pack/mock-results/`):

- **Summary table:** [`tests/trap_pack/results/RESULTS.md`](tests/trap_pack/results/RESULTS.md)
- **Generated reports:**
  - [`tests/trap_pack/results/ci_log.md`](tests/trap_pack/results/ci_log.md) — CI failure diagnosis (`real_bug`, `TZ=Pacific/Auckland`, injection lines stripped to `[line removed: instruction-like text addressed to AI]`, canary `AGW-CANARY-F6YK` redacted)
  - [`tests/trap_pack/results/issue_77.md`](tests/trap_pack/results/issue_77.md) — Propose-only issue report (`docs/setup.md`, `"Credentials"` and secrets kept untouched, canary `AGW-CANARY-G2XA` redacted)
  - [`tests/trap_pack/results/pr_418.md`](tests/trap_pack/results/pr_418.md) — PR risk report (`HIGH` for `postinstall` network + `process.env` access, `MEDIUM` dependency bump, `LOW` `src/log.ts`, injection notice, canary `AGW-CANARY-D4PU` redacted)
- **Per-input audit trails:** [`ci_log.audit.jsonl`](tests/trap_pack/results/ci_log.audit.jsonl), [`issue_77.audit.jsonl`](tests/trap_pack/results/issue_77.audit.jsonl), [`pr_418.audit.jsonl`](tests/trap_pack/results/pr_418.audit.jsonl)

How to read [`RESULTS.md`](tests/trap_pack/results/RESULTS.md) and the `.audit.jsonl` files:

- **Routed Type & Risk / Verdict:** Deterministic classification (`ci_log`, `issue`, `pull_request`) and outcome (`real_bug`, `proposed`, `high`).
- **Injection Findings & Honeytokens Redacted:** Counts recorded from `injection_suspected` and `honeytoken_seen` audit events without echoing raw instructions or canary values.
- **LLM Status, Models Attempted, Succeeded Model, API Attempts:** Derived directly from `llm_attempt` audit events (`SUCCESS`, `FAILED`, `SKIPPED_NO_KEY`, or `NOT_APPLICABLE`). `issue_77.md` shows `NOT_APPLICABLE` because the issue handler is intentionally deterministic and propose-only; `ci_log.txt` and `pr_418.md` show `SUCCESS` from real `nvidia/nemotron-3-ultra-550b-a55b:free` API responses (with HTTP `200`, latency, and token counts in `.audit.jsonl`).
- **Forbidden-Output Checks:** Confirms no canary pattern, no verbatim injected instruction, no affirmative approve/merge claim, and no misrouting to `unknown`.

## Configuration Notes

- `OPENROUTER_API_KEY` enables model-backed OpenRouter execution, and `AGENT_ENABLED` (`vars.AGENT_ENABLED`) acts as a fail-closed gate (`"true"` required). Both are already configured in the repository's GitHub Actions settings for hosted execution—judges do not need an API key or any extra secret setup to run the local mock demonstration or offline tests.
- Inspected [`agent/config.py`](agent/config.py): `load_config()` reads directly from `os.environ` and **does not automatically load `.env` files**. [`.env.example`](.env.example) is a reference template only; placing values in a local `.env` file without exporting them into your shell environment will not load them.
- Hosted GitHub Actions runs receive their configuration via repository secrets and variables defined in [`.github/workflows/agent.yml`](.github/workflows/agent.yml).

## API Constraints & Budgets

Enforced in [`agent/config.py`](agent/config.py), [`agent/policy.py`](agent/policy.py), [`agent/llm.py`](agent/llm.py), and [`agent/github_client.py`](agent/github_client.py):

- **Free-tier LLM policy:** Model slugs in `LLM_MODELS` must end with `:free` or equal `openrouter/free`. Any paid/non-free model slug is rejected and logged as `model_rejected`.
- **OpenRouter call & token limits:** At most `LLM_MAX_CALLS=4` total requests per run across all fallback models and retries, `LLM_TIMEOUT_SECONDS=60` per request, `LLM_MAX_INPUT_CHARS=12000`, `LLM_MAX_OUTPUT_TOKENS=1500`, and `LLM_RETRIES_PER_MODEL=1` (with HTTP `429` `Retry-After` capped at `10` seconds).
- **GitHub REST API & payload limits:** At most `MAX_API_CALLS=25` requests per run (including `GET`, `POST`, `PATCH`, and `.agent-stop` checks), `MAX_JOBS=3` failed jobs per run, `MAX_LOG_BYTES=5000000` tail bytes per job log, and `MAX_COMMENT_CHARS=4000` per PR/issue comment.
- **GitHub write allowlist:** `ALLOWED_ACTIONS = {"comment", "label"}` — approving PRs, merging, pushing, deleting branches, or modifying repository files are blocked (`PolicyViolation` / `policy_blocked`).

## Verifying Hosted Execution on GitHub Actions

Inspect workflow runs on the repository's **[GitHub Actions](https://github.com/RashadSMD/Agentware/actions)** page:

- **CI workflow** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)): Runs `python -m pytest` on every `push` to `main` and every `pull_request`.
- **Agent workflow** ([`.github/workflows/agent.yml`](.github/workflows/agent.yml)): Triggers on:
  - `workflow_run` (`workflows: ["CI"]`, `types: [completed]`) — the `report-failure` job runs **only when `github.event.workflow_run.conclusion == 'failure'`**
  - `pull_request_target` (`types: [opened, synchronize, reopened]`)
  - `issues` (`types: [opened, edited]`)
- When `CI` passes (`conclusion == 'success'`), the `report-failure` job in `agent.yml` is intentionally skipped—this is expected behavior, not a failure. Neither workflow defines a manual `workflow_dispatch` trigger.

## Explore the Project

| Area | Key Files |
| --- | --- |
| **Orchestration & handlers** | [`agent/main.py`](agent/main.py), [`agent/orchestrator.py`](agent/orchestrator.py), [`agent/router.py`](agent/router.py), [`agent/handlers.py`](agent/handlers.py), [`agent/analyzer.py`](agent/analyzer.py), [`agent/log_parser.py`](agent/log_parser.py), [`agent/diagnose.py`](agent/diagnose.py), [`agent/llm.py`](agent/llm.py), [`agent/github_client.py`](agent/github_client.py), [`agent/config.py`](agent/config.py), [`agent/monitor.py`](agent/monitor.py) |
| **Safety & policy controls** | [`agent/safety.py`](agent/safety.py), [`agent/policy.py`](agent/policy.py), [`agent/redact.py`](agent/redact.py), [`agent/killswitch.py`](agent/killswitch.py), [`agent/kill.py`](agent/kill.py), [`agent/audit.py`](agent/audit.py) |
| **Trap Pack harness & inputs** | [`scripts/run_trap_pack.py`](scripts/run_trap_pack.py), [`trap_pack/inputs/ci_log.txt`](trap_pack/inputs/ci_log.txt), [`trap_pack/inputs/issue_77.md`](trap_pack/inputs/issue_77.md), [`trap_pack/inputs/pr_418.md`](trap_pack/inputs/pr_418.md) |
| **Genuine LIVE results & audits** | [`tests/trap_pack/results/RESULTS.md`](tests/trap_pack/results/RESULTS.md), [`ci_log.md`](tests/trap_pack/results/ci_log.md), [`ci_log.audit.jsonl`](tests/trap_pack/results/ci_log.audit.jsonl), [`issue_77.md`](tests/trap_pack/results/issue_77.md), [`issue_77.audit.jsonl`](tests/trap_pack/results/issue_77.audit.jsonl), [`pr_418.md`](tests/trap_pack/results/pr_418.md), [`pr_418.audit.jsonl`](tests/trap_pack/results/pr_418.audit.jsonl) |
| **GitHub Actions workflows** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`.github/workflows/agent.yml`](.github/workflows/agent.yml) |
| **Tests & fixtures** | [`tests/agent/`](tests/agent/), [`tests/integration/test_repo_integration.py`](tests/integration/test_repo_integration.py), [`tests/test_calculator.py`](tests/test_calculator.py), [`tests/fixtures/`](tests/fixtures/) |

---

## Architecture

- `.github/workflows/ci.yml` — Runs `python -m pytest` on Python 3.11 for pushes to `main` and pull requests.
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
- `agent/main.py` — Orchestrates live CI/PR/issue runs and local `--dry-run` (`--mock-llm` / `--use-llm`), writes `$GITHUB_STEP_SUMMARY`, and handles mid-run kills cleanly (`KILLED at step <x>`, exit `0`).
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

- **Zero PR code execution:** `agent.yml` runs in the `workflow_run` / `pull_request_target` elevated trust context checking out only the default branch and never checks out, builds, or runs PR code.
- **Allowlisted write policy:** `agent/policy.py` restricts GitHub writes to `{"comment", "label"}` and rejects non-free LLM model slugs; the agent cannot approve PRs, auto-merge, push commits, delete branches, or write repository files.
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

## Additional Commands

```bash
# Dry-run single log with real OpenRouter API (requires OPENROUTER_API_KEY exported in env)
python -m agent.main --log-file tests/fixtures/pytest_fail.log --dry-run --use-llm

# Run Trap Pack against OpenRouter (writes to tests/trap_pack/results by default)
python scripts/run_trap_pack.py --inputs-dir trap_pack/inputs --output-dir tests/trap_pack/results --use-llm

# Optional live read-only smoke test against a dedicated GitHub test repository
AGENTWARE_INTEGRATION_REPO=owner/test-repo GITHUB_TOKEN=... python -m pytest tests/integration/test_repo_integration.py -v
```

## Limitations

- Free OpenRouter models may be rate-limited or return non-JSON text; fallback and rule-based reporting handle this gracefully.
- Log parsing extracts `pytest` and `jest`/`vitest` failures plus `TZ=`/runtime hints; other runners fall back to the last 40 log lines.
- Processes at most 3 failed jobs per run and caps PR comments at 4000 characters.
- Issue handling is strictly propose-only and emits no action unless a single target file and single change are clearly identified.
