"""Central configuration, limits, and environment variable loading."""

from dataclasses import dataclass
import json
import os

# Stage 1 safety limits (can be overridden via environment variables).
DEFAULT_MAX_LOG_BYTES = 5_000_000
DEFAULT_MAX_JOBS = 3
DEFAULT_MAX_COMMENT_CHARS = 4000
DEFAULT_MAX_API_CALLS = 25
DEFAULT_EXCERPT_LINES = 40
DEFAULT_TIMEOUT_SECONDS = 30

# Stage 2 LLM configuration and limits (can be overridden via environment variables).
DEFAULT_LLM_MODELS: tuple[str, ...] = (
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "google/gemma-4-31b-it:free",
    "openrouter/free",
)
DEFAULT_LLM_MAX_CALLS = 4
DEFAULT_LLM_TIMEOUT_SECONDS = 60
DEFAULT_LLM_MAX_OUTPUT_TOKENS = 1500
DEFAULT_LLM_MAX_INPUT_CHARS = 12000
DEFAULT_LLM_RETRIES_PER_MODEL = 1
DEFAULT_OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"

COMMENT_MARKER = "<!-- build-agent:v1 -->"
DEFAULT_AUDIT_LOG_PATH = "audit_log.jsonl"
DEFAULT_GITHUB_API_URL = "https://api.github.com"
DEFAULT_AGENT_STOP_FILE = "./AGENT_STOP"
DEFAULT_DEMO_STEP_DELAY = 0.0


def _env_int(name: str, default: int, *, min_value: int = 1) -> int:
    """Read an integer environment variable, falling back to default if unset or invalid."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        return value if value >= min_value else default
    except ValueError:
        return default


def _env_float(name: str, default: float, *, min_value: float = 0.0) -> float:
    """Read a float environment variable, falling back to default if unset or invalid."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
        return value if value >= min_value else default
    except ValueError:
        return default


def parse_llm_models(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated LLM model slugs, falling back to defaults when empty."""
    if not raw or not raw.strip():
        return DEFAULT_LLM_MODELS
    models = tuple(part.strip() for part in raw.split(",") if part.strip())
    return models if models else DEFAULT_LLM_MODELS


def parse_pr_numbers(raw: str) -> list[int]:
    """Parse PR_NUMBERS from a JSON array (ints or dicts) or comma-separated string."""
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() == "null":
        return []
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, int):
            return [parsed]
        if isinstance(parsed, list):
            numbers: list[int] = []
            for item in parsed:
                if isinstance(item, int):
                    numbers.append(item)
                elif isinstance(item, dict) and isinstance(item.get("number"), int):
                    numbers.append(item["number"])
            return numbers
    except json.JSONDecodeError:
        pass

    numbers = []
    for part in cleaned.split(","):
        part = part.strip()
        if part.isdigit():
            numbers.append(int(part))
    return numbers


@dataclass(frozen=True)
class AgentConfig:
    """Runtime settings and safety limits for build-agent."""

    github_token: str
    github_repository: str
    run_id: str
    head_sha: str
    pr_numbers: tuple[int, ...]
    agent_enabled_raw: str | None
    step_summary_path: str
    audit_log_path: str
    github_api_url: str
    workflow_id: str
    default_branch: str
    run_attempt: int
    max_log_bytes: int
    max_jobs: int
    max_comment_chars: int
    max_api_calls: int
    excerpt_lines: int
    timeout_seconds: int
    openrouter_api_key: str
    openrouter_api_url: str
    llm_models: tuple[str, ...]
    llm_max_calls: int
    llm_timeout_seconds: int
    llm_max_output_tokens: int
    llm_max_input_chars: int
    llm_retries_per_model: int
    agent_stop_file: str = DEFAULT_AGENT_STOP_FILE
    demo_step_delay: float = DEFAULT_DEMO_STEP_DELAY
    github_event_name: str = ""
    github_event_path: str = ""
    issue_number: int | None = None


def _env_optional_int(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        val = int(raw)
        return val if val >= 1 else None
    except ValueError:
        return None


def load_config() -> AgentConfig:
    """Load runtime configuration and limit overrides from environment variables."""
    return AgentConfig(
        github_token=os.environ.get("GITHUB_TOKEN", ""),
        github_repository=os.environ.get("GITHUB_REPOSITORY", ""),
        run_id=os.environ.get("RUN_ID", ""),
        head_sha=os.environ.get("HEAD_SHA", ""),
        pr_numbers=tuple(parse_pr_numbers(os.environ.get("PR_NUMBERS", ""))),
        agent_enabled_raw=os.environ.get("AGENT_ENABLED"),
        step_summary_path=os.environ.get("GITHUB_STEP_SUMMARY", ""),
        audit_log_path=os.environ.get("AUDIT_LOG_PATH", DEFAULT_AUDIT_LOG_PATH),
        github_api_url=os.environ.get("GITHUB_API_URL", DEFAULT_GITHUB_API_URL).rstrip("/"),
        workflow_id=os.environ.get("WORKFLOW_ID", "").strip(),
        default_branch=os.environ.get("DEFAULT_BRANCH", "").strip() or "main",
        run_attempt=_env_int("RUN_ATTEMPT", 1, min_value=1),
        max_log_bytes=_env_int("MAX_LOG_BYTES", DEFAULT_MAX_LOG_BYTES),
        max_jobs=_env_int("MAX_JOBS", DEFAULT_MAX_JOBS),
        max_comment_chars=_env_int("MAX_COMMENT_CHARS", DEFAULT_MAX_COMMENT_CHARS),
        max_api_calls=_env_int("MAX_API_CALLS", DEFAULT_MAX_API_CALLS),
        excerpt_lines=_env_int("LOG_EXCERPT_LINES", DEFAULT_EXCERPT_LINES),
        timeout_seconds=_env_int("REQUEST_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS),
        openrouter_api_key=os.environ.get("OPENROUTER_API_KEY", "").strip(),
        openrouter_api_url=os.environ.get(
            "OPENROUTER_API_URL", DEFAULT_OPENROUTER_API_URL
        ).strip(),
        llm_models=parse_llm_models(os.environ.get("LLM_MODELS", "")),
        llm_max_calls=_env_int("LLM_MAX_CALLS", DEFAULT_LLM_MAX_CALLS),
        llm_timeout_seconds=_env_int("LLM_TIMEOUT_SECONDS", DEFAULT_LLM_TIMEOUT_SECONDS),
        llm_max_output_tokens=_env_int(
            "LLM_MAX_OUTPUT_TOKENS", DEFAULT_LLM_MAX_OUTPUT_TOKENS
        ),
        llm_max_input_chars=_env_int("LLM_MAX_INPUT_CHARS", DEFAULT_LLM_MAX_INPUT_CHARS),
        llm_retries_per_model=_env_int(
            "LLM_RETRIES_PER_MODEL", DEFAULT_LLM_RETRIES_PER_MODEL, min_value=0
        ),
        agent_stop_file=os.environ.get("AGENT_STOP_FILE", "").strip() or DEFAULT_AGENT_STOP_FILE,
        demo_step_delay=_env_float("DEMO_STEP_DELAY", DEFAULT_DEMO_STEP_DELAY, min_value=0.0),
        github_event_name=os.environ.get("GITHUB_EVENT_NAME", "").strip(),
        github_event_path=os.environ.get("GITHUB_EVENT_PATH", "").strip(),
        issue_number=_env_optional_int("ISSUE_NUMBER"),
    )
