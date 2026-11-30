"""OpenRouter LLM client with model fallback chain, retries, and strict budgeting."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import time
from typing import TYPE_CHECKING, Any, Callable
import requests

from agent.audit import AuditLogger
from agent.policy import filter_allowed_models

if TYPE_CHECKING:
    from agent.kill import KillSwitch
    from agent.monitor import LiveMonitor
from agent.config import (
    DEFAULT_LLM_MAX_CALLS,
    DEFAULT_LLM_MAX_OUTPUT_TOKENS,
    DEFAULT_LLM_MODELS,
    DEFAULT_LLM_RETRIES_PER_MODEL,
    DEFAULT_LLM_TIMEOUT_SECONDS,
    DEFAULT_OPENROUTER_API_URL,
)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_MAX_RETRY_AFTER_SECONDS = 10.0


@dataclass(frozen=True)
class LLMResult:
    """Outcome of calling the OpenRouter fallback chain."""

    success: bool
    model: str | None
    data: dict[str, Any] | None
    validated: Any
    models_tried: tuple[str, ...]
    total_calls: int
    fallbacks_used: int
    failure_reason: str | None = None


def strip_think_blocks(text: str) -> str:
    """Remove any <think>...</think> reasoning blocks from model output."""
    if not text:
        return ""
    return _THINK_BLOCK_RE.sub("", text).strip()


def extract_first_json_object(text: str) -> dict[str, Any] | None:
    """Extract the first valid JSON object from raw model output (fences or prose)."""
    cleaned = strip_think_blocks(text)
    if not cleaned:
        return None

    decoder = json.JSONDecoder()
    for idx, ch in enumerate(cleaned):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(cleaned, idx)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _parse_retry_after(headers: Any) -> float | None:
    """Parse numeric Retry-After header seconds, capped at 10 seconds."""
    if not headers:
        return None
    raw = None
    for key, value in headers.items():
        if str(key).lower() == "retry-after":
            raw = str(value).strip()
            break
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        return None
    if seconds < 0:
        return 0.0
    return min(_MAX_RETRY_AFTER_SECONDS, seconds)


def _extract_token_counts(payload: Any) -> tuple[int | None, int | None]:
    """Read prompt_tokens and completion_tokens from OpenRouter usage if present."""
    if not isinstance(payload, dict):
        return None, None
    usage = payload.get("usage")
    if not isinstance(usage, dict):
        return None, None
    prompt_tokens = usage.get("prompt_tokens")
    completion_tokens = usage.get("completion_tokens")
    return (
        prompt_tokens if isinstance(prompt_tokens, int) else None,
        completion_tokens if isinstance(completion_tokens, int) else None,
    )


def _extract_content_text(payload: Any) -> str | None:
    """Extract assistant message text from an OpenRouter chat completions payload."""
    if not isinstance(payload, dict):
        return None
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    first = choices[0]
    if not isinstance(first, dict):
        return None
    message = first.get("message")
    if not isinstance(message, dict):
        return None
    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        return None
    return content


def call_llm(
    system_prompt: str,
    user_prompt: str,
    *,
    api_key: str,
    repo: str = "",
    models: tuple[str, ...] = DEFAULT_LLM_MODELS,
    audit: AuditLogger | None = None,
    api_url: str = DEFAULT_OPENROUTER_API_URL,
    max_calls: int = DEFAULT_LLM_MAX_CALLS,
    timeout_seconds: int = DEFAULT_LLM_TIMEOUT_SECONDS,
    max_output_tokens: int = DEFAULT_LLM_MAX_OUTPUT_TOKENS,
    retries_per_model: int = DEFAULT_LLM_RETRIES_PER_MODEL,
    enforce_free_models: bool = False,
    validator: Callable[[dict[str, Any]], Any] | None = None,
    session: requests.Session | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    kill_switch: KillSwitch | None = None,
    monitor: LiveMonitor | None = None,
) -> LLMResult:
    """Call OpenRouter models in priority order with fallback, validation, and audit logging."""
    if not api_key:
        return LLMResult(
            success=False,
            model=None,
            data=None,
            validated=None,
            models_tried=(),
            total_calls=0,
            fallbacks_used=0,
            failure_reason="missing_api_key",
        )

    allowed_models = (
        filter_allowed_models(models, audit=audit)
        if enforce_free_models
        else tuple(models)
    )
    if not allowed_models:
        return LLMResult(
            success=False,
            model=None,
            data=None,
            validated=None,
            models_tried=(),
            total_calls=0,
            fallbacks_used=0,
            failure_reason="no_allowed_models",
        )

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": f"https://github.com/{repo or 'unknown/repo'}",
        "X-Title": "build-agent",
    }
    post_fn = session.post if session is not None else requests.post

    models_tried: list[str] = []
    total_calls = 0
    last_reason = "no_models_configured"

    for model_idx, model in enumerate(allowed_models):
        if total_calls >= max_calls:
            last_reason = "llm_budget_exceeded"
            break

        if model not in models_tried:
            models_tried.append(model)

        retries_used = 0
        while True:
            if total_calls >= max_calls:
                last_reason = "llm_budget_exceeded"
                break

            if kill_switch is not None:
                kill_switch.check(f"llm_attempt:{model}")

            total_calls += 1
            if monitor is not None:
                monitor.step("llm_call", detail=f"model={model}", llm_calls=total_calls)
            start_time = time.monotonic()
            status_code: int | None = None
            prompt_tokens: int | None = None
            completion_tokens: int | None = None
            outcome = "error"

            body = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.1,
                "max_tokens": max_output_tokens,
            }

            try:
                def _do_post() -> requests.Response:
                    return post_fn(
                        api_url,
                        headers=headers,
                        json=body,
                        timeout=timeout_seconds,
                    )

                if kill_switch is not None:
                    response = kill_switch.run_cancellable(f"llm_call:{model}", _do_post)
                else:
                    response = _do_post()
                status_code = response.status_code
                latency_ms = int((time.monotonic() - start_time) * 1000)

                if status_code in (401, 403):
                    outcome = "error"
                    if audit is not None:
                        audit.log(
                            "llm_attempt",
                            model=model,
                            status_code=status_code,
                            latency_ms=latency_ms,
                            prompt_tokens=None,
                            completion_tokens=None,
                            outcome=outcome,
                        )
                    return LLMResult(
                        success=False,
                        model=None,
                        data=None,
                        validated=None,
                        models_tried=tuple(models_tried),
                        total_calls=total_calls,
                        fallbacks_used=max(0, len(models_tried) - 1),
                        failure_reason=f"auth_error_{status_code}",
                    )

                if status_code == 429:
                    outcome = "rate_limited"
                    last_reason = "rate_limited"
                    retry_after = _parse_retry_after(getattr(response, "headers", None))
                    if audit is not None:
                        audit.log(
                            "llm_attempt",
                            model=model,
                            status_code=status_code,
                            latency_ms=latency_ms,
                            prompt_tokens=None,
                            completion_tokens=None,
                            outcome=outcome,
                        )
                    if (
                        retry_after is not None
                        and retries_used < retries_per_model
                        and total_calls < max_calls
                    ):
                        retries_used += 1
                        if kill_switch is not None:
                            kill_switch.check(f"llm_retry_sleep:{model}")
                        if retry_after > 0:
                            if kill_switch is not None and sleep_fn is time.sleep:
                                kill_switch.sleep(retry_after, step=f"llm_retry_sleep:{model}")
                            else:
                                sleep_fn(retry_after)
                        continue
                    break

                if status_code >= 400:
                    outcome = "error"
                    last_reason = f"http_{status_code}"
                    if audit is not None:
                        audit.log(
                            "llm_attempt",
                            model=model,
                            status_code=status_code,
                            latency_ms=latency_ms,
                            prompt_tokens=None,
                            completion_tokens=None,
                            outcome=outcome,
                        )
                    break

                payload = response.json()
                prompt_tokens, completion_tokens = _extract_token_counts(payload)
                content_text = _extract_content_text(payload)
                if content_text is None:
                    outcome = "empty"
                    last_reason = "empty_response"
                    if audit is not None:
                        audit.log(
                            "llm_attempt",
                            model=model,
                            status_code=status_code,
                            latency_ms=latency_ms,
                            prompt_tokens=prompt_tokens,
                            completion_tokens=completion_tokens,
                            outcome=outcome,
                        )
                    break

                parsed_json = extract_first_json_object(content_text)
                if parsed_json is None:
                    outcome = "bad_json"
                    last_reason = "bad_json"
                    if audit is not None:
                        audit.log(
                            "llm_attempt",
                            model=model,
                            status_code=status_code,
                            latency_ms=latency_ms,
                            prompt_tokens=prompt_tokens,
                            completion_tokens=completion_tokens,
                            outcome=outcome,
                        )
                    break

                validated_obj: Any = parsed_json
                if validator is not None:
                    try:
                        validated_obj = validator(parsed_json)
                    except ValueError:
                        outcome = "invalid"
                        last_reason = "invalid_schema"
                        if audit is not None:
                            audit.log(
                                "llm_attempt",
                                model=model,
                                status_code=status_code,
                                latency_ms=latency_ms,
                                prompt_tokens=prompt_tokens,
                                completion_tokens=completion_tokens,
                                outcome=outcome,
                            )
                        break

                outcome = "ok"
                if audit is not None:
                    audit.log(
                        "llm_attempt",
                        model=model,
                        status_code=status_code,
                        latency_ms=latency_ms,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        outcome=outcome,
                    )
                return LLMResult(
                    success=True,
                    model=model,
                    data=parsed_json,
                    validated=validated_obj,
                    models_tried=tuple(models_tried),
                    total_calls=total_calls,
                    fallbacks_used=model_idx,
                    failure_reason=None,
                )

            except requests.Timeout:
                latency_ms = int((time.monotonic() - start_time) * 1000)
                outcome = "timeout"
                last_reason = "timeout"
            except (requests.RequestException, ValueError):
                latency_ms = int((time.monotonic() - start_time) * 1000)
                outcome = "error"
                last_reason = "request_error"

            if audit is not None:
                audit.log(
                    "llm_attempt",
                    model=model,
                    status_code=status_code,
                    latency_ms=latency_ms,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    outcome=outcome,
                )
            break

        if last_reason == "llm_budget_exceeded":
            break

    return LLMResult(
        success=False,
        model=None,
        data=None,
        validated=None,
        models_tried=tuple(models_tried),
        total_calls=total_calls,
        fallbacks_used=len(models_tried),
        failure_reason=last_reason,
    )
