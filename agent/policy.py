"""Policy enforcement for GitHub write actions and allowed LLM model slugs."""

from typing import Iterable

from agent.audit import AuditLogger

ALLOWED_ACTIONS: frozenset[str] = frozenset({"comment", "label"})
FREE_MODEL_SUFFIX = ":free"
OPENROUTER_FREE_MODEL = "openrouter/free"


class PolicyViolation(RuntimeError):
    """Raised when an operation violates build-agent's read-only/allowlisted policy."""


def assert_allowed(action: str, audit: AuditLogger | None = None) -> None:
    """Allow only explicitly permitted GitHub write actions; audit and raise otherwise."""
    if action in ALLOWED_ACTIONS:
        return
    if audit is not None:
        audit.log("policy_blocked", action=action)
    raise PolicyViolation(f"Action {action!r} is not permitted by policy.")


def is_allowed_model_slug(model: str) -> bool:
    """Return True only for free OpenRouter model slugs."""
    cleaned = model.strip()
    if not cleaned:
        return False
    return cleaned == OPENROUTER_FREE_MODEL or cleaned.endswith(FREE_MODEL_SUFFIX)


def filter_allowed_models(
    models: Iterable[str],
    audit: AuditLogger | None = None,
) -> tuple[str, ...]:
    """Filter model slugs to free-tier models, auditing each rejected slug."""
    allowed: list[str] = []
    for raw_model in models:
        model = raw_model.strip()
        if not model:
            continue
        if is_allowed_model_slug(model):
            allowed.append(model)
        elif audit is not None:
            audit.log(
                "model_rejected",
                model=model,
                reason="model slug must end with ':free' or equal 'openrouter/free'",
            )
    return tuple(allowed)


def assert_allowed_model(model: str, audit: AuditLogger | None = None) -> str:
    """Validate a single model slug, auditing and raising PolicyViolation if disallowed."""
    cleaned = model.strip()
    if is_allowed_model_slug(cleaned):
        return cleaned
    if audit is not None:
        audit.log(
            "model_rejected",
            model=cleaned,
            reason="model slug must end with ':free' or equal 'openrouter/free'",
        )
    raise PolicyViolation(
        f"Model {cleaned!r} is not permitted; must end with ':free' or equal 'openrouter/free'."
    )
