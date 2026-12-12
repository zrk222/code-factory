"""Secret-free BYOK policy and deterministic multi-provider routing."""

from __future__ import annotations

from . import canonical_json_bytes as _canonical_encode
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import json
import math
import os
import re
import tempfile

from .failure_guidance import explain_failure
from .mission_graph import (
    QUALITY_TIERS,
    mission_graph_status,
    _recommend_from_snapshot,
    _validate_route_request,
)
from . import sha256_hex as _sha_bytes


POLICY_SCHEMA = "factory.provider-policy.v1"
ROUTE_SCHEMA = "factory.provider-route.v2"
SUPPORTED_IDES = frozenset({"cli", "studio", "vscode", "jetbrains"})
PROVIDER_FIELDS = frozenset({"id", "key_env", "endpoint", "models", "allowed_ides"})
MODEL_FIELDS = frozenset(
    {
        "id",
        "tier",
        "input_cost_per_million",
        "output_cost_per_million",
        "max_context_tokens",
        "max_latency_ms",
        "capabilities",
        "privacy_class",
        "output_contracts",
    }
)
MAX_ID_LENGTH = 80
MIN_ENV_LENGTH = 3
ID_PATTERN = re.compile(rf"^[a-z0-9][a-z0-9._-]{{0,{MAX_ID_LENGTH - 1}}}$")
ENV_PATTERN = re.compile(
    rf"^[A-Z][A-Z0-9_]{{{MIN_ENV_LENGTH - 1},{MAX_ID_LENGTH - 1}}}$"
)
MAX_PROVIDERS = 32
MAX_MODELS_PER_PROVIDER = 64
MAX_CONTEXT_TOKENS = 12000
MAX_LATENCY_MS = 5000
PRIVACY_CLASSES = ("standard", "restricted", "local_only")
OUTPUT_CONTRACTS = frozenset({"text", "json", "jsonl"})


class ProviderRouterError(ValueError):
    """Closed, machine-readable provider-policy or routing failure."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.guidance = explain_failure(code, message)


def _canonical(value: object) -> bytes:
    try:
        return _canonical_encode(value)
    except (TypeError, ValueError) as exc:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", f"policy must be canonical JSON: {exc}"
        ) from exc


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", f"cannot read provider policy {path}: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "provider policy must be a JSON object"
        )
    return value


def _atomic_json(path: Path, value: dict[str, Any], *, force: bool) -> Path:
    data = json.dumps(value, indent=2, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_text(encoding="utf-8") == data:
            return path
        if not force:
            raise ProviderRouterError(
                "PROVIDER_POLICY_EXISTS", f"refusing to replace {path}; use --force"
            )
    handle, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    return path


def _identifier(value: Any, label: str) -> str:
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", f"{label} must match {ID_PATTERN.pattern}"
        )
    return value


def _price(value: Any, label: str) -> float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            f"{label} must be a finite non-negative number or null",
        )
    return float(value)


def _bounded_int(
    value: Any, label: str, minimum: int, maximum: int, default: int
) -> int:
    if value is None:
        return default
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            f"{label} must be an integer from {minimum} through {maximum}",
        )
    return value


def _capabilities(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "capabilities must be a list of non-empty strings",
        )
    return sorted(set(item.strip() for item in value))


def _privacy_class(value: Any) -> str:
    value = "standard" if value is None else value
    if value not in PRIVACY_CLASSES:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "privacy_class must be standard, restricted, or local_only",
        )
    return value


def _output_contracts(value: Any) -> list[str]:
    value = ["text", "json"] if value is None else value
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(item, str) and item in OUTPUT_CONTRACTS for item in value)
    ):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "output_contracts must contain text, json, or jsonl",
        )
    return sorted(set(value))


def _endpoint(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 500:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "endpoint must be a URL of at most 500 characters",
        )
    parsed = urlparse(value)
    loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "remote provider endpoints must use HTTPS; HTTP is loopback-only",
        )
    if parsed.username or parsed.password or not parsed.hostname:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "endpoint must not contain credentials and must name a host",
        )
    return value.rstrip("/")


def _ides(values: Any, label: str) -> list[str]:
    if (
        not isinstance(values, list)
        or not values
        or not all(isinstance(item, str) for item in values)
    ):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", f"{label} must be a non-empty list"
        )
    result = sorted(set(values))
    unknown = set(result) - SUPPORTED_IDES
    if unknown:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            f"unsupported IDE selectors: {', '.join(sorted(unknown))}",
        )
    return result


def _normalize_model(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - MODEL_FIELDS:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "model entries contain unknown fields"
        )
    tier = value.get("tier")
    if tier not in QUALITY_TIERS:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "model tier must be economy, balanced, or frontier",
        )
    return {
        "id": _identifier(value.get("id"), "model id"),
        "tier": tier,
        "input_cost_per_million": _price(
            value.get("input_cost_per_million"), "input cost"
        ),
        "output_cost_per_million": _price(
            value.get("output_cost_per_million"), "output cost"
        ),
        "max_context_tokens": _bounded_int(
            value.get("max_context_tokens"),
            "max_context_tokens",
            1,
            MAX_CONTEXT_TOKENS,
            MAX_CONTEXT_TOKENS,
        ),
        "max_latency_ms": _bounded_int(
            value.get("max_latency_ms"),
            "max_latency_ms",
            1,
            MAX_LATENCY_MS,
            MAX_LATENCY_MS,
        ),
        "capabilities": _capabilities(value.get("capabilities")),
        "privacy_class": _privacy_class(value.get("privacy_class")),
        "output_contracts": _output_contracts(value.get("output_contracts")),
    }


def _normalize_provider(value: Any, policy_ides: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - PROVIDER_FIELDS:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "provider entries contain unknown fields"
        )
    key_env = value.get("key_env")
    if key_env is not None and (
        not isinstance(key_env, str) or not ENV_PATTERN.fullmatch(key_env)
    ):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "key_env must be an uppercase environment-variable name",
        )
    models = value.get("models")
    if not isinstance(models, list) or not 1 <= len(models) <= MAX_MODELS_PER_PROVIDER:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            f"each provider requires 1-{MAX_MODELS_PER_PROVIDER} models",
        )
    normalized_models = [_normalize_model(item) for item in models]
    model_ids = [item["id"] for item in normalized_models]
    if len(model_ids) != len(set(model_ids)):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "model ids must be unique within a provider"
        )
    provider_ides = _ides(
        value.get("allowed_ides", policy_ides), "provider allowed_ides"
    )
    if not set(provider_ides).issubset(policy_ides):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "provider IDEs must be a subset of policy IDEs"
        )
    return {
        "id": _identifier(value.get("id"), "provider id"),
        "key_env": key_env,
        "endpoint": _endpoint(value.get("endpoint")),
        "allowed_ides": provider_ides,
        "models": normalized_models,
    }


def _normalize_owner(owner: str) -> str:
    owner = owner.strip() if isinstance(owner, str) else ""
    if not owner or len(owner) > 120:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "owner must contain 1-120 characters"
        )
    return owner


def _normalize_providers(
    providers: list[dict[str, Any]], ides: list[str]
) -> list[dict[str, Any]]:
    if not isinstance(providers, list) or not 1 <= len(providers) <= MAX_PROVIDERS:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", f"policy requires 1-{MAX_PROVIDERS} providers"
        )
    normalized = [_normalize_provider(item, ides) for item in providers]
    provider_ids = [item["id"] for item in normalized]
    if len(provider_ids) != len(set(provider_ids)):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "provider ids must be unique"
        )
    return normalized


def _normalize_policy_ceiling(max_cost_usd: float) -> float:
    ceiling = _price(max_cost_usd, "max_cost_usd")
    if ceiling is None or ceiling <= 0:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "max_cost_usd must be greater than zero"
        )
    return ceiling


def _validate_quality_floor(quality_floor: str) -> None:
    if quality_floor not in QUALITY_TIERS:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "quality_floor must be economy, balanced, or frontier",
        )


def _validate_routing_bias(routing_bias: int) -> None:
    if (
        isinstance(routing_bias, bool)
        or not isinstance(routing_bias, int)
        or not 0 <= routing_bias <= 100
    ):
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID",
            "routing_bias must be an integer from 0 through 100",
        )


def _normalize_rails(
    max_cost_usd: float, quality_floor: str, routing_bias: int
) -> dict[str, Any]:
    ceiling = _normalize_policy_ceiling(max_cost_usd)
    _validate_quality_floor(quality_floor)
    _validate_routing_bias(routing_bias)
    return {
        "max_cost_usd": ceiling,
        "quality_floor": quality_floor,
        "routing_bias": routing_bias,
        "credential_transport": "environment_reference_only",
        "provider_calls": False,
    }


def _normalize(
    owner: str,
    providers: list[dict[str, Any]],
    allowed_ides: list[str],
    max_cost_usd: float,
    quality_floor: str,
    routing_bias: int,
) -> dict[str, Any]:
    owner = _normalize_owner(owner)
    ides = _ides(allowed_ides, "allowed_ides")
    normalized = _normalize_providers(providers, ides)
    rails = _normalize_rails(max_cost_usd, quality_floor, routing_bias)
    return {
        "schema": POLICY_SCHEMA,
        "owner": owner,
        "providers": normalized,
        "allowed_ides": ides,
        "rails": rails,
        "markers": [
            "PROVIDER_POLICY_SECRET_FREE",
            "PROVIDER_CREDENTIAL_REFERENCE_ONLY",
            "PROVIDER_NO_CALL_AUTHORITY",
        ],
    }


def create_provider_policy(
    root: Path,
    owner: str,
    providers: list[dict[str, Any]],
    allowed_ides: list[str],
    max_cost_usd: float,
    quality_floor: str = "balanced",
    routing_bias: int = 50,
    force: bool = False,
) -> dict:
    """Write one canonical provider policy containing references but no keys."""
    core = _normalize(
        owner, providers, allowed_ides, max_cost_usd, quality_floor, routing_bias
    )
    policy = {**core, "policy_sha256": _sha_bytes(_canonical(core))}
    path = Path(root).resolve() / ".factory" / "providers" / "policy.json"
    _atomic_json(path, policy, force=force)
    return {
        **policy,
        "path": str(path),
        "marker": "PROVIDER_POLICY_SECRET_FREE",
    }


def verify_provider_policy(policy_path: Path) -> dict:
    """Verify the canonical policy hash and every provider, model, IDE, and rail."""
    return _policy_snapshot(policy_path)[0]


def _policy_snapshot(policy_path: Path) -> tuple[dict, dict]:
    """Return the verification and the exact bytes decoded for that verification."""
    errors: list[str] = []
    try:
        policy = _load(Path(policy_path))
        if not isinstance(policy.get("rails"), dict):
            raise ProviderRouterError(
                "PROVIDER_POLICY_INVALID", "rails must be an object"
            )
        if policy.get("schema") != POLICY_SCHEMA:
            raise ProviderRouterError(
                "PROVIDER_POLICY_INVALID", f"expected schema {POLICY_SCHEMA}"
            )
        core = {
            key: value
            for key, value in policy.items()
            if key not in {"policy_sha256", "path", "marker"}
        }
        normalized = _normalize(
            core.get("owner"),
            core.get("providers"),
            core.get("allowed_ides"),
            core.get("rails", {}).get("max_cost_usd"),
            core.get("rails", {}).get("quality_floor"),
            core.get("rails", {}).get("routing_bias"),
        )
        if normalized != core:
            errors.append("policy contains unknown or non-canonical fields")
        if _sha_bytes(_canonical(core)) != policy.get("policy_sha256"):
            errors.append("policy hash mismatch")
    except ProviderRouterError as exc:
        errors.append(exc.message)
        policy = {}
    result = {
        "schema": "factory.provider-policy.verification.v1",
        "valid": not errors,
        "status": "verified" if not errors else "invalid",
        "policy_sha256": policy.get("policy_sha256"),
        "errors": errors,
        "marker": "PROVIDER_POLICY_VERIFIED"
        if not errors
        else "PROVIDER_POLICY_INVALID",
        "authority": "configuration verification only; no provider call or spend authority",
    }
    if errors:
        result["failure"] = explain_failure(
            "PROVIDER_POLICY_INVALID", "; ".join(errors), errors=errors
        )
    return result, policy


def provider_doctor(policy_path: Path) -> dict:
    """Report credential-reference presence without reading or returning key values."""
    verification, policy = _policy_snapshot(policy_path)
    if not verification["valid"]:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "; ".join(verification["errors"])
        )
    providers = [
        {
            "id": item["id"],
            "key_env": item["key_env"],
            "credential_present": item["key_env"] is None
            or item["key_env"] in os.environ,
            "models": len(item["models"]),
            "allowed_ides": item["allowed_ides"],
        }
        for item in policy["providers"]
    ]
    return {
        "schema": "factory.provider.doctor.v1",
        "policy_sha256": policy["policy_sha256"],
        "providers": providers,
        "ready_providers": sum(item["credential_present"] for item in providers),
        "credential_values_returned": 0,
        "marker": "PROVIDER_CREDENTIAL_REFERENCE_ONLY",
        "markers": ["PROVIDER_POLICY_VERIFIED", "PROVIDER_NO_CALL_AUTHORITY"],
    }


def _model_cost(model: dict[str, Any]) -> float:
    values = [model["input_cost_per_million"], model["output_cost_per_million"]]
    return sum(values) if all(value is not None for value in values) else math.inf


def _privacy_satisfies(candidate: str, required: str) -> bool:
    if required == "local_only":
        return candidate == "local_only"
    if required == "restricted":
        return candidate in {"restricted", "local_only"}
    return candidate in PRIVACY_CLASSES


def _validate_projected_tokens(projected_tokens: int) -> None:
    if (
        type(projected_tokens) is not int
        or projected_tokens < 0
        or projected_tokens > MAX_CONTEXT_TOKENS
    ):
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            f"projected_tokens must be from 0 through {MAX_CONTEXT_TOKENS}",
        )


def _validate_latency_budget(latency_budget_ms: int) -> None:
    if (
        type(latency_budget_ms) is not int
        or latency_budget_ms < 1
        or latency_budget_ms > MAX_LATENCY_MS
    ):
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            f"latency_budget_ms must be from 1 through {MAX_LATENCY_MS}",
        )


def _validate_required_capabilities(
    required_capabilities: list[str] | None,
) -> None:
    if required_capabilities is not None and (
        not isinstance(required_capabilities, list)
        or not all(
            isinstance(item, str) and item.strip() for item in required_capabilities
        )
    ):
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            "required_capabilities must be a list of non-empty strings",
        )


def _validate_output_contract(output_contract: str) -> None:
    if output_contract not in OUTPUT_CONTRACTS:
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            f"unsupported output contract: {output_contract}",
        )


def _validate_candidate_rails(
    projected_tokens: int,
    latency_budget_ms: int,
    required_capabilities: list[str] | None,
    output_contract: str,
) -> set[str]:
    _validate_projected_tokens(projected_tokens)
    _validate_latency_budget(latency_budget_ms)
    _validate_required_capabilities(required_capabilities)
    required = set(item.strip() for item in (required_capabilities or []))
    _validate_output_contract(output_contract)
    return required


def _provider_credential_present(provider: dict[str, Any]) -> bool:
    return provider["key_env"] is None or provider["key_env"] in os.environ


def _model_meets_route_rails(
    model: dict[str, Any],
    minimum_tier: int,
    projected_tokens: int,
    latency_budget_ms: int,
    required: set[str],
    privacy_class: str,
    output_contract: str,
) -> bool:
    return (
        QUALITY_TIERS.index(model["tier"]) >= minimum_tier
        and model["max_context_tokens"] >= projected_tokens
        and model["max_latency_ms"] <= latency_budget_ms
        and required.issubset(model["capabilities"])
        and _privacy_satisfies(model["privacy_class"], privacy_class)
        and output_contract in model["output_contracts"]
    )


def _candidate_record(
    provider: dict[str, Any], model: dict[str, Any], present: bool
) -> dict[str, Any]:
    return {
        "provider": provider["id"],
        "model": model["id"],
        "tier": model["tier"],
        "input_cost_per_million": model["input_cost_per_million"],
        "output_cost_per_million": model["output_cost_per_million"],
        "listed_cost_index": _model_cost(model),
        "key_env": provider["key_env"],
        "credential_present": present,
        "endpoint": provider["endpoint"],
        "max_context_tokens": model["max_context_tokens"],
        "max_latency_ms": model["max_latency_ms"],
        "capabilities": model["capabilities"],
        "privacy_class": model["privacy_class"],
        "output_contracts": model["output_contracts"],
    }


def _eligible_candidates(
    policy: dict[str, Any],
    ide: str,
    minimum_tier: int,
    *,
    projected_tokens: int = 0,
    latency_budget_ms: int = MAX_LATENCY_MS,
    required_capabilities: list[str] | None = None,
    privacy_class: str = "standard",
    output_contract: str = "json",
) -> list[dict[str, Any]]:
    required = _validate_candidate_rails(
        projected_tokens,
        latency_budget_ms,
        required_capabilities,
        output_contract,
    )
    candidates: list[dict[str, Any]] = []
    for provider in policy["providers"]:
        present = _provider_credential_present(provider)
        if ide not in provider["allowed_ides"] or not present:
            continue
        for model in provider["models"]:
            if not _model_meets_route_rails(
                model,
                minimum_tier,
                projected_tokens,
                latency_budget_ms,
                required,
                privacy_class,
                output_contract,
            ):
                continue
            candidates.append(_candidate_record(provider, model, present))
    return candidates


def _filter_preference(
    candidates: list[dict[str, Any]], provider: str | None, model: str | None
) -> list[dict[str, Any]]:
    if provider is not None:
        candidates = [item for item in candidates if item["provider"] == provider]
    if model is not None:
        candidates = [item for item in candidates if item["model"] == model]
    return candidates


def _select_candidate(
    candidates: list[dict[str, Any]],
    cache_provider: str | None,
    cache_model: str | None,
) -> tuple[dict[str, Any], bool]:
    if not candidates:
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            "no credential-ready route satisfies the IDE, provider, model, tier, and policy rails",
        )
    selected = min(
        candidates,
        key=lambda item: (
            item["listed_cost_index"],
            QUALITY_TIERS.index(item["tier"]),
            item["provider"],
            item["model"],
        ),
    )
    cached = next(
        (
            item
            for item in candidates
            if item["provider"] == cache_provider and item["model"] == cache_model
        ),
        None,
    )
    preserve = bool(
        cached is not None
        and cached["listed_cost_index"] <= selected["listed_cost_index"]
    )
    return (cached, True) if preserve else (selected, False)


def _verified_route_policy(policy_path: Path) -> dict[str, Any]:
    verification, policy = _policy_snapshot(policy_path)
    if not verification["valid"]:
        raise ProviderRouterError(
            "PROVIDER_POLICY_INVALID", "; ".join(verification["errors"])
        )
    return policy


def _validate_route_ide(policy: dict[str, Any], ide: str) -> None:
    if ide not in SUPPORTED_IDES or ide not in policy["allowed_ides"]:
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED", f"IDE {ide!r} is not allowed by policy"
        )


def _mission_route_context(
    policy: dict[str, Any],
    mission_path: Path,
    root: Path,
    risk: str,
    projected_tokens: int,
) -> tuple[dict[str, Any], float, dict[str, Any]]:
    _validate_route_request(risk, policy["rails"]["quality_floor"])
    status = mission_graph_status(mission_path, root)
    usage = status["usage"]
    limits = status["budgets"]
    available = limits["max_tokens"] - (usage["tokens"] or 0)
    remaining = limits["max_cost_usd"] - (usage["cost_usd"] or 0)
    if (
        status["state"] == "budget_exhausted"
        or remaining <= 0
        or projected_tokens > available
    ):
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED", "insufficient remaining mission budget"
        )
    effective_ceiling = min(policy["rails"]["max_cost_usd"], remaining)
    recommendation = _recommend_from_snapshot(
        status,
        risk,
        policy["rails"]["quality_floor"],
        cache_continuity=False,
    )
    return status, effective_ceiling, recommendation


def _validate_projected_cost(projected_cost_usd: float | None) -> None:
    if projected_cost_usd is not None and (
        isinstance(projected_cost_usd, bool)
        or not isinstance(projected_cost_usd, (int, float))
        or not math.isfinite(projected_cost_usd)
        or projected_cost_usd < 0
    ):
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            "projected_cost_usd must be a non-negative number",
        )


def _select_policy_candidate(
    policy: dict[str, Any],
    ide: str,
    recommendation: dict[str, Any],
    effective_ceiling: float,
    projected_cost_usd: float | None,
    preferred_provider: str | None,
    preferred_model: str | None,
    cache_provider: str | None,
    cache_model: str | None,
    projected_tokens: int,
    latency_budget_ms: int,
    required_capabilities: list[str] | None,
    privacy_class: str,
    output_contract: str,
) -> tuple[dict[str, Any], bool]:
    candidates = _eligible_candidates(
        policy,
        ide,
        QUALITY_TIERS.index(recommendation["tier"]),
        projected_tokens=projected_tokens,
        latency_budget_ms=latency_budget_ms,
        required_capabilities=required_capabilities,
        privacy_class=privacy_class,
        output_contract=output_contract,
    )
    if projected_cost_usd is not None and projected_cost_usd > effective_ceiling:
        raise ProviderRouterError(
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            "projected cost exceeds effective mission and policy ceiling",
        )
    candidates = _filter_preference(candidates, preferred_provider, preferred_model)
    return _select_candidate(candidates, cache_provider, cache_model)


def _route_reasons(
    ide: str,
    selected: dict[str, Any],
    recommendation: dict[str, Any],
    effective_ceiling: float,
    latency_budget_ms: int,
    output_contract: str,
    privacy_class: str,
    cache_preserved: bool,
) -> list[str]:
    reasons = [
        f"IDE {ide} is policy-allowed",
        f"tier {selected['tier']} satisfies recommended {recommendation['tier']}",
        f"effective mission cost ceiling is {effective_ceiling:g} USD",
        f"latency budget is {latency_budget_ms} ms",
        f"output contract is {output_contract}",
        f"privacy class is {privacy_class}",
        "credential reference is present"
        if selected["credential_present"]
        else "credential reference is absent",
    ]
    if cache_preserved:
        reasons.append(
            "eligible current route preserved prompt-cache continuity without a higher listed cost"
        )
    return reasons + recommendation["reasons"]


def _route_result(
    status: dict[str, Any],
    policy: dict[str, Any],
    ide: str,
    selected: dict[str, Any],
    effective_ceiling: float,
    projected_tokens: int,
    projected_cost_usd: float | None,
    latency_budget_ms: int,
    required_capabilities: list[str] | None,
    privacy_class: str,
    output_contract: str,
    cache_preserved: bool,
    reasons: list[str],
) -> dict[str, Any]:
    public_selected = {
        key: value for key, value in selected.items() if key != "listed_cost_index"
    }
    return {
        "schema": ROUTE_SCHEMA,
        "mission_id": status["mission_id"],
        "policy_sha256": policy["policy_sha256"],
        "ide": ide,
        "selected": public_selected,
        "effective_max_cost_usd": effective_ceiling,
        "execution_rails": {
            "projected_tokens": projected_tokens,
            "projected_cost_usd": projected_cost_usd,
            "latency_budget_ms": latency_budget_ms,
            "required_capabilities": sorted(set(required_capabilities or [])),
            "privacy_class": privacy_class,
            "output_contract": output_contract,
        },
        "routing_bias": policy["rails"]["routing_bias"],
        "quality_floor": policy["rails"]["quality_floor"],
        "cache_preserved": cache_preserved,
        "reasons": reasons,
        "provider_calls": 0,
        "credential_values_returned": 0,
        "marker": "PROVIDER_ROUTE_EXPLAINED",
        "markers": [
            "PROVIDER_IDE_SELECTED",
            "PROVIDER_ROUTE_RAILS_ENFORCED",
            "PROVIDER_CREDENTIAL_REFERENCE_ONLY",
            "PROVIDER_CACHE_AWARE",
            "PROVIDER_NO_CALL_AUTHORITY",
        ],
        "authority": "route recommendation only; external runtime supplies credentials and authorizes spend",
    }


def route_provider(
    policy_path: Path,
    mission_path: Path,
    root: Path,
    ide: str,
    risk: str,
    preferred_provider: str | None = None,
    preferred_model: str | None = None,
    cache_provider: str | None = None,
    cache_model: str | None = None,
    projected_tokens: int = 0,
    projected_cost_usd: float | None = None,
    latency_budget_ms: int = MAX_LATENCY_MS,
    required_capabilities: list[str] | None = None,
    privacy_class: str = "standard",
    output_contract: str = "json",
) -> dict:
    """Select one policy-eligible provider/model without making a provider call."""
    policy = _verified_route_policy(policy_path)
    _validate_route_ide(policy, ide)
    _validate_projected_tokens(projected_tokens)
    status, effective_ceiling, recommendation = _mission_route_context(
        policy,
        mission_path,
        root,
        risk,
        projected_tokens,
    )
    _validate_projected_cost(projected_cost_usd)
    selected, cache_preserved = _select_policy_candidate(
        policy,
        ide,
        recommendation,
        effective_ceiling,
        projected_cost_usd,
        preferred_provider,
        preferred_model,
        cache_provider,
        cache_model,
        projected_tokens,
        latency_budget_ms,
        required_capabilities,
        privacy_class,
        output_contract,
    )
    reasons = _route_reasons(
        ide,
        selected,
        recommendation,
        effective_ceiling,
        latency_budget_ms,
        output_contract,
        privacy_class,
        cache_preserved,
    )
    return _route_result(
        status,
        policy,
        ide,
        selected,
        effective_ceiling,
        projected_tokens,
        projected_cost_usd,
        latency_budget_ms,
        required_capabilities,
        privacy_class,
        output_contract,
        cache_preserved,
        reasons,
    )
