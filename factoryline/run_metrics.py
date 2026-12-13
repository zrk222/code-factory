"""Privacy-safe run receipts and aggregates for Assembly continuation."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
import re
from pathlib import Path
from typing import Any

from . import CodedError, PrefixedCodedError, compat_sha
from .telemetry import RUN_SCHEMA as RUN_SCHEMA, _atomic_json as _atomic_json


PUBLIC_SCHEMA = "factory.assembly-metrics.public.v1"


class BenchmarkError(PrefixedCodedError):
    """Stable, fail-closed benchmark contract/result error."""


def _wilson(successes: int, trials: int) -> list[float] | None:
    """Return a two-sided 95% Wilson interval, or None without observations."""
    if not trials:
        return None
    z = 1.96
    p = successes / trials
    d = 1 + z * z / trials
    center = (p + z * z / (2 * trials)) / d
    radius = z * ((p * (1 - p) / trials + z * z / (4 * trials * trials)) ** 0.5) / d
    return [round(max(0, center - radius), 6), round(min(1, center + radius), 6)]


def classification_metrics(counts: dict[str, int]) -> dict[str, Any]:
    """Summarize classification counts. Undefined rates and intervals remain unknown."""
    rden, pden = counts["tp"] + counts["fn"], counts["tp"] + counts["fp"]
    return {
        **counts,
        "n_positive": rden,
        "n_predicted_positive": pden,
        "n_negative": counts["tn"] + counts["fp"],
        "recall": counts["tp"] / rden if rden else None,
        "recall_ci95_wilson": _wilson(counts["tp"], rden),
        "precision": counts["tp"] / pden if pden else None,
        "precision_ci95_wilson": _wilson(counts["tp"], pden),
    }


def _runs_dir(root: Path, *, create: bool = True) -> Path:
    path = Path(root).resolve() / ".factory" / "runs"
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return path


ADOPTION_EVENT_SCHEMA = "factory.adoption-event.v1"
MILESTONES = frozenset(
    {
        "first_proof_completed",
        "proof_receipt_saved",
        "proof_card_saved",
        "seven_day_return",
    }
)
_SHA256 = re.compile(r"^[a-f0-9]{64}$")


class AdoptionError(CodedError):
    """Malformed or tampered adoption evidence."""


def _utc(value: datetime | None = None) -> datetime:
    instant = value or datetime.now(timezone.utc)
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


def record_adoption_event(
    root: Path,
    milestone: str,
    *,
    evidence_sha256: str | None = None,
    observed_at: datetime | None = None,
) -> dict[str, Any]:
    """Append one allowlisted, identity-free local activation milestone."""
    if milestone not in MILESTONES:
        raise AdoptionError(
            "E_ADOPTION_MILESTONE",
            f"milestone must be one of {', '.join(sorted(MILESTONES))}",
        )
    if evidence_sha256 is not None and not _SHA256.fullmatch(evidence_sha256):
        raise AdoptionError(
            "E_ADOPTION_EVIDENCE", "evidence_sha256 must be a lowercase SHA-256 digest"
        )
    core = {
        "schema": ADOPTION_EVENT_SCHEMA,
        "milestone": milestone,
        "observed_at": _iso(observed_at),
        "evidence_sha256": evidence_sha256,
        "privacy": "local aggregate milestone only; no project, path, prompt, log, command, user, or provider identity",
    }
    event = {**core, "event_sha256": compat_sha(core)}
    stamp = core["observed_at"].replace(":", "").replace("-", "")
    path = (
        Path(root).resolve()
        / ".factory"
        / "adoption"
        / "events"
        / f"{stamp}-{milestone}-{event['event_sha256'][:12]}.json"
    )
    _atomic_json(path, event)
    return {"event": event, "path": str(path)}


def load_run_receipts(root: Path) -> list[dict[str, Any]]:
    """Load valid Assembly run receipts while ignoring corrupt or unrelated files."""
    rows = []
    for path in sorted(_runs_dir(root, create=False).glob("*.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict) and value.get("schema") == RUN_SCHEMA:
            rows.append(value)
    return rows


def retry_count(root: Path, feature: str) -> int:
    """Count prior valid continuation receipts for one exact internal feature name."""
    return sum(row.get("feature") == feature for row in load_run_receipts(root))


def _validate_usage_counts(usage: dict[str, Any]) -> None:
    for key in ("model_calls", "tokens_in", "tokens_out"):
        value = usage.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"usage.{key} must be a non-negative integer")


def _validate_usage_cost(usage: dict[str, Any]) -> None:
    cost = usage.get("cost_usd")
    if cost is not None and (
        not isinstance(cost, (int, float)) or isinstance(cost, bool) or cost < 0
    ):
        raise ValueError("usage.cost_usd must be a non-negative number or null")


def _normalize_usage(raw_usage: Any) -> dict[str, Any]:
    usage = raw_usage
    if usage is None:
        return {
            "quality": "unknown",
            "model_calls": None,
            "tokens_in": None,
            "tokens_out": None,
            "cost_usd": None,
        }
    if not isinstance(usage, dict) or usage.get("quality") != "exact":
        raise ValueError("usage must be absent or an exact usage object")
    _validate_usage_counts(usage)
    _validate_usage_cost(usage)
    return usage


def _required_run_id(receipt: dict[str, Any]) -> str:
    run_id = receipt.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ValueError("run_id is required")
    return run_id


def write_run_receipt(root: Path, payload: dict[str, Any]) -> Path:
    """Validate and atomically persist one private continuation run receipt."""
    usage = _normalize_usage(payload.get("usage"))
    receipt = {
        "schema": RUN_SCHEMA,
        "marker": "ASSEMBLY_RUN_RECEIPTED",
        "created_at": datetime.now(timezone.utc).isoformat(),
        **payload,
        "usage": usage,
    }
    run_id = _required_run_id(receipt)
    path = _runs_dir(root) / f"{run_id}.json"
    _atomic_json(path, receipt)
    return path


def public_metrics(root: Path) -> dict[str, Any]:
    """Aggregate receipts without exposing features, paths, prompts, or logs."""
    rows = load_run_receipts(root)
    terminals = Counter(str(row.get("terminal", "unknown")) for row in rows)
    exact = [
        row["usage"]
        for row in rows
        if isinstance(row.get("usage"), dict) and row["usage"].get("quality") == "exact"
    ]
    all_exact = bool(rows) and len(exact) == len(rows)
    completed = terminals.get("completed", 0)
    from .telemetry import public_inventory_summary
    from .ops_telemetry import lifecycle_inventory

    return {
        "schema": PUBLIC_SCHEMA,
        "marker": "PUBLIC_METRICS_AGGREGATE_SAFE",
        "runs": len(rows),
        "terminals": dict(sorted(terminals.items())),
        "completion_rate": completed / len(rows) if rows else None,
        "totals": {
            "elapsed_ms": sum(int(row.get("elapsed_ms", 0)) for row in rows),
            "commands": sum(int(row.get("command_count", 0)) for row in rows),
            "retries": sum(int(row.get("retry_count", 0)) for row in rows),
            "result_bytes": sum(int(row.get("result_bytes", 0)) for row in rows),
        },
        "usage": {
            "quality": "exact" if all_exact else "unknown",
            "observed_runs": len(exact),
            "model_calls": sum(item["model_calls"] for item in exact)
            if all_exact
            else None,
            "tokens_in": sum(item["tokens_in"] for item in exact)
            if all_exact
            else None,
            "tokens_out": sum(item["tokens_out"] for item in exact)
            if all_exact
            else None,
            "cost_usd": (
                sum(
                    float(item["cost_usd"])
                    for item in exact
                    if item.get("cost_usd") is not None
                )
                if all_exact and all(item.get("cost_usd") is not None for item in exact)
                else None
            ),
        },
        "savings": {
            "quality": "unknown",
            "time_saved_ms": None,
            "tokens_saved": None,
            "reason": "A measured counterfactual baseline is required before savings can be claimed.",
        },
        "telemetry_reconciliation": public_inventory_summary(root),
        "lifecycle": lifecycle_inventory(root),
    }


def public_metrics_snapshot(root: Path, output: Path | None = None) -> dict[str, Any]:
    """Collect once for callers that need both output and a local export."""
    report = public_metrics(root)
    if output is not None:
        _atomic_json(Path(output).resolve(), report)
    return report


def export_public_metrics(root: Path, output: Path) -> Path:
    """Atomically write a privacy-safe aggregate suitable for public sample data."""
    destination = Path(output).resolve()
    public_metrics_snapshot(root, destination)
    return destination
