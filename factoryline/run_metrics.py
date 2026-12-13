"""Privacy-safe run metrics for Assembly, benchmark and confirmation receipts."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
import re
from pathlib import Path
from typing import Any

from . import (
    CodedError,
    PrefixedCodedError,
    compat_sha,
    canonical_sha,
    is_sha256_hex,
    read_bounded,
    sha256_hex,
)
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


# Post-score diagnostics use only pinned aggregate files. No source or reviewer prompts.
def _require(ok, field):
    if not ok:
        raise BenchmarkError(
            "E_CONFIRMATION_EVIDENCE", f"Missing or inconsistent {field}"
        )


def _count(value):
    _require(type(value) is int and value >= 0, "non-negative count")
    return value


def _rate(hits, total):
    _require(_count(hits) <= _count(total), "denominator")
    return {
        "hits": hits,
        "of": total,
        "rate": hits / total if total else None,
        "wilson95": _wilson(hits, total),
    }


def _read_record(path, pin=None):
    limit = 16 * 1024 * 1024
    with path.open("rb") as handle:
        raw = read_bounded(handle, limit)
    _require(len(raw) <= limit, "artifact size")
    digest = sha256_hex(raw)
    if pin is not None:
        _require(pin == digest, "artifact digest")
    obj = json.loads(raw)
    _require(isinstance(obj, dict), "artifact object")
    return obj, digest


def _identity(value):
    _require(
        isinstance(value, str) and 0 < len(value) <= 4096 and value.strip() == value,
        "identity",
    )
    return value


def _case_ids(rows, field):
    ids = {_identity(row[field]) for row in rows}
    _require(len(ids) == len(rows), "unique case identities")
    return ids


def _line_index(lines, eligible):
    index = {}
    for row in lines:
        case, path, line = row["case"], row["path"], _count(row["line"])
        _require(
            case in eligible and line and type(row["fix_hunk"]) is bool, "line identity"
        )
        key = (case, _identity(path), line)
        _require(key not in index, "unique line within stage")
        index[key] = row["fix_hunk"]
    return index


def _matches(index):
    return {key[0] for key, matched in index.items() if matched}


def _stage(index, total):
    return {
        "lines": len(index),
        "reviewed": len({key[0] for key in index}),
        "recall": _rate(len(_matches(index)), total),
    }


def _confirmed(stage, eligible, consensus):
    _require(
        stage["schema"] == "factory.lead-hunter-confirmed.v1"
        and stage["consensus"] is consensus,
        "confirmation stage",
    )
    index = _line_index(stage["lines"], eligible)
    _require(
        len(index) == _count(stage["confirmed"])
        and sum(index.values()) == _count(stage["fix_hunk_lines"]),
        "confirmation lines",
    )
    _require(
        sorted(_matches(index)) == sorted(stage["advisories_with_confirmed_fix_hunk"]),
        "confirmed cases",
    )
    return index


def _router_lines(router, ids):
    _require(router["schema"] == "factory.lead-router-evaluation.v2", "router")
    _require(_case_ids(router["cases"], "case") <= ids, "router cases")
    _require(
        all(
            line.get("case", item["case"]) == item["case"]
            for item in router["cases"]
            for line in item["confirmed"]
        ),
        "router line parent",
    )
    lines = (
        dict(line, case=row["case"])
        for row in router["cases"]
        for line in row["confirmed"]
    )
    index = _line_index(lines, ids)
    facts = router["confirmed"]
    _require(
        len(index) == _count(facts["lines"])
        and sum(index.values()) == _count(facts["fix_hunk_lines"])
        and len(_matches(index))
        == _count(facts["advisories_with_confirmed_fix_hunk"]["hits"]),
        "router totals",
    )
    return index


def _bind_stages(manifest, hunter, router, stages):
    ids = _case_ids(manifest["cases"], "ghsa")
    digest = canonical_sha(manifest["cases"])
    _require(ids and digest == manifest["cases_sha256"], "manifest digest")
    _require(hunter["schema"] == "factory.lead-hunter-evaluation.v1", "hunter")
    _require(
        all(r["manifest_cases_sha256"] == digest for r in (hunter, router)), "cohort"
    )
    rows = [hunter, router, *stages]
    _require(all(_count(r["registered"]) == len(ids) for r in rows), "denominator")
    for field, group in (
        ("score", rows),
        ("items", [hunter, *stages]),
        ("findings", [hunter, *stages]),
        ("packets", stages),
    ):
        values = {r["inputs"][field] for r in group}
        _require(len(values) == 1 and is_sha256_hex(values.pop()), field)
    eligible = _case_ids(hunter["cases"], "case")
    _require(eligible <= ids, "hunter cases")
    return ids, eligible


def _precision(data, population):
    _require(data["schema"] == "factory.lead-precision-result.v1", "precision")
    facts = data["confirmed"]
    drawn, unclear = _count(data["drawn"]), _count(facts["unclear"])
    _require(
        drawn <= _count(data["population"]) == population
        and _count(facts["of"]) == drawn,
        "precision population",
    )
    _require(_count(facts["hits"]) + unclear <= drawn, "label totals")
    return {
        **_rate(facts["hits"], drawn),
        "population": population,
        "unclear": unclear,
        "unlabelled": population - drawn,
    }


def _lead_reach(hunter, total):
    reached = set()
    for lane, summary in (
        ("baseline", "baseline"),
        ("sink", "sink_coverage"),
        ("hunter", "hunter"),
    ):
        matched = set()
        for row in hunter["cases"]:
            hit = row[lane]["hit"]
            _require(type(hit) is bool, "lead flag")
            if hit:
                matched.add(row["case"])
        _check_counts(hunter[summary], len(matched), total, summary)
        reached.update(matched)
    _check_counts(hunter["union"], len(reached), total, "lead union")
    return reached


def _check_counts(source, hits, total, field):
    _require(_count(source["hits"]) == hits and _count(source["of"]) == total, field)


def _case_flow(ids, eligible, routed, reached, caller, final):
    """Assign one outcome per case. Partial lane coverage is orthogonal to outcome."""
    observed = eligible | routed
    _require(
        caller <= reached and final & eligible <= reached,
        "confirmation without a recorded lead",
    )
    buckets = {
        "confirmed": final,
        "caller_match_not_retained": caller - final,
        "lead_without_confirmed_match": reached - caller - final,
        "no_recorded_lead_match": eligible - reached - final,
        "router_only_row_without_confirmation": routed - eligible - final,
        "no_evaluation_row": ids - observed,
    }
    _require(
        set().union(*buckets.values()) == ids
        and sum(map(len, buckets.values())) == len(ids),
        "case partition",
    )
    return {key: len(value) for key, value in buckets.items()}


def _confirmation_counts(manifest, hunter, router, stages, precision):
    ids, eligible = _bind_stages(manifest, hunter, router, stages)
    total = len(ids)
    final = stages[-1]
    for stage in stages:
        _require(
            stage["hunter"] == hunter["hunter_version"]
            and stage["scope"] == hunter["scope"]
            and _count(stage["verified"]) == final["verified"],
            "scope",
        )
    a, b, c = [_confirmed(row, eligible, i == 2) for i, row in enumerate(stages)]
    _require(a.items() <= b.items() and c.items() <= b.items(), "stage membership")
    rejected, disputed = _count(final["falsifier_rejected"]), _count(final["disputed"])
    _require(
        is_sha256_hex(final["inputs"]["falsifier"])
        and rejected + disputed + len(c) == len(b) <= final["verified"],
        "consensus totals",
    )
    r = _router_lines(router, ids)
    # An overlap counts once. Either lane can supply a recorded match.
    combined = {**c, **r}
    for key in c.keys() & r.keys():
        combined[key] = c[key] or r[key]
    reached = _lead_reach(hunter, total)
    routed = {row["case"] for row in router["cases"]}
    caller_hits, final_hits, router_hits = _matches(b), _matches(c), _matches(r)
    outcomes = _case_flow(
        ids, eligible, routed, reached, caller_hits, final_hits | router_hits
    )
    return {
        "schema": "factory.confirmation-accounting.v1",
        "leads": {"recall": _rate(len(reached), total)},
        "outcomes": outcomes,
        "partial_lane_rows": len(eligible ^ routed),
        "caller_recovered_by_router": len((caller_hits - final_hits) & router_hits),
        "authority": "none",
        "qualification": "unverified",
        "manifest_cases_sha256": manifest["cases_sha256"],
        "first": _stage(a, total),
        "caller": _stage(b, total),
        "consensus": _stage(c, total),
        "router": _stage(r, total),
        "caller_added": len(caller_hits - _matches(a)),
        "consensus_lost": len(caller_hits - final_hits),
        "rejected": rejected,
        "disputed": disputed,
        "shared_cases": len(final_hits & router_hits),
        "router_only": len(router_hits - final_hits),
        "shared_lines": len(c) + len(r) - len(combined),
        "union": {
            **_stage(combined, total),
            "reported_model_precision": _precision(precision, len(combined)),
        },
        "notice": "Post hoc aggregate only. Matching counts cannot establish label identity or human calibration.",
    }


def _check_summary(record, result):
    """Reject aggregate drift even when each separate artifact is well-formed."""
    reports = record["recall"]
    for key, stage in (
        ("union_leads", "leads"),
        ("hunter_first_pass", "first"),
        ("hunter_after_caller_pass", "caller"),
        ("hunter_consensus", "consensus"),
        ("router_confirmed", "router"),
    ):
        expected = result[stage]["recall"]
        _check_counts(reports[key], expected["hits"], expected["of"], key)
    labels = record["precision"]
    actual = result["union"]["reported_model_precision"]
    _check_counts(
        labels["combined_adjudicated"],
        actual["hits"],
        actual["of"],
        "reported precision",
    )
    result["reviewer_agreement"] = (
        None  # Joint positives alone cannot establish agreement.
    )
    both = _count(labels["both_labellers_tp"])
    _require(both <= actual["of"], "dual label count")
    result["both_labellers_tp_share"] = _rate(both, actual["of"])
    result["human_review"] = {
        key: _count(labels[key])
        for key in ("human_audit_completed", "human_audit_required")
    }


def _reconcile_scores(manifest_path: Path, record_path: Path, root: Path) -> dict:
    """Reconcile pinned Q9 summaries offline without loading sources or reviewer prompts."""
    manifest, manifest_sha = _read_record(manifest_path)
    record, digest = _read_record(record_path)
    _require(
        record["schema"] == "factory.q9-local-model-evidence.v1"
        and _count(record["registered"]) == len(manifest["cases"]),
        "registration",
    )

    def load(name):
        path = root / name
        pin = record["sha256"][path.name]
        _require(
            is_sha256_hex(pin) and path.resolve().is_relative_to(root.resolve()),
            "artifact binding",
        )
        return _read_record(path, pin)[0]

    hunter = load("q9-hunter-v5-evaluation.json")
    router = load("q9-router-evaluation.json")
    stages = [
        load(f"q9-confirm/hunter-confirmed-{name}.json")
        for name in ("p1", "single", "consensus")
    ]
    precision = load("q9-confirm/confirmed-precision-consensus.json")
    result = _confirmation_counts(manifest, hunter, router, stages, precision)
    _check_summary(record, result)
    result["record_sha256"] = digest
    result["manifest_sha256"] = manifest_sha
    result["label_identity_verified"] = False
    declared = record.get("provenance", {}).get(
        "second_pass_bound_in_original_confirmation_receipts"
    )
    _require(declared is None or type(declared) is bool, "caller binding declaration")
    result["caller_binding_declared"] = declared
    result["caller_binding_verified"] = False
    return result


def confirmation_accounting(
    manifest_path: Path, record_path: Path, root: Path, *, out: Path | None = None
) -> dict:
    """Bind post-score diagnostics to their inputs without granting release approval."""
    try:
        result = _reconcile_scores(manifest_path, record_path, root)
    except BenchmarkError:
        raise
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        RecursionError,
    ) as exc:
        raise BenchmarkError(
            "E_CONFIRMATION_INPUT",
            "Check the manifest, model record and retained files.",
        ) from exc
    counts = result["outcomes"]
    result.update(
        decision="MEASURED",
        release_approval=False,
        agent_actions=[],
        action_summary=(
            f"{counts['confirmed']} of {result['union']['recall']['of']} cases confirmed. "
            f"{counts['no_evaluation_row']} lack evaluation rows. "
            "Check the caller binding and independent labels before citing precision."
        ),
    )
    result["receipt_sha256"] = canonical_sha(result)
    if out is not None:
        from .contract import AtomicOutputExistsError, write_atomic_json

        try:
            write_atomic_json(out, result, durable=True, exclusive=True)
        except AtomicOutputExistsError as exc:
            raise BenchmarkError(
                "E_CONFIRMATION_OUTPUT", "Choose a new receipt path."
            ) from exc
    return result
