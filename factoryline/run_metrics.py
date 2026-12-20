"""Privacy-safe run metrics for Assembly, benchmark and confirmation receipts."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import platform
import statistics
import time
from .runtime_audit_common import canonical_bytes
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


LAUNCH_CORPUS_SHA256 = (
    "deaac47c57169751d7476bbe046bc35232d61549cdf98340d567b2e213ed4ce1"
)


def run_launch_benchmark():
    """Evaluate the pinned synthetic rule cases, including unexpected findings."""
    from .appforge_quality_audit import _launch_case_findings

    corpus = Path(__file__).parent / "data" / "launch-regression-v1.json"
    cases = json.loads(corpus.read_bytes())
    pin = hashlib.sha256(canonical_bytes(cases)).hexdigest()
    if pin != LAUNCH_CORPUS_SHA256:
        raise BenchmarkError(
            "E_LAUNCH_PIN", "Seeded Launch Check fixture digest changed"
        )
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    rows = []
    # Only emit names from the pinned corpus. Unknown scanner values still fail the gate.
    names = {rule: rule for case in cases for rule in case["expected"]}
    for case in cases:
        observed = [
            names.get(rule, "unexpected_rule") for rule in _launch_case_findings(case)
        ]
        expected = case["expected"]
        if expected:
            counts["tp" if expected[0] in observed else "fn"] += 1
        else:
            counts["fp" if observed else "tn"] += 1
        rows.append(dict(id=case["id"], expected=expected, observed=observed))
    metrics = classification_metrics(counts)
    metrics.update(
        fpr=counts["fp"] / metrics["n_negative"],
        fpr_ci95_wilson=_wilson(counts["fp"], metrics["n_negative"]),
    )
    receipt = dict(
        schema="factory.launch-regression.v1",
        corpus_sha256=pin,
        distinct_from_q16_heldout=True,
        scanner_sha256={
            name: hashlib.sha256(
                (Path(__file__).parent / name).read_text(encoding="utf-8").encode()
            ).hexdigest()
            for name in (
                "appforge_quality_audit.py",
                "security_sensors/fast_checks.py",
                "run_metrics.py",
            )
        },
        metrics=metrics,
        cases=rows,
        claim_boundary="Public synthetic rule fixtures; case-level regression rates only.",
        decision="PASS"
        if all(r["expected"] == r["observed"] for r in rows)
        else "BLOCKED",
    )
    receipt["receipt_sha256"] = hashlib.sha256(canonical_bytes(receipt)).hexdigest()
    return receipt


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
        # v2 only adds fields; the Q9 stage fields read here are identical in v1.
        stage["schema"]
        in {"factory.lead-hunter-confirmed.v1", "factory.lead-hunter-confirmed.v2"}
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

    def lines():
        for row in router["cases"]:
            case = row["case"]
            for line in row["confirmed"]:
                _require(line.get("case", case) == case, "router line parent")
                yield dict(line, case=case)

    index = _line_index(lines(), ids)
    facts = router["confirmed"]
    matched = facts["advisories_with_confirmed_fix_hunk"]
    _require(
        len(index) == _count(facts["lines"])
        and sum(index.values()) == _count(facts["fix_hunk_lines"])
        and len(_matches(index)) == _count(matched["hits"])
        and _count(matched["of"]) == len(ids),
        "router totals",
    )
    return index


def _bind_stages(manifest, hunter, router, stages):
    ids = _case_ids(manifest["cases"], "ghsa")
    digest = canonical_sha(manifest["cases"])
    _require(ids and digest == manifest["cases_sha256"], "manifest digest")
    _require(hunter["schema"] == "factory.lead-hunter-evaluation.v1", "hunter")
    _require(
        hunter["manifest_cases_sha256"] == router["manifest_cases_sha256"] == digest,
        "cohort",
    )
    _require(
        all(s.get("manifest_cases_sha256", digest) == digest for s in stages),
        "stage cohort",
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
    reported = labels["combined_adjudicated"]
    _check_counts(reported, actual["hits"], actual["of"], "reported precision")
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


def _json_recursive(value: Any) -> str:
    """Independent container traversal; scalar encoding uses Python's JSON codec."""
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                f"{_json_recursive(key)}:{_json_recursive(value[key])}"
                for key in sorted(value)
            )
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(map(_json_recursive, value)) + "]"
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _json_standard(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _validate_json_depth(value: Any, depth: int = 0) -> None:
    if depth > 32:
        raise BenchmarkError("E_DIFFERENTIAL_MANIFEST", "JSON depth exceeds 32")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise BenchmarkError(
                    "E_DIFFERENTIAL_MANIFEST", "JSON keys must be strings"
                )
            _validate_json_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate_json_depth(item, depth + 1)
    elif value is not None and type(value) not in (str, int, bool, float):
        raise BenchmarkError(
            "E_DIFFERENTIAL_MANIFEST", "vectors must contain JSON values"
        )


def _differential_inputs(manifest: dict) -> tuple[list, list, list, int]:
    if not isinstance(manifest, dict) or set(manifest) - {
        "implementations",
        "vectors",
        "properties",
        "trials",
        "external",
    }:
        raise BenchmarkError("E_DIFFERENTIAL_MANIFEST", "unexpected manifest fields")
    names = manifest.get("implementations", ["json-roundtrip", "json-canonical"])
    properties = manifest.get(
        "properties", ["roundtrip", "idempotent", "key-order-invariant"]
    )
    vectors = manifest.get("vectors")
    trials = manifest.get("trials", 3)
    if names not in (
        ["json-roundtrip", "json-canonical"],
        ["json-canonical", "json-roundtrip"],
    ):
        raise BenchmarkError(
            "E_DIFFERENTIAL_IMPLEMENTATIONS",
            "select the two approved JSON implementations",
        )
    if not isinstance(properties, list) or any(
        prop not in ("roundtrip", "idempotent", "key-order-invariant")
        for prop in properties
    ):
        raise BenchmarkError("E_DIFFERENTIAL_PROPERTY", "unknown property")
    if not isinstance(vectors, list) or not 1 <= len(vectors) <= 64:
        raise BenchmarkError(
            "E_DIFFERENTIAL_VECTORS", "provide between 1 and 64 JSON vectors"
        )
    if type(trials) is not int or not 2 <= trials <= 20:
        raise BenchmarkError("E_DIFFERENTIAL_TRIALS", "provide between 2 and 20 trials")
    _validate_json_depth(manifest)
    try:
        encoded = _json_standard(manifest).encode("utf-8")
    except (TypeError, ValueError, RecursionError, UnicodeError) as exc:
        raise BenchmarkError(
            "E_DIFFERENTIAL_MANIFEST", "manifest must contain finite JSON"
        ) from exc
    if len(encoded) > 65536:
        raise BenchmarkError("E_DIFFERENTIAL_MANIFEST", "manifest exceeds 64 KiB")
    return names, vectors, properties, trials


def _reverse_objects(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _reverse_objects(value[key]) for key in reversed(value)}
    if isinstance(value, list):
        return list(map(_reverse_objects, value))
    return value


def _trial_summary(samples: list[int]) -> dict:
    repeated = sorted(samples[1:])
    return {
        "samples_ns": samples,
        "first_ns": samples[0],
        "repeat_median_ns": statistics.median(repeated),
        "repeat_stdev_ns": statistics.pstdev(repeated),
        "repeat_max_ns": repeated[-1],
        "tail_status": "INSUFFICIENT_SAMPLES",
    }


def _external_outputs(external: Any, count: int) -> dict[str, list[str]]:
    if not isinstance(external, dict) or len(external) > 4:
        raise BenchmarkError(
            "E_DIFFERENTIAL_EXTERNAL", "external must map at most four names to outputs"
        )
    for name, outputs in external.items():
        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name
        ):
            raise BenchmarkError(
                "E_DIFFERENTIAL_EXTERNAL", "Invalid external implementation name"
            )
        if name in {"json-roundtrip", "json-canonical"} or not isinstance(
            outputs, list
        ):
            raise BenchmarkError(
                "E_DIFFERENTIAL_EXTERNAL", "invalid external implementation"
            )
        if len(outputs) != count or any(
            not isinstance(output, str) for output in outputs
        ):
            raise BenchmarkError(
                "E_DIFFERENTIAL_EXTERNAL",
                "external outputs must cover all vectors as strings",
            )
    return external


def _local_observation(
    encoder, vector: Any, properties: list, outputs: list, samples: list
) -> dict:
    output = outputs[0]
    decoded = json.loads(output)
    checks = {
        "roundtrip": _json_standard(decoded) == _json_standard(vector),
        "idempotent": encoder(decoded) == output,
        "key-order-invariant": encoder(_reverse_objects(vector)) == output,
    }
    return {
        "output": output,
        "replay_agrees": all(candidate == output for candidate in outputs),
        "property_checks": {prop: checks[prop] for prop in properties},
        "timing": _trial_summary(samples),
        "origin": "local",
    }


def _differential_row(
    index: int, vector: Any, external: dict, properties: list, trials: int
) -> dict:
    encoders = {"json-roundtrip": _json_standard, "json-canonical": _json_recursive}
    outputs = {name: [] for name in encoders}
    samples = {name: [] for name in encoders}
    for trial in range(trials):
        order = list(encoders) if trial % 2 == 0 else list(reversed(encoders))
        for name in order:
            start = time.perf_counter_ns()
            outputs[name].append(encoders[name](vector))
            samples[name].append(time.perf_counter_ns() - start)
    local = {
        name: _local_observation(
            encoder, vector, properties, outputs[name], samples[name]
        )
        for name, encoder in encoders.items()
    }
    observations = {
        **local,
        **{
            name: {"output": outputs[index], "origin": "external-unverified"}
            for name, outputs in external.items()
        },
    }
    agrees = len({item["output"] for item in observations.values()}) == 1
    verified = all(
        item["replay_agrees"] and all(item["property_checks"].values())
        for item in local.values()
    )
    return {
        "index": index,
        "input_sha256": hashlib.sha256(canonical_bytes(vector)).hexdigest(),
        "observations": observations,
        "agreement": agrees,
        "local_properties_and_replay": verified,
        "paired_canonical_minus_roundtrip_ns": [
            canonical - roundtrip
            for canonical, roundtrip in zip(
                samples["json-canonical"], samples["json-roundtrip"]
            )
        ],
    }


_PROPERTY_PROPOSALS = {
    "roundtrip": (
        "Decoded JSON preserves the supplied value and its type",
        {"input": 1, "hypothetical_output": "2"},
    ),
    "idempotent": (
        "Re-encoding decoded canonical JSON reproduces the original bytes",
        {"first_output": "[1]", "second_output": "[2]"},
    ),
    "key-order-invariant": (
        "Reordering object members leaves canonical output unchanged",
        {"first_output": '{"a":1,"b":2}', "second_output": '{"b":2,"a":1}'},
    ),
}


def differential_review(manifest: dict[str, Any]) -> dict[str, Any]:
    """Execute bounded local comparisons and produce advisory evidence only."""
    names, vectors, properties, trials = _differential_inputs(manifest)
    external = _external_outputs(manifest.get("external", {}), len(vectors))
    rows = [
        _differential_row(index, vector, external, properties, trials)
        for index, vector in enumerate(vectors)
    ]
    failures = [
        row
        for row in rows
        if not (row["agreement"] and row["local_properties_and_replay"])
    ]
    smallest = min(
        failures,
        key=lambda row: (len(canonical_bytes(vectors[row["index"]])), row["index"]),
        default=None,
    )
    core = {
        "schema": "factory.differential-review.v1",
        "authority": "none",
        "release_approval": False,
        "decision": "DISAGREEMENT" if failures else "AGREEMENT",
        "manifest_sha256": hashlib.sha256(canonical_bytes(manifest)).hexdigest(),
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "implementations": names,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "rows": rows,
        "smallest_supplied_counterexample": None
        if smallest is None
        else vectors[smallest["index"]],
        "smallest_supplied_counterexample_index": None
        if smallest is None
        else smallest["index"],
        "property_proposals": [
            {
                "property": prop,
                "status": "REQUIRES_OWNER_REVIEW",
                "auto_seal": False,
                "independent_expectation": _PROPERTY_PROPOSALS[prop][0],
                "hypothetical_counterexample": _PROPERTY_PROPOSALS[prop][1],
            }
            for prop in sorted(set(properties))
        ],
        "limitations": [
            "JSON canonical encoding only; scalar codec is shared. Agreement cannot establish correctness.",
            "Input-level local comparisons, same process; no external execution or independent process isolation.",
            "First and repeat wall-clock observations; no controlled cold starts, memory or race measurements.",
            "External output origin and identity are unverified. Counterexample is smallest among supplied vectors only.",
        ],
    }
    core["receipt_sha256"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
    return core
