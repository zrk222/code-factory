"""Source finding identities, portable mutation receipts and proof telemetry.

This module derives identities from caller-supplied evidence. It does not read files, run
commands, or grant any authority; Graph Ops owns the read-only node projection.
"""

from __future__ import annotations

import ast
import copy
import io
import tokenize
from datetime import datetime, timezone
from urllib.parse import quote
from typing import Any
import re
from . import SCAN_LEGEND
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
from . import sha256_hex
import json


_AUTHORITY = dict.fromkeys(
    "execution approval publication deployment signing messaging credential connector".split(),
    False,
)

_DIGEST = re.compile(r"^[a-f0-9]{64}$")
_OPERATORS = ("comparison", "boolean", "return_value", "other")
_ACTIONS = {
    "comparison": "Add boundary cases around the changed comparison.",
    "boolean": "Add cases that exercise both sides of the changed condition.",
    "return_value": "Add an assertion for the returned value and its downstream effect.",
    "other": "Inspect the surviving mutation and add a targeted failing check.",
}


def activation_binding(activation):
    """Return the only supported proof binding for this exact non-demo activation."""
    marker = {
        "TEST_CAUGHT_BREAK": "E2E_PROOF_PASS",
        "HOLLOW_TEST_DETECTED": "HOLLOW_E2E_TEST",
    }.get(activation.get("marker"))
    pin = activation.get("proof_receipt_sha256")
    if (
        activation.get("schema") != "factory.first-proof.v1"
        or activation.get("demo") is not False
        or not marker
        or not isinstance(pin, str)
        or not _DIGEST.fullmatch(pin)
        or activation.get("receipt_sha256")
        != _sha({k: v for k, v in activation.items() if k != "receipt_sha256"})
    ):
        raise ValueError("Expected a sealed First Proof pair")
    return pin, marker


def _validated_row(row):
    if not isinstance(row, (list, tuple)) or len(row) != 3:
        raise ValueError("Expected a trial, receipt and outcome")
    if any(not isinstance(d, str) or not _DIGEST.fullmatch(d) for d in row[:2]):
        raise ValueError("Invalid proof digest")
    if row[2] not in ("CAUGHT", "SURVIVED"):
        raise ValueError("A skipped or unknown trial cannot be scored")
    return tuple(row)


def emit_mutations(entries):
    """Canonical public projection. A trial and its source receipt each count once."""
    if not isinstance(entries, (list, tuple)) or not 1 <= len(entries) <= 1000:
        raise ValueError("Select 1 to 1000 completed proof pairs")
    rows = sorted(map(_validated_row, entries))
    if any(len({r[i] for r in rows}) != len(rows) for i in (0, 1)):
        raise ValueError("Duplicate trial or source receipt")
    return _canonical({"entries": rows, "schema": "factory.mutation-set.v1"})


def _verified_trials(raw, expected):
    if not isinstance(raw, bytes) or len(raw) > 160000 or sha256_hex(raw) != expected:
        raise ValueError("Mutation set size or digest mismatch")
    try:
        rows = json.loads(raw)["entries"]
    except (TypeError, KeyError, RecursionError) as exc:
        raise ValueError("Invalid mutation set") from exc
    if emit_mutations(rows) != raw:
        raise ValueError("Noncanonical mutation set")
    return {trial: outcome for trial, _, outcome in rows}


def verify_mutations(raw, expected):
    """Count caught and total trials only after verifying the pinned mutation set."""
    outcomes = _verified_trials(raw, expected)
    return {
        "caught": sum(v == "CAUGHT" for v in outcomes.values()),
        "total": len(outcomes),
    }


def compare_mutations(before, prior_pin, after, current_pin):
    """Do not credit dropping a difficult trial as a repair."""
    left = _verified_trials(before, prior_pin)
    right = _verified_trials(after, current_pin)
    common = left.keys() & right.keys()
    changes = [right[t] for t in common if right[t] != left[t]]
    return dict(
        added=len(right) - len(common),
        removed=len(left) - len(common),
        retained=len(common),
        repaired=changes.count("CAUGHT"),
        regressed=changes.count("SURVIVED"),
    )


def _witness_message(pin):
    return b"factory.mutation-witness.v1\n" + pin.encode("ascii")


def sign_mutations(raw, expected, signer):
    """A witness signs only the selected, externally pinned set."""
    verify_mutations(raw, expected)
    return signer.sign(_witness_message(expected))


def verify_mutation_witness(raw, expected, public_key, signature):
    """Verify the pinned trials and their witness signature against a trusted key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    result = verify_mutations(raw, expected)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, _witness_message(expected)
        )
    except InvalidSignature as exc:
        raise ValueError("Witness signature mismatch") from exc
    return result


def build_learning_summary(
    entries: list[tuple[str, str, str]],
    *,
    consent: bool = False,
    operator_types: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Summarize validated real First Proof rows supplied by the caller.

    Caller must validate non-demo receipt-bound rows before invocation. Digests
    are used only for deduplication and are never returned. No raw data is stored.
    """
    if consent is not True:
        raise ValueError("local learning requires explicit consent")
    operators = operator_types or {}
    if any(
        not isinstance(key, str)
        or not _DIGEST.fullmatch(key)
        or value not in _OPERATORS
        for key, value in operators.items()
    ):
        raise ValueError("operator types must be bounded and keyed by trial SHA-256")
    seen: dict[tuple[str, str], str] = {}
    counts = {"caught": 0, "survived": 0}
    by_operator = {key: {"caught": 0, "survived": 0} for key in _OPERATORS}
    for item in entries:
        trial, receipt, outcome = _validated_row(item)
        key = (trial, receipt)
        if key in seen:
            if seen[key] != outcome:
                raise ValueError("conflicting outcomes for one receipt")
            continue
        seen[key] = outcome
        bucket = outcome.lower()
        counts[bucket] += 1
        by_operator[operators.get(trial, "other")][bucket] += 1
    # max keeps operator order for ties.
    survivors = (key for key in _OPERATORS if by_operator[key]["survived"])
    priority = max(
        survivors, key=lambda key: by_operator[key]["survived"], default=None
    )
    return {
        "schema": "factory.local-aggregate-learning.v1",
        "consent": True,
        "counts": counts,
        "byOperator": by_operator,
        "triagePriority": priority,
        "recommendedAction": _ACTIONS[priority]
        if priority
        else "No surviving mutations observed; continue independent review.",
        "authority": dict(_AUTHORITY),
    }


def build_proof_delta_telemetry(
    verification: dict[str, Any], proof_delta_sha256: str
) -> dict[str, Any]:
    """Build a deterministic, authority-free telemetry record for one verified delta."""
    prior = verification["prior_candidate"]["candidate"]
    repair = verification["repair_candidate"]["candidate"]
    repair_evidence = verification["repair_candidate"].get("evidence", [])
    new_evidence = verification.get("new_evidence", [])
    candidate_unchanged = repair["diff_sha256"] == prior["diff_sha256"]
    evidence_unchanged = not bool(new_evidence)
    halted = not verification["eligible"]
    blocker_type = "STALE_EVIDENCE_OR_UNCHANGED_CANDIDATE" if halted else "NONE"
    proof_debt = (
        [
            f"Unresolved criterion: {verification['criterion_id']}",
            "Fresh hash-bound evidence gain is required before admitting a subsequent candidate",
        ]
        if halted
        else []
    )
    next_action = (
        "supply_modified_candidate_and_fresh_evidence: require an agent or human developer to provide a modified implementation candidate and new hash-bound evidence before admitting a subsequent candidate."
        if halted
        else "admit_named_owner_and_independent_validator: require named owner admission and independent validator review before relying on the changed candidate."
    )
    evidence_digest = "sha256:" + _sha({"repair": repair_evidence, "new": new_evidence})
    base = {
        "schema": "factory.graph-ops.proof-delta-telemetry.v1",
        "nodeId": "proof_delta_guard",
        "status": "NO_GAIN_HALT" if halted else "REPAIR_ADMITTED",
        "blocker": {
            "type": blocker_type,
            "candidateHash": repair["diff_sha256"],
            "priorCandidateHash": prior["diff_sha256"],
            "repairCandidateHash": repair["diff_sha256"],
            "evidenceDigest": evidence_digest,
            "candidateUnchanged": candidate_unchanged,
            "evidenceUnchanged": evidence_unchanged,
            "haltReason": verification["reason"],
        },
        "proofDebt": proof_debt,
        "nextFactDerivedAction": next_action,
        "criterionId": verification["criterion_id"],
        "missionId": verification["mission_id"],
        "proofDeltaSha256": proof_delta_sha256,
        "authority": dict(_AUTHORITY),
        "execution": False,
    }
    return {**base, "telemetrySha256": _sha(base)}


def _pattern_status(scan):
    """pattern_matches counts files eligible for patterns. It never counts findings."""
    count = scan.get("pattern_files")
    matched = scan.get("pattern_matches", count or None)
    if (
        scan.get("pattern_state") != "OK"
        or type(count) is not int
        or count < 0
        or type(matched) is not int
        or matched != count
    ):
        return "incomplete"
    return "checked" if count else "no_matching_files"


def _finding_free(lane):
    """Only the scan lane may be read this way. Any other lane has its own verdict."""
    index = lane.get("review_index")
    counts = [lane.get(k) for k in ("static_findings", "leads")]
    return (
        lane.get("lane") == "scan"
        and lane.get("state") != "BLOCK"
        and "workers" not in lane
        and isinstance(index, dict)
        and index.get("total") == 0
        and all(type(n) is int and n == 0 for n in counts)
        and not (lane.get("file_policy") or {}).get("leads")
        and not (lane.get("text_integrity") or {}).get("findings")
    )


def _found_nothing(report):
    """Accept three known causes only. An unexplained block may be a failed proof."""
    controls = report.get("security_controls") or {}
    lanes = report["lanes"]
    if (
        report.get("task")
        or report.get("required_security")
        or controls.get("missing_required")
    ):
        return False
    if report.get("nothing_selected") is True:
        return _nothing_checked(report)
    if report.get("policy") not in ("observe", "warn"):
        return False
    if report["verdict"] == "INCOMPLETE":
        return not lanes and report.get("timed_out_lane") == "scan"
    return (
        report.get("snapshot_changed") is True
        and len(lanes) <= 1
        and all(map(_finding_free, lanes))
    )


def _whole_scan(lane):
    """Every selected file was read. Unconfirmed database details may remain."""
    text = lane.get("text_integrity") or {}
    return (
        _finding_free(lane)
        and lane.get("complete") is True
        and type(lane.get("audited")) is int
        and lane["audited"] > 0
        and lane.get("omitted") == 0
        and not lane.get("launch_gap")
        and _pattern_status(lane) != "incomplete"
        and not (lane.get("file_policy") or {}).get("gaps")
        and not text.get("omitted_count")
    )


def _clean_review(report):
    """The selected change was scanned completely and no lane found a problem."""
    lanes = report["lanes"]
    passed = {("first-proof", "TEST_CAUGHT_BREAK")}
    return (
        report["verdict"] in ("PASS", "WARN")
        and not report.get("snapshot_changed")
        and sum(lane.get("lane") == "scan" for lane in lanes) == 1
        and all(
            _whole_scan(lane)
            if lane.get("lane") == "scan"
            else lane.get("state") == "PASS"
            or (lane.get("lane"), lane.get("state")) in passed
            for lane in lanes
        )
    )


def protected_repair_pin(root, ref, path):
    """Only an inherently invalid single-file declaration can be corrected."""
    if re.fullmatch("[0-9a-f]{24}", ref) and re.fullmatch(
        r"\.(?:factory|git|hsf-harness)/[\w.-]+(?:/[\w.-]+)*", path
    ):
        return _sha((root, ("agent", "repair", ref, path)))
    return None


def _repair_alias(target):
    if not isinstance(target, tuple) or len(target) != 2:
        return None
    root, args = target
    if not isinstance(args, tuple) or args[:2] != ("agent", "repair"):
        return None
    options = args[: args.index("--")] if "--" in args else args
    flag = "--correct-protected"
    if options.count(flag) != 1:
        return None
    i = options.index(flag)
    if i + 2 < len(options):
        return protected_repair_pin(root, options[i + 1], options[i + 2])
    return None


def _retry_applicable(old, new):
    if new.get("brick") == "factory" and new.get("action") == "command":
        return (
            old.get("host") == new.get("host")
            and old.get("status") == "finished"
            and old.get("exit_code") == 1
            and old.get("verdict") is None
            and old.get("receipt_sha256") is None
            and old.get("target_sha256") == new.get("rejected_repair_sha256")
        )
    if new.get("assembly_scope_sha256"):
        return old.get("target_sha256") == new.get("target_sha256")
    if new.get("brick") == "prestige":
        return old.get("exit_code") == 2
    return (
        old.get("host") == new.get("host")
        and old.get("exit_code") == 0
        and old.get("verdict") == "BLOCK"
        and bool(old.get("observations"))
        and isinstance(old.get("receipt_sha256"), str)
        and _DIGEST.fullmatch(old["receipt_sha256"]) is not None
    )


def _display_alias_key(identity, row):
    return (
        (*identity, row.get("host"))
        if identity[:2] == ("factory", "command")
        else identity
    )


def _challenge_alias(brick, action, target):
    """Correlate a successful JSON-emitting challenge with its old --json usage error."""
    if brick == "prestige" and action == "challenge" and isinstance(target, tuple):
        root, args = target
        if len(args) == 2 and args[0] == action:
            return _sha((root, (*args, "--json")))
    return None


def _nothing_checked(report):
    """An empty selection ran no lane. A missing required control stays a failure."""
    controls = report.get("security_controls") or {}
    return (
        report.get("nothing_selected") is True
        and report["verdict"] == "BLOCK"
        and not report["lanes"]
        and not report.get("task")
        and not report.get("snapshot_changed")
        and not report.get("required_security")
        and not controls.get("missing_required")
    )


_NOT_RUN_NOTES = ("usage", "empty")


def _not_run(row: dict) -> bool:
    """The command was refused, selected no change, or stopped before checking."""
    key = row.get("action"), row["status"], row.get("exit_code"), row.get("verdict")
    return row.get("not_run") in _NOT_RUN_NOTES or key == ("scan", "finished", 2, None)


def _clean_rerun(row):
    return row.get("clean_commit") is True or row.get("clean_rerun") is True


def _not_run_view(note, checked, exit_code):
    """Watch mode reuses one operation, so a real result outranks an empty selection."""
    if exit_code != 2 or note not in _NOT_RUN_NOTES or (checked and note == "empty"):
        return {}
    return {"not_run": note}


def _external_record(report, checked):
    """Only the same command may use this. It never vouches for the viewer's folder."""
    if _nothing_checked(report) and not checked:
        return ".current", {"not_run": "empty"}
    keys = ("scope", "verdict", "elapsed_ms", "receipt_sha256")
    return ".daily", {
        **{key: report[key] for key in keys},
        "external": True,
        "lanes": len(report["lanes"]),
        "clean_rerun": report["verdict"] == "WARN"
        and report["scope"] == "pr"
        and _clean_review(report),
    }


def _supersede_flags(report):
    if report["verdict"] in ("INCOMPLETE", "BLOCK"):
        return {"no_findings": _found_nothing(report)}
    clean = _clean_review(report)
    return {"clean_review": clean, "clean_commit": clean and report["scope"] == "pr"}


def _supersede_summary(view, data):
    """Older records cannot tell a strict or proof block apart. Trust timeouts only."""
    if data["verdict"] in ("INCOMPLETE", "BLOCK"):
        flag = data.get("no_findings")
        if flag is None:
            flag = (
                data["verdict"] == "INCOMPLETE"
                and not data["lanes"]
                and not data.get("task")
                and _ran_out_of_time(view)
            )
        view["no_findings"] = flag is True
    elif view.get("receipt_bound"):
        view["clean_commit"] = data.get("clean_commit") is True
    _pin_snapshot(view, data)


def _ran_out_of_time(view):
    """Older staged checks named the slow scan. Branch checks only noted the budget."""
    review = view["review"]
    if review.get("repair") == "staged_latency":
        return True
    return (
        view["scope"] == "pr"
        and view.get("receipt_bound") is True
        and review.get("repair") is None
        and review.get("priority") == "performance"
    )


def _pin_snapshot(view, data):
    """Name the exact content a timeout, or its finished rerun, looked at.

    Records without clean_review cannot show that their scan was complete.
    """
    if not view.get("receipt_bound"):
        return
    pin = view["binding"]["snapshot_sha256"]
    if data["verdict"] == "INCOMPLETE" and not data["lanes"]:
        view["timeout_snapshot"] = pin
    elif data.get("clean_review") is True:
        view["clean_snapshot"] = pin


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _snapshot_key(row, field):
    """The same command on the same content. None never matches a stored key."""
    target, pin = row.get("target_sha256"), row.get(field)
    return (target, pin) if target and pin else None


def _failure_fields(row):
    fields = {}
    if row.get("verdict") in ("INCOMPLETE", "BLOCK"):
        fields["verdict"] = row["verdict"]
    if row.get("staged_attempt") == "scan_timeout":
        fields["staged_attempt"] = "scan_timeout"
    if row.get("no_findings") is True:
        fields["no_findings"] = True
        if row.get("verdict") == "INCOMPLETE" and _DIGEST.fullmatch(
            str(row.get("watch_timeout"))
        ):
            fields["watch_timeout"] = row["watch_timeout"]
    return fields


_RECHECK_FIELDS = (
    "brick action target_sha256 host started_at heartbeat_at verdict exit_code receipt_sha256"
).split()


def _recheck_key(row):
    return _sha({key: row.get(key) for key in _RECHECK_FIELDS})


_EXPLAIN_SCOPE = "help-explain"
_EXPLAIN_ARGS = ("scan", "--explain")
_EXPLAIN_OP_FILE = re.compile(r"^operation-[A-Za-z0-9._-]+\.json$")
_EXPLAIN_ALLOWED_KEYS = frozenset(_RECHECK_FIELDS).union(
    {"schema", "status", "elapsed_ms", "app", "session_id"}
)
_EXPLAIN_RECHECK_KEYS = frozenset(
    (
        "schema original scope target_sha256 workspace_sha256 command help_sha256 "
        "rerun_file rerun_started_at rerun_heartbeat_at release_approval"
    ).split()
)


def explain_help_target(root) -> tuple[str, tuple[str, ...]]:
    """Return the exact legacy target tuple for literal `factory scan --explain`."""
    return (str(root.resolve()), _EXPLAIN_ARGS)


def explain_help_legend_sha256() -> str:
    """Return the canonical SHA-256 of the exact current `scan --explain` help output."""
    return _sha(SCAN_LEGEND + "\n")


def is_legacy_explain_row(row: Any, root) -> bool:
    """Strictly match only an unambiguous historical `factory scan --explain` event."""
    if (
        not isinstance(row, dict)
        or root is None
        or not row.keys() <= _EXPLAIN_ALLOWED_KEYS
    ):
        return False
    # JSON booleans compare equal to integers. Only an actual exit code is evidence.
    if type(row.get("exit_code")) is not int or not isinstance(row.get("host"), str):
        return False
    expected = {
        "schema": "factory.live-operation.v1",
        "brick": "factory",
        "action": "scan",
        "status": "finished",
        "exit_code": 0,
        "verdict": "INCOMPLETE",
        "receipt_sha256": None,
        "target_sha256": _sha(explain_help_target(root)),
    }
    if not row["host"].strip() or any(row.get(k) != v for k, v in expected.items()):
        return False
    return _ordered_help_times(row)


def _ordered_help_times(row):
    started = _parse_time(row.get("started_at"))
    ended = _parse_time(row.get("heartbeat_at"))
    return started is not None and ended is not None and started <= ended


def _valid_explain_rerun_row(old_row: dict, rerun: Any, payload: dict) -> bool:
    if not isinstance(rerun, dict):
        return False
    if (
        rerun.get("schema") != "factory.live-operation.v1"
        or rerun.get("brick") != "factory"
        or rerun.get("action") != "help"
        or rerun.get("host") != old_row.get("host")
        or rerun.get("status") != "finished"
        or type(rerun.get("exit_code")) is not int
        or rerun.get("exit_code") != 0
        or rerun.get("verdict") is not None
        or rerun.get("receipt_sha256") is not None
        or rerun.get("target_sha256") != payload["target_sha256"]
        or rerun.get("started_at") != payload["rerun_started_at"]
        or rerun.get("heartbeat_at") != payload["rerun_heartbeat_at"]
    ):
        return False
    old_ended = _parse_time(old_row.get("heartbeat_at"))
    rerun_start = _parse_time(rerun.get("started_at"))
    rerun_end = _parse_time(rerun.get("heartbeat_at"))
    return (
        old_ended is not None
        and rerun_start is not None
        and rerun_end is not None
        and old_ended <= rerun_start <= rerun_end
    )


def build_explain_help_recheck(
    root, old_row: dict, rerun_file: str, rerun_row: dict, stdout_text: str
) -> dict[str, Any] | None:
    """Build a tamper-evident help-explain recheck sidecar if every proof holds."""
    if stdout_text.replace("\r\n", "\n") != SCAN_LEGEND + "\n":
        return None
    if not is_legacy_explain_row(old_row, root):
        return None
    if not _EXPLAIN_OP_FILE.fullmatch(str(rerun_file)):
        return None
    target_sha = _sha(explain_help_target(root))
    payload: dict[str, Any] = {
        "schema": "factory.live-recheck.v1",
        "original": _recheck_key(old_row),
        "scope": _EXPLAIN_SCOPE,
        "target_sha256": target_sha,
        "workspace_sha256": _sha(str(root.resolve())),
        "command": list(_EXPLAIN_ARGS),
        "help_sha256": explain_help_legend_sha256(),
        "rerun_file": rerun_file,
        "rerun_started_at": rerun_row.get("started_at"),
        "rerun_heartbeat_at": rerun_row.get("heartbeat_at"),
        "release_approval": False,
    }
    if not _valid_explain_rerun_row(old_row, rerun_row, payload):
        return None
    payload["receipt_sha256"] = _sha(payload)
    return payload


def _rechecked_explain_help(row, load, *, root=None, load_operation=None) -> dict:
    if root is None or load_operation is None or not is_legacy_explain_row(row, root):
        return {}
    key = _recheck_key(row)
    raw = load(key)
    if not isinstance(raw, dict):
        return {}
    payload = raw.copy()
    pin = payload.pop("receipt_sha256", None)
    if (
        set(payload) != _EXPLAIN_RECHECK_KEYS
        or payload.get("schema") != "factory.live-recheck.v1"
        or payload.get("original") != key
        or payload.get("scope") != _EXPLAIN_SCOPE
        or payload.get("command") != list(_EXPLAIN_ARGS)
        or payload.get("release_approval") is not False
        or payload.get("workspace_sha256") != _sha(str(root.resolve()))
        or payload.get("target_sha256") != _sha(explain_help_target(root))
        or payload.get("help_sha256") != explain_help_legend_sha256()
        or not _EXPLAIN_OP_FILE.fullmatch(str(payload.get("rerun_file")))
        or pin != _sha(payload)
    ):
        return {}
    if not _valid_explain_rerun_row(
        row, load_operation(payload["rerun_file"]), payload
    ):
        return {}
    return {
        "action": "help",
        "verdict": None,
        "rechecked_scope": _EXPLAIN_SCOPE,
        "recheck_sha256": pin,
        "legacy_action": "scan",
        "release_approval": False,
    }


def _rechecked_scope(row, load, *, root=None, load_operation=None):
    """A narrow recheck can retire an exact historical issue, never issue a pass."""
    if row.get("receipt_sha256") is None:
        return _rechecked_explain_help(
            row, load, root=root, load_operation=load_operation
        )
    if (
        row.get("brick") != "factory"
        or row.get("status") != "finished"
        or not _DIGEST.fullmatch(str(row.get("receipt_sha256")))
    ):
        return {}
    scopes = {
        ("scan", "INCOMPLETE", 0): ("staged-files",),
        ("scan", "INCOMPLETE", 4): ("staged-coverage",),
        ("scan", "BLOCK", 2): ("staged-coverage",),
        ("check", "BLOCK", 2): ("snapshot", "assembly", "pinned-pr"),
        ("check", "INCOMPLETE", 2): ("pinned-pr",),
    }
    if type(row.get("exit_code")) is not int:
        return {}
    allowed = scopes.get(
        (str(row.get("action")), str(row.get("verdict")), row["exit_code"])
    )
    if not allowed:
        return {}
    key = _recheck_key(row)
    payload = load(key).copy()
    pin = payload.pop("receipt_sha256", None)
    if (
        payload.get("schema") == "factory.live-recheck.v1"
        and payload.get("original") == key
        and payload.get("scope") in allowed
        and payload.get("release_approval") is False
        and _valid_recheck_pins(payload, row)
        and pin == _sha(payload)
    ):
        return dict(rechecked_scope=payload["scope"], recheck_sha256=pin)
    return {}


def _valid_recheck_pins(payload, row=None):
    if payload.get("scope") == "staged-coverage" and not _coverage_pins(payload, row):
        return False
    if payload.get("scope") == "pinned-pr" and not _valid_retry_chain(payload):
        return False
    return re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", str(payload.get("head"))) and all(
        _DIGEST.fullmatch(str(payload.get(k))) for k in ("current_check", "evidence")
    )


def _coverage_pins(payload, row):
    pins = payload.get("pins")
    if not row or not isinstance(pins, dict) or payload.get("evidence") != _sha(pins):
        return False
    reason = {4: "semantic_coverage", 2: "audit_invalid"}.get(row["exit_code"])
    return (
        pins.get("reason") == reason
        and pins.get("head") == payload.get("head")
        and pins.get("current") == payload.get("current_check")
        and pins.get("prior") == row["receipt_sha256"]
        and pins.get("target") == row.get("target_sha256")
        and _measured_paths(pins)
    )


def _measured_paths(pins):
    return (
        type(pins.get("files")) is int
        and pins["files"] > 0
        and pins.get("scan") != pins["prior"]
        and all(
            _DIGEST.fullmatch(str(pins.get(k))) for k in ("scan", "target", "captured")
        )
    )


def _valid_retry_chain(payload):
    pins = payload.get("pins")
    return (
        isinstance(pins, dict)
        and set(pins) == {"original", "remote", "base", "target"}
        and payload.get("evidence") == _sha(pins)
        and all(_DIGEST.fullmatch(str(pins[k])) for k in ("original", "target"))
        and all(
            re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", str(pins[k]))
            for k in ("remote", "base")
        )
        and pins["base"] != pins["remote"]
    )


def _superseded_by_commit(row, clean):
    """History, never a pass: this failure found nothing and later work came back clean."""
    ended = _parse_time(row["heartbeat_at"])
    candidates = (
        clean.get("clean_commit") if row.get("no_findings") else None,
        clean.get(_snapshot_key(row, "timeout_snapshot")),
        clean.get(row["watch_timeout"]) if row.get("watch_timeout") else None,
    )
    if not ended or not any(start and start >= ended for start in candidates):
        return False
    row.update(history_only=True, superseded=True, resolved=False)
    return True


def _failure_to_keep(existing, row):
    """Return the record to weigh against row, {} to replace it, None to keep it."""
    known, incoming = (bool(r.get("no_findings")) for r in (existing, row))
    if known and not incoming:
        return {}  # Findings always replace a failure that found nothing.
    if incoming and existing and not known:
        return None
    if known and str(existing.get("heartbeat_at")) < str(row.get("heartbeat_at")):
        return {}  # The later run may have outlasted a clean check.
    return existing


def _daily_milestone(report):
    """Keep only a bounded result from the local check, never incident details."""
    if report["verdict"] == "BLOCK":
        if any(
            row.get("lane") == "assembly"
            and (row.get("build") or {}).get("status") == "waiting_for_human"
            for row in report["lanes"]
        ):
            return "checkpoint"
        return "blocked"
    if report["verdict"] != "PASS":
        return "review"
    proof = report.get("regression") or {}
    pins = ("patch_sha256", "proof_sha256", "rehearsal_sha256", "contract_sha256")
    if proof.get("state") == "VERIFIED" and all(
        _DIGEST.fullmatch(str(proof.get(key))) for key in pins
    ):
        return "repair"
    return "passed"


_GATE_ACTIONS = frozenset(
    "architecture audit check scan verify-workers qa strict challenge verify gate".split()
)


def _last_gates(operations):
    """Do not let an older failure take over after the recent list rolls over."""
    gates = {}
    for row in operations:
        if row.get("verdict") == "NO_CHANGES" or row.get("not_run") == "usage":
            continue
        if row["action"] in _GATE_ACTIONS and row["status"] == "finished":
            prior = gates.get(row["brick"])
            if not prior or row["heartbeat_at"] > prior["heartbeat_at"]:
                gates[row["brick"]] = row
    return gates


def _find_enclosing_symbol(
    node: ast.AST, line: int, prefix: str
) -> tuple[int, int, str] | None:
    best: tuple[int, int, str] | None = None
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = getattr(child, "lineno", 0)
        end = getattr(child, "end_lineno", None) or start
        if not (start <= line <= end):
            continue
        full = f"{prefix}.{child.name}" if prefix else child.name
        candidate = (end - start, start, full)
        nested = _find_enclosing_symbol(child, line, full)
        winner = (
            nested if nested is not None and nested[0] <= candidate[0] else candidate
        )
        if best is None or winner[0] <= best[0]:
            best = winner
    return best


def _enclosing_python_symbol(
    source: str,
    line: int,
    tree_cache: dict[str, ast.AST | None] | None = None,
    path: str = "",
) -> str:
    """Return dotted enclosing class/function name covering 1-indexed ``line``."""
    if not source or line <= 0:
        return "<module>"
    tree: ast.AST | None
    if tree_cache is not None and path in tree_cache:
        tree = tree_cache[path]
    else:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            tree = None
        if tree_cache is not None:
            tree_cache[path] = tree
    if tree is None:
        return "<module>"
    best = _find_enclosing_symbol(tree, line, "")
    return best[2] if best is not None else "<module>"


def _normalized_code_span(
    source: str, line: int, end_line: int, *, is_python: bool
) -> str:
    """Extract lines ``line..end_line`` with comments and layout whitespace removed."""
    lines = source.splitlines()
    if not lines or line <= 0:
        return ""
    start_idx = max(0, min(line - 1, len(lines) - 1))
    end_idx = max(start_idx, min(max(end_line, line) - 1, len(lines) - 1))
    snippet = "\n".join(lines[start_idx : end_idx + 1])
    if is_python:
        ignored = {
            tokenize.COMMENT,
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENCODING,
            tokenize.ENDMARKER,
        }
        try:
            tokens = [
                tok.string
                for tok in tokenize.generate_tokens(io.StringIO(snippet).readline)
                if tok.type not in ignored and tok.string
            ]
            if tokens:
                return " ".join(tokens)
        except (tokenize.TokenError, IndentationError):
            pass
    cleaned = re.sub(r"(?:#|//).*$", "", snippet, flags=re.M)
    return " ".join(cleaned.split())


def _legacy_static_finding_id(row: dict[str, Any]) -> str:
    """Compute legacy line-dependent SHA-256 matching prior ``_sarif_result`` hash."""

    severity = row.get("severity", "INFO")
    severity = severity if isinstance(severity, str) and len(severity) <= 32 else "INFO"
    rule = row.get("code") or row.get("rule_id") or "FINDING"
    rule = (
        rule
        if isinstance(rule, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", rule)
        else "FINDING"
    )
    msg = row.get("message") or row.get("summary") or row.get("remediation")
    msg_text = msg if isinstance(msg, str) and msg else "Review finding evidence."
    result: dict[str, Any] = {
        "ruleId": rule,
        "level": {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(
            severity.upper(), "note"
        ),
        "message": {
            "text": "".join(c if c.isprintable() else " " for c in msg_text)[:2048]
            or "Review finding evidence."
        },
        "properties": {"originalSeverity": severity},
    }
    path, line = row.get("path"), row.get("line")
    if isinstance(path, str) and path and type(line) is int and line > 0:
        result["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(path, safe="/")},
                    "region": {"startLine": line},
                }
            }
        ]
    return sha256_hex(json.dumps(result, sort_keys=True, ensure_ascii=True).encode())


def _finding_coordinate(row: dict[str, Any], name: str, default: int = 0) -> int:
    value = row.get(name)
    return int(value or default) if isinstance(value, int) else default


def _finding_scan_order(row: dict[str, Any]) -> tuple[str, int, int, str]:
    return (
        str(row.get("path") or ""),
        _finding_coordinate(row, "line"),
        _finding_coordinate(row, "column"),
        str(row.get("code") or row.get("rule_id") or ""),
    )


def _declaration_rename(row, tree, role_pattern):
    """Bind only a standalone literal declaration, optionally returned directly."""
    line = _finding_coordinate(row, "line")
    scope = next(
        (
            node
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno <= line <= node.end_lineno
        ),
        tree,
    )
    if len(scope.body) > 2:
        return None
    match scope.body:
        case [
            ast.Assign(
                targets=[ast.Name(id=name)], value=ast.Constant() as value
            ) as assignment,
            *rest,
        ]:
            pass
        case _:
            return None
    roles = role_pattern.findall(name.lower())
    if (
        assignment.lineno != line
        or assignment.end_lineno != line
        or row.get("facts") != {"name": name}
        or len(roles) != 1
        or not _simple_declaration_use(scope, name, rest)
    ):
        return None
    header = copy.copy(scope)
    header.body = []
    return _sha(
        [
            "factory.declaration-rename.v1",
            row["path"],
            row["code"],
            row.get("message"),
            roles,
            ast.dump(header),
            ast.dump(value),
            bool(rest),
        ]
    )


def _simple_declaration_use(scope, name, rest):
    if any(isinstance(node, ast.arg) and node.arg == name for node in ast.walk(scope)):
        return False
    match rest:
        case []:
            return True
        case [ast.Return(value=ast.Name(id=returned))]:
            return returned == name
    return False
