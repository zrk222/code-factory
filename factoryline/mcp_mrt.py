"""Local MCP release-gate projections and bounded repair-loop findings.

The transport remains stateless and authority-free. The input-required leg
describes what a human must decide; the completed leg returns only a local,
hash-bound acknowledgement and never performs provider release work.
"""

from __future__ import annotations


from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import subprocess
from typing import Any
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha


class McpMrtError(ValueError):
    """Fail-closed validation error for the stateless MRT boundary."""

    def __init__(
        self, message: str, marker: str = "MCP2_RELEASE_GATE_INPUT_REJECTED"
    ) -> None:
        super().__init__(message)
        self.marker = marker


_MCP2_DECISIONS = ("APPROVE_RELEASE", "REJECT_RELEASE", "REQUEST_REPAIR_RETRY")
_MCP2_STATUSES = {
    "APPROVE_RELEASE": "RELEASE_APPROVED",
    "REJECT_RELEASE": "RELEASE_REJECTED",
    "REQUEST_REPAIR_RETRY": "RETRY_DISPATCHED",
}


def _require_mcp2_string(value: Any, name: str, *, max_length: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise McpMrtError(f"{name} must be a non-empty string")
    if len(value) > max_length:
        raise McpMrtError(f"{name} exceeds the {max_length}-character limit")
    return value.strip()


def _mcp2_failed_lanes(blockers: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Project only explicitly lane-labelled blockers; never infer coverage."""
    findings: list[dict[str, str]] = []
    for blocker in blockers:
        lane = blocker.get("lane")
        if not isinstance(lane, str) or not lane.strip():
            continue
        rejection = blocker.get(
            "rejectionCondition",
            blocker.get("rule_id", blocker.get("code", "UNKNOWN_RULE")),
        )
        digest = blocker.get("evidenceDigest", blocker.get("evidence_digest", ""))
        severity = str(
            blocker.get(
                "riskSeverity",
                blocker.get("risk_severity", blocker.get("severity", "HIGH")),
            )
        ).upper()
        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            severity = "HIGH"
        findings.append(
            {
                "lane": lane,
                "rejectionCondition": str(rejection),
                "evidenceDigest": str(digest),
                "riskSeverity": severity,
            }
        )
    return findings


def _human_release_values(
    human_input: Any,
) -> tuple[str, str, str, list[str]]:
    if not isinstance(human_input, dict):
        raise McpMrtError("human_input must be an object")
    allowed = {"decision", "reviewerIdentity", "reviewerNotes", "acknowledgedProofDebt"}
    unknown = sorted(set(human_input) - allowed)
    if unknown:
        raise McpMrtError(
            f"human_input contains unsupported fields: {', '.join(unknown)}"
        )
    decision = human_input.get("decision")
    if decision not in _MCP2_DECISIONS:
        raise McpMrtError(
            "decision must be APPROVE_RELEASE, REJECT_RELEASE, or REQUEST_REPAIR_RETRY"
        )
    reviewer = _require_mcp2_string(
        human_input.get("reviewerIdentity"), "reviewerIdentity", max_length=256
    )
    notes = human_input.get("reviewerNotes", "")
    if notes is None:
        notes = ""
    if not isinstance(notes, str) or len(notes) > 4000:
        raise McpMrtError("reviewerNotes must be a string of at most 4000 characters")
    acknowledged_value = human_input.get("acknowledgedProofDebt", [])
    if not isinstance(acknowledged_value, list) or len(acknowledged_value) > 50:
        raise McpMrtError(
            "acknowledgedProofDebt must be an array of at most 50 strings"
        )
    acknowledged = [
        _require_mcp2_string(item, "acknowledgedProofDebt item", max_length=256)
        for item in acknowledged_value
    ]
    if len(set(acknowledged)) != len(acknowledged):
        raise McpMrtError("acknowledgedProofDebt must not contain duplicates")
    return decision, reviewer, notes, acknowledged


def _validate_release_binding(
    tool_call_id: str | None,
    proof_card_hash: str | None,
    expected_tool_call_id: str,
    expected_proof_card_hash: str,
) -> None:
    if tool_call_id is None or proof_card_hash is None:
        raise McpMrtError(
            "tool_call_id and proof_card_hash are required for the stateless second leg",
            "MCP2_RELEASE_GATE_BINDING_MISMATCH",
        )
    if tool_call_id != expected_tool_call_id:
        raise McpMrtError(
            "toolCallId does not match the proof-card challenge",
            "MCP2_RELEASE_GATE_BINDING_MISMATCH",
        )
    if proof_card_hash != expected_proof_card_hash:
        raise McpMrtError(
            "proofCardHash does not match the proof-card contents",
            "MCP2_RELEASE_GATE_BINDING_MISMATCH",
        )


def _missing_proof_debt(
    challenge: dict[str, Any], acknowledged: list[str]
) -> list[str]:
    debt = challenge["context"].get("proofDebt", [])
    if not isinstance(debt, list):
        return []
    return [str(item) for item in debt if str(item) not in acknowledged]


def _completed_release_receipt(
    expected_tool_call_id: str,
    expected_proof_card_hash: str,
    decision: str,
    reviewer: str,
    notes: str,
    acknowledged: list[str],
) -> dict[str, Any]:
    receipt_input = {
        "toolCallId": expected_tool_call_id,
        "proofCardHash": expected_proof_card_hash,
        "decision": decision,
        "reviewerIdentity": reviewer,
        "reviewerNotes": notes.strip(),
        "acknowledgedProofDebt": acknowledged,
    }
    receipt_hash = "sha256:" + _sha(receipt_input)
    return {
        "type": "completed",
        "toolCallId": expected_tool_call_id,
        "status": _MCP2_STATUSES[decision],
        "receiptHash": receipt_hash,
        "summary": (
            f"Human decision {decision} permanently sealed by {reviewer} for local review; "
            "external release remains unobserved."
        ),
        "authority": {
            key: False
            for key in (
                "execution",
                "approval",
                "publication",
                "deployment",
                "signing",
                "messaging",
                "credential",
                "connector",
            )
        },
        "claim_boundary": (
            "Completed local human-decision receipt only; this digest does not approve, merge, publish, deploy, "
            "sign, or authorize a provider action, and no server-side session or receipt file was retained."
        ),
        "proofCardHash": expected_proof_card_hash,
        "acknowledgedProofDebt": acknowledged,
    }


def release_gate_completed(
    card: dict[str, Any],
    human_input: Any,
    *,
    tool_call_id: str | None = None,
    proof_card_hash: str | None = None,
) -> dict[str, Any]:
    """Return a deterministic local receipt for a validated human decision.

    This is the safe second leg of the stateless MRT interaction. It binds the
    decision to the exact proof-card challenge and fails closed on debt or
    binding mismatches. It never persists state or performs a release action.
    """
    challenge = release_gate_input_required(card)
    expected_tool_call_id = challenge["toolCallId"]
    expected_proof_card_hash = challenge["context"]["proofCardHash"]
    decision, reviewer, notes, acknowledged = _human_release_values(human_input)
    # MRT is stateless: the second leg must carry both bindings from the
    # original challenge.
    _validate_release_binding(
        tool_call_id,
        proof_card_hash,
        expected_tool_call_id,
        expected_proof_card_hash,
    )
    missing_debt = _missing_proof_debt(challenge, acknowledged)
    if decision == "APPROVE_RELEASE" and missing_debt:
        raise McpMrtError(
            "APPROVE_RELEASE requires acknowledgement of every unresolved proof-debt code: "
            + ", ".join(missing_debt),
            "MCP2_RELEASE_DEBT_UNACKNOWLEDGED",
        )
    return _completed_release_receipt(
        expected_tool_call_id,
        expected_proof_card_hash,
        decision,
        reviewer,
        notes,
        acknowledged,
    )


def evaluate_release_gate(
    card: dict[str, Any],
    human_input: Any = None,
    *,
    tool_call_id: str | None = None,
    proof_card_hash: str | None = None,
) -> dict[str, Any]:
    """Evaluate either stateless MRT leg without retaining server state."""
    if human_input is None:
        return release_gate_input_required(card)
    return release_gate_completed(
        card,
        human_input,
        tool_call_id=tool_call_id,
        proof_card_hash=proof_card_hash,
    )


def release_gate_input_required(card: dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic, authority-free `input_required` envelope."""
    feature = str(card.get("feature", "unknown"))
    blockers = [item for item in card.get("blockers", []) if isinstance(item, dict)]
    debt = [str(item.get("code", "LOCAL_RELEASE_NOT_READY")) for item in blockers]
    proof_card = {
        "feature": feature,
        "state": str(card.get("state", "UNKNOWN")),
        "classification": str(card.get("classification", "unknown")),
        "blockers": blockers,
        "next_action": card.get("next_action", {}),
    }
    proof_card_hash = "sha256:" + _sha(proof_card)
    tool_call_id = (
        "release-gate:"
        + _sha({"feature": feature, "proof_card_hash": proof_card_hash})[:32]
    )
    return {
        "type": "input_required",
        "toolCallId": tool_call_id,
        "prompt": (
            "A human reviewer must choose a release decision after inspecting the bound local proof card; "
            f"{len(blockers)} failed audit lane(s) are reported. This request does not record or apply that decision."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "decision": {
                    "type": "string",
                    "enum": [
                        "APPROVE_RELEASE",
                        "REJECT_RELEASE",
                        "REQUEST_REPAIR_RETRY",
                    ],
                },
                "reviewerIdentity": {"type": "string", "minLength": 1},
                "reviewerNotes": {"type": "string"},
                "acknowledgedProofDebt": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["decision", "reviewerIdentity"],
            "additionalProperties": False,
        },
        "context": {
            "proofCardHash": proof_card_hash,
            "hasUnresolvedProofDebt": bool(debt),
            "failedLanes": _mcp2_failed_lanes(blockers),
            "proofDebt": debt,
            "nextFactDerivedAction": str(
                card.get("next_action", {}).get(
                    "action", "review_local_release_evidence"
                )
            ),
            "state": str(card.get("state", "UNKNOWN")),
        },
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "signing": False,
            "messaging": False,
            "credential": False,
            "connector": False,
        },
        "claim_boundary": "MCP2-style input_required projection only; the connection may close and a later client request may carry user input, but this local server does not retain state, process approval, dispatch a retry, or emit a completed release receipt.",
    }


def evaluate_factory_loop_step(
    response: dict[str, Any],
    *,
    iteration: int,
    previous_ids: set[str] | None = None,
    max_iterations: int = 5,
) -> dict[str, Any]:
    """Deterministic convergence guard for the /factory-loop skill."""
    verdict = str(response.get("verdict") or "INCOMPLETE")
    coverage = str(response.get("semantic_coverage") or "limited")
    findings = list(response.get("findings") or [])
    current_ids = [str(item["id"]) for item in findings if isinstance(item, dict)]
    if (verdict, coverage, current_ids) == ("PASS", "complete", []):
        return {
            "action": "STOP_PASS",
            "iteration": iteration,
            "receipt_sha": response.get("receipt_sha"),
        }
    repeated = sorted(set(current_ids) & set(previous_ids or ()))
    if repeated or iteration >= max_iterations:
        reason = "repeated_unchanged_finding" if repeated else "max_iterations_reached"
        return {
            "action": "HALT_SUDHI",
            "reason": reason,
            "iteration": iteration,
            "repeated_ids": repeated,
            "unresolved_ids": current_ids,
            "receipt_sha": response.get("receipt_sha"),
            "handoff": (
                f"SUDHI human handoff ({reason}) at iteration {iteration}/{max_iterations}: "
                f"{len(current_ids)} unresolved finding(s)."
            ),
        }
    return {
        "action": "FIX_AND_RETRY",
        "iteration": iteration,
        "next_iteration": iteration + 1,
        "seen_ids": current_ids,
        "findings": findings,
    }


_FINDING_SEVERITY_MAP = {
    "CRITICAL": "HIGH",
    "CRIT": "HIGH",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "MEDIUM": "MEDIUM",
    "MED": "MEDIUM",
    "WARN": "MEDIUM",
    "WARNING": "MEDIUM",
    "LOW": "ADVISORY",
    "INFO": "ADVISORY",
    "ADVISORY": "ADVISORY",
}


def _finding_severity(raw: object) -> str:
    return _FINDING_SEVERITY_MAP.get(str(raw or "").upper(), "MEDIUM")


def _finding_priority_rank(rule_id: str, severity: str) -> int:
    upper = rule_id.upper()
    if severity == "HIGH" and not upper.startswith(("FIRST_PROOF", "QUALITY_HOLLOW")):
        return 0
    if any(tag in upper for tag in ("FIRST_PROOF", "MUTATION", "HOLLOW_TEST")):
        return 1
    if severity == "MEDIUM":
        return 2
    return 3


def _stable_finding_id(rule_id: str, file_path: str, line: int, message: str) -> str:
    key = f"{rule_id}|{file_path}|{line}|{message}".encode("utf-8")
    return sha256(key).hexdigest()[:16]


def _normalize_loop_finding(
    file_path: str, row: dict[str, Any]
) -> tuple[bool, dict[str, Any]]:
    rule_id = str(row.get("rule_id") or row.get("code") or "UNKNOWN_RULE")
    severity = _finding_severity(row.get("severity"))
    raw_line = row.get("line")
    line = raw_line if type(raw_line) is int and raw_line >= 0 else 0
    message = str(row.get("message") or row.get("title") or rule_id).strip()[:240]
    evidence = str(
        row.get("evidence") or row.get("snippet") or row.get("sample") or ""
    ).strip()[:240]
    fix_hint = str(
        row.get("fix_hint") or row.get("fix") or row.get("remediation") or ""
    ).strip()[:240]
    if not fix_hint:
        fix_hint = f"Resolve {rule_id} at {file_path}:{line} and re-run staged check."
    addressed = bool(row.get("addressed") is True or row.get("new") is False)
    item = {
        "id": _stable_finding_id(rule_id, file_path, line, message),
        "rule_id": rule_id,
        "severity": severity,
        "file": file_path,
        "line": line,
        "message": message,
        "evidence": evidence,
        "fix_hint": fix_hint,
    }
    return addressed, item


def _staged_paths_for_findings(root: Path) -> list[str] | None:
    try:
        done = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
            cwd=root,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return [
        p
        for p in done.stdout.decode("utf-8", errors="replace").split("\0")
        if p and (root / p).is_file()
    ]


def _newest_receipt_file(root: Path) -> Path | None:
    newest: tuple[int, Path] | None = None
    for rel in (".factory/live/checks", ".factory/first-lap", ".factory/proofs"):
        folder = root / rel
        if not folder.is_dir():
            continue
        for item in folder.glob("*.json"):
            try:
                mtime = item.stat().st_mtime_ns
            except OSError:
                continue
            if newest is None or mtime > newest[0]:
                newest = (mtime, item)
    return newest[1] if newest is not None else None


def _latest_staged_receipt_info(
    root: Path, receipt_limit: int
) -> tuple[str | None, str | None, str]:
    """Read newest cached staged check receipt if present; return (sha, verdict, coverage)."""
    path = _newest_receipt_file(root)
    if path is None:
        return None, None, "limited"
    try:
        raw = path.read_bytes()
        doc = json.loads(raw.decode("utf-8")) if len(raw) <= receipt_limit else None
    except (OSError, UnicodeDecodeError, ValueError):
        return None, None, "limited"
    if not isinstance(doc, dict):
        return None, None, "limited"
    sha = doc.get("receipt_sha256")
    receipt_sha = sha if isinstance(sha, str) and len(sha) == 64 else None
    verdict = str(doc.get("verdict") or "").upper() or None
    lanes = doc.get("lanes") if isinstance(doc.get("lanes"), list) else []
    if lanes and all(
        isinstance(lane, dict) and lane.get("complete") is True for lane in lanes
    ):
        return receipt_sha, verdict, "complete"
    return receipt_sha, verdict, ("partial" if lanes else "limited")


def _collect_finding_records(
    root: Path, staged_only: bool, agui_mod: Any
) -> tuple[list[tuple[str, dict[str, Any]]], bool]:
    """Collect (file_path, raw_finding) pairs from staged files or panel state."""
    records: list[tuple[str, dict[str, Any]]] = []
    if staged_only:
        staged = _staged_paths_for_findings(root)
        if staged is not None:
            for rel in staged[:25]:
                rep = agui_mod.antigravity_audit(root, rel)
                for row in rep.get("findings") or []:
                    if isinstance(row, dict):
                        records.append((rel, row))
            return records, True
    panel = agui_mod.antigravity_panel(root)
    for entry in panel.get("files") or []:
        rel = str(entry.get("path") or "")
        for row in entry.get("findings") or []:
            if isinstance(row, dict):
                records.append((rel, row))
    return records, False


def _ordered_loop_findings(records, unaddressed_only):
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for file_path, row in records:
        addressed, item = _normalize_loop_finding(file_path, row)
        if unaddressed_only and addressed:
            continue
        if item["id"] in seen_ids:
            continue
        seen_ids.add(item["id"])
        items.append(item)
    items.sort(
        key=lambda f: (
            _finding_priority_rank(f["rule_id"], f["severity"]),
            f["file"],
            f["line"],
            f["rule_id"],
            f["id"],
        )
    )
    return items


def _loop_findings(
    workspace, agui, receipt_limit, staged_only, unaddressed_only, limit
):
    records, scanned_staged = _collect_finding_records(workspace, staged_only, agui)
    items = _ordered_loop_findings(records, unaddressed_only)
    bounded = items[: max(1, min(int(limit), 100))]
    receipt_sha, receipt_verdict, coverage = _latest_staged_receipt_info(
        workspace, receipt_limit
    )
    if scanned_staged and coverage == "limited" and not bounded:
        coverage = "complete"
    if any(f["severity"] in {"HIGH", "MEDIUM"} for f in bounded):
        verdict = "BLOCKED"
    elif receipt_verdict == "BLOCK":
        verdict = "BLOCKED"
    elif receipt_verdict == "INCOMPLETE" or coverage != "complete":
        verdict = "INCOMPLETE"
    else:
        verdict = "PASS"
    return {
        "verdict": verdict,
        "semantic_coverage": coverage,
        "receipt_sha": receipt_sha,
        "findings": bounded,
    }


def _local_proof_tool(root, arguments, brief, error, changed_paths):
    """Clients may restate the configured root, never select another workspace."""
    allowed = (
        {"target_paths", "max_callers_per_file", "max_recall_items"}
        if brief
        else {"staged_only", "max_mutants", "timeout_s"}
    )
    if not isinstance(arguments, dict) or arguments.keys() - allowed - {"root"}:
        raise error("Invalid local proof arguments")
    args = dict(arguments)
    if args.pop("root", str(root)) != str(root):
        raise error("Use the configured workspace root")
    if args.get("staged_only", True) is not True:
        raise error("Only staged proof can be requested")
    limits = {
        "max_callers_per_file": 8,
        "max_recall_items": 5,
        "max_mutants": 12,
        "timeout_s": 45,
    }
    for key in args.keys() & limits.keys():
        if (
            type(args[key]) is not int
            or not (0 if brief else 1) <= args[key] <= limits[key]
        ):
            raise error(f"Invalid {key}")
    if brief:
        paths = changed_paths({"changed_paths": args.pop("target_paths", None)})
        if len(paths) > 8:
            raise error("Choose up to eight target files")
        brief_fn = import_module(".mcp_replay", __package__).factory_preflight_brief
        return brief_fn(root, paths, **args)
    proof_fn = import_module(".adoption", __package__).factory_run_mutant_proof
    return proof_fn(root, **args)


def _list_findings_tool(root, arguments, error, dispatch):
    allowed = {"root", "staged_only", "unaddressed_only", "limit"}
    if not isinstance(arguments, dict) or set(arguments) - allowed:
        raise error(
            "factory.list_findings accepts optional root, staged_only, unaddressed_only, and limit"
        )
    target = root
    if arguments.get("root") is not None:
        raw_root = arguments["root"]
        if not isinstance(raw_root, str) or not raw_root.strip():
            raise error("root must be a non-empty path string")
        resolved = Path(raw_root).resolve()
        if resolved != root.resolve() and not resolved.is_relative_to(root.resolve()):
            raise error("root must stay within the bound workspace")
        target = resolved
    staged_only = arguments.get("staged_only", True)
    unaddressed_only = arguments.get("unaddressed_only", True)
    limit = arguments.get("limit", 25)
    if type(staged_only) is not bool or type(unaddressed_only) is not bool:
        raise error("staged_only and unaddressed_only must be booleans")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise error("limit must be an integer between 1 and 100")
    return dispatch(
        target,
        staged_only=staged_only,
        unaddressed_only=unaddressed_only,
        limit=limit,
    )
