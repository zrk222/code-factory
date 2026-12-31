"""Bounded, proof-gated repair-loop packets for exact failures and consequences.

The manifest assessor never executes a repair.  It binds a human-reviewable failure,
candidate, consequence assessment, and independent re-check inputs so an agent
cannot silently convert repeated guesses into an approved outcome.
"""

from __future__ import annotations

from . import canonical_json_bytes as _canonical_encode
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from .e2e_proof import E2EProofError, validate_e2e_proof_receipt
from .journey_proof import JourneyProofError, validate_failure_capsule
from .oracle_firewall import (
    OracleFirewallError,
    validate_oracle_challenge_plan,
    verify_oracle_contract,
)
from .protocol import RepairConsequence, RepairSeverity
from . import utc_stamp as _now
from . import file_sha256 as _file_sha
from . import CodedError
from . import compat_sha
from .e2e_proof import _first_proof_copy
from collections import Counter
import ast


MANIFEST_SCHEMA = "factory.repair-loop-manifest.v1"
RECEIPT_SCHEMA = "factory.repair-loop-receipt.v1"
PROJECTION_SCHEMA = "factory.repair-loop-projection.v1"
RECEIPT_DIR = Path(".factory/repair-loops")
MAX_BYTES = 1_048_576
_SHA = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
_SEVERITIES = RepairSeverity.values()
_SEVERITY_RANK = tuple(member.value for member in RepairSeverity)
_CONSEQUENCES = RepairConsequence.values()
AUTHORITY = {
    "execution": False,
    "approval": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class RepairLoopError(CodedError):
    pass


def compare_deep_audit_repairs(
    root: Path, before_path: str, after_path: str, **kwargs
) -> dict:
    """Route two deep-audit observations into a human-controlled repair handoff, without executing repairs."""
    from .deep_audit_loop import compare_deep_audits

    return compare_deep_audits(root, before_path, after_path, **kwargs)


def _canonical(value: object) -> bytes:
    try:
        return _canonical_encode(value)
    except (TypeError, ValueError) as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "input must be canonical JSON"
        ) from exc


def _sha(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"{label} must be a safe identifier"
        )
    return value


def _hash(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"{label} must be a lowercase SHA-256"
        )
    return value


def _path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"{label} must be a workspace-relative path"
        )
    path = Path(value.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        raise RepairLoopError("E_REPAIR_LOOP_PATH", f"{label} escapes the workspace")
    return path.as_posix().rstrip("/") or "."


def _inside(root: Path, relative: str, *, required: bool = False) -> Path:
    target = (root / relative).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_PATH", "path escapes the workspace"
        ) from exc
    if required and not target.is_file():
        raise RepairLoopError(
            "E_REPAIR_LOOP_EVIDENCE", f"required evidence is unavailable: {relative}"
        )
    return target


def _bound_file(root: Path, value: object, label: str) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"path", "sha256"}:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"{label} must contain exact path and sha256"
        )
    relative, expected = (
        _path(value["path"], f"{label}.path"),
        _hash(value["sha256"], f"{label}.sha256"),
    )
    actual = _file_sha(_inside(root, relative, required=True))
    if actual != expected:
        raise RepairLoopError(
            "E_REPAIR_LOOP_EVIDENCE", f"{label} does not match local bytes"
        )
    return {"path": relative, "sha256": expected}


def _bound_failure_capsule(root: Path, value: object) -> dict[str, str]:
    bound = _bound_file(root, value, "reproduction")
    try:
        payload = json.loads(
            _inside(root, bound["path"], required=True).read_text(encoding="utf-8")
        )
        validate_failure_capsule(root, payload)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        JourneyProofError,
        TypeError,
        ValueError,
    ) as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_REPRODUCTION",
            "reproduction must be a current, hash-valid failure capsule",
        ) from exc
    return bound


def _bound_e2e_receipt(root: Path, value: object, label: str) -> dict[str, str]:
    bound = _bound_file(root, value, label)
    try:
        payload = json.loads(
            _inside(root, bound["path"], required=True).read_text(encoding="utf-8")
        )
        verified = validate_e2e_proof_receipt(payload)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        E2EProofError,
        TypeError,
        ValueError,
    ) as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_RECHECK", f"{label} must be a hash-valid E2E proof receipt"
        ) from exc
    if verified.get("marker") != "E2E_PROOF_PASS" or verified.get("ok") is not True:
        raise RepairLoopError(
            "E_REPAIR_LOOP_RECHECK",
            f"{label} must prove its declared positive and negative controls",
        )
    return bound


def _in_repair_scope(relative, allowed_paths):
    return any(
        scope == "."
        or relative == scope
        or relative.startswith(scope.rstrip("/") + "/")
        for scope in allowed_paths
    )


def _candidate_patch(
    root: Path, value: object, allowed_paths: list[str]
) -> dict[str, Any]:
    bound = _bound_file(root, value, "repair.candidate")
    try:
        text = _inside(root, bound["path"], required=True).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_CANDIDATE",
            "repair.candidate must be UTF-8 unified diff text",
        ) from exc
    matches = re.findall(
        r"^diff --git a/([^\s]+) b/([^\s]+)$", text, flags=re.MULTILINE
    )
    if not matches or not re.search(r"^@@ -", text, flags=re.MULTILINE):
        raise RepairLoopError(
            "E_REPAIR_LOOP_CANDIDATE",
            "repair.candidate must contain at least one unified-diff file and hunk",
        )
    paths: list[str] = []
    for before, after in matches:
        if before != after:
            raise RepairLoopError(
                "E_REPAIR_LOOP_CANDIDATE", "repair.candidate must not rename files"
            )
        relative = _path(before, "repair.candidate diff path")
        if not _in_repair_scope(relative, allowed_paths):
            raise RepairLoopError(
                "E_REPAIR_LOOP_SCOPE",
                f"repair.candidate changes undeclared path: {relative}",
            )
        paths.append(relative)
    return {**bound, "paths": sorted(set(paths))}


def _bound_challenge(root: Path, value: object, contract_sha256: str) -> dict[str, str]:
    bound = _bound_file(root, value, "independent_recheck.challenge_plan")
    try:
        payload = json.loads(
            _inside(root, bound["path"], required=True).read_text(encoding="utf-8")
        )
        plan = validate_oracle_challenge_plan(root, payload)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        OracleFirewallError,
        TypeError,
        ValueError,
    ) as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_CHALLENGE",
            "challenge_plan must be a current independent Oracle challenge",
        ) from exc
    if plan.get("contract", {}).get("contract_sha256") != contract_sha256:
        raise RepairLoopError(
            "E_REPAIR_LOOP_CHALLENGE",
            "challenge_plan must bind the repair loop's sealed Oracle contract",
        )
    return bound


def _read_manifest(root: Path, source: Path) -> tuple[dict[str, Any], str]:
    try:
        relative = (
            source.resolve().relative_to(root).as_posix()
            if source.is_absolute()
            else _path(str(source), "manifest")
        )
    except ValueError as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_PATH", "manifest escapes the workspace"
        ) from exc
    path = _inside(root, relative, required=True)
    if path.stat().st_size > MAX_BYTES:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "manifest exceeds the 1 MiB limit"
        )
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "manifest must be UTF-8 JSON"
        ) from exc
    if not isinstance(value, dict):
        raise RepairLoopError("E_REPAIR_LOOP_SCHEMA", "manifest must be an object")
    return value, relative


def _validate_manifest_shape(value: dict[str, Any]) -> None:
    fields = {
        "schema",
        "id",
        "oracle",
        "issue",
        "consequences",
        "reproduction",
        "repair",
        "independent_recheck",
        "human_review",
    }
    if set(value) != fields or value.get("schema") != MANIFEST_SCHEMA:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"manifest must use exact {MANIFEST_SCHEMA} fields"
        )


def _normalize_oracle(root: Path, oracle: object) -> dict[str, str]:
    if not isinstance(oracle, dict) or set(oracle) != {
        "contract_path",
        "contract_sha256",
    }:
        raise RepairLoopError("E_REPAIR_LOOP_SCHEMA", "oracle fields must be exact")
    contract_path, contract_sha = (
        _path(oracle["contract_path"], "oracle.contract_path"),
        _hash(oracle["contract_sha256"], "oracle.contract_sha256"),
    )
    try:
        verified = verify_oracle_contract(root, Path(contract_path))
    except OracleFirewallError as exc:
        raise RepairLoopError("E_REPAIR_LOOP_ORACLE", str(exc)) from exc
    if (
        not verified.get("ok")
        or verified.get("contract", {}).get("contract_sha256") != contract_sha
    ):
        raise RepairLoopError(
            "E_REPAIR_LOOP_ORACLE",
            "repair loop must bind the current sealed Oracle Contract",
        )
    return {"contract_path": contract_path, "contract_sha256": contract_sha}


def _validate_issue_shape(issue: object) -> None:
    if not isinstance(issue, dict) or set(issue) != {
        "failure_code",
        "summary",
        "affected_obligations",
    }:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA",
            "issue must name an E_ failure, concise summary, and 1-32 obligations",
        )


def _validate_issue_fields(issue: dict[str, Any]) -> None:
    if not isinstance(issue["failure_code"], str) or not issue[
        "failure_code"
    ].startswith("E_"):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA",
            "issue must name an E_ failure, concise summary, and 1-32 obligations",
        )
    if (
        not isinstance(issue["summary"], str)
        or not issue["summary"].strip()
        or len(issue["summary"]) > 280
    ):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA",
            "issue must name an E_ failure, concise summary, and 1-32 obligations",
        )
    if (
        not isinstance(issue["affected_obligations"], list)
        or not 1 <= len(issue["affected_obligations"]) <= 32
    ):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA",
            "issue must name an E_ failure, concise summary, and 1-32 obligations",
        )


def _normalize_issue(issue: object) -> dict[str, Any]:
    _validate_issue_shape(issue)
    _validate_issue_fields(issue)
    obligations = sorted(
        {
            _id(item, "issue.affected_obligations")
            for item in issue["affected_obligations"]
        }
    )
    if len(obligations) != len(issue["affected_obligations"]):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "issue.affected_obligations must be unique"
        )

    return {
        "failure_code": issue["failure_code"],
        "summary": issue["summary"].strip(),
        "affected_obligations": obligations,
    }


def _validate_consequence_shape(item: object, index: int) -> None:
    if not isinstance(item, dict) or set(item) != {"kind", "severity", "rationale"}:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"consequences[{index}] is invalid"
        )


def _normalize_consequence(item: dict[str, Any], index: int) -> dict[str, str]:
    _validate_consequence_shape(item, index)
    if item["kind"] not in _CONSEQUENCES:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"consequences[{index}] is invalid"
        )
    if item["severity"] not in _SEVERITIES:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"consequences[{index}] is invalid"
        )
    rationale = item["rationale"]
    if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 280:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", f"consequences[{index}] is invalid"
        )
    return {
        "kind": item["kind"],
        "severity": item["severity"],
        "rationale": rationale.strip(),
    }


def _normalize_consequences(value: object) -> list[dict[str, str]]:
    consequences = value
    if not isinstance(consequences, list) or not 1 <= len(consequences) <= 16:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "consequences must contain 1-16 items"
        )
    normalized = [
        _normalize_consequence(item, index) for index, item in enumerate(consequences)
    ]
    return sorted(
        normalized,
        key=lambda item: (item["severity"], item["kind"], item["rationale"]),
    )


def _normalize_repair_declaration(repair: object) -> tuple[object, list[str]]:
    if (
        not isinstance(repair, dict)
        or set(repair) != {"candidate", "allowed_paths"}
        or not isinstance(repair["allowed_paths"], list)
        or not 1 <= len(repair["allowed_paths"]) <= 64
    ):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA",
            "repair must bind a candidate and 1-64 allowed paths",
        )
    allowed_paths = sorted(
        {_path(item, "repair.allowed_paths") for item in repair["allowed_paths"]}
    )
    if len(allowed_paths) != len(repair["allowed_paths"]):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "repair.allowed_paths must be unique"
        )
    return repair["candidate"], allowed_paths


def _validate_independent_recheck(independent: object) -> None:
    if not isinstance(independent, dict) or set(independent) != {
        "challenge_plan",
        "positive_receipt",
        "negative_receipt",
    }:
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "independent_recheck fields must be exact"
        )


def _validate_human_review(human: object) -> None:
    if (
        not isinstance(human, dict)
        or set(human) != {"required", "reviewer"}
        or human["required"] is not True
    ):
        raise RepairLoopError(
            "E_REPAIR_LOOP_SCHEMA", "human_review.required must remain true"
        )


def _manifest(root: Path, source: Path) -> dict[str, Any]:
    value, relative = _read_manifest(root, source)
    _validate_manifest_shape(value)
    oracle = _normalize_oracle(root, value["oracle"])
    issue = _normalize_issue(value["issue"])
    consequences = _normalize_consequences(value["consequences"])
    reproduction = _bound_failure_capsule(root, value["reproduction"])
    candidate, allowed_paths = _normalize_repair_declaration(value["repair"])
    independent = value["independent_recheck"]
    _validate_independent_recheck(independent)
    human = value["human_review"]
    _validate_human_review(human)
    return {
        "id": _id(value["id"], "id"),
        "oracle": oracle,
        "issue": issue,
        "consequences": consequences,
        "reproduction": reproduction,
        "repair": {
            "candidate": _candidate_patch(root, candidate, allowed_paths),
            "allowed_paths": allowed_paths,
        },
        "independent_recheck": {
            "challenge_plan": _bound_challenge(
                root, independent["challenge_plan"], oracle["contract_sha256"]
            ),
            "positive_receipt": _bound_e2e_receipt(
                root,
                independent["positive_receipt"],
                "independent_recheck.positive_receipt",
            ),
            "negative_receipt": _bound_e2e_receipt(
                root,
                independent["negative_receipt"],
                "independent_recheck.negative_receipt",
            ),
        },
        "human_review": {
            "required": True,
            "reviewer": _id(human["reviewer"], "human_review.reviewer"),
        },
        "source_path": relative,
        "source_sha256": _file_sha(_inside(root, relative, required=True)),
    }


def assess_repair_loop(
    root: Path, manifest_path: Path, out: Path | None = None
) -> dict[str, Any]:
    """Bind one failure, consequence assessment, candidate, and independent re-check packet."""
    workspace = Path(root).resolve()
    manifest = _manifest(workspace, manifest_path)
    core = {
        "schema": RECEIPT_SCHEMA,
        "marker": "REPAIR_LOOP_READY",
        **manifest,
        "authority": dict(AUTHORITY),
        "scope_limits": [
            "The consequence list is a human-authored risk assessment, not a prediction or severity guarantee.",
            "This receipt never runs the candidate, repairs code, calls a model, merges a change, or approves a decision.",
        ],
        "created_at": _now(),
    }
    receipt = {**core, "receipt_sha256": _sha(core)}
    default = (
        RECEIPT_DIR / f"{manifest['id']}-{receipt['receipt_sha256'][:12]}.json"
    ).as_posix()
    relative = _path(str(out) if out else default, "output")
    if not relative.startswith(RECEIPT_DIR.as_posix() + "/"):
        raise RepairLoopError(
            "E_REPAIR_LOOP_PATH", "output must be beneath .factory/repair-loops"
        )
    target = _inside(workspace, relative)
    if target.exists():
        raise RepairLoopError(
            "E_REPAIR_LOOP_EXISTS",
            "repair-loop receipt is immutable; choose a new output",
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(
                json.dumps(receipt, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            )
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return {**receipt, "path": relative}


def repair_loop_projection(root: Path) -> dict[str, Any]:
    """Project only structurally valid local repair packets for human review."""
    workspace, receipts, invalid = Path(root).resolve(), [], []
    directory = workspace / RECEIPT_DIR
    if directory.is_dir():
        for path in sorted(directory.glob("*.json"))[:500]:
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                core = {key: value[key] for key in value if key != "receipt_sha256"}
                if value.get("schema") != RECEIPT_SCHEMA or value.get(
                    "receipt_sha256"
                ) != _sha(core):
                    raise ValueError("invalid receipt")
                receipts.append(
                    {
                        "id": value["id"],
                        "path": path.relative_to(workspace).as_posix(),
                        "receipt_sha256": value["receipt_sha256"],
                        "failure_code": value["issue"]["failure_code"],
                        "consequence_count": len(value["consequences"]),
                        "highest_severity": max(
                            (item["severity"] for item in value["consequences"]),
                            key=_SEVERITY_RANK.index,
                        ),
                        "reviewer": value["human_review"]["reviewer"],
                        "oracle_contract_sha256": value["oracle"]["contract_sha256"],
                    }
                )
            except (
                OSError,
                UnicodeDecodeError,
                json.JSONDecodeError,
                KeyError,
                TypeError,
                ValueError,
            ):
                invalid.append(path.relative_to(workspace).as_posix())
    receipts.sort(key=lambda item: (item["id"], item["receipt_sha256"]))
    return {
        "schema": PROJECTION_SCHEMA,
        "marker": "REPAIR_LOOP_READ_ONLY",
        "receipt_count": len(receipts),
        "invalid_count": len(invalid),
        "latest": receipts[-1] if receipts else None,
        "receipts": receipts[-50:],
        "invalid": invalid[:100],
        "authority": dict(AUTHORITY),
        "claim_boundary": "Read-only local repair-loop facts. No repair, model, provider, approval, merge, release, or external communication action ran.",
    }


def repair_loop_template() -> dict[str, Any]:
    """Return a secret-free proof-gated repair-loop manifest template."""
    return {
        "schema": "factory.repair-loop-template.v1",
        "manifest_schema": MANIFEST_SCHEMA,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Template only. It does not diagnose a real issue, run a repair, or approve a change.",
        "manifest": {
            "schema": MANIFEST_SCHEMA,
            "id": "replace-with-repair-loop-id",
            "oracle": {
                "contract_path": ".factory/oracles/contracts/current.json",
                "contract_sha256": "replace-with-lowercase-sha256",
            },
            "issue": {
                "failure_code": "E_REPLACE_WITH_EXACT_FAILURE",
                "summary": "replace-with-observed-symptom",
                "affected_obligations": ["replace-with-obligation-id"],
            },
            "consequences": [
                {
                    "kind": "user_experience",
                    "severity": "medium",
                    "rationale": "replace-with-human-reviewed-consequence",
                }
            ],
            "reproduction": {
                "path": ".factory/e2e/observed-failure.json",
                "sha256": "replace-with-lowercase-sha256",
            },
            "repair": {
                "candidate": {
                    "path": ".factory/repair-candidates/candidate.patch",
                    "sha256": "replace-with-lowercase-sha256",
                },
                "allowed_paths": ["src"],
            },
            "independent_recheck": {
                "challenge_plan": {
                    "path": ".factory/oracles/challenges/current.json",
                    "sha256": "replace-with-lowercase-sha256",
                },
                "positive_receipt": {
                    "path": ".factory/proofs/positive.json",
                    "sha256": "replace-with-lowercase-sha256",
                },
                "negative_receipt": {
                    "path": ".factory/proofs/negative.json",
                    "sha256": "replace-with-lowercase-sha256",
                },
            },
            "human_review": {
                "required": True,
                "reviewer": "replace-with-named-reviewer",
            },
        },
    }


def checked_expectations(root: Path, oracle: Path, pin: str) -> dict:
    """Read only human-confirmed expected values sealed into the caller's pinned intent."""
    verified = verify_oracle_contract(root, oracle)
    contract = verified.get("contract", {})
    if not verified["ok"] or not pin or contract["contract_sha256"] != pin:
        raise ValueError(
            "Repair requires the original verified Oracle contract digest."
        )
    source = next(
        (
            s
            for s in contract["sources"]
            if s["id"] == "expected-results" and s["origin"] == "human_confirmed"
        ),
        None,
    )
    if source is None:
        raise ValueError(
            "Bind a human-confirmed expected-results JSON source in the Oracle contract."
        )
    with _inside(root, source["path"], required=True).open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != source["sha256"]:
        raise ValueError("Expected results exceed the limit or changed after sealing.")
    values = json.loads(raw)
    if not isinstance(values, dict):
        raise ValueError("Expected results must map test IDs to expected values.")
    return {
        "values": values,
        "scope": contract["scope_paths"],
        "source_sha256": source["sha256"],
    }


def _compound_assertion(source, stmt, call, indent, end):
    """Keep an existing type or truth assertion and evaluate the call only once."""

    if not isinstance(stmt, ast.Assert):
        raise ValueError("Select a direct call or assertion.")
    expression = stmt.test
    is_type = (
        isinstance(expression, ast.Call)
        and getattr(expression.func, "id", None) == "isinstance"
        and len(expression.args) == 2
        and expression.args[0] is call
    )
    if expression is not call and not is_type:
        raise ValueError("Repair supports direct truth and type assertions.")
    name = "_factory_observed"
    if name in source:
        raise ValueError("Reserved result variable is already used.")
    text = ast.get_source_segment(source, stmt)
    fragment = ast.get_source_segment(source, call)
    if text.count(fragment) != 1:
        raise ValueError("Ambiguous assertion source.")
    return (
        name,
        f"{indent}{name} = {fragment}{end}{indent}{text.replace(fragment, name, 1)}{end}",
    )


def _repair_activation(activation, marker):
    proof = _hash(activation.get("receipt_sha256"), "activation digest")
    _hash(activation.get("proof_receipt_sha256"), "underlying proof digest")
    if (
        activation.get("schema") != "factory.first-proof.v1"
        or activation.get("marker") != marker
        or activation.get("demo") is not False
        or proof
        != compat_sha({k: v for k, v in activation.items() if k != "receipt_sha256"})
    ):
        raise ValueError("Repair requires an intact, matching First Proof activation.")
    return proof


def _repair_file_digest(root, relative):
    target = _inside(root, relative, required=True)
    if target != root / relative or target.stat().st_size > MAX_BYTES:
        raise ValueError("Repair requires a bounded, regular workspace file.")
    return _file_sha(target)


def _repair_rehearsal(candidate):
    control = candidate["negative_control"]
    core = {k: v for k, v in control.items() if k != "receipt_sha256"}
    if (
        core.get("module_sha256") != candidate["module_sha256"]
        or core.get("test_sha256") != candidate["after_sha256"]
        or core.get("subject_sha256") != candidate["subject_sha256"]
        or core.get("before_proof") != candidate["before_proof"]
        or core.get("after_proof") != candidate["after_proof"]
        or core.get("current", {}).get("outcome") != "passed"
        or core.get("exact_mutation", {}).get("outcome") != "assertion_failed"
        or control.get("receipt_sha256") != _sha(core)
    ):
        raise ValueError(
            "Repair rehearsal is not bound to the original subject and candidate."
        )
    return control["receipt_sha256"]


def _pinned_repair(path, expected, intent_pin):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("The prior repair receipt exceeds 1 MiB.")
    data = json.loads(raw)
    receipt = data.pop("receipt_sha256")
    if (
        receipt != expected
        or compat_sha(data) != expected
        or data["schema"] != "factory.check.v1"
    ):
        raise ValueError("Pin the original check receipt digest.")
    candidate = data["repair"]
    if (
        candidate["state"] != "ACCEPTED_CANDIDATE"
        or candidate["contract_sha256"] != intent_pin
    ):
        raise ValueError(
            "Repair or approved intent differs from the original proposal."
        )
    return candidate


def previous_repair(root, path, expected, intent_pin):
    """Recover a pinned proposal only after its exact test bytes have been applied."""
    candidate = _pinned_repair(path, expected, intent_pin)
    test = candidate["test_path"]
    if (
        _repair_file_digest(root, _path(test, "applied test"))
        != candidate["after_sha256"]
    ):
        raise ValueError("Applied test does not match the original proposal.")
    if not candidate["nodeid"].startswith(test + "::"):
        raise ValueError("Candidate is not bound to the repaired test.")
    if not {"module_path", "module_sha256", "negative_control"} <= candidate.keys():
        raise ValueError(
            "Recreate the repair candidate with a sealed assertion replay."
        )
    module = _path(candidate["module_path"], "tested module")
    if (
        _repair_file_digest(root, module) != candidate["module_sha256"]
        or hashlib.sha256(candidate["patch"].encode()).hexdigest()
        != candidate["patch_sha256"]
    ):
        raise ValueError(
            "Tested module or repair patch differs from the original proposal."
        )
    _repair_rehearsal(candidate)
    return candidate


def verified_regression(candidate, activation):
    """Bind a fresh caught mutation to the rehearsed repair and its original subject."""
    proof = _repair_activation(activation, "TEST_CAUGHT_BREAK")
    subject = activation["subject"]
    if (
        _sha(subject) != candidate["subject_sha256"]
        or subject.get("test") != candidate["nodeid"]
        or subject.get("function", "").rpartition(":")[0] != candidate["module_path"]
        or proof in {candidate["before_proof"], candidate["after_proof"]}
    ):
        raise ValueError(
            "Regression proof, test, interpreter, module or mutation drifted."
        )
    return {
        "state": "VERIFIED",
        "patch_sha256": candidate["patch_sha256"],
        "test_sha256": candidate["after_sha256"],
        "module_sha256": candidate["module_sha256"],
        "proof_sha256": proof,
        "rehearsal_sha256": _repair_rehearsal(candidate),
        "contract_sha256": candidate["contract_sha256"],
    }


def _repair_assertion(source, name, function, expected):
    """Strengthen one unambiguous direct call, without repeating it or learning from output."""

    nodes = [
        n
        for n in ast.parse(source).body
        if isinstance(n, ast.FunctionDef) and n.name == name
    ]
    if len(nodes) != 1:
        raise ValueError("Repair requires one top-level Python test.")
    calls = [
        n
        for n in ast.walk(nodes[0])
        if isinstance(n, ast.Call) and getattr(n.func, "id", None) == function
    ]
    if len(calls) != 1:
        raise ValueError(
            "Repair requires exactly one direct call to the tested function."
        )
    call = calls[0]
    stmt = next(
        (
            n
            for n in nodes[0].body
            if isinstance(n, (ast.Expr, ast.Assign, ast.Assert)) and call in ast.walk(n)
        ),
        None,
    )
    if stmt is None or stmt.lineno != stmt.end_lineno:
        raise ValueError("Use an isolated single-line call, assignment or assertion.")
    if not isinstance(stmt, ast.Assert) and stmt.value is not call:
        raise ValueError("Select a direct function call.")
    lines = source.splitlines(keepends=True)
    line = lines[stmt.lineno - 1]
    if line.strip() != ast.get_source_segment(source, stmt):
        raise ValueError("Repair needs an isolated statement without trailing code.")
    indent = line[: len(line) - len(line.lstrip())]
    end = "\r\n" if line.endswith("\r\n") else "\n"
    if isinstance(stmt, ast.Assert):
        expression, keep = _compound_assertion(source, stmt, call, indent, end)
    elif isinstance(stmt, ast.Assign):
        if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
            raise ValueError("Repair supports a single local result variable.")
        expression = stmt.targets[0].id
        keep = line.rstrip("\r\n") + end
    else:
        expression = ast.get_source_segment(source, call)
        keep = ""
    operator = "is" if type(expected) is bool else "=="
    lines[stmt.lineno - 1] = (
        f"{keep}{indent}assert {expression} {operator} {expected!r}{end}"
    )
    return "".join(lines)


def _repair_target(subject, intent):
    test = subject["test"]
    filename, separator, name = test.partition("::")
    module, _, function = subject["function"].rpartition(":")
    binding = intent["values"].get(test, {})
    if (
        not separator
        or binding.get("function") != subject["function"]
        or type(binding.get("expected")) not in (bool, int, str)
    ):
        raise ValueError(
            "Provide a sealed Boolean, integer or string expectation for this test and function."
        )
    if not all(_in_repair_scope(p, intent["scope"]) for p in (module, filename)):
        raise ValueError("The tested file or test is outside the approved scope.")
    return (
        _path(filename, "test"),
        name,
        _path(module, "tested module"),
        function,
        binding["expected"],
    )


def assertion_candidate(root, copied, subject, intent):
    """Materialize one test-only patch inside an expendable copy."""
    import difflib

    relative, name, module, function, expected = _repair_target(subject, intent)
    module_digest = _repair_file_digest(root, module)
    if _repair_file_digest(copied, module) != module_digest:
        raise ValueError("Tested module changed during repair capture.")
    path = _inside(copied, relative, required=True)
    if (
        path != copied / relative
        or path.suffix != ".py"
        or path.stat().st_size > MAX_BYTES
    ):
        raise ValueError("Repair needs a regular bounded Python test.")
    original = path.read_bytes()
    if hashlib.sha256(original).hexdigest() != _repair_file_digest(root, relative):
        raise ValueError("Test changed during repair capture.")
    source = original.decode("utf8")
    candidate = _repair_assertion(source, name, function, expected)
    patch = "".join(
        difflib.unified_diff(
            source.splitlines(True),
            candidate.splitlines(True),
            fromfile="a/" + relative,
            tofile="b/" + relative,
        )
    )
    if not source.endswith("\n") or len(patch.encode()) > 65536:
        raise ValueError("Use a newline-terminated test and a patch under 64 KiB.")
    path.write_bytes(candidate.encode())
    return {
        "patch": patch,
        "test_path": relative,
        "module_path": module,
        "module_sha256": module_digest,
        "before_sha256": hashlib.sha256(original).hexdigest(),
        "after_sha256": _file_sha(path),
        "patch_sha256": hashlib.sha256(patch.encode()).hexdigest(),
    }


def _repair_mutant(path, function, mutation):
    from .e2e_proof import _first_proof_function, first_proof_apply_site

    cache = {}
    target = _first_proof_function(path, function, cache)
    if not target:
        raise ValueError("Cannot reconstruct the original First Proof mutation.")
    fn, sites = target
    expected = mutation["original"], mutation["broken"]
    matches = []
    for site in sites:
        if site["line"] == mutation["line"]:
            original, broken, source = first_proof_apply_site(cache[path][0], fn, site)
            if (original, broken) == expected:
                matches.append(source)
    if len(matches) != 1:
        raise ValueError(
            "Cannot uniquely reconstruct the original First Proof mutation."
        )
    return matches[0].encode()


def _repair_candidate_files(workspace, candidate):
    if (
        _repair_file_digest(workspace, candidate["test_path"])
        != candidate["after_sha256"]
        or _repair_file_digest(workspace, candidate["module_path"])
        != candidate["module_sha256"]
    ):
        raise ValueError("Candidate test or module bytes changed during re-proof.")


def _repair_control(copied, subject, candidate, deadline, before, after):
    from .live_feedback import _INCIDENT_RUNNER, _incident_run_copy
    from time import monotonic

    if deadline <= monotonic():
        raise ValueError("Repair re-proof deadline exhausted.")
    module, _, function = subject["function"].rpartition(":")
    interpreter = subject["interpreter"]
    if module != candidate["module_path"] or not Path(interpreter).is_absolute():
        raise ValueError("Repair must replay the bound module and interpreter.")
    mutant = _repair_mutant(copied / module, function, subject["mutation"])
    control = {
        "affected_file": module,
        "test_nodeid": subject["test"],
        "changed_function": function,
    }
    with tempfile.TemporaryDirectory(prefix="cf-repair-control-") as folder:
        scratch = Path(folder).resolve()
        altered = scratch / "altered"
        _first_proof_copy(copied, altered)
        _repair_candidate_files(altered, candidate)
        (altered / module).write_bytes(mutant)
        runner = scratch / "runner.py"
        runner.write_text(_INCIDENT_RUNNER, encoding="utf-8")
        try:
            results = {
                side: _incident_run_copy(
                    interpreter,
                    runner,
                    workspace,
                    scratch / f"{side}.json",
                    control,
                    deadline,
                    expected_error=side == "exact_mutation",
                )
                for side, workspace in (
                    ("current", copied),
                    ("exact_mutation", altered),
                )
            }
        except ValueError as exc:
            raise ValueError(
                "The repaired assertion did not catch the original mutation in replay."
            ) from exc
    core = {
        "subject_sha256": _sha(subject),
        "before_proof": before,
        "after_proof": after,
        "test_sha256": candidate["after_sha256"],
        "module_sha256": candidate["module_sha256"],
        "mutant_sha256": hashlib.sha256(mutant).hexdigest(),
        **results,
    }
    return {**core, "receipt_sha256": _sha(core)}


def verify_assertion_candidate(original, rerun, candidate, copied, *, deadline):
    """Accept a test-only candidate after its same mutation fails by assertion."""
    before = _repair_activation(original, "HOLLOW_TEST_DETECTED")
    after = _repair_activation(rerun, "TEST_CAUGHT_BREAK")
    subject = original["subject"]
    if (
        subject != rerun["subject"]
        or before == after
        or subject["test"].partition("::")[0] != candidate["test_path"]
        or subject["function"].rpartition(":")[0] != candidate["module_path"]
    ):
        raise ValueError(
            "Re-proof changed test, interpreter or mutation. No repair accepted."
        )
    if (
        hashlib.sha256(candidate["patch"].encode()).hexdigest()
        != candidate["patch_sha256"]
    ):
        raise ValueError("Repair patch does not match the rehearsal candidate.")
    _repair_candidate_files(copied, candidate)
    control = _repair_control(copied, subject, candidate, deadline, before, after)
    _repair_candidate_files(copied, candidate)
    return {
        **candidate,
        "state": "ACCEPTED_CANDIDATE",
        "before_proof": before,
        "nodeid": subject["test"],
        "subject_sha256": _sha(subject),
        "after_proof": after,
        "negative_control": control,
        "attempts": 1,
        "applied": False,
        "merge": False,
    }


def _module_imported(tree, module):
    names = list(ast.walk(tree))
    imports = [
        n
        for n in tree.body
        if isinstance(n, ast.Import)
        and any(a.name == module and a.asname is None for a in n.names)
    ]
    return len(imports) == 1 and not any(_rebinds(n, module) for n in names)


def _rebinds(node, name):
    if isinstance(node, ast.Name):
        return node.id == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.Attribute):
        return (
            isinstance(node.value, ast.Name)
            and node.value.id == name
            and not isinstance(node.ctx, ast.Load)
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id in {"setattr", "delattr"} and node.args:
            target = node.args[0]
            return isinstance(target, ast.Name) and target.id == name
    if isinstance(node, ast.alias):
        return node.name == "*" or node.asname == name
    if isinstance(node, ast.ImportFrom):
        return any(a.name == name for a in node.names)
    return name in (
        getattr(node, "name", None),
        getattr(node, "arg", None),
        getattr(node, "rest", None),
    )


# Rules whose fix is a mechanical rewrite of the flagged node. Every other
# rule keeps its text hint because the right fix needs a person's judgment.
_FIXABLE_RULES = frozenset(
    ("SECURITY_UNSAFE_YAML", "SECURITY_SHELL_COMMAND", "QUALITY_BARE_EXCEPT")
)
# Shell builtins (POSIX and cmd.exe) and Windows .cmd launchers stop working
# without shell=True, so their commands keep the shell.
_SHELL_BUILTINS = frozenset(
    "cd echo set export source alias type exit dir cls copy del move ren rd md "
    "mkdir rmdir ver vol title date time path start pushd popd call ulimit umask "
    "read eval exec true false test command unset trap wait printf pwd hash getopts "
    "shift times jobs fg bg kill return break continue umask builtin enable help "
    "sh bash dash zsh ksh fish cmd cmd.exe powershell powershell.exe pwsh pwsh.exe "
    "npm npx yarn pnpm mvn gradle code".split()
)
# A command is rewritten only when it is plain words: a program name, then
# arguments made of these ASCII characters, separated by single spaces.
_PLAIN_COMMAND = re.compile(r"[A-Za-z][A-Za-z0-9_.+/-]*( [A-Za-z0-9_.,:+/=@-]+)*")
# yaml loaders whose replacement by safe_load is the intended security fix.
_REPLACEABLE_LOADERS = frozenset(
    "Loader FullLoader UnsafeLoader SafeLoader CLoader CFullLoader CUnsafeLoader "
    "CSafeLoader".split()
)


def safe_fix_source(source: str, findings: list[dict]) -> tuple[str, list[dict]]:
    """Apply the mechanical fixes for these findings; return the source and the rows fixed.

    A finding is fixed only when its line and column still point at the
    flagged node and the rewrite is behaviour-preserving apart from the risk.
    The result must parse, or the source comes back unchanged.
    """

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source, []
    nodes = {
        (type(node), node.lineno, node.col_offset): node
        for node in ast.walk(tree)
        if isinstance(node, (ast.Call, ast.ExceptHandler))
    }
    encoded = source.encode("utf-8")
    starts = [0]
    for line in encoded.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    rules = _eligible_fix_rules(tree)
    edits, applied = [], []
    for finding in findings:
        if finding.get("code") not in rules:
            continue
        if edit := _finding_edit(source, encoded, nodes, starts, finding):
            edits.append(edit)
            applied.append(finding)
    fixed = _splice_edits(encoded, edits)
    try:
        ast.parse(fixed or "(")
    except SyntaxError:
        return source, []
    return fixed, applied


def _eligible_fix_rules(tree):
    rules = {
        rule
        for rule, module in (
            ("SECURITY_UNSAFE_YAML", "yaml"),
            ("SECURITY_SHELL_COMMAND", "subprocess"),
        )
        if _module_imported(tree, module)
    }
    if not any(
        _rebinds(node, "Exception")
        or isinstance(node, ast.alias)
        and node.name.split(".")[0] == "Exception"
        for node in ast.walk(tree)
    ):
        rules.add("QUALITY_BARE_EXCEPT")
    return rules


def _finding_edit(source, encoded, nodes, starts, finding):
    code, line, column = (finding.get(k) for k in ("code", "line", "column"))
    if code not in _FIXABLE_RULES or type(line) is not int or line < 1:
        return None
    if line >= len(starts) or type(column) is not int or column < 0:
        return None
    if code == "QUALITY_BARE_EXCEPT":
        handler = nodes.get((ast.ExceptHandler, line, column))
        start = starts[line - 1] + column + len(b"except")
        if handler is None or handler.type is not None:
            return None
        return (
            (start, start, b" Exception")
            if encoded[start - 6 : start] == b"except"
            else None
        )
    call = nodes.get((ast.Call, line, column))
    if call is None or call.end_lineno != line:
        return None
    build = _yaml_fix if code == "SECURITY_UNSAFE_YAML" else _shell_fix
    text = build(source, call)
    if text is None:
        return None
    start = starts[call.lineno - 1] + call.col_offset
    return (start, starts[call.end_lineno - 1] + call.end_col_offset, text.encode())


def _yaml_fix(source, call):
    func = call.func
    if (
        not isinstance(func, ast.Attribute)
        or func.attr != "load"
        or len(call.args) != 1
        or not isinstance(call.args[0], ast.Name)
        or len(call.keywords) > 1
    ):
        return None
    # Only the yaml module: other loaders (such as ruamel's YAML().load) have no safe_load.
    if not (isinstance(func.value, ast.Name) and func.value.id == "yaml"):
        return None
    if not all(_replaceable_loader(keyword) for keyword in call.keywords):
        return None
    return f"yaml.safe_load({ast.get_source_segment(source, call.args[0])})"


def _replaceable_loader(keyword) -> bool:
    value = keyword.value
    return (
        keyword.arg == "Loader"
        and isinstance(value, ast.Attribute)
        and isinstance(value.value, ast.Name)
        and value.value.id == "yaml"
        and value.attr in _REPLACEABLE_LOADERS
    )


def _shell_fix(source, call):
    func = call.func
    if not (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "subprocess"
        and func.attr == "run"
        and len(call.args) == 1
    ):
        return None
    shell = [k for k in call.keywords if k.arg == "shell"]
    kept = [k for k in call.keywords if k.arg != "shell"]
    if len(shell) != 1 or not _is_true(shell[0].value):
        return None
    if any(
        keyword.arg
        not in {"check", "timeout", "capture_output", "text", "encoding", "errors"}
        for keyword in kept
    ):
        return None
    command = call.args[0]
    if isinstance(command, ast.List) and len(command.elts) == 1 and not kept:
        element = command.elts[0]
        if _literal_program(element):
            return f"subprocess.run({ast.get_source_segment(source, command)}, shell=False)"
        return None
    if not (isinstance(command, ast.Constant) and isinstance(command.value, str)):
        return None
    if not _PLAIN_COMMAND.fullmatch(command.value):
        return None
    argv = command.value.split(" ")
    if not _program_name(argv[0]):
        return None
    parts = [repr(argv)] + [ast.get_source_segment(source, k) for k in kept]
    return f"subprocess.run({', '.join(parts)})"


def _program_name(value):
    return (
        re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,39}", value)
        and value.lower() not in _SHELL_BUILTINS
        and not value.lower().endswith((".cmd", ".bat", ".ps1"))
    )


def _literal_program(node):
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and _program_name(node.value)
    )


def _is_true(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _splice_edits(encoded: bytes, edits: list) -> str | None:
    pieces, cursor = [], 0
    for start, end, text in sorted(edits):
        if start < cursor:
            return None
        pieces += [encoded[cursor:start], text]
        cursor = end
    return b"".join(pieces + [encoded[cursor:]]).decode("utf-8")


def _line_fixes(raw: bytes, rows: list[dict]) -> list[dict]:
    """Parse once per file. A line with competing suggestions stays untouched."""

    def lines(data: bytes) -> list[str]:
        return [
            line.rstrip(b"\r\n").decode("utf-8-sig")
            for line in data.splitlines(keepends=True)
        ]

    try:
        source = raw.decode("utf-8-sig")
    except UnicodeError:
        return []
    counts = Counter(r["line"] for r in rows if type(r.get("line")) is int)
    unique = [r for r in rows if type(r.get("line")) is int and counts[r["line"]] == 1]
    fixed, applied = safe_fix_source(source, unique)
    before, after = lines(raw), lines(fixed.encode("utf-8"))
    if len(before) != len(after):
        return []
    changed = {i for i, (a, b) in enumerate(zip(before, after), 1) if a != b}
    if changed != {row["line"] for row in applied}:
        return []
    return [
        dict(
            line=r["line"],
            rule=r["code"],
            fid=r.get("finding_id"),
            old=before[r["line"] - 1],
            new=after[r["line"] - 1],
        )
        for r in applied
    ]


_LAUNCH_RLS = "LAUNCH-RLS-001"
_LAUNCH_ENV = "LAUNCH-ENV-003"
_LAUNCH_KEY = "LAUNCH-KEY-002"
_LAUNCH_GUIDANCE = (
    "Move the value to a server-only variable, read it in a server function, "
    "remove the browser reference and rotate the key. No automatic key edits."
)


def _migration_preview(root, tables, stamp, journal):
    if not re.fullmatch(r"[0-9]{14}", stamp):
        raise ValueError("Expected a 14-digit UTC migration timestamp.")
    name = f"supabase/migrations/{stamp}_factory_enable_rls.sql"
    directory = journal._review_target(root, name).parent
    if any(p.name[:14] >= stamp for p in directory.glob("*.sql")):
        raise ValueError(
            "Migration order or timestamp conflict. Review migrations and retry."
        )
    statements = []
    for table in sorted(tables):
        if not re.fullmatch(r"public\.[A-Za-z_][A-Za-z0-9_]{0,62}", table):
            raise ValueError("Review the table identifier manually.")
        # Quoted lower-case identifiers can also be reserved words.
        statements.append(
            f'alter table public."{table[7:]}" enable row level security;\n'
        )
    return dict(
        rule=_LAUNCH_RLS,
        path=name,
        new="".join(statements),
        before_sha256=None,
        guidance="Without access policies the app cannot read or write these tables. Add and test policies before applying the migration to a database.",
    )


def _ignore_previews(root, names, journal):
    """Anchor each rule next to its env file so nested negations cannot win."""
    groups = {}
    for name in sorted(names):
        if not re.fullmatch(
            r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*\.env(?:[._-][a-zA-Z0-9_][a-zA-Z0-9_.-]*)?",
            name,
        ):
            raise ValueError("Review the environment filename manually.")
        target = Path(name).with_name(".gitignore").as_posix()
        groups.setdefault(target, []).append(name)
    return [
        _ignore_preview(root, path, group, journal) for path, group in groups.items()
    ]


def _ignore_preview(root, path, names, journal):
    raw = journal._read_current(root, path)
    data = raw or b""
    if b"\0" in data or len(data) > 1048576:
        raise ValueError("Review .gitignore manually.")
    data.decode("utf-8-sig")
    newline = "\r\n" if b"\r\n" in data else "\n"
    addition = newline if data and not data.endswith(b"\n") else ""
    guidance = [
        "If already tracked, run the applicable command yourself. Then rotate any key already pushed."
    ]
    for name in names:
        addition += f"/{Path(name).name}{newline}"
        guidance.append(f"git rm --cached -- {name}")
    return dict(
        rule=_LAUNCH_ENV,
        path=path,
        new=addition,
        before_sha256=journal._edit_digest(raw),
        guidance="\n".join(guidance),
    )


def _launch_targets(checks, rows):
    status = checks.get("launch") or {}
    if (
        status.get("state") != "OK"
        or status.get("finding_count") != len(rows)
        or len(rows) > 128
    ):
        return None
    return (
        {r.get("table", "") for r in rows if r["rule_id"] == _LAUNCH_RLS},
        {
            r.get("path", "")
            for r in rows
            if r["rule_id"] == _LAUNCH_ENV and not r.get("already_ignored")
        },
    )


def launch_repairs(root, result, journal, *, stamp=None):
    """Plan only bounded local file additions. Never echo detector text or env values."""
    from datetime import datetime, timezone

    checks = result.get("fast_checks") or {}
    rows = [r for r in checks.get("findings", ()) if r.get("source") == "launch"]
    if not rows:
        return []
    plan = (
        [dict(rule=_LAUNCH_KEY, guidance=_LAUNCH_GUIDANCE)]
        if any(r["rule_id"] == _LAUNCH_KEY for r in rows)
        else []
    )
    if any(row.get("tracked") for row in rows):
        plan.append(
            dict(
                rule=_LAUNCH_ENV,
                guidance="Untrack the affected environment files with git rm --cached before committing. Keep them ignored and rotate any exposed keys.",
            )
        )
    targets = _launch_targets(checks, rows)
    if targets is None:
        return [
            *plan,
            dict(
                guidance="Launch review incomplete or too large. Review manually before editing."
            ),
        ]
    tables, names = targets
    edits = []
    try:
        if tables:
            edits.append(
                _migration_preview(
                    root,
                    tables,
                    stamp or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"),
                    journal,
                )
            )
        if names:
            edits.extend(_ignore_previews(root, names, journal))
    except (ValueError, OSError):
        return [
            *plan,
            dict(
                guidance="Cannot safely prepare these files. Check names, links and migration order manually."
            ),
        ]
    return [*plan, *edits]


def review_launch(root, result, journal):
    """Display only the exact additions and fixed, operator-facing guidance."""
    plan = launch_repairs(root, result, journal)
    for item in plan:
        print(item["guidance"])
        if "new" in item:
            print(f"@@ {item['path']} (add) @@")
            for line in item["new"].splitlines():
                print("+", line)
    return [item for item in plan if "new" in item]


def launch_writes(root, edits, journal):
    """Re-evaluate affected rules after consent, then use the shared edit journal."""
    if not edits:
        return []
    from .security_sensors import fast_checks

    section = getattr(fast_checks, "_launch_section", None)
    if not section:
        raise ValueError(
            "Launch detector unavailable. Update Code Factory before applying."
        )
    status, rows = section(root)
    stamp = next(
        (Path(e["path"]).name[:14] for e in edits if e["rule"] == _LAUNCH_RLS), None
    )
    plan = launch_repairs(
        root,
        {"fast_checks": {"findings": rows, "launch": status}},
        journal,
        stamp=stamp,
    )
    if edits != [item for item in plan if "new" in item]:
        raise ValueError("Launch findings changed after preview. Rerun the scan.")
    writes = []
    for edit in edits:
        path = edit["path"]
        raw = journal._read_current(root, path)
        if journal._edit_digest(raw) != edit["before_sha256"]:
            raise ValueError("Launch destination changed after preview.")
        writes.append((path, raw, (raw or b"") + edit["new"].encode("utf8")))
    return writes


def show_launch_recheck(before, after):
    """Count disappeared signals only after complete checks on both sides."""

    def signals(result):
        checks = result.get("fast_checks") or {}
        status = checks.get("launch") or {}
        rows = Counter(
            (r["rule_id"], r.get("table") if r["rule_id"] == _LAUNCH_RLS else r["path"])
            for r in checks.get("findings", ())
            if r.get("source") == "launch"
        )
        return rows, status.get("state") == "OK" and status.get("finding_count") == sum(
            rows.values()
        )

    old, valid = signals(before)
    if not old:
        return
    current, complete = signals(after)
    if not (valid and complete):
        print("Launch Check incomplete. Finding clearance unverified.")
        return
    cleared = sum((old - current).values())
    print(
        f"Launch Check · {cleared} of {sum(old.values())} previous findings cleared · {sum(current.values())} currently reported. Local files only."
    )


def _review_lane(name, row):
    """Separate limited scope from a failed check and never score unobserved work."""
    if name == "correctness":
        return "checked" if row.get("state") == "TEST_CAUGHT_BREAK" else "attention"
    if name == "ux":
        return "checked" if row["stages"]["prestige"] == "passed" else "attention"
    if row.get("state") != "PASS":
        return "attention"
    if row["lane"] == "scan" and (
        row.get("complete") is not True or row.get("full_scan_state") != "PASS"
    ):
        return "limited"
    return "checked"


def _time_signal(report):
    if report.get("timed_out_lane") and report.get("verdict") in (
        "BLOCK",
        "INCOMPLETE",
    ):
        return "attention"
    if report["elapsed_ms"] > report["budget_seconds"] * 1000:
        return "attention"
    if report.get("scope") == "staged" and report["elapsed_ms"] > 10_000:
        return "limited"
    return "checked"


def _review_evidence(report, name, lanes):
    indices = [
        i
        for i, row in enumerate(report["lanes"])
        if row.get("lane") in lanes
        and (name != "ux" or "prestige" in row.get("stages", {}))
    ]
    states = [_review_lane(name, report["lanes"][i]) for i in indices]
    if name == "performance":
        states.append(_time_signal(report))
    return dict(
        state=next(
            (s for s in ("attention", "limited", "checked") if s in states),
            "unmeasured",
        ),
        lane_indices=indices,
    )


def _assembly_repair(row):
    build = row.get("build", {})
    if build.get("reason") == "spec":
        return "specline"
    if build.get("paused_at") == "decision_goldens":
        return "hsf"
    gaps = {name.partition(":")[0] for name in row.get("missing", [])}
    gaps.update(
        name for name, status in row.get("stages", {}).items() if status != "passed"
    )
    gaps.update(
        stage.get("module")
        for stage in build.get("stages", [])
        if stage.get("status") not in ("ok", "skipped")
    )
    return next(
        (name for name in ("specline", "forgeline", "hsf", "prestige") if name in gaps),
        "assembly",
    )


def _static_repair(scan, pattern_status):
    if scan.get("database_dialect_required"):
        return "database_dialect"
    if scan.get("worker_coverage") and scan.get("static_state") in (
        "CLEAN",
        "NO_SOURCES",
    ):
        return "polyglot"
    static_ok = scan.get("static_state") == "CLEAN" or scan.get("database_note")
    if static_ok and scan.get("complete") is True:
        policy = scan.get("file_policy", {})
        if policy.get("leads") or policy.get("gaps"):
            return "file_policy"
        if scan.get("leads") or pattern_status(scan) == "incomplete":
            return "patterns"
        if not scan.get("omitted") and set(policy.get("counts", {})) - {"python_lane"}:
            return "mixed_scope"
    return "static"


def _security_repair(report, blocked, pattern_status):
    if "red_team" in blocked:
        return "red_team"
    gaps = report.get("security_controls", {}).get("missing_required", [])
    # The PR stops at this prerequisite. Other required lanes haven't run yet.
    if "red_team" in gaps:
        return "red_team_missing"
    workers = blocked.get("scan", {}).get("workers")
    if workers:
        return "worker_review" if workers == "review_required" else "workers"
    if blocked.get("dependencies", {}).get("uncovered_manifests"):
        return "dependency_scope"
    if gaps:
        return gaps[0]
    if "dependencies" in blocked:
        return "dependencies"
    return _static_repair(blocked.get("scan", {}), pattern_status)


def _review_repair(report, priority, pattern_status):
    """Select a fixed hint without relaying lane details to Live."""
    # Later missions blocked behind a checkpoint have no diagnosis of their own.
    blocked = {
        r["lane"]: r for r in reversed(report["lanes"]) if r.get("state") != "PASS"
    }
    if priority == "security":
        return _security_repair(report, blocked, pattern_status)
    if (
        priority == "performance"
        and report.get("scope") == "staged"
        and report.get("timed_out_lane") == "scan"
    ):
        return "staged_latency"
    if priority == "ux":
        return "prestige"
    if priority == "reliability":
        for key in ("agent_policy", "janitor", "journey", "appforge"):
            if key in blocked:
                return key
        return _assembly_repair(blocked.get("assembly", {}))
    return None


def _review_check(report, live_activity, pattern_status):
    """Read existing lane results once per dimension without changing admission."""
    lenses = {
        name: _review_evidence(report, name, lanes)
        for name, lanes in (
            ("security", ("scan", "dependencies", "red_team")),
            ("correctness", ("first-proof",)),
            ("ux", ("assembly",)),
            (
                "reliability",
                ("agent_policy", "janitor", "journey", "assembly", "appforge"),
            ),
            ("performance", ()),
        )
    }
    priority = next((k for k, v in lenses.items() if v["state"] == "attention"), None)
    if report.get("security_controls", {}).get("missing_required"):
        priority = "security"
        lenses["security"]["state"] = "attention"
    if not priority:
        priority = "inspect" if report["verdict"] != "PASS" else "continue"
    repair = (
        "snapshot_changed"
        if report.get("snapshot_changed")
        else _review_repair(report, priority, pattern_status)
    )
    return dict(
        schema="factory.polymath.v1",
        lenses=lenses,
        priority=priority,
        repair=repair,
        next_action=live_activity.REPAIR_ACTIONS.get(
            repair, live_activity.REVIEW_ACTIONS[priority]
        ),
        advisory=True,
    )


def _staged_recheck_kind(prior, row, live, captured):
    if row.get("exit_code") == 0:
        return "staged-files"
    profile = {
        ("INCOMPLETE", 4): ("semantic_coverage", "INCOMPLETE", "INCOMPLETE"),
        ("BLOCK", 2): ("audit_invalid", "BLOCKED", "INVALID"),
    }.get((row.get("verdict"), row.get("exit_code")))
    if not profile or not _coverage_failure(prior, profile, live, captured):
        raise ValueError("Need an isolated staged measurement failure.")
    return "staged-coverage"


def _coverage_failure(prior, profile, live, captured):
    reason, state, audit_state = profile
    gate, audit = prior["gate"], prior["static_security"]
    if (
        prior["schema"] != "factory.repo-scan.v1"
        or prior["scope"] != "staged"
        or prior["state"] != state
        or prior["verdict"] != state
        or audit["state"] != audit_state
        or gate["decision"] != "BLOCKED"
        or gate["reasons"] != [reason]
        or not live._static_receipt_current(prior)
    ):
        return False
    return _isolated_measurement(prior, captured)


def _isolated_measurement(prior, captured):
    gate, audit, text = prior["gate"], prior["static_security"], prior["text_integrity"]
    packets = captured(prior["staged_scope"])
    original = {p["path"]: p["sha256"] for p in packets}
    if not original or len(original) != len(packets):
        return False
    if any(
        (
            gate["failing"],
            gate["accepted"],
            gate["baseline"],
            gate["block"],
            audit["findings"],
            audit.get("regressions"),
            text["omitted_count"],
            text["findings"],
            prior["deep_audit"],
            prior.get("source_partition"),
        )
    ):
        return False
    return all(
        original.get(lead["path"]) == lead["sha256"]
        for lead in prior["file_policy"]["leads"]
    )
