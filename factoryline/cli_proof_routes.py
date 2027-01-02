"""CLI parsers and handlers for proof reuse, traces, verification, and release contracts."""

from __future__ import annotations

import json
import sys
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any

_UNHANDLED = object()


@lru_cache(maxsize=64)
def _lazy(module: str, symbol: str):
    return getattr(import_module(f".{module}", __package__), symbol)


def _input_guard(route):
    def guarded(a, *rest):
        try:
            return route(a, *rest)
        except (OSError, ValueError) as exc:
            return _lazy("cli_evidence_chain", "_input_error")(a, a.cmd, exc)

    return guarded


def add_release_contract_parser(sub: Any) -> None:
    """Register `factory release-contract`."""
    s = sub.add_parser(
        "release-contract", help="create or verify a hash-bound local release policy"
    )
    release_sub = s.add_subparsers(required=True, dest="release_contract_cmd")
    release_template = release_sub.add_parser(
        "template", help="write a deterministic contract template from a sealed Oracle"
    )
    release_template.add_argument("feature")
    release_template.add_argument("--root", default=".")
    release_template.add_argument("--oracle-contract", required=True)
    release_template.add_argument(
        "--stage",
        action="append",
        dest="stages",
        help="required module:stage; repeat as needed",
    )
    release_template.add_argument("--approved-by", required=True)
    release_template.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="STAGE=PATH",
        help="bind a supported external evidence stage",
    )
    release_template.add_argument("--out", required=True)
    release_template.add_argument("--json", action="store_true")
    release_verify = release_sub.add_parser(
        "verify", help="verify the contract and current Oracle/evidence bindings"
    )
    release_verify.add_argument("feature")
    release_verify.add_argument("contract")
    release_verify.add_argument("--root", default=".")
    release_verify.add_argument("--json", action="store_true")


def add_proof_parsers(sub: Any) -> None:
    """Register `proofs`, `verify`, and `sequence`."""
    s = sub.add_parser(
        "proofs", help="record and route content-addressed read-only proof receipts"
    )
    proofs_sub = s.add_subparsers(dest="proofs_cmd")
    proof_record = proofs_sub.add_parser(
        "record", help="record one completed green proof from a request manifest"
    )
    proof_record.add_argument("manifest")
    proof_record.add_argument(
        "--gate", help="gate name; required when the manifest contains multiple gates"
    )
    proof_record.add_argument("--root", default=".")
    proof_record.add_argument("--elapsed-ms", type=int, required=True)
    proof_record.add_argument("--tokens", type=int)
    proof_record.add_argument("--replace", action="store_true")
    proof_record.add_argument("--json", action="store_true")
    proof_plan = proofs_sub.add_parser(
        "plan", help="route requested gates to RUN, REUSE, SKIP, or BLOCK"
    )
    proof_plan.add_argument("manifest")
    proof_plan.add_argument("--root", default=".")
    proof_plan.add_argument("--changed", action="append", default=[])
    proof_plan.add_argument("--auto-savings", action="store_true")
    proof_plan.add_argument("--out")
    proof_plan.add_argument("--json", action="store_true")
    proof_verify = proofs_sub.add_parser(
        "verify", help="verify a private proof receipt and all current hashes"
    )
    proof_verify.add_argument("receipt")
    proof_verify.add_argument("--root", default=".")
    proof_verify.add_argument("--json", action="store_true")
    proof_challenge = proofs_sub.add_parser(
        "challenge", help="prove an isolated input mutation invalidates reuse"
    )
    proof_challenge.add_argument("receipt")
    proof_challenge.add_argument("--root", default=".")
    proof_challenge.add_argument("--json", action="store_true")
    proof_ingest = proofs_sub.add_parser(
        "ingest-harness",
        help="record an HSF heal receipt (and its fresh green read-only gates) as evidence",
    )
    proof_ingest.add_argument("receipt")
    proof_ingest.add_argument("--feature")
    proof_ingest.add_argument("--root", default=".")
    proof_ingest.add_argument("--json", action="store_true")

    s = sub.add_parser(
        "verify", help="summarize local receipts into a fail-closed readiness decision"
    )
    s.add_argument("feature")
    s.add_argument("--root", default=".")
    s.add_argument(
        "--strict-release",
        action="store_true",
        help="also require a current Oracle-bound release contract",
    )
    s.add_argument(
        "--release-contract",
        default=None,
        help="workspace-relative release contract; defaults to .factory/release-contracts/<feature>.json",
    )
    s.add_argument(
        "--strict-sequence",
        action="store_true",
        help="require a declared whole-run sequence and paired evidence",
    )
    s.add_argument(
        "--sequence-run-id", help="explicit run to verify under .factory/run-sequences/"
    )
    s.add_argument("--json", action="store_true")

    sequence = sub.add_parser("sequence", help="manage local run-sequence evidence")
    quarantine = sequence.add_subparsers(dest="sequence_cmd", required=True).add_parser(
        "quarantine", help="preserve a run while excluding it from default selection"
    )
    quarantine.add_argument("feature")
    quarantine.add_argument("run_id")
    quarantine.add_argument("--root", default=".")
    quarantine.add_argument("--reason", required=True)


def add_trace_parsers(sub: Any) -> None:
    """Register `rollup`, `trace`, `verify-trace`, `replay`, `evidence`, and `risk-diff`."""
    s = sub.add_parser("rollup", help="aggregate per-node attribution from receipts")
    s.add_argument("feature")
    s.add_argument("--root", default=".")

    s = sub.add_parser("trace", help="write a proof-carrying PR trace from receipts")
    s.add_argument("feature")
    s.add_argument("--root", default=".")
    s.add_argument(
        "--out",
        help="trace output path; defaults to .factory/traces/<feature>.trace.json",
    )
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("verify-trace", help="verify a proof-carrying PR trace")
    s.add_argument("trace")
    s.add_argument("--root", default=None)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser(
        "replay", help="plan or execute the minimal rerun set for changed paths"
    )
    s.add_argument("trace")
    s.add_argument("--root", default=None)
    s.add_argument(
        "--changed", action="append", default=[], help="changed path; repeat as needed"
    )
    s.add_argument("--base", help="git base ref for changed paths, e.g. main")
    s.add_argument(
        "--execute",
        action="store_true",
        help="verify trace, then execute the replay plan",
    )
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("evidence", help="print public-safe proof for a feature")
    s.add_argument("feature")
    s.add_argument("--root", default=".")
    s.add_argument(
        "--trace", help="trace path; defaults to .factory/traces/<feature>.trace.json"
    )
    s.add_argument("--json", action="store_true")

    s = sub.add_parser(
        "risk-diff", help="map changed paths to invalidated factory guarantees"
    )
    s.add_argument("--root", default=".")
    s.add_argument("--base", default="main")
    s.add_argument(
        "--changed", action="append", default=[], help="changed path; repeat as needed"
    )
    s.add_argument("--json", action="store_true")


def _release_oracle_binding(a, workspace: Path) -> tuple[Path, str]:
    oracle_path = Path(a.oracle_contract)
    if not oracle_path.is_absolute():
        oracle_path = workspace / oracle_path
    oracle_path = oracle_path.resolve()
    oracle_path.relative_to(workspace)
    oracle = json.loads(oracle_path.read_text(encoding="utf-8-sig"))
    digest = oracle.get("contract_sha256") if isinstance(oracle, dict) else None
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError(
            "sealed Oracle contract must expose a 64-character contract_sha256"
        )
    return oracle_path, digest


def _release_stages(a) -> list[str]:
    defaults = [
        "specline:strict",
        "specline:verify-validators",
        "specline:gate-spec",
        "specline:tasks",
        "specline:gate-plan",
        "forgeline:architect",
        "forgeline:review",
        "forgeline:arch-gate",
        "forgeline:verify-tests",
        "forgeline:smoke",
        "forgeline:ship",
    ]
    return list(a.stages or defaults)


def _release_evidence(items: list[str]) -> dict[str, str]:
    evidence = {}
    for item in items:
        if "=" not in item:
            raise ValueError("--evidence must use STAGE=PATH")
        key, value = item.split("=", 1)
        evidence[key] = value
    return evidence


def _release_source(workspace: Path) -> tuple[dict, dict]:
    source = _lazy("release_candidate", "source_snapshot")(workspace)
    if not source.get("ok"):
        raise ValueError(
            str(source.get("reason", "core source binding is unavailable"))
        )
    versions = {
        key: value
        for key, value in source.get(
            "platform_versions", {"python": source["version"]}
        ).items()
        if isinstance(value, str) and value
    }
    return source, versions


def _release_contract_core(a, workspace: Path) -> dict:
    oracle_path, oracle_sha = _release_oracle_binding(a, workspace)
    source, versions = _release_source(workspace)
    core = {
        "schema": _lazy("release_contract", "SCHEMA"),
        "feature": a.feature,
        "oracle_contract": oracle_path.relative_to(workspace).as_posix(),
        "oracle_contract_sha256": oracle_sha,
        "required_stages": _release_stages(a),
        "approved_by": a.approved_by.strip(),
        "candidate": {
            "source_version": source["version"],
            "source_commit": source["commit"],
            "artifact_versions": versions,
        },
    }
    evidence = _release_evidence(a.evidence)
    if evidence:
        core["evidence"] = evidence
    return core


def _write_release_contract(a, workspace: Path, core: dict) -> dict:
    payload = {
        **core,
        "policy_digest": _lazy("release_contract", "_sha")(core),
    }
    destination = Path(a.out)
    if not destination.is_absolute():
        destination = workspace / destination
    destination = destination.resolve()
    destination.relative_to(workspace)
    if destination.exists():
        raise ValueError("release contract output already exists; choose a new path")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {
        "ok": True,
        "marker": "RELEASE_CONTRACT_TEMPLATE_WRITTEN",
        "path": destination.relative_to(workspace).as_posix(),
        "policy_digest": payload["policy_digest"],
        "claim_boundary": "Template generation only; it does not approve, execute, publish, deploy, sign, or authenticate an approver.",
    }


def _verify_release_contract(a, workspace: Path) -> dict:
    contract_path = Path(a.contract)
    if not contract_path.is_absolute():
        contract_path = workspace / contract_path
    value = json.loads(contract_path.read_text(encoding="utf-8-sig"))
    required = (
        set(value.get("required_stages", [])) if isinstance(value, dict) else set()
    )
    return _lazy("release_contract", "verify_release_contract")(
        workspace, a.feature, contract_path, required
    )


def _run_release_contract(a, p) -> int:
    workspace = Path(a.root).resolve()
    try:
        if a.release_contract_cmd == "template":
            result = _write_release_contract(
                a, workspace, _release_contract_core(a, workspace)
            )
        else:
            result = _verify_release_contract(a, workspace)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        result = {
            "ok": False,
            "marker": "RELEASE_CONTRACT_INVALID",
            "reason": str(exc)[:240],
        }
    if a.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        suffix = f" ({result.get('reason')})" if result.get("reason") else ""
        print(f"release contract: {result.get('marker')}{suffix}")
    return 0 if result.get("ok") else 1


def _proofs_record(a) -> dict:
    manifest = _lazy("proof_reuse", "load_manifest")(Path(a.manifest))
    gates = manifest.get("gates") if isinstance(manifest, dict) else None
    if not isinstance(gates, list) or not gates:
        raise _lazy("proof_reuse", "ProofReuseError")(
            "PROOF_MANIFEST_INVALID", "manifest contains no gates"
        )
    selected = [
        gate
        for gate in gates
        if isinstance(gate, dict) and (a.gate is None or gate.get("name") == a.gate)
    ]
    if len(selected) != 1:
        raise _lazy("proof_reuse", "ProofReuseError")(
            "PROOF_GATE_AMBIGUOUS", "select exactly one gate with --gate"
        )
    return _lazy("proof_reuse", "record_proof")(
        Path(a.root),
        selected[0],
        elapsed_ms=a.elapsed_ms,
        tokens=a.tokens,
        replace=a.replace,
    )


def _proofs_result(a, p) -> dict:
    if a.proofs_cmd == "record":
        return _proofs_record(a)
    if a.proofs_cmd == "plan":
        return _lazy("proof_reuse", "plan_proofs")(
            Path(a.root),
            _lazy("proof_reuse", "load_manifest")(Path(a.manifest)),
            changed_paths=a.changed,
            auto_savings=a.auto_savings,
            out=Path(a.out) if a.out else None,
        )
    if a.proofs_cmd == "verify":
        return _lazy("proof_reuse", "verify_proof_receipt")(
            Path(a.root), Path(a.receipt)
        )
    if a.proofs_cmd == "challenge":
        return _lazy("proof_reuse", "challenge_proof_receipt")(
            Path(a.root), Path(a.receipt)
        )
    if a.proofs_cmd == "ingest-harness":
        return _lazy("proof_reuse", "ingest_harness_heal")(
            Path(a.root), Path(a.receipt), feature=a.feature
        )
    p.error("proofs requires record, plan, verify, challenge, or ingest-harness")
    return {}


@_input_guard
def _run_proofs(a, p) -> int:
    try:
        payload = _proofs_result(a, p)
    except _lazy("proof_reuse", "ProofReuseError") as exc:
        failure = {
            "schema": "factory.proof-error.v1",
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(failure, indent=2)
            if getattr(a, "json", False)
            else f"proofs failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if getattr(a, "json", False):
        print(json.dumps(payload, indent=2))
    elif a.proofs_cmd == "plan":
        print("factory proof plan")
        print("=" * 44)
        for item in payload["items"]:
            print(f"{item['gate']}: {item['disposition']} - {item['reason']}")
        print(f"receipt: {payload['plan']}")
    else:
        print(json.dumps(payload, indent=2))
    if a.proofs_cmd not in {"verify", "challenge"}:
        return 0
    return 0 if payload.get("valid", payload.get("passed", False)) else 1


def _run_verify_or_sequence(a, p) -> int:
    if a.cmd == "sequence":
        return _lazy("verification", "_quarantine_command")(a)
    result = _lazy("verification", "verify_feature")(
        Path(a.root),
        a.feature,
        strict_release=a.strict_release,
        strict_sequence=a.strict_sequence,
        sequence_run_id=a.sequence_run_id,
        release_contract_path=Path(a.release_contract) if a.release_contract else None,
    )
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print("factory verification")
        print("=" * 44)
        for module in result["modules"]:
            print(f"{module['label']:<8} {module['status'].upper()}")
        decision = result["release_ready"] if a.strict_release else result["shippable"]
        if a.strict_release and decision:
            label = "STRICT LOCAL GATES PASS"
        elif decision:
            label = "LOCAL GATES PASS"
        else:
            label = "NOT READY"
        _lazy("verification", "_print_sequence_status")(result)
        print(f"FACTORY  {label}")
        print(f"next action: {result['next_action']}")
    ready = result["release_ready"] if a.strict_release else result["shippable"]
    return 0 if ready else 1


def _run_rollup_or_trace(a, p) -> int:
    if a.cmd == "rollup":
        print(
            json.dumps(
                _lazy("assembly", "rollup_receipts")(Path(a.root), a.feature),
                indent=2,
            )
        )
        return 0
    try:
        trace = _lazy("proof", "build_trace")(
            Path(a.root), a.feature, out=Path(a.out) if a.out else None
        )
    except ValueError as exc:
        print(f"trace failed: {exc}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(trace, indent=2))
    else:
        print(f"proof trace written: {trace['trace_path']}")
        print(f"trace_sha256       : {trace['trace_sha256']}")
        print(f"chain_head         : {trace['chain_head']}")
        print(f"nodes              : {len(trace['nodes'])}")
        print(
            f"earliest failure   : {trace['rollup'].get('earliest_failing_stage') or 'none'}"
        )
    return 0


@_input_guard
def _run_verify_trace(a, p) -> int:
    result = _lazy("proof", "verify_trace")(
        Path(a.trace), root=Path(a.root) if a.root else None
    )
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"trace      : {result['trace']}")
        print(f"valid      : {result['valid']}")
        print(f"chain_head : {result['chain_head']}")
        if result["errors"]:
            print("errors:")
            for error in result["errors"]:
                print(f"  - {error}")
    return 0 if result["valid"] else 1


@_input_guard
def _run_replay(a, p) -> int:
    trace_path = Path(a.trace)
    trace_root = (
        Path(a.root)
        if a.root
        else Path(_lazy("proof", "load_trace")(trace_path).get("root", "."))
    )
    changed = list(a.changed)
    if a.base:
        changed.extend(_lazy("proof", "git_changed_paths")(trace_root, a.base))
    plan = _lazy("proof", "replay_plan")(
        _lazy("proof", "load_trace")(trace_path), changed
    )
    if a.execute:
        verification = _lazy("proof", "verify_trace")(trace_path, root=trace_root)
        if not verification["valid"]:
            print(
                json.dumps(verification, indent=2)
                if a.json
                else "trace verification failed; replay refused"
            )
            return 1
        result = _lazy("proof", "execute_replay")(plan, root=trace_root)
        output = (
            json.dumps(result, indent=2)
            if a.json
            else "\n".join(
                f"{item['module']}:{item['stage']} {item['status']}"
                for item in result["results"]
            )
        )
        print(output)
        return 0 if result["ok"] else 1
    if a.json:
        print(json.dumps(plan, indent=2))
    else:
        print("factory replay plan")
        print("=" * 44)
        if not plan["commands"]:
            print("no changed paths supplied; verify the trace, no replay planned")
        for item in plan["commands"]:
            print(f"{item['module']}:{item['stage']}")
            for reason in item["reasons"]:
                print(f"  reason: {reason}")
            if item["command"]:
                print(f"  run   : {item['command']}")
    return 0


@_input_guard
def _run_evidence(a, p) -> int:
    evidence = _lazy("proof", "public_evidence")(
        Path(a.root), a.feature, trace_path=Path(a.trace) if a.trace else None
    )
    print(
        json.dumps(evidence, indent=2)
        if a.json
        else _lazy("proof", "public_evidence_text")(evidence)
    )
    return 0 if evidence["verified"] else 1


def _run_risk_diff(a, p) -> int:
    changed = list(a.changed)
    if not changed:
        try:
            changed = _lazy("proof", "git_changed_paths")(Path(a.root), a.base)
        except RuntimeError as exc:
            print(f"risk-diff failed: {exc}", file=sys.stderr)
            return 1
    risk = _lazy("proof", "risk_for_paths")(changed)
    if a.json:
        print(json.dumps(risk, indent=2))
    else:
        print("factory risk diff")
        print("=" * 44)
        for stage in risk["rerun_stages"]:
            print(f"{stage['module']}:{stage['stage']}")
            for reason in stage["reasons"]:
                print(f"  reason: {reason}")
    return 0


_ROUTES = {
    "release-contract": _run_release_contract,
    "proofs": _run_proofs,
    "verify": _run_verify_or_sequence,
    "sequence": _run_verify_or_sequence,
    "rollup": _run_rollup_or_trace,
    "trace": _run_rollup_or_trace,
    "verify-trace": _run_verify_trace,
    "replay": _run_replay,
    "evidence": _run_evidence,
    "risk-diff": _run_risk_diff,
}


def run(a: Any, p: Any = None):
    """Dispatch proof, trace, verification, and release-contract commands."""
    handler = _ROUTES.get(a.cmd)
    return handler(a, p) if handler is not None else _UNHANDLED
