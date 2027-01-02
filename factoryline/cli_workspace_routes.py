"""CLI parsers and handlers for evidence-memory, continuity, workspace, habituation, and CDTE."""

from __future__ import annotations

import json
import sqlite3
import sys
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any

_UNHANDLED = object()
_ALWAYS_JSON = "accepted for compatibility; output is always JSON"


@lru_cache(maxsize=64)
def _lazy(module: str, symbol: str):
    return getattr(import_module(f".{module}", __package__), symbol)


def add_review_parsers(sub: Any) -> None:
    """Register `habituation` and `cdte`."""
    s = sub.add_parser(
        "habituation", help="calibrate the human approval signal instead of trusting it"
    )
    hab_sub = s.add_subparsers(dest="hab_cmd")
    hab_record = hab_sub.add_parser("record", help="record one observed review event")
    hab_record.add_argument("review_id")
    hab_record.add_argument("--root", default=".")
    hab_record.add_argument("--reviewer", required=True)
    hab_record.add_argument("--author-kind", required=True, choices=["agent", "human"])
    hab_record.add_argument("--review-seconds", type=float, required=True)
    hab_record.add_argument("--changed-lines", type=int, required=True)
    hab_record.add_argument("--inline-comments", type=int, default=0)
    hab_record.add_argument("--approved", action="store_true")
    hab_record.add_argument("--replace", action="store_true")
    hab_record.add_argument("--json", action="store_true")
    hab_status = hab_sub.add_parser(
        "status", help="evaluate the gate and show the intervention"
    )
    hab_status.add_argument("--root", default=".")
    hab_status.add_argument(
        "--allow-block",
        action="store_true",
        help="permit fail-closed; refused until blind-spot outcomes exist",
    )
    hab_status.add_argument("--json", action="store_true")
    hab_sample = hab_sub.add_parser(
        "sample", help="select low-scrutiny approvals for independent re-review"
    )
    hab_sample.add_argument("--root", default=".")
    hab_sample.add_argument("--rate", type=int, default=10)
    hab_sample.add_argument("--json", action="store_true")
    hab_resample = hab_sub.add_parser(
        "resample", help="record what an independent re-review found"
    )
    hab_resample.add_argument("review_id")
    hab_resample.add_argument("--root", default=".")
    hab_resample.add_argument("--reviewer", required=True)
    hab_resample.add_argument("--defect-found", action="store_true")
    hab_resample.add_argument("--notes", default="")
    hab_resample.add_argument("--json", action="store_true")
    hab_report = hab_sub.add_parser(
        "report", help="show or export the aggregate-safe public report"
    )
    hab_report.add_argument("--root", default=".")
    hab_report.add_argument("--out")
    hab_report.add_argument(
        "--enable-defect-linkage",
        action="store_true",
        help="opt in to the modeled correlation; read its assumptions first",
    )

    s = sub.add_parser(
        "cdte", help="detect NFR contradictions before any code is generated"
    )
    cdte_sub = s.add_subparsers(dest="cdte_cmd")
    scan = cdte_sub.add_parser(
        "scan", help="scan extracted NFR constraints for lethal pairs"
    )
    scan.add_argument("run_id")
    scan.add_argument(
        "constraints", help="path to a JSON file of extracted NFR constraints"
    )
    scan.add_argument("--root", default=".")
    scan.add_argument(
        "--evidence",
        help="benchmark file to hash-bind, promoting modeled proofs to measured",
    )
    scan.add_argument(
        "--adr", action="store_true", help="draft an ADR for each detected conflict"
    )
    scan.add_argument("--replace", action="store_true")
    scan.add_argument("--json", action="store_true")
    cdte_report = cdte_sub.add_parser(
        "report", help="show or export aggregate-safe conflict statistics"
    )
    cdte_report.add_argument("--root", default=".")
    cdte_report.add_argument("--out")
    cdte_report.add_argument("--json", action="store_true", help=_ALWAYS_JSON)
    resolve = cdte_sub.add_parser(
        "resolve", help="record an ADR decision or an expiring override"
    )
    resolve.add_argument("run_id")
    resolve.add_argument("conflict_id")
    resolve.add_argument("--root", default=".")
    resolve.add_argument("--decision", required=True)
    resolve.add_argument("--approved-by", required=True)
    resolve.add_argument("--adr-path")
    resolve.add_argument(
        "--override",
        action="store_true",
        help="accept the contradiction; requires --expires",
    )
    resolve.add_argument("--expires", help="ISO date after which the override lapses")
    resolve.add_argument("--json", action="store_true")


def add_memory_parsers(sub: Any) -> None:
    """Register `evidence-memory` and `continuity`."""
    modules = sorted(_lazy("contract", "MODULES"))
    engineering_memory = sub.add_parser(
        "evidence-memory",
        help="recall current evidence-backed engineering metadata without gate authority",
    )
    engineering_memory.add_argument("--root", default=".")
    engineering_memory.add_argument("--tenant", required=True)
    engineering_memory.add_argument("--subject", required=True)
    engineering_memory.add_argument("--purpose", required=True)
    engineering_memory.add_argument("--scope", required=True)
    engineering_memory.add_argument(
        "--query", action="append", help="repeat for each required recall topic"
    )
    engineering_memory.add_argument(
        "--limit", type=int, help="query result budget, 1..20; default 5"
    )
    engineering_memory.add_argument("--sender", choices=modules)
    engineering_memory.add_argument("--receiver", choices=modules)
    engineering_memory.add_argument(
        "--accept", help="workspace-relative handoff JSON to revalidate"
    )
    continuity = sub.add_parser(
        "continuity", help="govern local proof-carrying engineering-memory references"
    )
    continuity_sub = continuity.add_subparsers(required=True, dest="continuity_cmd")
    continuity_init = continuity_sub.add_parser(
        "init", help="create a local Factory Continuity metadata ledger"
    )
    continuity_init.add_argument("--db", required=True)

    def add_continuity_identity(parser, *, default_role: str):
        parser.add_argument("--db", required=True)
        parser.add_argument("--tenant", required=True)
        parser.add_argument("--subject", required=True)
        parser.add_argument(
            "--roles",
            default=default_role,
            help="comma-separated local roles; CLI values are not authenticated identity",
        )
        parser.add_argument(
            "--purposes",
            required=True,
            help="comma-separated exact purpose references, e.g. delivery-review@1",
        )

    continuity_record = continuity_sub.add_parser(
        "record",
        help="atomically record one draft memory reference and its audit event",
    )
    continuity_record.add_argument(
        "payload",
        help="metadata-only continuity record JSON; memory contents are rejected",
    )
    continuity_record.add_argument("--idempotency-key", required=True)
    continuity_record.add_argument("--record-id")
    add_continuity_identity(continuity_record, default_role="writer")
    continuity_recall = continuity_sub.add_parser(
        "recall",
        help="recall only verified, current, exact-scope purpose-authorized records",
    )
    continuity_recall.add_argument(
        "--purpose",
        required=True,
        help="exact purpose reference, e.g. delivery-review@1",
    )
    continuity_recall.add_argument(
        "--scope", required=True, help="exact opaque repository scope reference"
    )
    add_continuity_identity(continuity_recall, default_role="reader")
    continuity_promote = continuity_sub.add_parser(
        "promote", help="independently promote one evidence-bound draft record"
    )
    continuity_promote.add_argument("record_id")
    continuity_promote.add_argument("--reason", required=True)
    add_continuity_identity(continuity_promote, default_role="promoter")
    withdraw = continuity_sub.add_parser(
        "withdraw", help="withdraw a reviewed memory with an atomic audit event"
    )
    withdraw.add_argument("record_id")
    withdraw.add_argument(
        "--status", choices=["superseded", "contradicted", "revoked"], required=True
    )
    withdraw.add_argument("--reason", required=True)
    withdraw.add_argument("--replacement-id")
    add_continuity_identity(withdraw, default_role="promoter")
    continuity_prove = continuity_sub.add_parser(
        "prove",
        help="show local unsigned lineage for one record without mutation authority",
    )
    continuity_prove.add_argument("record_id")
    add_continuity_identity(continuity_prove, default_role="reader")
    continuity_status = continuity_sub.add_parser(
        "status", help="show bounded local continuity ledger state"
    )
    continuity_status.add_argument("--db", required=True)


def add_workspace_parser(sub: Any) -> None:
    """Register `factory workspace`."""
    workspace = sub.add_parser(
        "workspace",
        help="inspect local workspace shape and remote/WSL preflight without IDE mutation",
    )
    workspace_sub = workspace.add_subparsers(required=True, dest="workspace_cmd")
    workspace_inspect = workspace_sub.add_parser(
        "inspect", help="measure bounded filesystem shape and offer manual review paths"
    )
    workspace_inspect.add_argument("--root", default=".")
    workspace_inspect.add_argument(
        "--out-dir",
        help="explicit workspace-contained directory for local JSON, Markdown, and Mermaid advice artifacts",
    )
    workspace_inspect.add_argument("--json", action="store_true")
    workspace_continuity = workspace_sub.add_parser(
        "continuity",
        help="capture or compare a local structural index-continuity baseline",
    )
    workspace_continuity_sub = workspace_continuity.add_subparsers(
        required=True, dest="continuity_cmd"
    )
    workspace_continuity_baseline = workspace_continuity_sub.add_parser(
        "baseline",
        help="capture and explicitly save a workspace-contained structural baseline",
    )
    workspace_continuity_baseline.add_argument("--root", default=".")
    workspace_continuity_baseline.add_argument(
        "--out", required=True, help="workspace-contained .json baseline path"
    )
    workspace_continuity_baseline.add_argument("--json", action="store_true")
    workspace_continuity_compare = workspace_continuity_sub.add_parser(
        "compare",
        help="compare a verified structural baseline with the current workspace",
    )
    workspace_continuity_compare.add_argument("--root", default=".")
    workspace_continuity_compare.add_argument(
        "--baseline", required=True, help="workspace-contained baseline .json path"
    )
    workspace_continuity_compare.add_argument("--json", action="store_true")


def _refused(a, marker: str, family: str, exc: Exception) -> int:
    code = getattr(exc, "code", type(exc).__name__)
    if getattr(a, "json", False):
        print(
            json.dumps(
                {
                    "schema": f"factory.{family}.error.v1",
                    "code": code,
                    "message": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2
    print(f"{marker} {code}: {exc}")
    return 2


def _workspace_inspection(a) -> dict:
    root = Path(a.root)
    payload = dict(_lazy("workspace_advisor", "inspect_workspace")(root))
    payload["artifacts"] = {}
    if a.out_dir:
        artifacts = _lazy("workspace_advisor", "write_workspace_advisor_artifacts")(
            payload, root, Path(a.out_dir)
        )
        payload["artifacts"] = {"paths": artifacts, "write_mode": "explicit_local"}
        payload["markers"] = [
            *payload["markers"],
            "WORKSPACE_ADVISOR_ARTIFACTS_EXPLICIT",
        ]
    return payload


def _workspace_continuity(a) -> dict:
    root = Path(a.root)
    if a.continuity_cmd == "baseline":
        payload = dict(_lazy("index_continuity", "capture_continuity_baseline")(root))
        payload["baseline_path"] = _lazy(
            "index_continuity", "write_continuity_baseline"
        )(payload, root, Path(a.out))
        payload["markers"] = [*payload["markers"], "INDEX_CONTINUITY_ARTIFACT_EXPLICIT"]
        return payload
    return _lazy("index_continuity", "compare_continuity")(root, Path(a.baseline))


def _run_workspace(a) -> int:
    try:
        payload = (
            _workspace_inspection(a)
            if a.workspace_cmd == "inspect"
            else _workspace_continuity(a)
        )
    except (
        _lazy("workspace_advisor", "WorkspaceAdvisorError"),
        _lazy("index_continuity", "IndexContinuityError"),
    ) as exc:
        is_cont = isinstance(exc, _lazy("index_continuity", "IndexContinuityError"))
        error = {
            "schema": "factory.index_continuity.error.v1"
            if is_cont
            else "factory.workspace_advisor.error.v1",
            "status": "failed",
            "code": exc.code,
            "marker": "INDEX_CONTINUITY_REFUSED"
            if is_cont
            else "WORKSPACE_ADVISOR_REFUSED",
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if a.json
            else f"workspace command refused: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif a.workspace_cmd == "continuity":
        print("FactoryLine Index Continuity Guard")
        print(f"scope     : {payload.get('review_scope', 'baseline captured')}")
        print(
            "boundary  : local structure only; no IDE, cache, index, or remote changes."
        )
        if payload.get("baseline_path"):
            print(f"baseline  : {payload['baseline_path']}")
        if payload.get("recommendation"):
            print(f"next step : {payload['recommendation']}")
    else:
        scan = payload["scan"]
        ws = payload["workspace"]
        print("FactoryLine Workspace Load Advisor")
        print(f"workspace : {ws['name']} ({ws['path_classification']})")
        print(
            f"observed  : {scan['files_scanned']} files, {scan['bytes_scanned']} bytes; limited={scan['scan_limited']}"
        )
        print(
            "boundary  : local filesystem shape only; no IDE, cache, index, or remote changes."
        )
        for rec in payload["recommendations"]:
            print(f"  - [{rec['priority']}] {rec['action']}")
        if payload.get("artifacts"):
            print(f"artifacts : {payload['artifacts']['paths']}")
    return 0


def _habituation_record(a, root: Path) -> int:
    payload = _lazy("habituation", "record_review")(
        root,
        {
            "review_id": a.review_id,
            "reviewer": a.reviewer,
            "author_kind": a.author_kind,
            "review_seconds": a.review_seconds,
            "changed_lines": a.changed_lines,
            "inline_comments": a.inline_comments,
            "approved": a.approved,
        },
        replace=a.replace,
    )
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else f"REVIEW_OBSERVED {a.review_id} scrutiny={payload['scrutiny_ratio']:.1f}s/100L"
    )
    return 0


def _habituation_status(a, root: Path) -> int:
    gate = _lazy("habituation", "evaluate_gate")(root, allow_block=a.allow_block)
    if a.json:
        print(json.dumps(gate, indent=2, sort_keys=True))
    else:
        print(f"HABITUATION_GATE action={gate['action']} blocking={gate['blocking']}")
        print(
            f"  warned={gate['reviewers_warned']} breached={gate['reviewers_breached']} "
            f"proxy_corrected={gate['proxy_corrected_by_resampling']}"
        )
        print(f"  {gate['reason']}")
    return 1 if gate["blocking"] else 0


def _habituation_sample(a, root: Path) -> int:
    payload = _lazy("habituation", "blind_spot_sample")(root, rate=a.rate)
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else f"BLIND_SPOT_SAMPLE_RECEIPTED selected={payload['selected_count']} "
        f"of {payload['eligible_low_scrutiny']} low-scrutiny approvals"
    )
    return 0


def _habituation_resample(a, root: Path) -> int:
    payload = _lazy("habituation", "record_resample_outcome")(
        root,
        a.review_id,
        defect_found=a.defect_found,
        reviewer=a.reviewer,
        notes=a.notes,
    )
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else f"RESAMPLE_OUTCOME_RECEIPTED {a.review_id} defect={payload['defect_found']}"
    )
    return 0


def _habituation_report(a, root: Path) -> int:
    if a.out:
        path = _lazy("habituation", "export_public_habituation_report")(
            root, Path(a.out), enable_defect_linkage=a.enable_defect_linkage
        )
        print(f"HABITUATION_PUBLIC_REPORT_EXPORTED {path}")
        return 0
    payload = _lazy("habituation", "public_habituation_report")(
        root, enable_defect_linkage=a.enable_defect_linkage
    )
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def _run_habituation(a) -> int:
    actions = {
        "record": _habituation_record,
        "status": _habituation_status,
        "sample": _habituation_sample,
        "resample": _habituation_resample,
        "report": _habituation_report,
    }
    try:
        action = actions.get(a.hab_cmd)
        if action is None:
            print("usage: factory habituation {record|status|sample|resample|report}")
            return 2
        return action(a, Path(a.root))
    except (_lazy("habituation", "HabituationError"), OSError) as exc:
        return _refused(a, "HABITUATION_REFUSED", "habituation", exc)


def _cdte_scan(a, root: Path) -> int:
    try:
        raw = json.loads(Path(a.constraints).read_text(encoding="utf-8"))
        constraints = raw["constraints"] if isinstance(raw, dict) else raw
        payload = _lazy("cdte", "record_scan")(
            root,
            a.run_id,
            constraints,
            evidence=Path(a.evidence) if a.evidence else None,
            replace=a.replace,
        )
    except (
        _lazy("cdte", "CDTEError"),
        OSError,
        json.JSONDecodeError,
        KeyError,
        TypeError,
    ) as exc:
        return _refused(a, "CDTE_SCAN_REFUSED", "cdte", exc)
    if a.adr:
        for index, conflict in enumerate(payload["conflicts"], start=1):
            path = _lazy("cdte", "draft_adr")(
                root, payload, conflict["conflict_id"], number=index
            )
            print(f"ADR_DRAFTED {path}")
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            f"CDTE_SCAN_RECEIPTED {payload['run_id']} "
            f"conflicts={len(payload['conflicts'])} "
            f"fail_closed={payload['fail_closed']}"
        )
        for conflict in payload["conflicts"]:
            analysis = conflict["incompatibility_analysis"]
            state = "withheld" if analysis["withheld"] else analysis["tier"]
            print(
                f"  [{conflict['severity']}] {conflict['conflict_id']} "
                f"{conflict['pair_id']} (analysis: {state})"
            )
    return 1 if payload["fail_closed"] else 0


def _cdte_resolve(a, root: Path) -> int:
    try:
        payload = _lazy("cdte", "resolve_conflict")(
            root,
            a.run_id,
            a.conflict_id,
            decision=a.decision,
            approved_by=a.approved_by,
            adr_path=Path(a.adr_path) if a.adr_path else None,
            override=a.override,
            expires=a.expires,
        )
    except (_lazy("cdte", "CDTEError"), OSError) as exc:
        return _refused(a, "CDTE_RESOLUTION_REFUSED", "cdte", exc)
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else f"CDTE_RESOLUTION_RECEIPTED {a.conflict_id} by {payload['approved_by']}"
    )
    return 0


def _run_cdte(a) -> int:
    root = Path(a.root)
    if a.cdte_cmd == "scan":
        return _cdte_scan(a, root)
    if a.cdte_cmd == "report":
        if a.out:
            path = _lazy("cdte", "export_public_cdte_report")(root, Path(a.out))
            print(f"CDTE_PUBLIC_REPORT_EXPORTED {path}")
        else:
            print(
                json.dumps(
                    _lazy("cdte", "public_cdte_report")(root), indent=2, sort_keys=True
                )
            )
        return 0
    if a.cdte_cmd == "resolve":
        return _cdte_resolve(a, root)
    print("usage: factory cdte {scan|report|resolve}")
    return 2


def _run_evidence_memory(a) -> int:
    try:
        principal = _lazy("continuity", "principal_from_args")(
            a.subject, a.tenant, ["reader"], [a.purpose]
        )
        args = (Path(a.root), principal, a.tenant, a.purpose, a.scope)
        if (a.query is not None or a.limit is not None) and (
            a.accept or a.sender or a.receiver
        ):
            raise ValueError("query selection cannot narrow a knowledge handoff")
        if a.accept:
            limit = _lazy("deep_audit_io", "LIMIT")
            with _lazy("deep_audit_io", "local_file")(
                Path(a.root).resolve(), a.accept
            ).open("rb") as stream:
                packet = _lazy("deep_audit_io", "strict_json")(stream.read(limit + 1))
            result = _lazy("engineering_memory", "receive_knowledge_handoff")(
                *args, a.sender, a.receiver, packet
            )
        elif a.sender or a.receiver:
            result = _lazy("engineering_memory", "create_knowledge_handoff")(
                *args, a.sender, a.receiver
            )
        else:
            result = _lazy("engineering_memory", "recall_engineering_memory")(
                *args, queries=a.query, limit=a.limit
            )
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        _lazy("continuity", "ContinuityError"),
        sqlite3.Error,
    ) as exc:
        print(
            json.dumps(
                {
                    "state": "blocked",
                    "code": getattr(exc, "code", "E_MEMORY_INVALID"),
                    "authority": "none",
                }
            )
        )
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _continuity_action(a, store) -> dict:
    if a.continuity_cmd == "status":
        return store.status()
    principal = _lazy("continuity", "principal_from_args")(
        a.subject, a.tenant, a.roles.split(","), a.purposes.split(",")
    )
    if a.continuity_cmd == "record":
        payload = json.loads(Path(a.payload).read_text(encoding="utf-8"))
        return store.record(
            principal, payload, idempotency_key=a.idempotency_key, record_id=a.record_id
        )
    if a.continuity_cmd == "recall":
        return store.recall(
            principal, a.tenant, purpose_ref=a.purpose, scope_ref=a.scope
        )
    if a.continuity_cmd == "promote":
        return store.promote(principal, a.tenant, a.record_id, reason=a.reason)
    if a.continuity_cmd == "withdraw":
        return store.withdraw(
            principal,
            a.tenant,
            a.record_id,
            status=a.status,
            reason=a.reason,
            replacement_id=a.replacement_id,
        )
    return store.prove(principal, a.tenant, a.record_id)


def _run_continuity(a) -> int:
    try:
        store = _lazy("continuity", "ContinuityStore")(Path(a.db))
        if a.continuity_cmd == "init":
            result = {
                "schema": "factory.continuity.v1",
                "marker": "CONTINUITY_LOCAL_REFERENCE_ONLY",
                "verdict": "READY",
                "db": str(store.path.resolve()),
                "authority": {
                    "external_effects": False,
                    "signing": False,
                    "erasure": False,
                },
            }
        else:
            result = _continuity_action(a, store)
    except (_lazy("continuity", "ContinuityError"), ValueError, OSError) as exc:
        error = {
            "code": getattr(exc, "code", "E_INPUT"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(
            json.dumps(
                {
                    "schema": "factory.continuity.result.v1",
                    "verdict": "ERROR",
                    "error": error,
                },
                indent=2,
            )
        )
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


_ROUTES = {
    "workspace": _run_workspace,
    "habituation": _run_habituation,
    "cdte": _run_cdte,
    "evidence-memory": _run_evidence_memory,
    "continuity": _run_continuity,
}


def run(a: Any, p: Any = None):
    """Dispatch workspace, habituation, CDTE, evidence-memory, and continuity commands."""
    handler = _ROUTES.get(a.cmd)
    return handler(a) if handler is not None else _UNHANDLED
