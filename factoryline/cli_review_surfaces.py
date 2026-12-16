"""CLI boundary for share cards, adoption, counterexamples, guardrails, and resilience."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def add_parser(sub: Any) -> None:
    """Register bounded review and evidence-surface command families."""
    proof_card = sub.add_parser(
        "proof-card",
        help="create a privacy-safe share card from one verified local E2E receipt",
    )
    proof_card.add_argument(
        "receipt",
        help="workspace-contained E2E receipt, or mission completion with --local-details",
    )
    proof_card.add_argument("--root", default=".")
    proof_card.add_argument(
        "--out-dir",
        default=None,
        help="output directory (default: .factory/share; local details: .factory/completion-details)",
    )
    proof_card.add_argument("--json", action="store_true")
    proof_card.add_argument(
        "--local-details",
        action="store_true",
        help="summarize a mission completion receipt locally; includes task and file details",
    )

    adoption = sub.add_parser(
        "adoption",
        help="record and inspect local opt-in activation milestones without central telemetry",
    )
    adoption_sub = adoption.add_subparsers(required=True, dest="adoption_cmd")
    adoption_status = adoption_sub.add_parser(
        "status", help="read local aggregate activation milestones"
    )
    adoption_status.add_argument("--root", default=".")
    adoption_status.add_argument("--json", action="store_true")
    adoption_record = adoption_sub.add_parser(
        "record", help="record one explicit local activation milestone"
    )
    adoption_record.add_argument(
        "milestone", choices=["first_proof_completed", "seven_day_return"]
    )
    adoption_record.add_argument("--root", default=".")
    adoption_record.add_argument("--evidence-sha256")
    adoption_record.add_argument("--json", action="store_true")
    adoption_export = adoption_sub.add_parser(
        "export", help="write an aggregate, identity-free activation status receipt"
    )
    adoption_export.add_argument("--root", default=".")
    adoption_export.add_argument("--out", required=True)
    adoption_export.add_argument("--json", action="store_true")

    counterexample = sub.add_parser(
        "counterexample",
        help="compile and verify deterministic negative-proof obligations without execution",
    )
    counterexample_sub = counterexample.add_subparsers(
        required=True, dest="counterexample_cmd"
    )
    counterexample_plan = counterexample_sub.add_parser(
        "plan",
        help="compile one hash-sealed negative-proof plan from bounded requirements",
    )
    counterexample_plan.add_argument(
        "source", help="workspace-contained factory.counterexample-source.v1 JSON path"
    )
    counterexample_plan.add_argument("--root", default=".")
    counterexample_plan.add_argument(
        "--out", required=True, help="explicit plan output path"
    )
    counterexample_plan.add_argument("--json", action="store_true")
    counterexample_verify = counterexample_sub.add_parser(
        "verify",
        help="fail closed for tampered, stale, or incomplete negative-proof plans",
    )
    counterexample_verify.add_argument(
        "plan", help="workspace-contained factory.counterexample-plan.v1 JSON path"
    )
    counterexample_verify.add_argument("--root", default=".")
    counterexample_verify.add_argument("--json", action="store_true")

    guardrail = sub.add_parser(
        "guardrail",
        help="evaluate promoted continuity metadata as redacted local guardrails",
    )
    guardrail_sub = guardrail.add_subparsers(required=True, dest="guardrail_cmd")
    guardrail_evaluate = guardrail_sub.add_parser(
        "evaluate",
        help="read promoted exact-scope metadata without retrieving memory content",
    )
    guardrail_evaluate.add_argument(
        "manifest", help="factory.guardrail-manifest.v1 JSON path"
    )
    guardrail_evaluate.add_argument(
        "--db", required=True, help="existing local continuity database"
    )
    guardrail_evaluate.add_argument("--tenant", required=True)
    guardrail_evaluate.add_argument("--subject", required=True)
    guardrail_evaluate.add_argument(
        "--roles",
        default="reader",
        help="comma-separated local roles; values are not authenticated identity",
    )
    guardrail_evaluate.add_argument(
        "--purposes", required=True, help="comma-separated exact purpose references"
    )
    guardrail_evaluate.add_argument(
        "--changed",
        action="append",
        required=True,
        help="workspace-relative changed path; repeat as needed",
    )
    guardrail_evaluate.add_argument("--json", action="store_true")
    guardrail_verify = guardrail_sub.add_parser(
        "verify", help="verify an evaluation hash and no-content redaction boundary"
    )
    guardrail_verify.add_argument(
        "evaluation", help="factory.guardrail-evaluation.v1 JSON path"
    )
    guardrail_verify.add_argument("--json", action="store_true")

    resilience = sub.add_parser(
        "resilience",
        help="derive bounded temporal fault schedules from sealed graph lineage without execution",
    )
    resilience_sub = resilience.add_subparsers(required=True, dest="resilience_cmd")
    resilience_plan = resilience_sub.add_parser(
        "plan", help="compile read-only stale, replay, and concurrency fault schedules"
    )
    resilience_plan.add_argument(
        "lineage", help="workspace-contained factory.graph-lineage.v1 JSON path"
    )
    resilience_plan.add_argument("--root", default=".")
    resilience_plan.add_argument(
        "--out", required=True, help="explicit plan output path"
    )
    resilience_plan.add_argument("--json", action="store_true")
    resilience_verify = resilience_sub.add_parser(
        "verify",
        help="fail closed for tampered, stale, or incomplete temporal schedules",
    )
    resilience_verify.add_argument(
        "plan", help="workspace-contained factory.temporal-resilience-plan.v1 JSON path"
    )
    resilience_verify.add_argument("--root", default=".")
    resilience_verify.add_argument("--json", action="store_true")


def _handle_proof_card(args):
    if getattr(args, "local_details", False):
        return _handle_completion_card(args)
    from .adoption import (
        AdoptionError,
        proof_card_from_receipt,
        record_adoption_event,
    )

    workspace = Path(args.root).resolve()
    try:
        result = proof_card_from_receipt(
            workspace, Path(args.receipt), Path(args.out_dir or ".factory/share")
        )
        record_adoption_event(
            workspace,
            "proof_card_saved",
            evidence_sha256=result["card"]["card_sha256"],
        )
    except (AdoptionError, OSError) as exc:
        code = getattr(exc, "code", "E_PROOF_CARD_FAILED")
        error = {
            "schema": "factory.proof-card.error.v1",
            "code": code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"proof card failed: {code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("factory proof-card")
        print("=" * 44)
        print(f"outcome  : {result['card']['outcome']}")
        print(f"card     : {result['paths']['svg']}")
        print(
            "privacy  : no commands, paths, repository name, prompts, logs, or user identity"
        )
    return 0


def _handle_completion_card(args):
    from .adoption import AdoptionError, completion_card_from_receipt

    try:
        result = completion_card_from_receipt(
            Path(args.root),
            Path(args.receipt),
            Path(args.out_dir or ".factory/completion-details"),
        )
    except (AdoptionError, OSError) as exc:
        print(f"local completion summary failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(result["markdown"])
        print(f"Saved locally: {result['paths']['markdown']}")
    return 0


def _handle_adoption(args):
    from .adoption import (
        AdoptionError,
        adoption_status,
        export_adoption_status,
        record_adoption_event,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.adoption_cmd == "record":
            result = record_adoption_event(
                workspace, args.milestone, evidence_sha256=args.evidence_sha256
            )
        elif args.adoption_cmd == "export":
            result = export_adoption_status(workspace, Path(args.out))
        else:
            result = adoption_status(workspace)
    except (AdoptionError, OSError) as exc:
        code = getattr(exc, "code", "E_ADOPTION_FAILED")
        error = {
            "schema": "factory.adoption.error.v1",
            "code": code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"adoption failed: {code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("factory adoption")
        print("=" * 44)
        if args.adoption_cmd == "record":
            print(f"milestone: {result['event']['milestone']}")
            print(f"receipt  : {result['path']}")
        else:
            status = result.get("status", result)
            print(f"events   : {status['events']}")
            print(f"first    : {status['milestones']['first_proof_completed']}")
            print(f"returns  : {status['milestones']['seven_day_return']}")
            print(
                "boundary : local opt-in counts only; not users, conversion, or attribution"
            )
    return 0


def _workspace_path(workspace: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else workspace / path


def _bounded_output(
    workspace: Path, value: str, error_type, code: str, message: str
) -> Path:
    output = _workspace_path(workspace, value)
    try:
        output.resolve().relative_to(workspace)
    except ValueError as exc:
        raise error_type(code, message) from exc
    return output


def _handle_counterexample(args):
    from .counterexample import (
        CounterexampleError,
        compile_counterexample_plan,
        verify_counterexample_plan,
        write_counterexample_plan,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.counterexample_cmd == "plan":
            source = _workspace_path(workspace, args.source)
            out = _bounded_output(
                workspace,
                args.out,
                CounterexampleError,
                "COUNTEREXAMPLE_PATH_INVALID",
                "plan output must stay inside the workspace",
            )
            payload = compile_counterexample_plan(workspace, source)
            path = write_counterexample_plan(payload, out)
            payload = {**payload, "path": str(path.resolve())}
        else:
            plan = _workspace_path(workspace, args.plan)
            payload = verify_counterexample_plan(workspace, plan)
    except CounterexampleError as exc:
        error = {
            "schema": "factory.counterexample.error.v1",
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"counterexample failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory counterexample")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(
            f"cases     : {payload.get('facts', {}).get('case_count', payload.get('case_count', 0))}"
        )
        print(
            "authority : negative-proof planning only; execution, source writes, repair, approval, and publication are locked"
        )
    return 0 if args.counterexample_cmd == "plan" or payload["ok"] else 1


def _handle_guardrail(args):
    from .continuity import (
        ContinuityError,
        principal_from_args as continuity_principal_from_args,
    )
    from .guardrails import (
        GuardrailError,
        evaluate_guardrails,
        verify_guardrail_evaluation,
    )

    try:
        if args.guardrail_cmd == "evaluate":
            principal = continuity_principal_from_args(
                args.subject,
                args.tenant,
                args.roles.split(","),
                args.purposes.split(","),
            )
            payload = evaluate_guardrails(
                Path(args.manifest),
                Path(args.db),
                principal,
                changed_paths=args.changed,
            )
        else:
            payload = verify_guardrail_evaluation(
                json.loads(Path(args.evaluation).read_text(encoding="utf-8"))
            )
    except (GuardrailError, ContinuityError, OSError, json.JSONDecodeError) as exc:
        error = {
            "schema": "factory.guardrail.error.v1",
            "code": getattr(exc, "code", "GUARDRAIL_INPUT_INVALID"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"guardrail failed: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory guardrail")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(f"active    : {payload.get('facts', {}).get('active_count', 0)}")
        print(f"withheld  : {payload.get('facts', {}).get('withheld_count', 0)}")
        print(
            "boundary  : only redacted promoted metadata is evaluated; memory content, edits, execution, and promotion remain unavailable"
        )
    return 0


def _handle_resilience(args):
    from .resilience import (
        ResilienceError,
        compile_temporal_resilience_plan,
        verify_temporal_resilience_plan,
        write_temporal_resilience_plan,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.resilience_cmd == "plan":
            lineage = _workspace_path(workspace, args.lineage)
            out = _bounded_output(
                workspace,
                args.out,
                ResilienceError,
                "RESILIENCE_PATH_INVALID",
                "plan output must stay inside the workspace",
            )
            payload = compile_temporal_resilience_plan(workspace, lineage)
            path = write_temporal_resilience_plan(payload, out)
            payload = {**payload, "path": str(path.resolve())}
        else:
            plan = _workspace_path(workspace, args.plan)
            payload = verify_temporal_resilience_plan(workspace, plan)
    except ResilienceError as exc:
        error = {
            "schema": "factory.temporal-resilience.error.v1",
            "code": exc.code,
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"resilience failed: {exc.code}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory temporal resilience")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(
            f"schedules : {payload.get('facts', {}).get('schedule_count', payload.get('schedule_count', 0))}"
        )
        print(
            "authority : schedule derivation only; graph invocation, replay, checkpoint mutation, repair, and approval are locked"
        )
    return 0 if args.resilience_cmd == "plan" or payload["ok"] else 1


def run(args: Any) -> int:
    """Dispatch one bounded review-surface command."""
    handlers = {
        "proof-card": _handle_proof_card,
        "adoption": _handle_adoption,
        "counterexample": _handle_counterexample,
        "guardrail": _handle_guardrail,
    }
    handler = handlers.get(args.cmd, _handle_resilience)
    return handler(args)


def _print_file_policy(policy):
    if not policy:
        return
    print(
        f"File policy · {policy['total']} entries · {len(policy['leads'])} leads · {policy['gaps']} limited or skipped"
    )
    if checked := sum(row.get("records_checked", 0) for row in policy["files"]):
        print(f"  Data review · {checked} records checked locally · values omitted")
    for lead in policy["leads"][:8]:
        location = f" line {lead['line']}" if lead.get("line") else ""
        print(f"  Review {ascii(lead['path'])}{location} · {lead['message']}")
    if len(policy["leads"]) > 8:
        print("  Use --json for the complete list of review leads.")
    groups = {}
    for row in policy["files"]:
        if "reason_code" in row and row["handling"] != "python_lane":
            groups.setdefault(row["reason"], []).append(ascii(row["path"]))
    for reason, paths in groups.items():
        extra = f" (+{len(paths) - 4} more in --json)" if len(paths) > 4 else ""
        print(f"  {', '.join(paths[:4])}{extra} · {reason}")


def _print_staged_scope(result: dict) -> None:
    if scope := result.get("staged_scope"):
        print(
            f"Git index: {len(scope['captured'])} captured, {len(scope['excluded'])} excluded by size, "
            f"{len(scope.get('excluded_factory_paths', []))} reserved .factory paths skipped, "
            f"{len(scope['deleted_or_nonregular'])} deleted or nonregular; offline source checks."
        )
    _print_text_integrity(result.get("text_integrity"))


def _print_text_integrity(integrity):
    if not integrity:
        return
    counts = ", ".join(
        f"{kind} {row['checked']}/{row['matched']} checked, {row['failed']} failed"
        for kind, row in integrity["coverage"].items()
        if row["matched"]
    )
    if counts:
        print(f"integrity: {counts}. Syntax and text integrity only.")
    if integrity["unsupported_extensions"]:
        suffixes = ", ".join(map(ascii, integrity["unsupported_extensions"]))
        print(f"outside staged syntax checks: {suffixes}")
    if integrity["omitted_count"]:
        for gap in integrity.get("omitted", []):
            print(f"  {ascii(gap['path'])} · {gap['reason']}")


def _read_input(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _first_lap_init(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.initialize_first_lap(
        workspace,
        mission=args.mission,
        journeys=args.journeys,
        holdouts=args.holdouts,
        overwrite=args.force,
    )
    return result, 0


def _first_lap_status(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.first_lap_status(workspace)
    code = 0 if result.get("state") in {"INITIALIZED", "NOT_INITIALIZED"} else 1
    return result, code


def _first_lap_calibrate(
    args: Any, workspace: Path, first_lap: Any
) -> tuple[dict, int]:
    result = first_lap.verify_verifier_calibration(
        workspace, _read_input(args.input), strict=args.strict
    )
    code = 0 if result.get("state") == "CALIBRATED" else 1
    return result, code


def _first_lap_incident(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    payload = _read_input(args.input)
    result = first_lap.record_incident(workspace, payload)
    if args.promote:
        result = {
            "recorded": result,
            "promoted": first_lap.promote_incident(workspace, payload),
        }
    return result, 0


def _first_lap_promote(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    return first_lap.promote_incident(workspace, _read_input(args.input)), 0


def _first_lap_holdout(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.verify_holdout_boundary(
        workspace, _read_input(args.input), strict=args.strict
    )
    code = 0 if result.get("state") == "VERIFIED" else 1
    return result, code


def _first_lap_observe(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.verify_observed_first_lap(
        _read_input(args.input), strict=args.strict
    )
    code = 0 if result.get("state") == "OBSERVED" else 1
    return result, code


def _first_lap_failure(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    return (
        first_lap.classify_failure(
            args.kind,
            provider=args.provider,
            retry_after_seconds=args.retry_after,
            strict=args.strict,
        ),
        0,
    )


def _first_lap_verify(args: Any, workspace: Path, first_lap: Any) -> tuple[dict, int]:
    result = first_lap.verify_activation(
        workspace,
        calibration=_read_input(args.calibration),
        holdout=_read_input(args.holdout),
        observed=_read_input(args.observed),
        strict=args.strict,
        persist=args.persist,
    )
    code = 0 if result.get("state") == "READY" else 1
    return result, code


def _execute_first_lap_command(
    args: Any, workspace: Path, first_lap: Any
) -> tuple[dict, int]:
    handlers = {
        "init": _first_lap_init,
        "status": _first_lap_status,
        "calibrate": _first_lap_calibrate,
        "incident": _first_lap_incident,
        "promote": _first_lap_promote,
        "holdout": _first_lap_holdout,
        "observe": _first_lap_observe,
        "failure": _first_lap_failure,
    }
    handler = handlers.get(args.first_lap_cmd, _first_lap_verify)
    return handler(args, workspace, first_lap)


def _first_lap_error(exc: Exception) -> dict[str, Any]:
    return {
        "schema": "factory.first-lap.error.v1",
        "marker": "FIRST_LAP_BLOCKED",
        "code": getattr(exc, "code", "E_FIRST_LAP_INPUT"),
        "message": str(exc),
        "authority": "none",
    }


def _render_first_lap_success(result: dict[str, Any]) -> None:
    print(f"first lap: {result.get('marker', result.get('state', 'READY'))}")
    if result.get("paths"):
        for name, path in result["paths"].items():
            print(f"  {name}: {path}")
    if result.get("retry_allowed") is not None:
        print(f"retry allowed: {result['retry_allowed']}")


def _render_first_lap_result(args: Any, result: dict[str, Any], code: int) -> None:
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif code == 0:
        _render_first_lap_success(result)
    else:
        print(json.dumps(result, indent=2, sort_keys=True), file=sys.stderr)


def _print_oracle_hint(result: dict) -> None:
    """Tests scan cannot judge statically can be settled by running first-proof."""
    findings = (result.get("static_security") or {}).get("findings") or []
    unknown = [f for f in findings if f.get("code") == "QUALITY_UNKNOWN_TEST_ORACLE"]
    if not unknown:
        return
    first = unknown[0]
    print(
        f"tests    : {len(unknown)} with no assertion scan can recognize (QUALITY_UNKNOWN_TEST_ORACLE)."
        f" Prove whether {first.get('path', 'one')} (line {first.get('line', '?')}) can fail:"
        f" factory first-proof --test {first.get('path', '')}"
    )


def _print_scan_lane_blocks(result: dict) -> None:
    if result.get("fast_checks"):
        from .security_sensors.fast_checks import format_fast_checks

        for line in format_fast_checks(result["fast_checks"]):
            print(line)
    labels = {
        "python_ast_security": "Python security checks",
        "native_worker_execution": "Configured workers",
        "runtime_coverage": "Runtime coverage",
        "dependencies_and_supply_chain": "Dependencies and supply chain",
    }
    for lane in (result.get("deep_audit") or {}).get("lanes", []):
        if lane.get("state") == "BLOCKED":
            label = labels.get(lane["measurement_id"], lane["measurement_id"])
            print(
                f"blocking : {label}: {lane.get('next_action', 'Review this check.')}"
            )


_EVIDENCE_PURPOSES = {
    "candidate_inventory": "establish the source files in scope",
    "python_ast_security": "assess Python source",
    "native_worker_execution": "measure coverage with signed workers",
    "runtime_coverage": "measure executed statements and branches",
    "dependencies_and_supply_chain": "assess the declared dependencies",
    "non_python_security": "measure coverage for other languages",
    "pattern_and_guard_path_audit": "check required patterns and guard paths",
    "requirement_to_test_coverage": "link requirements to non-hollow tests",
    "documentation_integrity": "verify documentation against project evidence",
    "workflow_integrity": "verify the declared CI workflow",
}


def _print_scan_gaps(result: dict) -> None:
    """Explain missing evidence without implying that a rerun alone proves coverage."""
    deep = result.get("deep_audit")
    if not deep:
        print("not cov. : Test coverage receipt needed to measure executed code.")
        print(
            "not cov. : Worker receipts needed to establish language-specific coverage."
        )
        return
    for lane in deep.get("lanes", []):
        if lane.get("applicability_state") == "NOT_APPLICABLE":
            continue
        state = lane.get("measurement_state", lane.get("state"))
        if state not in {"NOT_MEASURED", "NOT_RUN", "INCOMPLETE", "REVIEW_REQUIRED"}:
            continue
        name = lane["measurement_id"]
        purpose = _EVIDENCE_PURPOSES.get(name, "verify " + name.replace("_", " "))
        need = "review" if state == "REVIEW_REQUIRED" else "evidence"
        print(f"not cov. : {name} needs {need} to {purpose}.")


def _print_scan_evidence_command(
    result: dict, root: str, max_files: int | None
) -> None:
    import os
    import shlex

    if result.get("staged_scope"):
        return
    deep = result.get("deep_audit")
    quoted_root = (
        "'" + root.replace("'", "''") + "'" if os.name == "nt" else shlex.quote(root)
    )
    command = f"factory scan --root {quoted_root} --deep"
    if max_files is not None:
        command += f" --max-files {max_files}"
    if deep is None:
        print(f"next     : Run applicable local evidence checks: {command}")
    elif any(
        lane.get("measurement_id") == "native_worker_execution"
        and lane.get("state") == "NOT_RUN"
        for lane in deep.get("lanes", [])
    ):
        print(
            f"next     : After configuring signed workers, run: {command} --worker-config .factory/native-worker-config.json"
        )


def _print_scan_next_actions(
    result: dict, finding_count: int, root: str, max_files: int | None
) -> None:
    if result["state"] == "INCOMPLETE":
        _print_scan_evidence_command(result, root, max_files)
        print("next     : Use --strict if automation requires complete evidence.")
    for action in result.get("next_actions", []):
        if not finding_count:
            action = action.replace(
                "Review every finding and unmeasured lane", "Review unmeasured lanes"
            )
            action = action.replace(
                "Review findings and worker coverage/challenge gaps",
                "Review worker coverage/challenge gaps",
            )
        print(f"next     : {action}")


def _precommit_configuration() -> str:
    return (
        "repos:\n  - repo: local\n    hooks:\n"
        "      - id: code-factory-scan\n        name: Code Factory staged scan (unmetered)\n"
        "        entry: factory scan --staged --sarif\n"
        "        language: system\n        pass_filenames: false\n"
        "        require_serial: true\n        types_or: [python]\n"
        "        stages: [pre-commit]\n"
        "      - id: factory-janitor-guard\n"
        "        name: The Janitor staged credential review\n"
        "        entry: factory ops janitor guard --staged --pre-commit\n"
        "        language: system\n"
        "        pass_filenames: false\n"
        "        require_serial: true\n"
        "        stages: [pre-commit]\n"
    )


def _print_scan_gate(gate: dict | None) -> None:
    if not gate:
        return
    why = f" ({', '.join(gate['reasons'])})" if gate["reasons"] else ""
    accepted = (
        f"; {gate['accepted']} accepted by {gate['baseline']['path']}"
        if gate["baseline"]
        else ""
    )
    expired = f", {gate['expired']} expired" if gate["expired"] else ""
    print(
        f"gate     : {gate['decision']}{why}; {gate['failing']} new finding(s) at "
        f"{gate['threshold']} or above{accepted}{expired}"
    )
