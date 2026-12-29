"""Bounded, lazily loaded CLI commands for full-stack evidence assurance."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .cli_coordination import _display_value, _read_current
import os

COMMAND_GROUP = "quality-harness"
OWNER = "quality-assurance"


def add_parser(sub: Any) -> None:
    """Register quality and capability-evidence parsers without loading engines."""
    add_quality_parser(sub)
    add_evidence_parser(sub)


def add_quality_parser(sub: Any) -> None:
    """Register quality evidence parsers without loading command engines."""
    quality_harness = sub.add_parser(
        "quality-harness",
        help="bind full-stack engineering evidence and six human UX judgments",
    )
    quality_sub = quality_harness.add_subparsers(required=True, dest="quality_cmd")
    quality_template = quality_sub.add_parser(
        "template", help="write a closed, unverified quality manifest"
    )
    quality_template.add_argument("--root", default=".")
    quality_template.add_argument("--out", required=True)
    quality_template.add_argument(
        "--ui", action="store_true", help="include the seven UI evidence checks"
    )
    quality_template.add_argument("--json", action="store_true")
    quality_verify = quality_sub.add_parser(
        "verify",
        help="verify bound evidence and human judgments without executing checks",
    )
    quality_verify.add_argument("manifest")
    quality_verify.add_argument("--root", default=".")
    quality_verify.add_argument("--out")
    quality_verify.add_argument(
        "--visual-receipt", help="replay optical evidence before quality review"
    )
    quality_verify.add_argument("--json", action="store_true")
    quality_spec_validate = quality_sub.add_parser(
        "spec-validate",
        help="strictly validate the Full-Stack UX Harness SSAT/YAML contract and write a local receipt",
    )
    quality_spec_validate.add_argument(
        "spec",
        help="workspace-contained specs/ssat/full-stack-ux-harness-v1.ssat.yaml or explicit v1alpha1 contract",
    )
    quality_spec_validate.add_argument("--root", default=".")
    quality_spec_validate.add_argument("--out")
    quality_spec_validate.add_argument("--json", action="store_true")
    quality_spec_verify = quality_sub.add_parser(
        "spec-verify",
        help="replay a Full-Stack UX Harness spec receipt against its current source",
    )
    quality_spec_verify.add_argument("receipt", help="workspace-contained spec receipt")
    quality_spec_verify.add_argument("--root", default=".")
    quality_spec_verify.add_argument("--json", action="store_true")
    visual = quality_sub.add_parser(
        "visual", help="measure a pinned local optical/behavior contract"
    )
    visual.add_argument("manifest")
    visual.add_argument("--contract-sha256", required=True)
    visual.add_argument("--execute", action="store_true")
    visual.add_argument("--root", default=".")
    visual.add_argument("--out")
    visual.add_argument("--json", action="store_true")


def add_evidence_parser(sub: Any) -> None:
    """Register capability evidence arguments without executing commands."""
    evidence_audit = sub.add_parser(
        "evidence-audit",
        help="bind capability claims to source and tests; execute only with --execute",
    )
    evidence_audit.add_argument(
        "manifest", nargs="?", default="evidence/capability-evidence.json"
    )
    evidence_audit.add_argument("--root", default=".")
    evidence_audit.add_argument(
        "--execute",
        action="store_true",
        help="run the reviewed manifest commands locally without a shell",
    )
    evidence_audit.add_argument("--json", action="store_true")


def run_evidence(args: Any) -> int:
    """Run capability evidence with its implementation imported on demand."""
    from .capability_evidence import CapabilityEvidenceError, audit_capability_evidence

    try:
        result = audit_capability_evidence(
            Path(args.root), Path(args.manifest), execute=args.execute
        )
    except (CapabilityEvidenceError, OSError, json.JSONDecodeError) as exc:
        error = {
            "marker": "CAPABILITY_EVIDENCE_BLOCKED",
            "code": getattr(exc, "code", "E_CAPABILITY_EVIDENCE_INPUT"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2) if args.json else f"{error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    print(
        json.dumps(result, indent=2)
        if args.json
        else f"{result['marker']}: {len(result['claims'])} claims; {result['execution_count']} executions.\n{result['claim_boundary']}"
    )
    return 0 if result["ok"] else 1


def _execute_quality_command(
    args: Any,
    write_quality_harness_template: Any,
    validate_ux_harness_spec: Any,
    verify_ux_harness_spec_receipt: Any,
    verify_quality_harness: Any,
) -> tuple[dict[str, Any], int]:
    if args.quality_cmd == "template":
        result = write_quality_harness_template(
            Path(args.root), Path(args.out), ui_in_scope=args.ui
        )
        return result, 0
    if args.quality_cmd == "spec-validate":
        result = validate_ux_harness_spec(
            Path(args.root),
            Path(args.spec),
            out=Path(args.out) if args.out else None,
        )
        return result, 0 if result["ok"] else 1
    if args.quality_cmd == "spec-verify":
        result = verify_ux_harness_spec_receipt(Path(args.root), Path(args.receipt))
        return result, 0 if result["ok"] else 1
    if args.quality_cmd == "visual":
        from .full_stack_ux_harness import run_visual_behavior_gate

        result = run_visual_behavior_gate(
            Path(args.root),
            Path(args.manifest),
            args.contract_sha256,
            execute=args.execute,
            out=Path(args.out) if args.out else None,
        )
        return result, 0 if result["decision"] == "PASS" else 1
    result = verify_quality_harness(
        Path(args.root),
        Path(args.manifest),
        out=Path(args.out) if args.out else None,
        visual_receipt=Path(args.visual_receipt)
        if getattr(args, "visual_receipt", None)
        else None,
    )
    code = 0 if result["decision"] == "READY_FOR_HUMAN_RELEASE_REVIEW" else 1
    return result, code


def _quality_error(exc: Exception) -> dict[str, Any]:
    return {
        "schema": "factory.full-stack-ux-harness.error.v1",
        "decision": "REJECTED",
        "code": getattr(exc, "code", "E_UX_INPUT"),
        "message": getattr(exc, "message", str(exc)),
        "authority": "none",
    }


def _print_quality_json(result: dict[str, Any], code: int) -> None:
    print(
        json.dumps(result, indent=2, sort_keys=True),
        file=sys.stderr if code == 2 else sys.stdout,
    )


def _print_quality_result(args: Any, result: dict[str, Any], code: int) -> None:
    if args.json:
        _print_quality_json(result, code)
    elif code == 0:
        print(f"Quality harness: {result.get('decision', 'TEMPLATE_WRITTEN')}")
        if result.get("path"):
            print(f"Receipt: {result['path']}")
        elif result.get("source"):
            print(f"Source: {result['source']}")
    else:
        _print_quality_json(result, code)


def run_quality(args: Any) -> int:
    """Run full-stack quality assurance after the command is selected."""
    from .full_stack_ux_harness import (
        FullStackUXHarnessError,
        verify_quality_harness,
        write_quality_harness_template,
    )
    from .full_stack_ux_spec import (
        FullStackUXSpecError,
        validate_ux_harness_spec,
        verify_ux_harness_spec_receipt,
    )

    try:
        result, code = _execute_quality_command(
            args,
            write_quality_harness_template,
            validate_ux_harness_spec,
            verify_ux_harness_spec_receipt,
            verify_quality_harness,
        )
    except (
        FullStackUXHarnessError,
        FullStackUXSpecError,
        OSError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = _quality_error(exc)
        code = 2
    _print_quality_result(args, result, code)
    return code


def _review_security_evidence(args, root, report, snapshot):
    """Bind a requested defensive observation to a clean PR diff and exact environment."""
    from .external_evidence import ExternalEvidenceError, verify_imported_redteam_report

    values = [
        getattr(args, "redteam_" + key, None)
        for key in ("receipt", "sha256", "project", "test", "environment")
    ]
    if not any(v is not None for v in values):
        return
    lane = next((row for row in report["lanes"] if row["lane"] == "red_team"), None)
    if lane is None:
        lane = {"lane": "red_team", "authority": "observed_external"}
        report["lanes"].append(lane)
    lane["state"] = "BLOCK"
    lane.pop("receipt_sha256", None)
    lane.pop("verdict", None)
    if not all(values) or not args.since:
        raise ValueError(
            "RED-TEAM readback requires --since and all five --redteam-* values."
        )
    receipt, digest, project, test, environment = values
    scope = dict(
        project_id=project,
        test_id=test,
        environment_fingerprint=environment,
        snapshot_id=snapshot["change_sha256"],
        code_version=snapshot["head"],
    )
    try:
        proof = verify_imported_redteam_report(
            root, Path(receipt), receipt_sha256=digest, scope=scope
        )
    except (ExternalEvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(
            "RED-TEAM report unavailable or mismatched. Check the receipt pin, Git scope and environment."
        ) from exc
    lane.update(receipt_sha256=proof["receipt_sha256"], verdict=proof["verdict"])
    if proof["verdict"] != "passed":
        raise ValueError(
            "The bound RED-TEAM report records a failed audit. Review it and supply a verified retest."
        )
    lane.update(state="PASS")


def add_scan_parser(sub: Any, *, telemetry: bool = False) -> None:
    """Register the same scan options for quick and full discovery."""
    scan = sub.add_parser(
        "scan",
        allow_abbrev=False,
        add_help=not telemetry,
        exit_on_error=not telemetry,
        help="check your code and show findings, missing checks, and next steps",
        description=(
            "Run local checks and authorized configured workers. Use --static-only "
            "to skip workers, --check-deps to look up pinned dependencies on OSV, "
            "or --no-fast-checks to skip built-in patterns and dependency checks."
        ),
        epilog=(
            "Exit 0: no blocking findings/checks (advisories may remain). Exit 1: "
            "--fail-on found findings at or above its severity that the baseline "
            "does not accept. Exit 2: blocked or invalid analysis, new HIGH or "
            "CRITICAL findings without --fail-on, or an incomplete result under --strict. "
            "Exit 3: workspace scan could not start due to quota or entitlement. "
            "Exit 4: incomplete semantic checks. Python and built-in pattern findings "
            "feed the gate. Dependency leads are advisory."
        ),
    )
    roots = scan.add_mutually_exclusive_group()
    roots.add_argument("workspace", nargs="?", metavar="PATH", help="root (.)")
    roots.add_argument("--root", metavar="PATH", help="workspace directory")
    scan.add_argument(
        "--time-budget",
        type=float,
        metavar="SECONDS",
        help="Wall-clock limit (150s for --full, otherwise 90s). A deadline returns 5 with partial coverage.",
    )
    scan.add_argument(
        "--max-files",
        type=int,
        help="Python source budget and separate staged text budget, 1..2000 (default: 2000)",
    )
    scan.add_argument(
        "--partition",
        metavar="INDEX/COUNT",
        help="split only the Python lane with --static-only (e.g. 1/3). Other work is not partitioned",
    )
    scan.add_argument("--since-last", action="store_true", help="compare scan findings")
    scan_scope = scan.add_mutually_exclusive_group()
    scan_scope.add_argument(
        "--full",
        "--deep",
        action="store_true",
        help="scan the entire workspace and run all applicable local lanes",
    )
    scan_scope.add_argument(
        "--worktree",
        action="store_true",
        help="deep scan of working files. Mark the receipt UNCOMMITTED even on a clean checkout",
    )
    scan_scope.add_argument(
        "--static-only",
        action="store_false",
        dest="deep",
        help="retained for compatibility; run Python source checks without configured workers",
    )
    scan_scope.add_argument(
        "--staged",
        action="store_true",
        help="scan bounded regular staged Git blobs offline, excluding reserved .factory paths",
    )
    scan.add_argument(
        "--worker-config",
        help="workspace-relative signed worker configuration; otherwise discover .factory/native-worker-config.json",
    )
    fmt = scan.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--sarif", action="store_true")
    fmt.add_argument("--output-contract", "--output-contr", action="store_true")
    fmt.add_argument("--pre-commit-config", "--pre-commit-confi", action="store_true")
    dependencies = scan.add_mutually_exclusive_group()
    dependencies.add_argument(
        "--check-deps",
        action="store_true",
        help="send pinned package names and versions to api.osv.dev for an advisory lookup",
    )
    dependencies.add_argument(
        "--no-deps",
        action="store_true",
        help="keep dependency advisory lookup offline (the default)",
    )
    scan.add_argument(
        "--no-fast-checks",
        action="store_true",
        help="skip the built-in polyglot pattern checks and the dependency check",
    )
    scan.add_argument(
        "--require-complete",
        "--strict",
        action="store_true",
        help="CI policy: exit 2 unless state and verdict are both PASS; retain advisory default",
    )
    scan.add_argument(
        "--fail-on",
        type=str.lower,
        choices=("critical", "high", "medium", "low"),
        help="CI gate: exit 1 when a finding at or above this severity is not "
        "accepted by the baseline (default: new HIGH or CRITICAL findings exit 2)",
    )
    scan.add_argument(
        "--explain",
        action="store_true",
        help="alone, show scope and exit codes immediately. With PATH, scan and show evidence",
    )
    scan.add_argument(
        "--detailed-exit-codes",
        action="store_true",
        help="separate findings (1), blocked (2), entitlement (3), incomplete (4) and budget (5)",
    )
    review = scan.add_mutually_exclusive_group()
    review.add_argument(
        "--recheck-review",
        action="store_true",
        help="recheck a prior static baseline review with --json, without writing or accepting findings",
    )
    review.add_argument(
        "--fix",
        action="store_true",
        help="preview bounded Python changes and press Enter to apply and recheck; "
        "with --json, list them without writing",
    )
    review.add_argument(
        "--triage",
        action="store_true",
        help="review individual findings in a trusted local terminal",
    )
    baseline = scan.add_mutually_exclusive_group()
    baseline.add_argument(
        "--baseline",
        metavar="PATH",
        help="workspace-relative accepted-findings file "
        "(default: .factory/scan-baseline.json when present)",
    )
    baseline.add_argument("--no-baseline", action="store_true", help="ignore baseline")
    scan.add_argument(
        "--update-baseline",
        action="store_true",
        help="accept every current finding in the baseline; needs --owner and --reason",
    )
    scan.add_argument("--owner", help="owner of findings accepted by --update-baseline")
    scan.add_argument("--reason", help="why --update-baseline accepts these findings")
    scan.add_argument(
        "--expires",
        metavar="YYYY-MM-DD",
        help="expiry for --update-baseline (default: 90 days; at most 366)",
    )
    scan.add_argument("--ticket", help="tracking ticket for --update-baseline waivers")
    scan.add_argument("--approver", help="who approved --update-baseline waivers")
    scan.add_argument(
        "--dispute",
        action="append",
        metavar="FINDING_ID",
        help="record a reviewed false positive: needs --owner, --reason and a "
        "different --approver; lapses within 30 days",
    )
    for flag, help_text in (
        ("oracle-evidence", "workspace-relative DSSE per-test mutation attestation"),
        ("oracle-trust-root", "workspace-relative oracle-verifier public trust root"),
        ("oracle-trust-sha256", "operator-pinned trust root SHA-256"),
        ("oracle-environment-sha256", "expected runner/environment contract SHA-256"),
        ("sarif-out", "also write the --sarif document to this workspace path"),
        (
            "policy-waivers",
            "workspace policy whose [waivers] rules govern baseline acceptances",
        ),
    ):
        scan.add_argument("--" + flag, help=help_text)


_ACCEPTANCE_FLAGS = ("owner", "reason", "expires", "ticket", "approver")


def _scan_acceptance(args: Any) -> dict[str, str | None]:
    """Owner, reason, expiry, optional ticket/approver and the waiver policy."""
    flags = {key: getattr(args, key, None) for key in _ACCEPTANCE_FLAGS}
    disputes = tuple(getattr(args, "dispute", None) or ())
    return {
        **flags,
        "policy": getattr(args, "waiver_policy", None),
        "disputes": disputes,
    }


def _scan_waiver_policy(args: Any) -> dict | None:
    """Load the waiver policy and check the SARIF path before any scan runs."""
    from .first_lap import _scan_baseline_file
    from .policy_compiler import load_waiver_policy

    if getattr(args, "sarif_out", None):
        _scan_baseline_file(Path(args.root), args.sarif_out, "SARIF output")
    relative = getattr(args, "policy_waivers", None)
    policy = load_waiver_policy(Path(args.root), relative) if relative else None
    args.waiver_policy = policy
    return policy


def _validate_scan_acceptance(args: Any, policy: dict | None) -> None:
    from .first_lap import _BASELINE_MAX_DAYS, _dispute_limit, scan_baseline_expiry

    details = _scan_acceptance(args)
    if not all((details[key] or "").strip() for key in ("owner", "reason")):
        raise ValueError(
            "--update-baseline needs --owner and --reason so every accepted "
            "finding has an accountable owner"
        )
    if args.staged or args.partition or args.no_baseline:
        raise ValueError("--update-baseline needs a full workspace scan")
    for key in ("owner", "reason", "ticket", "approver"):
        setattr(args, key, (details[key] or "").strip() or None)
    required = [
        f"--{key}"
        for key in ("ticket", "approver")
        if policy and policy[f"require_{key}"] and not getattr(args, key)
    ]
    if required:
        raise ValueError(
            f"waiver policy {policy['path']} needs {' and '.join(required)} "
            "for --update-baseline"
        )
    limit = policy["max_days"] if policy else _BASELINE_MAX_DAYS
    if details["disputes"]:
        limit = _dispute_limit(args.owner, args.approver, policy, limit)
    args.expires = scan_baseline_expiry(args.expires, max_days=limit)


def _scan_baseline_request(args: Any) -> dict | None:
    """Validate baseline flags and load the committed baseline before any scan runs."""
    from .first_lap import reviewed_scan_inputs

    policy = _scan_waiver_policy(args)
    if getattr(args, "dispute", None):
        args.update_baseline = True
    if getattr(args, "update_baseline", False):
        _validate_scan_acceptance(args, policy)
    elif any(getattr(args, key, None) is not None for key in _ACCEPTANCE_FLAGS):
        raise ValueError(
            "--owner, --reason, --expires, --ticket and --approver apply only to "
            "--update-baseline"
        )
    return reviewed_scan_inputs(args, policy)


def _write_scan_sarif_out(args: Any, result: dict, code: int) -> int:
    """Write the same SARIF document `--sarif` prints, atomically, in the workspace."""
    from .first_lap import write_scan_sarif
    from .protocol import _scan_sarif, scan_output_contract

    try:
        document = _scan_sarif(result, code, contract=scan_output_contract())
        write_scan_sarif(Path(args.root), args.sarif_out, document)
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"SARIF not written: {exc}", file=sys.stderr)
        return 2
    return code


def _scan_review_requested(args):
    return bool(getattr(args, "fix", False) or getattr(args, "triage", False))


def _scan_preferences(args):
    if Path(args.root).is_file():
        raise ValueError("scan checks a folder. Pass the folder that holds this file")
    _project_scan_options(args)
    if not _scan_review_requested(args):
        return
    # --fix --json lists the proposed edits for agents and writes nothing.
    listing = bool(getattr(args, "fix", False) and getattr(args, "json", False))
    if any(
        getattr(args, name, False)
        for name in (
            "staged",
            "partition",
            *(() if listing else ("json",)),
            "sarif",
            "update_baseline",
            "worker_config",
            "check_deps",
        )
    ):
        raise ValueError(
            "--fix and --triage require a local, unpartitioned workspace scan"
        )
    if not listing and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError(
            "--fix and --triage require an interactive terminal; "
            "use --fix --json to list the proposed edits"
        )


def _print_scan_elapsed(result: dict, elapsed: float | None) -> None:
    if elapsed is None:
        return
    cached = ((result.get("fast_checks") or {}).get("patterns") or {}).get("cache_hits")
    suffix = f" ({cached} sensor files cached)" if cached else ""
    print(f"elapsed  : {elapsed:.2f}s{suffix}")


def _print_scan_blocking_reason(
    security: dict, coverage: dict, gate: dict | None = None
) -> None:
    discovered = coverage.get("files_discovered", 0)
    limit = coverage.get("limit") or discovered
    if discovered > limit and coverage.get("files_attempted") == 0:
        from .runtime_audit_common import MAX_SECURITY_SOURCE_FILES

        print(
            f"why      : BLOCKED: {discovered} Python files exceed the scan limit of {limit}."
        )
        if discovered <= MAX_SECURITY_SOURCE_FILES:
            print(
                f"next     : Rerun with --max-files {discovered} or scan a smaller folder."
            )
        else:
            print("next     : Scan a smaller folder with factory scan --root PATH.")
        return
    gate = gate or {}
    accepted = {row["finding_id"] for row in gate.get("accepted_findings", [])}
    if accepted and gate["decision"] == "PASS":
        return
    blocking = [
        row
        for row in security.get("findings", [])
        if row.get("finding_id") not in accepted
        and str(row.get("severity", "")).upper() in {"CRITICAL", "HIGH"}
    ]
    if len(blocking) == 1:
        finding = blocking[0]
        kind = (
            "credential lead"
            if finding.get("code") == "SECURITY_HARDCODED_SECRET"
            else "finding"
        )
        print(
            f"why      : BLOCKED: 1 {_display_value(finding['severity']).upper()} {kind} "
            f"at {_display_value(finding.get('path', '.'))}:{_display_value(finding.get('line', 1))}"
        )
    elif blocking:
        print(
            f"why      : BLOCKED: {len(blocking)} HIGH or CRITICAL source results, listed above."
        )


def _project_scan_options(args):
    root = Path(args.root)
    file = root / "factory.toml"
    if not file.exists() and not file.is_symlink():
        return
    raw = _read_current(root, "factory.toml")
    if not raw or len(raw) > 65536:
        raise ValueError("factory.toml must be nonempty and at most 64 KiB")
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib
    config = tomllib.loads(raw.decode("utf-8-sig"))
    scan = config.get("scan", {})
    if not isinstance(scan, dict) or set(scan) - {
        "baseline",
        "fail_on",
        "ignore_paths",
    }:
        raise ValueError(
            "factory.toml [scan] supports fail_on, baseline and ignore_paths"
        )
    _apply_scan_options(args, scan)


def _apply_scan_options(args, scan):
    level = scan.get("fail_on", "high")
    if level not in ("low", "medium", "high", "critical"):
        raise ValueError("invalid factory.toml fail_on")
    if "fail_on" in scan and args.fail_on is None:
        if level == "critical":
            print(
                "factory.toml cannot raise the default HIGH threshold. "
                "Pass --fail-on critical to select CRITICAL explicitly.",
                file=sys.stderr,
            )
        else:
            args.fail_on = level
    if "baseline" in scan and not (args.no_baseline or args.baseline):
        if not isinstance(scan["baseline"], str) or not scan["baseline"].endswith(
            ".json"
        ):
            raise ValueError("factory.toml baseline must name a project JSON file")
        args.baseline = scan["baseline"]
    ignore = scan.get("ignore_paths", [])
    if not isinstance(ignore, list) or not all(
        isinstance(p, str) and 0 < len(p) <= 256 for p in ignore
    ):
        raise ValueError("ignore_paths must be a list of relative display globs")
    args.ignore_paths = ignore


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
    if (result.get("timing") or {}).get("python_files_scanned"):
        print(
            "SQL injection: static analysis covers recognized calls. Review unresolved receivers and unsupported ORM methods separately."
        )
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
    disputed = f", {gate['disputed']} disputed" if gate.get("disputed") else ""
    print(
        f"gate     : {gate['decision']}{why}; {gate['failing']} new finding(s) at "
        f"{gate['threshold']} or above{accepted}{disputed}{expired}"
    )
    if gate.get("legacy_unwaivable"):
        print(
            f"warning  : {gate['legacy_unwaivable']} CRITICAL/secret acceptance(s) "
            f"stop counting on {gate['legacy_sunset']}. Fix them, or record a "
            "reviewed false positive with factory scan --dispute FINDING_ID "
            "--owner O --reason R --approver A"
        )
