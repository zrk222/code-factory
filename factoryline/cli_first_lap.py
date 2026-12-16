"""CLI boundary for the human-observed First Lap activation gate."""

from __future__ import annotations

import hashlib
import json
import argparse
import re
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .repo_coordination import (
    CheckDeadline,
    _INDEX_DIFF,
    _check_digest,
    _check_dirty as _check_dirty,
    _check_git as _check_git,
    _check_snapshot,
    _index_changes,
    _remaining,
)
from .protocol import (
    POLYGLOT_SUFFIXES,
    _sarif_rule as _sarif_rule,
    _sarif_message as _sarif_message,
    _sarif_location as _sarif_location,
    _sarif_result,
    worker_coverage_rows,
)


def add_scan_parser(sub: Any, *, telemetry: bool = False) -> None:
    """Register the same scan options for quick and full discovery."""
    scan = sub.add_parser(
        "scan",
        add_help=not telemetry,
        exit_on_error=not telemetry,
        help="check your code and show findings, missing checks, and next steps",
        description=(
            "Run local checks and authorized configured workers. Use --static-only "
            "to skip workers, --check-deps to look up pinned dependencies on OSV, "
            "or --no-fast-checks to omit supplemental leads."
        ),
        epilog=(
            "Exit 0: no blocking findings/checks (advisories may remain). Exit 1: "
            "--fail-on found findings at or above its severity that the baseline "
            "does not accept. Exit 2: blocked or invalid analysis, new HIGH or "
            "CRITICAL findings without --fail-on, or an incomplete result under --strict. "
            "Exit 3: workspace scan could not start due to quota or entitlement. "
            "INCOMPLETE means evidence gaps remain. Base static analysis covers Python. "
            "Supplemental leads are advisory."
        ),
    )
    roots = scan.add_mutually_exclusive_group()
    roots.add_argument(
        "workspace", nargs="?", metavar="PATH", help="workspace (default: .)"
    )
    roots.add_argument(
        "--root", metavar="PATH", help="workspace (same as positional PATH)"
    )
    scan.add_argument(
        "--max-files",
        type=int,
        help="Python source budget and separate staged text budget, 1..2000 (default: 2000)",
    )
    scan.add_argument(
        "--partition",
        metavar="INDEX/COUNT",
        help="scan one numbered subset of Python files with --static-only (e.g. 1/3)",
    )
    scan_scope = scan.add_mutually_exclusive_group()
    scan_scope.add_argument(
        "--deep",
        action="store_true",
        default=True,
        help="use the default full local scan (retained for compatibility)",
    )
    scan_scope.add_argument(
        "--static-only",
        action="store_false",
        dest="deep",
        help="run Python source checks without configured workers",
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
    formats = scan.add_mutually_exclusive_group()
    for flag in ("json", "sarif", "output-contract", "pre-commit-config"):
        formats.add_argument("--" + flag, action="store_true")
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
        help="skip the built-in PHP/JS/TS/Ruby/Go pattern checks and the dependency check",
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
    baseline = scan.add_mutually_exclusive_group()
    baseline.add_argument(
        "--baseline",
        metavar="PATH",
        help="workspace-relative accepted-findings file "
        "(default: .factory/scan-baseline.json when present)",
    )
    baseline.add_argument(
        "--no-baseline", action="store_true", help="ignore accepted findings"
    )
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
    for flag, help_text in (
        ("oracle-evidence", "workspace-relative DSSE per-test mutation attestation"),
        ("oracle-trust-root", "workspace-relative oracle-verifier public trust root"),
        ("oracle-trust-sha256", "operator-pinned trust root SHA-256"),
        ("oracle-environment-sha256", "expected runner/environment contract SHA-256"),
    ):
        scan.add_argument("--" + flag, help=help_text)


def add_parser(sub: Any) -> None:
    """Register scan and the First Lap activation and observation commands."""
    _check_options(sub)
    adopt = sub.add_parser(
        "adopt",
        help="inspect local tools and choose a project proof without running tests",
    )
    adopt.add_argument("--root", default=".")
    adopt.add_argument("--json", action="store_true")
    adopt.add_argument(
        "--verify-workers",
        nargs="?",
        const=".factory/native-worker-config.json",
        metavar="CONFIG",
        help="check a signed worker plan and authorization offline without launching workers",
    )
    adopt.add_argument(
        "--details", action="store_true", help="show all suggested workflows"
    )
    first_proof = sub.add_parser(
        "first-proof",
        help="see a test pass even after its example feature is broken",
    )
    first_proof.add_argument("--root", default=".")
    first_proof.add_argument("--out-dir", help="workspace-contained output directory")
    first_proof.add_argument("--json", action="store_true")
    first_proof.add_argument(
        "--discover",
        action="store_true",
        help="list test file hints and proof routes without running project code",
    )
    first_proof.add_argument(
        "--comment-out",
        type=Path,
        help="also write a pull-request comment (Markdown) to this file",
    )
    first_proof.add_argument(
        "--no-share",
        action="store_true",
        help="leave the one-click share buttons out of --comment-out",
    )
    first_proof.add_argument(
        "--t3-checkpoint",
        type=Path,
        help="ready checkpoint export from the T3 projection reader",
    )
    first_proof.add_argument(
        "--checkpoint-status",
        action="store_true",
        help="read current proof without running tests",
    )
    first_proof.add_argument(
        "--checkpoint-store", type=Path, help="directory for local checkpoint receipts"
    )
    mission = first_proof.add_mutually_exclusive_group()
    mission.add_argument(
        "--checkpoint-mission",
        metavar="FEATURE",
        help="bind a feature to this T3 thread",
    )
    mission.add_argument(
        "--current-mission",
        action="store_true",
        help="open the T3 mission without running tests",
    )
    first_proof.add_argument(
        "--require-strict-spec",
        action="store_true",
        help="require a current strict SpecLine gate before binding a T3 mission",
    )
    first_proof.add_argument(
        "--mine",
        action="store_true",
        help="run the proof on one of your own pytest tests, in a temporary copy",
    )
    proof_manifests = first_proof.add_mutually_exclusive_group()
    proof_manifests.add_argument(
        "--typescript-manifest",
        type=Path,
        metavar="PATH",
        help="run one reviewed JS or TS mutant and its trusted local tests through ForgeLine",
    )
    proof_manifests.add_argument(
        "--native-manifest",
        type=Path,
        metavar="PATH",
        help="run one reviewed native-language mutant and its trusted local tests",
    )
    first_proof.add_argument(
        "--python",
        help="interpreter for your tests (default: project .venv, then python3)",
    )
    first_proof.add_argument(
        "--since",
        metavar="REF",
        help="only tests of functions changed since REF, e.g. origin/main (implies --mine)",
    )
    first_proof.add_argument(
        "--test",
        metavar="NODEID",
        help="re-check one test, e.g. tests/test_pricing.py::test_total (implies --mine)",
    )
    first_proof.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 when a test misses the break or a changed function has no test (for hooks)",
    )
    first_proof.add_argument(
        "--print-hooks",
        action="store_true",
        help="print post-edit First Proof hook configs for Claude Code, Cursor, Codex, and T3 Code",
    )
    add_scan_parser(sub)
    first_lap = sub.add_parser(
        "first-lap", help="prepare and verify the human-observed first activation lap"
    )
    first_lap_sub = first_lap.add_subparsers(required=True, dest="first_lap_cmd")
    first_lap_init = first_lap_sub.add_parser(
        "init",
        help="write MISSION.md, END-TO-END.md, verifier-only HOLDOUT.md, and an immutable receipt",
    )
    first_lap_init.add_argument("--root", default=".")
    first_lap_init.add_argument(
        "--mission",
        default="Deliver the requested outcome without violating the forbidden outcomes.",
    )
    first_lap_init.add_argument("--journey", action="append", dest="journeys")
    first_lap_init.add_argument("--holdout", action="append", dest="holdouts")
    first_lap_init.add_argument(
        "--force",
        action="store_true",
        help="replace only the generated files and receipt",
    )
    first_lap_init.add_argument("--json", action="store_true")
    first_lap_status = first_lap_sub.add_parser(
        "status",
        help="read and integrity-check the initialized First Lap files without executing them",
    )
    first_lap_status.add_argument("--root", default=".")
    first_lap_status.add_argument("--json", action="store_true")
    first_lap_calibrate = first_lap_sub.add_parser(
        "calibrate",
        help="verify approved, defective, and wrong-candidate calibration cases",
    )
    first_lap_calibrate.add_argument(
        "input",
        help="JSON object containing approved_candidate, defective_candidate, and wrong_candidate statuses",
    )
    first_lap_calibrate.add_argument("--root", default=".")
    first_lap_calibrate.add_argument(
        "--strict",
        action="store_true",
        help="require candidate and contract identity bindings",
    )
    first_lap_calibrate.add_argument("--json", action="store_true")
    first_lap_incident = first_lap_sub.add_parser(
        "incident", help="append a complete incident-to-invariant chain"
    )
    first_lap_incident.add_argument("input", help="incident JSON object")
    first_lap_incident.add_argument("--root", default=".")
    first_lap_incident.add_argument(
        "--promote",
        action="store_true",
        help="also compile the incident into a permanent regression gate",
    )
    first_lap_incident.add_argument("--json", action="store_true")
    first_lap_promote = first_lap_sub.add_parser(
        "promote",
        help="compile an incident JSON object into a permanent regression gate",
    )
    first_lap_promote.add_argument("input", help="incident JSON object")
    first_lap_promote.add_argument("--root", default=".")
    first_lap_promote.add_argument("--json", action="store_true")
    first_lap_holdout = first_lap_sub.add_parser(
        "holdout", help="verify verifier-only holdout binding and contamination state"
    )
    first_lap_holdout.add_argument("input", help="holdout boundary JSON object")
    first_lap_holdout.add_argument("--root", default=".")
    first_lap_holdout.add_argument("--json", action="store_true")
    first_lap_holdout.add_argument(
        "--strict", action="store_true", help="require an externally isolated holdout"
    )
    first_lap_observe = first_lap_sub.add_parser(
        "observe", help="verify the exact human-observed first-lap phase sequence"
    )
    first_lap_observe.add_argument(
        "input", help="JSON array of phase/evidence_sha256 events"
    )
    first_lap_observe.add_argument(
        "--strict",
        action="store_true",
        help="require named human observer and run metadata",
    )
    first_lap_observe.add_argument("--json", action="store_true")
    first_lap_failure = first_lap_sub.add_parser(
        "failure", help="classify a failure and derive its retry policy"
    )
    first_lap_failure.add_argument(
        "kind",
        choices=[
            "definitive_product_failure",
            "transient_provider_failure",
            "unverifiable_candidate_identity",
            "stale_evidence",
            "environment_setup_failure",
        ],
    )
    first_lap_failure.add_argument("--provider")
    first_lap_failure.add_argument("--retry-after", type=int)
    first_lap_failure.add_argument(
        "--strict",
        action="store_true",
        help="require provider evidence for retryable failures",
    )
    first_lap_failure.add_argument("--json", action="store_true")
    first_lap_verify = first_lap_sub.add_parser(
        "verify",
        help="compose calibration, holdout, and observed-lap receipts into one activation gate",
    )
    first_lap_verify.add_argument("--calibration", required=True)
    first_lap_verify.add_argument("--holdout", required=True)
    first_lap_verify.add_argument("--observed", required=True)
    first_lap_verify.add_argument("--root", default=".")
    first_lap_verify.add_argument(
        "--strict",
        action="store_true",
        help="require all identity, isolation, observation, and incident gates",
    )
    first_lap_verify.add_argument(
        "--persist", action="store_true", help="write immutable activation receipt"
    )
    first_lap_verify.add_argument("--json", action="store_true")


def _check_options(sub: Any) -> None:
    check = sub.add_parser(
        "check", help="one bounded local verdict for staged files or a clean PR"
    )
    check.add_argument(
        "--run-bricks",
        action="store_true",
        help="run Assembly for approved, trusted --task missions before checking evidence",
    )
    check.add_argument(
        "--autopilot",
        metavar="FEATURE",
        help="run a feature mission and its gates with --since BASE --trust-tests",
    )
    check.add_argument("--root", default=".")
    check.add_argument(
        "--recheck-repair",
        type=Path,
        metavar="RECEIPT",
        help="verify an applied test patch against its pinned prior check",
    )
    check.add_argument(
        "--prior-sha256", help="previous check receipt_sha256 from trusted storage"
    )
    check.add_argument(
        "--watch",
        action="store_true",
        help="reuse one staged worker via prepare/check/quit lines on stdin; requires --json",
    )
    check.add_argument(
        "--feature",
        help="also verify this assembly feature against current local evidence",
    )
    check.add_argument(
        "--physical-matrix",
        type=Path,
        help="require physical iOS and Android evidence for this commit",
    )
    check.add_argument(
        "--billing-policy-sha256",
        help="trusted exemption digest for the explicit or detected physical matrix",
    )
    check.add_argument(
        "--check-deps",
        action="store_true",
        help="allow package names and versions to be checked with OSV on a clean revision",
    )
    check.add_argument(
        "--heal-receipt",
        type=Path,
        help="approved Journey heal-verify receipt for the current Git patch",
    )
    check.add_argument(
        "--heal-sha256", help="trusted SHA-256 of the full Journey receipt file"
    )
    manifests = check.add_mutually_exclusive_group()
    manifests.add_argument(
        "--native-manifest", help="reviewed native mutation on the changed paths"
    )
    manifests.add_argument(
        "--typescript-manifest",
        help="reviewed JavaScript or TypeScript mutation on the changed paths",
    )
    workers = check.add_mutually_exclusive_group()
    workers.add_argument(
        "--worker-config", help="use local signed native workers on a clean PR revision"
    )
    workers.add_argument(
        "--deep",
        dest="worker_config",
        action="store_const",
        const=".factory/native-worker-config.json",
        help="run signed workers from .factory/native-worker-config.json with --since BASE",
    )
    check.add_argument(
        "--task",
        choices=("feature", "fix", "debug", "refactor", "dependency"),
        help="require an explicit maintenance mission and its change evidence",
    )
    check.add_argument(
        "--incident", type=Path, help="pinned sanitized production regression record"
    )
    check.add_argument("--incident-sha256", help="externally retained incident digest")
    check.add_argument(
        "--repair-oracle",
        type=Path,
        metavar="PATH",
        help="try one test-only assertion in a disposable copy using sealed expected results",
    )
    check.add_argument(
        "--intent-sha256", help="independently retained Oracle contract digest"
    )
    check.add_argument(
        "--python",
        type=Path,
        metavar="PATH",
        help="project interpreter with pytest (requires --trust-tests)",
    )
    scope = check.add_mutually_exclusive_group()
    scope.add_argument(
        "--staged", action="store_true", help="offline index scan (default)"
    )
    scope.add_argument(
        "--since",
        metavar="BASE",
        help="scan clean checkout and check changes since BASE",
    )
    check.add_argument(
        "--trust-tests",
        action="store_true",
        help="allow First Proof to execute project tests with your permissions",
    )
    check.add_argument(
        "--strict", action="store_true", help="block on incomplete requested checks"
    )
    check.add_argument(
        "--agent",
        action="store_true",
        help="require a sealed HSF harness, agent contract, complete coverage and a caught mutation",
    )
    check.add_argument(
        "--budget",
        type=int,
        help="set a shared 1-300s deadline (default 10s per staged path up to 300s, 300s PR)",
    )
    check.add_argument("--json", action="store_true")


_SECURITY_CONTROLS = {
    "static": "Resolve source coverage and static findings.",
    "patterns": "Check the offline pattern scan and excluded paths.",
    "dependencies": "Use --since BASE --check-deps and resolve unknown or affected packages.",
    "workers": "Use --since BASE --worker-config PATH with signed workers.",
    "agent_policy": "Run the reviewed mission with --agent and its sealed harness.",
}


def _required_security(rules):
    """Apply a separate list for each scope, from the trusted Git base only."""
    policy = rules.get("required_security", {})
    if not isinstance(policy, dict) or set(policy) - {"pr", "staged"}:
        raise ValueError("required_security must map staged or pr to a control list.")
    for scope, names in policy.items():
        allowed = (
            {"static", "patterns"} if scope == "staged" else _SECURITY_CONTROLS.keys()
        )
        if not isinstance(names, list) or not all(
            isinstance(k, str) and k in allowed for k in names
        ):
            raise ValueError(
                f"Invalid {scope} security control. Choose from {', '.join(sorted(allowed))}."
            )
    return policy


def _check_policy(root, deadline, snapshot):
    """Read policy from the trusted base, never from a proposed edit."""
    base = snapshot["base"]
    path = ".factory/check.json"
    if not base or not _check_git(root, deadline, "ls-tree", base, "--", path):
        return {}
    rules = json.loads(_check_git(root, deadline, "show", f"{base}:{path}"))
    if not isinstance(rules, dict) or not all(
        key in ("missions", "required_security")
        or (re.fullmatch(r"\.[a-z0-9]+|\*", key) and v in ("observe", "warn", "block"))
        for key, v in rules.items()
    ):
        raise ValueError(
            "Use extension keys and observe, warn or block in .factory/check.json."
        )
    _required_security(rules)
    return rules


def _check_lane_error(command, stderr):
    # Only relay known error categories. Raw test output may contain secrets.
    if command == "first-proof":
        try:
            error = json.loads(stderr)
        except ValueError:
            error = None
        if (
            isinstance(error, dict)
            and error.get("schema") == "factory.first-proof.error.v1"
        ):
            if error.get("code") == "E_FIRST_PROOF_NOT_RUNNABLE":
                if str(error.get("message", "")).startswith(
                    "pytest is not installed for "
                ):
                    return "E_FIRST_PROOF_NOT_RUNNABLE: pytest is missing. Install the project test dependencies and retry with --trust-tests --python PATH."
                return "E_FIRST_PROOF_NOT_RUNNABLE: run factory first-proof --discover and check your test environment."
            if error.get("code") == "E_FIRST_PROOF_INCOMPLETE":
                return "E_FIRST_PROOF_INCOMPLETE: narrow the project root or check test discovery."
    return f"Missing {command} receipt. Run factory {command} separately to inspect the error."


def _check_child(root, deadline, command, *flags):
    from .assembly_process import run_cli_detailed

    package = Path(__file__).resolve().parents[1]
    launch = "import sys;sys.path.insert(0,sys.argv.pop(1));"
    if command == "scan" and flags == ("--staged",):
        # The outer check records the operation. Avoid constructing the entire CLI
        # a second time for a fixed, offline request. Keep normal scan admission.
        launch += (
            "import argparse;from factoryline.cli_first_lap import add_scan_parser,_run_scan;"
            "p=argparse.ArgumentParser();add_scan_parser(p.add_subparsers(dest='cmd'));"
            "sys.exit(_run_scan(p.parse_args()))"
        )
    else:
        launch += "from factoryline.cli_bootstrap import main;sys.exit(main())"
    child = run_cli_detailed(
        sys.executable,
        [
            "-I",
            "-c",
            launch,
            str(package),
            command,
            "--root",
            str(root),
            "--json",
            *flags,
        ],
        package,
        timeout=_remaining(deadline),
        max_stream_bytes=16 * 1024 * 1024,
    )
    if child["reason"] == "stage timed out" and child["cleanup_confirmed"]:
        timeout = CheckDeadline(f"{command} ran out of time before a verdict.")
        timeout.lane = command
        raise timeout
    if child["reason"] or not child["cleanup_confirmed"]:
        raise ValueError(
            f"{command} did not finish cleanly. Check the deadline and process limits."
        )
    if child["exit_code"] == 3:
        raise ValueError("Scan allowance unavailable. Check factory license status.")
    try:
        result = json.loads(child["stdout"])
    except ValueError as exc:
        raise ValueError(_check_lane_error(command, child["stderr"])) from exc
    if command == "first-proof" and any(
        f in flags for f in ("--native-manifest", "--typescript-manifest")
    ):
        return _language_result(result, child["exit_code"], flags)
    if not isinstance(result, dict) or (
        child["exit_code"] != 0 and result.get("state") != "BLOCKED"
    ):
        raise ValueError(
            f"{command} failed. Review the command output before retrying."
        )
    if command == "scan":
        # Workspace scans append advisory checks and the CI gate after issuing
        # their receipt. Staged receipts are resealed over both. Bind both here.
        appended = set() if "--staged" in flags else {"gate", "fast_checks"}
        signed = {k: v for k, v in result.items() if k not in appended}
        _check_digest(signed, "run_receipt_sha256")
    elif result.get("schema") == "factory.first-proof.skipped.v1":
        raise ValueError(
            "No eligible test for this change. Add a direct test or run factory first-proof --discover for other languages."
        )
    else:
        _check_digest(result.get("activation") or {}, "receipt_sha256")
    return result


def _evidence_count(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid security coverage count. Rerun factory scan.")
    return value


def _positive_count(value):
    return type(value) is int and value > 0


def _worker_coverage(scan):
    """Read only the language counts bound to this scan receipt."""
    return worker_coverage_rows(scan.get("worker_coverage"))


def _print_worker_coverage(rows):
    if not rows:
        return
    print("  Polyglot · observed sources / inventory")
    for row in rows:
        print(
            f"    {row['language']}  {row['covered']}/{row['sources']}  {row['state']}"
        )
    if any(r["state"] != "REVIEW_REQUIRED" for r in rows):
        print(
            "  Verify the signed plan with factory adopt --verify-workers, then run factory check --since BASE --deep on a clean revision."
        )
    else:
        print(
            "  Verify worker scope and obtain independent review. No release approval."
        )


def _worker_status(scan):
    lanes = (scan.get("deep_audit") or {}).get("lanes", [])
    workers = [
        row for row in lanes if row.get("measurement_id") == "native_worker_execution"
    ]
    if len(workers) != 1:
        return "incomplete"
    worker = workers[0]
    result = worker.get("result")
    if (
        worker.get("state") == "REVIEW_REQUIRED"
        and worker.get("measurement_state", "REVIEW_REQUIRED") == "REVIEW_REQUIRED"
        and isinstance(result, dict)
        and result.get("analysis_complete") is True
    ):
        return "review_required"
    return "incomplete"


def _check_scan(scan, staged):
    from . import compat_sha

    if scan.get("schema") != "factory.repo-scan.v1" or not scan.get(
        "run_receipt_sha256"
    ):
        raise ValueError("Invalid scan receipt. Re-run factory scan.")
    security = scan["static_security"]
    coverage = security["audit_coverage"]
    fast = scan.get("fast_checks") or {}
    scope = scan.get("staged_scope") or {}
    if scan["state"] not in {"PASS", "INCOMPLETE", "BLOCKED"}:
        raise ValueError("Unexpected scan state. Check the analysis environment.")
    if staged and scope.get("kind") != "git_index":
        raise ValueError("Missing Git index evidence. Re-run factory scan --staged.")
    return {
        "lane": "scan",
        "full_scan_state": scan["state"],
        "static_state": security["state"],
        "audited": _evidence_count(coverage.get("files_audited", 0)),
        "complete": coverage.get("complete") is True,
        "pattern_files": _evidence_count(
            fast.get("patterns", {}).get("files_scanned", 0)
        ),
        "omitted": sum(
            len(scope.get(k, []))
            for k in ("excluded", "deleted_or_nonregular", "excluded_factory_paths")
        ),
        "pattern_state": fast.get("patterns", {}).get("state"),
        "pattern_matches": fast.get("patterns", {}).get("files_matched"),
        "advisory_sha256": compat_sha(fast),
        **({"file_policy": scan["file_policy"]} if "file_policy" in scan else {}),
        **(
            {"text_integrity": scan["text_integrity"]}
            if "text_integrity" in scan
            else {}
        ),
        "leads": len(fast.get("findings", [])),
        "receipt_sha256": scan["run_receipt_sha256"],
    }


def _check_static_actions(row, scan):
    actions = []
    if row["static_state"] == "FINDINGS" or "BLOCKED" in (
        row["full_scan_state"],
        row["static_state"],
    ):
        locations = [
            f"{ascii(str(f.get('path', '?')))}:{f.get('line', '?')} {f.get('code', '')}"
            for f in _scan_findings(scan)[:5]
        ]
        actions.append("Review scan results before retrying. " + " ".join(locations))
    if row["static_state"] == "NO_SOURCES":
        actions.append(
            f"No Python sources. Offline patterns checked {row['pattern_files']} files. Review language coverage before proceeding."
        )
    elif (
        row["static_state"] not in {"CLEAN", "FINDINGS", "BLOCKED"}
        or not row["complete"]
        or not row["audited"]
    ):
        actions.append(
            "Check static coverage, file limits and parse errors with factory scan."
        )
    return actions


def _check_scan_actions(row, scan, paths, policy):
    gaps = _check_static_actions(row, scan)
    policy_report = row.get("file_policy", {})
    if policy_report.get("leads") or policy_report.get("gaps"):
        gaps.append(
            "Review the file policy leads and coverage reasons. Keep independent checks for uncovered behavior."
        )
    if row.get("text_integrity", {}).get("omitted_count"):
        gaps.append(
            "Review staged text omissions. Check the file budget and TOML parser availability."
        )
    if row["omitted"]:
        gaps.append("Inspect excluded, deleted or nonregular staged paths.")
    if _pattern_status(row) == "incomplete" or (row["leads"] and policy != "observe"):
        gaps.append(
            "Inspect offline pattern coverage and advisory leads with factory scan."
        )
    other = sorted(
        {Path(p).suffix.lower() or "(no extension)" for p in paths} - {".py"}
    )
    if other:
        gaps.append(
            "Python static coverage excludes "
            + ", ".join(other)
            + ". Run the matching language checks."
        )
    return gaps


def _reprove_once(root, deadline, args, activation):
    from tempfile import TemporaryDirectory
    from .adoption import _first_proof_copy
    from .repair_loop import (
        assertion_candidate,
        checked_expectations,
        verify_assertion_candidate,
    )

    intent = checked_expectations(root, args.repair_oracle, args.intent_sha256)
    subject = activation["subject"]
    with TemporaryDirectory(prefix="cf-assertion-") as folder:
        copied = Path(folder).resolve()
        _first_proof_copy(root, copied)
        _remaining(deadline)
        patch = assertion_candidate(root, copied, subject, intent)
        proof = _check_child(
            copied,
            deadline,
            "first-proof",
            "--test",
            subject["test"],
            "--python",
            subject["interpreter"],
        )
        accepted = verify_assertion_candidate(
            activation, proof["activation"], patch, copied, deadline=deadline
        )
    checked_expectations(root, args.repair_oracle, args.intent_sha256)
    return {
        **accepted,
        "contract_sha256": args.intent_sha256,
        "expected_results_sha256": intent["source_sha256"],
    }


def _validate_mission(args):
    if args.autopilot is not None:
        from .continuation import FEATURE_PATTERN

        if not FEATURE_PATTERN.fullmatch(args.autopilot) or any(
            (args.task, args.feature, args.run_bricks)
        ):
            raise ValueError(
                "Use --autopilot FEATURE with a valid feature name, without --task, --feature or --run-bricks."
            )
        args.task, args.feature, args.run_bricks = "feature", args.autopilot, True
    if args.run_bricks and not args.task:
        raise ValueError(
            "Use --run-bricks only with a trusted --task, --since BASE and --trust-tests."
        )

    if args.check_deps and not args.since:
        raise ValueError(
            "Dependency checks need --since BASE. Staged checks stay offline."
        )
    if args.task == "dependency" and not args.check_deps:
        raise ValueError(
            "Allow dependency names and versions to be sent to OSV with --check-deps."
        )
    if args.native_manifest is not None or args.typescript_manifest is not None:
        if not (
            args.trust_tests
            and args.since
            and (args.native_manifest or args.typescript_manifest)
        ) or any((args.python, args.incident, args.repair_oracle)):
            raise ValueError(
                "Use a reviewed language manifest with --since BASE --trust-tests and no Python proof options."
            )


def _validate_check_args(args, budget, cap):
    _validate_mission(args)
    if args.worker_config is not None and (
        not args.since or not args.worker_config.strip()
    ):
        raise ValueError("Use a signed --worker-config PATH with --since BASE.")
    if args.incident and (args.repair_oracle or args.intent_sha256 is not None):
        raise ValueError("Recheck the repair and replay the incident separately.")
    if args.task and not (args.since and args.trust_tests):
        raise ValueError(
            "A mission needs a clean revision and trusted tests. Use --since BASE --trust-tests."
        )
    if args.recheck_repair or args.prior_sha256 is not None:
        if (
            not all((args.recheck_repair, args.prior_sha256, args.repair_oracle))
            or args.incident
        ):
            raise ValueError(
                "An applied repair needs its prior receipt, --prior-sha256 and --repair-oracle. Check incidents separately."
            )
    _validate_check_scope(args, budget, cap)


def _validate_check_scope(args, budget, cap):
    if args.python and not args.trust_tests:
        raise ValueError(
            "Review the project before enabling --trust-tests with --python."
        )
    if args.python and not args.python.is_file():
        raise ValueError(
            "Use --python with the path to an existing project interpreter."
        )
    if args.since is not None and not args.since.strip():
        raise ValueError("Provide a Git base for --since or use --staged.")
    if (args.incident or args.incident_sha256 is not None) and not all(
        (args.incident, args.incident_sha256, args.trust_tests, args.since)
    ):
        raise ValueError(
            "Regression checks require --incident PATH --incident-sha256 HASH --trust-tests --since BASE."
        )
    if not 1 <= budget <= cap:
        raise ValueError(f"Choose a budget from 1 to {cap} seconds.")
    if args.repair_oracle or args.intent_sha256 is not None:
        if not all(
            (
                args.repair_oracle,
                args.intent_sha256,
                args.since,
                args.trust_tests,
                args.json,
            )
        ):
            raise ValueError(
                "Test repair needs --since BASE --trust-tests --repair-oracle PATH --intent-sha256 HASH --json."
            )
        from .repair_loop import checked_expectations

        checked_expectations(
            Path(args.root).resolve(), args.repair_oracle, args.intent_sha256
        )


def _proof_selection(args, root):
    if args.recheck_repair:
        from .repair_loop import previous_repair

        prior = previous_repair(
            root, args.recheck_repair, args.prior_sha256, args.intent_sha256
        )
        return ["--test", prior["nodeid"]], None, prior
    if args.incident:
        from .live_feedback import load_incident_regression

        incident = load_incident_regression(args.incident, args.incident_sha256)
        return ["--test", incident["test_nodeid"]], incident, None
    return None, None, None


def _language_result(result, code, flags):
    kind = "native" if "--native-manifest" in flags else "typescript"
    if result.get("schema") != f"factory.first-proof.{kind}.v1":
        raise ValueError(
            "Missing language proof. Review the manifest and installed compiler."
        )
    body = {k: v for k, v in result.items() if k != "receipt_path"}
    _check_digest(body, "receipt_sha256")
    if code != 0 or result["status"] != "CAUGHT":
        raise ValueError(
            "Mutation was missed or incomplete. Review project test assertions and compiler output with factory first-proof."
        )
    return body


def _language_lane(root, deadline, report, args):
    from . import file_sha256

    kind, manifest = (
        ("native", args.native_manifest)
        if args.native_manifest
        else ("typescript", args.typescript_manifest)
    )
    result = _check_child(
        root, deadline, "first-proof", "--" + kind + "-manifest", manifest
    )
    if result["source_path"] not in report["snapshot"]["paths"]:
        raise ValueError("The reviewed mutant must test a changed source file.")
    for field in (
        ("manifest", "source", "test") if kind == "native" else ("manifest", "source")
    ):
        candidate = (root / result[field + "_path"]).resolve(strict=True)
        if (
            not candidate.is_relative_to(root)
            or file_sha256(candidate) != result[field + "_sha256"]
        ):
            raise ValueError("Language proof inputs changed.")
    report["lanes"].append(
        dict(
            lane="first-proof",
            state="TEST_CAUGHT_BREAK",
            language=result.get("language", kind),
            receipt_sha256=result["receipt_sha256"],
            source_path=result["source_path"],
        )
    )
    return False


def _check_proof(root, deadline, base, report, args):
    if args.native_manifest or args.typescript_manifest:
        return _language_lane(root, deadline, report, args)
    python = args.python
    flags = ["--python", str(python.absolute())] if python else []
    selection, incident, prior = _proof_selection(args, root)
    selection = selection or ["--since", base]
    proof = _check_child(root, deadline, "first-proof", *selection, *flags)
    activation = proof.get("activation") or {}
    marker = activation.get("marker")
    if activation.get("demo") is not False or not activation.get("receipt_sha256"):
        raise ValueError(
            "No project proof. Add a direct test for the changed behavior."
        )
    report["lanes"].append(
        {
            "lane": "first-proof",
            "state": marker,
            "receipt_sha256": activation["receipt_sha256"],
        }
    )
    if prior:
        from .repair_loop import verified_regression, checked_expectations

        checked_expectations(root, args.repair_oracle, args.intent_sha256)
        _proof_selection(args, root)
        report["regression"] = verified_regression(prior, activation)
        return False
    if marker == "HOLLOW_TEST_DETECTED" and args.repair_oracle:
        report["repair"] = _reprove_once(root, deadline, args, activation)
        report["actions"].append(
            "Candidate caught the same break. Review and apply the test patch, then check the updated worktree."
        )
        return True
    if marker == "HOLLOW_TEST_DETECTED":
        report["actions"].append(
            "Strengthen the assertion and rerun this check. The test survived the break."
        )
        return True
    if marker != "TEST_CAUGHT_BREAK":
        raise ValueError(
            "Proof incomplete. Check test discovery and the language runtime."
        )
    if args.task in {"fix", "debug", "refactor"} and not (
        args.heal_receipt or incident
    ):
        raise ValueError(
            "A passing test alone cannot verify the repair. Use --recheck-repair "
            "with the original proposal, a pinned incident, or a verified healing receipt."
        )
    if incident:
        from .live_feedback import verify_incident_regression

        _proof_selection(args, root)
        report["incident"] = verify_incident_regression(
            root, incident, activation, snapshot=report["snapshot"], deadline=deadline
        )
    return False


def _daily_routes(paths, rules, feature):
    """Only the base revision can add mappings. A CLI selection never removes one."""
    routes = rules.get("missions", {})
    if not isinstance(routes, dict) or len(routes) > 32:
        raise ValueError("Use a missions object with at most 32 features.")
    names = {feature} if feature is not None else set()
    for name, prefixes in routes.items():
        if (
            not isinstance(prefixes, list)
            or not prefixes
            or len(prefixes) > 128
            or not all(
                isinstance(p, str)
                and p
                and not p.startswith("/")
                and "\\" not in p
                and len(p) <= 512
                and ".." not in p.split("/")
                for p in prefixes
            )
        ):
            raise ValueError("Map each mission to a nonempty list of repository paths.")
        if any(
            p == "." or f == p or f.startswith(p.rstrip("/") + "/")
            for p in prefixes
            for f in paths
        ):
            names.add(name)
    for path in paths:
        match = re.fullmatch(
            r"(?:specs|plans|smoke|\.factory/release-contracts)/([^/]+?)\.(?:md|ui|ssat\.yaml|yaml|json)",
            path,
        )
        if match:
            names.add(match[1])
    if (
        not all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", n)
            for n in names | routes.keys()
        )
        or len(names) > 32
    ):
        raise ValueError(
            "Check feature names or split the mission into smaller changes."
        )
    return sorted(names)


def _verified_modules(rows):
    """Keep one verifier summary per brick and fail closed on contradictory stages."""
    modules, seen, invalid = {}, set(), set()
    for row in rows:
        name = row["module"]
        if name in seen:
            invalid.add(name)
        seen.add(name)
        if row["required"]:
            modules[name] = row
            if not _module_passed(row):
                invalid.add(name)
    return modules, invalid


def _module_passed(row):
    if row["status"] != "passed" or row.get("missing"):
        return False
    required = row["required"]
    if not isinstance(required, list) or not all(
        isinstance(s, str) and s for s in required
    ):
        return False
    stages = row.get("stages", [])
    passing = {s["stage"] for s in stages if s.get("status") == "ok"}
    return set(required) <= passing and all(
        s["status"] == "ok" for s in stages if s["stage"] in required
    )


def _mission_modules(root, feature, ui, run_id, result):
    from .contract import decision_source

    required = {"specline", "forgeline"}
    if decision_source(root, feature) == "decision_table":
        required.add("hsf")
    if ui:
        required.add("prestige")
    modules, invalid = _verified_modules(result["modules"])
    missing = (required - modules.keys()) | invalid
    if (root / "harness/harness.yaml").is_file() and "harness-check" not in modules.get(
        "hsf", {}
    ).get("required", []):
        missing.add("hsf:harness-check")
    if run_id and (
        result["sequence"]["run_id"] != run_id or result["sequence"]["ok"] is not True
    ):
        missing.add("current_sequence")
    return modules, missing


def _mission_check(root, feature, report, ui, run_id=None):
    """Reuse the strict verifier, including SpecLine, ForgeLine and conditional bricks."""
    from .verification import verify_feature
    from . import compat_sha

    selected = {"sequence_run_id": run_id} if run_id else {}
    result = verify_feature(root, feature, strict_release=True, **selected)
    modules, missing = _mission_modules(root, feature, ui, run_id, result)
    ok = result["release_ready"] is True and not missing and not result["blockers"]
    report["lanes"].append(
        dict(
            lane="assembly",
            feature=feature,
            state="PASS" if ok else "BLOCK",
            stages={name: row["status"] for name, row in modules.items()},
            missing=sorted(missing),
            blockers=sorted({b["code"] for b in result["blockers"]}),
            verification_sha256=compat_sha(result),
        )
    )
    if not ok:
        report["actions"].append(
            f"Refresh {feature} evidence. Run factory verify {feature} --strict-release."
        )
    return not ok


def _daily_mobile_path(path: str) -> bool:
    parts = path.casefold().split("/")
    directories = parts[:-1]
    return (
        any(part in {"android", "ios", "appforge"} for part in directories)
        or any(
            parent in {"apps", "packages"} and child == "mobile"
            for parent, child in zip(directories, directories[1:])
        )
        or parts[-1] == "androidmanifest.xml"
        or path.casefold().endswith(".xcodeproj/project.pbxproj")
    )


def _daily_bricks(args, root, deadline, report, missions):
    paths = report["snapshot"]["paths"]
    mobile = args.physical_matrix
    if mobile is None and any(_daily_mobile_path(path) for path in paths):
        mobile = Path(".factory/appforge/physical-release-matrix.json")
    if getattr(args, "billing_policy_sha256", None) is not None and not mobile:
        raise ValueError("Use a billing exemption only with a mobile release matrix.")
    if not (missions or mobile):
        return False
    if not args.since:
        if missions:
            report["actions"].append(
                "Assembly needs a clean revision. Run factory check --since BASE after committing."
            )
        for name in missions:
            report["lanes"].append(dict(lane="assembly", feature=name, state="BLOCK"))
        if mobile:
            report["lanes"].append(dict(lane="appforge", state="BLOCK"))
            report["actions"].append(
                "Physical release evidence needs a clean revision. Run factory check --since BASE after committing."
            )
        return True
    ui = any(
        Path(f).suffix.lower()
        in {".tsx", ".jsx", ".css", ".html", ".vue", ".svelte", ".ui"}
        for f in report["snapshot"]["paths"]
    )
    request = [
        str(root),
        missions,
        ui,
        report["snapshot"]["head"],
        str(mobile) if mobile else None,
        args.billing_policy_sha256,
        report["snapshot"]["base"] if (args.task or args.agent) else None,
    ]
    if args.agent:
        request.extend([args.run_bricks, True])
    elif getattr(args, "run_bricks", False):
        request.append(True)
    packet = _bounded_bricks(request, deadline)
    report["lanes"].extend(packet["lanes"])
    report["actions"].extend(packet["actions"])
    return bool(packet["actions"])


def _bounded_bricks(request, deadline):
    """Enforce the shared PR deadline even if a verifier stalls."""
    from .assembly_process import run_cli_detailed

    package = Path(__file__).resolve().parents[1]
    launch = (
        "import json,sys;sys.path.insert(0,sys.argv[1]);"
        "from factoryline.cli_first_lap import _brick_packet;"
        "print(json.dumps(_brick_packet(*json.loads(sys.argv[2]))))"
    )
    child = run_cli_detailed(
        sys.executable,
        ["-I", "-c", launch, str(package), json.dumps(request)],
        package,
        timeout=_remaining(deadline),
        max_stream_bytes=262144,
    )
    if child["reason"] or not child["cleanup_confirmed"] or child["exit_code"] != 0:
        raise ValueError(
            "Brick verification incomplete. Check the mission, matrix and remaining time."
        )
    packet = json.loads(child["stdout"])
    expected = [("assembly", x) for x in request[1]]
    if len(request) > 8 and request[8]:
        expected.insert(0, ("agent_policy", None))
    if len(request) > 6 and request[6]:
        expected.append(("janitor", None))
    if request[4]:
        expected.append(("appforge", None))
    lanes = packet["lanes"]
    if [(v["lane"], v.get("feature")) for v in lanes] != expected or any(
        v["state"] != "PASS" for v in lanes
    ) != bool(packet["actions"]):
        raise ValueError("Incomplete brick verification packet.")
    return packet


def _mission_guard(root, head, base, packet):
    """Only publish the signed receipt digest and counts, never lead text or keys."""
    from . import cli_ops, compat_sha

    try:
        key = cli_ops._janitor_key(None)
        data = cli_ops._janitor_guard(
            root, staged=False, base=base, history=False, allowlist=None
        )
        sealed = cli_ops._janitor_store(root, data, key)
        body = cli_ops._janitor_verify(sealed, key.public_key(), "guard")
    except (OSError, ValueError, ImportError):
        packet["lanes"].append(dict(lane="janitor", state="BLOCK"))
        packet["actions"].append(
            "Check signing and scope with factory ops janitor guard. Use factory ops janitor keygen for first use."
        )
        return
    ok = (
        body["head"] == head
        and body["base"] == base
        and body["state"] == "OBSERVED"
        and body["blocked"] is False
    )
    packet["lanes"].append(
        dict(
            lane="janitor",
            state="PASS" if ok else "BLOCK",
            leads=len(body["leads"]),
            findings=len(body["findings"]),
            receipt_sha256=compat_sha(sealed),
            receipt_id=body["receipt_id"],
        )
    )
    if not ok:
        packet["actions"].append(
            "Review the signed Janitor guard and restore complete credential coverage."
        )


def _daily_mobile_action(matrix, head):
    """Project fixed guidance without including evidence paths or device details."""
    if matrix["ok"] is True:
        if matrix["candidate"]["source_commit"] == head:
            return None
        return "Physical release matrix is for a different source commit. Supply evidence for this HEAD with --physical-matrix PATH."
    finding = next(iter(matrix["findings"]), {})
    if finding.get("code") == "APPFORGE_DEVICE_REALITY_INPUT_UNAVAILABLE":
        return "Physical release matrix or referenced local evidence is missing. Supply the complete bundle with --physical-matrix PATH."
    if any(
        term in finding.get("detail", "")
        for term in (
            "billing policy",
            "billing exemption",
            "billing applicability",
            "billing_policy_sha256",
        )
    ):
        return "Check billing applicability and pass the independently approved --billing-policy-sha256 for any exemptions."
    return "Physical release evidence failed verification. Run factory appforge physical-release-matrix --matrix PATH --json to inspect it locally."


def _mission_stage_valid(row):
    """Only Assembly's explicit out-of-scope reasons can reach strict verification."""
    if row.get("status") == "ok":
        return True
    return row.get("status") == "skipped" and (
        row.get("module"),
        row.get("stage"),
        row.get("reason"),
    ) in {
        ("prestige", "score", "ui_scope_not_declared"),
        ("prestige", "states", "interaction_states_not_declared"),
        ("hsf", "compile", "no deterministic decision spec"),
        ("hsf", "harness-check", "harness_not_declared"),
        ("specline", "evidence", "acceptance_evidence_not_declared"),
    }


def _mission_status(execution, stages):
    """Only a recorded sequence with valid stages can reach a human checkpoint."""
    run = execution.get("sequence_run_id")
    if (
        not isinstance(run, str)
        or not run.strip()
        or run != execution.get("run_id")
        or execution.get("sequence_recorded") is not True
        or any(
            execution.get(k)
            for k in ("halted_at", "dry_run", "sequence_error", "resume_refusal")
        )
        or not all(_mission_stage_valid(row) for row in stages)
    ):
        return "halted"
    if execution.get("paused_at"):
        return "waiting_for_human"
    return "completed" if stages else "halted"


def _prepare_mission(root, feature):
    """Build only from current intent, then require this exact recorded sequence."""
    from .assembly import assemble, _current_spec_gate
    from .continuation import FEATURE_PATTERN
    from . import compat_sha

    if not FEATURE_PATTERN.fullmatch(feature):
        return {"state": "BLOCK", "status": "halted", "reason": "feature"}
    if not _current_spec_gate(root, feature):
        return {"state": "BLOCK", "status": "halted", "reason": "spec"}
    execution = assemble(root, feature)
    stages = execution.get("stages", [])
    status = _mission_status(execution, stages)
    return {
        "state": "PASS" if status == "completed" else "BLOCK",
        "status": status,
        "run_id": execution.get("sequence_run_id"),
        "paused_at": execution.get("paused_at"),
        "halted_at": execution.get("halted_at"),
        "execution_sha256": compat_sha(execution),
        "stages": [
            {
                "module": row.get("module"),
                "stage": row.get("stage"),
                "status": row.get("status"),
            }
            for row in stages
        ],
    }


def _mission_guidance(name, build):
    """Use fixed local labels. Never relay executable instructions from a stage."""
    if build.get("reason") == "feature":
        return f"Choose a checkpoint-compatible name for {name} using up to 80 letters, digits, hyphens or underscores."
    if build.get("reason") == "spec":
        return f"Review and validate the current SpecLine intent for {name} before retrying."
    if build["status"] == "halted":
        return f"Assembly halted for {name}. Inspect the failed gate and sequence receipts before retrying."
    from .continuation import _next_action

    label = (
        "Ask the architecture owner to review and decide whether to approve"
        if build["paused_at"] == "architecture_approval"
        else _next_action(build["paused_at"], name)["label"]
    )
    return (
        f"Human review required for {name}. {label}. "
        "After the checkpoint is resolved, rerun the same reviewed factory check "
        "on a clean revision to recheck all gates."
    )


def _mission_lane(root, name, packet, ui, run):
    build = _prepare_mission(root, name) if run else None
    if build and build["state"] != "PASS":
        packet["lanes"].append(
            dict(lane="assembly", feature=name, state="BLOCK", build=build)
        )
        packet["actions"].append(_mission_guidance(name, build))
        return
    _mission_check(root, name, packet, ui, build["run_id"] if build else None)
    if build:
        packet["lanes"][-1]["build"] = build


def _brick_packet(
    root, missions, ui, head, mobile, pin, guard_base=None, run=False, agent=False
):
    root = Path(root)
    packet = {"lanes": [], "actions": []}
    guard = {"lanes": [], "actions": []}
    if agent:
        from .cli_wrap import agent_policy
        from .agent_contract import SessionRecorderError

        try:
            packet["lanes"].append(
                dict(lane="agent_policy", state="PASS", **agent_policy(root))
            )
        except SessionRecorderError as exc:
            packet["lanes"].append(dict(lane="agent_policy", state="BLOCK"))
            packet["actions"].append(str(exc))
    if guard_base:
        _mission_guard(root, head, guard_base, guard)
    for name in missions:
        if run and (guard["actions"] or packet["actions"]):
            packet["lanes"].append(dict(lane="assembly", feature=name, state="BLOCK"))
            continue
        _mission_lane(root, name, packet, ui, run)
    packet["lanes"].extend(guard["lanes"])
    packet["actions"].extend(guard["actions"])
    if mobile:
        from .appforge_device_reality import verify_physical_release_matrix

        matrix = verify_physical_release_matrix(
            root, Path(mobile), billing_policy_sha256=pin
        )
        action = _daily_mobile_action(matrix, head)
        packet["lanes"].append(
            dict(
                lane="appforge",
                state="BLOCK" if action else "PASS",
                receipt_sha256=matrix["receipt_sha256"],
            )
        )
        if action:
            packet["actions"].append(action)
    return packet


def _watch_package(folder, digest, deadline):
    import os

    with os.scandir(folder) as entries:
        for item in sorted(entries, key=lambda e: e.name):
            if item.name == "__pycache__":
                continue
            _remaining(deadline)
            if (
                item.is_symlink()
                or getattr(item.stat(follow_symlinks=False), "st_file_attributes", 0)
                & 0x400
            ):
                raise ValueError("Cannot reuse a scan with linked package files.")
            digest.update(os.fsencode(item.name) + b"\0")
            if item.is_dir():
                _watch_package(item.path, digest, deadline)
                digest.update(b"\0")
            elif item.is_file():
                with open(item.path, "rb") as stream:
                    file_hash = hashlib.sha256()
                    while block := stream.read(131072):
                        _remaining(deadline)
                        file_hash.update(block)
                    digest.update(file_hash.digest())
            else:
                raise ValueError("Unsupported entry in scanner package.")


def _watch_identity(root, deadline):
    """Include code, runtime, local Git config and index bytes in cache validity."""
    from importlib.metadata import version, PackageNotFoundError

    digest = hashlib.sha256(sys.version.encode())
    for name in ("cryptography", "httpx", "PyYAML", "sqlglot", "pytest"):
        try:
            installed = version(name)
        except PackageNotFoundError:
            installed = "unavailable"
        digest.update((name + ":" + installed + "\n").encode())
    package = Path(__file__).resolve().parent
    _watch_package(package, digest, deadline)
    implementation = digest.hexdigest()
    git_config = _check_git(
        root, deadline, "config", "--null", "--list", "--show-origin"
    )
    return hashlib.sha256(implementation.encode() + b"\0" + git_config).hexdigest()


def _watch_cat_file(root, deadline, mode, request):
    import os
    import subprocess

    try:
        result = subprocess.run(
            [
                "git",
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "cat-file",
                mode,
            ],
            cwd=root,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
            input=request,
            capture_output=True,
            timeout=_remaining(deadline),
        )
    except subprocess.TimeoutExpired as exc:
        raise CheckDeadline("Git blob validation exceeded the check budget.") from exc
    if result.returncode:
        raise ValueError("Cannot revalidate staged Git blobs. Retry the check.")
    return result.stdout


def _watch_verify_blobs(root, deadline, rows, expected):
    """Reject missing or altered objects before crediting an index cache hit."""
    from io import BytesIO
    from .cli_ops import _JANITOR_FILE_BYTES, _JANITOR_HISTORY_BYTES

    # Use the current snapshot's own index rows. A separate final snapshot
    # still rejects edits during validation. Charge all paths, read each blob once.
    if sorted(expected) != [path for path, _ in rows]:
        raise ValueError("Incomplete staged blob inventory. Retry the check.")
    sizes = dict.fromkeys(oid for _, oid in rows)
    request = "".join(f"{oid}\n" for oid in sizes).encode("ascii")
    headers = _watch_cat_file(root, deadline, "--batch-check", request).splitlines()
    for oid, header in zip(sizes, headers, strict=True):
        fields = header.split()
        if len(fields) != 3 or fields[:2] != [oid.encode("ascii"), b"blob"]:
            raise ValueError("A staged Git blob is missing. Retry the check.")
        sizes[oid] = int(fields[2])
    if any(not 0 <= size <= _JANITOR_FILE_BYTES for size in sizes.values()) or (
        sum(sizes[oid] for _, oid in rows) > _JANITOR_HISTORY_BYTES
    ):
        raise ValueError(
            "Staged Git blobs exceeded the capture budget. Retry the check."
        )
    stream = BytesIO(_watch_cat_file(root, deadline, "--batch", request))
    hashes = {}
    for oid, size in sizes.items():
        _remaining(deadline)
        if stream.readline() != f"{oid} blob {size}\n".encode("ascii"):
            raise ValueError("Staged Git blob metadata changed. Retry the check.")
        data = stream.read(size)
        if stream.read(1) != b"\n":
            raise ValueError("Truncated Git blob. Retry the check.")
        hashes[oid] = hashlib.sha256(data).hexdigest()
    if stream.read(1) or any(hashes[oid] != expected[path] for path, oid in rows):
        raise ValueError("Staged Git blob bytes changed. Retry the check.")


def _daily_scan_lane(args, root, deadline, report, snapshot):
    cache = getattr(args, "_warm", None)
    if cache is None:
        flags = ["--static-only" if args.since else "--staged"]
        if args.worker_config:
            flags = ["--deep", "--worker-config", args.worker_config]
        if args.check_deps:
            flags.append("--check-deps")
        return _check_child(root, deadline, "scan", *flags)
    identity = report["scanner_sha256"]
    if report["reused_scan"]:
        return cache["scan"]
    cache.clear()
    scan = _check_child(root, deadline, "scan", "--staged")
    scope = scan["staged_scope"]
    if scan["static_security"]["audit_coverage"]["complete"] is True and not any(
        scope.get(key)
        for key in ("excluded", "deleted_or_nonregular", "excluded_factory_paths")
    ):
        from . import is_sha256_hex

        packets = scope["captured"]
        blobs = {
            packet["path"]: packet["sha256"]
            for packet in packets
            if is_sha256_hex(packet.get("sha256"))
        }
        if len(blobs) == len(packets) and sorted(blobs) == snapshot["paths"]:
            cache.update(
                snapshot={**snapshot, "paths": snapshot["paths"].copy()},
                scan=scan,
                identity=identity,
                blobs=blobs,
            )
    return scan


def _watch_checks(args):
    """Keep one offline process alive. No arbitrary argv, shell, tests or disk cache."""
    if not args.json or any(
        (
            args.since is not None,
            args.trust_tests,
            args.repair_oracle,
            args.agent,
            args.incident,
            args.feature,
            args.physical_matrix,
            args.autopilot is not None,
            args.task,
            args.run_bricks,
            args.heal_receipt,
        )
    ):
        print(
            "--watch needs --json and staged scans only. Send prepare, check or quit on stdin.",
            file=sys.stderr,
        )
        return 2
    with _watch_session(args) as request:
        return _watch_requests(args, request)


@contextmanager
def staged_session(root: Path):
    """Open a workspace-local staged check session for fixed prepare/check requests."""
    from argparse import ArgumentParser

    parser = ArgumentParser()
    _check_options(parser.add_subparsers())
    args = parser.parse_args(["check", "--root", str(root.resolve()), "--json"])
    with _watch_session(args) as request:
        yield request


@contextmanager
def _watch_session(args):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=1) as pool:
        args._watch_pool = pool
        args._warm = {}

        def request(verb):
            if verb not in ("prepare", "check"):
                args._warm.clear()
                raise ValueError("Send prepare, check or quit.")
            try:
                report = _evaluate_check(args)
                if report["verdict"] != "PASS":
                    args._warm.clear()
                    if "reused_scan" in report:
                        report["reused_scan"] = False
                if verb == "prepare":
                    return {
                        "schema": "factory.check.prepare.v1",
                        "state": "READY" if args._warm else "UNAVAILABLE",
                        "elapsed_ms": report["elapsed_ms"],
                        "actions": report["actions"],
                        **(
                            {"no_changes": True}
                            if report["verdict"] == "NO_CHANGES"
                            else {}
                        ),
                    }
                return _seal_check(report)
            except BaseException:
                args._warm.clear()
                raise

        yield request


def _watch_requests(args, request):
    last = 0
    while line := sys.stdin.readline(32):
        command = line.rstrip("\r\n")
        if command == "quit":
            break
        try:
            report = request(command)
        except ValueError as exc:
            print(json.dumps({"verdict": "BLOCK", "actions": [str(exc)]}), flush=True)
            return 2
        if command == "prepare":
            print(json.dumps(report), flush=True)
        else:
            last = _emit_check(args, report)
    return last


def _daily_economy(report, root):
    """Only count comparable outcomes. No hypothetical token conversion."""
    import time

    report["token_economy"] = {
        "scope": "workspace_pairs",
        "pairs": 0,
        "saved_tokens": None,
    }
    if (root / ".factory" / "savings").is_dir():
        from .live_activity import _live_token_savings

        report["token_economy"].update(_live_token_savings(root, int(time.time()) // 5))


def _dependency_lane(scan, report):
    deps = scan["fast_checks"].get("dependencies") or {}
    ok = (
        deps.get("state") == "OK"
        and _positive_count(deps.get("checked_count"))
        and all(
            type(deps.get(key)) is int and deps[key] == 0
            for key in ("unknown_count", "unpinned_count", "breach_count")
        )
    )
    report["lanes"].append(
        {
            "lane": "dependencies",
            "state": "PASS" if ok else "BLOCK",
            "checked": deps.get("checked_count", 0),
            "advisories": deps.get("breach_count", 0),
        }
    )
    if not ok:
        raise ValueError(
            "Pin dependencies and resolve missing OSV results or advisories with factory scan --check-deps."
        )


def _check_healing(args, root, deadline, report):
    """Link the exact reviewed repair. Never run commands from the supplied receipt."""
    from .journey_proof import _digest

    path = args.heal_receipt
    if path is None:
        if args.heal_sha256 is not None or (
            args.task in {"fix", "refactor", "debug"}
            and not any((args.repair_oracle, args.incident))
        ):
            raise ValueError(
                "Supply factory journey heal-verify evidence with --heal-receipt PATH --heal-sha256 HASH, or use a pinned incident or repair."
            )
        return
    if not args.since or not args.heal_sha256:
        raise ValueError(
            "Supply a trusted --heal-sha256 and --since BASE for Journey verification."
        )
    with path.open("rb") as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576 or hashlib.sha256(raw).hexdigest() != args.heal_sha256:
        raise ValueError("Journey receipt is oversized or its approved digest differs.")
    data = json.loads(raw)
    digest = data.pop("receipt_sha256")
    snapshot = report["snapshot"]
    patch = _check_git(
        root,
        deadline,
        "diff",
        "--binary",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        snapshot["base"],
        snapshot["head"],
        "--",
    )
    if (
        data["schema"] != "factory.proof-gated-healing-receipt.v1"
        or digest != _digest(data)
        or data["decision"] != "admissible_for_human_review"
        or data["marker"] != "HEALING_PROOF_ADMISSIBLE"
        or data["patch"]["sha256"] != hashlib.sha256(patch).hexdigest()
        or sorted(data["patch"]["changed_paths"]) != sorted(snapshot["paths"])
        or not all(
            data["facts"][name] is True
            for name in (
                "positive_exit_zero",
                "negative_exit_nonzero",
                "coverage_preserved",
                "semantic_identity_valid",
            )
        )
    ):
        raise ValueError(
            "Journey evidence does not prove this exact patch. Repeat heal-verify on the current Git diff."
        )
    report["lanes"].append(
        dict(
            lane="journey",
            state="PASS",
            receipt_sha256=digest,
            patch_sha256=data["patch"]["sha256"],
        )
    )


def _daily_coverage(args, root, deadline, report, snapshot):
    if args.run_bricks and snapshot != _check_snapshot(
        root, deadline, args.since, args.trust_tests
    ):
        raise ValueError(
            "Git snapshot changed during Assembly. Review changes before running tests."
        )
    paths = snapshot["paths"]
    scan = _daily_scan_lane(args, root, deadline, report, snapshot)
    row = _check_scan(scan, not args.since)
    if (
        not args.since
        and scan["staged_scope"]["change_sha256"] != snapshot["change_sha256"]
    ):
        raise ValueError("Git snapshot changed during capture. Retry the check.")
    scan_actions = _check_scan_actions(row, scan, paths, report["policy"])
    blocked = "BLOCKED" in (row["full_scan_state"], row["static_state"])
    if coverage := _worker_coverage(scan):
        row["worker_coverage"] = coverage
    if args.worker_config:
        row["workers"] = _worker_status(scan)
        scan_actions.append(
            "Obtain independent review of the signed worker analysis."
            if row["workers"] == "review_required"
            else _SECURITY_CONTROLS["workers"]
        )
        blocked = True
    row["state"] = "BLOCK" if blocked else "REVIEW" if scan_actions else "PASS"
    report["lanes"].append(row)
    report["actions"].extend(scan_actions)
    if args.check_deps:
        _dependency_lane(scan, report)
    return blocked


def _daily_inputs(args, root, deadline, report):
    """Overlap immutable scanner hashing with Git reads under the original deadline."""
    pool = getattr(args, "_watch_pool", None)
    identity = pool.submit(_watch_identity, root, deadline) if pool else None
    try:
        rows = [] if identity else None
        snapshot = _check_snapshot(root, deadline, args.since, args.trust_tests, rows)
        report["snapshot"] = snapshot
        rules = _check_policy(root, deadline, snapshot)
        if identity:
            # Validate the index while the same worker still hashes the scanner.
            cache = args._warm
            matched = cache.get("snapshot") == snapshot
            report["reused_scan"] = False
            if matched:
                _watch_verify_blobs(root, deadline, rows, cache["blobs"])
            scanner = identity.result(timeout=_remaining(deadline))
            report["scanner_sha256"] = scanner
            report["reused_scan"] = matched and cache["identity"] == scanner
        return snapshot, rules
    finally:
        if identity:
            identity.cancel()


def _recheck_inputs(args, root, deadline, report, snapshot):
    """Overlap the two final reads without skipping either one on a cache hit."""
    pool = getattr(args, "_watch_pool", None)
    pending = pool.submit(_watch_identity, root, deadline) if pool else None
    try:
        if snapshot != _check_snapshot(root, deadline, args.since, args.trust_tests):
            raise ValueError("Git snapshot changed. Re-run on the current revision.")
        if pending and report["scanner_sha256"] != pending.result(
            timeout=_remaining(deadline)
        ):
            raise ValueError(
                "Scanner or Git configuration changed. Restart the watcher."
            )
    finally:
        if pending:
            pending.cancel()


def _empty_check(args, root, deadline, report, snapshot, rules):
    """Only an ordinary empty hook is a no-op. Explicit proof requests still fail."""
    if any(
        (
            args.since,
            args.strict,
            "block" in rules.values(),
            args.agent,
            args.task,
            args.trust_tests,
            args.feature,
            args.physical_matrix,
            args.heal_receipt,
            report["required_security"],
        )
    ):
        raise ValueError(
            "No changes selected. Stage a file or choose another --since base."
        )
    _recheck_inputs(args, root, deadline, report, snapshot)
    _remaining(deadline)
    report["actions"].append("Nothing staged. No checks ran.")
    return "NO_CHANGES"


def _daily_check(args, root, deadline, report):
    snapshot, rules = _daily_inputs(args, root, deadline, report)
    if args.budget is None and not args.since:
        # Extend the original clock once. No new Git reads or second scan.
        budget = min(300, 10 * max(1, len(snapshot["paths"])))
        deadline += budget - report["budget_seconds"]
        report["budget_seconds"] = budget
    report["required_security"] = sorted(
        set(_required_security(rules).get(report["scope"], []))
    )
    paths = snapshot["paths"]
    if not paths:
        return _empty_check(args, root, deadline, report, snapshot, rules)
    levels = {rules.get(Path(p).suffix.lower(), rules.get("*", "warn")) for p in paths}
    strict = args.strict or args.agent or bool(args.task) or "block" in levels
    report["policy"] = "block" if strict else "warn" if "warn" in levels else "observe"
    missions = _daily_routes(paths, rules, args.feature)
    report["missions"] = missions
    if (args.task or (args.agent and args.since)) and not missions:
        raise ValueError(
            "Name the mission with --feature NAME or map its paths in the base .factory/check.json."
        )
    _check_healing(args, root, deadline, report)
    required_block = _daily_bricks(args, root, deadline, report, missions)
    if args.since and required_block:
        return "BLOCK"
    blocked = _daily_coverage(args, root, deadline, report, snapshot)
    if args.agent and not args.since:
        raise ValueError(
            "Verify the agent policy on a clean revision with --since BASE --trust-tests."
        )
    if args.trust_tests and not blocked:
        blocked = _check_proof(root, deadline, snapshot["base"], report, args)
    elif (args.since or args.agent) and not blocked:
        report["actions"].append(
            "First Proof skipped. Review project tests before enabling --trust-tests."
        )

    _recheck_inputs(args, root, deadline, report, snapshot)
    _daily_economy(report, root)
    _remaining(deadline)
    if required_block or blocked or (report["actions"] and strict):
        return "BLOCK"
    return "WARN" if report["actions"] else "PASS"


def _pattern_status(scan):
    count = scan.get("pattern_files")
    matched = scan.get("pattern_matches", count if _positive_count(count) else None)
    if (
        scan.get("pattern_state") != "OK"
        or type(count) is not int
        or count < 0
        or type(matched) is not int
        or matched != count
    ):
        return "incomplete"
    return "checked" if count else "no_matching_files"


def _scan_controls(scan):
    omitted = scan.get("omitted")
    included = type(omitted) is int and omitted == 0
    static = (
        included
        and scan.get("complete") is True
        and scan.get("static_state") == "CLEAN"
        and _positive_count(scan.get("audited"))
    )
    pattern_state = _pattern_status(scan) if included else "incomplete"
    return dict(
        static="checked" if static else "attention",
        patterns=pattern_state,
        workers=scan.get("workers")
        if scan.get("workers") in ("incomplete", "review_required")
        else "not_run",
    )


def _security_inventory(report):
    """Project scope from the same receipt. No second scan or automatic network calls."""
    lanes = {row.get("lane"): row for row in report["lanes"]}
    scan = lanes.get("scan", {})
    states = {key: "not_run" for key in _SECURITY_CONTROLS}
    if scan:
        states.update(_scan_controls(scan))
    if "dependencies" in lanes:
        deps = lanes["dependencies"]
        verified = (
            deps.get("state") == "PASS"
            and _positive_count(deps.get("checked"))
            and type(deps.get("advisories")) is int
            and deps["advisories"] == 0
        )
        states["dependencies"] = "checked" if verified else "attention"
    if "agent_policy" in lanes:
        states["agent_policy"] = (
            "checked" if lanes["agent_policy"].get("state") == "PASS" else "attention"
        )
    return states


def _apply_security_requirements(report):
    states = _security_inventory(report)
    gaps = [k for k in report.get("required_security", []) if states[k] != "checked"]
    report["security_controls"] = dict(states=states, missing_required=gaps)
    if gaps:
        report["verdict"] = "BLOCK"
        report["actions"].extend(
            f"{k}: {_SECURITY_CONTROLS[k]}"
            for k in gaps
            if states[k] != "review_required"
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


def _review_evidence(report, name, lanes):
    indices = [
        i
        for i, row in enumerate(report["lanes"])
        if row.get("lane") in lanes
        and (name != "ux" or "prestige" in row.get("stages", {}))
    ]
    states = [_review_lane(name, report["lanes"][i]) for i in indices]
    if name == "performance":
        states.append(
            "attention"
            if (
                report.get("timed_out_lane")
                and report.get("verdict") in ("BLOCK", "INCOMPLETE")
            )
            or report["elapsed_ms"] > report["budget_seconds"] * 1000
            else "checked"
        )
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


def _static_repair(scan):
    if scan.get("worker_coverage") and scan.get("static_state") in (
        "CLEAN",
        "NO_SOURCES",
    ):
        return "polyglot"
    return "static"


def _review_repair(report, priority):
    """Select a fixed hint without relaying lane details to Live."""
    # Later missions blocked behind a checkpoint have no diagnosis of their own.
    blocked = {
        r["lane"]: r for r in reversed(report["lanes"]) if r.get("state") != "PASS"
    }
    if priority == "security":
        gaps = report.get("security_controls", {}).get("missing_required", [])
        workers = blocked.get("scan", {}).get("workers")
        if workers:
            return "worker_review" if workers == "review_required" else "workers"
        if gaps:
            return gaps[0]
        if "dependencies" in blocked:
            return "dependencies"
        return _static_repair(blocked.get("scan", {}))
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


def _review_check(report):
    """Read existing lane results once per dimension without changing admission."""
    from .live_activity import REVIEW_ACTIONS, REPAIR_ACTIONS

    lenses = {
        name: _review_evidence(report, name, lanes)
        for name, lanes in (
            ("security", ("scan", "dependencies")),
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
    repair = _review_repair(report, priority)
    return dict(
        schema="factory.polymath.v1",
        lenses=lenses,
        priority=priority,
        repair=repair,
        next_action=REPAIR_ACTIONS.get(repair, REVIEW_ACTIONS[priority]),
        advisory=True,
    )


def _print_daily_check(report):
    print(
        f"{report['verdict']}  {report['scope']} check ({report['elapsed_ms']} ms). Local scope only."
    )
    if report["verdict"] == "NO_CHANGES":
        print("  " + report["actions"][0])
        return
    print("  Next: " + report["review"]["next_action"])
    print(
        "  Security scope: "
        + ", ".join(
            f"{k}={v}" for k, v in report["security_controls"]["states"].items()
        )
    )
    if missing := report["security_controls"]["missing_required"]:
        print("  Required evidence missing: " + ", ".join(missing))
    for lane in report["lanes"]:
        print(f"  {lane['lane']}  {lane['state']}")
        _print_text_integrity(lane.get("text_integrity"))
        _print_file_policy(lane.get("file_policy"))
        _print_worker_coverage(lane.get("worker_coverage"))
    savings = report.get("token_economy", {})
    if savings.get("pairs"):
        print(
            f"  Workspace tokens saved: {savings['saved_tokens']} across {savings['pairs']} matched pairs."
        )
    for action in report["actions"]:
        print(f"  {action}")


def _out_of_time(args, report, budget, exc):
    """A timeout cannot clear a block or bypass an unread policy."""
    for key in ("repair", "incident", "regression"):
        report.pop(key, None)
    lanes = report.get("lanes", [])
    if report.get("policy") not in ("observe", "warn") or any(
        lane["state"] in ("BLOCK", "HOLLOW_TEST_DETECTED") for lane in lanes
    ):
        report["actions"].append(
            f"{exc} Check blocked. Retry with time to verify all required evidence."
        )
        return "BLOCK"
    required = args.strict or args.agent or args.task or report.get("required_security")
    progress = "Check incomplete" if lanes else "Nothing was judged"
    report["actions"].append(
        f"{exc} {progress} within {budget}s."
        + (
            ""
            if args.since
            else " Retry the same check with --budget 300 or run a clean PR check with --since origin/main."
        )
    )
    return "BLOCK" if required else "INCOMPLETE"


def _run_check(args):
    if args.watch:
        return _watch_checks(args)
    return _emit_check(args, _seal_check(_evaluate_check(args)))


def _evaluate_check(args):
    import time

    start = time.monotonic()
    budget = args.budget if args.budget is not None else (300 if args.since else 10)
    report = {
        "schema": "factory.check.v1",
        "scope": "pr" if args.since else "staged",
        "task": args.task,
        "budget_seconds": budget,
        "lanes": [],
        "actions": [],
        "release_approval": False,
    }
    try:
        _validate_check_args(args, budget, 300)
        report["task"] = args.task
        report["verdict"] = _daily_check(
            args, Path(args.root).resolve(), start + budget, report
        )
    except CheckDeadline as exc:
        if lane := getattr(exc, "lane", None):
            report["timed_out_lane"] = lane
        report["verdict"] = _out_of_time(args, report, report["budget_seconds"], exc)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        report.pop("repair", None)
        report.pop("incident", None)
        report.pop("regression", None)
        report["verdict"] = "BLOCK"
        message = (
            "Invalid or missing evidence. Check the repository, policy and lane output."
        )
        if isinstance(exc, TimeoutError):
            message = (
                "Check timed out verifying input identity. Retry or use the PR check."
            )
        report["actions"].append(str(exc) if type(exc) is ValueError else message)
    report["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    _apply_security_requirements(report)
    return report


def _seal_check(report):
    from . import compat_sha

    report["review"] = _review_check(report)
    if report["verdict"] == "NO_CHANGES":
        report["review"]["next_action"] = report["actions"][0]
    report["receipt_sha256"] = compat_sha(report)
    return report


def _emit_check(args, report):
    from .live_activity import record_daily_check

    record_daily_check(Path(args.root).resolve(), report)
    if args.json:
        print(json.dumps(report, sort_keys=True), flush=True)
    else:
        _print_daily_check(report)
    return 2 if report["verdict"] == "BLOCK" else 0


def _project_outcomes(root):
    """Use the same project-local receipts and matched pairs as Live."""
    import time
    from .live_activity import _live_proof_outcomes

    projection = {}
    _daily_economy(projection, root)
    projection["first_proof"] = _live_proof_outcomes(root, int(time.time()) // 5)
    return projection


def _adopt_workers(root, path):
    from .adoption import _WORKER_CONFIG, inspect_worker_config

    if path is None:
        if not (root / _WORKER_CONFIG).is_file():
            return dict(state="MISSING"), (
                "No signed workers configured. Offline patterns cover PHP, JS/TS, Ruby and Go only. "
                "Obtain a signed manifest, authorization and pinned trust root. Run factory adopt --verify-workers."
            )
        return dict(state="UNCHECKED"), (
            "Worker configuration found, unverified. Run factory adopt --verify-workers before "
            "factory check --since BASE --deep."
        )
    result = inspect_worker_config(root, path)
    if result["state"] == "BLOCKED":
        action = {
            "configuration": (
                "Check the workspace config, manifest, authorization, trust_root and both SHA-256 pins."
            ),
            "manifest": "Restore the pinned manifest, scope and tool bundle.",
            "authorization": "Renew signed authorization and verify the operator trust root.",
        }[result["stage"]]
        return result, f"BLOCKED at {result['stage']} ({result['code']}). {action}"
    modes = ", ".join(
        f"{lang} ({mode})" for lang, mode in result["static_languages"].items()
    )
    return result, (
        f"Signature verified for {result['scope']}. Worker lanes: {result['lanes']}. "
        f"Static languages: {modes or 'none'}. No coverage established. "
        "Check the trust pin independently, run factory check --since BASE --deep on a clean revision and obtain independent review."
    )


def _adopt_summary(packet):
    print("Local project inventory. No tests or installers ran.")
    print("  Start here: " + packet["next_action"])
    if hints := packet["source_hints"]:
        print(
            "  File hints: " + ", ".join(f"{k} ({n})" for k, n in sorted(hints.items()))
        )
    if packet["unreadable_directories"]:
        print("  Inventory incomplete. Check directory permissions.")
    if packet["worker_hint"] != packet["next_action"] and (
        packet["workers"]["state"] != "MISSING"
        or any(k != "python" for k in packet["source_hints"])
    ):
        print("  " + packet["worker_hint"])
    recent = packet["outcomes"]["first_proof"]
    if recent["attempted"]:
        print(
            f"  Recent project proofs: {recent['caught']}/{recent['attempted']} caught the break."
        )
        if recent["repeat_proof"]:
            print(
                f"  Repeat proof observed. Active days (UTC): {recent['active_days']}. "
                f"Time between first two visible proofs: {recent['time_to_second_seconds']}s."
            )
        else:
            print(
                "  One recent proof. Recheck your next changed test with factory first-proof --mine."
            )
    else:
        print("  No verified project proofs yet.")
    economy = packet["outcomes"]["token_economy"]
    if economy.get("pairs"):
        print(
            f"  Tokens saved: {economy['saved_tokens']} across {economy['pairs']} matched pairs."
        )


def _adopt(args):
    from .adoption import first_proof_survey
    from .cli_wrap import _HARNESS_GUIDANCE
    from . import compat_sha

    root = Path(args.root).resolve()
    if not root.is_dir():
        print("Select a project directory with --root.", file=sys.stderr)
        return 2
    survey = first_proof_survey(
        root, include_sources=True, inspect_tests=args.details and not args.json
    )
    routes = list(_proof_routes(survey))
    steps = ["factory first-proof --discover", "factory check --staged"]
    if not (root / "harness/harness.yaml").is_file():
        steps.append("hsf harness init NAME")
    steps.extend(
        [
            "hsf harness seed --from all --feature NAME --dry-run",
            "factory agent contract .factory/agent-contract.json",
            "factory first-proof --print-hooks",
            "hsf harness status",
            "factory wrap --help",
            "factory check --agent --task TASK --feature NAME --since BASE --trust-tests",
        ]
    )
    workers, hint = _adopt_workers(root, args.verify_workers)
    if workers["state"] == "MISSING" and (routes or survey["source_hints"]):
        steps.extend(["factory doctor --strict", "factory adopt --verify-workers"])
    packet = {
        "schema": "factory.adopt.v1",
        "source_hints": survey["source_hints"],
        "unreadable_directories": survey["unreadable_directories"],
        "next_action": "factory check --staged"
        if (root / ".git").exists()
        else steps[0],
        "workers": workers,
        "worker_hint": hint,
        "outcomes": _project_outcomes(root),
        "agent_guidance": list(_HARNESS_GUIDANCE),
        "languages": routes,
        "steps": steps,
        "ran_tests": False,
        "release_approval": False,
    }
    if args.verify_workers is not None:
        packet["next_action"] = hint
    packet["receipt_sha256"] = compat_sha(packet)
    if args.json:
        print(json.dumps(packet, sort_keys=True))
    else:
        _adopt_summary(packet)
        if args.details:
            _show_proof_routes(survey)
            print("Review before running", *steps, *_HARNESS_GUIDANCE, sep="\n  ")
        else:
            print("  More options: factory adopt --details")
    return 2 if workers["state"] == "BLOCKED" else 0


def run(args: Any) -> int:
    """Execute a First Lap command after parser selection."""
    if args.cmd == "adopt":
        return _adopt(args)
    if args.cmd == "check":
        return _run_check(args)
    if args.cmd == "first-proof":
        return _run_first_proof(args)
    if args.cmd == "scan":
        return _run_scan(args)
    from . import first_lap

    workspace = (
        Path(args.root).resolve() if hasattr(args, "root") else Path(".").resolve()
    )
    try:
        result, code = _execute_first_lap_command(args, workspace, first_lap)
    except (
        first_lap.FirstLapError,
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        result = _first_lap_error(exc)
        code = 2
    _render_first_lap_result(args, result, code)
    return code


def _first_proof_preflight(args: Any) -> int | None:
    """Reject a missing --root; run on the caller's tests when asked."""
    if not Path(args.root).is_dir():
        print(
            f"first-proof: {args.root} is not a folder; nothing was created.",
            file=sys.stderr,
        )
        return 2
    wants_repo = any(getattr(args, name, None) for name in ("mine", "since", "test"))
    return _run_first_proof_on_repo(args) if wants_repo else None


def _open_t3_thread(args: Any) -> int:
    """Open the installed read-only watcher from the current T3 project action."""
    import os
    import subprocess
    import sysconfig

    required = (
        "T3CODE_THREAD_ID",
        "CF_T3_ENVIRONMENT_ID",
        "CF_T3_URL",
        "CF_T3_SESSION_FILE",
    )
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        print("Open a T3 terminal and configure " + ", ".join(missing), file=sys.stderr)
        return 2
    script = (
        Path(sysconfig.get_path("data"))
        / "share/code-factory/t3/t3_checkpoint_projection.mjs"
    )
    factory = Path(sysconfig.get_path("scripts")) / (
        "factory.exe" if os.name == "nt" else "factory"
    )
    if not script.is_file() or not factory.is_file():
        print(
            "Install the Code Factory wheel on the T3 host to open missions.",
            file=sys.stderr,
        )
        return 2
    command = [
        "node",
        str(script),
        "--current-thread",
        "--mission",
        "--environment-id",
        os.environ["CF_T3_ENVIRONMENT_ID"],
        "--url",
        os.environ["CF_T3_URL"],
        "--session-file",
        os.environ["CF_T3_SESSION_FILE"],
        "--worktree",
        str(Path(args.root).resolve()),
        "--factory",
        str(factory),
    ]
    if not args.json:
        command.append("--summary")
    if args.checkpoint_store:
        command.extend(["--checkpoint-store", str(args.checkpoint_store)])
    try:
        return subprocess.run(command, timeout=60, check=False).returncode
    except (OSError, subprocess.TimeoutExpired):
        print(
            "Check Node and the local T3 connection. No mission was verified.",
            file=sys.stderr,
        )
        return 2


def _first_proof_checkpoint(args: Any) -> int:
    from .adoption import AdoptionError, t3_checkpoint_first_proof, t3_current_mission
    from .e2e_proof import E2EProofError

    path = args.t3_checkpoint
    if (
        args.current_mission
        and not path
        and not any(
            (
                args.since,
                args.test,
                args.mine,
                args.out_dir,
                args.python,
                args.checkpoint_status,
                args.require_strict_spec,
            )
        )
    ):
        return _open_t3_thread(args)
    if not path or args.since or args.test or args.mine or args.out_dir:
        print(
            "Use --t3-checkpoint without --since, --test, --mine or --out-dir.",
            file=sys.stderr,
        )
        return 2
    require_spec = getattr(args, "require_strict_spec", False)
    if any(
        getattr(args, name, None) for name in ("typescript_manifest", "native_manifest")
    ) and any((args.python, args.current_mission, args.checkpoint_mission)):
        print(
            "Select one reviewed manifest without Python or mission flags.",
            file=sys.stderr,
        )
        return 2
    if require_spec and not args.checkpoint_mission:
        print("--require-strict-spec requires --checkpoint-mission.", file=sys.stderr)
        return 2
    store = args.checkpoint_store or Path.home() / ".factoryline" / "t3-checkpoints"
    try:
        if args.current_mission or args.checkpoint_mission is not None:
            mission = t3_current_mission(
                Path(args.root),
                path,
                store,
                feature=args.checkpoint_mission,
                require_strict_spec=require_spec,
            )
            print(
                json.dumps(mission, indent=2) if args.json else _mission_text(mission)
            )
            return 0
        receipt = t3_checkpoint_first_proof(
            Path(args.root),
            path,
            store,
            python=args.python,
            status_only=args.checkpoint_status,
            typescript_manifest=getattr(args, "typescript_manifest", None),
            native_manifest=getattr(args, "native_manifest", None),
        )
    except (
        AdoptionError,
        E2EProofError,
        OSError,
        UnicodeError,
        ValueError,
        KeyError,
    ) as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": "factory.t3-first-proof.v1",
                        "status": "BLOCKED",
                        "message": str(exc),
                    }
                )
            )
        else:
            print(
                f"First Proof BLOCKED ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {exc}",
                file=sys.stderr,
            )
        return 2
    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        checkpoint = receipt["checkpoint"]
        print(
            f"First Proof {receipt['status']} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· run {checkpoint['run_id']} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· checkpoint {checkpoint['checkpoint_id']}"
        )
    return 0


def _mission_text(mission: dict) -> str:
    feedback = mission["feedback"]
    return (
        f"Mission {mission['feature'] or 'unbound'} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {feedback['status']}\n"
        f"{feedback['next_human_action']}"
    )


def _first_proof_typescript(args: Any) -> int:
    """Report a reviewed ForgeLine proof in human and machine modes."""
    from .adoption import AdoptionError, run_first_proof_typescript

    if any(
        getattr(args, name, None)
        for name in (
            "mine",
            "test",
            "since",
            "python",
            "t3_checkpoint",
            "checkpoint_store",
            "checkpoint_status",
            "checkpoint_mission",
            "current_mission",
            "require_strict_spec",
        )
    ):
        return _proof_usage_error(
            args, "--typescript-manifest is a separate First Proof selection"
        )
    try:
        result = run_first_proof_typescript(
            Path(args.root),
            args.typescript_manifest,
            out_dir=Path(args.out_dir) if args.out_dir else None,
        )
    except ImportError:
        return _proof_usage_error(
            args,
            "JavaScript and TypeScript proof needs the Code Factory [factory] extra.",
        )
    except (AdoptionError, KeyError, OSError, TypeError, ValueError) as exc:
        message = (
            str(exc)
            if isinstance(exc, AdoptionError)
            else "Check the workspace and reviewed mutant manifest."
        )
        return _proof_usage_error(args, message)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"JavaScript or TypeScript proof: {result['status']}. Evidence {result['receipt_path']}"
        )
    return {"CAUGHT": 0, "MISSED": 1, "BLOCKED": 2}[result["status"]]


def _first_proof_native(args: Any) -> int:
    """Run a hash-bound native-language mutation proof from a reviewed manifest."""
    from .e2e_proof import E2EProofError, run_native_first_proof

    if any(
        getattr(args, name, None)
        for name in (
            "mine",
            "test",
            "since",
            "python",
            "typescript_manifest",
            "checkpoint_status",
            "checkpoint_store",
            "current_mission",
            "checkpoint_mission",
            "require_strict_spec",
        )
    ):
        return _proof_usage_error(
            args, "--native-manifest is a separate First Proof selection"
        )
    try:
        result = run_native_first_proof(
            Path(args.root),
            args.native_manifest,
            out_dir=Path(args.out_dir) if args.out_dir else None,
        )
    except (E2EProofError, OSError, TypeError, ValueError) as exc:
        return _proof_usage_error(
            args,
            f"Native First Proof BLOCKED ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {exc}",
        )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        reason = (
            f" ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· {result['reason']}"
            if result["reason"]
            else ""
        )
        print(
            f"Native First Proof {result['status']}{reason} ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â· "
            f"evidence {result['receipt_path']}"
        )
    return {"CAUGHT": 0, "MISSED": 1, "INCOMPLETE": 2}.get(result["status"], 2)


def _agent_hooks_payload() -> dict[str, Any]:
    return {
        "schema": "factory.agent-hooks.v1",
        "command": "factory first-proof --since HEAD",
        "claude_code": {
            "path": ".claude/settings.json",
            "config": {
                "hooks": {
                    "PostToolUse": [
                        {
                            "matcher": "Edit|Write",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "factory first-proof --since HEAD",
                                }
                            ],
                        }
                    ]
                }
            },
        },
        "cursor": {
            "path": ".cursor/hooks.json",
            "config": {
                "version": 1,
                "hooks": {
                    "afterFileEdit": [{"command": "factory first-proof --since HEAD"}]
                },
            },
        },
        "codex": {
            "path": "AGENTS.md / post-edit task",
            "command": "factory first-proof --since HEAD",
        },
        "t3_code": {
            "path": "t3.json",
            "command": "factory first-proof --since HEAD --t3-checkpoint .factory/t3-checkpoint.json",
        },
        "pre_commit": {
            "repo": "https://github.com/zrk222/code-factory",
            "hooks": [
                "code-factory-scan",
                "code-factory-janitor",
                "code-factory-first-proof",
            ],
        },
    }


def _find_test_fn(source: str, func_part: str) -> Any:
    import ast

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    return next(
        (
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.FunctionDef) and n.name == func_part
        ),
        None,
    )


def _suggest_assertion_diff(
    workspace: Path, subject: dict[str, Any]
) -> dict[str, str] | None:
    """Suggest a concrete 1-line assertion for a missed First Proof test."""
    import ast

    file_part, _, func_part = str(subject.get("test") or "").partition("::")
    fn_name = str(subject.get("function") or "").rsplit(":", 1)[-1].rsplit(".", 1)[-1]
    if not file_part or not func_part or not fn_name:
        return None
    test_path = (workspace / file_part).resolve()
    try:
        if not test_path.is_relative_to(workspace.resolve()) or not test_path.is_file():
            return None
        source = test_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    target_test = _find_test_fn(source, func_part)
    if target_test is None:
        return None
    lines = source.splitlines()
    mut = subject.get("mutation") or {}
    orig, broken = mut.get("original", "break"), mut.get("broken", "broken")
    for stmt in target_test.body:
        indent = lines[stmt.lineno - 1][
            : len(lines[stmt.lineno - 1]) - len(lines[stmt.lineno - 1].lstrip())
        ]
        if (
            isinstance(stmt, ast.Assign)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.targets[0], ast.Name)
            and getattr(stmt.value.func, "id", None) == fn_name
        ):
            var = stmt.targets[0].id
            return {
                "file": file_part,
                "hint": f"Assert `{var}` equals the expected value affected by `{orig}` -> `{broken}`.",
                "diff": f"+{indent}assert {var} == <expected>  # catches {orig} -> {broken}",
            }
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = ast.get_source_segment(source, stmt.value)
            if call and fn_name in call:
                return {
                    "file": file_part,
                    "hint": f"Capture and assert the return value of `{call}` (catches `{orig}` -> `{broken}`).",
                    "diff": f"-{indent}{call}\n+{indent}assert {call} == <expected>",
                }
        upgrade = _assert_upgrade(source, lines, stmt, fn_name, orig, broken)
        if upgrade:
            return {"file": file_part, **upgrade}
    return None


def _assert_upgrade(
    source: str, lines: list[str], stmt: Any, fn_name: str, orig: str, broken: str
) -> dict[str, str] | None:
    """Strengthen an existing assert: check the value, or cross the changed branch."""
    import ast

    line = lines[stmt.lineno - 1]
    indent = line[: len(line) - len(line.lstrip())]
    weak = _type_only_assertion(source, stmt, fn_name)
    if weak:
        return {
            "hint": f"Assert the value of `{weak}`, not only its type (catches `{orig}` -> `{broken}`).",
            "diff": f"-{line}\n+{indent}assert {weak} == <expected>",
        }
    if not isinstance(stmt, ast.Assert):
        return None
    test = stmt.test
    calls = [
        node
        for node in ast.walk(test)
        if isinstance(node, ast.Call)
        and fn_name
        in {getattr(node.func, "id", None), getattr(node.func, "attr", None)}
    ]
    if not calls:
        return None
    exact = (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and len(calls) == 1
        and calls[0] in (test.left, test.comparators[0])
    )
    if not exact:
        call = ast.get_source_segment(source, calls[0]) or f"{fn_name}(...)"
        return {
            "hint": f"Compare `{call}` with its exact expected value (catches `{orig}` -> `{broken}`).",
            "diff": f"-{line}\n+{indent}assert {call} == <expected>",
            "fix": f"compare `{call}` with its exact expected value",
        }
    return {
        "hint": (
            f"Your assertion uses inputs where `{orig}` and `{broken}` give the "
            f"same result. Add a case where `{orig}` changes the result."
        ),
        "diff": f"+{indent}assert {fn_name}(<input where {orig} changes the result>) == <expected>",
        "fix": f"add a case where `{orig}` changes the result",
    }


def _type_only_assertion(source: str, stmt: Any, fn_name: str) -> str | None:
    """Return the call inside ``assert isinstance(call, T)`` when it calls fn_name."""
    import ast

    test = stmt.test if isinstance(stmt, ast.Assert) else None
    if not (
        isinstance(test, ast.Call)
        and getattr(test.func, "id", None) == "isinstance"
        and test.args
        and isinstance(test.args[0], ast.Call)
    ):
        return None
    call = ast.get_source_segment(source, test.args[0])
    return call if call and fn_name in call else None


_PROOF_TOOLS = {
    "JavaScript/TypeScript": ("node", "Node 22 and the factory extra"),
    "C": ("clang", "Clang and the platform C SDK"),
    "C++": ("clang++", "Clang++ and the platform C++ SDK"),
    "Go": ("go", "Go test"),
    "Java": ("mvn", "Maven Surefire"),
    "Kotlin": ("mvn", "Maven Surefire"),
    "PHP": ("php", "PHPUnit"),
    "Ruby": ("ruby", "Minitest"),
    "Rust": ("cargo", "Cargo with a tracked Cargo.lock"),
    "Swift": ("swift", "SwiftPM XCTest"),
}


def _proof_routes(survey):
    import shutil

    counts = survey.get("other_language_test_files", {})
    for language, count in counts.items():
        tool, requirement = _PROOF_TOOLS[language]
        js = tool == "node"
        yield {
            "language": language,
            "file_hints": count,
            "status": "MANIFEST_REQUIRED",
            "command": "factory first-proof --"
            + ("typescript" if js else "native")
            + "-manifest PATH",
            "requires": requirement
            if js
            else f"Trusted Git snapshot and {requirement}",
            "tool": tool,
            "on_path": bool(shutil.which(tool)),
        }


def _show_proof_routes(survey):
    for key, label in (
        ("omitted_python_files", "pytest files outside the search limit"),
        ("unreadable_directories", "unreadable directories"),
        ("unreadable_python_files", "unreadable Python test files"),
    ):
        if survey.get(key):
            print(f"  {survey[key]} {label}")
    if survey.get("other_language_test_files"):
        print(
            "Other test files detected by name. Review a trusted manifest before running:"
        )
        for route in _proof_routes(survey):
            missing = "" if route["on_path"] else f", {route['tool']} missing from PATH"
            print(
                f"  {route['language']} ({route['file_hints']})  {route['command']}  [{route['requires']}{missing}]"
            )


def _discover_proof(args):
    from .adoption import first_proof_survey

    if any(
        getattr(args, flag, None)
        for flag in (
            "mine",
            "since",
            "test",
            "print_hooks",
            "python",
            "native_manifest",
            "typescript_manifest",
            "t3_checkpoint",
            "checkpoint_status",
            "checkpoint_store",
            "current_mission",
            "checkpoint_mission",
            "require_strict_spec",
            "comment_out",
            "out_dir",
        )
    ):
        return _proof_usage_error(
            args, "Use --discover with --root and optional --json only."
        )
    root = Path(args.root).resolve()
    if not root.is_dir():
        return _proof_usage_error(
            args, "Choose an existing project folder with --root."
        )
    survey = first_proof_survey(root)
    packet = {
        "schema": "factory.first-proof.discovery.v1",
        "executed": False,
        "discovery": survey,
        "routes": list(_proof_routes(survey)),
    }
    if args.json:
        print(json.dumps(packet, sort_keys=True))
    else:
        print(
            f"Python test files inspected: {survey['python_test_files']}. No tests ran."
        )
        if survey["python_test_files"]:
            print("  Python  factory first-proof --mine")
        _show_proof_routes(survey)
    return 0


def _proof_usage_error(args, message):
    error = {
        "schema": "factory.first-proof.error.v1",
        "code": "E_FIRST_PROOF_SELECTION",
        "message": message,
    }
    print(json.dumps(error) if args.json else message, file=sys.stderr)
    return 2


def _print_proof_hooks(args):
    payload = _agent_hooks_payload()
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print("Post-edit agent hooks (runs `factory first-proof --since HEAD`):")
        print(
            f"  Claude Code (.claude/settings.json): {json.dumps(payload['claude_code']['config'])}"
        )
        print(
            f"  Cursor      (.cursor/hooks.json)   : {json.dumps(payload['cursor']['config'])}"
        )
        print(f"  Codex       (post-edit)            : {payload['codex']['command']}")
        print(f"  T3 Code     (t3.json)              : {payload['t3_code']['command']}")
        print(
            "  pre-commit  (.pre-commit-hooks.yaml): code-factory-scan, code-factory-janitor, code-factory-first-proof"
        )
    return 0


def _run_first_proof(args: Any) -> int:
    if getattr(args, "discover", False):
        return _discover_proof(args)
    if getattr(args, "print_hooks", False):
        return _print_proof_hooks(args)
    if getattr(args, "native_manifest", None) and not getattr(
        args, "t3_checkpoint", None
    ):
        return _first_proof_native(args)
    if getattr(args, "typescript_manifest", None) and not getattr(
        args, "t3_checkpoint", None
    ):
        return _first_proof_typescript(args)
    if any(
        getattr(args, flag, None)
        for flag in (
            "t3_checkpoint",
            "checkpoint_status",
            "checkpoint_store",
            "current_mission",
            "checkpoint_mission",
            "require_strict_spec",
        )
    ):
        return _first_proof_checkpoint(args)
    from .adoption import (
        FIRST_PROOF_ASSERTION,
        FIRST_PROOF_DEMO_HEADLINE,
        FIRST_PROOF_MUTATION,
        FIRST_PROOF_ORIGINAL,
        FIRST_PROOF_STRONG_ASSERTION,
        AdoptionError,
        run_first_proof,
    )
    from .e2e_proof import E2EProofError

    code = _first_proof_preflight(args)
    if code is not None:
        return code
    if not args.json:
        print(
            FIRST_PROOF_DEMO_HEADLINE,
            flush=True,
        )
    try:
        result = run_first_proof(
            Path(args.root).resolve(),
            out_dir=Path(args.out_dir) if args.out_dir else None,
        )
    except (AdoptionError, E2EProofError, OSError) as exc:
        error = {
            "schema": "factory.first-proof.error.v1",
            "code": getattr(exc, "code", "E_FIRST_PROOF_FAILED"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if args.json
            else f"first proof failed: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("The feature broke. The test still passed.")
        print()
        print(f"{'Original: free shipping on $50+':<36} | Broken: never free")
        print(f"{FIRST_PROOF_ORIGINAL:<36} | {FIRST_PROOF_MUTATION}")
        print(f"{'Weak test passed':<36} | Weak test passed")
        print(f"{'Strong test passed':<36} | Strong test failed")
        print()
        print(f"Weak:   {FIRST_PROOF_ASSERTION}")
        print(f"Strong: {FIRST_PROOF_STRONG_ASSERTION}")
        print()
        print(f"Open or share the card: {result['proof_card']['paths']['svg']}")
        print(f"Sample evidence: {result['activation_path']}")
        print("Try it on one of your own tests: factory first-proof --mine")
        print("Scan your code: factory scan --root . --static-only")
    return 2 if getattr(args, "mine", False) else 0


def _run_first_proof_on_repo(args: Any) -> int | None:
    """Run the proof on the caller's tests; None means fall back to the sample."""
    from .adoption import AdoptionError
    from .e2e_proof import E2EProofError
    from .adoption import run_first_proof_on_repo

    since = getattr(args, "since", None)
    if not args.json:
        note = (
            "" if getattr(args, "from_entry", False) else " Your files are not changed."
        )
        print(
            _paint(
                "Looking for a pytest test to run against a deliberately broken copy."
                + note,
                "dim",
            ),
            flush=True,
        )
    try:
        result = run_first_proof_on_repo(
            Path(args.root).resolve(),
            python=getattr(args, "python", None),
            out_dir=Path(args.out_dir) if args.out_dir else None,
            since=since,
            test=getattr(args, "test", None),
        )
    except (AdoptionError, E2EProofError, OSError) as exc:
        return _first_proof_repo_error(args, exc)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_repo_result(result)
        _show_proof_routes(result.get("discovery", {}))
    _write_step_summary(_step_summary_lines(result["activation"], since))
    _write_first_proof_comment(args, result, since)
    hollow = result["activation"].get("marker") == "HOLLOW_TEST_DETECTED"
    return 1 if hollow and getattr(args, "strict", False) else 0


def _write_first_proof_comment(
    args: Any,
    result: dict[str, Any] | None,
    since: str | None,
    skipped_reason: str | None = None,
) -> None:
    """Write the story-style pull-request comment when --comment-out is given."""
    target = getattr(args, "comment_out", None)
    if not target:
        return
    from .github_proof_review import render_first_proof_comment

    activation = (result or {}).get("activation") or {}
    subject = activation.get("subject") or {}
    suggestion = (
        _suggest_assertion_diff(Path(args.root).resolve(), subject)
        if activation.get("marker") == "HOLLOW_TEST_DETECTED"
        else None
    )
    body = render_first_proof_comment(
        result,
        since=since,
        suggestion=suggestion,
        share=not getattr(args, "no_share", False),
        skipped_reason=skipped_reason,
    )
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8", newline="\n")


def _first_proof_repo_error(args: Any, exc: Exception) -> int | None:
    """Report a run that could not finish; None falls back to the sample."""
    code = getattr(exc, "code", "E_FIRST_PROOF_FAILED")
    since = getattr(args, "since", None)
    survey = getattr(exc, "discovery", {})
    if code == "E_FIRST_PROOF_INCOMPLETE":
        _write_first_proof_comment(args, None, since, skipped_reason=str(exc))
    if code == "E_FIRST_PROOF_NO_CHANGED_CANDIDATE":
        uncovered = getattr(exc, "uncovered", ())
        return _first_proof_nothing_changed(args, since, survey, uncovered)
    if args.json:
        error = {
            "schema": "factory.first-proof.error.v1",
            "code": code,
            "message": str(exc),
        }
        if survey:
            error.update(discovery=survey, routes=list(_proof_routes(survey)))
        print(json.dumps(error, indent=2, sort_keys=True), file=sys.stderr)
        return 2
    print(f"Could not run a proof on your tests ({code}): {exc}")
    _show_proof_routes(survey)
    if since or getattr(args, "test", None) or code in _NO_SAMPLE_CODES:
        return 2
    if survey.get("other_language_test_files"):
        return 2
    if code == "E_FIRST_PROOF_NO_CANDIDATE":
        for line in _no_candidate_lines(Path(args.root).resolve(), survey):
            print(line)
    print(
        "Showing the built-in sample instead, so you can see what a hollow test looks like."
    )
    print()
    return None


_NO_SAMPLE_CODES = {"E_FIRST_PROOF_INCOMPLETE", "E_FIRST_PROOF_NOT_RUNNABLE"}


def _first_proof_nothing_changed(
    args: Any, since: str | None, survey, uncovered=()
) -> int:
    message = f"No eligible pytest test covers a function changed since {since}."
    if uncovered:
        message = (
            f"UNCOVERED  {len(uncovered)} function(s) changed since {since}: no pytest"
            " file names them or their module: " + ", ".join(uncovered)
        )
    if survey.get("other_language_test_files"):
        message += " Other languages were not tested. Run factory first-proof --discover to see the available routes."
    if not args.json:
        _show_proof_routes(survey)
    print(
        json.dumps(
            {
                "schema": "factory.first-proof.skipped.v1",
                "status": "UNCOVERED" if uncovered else "NO_ELIGIBLE_TEST",
                "uncovered": list(uncovered),
                "message": message,
                "discovery": survey,
                "routes": list(_proof_routes(survey)),
            }
        )
        if args.json
        else message
    )
    _write_step_summary(["### Test check on this change", "", message])
    _write_first_proof_comment(
        args,
        None,
        since,
        skipped_reason=message
        if uncovered or survey.get("other_language_test_files")
        else None,
    )
    return 1 if uncovered and getattr(args, "strict", False) else 0


def _no_candidate_lines(root: Path, survey=None) -> list[str]:
    """Explain automatic pytest discovery separately from manifest-based proofs."""
    from .adoption import first_proof_survey

    survey = survey or first_proof_survey(root)
    lines = [
        f"Looked at {survey['python_tests']} pytest tests in {survey['python_test_files']} Python test files."
    ]
    if survey["no_repo_function_call"]:
        lines.append(
            f"  {survey['no_repo_function_call']} call no function imported from this repository."
        )
    if survey["function_not_breakable"]:
        lines.append(
            f"  {survey['function_not_breakable']} call only functions with nothing to change"
            " (no comparison, and/or, or return value) or longer than 120 lines."
        )
    for language, count in sorted(survey["other_language_test_files"].items()):
        lines.append(
            f"  {count} {language} test files: first-proof checks Python automatically. Use a reviewed manifest for this language."
        )
    lines.append(
        "A test qualifies when it calls a function defined in this repository, for example"
        " `from shop.pricing import total` and then `total(...)`."
    )
    return lines


def _step_summary_lines(activation: dict[str, Any], since: str | None) -> list[str]:
    subject = activation["subject"]
    mutation = subject["mutation"]
    where = f"`{subject['function']}`, line {mutation['line']}"
    change = f"`{mutation['original']}` ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ `{mutation['broken']}`"
    title = "### Test check on this change" if since else "### Test check"
    if activation["marker"] == "HOLLOW_TEST_DETECTED":
        verdict = (
            f"**Hollow test:** `{subject['test']}` still passes when {where}"
            f" is changed ({change}). Assert on the result to make it catch this."
        )
    else:
        verdict = f"`{subject['test']}` caught a break in {where} ({change})."
    lines = [title, "", verdict]
    if activation["marker"] == "HOLLOW_TEST_DETECTED":
        suggestion = _suggest_assertion_diff(Path(".").resolve(), subject)
        if suggestion:
            lines.extend(
                [
                    "",
                    f"Suggested fix in `{suggestion['file']}`:",
                    "```diff",
                    suggestion["diff"],
                    "```",
                ]
            )
    others = [row for row in activation["tried"] if row["test"] != subject["test"]]
    lines += [""] if others else []
    lines += [
        f"- `{row['test']}`: {row['outcome'].replace('_', ' ')}" for row in others
    ]
    return lines


def _write_step_summary(lines: list[str]) -> None:
    """Append to the GitHub Actions job summary when running in Actions."""
    import os

    path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        return


def _print_install_hint() -> None:
    """Tell uvx users how to keep the ``factory`` command the next steps use."""
    import shutil

    if shutil.which("factory") is None:
        print()
        print("To keep the factory command: uv tool install factoryline-code-factory")


def _print_repo_result(result: dict[str, Any]) -> None:
    activation = result["activation"]
    subject = activation["subject"]
    hollow = activation["marker"] == "HOLLOW_TEST_DETECTED"
    mutation = subject["mutation"]
    print()
    print(_outcome_label("hollow" if hollow else "caught") + subject["test"])
    print(
        f"{'':8}{subject['function']}, line {mutation['line']}:  "
        + _paint(f"{mutation['original']}  ->  {mutation['broken']}", "bold")
    )
    print(f"{'':8}{_verdict_line(activation)}")
    for row in activation["tried"]:
        if row["test"] != subject["test"]:
            print(_outcome_label(row["outcome"]) + row["test"] + _skip_reason(row))
    score = _break_score(activation["tried"])
    if score:
        print()
        print(_paint(score, "bold"))
    print()
    suggestion = None
    if hollow:
        root_hint = Path(result.get("proof_card", {}).get("root") or ".").resolve()
        suggestion = _suggest_assertion_diff(
            root_hint, subject
        ) or _suggest_assertion_diff(Path(".").resolve(), subject)
        if suggestion:
            print(_paint("Suggested assertion fix", "bold"))
            print(f"  {suggestion['hint']}")
            for diff_line in suggestion["diff"].splitlines():
                print(f"  {diff_line}")
            print()
    _print_repo_next(subject, hollow, (suggestion or {}).get("fix"))
    print(
        _paint(
            f"Card: {result['proof_card']['paths']['svg']} (no code, paths, or repository name on it)",
            "dim",
        )
    )


_LABELS = {"caught": ("CAUGHT", "green"), "hollow": ("MISSED", "red")}


def _outcome_label(outcome: str) -> str:
    word, style = _LABELS.get(outcome, ("SKIPPED", "dim"))
    return _paint(f"{word:<8}", style)


def _skip_reason(row: dict[str, Any]) -> str:
    if row["outcome"] in _LABELS:
        return ""
    return _paint(f"  ({row['outcome'].replace('_', ' ')})", "dim")


_STYLES = {"bold": "1", "dim": "2", "red": "1;31", "green": "1;32", "cyan": "36"}


def _paint(text: str, style: str) -> str:
    """ANSI colour for a person at a terminal; plain text everywhere else."""
    return f"\033[{_STYLES[style]}m{text}\033[0m" if _color_enabled() else text


def _color_enabled() -> bool:
    import os

    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    tty = getattr(sys.stdout, "isatty", lambda: False)()
    return tty and os.environ.get("TERM") != "dumb" and _windows_vt_ok()


def _windows_vt_ok() -> bool:
    """Turn on ANSI handling in a Windows console; other systems already have it."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel = ctypes.windll.kernel32
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        kernel.GetConsoleMode(handle, ctypes.byref(mode))
        return bool(kernel.SetConsoleMode(handle, mode.value | 0x0004))
    except (AttributeError, OSError):
        return False


def _verdict_line(activation: dict[str, Any]) -> str:
    subject = activation["subject"]
    chosen = next((r for r in activation["tried"] if r["test"] == subject["test"]), {})
    if activation["marker"] != "HOLLOW_TEST_DETECTED":
        return "Your test caught the break."
    if chosen.get("test_has_assertion") is False:
        return (
            "Your test runs this line but has no assertion, so it cannot fail when it breaks.\n"
            + " " * 8
            + _paint(
                "factory scan calls this QUALITY_UNKNOWN_TEST_ORACLE; this run proves it.",
                "dim",
            )
        )
    return (
        "Your test runs this line and still passes when it is changed,"
        " so it does not check what this line does."
    )


def _break_score(tried: list[dict[str, Any]]) -> str:
    caught = sum(1 for row in tried if row.get("outcome") == "caught")
    hollow = sum(1 for row in tried if row.get("outcome") == "hollow")
    if caught + hollow < 2:
        return ""
    return f"Your tests caught {caught} of {caught + hollow} deliberate breaks."


def _print_repo_next(
    subject: dict[str, Any], hollow: bool, fix: str | None = None
) -> None:
    print(_paint("Next", "bold"))
    if hollow:
        function = subject["function"].rsplit(":", 1)[-1]
        fix = fix or f"assert on what {function}() returns"
        print(f"  Fix it:     in {subject['test']}, {fix}")
        _print_step("Re-check:", f"factory first-proof --test {subject['test']}")
    else:
        _print_step("Try another:", "factory first-proof --mine")
    _print_step("Every PR:", "factory first-proof --since origin/main")
    _print_step("Your code:", "factory scan --root .")
    _print_install_hint()


def _print_step(label: str, command: str) -> None:
    print(f"  {label:<11} " + _paint(command, "cyan"))


def _scan_staged(args: Any) -> dict:
    """Use the Janitor's bounded Git snapshot to scan index bytes offline."""
    from tempfile import TemporaryDirectory

    from . import compat_sha
    from .adoption import run_repo_scan
    from .cli_ops import _janitor_capture, _janitor_git
    from .security_sensors.fast_checks import (
        check_staged_text,
        run_fast_checks,
        index_policy,
    )

    if (
        args.worker_config
        or args.check_deps
        or getattr(args, "partition", None) is not None
        or any(
            getattr(args, key, None)
            for key in (
                "oracle_evidence",
                "oracle_trust_root",
                "oracle_trust_sha256",
                "oracle_environment_sha256",
            )
        )
    ):
        raise ValueError(
            "Staged scans use offline source checks on the captured Git index"
        )
    workspace = Path(args.root).resolve()
    raw = _janitor_git(workspace, *_INDEX_DIFF)
    skipped = []
    changed, rows = _index_changes(raw, skipped=skipped)
    names = set(changed)
    selected = {name for name, _ in rows}
    generated = sorted(name for name in selected if name.startswith(".factory/"))
    generated_names = set(generated)
    rows = [row for row in rows if row[0] not in generated_names]
    with TemporaryDirectory(prefix="factory-staged-") as directory:
        captured = Path(directory)
        packets, excluded = _janitor_capture(workspace, captured, rows)
        result = run_repo_scan(captured, deep=False, max_files=args.max_files)
        skipped.extend({"path": name, "reason_code": "reserved"} for name in generated)
        skipped.extend({"path": name, "reason_code": "index_size"} for name in excluded)
        result["file_policy"] = index_policy(
            captured, result["file_policy"], packets, skipped, args.max_files or 2000
        )
        integrity = check_staged_text(
            captured, [packet["path"] for packet in packets], args.max_files or 2000
        )
        if not (args.no_fast_checks or args.sarif):
            result["fast_checks"] = run_fast_checks(captured, deps=False)
    result["text_integrity"] = integrity
    result["staged_scope"] = {
        "kind": "git_index",
        "change_sha256": hashlib.sha256(raw).hexdigest(),
        "captured": packets,
        "excluded": excluded,
        "excluded_factory_paths": generated,
        "deleted_or_nonregular": sorted(names - selected),
    }
    result["evidence_limits"].insert(
        0,
        "Only changed, regular, bounded Git index blobs were available to this offline scan.",
    )
    if integrity["findings"]:
        result.update(state="BLOCKED", verdict="BLOCKED")
    elif result["state"] == "PASS" and (
        integrity["omitted_count"] or integrity["unsupported_extensions"] or excluded
    ):
        result.update(state="INCOMPLETE", verdict="INCOMPLETE")
    result.pop("scan_sha256", None)
    result.pop("run_receipt_sha256", None)
    result["scan_sha256"] = compat_sha(result)
    result["run_receipt_sha256"] = compat_sha(result)
    return result


def _scan_partition(value: str | None) -> tuple[int, int] | None:
    if value is None:
        return None
    try:
        index, count = map(int, value.split("/"))
        if 1 <= index <= count <= 2000 and count >= 2:
            return index, count
    except ValueError:
        pass
    raise ValueError(
        "--partition needs INDEX/COUNT with 1 <= INDEX <= COUNT and 2 <= COUNT <= 2000"
    )


def _workspace_scan(args: Any) -> dict:
    from .adoption import run_repo_scan

    partition = _scan_partition(getattr(args, "partition", None))
    if partition and args.check_deps:
        raise ValueError("--partition cannot use --check-deps")
    return run_repo_scan(
        Path(args.root).resolve(),
        max_files=args.max_files,
        source_partition=partition,
        deep=args.deep,
        bind_static_scope=not args.deep,
        worker_config=args.worker_config,
        oracle_options={
            name: getattr(args, name, None)
            for name in (
                "oracle_evidence",
                "oracle_trust_root",
                "oracle_trust_sha256",
                "oracle_environment_sha256",
            )
            if getattr(args, name, None) is not None
        },
    )


def _root_from_argv(argv: list[str], fallback: Path) -> Path:
    """Resolve the command workspace before emitting its lifecycle receipt."""
    if argv[:1] == ["scan"]:
        scan_root = _scan_root_from_argv(argv)
        if scan_root is not None:
            return (fallback / scan_root).resolve()
    for index, value in enumerate(argv[:-1]):
        if value == "--root":
            candidate = Path(argv[index + 1])
            return (
                candidate if candidate.is_absolute() else fallback / candidate
            ).resolve()
    return Path(fallback).resolve()


def _scan_root_from_argv(argv: list[str]) -> Path | None:
    import argparse

    parser = argparse.ArgumentParser(add_help=False, exit_on_error=False)
    add_scan_parser(parser.add_subparsers(), telemetry=True)
    try:
        args, unknown = parser.parse_known_args(argv)
    except argparse.ArgumentError:
        return None
    return None if unknown else Path(scan_workspace_arg(args))


def scan_workspace_arg(args: Any) -> str:
    """Return the workspace selected by the scan parser, defaulting to this directory."""
    return args.root or getattr(args, "workspace", None) or "."


_SCAN_REFUSED = object()


def _admit_scan(args: Any) -> Any:
    """Admit one metered full security scan, or return None when off.

    Returns the admission, None when commercial metering is disabled, or
    the _SCAN_REFUSED sentinel when the start is refused (the refusal is
    printed here, before any analysis runs). Interface-only invocations
    never reach this helper: they return from _run_scan first.
    """
    if getattr(args, "staged", False):
        return None

    import os

    from . import __version__
    from .enterprise_receipts import resolve_commercial_subject
    from .enterprise_enforcement import admit_scan
    from .enterprise_enforcement import CommercialAdmissionError

    try:
        return admit_scan(
            subject=resolve_commercial_subject(),
            root=Path(args.root).resolve(),
            staged=bool(getattr(args, "staged", False)),
            deep=bool(getattr(args, "deep", True)),
            version=__version__,
        )
    except CommercialAdmissionError as exc:
        checkout = os.environ.get("FACTORY_CHECKOUT_URL")
        print(f"scan refused: {exc.message}", file=sys.stderr)
        if checkout:
            print(
                "Upgrade to the full suite ($12.95/seat/month) for 100 scans a month: "
                f"{checkout}",
                file=sys.stderr,
            )
        else:
            print(
                "Basic is free for 2 full security scans per month. "
                "Upgrade to the full suite ($12.95/seat/month) for 100 scans a month: "
                "run `factory commercial plan` for the checkout link.",
                file=sys.stderr,
            )
        return _SCAN_REFUSED
    except Exception as exc:  # noqa: BLE001 - friendly refusal, no traceback
        import logging

        logging.getLogger(__name__).warning("commercial admission error: %s", exc)
        print(
            f"scan refused: admission error ({type(exc).__name__}); "
            "no allowance was consumed. Retry, or run "
            "`factory commercial doctor` for diagnostics.",
            file=sys.stderr,
        )
        return _SCAN_REFUSED


def _tty_status(message: str | None) -> None:
    """Show ephemeral single-line progress on interactive stderr without polluting stdout."""
    if not sys.stderr.isatty():
        return
    if message is None:
        sys.stderr.write("\r\033[K")
    else:
        sys.stderr.write(f"\r\033[K{message}")
    sys.stderr.flush()


def _scan_baseline_request(args: Any) -> dict | None:
    """Validate baseline flags and load the committed baseline before any scan runs."""
    from .adoption import load_scan_baseline, scan_baseline_expiry

    update = getattr(args, "update_baseline", False)
    details = [getattr(args, key, None) for key in ("owner", "reason", "expires")]
    if not update and any(value is not None for value in details):
        raise ValueError(
            "--owner, --reason and --expires apply only to --update-baseline"
        )
    if update:
        if not all((value or "").strip() for value in details[:2]):
            raise ValueError(
                "--update-baseline needs --owner and --reason so every accepted "
                "finding has an accountable owner"
            )
        if args.staged or args.partition or args.no_baseline:
            raise ValueError("--update-baseline needs a full workspace scan")
        args.owner, args.reason = args.owner.strip(), args.reason.strip()
        args.expires = scan_baseline_expiry(args.expires)
    if getattr(args, "no_baseline", False):
        return None
    return load_scan_baseline(Path(args.root), getattr(args, "baseline", None))


def _apply_scan_gate(result: dict, args: Any, baseline, completed: bool) -> int:
    """Attach the CI gate and return its exit code.

    Workspace receipts stay unchanged and verifiers skip ``gate``, as they skip
    ``fast_checks``. Staged receipts cover their whole output, so reseal them.
    """
    from . import compat_sha
    from .adoption import scan_gate

    fail_on = getattr(args, "fail_on", None)
    gate = scan_gate(result, fail_on=fail_on, baseline=baseline)
    result["gate"] = gate
    if getattr(args, "staged", False):
        result.pop("scan_sha256", None)
        result.pop("run_receipt_sha256", None)
        result["scan_sha256"] = compat_sha(result)
        result["run_receipt_sha256"] = compat_sha(result)
    code = {"PASS": 0, "FAIL": 1 if fail_on else 2}.get(gate["decision"], 2)
    if getattr(args, "require_complete", False) and (
        result.get("state") != "PASS" or result.get("verdict") != "PASS"
    ):
        code = 2
    return code if completed else 2


def _update_scan_baseline(args: Any, result: dict, baseline, completed: bool) -> int:
    from .adoption import accept_scan_findings, load_scan_baseline, write_scan_baseline

    relative = getattr(args, "baseline", None)
    try:
        if not completed:
            raise ValueError("this scan could not judge every finding; rerun it first")
        document, added = accept_scan_findings(
            result, baseline, owner=args.owner, reason=args.reason, expires=args.expires
        )
        path = write_scan_baseline(Path(args.root), relative, document)
        baseline = load_scan_baseline(Path(args.root), relative)
    except (OSError, ValueError) as exc:
        print(f"baseline not updated: {exc}", file=sys.stderr)
        return 2
    stream = sys.stderr if args.json or getattr(args, "sarif", False) else sys.stdout
    print(
        f"baseline : {len(document['entries'])} accepted ({added} new) in "
        f"{baseline['path'] if baseline else path.name}, "
        f"owner {args.owner}, expires {args.expires}. Commit it for review.",
        file=stream,
    )
    return _apply_scan_gate(result, args, baseline, completed)


def _execute_scan_request(
    args: Any, interactive: bool, baseline=None
) -> tuple[dict, int, bool]:
    if interactive:
        _tty_status(f"Scanning {args.root} ...")
    try:
        staged = getattr(args, "staged", False)
        result = _scan_staged(args) if staged else _workspace_scan(args)
        if not staged:
            if interactive:
                _tty_status(f"Running fast checks on {args.root} ...")
            _attach_fast_checks(result, args)
        completed = _scan_execution_successful(result)
        code = _apply_scan_gate(result, args, baseline, completed)
        return result, code, completed
    except (OSError, UnicodeError, ValueError) as exc:
        return (
            {
                "schema": "factory.repo-scan.error.v1",
                "state": "INVALID",
                "verdict": "INCOMPLETE",
                "message": str(exc),
            },
            2,
            False,
        )
    finally:
        if interactive:
            _tty_status(None)


def _run_scan(args: Any) -> int:
    import time

    if getattr(args, "output_contract", False):
        try:
            contract = scan_output_contract()
        except (OSError, ValueError, UnicodeError):
            return _scan_interface_error()
        print(json.dumps(contract, indent=2, sort_keys=True))
        return 0
    if getattr(args, "pre_commit_config", False):
        print(_precommit_configuration(), end="")
        return 0
    args.root = scan_workspace_arg(args)
    try:
        baseline = _scan_baseline_request(args)
    except ValueError as exc:
        print(f"scan refused: {exc}", file=sys.stderr)
        return 2
    # Commercial metering (launch 2027-01-15): one full security scan counts
    # against the Basic allowance (2/month) or the paid seat (100/month).
    # A completed scan counts even when findings block it; a tool error
    # releases the reservation and never counts.
    admission = _admit_scan(args)
    if admission is _SCAN_REFUSED:
        return 3
    from .enterprise_enforcement import settle_scan

    interactive = not (getattr(args, "sarif", False) or args.json)
    started = time.perf_counter()
    completed = False
    try:
        result, code, completed = _execute_scan_request(args, interactive, baseline)
    finally:
        settle_scan(admission, outcome="completed" if completed else "tool_error")
    if getattr(args, "update_baseline", False):
        code = _update_scan_baseline(args, result, baseline, completed)
    import os

    if os.environ.get("FACTORY_LIVE_OPERATION") or os.environ.get("FACTORY_LIVE_HOST"):
        from .live_activity import record_scan_result

        record_scan_result(
            result,
            static_only=not (args.deep or args.staged or args.require_complete or code),
        )
    return _render_scan_result(
        result, args, code, elapsed=time.perf_counter() - started
    )


def _render_scan_result(
    result: dict, args: Any, code: int, *, elapsed: float | None = None
) -> int:
    if getattr(args, "sarif", False):
        try:
            document = _scan_sarif(result, code)
        except (OSError, ValueError, UnicodeError):
            return _scan_interface_error()
        print(json.dumps(document, indent=2, sort_keys=True))
    elif args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_repo_scan(
            result, code, root=args.root, max_files=args.max_files, elapsed=elapsed
        )
    return code


def _attach_fast_checks(result: dict, args: Any) -> None:
    """Add advisory pattern and dependency checks to JSON and text output.

    Skipped for --sarif (keeps the SARIF contract and pre-commit hook offline)
    and when disabled. Never changes state, verdict or the exit code.
    """
    if (
        result.get("schema") != "factory.repo-scan.v1"
        or result.get("source_partition")
        or getattr(args, "sarif", False)
        or getattr(args, "no_fast_checks", False)
    ):
        return
    from .security_sensors.fast_checks import run_fast_checks

    result["fast_checks"] = run_fast_checks(
        Path(args.root).resolve(), deps=getattr(args, "check_deps", False)
    )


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


def _print_scan_elapsed(result: dict, elapsed: float | None) -> None:
    if elapsed is None:
        return
    cached = ((result.get("fast_checks") or {}).get("patterns") or {}).get("cache_hits")
    suffix = f" ({cached} sensor files cached)" if cached else ""
    print(f"elapsed  : {elapsed:.2f}s{suffix}")


def _print_repo_scan(
    result: dict,
    code: int,
    *,
    root: str = ".",
    max_files: int | None = None,
    elapsed: float | None = None,
) -> None:
    print("factory scan\n" + "=" * 44)
    text, style = _scan_result_line(result)
    print("result   : " + _paint(text, style))
    print(f"state    : {result['state']}")
    print(f"verdict  : {result['verdict']}")
    _print_scan_elapsed(result, elapsed)
    _print_staged_scope(result)
    _print_file_policy(result.get("file_policy"))
    assessment = result.get("assessment", {})
    print(
        f"inventory: {assessment.get('files_discovered', 0)} files ({assessment.get('inventory_sha256', 'unavailable')[:12]})"
    )
    security = result.get("static_security", {})
    coverage = security.get("audit_coverage", {})
    coverage = coverage.get("python_ast_security", coverage)
    if partition := result.get("source_partition"):
        print(
            f"scope    : partition {partition['index']}/{partition['count']}; Python counts below cover this partition only."
        )
    print(
        f"security : {security.get('state', 'unavailable')}; Python audited {coverage.get('files_audited', 0)}/{coverage.get('files_discovered', 0)}, limit {coverage.get('limit', 'unavailable')}"
    )
    if result["state"] == "BLOCKED":
        _print_scan_blocking_reason(security, coverage)
    collection = security.get("oracle_context", {}).get("static_pytest_collection", {})
    if collection.get("collection_state") == "UNKNOWN":
        print(
            f"collection: UNKNOWN ({collection.get('path') or 'collection hooks'}; {collection.get('reason', 'unmodeled collection')}); source findings retained; test behavior has not been verified."
        )
    elif collection.get("collection_state") == "DISCOVERY_ONLY":
        print(
            f"collection: {len(collection['static_test_sources'])} test modules and "
            f"{len(collection['static_doctest_sources'])} Python doctest modules matched static discovery; "
            "imports and test behavior have not been verified."
        )
    print(
        "scope    : Python static checks. JS/shell and other languages need applicable workers for measured coverage."
    )
    print(
        f"exit     : {code}; 0=no blocking findings/checks (advisories may remain), "
        "1=--fail-on met by new findings, 2=blocked/invalid or --strict policy unmet."
    )
    _print_scan_gate(result.get("gate"))
    if result.get("state") in {"INCOMPLETE", "BLOCKED"}:
        audited_n = coverage.get("files_audited", 0)
        disc_n = coverage.get("files_discovered", 0)
        print(f"covered  : Python static checks ({audited_n}/{disc_n} files)")
        _print_scan_gaps(result)
    print(
        "evidence : INCOMPLETE means missing evidence or review; a clean static scan is not runtime coverage or release approval."
    )
    finding_count = _print_scan_findings(result)
    _print_oracle_hint(result)
    _print_scan_lane_blocks(result)
    _print_worker_coverage(_worker_coverage(result))
    _print_scan_next_actions(result, finding_count, root, max_files)
    error = (
        result.get("message")
        or result.get("static_security_error")
        or security.get("message")
    )
    if error:
        print(f"error    : {error}", file=sys.stderr)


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


def _print_scan_blocking_reason(security: dict, coverage: dict) -> None:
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
    blocking = [
        row
        for row in security.get("findings", [])
        if str(row.get("severity", "")).upper() in {"CRITICAL", "HIGH"}
    ]
    if len(blocking) == 1:
        finding = blocking[0]
        kind = (
            "credential lead"
            if finding.get("code") == "SECURITY_HARDCODED_SECRET"
            else "finding"
        )
        print(
            f"why      : BLOCKED: 1 {finding['severity'].upper()} {kind} at {finding.get('path', '.')}:{finding.get('line', 1)}"
        )
    elif blocking:
        print(
            f"why      : BLOCKED: {len(blocking)} HIGH or CRITICAL source results. Review their locations below."
        )


def _scan_findings(result: dict) -> list:
    findings = list(result.get("static_security", {}).get("findings", []))
    findings.extend(result.get("text_integrity", {}).get("findings", []))
    deep = result.get("deep_audit") or {}
    findings.extend(deep.get("native_domains", {}).get("findings", []))
    for lane in deep.get("lanes", []):
        if lane.get("measurement_id") != "python_ast_security":
            findings.extend((lane.get("result") or {}).get("findings", []))
    # The scan and lane projections can contain the same native observation.
    seen_native = set()
    displayed = []
    for row in findings:
        identity = (row.get("lane_id"), row.get("finding_id"))
        if all(identity):
            if identity in seen_native:
                continue
            seen_native.add(identity)
        displayed.append(row)
    return displayed


_RULE_FIXES = {
    "SECURITY_HARDCODED_SECRET": "move the value to an environment variable or secret store, then rotate it",
    "SECURITY_DYNAMIC_EXECUTION": "replace eval/exec with explicit parsing, such as ast.literal_eval or a lookup table",
    "SECURITY_PATH_TRAVERSAL": "resolve the path and check it stays inside the allowed folder before using it",
    "SECURITY_OS_COMMAND": "call subprocess with a list of arguments instead of os.system or os.popen",
    "SECURITY_UNSAFE_DESERIALIZATION": "use json for untrusted data; never unpickle input you did not create",
    "SECURITY_SHELL_COMMAND": "pass the command as a list of arguments and drop shell=True",
    "SECURITY_LOG_INJECTION": "log user values as parameters (logger.info('%s', value)) and strip newlines",
    "SECURITY_UNSAFE_YAML": "use yaml.safe_load instead of yaml.load",
    "SECURITY_TLS_VERIFY_DISABLED": "remove verify=False; point verify at a CA bundle for private certificates",
    "SECURITY_SQL_INJECTION": "pass values as query parameters (cursor.execute(sql, params)), not in the SQL string",
    "SECURITY_SSRF": "allow-list the hosts this request may reach before sending it",
    "SECURITY_LITERAL_HTTP_CREDENTIAL": "load the credential from the environment, not from the URL or source",
    "SECURITY_XML_ENTITY_RESOLUTION": "parse untrusted XML with defusedxml or turn entity resolution off",
    "SECURITY_WEAK_HASH": "use hashlib.sha256, or pass usedforsecurity=False when it is not for security",
    "SECURITY_OPEN_REDIRECT": "redirect only to relative paths or an allow-listed host",
    "SECURITY_JINJA_AUTOESCAPE_DISABLED": "turn autoescape on, for example autoescape=select_autoescape()",
    "QUALITY_UNKNOWN_TEST_ORACLE": "assert on the result; factory first-proof --test <test> shows whether it can fail",
    "QUALITY_HOLLOW_TEST": "assert on what the code returns or changes, not only that it runs",
    "QUALITY_WEAK_TEST_ORACLE": "compare the actual value, not only its type or truthiness",
    "QUALITY_BARE_EXCEPT": "catch the exception you expect and handle or re-raise it",
    "QUALITY_UNAWAITED_COROUTINE": "await the call, or schedule it with asyncio.create_task",
    "QUALITY_SYNTAX_ERROR": "fix the syntax error so the file can be parsed and checked",
    "QUALITY_SHADOWED_TEST": "rename one test; the later definition hides the earlier one",
    "QUALITY_EMPTY_PARAMETER_SET": "give the parametrize list at least one case, or remove it",
}
_BLOCKING_SEVERITIES = ("CRITICAL", "HIGH")
# Findings that mean "could not check", not "found a problem".
_UNJUDGED_RULES = {
    "SECURITY_AUDIT_INCOMPLETE",
    "SECURITY_SOURCE_TOO_LARGE",
    "SECURITY_SOURCE_UNREADABLE",
    "SECURITY_FINDING_CONSERVATION_FAILED",
}


def _scan_result_line(result: dict) -> tuple[str, str]:
    """One plain sentence a newcomer can act on, ahead of the evidence detail."""
    gate = result.get("gate") or {}
    accepted = {row.get("finding_id") for row in gate.get("accepted_findings", [])}
    findings = [
        r for r in _scan_findings(result) if r.get("finding_id") not in accepted
    ]
    unjudged = [r for r in findings if r.get("code") in _UNJUDGED_RULES]
    severities = [
        str(r.get("severity", "")).upper() for r in findings if r not in unjudged
    ]
    blocking = [s for s in _BLOCKING_SEVERITIES if s in severities]
    if blocking:
        count = sum(s in _BLOCKING_SEVERITIES for s in severities)
        detail = ", ".join(f"{severities.count(s)} {s}" for s in blocking)
        return f"{_plural(count, 'problem')} to fix before release ({detail}).", "red"
    blocked = result.get("state") in {"BLOCKED", "INVALID"}
    if unjudged or (blocked and gate.get("decision") != "PASS"):
        return "The scan could not check everything; see why below.", "red"
    if severities:
        return (
            f"No blocking problems; {_plural(len(severities), 'note')} below.",
            "bold",
        )
    if accepted:
        return f"No new problems; {len(accepted)} accepted by the baseline.", "green"
    coverage = result.get("static_security", {}).get("audit_coverage", {})
    coverage = coverage.get("python_ast_security", coverage)
    checked = _plural(coverage.get("files_audited", 0), "Python file")
    if result.get("source_partition"):
        return (
            f"No problems in this partition ({checked}); scan the others too.",
            "bold",
        )
    if result.get("state") == "PASS" and result.get("verdict") == "PASS":
        return f"No problems found in {checked}.", "green"
    return f"No problems found in {checked} (static checks; coverage below).", "bold"


class FactoryParser(argparse.ArgumentParser):
    """Parse errors that name the closest command or flag instead of all of them."""

    def parse_known_args(self, args=None, namespace=None):
        """Remember the raw arguments so a flag typo can be matched to its command."""
        self.factory_argv = list(sys.argv[1:] if args is None else args)
        return super().parse_known_args(args, namespace)

    def error(self, message: str):
        """Print a short error with the closest command or flag, then exit with 2."""
        sys.stderr.write(friendly_parse_error(self, message))
        raise SystemExit(2)


def friendly_parse_error(parser: Any, message: str) -> str:
    """Point a typo at the closest command or flag instead of listing every choice."""
    import difflib

    prog = parser.prog
    choice = re.search(
        r"argument (\S+): invalid choice: '([^']*)' \(choose from (.*)\)", message, re.S
    )
    if choice:
        dest, word, listed = choice.groups()
        options = [item.strip().strip("'\"") for item in listed.split(",")]
        close = difflib.get_close_matches(word, options, n=3, cutoff=0.6)
        if dest == "cmd":
            text = f"{prog}: unknown command '{word}'."
            if close:
                text += (
                    " Did you mean: " + ", ".join(f"{prog} {c}" for c in close) + "?"
                )
            return (
                text + f"\nNew here? Try `{prog} first-proof --mine` or `{prog} scan "
                f"--root .`. Every command: {prog} --help\n"
            )
        if len(options) > 12:
            message = f"argument {dest}: invalid choice: '{word}' (see {prog} --help)"
        if close:
            message += f"; did you mean {close[0]}?"
    elif message.startswith("unrecognized arguments: "):
        prog, message = _unknown_flag_message(parser, message)
    usage = parser.format_usage()
    if len(usage) < 400:
        return f"{usage}{prog}: error: {message}\n"
    return f"{prog}: error: {message}\nOptions: {prog} --help\n"


def _subcommand(parser: Any, token: str) -> Any:
    """The sub-parser that ``token`` selects under ``parser``, if any."""
    for action in parser._actions:
        if isinstance(action.choices, dict) and token in action.choices:
            return action.choices[token]
    return None


def _unknown_flag_message(parser: Any, message: str) -> tuple[str, str]:
    import difflib

    target = parser
    for token in getattr(parser, "factory_argv", None) or []:
        child = _subcommand(target, token)
        if child is None and not token.startswith("-"):
            break
        target = child or target
    prog = target.prog
    flags = list(target._option_string_actions)
    for token in message.split(": ", 1)[1].split():
        name = token.split("=", 1)[0]
        close = name.startswith("-") and difflib.get_close_matches(name, flags, n=1)
        if close:
            return prog, f"{message}; did you mean {close[0]}?"
    return prog, message


def _print_scan_findings(result: dict) -> int:
    displayed = _scan_findings(result)
    has_credential_leads = any(
        row.get("code") == "SECURITY_HARDCODED_SECRET" for row in displayed
    )
    print(f"{'results ' if has_credential_leads else 'findings'} : {len(displayed)}")
    for row in displayed:
        code = row.get("code", row.get("rule_id", row.get("finding_id", "FINDING")))
        label = row.get("severity", "INFO")
        if code == "SECURITY_HARDCODED_SECRET":
            label = "CREDENTIAL LEAD"
            if row.get("facts", {}).get("source_role") in {
                "test_signing_value",
                "example_signing_default",
            }:
                label += " (test/example context; review required)"
        print(
            f"  {label} {code} {row.get('path', '.')}:{row.get('line', 1)}:{row.get('column', 0)} - {row.get('message', row.get('summary', row.get('remediation', 'Review finding evidence.')))}"
        )
        if fix := _RULE_FIXES.get(code):
            print(_paint(f"      fix: {fix}", "dim"))
    if has_credential_leads:
        print(
            "Review credential leads in source context. Scan can stop on raw matches. "
            "Janitor CI requires a supported credential finding."
        )
    return len(displayed)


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


def _scan_interface_error() -> int:
    print(
        json.dumps(
            {
                "schema": "factory.scan-interface.error.v1",
                "state": "INVALID",
                "message": "Bundled scan output contract is unavailable or invalid.",
            }
        ),
        file=sys.stderr,
    )
    return 2


def scan_output_contract() -> dict:
    """Discover the bundled additive output boundary without scanning a workspace."""
    from importlib.resources import files

    raw = files("factoryline").joinpath("data/repo_scan.schema.json").read_bytes()
    schema = json.loads(raw)
    if (
        not isinstance(schema, dict)
        or schema.get("$id") != "urn:code-factory:repo-scan:v1"
        or "$schema" not in schema
    ):
        raise ValueError("Invalid bundled scan output contract")
    return {
        "schema": "factory.scan-interface-discovery.v1",
        "contract_sha256": hashlib.sha256(raw).hexdigest(),
        "output_schema": schema,
    }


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


def _sarif_scan_properties(result: dict, code: int) -> dict:
    coverage = result.get("static_security", {}).get("audit_coverage", {})
    coverage = coverage.get("python_ast_security", coverage)
    keys = (
        "complete",
        "measurement_state",
        "files_discovered",
        "files_attempted",
        "files_audited",
        "inventory_complete",
        "audit_rate",
    )
    properties = {
        "state": result.get("state", "INVALID"),
        "verdict": result.get("verdict", "INCOMPLETE"),
        "exitCode": code,
        "releaseApproval": False,
        "claimBoundary": "Output adaptation does not independently validate evidence or grant release approval.",
        "staticCoverage": {k: coverage[k] for k in keys if k in coverage},
        "deepLanes": [
            {"measurementId": row.get("measurement_id"), "state": row.get("state")}
            for row in (result.get("deep_audit") or {}).get("lanes", [])
        ],
    }
    scan_hash = result.get("scan_sha256")
    if isinstance(scan_hash, str) and re.fullmatch("[0-9a-f]{64}", scan_hash):
        properties["scanSha256"] = scan_hash
    if partition := result.get("source_partition"):
        properties["sourcePartition"] = partition
    if integrity := result.get("text_integrity"):
        properties["stagedTextIntegrity"] = {
            key: integrity[key]
            for key in (
                "coverage",
                "omitted",
                "omitted_count",
                "unsupported_extensions",
            )
        }
    if "file_policy" in result:
        properties["filePolicy"] = result["file_policy"]
    properties.update(_sarif_native_context(result))
    properties["contractSha256"] = scan_output_contract()["contract_sha256"]
    return properties


def _sarif_native_context(result: dict) -> dict:
    security = result.get("static_security") or {}
    policy = security.get("policy_scopes", {}).get("native_static", {}).get("state")
    properties = {"nativePolicyState": policy} if policy is not None else {}
    native = (result.get("deep_audit") or {}).get("native_domains") or {}
    properties["nativeDomains"] = [
        {
            "measurementId": row.get("measurement_id"),
            "state": row.get("state"),
            **(
                {"sourceCurrent": row["result"]["source_current"]}
                if isinstance(row.get("result"), dict)
                and "source_current" in row["result"]
                else {}
            ),
        }
        for row in native.get("domains", [])
    ]
    return properties


def _scan_execution_successful(result: dict) -> bool:
    """Separate completed findings from an analyzer that could not execute."""
    static = result.get("static_security", {})
    layers = [
        result,
        static,
        static.get("python_ast_security", {}),
        result.get("deep_audit"),
    ]
    return all(
        layer.get("state") not in {"INVALID", "ERROR"}
        and not str(layer.get("schema", "")).endswith(".error.v1")
        and layer.get("audit_coverage", {}).get("measurement_state")
        not in {"invalid", "error", "failed"}
        for layer in layers
        if isinstance(layer, dict)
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


def _scan_sarif(result: dict, code: int) -> dict:
    findings = _scan_findings(result)
    rows = [_sarif_result(row) for row in findings]
    accepted = {
        entry["finding_id"]: entry
        for entry in (result.get("gate") or {}).get("accepted_findings", [])
    }
    for row, finding in zip(rows, findings):
        if entry := accepted.get(finding.get("finding_id")):
            row["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": entry["reason"],
                }
            ]
    notifications = []
    if result.get("state") != "PASS" or result.get("verdict") != "PASS":
        notifications.append(
            {
                "level": "warning",
                "message": {
                    "text": "Scan is not PASS; findings or evidence gaps remain. No release approval is granted."
                },
            }
        )
    if any("locations" not in row for row in rows):
        notifications.append(
            {
                "level": "warning",
                "message": {
                    "text": "Some findings lack a safe known source location; no location or column was inferred."
                },
            }
        )
    invocation = {"executionSuccessful": _scan_execution_successful(result)}
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Code Factory",
                        "rules": [
                            {"id": key} for key in sorted({r["ruleId"] for r in rows})
                        ],
                    }
                },
                "results": rows,
                "invocations": [invocation],
                "properties": _sarif_scan_properties(result, code),
            }
        ],
    }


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


PR_CHECK_GUIDE = (
    "https://github.com/zrk222/code-factory/blob/main/docs/GITHUB_PROOF_REVIEW.md"
    "#check-your-tests-on-every-pull-request"
)
_CI_VARIABLES = (
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "JENKINS_URL",
    "BUILDKITE",
    "TF_BUILD",
)


def _test_checks(root: Path) -> list[dict[str, Any]]:
    """First-proof runs on the caller's own tests, newest first."""
    runs = sorted(
        (root / ".factory" / "adoption" / "first-proof").glob("*/activation.json")
    )
    out = []
    for path in reversed(runs):
        try:
            activation = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(activation, dict) and not activation.get("demo"):
            out.append(activation)
    return out


def _latest_test_check(root: Path) -> dict[str, Any] | None:
    checks = _test_checks(root)
    return checks[0] if checks else None


def _counts(activation: dict[str, Any]) -> tuple[int, int]:
    tried = [row for row in activation.get("tried", []) if isinstance(row, dict)]
    caught = sum(1 for row in tried if row.get("outcome") == "caught")
    hollow = sum(1 for row in tried if row.get("outcome") == "hollow")
    return caught, caught + hollow


def _trend(checks: list[dict[str, Any]]) -> str:
    pairs = [_counts(check) for check in checks[:2]]
    if len(pairs) < 2 or not all(total for _caught, total in pairs):
        return ""
    (now, of_now), (before, of_before) = pairs
    change = now / of_now - before / of_before
    word = "up from" if change > 0 else "down from" if change < 0 else "same as"
    return f" ({word} {before} of {of_before} last time)"


def _test_check_lines(activation: dict[str, Any], trend: str = "") -> list[str]:
    tried = [row for row in activation.get("tried", []) if isinstance(row, dict)]
    caught, ran = _counts(activation)
    hollow = [row for row in tried if row.get("outcome") == "hollow"]
    when = str(activation.get("observed_at", ""))[:16].replace("T", " ")
    lines = [_paint(f"Last check of your tests ({when} UTC)", "dim")]
    score = f"  {caught} of {ran} caught a deliberately broken line{trend}."
    lines.append(_paint(score, "green" if caught == ran else "red"))
    for row in hollow:
        line = (row.get("mutation") or {}).get("line")
        lines.append("  " + _outcome_label("hollow") + str(row.get("test")))
        lines.append(
            f"{'':10}still passes when {row.get('function')}, line {line}, is changed."
        )
    skipped = len(tried) - ran
    if skipped:
        lines.append(
            f"  {skipped} could not run here (see factory first-proof --mine)."
        )
    return lines


_DAILY_BASES = ("origin/HEAD", "origin/main", "origin/master", "main", "master")
_DAILY_SEVERITY_ORDER = ("critical", "high", "medium", "low", "review", "info")
_DAILY_SOURCE_LANGUAGE = {
    suffix: language
    for language, suffixes in POLYGLOT_SUFFIXES.items()
    for suffix in suffixes
}
_DAILY_MANIFEST_LANGUAGES = {name.lower() for name in _PROOF_TOOLS} | {
    "javascript",
    "typescript",
    "c_cpp",
}
_DAILY_SHOWN = 5
_DAILY_SCAN_GAPS = {
    "MISSING": "Your code has not been scanned.",
    "UNREADABLE": "Your last scan result could not be read.",
    "INCOMPLETE": "Your last scan did not finish.",
    "OUT_OF_DATE": "Your last scan is out of date.",
}
_DAILY_AUTHORITY = {"execution": False, "approval": False, "repair": False}


def _daily_scan_status(root: Path) -> dict[str, Any]:
    from .mission_control_status import security_scan_status

    return security_scan_status(root)


def _daily_changes(root: Path) -> dict[str, Any]:
    """Files changed against the first default branch git can compare with."""
    from .adoption import AdoptionError, first_proof_changed_lines

    if (root / ".git").exists():
        for base in _DAILY_BASES:
            try:
                paths = sorted(first_proof_changed_lines(root, base))
            except (AdoptionError, OSError):
                continue
            shown = "origin/main" if base == "origin/HEAD" else base
            return {
                "base": shown,
                "compared": True,
                "count": len(paths),
                "paths": paths,
            }
    return {"base": None, "compared": False, "count": 0, "paths": []}


def _daily_checked_at(latest: dict[str, Any]) -> float | None:
    from datetime import datetime

    try:
        stamp = str(latest.get("observed_at", "")).replace("Z", "+00:00")
        return datetime.fromisoformat(stamp).timestamp()
    except ValueError:
        return None


def _daily_tests(root: Path, changed: list[str]) -> dict[str, Any]:
    """Latest test check and whether changed files were edited after it."""
    checks = _test_checks(root)
    if not checks:
        return {"freshness": "NOT_CHECKED", "caught": 0, "ran": 0, "missed": []}
    latest = checks[0]
    caught, ran = _counts(latest)
    missed = [
        {
            "test": str(row.get("test")),
            "function": str(row.get("function")),
            "line": (row.get("mutation") or {}).get("line"),
        }
        for row in latest.get("tried", [])
        if isinstance(row, dict) and row.get("outcome") == "hollow"
    ]
    checked = _daily_checked_at(latest)
    mtimes = [(root / p).stat().st_mtime for p in changed if (root / p).is_file()]
    if not mtimes:
        freshness = "NO_CHANGES"
    elif checked is None or max(mtimes) > checked:
        freshness = "CHANGED_SINCE_CHECK"
    else:
        freshness = "CHECKED_AFTER_CHANGES"
    return {
        "freshness": freshness,
        "caught": caught,
        "ran": ran,
        "missed": missed,
        "observed_at": latest.get("observed_at"),
    }


def _daily_scan_health(status: dict[str, Any]) -> tuple[str, str]:
    state = str(status.get("state") or "UNREADABLE")
    if state in {"NOT_RUN", "INVALID", "UNREADABLE"}:
        return state, "MISSING" if state == "NOT_RUN" else "UNREADABLE"
    if status.get("incomplete"):
        return state, "INCOMPLETE"
    if status.get("candidate_freshness") != "CURRENT_SOURCE_HASHES_VERIFIED":
        return state, "OUT_OF_DATE"
    return state, "CURRENT"


def _daily_scan(root: Path, changed: list[str]) -> dict[str, Any]:
    """Verified scan state, severity counts and findings in changed files."""
    try:
        status = _daily_scan_status(root)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        status = {"state": "UNREADABLE", "incomplete": True}
    state, health = _daily_scan_health(status)
    findings = [row for row in status.get("findings") or [] if isinstance(row, dict)]
    rank = {name: i for i, name in enumerate(_DAILY_SEVERITY_ORDER)}
    by_severity: dict[str, int] = {}
    for row in findings:
        level = str(row.get("severity") or "other").lower()
        by_severity[level] = by_severity.get(level, 0) + 1
    in_changed = sorted(
        (row for row in findings if row.get("path") in set(changed)),
        key=lambda row: (
            rank.get(str(row.get("severity") or "").lower(), len(rank)),
            str(row.get("path")),
            row.get("line") or 0,
        ),
    )
    return {
        "state": state,
        "health": health,
        "finding_count": status.get("finding_count") or len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "in_changed": in_changed[:_DAILY_SHOWN],
        "in_changed_count": len(in_changed),
    }


def _daily_gaps(changed: dict, is_git: bool, tests: dict, scan: dict) -> list[str]:
    gaps = []
    if not changed["compared"]:
        gaps.append(
            "Changes were not compared: no default branch was found."
            if is_git
            else "Changes were not compared: this folder is not a git repository."
        )
    if tests["freshness"] == "NOT_CHECKED":
        gaps.append("Your tests have not been checked here yet.")
    elif tests["freshness"] == "CHANGED_SINCE_CHECK":
        gaps.append("Files changed after your last test check.")
    if scan["health"] in _DAILY_SCAN_GAPS:
        gaps.append(_DAILY_SCAN_GAPS[scan["health"]])
    if count := changed.get("manifest_required"):
        gaps.append(
            f"First Proof needs a manifest to check {_plural(count, 'changed file')}."
        )
    if count := changed["uncheckable"]:
        gaps.append(f"First Proof has no route for {_plural(count, 'changed file')}.")
    return gaps


def _daily_action(action_id: str, label: str, command: str | None, why: str):
    return {"id": action_id, "label": label, "command": command, "why": why}


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'s' * (count != 1)}"


def _daily_changed_proof(changed: dict, tests: dict) -> dict | None:
    base = changed["base"]
    manifest = changed.get("manifest_required", 0)
    count = changed["count"]
    if manifest or changed["uncheckable"]:
        count = sum(Path(path).suffix.lower() == ".py" for path in changed["paths"])
    if base and count and tests["freshness"] in {"NOT_CHECKED", "CHANGED_SINCE_CHECK"}:
        return _daily_action(
            "check_changed_tests",
            "Check the tests for what you changed",
            f"factory first-proof --since {base}",
            f"{_plural(count, 'changed file')} since {base} not covered by a test check.",
        )
    if manifest:
        return _daily_action(
            "find_proof_manifest",
            "Find the First Proof setup for your changes",
            "factory first-proof --discover",
            "A manifest is needed to check these changed files.",
        )
    return None


def _daily_next(changed: dict, tests: dict, scan: dict) -> dict[str, Any]:
    """One primary action, highest risk first."""
    if tests["missed"]:
        miss = tests["missed"][0]
        return _daily_action(
            "fix_missed_break",
            "Fix the test that missed a break",
            f"factory first-proof --test {miss['test']}",
            f"{miss['test']} still passes when {miss['function']}, "
            f"line {miss['line']}, is changed.",
        )
    if scan["health"] == "CURRENT" and scan["in_changed_count"]:
        return _daily_action(
            "review_changed_findings",
            "Review scan findings in files you changed",
            "factory scan --root .",
            f"{_plural(scan['in_changed_count'], 'scan finding')} in files you changed.",
        )
    if action := _daily_changed_proof(changed, tests):
        return action
    if scan["health"] != "CURRENT":
        why = _DAILY_SCAN_GAPS[scan["health"]]
        return _daily_action(
            "scan_code", "Review my code", "factory scan --root .", why
        )
    if changed["uncheckable"]:
        return _daily_action(
            "review_uncheckable_tests",
            "Review tests for the changed files",
            None,
            "First Proof has no route for some changed files.",
        )
    if tests["freshness"] == "NOT_CHECKED":
        return _daily_action(
            "check_my_tests",
            "Check my tests",
            "factory first-proof --mine",
            "Your tests have not been checked here yet.",
        )
    return _daily_action(
        "nothing_needed",
        "Nothing needs action now",
        None,
        "Your last test check and scan cover your current files.",
    )


def daily_view(root: Path) -> dict[str, Any]:
    """Read-only daily view: what changed, what is wrong, and one next action."""
    root = Path(root).resolve()
    changed = _daily_changes(root)
    languages = [
        _DAILY_SOURCE_LANGUAGE.get(Path(path).suffix.lower())
        for path in changed["paths"]
    ]
    changed["uncheckable"] = sum(
        language is not None and language not in _DAILY_MANIFEST_LANGUAGES
        for language in languages
    )
    if count := sum(language in _DAILY_MANIFEST_LANGUAGES for language in languages):
        changed["manifest_required"] = count
    tests = _daily_tests(root, changed["paths"])
    scan = _daily_scan(root, changed["paths"])
    return {
        "schema": "factory.daily-view.v1",
        "root": str(root),
        "changed": changed,
        "tests": tests,
        "scan": scan,
        "gaps": _daily_gaps(changed, (root / ".git").exists(), tests, scan),
        "next": _daily_next(changed, tests, scan),
        "execution": "NOT_RUN",
        "authority": dict(_DAILY_AUTHORITY),
    }


def _daily_screen_lines(view: dict[str, Any]) -> list[str]:
    changed, scan = view["changed"], view["scan"]
    lines = []
    if changed["compared"]:
        lines.append(
            f"Changed    {_plural(changed['count'], 'file')} since {changed['base']}"
        )
        lines.extend(f"{'':11}{path}" for path in changed["paths"][:_DAILY_SHOWN])
        if changed["count"] > _DAILY_SHOWN:
            lines.append(f"{'':11}and {changed['count'] - _DAILY_SHOWN} more")
    if scan["health"] == "CURRENT":
        text = f"{_plural(scan['finding_count'], 'finding')} in your last scan"
        if scan["in_changed_count"]:
            text += f", {scan['in_changed_count']} in files you changed"
        lines.append(f"Code scan  {text}")
        for row in scan["in_changed"]:
            where = f"{row.get('path')}:{row.get('line') or '?'}"
            level = str(row.get("severity") or "finding").upper()
            lines.append(f"{'':11}{level:<9}{where}  {row.get('message', '')}")
    gaps = [
        g for g in view["gaps"] if g != "Your tests have not been checked here yet."
    ]
    for index, gap in enumerate(gaps):
        lines.append(("Gaps       " if index == 0 else " " * 11) + gap)
    return lines


def _print_daily_next(view: dict[str, Any], first: tuple[str, str]) -> None:
    action = view["next"]
    print()
    print(_paint("Next", "bold"))
    print(f"  {action['label']}")
    if action["command"]:
        print("  " + _paint(action["command"], "cyan"))
    print(_paint(f"  {action['why']}", "dim"))
    base = view["changed"]["base"] or "origin/main"
    print()
    print(_paint("More", "bold"))
    for label, command in (
        first,
        ("Every PR", f"factory first-proof --since {base}"),
        ("Review my code", "factory scan --root ."),
        ("Full status", "factory home"),
    ):
        if command != action["command"]:
            print(f"  {label:<18} " + _paint(command, "cyan"))


def _returning_screen(root: Path) -> int:
    """Plain-language status for someone who has used Code Factory here before."""
    checks = _test_checks(root)
    activation = checks[0] if checks else None
    view = daily_view(root)
    print(_paint(f"Code Factory: {root.name}", "bold"))
    print()
    if activation is None:
        print("Your tests have not been checked here yet.")
        first = ("Check my tests", "factory first-proof --mine")
    else:
        print("\n".join(_test_check_lines(activation, _trend(checks))))
        hollow = any(
            row.get("outcome") == "hollow" for row in activation.get("tried", [])
        )
        first = (
            "Re-check a fix" if hollow else "Check more tests",
            "factory first-proof --mine",
        )
    screen = _daily_screen_lines(view)
    if screen:
        print()
        print("\n".join(screen))
    _print_daily_next(view, first)
    _print_install_hint()
    return 0


def _entry_allowed(stdin: Any, stdout: Any, environ: Any) -> bool:
    """A person at an interactive terminal, outside CI."""
    if any(str(environ.get(name, "")).strip() for name in _CI_VARIABLES):
        return False
    try:
        return bool(stdin.isatty() and stdout.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _entry_test_summary(candidates: list[dict[str, Any]]) -> str:
    files = len({row["nodeid"].split("::", 1)[0] for row in candidates})
    tests = "1 test" if len(candidates) == 1 else f"{len(candidates)} tests"
    where = "1 file" if files == 1 else f"{files} files"
    verb = "calls" if len(candidates) == 1 else "call"
    return f"Found {tests} in {where} that {verb} your own functions."


def _entry_no_candidate(args, survey):
    """Keep the sample distinct from missing or incomplete project evidence."""
    if (
        survey["other_language_test_files"]
        or survey["omitted_python_files"]
        or survey["unreadable_directories"]
        or survey["unreadable_python_files"]
    ):
        print("No project tests ran. Use factory first-proof for the built-in sample.")
        return 0
    print("No pytest test here calls a function defined in this folder.")
    print(
        "Here is the built-in example instead. To review your code: factory scan --root ."
    )
    print()
    args.mine = False
    return _run_first_proof(args)


def run_entry(
    root: Path,
    *,
    stdin: Any = None,
    stdout: Any = None,
    environ: Any = None,
    ask: Any = input,
) -> int | None:
    """The `factory` start screen. None means: show the regular home status instead."""
    import argparse
    import os

    from .adoption import _proof_selection

    root = Path(root).resolve()
    if not _entry_allowed(
        stdin or sys.stdin,
        stdout or sys.stdout,
        os.environ if environ is None else environ,
    ):
        return None
    if (root / ".factory").exists():
        return _returning_screen(root)
    print(_paint("Code Factory checks whether your tests catch real breaks.", "bold"))
    print()
    candidates, survey = _proof_selection(root)
    _show_proof_routes(survey)
    args = argparse.Namespace(
        root=str(root),
        out_dir=None,
        json=False,
        mine=True,
        python=None,
        from_entry=True,
    )
    if not candidates:
        return _entry_no_candidate(args, survey)
    print(_entry_test_summary(candidates))
    try:
        answer = ask(
            "Run one against a deliberately broken copy of the function it checks?"
            " Your files are not changed. [Y/n] "
        )
    except EOFError:
        answer = "n"
    print()
    if answer.strip().lower() not in {"", "y", "yes"}:
        print("Start any time with:")
        print("  factory first-proof --mine   one of your tests against broken code")
        print("  factory scan --root .        review your code")
        print("  factory home                 local status and next action")
        return 0
    return _run_first_proof(args)


def pytest_addoption(parser: Any) -> None:
    """Pytest plugin entry point registering ``--first-proof-changed``."""
    group = parser.getgroup("code-factory")
    group.addoption(
        "--first-proof-changed",
        action="store_true",
        default=False,
        help="Run Code Factory First Proof on tests of functions changed since HEAD.",
    )


def pytest_sessionfinish(session: Any, exitstatus: int) -> None:
    """Run ``factory first-proof --since HEAD`` when ``--first-proof-changed`` is enabled."""
    if not getattr(session.config.option, "first_proof_changed", False):
        return
    try:
        from .adoption import run_first_proof_on_repo

        root = Path(str(session.config.rootpath)).resolve()
        result = run_first_proof_on_repo(root, since="HEAD")
        if result is not None:
            _print_repo_result(result)
    except Exception as exc:  # pragma: no cover - defensive pytest hook boundary
        print(f"code-factory --first-proof-changed skipped: {exc}", file=sys.stderr)
