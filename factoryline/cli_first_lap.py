"""CLI boundary for the human-observed First Lap activation gate."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import difflib
import hashlib
import json
import math
import re
import sys
from fnmatch import fnmatchcase
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from . import cli_scan_delta, cli_scan_scope, verification
from .cli_scan_scope import (
    _scan_partition,
    unverified_suffixes,
    _checked_language_paths,
)
from .cli_scan_delta import _non_python_suffixes, _database_inputs
from .repo_coordination import (
    CheckDeadline,
    UnknownCheckBase,
    _INDEX_DIFF,
    _commit_diff,
    _check_digest,
    _check_dirty as _check_dirty,
    _check_git as _check_git,
    _check_snapshot,
    _snapshot_data as _snapshot_data,
    _index_changes,
    _staged_blob_digests,
    _staged_work_units,
    _remaining,
)
from .cli_foundations import CommandParser, _check_options, explicit_root
from .cli_setup_plan import extra_check_blocks, detect_author_provenance
from .failure_guidance import _running_check, nothing_staged, print_database_notes
from .proof_delta_telemetry import _pattern_status
from .cli_quality import (
    _review_security_evidence,
    add_scan_parser as add_scan_parser,
    _scan_review_requested as _scan_review_requested,
    _scan_preferences as _scan_preferences,
    _scan_baseline_request as _scan_baseline_request,
    _scan_acceptance as _acceptance,
    _write_scan_sarif_out as _write_scan_sarif_out,
    _print_scan_blocking_reason as _print_scan_blocking_reason,
    _print_scan_elapsed as _print_scan_elapsed,
    _print_scan_gate as _print_scan_gate,
    _print_scan_gaps as _print_scan_gaps,
    _print_scan_evidence_command as _print_scan_evidence_command,
    _print_scan_next_actions as _print_scan_next_actions,
    _print_oracle_hint as _print_oracle_hint,
    _print_scan_lane_blocks as _print_scan_lane_blocks,
    _print_file_policy as _print_file_policy,
    _print_staged_scope as _print_staged_scope,
    _print_text_integrity as _print_text_integrity,
    _first_lap_error as _first_lap_error,
    _execute_first_lap_command as _execute_first_lap_command,
    _render_first_lap_result as _render_first_lap_result,
)
from .protocol import (
    _RULE_FIXES,
    _scan_findings as _scan_findings,
    _scan_sarif as _render_sarif,
    _scan_execution_successful as _scan_execution_successful,
    _sarif_scan_properties as _sarif_scan_properties,
    _sarif_native_context as _sarif_native_context,
    scan_output_contract as scan_output_contract,
    POLYGLOT_SUFFIXES,
    _sarif_result as _sarif_result,
    _sarif_rule as _sarif_rule,
    _sarif_message as _sarif_message,
    _sarif_location as _sarif_location,
    worker_coverage_rows,
)


# Keep the First Lap entry points stable while separating execution from output.
from .cli_runtime_proof import (
    _first_proof_preflight as _first_proof_preflight,
    _open_t3_thread as _open_t3_thread,
    _first_proof_checkpoint as _first_proof_checkpoint,
    _mission_text as _mission_text,
    _first_proof_typescript as _first_proof_typescript,
    _first_proof_native as _first_proof_native,
    _agent_hooks_payload as _agent_hooks_payload,
    _discover_proof as _discover_proof,
    _proof_usage_error as _proof_usage_error,
    _print_proof_hooks as _print_proof_hooks,
    _run_first_proof as _run_first_proof,
    _run_first_proof_on_repo as _run_first_proof_on_repo,
)
from .cli_ide import (
    _scan_result_line as _scan_result_line,
    _find_test_fn as _find_test_fn,
    _suggest_assertion_diff as _suggest_assertion_diff,
    _assert_upgrade as _assert_upgrade,
    _type_only_assertion as _type_only_assertion,
    _proof_routes as _proof_routes,
    _show_proof_routes as _show_proof_routes,
    _write_first_proof_comment as _write_first_proof_comment,
    _first_proof_repo_error as _first_proof_repo_error,
    _first_proof_nothing_changed as _first_proof_nothing_changed,
    _no_candidate_lines as _no_candidate_lines,
    _step_summary_lines as _step_summary_lines,
    _write_step_summary as _write_step_summary,
    _print_install_hint as _print_install_hint,
    _print_repo_result as _print_repo_result,
    _outcome_label as _outcome_label,
    _skip_reason as _skip_reason,
    _paint as _paint,
    _color_enabled as _color_enabled,
    _windows_vt_ok as _windows_vt_ok,
    _verdict_line as _verdict_line,
    _break_score as _break_score,
    _print_repo_next as _print_repo_next,
    _print_step as _print_step,
    _plural as _plural,
    _PROOF_TOOLS as _PROOF_TOOLS,
    _NO_SAMPLE_CODES as _NO_SAMPLE_CODES,
    _LABELS as _LABELS,
    _STYLES as _STYLES,
)
from . import PRIVATE_MCP_PATH, check_exit_code, is_sha256_hex, compat_sha, file_sha256
from .cli_coordination import _display_value, run_assertion_repair
import os
import threading
from .worker_budget import (
    _FULL_SCAN_SECONDS,
    _SCAN_STATS,
    _freeze_full_collection_survivors as _freeze_full_collection_survivors,
    run_scan_child,
    seal_deadline,
    supervised_scan,
)
import time


def add_parser(sub: Any) -> None:
    """Register the complete daily command family in help order."""
    for register in DAILY_PARSERS.values():
        register(sub)


def _add_adopt(sub):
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


def _add_first_proof(sub):
    first_proof = sub.add_parser(
        "first-proof",
        help="see a test pass even after its example feature is broken",
        allow_abbrev=False,
    )
    first_proof.add_argument("--root", default=".")
    first_proof.add_argument(
        "--auto-accept",
        action="store_true",
        help="apply one sealed, verified test assertion or leave the test unchanged",
    )
    first_proof.add_argument(
        "--trust-tests",
        action="store_true",
        help="permit local test execution for assertion repair",
    )
    first_proof.add_argument(
        "--repair-oracle", type=Path, help="approved contract with expected-results"
    )
    first_proof.add_argument(
        "--intent-sha256", help="independently retained contract digest"
    )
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
        "--repair-thread",
        action="store_true",
        help="send one current missed Python assertion to T3 and retest the next checkpoint (trusted projects only)",
    )
    mission.add_argument("--recheck-node", help=argparse.SUPPRESS)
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
        help="also exit 1 for uncovered changed functions (missed breaks always exit 1)",
    )
    first_proof.add_argument(
        "--print-hooks",
        action="store_true",
        help="print post-edit First Proof hook configs for Claude Code, Cursor, Codex, and T3 Code",
    )


def _add_first_lap(sub):
    first_lap = sub.add_parser(
        "first-lap", help="prepare and verify the human-observed first activation lap"
    )
    first_lap_sub = first_lap.add_subparsers(required=True, dest="first_lap_cmd")
    first_lap_init = first_lap_sub.add_parser(
        "init",
        help="write MISSION.md, END-TO-END.md, verifier-only HOLDOUT.md, and an immutable receipt",
    )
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
    first_lap_sub.add_parser(
        "status",
        help="read and integrity-check the initialized First Lap files without executing them",
    )
    first_lap_calibrate = first_lap_sub.add_parser(
        "calibrate",
        help="verify approved, defective, and wrong-candidate calibration cases",
    )
    first_lap_calibrate.add_argument(
        "input",
        help="JSON object containing approved_candidate, defective_candidate, and wrong_candidate statuses",
    )
    first_lap_calibrate.add_argument(
        "--strict",
        action="store_true",
        help="require candidate and contract identity bindings",
    )
    first_lap_incident = first_lap_sub.add_parser(
        "incident", help="append a complete incident-to-invariant chain"
    )
    first_lap_incident.add_argument("input", help="incident JSON object")
    first_lap_incident.add_argument(
        "--promote",
        action="store_true",
        help="also compile the incident into a permanent regression gate",
    )
    first_lap_promote = first_lap_sub.add_parser(
        "promote",
        help="compile an incident JSON object into a permanent regression gate",
    )
    first_lap_promote.add_argument("input", help="incident JSON object")
    first_lap_holdout = first_lap_sub.add_parser(
        "holdout", help="verify verifier-only holdout binding and contamination state"
    )
    first_lap_holdout.add_argument("input", help="holdout boundary JSON object")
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
    first_lap_verify = first_lap_sub.add_parser(
        "verify",
        help="compose calibration, holdout, and observed-lap receipts into one activation gate",
    )
    first_lap_verify.add_argument("--calibration", required=True)
    first_lap_verify.add_argument("--holdout", required=True)
    first_lap_verify.add_argument("--observed", required=True)
    first_lap_verify.add_argument(
        "--strict",
        action="store_true",
        help="require all identity, isolation, observation, and incident gates",
    )
    first_lap_verify.add_argument(
        "--persist", action="store_true", help="write immutable activation receipt"
    )
    for name, parser in first_lap_sub.choices.items():
        if name not in {"observe", "failure"}:
            parser.add_argument("--root", default=".")
        parser.add_argument("--json", action="store_true")


DAILY_PARSERS = {
    "check": _check_options,
    "adopt": _add_adopt,
    "first-proof": _add_first_proof,
    "scan": add_scan_parser,
    "first-lap": _add_first_lap,
}


_SECURITY_CONTROLS = {
    "static": "Resolve source coverage and static findings.",
    "patterns": "Check the offline pattern scan and excluded paths.",
    "dependencies": "Use --since BASE --check-deps and resolve unknown or affected packages.",
    "workers": "Use --since BASE --worker-config PATH with signed workers.",
    "agent_policy": "Run the reviewed mission with --agent and its sealed harness.",
    "red_team": "Supply the five --redteam-* inputs from a trusted PR audit and recheck this revision.",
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


def _captured(scope):
    if scope["kind"] != "git_index" or any(
        scope[k]
        for k in ("excluded", "excluded_factory_paths", "deleted_or_nonregular")
    ):
        raise ValueError("Incomplete staged inventory. Run a full check.")
    return scope["captured"]


def _recheck_support(root, stage, head, packets):
    """Put unchanged, pinned DB inputs in the disposable baseline, outside the diff."""
    from . import cli_ops

    context = cli_scan_delta.staged_database_scope(
        root, (head, head), stage, packets, cli_ops
    )
    if not context:
        return {}, None
    pins = context["supporting_inputs"]
    paths = sorted(pins)
    if not paths or any(p["path"] in pins for p in packets):
        raise ValueError("Database support overlaps the staged inventory.")
    env = cli_ops._janitor_sandbox_git()

    def git(*args):
        return cli_ops._janitor_git(stage, "--literal-pathspecs", *args, env=env)

    git("add", "-f", "--", *paths)
    git(
        "-c",
        "user.name=Code Factory",
        "-c",
        "user.email=local@invalid.example",
        "commit",
        "--only",
        "-m",
        "Temporary database context",
        "--",
        *paths,
    )
    return pins, git("rev-parse", "--verify", "HEAD").decode().strip()


def _verify_repaired_inventory(prior, packets, scan):
    """A failed measurement needs fresh evidence for every file and partial lane."""
    gate = scan["gate"]
    coverage = gate["semantic_coverage"]
    files = scan["file_policy"]["files"]
    expected = {p["path"]: p["sha256"] for p in packets}
    if (
        scan["scope"] != "staged"
        or scan["staged_scope"]["kind"] != "git_index"
        or coverage["status"] != "complete"
        or coverage["partial_lanes"]
        or any(
            (
                gate["reasons"],
                gate["failing"],
                gate["accepted"],
                gate["baseline"],
                gate["block"],
            )
        )
        or len(files) != len(expected)
        or {r["path"]: r["sha256"] for r in files} != expected
        or not _measured_staged_inputs(prior, scan, expected)
    ):
        raise ValueError("Missing path or lane evidence in staged recovery.")


def _measured_staged_inputs(prior, scan, expected):
    audit = scan["static_security"]
    sources = audit["sources"]
    python = {n: s for n, s in expected.items() if n.lower().endswith(".py")}
    return (
        len(sources) == len(python) == audit["audit_coverage"]["files_audited"]
        and {s["path"]: s["sha256"] for s in sources} == python
        and set(scan["text_integrity"]["unsupported_extensions"])
        <= set(prior["text_integrity"]["unsupported_extensions"])
    )


def _staged_recheck_kind(prior, row, live):
    from .repair_loop import _staged_recheck_kind as classify

    return classify(prior, row, live, _captured)


def _recheck_prerequisite(root, deadline, base, report, scope):
    snapshot = _check_snapshot(root, deadline, base, False)
    evidence = dict(snapshot=snapshot, lanes=[], actions=[])
    if scope == "assembly":
        if snapshot["base"] != report["snapshot"]["base"]:
            raise ValueError("Assembly base has changed.")
        rules = _check_policy(root, deadline, snapshot)
        # The original UI or spec may no longer differ from base. Keep its gates.
        paths = sorted(set(snapshot["paths"]).union(report["snapshot"]["paths"]))
        evidence["snapshot"] = dict(snapshot, paths=paths)
        missions = _daily_routes(paths, rules, report["missions"][0])
        args = argparse.Namespace(
            since=base,
            physical_matrix=None,
            billing_policy_sha256=None,
            run_bricks=False,
            task=None,
            agent=False,
        )
        if missions != report["missions"] or _daily_bricks(
            args, root, deadline, evidence, missions
        ):
            raise ValueError("Assembly prerequisites still blocked or changed.")
    return evidence


def _retry_graph(root, deadline, old, new):
    """Prove the saved base is still the sole fork, with no lost or deleted paths."""

    base, before, head = old["base"], old["head"], new["head"]
    if not all(
        re.fullmatch("[a-f0-9]{40}|[a-f0-9]{64}", v) for v in (base, before, head)
    ):
        raise ValueError("Need full commit IDs.")

    def git(*args):
        return _check_git(root, deadline, *args)

    remote = (
        git("rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
        .decode()
        .strip()
    )
    fork = git("merge-base", "--all", remote, head).decode().split()
    if fork != [base] or remote == base or new["base"] != base:
        raise ValueError("No unique matching historical fork.")
    git("merge-base", "--is-ancestor", base, before)
    git("merge-base", "--is-ancestor", before, head)
    for snapshot in (old, new):
        raw = git(*_commit_diff(base, snapshot["head"]))
        rows = []
        actual = _snapshot_data(snapshot["head"], base, raw, rows)
        if actual != snapshot or not rows or len(rows) != len(snapshot["paths"]):
            raise ValueError("Missing, deleted or changed scope.")
    if old["paths"] != new["paths"]:
        raise ValueError("Need the original path set.")
    return remote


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
        schema = error.get("schema") if isinstance(error, dict) else None
        if schema == "factory.first-proof.error.v1":
            if error.get("code") == "E_FIRST_PROOF_NOT_RUNNABLE":
                message = str(error.get("message", ""))
                if message.startswith("pytest is not installed for "):
                    return "E_FIRST_PROOF_NOT_RUNNABLE: pytest is missing. Install the project test dependencies and retry with --trust-tests --python PATH."
                return "E_FIRST_PROOF_NOT_RUNNABLE: run factory first-proof --discover and check your test environment."
            if error.get("code") == "E_FIRST_PROOF_INCOMPLETE":
                return "E_FIRST_PROOF_INCOMPLETE: narrow the project root or check test discovery."
    return f"Missing {command} receipt. Run factory {command} separately to inspect the error."


def _semantic_child(scan, flags, code):
    strict = bool({"--strict", "--require-complete"}.intersection(flags))
    offline = {"--staged", "--static-only"}.intersection(flags)
    incomplete = scan.get("state") == scan.get("verdict") == "INCOMPLETE"
    if not offline or not incomplete or code != (2 if strict else 4):
        return False
    if not _scan_execution_successful(scan):
        return False
    copy = dict(scan)
    _apply_scan_gate(copy, argparse.Namespace(require_complete=strict), None, True)
    gate = copy["gate"]
    return gate["reasons"] == ["semantic_coverage"] and gate == scan.get("gate")


def _check_child(root, deadline, command, *flags):
    from .assembly_process import _spawn_check_child, run_cli_detailed

    package = Path(__file__).resolve().parents[1]
    child = _spawn_check_child(
        root, deadline, command, flags, package, run_cli_detailed
    )
    if child["reason"] == "stage timed out" and child["cleanup_confirmed"]:
        timeout = CheckDeadline(f"{command} ran out of time before a verdict.")
        timeout.lane = command
        raise timeout
    if child["reason"] or not child["cleanup_confirmed"]:
        raise ValueError(
            f"{command} did not finish cleanly. Check the deadline and process limits."
        )
    if (code := child["exit_code"]) == 3:
        raise ValueError("Scan allowance unavailable. Check factory license status.")
    try:
        result = json.loads(child["stdout"])
    except ValueError as exc:
        raise ValueError(_check_lane_error(command, child["stderr"])) from exc
    manifests = {"--native-manifest", "--typescript-manifest"}
    if command == "first-proof" and manifests.intersection(flags):
        return _language_result(result, code, flags)
    activation = result.get("activation") if isinstance(result, dict) else None
    missed = (
        command == "first-proof"
        and code == 1
        and isinstance(activation, dict)
        and activation.get("schema") == "factory.first-proof.v1"
        and activation.get("demo") is False
        and activation.get("marker") == "HOLLOW_TEST_DETECTED"
    )
    failure = f"{command} failed. Review the command output before retrying."
    if not isinstance(result, dict):
        raise ValueError(failure)
    rejected = code != 0 and not missed and result.get("state") != "BLOCKED"
    if rejected and not (command == "scan" and _semantic_child(result, flags, code)):
        raise ValueError(failure)
    if command == "scan":
        # Only staged receipts seal the gate and fast checks.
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
    print("  Polyglot · observed sources / inventory (native workers)")
    for row in rows:
        language, sources, state = row["language"], row["sources"], row["state"]
        if (local := row.get("local_checked")) is not None:
            print(f"    {language} · local policy {local}/{sources}")
        print(f"    {language}  {row['covered']}/{sources}  {state}")
        if state in {"NOT_RUN", "INCOMPLETE"}:
            print(
                f"    {language} · native INCOMPLETE · next: factory adopt --verify-workers"
            )
    if any(r.get("worker_reason") == "STATIC_ONLY" for r in rows):
        print("  Static-only scan. Local policy checks do not run native workers.")
    if any(r["state"] != "REVIEW_REQUIRED" for r in rows):
        print(
            "  Verify the signed plan with factory adopt --verify-workers, then run factory scan --worktree locally or factory check --since BASE --deep on a clean revision."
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
    scan = cli_scan_delta.observation(scan)
    receipt = scan.get("run_receipt_sha256")
    if scan.get("schema") != "factory.repo-scan.v1" or not receipt:
        raise ValueError("Invalid scan receipt. Re-run factory scan.")
    security = scan["static_security"]
    coverage = security["audit_coverage"]
    fast = scan.get("fast_checks") or {}
    scope = scan.get("staged_scope") or scan.get("commit_scope") or {}
    if scan["state"] not in {"PASS", "INCOMPLETE", "BLOCKED"}:
        raise ValueError("Unexpected scan state. Check the analysis environment.")
    if staged and scope.get("kind") != "git_index":
        raise ValueError("Missing Git index evidence. Re-run factory scan --staged.")
    row = {
        "lane": "scan",
        "scan_scope": scope.get("kind", "workspace"),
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
        **{k: scan[k] for k in ("file_policy", "text_integrity") if k in scan},
        "leads": len(fast.get("findings", [])),
        "static_findings": len(security.get("findings", [])),
        "receipt_sha256": receipt,
    }
    if row["leads"] or (staged and row["static_findings"]):
        adoption = _adoption_module()
        gate = adoption.scan_gate(scan)
        row["pattern_blocks"] = [
            hit for hit in gate["block"] if hit.get("source") == "pattern"
        ]
        if (
            staged
            and row["complete"]
            and gate["decision"] == "PASS"
            and sum(hit.get("source") != "pattern" for hit in gate["advisory"])
            == row["static_findings"]
        ):
            row["harness_advisories"] = gate["advisory"]
    if observer := fast.get("patterns", {}).get("observer"):
        row["pattern_review"] = {
            "authority": "review_only",
            "engine": fast["patterns"]["engine"],
            "observations_sha256": compat_sha(observer),
            "ruleset_sha256": observer["ruleset_sha256"],
        }
    return row


def _check_static_actions(row, scan, paths=()):
    actions = []
    state = row["static_state"]
    if not row.get("harness_advisories") and (
        state in {"FINDINGS", "BLOCKED"} or row["full_scan_state"] == "BLOCKED"
    ):
        locations = [
            f"{ascii(str(f.get('path', '?')))}:{f.get('line', '?')} {f.get('code', '')}"
            for f in _scan_findings(scan)[:5]
        ]
        actions.append("Review scan results before retrying. " + " ".join(locations))
    if row.get("pattern_blocks"):
        actions.extend(
            f"Review {hit['rule_id']} at {hit['path']}:{hit['line']}."
            for hit in row["pattern_blocks"][:5]
        )
    if row.get("database_dialect_required"):
        live_activity = _live_module()
        actions.append(live_activity.REPAIR_ACTIONS["database_dialect"])
    elif state == "NO_SOURCES":
        if paths and set(paths) <= _checked_language_paths(row, scan):
            return actions
        from .first_lap import _JS_SUFFIXES, _staged_node_configured

        if (
            paths
            and all(Path(p).suffix.lower() in _JS_SUFFIXES for p in paths)
            and not _staged_node_configured("javascript")
        ):
            actions.append(
                "No Python sources. Set FACTORY_STAGED_NODE to a trusted absolute Node "
                "executable outside the project and FACTORY_STAGED_NODE_SHA256 to its "
                "independently verified lowercase SHA-256. Restart the host."
            )
            return actions
        actions.append(
            f"No Python sources. Offline patterns checked {row['pattern_files']} files. Review language coverage before proceeding."
        )
    elif state not in {"CLEAN", "FINDINGS", "BLOCKED"} or not (
        row["complete"] and row["audited"]
    ):
        actions.append(
            "Check static coverage, file limits and parse errors with factory scan."
        )
    return actions


def _check_scan_actions(row, scan, paths, policy, *, compiler=None):
    from . import audit_action_refs, contract, first_lap

    noted = audit_action_refs.record_database_note(row, scan, policy)
    for key in ("javascript", "typescript", "shell", "php", "workflow_checks"):
        row.pop(key, None)
    other = _database_inputs(_non_python_suffixes(paths), paths, row, scan, compiler)
    other, request = cli_scan_delta.staged_proof_request(
        other, paths, row, scan, compiler, policy
    )
    if compiler is None and other and scan.get("deep_audit"):
        other = unverified_suffixes(scan, paths, other)
    review = None
    if compiler and "review-audits.json" in paths:
        from . import review_audits as review

    languages = first_lap.document_and_language_gaps(
        other,
        paths,
        row,
        policy,
        scan,
        compiler,
        contract._validated_forge_acceptance,
        review,
    )
    cli_scan_delta.record_staged_request(row, request)
    gaps = [] if noted else _check_static_actions(row, scan, paths)
    policy_report = row.get("file_policy", {})
    if policy_report.get("leads") or policy_report.get("gaps"):
        gaps.append(
            "Review the file policy leads and coverage reasons. Keep independent checks for uncovered behavior."
        )
    if row.get("text_integrity", {}).get("omitted_count"):
        gaps.append(
            "Review text omissions. Check the file budget and TOML parser availability."
        )
    launch = (scan.get("fast_checks") or {}).get("launch") or {}
    if launch.get("state") in ("INCOMPLETE", "ERROR") or launch.get("omitted_count"):
        row["launch_gap"] = True
        gaps.append("Review Launch Check coverage and errors with factory scan --json.")
    if row["omitted"]:
        gaps.append("Inspect excluded, deleted or nonregular changed paths.")
    advisory = any(
        hit.get("source") != "pattern"
        for hit in (scan.get("fast_checks") or {}).get("findings", [])
    )
    if _pattern_status(row) == "incomplete" or (advisory and policy != "observe"):
        gaps.append(
            "Inspect offline pattern coverage and advisory leads with factory scan."
        )
    return gaps + languages


def _reprove_once(root, deadline, args, activation):
    adoption = _adoption_module()
    from .repair_loop import (
        assertion_candidate,
        checked_expectations,
        verify_assertion_candidate,
    )

    intent = checked_expectations(root, args.repair_oracle, args.intent_sha256)
    subject = activation["subject"]
    with TemporaryDirectory(prefix="cf-assertion-") as folder:
        copied = Path(folder).resolve()
        adoption._first_proof_copy(root, copied)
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
    if getattr(args, "restart_failed", None) is not None and not args.autopilot:
        raise ValueError("A failed Assembly restart requires --autopilot FEATURE.")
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
    if getattr(args, "turbo", False) and not args.watch:
        raise ValueError("Use --turbo with --watch --json for staged checks.")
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
            "test": (activation.get("subject") or {}).get("test"),
            "receipt_sha256": activation["receipt_sha256"],
        }
    )
    if prior:
        from .repair_loop import verified_regression, checked_expectations

        checked_expectations(root, args.repair_oracle, args.intent_sha256)
        _proof_selection(args, root)
        report["regression"] = verified_regression(prior, activation)
        report["regression"]["prior_receipt_sha256"] = args.prior_sha256
        return False
    if marker == "HOLLOW_TEST_DETECTED" and getattr(args, "auto_audit", False):
        report["survivor"] = activation["subject"]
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
    selected = {"sequence_run_id": run_id} if run_id else {}
    result = verification.verify_feature(root, feature, strict_release=True, **selected)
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


def _needs_mobile_matrix(root, deadline, snapshot):
    """Recognize CF's offline tooling only on a base containing its core modules."""
    mobile = (
        r"(?:^|/)(?:(?:android|ios|appforge|(?:apps|packages)/mobile)/"
        r"|androidmanifest\.xml\Z)|\.xcodeproj/project\.pbxproj\Z"
    )
    paths = [p for p in snapshot["paths"] if re.search(mobile, p.casefold())]
    if not paths:
        return False
    tool = (
        r"appforge/(?:__init__\.py|preflight(?:_android|_binary|_checks)?\.py"
        r"|rules/store_preflight_2027\.json)"
    )
    base = snapshot.get("base")
    if not base or not all(re.fullmatch(tool, p) for p in paths):
        return True
    markers = ("factoryline/appforge_quality_audit.py", "factoryline/cli_first_lap.py")
    files = _check_git(root, deadline, "ls-tree", base, "--", *markers, offline=True)
    regular = [r for r in files.splitlines() if r.startswith(b"100644 blob ")]
    return len(regular) != len(markers)


def _mission_flags(args, missions):
    if (archive := getattr(args, "restart_failed", None)) is not None:
        if not archive or missions != [args.autopilot]:
            raise ValueError(
                "Restart exactly one matching mission with an archived contract."
            )
        return [True, args.agent, archive]
    elif args.agent:
        return [args.run_bricks, True]
    return [True] if getattr(args, "run_bricks", False) else []


def _daily_bricks(args, root, deadline, report, missions):
    snapshot = report["snapshot"]
    mobile = args.physical_matrix
    if mobile is None and _needs_mobile_matrix(root, deadline, snapshot):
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
    ui_types = {".tsx", ".jsx", ".css", ".html", ".vue", ".svelte", ".ui"}
    ui = any(Path(f).suffix.lower() in ui_types for f in snapshot["paths"])
    matrix = str(mobile) if mobile else None
    base = snapshot["base"] if (args.task or args.agent) else None
    request = [str(root), missions, ui, snapshot["head"], matrix]
    request.extend((args.billing_policy_sha256, base))
    request.extend(_mission_flags(args, missions))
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
    from . import cli_ops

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
            **(
                {"pattern_review": body["pattern_review"]}
                if "pattern_review" in body
                else {}
            ),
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


def _prepare_mission(root, feature, archive=None):
    """Build only from current intent, then require this exact recorded sequence."""
    from .assembly import assemble, _current_spec_gate, _mission_restart
    from .continuation import FEATURE_PATTERN

    if not FEATURE_PATTERN.fullmatch(feature):
        return {"state": "BLOCK", "status": "halted", "reason": "feature"}
    if not _current_spec_gate(root, feature):
        return {"state": "BLOCK", "status": "halted", "reason": "spec"}
    execution = assemble(root, feature, **_mission_restart(root, feature, archive))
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
            {key: row.get(key) for key in ("module", "stage", "status")}
            for row in stages
        ],
    }


def _mission_lane(root, name, packet, ui, run, archive=None):
    from .assembly import _mission_guidance

    build = _prepare_mission(root, name, archive) if run else None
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
    root,
    missions,
    ui,
    head,
    mobile,
    pin,
    guard_base=None,
    run=False,
    agent=False,
    archive=None,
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
        _mission_lane(root, name, packet, ui, run, archive)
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


def _watch_identity(root, deadline):
    """Include code, runtime, local Git config and index bytes in cache validity."""
    from importlib.metadata import version, PackageNotFoundError

    digest = hashlib.sha256(sys.version.encode())
    digest.update(
        os.fsencode(os.environ.get("FACTORY_SENSOR_ENGINE") or "python") + b"\0"
    )
    for name in ("cryptography", "httpx", "PyYAML", "sqlglot", "pytest"):
        try:
            installed = version(name)
        except PackageNotFoundError:
            installed = "unavailable"
        digest.update((name + ":" + installed + "\n").encode())
    package = Path(__file__).resolve().parent
    from .assembly_process import _scanner_stamp

    digest.update(_scanner_stamp(package, deadline).encode())
    implementation = digest.hexdigest()
    git_config = _check_git(
        root, deadline, "config", "--null", "--list", "--show-origin"
    )
    return hashlib.sha256(implementation.encode() + b"\0" + git_config).hexdigest()


def _watch_verify_blobs(root, deadline, rows, expected):
    """Reject missing or altered objects before crediting an index cache hit."""
    from .cli_ops import _JANITOR_FILE_BYTES, _JANITOR_HISTORY_BYTES

    # Use the current snapshot's own index rows. A separate final snapshot
    # still rejects edits during validation. Charge all paths, read each blob once.
    if sorted(expected) != [path for path, _ in rows]:
        raise ValueError("Incomplete staged blob inventory. Retry the check.")
    hashes = _staged_blob_digests(
        root, deadline, rows, _JANITOR_FILE_BYTES, _JANITOR_HISTORY_BYTES
    )
    if any(hashes[oid] != expected[path] for path, oid in rows):
        raise ValueError("Staged Git blob bytes changed. Retry the check.")


def _commit_scan(root, deadline, report, snapshot):
    """Only ordinary review may use a change-scoped scan."""
    base, head = snapshot["base"], snapshot["head"]
    result = _check_child(
        root, deadline, "scan", "--staged", "--commit-range", base, head
    )
    scope = result.get("commit_scope") or {}
    expected = {
        "kind": "committed_changes",
        "base": base,
        "head": head,
        "change_sha256": snapshot["change_sha256"],
    }
    if any(scope.get(k) != v for k, v in expected.items()):
        report["snapshot_changed"] = True
        raise ValueError("Git snapshot changed during capture. Retry the check.")
    _check_digest(result, "run_receipt_sha256")
    return result


def _daily_scan_lane(args, root, deadline, report, snapshot):
    if (cache := getattr(args, "_warm", None)) is None:
        if args.since and not any(
            (
                args.worker_config,
                args.check_deps,
                report["policy"] == "block",
                report["required_security"],
                report["missions"],
            )
        ):
            return _commit_scan(root, deadline, report, snapshot)
        flags = ["--static-only" if args.since else "--staged"]
        if args.worker_config:
            flags = ["--deep", "--worker-config", args.worker_config]
        if args.check_deps:
            flags.append("--check-deps")
        return _check_child(root, deadline, "scan", *flags)
    identity = report["scanner_sha256"]
    if report["reused_scan"]:
        if _non_python_suffixes(snapshot["paths"]):
            _check_digest(cache["scan"], "run_receipt_sha256")
        return cache["scan"]
    cache.clear()
    scan = _check_child(root, deadline, "scan", "--staged")
    scope = scan["staged_scope"]
    if scan["static_security"]["audit_coverage"]["complete"] is True and not any(
        scope.get(key)
        for key in ("excluded", "deleted_or_nonregular", "excluded_factory_paths")
    ):
        packets = scope["captured"]
        blobs = {
            packet["path"]: packet["sha256"]
            for packet in packets
            if is_sha256_hex(packet.get("sha256"))
        }
        if len(blobs) == len(packets) and sorted(blobs) == snapshot["paths"]:
            saved = {**snapshot, "paths": snapshot["paths"].copy()}
            cache.update(snapshot=saved, scan=scan, identity=identity, blobs=blobs)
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
def staged_session(root: Path, *, turbo=False, auto_audit=False, trust_tests=False):
    """Open a workspace-local staged check session for fixed prepare/check requests."""
    parser = argparse.ArgumentParser()
    _check_options(parser.add_subparsers())
    args = parser.parse_args(
        ["check", "--root", str(root.resolve()), "--watch", "--json"]
    )
    args.turbo = turbo
    args.auto_audit, args.trust_tests = auto_audit, trust_tests
    with _watch_session(args) as request:
        yield request


def _watch_reusable(report):
    """Reuse scan inputs only. Mixed paths always add their own coverage action."""
    if report["verdict"] != "WARN":
        return report["verdict"] == "PASS"
    if len(report["actions"]) != 1 or len(report["lanes"]) != 1:
        return False
    row = report["lanes"][0]
    paths = report["snapshot"]["paths"]
    policy = row.get("file_policy", {})
    return (
        row["lane"] == "scan"
        and policy.get("state") == "OBSERVED"
        and policy.get("total") == len(paths)
        and policy.get("gaps") == 0
        and not policy.get("leads")
        and row.get("text_integrity", {}).get("omitted_count") == 0
        and not row["leads"]
        and row["audited"] == sum(Path(p).suffix == ".py" for p in paths)
        and bool(_non_python_suffixes(paths))
    )


@contextmanager
def _watch_session(args):
    with ThreadPoolExecutor(max_workers=1) as pool:
        args._watch_pool = pool
        args._warm = {}

        def request(verb):
            if verb not in ("prepare", "check"):
                args._warm.clear()
                raise ValueError("Send prepare, check or quit.")
            try:
                report = _evaluate_check(args, preparing=verb == "prepare")
                if not _watch_reusable(report):
                    args._warm.clear()
                    if "reused_scan" in report:
                        report["reused_scan"] = False
                if verb == "prepare":
                    return {
                        "schema": "factory.check.prepare.v1",
                        "state": "READY" if args._warm else "UNAVAILABLE",
                        "elapsed_ms": report["elapsed_ms"],
                        "actions": report["actions"]
                        + (
                            [
                                "This scope includes non-Python paths. Run check to review coverage."
                            ]
                            if args.turbo
                            and _non_python_suffixes(
                                report.get("snapshot", {}).get("paths", [])
                            )
                            else []
                        ),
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


def _live_module():
    from . import live_activity

    return live_activity


def _daily_economy(report, root):
    """Only count comparable outcomes. No hypothetical token conversion."""

    report["token_economy"] = {
        "scope": "workspace_pairs",
        "pairs": 0,
        "saved_tokens": None,
    }
    if (root / ".factory" / "savings").is_dir():
        live_activity = _live_module()
        report["token_economy"].update(
            live_activity._live_token_savings(root, int(time.time()) // 5)
        )


def _current_manifest(root, path, pin):
    if root is None or not isinstance(pin, str):
        return False
    file = root / path
    try:
        if (
            not file.is_relative_to(root)
            or file.resolve() != file
            or not file.is_file()
        ):
            return False
        digest = hashlib.sha256()
        with file.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
        return digest.hexdigest() == pin
    except (OSError, RuntimeError, ValueError):
        return False


def _uncovered_manifests(report, root, deps):
    live_activity = _live_module()
    pins = deps.get("manifest_sha256")
    pins = pins if isinstance(pins, dict) else {}
    return sum(
        1
        for path in report.get("snapshot", {}).get("paths", [])
        if live_activity._dependency_input(Path(path).name.lower())
        and not _current_manifest(root, path, pins.get(path))
    )


def _dependency_lane(scan, report, root=None):
    deps = scan["fast_checks"].get("dependencies") or {}
    uncovered = _uncovered_manifests(report, root, deps)
    ok = (
        not uncovered
        and deps.get("state") == "OK"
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
            "uncovered_manifests": uncovered,
        }
    )
    if uncovered:
        raise ValueError(
            f"{uncovered} changed manifest(s) lack current OSV evidence. Check removed, unsupported, empty or changed inputs."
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
        report["snapshot_changed"] = True
        raise ValueError(
            "Git snapshot changed during Assembly. Review changes before running tests."
        )
    paths = snapshot["paths"]
    scan = _daily_scan_lane(args, root, deadline, report, snapshot)
    row = _check_scan(scan, not args.since)
    if not args.since and (
        scan["staged_scope"]["change_sha256"] != snapshot["change_sha256"]
        or scan.get("supporting_head", snapshot.get("head")) != snapshot.get("head")
    ):
        report["snapshot_changed"] = True
        raise ValueError("Git snapshot changed during capture. Retry the check.")
    from .cli_review_surfaces import _proposals
    from .webmcp import scan_index

    verification.bind_repository_metadata(root, deadline, snapshot, row)
    row["review_index"] = scan_index(scan, root, _proposals)
    compiler = None if args.since else (root, deadline)
    scan_actions = _check_scan_actions(
        row, scan, paths, report["policy"], compiler=compiler
    )
    states = row["full_scan_state"], row["static_state"]
    blocked = not row.get("harness_advisories") and "BLOCKED" in states
    blocked |= cli_scan_delta._semantic_block(scan, row, scan_actions, report["policy"])
    blocked |= bool(row.get("pattern_blocks"))
    blocked |= extra_check_blocks(args, row, scan, scan_actions)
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
        _dependency_lane(scan, report, root)
    return blocked


def _daily_inputs(args, root, deadline, report):
    """Overlap immutable scanner hashing with Git reads under the original deadline."""
    pool = getattr(args, "_watch_pool", None)
    identity = pool.submit(_watch_identity, root, deadline) if pool else None
    try:
        rows = []
        snapshot = _check_snapshot(root, deadline, args.since, args.trust_tests, rows)
        report["snapshot"] = snapshot

        _review_security_evidence(args, root, report, snapshot)
        rules = _check_policy(root, deadline, snapshot)
        if identity:
            cache = args._warm
            matched = cache.get("snapshot") == snapshot
            report["reused_scan"] = False
            if matched:
                _watch_verify_blobs(root, deadline, rows, cache["blobs"])
                cli_scan_delta._verify_support(
                    root, deadline, snapshot, cache["scan"], _watch_verify_blobs
                )
            scanner = identity.result(timeout=_remaining(deadline))
            report["scanner_sha256"] = scanner
            report["reused_scan"] = matched and cache["identity"] == scanner
        return snapshot, rules, [] if report.get("reused_scan") else rows
    finally:
        if identity:
            identity.cancel()


def _recheck_inputs(args, root, deadline, report, snapshot):
    """Overlap the two final reads without skipping either one on a cache hit."""
    pool = getattr(args, "_watch_pool", None)
    pending = pool.submit(_watch_identity, root, deadline) if pool else None
    try:
        try:
            current = _check_snapshot(root, deadline, args.since, args.trust_tests)
        except ValueError as exc:
            # Clean at the start, so the worktree changed. A failed Git call has a cause.
            if exc.__cause__ is None and not isinstance(exc, CheckDeadline):
                report["snapshot_changed"] = True
            raise
        if snapshot != current:
            report["snapshot_changed"] = True
            raise ValueError("Git snapshot changed. Re-run on the current revision.")
        if pending and report["scanner_sha256"] != pending.result(
            timeout=_remaining(deadline)
        ):
            raise ValueError(
                "Scanner or Git configuration changed. Restart the watcher."
            )

        _review_security_evidence(args, root, report, snapshot)
    finally:
        if pending:
            pending.cancel()


def _empty_check(args, root, deadline, report, snapshot, rules):
    """Only an ordinary empty hook is a no-op. Explicit proof requests still fail."""
    required = any(
        (
            args.strict,
            "block" in rules.values(),
            args.agent,
            args.task,
            args.feature,
            args.physical_matrix,
            args.heal_receipt,
            report["required_security"],
        )
    )
    if required or args.since or args.trust_tests:
        if not required:
            report["nothing_selected"] = True
        raise ValueError(
            "No changes selected. Stage a file or choose another --since base."
        )
    _recheck_inputs(args, root, deadline, report, snapshot)
    _remaining(deadline)
    report["actions"].append(nothing_staged(_check_git, root, deadline))
    return "NO_CHANGES"


def _daily_proof(args, root, deadline, report, snapshot, blocked):
    if args.agent and not args.since:
        raise ValueError(
            "Verify the agent policy on a clean revision with --since BASE --trust-tests."
        )
    if blocked:
        return True
    if args.trust_tests:
        return _check_proof(root, deadline, snapshot["base"], report, args)
    if (args.since or args.agent) and not verification.metadata_only_review(
        args, report, snapshot
    ):
        report["actions"].append(
            "First Proof skipped. Review project tests before enabling --trust-tests."
        )
    return False


_DAILY_DEFAULT_LIMIT = 90


def _check_deadline(start, budget):
    deadline = start + budget
    return math.nextafter(deadline, start) if deadline - start > budget else deadline


def _daily_check(args, root, deadline, report, *, preparing=False):
    snapshot, rules, rows = _daily_inputs(args, root, deadline, report)
    if args.budget is None and not args.since:
        units = _staged_work_units(root, deadline, snapshot["paths"], rows)
        budget = min(_DAILY_DEFAULT_LIMIT, 10 * units)
        deadline = _check_deadline(deadline, budget - report["budget_seconds"])
        report["budget_seconds"] = budget
    report["required_security"] = sorted(
        set(_required_security(rules).get(report["scope"], []))
    )
    if "red_team" in report["required_security"] and not any(
        row["lane"] == "red_team" for row in report["lanes"]
    ):
        return "BLOCK"
    paths = snapshot["paths"]
    if not paths:
        return _empty_check(args, root, deadline, report, snapshot, rules)
    if preparing and not args.turbo and _non_python_suffixes(paths):
        report["actions"].append(
            "Run check to scan all staged files. This scope includes non-Python paths."
        )
        return "UNAVAILABLE"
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
    required_block = not getattr(args, "auto_audit", False) and _daily_bricks(
        args, root, deadline, report, missions
    )
    if args.since and required_block:
        return "BLOCK"
    blocked = _daily_coverage(args, root, deadline, report, snapshot)
    blocked = _daily_proof(args, root, deadline, report, snapshot, blocked)

    _recheck_inputs(args, root, deadline, report, snapshot)
    _daily_economy(report, root)
    _remaining(deadline)
    if required_block or blocked or (report["actions"] and strict):
        return "BLOCK"
    return "WARN" if report["actions"] else "PASS"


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


def _audit_state(lane):
    if (
        lane.get("state") == "PASS"
        and lane.get("verdict") == "passed"
        and lane.get("authority") == "observed_external"
        and re.fullmatch(r"[a-f0-9]{64}", str(lane.get("receipt_sha256", "")))
    ):
        return "checked"
    return "attention"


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
    if "red_team" in lanes:
        states["red_team"] = _audit_state(lanes["red_team"])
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
            for k in sorted(gaps, key=lambda k: k != "red_team")
            if states[k] != "review_required"
        )


def _review_repair(report, priority):
    from .repair_loop import _review_repair as diagnose

    return diagnose(report, priority, _pattern_status)


def _review_check(report):
    from .repair_loop import _review_check as review

    return review(report, _live_module(), _pattern_status)


def _print_daily_check(report):
    print(
        f"{report['verdict']}  {report['scope']} check ({report['elapsed_ms']} ms). Local scope only."
    )
    if report["verdict"] == "NO_CHANGES":
        print("  " + report["actions"][0])
        return
    print("  Next: " + report["review"]["next_action"])
    states = report["security_controls"]["states"]
    print("  Security scope: " + ", ".join(f"{k}={v}" for k, v in states.items()))
    if missing := report["security_controls"]["missing_required"]:
        print("  Required evidence missing: " + ", ".join(missing))
    for lane in report["lanes"]:
        print(f"  {lane['lane']}  {lane['state']}  {lane.get('test') or ''}".rstrip())
        if lane.get("scan_scope") == "committed_changes":
            print("  Changed files only. Use --strict for workspace context.")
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
    help_text = (
        " Review the slow lane or run a clean PR check with --since origin/main."
    )
    hint = "" if args.since else help_text
    report["actions"].append(f"{exc} {progress} within {budget}s.{hint}")
    return "BLOCK" if required else "INCOMPLETE"


def _run_check(args):
    if getattr(args, "team", False) or getattr(args, "solo", False):
        if args.diff or args.lanes or args.install_hooks or args.watch or args.skip:
            print("Choose a profile or a separate workflow.", file=sys.stderr)
            return 2
        if args.team:
            args.since, args.strict = "origin/main", True
    if args.diff or args.lanes or args.install_hooks:
        from .cli_deep_audit import run_check_lanes

        return run_check_lanes(args)
    if args.watch:
        return _watch_checks(args)
    return _emit_check(args, _seal_check(_evaluate_check(args)))


def _evaluate_check(args, *, preparing=False):
    if getattr(args, "require_complete", False):
        args.strict = True
    start = time.monotonic()
    team = getattr(args, "team", False)
    default = _DAILY_DEFAULT_LIMIT if args.since else 10
    ceiling = _FULL_SCAN_SECONDS if team else 300
    budget = args.budget if args.budget is not None else (ceiling if team else default)
    report = {
        "schema": "factory.check.v1",
        "scope": "pr" if args.since else "staged",
        "task": args.task,
        "budget_seconds": budget,
        "lanes": [],
        "actions": [],
        "release_approval": False,
    }
    if team or getattr(args, "solo", False):
        report["profile"] = "team" if team else "solo"
    try:
        _validate_check_args(args, budget, ceiling)
        report["task"] = args.task
        if getattr(args, "auto_audit", False):
            report["schema"] = "factory.auto-audit.v1"
        deadline = _check_deadline(start, budget)
        report["verdict"] = _daily_check(
            args, Path(args.root).resolve(), deadline, report, preparing=preparing
        )
    except UnknownCheckBase as exc:
        report["verdict"] = "BLOCK"
        report["nothing_selected"] = "snapshot" not in report
        report["actions"].append("Missing origin/main. Fetch it." if team else str(exc))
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
    report["author_provenance"] = detect_author_provenance(Path(args.root).resolve())
    _apply_security_requirements(report)
    return report


def _seal_check(report):
    report["review"] = _review_check(report)
    if report["verdict"] == "NO_CHANGES":
        report["review"]["next_action"] = report["actions"][0]
    report["receipt_sha256"] = compat_sha(report)
    return report


def _emit_check(args, report):
    from .cli_review_surfaces import record_cli_check

    if (event := _running_check.get()) is not None:
        event["reported"] = report["verdict"], report.get("receipt_sha256")
    record_cli_check(Path(args.root).resolve(), report)
    if args.json:
        print(json.dumps(report, sort_keys=True), flush=True)
    elif report["verdict"] != "PASS" or getattr(args, "explain", False) or args.strict:
        _print_daily_check(report)
    elif report.get("profile") == "solo":
        count, ms = len(report["snapshot"]["paths"]), report["elapsed_ms"]
        print(_paint(f"PASS · Solo · staged files only ({count}) · {ms} ms", "green"))
        print(next(iter(report["actions"]), "Review with git diff --cached."))
    else:
        scopes = {r.get("scan_scope") for r in report["lanes"]}
        label = "changed files only" if "committed_changes" in scopes else "local scope"
        summary = (
            f"PASS · {report['scope']} check · {report['elapsed_ms']} ms · {label}"
        )
        print(_paint(summary, "green"))
    if not args.json:
        print_database_notes(report)
    return check_exit_code(report["verdict"])


def _project_outcomes(root):
    """Use the same project-local receipts and matched pairs as Live."""
    live_activity = _live_module()
    projection = {}
    _daily_economy(projection, root)
    projection["first_proof"] = live_activity._live_proof_outcomes(
        root, int(time.time()) // 5
    )
    return projection


def _adoption_module():
    from . import adoption

    return adoption


def _adopt_workers(root, path):
    adoption = _adoption_module()
    if path is None:
        if not (root / adoption._WORKER_CONFIG).is_file():
            return dict(state="MISSING"), (
                "No signed workers configured. Offline patterns cover PHP, JS/TS, Ruby, Go, Kotlin, Rust, shell and PowerShell. "
                "Obtain a signed manifest, authorization and pinned trust root. Run factory adopt --verify-workers."
            )
        return dict(state="UNCHECKED"), (
            "Worker configuration found, unverified. Run factory adopt --verify-workers before "
            "factory check --since BASE --deep."
        )
    result = adoption.inspect_worker_config(root, path)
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
    if missing := result.get("missing_execution_families"):
        return result, (
            f"Signature verified for {result['scope']}. Static languages: {modes or 'none'}. "
            f"No coverage established. This plan cannot complete a full audit. "
            f"Obtain a signed plan that also covers {', '.join(missing)} before a full run."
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
    adoption = _adoption_module()
    from .cli_wrap import _HARNESS_GUIDANCE

    root = Path(args.root).resolve()
    if not root.is_dir():
        print("Select a project directory with --root.", file=sys.stderr)
        return 2
    survey = adoption.first_proof_survey(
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
    if args.cmd in {"adopt", "check"}:
        return _adopt(args) if args.cmd == "adopt" else _run_check(args)
    if args.cmd == "first-proof":
        if any(
            getattr(args, k, None)
            for k in ("auto_accept", "trust_tests", "repair_oracle", "intent_sha256")
        ):
            return run_assertion_repair(args, _check_child, _reprove_once)
        return _run_first_proof(args)
    if args.cmd == "scan":
        return _run_scan(args)
    from . import first_lap

    workspace = Path(getattr(args, "root", ".")).resolve()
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


def _offline_scan_child():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="cmd")
    add_scan_parser(commands)
    commands.choices["scan"].add_argument("--commit-range", nargs=2)
    commands.choices["scan"].add_argument("--check-deadline", type=float)
    return run_scan_child(_run_scan, parser.parse_args())


def _scan_staged(args: Any) -> dict:
    """Use the Janitor's bounded Git snapshot to scan index bytes offline."""

    adoption = _adoption_module()
    from . import cli_ops
    from .security_sensors.fast_checks import (
        check_staged_text,
        run_fast_checks,
        index_policy,
    )

    options = (
        "oracle_evidence oracle_trust_root oracle_trust_sha256 oracle_environment_sha256"
    ).split()
    if (
        args.worker_config
        or args.check_deps
        or getattr(args, "partition", None) is not None
        or any(getattr(args, key, None) for key in options)
    ):
        raise ValueError(
            "Staged scans use offline source checks on the captured Git index"
        )
    root = Path(args.root).resolve()
    commits = getattr(args, "commit_range", None)
    (_SCAN_STATS.get() or {})["workspace"] = f"{bool(commits)}:{root}"
    if commits and not all(
        re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", c) for c in commits
    ):
        raise ValueError("Use complete Git commit IDs")
    diff = _commit_diff(*commits) if commits else _INDEX_DIFF
    raw = cli_ops._janitor_git(root, *diff)
    skipped = []
    changed, rows = _index_changes(raw, skipped=skipped)
    names, selected = set(changed), {name for name, _ in rows}
    generated = {
        n for n in selected if n.startswith(".factory/") or PRIVATE_MCP_PATH.search(n)
    }
    rows = [row for row in rows if row[0] not in generated]
    reserved = sorted(generated)
    with TemporaryDirectory(
        prefix="factory-staged-", dir=getattr(args, "_scratch", None)
    ) as directory:
        captured = Path(directory)
        packets, excluded = cli_ops._janitor_capture(root, captured, rows)
        context = cli_scan_delta.staged_database_scope(
            root, commits, captured, packets, cli_ops
        )
        result = adoption.run_repo_scan(
            captured, deep=False, max_files=args.max_files, scan_scope=context
        )
        skipped.extend({"path": n, "reason_code": "reserved"} for n in reserved)
        skipped.extend({"path": name, "reason_code": "index_size"} for name in excluded)
        result["file_policy"] = index_policy(
            captured, result["file_policy"], packets, skipped, args.max_files or 2000
        )
        integrity = check_staged_text(
            captured, [packet["path"] for packet in packets], args.max_files or 2000
        )
        if not (args.no_fast_checks or args.sarif):
            result["fast_checks"] = run_fast_checks(
                captured,
                deps=False,
                captured={packet["path"]: packet["sha256"] for packet in packets},
            )
    cli_scan_delta.verify_database_snapshot(root, result, diff, raw)
    cli_scan_scope.flag_private_configs(selected, integrity)
    result["text_integrity"] = integrity
    result["commit_scope" if commits else "staged_scope"] = {
        **(
            dict(kind="committed_changes", base=commits[0], head=commits[1])
            if commits
            else dict(kind="git_index")
        ),
        "change_sha256": hashlib.sha256(raw).hexdigest(),
        "captured": packets,
        "excluded": excluded,
        "excluded_factory_paths": reserved,
        "deleted_or_nonregular": sorted(names - selected),
    }
    result["evidence_limits"].insert(0, "Git changes and listed DB inputs only.")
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


def _workspace_scan(args: Any, *, root=None, scan_scope=None) -> dict:
    adoption = _adoption_module()
    partition = _scan_partition(getattr(args, "partition", None))
    if partition and args.check_deps:
        raise ValueError("--partition cannot use --check-deps")
    return adoption.run_repo_scan(
        root or Path(args.root).resolve(),
        **({"scan_scope": scan_scope} if scan_scope else {}),
        max_files=args.max_files,
        source_partition=partition,
        deep=False if root else args.deep,
        bind_static_scope=not args.deep,
        **({"worktree": True} if getattr(args, "worktree", False) else {}),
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
    return explicit_root(argv, fallback)


def _scan_root_from_argv(argv: list[str]) -> Path | None:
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


def _tty_status(message: str | None) -> None:
    """Show ephemeral single-line progress on interactive stderr without polluting stdout."""
    if not sys.stderr.isatty():
        return
    sys.stderr.write("\r\033[K" + (message or ""))
    sys.stderr.flush()


def _unmeasured_scan(result, args):
    """Only an explicitly scoped static gate can omit unrequested deep lanes."""
    if "INCOMPLETE" not in (result.get("state"), result.get("verdict")):
        return False
    if getattr(args, "deep", True) and not getattr(args, "staged", False):
        return True
    static = result.get("static_security") or {}
    return static.get("state") == "INCOMPLETE" or bool(result.get("coverage_gaps"))


def _apply_scan_gate(result: dict, args: Any, baseline, completed: bool) -> int:
    """Seal staged gates including measured scope. Workspace receipts exclude the gate."""
    adoption = _adoption_module()
    fail_on = getattr(args, "fail_on", None)
    gate = adoption.scan_gate(result, fail_on=fail_on, baseline=baseline)
    strict = getattr(args, "require_complete", False)
    cli_scan_delta.bind_semantic_coverage(result, gate, strict)
    if gate["decision"] == "PASS" and _unmeasured_scan(result, args):
        gate.update(decision="BLOCKED", reasons=["incomplete_coverage"])
    result["gate"] = gate
    if getattr(args, "staged", False):
        result.pop("scan_sha256", None)
        result.pop("run_receipt_sha256", None)
        result["scan_sha256"] = compat_sha(result)
        result["run_receipt_sha256"] = compat_sha(result)
    if completed and gate["reasons"] in (
        ["semantic_coverage"],
        ["incomplete_coverage"],
    ):
        return 2 if strict else 4
    if strict and result.get("coverage_gaps"):
        return 2
    if getattr(args, "detailed_exit_codes", False):
        return _detailed_scan_exit(result, gate, completed, strict)
    code = {"PASS": 0, "FAIL": 1 if fail_on else 2}.get(gate["decision"], 2)
    if strict and (result.get("state") != "PASS" or result.get("verdict") != "PASS"):
        code = 2
    return code if completed else 2


def _detailed_scan_exit(result, gate, completed, require_complete=False):
    coverage = result.get("static_security", {}).get("audit_coverage", {})
    if coverage.get("python_ast_security", coverage).get("reason") == "BUDGET":
        return 5
    if not completed or gate["decision"] == "BLOCKED":
        return 2
    if gate["decision"] == "FAIL":
        return 1
    if "INCOMPLETE" in (result.get("state"), result.get("verdict")):
        return 4
    # A reviewed baseline can clear the gate without changing the raw receipt.
    allowed = ("PASS",) if require_complete else ("PASS", "BLOCKED")
    if gate["decision"] == "PASS" and all(
        result.get(k) in allowed for k in ("state", "verdict")
    ):
        return 0
    return 2


def _report_baseline_refusals(result, entries, policy, stream):
    from .first_lap import _finding_rule, _static_findings

    kept = {entry["finding_id"] for entry in entries}
    for row in _static_findings(result):
        if (fid := row.get("finding_id")) in kept:
            continue
        action = "Fix the finding. Policy disables disputes."
        if not policy or policy.get("allow_disputes", True):
            action = f"Fix it or review a false positive with --dispute {fid} --owner O --reason R --approver A."
        print(
            f"refused  : {_display_value(row['path'])}:{row['line']} {_finding_rule(row)} "
            f"({row['severity']}). CRITICAL and credential risks cannot be accepted. {action}",
            file=stream,
        )


def _update_scan_baseline(args: Any, result: dict, baseline, completed: bool) -> int:
    adoption = _adoption_module()
    from .cli_review_surfaces import write_review_baseline

    relative = getattr(args, "baseline", None)
    try:
        if not completed:
            raise ValueError("this scan could not judge every finding; rerun it first")
        document, added = adoption.accept_scan_findings(
            result, baseline, **_acceptance(args)
        )
        path = write_review_baseline(Path(args.root), relative, document, baseline)
        baseline = adoption.load_scan_baseline(
            Path(args.root), relative, policy=args.waiver_policy
        )
    except (OSError, ValueError) as exc:
        print(f"baseline not updated: {exc}", file=sys.stderr)
        return 2
    stream = sys.stderr if args.json or getattr(args, "sarif", False) else sys.stdout
    if not getattr(args, "dispute", None):
        _report_baseline_refusals(
            result, document["entries"], args.waiver_policy, stream
        )
    print(
        f"baseline : {len(document['entries'])} accepted ({added} new) in "
        f"{baseline['path'] if baseline else path.name}, "
        f"owner {args.owner}, expires {args.expires}. Commit it for review.",
        file=stream,
    )
    return _apply_scan_gate(result, args, baseline, completed)


def _scan_heartbeat(stop, started, stats, *, interval=5):
    """Give long jobs a heartbeat even when stdout is redirected."""

    while not stop.wait(interval):
        try:
            elapsed = time.perf_counter() - started
            message = cli_scan_delta.scan_heartbeat(stats, elapsed)
            print(message, file=sys.stderr, flush=True)
        except (OSError, ValueError):
            return


@contextmanager
def _scan_clock(args):
    stats = dict(
        python_ms=0,
        python_files_reused=0,
        phase="reading files",
        reuse=not (
            args.worker_config
            or args.require_complete
            or getattr(args, "partition", None)
        ),
    )
    if (deadline := getattr(args, "check_deadline", None)) is not None:
        stats["_scan_deadline"] = deadline
    token = _SCAN_STATS.set(stats)
    stop = threading.Event()
    started = time.perf_counter()
    worker = threading.Thread(
        target=_scan_heartbeat, args=(stop, started, stats), daemon=True
    )
    try:
        worker.start()
        yield stats
    finally:
        stop.set()
        _SCAN_STATS.reset(token)
        stats["elapsed_ms"] = round((time.perf_counter() - started) * 1000)


def _record_scan_timing(result, stats, staged):
    core = dict(result)
    original = core.pop("run_receipt_sha256", None)
    if not staged:
        core.pop("fast_checks", None)
        core.pop("gate", None)
    # Never re-seal an opaque or inconsistent receipt as if it were ours.
    if not original or compat_sha(core) != original:
        return
    python_ms = min(stats["elapsed_ms"], stats["python_ms"])
    coverage = result.get("static_security", {}).get("audit_coverage", {})
    files = coverage.get("python_ast_security", coverage).get("files_audited", 0)
    result["timing"] = dict(
        elapsed_ms=stats["elapsed_ms"],
        python_ms=python_ms,
        other_ms=stats["elapsed_ms"] - python_ms,
        python_files_scanned=files,
        python_files_reused=stats["python_files_reused"],
    )
    for key in ("pattern_slots", "pattern_processes", "pattern_fallback"):
        if key in stats:
            result["timing"][key] = stats[key]
    result["run_receipt_sha256"] = compat_sha({**core, "timing": result["timing"]})


def _local_analysis(args, stats):
    if getattr(args, "staged", False):
        return _scan_staged(args)
    excluded = ("changed_default", "partition", "sarif", "no_fast_checks")
    if "_scan_deadline" in stats and not any(getattr(args, k, None) for k in excluded):
        from .security_sensors.fast_checks import _sensor_cache_path, _sensor_section

        stats["_cache_prep"] = _sensor_cache_path, _sensor_section
    try:
        return cli_scan_scope.analyze(args, stats, _workspace_scan, _attach_fast_checks)
    finally:
        stats.pop("_cache_prep", None)


def _execute_scan_request(
    args: Any, interactive: bool, baseline=None
) -> tuple[dict, int, bool]:
    if interactive:
        _tty_status(f"Scanning {args.root} ...")
    try:
        staged = getattr(args, "staged", False)
        from . import assembly_process

        with _scan_clock(args) as stats:
            result = supervised_scan(
                args, stats, _local_analysis, assembly_process, worker_coverage_rows
            )
            completed = _scan_execution_successful(result)
            code = _apply_scan_gate(result, args, baseline, completed)
        if "deadline" in result or "worker_failure" in result:
            status = 2 if "worker_failure" in result else 5
            return seal_deadline(result, stats, compat_sha), status, False
        _record_scan_timing(result, stats, staged)
        return result, code, completed
    except (OSError, UnicodeError, ValueError) as exc:
        error = {
            "schema": "factory.repo-scan.error.v1",
            "state": "INVALID",
            "verdict": "INCOMPLETE",
            "message": str(exc),
        }
        return error, 2, False
    finally:
        if interactive:
            _tty_status(None)


def _review_and_scan(args, interactive, baseline):
    from .cli_review_surfaces import review_plan, review_scan
    from .repair_loop import show_launch_recheck

    result, code, completed = _execute_scan_request(args, interactive, baseline)
    if completed and _scan_review_requested(args):
        try:
            if getattr(args, "json", False):
                return review_plan(args.root, result), code, completed
            if review_scan(args, result):
                baseline = _scan_baseline_request(args)
                retry = _execute_scan_request(args, interactive, baseline)
                show_launch_recheck(result, retry[0])
                return retry
        except (OSError, ValueError, EOFError, KeyboardInterrupt) as exc:
            print(
                f"Review stopped: {_display_value(exc)}. Check current files before continuing.",
                file=sys.stderr,
            )
            return result, 2, completed
    return result, code, completed


def _render_human_scan(args, result, code, elapsed):
    from .cli_review_surfaces import _print_fix_hint, _remember_findings

    cli_scan_delta.print_delta(result)
    cli_scan_scope.print_changed(result, elapsed)
    rows = _scan_findings(result)
    if "deadline" in result or "worker_failure" in result:
        _print_scan_summary(result, code, lambda: _print_scan_findings(result))
        _print_scan_exit(code, False)
        return
    detailed = getattr(args, "explain", False) or getattr(
        args, "require_complete", False
    )
    if rows:
        _remember_findings(Path(args.root), rows, _RULE_FIXES)
    if not detailed and _quiet_scan(args, result, code, rows):
        return
    hidden = set()
    if not detailed and not code:
        for row in rows:
            if row.get("severity", "").upper() in ("LOW", "INFO") and any(
                fnmatchcase(row.get("path", ""), p)
                for p in getattr(args, "ignore_paths", [])
            ):
                hidden.add(id(row))
    _print_repo_scan(
        result,
        code,
        root=args.root,
        max_files=args.max_files,
        elapsed=elapsed,
        hidden=hidden,
        detailed=detailed,
    )
    if rows and not _scan_review_requested(args):
        _print_fix_hint(args, result)


def _quiet_coverage(result):
    security = result.get("static_security", {})
    collection = security.get("oracle_context", {}).get("static_pytest_collection", {})
    if collection.get("collection_state") == "UNKNOWN":
        return None
    coverage = security.get("audit_coverage", {})
    return coverage.get("python_ast_security", coverage)


def _quiet_scan(args, result, code, rows):
    if (
        code
        or rows
        or result.get("source_partition")
        or result.get("worktree")
        or _worker_coverage(result)
        or result.get("fast_checks", {}).get("findings")
    ):
        return False
    coverage = _quiet_coverage(result)
    if (
        not coverage
        or (result.get("gate") or {}).get("decision") != "PASS"
        or not coverage.get("complete")
    ):
        return False
    count = coverage.get("files_audited", 0)
    if (
        not count
        or getattr(args, "staged", False)
        or result.get("text_integrity", {}).get("findings")
    ):
        return False
    verdict = (
        "Clean" if result.get("verdict") == "PASS" else "No alerts · limited coverage"
    )
    print(
        _paint(
            f"{verdict} · {_plural(count, 'Python file')} audited · --explain for scope",
            "green" if verdict == "Clean" else "bold",
        )
    )
    return True


def _precommit_configuration() -> str:
    return """repos:
  - repo: local
    hooks:
      - id: code-factory-check
        name: Code Factory staged check
        entry: factory check --staged
        language: system
        pass_filenames: false
        require_serial: true
        stages: [pre-commit]
      - id: factory-janitor-guard
        name: The Janitor staged credential review
        entry: factory ops janitor guard --staged --pre-commit
        language: system
        pass_filenames: false
        require_serial: true
        stages: [pre-commit]
"""


def _run_scan(args: Any) -> int:
    if getattr(args, "output_contract", False):
        try:
            contract = scan_output_contract()
            if getattr(args, "since_last", False):
                contract = cli_scan_delta.output_contract(contract)
        except (OSError, ValueError, UnicodeError):
            return _scan_interface_error()
        print(json.dumps(contract, indent=2, sort_keys=True))
        return 0
    if getattr(args, "pre_commit_config", False):
        print(_precommit_configuration(), end="")
        return 0
    args.root = scan_workspace_arg(args)
    try:
        _scan_preferences(args)
        baseline = _scan_baseline_request(args)
        args.changed_default = cli_scan_scope.default_changed(args)
    except (OSError, ValueError) as exc:
        print(f"scan refused: {exc}", file=sys.stderr)
        return 2
    # Local analysis does not reserve a commercial seat or contact billing.
    interactive = not (getattr(args, "sarif", False) or args.json)
    started = time.perf_counter()
    result, code, completed = _review_and_scan(args, interactive, baseline)
    if getattr(args, "update_baseline", False) and code != 5:
        code = _update_scan_baseline(args, result, baseline, completed)
    if getattr(args, "sarif_out", None):
        code = _write_scan_sarif_out(args, result, code)

    if os.environ.get("FACTORY_LIVE_OPERATION") or os.environ.get("FACTORY_LIVE_HOST"):
        live_activity = _live_module()
        cli_scan_delta.record_live_scan(
            args, result, code, live_activity, _watch_verify_blobs
        )
    result, code = cli_scan_delta.compare_scan(args, result, code)
    return _render_scan_result(
        result, args, code, elapsed=time.perf_counter() - started
    )


def _scan_sarif(result: dict, code: int) -> dict:
    return _render_sarif(result, code, contract=scan_output_contract())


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
        _render_human_scan(args, result, code, elapsed)
    return code


def _attach_fast_checks(result: dict, args: Any, *, root=None) -> None:
    """Add offline pattern checks and advisory dependencies to JSON and text output.

    Skipped for --sarif (keeps the SARIF contract and pre-commit hook offline)
    and when disabled. The gate uses pattern hits without altering the raw receipt.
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
        root or Path(args.root).resolve(),
        deps=getattr(args, "check_deps", False),
        **({"captured": result["source_hashes"]} if root else {}),
    )


def _print_scan_summary(result: dict, code: int, findings=lambda: 0) -> int:
    """Print the result, then the findings, then the gate and state lines."""
    gate = result.get("gate") or {}
    text, style = _scan_result_line(result)
    if "worker_failure" in result:
        text, style = result["message"], "red"
    elif code == 4:
        text, style = (
            "INCOMPLETE · review missing evidence before relying on this result.",
            "bold",
        )
    elif code == 5:
        text, style = (
            result.get("message")
            or "BUDGET · file limit exceeded. No Python files were audited.",
            "red",
        )
    elif code and gate.get("decision") == "PASS":
        text, style = (
            "Findings gate passed, but the scan did not meet all requirements.",
            "red",
        )
    print("result   : " + _paint(text, style))
    count = findings()
    _print_scan_gate(gate)
    for language in result.get("coverage_gaps", []):
        print(
            f"coverage : {language} has no built-in pattern lane or verified worker coverage."
        )
    if gate.get("accepted"):
        print(f"before baseline: state {result['state']}, verdict {result['verdict']}")
    else:
        print(f"state    : {result['state']}")
        print(f"verdict  : {result['verdict']}")
    return count


def _print_collection_state(security: dict) -> None:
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


def _print_scan_exit(code: int, detailed: bool) -> None:
    if not detailed:
        print(f"exit     : {code}")
        return
    print(
        "scope    : Python static checks. JS/shell and other languages need applicable workers for measured coverage."
    )
    print(
        f"exit     : {code}; 0=no blocking findings/checks (advisories may remain), "
        "1=--fail-on met by new findings, 2=blocked/invalid or --strict policy unmet. "
        "4=incomplete coverage. Detailed codes also distinguish 1=findings, 5=budget."
    )


def _print_repo_scan(
    result: dict,
    code: int,
    *,
    root: str = ".",
    max_files: int | None = None,
    elapsed: float | None = None,
    hidden=(),
    detailed: bool = True,
) -> None:
    print("factory scan\n" + "=" * 44)
    if result.get("worktree"):
        print("scope    : UNCOMMITTED working files · local evidence only")
    workers = _worker_coverage(result)
    missing = [row["language"] for row in workers if row["state"] == "NOT_RUN"]
    if missing:
        print(
            f"Setup needed · {', '.join(missing)} · verify the signed worker plan with factory adopt --verify-workers"
        )
    finding_count = _print_scan_summary(
        result, code, lambda: _print_scan_findings(result, hidden)
    )
    _print_scan_elapsed(result, elapsed)
    if stats := result.get("timing"):
        print(
            f"Python   : {stats['python_files_scanned']} files · {stats['python_files_reused']} reused · "
            f"{stats['python_ms']} ms · other work {stats['other_ms']} ms"
        )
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
    cli_scan_delta.print_semantic_coverage(result)
    if result["state"] == "BLOCKED":
        _print_scan_blocking_reason(security, coverage, result.get("gate") or {})
    _print_collection_state(security)
    _print_scan_exit(code, detailed)
    if result.get("state") in {"INCOMPLETE", "BLOCKED"}:
        audited_n = coverage.get("files_audited", 0)
        disc_n = coverage.get("files_discovered", 0)
        print(f"covered  : Python static checks ({audited_n}/{disc_n} files)")
        _print_scan_gaps(result)
    if detailed:
        print(
            "evidence : INCOMPLETE means missing evidence or review; a clean static scan is not runtime coverage or release approval."
        )
    _print_oracle_hint(result)
    _print_scan_lane_blocks(result)
    _print_worker_coverage(workers)
    _print_scan_next_actions(result, finding_count, root, max_files)
    error = (
        result.get("message")
        or result.get("static_security_error")
        or security.get("message")
    )
    if error:
        print(f"error    : {error}", file=sys.stderr)
    if not detailed:
        print(
            "details  : factory scan . --explain adds the coverage scope, "
            "exit-code legend and evidence notes"
        )


class FactoryParser(CommandParser):
    def render_error(self, message: str) -> str:
        """Format a parse error with suggestions from the active command."""
        return friendly_parse_error(self, message)


def friendly_parse_error(parser: Any, message: str) -> str:
    """Point a typo at the closest command or flag instead of listing every choice."""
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
    target = parser
    for token in getattr(parser, "factory_argv", None) or []:
        child = _subcommand(target, token)
        if child is None and not token.startswith("-"):
            break
        target = child or target
    prog = target.prog
    flags = list(target._option_string_actions)
    # Argparse includes every leftover token in its error. Those may be option
    # values (including credentials), so inspect argv only to match option
    # spellings and never reproduce the raw error text.
    unknown = message.split(": ", 1)[1].split()[:8]
    suggestions = []
    for token in unknown:
        name = token.split("=", 1)[0]
        close = (
            name.startswith("-")
            and len(name) <= 128
            and difflib.get_close_matches(name, flags, n=1)
        )
        if close:
            suggestions.append(close[0])
    if suggestions:
        # Stable ordering and unique results keep diagnostics deterministic.
        hint = ", ".join(sorted(set(suggestions))[:3])
        # Repeat only one short, isolated switch. Never include a trailing value.
        isolated = len(unknown) == 1 and re.fullmatch(
            r"--[A-Za-z][A-Za-z0-9-]{1,47}", unknown[0]
        )
        suffix = f": {unknown[0]}" if isolated else ""
        return prog, f"unrecognized arguments{suffix}; did you mean {hint}?"
    return prog, "unrecognized arguments; see --help"


_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _severity_breakdown(rows: list) -> str:
    """' (2 HIGH, 1 MEDIUM)' so the heading agrees with the result line."""
    counts: dict[str, int] = {}
    for row in rows:
        label = str(row.get("severity") or "INFO").upper()
        counts[label] = counts.get(label, 0) + 1
    order = sorted(
        counts,
        key=lambda s: _SEVERITY_ORDER.index(s) if s in _SEVERITY_ORDER else 9,
    )
    parts = [f"{counts[label]} {label}" for label in order]
    return f" ({', '.join(parts)})" if parts else ""


def _print_scan_findings(result: dict, hidden=()) -> int:
    displayed = [r for r in _scan_findings(result) if id(r) not in hidden]
    if hidden:
        print(
            f"{len(hidden)} low-priority results folded by factory.toml. Use --explain to see all."
        )
    has_credential_leads = any(
        row.get("code") == "SECURITY_HARDCODED_SECRET" for row in displayed
    )
    label = "results " if has_credential_leads else "findings"
    if result.get("fast_checks", {}).get("patterns", {}).get("finding_count"):
        label = "static  "
    print(f"{label} : {len(displayed)}" + _severity_breakdown(displayed))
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
        if re.fullmatch("[a-f0-9]{64}", str(fid := row.get("finding_id"))):
            print(f"      factory explain {fid[:12]}")
        if fix := _RULE_FIXES.get(code):
            print(_paint(f"      fix: {fix}", "dim"))
    if has_credential_leads:
        print(
            "Review credential leads in source context. Scan can stop on raw matches. "
            "Janitor CI requires a supported credential finding."
        )
    return len(displayed)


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
    adoption = _adoption_module()
    if (root / ".git").exists():
        for base in _DAILY_BASES:
            try:
                paths = sorted(adoption.first_proof_changed_lines(root, base))
            except (adoption.AdoptionError, OSError):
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

    adoption = _adoption_module()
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
    candidates, survey = adoption._proof_selection(root)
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
        adoption = _adoption_module()
        root = Path(str(session.config.rootpath)).resolve()
        result = adoption.run_first_proof_on_repo(root, since="HEAD")
        if result is not None:
            _print_repo_result(result)
    except Exception as exc:  # pragma: no cover - defensive pytest hook boundary
        print(f"code-factory --first-proof-changed skipped: {exc}", file=sys.stderr)
