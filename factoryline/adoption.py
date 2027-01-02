"""Local, privacy-bounded activation evidence and shareable Proof Cards.

The adoption surface deliberately avoids hosted analytics.  The first proof
keeps its disposable sandbox demonstration, but also records a bounded local
inventory of the selected workspace so a new user can see what was assessed.
The inventory is not a certification and never includes source bodies,
commands, prompts, logs, or user identifiers.
"""

from __future__ import annotations


import argparse
import ast
from importlib.metadata import version
import codecs
import copy
from collections import Counter
from datetime import datetime
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import re
import sys
import stat
import io
import zipfile
from . import appforge_store_media as media
import zlib
from .runtime_audit_common import _stable_read_identity
from typing import Any
from .e2e_proof import (
    node_mutant_proof,
    FIRST_PROOF_MAX_COPY_BYTES,
    FIRST_PROOF_MAX_FUNCTION_LINES as FIRST_PROOF_MAX_FUNCTION_LINES,
    FIRST_PROOF_MAX_SITES as FIRST_PROOF_MAX_SITES,
    FIRST_PROOF_SKIP_DIRS,
    _first_proof_copy as _copy_proof_tree,
    _first_proof_function,
    first_proof_apply_site as first_proof_apply_site,
    first_proof_mutation_sites as first_proof_mutation_sites,
    E2EProofError,
    validate_e2e_proof_receipt,
    verify_e2e_proof,
    write_e2e_proof_artifacts,
)
from .first_lap import (
    SCAN_BASELINE_PATH as SCAN_BASELINE_PATH,
    SCAN_BASELINE_SCHEMA as SCAN_BASELINE_SCHEMA,
    load_scan_baseline as load_scan_baseline,
    scan_baseline_expiry as scan_baseline_expiry,
    write_scan_baseline as write_scan_baseline,
    _finding_coordinate as _finding_coordinate,
    _finding_scan_order as _finding_scan_order,
)
from .repo_coordination import (
    git_environment_without_overrides as _t3_git_environment,
    run_workspace_git as _janitor_git,
)
from .run_metrics import (
    ADOPTION_EVENT_SCHEMA as ADOPTION_EVENT_SCHEMA,
    MILESTONES as MILESTONES,
    AdoptionError as AdoptionError,
    _SHA256,
    _iso,
    _utc,
    record_adoption_event as record_adoption_event,
)
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
import importlib.util
import shutil
import subprocess
import time
from .e2e_proof import run_supervised_command
from .repo_coordination import workspace_path_without_links as _janitor_inside
from .workspace_advisor import _workspace_inventory
from .update_check import user_cache_path
from itertools import islice
from subprocess import SubprocessError
from tempfile import TemporaryDirectory
from unicodedata import category

from .repo_scan_lanes import (
    _WORKER_CONFIG as _WORKER_CONFIG,
    _analyzer_failure_message as _analyzer_failure_message,
    _architecture_health_lane as _architecture_health_lane,
    _bind_file_policy as _bind_file_policy,
    _candidate_inventory_lane as _candidate_inventory_lane,
    _deep_audit_report as _deep_audit_report,
    _digest as _digest,
    _documentation_integrity_lane as _documentation_integrity_lane,
    _finish_polyglot,
    _mixed_security_report as _mixed_security_report,
    _native_domain_projection as _native_domain_projection,
    _native_static_projection as _native_static_projection,
    _native_worker_lane as _native_worker_lane,
    _non_python_security_lane as _non_python_security_lane,
    _observed_native_lane as _observed_native_lane,
    _pattern_guard_path_lane as _pattern_guard_path_lane,
    _polyglot_coverage as _polyglot_coverage,
    _python_audit_lanes as _python_audit_lanes,
    _receipt_inventory as _receipt_inventory,
    _revalidate_worker_plan,
    _repo_scan_next_actions as _repo_scan_next_actions,
    _repo_scan_state as _repo_scan_state,
    _requirement_runtime_lanes as _requirement_runtime_lanes,
    _scan_identity_projection as _scan_identity_projection,
    _scan_static_security as _scan_static_security,
    _seal_repo_scan_result as _seal_repo_scan_result,
    _start_polyglot,
    _state_for_findings as _state_for_findings,
    _supply_chain_lane as _supply_chain_lane,
    _validate_scan_profile as _validate_scan_profile,
    _validated_oracle_options as _validated_oracle_options,
    _workflow_integrity_lane as _workflow_integrity_lane,
    accept_scan_findings as accept_scan_findings,
    attach_stable_finding_ids as attach_stable_finding_ids,
    inspect_worker_config as inspect_worker_config,
    project_readiness as project_readiness,
    scan_gate as scan_gate,
)
from .runtime_coverage import (
    FIRST_PROOF_OTHER_TEST_PATTERNS as FIRST_PROOF_OTHER_TEST_PATTERNS,
    proof_test_language,
)
from . import is_sha256_hex, sha256_hex
from .contract import write_atomic_json


FIRST_PROOF_SCHEMA = "factory.first-proof.v1"
PROOF_CARD_SCHEMA = "factory.proof-card.v1"
ADOPTION_STATUS_SCHEMA = "factory.adoption-status.v1"


def _atomic_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)
    return path


def _workspace_path(root: Path, path: Path) -> Path:
    workspace = Path(root).resolve()
    candidate = Path(path)
    resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (workspace / candidate).resolve()
    )
    try:
        resolved.relative_to(workspace)
    except ValueError as exc:
        raise AdoptionError(
            "E_ADOPTION_PATH_ESCAPE",
            "adoption artifacts must stay inside the workspace",
        ) from exc
    return resolved


def _read_reviewed_typescript_manifest(path: Path) -> tuple[bytes, dict]:
    """Read the same bounded manifest for standalone and checkpoint proofs."""
    if not path.is_file() or path.stat().st_size > 64_000:
        raise AdoptionError(
            "E_FIRST_PROOF_TS_MANIFEST", "Use a local mutant manifest under 64 KB"
        )
    content = path.read_bytes()
    try:
        manifest = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdoptionError(
            "E_FIRST_PROOF_TS_MANIFEST",
            f"The mutant manifest must be valid UTF-8 JSON: {exc}",
        ) from exc
    if not isinstance(manifest, dict):
        raise AdoptionError(
            "E_FIRST_PROOF_TS_MANIFEST", "The mutant manifest must be a JSON object"
        )
    return content, manifest


def _reviewed_typescript_mutant(root: Path, manifest: dict) -> Path:
    """Require one explicitly reviewed JavaScript or TypeScript source change."""
    mutants = manifest.get("mutants")
    if (
        manifest.get("schema") != "forgeline.typescript_mutants.v1"
        or not isinstance(mutants, list)
        or len(mutants) != 1
        or not isinstance(mutants[0], dict)
    ):
        raise AdoptionError(
            "E_FIRST_PROOF_TS_MANIFEST",
            "Declare one reviewed mutant in a ForgeLine manifest",
        )
    mutant = mutants[0]
    raw_path = mutant.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise AdoptionError(
            "E_FIRST_PROOF_TS_MANIFEST",
            "Declare a workspace-relative string path for the reviewed mutant",
        )
    relative = Path(raw_path)
    if relative.drive or relative.is_absolute() or ".." in relative.parts:
        raise AdoptionError(
            "E_ADOPTION_PATH_ESCAPE", "The mutant path must be workspace-relative"
        )
    source = _workspace_path(root, relative)
    if (
        source.suffix
        not in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
        or not source.is_file()
    ):
        raise AdoptionError(
            "E_FIRST_PROOF_TS_SOURCE", "Select a JavaScript or TypeScript source file"
        )
    timeout = mutant.get("timeout_s", 60)
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise AdoptionError(
            "E_FIRST_PROOF_TS_TIMEOUT", "Set the test timeout between 1 and 60 seconds"
        )
    return source


def run_first_proof_typescript(
    root: Path, manifest_path: Path, *, out_dir: Path | None = None
) -> dict[str, Any]:
    """Run one reviewed ForgeLine proof using its disposable workspace."""

    root = root.resolve(strict=True)
    manifest_file = _workspace_path(root, manifest_path)
    manifest_bytes, manifest = _read_reviewed_typescript_manifest(manifest_file)
    source = _reviewed_typescript_mutant(root, manifest)
    source_hash = sha256(source.read_bytes()).hexdigest()
    manifest_hash = sha256(manifest_bytes).hexdigest()
    destination = _workspace_path(root, out_dir or Path(".factory/first-proof"))
    from forgeline.gates.typescript_mutants import verify_typescript_tests

    with TemporaryDirectory(prefix="factory-reviewed-mutant-") as directory:
        frozen_manifest = Path(directory) / "manifest.json"
        frozen_manifest.write_bytes(manifest_bytes)
        checked = verify_typescript_tests(root, "first-proof", frozen_manifest)
    if (
        sha256(source.read_bytes()).hexdigest() != source_hash
        or sha256(manifest_file.read_bytes()).hexdigest() != manifest_hash
    ):
        raise AdoptionError(
            "E_FIRST_PROOF_TS_CHANGED",
            "The source or manifest changed during proof. Run the proof again.",
        )
    attribution = checked.attribution.to_dict()
    missed = any(
        unit["failure_class"] == "hollow_test" for unit in attribution["units"]
    )
    status = "CAUGHT" if checked.passed else "MISSED" if missed else "BLOCKED"
    receipt = {
        "schema": "factory.first-proof.typescript.v1",
        "status": status,
        "manifest_path": manifest_file.relative_to(root).as_posix(),
        "manifest_sha256": manifest_hash,
        "source_path": source.relative_to(root).as_posix(),
        "source_sha256": source_hash,
        "attribution": attribution,
    }
    proof_path = (
        destination / f"{manifest_hash[:16]}-{source_hash[:16]}.typescript.json"
    )
    sealed = {**receipt, "receipt_sha256": _sha(receipt)}
    write_atomic_json(proof_path, sealed)
    if status != "BLOCKED":
        record_adoption_event(
            root, "first_proof_completed", evidence_sha256=sealed["receipt_sha256"]
        )
    return {**sealed, "receipt_path": str(proof_path)}


def _card_facts(receipt: dict[str, Any]) -> dict[str, Any]:
    validated = validate_e2e_proof_receipt(receipt)
    marker = validated["marker"]
    if marker == "E2E_PROOF_PASS":
        outcome = "FAILURE_CASE_REJECTED"
        headline = "The declared failure case was rejected"
    elif marker == "HOLLOW_E2E_TEST":
        outcome = "HOLLOW_TEST_DETECTED"
        headline = "The feature broke. The test still passed."
    else:
        outcome = "PROOF_BLOCKED"
        headline = "The declared proof did not complete"
    # Recognize the bundled command in older demo receipts as well as new ones.
    if validated["manifest"]["positive"]["argv"][1:] == [
        "-I",
        "-c",
        _FIRST_PROOF_DEMO_POSITIVE,
    ]:
        headline = FIRST_PROOF_DEMO_HEADLINE
    core = {
        "schema": PROOF_CARD_SCHEMA,
        "evidence_schema": validated["schema"],
        "source_receipt_sha256": validated["receipt_sha256"],
        "marker": marker,
        "outcome": outcome,
        "headline": headline,
        "positive_check_passed": validated["commands"]["positive"]["exit_code"] == 0,
        "negative_case_rejected": validated["commands"]["negative"]["exit_code"]
        not in (None, 0),
        "hollow_test_detected": marker == "HOLLOW_E2E_TEST",
        "privacy": {
            "contains_commands": False,
            "contains_paths": False,
            "contains_repository_name": False,
            "contains_prompts_or_logs": False,
            "contains_user_identity": False,
        },
        "authority": {
            "share": True,
            "approval": False,
            "merge": False,
            "publication": False,
            "deployment": False,
        },
        "scope_limit": "This card summarizes one verified local receipt. It is not a production-readiness, security, coverage, or identity certificate.",
    }
    return {**core, "card_sha256": _sha(core)}


def _card_markdown(card: dict[str, Any]) -> str:
    body = "\n".join(
        [
            "# Code Factory Proof Card",
            "",
            f"## {card['headline']}",
            "",
            f"- Outcome: `{card['outcome']}`",
            f"- Marker: `{card['marker']}`",
            f"- Positive check passed: `{str(card['positive_check_passed']).lower()}`",
            f"- Negative case rejected: `{str(card['negative_case_rejected']).lower()}`",
            f"- Hollow test detected: `{str(card['hollow_test_detected']).lower()}`",
            f"- Source receipt: `{card['source_receipt_sha256']}`",
            f"- Card SHA-256: `{card['card_sha256']}`",
            "",
            "No commands, paths, repository name, prompts, logs, or user identity are included.",
            "",
            card["scope_limit"],
            "",
            "https://github.com/zrk222/code-factory",
            "",
        ]
    )
    if card["outcome"] in {"HOLLOW_TEST_DETECTED", "PROOF_BLOCKED"}:
        body += "\n[Weigh the release decision in SUDHI](https://sudhi.app/?ref=cf-receipt)\n"
    return body


def _card_svg(card: dict[str, Any]) -> str:
    positive = "PASS" if card["positive_check_passed"] else "BLOCKED"
    if card["negative_case_rejected"]:
        negative = "FAILED AS EXPECTED"
    elif card["hollow_test_detected"]:
        negative = "STILL PASSED"
    else:
        negative = "UNCONFIRMED"
    accent = "#0f766e" if card["outcome"] == "FAILURE_CASE_REJECTED" else "#b45309"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="1280" height="720" viewBox="0 0 1280 720" role="img" aria-labelledby="title desc">
  <title id="title">Code Factory Proof Card</title>
  <desc id="desc">{escape(card["headline"])}. Privacy-safe summary of one verified local receipt.</desc>
  <rect width="1280" height="720" rx="36" fill="#f8fafc"/>
  <rect x="44" y="44" width="1192" height="632" rx="28" fill="#ffffff" stroke="#cbd5e1" stroke-width="3"/>
  <text x="92" y="118" font-family="Arial, sans-serif" font-size="24" font-weight="700" fill="#475569">CODE FACTORY · PROOF CARD</text>
  <text x="92" y="205" font-family="Arial, sans-serif" font-size="50" font-weight="800" fill="#0f172a">{escape(card["headline"])}</text>
  <rect x="92" y="260" width="500" height="126" rx="20" fill="#ecfeff" stroke="#a5f3fc"/>
  <text x="124" y="308" font-family="Arial, sans-serif" font-size="20" font-weight="700" fill="#475569">TEST WITH THE ORIGINAL FEATURE</text>
  <text x="124" y="358" font-family="Arial, sans-serif" font-size="34" font-weight="800" fill="#0f766e">{positive}</text>
  <rect x="620" y="260" width="500" height="126" rx="20" fill="#fff7ed" stroke="#fed7aa"/>
  <text x="652" y="308" font-family="Arial, sans-serif" font-size="20" font-weight="700" fill="#475569">TEST WHEN THE FEATURE IS BROKEN</text>
  <text x="652" y="358" font-family="Arial, sans-serif" font-size="34" font-weight="800" fill="{accent}">{negative}</text>
  <metadata>{escape(card["outcome"])}</metadata>
  <text x="92" y="468" font-family="Arial, sans-serif" font-size="23" fill="#334155">Original and changed behavior · Same test</text>
  <text x="92" y="510" font-family="Arial, sans-serif" font-size="20" fill="#64748b">Receipt · {card["source_receipt_sha256"][:20]}…</text>
  <text x="92" y="550" font-family="Arial, sans-serif" font-size="20" fill="#64748b">No code, paths, prompts, logs, or identity included.</text>
  <line x1="92" y1="590" x2="1120" y2="590" stroke="#e2e8f0" stroke-width="2"/>
  <text x="92" y="632" font-family="Arial, sans-serif" font-size="18" fill="#64748b">One verified receipt · not a production-readiness certificate</text>
  <text x="1120" y="632" text-anchor="end" font-family="Arial, sans-serif" font-size="18" font-weight="700" fill="#2563eb">github.com/zrk222/code-factory</text>
</svg>
'''


def verify_proof_card(value: object) -> dict[str, Any]:
    """Validate the exact Proof Card schema, privacy flags, and canonical digest."""
    if not isinstance(value, dict) or value.get("schema") != PROOF_CARD_SCHEMA:
        raise AdoptionError(
            "E_PROOF_CARD_INVALID", f"a {PROOF_CARD_SCHEMA} object is required"
        )
    required = {
        "schema",
        "evidence_schema",
        "source_receipt_sha256",
        "marker",
        "outcome",
        "headline",
        "positive_check_passed",
        "negative_case_rejected",
        "hollow_test_detected",
        "privacy",
        "authority",
        "scope_limit",
        "card_sha256",
    }
    if set(value) != required:
        raise AdoptionError("E_PROOF_CARD_INVALID", "Proof Card fields changed")
    if not _SHA256.fullmatch(str(value.get("source_receipt_sha256", ""))):
        raise AdoptionError("E_PROOF_CARD_INVALID", "source receipt digest is invalid")
    core = {key: value[key] for key in value if key != "card_sha256"}
    if value.get("card_sha256") != _sha(core):
        raise AdoptionError("E_PROOF_CARD_INVALID", "Proof Card hash does not match")
    if value["privacy"] != {
        "contains_commands": False,
        "contains_paths": False,
        "contains_repository_name": False,
        "contains_prompts_or_logs": False,
        "contains_user_identity": False,
    }:
        raise AdoptionError(
            "E_PROOF_CARD_INVALID", "Proof Card privacy boundary changed"
        )
    return value


def write_proof_card(receipt: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """Write JSON, Markdown, and SVG cards from one verified E2E proof receipt."""
    card = verify_proof_card(_card_facts(receipt))
    destination = Path(out_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    stem = f"proof-card-{card['card_sha256'][:12]}"
    paths = {
        "json": destination / f"{stem}.json",
        "markdown": destination / f"{stem}.md",
        "svg": destination / f"{stem}.svg",
    }
    _atomic_json(paths["json"], card)
    paths["markdown"].write_text(_card_markdown(card), encoding="utf-8")
    paths["svg"].write_text(_card_svg(card), encoding="utf-8")
    return {"card": card, "paths": {key: str(path) for key, path in paths.items()}}


def proof_card_from_receipt(
    root: Path, receipt_path: Path, out_dir: Path
) -> dict[str, Any]:
    """Create a Proof Card from a workspace-contained E2E receipt file."""
    workspace = Path(root).resolve()
    source = _workspace_path(workspace, receipt_path)
    if not source.is_file():
        raise AdoptionError(
            "E_PROOF_CARD_SOURCE", "receipt must name a workspace-contained JSON file"
        )
    try:
        receipt = json.loads(source.read_text(encoding="utf-8"))
        validate_e2e_proof_receipt(receipt)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, E2EProofError) as exc:
        raise AdoptionError(
            "E_PROOF_CARD_SOURCE", f"receipt is not a valid E2E proof: {exc}"
        ) from exc
    return write_proof_card(receipt, _workspace_path(workspace, out_dir))


def _read_verified_pair(root, source):
    from .live_activity import linked_first_proof

    path = _janitor_inside(root, Path(source))
    if path.name != "activation.json" or not (pair := linked_first_proof(path.parent)):
        raise ValueError(
            "Select a completed non-demo First Proof activation and its linked evidence"
        )
    _, activation, proof = pair
    if activation.get("proof_card_sha256") != _card_facts(proof)["card_sha256"]:
        raise ValueError("Proof Card and receipt disagree")
    return activation, proof


def export_first_proof_pairs(root, sources, out, *, learn=False):
    """Require verified activation and proof bytes before writing public data."""
    from .receipt_index import export_mutations

    return export_mutations(
        root, sources, out, read_pair=_read_verified_pair, learn=learn
    )


def _completion_card_json(path: Path) -> tuple[dict[str, Any], str]:
    from .product_missions import MAX_DAILY_RECEIPT_BYTES
    from .runtime_audit_process import bounded_file_sha256

    try:
        digest, raw = bounded_file_sha256(
            path, MAX_DAILY_RECEIPT_BYTES, include_bytes=True
        )
        value = json.loads(raw.decode("utf-8-sig"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise AdoptionError(
            "E_COMPLETION_CARD_SOURCE", "invalid or oversized local artifact"
        ) from exc
    if not isinstance(value, dict):
        raise AdoptionError(
            "E_COMPLETION_CARD_SOURCE", "local artifact must be a JSON object"
        )
    return value, digest


def _completion_card_inputs(workspace: Path, receipt: dict[str, Any]) -> Path:
    from .product_missions import MAX_COMPLETION_EVIDENCE

    mission_path = _workspace_path(workspace, Path(receipt["mission"]["path"]))
    _workspace_path(workspace, Path(receipt["validation"]["path"]))
    evidence = receipt.get("evidence", [])
    if not isinstance(evidence, list) or len(evidence) > MAX_COMPLETION_EVIDENCE:
        raise AdoptionError("E_COMPLETION_CARD_SOURCE", "invalid evidence inventory")
    for item in evidence:
        _workspace_path(workspace, Path(item["path"]))
    mission, _digest = _completion_card_json(mission_path)
    for group in (mission.get("inputs", {}), mission.get("loop", {})):
        for key, value in group.items():
            if key.endswith("_path"):
                _workspace_path(workspace, Path(value))
    return mission_path


def _completion_case_outcome(value: object) -> str:
    return {
        "baseline_assertion_pass_mutant_assertion_fail": "Original passed; deliberately broken code triggered the assertion",
        "baseline_assertion_pass_mutant_assertion_pass": "Unrelated control passed with both original and broken code",
    }.get(str(value), "Not established by supported execution evidence")


def _completion_card_cases(summary: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for criterion in summary.get("criteria", []):
        for case in criterion.get("cases", []):
            rows.append(
                {
                    "criterion_id": criterion["criterion_id"],
                    "case_id": case["case_id"],
                    "polarity": case.get("polarity"),
                    "disposition": case.get("disposition", "unverified"),
                    "input_sha256": case.get("input_sha256"),
                    "expected": _completion_case_outcome(
                        case.get("expected_outcome_claim")
                    ),
                    "observed": _completion_case_outcome(case.get("observed_outcome")),
                }
            )
    return rows


def _completion_card_facts(
    workspace,
    source,
    receipt,
    digest,
    verification,
    mission,
    applied_budget,
    applied_snapshot,
):
    intact = verification.get("integrity_valid") is True
    complete = intact and verification.get("complete") is True
    summary = verification.get("daily_verification", {}) if intact else {}
    status = "COMPLETE" if complete else "INCOMPLETE" if intact else "INVALID"
    request = mission.get("slice", {}).get("user_outcome") if intact else None
    from .proof_worklog import applied_change_projection, bound_candidate_context

    applied_changes = {
        "state": "unavailable",
        "reason": "completion_receipt_invalid" if not intact else "baseline_unbound",
        "baseline_oid": None,
        "head_oid": None,
        "candidate_sha256": None,
        "binding_sha256": None,
        "changes": [],
        "unrelated_dirty_paths": [],
        "rationale": None,
    }
    if intact:
        baseline, candidate_root, declared_paths, baseline_files, binding_sha256 = (
            bound_candidate_context(
                workspace,
                Path(receipt["mission"]["path"]),
                mission,
                receipt["mission"]["sha256"],
                _budget=applied_budget,
            )
        )
        if baseline and candidate_root:
            manifest = []
            manifest_valid = True
            for item in summary.get("source_manifest", []):
                source_path = _workspace_path(workspace, Path(item["path"]))
                try:
                    relative = source_path.relative_to(candidate_root).as_posix()
                except ValueError:
                    manifest_valid = False
                    break
                if relative not in declared_paths:
                    manifest_valid = False
                    break
                manifest.append({"path": relative, "sha256": item["sha256"]})
            if manifest_valid and manifest:
                applied_changes = applied_change_projection(
                    candidate_root,
                    baseline,
                    manifest,
                    request,
                    candidate_sha256=summary.get("candidate_sha256"),
                    baseline_files=baseline_files,
                    _budget=applied_budget,
                    _snapshot_out=applied_snapshot,
                )
                applied_changes["binding_sha256"] = binding_sha256
            else:
                applied_changes["reason"] = "candidate_manifest_does_not_match_binding"
    core = {
        "schema": "factory.completion-card.v1",
        "status": status,
        "headline": {
            "COMPLETE": "Declared checks recorded; human review remains",
            "INCOMPLETE": "More evidence is needed",
            "INVALID": "Evidence changed; refresh the checks",
        }[status],
        "requested_behavior": request,
        "source_receipt": source.relative_to(workspace).as_posix(),
        "source_receipt_sha256": digest,
        "completion_sha256": receipt.get("completion_sha256"),
        "candidate_sha256": summary.get("candidate_sha256"),
        "integrity_valid": intact,
        "local_execution_observed": summary.get("local_execution_observed") is True,
        "independent_execution_verified": summary.get("execution_verified") is True,
        "signer_claims_verified": summary.get("attestation_verified") is True,
        "required_criteria": len(
            mission.get("completion_contract", {}).get("criteria", [])
        )
        if intact
        else None,
        "cases": _completion_card_cases(summary),
        "files_checked": [item["path"] for item in summary.get("source_manifest", [])],
        "applied_changes": applied_changes,
        "actual_diff": (
            f"Applied-change projection: {applied_changes['state']} ({applied_changes['reason'] or 'source bytes and Git baseline checked'})."
        ),
        "unfinished": list(
            dict.fromkeys(
                [
                    *summary.get("gaps", []),
                    *verification.get("errors", []),
                ]
            )
        ),
        "unexamined_scope": summary.get("scope_limitations", []),
        "human_review": [
            "Confirm the requested behavior matches what users need.",
            "Review the actual diff and scenarios not covered by the recorded checks.",
            "Review deployment, permissions and live behavior before any release.",
        ],
        "next_action": "Review the remaining human checks before release."
        if complete
        else "Run the missing checks and refresh this local summary."
        if intact
        else "Re-run verification for the current sources, then refresh this summary.",
        "privacy": "Local details include task text and relative paths; this is not a share card.",
        "authority": {
            "share": False,
            "approval": False,
            "merge": False,
            "publication": False,
            "deployment": False,
        },
        "scope_limit": "Current receipt evidence only; not independent correctness or production certification.",
    }
    return {**core, "card_sha256": _sha(core)}


def _completion_card_text(value: object) -> str:
    text = escape(str(value)).replace("\n", " ").replace("\r", " ")
    for character in ("\\", "`", "[", "]", "(", ")", "*", "_", "#", "!", "|"):
        text = text.replace(character, "\\" + character)
    return text


def _completion_card_markdown(card: dict[str, Any]) -> str:
    text = _completion_card_text
    lines = [
        "# Local completion summary",
        "",
        f"## {card['headline']}",
        "",
        f"Status: **{card['status']}**",
        "",
        "### What was requested",
        "",
        text(
            card["requested_behavior"] or "No current mission request is established."
        ),
        "",
        "### What the checks observed",
        "",
    ]
    lines.extend(
        f"- {text(row['case_id'])}: Expected: {text(row['expected'])}. "
        f"Observed: {text(row['observed'])} ({text(row['disposition'])}). "
        f"Input digest: {text(row['input_sha256'] or 'not established')}."
        for row in card["cases"]
    )
    if not card["cases"]:
        lines.append("No current executed cases are established by this receipt.")
    for title, items in (
        ("Files checked", card["files_checked"]),
        ("Unfinished work", card["unfinished"]),
        ("Unexamined scope", card["unexamined_scope"]),
        ("Human review", card["human_review"]),
    ):
        lines.extend(["", f"### {title}", ""])
        lines.extend(f"- {text(item)}" for item in items)
        if not items:
            lines.append(
                "No items recorded; this does not establish complete coverage."
            )
    projection = card.get("applied_changes", {})
    lines.extend(["", "### Applied changes", ""])
    if projection.get("state") != "available":
        lines.append(
            f"Applied changes unavailable: {text(projection.get('reason') or 'projection_unavailable')}."
        )
    else:
        lines.append(f"Baseline: `{text(projection.get('baseline_oid'))}`")
        lines.append(f"Candidate: `{text(projection.get('candidate_sha256'))}`")
        lines.append(
            f"Declared rationale: {text(projection.get('rationale') or 'not declared')}"
        )
        for change in projection.get("changes", []):
            before = change.get("before_sha256") or "absent"
            after = change.get("after_sha256") or "absent"
            lines.append(
                f"- {text(change['kind'])} `{text(change.get('old_path') or change['path'])}`"
                + (f" → `{text(change['path'])}`" if change.get("old_path") else "")
                + f": {text(change['disposition'])}; before {text(before)}; after {text(after)}."
            )
        lines.extend(
            f"- Unrelated dirty path: `{text(path)}`"
            for path in projection.get("unrelated_dirty_paths", [])
        )
        if not projection.get("changes") and not projection.get(
            "unrelated_dirty_paths"
        ):
            lines.append("No Git changes were found from the explicit baseline.")
    lines.extend(
        [
            "",
            card["actual_diff"],
            "",
            f"Next action: {card['next_action']}",
            "",
            card["privacy"],
            "",
            card["scope_limit"],
            "",
        ]
    )
    return "\n".join(lines)


def completion_card_from_receipt(
    root: Path, receipt_path: Path, out_dir: Path
) -> dict[str, Any]:
    """Render a fresh local mission view, separately from privacy-safe share cards."""
    from .product_missions import MISSION_COMPLETION_SCHEMA

    workspace = Path(root).resolve()
    source = _workspace_path(workspace, receipt_path)
    receipt, digest = _completion_card_json(source)
    if receipt.get("schema") != MISSION_COMPLETION_SCHEMA:
        raise AdoptionError(
            "E_COMPLETION_CARD_SOURCE", "a mission completion receipt is required"
        )
    mission_path, verification, mission, mission_digest = (
        _verified_completion_card_inputs(workspace, source, receipt, digest)
    )
    from .proof_worklog import _new_applied_change_budget

    applied_budget = _new_applied_change_budget()
    applied_snapshot = {}
    card = _completion_card_facts(
        workspace,
        source,
        receipt,
        digest,
        verification,
        mission,
        applied_budget,
        applied_snapshot,
    )
    markdown = _completion_card_markdown(card)
    _recheck_completion_card_projection(
        workspace,
        source,
        digest,
        mission_path,
        mission_digest,
        mission,
        receipt,
        verification,
        card,
        applied_snapshot,
        applied_budget,
    )
    destination = _workspace_path(workspace, out_dir)
    destination.mkdir(parents=True, exist_ok=True)
    stem = f"completion-card-{card['card_sha256'][:12]}"
    paths = {
        "json": destination / f"{stem}.json",
        "markdown": destination / f"{stem}.md",
    }
    _atomic_json(paths["json"], card)
    paths["markdown"].write_text(markdown, encoding="utf-8")
    return {
        "card": card,
        "markdown": markdown,
        "paths": {key: str(path) for key, path in paths.items()},
    }


def _verified_completion_card_inputs(workspace, source, receipt, digest):
    """Read mission inputs and verify source bytes stayed stable during loading."""
    from .product_missions import verify_mission_completion

    try:
        mission_path = _completion_card_inputs(workspace, receipt)
        verification = verify_mission_completion(source)
        mission, mission_digest = _completion_card_json(mission_path)
    except (KeyError, TypeError, ValueError) as exc:
        raise AdoptionError(
            "E_COMPLETION_CARD_SOURCE", f"mission evidence cannot be read: {exc}"
        ) from exc
    if _completion_card_json(source)[1] != digest:
        raise AdoptionError(
            "E_COMPLETION_CARD_DRIFT", "completion receipt changed during rendering"
        )
    if (
        verification.get("integrity_valid")
        and mission_digest != receipt["mission"]["sha256"]
    ):
        raise AdoptionError(
            "E_COMPLETION_CARD_DRIFT", "mission changed during rendering"
        )
    return mission_path, verification, mission, mission_digest


def _recheck_completion_card_projection(
    workspace,
    source,
    digest,
    mission_path,
    mission_digest,
    mission,
    receipt,
    verification,
    card,
    applied_snapshot,
    applied_budget,
):
    """Recheck all candidate binding and byte facts before saving a card."""
    from .product_missions import verify_mission_completion
    from .proof_worklog import (
        _verify_applied_change_snapshot,
        bound_candidate_context,
    )

    applied = card.get("applied_changes", {})
    if applied.get("state") != "available":
        return
    (
        baseline,
        candidate_root,
        _declared,
        baseline_files,
        binding_sha256,
    ) = bound_candidate_context(
        workspace,
        mission_path,
        mission,
        receipt["mission"]["sha256"],
        _budget=applied_budget,
    )
    if (
        baseline != applied.get("baseline_oid")
        or binding_sha256 != applied.get("binding_sha256")
        or baseline_files != applied_snapshot.get("value", {}).get("baseline_files")
    ):
        raise AdoptionError(
            "E_COMPLETION_CARD_DRIFT", "candidate binding changed during rendering"
        )
    final_verification = verify_mission_completion(source)
    if not _completion_card_candidate_is_current(
        source,
        digest,
        mission_path,
        mission_digest,
        final_verification,
        applied,
    ):
        raise AdoptionError(
            "E_COMPLETION_CARD_DRIFT", "candidate changed during rendering"
        )
    try:
        _verify_applied_change_snapshot(
            candidate_root, applied_snapshot["value"], applied_budget
        )
    except (KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
        raise AdoptionError(
            "E_COMPLETION_CARD_DRIFT",
            "applied-change snapshot changed during rendering",
        ) from exc


def _completion_card_candidate_is_current(
    source, digest, mission_path, mission_digest, verification, applied
):
    """Confirm receipt, mission, and candidate digest still match the card."""
    return (
        _completion_card_json(source)[1] == digest
        and _completion_card_json(mission_path)[1] == mission_digest
        and verification.get("integrity_valid")
        and verification.get("daily_verification", {}).get("candidate_sha256")
        == applied.get("candidate_sha256")
    )


def _load_events(root: Path) -> list[dict[str, Any]]:
    directory = Path(root).resolve() / ".factory" / "adoption" / "events"
    events: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AdoptionError(
                "E_ADOPTION_EVENT_INVALID", f"cannot read adoption event: {exc}"
            ) from exc
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "milestone",
            "observed_at",
            "evidence_sha256",
            "privacy",
            "event_sha256",
        }:
            raise AdoptionError(
                "E_ADOPTION_EVENT_INVALID", "adoption event shape changed"
            )
        core = {key: value[key] for key in value if key != "event_sha256"}
        if (
            value["schema"] != ADOPTION_EVENT_SCHEMA
            or value["milestone"] not in MILESTONES
            or value["event_sha256"] != _sha(core)
        ):
            raise AdoptionError(
                "E_ADOPTION_EVENT_INVALID", "adoption event is malformed or tampered"
            )
        events.append(value)
    return events


def adoption_status(root: Path) -> dict[str, Any]:
    """Aggregate verified local milestones while preserving unknown provider facts."""
    events = _load_events(root)
    counts = {
        milestone: sum(event["milestone"] == milestone for event in events)
        for milestone in sorted(MILESTONES)
    }
    first = min((event["observed_at"] for event in events), default=None)
    last = max((event["observed_at"] for event in events), default=None)
    return {
        "schema": ADOPTION_STATUS_SCHEMA,
        "measurement": "local_opt_in_events_only",
        "events": len(events),
        "first_observed_at": first,
        "last_observed_at": last,
        "milestones": counts,
        "funnel": {
            "page_visit": None,
            "install": None,
            "first_proof": counts["first_proof_completed"],
            "proof_receipt_saved": counts["proof_receipt_saved"],
            "proof_card_saved": counts["proof_card_saved"],
            "seven_day_return": counts["seven_day_return"],
        },
        "repeat_use": {
            "scope": "one local workspace",
            "first_proof_observed": counts["first_proof_completed"] >= 1,
            "second_proof_observed": counts["first_proof_completed"] >= 2,
            "completed_proof_runs": counts["first_proof_completed"],
        },
        "unknown_reason": "Page visits and installs are provider metrics. Local events are not users, conversions, or causal attribution.",
        "privacy": "No central transmission; no project, path, prompt, log, command, user, or provider identity.",
    }


def export_adoption_status(root: Path, out: Path) -> dict[str, Any]:
    """Write the privacy-bounded local activation aggregate inside the workspace."""
    workspace = Path(root).resolve()
    path = _workspace_path(workspace, out)
    payload = adoption_status(workspace)
    _atomic_json(path, payload)
    # The export is intentionally safe to paste into an issue or dashboard.
    # Return the workspace-relative artifact reference rather than disclosing
    # the caller's absolute checkout path on POSIX or Windows.
    return {"status": payload, "path": path.relative_to(workspace).as_posix()}


def run_deep_repository_audit(
    root: Path,
    inventory: dict[str, Any],
    *,
    tenant_contract: str = ".factory/tenant-read-contract.json",
    worker_config: str | None = None,
    oracle_options: dict[str, str] | None = None,
    max_files: int | None = None,
) -> dict[str, Any]:
    """Run all applicable local audit lanes and return an evidence map."""
    workspace = Path(root).resolve()
    from .review_audits import _validate_source_file_limit

    max_files = _validate_source_file_limit(max_files)
    file_types = inventory.get("file_types", {})
    python_count = int(file_types.get("python", 0))
    oracle_options = _validated_oracle_options(oracle_options, python_count)
    source_count = inventory.get("files_discovered", 0)
    code_count = sum(
        int(count) for name, count in file_types.items() if name not in {"docs"}
    )
    languages = [name for name, count in file_types.items() if count]
    from .operations import TelemetryRecorder, measured_span

    recorder = TelemetryRecorder("local-workspace", service="factory.scan")
    execution = None
    operations = [
        ("inventory", lambda: _candidate_inventory_lane(inventory, source_count)),
        ("architecture", lambda: _architecture_health_lane(workspace)),
        ("pattern_guard", lambda: _pattern_guard_path_lane(workspace, source_count)),
        (
            "python",
            lambda: _python_audit_lanes(
                workspace, python_count, tenant_contract, oracle_options, max_files
            ),
        ),
        (
            "languages",
            lambda: _non_python_security_lane(workspace, languages, execution),
        ),
        (
            "documentation",
            lambda: _documentation_integrity_lane(
                workspace, int(file_types.get("docs", 0))
            ),
        ),
        ("workflows", lambda: _workflow_integrity_lane(workspace)),
        ("runtime", lambda: _requirement_runtime_lanes(workspace, code_count)),
        ("supply_chain", lambda: _supply_chain_lane(workspace)),
        (
            "workers",
            lambda: _native_worker_lane(workspace, worker_config, bool(code_count)),
        ),
    ]
    lanes = []
    if any(name not in {"python", "docs"} for name in languages):
        priority = {"inventory": 0, "workers": 1, "languages": 2}
        operations.sort(key=lambda operation: priority.get(operation[0], 3))
    with measured_span(recorder, "repository_audit"):
        for name, operation in operations:
            lanes.extend(_observed_native_lane(recorder, name, operation))
            if name == "workers":
                execution = lanes[-1].get("result")
        _revalidate_worker_plan(workspace, worker_config, execution, lanes)
    report = _deep_audit_report(lanes, python_count, languages, max_files)
    report["telemetry"] = {
        "schema": "factory.scan-telemetry.v1",
        "trace_id": recorder.trace_id,
        "spans": recorder.spans,
        "scope": "Observed local orchestration; nested external worker internals are separate evidence.",
    }
    report["audit_sha256"] = _digest(report)
    return report


def _scan_security_and_deep_audit(
    workspace: Path,
    inventory: dict[str, Any],
    deep: bool,
    worker_config: str | None,
    oracle_options: dict[str, str] | None = None,
    max_files: int | None = None,
    source_partition: tuple[int, int] | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, str | None]:
    if not deep:
        return (
            _scan_static_security(
                workspace, inventory, oracle_options, max_files, source_partition
            ),
            None,
            None,
        )
    try:
        deep_audit = run_deep_repository_audit(
            workspace,
            inventory,
            worker_config=worker_config,
            oracle_options=oracle_options,
            max_files=max_files,
        )
        static_security = next(
            (
                lane.get("result") or {}
                for lane in deep_audit["lanes"]
                if lane["measurement_id"] == "python_ast_security"
            ),
            {
                "state": "NOT_RUN",
                "findings": [],
                "audit_coverage": {"measurement_state": "not_run"},
            },
        )
        if not static_security:
            static_security = _scan_static_security(
                workspace, inventory, oracle_options, max_files
            )
        projection_error = None
        non_python = next(
            (
                lane.get("result")
                for lane in deep_audit["lanes"]
                if lane["measurement_id"] == "non_python_security"
            ),
            {},
        )
        if any(
            name not in {"python", "docs"} and count
            for name, count in inventory.get("file_types", {}).items()
        ):
            non_python, projection_error = _native_static_projection(non_python)
            static_security, assembly_error = _mixed_security_report(
                workspace, static_security, non_python, projection_error
            )
            projection_error = projection_error or assembly_error
        return static_security, deep_audit, projection_error
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        return (
            {
                "state": "INVALID",
                "findings": [],
                "audit_coverage": {"measurement_state": "invalid"},
            },
            None,
            _analyzer_failure_message(exc),
        )


def _input_summary(paths, checked, total):
    bindings = sorted((p, checked[p]) for p in paths if p in checked)
    return dict(
        discovered=total,
        checked=len(bindings),
        checked_paths=[path for path, _ in bindings],
        missing_paths=sorted(paths - checked.keys()),
        missing=total - len(bindings),
        manifest_sha256=_digest(bindings),
        scope="local_file_policy",
        authority="none",
    )


def _bind_local_inputs(scan, source_partition):
    if scan.get("deep_audit") and not source_partition:
        scan["local_inputs"] = _local_input_evidence(scan)


def _document_summary(docs, checked, count, excluded):
    """Reconcile the inventory without awarding coverage for excluded cache rows."""
    if len(docs) != count:
        return {**_input_summary(set(), checked, count), "excluded_paths": []}
    result = _input_summary(docs - excluded, checked, count)
    result["missing"] -= len(excluded)
    result["excluded_paths"] = sorted(excluded)
    return result


def _excluded_cache_document(row, policy):
    return (
        row.get("reason_code") == "tool_cache"
        and row.get("handling") == "excluded"
        and any(
            row["path"].startswith(f + "/") for f in policy.get("scope_exclusions", {})
        )
    )


def _local_input_evidence(scan):
    """Join only the sealed policy snapshot. No independent or worker credit."""
    policy = scan["file_policy"]
    lanes = {
        r["measurement_id"]: r.get("result") or {} for r in scan["deep_audit"]["lanes"]
    }
    manifests = set(lanes.get("dependencies_and_supply_chain", {}).get("manifests", []))
    count = scan["assessment"]["file_types"].get("docs", 0)
    docs, checked, seen = set(), {}, set()
    excluded = set()
    valid = policy.get("digest") == _sha(
        {k: v for k, v in policy.items() if k != "digest"}
    )
    for row in policy["files"] if valid else ():
        path = row["path"]
        if path in seen:
            checked.pop(path, None)
            excluded.discard(path)
            continue
        seen.add(path)
        if path.lower().endswith((".md", ".rst")) and not row.get("directory"):
            docs.add(path)
            if _excluded_cache_document(row, policy):
                excluded.add(path)
        if "reason_code" in row or row.get("truncated"):
            continue
        if is_sha256_hex(row.get("sha256")):
            checked[path] = row["sha256"]
    return dict(
        documentation=_document_summary(docs, checked, count, excluded),
        dependencies=_input_summary(manifests, checked, len(manifests)),
    )


def _identify_scan_findings(static_security, deep_audit, workspace):
    """Add IDs without mutating the evidence shared with a deep audit."""
    if isinstance(static_security.get("findings"), list):
        if deep_audit is not None:
            static_security = copy.deepcopy(static_security)
        attach_stable_finding_ids(static_security["findings"], workspace)
    return static_security


def _bind_scan_scope(result, workspace, scan_scope, bind_static_scope):
    """Describe changed-file measurement and bind eligible full static scans."""
    if scan_scope:
        result.update(scan_scope, results=result["static_security"].get("findings", []))
        if scan_scope["scope"] == "changed":
            result["evidence_limits"].insert(
                0,
                "Only current working bytes at changed paths were measured. Cross-file context "
                "and runtime lanes are unmeasured. Use --staged to inspect exact index bytes.",
            )
    if bind_static_scope:
        result["static_scope_sha256"] = _sha(["static-only", str(workspace)])


def _jar_container(data, limit):
    """Validate a single bounded Java archive without extraction or class loading."""
    if (
        not data.startswith(b"PK\x03\x04")
        or data[-22:-18] != b"PK\x05\x06"
        or data[-2:] != bytes(2)
    ):
        return False
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > 256 or sum(e.file_size for e in entries) > limit:
            return False
        names = set()
        for e in entries:
            name = e.filename
            if (
                e.flag_bits & 1
                or e.compress_type not in (0, 8)
                or e.orig_filename != name
                or name in names
                or not re.fullmatch(r"[\w$.-]+(?:/[\w$.-]+)*", name)
                or ".." in name.split("/")
                or stat.S_ISLNK(e.external_attr >> 16)
            ):
                return False
            names.add(name)
            with archive.open(e) as stream:
                raw = stream.read(e.file_size + 1)
            if len(raw) != e.file_size:
                return False
            if name == "META-INF/MANIFEST.MF":
                if not raw.startswith(b"Manifest-Version: "):
                    return False
            elif name == "META-INF/LICENSE":
                raw.decode("utf-8")
            elif (
                not name.endswith(".class")
                or len(raw) < 10
                or raw[:4] != b"\xca\xfe\xba\xbe"
            ):
                return False
        return "META-INF/MANIFEST.MF" in names and any(
            n.endswith(".class") for n in names
        )


def _small_container(path, raw, limit, checks):
    suffix = path.suffix.lower()
    if suffix == ".jar":
        return _jar_container(raw, limit)
    if suffix == ".gz" and path.stem.endswith(".json"):
        decoder = zlib.decompressobj(31)
        data = decoder.decompress(raw, limit + 1)
        if len(data) > limit or not decoder.eof or decoder.unused_data:
            return False
        parsed, _, _ = checks._policy_format_cached(data, path.stem, None)
        return (
            parsed.get("kind") == "json"
            and not parsed.get("error")
            and not parsed.get("signals")
        )
    parser = {
        ".gif": media._gif_container,
        ".mp3": media._mp3_container,
        ".jpg": media._jpeg_container,
        ".pdf": media._pdf_container,
    }.get(suffix)
    return parser and parser(raw)


def _media_digest(root, row, limits, checks):
    path = _janitor_inside(root, Path(row["path"]))
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size != row["bytes"]:
        return None
    digest = sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())

        def read(n):
            if n > before.st_size - stream.tell():
                raise ValueError("truncated media")
            data = b"".join(stream.read(min(n - i, 65536)) for i in range(0, n, 65536))
            if len(data) != n:
                raise ValueError("short media read")
            digest.update(data)
            return data

        suffix = path.suffix.lower()
        if suffix == ".png":
            valid = media._png_stream(read, limits["total_bytes"])
        elif suffix == ".mp4":
            valid = media._mp4_stream(read, before.st_size, limits["bytes_per_file"])
        elif before.st_size <= limits["bytes_per_file"]:
            valid = _small_container(
                path, read(before.st_size), limits["bytes_per_file"], checks
            )
        else:
            return None
        if not valid or stream.tell() != before.st_size:
            return None
        after = os.fstat(stream.fileno())
    current = _janitor_inside(root, path).lstat()
    if _stable_read_identity(before, opened, after, current, windows=os.name == "nt"):
        return digest.hexdigest()


def _ignored_outputs(root, rows, groups, checks):
    excluded = set()
    if groups and len(groups) <= 64:
        paths = {p for pair in groups for group in pair for p in group}
        try:
            tracked = checks._tracked_names(root)
            if tracked is not None:
                ignored = checks.git_inventory_names(
                    root, False, ignored=True, pathspecs=tuple(sorted(paths))
                )
                for outputs, peers in groups:
                    if not all(
                        p in ignored
                        and p in rows
                        and not checks._is_tracked(p, tracked)
                        for p in outputs + peers
                    ):
                        continue
                    if not all(rows[p].get("bytes") for p in peers):
                        continue
                    for p in outputs + peers:
                        info = _janitor_inside(root, Path(p)).lstat()
                        if (
                            not stat.S_ISREG(info.st_mode)
                            or info.st_nlink != 1
                            or info.st_size != rows[p]["bytes"]
                        ):
                            break
                    else:
                        excluded.update(outputs)
        except (OSError, ValueError):
            excluded.clear()
    return excluded


def _tool_output_rows(root, inputs, checks, static):
    """Inventory only. Never read local signing keys or claim signature verification."""
    key = "registry_store/.signing.key"
    rows = {r["path"]: r for r in inputs if not r.get("reason_code")}
    groups = []
    selected = {n for n in rows if Path(n).name.lower() == ".signing.key"}
    if not selected and not any(n.endswith("/store.lock") for n in rows):
        return {}
    sources = static.get("python_ast_security", static).get("sources", [])
    hashes = {
        s["path"]: s.get("sha256")
        for s in sources
        if isinstance(s, dict) and "path" in s
    }
    for name, row in rows.items():
        if re.fullmatch(r"\.forge/[\w-]+/store\.lock", name) and row.get("bytes") == 0:
            folder = name[:-10]
            groups.append(([name], [folder + "state.json", folder + "receipts.jsonl"]))
        match = re.fullmatch(
            r"registry_store/[A-Za-z0-9][A-Za-z0-9_-]*-([a-f0-9]{12})\.py\.sig", name
        )
        if (
            match
            and row.get("bytes") == 64
            and rows.get(key, {}).get("bytes") == 32
            and (hashes.get(name[:-4]) or "")[:12] == match[1]
        ):
            groups.append(([name, key], [name[:-4]]))
    excluded = _ignored_outputs(root, rows, groups, checks)
    selected.update(excluded)
    return {
        n: dict(
            path=n,
            bytes=rows[n]["bytes"],
            handling="excluded" if n in excluded else "sensitive",
            reason_code="ignored_tool_output" if n in excluded else "sensitive",
            reason="Ignored local tool output. Contents not inspected."
            if n in excluded
            else "Signing key requires separate review. Contents not inspected.",
        )
        for n in selected
    }


def _inventory_policy(root, inputs, count, checks, options):
    extra = _tool_output_rows(root, inputs, checks, options["static"])
    selected = [r for r in inputs if r["path"] not in extra] if extra else inputs
    report = checks.check_file_policy(root, selected, count, **options)
    if not extra:
        return report
    files = sorted([*report["files"], *extra.values()], key=lambda r: r["path"])
    return checks.policy_receipt(files, report["leads"])


def _finish_file_policy(root, report, checks):
    """Check remaining media after the source pages have been joined."""
    files, limits = report["files"], report["limits"]
    # Container evidence has an independent streaming allowance, never source credit.
    remaining = limits["total_bytes"]
    for row in files:
        suffix = Path(row["path"]).suffix.lower()
        if (
            row.get("reason_code") not in {"oversize", "binary", "archive"}
            or suffix
            not in {".png", ".mp4", ".jpg", ".mp3", ".gif", ".gz", ".jar", ".pdf"}
            or row["bytes"] > remaining
        ):
            continue
        remaining -= row["bytes"]
        try:
            digest = _media_digest(root, row, limits, checks)
        except (
            OSError,
            ValueError,
            KeyError,
            zlib.error,
            zipfile.BadZipFile,
            NotImplementedError,
            EOFError,
            RecursionError,
        ):
            continue
        if digest and row.get("sha256", digest) == digest:
            row.pop("reason")
            row.pop("reason_code")
            row.update(
                handling=suffix[1:] + "_container",
                language="media"
                if suffix not in {".pdf", ".gz", ".jar"}
                else "container",
                sha256=digest,
                media_scope="container_structure",
                stream_budget_bytes=limits["total_bytes"],
            )
    return checks.policy_receipt(
        sorted(files, key=lambda r: r["path"]), report["leads"]
    )


def run_repo_scan(
    root: Path,
    *,
    deep: bool = True,
    worker_config: str | None = None,
    oracle_options: dict[str, str] | None = None,
    max_files: int | None = None,
    source_partition: tuple[int, int] | None = None,
    bind_static_scope: bool = False,
    worktree: bool = False,
    scan_scope: dict | None = None,
) -> dict[str, Any]:
    """Run every local audit lane unless explicitly restricted to static checks.

    This is intentionally an honest first verdict: static evidence can block a
    workspace, but a clean result remains incomplete until the project supplies
    applicable runtime/test evidence.
    """
    _validate_scan_profile(
        worker_config, deep, source_partition, oracle_options, worktree
    )
    from .review_audits import _validate_source_file_limit

    finish = _finish_file_policy if max_files is None else None
    max_files = _validate_source_file_limit(max_files)
    workspace = Path(root).resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    from .ops_telemetry import _measure_phase

    file_inputs = []
    with _measure_phase("source_inventory"):
        supporting = (scan_scope or {}).get("supporting_inputs", {})
        inventory = _workspace_inventory(
            workspace,
            policy=file_inputs,
            **({"supporting_inputs": supporting} if supporting else {}),
        )
    oracle_options = _validated_oracle_options(
        oracle_options, int(inventory.get("file_types", {}).get("python", 0))
    )
    preview = _start_polyglot(
        workspace, inventory, file_inputs, max_files, source_partition, deep
    )
    from .pytest_collection_audit import advisory_collection_context

    with (
        _measure_phase("source_audit"),
        advisory_collection_context(not oracle_options),
    ):
        static_security, deep_audit, security_error = _scan_security_and_deep_audit(
            workspace,
            inventory,
            deep,
            worker_config,
            oracle_options,
            max_files,
            source_partition,
        )
    static_security = _identify_scan_findings(static_security, deep_audit, workspace)
    state, verdict = _repo_scan_state(deep_audit, static_security, deep, inventory)
    result = {
        "schema": "factory.repo-scan.v1",
        "state": state,
        "verdict": verdict,
        "assessment": inventory,
        "static_security": static_security,
        "deep_audit": deep_audit,
        "evidence_limits": [
            "Inventory and Python AST findings are local observations, not runtime coverage or certification.",
            "The default scan runs all applicable local audit lanes and discovers authorized workspace workers; --static-only explicitly restricts the scope. Every unmeasured lane remains visible.",
            "Tenant-read guidance follows a potential ORM read and asks whether tenant scope applies; framework imports alone are not a tenant contract.",
            "Tests, dependency analysis, runtime behavior, and deployment behavior require explicit project evidence and are not inferred.",
            "Deep orchestration is not a penetration test, runtime certification, or release approval.",
        ],
        "next_actions": _repo_scan_next_actions(deep_audit, static_security),
    }
    _bind_scan_scope(
        result,
        workspace,
        scan_scope,
        bind_static_scope and not deep and not source_partition,
    )
    _bind_file_policy(
        workspace,
        result,
        file_inputs,
        max_files,
        source_partition,
        finish,
        _inventory_policy,
    )
    security_error = _finish_polyglot(
        workspace, result, file_inputs, preview, supporting, security_error
    )
    _bind_local_inputs(result, source_partition)
    if worktree:
        result["worktree"] = {
            "state": "UNCOMMITTED",
            "policy_sha256": result["file_policy"]["digest"],
            "release_approval": False,
        }
        result["evidence_limits"].insert(
            0, "Working files only. No commit binding or release approval."
        )
    return _seal_repo_scan_result(result, security_error, source_partition, file_inputs)


FIRST_PROOF_ORIGINAL = "    return subtotal >= 50"
FIRST_PROOF_MUTATION = "    return False"
FIRST_PROOF_ASSERTION = "assert isinstance(free_shipping(60), bool)"
FIRST_PROOF_STRONG_ASSERTION = "assert free_shipping(60) is True"
FIRST_PROOF_DEMO_HEADLINE = "BUILT-IN SAMPLE, not your code"
_FIRST_PROOF_DEMO_POSITIVE = (
    f"def free_shipping(subtotal):\n{FIRST_PROOF_ORIGINAL}\n"
    f"{FIRST_PROOF_ASSERTION}\n{FIRST_PROOF_STRONG_ASSERTION}"
)


def run_first_proof(
    root: Path, *, out_dir: Path | None = None, observed_at: datetime | None = None
) -> dict[str, Any]:
    """Run an explicit sandbox proof that demonstrates a hollow negative check."""
    workspace = Path(root).resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    instant = _utc(observed_at)
    run_id = instant.strftime("first-proof-%Y%m%dT%H%M%SZ")
    destination = _workspace_path(
        workspace, out_dir or Path(".factory/adoption/first-proof") / run_id
    )
    destination.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema": "factory.e2e_proof_manifest.v1",
        "id": run_id,
        "approval": {
            "state": "approved",
            "approved_by": "factoryline-bundled-sample-policy",
        },
        "working_directory": ".",
        "timeout_seconds": 30,
        "network_egress": "not_granted",
        "positive": {
            "argv": [
                sys.executable,
                "-I",
                "-c",
                _FIRST_PROOF_DEMO_POSITIVE,
            ]
        },
        "negative": {
            "argv": [
                sys.executable,
                "-I",
                "-c",
                (
                    f"def free_shipping(subtotal):\n{FIRST_PROOF_MUTATION}\n"
                    f"{FIRST_PROOF_ASSERTION}\n"
                    f"try:\n    {FIRST_PROOF_STRONG_ASSERTION}\n"
                    "except AssertionError:\n    pass\n"
                    "else:\n    raise RuntimeError('The strong test should fail')"
                ),
            ]
        },
        "artifact_paths": [],
    }
    manifest_path = destination / "first-proof.manifest.json"
    _atomic_json(manifest_path, manifest)
    proof = verify_e2e_proof(workspace, manifest_path, parallel=True)
    if proof["marker"] != "HOLLOW_E2E_TEST":
        raise AdoptionError(
            "E_FIRST_PROOF_UNEXPECTED",
            "sandbox first proof did not detect the deliberately hollow check",
        )
    proof_artifacts = write_e2e_proof_artifacts(proof, destination / "evidence")
    card_artifacts = write_proof_card(proof, destination / "share")
    for milestone in (
        "first_proof_completed",
        "proof_receipt_saved",
        "proof_card_saved",
    ):
        evidence = (
            proof["receipt_sha256"]
            if milestone != "proof_card_saved"
            else card_artifacts["card"]["card_sha256"]
        )
        record_adoption_event(
            workspace, milestone, evidence_sha256=evidence, observed_at=instant
        )
    assessment = _workspace_inventory(workspace)
    core = {
        "schema": FIRST_PROOF_SCHEMA,
        "observed_at": _iso(instant),
        "demo": True,
        "marker": "HOLLOW_TEST_DETECTED",
        "assessment": assessment,
        "proof_receipt_sha256": proof["receipt_sha256"],
        "proof_card_sha256": card_artifacts["card"]["card_sha256"],
        "scope_limits": [
            "The sandbox demonstration is separate from the bounded workspace inventory; it does not execute or certify the caller's project.",
            "The inventory records only relative file names and byte sizes. It is not a source, runtime, dependency, or security assessment.",
            "The generated Proof Card omits commands, paths, repository name, prompts, logs, and user identity.",
            "No network, approval, merge, release, publication, deployment, signing, credential, connector, or message authority is granted.",
        ],
    }
    activation = {**core, "receipt_sha256": _sha(core)}
    activation_path = _atomic_json(destination / "activation.json", activation)
    return {
        "activation": activation,
        "activation_path": str(activation_path),
        "proof": {key: value for key, value in proof.items() if key != "_captures"},
        "proof_artifacts": proof_artifacts,
        "proof_card": card_artifacts,
        "adoption_status": adoption_status(workspace),
    }


# --- First proof on the caller's own pytest tests (`factory first-proof --mine`) ---
#
# Picks a test that calls a function defined in the caller's repository and runs it
# once on an unchanged copy while recording which lines of that function execute.
# It then breaks one executed line (comparison flip, and/or swap, or return None) in
# a second copy and runs the same test on both copies through the E2E proof gate. A
# test that runs the changed line and still passes does not check what that line
# does. The caller's files are never modified; both copies are deleted afterwards.

FIRST_PROOF_MAX_TEST_FILES = 400
FIRST_PROOF_MAX_CANDIDATES = 40
FIRST_PROOF_MAX_TRIES = 5
FIRST_PROOF_RUN_TIMEOUT_SECONDS = 60
FIRST_PROOF_SEARCH_BUDGET_SECONDS = 30
FIRST_PROOF_NOT_LOADED_EXIT = 86
FIRST_PROOF_RUNNER = r"""
import json, os, sys
copy, base, nodeid, module_rel, marker, mode = sys.argv[1:7]
target = os.path.realpath(os.path.join(copy, module_rel))
copy = os.path.join(copy, base)
os.chdir(copy)
for extra in (os.path.join(copy, "src"), copy):
    if os.path.isdir(extra):
        sys.path.insert(0, extra)
# Same-size mutants may share a filesystem timestamp. Never cache a trial.
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
try:
    import pytest
except ImportError:
    sys.exit(3)
seen = {"loaded": False}
lines = set()
known = {}
def _local(frame, event, arg):
    if event == "line":
        lines.add(frame.f_lineno)
    return _local
def _trace(frame, event, arg):
    name = frame.f_code.co_filename
    if name not in known:
        known[name] = os.path.realpath(name) == target
    if not known[name]:
        return None
    lines.add(frame.f_lineno)
    return _local
def _scan():
    if seen["loaded"]:
        return
    paths = [getattr(mod, "__file__", None) for mod in list(sys.modules.values())]
    # The usual import uses the exact absolute path. Confirm it once before
    # resolving every dependency. Keep the fallback for aliases and symlinks.
    if any(type(path) is str and path == target for path in paths):
        if os.path.realpath(target) == target:
            seen["loaded"] = True
            return
    seen["loaded"] = any(path and os.path.realpath(path) == target for path in paths)
class _Check:
    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_makereport(self, item, call):
        if call.when == "call" and call.excinfo:
            seen["assertion_failed"] = (
                call.excinfo.errisinstance(AssertionError)
                and os.path.realpath(call.excinfo.traceback[-1].path) == os.path.realpath(item.path)
            )
    def pytest_sessionfinish(self, session, exitstatus):
        _scan()
    def pytest_collection_finish(self, session):
        _scan()
        if mode == "trace":
            import threading
            threading.settrace(_trace)
            sys.settrace(_trace)
code = int(pytest.main([nodeid, "-q", "-x", "-p", "no:cacheprovider", "-p", "no:langsmith_plugin", "-p", "no:pytest_anchorpy", "-p", "no:faker", "-p", "no:typeguard", "-p", "no:pytest_cov", "--rootdir", copy], plugins=[_Check()]))
sys.settrace(None)
with open(marker, "w", encoding="utf-8") as handle:
    json.dump({**seen, "loaded": seen["loaded"] or bool(lines), "exit": code, "lines": sorted(lines)}, handle)
sys.exit(code if seen["loaded"] or code != 0 else 86)
"""


def _changed_test_hints(changed):
    changed_tests = set()
    stems = set()
    for name in changed or ():
        if not name.endswith(".py"):
            continue
        path = Path(name)
        if path.name.startswith("test_") or path.name.endswith("_test.py"):
            changed_tests.add(name)
        else:
            stems.add(path.stem)
    return changed_tests, stems


def _first_proof_inventory(root: Path, test=None, *, sources=None, changed=None):
    """Count test-name hints and retain only bounded Python inputs for this invocation."""
    files, preferred, counts, errors = [], [], Counter(), Counter()
    changed_tests, stems = _changed_test_hints(changed)
    selected = test.split("::", 1)[0] if test else None
    total = 0
    for folder, dirs, names in os.walk(
        root, onerror=lambda _: errors.update(["unreadable"])
    ):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in FIRST_PROOF_SKIP_DIRS and d not in {"target", ".build"}
        )
        if sources is not None:
            from .deep_audit_io import LANGUAGE_BY_SUFFIX

            sources.update(
                LANGUAGE_BY_SUFFIX.get(Path(n).suffix.lower()) for n in names
            )
        folder_name = os.path.basename(folder)
        for name in sorted(names):
            if name.endswith(".py") and (
                name.startswith("test_") or name.endswith("_test.py")
            ):
                path = Path(folder) / name
                if selected and path.relative_to(root).as_posix() != selected:
                    continue
                total += 1
                if (
                    changed
                    and (
                        path.relative_to(root).as_posix() in changed_tests
                        or path.stem.removeprefix("test_").removesuffix("_test")
                        in stems
                    )
                    and len(preferred) < FIRST_PROOF_MAX_TEST_FILES
                ):
                    preferred.append(path)
                elif len(files) < FIRST_PROOF_MAX_TEST_FILES:
                    files.append(path)
            elif language := proof_test_language(name, folder_name):
                counts[language] += 1
    files = (preferred + files)[:FIRST_PROOF_MAX_TEST_FILES]
    return files, {
        "python_test_files": len(files),
        "omitted_python_files": total - len(files),
        "unreadable_directories": errors["unreadable"],
        "other_language_test_files": dict(sorted(counts.items())),
    }


def _first_proof_bases(root: Path, test_path: Path) -> list[Path]:
    """Import roots pytest would plausibly use: the test's folders upward, then root."""
    bases: list[Path] = []
    folder = test_path.parent
    while True:
        bases.extend((folder, folder / "src"))
        if folder == root or root not in folder.parents:
            return bases
        folder = folder.parent


def _first_proof_resolve_module(
    bases: list[Path], dotted: str, cache: dict | None = None
) -> tuple[Path, Path] | None:
    """Test files share most imports, so one run looks each path up once."""
    known = {} if cache is None else cache.setdefault("first-proof-paths", {})
    parts = dotted.split(".")
    for base in bases:
        for path in (
            base.joinpath(*parts).with_suffix(".py"),
            base.joinpath(*parts, "__init__.py"),
        ):
            if path not in known:
                known[path] = path.is_file()
            if known[path]:
                return (
                    path,
                    base.parent
                    if base.name == "src" and base.parent in bases
                    else base,
                )
    return None


def _import_records(tree: Any) -> list[list[Any]]:
    """Top-level absolute imports as plain data: (bound name, imported name) pairs."""
    records: list[list[Any]] = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            pairs = [[a.asname or a.name, a.name] for a in node.names]
            records.append(["from", node.module, pairs])
        elif isinstance(node, ast.Import):
            pairs = [[a.name, a.asname or a.name] for a in node.names]
            records.append(["import", pairs])
    return records


def _resolve_imports(
    records: list[list[Any]], root: Path, test_path: Path, cache: dict | None = None
) -> dict[str, tuple[Path, str, Path]]:
    """Map names a test can call to (module file, function, import root)."""
    bases = _first_proof_bases(root, test_path)
    names: dict[str, tuple[Path, str, Path]] = {}
    for record in records:
        if record[0] == "from":
            found = _first_proof_resolve_module(bases, record[1], cache)
            for bound, name in record[2] if found else []:
                names[bound] = (found[0], name, found[1])
            continue
        for dotted, bound in record[1]:
            found = _first_proof_resolve_module(bases, dotted, cache)
            if found is not None:
                names[bound + ".*"] = (found[0], "*", found[1])
    return names


def _call_records(test: Any) -> list[list[str]]:
    """Each distinct call a test makes, in ``ast.walk`` order.

    Dropping a repeat cannot change First Proof's pick: a call rejected once is
    rejected again, and the first accepted call ends the search.
    """
    records: list[list[str]] = []
    seen: set[tuple[str, ...]] = set()
    for node in ast.walk(test):
        func = node.func if isinstance(node, ast.Call) else None
        if isinstance(func, ast.Name):
            record = ["n", func.id]
        elif isinstance(func, ast.Attribute):
            record = ["a", ast.unparse(func.value) + ".*", func.attr]
        else:
            continue
        if tuple(record) not in seen:
            seen.add(tuple(record))
            records.append(record)
    return records


def _record_target(record: list[str], names: dict) -> tuple[Path, str, Path] | None:
    if record[0] == "n":
        return names.get(record[1])
    owner = names.get(record[1])
    return (owner[0], record[2], owner[2]) if owner else None


def _test_file_facts(data: bytes) -> dict[str, Any] | None:
    """Imports and tests of one test file, derived from its bytes alone."""
    try:
        text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        tree = ast.parse(text)
    except (SyntaxError, UnicodeDecodeError, ValueError):
        return None
    tests = [
        [name, _first_proof_asserts(test), _call_records(test)]
        for name, test in _first_proof_tests(tree)
    ]
    return {"imports": _import_records(tree), "tests": tests}


def _proof_test_facts(test_path: Path, cache: dict) -> dict[str, Any] | None:
    return _proof_facts(test_path, "test", _test_file_facts, cache)


def _proof_function_span(module: Path, name: str, cache: dict) -> list[int] | None:
    """First and last line of a breakable top-level function, or None.

    The answer comes from ``_first_proof_function`` once per module content and
    is kept in the content cache, so later runs skip parsing the module.
    """
    spans = _proof_facts(module, "module", lambda _data: {}, cache)
    if spans is None:
        return None
    if name not in spans:
        target = _first_proof_function(module, name, cache)
        func = target[0] if target else None
        spans[name] = func and [func.lineno, func.end_lineno or func.lineno]
        digest = cache.get(("first-proof-digest", "module", module))
        cache.setdefault(_CACHE_DIRTY, {})[digest] = spans
    return spans[name]


FIRST_PROOF_CACHE_ENV = "FACTORY_FIRST_PROOF_CACHE"
FIRST_PROOF_CACHE_MAX_BYTES = 64 * 1024 * 1024
FIRST_PROOF_CACHE_ENTRY_MAX_BYTES = 2 * 1024 * 1024
_CACHE_DIRTY = "first-proof-cache-dirty"


def _proof_cache_dir() -> Path | None:
    """Per-user folder of content-keyed First Proof facts; None when turned off."""
    setting = os.environ.get(FIRST_PROOF_CACHE_ENV, "").strip()
    if setting.lower() in {"0", "off", "false", "no"}:
        return None
    return Path(setting) if setting else user_cache_path().parent / "first-proof"


def _proof_cache_salt(cache: dict) -> bytes:
    """Facts follow the code that derives them: an edit to it starts afresh."""
    if "first-proof-salt" not in cache:
        here = Path(__file__)
        digest = sha256()
        for path in (here, here.with_name("e2e_proof.py")):
            digest.update(path.read_bytes())
        cache["first-proof-salt"] = digest.digest()
    return cache["first-proof-salt"]


def _proof_facts(path: Path, kind: str, build, cache: dict) -> Any:
    """Facts derived from one file's bytes: from memory, the disk cache or ``build``."""
    key = ("first-proof-facts", kind, path)
    if key not in cache:
        cache[key] = _proof_facts_load(path, kind, build, cache)
    return cache[key]


def _proof_facts_load(path: Path, kind: str, build, cache: dict) -> Any:
    try:
        data = None if path.is_symlink() else path.read_bytes()
    except OSError:
        data = None
    if data is None:
        return None
    seed = _proof_cache_salt(cache) + kind.encode() + b"\0" + data
    digest = sha256(seed).hexdigest()
    cache[("first-proof-digest", kind, path)] = digest
    stored = _proof_cache_read(digest)
    if stored is not None:
        return stored["facts"]
    facts = build(data)
    cache.setdefault(_CACHE_DIRTY, {})[digest] = facts
    return facts


def _proof_cache_read(digest: str) -> dict[str, Any] | None:
    folder = _proof_cache_dir()
    if folder is None:
        return None
    try:
        stored = json.loads((folder / f"{digest}.json").read_bytes())
    except (OSError, ValueError):
        return None
    valid = isinstance(stored, dict) and stored.get("digest") == digest
    return stored if valid and "facts" in stored else None


def _proof_cache_flush(cache: dict) -> None:
    """Write new facts atomically, then keep the folder within its byte budget."""
    dirty = cache.pop(_CACHE_DIRTY, {})
    folder = _proof_cache_dir()
    if not dirty or folder is None:
        return
    try:
        folder.mkdir(parents=True, exist_ok=True)
        for digest, facts in dirty.items():
            body = json.dumps({"digest": digest, "facts": facts}, separators=(",", ":"))
            if len(body) <= FIRST_PROOF_CACHE_ENTRY_MAX_BYTES:
                temp = folder / f".{digest}.{os.getpid()}.tmp"
                temp.write_text(body, encoding="utf-8")
                os.replace(temp, folder / f"{digest}.json")
        _proof_cache_prune(folder)
    except OSError:
        return


def _proof_cache_prune(folder: Path) -> None:
    """Drop the oldest entries once the folder passes its byte budget."""
    entries = sorted(
        (entry.stat().st_mtime, entry.stat().st_size, entry.path)
        for entry in os.scandir(folder)
        if entry.is_file()
    )
    total = sum(size for _mtime, size, _path in entries)
    if total <= FIRST_PROOF_CACHE_MAX_BYTES:
        return
    for _mtime, size, path in entries:
        if total <= FIRST_PROOF_CACHE_MAX_BYTES * 3 // 4:
            return
        os.remove(path)
        total -= size


def _first_proof_asserts(test: Any) -> bool:
    """A bare assert, or a unittest-style self.assert*/pytest.raises call."""
    for node in ast.walk(test):
        if isinstance(node, ast.Assert):
            return True
        func = node.func if isinstance(node, ast.Call) else None
        if isinstance(func, ast.Attribute) and (
            func.attr.startswith("assert") or func.attr == "raises"
        ):
            return True
    return False


def _first_proof_is_test_class(node: Any) -> bool:
    if not isinstance(node, ast.ClassDef):
        return False
    bases = {ast.unparse(base).rsplit(".", 1)[-1] for base in node.bases}
    return node.name.startswith("Test") or any(b.endswith("TestCase") for b in bases)


def _first_proof_tests(tree: Any) -> list[tuple[str, Any]]:
    tests: list[tuple[str, Any]] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test"):
            tests.append((node.name, node))
        elif _first_proof_is_test_class(node):
            tests.extend(
                (f"{node.name}::{item.name}", item)
                for item in node.body
                if isinstance(item, ast.FunctionDef) and item.name.startswith("test")
            )
    return tests


def _proof_targets(calls, names, seen, keep_repeat):
    """Prefer new targets, retaining one fallback for a distinct test node."""
    repeat = None
    for record in calls:
        target = _record_target(record, names)
        if target is None:
            continue
        if target[:2] not in seen:
            yield target, False
        elif keep_repeat and repeat is None:
            repeat = target
    if repeat:
        yield repeat, True


def _first_proof_test_candidates(
    root: Path,
    test_path: Path,
    cache: dict[Path, Any],
    seen: set[tuple[Path, str]],
    repeats: list[dict[str, Any]],
    wanted=None,
    changed=None,
) -> list[dict[str, Any]]:
    facts = _proof_test_facts(test_path, cache)
    if facts is None:
        return []
    names = _resolve_imports(facts["imports"], root, test_path, cache)
    if changed is not None:
        names = _changed_imports(root, names, changed)
    if not names:
        return []
    rel = test_path.relative_to(root).as_posix()
    own = test_path.resolve()
    out = []
    for test_name, asserts, calls in facts["tests"]:
        if wanted and not _first_proof_matches(f"{rel}::{test_name}", wanted):
            continue
        for target, repeated in _proof_targets(
            calls, names, seen, len(repeats) < FIRST_PROOF_MAX_CANDIDATES
        ):
            module, func_name, base = target
            if module.resolve() == own:
                continue
            scope = _proof_function_scope(root, module, func_name, cache, changed)
            if scope is None:
                continue
            seen.add((module, func_name))
            bucket = repeats if repeated else out
            bucket.append(
                {
                    "nodeid": f"{rel}::{test_name}",
                    "base": base.relative_to(root).as_posix(),
                    "nodeid_in_base": test_path.relative_to(base).as_posix()
                    + "::"
                    + test_name,
                    **scope,
                    "function": func_name,
                    "asserts": asserts,
                }
            )
            break
    return out


FIRST_PROOF_RISK_WORDS = (
    "auth",
    "login",
    "password",
    "token",
    "permission",
    "role",
    "admin",
    "access",
    "allow",
    "deny",
    "verify",
    "valid",
    "secret",
    "pay",
    "price",
    "amount",
    "total",
    "discount",
    "refund",
    "balance",
    "charge",
    "fee",
    "tax",
    "invoice",
    "billing",
)


def _first_proof_rank(candidate: dict[str, Any]) -> tuple[int, int]:
    """Tests without assertions first, then functions that guard money or access."""
    words = f"{candidate['function']} {candidate['module_file']}".lower()
    risky = any(word in words for word in FIRST_PROOF_RISK_WORDS)
    return (1 if candidate.get("asserts", True) else 0, 0 if risky else 1)


def find_first_proof_candidates(root: Path) -> list[dict[str, Any]]:
    """List bounded pytest candidates, ranked after selecting the requested scope."""
    return _proof_selection(Path(root).resolve())[0]


def _proof_selection(root, changed=None, test=None):
    files, survey = _first_proof_inventory(root, test, changed=changed)
    cache, seen, out, repeats = {}, set(), [], []
    for path in files:
        candidates = _first_proof_test_candidates(
            root, path, cache, seen, repeats, test, changed
        )
        out.extend(candidates)
        if len(out) >= FIRST_PROOF_MAX_CANDIDATES:
            break
    if not out:
        _survey_reasons(root, files, survey, cache)
    _proof_cache_flush(cache)
    primary = sorted(out[:FIRST_PROOF_MAX_CANDIDATES], key=_first_proof_rank)
    remaining = FIRST_PROOF_MAX_CANDIDATES - len(primary)
    primary.extend(sorted(repeats, key=_first_proof_rank)[:remaining])
    return primary, survey


def _first_proof_matches(nodeid: str, wanted: str) -> bool:
    """A full node id, a test file, or file::name where name may sit inside a class."""
    if nodeid == wanted or nodeid.startswith(wanted + "::"):
        return True
    path, _, name = wanted.partition("::")
    return (
        bool(name) and nodeid.startswith(path + "::") and nodeid.endswith("::" + name)
    )


def first_proof_survey(
    root: Path, *, include_sources: bool = False, inspect_tests: bool = True
) -> dict[str, Any]:
    """Report bounded Python discovery and non-executing test filename hints."""
    root = Path(root).resolve()
    sources = Counter() if include_sources else None
    files, survey = _first_proof_inventory(root, sources=sources)
    if sources is not None:
        survey["source_hints"] = {
            lang: count
            for lang, count in sources.items()
            if lang
            not in (None, "configuration", "data", "dependency", "document-code")
        }
    if inspect_tests:
        _survey_reasons(root, files, survey, {})
    return survey


def _survey_reasons(root, files, survey, cache):
    reasons = Counter(
        reason
        for path in files
        for reason in _first_proof_skip_reasons(root, path, cache)
    )
    survey.update(
        python_tests=sum(reasons.values()),
        no_repo_function_call=reasons["no_repo_function_call"],
        function_not_breakable=reasons["function_not_breakable"],
        unreadable_python_files=sum(
            cache.get(("first-proof-facts", "test", path)) is None for path in files
        ),
    )
    _proof_cache_flush(cache)


def _first_proof_skip_reasons(
    root: Path, test_path: Path, cache: dict[Path, Any]
) -> list[str]:
    """One entry per test in the file: why it would be skipped, or 'usable'."""
    facts = _proof_test_facts(test_path, cache)
    if facts is None:
        return []
    names = _resolve_imports(facts["imports"], root, test_path, cache)
    return [
        _first_proof_skip_reason(
            [hit for record in calls if (hit := _record_target(record, names))], cache
        )
        for _name, _asserts, calls in facts["tests"]
    ]


def _first_proof_skip_reason(calls: list, cache: dict[Path, Any]) -> str:
    if not calls:
        return "no_repo_function_call"
    usable = any(_proof_function_span(m, f, cache) is not None for m, f, _b in calls)
    return "usable" if usable else "function_not_breakable"


def _first_proof_other_tests(root: Path) -> dict[str, int]:
    return _first_proof_inventory(root)[1]["other_language_test_files"]


def first_proof_changed_lines(root: Path, since: str) -> dict[str, set[int]]:
    """Compare the merge base with current tracked bytes, including index edits."""

    def git(*args: str, env: dict[str, str] | None = None):
        return subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotePath=false", *args],
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
            check=False,
            env=env,
        )

    diff_args = _FIRST_PROOF_DIFF_ARGS
    if not since.startswith("-"):
        # One process: git resolves the revision and its merge base itself. An
        # unknown revision fails here at once; only a missing merge base falls
        # back to the slower pinned comparison below.
        fast = git(
            "diff",
            "--merge-base",
            *diff_args,
            since + "^{commit}",
            "--",
            env={**os.environ, "LC_ALL": "C"},
        )
        if fast.returncode == 0:
            return _first_proof_parse_diff(fast.stdout)
        if "merge base" not in fast.stderr.lower():
            raise _first_proof_base_unavailable(since)
    revision = git("rev-parse", "--verify", "--end-of-options", since + "^{commit}")
    if revision.returncode == 0:
        pinned = revision.stdout.strip()
        merge_base = git("merge-base", pinned, "HEAD")
        baseline = merge_base.stdout.strip() if merge_base.returncode == 0 else pinned
        done = git("diff", *diff_args, baseline, "--")
        if done.returncode == 0:
            return _first_proof_parse_diff(done.stdout)
    raise _first_proof_base_unavailable(since)


def _first_proof_base_unavailable(since: str) -> AdoptionError:
    return AdoptionError(
        "E_FIRST_PROOF_BASE_UNAVAILABLE",
        f"git cannot compare with {since}; fetch it first (for example"
        " actions/checkout with fetch-depth: 0)",
    )


_FIRST_PROOF_DIFF_ARGS = (
    "-U0",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--src-prefix=a/",
    "--dst-prefix=b/",
)


def _first_proof_diff_path(header: str) -> str | None:
    name = header.removesuffix("\t")
    if name.startswith('"') and name.endswith('"'):
        raw = name[1:-1].encode("utf-8", errors="surrogateescape")
        name = codecs.escape_decode(raw)[0].decode("utf-8", errors="surrogateescape")
    return name[2:] if name.startswith("b/") else None


def _first_proof_parse_diff(diff: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    path = None
    in_header = True
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            path, in_header = None, True
        elif in_header and line.startswith("+++ "):
            path, in_header = _first_proof_diff_path(line[4:]), False
        elif line.startswith("@@") and path is not None:
            match = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            if match:
                start, count = int(match.group(1)), int(match.group(2) or 1)
                lines = range(start, start + max(count, 1))
                changed.setdefault(path, set()).update(lines)
    return changed


def first_proof_candidates_since(root: Path, since: str) -> list[dict[str, Any]]:
    """Candidates whose function under test overlaps lines this change touched."""
    return _first_proof_candidates_for_lines(
        Path(root).resolve(), first_proof_changed_lines(root, since)
    )


def _first_proof_candidates_for_lines(
    root: Path, changed: dict[str, set[int]]
) -> list[dict[str, Any]]:
    return _proof_selection(root, changed)[0]


def _changed_imports(root, names, changed):
    return {
        name: binding
        for name, binding in names.items()
        if changed.get(binding[0].relative_to(root).as_posix())
    }


def _proof_function_scope(root, module, name, cache, changed):
    """Check the diff before allowing a call to take this test's one candidate slot."""
    bounds = _proof_function_span(module, name, cache)
    if bounds is None:
        return None
    path = module.relative_to(root).as_posix()
    if changed is None:
        return {"module_file": path}
    start, end = bounds
    lines = sorted(n for n in changed[path] if start <= n <= end)
    return {"module_file": path, "changed_lines": lines} if lines else None


def first_proof_python(root: Path, explicit: str | None = None) -> str:
    """Prefer an explicit interpreter, the active virtualenv, the project's, then PATH.

    Skip Code Factory's own environment when it lacks pytest.
    """
    return _first_proof_interpreter(root, explicit)[0]


def _first_proof_interpreter(root: Path, explicit: str | None) -> tuple[str, bool]:
    """Return the selected interpreter and whether it came from PATH."""
    if explicit:
        return explicit, False
    active = os.environ.get("VIRTUAL_ENV", "")
    candidates = (
        [Path(active) / "bin" / "python", Path(active) / "Scripts" / "python.exe"]
        if active
        else []
    )
    for rel in (
        ".venv/bin/python",
        "venv/bin/python",
        ".venv/Scripts/python.exe",
        "venv/Scripts/python.exe",
    ):
        candidates.append(Path(root) / rel)
    for path in candidates:
        if path.is_file() and not _first_proof_own_python(path):
            return str(path), False
    path_interpreter = _first_proof_path_python()
    return path_interpreter or sys.executable, path_interpreter is not None


def _first_proof_own_python(path: Path) -> bool:
    """True for an interpreter in Code Factory's own environment when that lacks pytest.

    A tool environment such as the one uvx creates has no test dependencies; an
    environment where Code Factory was installed next to the project's is usable.
    """
    if not _first_proof_own_lacks_pytest():
        return False
    own = Path(sys.prefix).resolve()
    try:
        folder = Path(path).absolute().parent.resolve()
    except OSError:
        return False
    return own in (folder, folder.parent)


def _first_proof_own_lacks_pytest() -> bool:
    return importlib.util.find_spec("pytest") is None


def _first_proof_path_python() -> str | None:
    """The first PATH python with pytest outside our own environment, else the first one.

    The first python on PATH can be another tool's runtime that lacks pytest.
    """

    found = []
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        for name in ("python3", "python"):
            path = shutil.which(name, path=folder) if folder else None
            if path and path not in found and not _first_proof_own_python(Path(path)):
                found.append(path)
    usable = next((p for p in found[:6] if _first_proof_has_pytest(p)), None)
    return usable or (found[0] if found else None)


def _first_proof_has_pytest(python: str) -> bool:
    try:
        return (
            subprocess.run(
                [python, "-c", "import pytest"], capture_output=True, timeout=10
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


def _first_proof_copy(
    root: Path, dest: Path, *, hardlink: bool = False, exclude: Path | None = None
) -> None:
    _copy_proof_tree(
        root,
        dest,
        hardlink=hardlink,
        exclude=exclude,
        max_bytes=FIRST_PROOF_MAX_COPY_BYTES,
    )


def _first_proof_marker(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _first_proof_argv(
    setup: dict[str, Any],
    candidate: dict[str, Any],
    copy_dir: Path,
    marker: Path,
    mode: str,
) -> list[str]:
    return [
        setup["python"],
        str(setup["runner"]),
        str(copy_dir),
        candidate["base"],
        candidate["nodeid_in_base"],
        candidate["module_file"],
        str(marker),
        mode,
    ]


def _first_proof_trace_outcome(
    facts: dict[str, Any], marker: dict[str, Any] | None
) -> str | None:
    """None when the unchanged test passed with the copied module loaded."""
    if facts["timed_out"]:
        return "timed_out"
    if marker is None:
        return (
            "pytest_missing" if facts["exit_code"] == 3 else "test_failed_on_your_code"
        )
    if marker.get("exit") in {2, 4}:
        return "could_not_load_test"
    if marker.get("exit") != 0:
        return "test_failed_on_your_code"
    return None if marker.get("loaded") else "imports_installed_copy"


def _executed_helper_sites(func, path, cache, executed):
    """Consider executed, direct same-module calls only, in source order."""
    names = {
        call.func.id
        for call in ast.walk(func)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.lineno in executed
        and call.func.id != func.name
    }
    for node in cache[path][1].body:
        if not isinstance(node, ast.FunctionDef) or node.name not in names:
            continue
        match = _first_proof_function(path, node.name, cache)
        if match and match[0] is node:
            yield from (
                (node, site)
                for site in match[1]
                if site["kind"] < 2 and site["line"] in executed
            )


def _first_proof_choose_site(
    setup: dict[str, Any], candidate: dict[str, Any], executed: set[int]
) -> tuple[str, str, str, str, int] | None:
    """Mutate a site on a line the test executed, preferring lines this change touched."""
    path = setup["original"] / candidate["module_file"]
    cache: dict[Path, Any] = {}
    target = _first_proof_function(path, candidate["function"], cache)
    if target is None:
        return None
    func, all_sites = target
    source, _ = cache[path]
    sites = [site for site in all_sites if site["line"] in executed]
    changed = set(candidate.get("changed_lines", ()))
    semantic = [(func, site) for site in sites if site["kind"] < 2]
    if not semantic and sites:
        semantic.extend(_executed_helper_sites(func, path, cache, executed))
    choices = semantic or [(func, site) for site in sites if site["kind"] == 3]
    choices = choices or [(func, site) for site in sites]
    choices.sort(key=lambda choice: choice[1]["line"] not in changed)
    if not choices:
        return None
    owner, site = choices[0]
    return (*first_proof_apply_site(source, owner, site), owner.name, site["line"])


def _mutant_timeout(setup):
    if "deadline" not in setup:
        return FIRST_PROOF_RUN_TIMEOUT_SECONDS
    remaining = int(setup["deadline"] - time.monotonic())
    if remaining < 1:
        raise TimeoutError("Mutant proof budget expired")
    return remaining


def _mutant_diff(root, staged, deadline):
    def git(*args):
        return subprocess.check_output(
            ["git", "--no-pager", *args],
            cwd=root,
            timeout=_mutant_timeout({"deadline": deadline}),
            stderr=subprocess.DEVNULL,
        ).decode("utf-8")

    if Path(git("rev-parse", "--show-toplevel").strip()).resolve() != root:
        raise ValueError("Expected repository root")
    scope = "--cached" if staged else "HEAD"
    diff = git(
        "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "-U0", scope, "--"
    )
    changed = _first_proof_parse_diff(diff)
    paths = git("diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", scope)
    if set(paths.split("\0")[:-1]) != changed.keys():
        raise ValueError("Deleted, binary, or omitted changes in proof scope")
    if staged:
        _mutant_staged_inventory(git, root)
    return changed, diff


def _mutant_staged_inventory(git, root):
    if git("diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z"):
        raise ValueError("Stage or restore all unstaged edits before testing")
    if git("ls-files", "--others", "--exclude-standard", "-z"):
        raise ValueError("Untracked files would enter the staged test snapshot")
    for entry in git("ls-files", "--stage", "-z").split("\0")[:-1]:
        header, path = entry.split("\t", 1)
        mode, _, stage = header.split()
        if mode not in {"100644", "100755"} or stage != "0":
            raise ValueError("Unsupported staged file mode or unresolved conflict")
        if not (root / path).is_file() or set(Path(path).parts) & FIRST_PROOF_SKIP_DIRS:
            raise ValueError("Staged path missing from proof snapshot")


def _mutant_snapshot(root, request, deadline):
    digest = sha256(_proof_cache_salt({}))
    digest.update(repr((str(root), request)).encode())
    total = 0
    for folder, dirs, names in os.walk(root, onerror=_mutant_walk_error):
        _mutant_timeout({"deadline": deadline})
        dirs[:] = sorted(set(dirs) - FIRST_PROOF_SKIP_DIRS)
        for name in sorted(names):
            if name.endswith(".pyc"):
                continue
            path = Path(folder) / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("Unsupported file in proof scope")
            total += path.stat().st_size
            if total > FIRST_PROOF_MAX_COPY_BYTES:
                raise ValueError("Proof scope exceeds First Proof copy budget")
            digest.update(
                repr(
                    (
                        path.relative_to(root).as_posix(),
                        sha256(path.read_bytes()).hexdigest(),
                    )
                ).encode()
            )
    return digest.hexdigest()


def _mutant_runner_identity(changed):
    if any(
        path.endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"))
        for path in changed
    ):
        executable = shutil.which("node")
        if not executable:
            raise ValueError("Node runner unavailable")
        path = Path(executable).resolve()
        return ("node_test", str(path), path.stat().st_size, path.stat().st_mtime_ns)
    return ("pytest", sys.executable, sys.version, version("pytest"))


def _mutant_cached_result(digest, runner, limit):
    entry = _proof_cache_read(digest)
    if not entry:
        return None
    packet = entry["facts"]
    if not isinstance(packet, dict) or not isinstance(packet.get("result"), dict):
        raise ValueError("Malformed mutant proof cache")
    result = packet["result"]
    if packet.get("sha256") != _sha([digest, result]):
        raise ValueError("Mutant evidence digest mismatch")
    _mutant_validate(result, runner, limit)
    return result


def _mutant_validate(result, runner, limit):
    tested, killed, survived = (
        result.get(key)
        for key in ("mutants_tested", "mutants_killed", "mutants_survived")
    )
    if any(
        type(value) is not int or not 0 <= value <= limit
        for value in (tested, killed, survived)
    ):
        raise ValueError("Invalid mutant evidence counters")
    rows = result.get("surviving_mutants")
    if (
        not isinstance(rows, list)
        or len(rows) != survived
        or tested != killed + survived
    ):
        raise ValueError("Inconsistent mutant evidence counters")
    if result.get("runner") != runner:
        raise ValueError("Mutant proof runner mismatch")
    status = result.get("status")
    uncovered = result.get("uncovered_functions")
    if (
        status == "UNCOVERED_CHANGED_FUNCTION"
        and isinstance(uncovered, list)
        and uncovered
    ):
        return
    expected = "SURVIVING_MUTANTS" if survived else "PROVEN"
    if status != expected or not tested or uncovered:
        raise ValueError("Invalid mutant evidence status")


def _mutant_walk_error(error):
    raise error


def _mutant_tests(root, changed, candidates):
    from .import_context import import_source_choices

    direct = _first_proof_candidates_for_lines(root, changed)
    tests = {row["nodeid"]: row for row in direct}
    files, survey = _first_proof_inventory(root, changed=changed)
    if survey["omitted_python_files"] or survey["unreadable_directories"]:
        raise ValueError("Incomplete test inventory")
    for path in files:
        rel = path.relative_to(root).as_posix()
        if not rel.startswith("tests/test_"):
            continue
        if _mutant_importer(root, path, changed, import_source_choices):
            tests.setdefault(rel, {"base": ".", "nodeid_in_base": rel, "nodeid": rel})
    for test in candidates:
        path = test.split("::", 1)[0]
        if (
            not re.fullmatch(r"[\w./-]+\.py(?:::\w+)*", test)
            or not (root / path).resolve().is_relative_to(root)
            or not (root / path).is_file()
        ):
            raise ValueError("Expected a local pytest file or node id")
        tests.setdefault(test, {"base": ".", "nodeid_in_base": test, "nodeid": test})
    return tests


def _mutant_importer(root, path, changed, choices):
    for node in ast.walk(ast.parse(path.read_bytes())):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for alias in node.names:
            module = alias.name if isinstance(node, ast.Import) else node.module
            for source, _ in choices(root, path, node, module, alias.name):
                if (
                    source.is_relative_to(root)
                    and source.relative_to(root).as_posix() in changed
                ):
                    return True
    return False


def _mutant_sources(root, changed):
    cache = {}
    for path, lines in changed.items():
        tree = ast.parse((root / path).read_bytes())
        pending = set(lines)
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            touched = lines.intersection(range(node.lineno, node.end_lineno + 1))
            if not touched:
                continue
            target = _first_proof_function(root / path, node.name, cache)
            if not target or target[0].lineno != node.lineno:
                raise ValueError(f"Unsupported mutation target {path}:{node.name}")
            func, sites = target
            pending -= touched
            yield path, func, [site for site in sites if site["kind"] != 2]
        if pending:
            raise ValueError(f"Changed lines outside supported functions in {path}")


def _mutant_trial(dest, setup, candidate, index, mutated):
    target = setup["broken"] / candidate["module_file"]
    original = target.read_bytes()
    target.write_text(mutated, encoding="utf-8")
    try:
        result, _ = _first_proof_pair(dest, dest, setup, index, candidate)
    finally:
        target.write_bytes(original)
    if result["outcome"] not in {"caught", "hollow"}:
        raise ValueError(result["outcome"])
    return result["outcome"] == "caught"


def _mutant_row(path, func, site, before, after, tests):
    line = site["line"]
    node = list(ast.walk(func))[site["index"]]
    membership = isinstance(node, ast.Compare) and isinstance(
        node.ops[0], (ast.In, ast.NotIn)
    )
    identity = (path, func.name, line, site["index"], before, after)
    return {
        "mutant_id": "mut_" + sha256(repr(identity).encode()).hexdigest()[:16],
        "file": path,
        "function": func.name,
        "line": line,
        "operator": "invert_membership"
        if membership
        else ("flip_comparison", "flip_boolean", "return_none", "change_return")[
            site["kind"]
        ],
        "original_code": before,
        "mutated_code": after,
        "tests_executed_and_still_passed": sorted(tests),
        "action_hint": "Assert both membership outcomes."
        if membership
        else "Assert the changed expression's observable result.",
        "priority": "HIGH" if site["kind"] < 2 else "MEDIUM",
    }


def _mutant_coverage(root, dest, setup, path, tests):
    coverage = {}
    for test, candidate in tests.items():
        if candidate.get("module_file", path) != path:
            continue
        candidate = {**candidate, "module_file": path}
        outcome, lines = _first_proof_trace(root, dest, setup, len(coverage), candidate)
        if outcome and outcome != "function_not_exercised":
            raise ValueError(outcome)
        coverage[test] = (candidate, lines)
    return coverage


def _mutant_run(root, dest, setup, changed, tests, limit, result):
    coverage = {}
    uncovered = []
    for path, func, sites in _mutant_sources(setup["original"], changed):
        if path not in coverage:
            coverage[path] = _mutant_coverage(root, dest, setup, path, tests)
        traces = coverage[path]
        touched = changed[path] & set(range(func.lineno, func.end_lineno + 1))
        executed = set().union(*(lines for _, lines in traces.values()))
        if not touched & executed or touched - executed - {func.lineno}:
            uncovered.append(f"{path}:{func.name}")
            continue
        selected = [site for site in sites if site["line"] in executed]
        if not selected or any(
            site["line"] not in executed for site in sites if site["line"] in touched
        ):
            raise ValueError(f"No executed semantic mutation in {path}:{func.name}")
        for site in selected:
            if result["mutants_tested"] >= limit:
                raise ValueError(
                    "Mutation budget exhausted before all sites were proven"
                )
            _mutant_site(dest, setup, result, path, func, site, traces)
    if uncovered:
        result.update(
            status="UNCOVERED_CHANGED_FUNCTION", uncovered_functions=uncovered
        )
    elif not result["mutants_tested"]:
        raise ValueError("No changed Python functions")
    elif result["mutants_survived"]:
        result["status"] = "SURVIVING_MUTANTS"
    else:
        result["status"] = "PROVEN"


def _mutant_site(dest, setup, result, path, func, site, traces):
    source = (setup["original"] / path).read_text(encoding="utf-8")
    before, after, mutated = first_proof_apply_site(source, func, site)
    passed = []
    for test, (candidate, lines) in traces.items():
        if site["line"] not in lines:
            continue
        index = result["mutants_tested"] * len(traces) + len(passed)
        if _mutant_trial(dest, setup, candidate, index, mutated):
            result["mutants_killed"] += 1
            break
        passed.append(test)
    else:
        result["mutants_survived"] += 1
        result["surviving_mutants"].append(
            _mutant_row(path, func, site, before, after, passed)
        )
    result["mutants_tested"] += 1


def _mutant_python(root, changed, limit, deadline, candidates, result):
    tests = _mutant_tests(root, changed, candidates)
    with TemporaryDirectory(prefix="factory-mutant-") as temp:
        dest = Path(temp)
        setup = {
            "python": sys.executable,
            "runner": dest / "first_proof_runner.py",
            "run_id": "mutant-proof",
            "original": dest / "original",
            "broken": dest / "broken",
            "deadline": deadline,
        }
        setup["runner"].write_text(FIRST_PROOF_RUNNER, encoding="utf-8")
        _first_proof_copy(root, setup["original"])
        _first_proof_copy(setup["original"], setup["broken"])
        _mutant_run(root, dest, setup, changed, tests, limit, result)


def _mutant_dispatch(root, changed, limit, deadline, candidates, result):
    node = {
        path: lines
        for path, lines in changed.items()
        if path.endswith((".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx"))
    }
    python = {path: lines for path, lines in changed.items() if path.endswith(".py")}
    if changed.keys() - node.keys() - python.keys():
        raise ValueError("Unsupported changed file type")
    for path in python:
        ast.parse((root / path).read_bytes())
    node = {
        path: lines
        for path, lines in node.items()
        if not Path(path).stem.endswith((".test", ".spec"))
    }
    explicit = {test.partition("::")[0] for test in candidates}
    python = {
        path: lines
        for path, lines in python.items()
        if "tests" not in Path(path).parts
        and not Path(path).name.startswith("test_")
        and path not in explicit
    }
    if node and python:
        raise ValueError("Run separate Python and Node proof scopes")
    if node:
        result.update(node_mutant_proof(root, node, limit, deadline, candidates))
    else:
        _mutant_python(root, python, limit, deadline, candidates, result)
    result["surviving_mutants"].sort(key=lambda row: row["priority"])


def factory_run_mutant_proof(
    root,
    staged_only=True,
    max_mutants=12,
    timeout_s=45,
    candidate_tests=(),
    *,
    trusted=False,
):
    """Read current user-local evidence, or run trusted tests on disposable copies."""
    result = {
        "status": "RUNNER_ERROR",
        "runner": "pytest",
        "mutants_tested": 0,
        "mutants_killed": 0,
        "mutants_survived": 0,
        "surviving_mutants": [],
    }
    try:
        if (
            type(staged_only) is not bool
            or type(max_mutants) is not int
            or not 1 <= max_mutants <= 12
        ):
            raise ValueError("Expected staged_only boolean and max_mutants in 1..12")
        if type(timeout_s) is not int or not 1 <= timeout_s <= 45:
            raise ValueError("Expected timeout_s in 1..45")
        deadline = time.monotonic() + timeout_s
        root = Path(root).resolve(strict=True)
        candidates = tuple(candidate_tests)
        changed, diff = _mutant_diff(root, staged_only, deadline)
        runner = _mutant_runner_identity(changed)
        request = (staged_only, max_mutants, timeout_s, candidates, diff, runner)
        digest = _mutant_snapshot(root, request, deadline)
        folder = _proof_cache_dir()
        cacheable = folder is not None and not folder.resolve().is_relative_to(root)
        if trusted is not True:
            cached = (
                _mutant_cached_result(digest, runner[0], max_mutants)
                if cacheable
                else None
            )
            if cached:
                return cached
            raise ValueError(
                "No current local evidence. Run python -m factoryline.adoption "
                "--trusted-local-tests ROOT with matching options after reviewing "
                "the tests."
            )
        _mutant_dispatch(root, changed, max_mutants, deadline, candidates, result)
        if (
            _mutant_snapshot(root, request, deadline) != digest
            or _mutant_diff(root, staged_only, deadline)[1] != diff
        ):
            raise ValueError("Proof inputs changed during execution")
        _mutant_validate(result, runner[0], max_mutants)
        if cacheable:
            packet = {"result": result, "sha256": _sha([digest, result])}
            _proof_cache_flush({_CACHE_DIRTY: {digest: packet}})
    except (
        OSError,
        ValueError,
        TypeError,
        SyntaxError,
        subprocess.SubprocessError,
        AdoptionError,
        E2EProofError,
        ImportError,
    ) as exc:
        result.update(status="RUNNER_ERROR", error=str(exc))
    return result


def mutant_repair_guard(rounds, *, passing_counts=()):
    """Evaluate consecutive proof responses without running or editing tests."""
    if not rounds:
        return {"action": "continue"}
    if passing_counts and passing_counts[-1] < passing_counts[0]:
        return {"action": "stop", "reason": "Passing test count dropped from baseline"}
    current = rounds[-1]
    if current["status"] != "SURVIVING_MUTANTS":
        return {"action": "stop", "status": current["status"]}
    if len(rounds) > 1:
        previous = {row["mutant_id"] for row in rounds[-2]["surviving_mutants"]}
        repeated = sorted(
            previous & {row["mutant_id"] for row in current["surviving_mutants"]}
        )
        if repeated:
            return {
                "action": "stop",
                "sudhi": {
                    "mutant_ids": repeated,
                    "round": len(rounds),
                    "decision": (
                        "Is the mutant equivalent or untestable, "
                        "or does the code require refactoring?"
                    ),
                },
            }
    if len(rounds) >= 3:
        return {"action": "stop", "reason": "Three repair rounds reached"}
    return {"action": "continue"}


def _mutant_cli():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--trusted-local-tests", required=True, type=Path)
    parser.add_argument("--candidate-tests", nargs="+", default=())
    parser.add_argument("--worktree", action="store_true")
    parser.add_argument("--max-mutants", type=int, default=12)
    parser.add_argument("--timeout-s", type=int, default=45)
    args = parser.parse_args()
    report = factory_run_mutant_proof(
        args.trusted_local_tests,
        not args.worktree,
        args.max_mutants,
        args.timeout_s,
        args.candidate_tests,
        trusted=True,
    )
    print(json.dumps(report))
    return int(report["status"] != "PROVEN")


def _first_proof_trace(
    workspace: Path,
    destination: Path,
    setup: dict[str, Any],
    index: int,
    candidate: dict[str, Any],
) -> tuple[str | None, set[int]]:
    marker_path = destination / f"trace-{index}.json"
    facts = run_supervised_command(
        _first_proof_argv(setup, candidate, setup["original"], marker_path, "trace"),
        cwd=workspace,
        timeout_seconds=_mutant_timeout(setup),
    )
    marker = _first_proof_marker(marker_path)
    executed = set(marker.get("lines", [])) if marker else set()
    if (
        setup.get("deadline")
        and not facts["timed_out"]
        and facts["exit_code"] == FIRST_PROOF_NOT_LOADED_EXIT
        and marker
        and marker.get("exit") == 0
        and not marker.get("loaded")
    ):
        return "function_not_exercised", set()
    return _first_proof_trace_outcome(facts, marker), executed


def _first_proof_pair(
    workspace: Path,
    destination: Path,
    setup: dict[str, Any],
    index: int,
    candidate: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Run the proof gate on the unchanged copy and on the broken copy."""
    markers = {
        side: destination / f"{side}-{index}.json" for side in ("positive", "negative")
    }
    manifest = {
        "schema": "factory.e2e_proof_manifest.v1",
        "id": f"{setup['run_id']}-{index}",
        "approval": {"state": "approved", "approved_by": "local-first-proof-user"},
        "working_directory": ".",
        "timeout_seconds": _mutant_timeout(setup),
        "network_egress": "not_granted",
        "positive": {
            "argv": _first_proof_argv(
                setup, candidate, setup["original"], markers["positive"], "run"
            )
        },
        "negative": {
            "argv": _first_proof_argv(
                setup, candidate, setup["broken"], markers["negative"], "run"
            )
        },
        "artifact_paths": [],
    }
    manifest_path = _atomic_json(
        destination / f"first-proof-{index}.manifest.json", manifest
    )
    proof = verify_e2e_proof(workspace, manifest_path, parallel=True)
    late = {
        "E2E_POSITIVE_TIMEOUT": "timed_out",
        "E2E_NEGATIVE_TIMEOUT": "inconclusive_mutation_timeout",
    }.get(proof["marker"])
    if late:
        return {"outcome": late}, proof
    negative = _first_proof_marker(markers["negative"]) or {}
    if proof["marker"] not in {"HOLLOW_E2E_TEST", "E2E_PROOF_PASS"}:
        return {"outcome": "test_failed_on_your_code"}, proof
    if not negative.get("loaded"):
        return {"outcome": "inconclusive_mutation_not_loaded"}, proof
    hollow = proof["marker"] == "HOLLOW_E2E_TEST"
    if not hollow and not negative.get("assertion_failed"):
        return {"outcome": "inconclusive_mutation_error"}, proof
    return {"outcome": "hollow" if hollow else "caught"}, proof


def _first_proof_try(
    workspace: Path,
    destination: Path,
    setup: dict[str, Any],
    index: int,
    candidate: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Trace one test, break an executed line, and run the proof pair."""
    row: dict[str, Any] = {
        "test": candidate["nodeid"],
        "function": f"{candidate['module_file']}:{candidate['function']}",
        "test_has_assertion": candidate.get("asserts", True),
    }
    outcome, executed = _first_proof_trace(
        workspace, destination, setup, index, candidate
    )
    choice = None if outcome else _first_proof_choose_site(setup, candidate, executed)
    if outcome or choice is None:
        return {**row, "outcome": outcome or "function_not_exercised"}, None
    original, broken, broken_source, owner, line = choice
    if broken == "return None":
        return {**row, "outcome": "no_executed_semantic_mutation"}, None
    row["function"] = f"{candidate['module_file']}:{owner}"
    target = setup["broken"] / candidate["module_file"]
    pristine = target.read_text(encoding="utf-8")
    # Unlink before writing so a hardlinked mirror never mutates setup["original"].
    target.unlink(missing_ok=True)
    target.write_text(broken_source, encoding="utf-8")
    try:
        result, proof = _first_proof_pair(
            workspace, destination, setup, index, candidate
        )
    finally:
        target.unlink(missing_ok=True)
        target.write_text(pristine, encoding="utf-8")
    mutation = {"line": line, "original": original, "broken": broken}
    return {
        **row,
        **result,
        "mutation": mutation,
        "receipt_sha256": proof["receipt_sha256"],
    }, proof


def _first_proof_not_runnable(
    tried: list[dict[str, Any]], python: str
) -> AdoptionError:
    reasons = {row["outcome"] for row in tried}
    if reasons == {"pytest_missing"}:
        hint = f"pytest is not installed for {python}; pass --python with the project's interpreter"
    elif reasons <= {"imports_installed_copy", "inconclusive_mutation_not_loaded"}:
        hint = (
            "your tests import an installed copy of the package (for example an"
            " editable install), not the files in this folder, so a temporary copy"
            " cannot be tested"
        )
    elif reasons == {"project_folder_too_large"}:
        hint = "the project folder holding these tests is too large to copy for a first proof"
    elif reasons <= {"function_not_exercised", "no_executed_semantic_mutation"}:
        hint = "the tests found do not execute a supported semantic mutation site in the target module"
    elif "timed_out" in reasons:
        late = sum(row["outcome"] == "timed_out" for row in tried)
        hint = (
            f"{late} of {len(tried)} candidate tests ran out of time"
            f" ({FIRST_PROOF_RUN_TIMEOUT_SECONDS} seconds each). Close other heavy"
            " programs and try again. If it happens again, check for a test that waits"
            " or loops"
        )
    elif "inconclusive_mutation_timeout" in reasons:
        hint = (
            "a test passed on your code, but the copy broken on purpose never finished"
            f" within {FIRST_PROOF_RUN_TIMEOUT_SECONDS} seconds, so it proves nothing"
            " either way"
        )
    elif "inconclusive_mutation_error" in reasons:
        hint = "the mutation caused an error without a failed test assertion"
    else:
        hint = (
            f"none of {len(tried)} candidate tests passed on your current code with"
            f" {python}. If they fail for you too, fix them first; otherwise pass"
            " --python with the project's interpreter"
        )
    return AdoptionError("E_FIRST_PROOF_NOT_RUNNABLE", hint)


def _first_proof_stop(tried: list, chosen: object, started: float) -> bool:
    """Stop after five tries, or once a result exists and the time budget is spent."""

    spent = time.monotonic() - started
    return len(tried) >= FIRST_PROOF_MAX_TRIES or (
        chosen is not None and spent > FIRST_PROOF_SEARCH_BUDGET_SECONDS
    )


WHOLE_REPO = "\0whole"


def _first_proof_copy_whole(workspace: Path, setup: dict[str, Any]) -> set[str]:
    """Copy the whole repository when it fits; mirror broken/ via hardlinks when possible."""
    out_dir = setup["original"].parent.parent
    try:
        _first_proof_copy(workspace, setup["original"], exclude=out_dir)
        _first_proof_copy(setup["original"], setup["broken"], hardlink=True)
    except AdoptionError:
        return set()
    return {WHOLE_REPO}


def _first_proof_try_copied(
    workspace: Path,
    destination: Path,
    setup: dict[str, Any],
    index: int,
    candidate: dict[str, Any],
    copied: set[str],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Copy only the candidate's project folder, once, then try the candidate."""
    base = candidate["base"]
    if WHOLE_REPO not in copied and base not in copied:
        try:
            _first_proof_copy(
                workspace / base,
                setup["original"] / base,
                exclude=setup["original"].parent.parent,
            )
            _first_proof_copy(
                setup["original"] / base, setup["broken"] / base, hardlink=True
            )
        except AdoptionError:
            return {
                "test": candidate["nodeid"],
                "function": f"{candidate['module_file']}:{candidate['function']}",
                "outcome": "project_folder_too_large",
            }, None
        copied.add(base)
    return _first_proof_try(workspace, destination, setup, index, candidate)


def _first_proof_search(
    workspace: Path,
    destination: Path,
    setup: dict[str, Any],
    candidates: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], tuple[dict[str, Any], dict[str, Any]] | None]:
    tried: list[dict[str, Any]] = []
    chosen: tuple[dict[str, Any], dict[str, Any]] | None = None
    started = time.monotonic()
    try:
        copied = _first_proof_copy_whole(workspace, setup)
        for candidate in candidates:
            if _first_proof_stop(tried, chosen, started):
                break
            from .live_activity import processing_file

            with processing_file(candidate["module_file"]):
                row, proof = _first_proof_try_copied(
                    workspace, destination, setup, len(tried), candidate, copied
                )
            tried.append(row)
            if proof is not None and row["outcome"] in {"hollow", "caught"}:
                keep = chosen and (
                    row["outcome"] == "caught" or chosen[0]["outcome"] == "hollow"
                )
                chosen = chosen if keep else (row, proof)
    finally:
        shutil.rmtree(setup["original"].parent, ignore_errors=True)
    return tried, chosen


def _select_first_proof_candidates(workspace, since, changed_lines, test):
    if changed_lines is None and since:
        changed_lines = first_proof_changed_lines(workspace, since)
    candidates, survey = _proof_selection(workspace, changed_lines, test)
    if candidates:
        return candidates, survey
    exc = _discovery_error(survey, test, since, changed_lines)
    exc.discovery = survey
    if exc.code == "E_FIRST_PROOF_NO_CHANGED_CANDIDATE":
        exc.uncovered = _first_proof_changed_functions(workspace, changed_lines or {})
    raise exc


def _first_proof_changed_functions(root: Path, changed: dict[str, set[int]]) -> list:
    """Changed non-test Python functions whose name and module no pytest file mentions.

    Private helpers are usually tested through their module's public callers, and a
    function a test names but cannot mutate lacks an eligible proof, not a test.
    """
    names = _first_proof_changed_names(root, changed)
    if not names:
        return []
    files, _ = _first_proof_inventory(Path(root))
    mentioned = set()
    for path in files:
        try:
            mentioned.update(_IDENTIFIER.findall(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeDecodeError):
            return []
    return [
        name
        for name in names
        if name.rsplit(":", 1)[1] not in mentioned
        and Path(name.rsplit(":", 1)[0]).stem not in mentioned
    ][:20]


_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _first_proof_changed_names(root: Path, changed: dict[str, set[int]]) -> list:
    names = []
    for rel, lines in sorted(changed.items()):
        parts = Path(rel).parts
        if (
            not rel.endswith(".py")
            or "tests" in parts
            or Path(rel).name.startswith("test_")
        ):
            continue
        try:
            tree = ast.parse((Path(root) / rel).read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError):
            continue
        names += [
            f"{rel}:{node.name}"
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(node.lineno <= n <= (node.end_lineno or node.lineno) for n in lines)
        ]
    return sorted(set(names))


def _discovery_error(survey, test, since, changed_lines):
    if any(
        survey[key]
        for key in (
            "omitted_python_files",
            "unreadable_directories",
            "unreadable_python_files",
        )
    ):
        return AdoptionError(
            "E_FIRST_PROOF_INCOMPLETE",
            "Test discovery was incomplete. Select a readable pytest file with --test or use --mine to choose a proof.",
        )
    if test:
        return AdoptionError(
            "E_FIRST_PROOF_TEST_NOT_FOUND",
            f"{test} has no eligible pytest test calling a repository function that can be mutated. Use --mine to inspect candidates.",
        )
    if since or changed_lines is not None:
        return AdoptionError(
            "E_FIRST_PROOF_NO_CHANGED_CANDIDATE",
            "No eligible pytest test matched the changed lines.",
        )
    return AdoptionError(
        "E_FIRST_PROOF_NO_CANDIDATE",
        "no pytest test calls a function defined in this repository",
    )


def run_first_proof_on_repo(
    root: Path,
    *,
    python: str | None = None,
    out_dir: Path | None = None,
    observed_at: datetime | None = None,
    since: str | None = None,
    test: str | None = None,
    changed_lines: dict[str, set[int]] | None = None,
) -> dict[str, Any]:
    """Run the hollow-test proof on up to five of the caller's own pytest tests.

    With ``since``, only tests of functions that the change since that ref touched.
    """
    workspace = Path(root).resolve()
    candidates, discovery = _select_first_proof_candidates(
        workspace, since, changed_lines, test
    )
    instant = _utc(observed_at)
    run_id = instant.strftime("first-proof-%Y%m%dT%H%M%SZ")
    destination = _workspace_path(
        workspace, out_dir or Path(".factory/adoption/first-proof") / run_id
    )
    destination.mkdir(parents=True, exist_ok=True)
    runner = destination / "first_proof_runner.py"
    runner.write_text(FIRST_PROOF_RUNNER, encoding="utf-8")
    interpreter, from_path = _first_proof_interpreter(workspace, python)
    setup = {
        "python": interpreter,
        "runner": runner,
        "run_id": run_id,
        "original": destination / "work" / "original",
        "broken": destination / "work" / "broken",
    }
    tried, chosen = _first_proof_search_with_retry(
        workspace, destination, setup, candidates, from_path=from_path
    )
    if chosen is None:
        raise _first_proof_not_runnable(tried, setup["python"])
    result = _first_proof_finish(
        workspace, destination, chosen, tried, setup["python"], instant
    )
    return {**result, "discovery": discovery}


def _first_proof_search_with_retry(
    workspace, destination, setup, candidates, *, from_path
):
    tried, chosen = _first_proof_search(workspace, destination, setup, candidates)
    if chosen is None and from_path and _first_proof_can_retry(setup["python"], tried):
        setup["python"] = sys.executable
        return _first_proof_search(workspace, destination, setup, candidates)
    return tried, chosen


def _first_proof_can_retry(interpreter: str, tried: list[dict[str, Any]]) -> bool:
    """Retry a missing runner once when the current interpreter supplies pytest."""
    return (
        {row["outcome"] for row in tried} == {"pytest_missing"}
        and Path(interpreter).absolute() != Path(sys.executable).absolute()
        and not _first_proof_own_lacks_pytest()
    )


def _first_proof_finish(
    workspace: Path,
    destination: Path,
    chosen: tuple[dict[str, Any], dict[str, Any]],
    tried: list[dict[str, Any]],
    python: str,
    instant: datetime,
) -> dict[str, Any]:
    row, proof = chosen
    proof_artifacts = write_e2e_proof_artifacts(proof, destination / "evidence")
    card_artifacts = write_proof_card(proof, destination / "share")
    for milestone in (
        "first_proof_completed",
        "proof_receipt_saved",
        "proof_card_saved",
    ):
        evidence = (
            proof["receipt_sha256"]
            if milestone != "proof_card_saved"
            else card_artifacts["card"]["card_sha256"]
        )
        record_adoption_event(
            workspace, milestone, evidence_sha256=evidence, observed_at=instant
        )
    core = {
        "schema": FIRST_PROOF_SCHEMA,
        "observed_at": _iso(instant),
        "demo": False,
        "marker": "HOLLOW_TEST_DETECTED"
        if row["outcome"] == "hollow"
        else "TEST_CAUGHT_BREAK",
        "subject": {
            "test": row["test"],
            "function": row["function"],
            "mutation": row["mutation"],
            "interpreter": python,
        },
        "tried": tried,
        "proof_receipt_sha256": proof["receipt_sha256"],
        "proof_card_sha256": card_artifacts["card"]["card_sha256"],
        "scope_limits": [
            "One deterministic change to one line the test executed, checked against one test; other behaviour and other tests are not assessed.",
            "Tests ran in temporary copies of the repository, which were deleted afterwards; the caller's source files were not modified.",
            "Network access was not blocked: the tests ran with the caller's interpreter and environment.",
            "The generated Proof Card omits commands, paths, repository name, prompts, logs, and user identity.",
        ],
    }
    activation = {**core, "receipt_sha256": _sha(core)}
    activation_path = _atomic_json(destination / "activation.json", activation)
    return {
        "activation": activation,
        "activation_path": str(activation_path),
        "proof": {key: value for key, value in proof.items() if key != "_captures"},
        "proof_artifacts": proof_artifacts,
        "proof_card": card_artifacts,
        "adoption_status": adoption_status(workspace),
    }


_T3_CHECKPOINT_SCHEMA = "factory.t3-checkpoint.v1"
_T3_RECEIPT_SCHEMA = "factory.t3-first-proof.v1"
_T3_FIELDS = {
    "schema",
    "environment_id",
    "project_id",
    "thread_id",
    "worktree",
    "run_id",
    "checkpoint_id",
    "generation",
    "base_commit",
    "candidate_commit",
}


def _t3_checkpoint_identity(root: Path, path: Path) -> dict[str, str]:
    """Validate one ready checkpoint record exported by the configured T3 reader."""
    payload = path.read_bytes()
    if len(payload) > 8192:
        raise ValueError("Checkpoint export exceeds the size limit")
    record = json.loads(payload)
    if not isinstance(record, dict) or set(record) != _T3_FIELDS:
        raise ValueError(
            "Checkpoint export fields do not match the T3 checkpoint schema"
        )
    if any(
        not isinstance(value, str) or not value or len(value) > 1024
        for value in record.values()
    ):
        raise ValueError("Checkpoint export fields must be bounded strings")
    if record["schema"] != _T3_CHECKPOINT_SCHEMA:
        raise ValueError("Wrong T3 checkpoint schema")
    worktree = Path(record["worktree"])
    if not worktree.is_absolute() or worktree.resolve() != root:
        raise ValueError("The checkpoint belongs to a different worktree")
    if any(
        not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", record[key])
        for key in ("base_commit", "candidate_commit")
    ):
        raise ValueError("Checkpoint commits must be exact Git object IDs")
    from .live_activity import record_live_checkpoint

    record_live_checkpoint(root, record)
    return record


def _t3_checkpoint_sources(
    root: Path, checkpoint: dict, dest: Path
) -> tuple[dict, list[dict]]:
    from .cli_ops import _janitor_blob, _janitor_capture

    env = _t3_git_environment()
    base, candidate = checkpoint["base_commit"], checkpoint["candidate_commit"]
    for oid in (base, candidate):
        if _janitor_git(root, "cat-file", "-t", oid, env=env).strip() != b"commit":
            raise ValueError("A checkpoint object is not a commit")
    entries = _janitor_git(root, "ls-tree", "-r", "-z", candidate, env=env).split(b"\0")
    rows = [_janitor_blob(entry, False) for entry in entries if entry]
    if any(row is None for row in rows):
        raise ValueError("Checkpoint includes nonregular Git entries")
    packets, excluded = _janitor_capture(root, dest, rows, source_env=env)
    if excluded:
        raise ValueError("Checkpoint capture excluded files by size")
    diff = _janitor_git(
        root,
        "diff",
        *_FIRST_PROOF_DIFF_ARGS,
        base,
        candidate,
        "--",
        env=env,
    )
    return _first_proof_parse_diff(diff.decode("utf-8")), packets


def _t3_git_normalizes_eol(root: Path, names: list[str], env: dict[str, str]) -> bool:
    if not names:
        return True
    raw = _janitor_git(
        root,
        "check-attr",
        "-z",
        "--stdin",
        "text",
        "eol",
        "filter",
        "working-tree-encoding",
        input=("\0".join(names) + "\0").encode("utf-8"),
        env=env,
    )
    parts = raw.decode("utf-8").split("\0")[:-1]
    attrs = {name: {} for name in names}
    for name, key, value in zip(parts[::3], parts[1::3], parts[2::3], strict=True):
        attrs[name][key] = value
    automatic = _janitor_git(
        root, "config", "--default", "false", "--get", "core.autocrlf", env=env
    ).strip().lower() in {b"true", b"input"}
    return all(
        fields["text"] != "unset"
        and fields["filter"] in {"unspecified", "unset"}
        and fields["working-tree-encoding"] in {"unspecified", "unset"}
        and (
            automatic
            or fields["text"] in {"set", "auto"}
            or fields["eol"] in {"lf", "crlf"}
        )
        for fields in attrs.values()
    )


def _t3_checkpoint_fresh(root: Path, packets: list[dict]) -> bool:
    env = _t3_git_environment()
    names = {item["path"] for item in packets}
    files = _janitor_git(
        root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", env=env
    )
    for name in files.decode("utf-8").split("\0"):
        if name and name not in names and not name.startswith(".factory/"):
            if (root / name).exists():
                return False
    normalized = []
    for item in packets:
        path = _janitor_inside(root, Path(item["path"]), missing=True)
        if not path.is_file() or path.stat().st_size > 2_000_000:
            return False
        raw = path.read_bytes()
        if sha256(raw).hexdigest() == item["sha256"]:
            continue
        # T3 writes Git's LF-normalized blobs from Windows text checkouts.
        if b"\r\n" not in raw or b"\0" in raw:
            return False
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            return False
        if sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != item["sha256"]:
            return False
        normalized.append(item["path"])
    return _t3_git_normalizes_eol(root, normalized, env)


def _t3_checkpoint_proof(
    root: Path,
    checkpoint: dict,
    python: str | None,
    selection: dict[str, str],
    recheck_node: str | None,
) -> tuple[str, dict | None, list[dict], dict | None]:
    target = None
    with TemporaryDirectory(prefix="factory-t3-proof-") as directory:
        snapshot = Path(directory)
        changed, packets = _t3_checkpoint_sources(root, checkpoint, snapshot)
        if not _t3_checkpoint_fresh(root, packets):
            raise ValueError("Live worktree differs from the captured T3 candidate")
        if selection:
            kind, manifest = next(iter(selection.items()))
            result, proof = _t3_reviewed_snapshot(
                snapshot, Path(manifest), kind, changed
            )
        else:
            result, proof = "SKIPPED", None
            try:
                run = run_first_proof_on_repo(
                    snapshot,
                    python=first_proof_python(root, python),
                    changed_lines=None if recheck_node else changed,
                    test=recheck_node,
                )
            except AdoptionError as exc:
                if exc.code != "E_FIRST_PROOF_NO_CHANGED_CANDIDATE":
                    raise
            else:
                result = {
                    "TEST_CAUGHT_BREAK": "CAUGHT",
                    "HOLLOW_TEST_DETECTED": "MISSED",
                }[run["activation"]["marker"]]
                proof = run["proof"]
                subject = run["activation"]["subject"]
                target = {
                    "test": subject["test"],
                    "challenge_sha256": _sha(
                        [subject["function"], subject["mutation"]]
                    ),
                }
    if not _t3_checkpoint_fresh(root, packets):
        raise ValueError("Worktree changed while the checkpoint proof was running")
    return result, proof, packets, target


def _t3_reviewed_snapshot(
    snapshot: Path, manifest: Path, kind: str, changed: dict
) -> tuple[str, dict | None]:
    """Run an explicit reviewed mutant only when its source changed in this checkpoint."""
    if kind == "native_manifest":
        from .e2e_proof import read_native_manifest, run_native_first_proof

        _, data = read_native_manifest(snapshot, manifest)
        if data["source_path"] not in changed:
            return "SKIPPED", None
        proof = run_native_first_proof(snapshot, manifest)
    else:
        _, data = _read_reviewed_typescript_manifest(snapshot / manifest)
        source = _reviewed_typescript_mutant(snapshot, data)
        if source.relative_to(snapshot).as_posix() not in changed:
            return "SKIPPED", None
        try:
            proof = run_first_proof_typescript(snapshot, manifest)
        except ImportError as exc:
            raise AdoptionError(
                "E_FIRST_PROOF_TS_ENGINE",
                "JavaScript and TypeScript proof needs the Code Factory [factory] extra",
            ) from exc
    if proof["status"] not in {"CAUGHT", "MISSED"} and not (
        kind == "native_manifest" and proof["status"] == "INCOMPLETE"
    ):
        raise ValueError("The reviewed checkpoint test could not complete")
    proof.pop("receipt_path")
    return proof["status"], proof


def _validate_t3_checkpoint_proof(data: dict) -> None:
    """Verify a stored proof against the matching runner and checkpoint sources."""
    proof = data["proof"]
    fields = ("source", "manifest")
    if proof.get("schema") == "factory.first-proof.native.v1":
        if proof["status"] != "INCOMPLETE" and proof["snapshot_sha256"] != _sha(
            sorted(data["source_packets"], key=lambda packet: packet["path"])
        ):
            raise ValueError("Checkpoint native proof failed snapshot binding")
        manifest = data.get("native_manifest")
        fields += ("test",)
    elif proof.get("schema") == "factory.first-proof.typescript.v1":
        manifest = data.get("typescript_manifest")
    else:
        validate_e2e_proof_receipt(proof)
        return
    payload = {key: value for key, value in proof.items() if key != "receipt_sha256"}
    hashes = {packet["path"]: packet["sha256"] for packet in data["source_packets"]}
    if (
        proof["receipt_sha256"] != _sha(payload)
        or proof["status"] != data["status"]
        or manifest != proof["manifest_path"]
        or any(
            hashes[proof[f"{field}_path"]] != proof[f"{field}_sha256"]
            for field in fields
        )
    ):
        raise ValueError("Checkpoint reviewed proof failed receipt binding")


def _t3_worktree_head(root: Path) -> str:
    return (
        _janitor_git(
            root, "rev-parse", "--verify", "HEAD^{commit}", env=_t3_git_environment()
        )
        .decode("ascii")
        .strip()
    )


def _t3_checkpoint_read(path: Path, root: Path, checkpoint: dict) -> dict:
    if not path.is_file():
        return {
            "schema": _T3_RECEIPT_SCHEMA,
            "status": "NO_CURRENT_PROOF",
            "checkpoint": checkpoint,
        }
    data = json.loads(path.read_bytes())
    digest = data.pop("receipt_sha256", None)
    if digest != _sha(data) or data["checkpoint"] != checkpoint:
        raise ValueError("Checkpoint proof receipt failed integrity verification")
    if data["status"] != "SKIPPED":
        _validate_t3_checkpoint_proof(data)
    if data.get("worktree_head") not in (
        None,
        _t3_worktree_head(root),
    ) or not _t3_checkpoint_fresh(root, data["source_packets"]):
        return {
            "schema": _T3_RECEIPT_SCHEMA,
            "status": "STALE",
            "checkpoint": checkpoint,
        }
    return {**data, "receipt_sha256": digest}


def _read_selected_t3_proof(
    path: Path, root: Path, checkpoint: dict, selection: dict[str, str]
) -> dict:
    receipt = _t3_checkpoint_read(path, root, checkpoint)
    if (
        selection
        and receipt["status"] in {"CAUGHT", "MISSED", "SKIPPED", "INCOMPLETE"}
        and any(receipt.get(key) != value for key, value in selection.items())
    ):
        raise ValueError(
            "This generation already has a different proof. Use the next checkpoint."
        )
    return receipt


def _checkpoint_request(root, checkpoint, store, manifests, recheck_node, status_only):
    selection = {
        key: _workspace_path(root, value).relative_to(root).as_posix()
        for key, value in manifests.items()
        if value is not None
    }
    if len(selection) > 1:
        raise ValueError("Select one reviewed manifest per checkpoint")
    path = store.expanduser() / (_sha(checkpoint) + ".json")
    if recheck_node is not None:
        if not recheck_node or selection or status_only:
            raise ValueError("Repair requires one Python test")
        path = path.with_name(_sha([checkpoint, recheck_node]) + ".repair.json")
    return path, selection


def t3_checkpoint_first_proof(
    root: Path,
    input_path: Path,
    store: Path,
    *,
    python: str | None = None,
    status_only: bool = False,
    typescript_manifest: Path | None = None,
    native_manifest: Path | None = None,
    recheck_node: str | None = None,
) -> dict:
    """Run once on an exact T3 checkpoint pair or read its still-current outcome."""
    root = root.resolve(strict=True)
    checkpoint = _t3_checkpoint_identity(root, input_path)
    manifests = dict(
        typescript_manifest=typescript_manifest, native_manifest=native_manifest
    )
    path, selection = _checkpoint_request(
        root, checkpoint, store, manifests, recheck_node, status_only
    )
    if status_only or path.exists():
        return _read_selected_t3_proof(path, root, checkpoint, selection)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = path.with_suffix(".pending")
    try:
        with lock.open("x", encoding="utf-8"):
            pass
    except FileExistsError as exc:
        raise ValueError(
            "Checkpoint proof is already running or needs reconciliation"
        ) from exc
    try:
        if path.is_file():
            return _read_selected_t3_proof(path, root, checkpoint, selection)
        worktree_head = _t3_worktree_head(root)
        result, proof, packets, target = _t3_checkpoint_proof(
            root, checkpoint, python, selection, recheck_node
        )
        if _t3_worktree_head(root) != worktree_head:
            raise ValueError("Worktree HEAD changed while First Proof was running")
        receipt = {
            "schema": _T3_RECEIPT_SCHEMA,
            "status": result,
            "checkpoint": checkpoint,
            "proof": proof,
            "source_packets": packets,
            "worktree_head": worktree_head,
        }
        if target:
            receipt["repair_target"] = target
        receipt.update(selection)
        receipt["receipt_sha256"] = _sha(receipt)
        _atomic_json(path, receipt)
        return receipt
    finally:
        lock.unlink(missing_ok=True)


_T3_MISSION_FEATURE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_T3_MISSION_RECEIPT_LIMIT = 128


def _t3_mission_scope(root: Path, checkpoint: dict) -> dict:
    env = _t3_git_environment()
    workspace = _janitor_git(root, "rev-parse", "--show-toplevel", env=env)
    if Path(workspace.decode("utf-8").strip()).resolve(strict=True) != root:
        raise ValueError("Mission root must be the exact worktree root")
    git_dir = _janitor_git(root, "rev-parse", "--absolute-git-dir", env=env)
    return {
        "environment_id": checkpoint["environment_id"],
        "project_id": checkpoint["project_id"],
        "thread_id": checkpoint["thread_id"],
        "worktree": str(root),
        "git_dir": str(Path(git_dir.decode("utf-8").strip()).resolve(strict=True)),
    }


def _t3_mission_binding(path: Path, mission_id: str, feature: str | None) -> str | None:
    if feature is not None and not _T3_MISSION_FEATURE.fullmatch(feature):
        raise ValueError("Use a lowercase feature slug with at most 64 characters")
    if feature is not None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            lock = path.with_suffix(".pending")
            with lock.open("x", encoding="utf-8"):
                pass
            try:
                if not path.exists():
                    _atomic_json(path, {"mission_id": mission_id, "feature": feature})
            finally:
                lock.unlink()
    if not path.exists():
        return None
    with path.open("rb") as stream:
        data = json.loads(stream.read(4097))
    bound = data["feature"]
    if data["mission_id"] != mission_id or not _T3_MISSION_FEATURE.fullmatch(bound):
        raise ValueError("Mission binding is invalid")
    if feature is not None and feature != bound:
        raise ValueError("This T3 thread and worktree already have a different mission")
    return bound


def _t3_mission_stages(root: Path, feature: str) -> list[dict]:
    from .cli_ops import _janitor_inside
    from .contract import LAYOUT, Receipt

    directory = _janitor_inside(root, Path(LAYOUT["receipts"]), missing=True)
    receipts = list(
        islice(directory.glob(f"*-{feature}-*.json"), _T3_MISSION_RECEIPT_LIMIT + 1)
    )
    if len(receipts) > _T3_MISSION_RECEIPT_LIMIT:
        raise ValueError("Mission receipt inventory exceeds 128 files; open Graph Ops")
    latest = {}
    for path in receipts:
        path = _janitor_inside(root, path, missing=True)
        if not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise ValueError("Mission receipt is unavailable or exceeds one MiB")
        raw = path.read_bytes()
        receipt = Receipt.from_dict(json.loads(raw))
        if receipt.feature != feature:
            continue
        key = (receipt.module, receipt.stage)
        rank = (receipt.ts, path.name)
        if key not in latest or rank > latest[key][0]:
            latest[key] = (
                rank,
                {
                    "brick": receipt.module,
                    "stage": receipt.stage,
                    "recorded_ok": receipt.ok,
                    "receipt_path": path.relative_to(root).as_posix(),
                    "receipt_sha256": sha256(raw).hexdigest(),
                },
            )
    return [latest[key][1] for key in sorted(latest)]


def _t3_mission_feedback(receipt: dict, head: str) -> dict:
    status = receipt["status"]
    if status == "STALE" or receipt.get("worktree_head", head) != head:
        status = "NO_CURRENT_PROOF"
    if status in {"CAUGHT", "MISSED", "SKIPPED"} and "worktree_head" not in receipt:
        status = "INCOMPLETE"
    action = {
        "CAUGHT": "Review the proof receipt and continue the mission.",
        "MISSED": "Review First Proof and add an assertion for the changed behavior.",
        "SKIPPED": "Select a proof covering a source change in the current checkpoint.",
        "INCOMPLETE": "Record a new T3 checkpoint and rerun First Proof to bind HEAD.",
        "NO_CURRENT_PROOF": "Run First Proof against the current ready checkpoint.",
    }[status]
    current = status in {"CAUGHT", "MISSED", "SKIPPED"}
    if (
        status == "INCOMPLETE"
        and receipt.get("native_manifest")
        and "worktree_head" in receipt
    ):
        action = "Inspect the native runner evidence and rerun on a new checkpoint."
        current = True
    return {
        "status": status,
        "failed_stage": "first-proof" if status == "MISSED" else None,
        "next_human_action": action,
        "receipt_sha256": receipt["receipt_sha256"] if current else None,
        "source_blobs_sha256": _sha(receipt["source_packets"]) if current else None,
    }


def _t3_mission_spec(root: Path, feature: str) -> dict | None:
    from .cli_ops import _janitor_inside

    relative = Path("specs") / f"{feature}.md"
    path = _janitor_inside(root, relative, missing=True)
    if not path.is_file():
        return None
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("Mission specification exceeds one MiB")
    return {
        "path": relative.as_posix(),
        "sha256": sha256(path.read_bytes()).hexdigest(),
    }


def _require_strict_t3_spec(root: Path, feature: str | None) -> None:
    """Require the current SpecLine gate before creating an intent-bound mission."""
    from .cli_ops import _janitor_inside

    if not feature or not _T3_MISSION_FEATURE.fullmatch(feature):
        raise ValueError("Strict mission setup requires a valid feature slug")
    spec = _t3_mission_spec(root, feature)
    if spec is None:
        raise ValueError(
            f"Create and gate the SpecLine spec for {feature} before binding"
        )
    _janitor_inside(root, Path("context/PROGRESS.md"), missing=True)
    try:
        from specline.gates import spec_gate_current
        from specline.spec_lint import validate_spec
        from specline.strict_lint import strict_errors
    except ImportError as exc:
        raise ValueError(
            "Install the Code Factory [factory] extra for strict mission setup"
        ) from exc
    path = root / spec["path"]
    if (
        not spec_gate_current(root, feature)
        or validate_spec(path)
        or strict_errors(path)
    ):
        raise ValueError(
            f"Run specline strict and specline gate spec for {feature} before binding"
        )


def _t3_matching_decision_inputs(
    root: Path, head: str, bindings: dict[str, str]
) -> bool:
    """Match current table inputs to their exact checkpoint commit."""

    from .cli_ops import _janitor_inside, _janitor_private_git

    try:
        normalize = _t3_git_normalizes_eol(root, list(bindings), _t3_git_environment())
        for name, digest in bindings.items():
            path = _janitor_inside(root, Path(name))
            ref = f"{head}:{name}"
            if (
                path.stat().st_size > 1_048_576
                or int(_janitor_private_git(root, "cat-file", "-s", ref)) > 1_048_576
            ):
                return False
            current = path.read_bytes()
            if sha256(current).hexdigest() != digest:
                return False
            expected = _janitor_private_git(root, "cat-file", "blob", ref)
            if normalize:
                current = current.replace(b"\r\n", b"\n")
            if current != expected:
                return False
    except (OSError, ValueError, SubprocessError):
        return False
    return True


def _t3_mission_decision(
    root: Path, feature: str, head: str, candidate: str
) -> dict | None:
    """Read the Studio decision receipt for this feature as advisory T3 evidence."""
    from .continuous_proof import _decision_in_force
    from .studio_evidence import StudioRequestError

    relative = f"specs/{feature}.yaml"
    path = root / relative
    receipt = (
        root
        / ".factory/decision-tables"
        / (f"{feature}-{sha256_hex(relative.encode())[:8]}.proof.json")
    )
    if not (path.is_file() or receipt.is_file()):
        return None
    next_argv = [
        "factory",
        "studio",
        "--compile-decisions",
        "--decision-source",
        relative,
        "--root",
        ".",
    ]
    try:
        row = _decision_in_force(root, receipt)
    except (OSError, ValueError, TypeError, KeyError, StudioRequestError):
        return {"state": "missing", "source": relative, "next_argv": next_argv}
    if row["source"] != relative or row["workflow"] != feature:
        return {"state": "blocked", "source": relative, "next_argv": next_argv}
    if row["state"] == "active" and (
        head != candidate
        or not _t3_matching_decision_inputs(root, head, row["input_sha256"])
    ):
        row["state"] = "drifted"
        row["changed"] = ["checkpoint inputs"]
        row.pop("shadow_review", None)
        if "oracle_replay" in row:
            row["oracle_replay"] = {
                "state": "blocked",
                "next_action": "Verify oracle pins at this mission checkpoint.",
            }
    return {**row, "next_argv": next_argv}


def _t3_delivery_candidate(root: Path) -> dict | None:
    """Use the latest initialized AppForge project, including nested kit paths."""
    from .appforge_evidence_kit import _candidate_input, appforge_init_projection
    from .revenue_evidence import receipt_paths, receipts_by_age

    fallback = Path(".factory/appforge/release-candidate.json")
    records = list(islice(receipt_paths(root, "appforge-init-receipt.json"), 101))
    if not records:
        return (
            _candidate_input(root, fallback)[0] if (root / fallback).is_file() else None
        )
    if len(records) > 100:
        raise ValueError("AppForge init receipt inventory exceeds 100 entries")
    latest = receipts_by_age(records)[-1]
    latest.resolve(strict=True).relative_to(root)
    if latest.stat().st_size > 1_048_576:
        raise ValueError("AppForge init receipt is oversized")
    summary = appforge_init_projection(root, inventory=(latest,))["latest"]
    if summary is None:
        raise ValueError("AppForge initialization receipt failed verification")
    current, _ = _candidate_input(root, latest.with_name("release-candidate.json"))
    if summary["candidate"] != current["candidate"] or summary.get(
        "mobile_workflow"
    ) != current.get("mobile_workflow"):
        raise ValueError("AppForge initialization candidate changed")
    return current


def _t3_mission_delivery(root: Path, head: str, checkpoint_commit: str) -> dict | None:
    """Expose current AppForge evidence in the same local checkpoint mission."""
    from .appforge_design import appforge_checkpoint_delivery
    from .revenueforge import RevenueForgeError

    command = ["factory", "appforge", "next", "--root", "."]
    try:
        current = _t3_delivery_candidate(root)
        if current is None:
            return None
        if current["candidate"]["source_commit"] != head or head != checkpoint_commit:
            return {"state": "drifted", "next_argv": command}
        projected = appforge_checkpoint_delivery(root, current)
    except (RevenueForgeError, OSError, ValueError):
        return {"state": "blocked", "next_argv": command}
    latest = projected.get("selected_delivery_evidence")
    if latest is None:
        return {"state": projected["delivery_state"], "next_argv": command}
    return {
        "state": "verified",
        "receipt_path": latest["path"],
        "receipt_sha256": latest["receipt_sha256"],
        "provider_returns": latest["provider_returns"],
        "next_argv": command,
    }


def _t3_summary_text(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(" " if category(ch) in {"Cc", "Cf"} else ch for ch in value).strip()[
        :250
    ]


def _t3_decision_summary(decision: dict) -> list[str]:
    state = decision.get("state")
    oracle = decision.get("oracle_replay", {})
    signed = state == "active" and oracle.get("state") == "verified"
    suffix = " · signed replay verified" if signed else ""
    lines = [f"Decisions · {_t3_summary_text(state)}{suffix}"]
    if next_action := _t3_summary_text(oracle.get("next_action")):
        lines.append(f"  {next_action}")
    review = decision.get("shadow_review", {})
    if state == "active" and review.get("state") == "recorded":
        receipt = _t3_summary_text(review.get("receipt_path"))
        lines.append(f"  Shadow review recorded · owner review required · {receipt}")
    return lines


def _t3_delivery_summary(delivery: dict) -> list[str]:
    labels = {
        "verified": "mobile evidence verified",
        "awaiting_evidence": "waiting for exports and checks",
        "drifted": "candidate changed",
        "blocked": "evidence needs review",
    }
    state = delivery.get("state")
    lines = [f"Release evidence · {labels.get(state, 'status unavailable')}"]
    if state == "verified" and (
        receipt := _t3_summary_text(delivery.get("receipt_path"))
    ):
        lines.append(f"  Receipt {receipt}")
    lines.append("  Next: factory appforge next --root .")
    return lines


def _t3_check_summary(activity):
    check = (activity or {}).get("daily_check")
    if not check:
        return []
    if check["state"] != "snapshot_match":
        return ["Daily check · recheck this revision in Project Actions"]
    review = check["review"]
    guidance = review.get("next_action")
    if check.get("milestone") == "checkpoint":
        guidance = "Waiting for human approval. Open Code Factory activity to review."
    elif check.get("milestone") == "repair":
        guidance = "Repair verified. Review the new proof before merging."
    labels = [
        name.upper() if name == "ux" else name.title()
        for name, result in review.get("lenses", {}).items()
        if result["state"] == "attention"
    ]
    return [
        f"Daily check · {check['scope']} · {check['verdict']} · {check['elapsed_ms']} ms"
        f" · receipt {check['receipt_sha256'][:12]}",
        *(["Needs attention · " + ", ".join(labels)] if labels else []),
        *([guidance] if guidance else []),
    ]


def _t3_workspace_summary(activity):
    from .live_activity import t3_workspace_summary

    return t3_workspace_summary(activity)


def _t3_mission_summary(
    feature, commit, feedback, decision, delivery, activity=None
) -> str:
    """Render concise terminal readback from the same validated mission fields."""
    action = _t3_summary_text(feedback.get("next_human_action"))
    name = _t3_summary_text(feature) or "unbound"
    status = _t3_summary_text(feedback.get("status")) or "pending"
    check = (activity or {}).get("daily_check", {})
    if status == "CAUGHT" and check and check.get("verdict") != "PASS":
        action = ""
    return "\n".join(
        [
            f"Mission {name} · checkpoint {commit[:8]}",
            *_t3_check_summary(activity),
            f"First Proof · {status}",
            *([f"Next: {action}"] if action else []),
            *(_t3_decision_summary(decision) if decision else []),
            *(_t3_delivery_summary(delivery) if delivery else []),
            *_t3_workspace_summary(activity),
        ]
    )


def t3_current_mission(
    root: Path,
    input_path: Path,
    store: Path,
    *,
    feature: str | None = None,
    require_strict_spec: bool = False,
) -> dict:
    """Bind or read a T3 mission and summarize its local, advisory receipt references."""
    from .cli_ops import _janitor_inside

    root = root.resolve(strict=True)
    checkpoint = _t3_checkpoint_identity(root, input_path)
    store = store.expanduser().resolve()
    if store.is_relative_to(root):
        raise ValueError("T3 mission storage must be outside the project worktree")
    scope = _t3_mission_scope(root, checkpoint)
    mission_id = _sha(scope)
    binding = _janitor_inside(
        store, Path("missions") / f"{mission_id}.json", missing=True
    )
    if require_strict_spec:
        _require_strict_t3_spec(root, feature)
    feature = _t3_mission_binding(binding, mission_id, feature)
    head = _t3_worktree_head(root)
    proof_path = _janitor_inside(store, Path(_sha(checkpoint) + ".json"), missing=True)
    stages, spec, decision = [], None, None
    if feature:
        stages = _t3_mission_stages(root, feature)
        spec = _t3_mission_spec(root, feature)
        decision = _t3_mission_decision(
            root, feature, head, checkpoint["candidate_commit"]
        )
    feedback = _t3_mission_feedback(
        _t3_checkpoint_read(proof_path, root, checkpoint), head
    )
    from .live_activity import workspace_activity

    delivery = _t3_mission_delivery(root, head, checkpoint["candidate_commit"])
    activity = workspace_activity(root, checkpoint=checkpoint, verified_head=head)
    if _t3_worktree_head(root) != head:
        raise ValueError("Worktree HEAD changed while reading the mission")
    return {
        "schema": "factory.t3-mission.v1",
        "mission_id": mission_id,
        "feature": feature,
        "thread_id": checkpoint["thread_id"],
        "generation": checkpoint["generation"],
        "identity": "local-checkpoint",
        "worktree_head": head,
        "candidate_commit": checkpoint["candidate_commit"],
        "feedback": feedback,
        "specification": spec,
        "intent_command": (
            ["specline", "strict" if spec else "new", feature, "--root", "."]
            if feature
            else None
        ),
        "recorded_stages": stages,
        "decision_proof": decision,
        "delivery_proof": delivery,
        "workspace_activity": activity,
        "operator_summary": _t3_mission_summary(
            feature,
            checkpoint["candidate_commit"],
            feedback,
            decision,
            delivery,
            activity,
        ),
        "markers": [
            "MISSION_ADVISORY",
            "MISSION_FEEDBACK",
            *(["MISSION_BOUND"] if feature else []),
            *(["MISSION_STAGE_EVIDENCE"] if stages else []),
            *(
                ["MISSION_NO_CURRENT_PROOF"]
                if feedback["status"] == "NO_CURRENT_PROOF"
                else []
            ),
        ],
        "graph_command": ["factory", "graph", "ops", "--root", "."],
        "authority": "advisory",
    }


def safe_fix_source(source: str, findings: list[dict]) -> tuple[str, list[dict]]:
    """Compatibility entry point for the reviewed source-repair engine."""
    from .repair_loop import safe_fix_source as reviewed_fix_source

    return reviewed_fix_source(source, findings)


if __name__ == "__main__":
    raise SystemExit(_mutant_cli())
