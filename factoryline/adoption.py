"""Local, privacy-bounded activation evidence and shareable Proof Cards.

The adoption surface deliberately avoids hosted analytics.  The first proof
keeps its disposable sandbox demonstration, but also records a bounded local
inventory of the selected workspace so a new user can see what was assessed.
The inventory is not a certification and never includes source bodies,
commands, prompts, logs, or user identifiers.
"""

from __future__ import annotations


import ast
import copy
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from html import escape
import io
import json
import os
from pathlib import Path
import re
import sys
import tokenize
from typing import Any, Callable
from .e2e_proof import (
    FIRST_PROOF_MAX_COPY_BYTES,
    FIRST_PROOF_MAX_FUNCTION_LINES as FIRST_PROOF_MAX_FUNCTION_LINES,
    FIRST_PROOF_MAX_SITES as FIRST_PROOF_MAX_SITES,
    FIRST_PROOF_SKIP_DIRS,
    _first_proof_copy as _copy_proof_tree,
    _first_proof_function,
    _first_proof_parse,
    first_proof_apply_site as first_proof_apply_site,
    first_proof_mutation_sites as first_proof_mutation_sites,
    E2EProofError,
    validate_e2e_proof_receipt,
    verify_e2e_proof,
    write_e2e_proof_artifacts,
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
from .runtime_audit_common import MAX_SECURITY_SOURCE_FILES
from .protocol import POLYGLOT_SUFFIXES
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha


FIRST_PROOF_SCHEMA = "factory.first-proof.v1"
PROOF_CARD_SCHEMA = "factory.proof-card.v1"
ADOPTION_STATUS_SCHEMA = "factory.adoption-status.v1"


def _project_native_worker_execution(result: dict[str, Any]) -> None:
    """Remove only run-envelope fields from the native worker result schema."""
    for key in (
        "run_id",
        "parent_run",
        "sequence",
        "event_sha256",
        "updated_at",
        "review_evidence_path",
    ):
        result.pop(key, None)
    enrollment = result.get("action_enrollment")
    if isinstance(enrollment, dict):
        enrollment.pop("actions_sha256", None)
        for action in enrollment.get("actions", []):
            if isinstance(action, dict):
                action.pop("run_id", None)
                action.pop("action_id", None)
    for lane in result.get("lanes", []):
        if isinstance(lane, dict):
            lane.pop("action_id", None)


def _project_native_observation(domain: object) -> None:
    if isinstance(domain, dict) and isinstance(domain.get("result"), dict):
        domain["result"].pop("run_id", None)


def _scan_identity_projection(result: dict[str, Any]) -> dict[str, Any]:
    """Return deterministic scan content while excluding run receipt evidence."""
    identity = copy.deepcopy(result)
    identity.pop("scan_sha256", None)
    identity.pop("run_receipt_sha256", None)
    deep_audit = identity.get("deep_audit")
    if isinstance(deep_audit, dict):
        deep_audit.pop("telemetry", None)
        deep_audit.pop("audit_sha256", None)
        for lane in deep_audit.get("lanes", []):
            if isinstance(lane, dict) and isinstance(lane.get("result"), dict):
                if lane.get("measurement_id") == "native_worker_execution":
                    _project_native_worker_execution(lane["result"])
                if lane.get("measurement_id") in {
                    "runtime_coverage",
                    "dependencies_and_supply_chain",
                }:
                    _project_native_observation(
                        lane["result"].get("native_observations")
                    )
        native_domains = deep_audit.get("native_domains")
        if isinstance(native_domains, dict):
            for domain in native_domains.get("domains", []):
                _project_native_observation(domain)
            for finding in native_domains.get("findings", []):
                if isinstance(finding, dict):
                    finding.pop("run_id", None)
    return identity


_INVENTORY_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".factory",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "__pycache__",
    }
)


def _inventory_policy_entry(path, relative):
    import stat
    from .runtime_audit_common import _linked_entry

    try:
        info = path.lstat()
    except OSError as exc:
        return {"path": relative, "reason_code": _inventory_failure(exc)}
    if _linked_entry(info):
        return {"path": relative, "reason_code": "linked"}
    if not stat.S_ISREG(info.st_mode):
        return {"path": relative, "reason_code": "nonregular"}
    return {"path": relative, "bytes": info.st_size}


def _inventory_failure(exc):
    if isinstance(exc, PermissionError):
        return "permission"
    return "missing" if isinstance(exc, FileNotFoundError) else "read_error"


def _inventory_dirs(base, workspace, dirs, policy):
    from .runtime_audit_common import _linked_entry

    selected = []
    for name in sorted(dirs):
        path = base / name
        code = "excluded" if name in _INVENTORY_IGNORED_DIRS else None
        if not code:
            try:
                if not _linked_entry(path.lstat()):
                    selected.append(name)
                    continue
                code = "linked"
            except OSError as exc:
                code = _inventory_failure(exc)
        if policy is not None and name not in {".factory", ".git"}:
            policy.append(
                {
                    "path": path.relative_to(workspace).as_posix(),
                    "reason_code": code,
                    "directory": True,
                }
            )
    return selected


def _workspace_inventory(
    workspace: Path, *, limit: int = 10_000, policy=None
) -> dict[str, Any]:
    """Collect only relative file metadata for an immediate, safe assessment."""
    rows: list[dict[str, Any]] = []
    truncated = False

    def inaccessible(exc):
        if policy is not None:
            rel = Path(exc.filename or workspace).relative_to(workspace).as_posix()
            policy.append(
                {"path": rel, "reason_code": _inventory_failure(exc), "directory": True}
            )

    for directory, dirnames, filenames in os.walk(
        workspace, followlinks=False, onerror=inaccessible
    ):
        base = Path(directory)
        dirnames[:] = _inventory_dirs(base, workspace, dirnames, policy)
        for name in sorted(filenames):
            path = base / name
            entry = _inventory_policy_entry(
                path, path.relative_to(workspace).as_posix()
            )
            if policy is not None:
                policy.append(entry)
            rows.append({"path": entry["path"], "bytes": entry.get("bytes", 0)})
            if len(rows) >= limit:
                truncated = True
                break
        if truncated:
            break
    suffixes = {"python": (".py",), **POLYGLOT_SUFFIXES, "docs": (".md", ".rst")}
    totals = Counter(
        "." + row["path"].rpartition(".")[2].lower()
        for row in rows
        if "." in row["path"]
    )
    counts = {
        lang: sum(totals[ext] for ext in group) for lang, group in suffixes.items()
    }
    return {
        "state": "ASSESSED" if rows else "INCOMPLETE",
        "files_discovered": len(rows),
        "files_truncated": truncated,
        "file_types": counts,
        "inventory_sha256": _sha(rows),
        "scope": "relative file names and byte sizes only; source contents were not read",
    }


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
    from tempfile import TemporaryDirectory

    from .contract import write_atomic_json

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
    return "\n".join(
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


SCHEMA = "factory.deep-repository-audit.v1"


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()


def _lane(
    measurement_id: str,
    *,
    state: str,
    applicable: bool,
    result: Any = None,
    basis: str,
    next_action: str,
    denominator_state: str = "DECLARED",
) -> dict[str, Any]:
    measurement_state = {
        "PASS": "MEASURED",
        "HEALTHY": "MEASURED",
        "CLEAN": "MEASURED",
        "OBSERVED": "MEASURED",
        "NOT_APPLICABLE": "NOT_APPLICABLE",
        "NOT_RUN": "NOT_MEASURED",
        "INCOMPLETE": "NOT_MEASURED",
        "BLOCKED": "BLOCKED",
        "INVALID": "BLOCKED",
        "REVIEW_REQUIRED": "REVIEW_REQUIRED",
    }.get(state, "NOT_MEASURED")
    return {
        "measurement_id": measurement_id,
        "state": state,
        "measurement_state": measurement_state,
        "applicability_state": "APPLICABLE" if applicable else "NOT_APPLICABLE",
        "denominator_state": denominator_state,
        "basis": basis,
        "result": result,
        "next_action": next_action,
    }


def _safe(call: Callable[[], Any], *, error_action: str) -> tuple[Any, str | None]:
    try:
        return call(), None
    except Exception as exc:  # analyzers must not hide a failed lane
        return {
            "state": "INVALID",
            "message": _analyzer_failure_message(exc),
        }, error_action


def _analyzer_failure_message(error):
    """Expose bounded analyzer input errors without serializing arbitrary failures."""
    from .review_audits import ReviewAuditError

    message = "Analyzer failed: " + type(error).__name__
    if isinstance(error, ReviewAuditError):
        detail = " ".join(str(error).split())[:500]
        if detail:
            message += ": " + detail
    return message


def _manifest_paths(root: Path) -> list[str]:
    names = (
        "pyproject.toml",
        "requirements.txt",
        "requirements.lock",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "go.mod",
        "go.sum",
        "Cargo.toml",
        "Cargo.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Gemfile.lock",
    )
    ignored = {".git", ".factory", ".venv", "venv", "node_modules", "dist", "build"}
    found: list[str] = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in ignored and not (Path(directory) / name).is_symlink()
        )
        for name in sorted(filenames):
            path = Path(directory) / name
            if name in names and not path.is_symlink():
                found.append(path.relative_to(root).as_posix())
    return sorted(found)


def _receipt_inventory(
    root: Path, *, patterns: tuple[str, ...]
) -> list[dict[str, Any]]:
    """Inventory bounded worker receipts without treating presence as proof."""
    evidence_root = root / ".factory"
    if not evidence_root.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    from .deep_audit_io import local_file

    for path in evidence_root.rglob("*"):
        if not any(path.match(pattern) for pattern in patterns) or not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        try:
            verified_path = local_file(root, relative)
            with verified_path.open("rb") as stream:
                payload = stream.read(16 * 1024 * 1024 + 1)
        except (OSError, UnicodeError, ValueError):
            continue
        if len(payload) > 16 * 1024 * 1024:
            continue
        parsed_schema = None
        if path.suffix.lower() == ".json":
            try:
                parsed = json.loads(payload.decode("utf-8"))
                if isinstance(parsed, dict):
                    parsed_schema = parsed.get("schema")
            except (UnicodeError, json.JSONDecodeError):
                parsed_schema = None
        rows.append(
            {
                "path": relative,
                "sha256": sha256(payload).hexdigest(),
                "schema": parsed_schema,
                "verification": "PRESENT_UNVERIFIED",
            }
        )
        if len(rows) >= 256:
            break
    return sorted(rows, key=lambda row: row["path"])


def _state_for_findings(
    result: dict[str, Any], *, clean: str = "PASS", advisory_findings: bool = False
) -> str:
    if result.get("state") in {"BLOCKED", "INVALID"}:
        return "BLOCKED"
    if str(result.get("state", "")).upper() in {
        "INCOMPLETE",
        "NOT_RUN",
        "INSUFFICIENT_EVIDENCE",
    }:
        return "INCOMPLETE"
    if result.get("decision") == "REVIEW_REQUIRED":
        return "REVIEW_REQUIRED"
    if result.get("findings"):
        return "REVIEW_REQUIRED" if advisory_findings else "BLOCKED"
    if result.get("regressions"):
        return "BLOCKED"
    return clean


def _python_audit_lanes(
    workspace: Path,
    python_count: int,
    tenant_contract: str,
    oracle_options: dict[str, str] | None = None,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    lanes: list[dict[str, Any]] = []
    if python_count:
        from .review_audits import (
            load_tenant_read_contract,
            security_evals,
            security_scan,
        )

        try:
            calls, bindings, contract = load_tenant_read_contract(
                workspace, tenant_contract
            )
            security = security_scan(
                workspace,
                max_files=max_files,
                tenant_read_calls=tuple(calls),
                tenant_read_bindings=tuple(bindings),
                tenant_read_scopes=contract.get("scoped_reads"),
                tenant_policy_applies=contract.get("policy_applies", False),
                **(oracle_options or {}),
            )
            security_state = _state_for_findings(
                security,
                clean=security.get("state", "INVALID"),
                advisory_findings=True,
            )
        except Exception as exc:
            security = {
                "state": "INVALID",
                "message": _analyzer_failure_message(exc),
            }
            security_state = "BLOCKED"
        lanes.append(
            _lane(
                "python_ast_security",
                state=security_state,
                applicable=True,
                result=security,
                basis=f"Python AST security, hollow-test, tenant-contract and alias-aware checks over the {max_files or MAX_SECURITY_SOURCE_FILES}-file scanner boundary.",
                next_action=security.get(
                    "action_summary", "Resolve Python security or test-oracle findings."
                ),
                denominator_state="MEASURED"
                if security_state != "BLOCKED"
                else "DECLARED",
            )
        )
        evals, error = _safe(
            security_evals,
            error_action="Repair the scanner self-evaluation fixtures and rerun.",
        )
        if error:
            evals["next_action"] = error
        lanes.append(
            _lane(
                "scanner_self_evaluation",
                state="PASS" if evals.get("state") == "PASS" else "BLOCKED",
                applicable=True,
                result=evals,
                basis="Adversarial and safe-control fixtures for scanner rule behavior; separate from repository findings.",
                next_action=evals.get(
                    "action_summary", "Repair failed scanner self-evaluations."
                ),
            )
        )
    else:
        lanes.extend(
            [
                _lane(
                    "python_ast_security",
                    state="NOT_APPLICABLE",
                    applicable=False,
                    basis="No Python source was discovered.",
                    next_action="Run a language-specific security lane for each detected non-Python language.",
                    denominator_state="MEASURED",
                ),
                _lane(
                    "scanner_self_evaluation",
                    state="NOT_APPLICABLE",
                    applicable=False,
                    basis="Python scanner self-evaluation is not applicable without Python source.",
                    next_action="Use the applicable language-specific verifier suite.",
                    denominator_state="MEASURED",
                ),
            ]
        )

    return lanes


_WORKER_CONFIG = ".factory/native-worker-config.json"


def _worker_inputs(workspace, config):
    """Resolve the same bounded files for read-only inspection and execution."""
    from .deep_audit_io import LIMIT, local_file, strict_json
    from .runtime_audit_common import require_digest

    with local_file(workspace, config).open("rb") as stream:
        settings = strict_json(stream.read(LIMIT + 1))
    scope = settings.pop("scope", "full")
    required = {
        "manifest",
        "manifest_sha256",
        "authorization",
        "trust_root",
        "trust_root_sha256",
    }
    if set(settings) != required or scope not in ("full", "local-static"):
        raise ValueError(
            "Worker configuration fields or scope do not match the execution contract"
        )
    return dict(
        manifest=local_file(workspace, settings["manifest"]),
        manifest_sha256=require_digest(settings["manifest_sha256"], "manifest_sha256"),
        authorization=local_file(workspace, settings["authorization"]),
        trust_root=local_file(workspace, settings["trust_root"]),
        trust_root_sha256=require_digest(
            settings["trust_root_sha256"], "trust_root_sha256"
        ),
        **({"local_static": True} if scope == "local-static" else {}),
    )


def inspect_worker_config(
    workspace: Path, config: str, *, workspace_only=False
) -> dict:
    """Check the signed plan offline. Do not launch tools or grant coverage."""
    from .deep_audit_contract import load_execution_manifest
    from .deep_audit_attestation import verify_execution_authorization
    from .runtime_audit_common import RuntimeAuditError

    report = dict(
        executed=False, coverage_verified=False, independent_review_required=True
    )
    stage = "configuration"
    try:
        inputs = _worker_inputs(workspace, config)
        stage = "manifest"
        local = inputs.pop("local_static", False)
        plan = load_execution_manifest(
            inputs.pop("manifest"),
            inputs["manifest_sha256"],
            candidate_root=workspace,
            local_static=local,
            workspace_only=workspace_only,
        )
        stage = "authorization"
        verify_execution_authorization(plan, **inputs)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        code = error.code if isinstance(error, RuntimeAuditError) else "INVALID"
        return dict(report, state="BLOCKED", stage=stage, code=code)
    return dict(
        report,
        state="SIGNATURE_VERIFIED",
        scope="local-static" if local else "full",
        manifest_sha256=inputs["manifest_sha256"],
        trust_root_sha256=inputs["trust_root_sha256"],
        candidate_sha256=plan["candidate_sha256"],
        lanes=len(plan["lanes"]),
        static_languages=_static_plan_modes(plan),
    )


def _static_plan_modes(plan):
    """Report static declarations only after the signed plan has been verified."""
    from .deep_audit_io import LANGUAGES

    modes = {}
    for lane in plan["lanes"]:
        if lane["family"] != "static":
            continue
        for language in lane["languages"]:
            if language in LANGUAGES:
                modes.setdefault(language, "limited")
                if lane["mode"] == "interprocedural-full":
                    modes[language] = "full"
    return dict(sorted(modes.items()))


def project_readiness(workspace: Path) -> dict:
    """One bounded project snapshot for read-only clients. No host tools or raw paths."""
    from .live_activity import recent_project_proofs, workspace_focus

    proofs = recent_project_proofs(workspace)
    config = workspace / _WORKER_CONFIG
    worker = {"state": "MISSING"}
    if config.exists() or config.is_symlink():
        worker = inspect_worker_config(workspace, _WORKER_CONFIG, workspace_only=True)
    focus = workspace_focus(workspace)
    if focus["situation"] == "IDLE" and worker["state"] == "BLOCKED":
        focus.update(situation="WORKER_BLOCKED", next_action="VERIFY_WORKERS")
    packet = {
        "schema": "factory.project-readiness.v1",
        "worker_state": worker["state"],
        "worker_stage": worker.get("stage"),
        "worker_scope": worker.get("scope"),
        "static_languages": worker.get("static_languages", {}),
        "operator_check": worker.get("code") == "E_OPERATOR_BUNDLE",
        **focus,
        "attempted": proofs["attempted"],
        "caught": proofs["caught"],
        "active_days": proofs["active_days"],
        "repeat_proof": proofs["repeat_proof"],
        "time_to_second_seconds": proofs["time_to_second_seconds"],
        "coverage_verified": False,
        "release_approval": False,
        "independent_review_required": True,
    }
    return {**packet, "receipt_sha256": _sha(packet)}


def _native_worker_lane(
    workspace: Path, config: str | None, applicable: bool
) -> dict[str, Any]:
    """Execute authorized native worker plans discovered in the workspace."""
    action = "Configure .factory/native-worker-config.json with a signed execution manifest, authorization and pinned trust root."
    default_config = workspace / _WORKER_CONFIG
    if config is None and (default_config.exists() or default_config.is_symlink()):
        config = _WORKER_CONFIG
    if config is None:
        return _lane(
            "native_worker_execution",
            state="NOT_RUN" if applicable else "NOT_APPLICABLE",
            applicable=applicable,
            basis="Isolated native scanners require explicit signed authorization.",
            next_action=action,
        )
    from .deep_audit import scan_deep_audit

    def execute() -> dict:
        inputs = _worker_inputs(workspace, config)
        return scan_deep_audit(
            workspace, inputs.pop("manifest"), inputs.pop("manifest_sha256"), **inputs
        )

    result, error = _safe(execute, error_action=action)
    state = "BLOCKED" if error else "INCOMPLETE"
    if not error and result.get("analysis_complete") is True:
        state = "REVIEW_REQUIRED"
    return _lane(
        "native_worker_execution",
        state=state,
        applicable=True,
        result=result,
        basis="Worker execution reports the boundary declared by its signed manifest, with authorization and trust-root checks.",
        next_action=action
        if error
        else "Inspect native gaps and repairs; obtain independent agent review for this run before release.",
    )


def _candidate_inventory_lane(
    inventory: dict[str, Any], source_count: int
) -> dict[str, Any]:
    truncated = inventory.get("files_truncated")
    return _lane(
        "candidate_inventory",
        state="PASS" if source_count and not truncated else "INCOMPLETE",
        applicable=True,
        result=inventory,
        basis="Bounded relative-path inventory with byte sizes and stable digest.",
        next_action=(
            "Resolve an empty or truncated candidate inventory before trusting any lane."
            if not source_count or truncated
            else "Inventory is bound; continue through every applicable lane."
        ),
        denominator_state="MEASURED",
    )


def _architecture_health_lane(workspace: Path) -> dict[str, Any]:
    policy_path = workspace / "architecture-policy.json"
    if not policy_path.is_file():
        return _lane(
            "architecture_health",
            state="NOT_APPLICABLE",
            applicable=False,
            basis="No architecture-policy.json was supplied by this repository.",
            next_action="Add a reviewed architecture policy if architecture budgets are required.",
            denominator_state="UNDECLARED",
        )
    from .architecture_health import evaluate_architecture_health

    result, error = _safe(
        lambda: evaluate_architecture_health(workspace, policy_path, strict=True),
        error_action="Repair the architecture policy or runner error, then rerun.",
    )
    if error:
        result["next_action"] = error
    return _lane(
        "architecture_health",
        state=_state_for_findings(result, clean=result.get("decision", "INVALID")),
        applicable=True,
        result=result,
        basis="Strict architecture budgets, file-size guards, boundaries, changelog and cadence policy.",
        next_action=result.get("next_action", "Resolve architecture findings."),
    )


def _pattern_guard_path_lane(workspace: Path, source_count: int) -> dict[str, Any]:
    review_policy = workspace / ".factory" / "review-audits.json"
    if not review_policy.is_file():
        return _lane(
            "pattern_and_guard_path_audit",
            state="NOT_MEASURED",
            applicable=bool(source_count),
            basis="No .factory/review-audits.json manifest was supplied.",
            next_action="Create a project review-audits manifest before treating pattern coverage as measured.",
            denominator_state="UNDECLARED",
        )
    from .review_audits import audit_code

    result, error = _safe(
        lambda: audit_code(workspace, ".factory/review-audits.json", tool="all"),
        error_action="Repair or bind the project review-audits manifest, then rerun.",
    )
    if error:
        result["next_action"] = error
    return _lane(
        "pattern_and_guard_path_audit",
        state=_state_for_findings(result),
        applicable=True,
        result=result,
        basis="Manifest-bound patterns and guard paths; unlisted paths are not silently counted as clean.",
        next_action=result.get(
            "next_action", "Resolve each pattern or guard-path finding."
        ),
    )


def _unique_coverage_paths(values):
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value for value in values
    ):
        return None
    paths = set(values)
    return paths if len(paths) == len(values) else None


def _native_static_paths(row, source_paths):
    paths = _unique_coverage_paths(row.get("covered_paths"))
    if (
        row.get("state") == "OBSERVED"
        and row.get("gaps") == []
        and _unique_coverage_paths(row.get("obligations"))
        and paths
        and paths <= source_paths
        and all(
            _SHA256.fullmatch(str(row.get(key, "")))
            for key in ("report_sha256", "coverage_sha256", "challenge_sha256")
        )
    ):
        return paths
    return set()


def _non_python_security_lane(
    workspace: Path, languages: list[str], execution: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Project the in-process scan_deep_audit result, never a receipt file."""
    non_python = [name for name in languages if name not in {"python", "docs"}]
    receipts = _receipt_inventory(
        workspace,
        patterns=(
            "*.sarif",
            "*codeql*.json",
            "*semgrep*.json",
            "*gitleaks*.json",
            "*trivy*.json",
        ),
    )
    result = {"receipts": receipts, "verification": "UNVERIFIED"}
    state = "NOT_MEASURED" if non_python else "NOT_APPLICABLE"
    if non_python and execution and execution.get("candidate_sha256"):
        from .deep_audit_io import inventory_candidate

        inventory = inventory_candidate(workspace)
        source_paths = {row["path"] for row in inventory["files"]}
        current = (
            not inventory["gaps"]
            and len(source_paths) == len(inventory["files"])
            and not any(
                row.get("code")
                in {"SOURCE_CHANGED_DURING_RUN", "CANDIDATE_DRIFT", "SNAPSHOT_DRIFT"}
                for row in execution.get("gaps", [])
            )
            and inventory["candidate_sha256"] == execution["candidate_sha256"]
        )
        workers = [
            row for row in execution.get("lanes", []) if row.get("family") == "static"
        ]
        observed = []
        covered = set()
        for row in workers if current else ():
            if paths := _native_static_paths(row, source_paths):
                observed.append(row)
                covered.update(paths)
        language_results = []
        for language in non_python:
            group = {
                "c_cpp": {"c", "cpp"},
                "shell": {"shell", "powershell"},
            }.get(language, {language})
            sources = [row for row in inventory["files"] if row["language"] in group]
            covered_paths = [row["path"] for row in sources if row["path"] in covered]
            count = len(covered_paths)
            complete = count > 0 and count == len(sources)
            language_results.append(
                {
                    "language": language,
                    "sources": sources,
                    "covered": count,
                    "covered_paths": covered_paths,
                    "state": "REVIEW_REQUIRED" if complete else "INCOMPLETE",
                }
            )
        state = (
            "REVIEW_REQUIRED"
            if all(row["state"] == "REVIEW_REQUIRED" for row in language_results)
            and len(observed) == len(workers)
            else "INCOMPLETE"
        )
        result.update(
            languages=language_results,
            workers=[
                {key: value for key, value in row.items() if key != "action_id"}
                for row in workers
            ],
            candidate_sha256=execution["candidate_sha256"],
            sources=inventory["files"],
            source_current=current,
            remaining_gaps=execution.get("gaps", []),
            findings=[
                finding for row in observed for finding in row.get("findings", [])
            ],
            verification="SCOPED" if state == "REVIEW_REQUIRED" else "INCOMPLETE",
        )
    return _lane(
        "non_python_security",
        state=state,
        applicable=bool(non_python),
        result=result,
        basis="The bundled AST lane does not cover non-Python source languages; native observations are bounded by captured paths and obligations.",
        next_action=(
            "Run and verify language-specific CodeQL/Semgrep or equivalent worker receipts for: "
            + ", ".join(non_python)
            if non_python
            else "No non-Python source was discovered."
        ),
        denominator_state=("SCOPED" if state == "REVIEW_REQUIRED" else "UNMEASURED")
        if non_python
        else "MEASURED",
    )


def _documentation_integrity_lane(
    documentation_count: int,
) -> dict[str, Any]:
    applicable = bool(documentation_count)
    return _lane(
        "documentation_integrity",
        state="NOT_MEASURED" if applicable else "NOT_APPLICABLE",
        applicable=applicable,
        result={"files_discovered": documentation_count},
        basis="Documentation was inventoried separately from executable source; links, examples and product claims need explicit documentation checks.",
        next_action=(
            "Run canonical-document, link, example and claim-boundary checks for the documentation set."
            if applicable
            else "No supported documentation files were discovered."
        ),
        denominator_state="UNMEASURED" if applicable else "MEASURED",
    )


def _workflow_integrity_lane(workspace: Path) -> dict[str, Any]:
    workflow_dir = workspace / ".github" / "workflows"
    if not workflow_dir.is_dir() or not list(workflow_dir.glob("*.y*ml")):
        return _lane(
            "workflow_integrity",
            state="NOT_APPLICABLE",
            applicable=False,
            basis="No GitHub workflow files were discovered.",
            next_action="Declare a CI profile if external workflow integrity is in scope.",
            denominator_state="MEASURED",
        )
    from .workflow_audit import audit_action_pins

    result, error = _safe(
        lambda: audit_action_pins(workspace),
        error_action="Repair workflow evidence and rerun.",
    )
    if error:
        result["next_action"] = error
    return _lane(
        "workflow_integrity",
        state=_state_for_findings(result),
        applicable=True,
        result=result,
        basis="GitHub workflow syntax and immutable action/container reference pinning.",
        next_action=result.get(
            "next_action", "Pin every workflow action to an immutable revision."
        ),
    )


def _requirement_runtime_lanes(
    workspace: Path, code_count: int
) -> list[dict[str, Any]]:
    from .attribution import requirement_coverage
    from .runtime_coverage import read_runtime_coverage_report

    requirement = requirement_coverage(workspace)
    applies = bool(requirement.get("applicable"))
    requirement_lane = _lane(
        "requirement_to_test_coverage",
        state=(
            "PASS"
            if requirement.get("status") == "complete"
            else "NOT_APPLICABLE"
            if not applies
            else "INCOMPLETE"
        ),
        applicable=applies,
        result=requirement,
        basis="Requirement manifest to non-hollow smoke-test mapping when an app blueprint declares it.",
        next_action=(
            "Resolve uncovered requirements."
            if applies
            else "No app requirement manifest declared."
        ),
        denominator_state="MEASURED" if applies else "UNDECLARED",
    )

    runtime = read_runtime_coverage_report(workspace, include_files=True)
    runtime_state = (
        "PASS"
        if runtime.get("state") == "OBSERVED"
        and runtime.get("receipt_status") == "VERIFIED"
        else "NOT_MEASURED"
        if runtime.get("state") == "NOT_RUN"
        else "INCOMPLETE"
    )
    runtime_lane = _lane(
        "runtime_coverage",
        state=runtime_state,
        applicable=bool(code_count),
        result=runtime,
        basis="Hash-bound Coverage.py statement and branch evidence; runtime counts do not prove correctness.",
        next_action="Run the project tests with the documented coverage profile and bind a clean receipt.",
        denominator_state=(
            "MEASURED" if runtime.get("state") == "OBSERVED" else "UNMEASURED"
        ),
    )
    return [requirement_lane, runtime_lane]


def _supply_chain_lane(workspace: Path) -> dict[str, Any]:
    manifests = _manifest_paths(workspace)
    receipts = _receipt_inventory(
        workspace,
        patterns=(
            "*.sbom.json",
            "*osv*.json",
            "*supply-chain*.json",
            "*provenance*.json",
        ),
    )
    has_manifests = bool(manifests)
    return _lane(
        "dependencies_and_supply_chain",
        state="NOT_MEASURED" if has_manifests else "NOT_APPLICABLE",
        applicable=has_manifests,
        result={
            "manifests": manifests,
            "worker_receipts": receipts,
            "verification": "UNVERIFIED",
        },
        basis="Dependency manifests were inventoried; advisory, SBOM and provenance workers require explicit receipts.",
        next_action=(
            "Generate a pinned SBOM and run OSV/advisory/provenance workers."
            if has_manifests
            else "No supported dependency manifest was discovered."
        ),
        denominator_state="UNMEASURED" if has_manifests else "MEASURED",
    )


def _native_domain_projection(lanes: list[dict[str, Any]]) -> dict[str, Any]:
    """Project fresh engine output, never receipt filenames, into bounded domains."""
    execution = next(
        row.get("result") or {}
        for row in lanes
        if row["measurement_id"] == "native_worker_execution"
    )
    domains = []
    findings = []
    for family in (
        "static",
        "secrets",
        "configuration",
        "dependencies",
        "runtime",
        "fuzz",
    ):
        workers = [
            row for row in execution.get("lanes", []) if row.get("family") == family
        ]
        observed = [
            row
            for row in workers
            if row.get("state") == "OBSERVED" and not row.get("gaps")
        ]
        current = bool(execution.get("candidate_sha256")) and not any(
            row.get("code")
            in {"SOURCE_CHANGED_DURING_RUN", "CANDIDATE_DRIFT", "SNAPSHOT_DRIFT"}
            for row in execution.get("gaps", [])
        )
        state = (
            "REVIEW_REQUIRED"
            if observed and len(observed) == len(workers) and current
            else "INCOMPLETE"
            if workers
            else "NOT_RUN"
        )
        domains.append(
            _lane(
                "native_" + family,
                state=state,
                applicable=True,
                result={
                    "workers": workers,
                    "observed_workers": len(observed) if current else 0,
                    "run_id": execution.get("run_id"),
                    "candidate_sha256": execution.get("candidate_sha256"),
                    "manifest_sha256": execution.get("manifest_sha256"),
                    "execution_gaps": execution.get("gaps", []),
                    "source_current": current,
                    "authority": "none",
                },
                basis="Validated native execution observations cover only the recorded paths and obligations; not whole-domain approval.",
                next_action="Review findings and worker coverage/challenge gaps; supply missing source-bound obligations and rerun affected workers.",
                denominator_state="SCOPED" if observed and current else "UNMEASURED",
            )
        )
        for worker in workers:
            findings.extend(
                {
                    **finding,
                    "family": family,
                    "engine": worker["engine"],
                    "candidate_sha256": execution.get("candidate_sha256"),
                    "run_id": execution.get("run_id"),
                    "source_current": current,
                    "worker_state": worker["state"],
                    "report_sha256": worker.get("report_sha256"),
                }
                for finding in worker.get("findings", [])
            )
    targets = {
        "dependencies": "dependencies_and_supply_chain",
        "runtime": "runtime_coverage",
    }
    for family, target in targets.items():
        lane = next(row for row in lanes if row["measurement_id"] == target)
        domain = next(
            row for row in domains if row["measurement_id"] == "native_" + family
        )
        lane["result"]["native_observations"] = domain
    return {"domains": domains, "findings": findings, "authority": "none"}


def _deep_audit_report(
    lanes: list[dict[str, Any]],
    python_count: int,
    languages: list[str],
    max_files: int | None = None,
) -> dict[str, Any]:
    applicable = [lane for lane in lanes if lane["applicability_state"] == "APPLICABLE"]
    blocked = [lane for lane in applicable if lane["measurement_state"] == "BLOCKED"]
    unmeasured = [
        lane for lane in applicable if lane["measurement_state"] == "NOT_MEASURED"
    ]
    review_required = [
        lane for lane in applicable if lane["measurement_state"] == "REVIEW_REQUIRED"
    ]
    measured = [lane for lane in applicable if lane["measurement_state"] == "MEASURED"]
    state = (
        "BLOCKED"
        if blocked
        else "INCOMPLETE"
        if unmeasured or review_required
        else "PASS"
    )
    return {
        "schema": SCHEMA,
        "state": state,
        "scope": {
            "root": ".",
            "python_source_limit": max_files or MAX_SECURITY_SOURCE_FILES,
            "python_source_discovered": python_count,
            "languages": languages,
        },
        "lanes": lanes,
        "native_domains": _native_domain_projection(lanes),
        "coverage": {
            "applicable": len(applicable),
            "measured": len(measured),
            "blocked": len(blocked),
            "unmeasured": len(unmeasured),
            "review_required": len(review_required),
            "not_applicable": len(lanes) - len(applicable),
            "audit_rate": round(len(measured) / len(applicable), 4)
            if applicable
            else None,
        },
        "claim_boundary": "Full local orchestration of available evidence lanes; not a penetration test, runtime certification, or release approval.",
        "next_actions": [
            lane["next_action"] for lane in [*blocked, *unmeasured, *review_required]
        ],
    }


def _observed_native_lane(recorder, name, operation):
    from .operations import measured_span

    attributes = {"operation": name}
    try:
        with measured_span(recorder, name, attributes=attributes) as parent_id:
            result = operation()
            result_sha256 = _digest(result)
            attributes["result_sha256"] = result_sha256
            rows = result if isinstance(result, list) else [result]
            for row in rows:
                recorder.span(
                    row["measurement_id"],
                    parent_span_id=parent_id,
                    attributes={
                        "kind": "lane_result_observation",
                        "result_sha256": result_sha256
                        if row is result
                        else _digest(row),
                        "lane_state": row["state"],
                    },
                )
        return rows
    except Exception as exc:
        failed = _lane(
            name,
            state="BLOCKED",
            applicable=True,
            basis=_analyzer_failure_message(exc),
            next_action="Repair the failed local analyzer and rerun its affected checks.",
        )
        recorder.span(
            name + ".failure",
            parent_span_id=recorder._active.get(),
            status="ERROR",
            attributes={
                "kind": "lane_result_observation",
                "result_sha256": _digest(failed),
                "lane_state": "BLOCKED",
            },
        )
        return [failed]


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
            lambda: _documentation_integrity_lane(int(file_types.get("docs", 0))),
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
        operations.sort(key=lambda operation: operation[0] == "languages")
    with measured_span(recorder, "repository_audit"):
        for name, operation in operations:
            lanes.extend(_observed_native_lane(recorder, name, operation))
            if name == "workers":
                execution = lanes[-1].get("result")
    report = _deep_audit_report(lanes, python_count, languages, max_files)
    report["telemetry"] = {
        "schema": "factory.scan-telemetry.v1",
        "trace_id": recorder.trace_id,
        "spans": recorder.spans,
        "scope": "Observed local orchestration; nested external worker internals are separate evidence.",
    }
    report["audit_sha256"] = _digest(report)
    return report


def _native_static_projection(payload):
    """Reject malformed native projections without discarding prior analyzer evidence."""
    if isinstance(payload, dict):
        findings, languages = payload.get("findings", []), payload.get("languages", [])
        valid_findings = isinstance(findings, list) and all(
            isinstance(row, dict) for row in findings
        )
        valid_languages = isinstance(languages, list) and all(
            isinstance(row, dict)
            and isinstance(row.get("language"), str)
            and row["language"]
            for row in languages
        )
        if valid_findings and valid_languages:
            return payload, None
    return (
        {},
        "E_NATIVE_PROJECTION: malformed native static projection; native findings were not admitted.",
    )


def _mixed_security_sources(workspace, python, native):
    from .deep_audit_io import _source_bytes, digest

    native_sources = native.get("sources", [])
    findings = native.get("findings", [])
    if len({row["path"] for row in native_sources}) != len(native_sources):
        raise ValueError("duplicate native source binding")
    if (native_sources or findings) and (
        native.get("source_current") is not True
        or digest(native_sources) != native.get("candidate_sha256")
    ):
        raise ValueError("native source inventory is not current and bound")
    sources = {}
    for row in [*python.get("sources", []), *native_sources]:
        binding = {"path": row["path"], "sha256": row["sha256"]}
        if binding["path"] in sources and sources[binding["path"]] != binding:
            raise ValueError("conflicting source bindings")
        sources[binding["path"]] = binding
    for binding in sources.values():
        raw, _ = _source_bytes(workspace, binding["path"])
        if sha256(raw).hexdigest() != binding["sha256"]:
            raise ValueError("source binding changed")
    identities = [
        (row.get("lane_id"), row.get("finding_id", row.get("id"))) for row in findings
    ]
    if any(not isinstance(key, str) or not key for _, key in identities) or len(
        set(identities)
    ) != len(identities):
        raise ValueError("missing or duplicate native finding identity")
    for row in findings:
        if sources.get(row.get("path"), {}).get("sha256") != row.get(
            "source_sha256"
        ) or not row.get("source_sha256"):
            raise ValueError("native finding source is unbound")
    return [sources[path] for path in sorted(sources)]


def _mixed_security_report(workspace, python, native, projection_error=None):
    """Assemble observations without extending the Python producer's policy or seals."""
    error = projection_error
    native_findings = native.get("findings", [])
    try:
        sources = _mixed_security_sources(workspace, python, native)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        error = "E_NATIVE_PROJECTION: " + _analyzer_failure_message(exc)
        sources = python.get("sources", [])
    if error:
        native_findings = []
    findings = [*python.get("findings", []), *native_findings]
    result = {
        "schema": "factory.mixed-security-audit.v1",
        "marker": "MIXED_SECURITY_AUDIT_INCOMPLETE",
        "state": python["state"]
        if python.get("state") in {"INVALID", "BLOCKED"}
        else "INVALID"
        if error
        else "INCOMPLETE",
        "findings": findings,
        "finding_counts": dict(
            sorted(
                Counter(
                    row.get("code")
                    or row.get("rule_id")
                    or row.get("id")
                    or "UNCLASSIFIED"
                    for row in findings
                ).items()
            )
        ),
        "sources": sources,
        "source_binding_count": len(sources),
        "source_manifest_sha256": _digest(sources),
        "candidate_sha256": native.get("candidate_sha256"),
        "candidate_scope": "native_execution_inventory",
        "python_ast_security": python,
        "policy_scope": "python_ast_security",
        "python_finding_conservation": python.get("finding_conservation", {}),
        "finding_conservation": {
            "state": "FAILED" if error else "UNASSESSED",
            "scope": "mixed_diagnostic_identity_multiplicity",
            "expected_raw_rows": len(python.get("findings", []))
            + len(native.get("findings", [])),
            "physical_raw_rows": len(findings),
            "python_rows": len(python.get("findings", [])),
            "native_raw_rows": len(native_findings),
            "native_policy_state": "UNASSESSED",
        },
        "policy_scopes": {
            "native_static": {
                "state": "UNASSESSED",
                "raw_rows": len(native_findings),
                "admitted_rows": None,
            }
        },
        "languages": native.get("languages", []),
        "audit_coverage": {
            "complete": False,
            "measurement_state": "incomplete",
            "python_ast_security": python.get("audit_coverage", {}),
            "native_static": {
                "measurement_state": native.get("verification", "UNAVAILABLE")
            },
        },
        "claim_boundary": "Python policy and producer seals apply only to python_ast_security. Native rows are source-bound observations, not supported defects or release approval.",
        "action_summary": "Review source-bound findings and remaining language obligations; native observations grant no approval.",
    }
    for key in (
        "message",
        "oracle_context",
        "finding_tier_report",
        "action_packets",
        "selected_defect_policy",
        "defect_policy_decision",
    ):
        if key in python:
            result[key] = python[key]
    if error:
        result["native_projection_error"] = error
    return {**result, "audit_sha256": _digest(result)}, error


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


def _scan_static_security(
    workspace: Path,
    inventory: dict[str, Any],
    oracle_options: dict[str, str] | None = None,
    max_files: int | None = None,
    source_partition: tuple[int, int] | None = None,
) -> dict[str, Any]:
    python_count = int(inventory.get("file_types", {}).get("python", 0))
    if not python_count:
        return {
            "state": "NO_SOURCES",
            "findings": [],
            "audit_coverage": {"measurement_state": "not_applicable"},
            "action_summary": "No eligible Python sources were found; no static security conclusions were drawn.",
        }
    try:
        from .review_audits import load_tenant_read_contract, security_scan

        calls, bindings, contract = load_tenant_read_contract(
            workspace, ".factory/tenant-read-contract.json"
        )
        return security_scan(
            workspace,
            max_files=max_files,
            source_partition=source_partition,
            tenant_read_calls=tuple(calls),
            tenant_read_bindings=tuple(bindings),
            tenant_read_scopes=contract.get("scoped_reads"),
            tenant_policy_applies=contract.get("policy_applies", False),
            **(oracle_options or {}),
        )
    except Exception as exc:
        return {
            "state": "INVALID",
            "message": _analyzer_failure_message(exc),
            "findings": [],
            "audit_coverage": {"measurement_state": "invalid"},
        }


def _repo_scan_state(
    deep_audit: dict[str, Any] | None,
    static_security: dict[str, Any],
    deep: bool,
    inventory: dict[str, Any],
) -> tuple[str, str]:
    from .pytest_collection_audit import _UNAVAILABLE_COLLECTION_INPUTS

    python_security = static_security.get("python_ast_security", static_security)
    collection = python_security.get("oracle_context", {}).get(
        "static_pytest_collection", {}
    )
    if collection.get("state") in _UNAVAILABLE_COLLECTION_INPUTS:
        return "BLOCKED", "BLOCKED"
    if any(
        str(finding.get("severity", "")).upper() in {"CRITICAL", "HIGH"}
        for finding in static_security.get("findings", [])
    ):
        return "BLOCKED", "BLOCKED"
    if static_security.get("schema") == "factory.mixed-security-audit.v1":
        if static_security.get("state") in {
            "INVALID",
            "BLOCKED",
        } or python_security.get("regressions"):
            return "BLOCKED", "BLOCKED"
        if deep_audit is None or deep_audit["state"] == "PASS":
            return "INCOMPLETE", "INCOMPLETE"
    if deep_audit is not None:
        state = deep_audit["state"]
        return state, state
    findings = static_security.get("findings", [])
    if static_security.get("state") in {"BLOCKED", "INVALID"}:
        return "BLOCKED", "BLOCKED"
    if findings:
        return "INCOMPLETE", "INCOMPLETE"
    if static_security.get("regressions"):
        return "BLOCKED", "BLOCKED"
    return "INCOMPLETE", "INCOMPLETE"


SCAN_BASELINE_PATH = ".factory/scan-baseline.json"
SCAN_BASELINE_SCHEMA = "factory.scan-baseline.v1"
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_BASELINE_DEFAULT_DAYS = 90
_BASELINE_MAX_DAYS = 366
_BASELINE_MAX_BYTES = 2 * 1024 * 1024
_BASELINE_MAX_ENTRIES = 5000
_BASELINE_ENTRY_KEYS = frozenset(
    {"finding_id", "rule", "path", "severity", "owner", "reason", "expires"}
)
# These findings say the audit itself could not run. They are never a risk to accept.
_UNACCEPTABLE_FINDINGS = frozenset({"SECURITY_AUDIT_INCOMPLETE"})


def _utc_today():
    from datetime import timezone

    return datetime.now(timezone.utc).date()


def _severity_rank(severity: object) -> int:
    # Unknown labels count as MEDIUM: visible to stricter gates, never blocking by default.
    return _SEVERITY_RANK.get(str(severity or "").upper(), 2)


def _finding_rule(row: dict[str, Any]) -> str:
    return str(row.get("code") or row.get("rule_id") or "FINDING")


def _static_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    findings = (result.get("static_security") or {}).get("findings")
    if not isinstance(findings, list):
        return []
    return [row for row in findings if isinstance(row, dict)]


def _iso_day(value: object):
    from datetime import date

    # Only calendar dates: week dates such as 2026-W01-1 would sort as strings
    # after any YYYY-MM-DD and never expire.
    try:
        if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return date.fromisoformat(value)
    except ValueError:
        pass
    raise ValueError("expiry dates must be YYYY-MM-DD")


def scan_baseline_expiry(value: str | None, today=None) -> str:
    """Return the acceptance expiry: 90 days by default, never more than 366."""
    from datetime import timedelta

    day = today or _utc_today()
    if value is None:
        return (day + timedelta(days=_BASELINE_DEFAULT_DAYS)).isoformat()
    expires = _iso_day(value)
    if not 0 < (expires - day).days <= _BASELINE_MAX_DAYS:
        raise ValueError(
            f"--expires must be after today and at most {_BASELINE_MAX_DAYS} days ahead"
        )
    return expires.isoformat()


def _scan_baseline_file(root: Path, relative: str) -> Path:
    name = Path(relative)
    if not relative or name.is_absolute() or name.drive or ".." in name.parts:
        raise ValueError(f"scan baseline {relative!r} must be inside the workspace")
    workspace = Path(root).resolve()
    path = workspace / name
    if path.is_symlink() or not path.resolve().is_relative_to(workspace):
        raise ValueError(f"scan baseline {relative} must be a regular workspace file")
    return path


def _baseline_entry(entry: object, today) -> dict[str, str]:
    if not isinstance(entry, dict) or set(entry) != _BASELINE_ENTRY_KEYS:
        raise ValueError(
            "each entry needs exactly " + ", ".join(sorted(_BASELINE_ENTRY_KEYS))
        )
    if not re.fullmatch(r"[0-9a-f]{64}", str(entry["finding_id"])):
        raise ValueError("finding_id must be a 64-character lowercase hex digest")
    for key, limit in (("rule", 200), ("path", 1000), ("owner", 200), ("reason", 500)):
        value = entry[key]
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError(f"{key} must be 1-{limit} characters")
    if entry["rule"] in _UNACCEPTABLE_FINDINGS:
        raise ValueError(
            f"{entry['rule']} means the scan could not judge; it cannot be accepted"
        )
    if (
        not isinstance(entry["severity"], str)
        or entry["severity"] not in _SEVERITY_RANK
    ):
        raise ValueError("severity must be one of " + ", ".join(_SEVERITY_RANK))
    if (_iso_day(entry["expires"]) - today).days > _BASELINE_MAX_DAYS:
        raise ValueError(
            f"expires {entry['expires']} is more than {_BASELINE_MAX_DAYS} days "
            "ahead; renew acceptances instead of extending them"
        )
    return dict(entry)


def _baseline_entries(raw: bytes, today) -> list[dict[str, str]]:
    if len(raw) > _BASELINE_MAX_BYTES:
        raise ValueError("file is larger than 2 MiB")
    document = json.loads(raw.decode("utf-8"))
    if (
        not isinstance(document, dict)
        or document.get("schema") != SCAN_BASELINE_SCHEMA
        or not isinstance(document.get("entries"), list)
        or len(document["entries"]) > _BASELINE_MAX_ENTRIES
    ):
        raise ValueError(
            f"needs schema {SCAN_BASELINE_SCHEMA} and at most "
            f"{_BASELINE_MAX_ENTRIES} entries"
        )
    entries = [_baseline_entry(entry, today) for entry in document["entries"]]
    if len({entry["finding_id"] for entry in entries}) != len(entries):
        raise ValueError("finding_id values must be unique")
    return entries


def load_scan_baseline(root: Path, relative: str | None = None, *, today=None):
    """Read a committed scan baseline, or None when the default file is absent.

    Every entry names an owner, a reason and an expiry at most a year ahead.
    A malformed or unsafe file raises instead of silently accepting nothing.
    """
    name = relative or SCAN_BASELINE_PATH
    path = _scan_baseline_file(root, name)
    if relative is None and not path.exists():
        return None
    try:
        if not path.is_file():
            raise ValueError("file not found")
        raw = path.read_bytes()
        entries = _baseline_entries(raw, today or _utc_today())
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        # Any unreadable baseline refuses the scan; it never crashes into exit 1.
        raise ValueError(f"scan baseline {name}: {exc}") from exc
    digest = sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    return {"path": name, "sha256": digest, "entries": entries}


def _scan_block_reasons(result: dict[str, Any]) -> list[str]:
    """Name each block that no baseline or severity threshold may clear."""
    if result.get("state") not in {"BLOCKED", "INVALID"}:
        return []
    from .pytest_collection_audit import _UNAVAILABLE_COLLECTION_INPUTS

    static = result.get("static_security") or {}
    python = static.get("python_ast_security", static)
    findings = _static_findings(result)
    deep = result.get("deep_audit") or {}
    lanes = [
        lane
        for lane in deep.get("lanes", [])
        if isinstance(lane, dict) and lane.get("state") in {"BLOCKED", "INVALID"}
    ]
    collection = (python.get("oracle_context") or {}).get(
        "static_pytest_collection", {}
    )
    checks = (
        ("invalid", "INVALID" in (result.get("state"), result.get("verdict"))),
        ("scanner_error", bool(result.get("static_security_error"))),
        ("test_collection", collection.get("state") in _UNAVAILABLE_COLLECTION_INPUTS),
        (
            "audit_incomplete",
            any(_finding_rule(row) in _UNACCEPTABLE_FINDINGS for row in findings),
        ),
        (
            "audit_invalid",
            python.get("marker") != "SECURITY_AUDIT_COMPLETE"
            or "INVALID" in (static.get("state"), python.get("state")),
        ),
        ("regressions", bool(python.get("regressions") or static.get("regressions"))),
        ("deep_audit", deep.get("state") in {"BLOCKED", "INVALID"} and not lanes),
        ("text_integrity", bool((result.get("text_integrity") or {}).get("findings"))),
    )
    reasons = [name for name, hit in checks if hit]
    reasons += sorted(
        {
            f"lane:{lane.get('measurement_id')}"
            for lane in lanes
            if lane.get("measurement_id") != "python_ast_security"
        }
    )
    if not reasons and not any(
        _severity_rank(row.get("severity")) >= _SEVERITY_RANK["HIGH"]
        for row in findings
    ):
        reasons.append("unexplained")
    return reasons


def scan_gate(
    result: dict[str, Any],
    *,
    fail_on: str | None = None,
    baseline: dict[str, Any] | None = None,
    today=None,
) -> dict[str, Any]:
    """Decide a CI gate from findings that no unexpired baseline entry accepts.

    The receipt's own state and verdict are never changed. A block that a
    finding acceptance cannot explain stays BLOCKED.
    """
    day = (today or _utc_today()).isoformat()
    threshold = (fail_on or "high").upper()
    entries = {row["finding_id"]: row for row in (baseline or {}).get("entries", [])}
    accepted, matched, expired, fresh = _match_baseline(result, entries, day)
    failing = sum(
        count
        for severity, count in fresh.items()
        if _severity_rank(severity) >= _SEVERITY_RANK[threshold]
    )
    reasons = _scan_block_reasons(result)
    return {
        "schema": "factory.scan-gate.v1",
        "fail_on": fail_on.upper() if fail_on else None,
        "threshold": threshold,
        "decision": "BLOCKED" if reasons else "FAIL" if failing else "PASS",
        "reasons": reasons,
        "new_counts": dict(sorted(fresh.items())),
        "failing": failing,
        "accepted": len(accepted),
        "accepted_findings": [
            {key: entry[key] for key in ("finding_id", "owner", "reason", "expires")}
            for entry in sorted(accepted, key=lambda entry: entry["finding_id"])
        ],
        "expired": expired,
        "stale_entries": len(set(entries) - matched),
        "baseline": _baseline_summary(baseline, len(entries)),
    }


def _match_baseline(result: dict[str, Any], entries: dict, day: str):
    """Split findings into accepted entries and new counts by severity."""
    accepted, matched, expired, fresh = [], set(), 0, Counter()
    for row in _static_findings(result):
        entry = entries.get(row.get("finding_id"))
        if entry and (entry["rule"], entry["path"]) == (
            _finding_rule(row),
            row.get("path"),
        ):
            matched.add(entry["finding_id"])
            if entry["expires"] >= day:
                accepted.append(entry)
                continue
            expired += 1
        fresh[str(row.get("severity") or "UNKNOWN").upper()] += 1
    return accepted, matched, expired, fresh


def _baseline_summary(baseline: dict[str, Any] | None, entries: int):
    if baseline is None:
        return None
    return {"path": baseline["path"], "sha256": baseline["sha256"], "entries": entries}


def accept_scan_findings(
    result: dict[str, Any],
    baseline: dict[str, Any] | None,
    *,
    owner: str,
    reason: str,
    expires: str,
    today=None,
) -> tuple[dict[str, Any], int]:
    """Accept every current finding; keep unexpired entries and drop stale ones."""
    day = today or _utc_today()
    gate = scan_gate(result, baseline=baseline, today=day)
    _require_judged_scan(result, gate["reasons"])
    active = {row["finding_id"] for row in gate["accepted_findings"]}
    kept = {
        row["finding_id"]: row
        for row in (baseline or {}).get("entries", [])
        if row["finding_id"] in active
    }
    added = 0
    for row in _static_findings(result):
        entry = _accepted_entry(row, owner=owner, reason=reason, expires=expires)
        if entry["finding_id"] not in kept:
            kept[entry["finding_id"]] = _baseline_entry(entry, day)
            added += 1
    entries = sorted(
        kept.values(), key=lambda row: (row["path"], row["rule"], row["finding_id"])
    )
    return {"schema": SCAN_BASELINE_SCHEMA, "entries": entries}, added


def _require_judged_scan(result: dict[str, Any], reasons: list[str]) -> None:
    """Refuse to accept anything from a scan that could not judge every finding."""
    static = result.get("static_security") or {}
    python = static.get("python_ast_security", static)
    if (
        reasons
        or result.get("source_partition")
        or python.get("marker") != "SECURITY_AUDIT_COMPLETE"
    ):
        raise ValueError(
            "this scan could not judge every finding; resolve "
            f"{', '.join(reasons) or 'the incomplete audit'} and rerun"
        )


def _accepted_entry(row: dict[str, Any], **acceptance: str) -> dict[str, str]:
    finding_id = row.get("finding_id")
    if not isinstance(finding_id, str):
        raise ValueError(
            f"{_finding_rule(row)} at {row.get('path')} has no stable finding id "
            "and cannot be accepted"
        )
    severity = str(row.get("severity") or "").upper()
    return {
        "finding_id": finding_id,
        "rule": _finding_rule(row),
        "path": str(row.get("path") or ""),
        "severity": severity if severity in _SEVERITY_RANK else "MEDIUM",
        **acceptance,
    }


def write_scan_baseline(
    root: Path, relative: str | None, document: dict[str, Any]
) -> Path:
    """Replace the baseline atomically so a reviewer sees one complete diff."""
    path = _scan_baseline_file(root, relative or SCAN_BASELINE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_bytes(
        (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    os.replace(temporary, path)
    return path


def _validated_oracle_options(
    options: dict[str, str] | None,
    python_count: int,
) -> dict[str, str]:
    """Reject silently unused or partial oracle evidence before orchestration."""
    if not options:
        return {}
    required = {
        "oracle_evidence",
        "oracle_trust_root",
        "oracle_trust_sha256",
        "oracle_environment_sha256",
    }
    if set(options) != required or any(
        not isinstance(value, str) or not value.strip() for value in options.values()
    ):
        raise ValueError(
            "Runtime oracle evidence requires all four nonempty oracle options"
        )
    if not python_count:
        raise ValueError("Runtime oracle evidence requires Python sources in the scan")
    return dict(options)


def _repo_scan_next_actions(deep_audit, static_security) -> list[str]:
    """Preserve audit guidance and surface the specific tenant-read action first."""
    actions = (
        list(deep_audit["next_actions"])
        if deep_audit is not None
        else [
            "Run applicable workers and bind clean, commit-scoped receipts before treating the result as complete.",
            "Review every finding and unmeasured lane before making a merge or release decision.",
        ]
    )
    if any(
        finding.get("code") == "SECURITY_TENANT_READ_UNDECLARED"
        for finding in static_security.get("findings", [])
    ):
        actions.insert(
            0,
            "Review the observed potential ORM read for tenant scope; if tenant isolation applies, declare it in .factory/tenant-read-contract.json and bind its tenant scope.",
        )
    return actions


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
    from urllib.parse import quote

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
    return sha256(
        json.dumps(result, sort_keys=True, ensure_ascii=True).encode()
    ).hexdigest()


def _load_scan_source(
    rel_path: str,
    workspace: Path | None,
    cache: dict[str, str],
) -> str:
    if rel_path in cache:
        return cache[rel_path]
    if (
        workspace is None
        or not rel_path
        or rel_path.startswith("/")
        or ".." in Path(rel_path).parts
    ):
        cache[rel_path] = ""
        return ""
    candidate = (workspace / rel_path).resolve()
    try:
        if not candidate.is_relative_to(workspace.resolve()) or not candidate.is_file():
            cache[rel_path] = ""
            return ""
        text = candidate.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    cache[rel_path] = text
    return text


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


def attach_stable_finding_ids(
    findings: list[dict[str, Any]],
    workspace: Path | None = None,
    *,
    file_contents: dict[str, str] | None = None,
) -> None:
    """Populate edit-stable ``finding_id`` and ``legacy_finding_id`` on scan findings."""
    sources = dict(file_contents or {})
    tree_cache: dict[str, ast.AST | None] = {}
    ordinals: Counter[tuple[str, str, str, str]] = Counter()
    for row in sorted(findings, key=_finding_scan_order):
        if row.get("lane_id") and row.get("finding_id"):
            continue
        rel_path = str(row.get("path") or "")
        rule = str(row.get("code") or row.get("rule_id") or "FINDING")
        line = _finding_coordinate(row, "line")
        end_line = _finding_coordinate(row, "end_line", line)
        source = _load_scan_source(rel_path, workspace, sources)
        is_py = rel_path.endswith(".py")
        symbol = (
            _enclosing_python_symbol(source, line, tree_cache, rel_path)
            if is_py
            else ""
        )
        snippet = _normalized_code_span(source, line, end_line, is_python=is_py)
        key = (rule, rel_path, symbol, snippet)
        ordinal = ordinals[key]
        ordinals[key] += 1
        row.setdefault("legacy_finding_id", _legacy_static_finding_id(row))
        row["enclosing_symbol"] = symbol
        row["finding_id"] = _sha(
            {
                "schema": "factory.finding-id.v2",
                "rule": rule,
                "path": rel_path,
                "symbol": symbol,
                "snippet": snippet,
                "ordinal": ordinal,
            }
        )


def _validate_scan_profile(worker_config, deep, source_partition, oracle_options):
    if worker_config is not None and not deep:
        raise ValueError("--worker-config requires --deep")
    if source_partition and (deep or oracle_options):
        raise ValueError(
            "--partition requires --static-only without runtime oracle evidence"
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
) -> dict[str, Any]:
    """Run every local audit lane unless explicitly restricted to static checks.

    This is intentionally an honest first verdict: static evidence can block a
    workspace, but a clean result remains incomplete until the project supplies
    applicable runtime/test evidence.
    """
    _validate_scan_profile(worker_config, deep, source_partition, oracle_options)
    from .review_audits import _validate_source_file_limit

    max_files = _validate_source_file_limit(max_files)
    workspace = Path(root).resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    from .ops_telemetry import _measure_phase

    file_inputs = []
    with _measure_phase("source_inventory"):
        inventory = _workspace_inventory(workspace, policy=file_inputs)
    oracle_options = _validated_oracle_options(
        oracle_options, int(inventory.get("file_types", {}).get("python", 0))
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
    if isinstance(static_security.get("findings"), list):
        if deep_audit is not None:
            static_security = copy.deepcopy(static_security)
        attach_stable_finding_ids(static_security["findings"], workspace)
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
    if bind_static_scope and not deep and not source_partition:
        result["static_scope_sha256"] = _sha(["static-only", str(workspace)])
    _bind_file_policy(workspace, result, file_inputs, max_files, source_partition)
    return _seal_repo_scan_result(result, security_error, source_partition, file_inputs)


def _bind_file_policy(workspace, result, file_inputs, max_files, source_partition):
    if source_partition:
        return
    from .security_sensors.fast_checks import check_file_policy

    if result["assessment"]["files_truncated"]:
        file_inputs.append({"path": ".", "reason_code": "truncated", "directory": True})
    report = check_file_policy(
        workspace, file_inputs, max_files, static=result["static_security"]
    )
    result["file_policy"] = report
    if (report["gaps"] or report["leads"]) and result["state"] == "PASS":
        result.update(state="INCOMPLETE", verdict="INCOMPLETE")


def _polyglot_coverage(scan, error, file_inputs=()):
    """Join discovered files with source-verified observations, without reading files again."""
    inventory = scan["assessment"]
    plan = (scan.get("deep_audit") or {}).get("lanes", [])
    state = next(
        (
            row.get("state")
            for row in plan
            if row["measurement_id"] == "native_worker_execution"
        ),
        "NOT_RUN",
    )
    languages = scan["static_security"].get("languages", [])
    groups = {row["language"]: row for row in languages} if not error else {}
    if inventory["files_truncated"] or len(groups) != len(languages):
        groups.clear()
    captured = defaultdict(list)
    if groups:
        suffixes = {
            suffix for name in groups for suffix in POLYGLOT_SUFFIXES.get(name, ())
        }
        for row in file_inputs:
            path = row["path"]
            _, dot, extension = path.rpartition(".")
            suffix = dot + extension.lower()
            if suffix in suffixes and "reason_code" not in row:
                captured[suffix].append(path)
    return [
        _language_coverage(name, count, state, groups.get(name, {}), captured)
        for name, count in sorted(inventory["file_types"].items())
        if count and name in POLYGLOT_SUFFIXES
    ]


def _language_coverage(name, count, status, group, captured):
    state = status if status in ("NOT_RUN", "BLOCKED") else "INCOMPLETE"
    covered = 0
    sources, measured = group.get("sources"), group.get("covered")
    group_state = group.get("state")
    if (
        state != "INCOMPLETE"
        or group_state not in ("INCOMPLETE", "REVIEW_REQUIRED")
        or not isinstance(sources, list)
        or not all(isinstance(row, dict) for row in sources)
    ):
        return dict(language=name, sources=count, covered=covered, state=state)
    expected = _unique_coverage_paths(
        [path for suffix in POLYGLOT_SUFFIXES[name] for path in captured[suffix]]
    )
    paths = _unique_coverage_paths([row.get("path") for row in sources])
    observed = _unique_coverage_paths(group.get("covered_paths"))
    if (
        expected is not None
        and len(expected) == count
        and paths == expected
        and observed is not None
        and observed <= expected
        and type(measured) is int
        and measured == len(observed)
        and (group_state != "REVIEW_REQUIRED" or measured == count)
    ):
        covered = len(observed)
        if group_state == "REVIEW_REQUIRED":
            state = "REVIEW_REQUIRED"
    return dict(language=name, sources=count, covered=covered, state=state)


def _seal_repo_scan_result(
    result, security_error, source_partition, file_inputs
) -> dict[str, Any]:
    """Bind scanner errors and partition limits into the returned receipt."""
    if security_error:
        result["static_security_error"] = security_error
    if not source_partition and (
        rows := _polyglot_coverage(result, security_error, file_inputs)
    ):
        result["worker_coverage"] = rows
    if source_partition:
        index, count = source_partition
        inventory = result["assessment"]
        result["source_partition"] = {
            "index": index,
            "count": count,
            "scope": "partial_python_static",
            "workspace_inventory_python_files": inventory["file_types"]["python"],
            "workspace_inventory_truncated": bool(inventory["files_truncated"]),
        }
        result["evidence_limits"].insert(
            0,
            "Partial source scan. Files and context outside this partition are unmeasured.",
        )
    identity = (
        result if result["deep_audit"] is None else _scan_identity_projection(result)
    )
    result["scan_sha256"] = _sha(identity)
    result["run_receipt_sha256"] = _sha(result)
    return result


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
    for mod in list(sys.modules.values()):
        path = getattr(mod, "__file__", None)
        if path and os.path.realpath(path) == target:
            seen["loaded"] = True
class _Check:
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
    json.dump({"loaded": seen["loaded"] or bool(lines), "exit": code, "lines": sorted(lines)}, handle)
sys.exit(code if seen["loaded"] or code != 0 else 86)
"""


def _first_proof_inventory(root: Path, test=None, *, sources=None):
    """Count test-name hints and retain only bounded Python inputs for this invocation."""
    files, counts, errors = [], Counter(), Counter()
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
        for name in sorted(names):
            if name.endswith(".py") and (
                name.startswith("test_") or name.endswith("_test.py")
            ):
                path = Path(folder) / name
                if selected and path.relative_to(root).as_posix() != selected:
                    continue
                total += 1
                if len(files) < FIRST_PROOF_MAX_TEST_FILES:
                    files.append(path)
            elif name.endswith(_PROOF_HINT_SUFFIXES):
                _count_proof_hint(counts, folder, name)
    return files, {
        "python_test_files": len(files),
        "omitted_python_files": total - len(files),
        "unreadable_directories": errors["unreadable"],
        "other_language_test_files": dict(sorted(counts.items())),
    }


def _count_proof_hint(counts, folder, name):
    for language, suffixes in FIRST_PROOF_OTHER_TEST_PATTERNS.items():
        if name.endswith(suffixes):
            counts[language] += 1
            return
    if name.endswith(".rs") and (name == "tests.rs" or Path(folder).name == "tests"):
        counts["Rust"] += 1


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
    bases: list[Path], dotted: str
) -> tuple[Path, Path] | None:
    parts = dotted.split(".")
    for base in bases:
        for path in (
            base.joinpath(*parts).with_suffix(".py"),
            base.joinpath(*parts, "__init__.py"),
        ):
            if path.is_file():
                return path, base.parent if base.name == "src" else base
    return None


def _first_proof_imports(
    tree: Any, root: Path, test_path: Path
) -> dict[str, tuple[Path, str, Path]]:
    """Map names a test can call to (module file, function, import root)."""
    bases = _first_proof_bases(root, test_path)
    names: dict[str, tuple[Path, str, Path]] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found = _first_proof_resolve_module(bases, node.module)
            for alias in node.names if found else []:
                names[alias.asname or alias.name] = (found[0], alias.name, found[1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                found = _first_proof_resolve_module(bases, alias.name)
                if found is not None:
                    key = (alias.asname or alias.name) + ".*"
                    names[key] = (found[0], "*", found[1])
    return names


def _first_proof_calls(
    test: Any, names: dict[str, tuple[Path, str, Path]]
) -> list[tuple[Path, str, Path]]:
    calls: list[tuple[Path, str, Path]] = []
    for node in ast.walk(test):
        func = node.func if isinstance(node, ast.Call) else None
        if isinstance(func, ast.Name) and func.id in names:
            calls.append(names[func.id])
        elif isinstance(func, ast.Attribute):
            owner = ast.unparse(func.value) + ".*"
            if owner in names:
                calls.append((names[owner][0], func.attr, names[owner][2]))
    return calls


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


def _first_proof_test_candidates(
    root: Path,
    test_path: Path,
    cache: dict[Path, Any],
    seen: set[tuple[Path, str]],
    wanted=None,
) -> list[dict[str, Any]]:
    parsed = _first_proof_parse(test_path, cache)
    if parsed is None:
        return []
    names = _first_proof_imports(parsed[1], root, test_path)
    rel = test_path.relative_to(root).as_posix()
    out = []
    for test_name, test in _first_proof_tests(parsed[1]):
        if wanted and not _first_proof_matches(f"{rel}::{test_name}", wanted):
            continue
        for module, func_name, base in _first_proof_calls(test, names):
            if (module, func_name) in seen or module.resolve() == test_path.resolve():
                continue
            if _first_proof_function(module, func_name, cache) is None:
                continue
            seen.add((module, func_name))
            out.append(
                {
                    "nodeid": f"{rel}::{test_name}",
                    "base": base.relative_to(root).as_posix(),
                    "nodeid_in_base": test_path.relative_to(base).as_posix()
                    + "::"
                    + test_name,
                    "module_file": module.relative_to(root).as_posix(),
                    "function": func_name,
                    "asserts": _first_proof_asserts(test),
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
    files, survey = _first_proof_inventory(root, test)
    cache, seen, out = {}, set(), []
    for path in files:
        candidates = _first_proof_test_candidates(root, path, cache, seen, test)
        if changed is not None:
            candidates = _changed_candidates(root, candidates, changed, cache)
        out.extend(candidates)
        if len(out) >= FIRST_PROOF_MAX_CANDIDATES:
            break
    if not out:
        _survey_reasons(root, files, survey, cache)
    return sorted(out[:FIRST_PROOF_MAX_CANDIDATES], key=_first_proof_rank), survey


FIRST_PROOF_OTHER_TEST_PATTERNS = {
    "JavaScript/TypeScript": (
        ".test.js",
        ".test.ts",
        ".spec.js",
        ".spec.ts",
        ".test.tsx",
        ".spec.tsx",
        ".test.jsx",
        ".test.mjs",
        ".spec.mjs",
        ".spec.jsx",
        ".test.cjs",
        ".spec.cjs",
    ),
    "C": ("_test.c", "Test.c"),
    "C++": ("_test.cpp", "Test.cpp", "_test.cc", "_test.cxx"),
    "Go": ("_test.go",),
    "Java": ("Test.java", "Tests.java"),
    "Ruby": ("_spec.rb", "_test.rb"),
    "PHP": ("Test.php",),
    "Kotlin": ("Test.kt", "Tests.kt"),
    "Swift": ("Tests.swift", "Test.swift"),
}


_PROOF_HINT_SUFFIXES = tuple(
    suffix for group in FIRST_PROOF_OTHER_TEST_PATTERNS.values() for suffix in group
) + (".rs",)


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
        unreadable_python_files=sum(cache.get(path) is None for path in files),
    )


def _first_proof_skip_reasons(
    root: Path, test_path: Path, cache: dict[Path, Any]
) -> list[str]:
    """One entry per test in the file: why it would be skipped, or 'usable'."""
    parsed = _first_proof_parse(test_path, cache)
    if parsed is None:
        return []
    names = _first_proof_imports(parsed[1], root, test_path)
    return [
        _first_proof_skip_reason(_first_proof_calls(test, names), cache)
        for _name, test in _first_proof_tests(parsed[1])
    ]


def _first_proof_skip_reason(calls: list, cache: dict[Path, Any]) -> str:
    if not calls:
        return "no_repo_function_call"
    usable = any(_first_proof_function(m, f, cache) is not None for m, f, _b in calls)
    return "usable" if usable else "function_not_breakable"


def _first_proof_other_tests(root: Path) -> dict[str, int]:
    return _first_proof_inventory(root)[1]["other_language_test_files"]


def first_proof_changed_lines(root: Path, since: str) -> dict[str, set[int]]:
    """Compare the merge base with current tracked bytes, including index edits."""
    import subprocess

    def git(*args: str):
        return subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotePath=false", *args],
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
            check=False,
        )

    revision = git("rev-parse", "--verify", "--end-of-options", since + "^{commit}")
    if revision.returncode == 0:
        pinned = revision.stdout.strip()
        merge_base = git("merge-base", pinned, "HEAD")
        baseline = merge_base.stdout.strip() if merge_base.returncode == 0 else pinned
        done = git(
            "diff",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            baseline,
            "--",
        )
        if done.returncode == 0:
            return _first_proof_parse_diff(done.stdout)
    raise AdoptionError(
        "E_FIRST_PROOF_BASE_UNAVAILABLE",
        f"git cannot compare with {since}; fetch it first (for example"
        " actions/checkout with fetch-depth: 0)",
    )


def _first_proof_parse_diff(diff: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    path = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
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


def _changed_candidates(root, candidates, changed, cache):
    out = []
    for candidate in candidates:
        touched = changed.get(candidate["module_file"], set())
        target = _first_proof_function(
            root / candidate["module_file"], candidate["function"], cache
        )
        if target is None:
            continue
        func, _ = target
        span = set(range(func.lineno, (func.end_lineno or func.lineno) + 1))
        if touched & span:
            out.append({**candidate, "changed_lines": sorted(touched & span)})
    return out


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
    import importlib.util

    return importlib.util.find_spec("pytest") is None


def _first_proof_path_python() -> str | None:
    """The first PATH python with pytest outside our own environment, else the first one.

    The first python on PATH can be another tool's runtime that lacks pytest.
    """
    import shutil

    found = []
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        for name in ("python3", "python"):
            path = shutil.which(name, path=folder) if folder else None
            if path and path not in found and not _first_proof_own_python(Path(path)):
                found.append(path)
    usable = next((p for p in found[:6] if _first_proof_has_pytest(p)), None)
    return usable or (found[0] if found else None)


def _first_proof_has_pytest(python: str) -> bool:
    import subprocess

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


def _first_proof_choose_site(
    setup: dict[str, Any], candidate: dict[str, Any], executed: set[int]
) -> tuple[str, str, str, int] | None:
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
    sites.sort(key=lambda site: site["line"] not in changed)
    if not sites:
        return None
    return (*first_proof_apply_site(source, func, sites[0]), sites[0]["line"])


def _first_proof_trace(
    workspace: Path,
    destination: Path,
    setup: dict[str, Any],
    index: int,
    candidate: dict[str, Any],
) -> tuple[str | None, set[int]]:
    from .e2e_proof import run_supervised_command

    marker_path = destination / f"trace-{index}.json"
    facts = run_supervised_command(
        _first_proof_argv(setup, candidate, setup["original"], marker_path, "trace"),
        cwd=workspace,
        timeout_seconds=FIRST_PROOF_RUN_TIMEOUT_SECONDS,
    )
    marker = _first_proof_marker(marker_path)
    executed = set(marker.get("lines", [])) if marker else set()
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
        "timeout_seconds": FIRST_PROOF_RUN_TIMEOUT_SECONDS,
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
    negative = _first_proof_marker(markers["negative"]) or {}
    if proof["marker"] not in {"HOLLOW_E2E_TEST", "E2E_PROOF_PASS"}:
        return {"outcome": "test_failed_on_your_code"}, proof
    if not negative.get("loaded"):
        return {"outcome": "inconclusive_mutation_not_loaded"}, proof
    hollow = proof["marker"] == "HOLLOW_E2E_TEST"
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
    original, broken, broken_source, line = choice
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
    elif reasons == {"function_not_exercised"}:
        hint = "the tests found do not execute a line that can be changed in the function they call"
    else:
        hint = (
            f"none of {len(tried)} candidate tests passed on your unchanged code with"
            f" {python}; pass --python with the project's interpreter"
        )
    return AdoptionError("E_FIRST_PROOF_NOT_RUNNABLE", hint)


def _first_proof_stop(tried: list, chosen: object, started: float) -> bool:
    """Stop after five tries, or once a result exists and the time budget is spent."""
    import time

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
    import shutil

    import time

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
    import ast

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
            "Test discovery was incomplete. Narrow --root or select a readable pytest file with --test.",
        )
    if test:
        return AdoptionError(
            "E_FIRST_PROOF_TEST_NOT_FOUND",
            f"{test} is not a pytest test here that calls a function defined in this repository",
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
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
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
    from .repo_coordination import workspace_path_without_links as _janitor_inside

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
) -> tuple[str, dict | None, list[dict]]:
    from tempfile import TemporaryDirectory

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
                    changed_lines=changed,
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
    if not _t3_checkpoint_fresh(root, packets):
        raise ValueError("Worktree changed while the checkpoint proof was running")
    return result, proof, packets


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


def t3_checkpoint_first_proof(
    root: Path,
    input_path: Path,
    store: Path,
    *,
    python: str | None = None,
    status_only: bool = False,
    typescript_manifest: Path | None = None,
    native_manifest: Path | None = None,
) -> dict:
    """Run once on an exact T3 checkpoint pair or read its still-current outcome."""
    root = root.resolve(strict=True)
    checkpoint = _t3_checkpoint_identity(root, input_path)
    if typescript_manifest is not None and native_manifest is not None:
        raise ValueError("Select one reviewed manifest per checkpoint")
    selection = {
        key: _workspace_path(root, value).relative_to(root).as_posix()
        for key, value in (
            ("typescript_manifest", typescript_manifest),
            ("native_manifest", native_manifest),
        )
        if value is not None
    }
    path = store.expanduser() / (_sha(checkpoint) + ".json")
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
        result, proof, packets = _t3_checkpoint_proof(
            root, checkpoint, python, selection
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
    from itertools import islice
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
    from subprocess import SubprocessError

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
    from . import sha256_hex
    from .studio import StudioRequestError, _decision_in_force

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
    from itertools import islice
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
    from unicodedata import category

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
    if not activity:
        return []
    saved = activity["saved_tokens"]
    savings = f"{saved} saved tokens" if saved is not None else "savings unmeasured"
    if saved is not None and int(saved) < 0:
        savings = f"{-int(saved)} additional tokens"
    measured = activity.get("measured_runs", 0)
    return [
        f"Workspace bricks · {activity['running_bricks']} running · "
        f"{activity['attention_bricks']} need attention",
        f"Resolved · commands {activity['resolved_commands']} · stages {activity['resolved_stages']}",
        f"Worker budget {activity['subprocess_budget']} · {savings}",
        *(
            [
                f"Workspace usage · {activity['tokens_in']} in · {activity['tokens_out']} out · {measured} measured runs"
            ]
            if measured
            else []
        ),
    ]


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
