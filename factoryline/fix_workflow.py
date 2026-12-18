"""One-command reproduce, repair, and regression handoff.

This is an orchestration layer over the existing senior assurance contracts.
The coding agent may propose a candidate elsewhere; CF proves the supplied
original failure, repair, and negative controls in fresh temporary workspaces.
Applying a patch and release decisions remain human-owned.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from .runtime_audit_common import canonical_bytes
from .senior_assurance import SeniorAssuranceError, compare_repair, failure_brief
from . import is_sha256_hex as _is_digest
from . import PrefixedCodedError

SCHEMA = "factory.fix-workflow.v1"
INTERVENTION_SCHEMA = "factory.behavioral-intervention-summary.v1"
BRANCH_COMPARISON_SCHEMA = "factory.repair-branch-comparison.v1"
BRANCH_COMPARISON_RECEIPT_SCHEMA = "factory.repair-branch-comparison-receipt.v1"
MAX_REPAIR_BRANCHES = 8
CONTINUITY_SCHEMA = "factory.repair-continuity.v1"
MAX_REPAIR_ROUNDS = 32


class FixWorkflowError(PrefixedCodedError):
    """Stable fix-workflow input error."""


def _sha(value: object) -> str:
    return sha256(canonical_bytes(value)).hexdigest()


def _repair_binding(manifest):
    return _sha(
        {
            key: manifest[key]
            for key in ("contract_sha256", "buggy", "negative_controls")
        }
    )


def _repair_candidate(manifest):
    return _sha(
        {
            key: value
            for key, value in manifest["fixed"].items()
            if key not in {"replay_id", "source_root"}
        }
    )


def _repair_history_path(root, reference):
    if not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
        raise FixWorkflowError(
            "E_REPAIR_HISTORY", "history requires exact path/hash references"
        )
    name = reference["path"]
    if not isinstance(name, str) or Path(name).is_absolute():
        raise FixWorkflowError(
            "E_REPAIR_HISTORY", "history paths must be workspace relative"
        )
    path = root / name
    if path.is_symlink() or not path.resolve().is_relative_to(root):
        raise FixWorkflowError("E_REPAIR_HISTORY", "history path escapes workspace")
    return path


def _read_prior_attempt(root, reference):
    path = _repair_history_path(root, reference)
    try:
        max_bytes = 1_048_576
        with path.open("rb") as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("history receipt is oversized")
        receipt = json.loads(raw)
        if sha256(raw).hexdigest() != reference["sha256"]:
            raise ValueError("history file hash mismatch")
        core = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
        if receipt.get("schema") != SCHEMA or receipt.get("receipt_sha256") != _sha(
            core
        ):
            raise ValueError("history receipt digest mismatch")
        return receipt
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise FixWorkflowError("E_REPAIR_HISTORY", str(exc)) from exc


def _verify_prior_continuity(receipt, binding, prefix, rounds, max_rounds):
    try:
        history = receipt.get("continuity", {})
        manifest = history.get("repair_manifest", {})
        expected = {
            "schema": CONTINUITY_SCHEMA,
            "binding_sha256": binding,
            "prior_attempts": prefix,
            "prior_attempts_sha256": _sha(prefix),
            "candidate_sha256": _repair_candidate(manifest),
            "executed_rounds_before": rounds,
            "max_rounds": max_rounds,
            "executed_this_round": receipt.get("mode") == "execute",
        }
        valid = (
            {key: history.get(key) for key in expected} == expected
            and binding == _repair_binding(manifest)
            and receipt["contract_sha256"] == manifest["contract_sha256"]
        )
        if receipt.get("mode") in {"plan", "execute"}:
            valid = valid and receipt["behavioral_intervention"][
                "input_manifest_sha256"
            ] == _sha(manifest)
        valid = valid and receipt.get("state") in {
            "plan": {"PLAN_ONLY"},
            "execute": {"PASS", "FAIL"},
            "stopped": {"STEP_BACK", "NO_PROGRESS"},
        }.get(receipt.get("mode"), set())
        if not valid:
            raise ValueError("history binding or ordering mismatch")
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise FixWorkflowError("E_REPAIR_HISTORY", str(exc)) from exc


def _repair_history(root, manifest, prior_attempts, max_rounds):
    if type(max_rounds) is not int or not 1 <= max_rounds <= MAX_REPAIR_ROUNDS:
        raise FixWorkflowError(
            "E_REPAIR_BUDGET", "max_rounds must be an integer from 1 to 32"
        )
    references = [] if prior_attempts is None else prior_attempts
    if not isinstance(references, list) or len(references) > MAX_REPAIR_ROUNDS:
        raise FixWorkflowError(
            "E_REPAIR_HISTORY", "history must be a bounded ordered list"
        )
    binding, rounds, seen, receipts = _repair_binding(manifest), 0, set(), []
    for index, reference in enumerate(references):
        receipt = _read_prior_attempt(root, reference)
        digest = receipt["receipt_sha256"]
        if digest in seen:
            raise FixWorkflowError("E_REPAIR_HISTORY", "duplicate prior attempt")
        seen.add(digest)
        _verify_prior_continuity(
            receipt, binding, references[:index], rounds, max_rounds
        )
        rounds += receipt.get("mode") == "execute"
        receipts.append(receipt)
    return {
        "schema": CONTINUITY_SCHEMA,
        "repair_manifest": manifest,
        "binding_sha256": binding,
        "candidate_sha256": _repair_candidate(manifest),
        "prior_attempts": references,
        "prior_attempts_sha256": _sha(references),
        "executed_rounds_before": rounds,
        "max_rounds": max_rounds,
    }, receipts


def _continuity_stop(history, receipts):
    if history["executed_rounds_before"] >= history["max_rounds"]:
        return "STEP_BACK"
    for receipt in receipts:
        if (
            receipt.get("mode") == "execute"
            and receipt.get("state") == "FAIL"
            and receipt["continuity"]["candidate_sha256"] == history["candidate_sha256"]
        ):
            return "NO_PROGRESS"
    return None


def _continuity_findings(comparison, manifest, history, receipts):
    identities = set()
    controls = comparison.get("negative_controls", [])
    for finding in comparison.get("findings", []):
        scope = next(
            (
                manifest["negative_controls"][i]
                for i, row in enumerate(controls)
                if row.get("receipt_sha256") == finding.get("evidence")
            ),
            None,
        )
        identities.add(_sha([history["binding_sha256"], finding["id"], scope]))
    prior = {
        item
        for receipt in receipts
        if receipt.get("mode") == "execute"
        for item in receipt["continuity"].get("finding_ids", [])
    }
    return {
        **history,
        "finding_ids": sorted(identities),
        "recurring_finding_ids": sorted(identities & prior),
        "executed_this_round": comparison.get("executed") is True,
        "claim_boundary": "Local receipt continuity, not signer authenticity, semantic correctness, or execution approval.",
    }


def _write_fix_receipt(core, out):
    result = {**core, "receipt_sha256": _sha(core)}
    if out is not None:
        destination = Path(out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(canonical_bytes(result) + b"\n")
    return result


def _stopped_repair_result(manifest, history, receipts, stop, out):
    return _write_fix_receipt(
        {
            "schema": SCHEMA,
            "marker": "FIX_WORKFLOW_RECEIPT",
            "fix_id": manifest["comparison_id"],
            "contract_sha256": manifest["contract_sha256"],
            "mode": "stopped",
            "state": stop,
            "continuity": {**history, "finding_ids": [], "executed_this_round": False},
            "findings": receipts[-1].get("findings", []) if receipts else [],
            "next_action": "Step back and review the failed evidence; no repair replay was executed.",
            "authority": "none",
            "release_approval": False,
        },
        out,
    )


def _original_result(comparison: dict[str, Any]) -> dict[str, Any] | None:
    original = comparison.get("original")
    return original if isinstance(original, dict) else None


def _failure_brief(
    comparison: dict[str, Any], original: dict[str, Any] | None
) -> dict[str, Any] | None:
    if original is not None and comparison.get("state") == "FAIL":
        return failure_brief(original, receipt_sha256=original.get("receipt_sha256"))
    return None


def _next_action(comparison: dict[str, Any], execute: bool) -> str:
    if comparison.get("state") == "PASS":
        return "Human review may apply the candidate patch; CF does not apply or release it."
    if execute:
        return "Inspect the failure brief and repair evidence, then revise the candidate or contract."
    return "Run with --execute to reproduce the original failure and test the repair with negative controls."


def _reproduction(original: dict[str, Any] | None, execute: bool) -> dict[str, Any]:
    observed = bool(original and original.get("state") == "PASS") if execute else None
    return {
        "required": True,
        "observed": observed,
        "receipt_sha256": original.get("receipt_sha256") if original else None,
    }


def _repair_summary(comparison: dict[str, Any]) -> dict[str, Any]:
    repaired = comparison.get("repaired")
    candidate_receipt = (
        repaired.get("receipt_sha256") if isinstance(repaired, dict) else None
    )
    return {
        "candidate_receipt_sha256": candidate_receipt,
        "regression_checks": comparison.get("regression_checks"),
    }


def _negative_controls(comparison: dict[str, Any], execute: bool) -> dict[str, Any]:
    controls = comparison.get("negative_controls", [])
    regression_checks = comparison.get("regression_checks") or {}
    return {
        "required": comparison.get("negative_controls_required", len(controls)),
        "preserved": (
            regression_checks.get("negative_controls_fail") if execute else None
        ),
    }


def _unsupported_intervention_run(
    role: str, reason: str, *, process_executed: bool
) -> dict[str, Any]:
    return {
        "role": role,
        "status": "UNSUPPORTED",
        "process_executed": process_executed,
        "observed": False,
        "reason": reason,
    }


def _replay_hashes_valid(run: dict[str, Any]) -> bool:
    digest_fields = (
        "receipt_sha256",
        "source_sha256",
        "argv_sha256",
        "dependencies_sha256",
        "policy_sha256",
        "stdout_sha256",
        "stderr_sha256",
    )
    return all(_is_digest(run.get(field)) for field in digest_fields)


def _replay_outcome(
    run: dict[str, Any],
) -> tuple[int, int, bool, bool, str | None, str] | None:
    expected = run.get("expected_exit")
    actual = run.get("observed_exit")
    timed_out = run.get("timed_out")
    cleanup = run.get("cleanup")
    failure_reason = run.get("failure_reason")
    state = run.get("state")
    if (
        not isinstance(expected, int)
        or isinstance(expected, bool)
        or not isinstance(actual, int)
        or isinstance(actual, bool)
        or not isinstance(timed_out, bool)
        or not isinstance(cleanup, bool)
        or (failure_reason is not None and not isinstance(failure_reason, str))
        or state not in {"PASS", "FAIL"}
    ):
        return None
    return expected, actual, timed_out, cleanup, failure_reason, state


def _intervention_run_status(
    expected: int,
    actual: int,
    timed_out: bool,
    cleanup: bool,
    failure_reason: str | None,
    state: str,
) -> str:
    if timed_out or not cleanup:
        return "INCOMPLETE"
    if failure_reason is None and state == "PASS" and actual == expected:
        return "OBSERVED"
    mismatch = f"EXIT_MISMATCH:expected={expected}:observed={actual}"
    if failure_reason == mismatch and state == "FAIL" and actual != expected:
        return "OBSERVED"
    return "INCOMPLETE"


def _intervention_run(run: object, role: str, execute: bool) -> dict[str, Any]:
    if not execute:
        return {
            "role": role,
            "status": "NOT_EXECUTED",
            "process_executed": False,
            "observed": False,
        }
    if not isinstance(run, dict) or run.get("executed") is not True:
        return _unsupported_intervention_run(
            role,
            "comparison did not supply an executed replay receipt",
            process_executed=False,
        )
    if not _replay_hashes_valid(run):
        return _unsupported_intervention_run(
            role,
            "replay receipt is missing required hash bindings",
            process_executed=True,
        )
    outcome = _replay_outcome(run)
    if outcome is None:
        return _unsupported_intervention_run(
            role,
            "replay receipt lacks typed process outcome facts",
            process_executed=True,
        )
    expected, actual, timed_out, cleanup, failure_reason, state = outcome
    status = _intervention_run_status(
        expected, actual, timed_out, cleanup, failure_reason, state
    )
    return {
        "role": role,
        "status": status,
        "process_executed": True,
        "observed": status == "OBSERVED",
        "receipt_sha256": run["receipt_sha256"],
        "source_sha256": run["source_sha256"],
        "argv_sha256": run["argv_sha256"],
        "dependencies_sha256": run["dependencies_sha256"],
        "policy_sha256": run["policy_sha256"],
        "stdout_sha256": run["stdout_sha256"],
        "stderr_sha256": run["stderr_sha256"],
        "expected_exit": expected,
        "observed_exit": actual,
        "expected_outcome_observed": status == "OBSERVED" and actual == expected,
        "timed_out": timed_out,
        "cleanup_confirmed": cleanup,
        "failure_reason": failure_reason,
    }


def _intervention_counts(rows: list[dict[str, Any]], required: int) -> dict[str, int]:
    return {
        "required": required,
        "receipts_present": len(rows),
        "executed": sum(row.get("process_executed") is True for row in rows),
        "observed": sum(row.get("status") == "OBSERVED" for row in rows),
        "expected_failures_preserved": sum(
            row.get("status") == "OBSERVED"
            and row.get("expected_exit", 0) != 0
            and row.get("expected_outcome_observed") is True
            for row in rows
        ),
        "unexpected_outcomes": sum(
            row.get("status") == "OBSERVED"
            and row.get("expected_outcome_observed") is False
            for row in rows
        ),
        "incomplete": sum(row.get("status") == "INCOMPLETE" for row in rows),
        "unsupported": sum(row.get("status") == "UNSUPPORTED" for row in rows),
    }


def _behavioral_intervention(
    comparison: dict[str, Any], manifest: dict[str, Any], execute: bool
) -> dict[str, Any]:
    original = _intervention_run(comparison.get("original"), "original", execute)
    repaired = _intervention_run(comparison.get("repaired"), "repaired", execute)
    controls = [
        _intervention_run(item, f"negative_control_{index}", execute)
        for index, item in enumerate(comparison.get("negative_controls", []), start=1)
    ]
    rows = [original, repaired, *controls]
    required_controls = comparison.get("negative_controls_required", len(controls))
    if not isinstance(required_controls, int) or isinstance(required_controls, bool):
        required_controls = len(controls)
    status = _intervention_status(execute, controls, required_controls, rows)
    return {
        "schema": INTERVENTION_SCHEMA,
        "status": status,
        "comparison_receipt_sha256": comparison.get("receipt_sha256"),
        "input_manifest_sha256": _sha(manifest),
        "contract_sha256": comparison.get("contract_sha256"),
        "method": "bounded source-candidate replay comparison",
        "what_broke": (
            "REPRODUCED_EXPECTED_FAILURE"
            if original.get("expected_outcome_observed")
            and original.get("expected_exit", 0) != 0
            else "NOT_CONFIRMED"
        ),
        "what_restored": (
            "RESTORED_EXPECTED_SUCCESS"
            if repaired.get("expected_outcome_observed")
            and repaired.get("expected_exit") == 0
            else "NOT_CONFIRMED"
        ),
        "original": original,
        "repaired": repaired,
        "negative_controls": controls,
        "negative_control_counts": _intervention_counts(controls, required_controls),
        "claim_boundary": [
            "Describes only supplied bounded process replays and their hash-bound outcomes.",
            "Not detection-accuracy evidence, causal mechanism proof, or activation patching.",
            "Does not clear findings or apply, approve, merge, publish, or deploy a repair.",
        ],
    }


def _intervention_status(
    execute: bool,
    controls: list[dict[str, Any]],
    required_controls: int,
    rows: list[dict[str, Any]],
) -> str:
    if not execute:
        return "NOT_EXECUTED"
    if len(controls) != required_controls:
        return "UNSUPPORTED"
    if any(row["status"] == "INCOMPLETE" for row in rows):
        return "INCOMPLETE"
    if any(row["status"] == "UNSUPPORTED" for row in rows):
        return "UNSUPPORTED"
    return "OBSERVED"


def _branch_inputs(
    root: Path, value: Any
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not isinstance(value, dict) or set(value) != {
        "schema",
        "comparison_id",
        "contract_sha256",
        "original",
        "negative_controls",
        "branches",
    }:
        raise FixWorkflowError(
            "E_BRANCH_FIELDS", "branch comparison has missing or unknown fields"
        )
    if value.get("schema") != BRANCH_COMPARISON_SCHEMA:
        raise FixWorkflowError(
            "E_BRANCH_SCHEMA", "unsupported branch comparison schema"
        )
    if (
        not isinstance(value.get("comparison_id"), str)
        or not value["comparison_id"].strip()
        or len(value["comparison_id"]) > 64
    ):
        raise FixWorkflowError(
            "E_BRANCH_ID", "comparison_id must be a short non-empty string"
        )
    if not _is_digest(value.get("contract_sha256")):
        raise FixWorkflowError(
            "E_BRANCH_CONTRACT", "contract_sha256 must be lowercase SHA-256"
        )
    branches = value.get("branches")
    if not isinstance(branches, list) or not 1 <= len(branches) <= MAX_REPAIR_BRANCHES:
        raise FixWorkflowError(
            "E_BRANCH_LIMIT",
            f"branches must contain 1..{MAX_REPAIR_BRANCHES} candidates",
        )
    ids = []
    for row in branches:
        if not isinstance(row, dict) or set(row) != {"branch_id", "candidate"}:
            raise FixWorkflowError(
                "E_BRANCH_FIELDS", "each branch requires only branch_id and candidate"
            )
        identifier = row.get("branch_id")
        if (
            not isinstance(identifier, str)
            or not identifier
            or len(identifier) > 64
            or not identifier[0].isalnum()
            or any(not (c.isalnum() or c in "._-") for c in identifier)
        ):
            raise FixWorkflowError(
                "E_BRANCH_ID",
                "branch_id must use letters, digits, dot, underscore, or hyphen",
            )
        ids.append(identifier)
    if len(set(ids)) != len(ids):
        raise FixWorkflowError("E_BRANCH_DUPLICATE", "branch_id values must be unique")
    base = {
        "schema": "factory.repair-comparison.v1",
        "comparison_id": value["comparison_id"],
        "contract_sha256": value["contract_sha256"],
        "buggy": value["original"],
        "negative_controls": value["negative_controls"],
    }
    return base, branches


def _branch_repair_manifest(
    base: dict[str, Any], branch: dict[str, Any]
) -> dict[str, Any]:
    return {
        **base,
        "comparison_id": f"{base['comparison_id']}-{branch['branch_id']}",
        "fixed": branch["candidate"],
    }


def _branch_binding(base: dict[str, Any]) -> dict[str, Any]:
    return {
        "contract_sha256": base["contract_sha256"],
        "original_manifest_sha256": _sha(base["buggy"]),
        "negative_control_manifest_sha256": [
            _sha(item) for item in base["negative_controls"]
        ],
    }


def _branch_row(
    branch: dict[str, Any],
    repair: dict[str, Any],
    binding: dict[str, Any],
    comparison: dict[str, Any],
    *,
    execute: bool,
) -> dict[str, Any]:
    intervention = _behavioral_intervention(comparison, repair, execute)
    status = (
        "PLAN_ONLY"
        if not execute
        else ("OBSERVED" if intervention["status"] == "OBSERVED" else "INCOMPLETE")
    )
    return {
        "branch_id": branch["branch_id"],
        "candidate_manifest_sha256": _sha(branch["candidate"]),
        "shared_binding_sha256": _sha(binding),
        "status": status,
        "comparison_state": comparison.get("state"),
        "behavioral_intervention": intervention,
        "raw_comparison": comparison,
        "comparison_manifest_sha256": _sha(repair),
    }


def _preflight_repair_branches(
    workspace: Path, base: dict[str, Any], branches: list[dict[str, Any]]
) -> list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]:
    prepared = []
    for branch in branches:
        repair = _branch_repair_manifest(base, branch)
        try:
            plan = compare_repair(workspace, repair, execute=False)
        except SeniorAssuranceError as exc:
            raise FixWorkflowError(exc.code, exc.message) from exc
        prepared.append((branch, repair, plan))
    return prepared


def _compare_repair_branches(
    workspace: Path,
    prepared: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]],
    binding: dict[str, Any],
    *,
    execute: bool,
) -> list[dict[str, Any]]:
    results = []
    for branch, repair, plan in prepared:
        comparison = plan
        if execute:
            try:
                comparison = compare_repair(workspace, repair, execute=True)
            except SeniorAssuranceError as exc:
                comparison = {
                    "state": "INCOMPLETE",
                    "executed": False,
                    "error_code": exc.code,
                    "error": "Replay execution did not produce a complete comparison.",
                }
        results.append(
            _branch_row(branch, repair, binding, comparison, execute=execute)
        )
    return results


def _branch_batch_state(execute: bool, results: list[dict[str, Any]]) -> str:
    if not execute:
        return "PLAN_ONLY"
    complete = all(
        row["status"] == "OBSERVED" and row["raw_comparison"].get("executed") is True
        for row in results
    )
    return "COMPARED" if complete else "INCOMPLETE"


def run_repair_branch_comparison(
    root: Path,
    manifest: dict[str, Any],
    *,
    execute: bool = False,
    out: Path | None = None,
) -> dict[str, Any]:
    """Compare up to eight repair candidates under one exact contract and baseline."""
    workspace = Path(root).resolve()
    base, branches = _branch_inputs(workspace, manifest)
    binding = _branch_binding(base)
    prepared = _preflight_repair_branches(workspace, base, branches)
    results = _compare_repair_branches(workspace, prepared, binding, execute=execute)
    core = {
        "schema": BRANCH_COMPARISON_RECEIPT_SCHEMA,
        "marker": "REPAIR_BRANCH_COMPARISON_ADVISORY",
        "comparison_id": manifest["comparison_id"],
        "contract_sha256": manifest["contract_sha256"],
        "mode": "execute" if execute else "plan",
        "state": _branch_batch_state(execute, results),
        "branch_count": len(results),
        "shared_binding": binding,
        "shared_binding_sha256": _sha(binding),
        "branches": results,
        "candidate_selection": None,
        "promotion": "NONE",
        "application": "NONE",
        "release_approval": False,
        "authority": "none",
        "claim_boundary": "Each candidate is compared independently against the same original failure and controls in fresh replay workspaces. Raw outcomes are preserved; no winner is chosen, ranked, promoted, applied, or approved.",
    }
    result = {**core, "receipt_sha256": _sha(core)}
    if out is not None:
        destination = Path(out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(canonical_bytes(result) + b"\n")
    return result


def run_fix_workflow(
    root: Path,
    repair_manifest: dict[str, Any],
    *,
    execute: bool = False,
    out: Path | None = None,
    prior_attempts: list[dict[str, str]] | None = None,
    max_rounds: int = 3,
) -> dict[str, Any]:
    """Run or plan the complete fix handoff around a repair comparison manifest."""
    if (
        isinstance(repair_manifest, dict)
        and repair_manifest.get("schema") == BRANCH_COMPARISON_SCHEMA
    ):
        if prior_attempts or max_rounds != 3:
            raise FixWorkflowError(
                "E_REPAIR_HISTORY", "parallel branches are not ordered repair rounds"
            )
        return run_repair_branch_comparison(
            root, repair_manifest, execute=execute, out=out
        )
    try:
        workspace = Path(root).resolve()
        comparison = compare_repair(workspace, repair_manifest, execute=False)
        history, receipts = _repair_history(
            workspace, repair_manifest, prior_attempts, max_rounds
        )
        stop = _continuity_stop(history, receipts) if execute else None
        if stop:
            return _stopped_repair_result(repair_manifest, history, receipts, stop, out)
        if execute:
            comparison = compare_repair(workspace, repair_manifest, execute=True)
    except SeniorAssuranceError as exc:
        raise FixWorkflowError(exc.code, exc.message) from exc
    original = _original_result(comparison)
    core = {
        "schema": SCHEMA,
        "marker": "FIX_WORKFLOW_RECEIPT",
        "fix_id": comparison.get("comparison_id"),
        "contract_sha256": comparison.get("contract_sha256"),
        "mode": "execute" if execute else "plan",
        "state": comparison.get("state"),
        "reproduction": _reproduction(original, execute),
        "repair": _repair_summary(comparison),
        "negative_controls": _negative_controls(comparison, execute),
        "behavioral_intervention": _behavioral_intervention(
            comparison, repair_manifest, execute
        ),
        "failure_brief": _failure_brief(comparison, original),
        "findings": comparison.get("findings", []),
        "continuity": _continuity_findings(
            comparison, repair_manifest, history, receipts
        ),
        "next_action": _next_action(comparison, execute),
        "authority": "none",
        "release_approval": False,
        "claim_boundary": "Coordinates bounded reproduction and repair evidence; it never applies patches, approves, merges, publishes, deploys, signs, or uses credentials.",
    }
    return _write_fix_receipt(core, out)


def load_fix_json(path: Path) -> dict[str, Any]:
    """Load one bounded repair-comparison manifest from JSON."""
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise FixWorkflowError("E_FIX_JSON", str(exc)) from exc
    if not isinstance(value, dict):
        raise FixWorkflowError("E_FIX_JSON", "JSON must be an object")
    return value


_VERIFIED_FIX_SCHEMA = "factory.verified-fix-proposals.v1"
_SHELL_META = frozenset("|&;<>`$\n\r*?[]{}()~")
_FIX_MAX_FILE_BYTES = 256 * 1024


def _safe_fix_file(root: Path, rel: str) -> Path | None:
    if not rel or rel[0] in "/\\" or ".." in Path(rel).parts:
        return None
    try:
        resolved = (root / rel).resolve(strict=True)
        info = resolved.lstat()
        reparse = getattr(info, "st_file_attributes", 0) & 0x400
        if (
            not resolved.is_relative_to(root.resolve())
            or not resolved.is_file()
            or info.st_size > _FIX_MAX_FILE_BYTES
            or reparse
        ):
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _replace_subprocess_shell_line(line: str) -> tuple[str, str] | None:
    import ast
    import shlex

    try:
        parsed = ast.parse(line.strip())
    except SyntaxError:
        return None
    for call in (n for n in ast.walk(parsed) if isinstance(n, ast.Call)):
        shell_kw = next((kw for kw in call.keywords if kw.arg == "shell"), None)
        arg0 = call.args[0] if call.args else None
        if not (
            shell_kw
            and isinstance(shell_kw.value, ast.Constant)
            and shell_kw.value.value is True
        ) or not (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)):
            continue
        cmd = arg0.value
        if not cmd.strip() or any(ch in _SHELL_META for ch in cmd):
            continue
        try:
            argv = shlex.split(cmd)
        except ValueError:
            continue
        lit = repr(cmd)
        alt = '"' + cmd + '"' if '"' not in cmd else "'" + cmd + "'"
        target = lit if lit in line else (alt if alt in line else None)
        if not argv or target is None or "shell=True" not in line:
            continue
        patched = line.replace(target, repr(argv), 1).replace(
            "shell=True", "shell=False", 1
        )
        return (
            patched,
            "Replace literal shell=True string with explicit argv list and shell=False.",
        )
    return None


def _mechanical_line_patch(code: str, line: str) -> tuple[str, str] | None:
    if "yaml.load(" in line and "Loader=" not in line and "YAML" in code:
        return line.replace(
            "yaml.load(", "yaml.safe_load(", 1
        ), "Replace unsafe yaml.load() with yaml.safe_load()."
    if "verify=False" in line and any(
        t in code for t in ("TLS", "SSL", "CERT", "HTTP")
    ):
        return line.replace(
            "verify=False", "verify=True", 1
        ), "Enable TLS certificate verification (verify=True)."
    if "shell=True" in line and any(
        t in code for t in ("COMMAND", "SUBPROCESS", "SHELL")
    ):
        return _replace_subprocess_shell_line(line)
    return None


def _verify_fix_in_sandbox(
    rel: str, original_text: str, patched_text: str, code: str, line_no: int
) -> dict[str, Any]:
    import ast
    import tempfile
    from . import review_audits as audit

    try:
        ast.parse(patched_text)
    except SyntaxError as exc:
        return {
            "verified": False,
            "reason": f"Patched syntax invalid: {exc.msg}",
            "before_count": None,
            "after_count": None,
        }
    with tempfile.TemporaryDirectory(prefix="cf-fix-verify-") as td:
        before_dir, after_dir = Path(td) / "before", Path(td) / "after"
        for base, text in ((before_dir, original_text), (after_dir, patched_text)):
            dest = base / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
        r_before = audit.security_scan(before_dir, cache_enabled=False)
        r_after = audit.security_scan(after_dir, cache_enabled=False)
    f_before, f_after = r_before.get("findings", []), r_after.get("findings", [])
    still_present = any(
        f.get("code") == code and f.get("line") == line_no for f in f_after
    )
    new_codes = sorted(
        c
        for c in ({f.get("code") for f in f_after} - {f.get("code") for f in f_before})
        if c
    )
    verified = (
        (not still_present) and (not new_codes) and (len(f_after) < len(f_before))
    )
    return {
        "verified": verified,
        "reason": "Target finding eliminated with zero new findings in isolated sandbox."
        if verified
        else "Sandbox verification did not cleanly eliminate the target finding.",
        "before_count": len(f_before),
        "after_count": len(f_after),
        "before_audit_sha256": r_before.get("audit_sha256"),
        "after_audit_sha256": r_after.get("audit_sha256"),
        "new_codes": new_codes,
    }


def _build_single_fix_proposal(
    root: Path, finding: dict[str, Any], *, verify: bool
) -> dict[str, Any] | None:
    import difflib
    import hashlib

    rel = finding.get("path")
    code, line_no = str(finding.get("code") or ""), finding.get("line")
    if not isinstance(rel, str) or not isinstance(line_no, int) or line_no < 1:
        return None
    target = _safe_fix_file(root, rel)
    if target is None:
        return None
    try:
        original_text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    lines = original_text.splitlines(keepends=True)
    if line_no > len(lines):
        return None
    patch = _mechanical_line_patch(code, lines[line_no - 1])
    if patch is None:
        return None
    patched_line, rationale = patch
    patched_lines = list(lines)
    patched_lines[line_no - 1] = patched_line
    patched_text = "".join(patched_lines)
    if patched_text == original_text:
        return None
    diff = "".join(
        difflib.unified_diff(
            lines, patched_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=2
        )
    )
    proof = (
        _verify_fix_in_sandbox(rel, original_text, patched_text, code, line_no)
        if verify
        else {"verified": False, "reason": "Sandbox verification skipped."}
    )
    body = {
        "path": rel,
        "line": line_no,
        "code": code,
        "rationale": rationale,
        "diff": diff,
        "original_sha256": hashlib.sha256(original_text.encode("utf-8")).hexdigest(),
        "patched_sha256": hashlib.sha256(patched_text.encode("utf-8")).hexdigest(),
        "sandbox_proof": proof,
        "verified": bool(proof.get("verified")),
    }
    return {**body, "proposal_sha256": _sha(body)}


def propose_verified_fixes(
    root: Path,
    findings: list[dict[str, Any]],
    *,
    verify: bool = True,
    max_proposals: int = 8,
) -> dict[str, Any]:
    """Generate read-only mechanical fix proposals proven in an isolated sandbox."""
    workspace, proposals, seen = Path(root).resolve(), [], set()
    limit = max(1, min(int(max_proposals), 16))
    for f in findings:
        if len(proposals) >= limit or not isinstance(f, dict):
            continue
        key = (
            str(f.get("path") or ""),
            int(f.get("line") or 0),
            str(f.get("code") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        item = _build_single_fix_proposal(workspace, f, verify=verify)
        if item is not None:
            proposals.append(item)
    auth = {
        "auto_apply": False,
        "requires_human_approval": True,
        "workspace_modified": False,
        "publish": False,
        "deploy": False,
    }
    return {
        "schema": _VERIFIED_FIX_SCHEMA,
        "proposals": proposals,
        "total_proposals": len(proposals),
        "verified_count": sum(1 for p in proposals if p.get("verified")),
        "authority": auth,
    }


def live_verified_fixes(
    root: Path, paths: list[str], diff_scope: str
) -> dict[str, Any]:
    """Build sandbox-verified mechanical fix proposals for changed workspace Python files."""
    from . import review_audits as audit

    py_targets = [p for p in paths if p.lower().endswith(".py")]
    scoped: list[dict[str, Any]] = []
    if py_targets:
        rep = audit.security_scan(root, max_files=min(64, max(20, len(py_targets) + 8)))
        scoped = [
            f for f in rep.get("findings", []) if f.get("path") in set(py_targets)
        ]
    res = propose_verified_fixes(root, scoped, verify=bool(py_targets), max_proposals=6)
    res["diff_scope"] = diff_scope
    return res
