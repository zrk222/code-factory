"""Evidence-only operational controls for supervised software-factory work.

The module deliberately observes a local checkout; it does not create a
worktree, run a reproduction, contact a dispatcher, or merge a change.  Its
receipt makes the preconditions for those separately authorized actions
reviewable and fail-closed.
"""

from __future__ import annotations

from . import canonical_json_bytes as _canonical_encode
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from .journey_proof import (
    E2EProofError,
    JourneyProofError,
    validate_e2e_proof_receipt,
    validate_failure_capsule,
)
from .protocol import OperationsEvidenceTier, OperationsWorkKind
from . import utc_stamp as _now
from . import file_sha256 as _file_sha
from . import CodedError


MANIFEST_SCHEMA = "factory.operations-control-manifest.v1"
RECEIPT_SCHEMA = "factory.operations-control-receipt.v1"
PROJECTION_SCHEMA = "factory.operations-control-projection.v1"
RECEIPT_DIR = Path(".factory/operations-control")
MAX_BYTES = 1_048_576
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GIT_SHA = re.compile(r"^[0-9a-f]{40,64}$")
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,95}$")
_TIERS = OperationsEvidenceTier.values()
_WORK_KINDS = OperationsWorkKind.values()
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


class OperationsControlError(CodedError):
    pass


def _canonical(value: object) -> bytes:
    try:
        return _canonical_encode(value)
    except (TypeError, ValueError) as exc:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", "input must be canonical JSON"
        ) from exc


def _sha(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _exact(value: object, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", f"{label} fields must be exact"
        )
    return value


def _identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", f"{label} must be a safe identifier"
        )
    return value


def _sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", f"{label} must be a lowercase SHA-256"
        )
    return value


def _git_sha(value: object, label: str) -> str:
    if not isinstance(value, str) or not _GIT_SHA.fullmatch(value):
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA",
            f"{label} must be a 40-64 character lowercase Git hash",
        )
    return value


def _path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", f"{label} must be a workspace-relative path"
        )
    candidate = Path(value.replace("\\", "/"))
    if candidate.is_absolute() or ".." in candidate.parts:
        raise OperationsControlError(
            "E_OPS_CONTROL_PATH", f"{label} must remain beneath the workspace"
        )
    return candidate.as_posix().rstrip("/") or "."


def _paths(value: object, label: str, *, minimum: int = 0) -> list[str]:
    if not isinstance(value, list) or not minimum <= len(value) <= 128:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", f"{label} must contain {minimum}-128 paths"
        )
    result = sorted({_path(item, label) for item in value})
    if len(result) != len(value):
        raise OperationsControlError("E_OPS_CONTROL_SCHEMA", f"{label} must be unique")
    return result


def _inside(
    root: Path, relative: str, *, file: bool = False, directory: bool = False
) -> Path:
    target = (root / relative).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise OperationsControlError(
            "E_OPS_CONTROL_PATH", "path escapes workspace"
        ) from exc
    if file and not target.is_file():
        raise OperationsControlError(
            "E_OPS_CONTROL_EVIDENCE", f"required file is unavailable: {relative}"
        )
    if directory and not target.is_dir():
        raise OperationsControlError(
            "E_OPS_CONTROL_COORDINATION",
            f"required repository directory is unavailable: {relative}",
        )
    return target


def _read_json(root: Path, relative: str, label: str) -> tuple[dict[str, Any], str]:
    path = _inside(root, relative, file=True)
    if path.stat().st_size > MAX_BYTES:
        raise OperationsControlError("E_OPS_CONTROL_EVIDENCE", f"{label} is too large")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OperationsControlError(
            "E_OPS_CONTROL_EVIDENCE", f"{label} is not readable JSON"
        ) from exc
    if not isinstance(value, dict):
        raise OperationsControlError(
            "E_OPS_CONTROL_EVIDENCE", f"{label} must be a JSON object"
        )
    return value, _file_sha(path)


def _git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode:
        raise OperationsControlError(
            "E_OPS_CONTROL_GIT", completed.stderr.strip() or "git inspection failed"
        )
    return completed.stdout.strip()


def _git_facts(root: Path, base: str) -> dict[str, Any]:
    if _git(root, "rev-parse", "--is-inside-work-tree") != "true":
        raise OperationsControlError(
            "E_OPS_CONTROL_GIT", "workspace must be a Git worktree"
        )
    head = _git(root, "rev-parse", "HEAD")
    branch = _git(root, "branch", "--show-current") or "DETACHED"
    merge_base = _git(root, "merge-base", base, "HEAD")
    status = _git(root, "status", "--porcelain=v1")
    diff = _git(root, "diff", "--numstat", f"{base}...HEAD")
    changed: list[dict[str, Any]] = []
    for line in diff.splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3:
            continue
        added, deleted, path = parts
        if added == "-" or deleted == "-":
            lines = None
        else:
            lines = int(added) + int(deleted)
        changed.append(
            {
                "path": _path(path, "changed path"),
                "added": added,
                "deleted": deleted,
                "lines": lines,
            }
        )
    return {
        "head_sha": head,
        "branch": branch,
        "merge_base_sha": merge_base,
        "clean": not bool(status),
        "status_entries": len(status.splitlines()) if status else 0,
        "changed": changed,
    }


def _under(prefixes: list[str], path: str) -> bool:
    return any(
        prefix == "." or path == prefix or path.startswith(prefix.rstrip("/") + "/")
        for prefix in prefixes
    )


def _manifest_relative_path(root: Path, source: Path) -> str:
    try:
        return (
            source.resolve().relative_to(root).as_posix()
            if source.is_absolute()
            else _path(str(source), "manifest")
        )
    except ValueError as exc:
        raise OperationsControlError(
            "E_OPS_CONTROL_PATH", "manifest must remain beneath the workspace"
        ) from exc


def _validate_manifest_header(entry: dict[str, Any]) -> None:
    if entry["schema"] != MANIFEST_SCHEMA:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", f"schema must be {MANIFEST_SCHEMA}"
        )
    _identifier(entry["id"], "id")
    if entry["work_kind"] not in _WORK_KINDS:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", "work_kind must be bug_fix or feature"
        )
    if not isinstance(entry["base"], str) or not entry["base"].strip():
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", "base must be a non-empty Git revision"
        )


def _validate_isolation(value: object) -> dict[str, Any]:
    isolation = _exact(
        value,
        {"expected_branch", "expected_base_sha", "require_clean"},
        "isolation",
    )
    if (
        not isinstance(isolation["expected_branch"], str)
        or not isolation["expected_branch"].strip()
        or not isinstance(isolation["require_clean"], bool)
    ):
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", "isolation branch and clean fields are invalid"
        )
    _git_sha(isolation["expected_base_sha"], "isolation.expected_base_sha")
    return isolation


def _validate_reproduction_manifest(value: object) -> dict[str, Any]:
    reproduction = _exact(
        value,
        {
            "failure_capsule",
            "execution_receipt",
            "max_attempts",
            "attempts_used",
            "token_budget",
            "observed_tokens",
        },
        "reproduction",
    )
    for name in ("failure_capsule", "execution_receipt"):
        _path(reproduction[name], f"reproduction.{name}")
    for name in ("max_attempts", "attempts_used", "token_budget", "observed_tokens"):
        if (
            not isinstance(reproduction[name], int)
            or isinstance(reproduction[name], bool)
            or reproduction[name] < 0
        ):
            raise OperationsControlError(
                "E_OPS_CONTROL_SCHEMA",
                f"reproduction.{name} must be a non-negative integer",
            )
    if reproduction["max_attempts"] < 1:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", "reproduction.max_attempts must be at least one"
        )
    return reproduction


def _validate_change_envelope(value: object) -> dict[str, Any]:
    envelope = _exact(
        value,
        {"purpose", "max_changed_files", "max_changed_lines"},
        "change_envelope",
    )
    if not isinstance(envelope["purpose"], str) or not envelope["purpose"].strip():
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", "change_envelope.purpose is required"
        )
    for name in ("max_changed_files", "max_changed_lines"):
        if (
            not isinstance(envelope[name], int)
            or isinstance(envelope[name], bool)
            or envelope[name] < 1
        ):
            raise OperationsControlError(
                "E_OPS_CONTROL_SCHEMA",
                f"change_envelope.{name} must be a positive integer",
            )
    return envelope


def _validate_evidence(value: object) -> dict[str, Any]:
    evidence = _exact(value, {"task_kind", "tier", "artifacts"}, "evidence")
    if (
        evidence["task_kind"] not in {"logic", "visual", "interaction"}
        or evidence["tier"] not in _TIERS
    ):
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA", "evidence task_kind or tier is unsupported"
        )
    return {
        **evidence,
        "artifacts": _paths(evidence["artifacts"], "evidence.artifacts", minimum=1),
    }


def _validate_architecture(value: object) -> dict[str, Any]:
    architecture = _exact(
        value,
        {"core_paths", "interface_paths", "core_check_receipts"},
        "architecture",
    )
    core = _paths(architecture["core_paths"], "architecture.core_paths")
    interface = _paths(architecture["interface_paths"], "architecture.interface_paths")
    if any(_under(interface, item) for item in core) or any(
        _under(core, item) for item in interface
    ):
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA",
            "architecture core and interface paths must not overlap",
        )
    return {
        "core_paths": core,
        "interface_paths": interface,
        "core_check_receipts": _paths(
            architecture["core_check_receipts"],
            "architecture.core_check_receipts",
        ),
    }


def _normalize_repository(item: object, index: int) -> dict[str, Any]:
    repo = _exact(
        item,
        {"id", "path", "expected_head_sha", "dependencies"},
        f"coordination.repositories[{index}]",
    )
    return {
        "id": _identifier(repo["id"], "repository id"),
        "path": _path(repo["path"], "repository path"),
        "expected_head_sha": _git_sha(
            repo["expected_head_sha"], "repository expected_head_sha"
        ),
        "dependencies": sorted(
            {_identifier(dep, "repository dependency") for dep in repo["dependencies"]}
        ),
    }


def _validate_repositories(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not 1 <= len(value) <= 32:
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA",
            "coordination.repositories must contain 1-32 entries",
        )
    repositories = [
        _normalize_repository(item, index) for index, item in enumerate(value)
    ]
    ids = {item["id"] for item in repositories}
    if len(ids) != len(repositories) or any(
        dependency not in ids
        for item in repositories
        for dependency in item["dependencies"]
    ):
        raise OperationsControlError(
            "E_OPS_CONTROL_SCHEMA",
            "coordination repository IDs and dependencies must be unique and declared",
        )
    return repositories


def _validate_manifest(root: Path, source: Path) -> tuple[dict[str, Any], str]:
    relative = _manifest_relative_path(root, source)
    value, source_sha = _read_json(root, relative, "manifest")
    fields = {
        "schema",
        "id",
        "work_kind",
        "base",
        "scope_paths",
        "isolation",
        "reproduction",
        "change_envelope",
        "evidence",
        "architecture",
        "coordination",
    }
    entry = _exact(value, fields, "manifest")
    _validate_manifest_header(entry)
    scopes = _paths(entry["scope_paths"], "scope_paths", minimum=1)
    isolation = _validate_isolation(entry["isolation"])
    reproduction = _validate_reproduction_manifest(entry["reproduction"])
    envelope = _validate_change_envelope(entry["change_envelope"])
    evidence = _validate_evidence(entry["evidence"])
    architecture = _validate_architecture(entry["architecture"])
    coordination = _exact(entry["coordination"], {"repositories"}, "coordination")
    return {
        "id": entry["id"],
        "work_kind": entry["work_kind"],
        "base": entry["base"],
        "scope_paths": scopes,
        "isolation": isolation,
        "reproduction": reproduction,
        "change_envelope": envelope,
        "evidence": evidence,
        "architecture": architecture,
        "coordination": {
            "repositories": _validate_repositories(coordination["repositories"])
        },
        "path": relative,
    }, source_sha


def _artifact_facts(root: Path, paths: list[str]) -> list[dict[str, str]]:
    return [
        {"path": path, "sha256": _file_sha(_inside(root, path, file=True))}
        for path in paths
    ]


def _reproduction_observations(
    root: Path, value: dict[str, Any]
) -> tuple[str, bool, str, bool]:
    capsule, capsule_sha = _read_json(root, value["failure_capsule"], "failure capsule")
    receipt, receipt_sha = _read_json(
        root, value["execution_receipt"], "reproduction execution receipt"
    )
    try:
        validate_failure_capsule(root, capsule)
        capsule_ok = True
    except (JourneyProofError, TypeError, ValueError):
        capsule_ok = False
    try:
        validated_receipt = validate_e2e_proof_receipt(receipt)
        receipt_ok = (
            validated_receipt["marker"] == "E2E_POSITIVE_FAILED"
            and validated_receipt["ok"] is False
        )
    except (E2EProofError, TypeError, ValueError):
        receipt_ok = False
    return capsule_sha, capsule_ok, receipt_sha, receipt_ok


def _reproduction(
    root: Path, value: dict[str, Any], work_kind: str
) -> tuple[dict[str, Any], list[str]]:
    blockers: list[str] = []
    capsule_sha, capsule_ok, receipt_sha, receipt_ok = _reproduction_observations(
        root, value
    )
    budget_ok = (
        value["attempts_used"] <= value["max_attempts"]
        and value["observed_tokens"] <= value["token_budget"]
    )
    if work_kind == "bug_fix" and not capsule_ok:
        blockers.append("REPRO_CAPSULE_UNBOUND")
    if work_kind == "bug_fix" and not receipt_ok:
        blockers.append("REPRO_NOT_OBSERVED")
    if not budget_ok:
        blockers.append("REPRO_BUDGET_EXCEEDED")
    return {
        "failure_capsule": {
            "path": value["failure_capsule"],
            "sha256": capsule_sha,
            "bound": capsule_ok,
        },
        "execution_receipt": {
            "path": value["execution_receipt"],
            "sha256": receipt_sha,
            "reproduced": receipt_ok,
        },
        "budget": {
            "max_attempts": value["max_attempts"],
            "attempts_used": value["attempts_used"],
            "token_budget": value["token_budget"],
            "observed_tokens": value["observed_tokens"],
            "within_budget": budget_ok,
        },
        "escalation": "human_shepherd" if blockers else None,
    }, blockers


def _tier_ok(task_kind: str, tier: str) -> bool:
    return {
        "logic": {"logs_metrics", "visual_pair", "interaction_video"},
        "visual": {"visual_pair", "interaction_video"},
        "interaction": {"interaction_video"},
    }[task_kind].__contains__(tier)


def _change_control_facts(
    manifest: dict[str, Any], git: dict[str, Any]
) -> tuple[list[str], list[dict[str, Any]], int, list[str]]:
    blockers: list[str] = []
    isolation = manifest["isolation"]
    if git["branch"] != isolation["expected_branch"]:
        blockers.append("ISOLATION_BRANCH_DRIFT")
    if git["merge_base_sha"] != isolation["expected_base_sha"]:
        blockers.append("ISOLATION_BASE_DRIFT")
    if isolation["require_clean"] and not git["clean"]:
        blockers.append("ISOLATION_WORKTREE_DIRTY")
    changed = git["changed"]
    paths = [item["path"] for item in changed]
    if any(not _under(manifest["scope_paths"], path) for path in paths):
        blockers.append("CHANGE_SCOPE_ESCAPE")
    envelope = manifest["change_envelope"]
    measured_lines = sum(
        item["lines"] for item in changed if isinstance(item["lines"], int)
    )
    binary_paths = [item["path"] for item in changed if item["lines"] is None]
    if len(changed) > envelope["max_changed_files"]:
        blockers.append("CHANGE_ENVELOPE_FILE_LIMIT")
    if measured_lines > envelope["max_changed_lines"] or binary_paths:
        blockers.append("CHANGE_ENVELOPE_LINE_LIMIT")
    return blockers, changed, measured_lines, binary_paths


def _evidence_architecture_facts(
    workspace: Path, manifest: dict[str, Any], paths: list[str]
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    blockers: list[str] = []
    evidence = manifest["evidence"]
    evidence_ok = _tier_ok(evidence["task_kind"], evidence["tier"])
    if not evidence_ok:
        blockers.append("EVIDENCE_TIER_TOO_WEAK")
    artifacts = _artifact_facts(workspace, evidence["artifacts"])
    architecture = manifest["architecture"]
    core_changed = sorted(
        path for path in paths if _under(architecture["core_paths"], path)
    )
    interface_changed = sorted(
        path for path in paths if _under(architecture["interface_paths"], path)
    )
    unclassified = sorted(
        path
        for path in paths
        if path not in core_changed and path not in interface_changed
    )
    checks = _artifact_facts(workspace, architecture["core_check_receipts"])
    if core_changed and not checks:
        blockers.append("CORE_CHECK_RECEIPT_MISSING")
    if unclassified:
        blockers.append("ARCHITECTURE_ZONE_UNCLASSIFIED")
    evidence_facts = {
        "task_kind": evidence["task_kind"],
        "tier": evidence["tier"],
        "tier_sufficient": evidence_ok,
        "artifacts": artifacts,
    }
    architecture_facts = {
        "core_changed": core_changed,
        "interface_changed": interface_changed,
        "unclassified_changed": unclassified,
        "core_check_receipts": checks,
    }
    return evidence_facts, architecture_facts, blockers


def _coordination_facts(
    workspace: Path, repositories: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[str]]:
    current_repositories = []
    blockers: list[str] = []
    for item in repositories:
        repo_path = _inside(workspace, item["path"], directory=True)
        try:
            actual = _git(repo_path, "rev-parse", "HEAD")
            valid = actual == item["expected_head_sha"]
        except OperationsControlError:
            actual, valid = None, False
        current_repositories.append(
            {**item, "actual_head_sha": actual, "current": valid}
        )
        if not valid:
            blockers.append("COORDINATION_REPOSITORY_DRIFT")
    return current_repositories, blockers


def _next_action(blockers: list[str]) -> dict[str, str]:
    reproduction_needs_review = any(item.startswith("REPRO_") for item in blockers)
    if reproduction_needs_review:
        return {
            "action": "human_shepherd_review",
            "reason": "A reproduction budget or observation needs human review.",
        }
    if blockers:
        return {
            "action": "repair_operations_contract",
            "reason": "One or more operational preconditions are unproven.",
        }
    return {
        "action": "review_evidence_packet",
        "reason": "All declared local operational controls are currently satisfied; merge and execution authority remain external.",
    }


def _operations_control_core(
    manifest: dict[str, Any],
    manifest_sha: str,
    git: dict[str, Any],
    blockers: list[str],
    reproduction: dict[str, Any],
    changed: list[dict[str, Any]],
    measured_lines: int,
    binary_paths: list[str],
    evidence: dict[str, Any],
    architecture: dict[str, Any],
    repositories: list[dict[str, Any]],
) -> dict[str, Any]:
    isolation = manifest["isolation"]
    envelope = manifest["change_envelope"]
    return {
        "schema": RECEIPT_SCHEMA,
        "marker": "OPS_CONTROL_READY" if not blockers else "OPS_CONTROL_BLOCKED",
        "manifest": {
            "path": manifest["path"],
            "sha256": manifest_sha,
            "id": manifest["id"],
            "work_kind": manifest["work_kind"],
        },
        "isolation": {
            "git": {
                key: git[key]
                for key in (
                    "head_sha",
                    "branch",
                    "merge_base_sha",
                    "clean",
                    "status_entries",
                )
            },
            "expected": isolation,
            "host_isolation_verified": False,
            "claim_boundary": "Git facts verify a local worktree state only; they do not prove a sandbox, network egress policy, VM, container, or remote runtime.",
        },
        "reproduction": reproduction,
        "change_envelope": {
            "purpose": envelope["purpose"],
            "limits": {
                "max_changed_files": envelope["max_changed_files"],
                "max_changed_lines": envelope["max_changed_lines"],
            },
            "changed": changed,
            "measured": {
                "file_count": len(changed),
                "line_count": measured_lines,
                "binary_paths": binary_paths,
            },
        },
        "evidence": evidence,
        "architecture": architecture,
        "coordination": {"repositories": repositories},
        "blockers": sorted(set(blockers)),
        "next_action": _next_action(blockers),
        "authority": dict(AUTHORITY),
        "scope_limits": [
            "This receipt never creates a worktree, runs a reproduction, starts an agent, dispatches a task, repairs code, merges, publishes, deploys, sends a message, or accesses credentials.",
            "Observed token and attempt values are supplied evidence; Code Factory preserves them as declared measurements and does not infer hidden model usage.",
        ],
    }


def _write_operations_control_receipt(
    workspace: Path,
    manifest: dict[str, Any],
    core: dict[str, Any],
    out: Path | None,
) -> dict[str, Any]:
    # Timestamp is part of the immutable receipt, not projection-only metadata.
    # Otherwise an attacker can alter the apparent issuance time without
    # invalidating the local receipt hash.
    core["created_at"] = _now()
    receipt = {**core, "receipt_sha256": _sha(core)}
    target_relative = _path(
        str(out)
        if out
        else (
            RECEIPT_DIR / f"{manifest['id']}-{receipt['receipt_sha256'][:12]}.json"
        ).as_posix(),
        "output",
    )
    target = _inside(workspace, target_relative)
    if not _under([RECEIPT_DIR.as_posix()], target_relative):
        raise OperationsControlError(
            "E_OPS_CONTROL_PATH", "output must remain under .factory/operations-control"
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
    return {**receipt, "path": target_relative}


def assess_operations_control(
    root: Path, manifest_path: Path, out: Path | None = None
) -> dict[str, Any]:
    """Write a local operational-readiness receipt without dispatching any work."""
    workspace = Path(root).resolve()
    manifest, manifest_sha = _validate_manifest(workspace, manifest_path)
    git = _git_facts(workspace, manifest["base"])
    blockers, changed, measured_lines, binary_paths = _change_control_facts(
        manifest, git
    )
    reproduction, repro_blockers = _reproduction(
        workspace, manifest["reproduction"], manifest["work_kind"]
    )
    blockers.extend(repro_blockers)
    paths = [item["path"] for item in changed]
    evidence, architecture, evidence_blockers = _evidence_architecture_facts(
        workspace, manifest, paths
    )
    blockers.extend(evidence_blockers)
    repositories, coordination_blockers = _coordination_facts(
        workspace, manifest["coordination"]["repositories"]
    )
    blockers.extend(coordination_blockers)
    core = _operations_control_core(
        manifest,
        manifest_sha,
        git,
        blockers,
        reproduction,
        changed,
        measured_lines,
        binary_paths,
        evidence,
        architecture,
        repositories,
    )
    return _write_operations_control_receipt(workspace, manifest, core, out)


def operations_control_projection(root: Path) -> dict[str, Any]:
    """Project valid local operating-envelope receipts without dispatching work."""
    workspace = Path(root).resolve()
    receipts: list[dict[str, Any]] = []
    invalid: list[str] = []
    directory = workspace / RECEIPT_DIR
    if directory.is_dir():
        for path in sorted(directory.glob("*.json"))[:200]:
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                core = {
                    key: value[key]
                    for key in value
                    if key not in {"receipt_sha256", "path"}
                }
                if value.get("schema") != RECEIPT_SCHEMA or value.get(
                    "receipt_sha256"
                ) != _sha(core):
                    raise ValueError("receipt digest mismatch")
                receipts.append(
                    {
                        "path": path.relative_to(workspace).as_posix(),
                        "id": value["manifest"]["id"],
                        "marker": value["marker"],
                        "blocker_count": len(value.get("blockers", [])),
                        "created_at": value.get("created_at"),
                        "receipt_sha256": value["receipt_sha256"],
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
    return {
        "schema": PROJECTION_SCHEMA,
        "marker": "OPS_CONTROL_READ_ONLY",
        "receipt_count": len(receipts),
        "ready_count": sum(item["marker"] == "OPS_CONTROL_READY" for item in receipts),
        "blocked_count": sum(
            item["marker"] == "OPS_CONTROL_BLOCKED" for item in receipts
        ),
        "invalid_count": len(invalid),
        "latest": receipts[-1] if receipts else None,
        "receipts": receipts[-20:],
        "invalid": invalid[:100],
        "authority": dict(AUTHORITY),
        "claim_boundary": "Read-only local operations-control facts. The projection does not execute a reproduction, create a worktree, dispatch an agent, or authorize a merge or release.",
    }


def operations_control_template() -> dict[str, Any]:
    """Return a secret-free manifest template for reviewed operating preconditions."""
    return {
        "schema": "factory.operations-control-template.v1",
        "manifest_schema": MANIFEST_SCHEMA,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Template only. Fill every digest and receipt path from local reviewed evidence; it creates no worktree and performs no provider or agent action.",
        "manifest": {
            "schema": MANIFEST_SCHEMA,
            "id": "replace-with-control-id",
            "work_kind": "bug_fix",
            "base": "replace-with-base-revision",
            "scope_paths": ["src"],
            "isolation": {
                "expected_branch": "replace-with-branch",
                "expected_base_sha": "replace-with-40-or-64-char-lowercase-git-hash",
                "require_clean": True,
            },
            "reproduction": {
                "failure_capsule": ".factory/journey-proof/failure.json",
                "execution_receipt": ".factory/e2e/repro.json",
                "max_attempts": 2,
                "attempts_used": 1,
                "token_budget": 10000,
                "observed_tokens": 0,
            },
            "change_envelope": {
                "purpose": "replace-with-one-reviewable-purpose",
                "max_changed_files": 20,
                "max_changed_lines": 1000,
            },
            "evidence": {
                "task_kind": "logic",
                "tier": "logs_metrics",
                "artifacts": ["replace-with-local-evidence-file"],
            },
            "architecture": {
                "core_paths": ["src"],
                "interface_paths": ["web"],
                "core_check_receipts": ["replace-with-local-core-check"],
            },
            "coordination": {
                "repositories": [
                    {
                        "id": "primary",
                        "path": ".",
                        "expected_head_sha": "replace-with-40-or-64-char-lowercase-git-hash",
                        "dependencies": [],
                    }
                ]
            },
        },
    }


def integration_review(receipt, *, policy=None, provenance=None):
    """Shadow-route the exact local evidence; neither accept nor merge a change."""
    from .pr_assurance import (
        integration_receipt_facts,
        integration_provenance,
        ControlPlaneError,
    )

    try:
        paths, qualified = integration_receipt_facts(receipt)
    except ControlPlaneError as exc:
        raise OperationsControlError("E_INTEGRATION_RECEIPT", str(exc)) from exc
    if policy is None:
        policy = dict(
            schema="factory.integration-shadow-policy.v1",
            policy_version="local-v1",
            sensitive_paths=[],
            low_risk_max_files=10,
            require_signed=True,
        )
    _exact(
        policy,
        {
            "schema",
            "policy_version",
            "sensitive_paths",
            "low_risk_max_files",
            "require_signed",
        },
        "shadow policy",
    )
    _identifier(policy["policy_version"], "policy version")
    if (
        policy["schema"] != "factory.integration-shadow-policy.v1"
        or type(policy["require_signed"]) is not bool
        or type(policy["low_risk_max_files"]) is not int
        or not 1 <= policy["low_risk_max_files"] <= 128
    ):
        raise OperationsControlError("E_INTEGRATION_POLICY", "invalid shadow policy")
    prefixes = [
        path.casefold() for path in _paths(policy["sensitive_paths"], "sensitive paths")
    ]
    sensitive = [
        path
        for path in paths
        if _under(prefixes, path.casefold())
        or re.search(
            r"auth|access|payment|billing|migration|alembic|dependencies|\.github/|"
            r"(?:^|/)(?:schema\.sql|requirements[^/]*\.txt|package\.json|pyproject\.toml|go\.(?:mod|sum)|"
            r"cargo\.toml|pom\.xml|build\.gradle(?:\.kts)?|pipfile|gemfile|composer\.json)$|\.lock$|(?:lock|shrinkwrap)\.(?:json|yaml)$",
            path,
            re.I,
        )
    ]
    try:
        producer = integration_provenance(receipt, policy, provenance)
    except ControlPlaneError as exc:
        raise OperationsControlError("E_INTEGRATION_PROVENANCE", str(exc)) from exc
    reasons = [
        name
        for enabled, name in (
            (not qualified, "incomplete_integration_proof"),
            (policy["require_signed"], "required_signature_unverified"),
            (bool(sensitive), "sensitive_paths"),
            (len(paths) > policy["low_risk_max_files"], "broad_change"),
            (producer["mode"] == "model", "provider_unattested"),
        )
        if enabled
    ]
    result = dict(
        schema="factory.integration-review.v1",
        evidence_qualified=qualified,
        freshness_verified=False,
        signature_verified=False,
        recommendation="human_review" if reasons else "ready_for_review",
        reasons=reasons,
        sensitive_paths=sensitive,
        policy_sha256=_sha(policy),
        provenance=producer,
        provenance_sha256=_sha(producer),
        portfolio=dict(
            receipt_sha256=receipt["receipt_sha256"],
            scope_sha256=_sha(paths),
            verdict_reuse=False,
        ),
        authority=dict(AUTHORITY),
    )
    return {**result, "receipt_sha256": _sha(result)}
