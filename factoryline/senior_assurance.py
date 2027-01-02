"""Bounded senior-engineering assurance controls for 0.46.3.

The controls in this module are deliberately provider-neutral and zero-authority:
they make a replayable observation, compare a repair against the original
failure, explain why a proof may be reused, and turn a failed receipt into an
actionable briefing.  They do not approve, publish, deploy, sign, or contact
external systems.
"""

from __future__ import annotations

import copy
import base64
import hashlib
import json
import math
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from .assembly_process import run_cli_detailed
from .run_metrics import BenchmarkError, classification_metrics
from .runtime_audit_common import (
    MAX_ARTIFACT_BYTES,
    MAX_NATIVE_ARTIFACTS,
    RuntimeAuditError,
    canonical_bytes,
    exact_keys,
    read_stable_json,
    relative_path,
    reject_secret_material,
    require_digest,
    require_int,
    require_str,
    sha256_bytes,
)
from . import utc_iso as _now
from . import CodedError, PrefixedCodedError, compat_sha as _lineage_digest
from .graph_lineage import GraphForensicsError, verify_graph_lineage


REPLAY_MANIFEST_SCHEMA = "factory.replay-manifest.v1"
REPLAY_RECEIPT_SCHEMA = "factory.replay-receipt.v1"
REPAIR_SCHEMA = "factory.repair-comparison.v1"
REUSE_REQUEST_SCHEMA = "factory.evidence-reuse-request.v1"
REUSE_RECEIPT_SCHEMA = "factory.evidence-reuse.v1"
BRIEF_SCHEMA = "factory.failure-brief.v1"
INCIDENT_TRIAGE_SCHEMA = "factory.incident-triage.v1"
INCIDENT_REGRESSION_INTAKE_SCHEMA = "factory.incident-regression-intake.v1"
INCIDENT_REGRESSION_PACKET_SCHEMA = "factory.exposed-regression-packet.v1"
ACTIVATION_EXPERIMENT_SCHEMA = "factory.activation-experiment-observation.v1"
RECALL_SCHEMA = "factory.defect-recall.v1"
RECALL_OBSERVATIONS_SCHEMA = "factory.defect-recall-observations.v1"
RECALL_RECEIPT_SCHEMA = "factory.defect-recall-receipt.v1"

_INCIDENT_LEVELS = {"debug": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}
_INCIDENT_LIMITS = {"event_id": 128, "source": 256, "message": 2048, "timestamp": 64}
_ACTIVATION_HOOKS = (
    "reset_cache",
    "baseline",
    "clean",
    "corrupt",
    "denoise",
    "noise",
    "measure",
)

MAX_FILES = 1024
MAX_TREE_BYTES = 32 * 1024 * 1024
MAX_PREVIEW = 2048
MAX_ARGV = 64
MAX_ENV = 32
SECRET_NAME = re.compile(
    r"(?i)(secret|token|password|credential|private[_-]?key|api[_-]?key|authorization)"
)
IGNORED_TREE_NAMES = {
    ".git",
    ".factory",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
}


class SeniorAssuranceError(PrefixedCodedError):
    """A bounded input, execution, or evidence-reuse failure."""


def _sha(value: object) -> str:
    return sha256_bytes(canonical_bytes(value))


def _write_json(out: Path | None, value: dict[str, Any]) -> dict[str, Any]:
    if out is None:
        return value
    target = Path(out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(canonical_bytes(value))
    return value


def _load_json(path: Path) -> tuple[dict[str, Any], str]:
    try:
        value, digest = read_stable_json(Path(path))
    except RuntimeAuditError as exc:
        raise SeniorAssuranceError(exc.code, exc.message) from exc
    return value, digest


def _inside(root: Path, raw: str, label: str) -> tuple[Path, str]:
    if not isinstance(raw, str) or not raw.strip():
        raise SeniorAssuranceError("E_REPLAY_PATH", f"{label} must be a non-empty path")
    base = Path(root).resolve()
    candidate = (
        (base / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
    )
    try:
        relative = candidate.relative_to(base)
    except ValueError as exc:
        raise SeniorAssuranceError(
            "E_REPLAY_PATH_ESCAPE", f"{label} escapes the workspace"
        ) from exc
    current = base
    for part in relative.parts:
        current /= part
        if current.is_symlink():
            raise SeniorAssuranceError(
                "E_REPLAY_SYMLINK",
                f"{label} traverses a symlink: {relative.as_posix()}",
            )
    return candidate, relative.as_posix() or "."


def _file_digest(path: Path, label: str) -> str:
    if path.is_symlink() or not path.is_file():
        raise SeniorAssuranceError(
            "E_REPLAY_INPUT", f"{label} is not a regular file: {path}"
        )
    raw = path.read_bytes()
    if len(raw) > MAX_ARTIFACT_BYTES * 16:
        raise SeniorAssuranceError(
            "E_REPLAY_INPUT_SIZE", f"{label} exceeds the bounded input size"
        )
    return sha256_bytes(raw)


def _normalize_workspace_path(value: str) -> tuple[str, ...] | None:
    """Normalize a workspace-relative path, returning None for unsafe input."""
    normalized = value.replace("\\", "/").strip()
    if not normalized or normalized in {".", "./"}:
        return ()
    # Changed paths and receipt inputs are workspace-relative. Treat absolute
    # or traversal-bearing values as unsafe so callers fail closed and execute
    # the gate instead of reusing evidence.
    if normalized.startswith("/") or (
        len(normalized) >= 2 and normalized[0].isalpha() and normalized[1] == ":"
    ):
        return None
    parts = tuple(
        part for part in normalized.strip("/").split("/") if part and part != "."
    )
    if any(part == ".." for part in parts):
        return None
    return parts


def _paths_intersect(left: str, right: str) -> bool:
    """Match workspace paths by component, including directory/file overlap."""
    a, b = _normalize_workspace_path(left), _normalize_workspace_path(right)
    if a is None or b is None:
        return False
    # The workspace root intersects every workspace-relative path.
    if not a or not b:
        return True
    return (
        a == b
        or (len(a) < len(b) and b[: len(a)] == a)
        or (len(b) < len(a) and a[: len(b)] == b)
    )


def _tree_snapshot(source: Path) -> list[dict[str, Any]]:
    if source.is_symlink() or not source.is_dir():
        raise SeniorAssuranceError(
            "E_REPLAY_SOURCE", f"source_root is not a regular directory: {source}"
        )
    rows: list[dict[str, Any]] = []
    total = 0
    for candidate in sorted(source.rglob("*")):
        relative_parts = candidate.relative_to(source).parts
        if any(part in IGNORED_TREE_NAMES for part in relative_parts):
            continue
        if candidate.is_symlink():
            raise SeniorAssuranceError(
                "E_REPLAY_SYMLINK", f"source tree contains a symlink: {candidate}"
            )
        if not candidate.is_file():
            continue
        size = candidate.stat().st_size
        total += size
        if len(rows) >= MAX_FILES or total > MAX_TREE_BYTES:
            raise SeniorAssuranceError(
                "E_REPLAY_SOURCE_LIMIT",
                "source tree exceeds the bounded file or byte limit",
            )
        rows.append(
            {
                "path": candidate.relative_to(source).as_posix(),
                "sha256": _file_digest(candidate, "source file"),
                "size": int(size),
            }
        )
    if not rows:
        raise SeniorAssuranceError(
            "E_REPLAY_SOURCE_EMPTY",
            "source_root must contain at least one regular file",
        )
    return rows


def _source_digest(source: Path) -> tuple[str, list[dict[str, Any]]]:
    rows = _tree_snapshot(source)
    return _sha(rows), rows


def _descriptor_digest(root: Path, value: object, label: str) -> str:
    if isinstance(value, str):
        return require_digest(value, label)
    if not isinstance(value, dict):
        raise SeniorAssuranceError(
            "E_REPLAY_DIGEST", f"{label} must be a digest or descriptor"
        )
    try:
        exact_keys(value, {"sha256"}, {"path"})
        digest = require_digest(value["sha256"], f"{label}.sha256")
    except RuntimeAuditError as exc:
        raise SeniorAssuranceError(exc.code, exc.message) from exc
    if "path" in value:
        path, _ = _inside(root, value["path"], f"{label}.path")
        observed = _file_digest(path, f"{label}.path")
        if observed != digest:
            raise SeniorAssuranceError(
                "E_REPLAY_DIGEST_MISMATCH", f"{label}.path digest does not match"
            )
    return digest


def _validate_env_name(key: object) -> str:
    if (
        not isinstance(key, str)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key)
        or SECRET_NAME.search(key)
    ):
        raise SeniorAssuranceError(
            "E_REPLAY_SECRET",
            f"secret-shaped environment name is not allowed: {key}",
        )
    return key


def _validate_env_value(key: str, value: object) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 256
        or any(ord(char) < 32 for char in value)
    ):
        raise SeniorAssuranceError(
            "E_REPLAY_ENV", f"environment value for {key} is invalid"
        )
    if SECRET_NAME.search(value):
        raise SeniorAssuranceError(
            "E_REPLAY_SECRET",
            f"secret-shaped environment value is not allowed: {key}",
        )
    return value


def _validate_env(value: object) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > MAX_ENV:
        raise SeniorAssuranceError("E_REPLAY_ENV", "env must be a bounded mapping")
    return {
        _validate_env_name(key): _validate_env_value(str(key), item)
        for key, item in value.items()
    }


def _validate_argv(value: object) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_ARGV:
        raise SeniorAssuranceError("E_REPLAY_ARGV", "argv must contain 1..64 strings")
    if any(
        not isinstance(item, str)
        or not item
        or len(item) > 512
        or any(ord(char) < 32 for char in item)
        for item in value
    ):
        raise SeniorAssuranceError("E_REPLAY_ARGV", "argv contains an invalid item")
    if any(SECRET_NAME.search(item) for item in value):
        raise SeniorAssuranceError(
            "E_REPLAY_SECRET", "argv contains secret-shaped material"
        )
    return list(value)


def validate_replay_manifest(root: Path, value: dict[str, Any]) -> dict[str, Any]:
    """Validate a replay contract and its source/input digests without executing it."""
    try:
        reject_secret_material(value)
        exact_keys(
            value,
            {
                "schema",
                "replay_id",
                "source_root",
                "source_sha256",
                "dependencies_sha256",
                "policy_sha256",
                "input_files",
                "argv",
                "expected_exit",
                "timeout_seconds",
                "max_output_bytes",
                "contract_sha256",
            },
            {
                "env",
                "description",
                "authority",
                "marker",
                "dependencies",
                "policy",
                "capture_outputs",
            },
        )
        if value.get("schema") != REPLAY_MANIFEST_SCHEMA:
            raise RuntimeAuditError(
                "E_REPLAY_SCHEMA", "schema must be factory.replay-manifest.v1"
            )
        replay_id = require_str(value["replay_id"], "replay_id", maximum=128)
        source, source_root = _inside(root, value["source_root"], "source_root")
        source_sha256 = require_digest(value["source_sha256"], "source_sha256")
        dependencies_sha256 = _descriptor_digest(
            root, value["dependencies_sha256"], "dependencies_sha256"
        )
        policy_sha256 = _descriptor_digest(
            root, value["policy_sha256"], "policy_sha256"
        )
        input_files = value["input_files"]
        if not isinstance(input_files, list) or len(input_files) > MAX_FILES:
            raise RuntimeAuditError(
                "E_REPLAY_INPUT", "input_files must be a bounded list"
            )
        inputs: list[dict[str, Any]] = []
        for index, item in enumerate(input_files):
            if not isinstance(item, dict):
                raise RuntimeAuditError(
                    "E_REPLAY_INPUT", f"input_files[{index}] must be an object"
                )
            exact_keys(item, {"path", "sha256"})
            path, relative = _inside(root, item["path"], f"input_files[{index}].path")
            digest = require_digest(item["sha256"], f"input_files[{index}].sha256")
            observed = _file_digest(path, f"input_files[{index}]")
            if observed != digest:
                raise RuntimeAuditError(
                    "E_REPLAY_DIGEST_MISMATCH",
                    f"input_files[{index}] digest does not match",
                )
            inputs.append({"path": relative, "sha256": digest})
        argv = _validate_argv(value["argv"])
        env = _validate_env(value.get("env"))
        expected_exit = require_int(
            value["expected_exit"], "expected_exit", minimum=-255, maximum=255
        )
        timeout_seconds = require_int(
            value["timeout_seconds"], "timeout_seconds", minimum=1, maximum=300
        )
        max_output_bytes = require_int(
            value["max_output_bytes"], "max_output_bytes", minimum=1, maximum=1_048_576
        )
        contract_sha256 = require_digest(value["contract_sha256"], "contract_sha256")
    except RuntimeAuditError as exc:
        raise SeniorAssuranceError(exc.code, exc.message) from exc
    observed_source_sha256, _ = _source_digest(source)
    if observed_source_sha256 != source_sha256:
        raise SeniorAssuranceError(
            "E_REPLAY_SOURCE_CHANGED", "source_sha256 does not match source_root"
        )
    return {
        "schema": REPLAY_MANIFEST_SCHEMA,
        "replay_id": replay_id,
        "source_root": source_root,
        "source_sha256": source_sha256,
        "dependencies_sha256": dependencies_sha256,
        "policy_sha256": policy_sha256,
        "input_files": sorted(inputs, key=lambda item: item["path"]),
        "argv": argv,
        "env": env,
        "expected_exit": expected_exit,
        "timeout_seconds": timeout_seconds,
        "max_output_bytes": max_output_bytes,
        "contract_sha256": contract_sha256,
        **(
            {"capture_outputs": validate_capture_outputs(value["capture_outputs"])}
            if "capture_outputs" in value
            else {}
        ),
    }


def validate_capture_outputs(value: object) -> list[str]:
    """Close report export authority to explicit local report artifact paths."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_NATIVE_ARTIFACTS:
        raise SeniorAssuranceError(
            "E_REPLAY_OUTPUT", "capture_outputs must be a bounded nonempty list"
        )
    paths = []
    for raw in value:
        if not isinstance(raw, str) or not raw.startswith(".factory/reports/"):
            raise SeniorAssuranceError(
                "E_REPLAY_OUTPUT", "only .factory/reports/ artifacts may be captured"
            )
        parts = raw.split("/")
        if any(part in {"", ".", ".."} for part in parts) or any(
            char in raw for char in "\\:\x00"
        ):
            raise SeniorAssuranceError("E_REPLAY_OUTPUT", "unsafe report path")
        paths.append(raw)
    if len(set(path.casefold() for path in paths)) != len(paths):
        raise SeniorAssuranceError("E_REPLAY_OUTPUT", "report ownership must be unique")
    return sorted(paths)


def _captured_reports(workspace: Path, normalized: dict) -> list[dict]:
    from .proof_reuse import _path_has_symlink, _stable_file_read

    rows = []
    remaining = normalized["max_output_bytes"]
    for relative in normalized.get("capture_outputs", []):
        path = workspace / relative
        if _path_has_symlink(workspace, relative) or not path.resolve().is_relative_to(
            workspace.resolve()
        ):
            raise OSError("unsafe report link")
        identity, digest = _stable_file_read(path, label="runner report")
        if path.stat().st_nlink != 1:
            raise OSError("report is multiply linked")
        if identity["size"] > remaining:
            raise OSError("report output budget exceeded")
        data = path.read_bytes()
        if len(data) > remaining or hashlib.sha256(data).hexdigest() != digest:
            raise OSError("report changed during capture")
        if (identity, digest) != _stable_file_read(path, label="runner report"):
            raise OSError("report identity changed during capture")
        remaining -= len(data)
        rows.append(
            {
                "path": relative,
                "sha256": digest,
                "bytes": len(data),
                "data_base64": base64.b64encode(data).decode("ascii"),
            }
        )
    return rows


def _copy_source(source: Path, destination: Path) -> None:
    def ignore(_directory: str, names: list[str]) -> set[str]:
        return {name for name in names if name in IGNORED_TREE_NAMES}

    shutil.copytree(source, destination, copy_function=shutil.copy2, ignore=ignore)


def _process_environment(normalized: dict[str, Any]) -> dict[str, str]:
    """Build a minimal declared environment without reading the parent environment."""
    executable = shutil.which(normalized["argv"][0])
    path = str(Path(executable).parent) if executable else ""
    result = {
        "PATH": path,
        "SystemRoot": "C:\\Windows",
        "WINDIR": "C:\\Windows",
        "TEMP": "",
        "TMP": "",
        "PYTHONIOENCODING": "utf-8",
    }
    result.update(normalized["env"])
    return result


def _execute_in_workspace(source: Path, normalized: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="factory-replay-") as temporary:
        sandbox_root = Path(temporary) / "workspace"
        _copy_source(source, sandbox_root)
        result = run_cli_detailed(
            normalized["argv"][0],
            normalized["argv"][1:],
            sandbox_root,
            env=_process_environment(normalized),
            timeout=normalized["timeout_seconds"],
            max_stream_bytes=normalized["max_output_bytes"],
        )
        if (
            normalized.get("capture_outputs")
            and result.get("exit_code") == normalized["expected_exit"] == 0
            and result.get("cleanup_confirmed")
            and result.get("streams_closed")
            and not result.get("reason")
        ):
            result["captured_outputs"] = _captured_reports(sandbox_root, normalized)
        return result


def _record_process_result(
    result: dict[str, Any], normalized: dict[str, Any], outcome: dict[str, Any]
) -> None:
    outcome.update(
        {
            "observed_exit": result.get("exit_code"),
            "stdout": result.get("stdout", b"")[: normalized["max_output_bytes"]],
            "stderr": result.get("stderr", b"")[: normalized["max_output_bytes"]],
            "cleanup": bool(result.get("cleanup_confirmed"))
            and bool(result.get("streams_closed")),
        }
    )
    if "captured_outputs" in result:
        outcome["captured_outputs"] = result["captured_outputs"]
    reason = str(result.get("reason") or "")
    if reason == "stage timed out":
        outcome.update({"timed_out": True, "failure_reason": "TIMEOUT"})
    elif reason:
        outcome["failure_reason"] = reason.upper().replace(" ", "_")
    elif not result.get("ok") and outcome["observed_exit"] is None:
        outcome["failure_reason"] = "EXECUTION_ERROR:LAUNCH_FAILED"


def _finalize_process_outcome(
    outcome: dict[str, Any], normalized: dict[str, Any], started: float
) -> dict[str, Any]:
    outcome["cleanup"] = bool(outcome["cleanup"])
    outcome["duration_ms"] = max(0, int((time.monotonic() - started) * 1000))
    if (
        outcome["failure_reason"] is None
        and not outcome["timed_out"]
        and outcome["observed_exit"] != normalized["expected_exit"]
    ):
        outcome["failure_reason"] = (
            f"EXIT_MISMATCH:expected={normalized['expected_exit']}:observed={outcome['observed_exit']}"
        )
    outcome["state"] = (
        "PASS" if outcome["failure_reason"] is None and outcome["cleanup"] else "FAIL"
    )
    return outcome


def _capture_process(source: Path, normalized: dict[str, Any]) -> dict[str, Any]:
    """Run a bounded argv in a copied workspace and normalize its observations."""
    started = time.monotonic()
    outcome: dict[str, Any] = {
        "timed_out": False,
        "observed_exit": None,
        "stdout": b"",
        "stderr": b"",
        "cleanup": False,
        "failure_reason": None,
    }
    try:
        result = _execute_in_workspace(source, normalized)
        _record_process_result(result, normalized, outcome)
    except (OSError, ValueError) as exc:
        outcome.update(
            {"failure_reason": f"EXECUTION_ERROR:{type(exc).__name__}", "cleanup": True}
        )
    return _finalize_process_outcome(outcome, normalized, started)


def _bounded_output(value: object) -> bytes:
    if isinstance(value, bytes):
        return value[:MAX_PREVIEW]
    return str(value or "").encode("utf-8")[:MAX_PREVIEW]


def _verify_replay_inputs(root: Path, source: Path, normalized: dict[str, Any]) -> None:
    source_after, _ = _source_digest(source)
    if source_after != normalized["source_sha256"]:
        raise SeniorAssuranceError(
            "E_REPLAY_SOURCE_CHANGED", "source changed during replay"
        )
    for item in normalized["input_files"]:
        path = root / item["path"]
        if _file_digest(path, "input") != item["sha256"]:
            raise SeniorAssuranceError(
                "E_REPLAY_INPUT_CHANGED", f"input changed during replay: {item['path']}"
            )


def _replay_base(normalized: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": REPLAY_RECEIPT_SCHEMA,
        "marker": "REPLAY_SOURCE_AND_POLICY_BOUND",
        "replay_id": normalized["replay_id"],
        "source_root": normalized["source_root"],
        "source_sha256": normalized["source_sha256"],
        "dependencies_sha256": normalized["dependencies_sha256"],
        "policy_sha256": normalized["policy_sha256"],
        "input_files": normalized["input_files"],
        "argv": normalized["argv"],
        "argv_sha256": _sha(normalized["argv"]),
        "contract_sha256": normalized["contract_sha256"],
        "expected_exit": normalized["expected_exit"],
        "isolation": "fresh_temporary_workspace_and_process",
        "sandbox_boundary": "process_boundary_only; no_kernel_or_container_claim",
        "authority": "none",
        "release_approval": False,
        "created_at": _now(),
    }


def run_replay(
    root: Path,
    manifest: dict[str, Any],
    *,
    execute: bool = False,
    out: Path | None = None,
) -> dict[str, Any]:
    """Reproduce one candidate in a fresh temporary process workspace.

    This is a bounded process/workspace isolation boundary, not a kernel or
    container sandbox, and the candidate receives no signing credentials.
    """
    root = Path(root).resolve()
    normalized = validate_replay_manifest(root, manifest)
    source = root / normalized["source_root"]
    base = _replay_base(normalized)
    if not execute:
        receipt = {
            **base,
            "state": "PLAN_ONLY",
            "executed": False,
            "cleanup": None,
            "timed_out": None,
            "observed_exit": None,
            "stdout_sha256": None,
            "stderr_sha256": None,
            "stdout_preview": "",
            "stderr_preview": "",
            "duration_ms": None,
            "failure_reason": None,
            "reproducer": {
                "argv": normalized["argv"],
                "cwd": normalized["source_root"],
            },
        }
        receipt["receipt_sha256"] = _sha(receipt)
        return _write_json(out, receipt)
    outcome = _capture_process(source, normalized)
    _verify_replay_inputs(root, source, normalized)
    receipt = {
        **base,
        "executed": True,
        **(
            {"captured_outputs": outcome["captured_outputs"]}
            if "captured_outputs" in outcome
            else {}
        ),
        "state": outcome["state"],
        "cleanup": outcome["cleanup"],
        "timed_out": outcome["timed_out"],
        "observed_exit": outcome["observed_exit"],
        "stdout_sha256": sha256_bytes(outcome["stdout"]),
        "stderr_sha256": sha256_bytes(outcome["stderr"]),
        "stdout_preview": outcome["stdout"].decode("utf-8", errors="replace")[
            :MAX_PREVIEW
        ],
        "stderr_preview": outcome["stderr"].decode("utf-8", errors="replace")[
            :MAX_PREVIEW
        ],
        "duration_ms": outcome["duration_ms"],
        "failure_reason": outcome["failure_reason"],
        "reproducer": {
            "argv": normalized["argv"],
            "cwd": normalized["source_root"],
            "contract_sha256": normalized["contract_sha256"],
        },
    }
    receipt["receipt_sha256"] = _sha(receipt)
    return _write_json(out, receipt)


def _repair_header(value: dict[str, Any]) -> tuple[str, str, list[Any]]:
    try:
        reject_secret_material(value)
        exact_keys(
            value,
            {
                "schema",
                "comparison_id",
                "contract_sha256",
                "buggy",
                "fixed",
                "negative_controls",
            },
            {"expectations_changed", "review", "description", "authority"},
        )
        if value.get("schema") != REPAIR_SCHEMA:
            raise RuntimeAuditError(
                "E_REPAIR_SCHEMA", "schema must be factory.repair-comparison.v1"
            )
        comparison_id = require_str(
            value["comparison_id"], "comparison_id", maximum=128
        )
        contract_sha256 = require_digest(value["contract_sha256"], "contract_sha256")
        negative_controls = value["negative_controls"]
        if (
            not isinstance(negative_controls, list)
            or not 1 <= len(negative_controls) <= 32
        ):
            raise RuntimeAuditError(
                "E_REPAIR_CONTROLS", "negative_controls must contain 1..32 manifests"
            )
    except RuntimeAuditError as exc:
        raise SeniorAssuranceError(exc.code, exc.message) from exc
    return comparison_id, contract_sha256, negative_controls


def _repair_manifests(
    root: Path,
    value: dict[str, Any],
    contract_sha256: str,
    negative_controls: list[Any],
) -> dict[str, Any]:
    manifests = {
        "buggy": validate_replay_manifest(root, value["buggy"]),
        "fixed": validate_replay_manifest(root, value["fixed"]),
    }
    manifests["negative_controls"] = [
        validate_replay_manifest(root, item) for item in negative_controls
    ]
    if (
        manifests["buggy"]["contract_sha256"] != contract_sha256
        or manifests["fixed"]["contract_sha256"] != contract_sha256
        or any(
            item["contract_sha256"] != contract_sha256
            for item in manifests["negative_controls"]
        )
    ):
        raise SeniorAssuranceError(
            "E_REPAIR_CONTRACT",
            "all replay manifests must bind the same approved contract",
        )
    if manifests["buggy"]["source_sha256"] == manifests["fixed"]["source_sha256"]:
        raise SeniorAssuranceError(
            "E_REPAIR_NO_CHANGE", "fixed candidate must differ from the original source"
        )
    if (
        manifests["buggy"]["expected_exit"] == 0
        or manifests["fixed"]["expected_exit"] != 0
        or any(item["expected_exit"] == 0 for item in manifests["negative_controls"])
    ):
        raise SeniorAssuranceError(
            "E_REPAIR_EXPECTATIONS",
            "buggy and negative controls must fail while fixed must pass",
        )
    return manifests


def _repair_expectation_review(value: dict[str, Any]) -> tuple[bool, Any]:
    changed = value.get("expectations_changed", False)
    if not isinstance(changed, bool):
        raise SeniorAssuranceError(
            "E_REPAIR_REVIEW", "expectations_changed must be boolean"
        )
    review = value.get("review")
    if changed:
        if (
            not isinstance(review, dict)
            or review.get("approved") is not True
            or not isinstance(review.get("reviewer"), str)
            or not isinstance(review.get("reason"), str)
            or not review["reason"].strip()
        ):
            raise SeniorAssuranceError(
                "E_EXPECTATION_REVIEW_REQUIRED",
                "changed expectations require an approving reviewer and reason",
            )
    return changed, review


def _validate_repair_manifest(root: Path, value: dict[str, Any]) -> dict[str, Any]:
    comparison_id, contract_sha256, negative_controls = _repair_header(value)
    manifests = _repair_manifests(root, value, contract_sha256, negative_controls)
    changed, review = _repair_expectation_review(value)
    return {
        "schema": REPAIR_SCHEMA,
        "comparison_id": comparison_id,
        "contract_sha256": contract_sha256,
        "manifests": manifests,
        "expectations_changed": changed,
        "review": review,
    }


def compare_repair(
    root: Path,
    manifest: dict[str, Any],
    *,
    execute: bool = False,
    out: Path | None = None,
) -> dict[str, Any]:
    """Compare original failure, proposed repair, and negative controls together."""
    normalized = _validate_repair_manifest(Path(root).resolve(), manifest)
    ids = {
        key: item["replay_id"]
        for key, item in normalized["manifests"].items()
        if isinstance(item, dict) and "replay_id" in item
    }
    base = {
        "schema": REPAIR_SCHEMA,
        "marker": "REPAIR_COMPARISON_SEALED",
        "comparison_id": normalized["comparison_id"],
        "contract_sha256": normalized["contract_sha256"],
        "expectations_changed": normalized["expectations_changed"],
        "review": normalized["review"],
        "authority": "none",
        "release_approval": False,
        "created_at": _now(),
    }
    if not execute:
        receipt = {
            **base,
            "state": "PLAN_ONLY",
            "executed": False,
            "replays": ids,
            "original_failure_required": True,
            "negative_controls_required": len(
                normalized["manifests"]["negative_controls"]
            ),
        }
        receipt["receipt_sha256"] = _sha(receipt)
        return _write_json(out, receipt)
    buggy = run_replay(root, normalized["manifests"]["buggy"], execute=True)
    fixed = run_replay(root, normalized["manifests"]["fixed"], execute=True)
    controls = [
        run_replay(root, item, execute=True)
        for item in normalized["manifests"]["negative_controls"]
    ]
    passed = (
        buggy["state"] == "PASS"
        and fixed["state"] == "PASS"
        and all(item["state"] == "PASS" for item in controls)
    )
    findings: list[dict[str, Any]] = []
    if buggy["observed_exit"] == buggy["expected_exit"] == 0:
        findings.append(
            {
                "id": "ORIGINAL_DID_NOT_FAIL",
                "summary": "original candidate did not reproduce the expected failure",
                "evidence": buggy["receipt_sha256"],
            }
        )
    if fixed["state"] != "PASS":
        findings.append(
            {
                "id": "REPAIR_DID_NOT_PASS",
                "summary": "proposed repair did not satisfy the approved expectation",
                "evidence": fixed["receipt_sha256"],
            }
        )
    for item in controls:
        if item["state"] != "PASS":
            findings.append(
                {
                    "id": "NEGATIVE_CONTROL_WEAKENED",
                    "summary": "a negative control no longer fails as expected",
                    "evidence": item["receipt_sha256"],
                }
            )
    receipt = {
        **base,
        "state": "PASS" if passed else "FAIL",
        "executed": True,
        "original": buggy,
        "repaired": fixed,
        "negative_controls": controls,
        "findings": findings,
        "regression_checks": {
            "original_fails": buggy["state"] == "PASS",
            "repaired_passes": fixed["state"] == "PASS",
            "negative_controls_fail": all(item["state"] == "PASS" for item in controls),
        },
    }
    receipt["receipt_sha256"] = _sha(receipt)
    return _write_json(out, receipt)


def _fingerprint(value: object) -> str | None:
    if value is None:
        return None
    return _sha(value)


def _reuse_receipt(
    root: Path, gate_id: str, gate: dict[str, Any], explanation: dict[str, Any]
) -> dict[str, Any] | None:
    receipt_path_raw = gate.get("receipt_path")
    if not isinstance(receipt_path_raw, str) or not receipt_path_raw.strip():
        explanation["unknown_inputs"].append("receipt_path")
        explanation["reason"] = "UNKNOWN_INPUT_REQUIRES_EXECUTION"
        return None
    receipt_path, relative = _inside(root, receipt_path_raw, f"{gate_id}.receipt_path")
    if not receipt_path.is_file():
        explanation.update({"reason": "RECEIPT_MISSING", "receipt_path": relative})
        return None
    try:
        receipt, observed_file_sha = _load_json(receipt_path)
    except SeniorAssuranceError:
        explanation.update({"reason": "RECEIPT_UNREADABLE", "receipt_path": relative})
        return None
    explanation["receipt_path"] = relative
    explanation["receipt_sha256"] = observed_file_sha
    if gate.get("receipt_sha256") != observed_file_sha:
        explanation.update({"reason": "RECEIPT_DIGEST_MISMATCH"})
        return None
    if receipt.get("status") != "green" or receipt.get("read_only") is not True:
        explanation.update({"reason": "RECEIPT_NOT_GREEN_READ_ONLY"})
        return None
    return receipt


def _reuse_fact_matches(field: str, expected: Any, observed: Any) -> bool:
    if field.endswith("_sha256"):
        return expected == observed
    if field in {"toolchain", "environment"}:
        return _fingerprint(expected) == _fingerprint(observed)
    return True


def _reuse_facts_match(
    gate: dict[str, Any],
    request: dict[str, Any],
    receipt: dict[str, Any],
    explanation: dict[str, Any],
) -> bool:
    required_facts = {
        "policy_sha256": request.get("policy_sha256"),
        "dependencies_sha256": request.get("dependencies_sha256"),
        "toolchain": gate.get("toolchain"),
        "environment": gate.get("environment"),
    }
    for field, expected in required_facts.items():
        observed = receipt.get(field)
        explanation["compared"][field] = {"expected": expected, "observed": observed}
        if expected is None or observed is None:
            explanation["unknown_inputs"].append(field)
        elif not _reuse_fact_matches(field, expected, observed):
            explanation["reason"] = "FINGERPRINT_MISMATCH"
            return False
    if explanation["unknown_inputs"]:
        explanation["reason"] = "UNKNOWN_INPUT_REQUIRES_EXECUTION"
        return False
    return True


def _reuse_input_paths(
    receipt: dict[str, Any], explanation: dict[str, Any]
) -> set[str] | None:
    receipt_inputs = receipt.get("inputs", [])
    if not isinstance(receipt_inputs, list):
        explanation.update({"reason": "UNSAFE_RECEIPT_INPUT_REQUIRES_EXECUTION"})
        return None
    input_paths = {
        item.get("path")
        for item in receipt_inputs
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    if any(
        not isinstance(item, dict)
        or not isinstance(item.get("path"), str)
        or _normalize_workspace_path(item["path"]) is None
        for item in receipt_inputs
    ):
        explanation.update({"reason": "UNSAFE_RECEIPT_INPUT_REQUIRES_EXECUTION"})
        return None
    return input_paths


def _reuse_changed_paths(
    request: dict[str, Any], explanation: dict[str, Any]
) -> list[Any] | None:
    changed = request.get("changed_paths", [])
    if not isinstance(changed, list):
        explanation.update({"reason": "INVALID_CHANGED_PATH_REQUIRES_EXECUTION"})
        return None
    return changed


def _reuse_paths_unchanged(
    changed: list[Any], input_paths: set[str], explanation: dict[str, Any]
) -> bool:
    for path in changed:
        if not isinstance(path, str):
            explanation.update({"reason": "INVALID_CHANGED_PATH_REQUIRES_EXECUTION"})
            return False
        if _normalize_workspace_path(path) is None:
            explanation.update({"reason": "UNSAFE_CHANGED_PATH_REQUIRES_EXECUTION"})
            return False
        if any(_paths_intersect(path, input_path) for input_path in input_paths):
            explanation.update({"reason": "CHANGED_INPUT_REQUIRES_EXECUTION"})
            return False
    return True


def _reuse_gate(
    root: Path, gate: dict[str, Any], request: dict[str, Any]
) -> dict[str, Any]:
    gate_id = require_str(gate.get("id"), "gate.id", maximum=128)
    read_only = gate.get("read_only")
    side_effects = gate.get("side_effects", False)
    if not isinstance(read_only, bool) or not isinstance(side_effects, bool):
        raise SeniorAssuranceError(
            "E_REUSE_GATE", f"{gate_id} must declare read_only and side_effects"
        )
    explanation: dict[str, Any] = {
        "gate": gate_id,
        "decision": "RUN",
        "reason": "EVIDENCE_NOT_EXACT",
        "unknown_inputs": [],
        "compared": {},
    }
    if side_effects or not read_only:
        explanation.update({"decision": "BLOCK", "reason": "SIDE_EFFECT_REUSE_REFUSED"})
        return explanation
    receipt = _reuse_receipt(root, gate_id, gate, explanation)
    if receipt is None:
        return explanation
    if not _reuse_facts_match(gate, request, receipt, explanation):
        return explanation
    changed = _reuse_changed_paths(request, explanation)
    if changed is None:
        return explanation
    input_paths = _reuse_input_paths(receipt, explanation)
    if input_paths is None or not _reuse_paths_unchanged(
        changed, input_paths, explanation
    ):
        return explanation
    explanation.update({"decision": "REUSE", "reason": "EXACT_EVIDENCE_REUSED"})
    return explanation


def explain_evidence_reuse(
    root: Path, manifest: dict[str, Any], *, out: Path | None = None
) -> dict[str, Any]:
    """Explain RUN/REUSE/BLOCK using policy, dependency, toolchain, and environment fingerprints."""
    try:
        reject_secret_material(manifest)
        exact_keys(
            manifest,
            {"schema", "request_id", "policy_sha256", "dependencies_sha256", "gates"},
            {"changed_paths", "toolchain", "environment", "authority"},
        )
        if manifest.get("schema") != REUSE_REQUEST_SCHEMA:
            raise RuntimeAuditError(
                "E_REUSE_SCHEMA", "schema must be factory.evidence-reuse-request.v1"
            )
        request_id = require_str(manifest["request_id"], "request_id", maximum=128)
        policy_sha256 = require_digest(manifest["policy_sha256"], "policy_sha256")
        dependencies_sha256 = require_digest(
            manifest["dependencies_sha256"], "dependencies_sha256"
        )
    except RuntimeAuditError as exc:
        raise SeniorAssuranceError(exc.code, exc.message) from exc
    gates = manifest["gates"]
    if not isinstance(gates, list) or not 1 <= len(gates) <= 256:
        raise SeniorAssuranceError("E_REUSE_GATES", "gates must contain 1..256 items")
    explanations = [
        _reuse_gate(
            Path(root).resolve(),
            gate,
            {
                **manifest,
                "policy_sha256": policy_sha256,
                "dependencies_sha256": dependencies_sha256,
            },
        )
        for gate in gates
    ]
    receipt = {
        "schema": REUSE_RECEIPT_SCHEMA,
        "marker": "EVIDENCE_REUSE_EXPLAINED",
        "request_id": request_id,
        "policy_sha256": policy_sha256,
        "dependencies_sha256": dependencies_sha256,
        "changed_paths": manifest.get("changed_paths", []),
        "gates": explanations,
        "counts": {
            "RUN": sum(item["decision"] == "RUN" for item in explanations),
            "REUSE": sum(item["decision"] == "REUSE" for item in explanations),
            "BLOCK": sum(item["decision"] == "BLOCK" for item in explanations),
        },
        "authority": "none",
        "release_approval": False,
        "created_at": _now(),
    }
    receipt["receipt_sha256"] = _sha(receipt)
    return _write_json(out, receipt)


def _brief_findings(
    receipt: dict[str, Any], evidence_ref: str | None
) -> list[dict[str, Any]]:
    findings = (
        receipt.get("findings") if isinstance(receipt.get("findings"), list) else []
    )
    if not findings and receipt.get("failure_reason"):
        findings = [
            {
                "id": "REPLAY_FAILURE",
                "summary": str(receipt["failure_reason"]),
                "evidence": receipt.get("receipt_sha256"),
            }
        ]
    if not findings and receipt.get("state", receipt.get("decision")) in {
        "FAIL",
        "BLOCKED",
        "MISMATCH",
        "INVALID",
    }:
        findings = [
            {
                "id": "FAILED_RECEIPT",
                "summary": f"receipt decision is {receipt.get('state', receipt.get('decision', 'UNKNOWN'))}",
                "evidence": receipt.get("receipt_sha256"),
            }
        ]
    rows = []
    for index, item in enumerate(findings):
        if isinstance(item, dict):
            rows.append(
                {
                    "id": item.get("id", f"finding-{index + 1}"),
                    "summary": item.get(
                        "summary", item.get("message", "unspecified finding")
                    ),
                    "evidence": item.get("evidence") or evidence_ref,
                }
            )
        else:
            rows.append(
                {
                    "id": f"finding-{index + 1}",
                    "summary": str(item),
                    "evidence": evidence_ref,
                }
            )
    return rows


def _brief_uncertainty(
    receipt: dict[str, Any], reproducer: dict[str, Any]
) -> list[str]:
    uncertainty: list[str] = []
    if not receipt.get("owners") and not receipt.get("owner"):
        uncertainty.append("owner was not supplied")
    if (
        not receipt.get("impact")
        and not receipt.get("affected_components")
        and not receipt.get("affected")
    ):
        uncertainty.append("business or user impact was not supplied")
    if not isinstance(reproducer.get("argv"), list) or not reproducer.get("argv"):
        uncertainty.append("runnable reproducer was not supplied")
    return uncertainty


def _brief_evidence(
    receipt_path: str | None, evidence_ref: str | None
) -> list[dict[str, Any]]:
    if evidence_ref:
        return [
            {
                "receipt_sha256": evidence_ref,
                "receipt_path": receipt_path,
                "pointer": "/",
            }
        ]
    return [
        {
            "receipt_sha256": None,
            "receipt_path": receipt_path,
            "pointer": "/",
            "uncertain": True,
        }
    ]


def _brief_affected(receipt: dict[str, Any], source_root: str | None) -> Any:
    return (
        receipt.get("affected_components")
        or receipt.get("affected")
        or (
            [source_root]
            if source_root
            else ["unknown component; impact scope was not supplied"]
        )
    )


def failure_brief(
    receipt: dict[str, Any],
    *,
    receipt_path: str | None = None,
    receipt_sha256: str | None = None,
    out: Path | None = None,
) -> dict[str, Any]:
    """Create a concise, evidence-linked failure briefing without guessing ownership."""
    if not isinstance(receipt, dict):
        raise SeniorAssuranceError("E_BRIEF_INPUT", "receipt must be an object")
    decision = receipt.get("state", receipt.get("decision", "UNKNOWN"))
    failed = bool(
        decision in {"FAIL", "BLOCKED", "MISMATCH", "INVALID"}
        or receipt.get("failure_reason")
    )
    evidence_ref = receipt_sha256 or receipt.get("receipt_sha256")
    findings = _brief_findings(receipt, evidence_ref)
    evidence = _brief_evidence(receipt_path, evidence_ref)
    what_broke = findings or [
        {
            "id": "NONE",
            "summary": "no failure finding was declared",
            "evidence": evidence_ref,
        }
    ]
    source_root = receipt.get("source_root") or receipt.get("original", {}).get(
        "source_root"
    )
    affected = _brief_affected(receipt, source_root)
    reproducer = (
        receipt.get("reproducer")
        if isinstance(receipt.get("reproducer"), dict)
        else {"argv": receipt.get("argv"), "cwd": source_root}
    )
    next_fix = (
        receipt.get("next_fix")
        or receipt.get("next_action")
        or "Inspect the linked evidence, propose a bounded repair, then run the repair comparison with negative controls."
    )
    uncertainty = _brief_uncertainty(receipt, reproducer)
    brief = {
        "schema": BRIEF_SCHEMA,
        "marker": "FAILURE_BRIEF_EVIDENCE_LINKED",
        "state": "ACTION_REQUIRED" if failed else "NO_FAILURE_DECLARED",
        "what_broke": what_broke,
        "affected": affected,
        "reproduce": reproducer,
        "next_fix": next_fix,
        "uncertainty": uncertainty,
        "evidence": evidence,
        "authority": "none",
        "release_approval": False,
        "created_at": _now(),
    }
    brief["brief_sha256"] = _sha(brief)
    return _write_json(out, brief)


def load_assurance_json(path: Path) -> dict[str, Any]:
    """Load one bounded JSON object for senior-assurance CLI commands."""
    value, _ = _load_json(Path(path))
    return value


def _incident_event(value: object) -> dict[str, Any]:
    required = {"severity", "source", "message"}
    allowed = required | {"event_id", "timestamp", "fingerprint"}
    if (
        not isinstance(value, dict)
        or not required <= set(value)
        or set(value) - allowed
    ):
        raise SeniorAssuranceError("E_INCIDENT_EVENT", "event fields are invalid")
    severity = value["severity"]
    if not isinstance(severity, str) or len(severity) > 16:
        raise SeniorAssuranceError("E_INCIDENT_SEVERITY", "event severity must be text")
    normalized_severity = severity.lower()
    row = {
        "severity": normalized_severity
        if normalized_severity in _INCIDENT_LEVELS
        else "unknown"
    }
    for key, limit in _INCIDENT_LIMITS.items():
        item = value.get(key, "")
        if not isinstance(item, str) or len(item) > limit:
            raise SeniorAssuranceError(
                "E_INCIDENT_EVENT", f"event {key} is invalid or too long"
            )
        row[key] = item
    has_supplied_fingerprint = "fingerprint" in value
    supplied = value.get("fingerprint")
    if has_supplied_fingerprint and (
        not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied)
    ):
        raise SeniorAssuranceError(
            "E_INCIDENT_FINGERPRINT", "fingerprint must be a lowercase SHA-256"
        )
    computed = _sha({"source": row["source"], "message": row["message"]})
    if has_supplied_fingerprint and supplied != computed:
        raise SeniorAssuranceError(
            "E_INCIDENT_FINGERPRINT", "fingerprint does not match event content"
        )
    row["fingerprint"] = computed
    return row


def _incident_accumulate(
    row: dict[str, Any], state: dict[str, Any], byte_limit: int
) -> None:
    fingerprint = row["fingerprint"]
    state["duplicates"] += fingerprint in state["seen"]
    state["seen"].add(fingerprint)
    severity = row["severity"]
    if severity == "critical":
        state["critical"].add(fingerprint)
    if severity == "unknown":
        state["unknown"].add(fingerprint)
    state["bytes_seen"] += len(canonical_bytes(row))
    prior = state["groups"].get(fingerprint)
    if state["bytes_seen"] > byte_limit:
        state["pressure"] = True
        if severity != "critical":
            if prior is None:
                state["byte_dropped"].add(fingerprint)
            return
        row = {**row, "message": ""}
        state["byte_dropped"].discard(fingerprint)
        state["truncated_critical"].add(fingerprint)
    previous = prior["severity"] if prior else None
    if previous is None or _INCIDENT_LEVELS.get(severity, -1) > _INCIDENT_LEVELS.get(
        previous, -1
    ):
        state["groups"][fingerprint] = row


def _pending_event_ids(value: object, expected_count: int) -> list[str]:
    if (
        not isinstance(value, list)
        or len(value) != expected_count
        or expected_count > 5000
        or any(
            not isinstance(item, str) or not item or len(item) > 128 for item in value
        )
        or len(set(value)) != len(value)
    ):
        return []
    return value


def _incident_json_text_bytes(value: str, remaining: int) -> int | None:
    """Count canonical JSON string bytes and stop once the input budget is exceeded."""
    total = 2
    for char in value:
        codepoint = ord(char)
        if char in {'"', "\\", "\b", "\f", "\n", "\r", "\t"}:
            total += 2
        elif codepoint < 0x20:
            total += 6
        elif codepoint < 0x80:
            total += 1
        elif codepoint < 0x800:
            total += 2
        elif codepoint < 0x10000:
            total += 3
        else:
            total += 4
        if total > remaining:
            return None
    return total


def _incident_fingerprint_size(value: object, remaining: int) -> int | None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise SeniorAssuranceError(
            "E_INCIDENT_FINGERPRINT", "fingerprint must be a lowercase SHA-256"
        )
    encoded = _incident_json_text_bytes(value, remaining)
    return None if encoded is None else len("fingerprint") + 4 + encoded


def _incident_preflight_row(value: object, remaining: int) -> int | None:
    """Validate a shallow event and estimate its bytes without canonical allocation."""
    allowed = {"severity", "source", "message", "event_id", "timestamp", "fingerprint"}
    required = {"severity", "source", "message"}
    if (
        not isinstance(value, dict)
        or not required <= set(value)
        or set(value) - allowed
    ):
        raise SeniorAssuranceError("E_INCIDENT_EVENT", "event fields are invalid")
    used = 3  # object delimiters and conservative separators
    for key, limit in _INCIDENT_LIMITS.items():
        item = value.get(key, "")
        if not isinstance(item, str) or len(item) > limit:
            raise SeniorAssuranceError(
                "E_INCIDENT_EVENT", f"event {key} is invalid or too long"
            )
        key_bytes = _incident_json_text_bytes(key, remaining - used)
        item_bytes = _incident_json_text_bytes(item, remaining - used)
        if key_bytes is None or item_bytes is None:
            return None
        used += key_bytes + item_bytes + 2
        if used > remaining:
            return None
    severity = value["severity"]
    if not isinstance(severity, str) or len(severity) > 16:
        raise SeniorAssuranceError("E_INCIDENT_SEVERITY", "event severity must be text")
    severity_bytes = _incident_json_text_bytes(severity, remaining - used)
    if severity_bytes is None:
        return None
    used += len("severity") + 4 + severity_bytes
    if "fingerprint" in value:
        fingerprint_size = _incident_fingerprint_size(
            value["fingerprint"], remaining - used
        )
        if fingerprint_size is None:
            return None
        used += fingerprint_size
    return used if used <= remaining else None


def _incident_batch_within_budget(events: list, byte_limit: int) -> bool:
    """Preflight bounded event fields before any canonical serialization or hashing."""
    used = 2  # list delimiters
    for index, value in enumerate(events):
        if index:
            used += 1
        row_size = _incident_preflight_row(value, byte_limit - used)
        if row_size is None:
            return False
        used += row_size
    return True


def _triage_incident_events(
    events: object,
    *,
    max_events: int = 500,
    max_input_bytes: int = 262_144,
    max_groups: int = 100,
    raw_batch_sha256: str | None = None,
    pending_event_ids: object = None,
) -> dict[str, Any]:
    """Bound, deduplicate, and prioritize events without granting execution authority."""
    if (
        not isinstance(events, list)
        or type(max_events) is not int
        or not 1 <= max_events <= 2000
    ):
        raise SeniorAssuranceError(
            "E_INCIDENT_EVENT_BUDGET", "event batch exceeds its scan budget"
        )
    if (
        type(max_input_bytes) is not int
        or type(max_groups) is not int
        or not 1 <= max_input_bytes <= 2_000_000
        or not 1 <= max_groups <= 500
    ):
        raise SeniorAssuranceError(
            "E_INCIDENT_BUDGET", "triage budgets are outside supported bounds"
        )
    if len(events) > max_events:
        valid_digest = isinstance(raw_batch_sha256, str) and bool(
            re.fullmatch(r"[0-9a-f]{64}", raw_batch_sha256)
        )
        pending = _pending_event_ids(pending_event_ids, len(events))
        return {
            "schema": INCIDENT_TRIAGE_SCHEMA,
            "status": "BACKPRESSURE" if valid_digest and pending else "NOT_ASSESSED",
            "groups": [],
            "counts": {"received": len(events), "retained": 0, "dropped": len(events)},
            "raw_batch_sha256": raw_batch_sha256 if valid_digest else None,
            "batch_digest_verified": False,
            "pending_event_ids": pending,
            "pending_ids_verified": False,
            "abstain": True,
            "backpressure": True,
            "execution_authority": "none",
            "execution_allowed": False,
            "claim_boundary": "Batch exceeded the scan budget; input preservation and full triage are caller responsibilities.",
        }
    if not _incident_batch_within_budget(events, max_input_bytes):
        pending = [f"event:{index}" for index in range(len(events))]
        return {
            "schema": INCIDENT_TRIAGE_SCHEMA,
            "status": "NOT_ASSESSED",
            "groups": [],
            "counts": {"received": len(events), "retained": 0, "dropped": 0},
            "raw_batch_sha256": None,
            "batch_digest_verified": False,
            "pending_event_ids": pending,
            "pending_ids_verified": False,
            "critical_presence": "NOT_ASSESSED",
            "abstain": True,
            "backpressure": True,
            "execution_authority": "none",
            "execution_allowed": False,
            "claim_boundary": "Input byte budget was reached before canonicalization; every event remains caller-owned and pending for a smaller batch or larger budget.",
        }
    state = {
        "groups": {},
        "seen": set(),
        "critical": set(),
        "unknown": set(),
        "byte_dropped": set(),
        "duplicates": 0,
        "bytes_seen": 0,
        "pressure": False,
        "event_refs": {},
        "duplicate_ids": [],
        "truncated_critical": set(),
    }
    batch_hasher = hashlib.sha256()
    batch_hasher.update(b"[")
    for value in events:
        row = _incident_event(value)
        if state["seen"]:
            batch_hasher.update(b",")
        batch_hasher.update(canonical_bytes(value))
        fingerprint = row["fingerprint"]
        event_ref = row["event_id"] or fingerprint
        state["event_refs"].setdefault(fingerprint, []).append(event_ref)
        if fingerprint in state["seen"]:
            state["duplicate_ids"].append(event_ref)
        _incident_accumulate(row, state, max_input_bytes)
    batch_hasher.update(b"]")
    computed_digest = batch_hasher.hexdigest()
    if raw_batch_sha256 is not None and raw_batch_sha256 != computed_digest:
        raise SeniorAssuranceError(
            "E_INCIDENT_BATCH_BINDING", "provided batch digest does not match events"
        )
    ordered = sorted(
        state["groups"].values(),
        key=lambda row: (
            -_INCIDENT_LEVELS.get(row["severity"], -1),
            row["fingerprint"],
        ),
    )
    retained = ordered[:max_groups]
    retained_fingerprints = {row["fingerprint"] for row in retained}
    dropped_critical = len(state["critical"] - retained_fingerprints)
    pressure = state["pressure"] or len(ordered) > max_groups
    abstain = bool(state["unknown"] or dropped_critical or not events)
    pending = [
        event_ref
        for fingerprint, references in state["event_refs"].items()
        if fingerprint not in retained_fingerprints
        or fingerprint in state["truncated_critical"]
        for event_ref in references
    ]
    return {
        "schema": INCIDENT_TRIAGE_SCHEMA,
        "status": "ABSTAIN" if abstain else "BACKPRESSURE" if pressure else "READY",
        "groups": retained,
        "raw_batch_sha256": computed_digest,
        "batch_digest_verified": True,
        "pending_event_ids": pending,
        "pending_ids_verified": True,
        "duplicate_event_ids": state["duplicate_ids"],
        "counts": {
            "received": len(events),
            "unique": len(state["seen"]),
            "duplicates": state["duplicates"],
            "retained": len(retained),
            "dropped": len(state["seen"]) - len(retained),
            "dropped_critical": dropped_critical,
            "dropped_for_byte_budget": len(state["byte_dropped"]),
            "bytes_seen": state["bytes_seen"],
        },
        "abstain": abstain,
        "backpressure": pressure,
        "execution_authority": "none",
        "execution_allowed": False,
        "claim_boundary": "Bounded deterministic triage only; omitted input may contain higher-priority evidence.",
    }


def triage_incident_events(
    events: object,
    *,
    max_events: int = 500,
    max_input_bytes: int = 262_144,
    max_groups: int = 100,
    raw_batch_sha256: str | None = None,
    pending_event_ids: object = None,
) -> dict[str, Any]:
    """Return deterministic, bounded triage with critical references and no execution authority."""
    return _triage_incident_events(
        events,
        max_events=max_events,
        max_input_bytes=max_input_bytes,
        max_groups=max_groups,
        raw_batch_sha256=raw_batch_sha256,
        pending_event_ids=pending_event_ids,
    )


def _incident_replay_manifest(root: Path, value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_MANIFEST", "replay and control manifests must be objects"
        )
    return validate_replay_manifest(root, value)


def _ready_incident_group(
    events: object, fingerprint: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    triage = triage_incident_events(events)
    selected = next(
        (row for row in triage["groups"] if row["fingerprint"] == fingerprint), None
    )
    if (
        triage["status"] != "READY"
        or not triage["batch_digest_verified"]
        or triage["abstain"]
        or triage["backpressure"]
        or not selected
    ):
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_TRIAGE",
            "incident group is missing or not fully assessed",
        )
    return triage, selected


def _incident_packet_identity(
    manifest: object,
) -> tuple[str, str, dict[str, Any]]:
    required = {
        "schema",
        "packet_id",
        "events",
        "group_fingerprint",
        "replay",
        "controls",
        "review",
    }
    if not isinstance(manifest, dict) or set(manifest) != required:
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_INPUT", "incident intake fields are invalid"
        )
    if manifest.get("schema") != INCIDENT_REGRESSION_INTAKE_SCHEMA:
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_SCHEMA", "incident intake schema is invalid"
        )
    packet_id = manifest.get("packet_id")
    fingerprint = manifest.get("group_fingerprint")
    review = manifest.get("review")
    if not isinstance(packet_id, str) or not packet_id.strip() or len(packet_id) > 128:
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_REVIEW", "packet identity or review reference is invalid"
        )
    if not isinstance(fingerprint, str) or not re.fullmatch(
        r"[0-9a-f]{64}", fingerprint
    ):
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_REVIEW", "packet identity or review reference is invalid"
        )
    if not isinstance(review, dict) or set(review) != {"review_id", "reviewer"}:
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_REVIEW", "packet identity or review reference is invalid"
        )
    if any(
        not isinstance(value, str) or not value.strip() or len(value) > 128
        for value in review.values()
    ):
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_REVIEW", "packet identity or review reference is invalid"
        )
    return packet_id, fingerprint, review


def _incident_packet_controls(
    root: Path, primary_value: object, controls: object
) -> tuple[dict[str, Any], list[tuple[str, str, dict[str, Any]]]]:
    if not isinstance(controls, list) or not 1 <= len(controls) <= 32:
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_CONTROLS",
            "at least one bounded control manifest is required",
        )
    primary = _incident_replay_manifest(root, primary_value)
    primary_id = primary["replay_id"]
    normalized_rows: list[tuple[str, str, dict[str, Any]]] = []
    seen_ids: dict[str, str] = {primary_id: _sha(primary)}
    for raw in controls:
        normalized = _incident_replay_manifest(root, raw)
        digest = _sha(normalized)
        replay_id = normalized["replay_id"]
        prior = seen_ids.get(replay_id)
        if replay_id == primary_id:
            raise SeniorAssuranceError(
                "E_INCIDENT_PACKET_CONFLICT",
                "primary replay id cannot identify a control",
            )
        if prior is not None and prior != digest:
            raise SeniorAssuranceError(
                "E_INCIDENT_PACKET_CONFLICT",
                f"replay id has conflicting manifest content: {replay_id}",
            )
        if prior is None:
            seen_ids[replay_id] = digest
            normalized_rows.append((replay_id, digest, normalized))
    if not normalized_rows:
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_CONFLICT", "primary and control contract hashes differ"
        )
    if any(
        row[2]["contract_sha256"] != primary["contract_sha256"]
        for row in normalized_rows
    ):
        raise SeniorAssuranceError(
            "E_INCIDENT_PACKET_CONFLICT", "primary and control contract hashes differ"
        )
    return primary, sorted(normalized_rows, key=lambda row: row[:2])


def build_incident_regression_packet(
    root: Path, manifest: dict[str, Any]
) -> dict[str, Any]:
    """Expose a reviewed incident as current, source-bound replay inputs only."""
    packet_id, fingerprint, review = _incident_packet_identity(manifest)
    triage, selected = _ready_incident_group(manifest.get("events"), fingerprint)
    workspace = Path(root).resolve()
    primary, control_rows = _incident_packet_controls(
        workspace, manifest.get("replay"), manifest.get("controls")
    )
    packet = {
        "schema": INCIDENT_REGRESSION_PACKET_SCHEMA,
        "packet_id": packet_id,
        "incident": {
            "batch_sha256": triage["raw_batch_sha256"],
            "group_fingerprint": fingerprint,
            "group": selected,
            "review_assertion": dict(review),
        },
        "replay": {"manifest_sha256": _sha(primary), "manifest": primary},
        "controls": [
            {"manifest_sha256": digest, "manifest": normalized}
            for _, digest, normalized in control_rows
        ],
        "state": "EXPOSED_NOT_EXECUTED",
        "execution_authority": "none",
        "execution_allowed": False,
        "release_approval": False,
    }
    packet["packet_sha256"] = _sha(packet)
    return packet


class ActivationHookRegistry:
    """Caller-declared callbacks; metadata is recorded but not independently authenticated."""

    def __init__(self) -> None:
        self._hooks: dict[str, Any] = {}
        self._identities: dict[str, dict[str, str]] = {}

    def register(
        self,
        name: str,
        callback: Any,
        *,
        hook_id: str,
        model_id: str,
        model_version: str,
        runtime_id: str,
        implementation_sha256: str,
    ) -> None:
        """Register one caller-supplied executable hook and its declared identity."""
        if (
            name not in _ACTIVATION_HOOKS
            or name in self._hooks
            or not callable(callback)
        ):
            raise SeniorAssuranceError(
                "E_ACTIVATION_CAPABILITY",
                "hook must be supported, callable, and registered once",
            )
        identity = {
            "hook_name": name,
            "hook_id": hook_id,
            "model_id": model_id,
            "model_version": model_version,
            "runtime_id": runtime_id,
            "implementation_sha256": implementation_sha256,
        }
        if any(
            not isinstance(value, str) or not value or len(value) > 128
            for value in identity.values()
        ):
            raise SeniorAssuranceError(
                "E_ACTIVATION_IDENTITY", "hook identity fields are required and bounded"
            )
        if not re.fullmatch(r"[0-9a-f]{64}", implementation_sha256):
            raise SeniorAssuranceError(
                "E_ACTIVATION_IDENTITY",
                "implementation digest must be lowercase SHA-256",
            )
        self._hooks[name] = callback
        self._identities[name] = identity

    @property
    def capabilities(self) -> tuple[str, ...]:
        """Return registered hook names in the experiment's canonical order."""
        return tuple(name for name in _ACTIVATION_HOOKS if name in self._hooks)


def _activation_request(value: object) -> tuple[dict[str, Any], str]:
    keys = {"schema", "experiment_id", "input", "request_sha256"}
    if not isinstance(value, dict) or set(value) != keys:
        raise SeniorAssuranceError(
            "E_ACTIVATION_REQUEST", "experiment request shape is invalid"
        )
    if value["schema"] != "factory.activation-experiment-request.v1":
        raise SeniorAssuranceError(
            "E_ACTIVATION_REQUEST", "experiment schema is unsupported"
        )
    if (
        not isinstance(value["experiment_id"], str)
        or not value["experiment_id"]
        or len(value["experiment_id"]) > 128
    ):
        raise SeniorAssuranceError("E_ACTIVATION_REQUEST", "experiment id is invalid")
    body = {key: value[key] for key in ("schema", "experiment_id", "input")}
    if len(canonical_bytes(body)) > 65_536 or value["request_sha256"] != _sha(body):
        raise SeniorAssuranceError(
            "E_ACTIVATION_BINDING", "request is oversized or digest-mismatched"
        )
    return body, value["request_sha256"]


def _activation_run(value: object, request_sha256: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "request_sha256",
        "run_id",
        "state",
    }:
        raise SeniorAssuranceError(
            "E_ACTIVATION_EVIDENCE", "hook must return a bound run and state"
        )
    if (
        value["request_sha256"] != request_sha256
        or not isinstance(value["run_id"], str)
        or not value["run_id"]
    ):
        raise SeniorAssuranceError(
            "E_ACTIVATION_BINDING", "hook run does not match the request"
        )
    return value


def _activation_metrics(
    value: object, run: dict[str, Any], request_sha256: str
) -> dict[str, float]:
    keys = {"request_sha256", "run_id", "metrics"}
    if not isinstance(value, dict) or set(value) != keys:
        raise SeniorAssuranceError(
            "E_ACTIVATION_MEASUREMENT", "measurement shape is invalid"
        )
    metrics = value["metrics"]
    if value["request_sha256"] != request_sha256 or value["run_id"] != run["run_id"]:
        raise SeniorAssuranceError(
            "E_ACTIVATION_BINDING", "measurement does not match its run"
        )
    if not isinstance(metrics, dict) or not metrics or len(metrics) > 32:
        raise SeniorAssuranceError(
            "E_ACTIVATION_MEASUREMENT", "metrics are missing or oversized"
        )
    normalized = {}
    for name, number in metrics.items():
        if (
            not isinstance(name, str)
            or not name
            or len(name) > 64
            or isinstance(number, bool)
            or not isinstance(number, (int, float))
            or not math.isfinite(number)
        ):
            raise SeniorAssuranceError(
                "E_ACTIVATION_MEASUREMENT", "metrics must be named finite numbers"
            )
        normalized[name] = float(number)
    return normalized


def _reset_activation_cache(
    hooks: ActivationHookRegistry, body: dict[str, Any], digest: str, condition: str
) -> str:
    result = hooks._hooks["reset_cache"](json.loads(canonical_bytes(body)), condition)
    if (
        not isinstance(result, dict)
        or set(result) != {"request_sha256", "condition", "cache_epoch"}
        or result["request_sha256"] != digest
        or result["condition"] != condition
        or not isinstance(result["cache_epoch"], str)
        or not result["cache_epoch"]
    ):
        raise SeniorAssuranceError(
            "E_ACTIVATION_CACHE", "cache reset is unbound or unconfirmed"
        )
    return result["cache_epoch"]


def _activation_protocol(
    body: dict[str, Any], request_sha256: str, hooks: ActivationHookRegistry
) -> dict[str, Any]:
    identities = hooks._identities
    for key in ("model_id", "model_version", "runtime_id"):
        if len({identity[key] for identity in identities.values()}) != 1:
            raise SeniorAssuranceError(
                "E_ACTIVATION_IDENTITY", "hooks do not share one model/runtime identity"
            )
    hook_ids = {identity["hook_id"] for identity in identities.values()}
    if len(hook_ids) != len(_ACTIVATION_HOOKS):
        raise SeniorAssuranceError(
            "E_ACTIVATION_IDENTITY", "each callback needs a unique hook identity"
        )
    cache_epochs = {}

    def run_input():
        return copy.deepcopy(body)

    runs = {}
    for stage in ("baseline", "clean"):
        cache_epochs[stage] = _reset_activation_cache(
            hooks, body, request_sha256, stage
        )
        runs[stage] = _activation_run(hooks._hooks[stage](run_input()), request_sha256)
    cache_epochs["corrupt"] = _reset_activation_cache(
        hooks, body, request_sha256, "corrupt"
    )
    runs["corrupt"] = _activation_run(
        hooks._hooks["corrupt"](run_input(), copy.deepcopy(runs["clean"])),
        request_sha256,
    )
    for stage in ("denoise", "noise"):
        cache_epochs[stage] = _reset_activation_cache(
            hooks, body, request_sha256, stage
        )
        runs[stage] = _activation_run(
            hooks._hooks[stage](
                run_input(),
                copy.deepcopy(runs["clean"]),
                copy.deepcopy(runs["corrupt"]),
            ),
            request_sha256,
        )
    if len({run["run_id"] for run in runs.values()}) != len(runs):
        raise SeniorAssuranceError(
            "E_ACTIVATION_EVIDENCE", "each stage needs a distinct run id"
        )
    if len(set(cache_epochs.values())) != len(cache_epochs):
        raise SeniorAssuranceError(
            "E_ACTIVATION_CACHE", "each condition needs a fresh cache epoch"
        )
    observations = {
        stage: {
            "run_id": run["run_id"],
            "metrics": _activation_metrics(
                hooks._hooks["measure"](copy.deepcopy(body), copy.deepcopy(run)),
                run,
                request_sha256,
            ),
        }
        for stage, run in runs.items()
    }
    metric_sets = {tuple(sorted(item["metrics"])) for item in observations.values()}
    if len(metric_sets) != 1:
        raise SeniorAssuranceError(
            "E_ACTIVATION_MEASUREMENT", "all conditions need matching metrics"
        )
    declared_identities = {
        name: dict(identity) for name, identity in identities.items()
    }
    result = {
        "schema": ACTIVATION_EXPERIMENT_SCHEMA,
        "status": "OBSERVED",
        "experiment_id": body["experiment_id"],
        "request_sha256": request_sha256,
        "scope": "caller-configured-activation-experiment",
        "hook_identities": declared_identities,
        "hook_identity_sha256": _sha(declared_identities),
        "cache_epochs": cache_epochs,
        "observations": observations,
        "execution_authority": "explicit-caller-opt-in-registered-hooks",
        "release_approval": False,
        "claim_boundary": "Caller-declared identities and request-bound measurements only; hook behavior is not independently verified.",
    }
    result["evidence_sha256"] = _sha(result)
    return result


def run_activation_experiment(
    request: object, hooks: object, *, execute: bool = False
) -> dict[str, Any]:
    """Explicitly run caller-configured baseline and dual-patch callbacks."""
    try:
        body, request_sha256 = _activation_request(request)
        if not isinstance(hooks, ActivationHookRegistry):
            raise SeniorAssuranceError(
                "E_ACTIVATION_CAPABILITY", "explicit hook registry is required"
            )
        missing = [name for name in _ACTIVATION_HOOKS if name not in hooks._hooks]
        if missing:
            return {
                "schema": ACTIVATION_EXPERIMENT_SCHEMA,
                "status": "INCOMPLETE",
                "reason": "MISSING_CAPABILITIES",
                "missing_capabilities": missing,
                "request_sha256": request_sha256,
                "execution_authority": "none",
            }
        if not isinstance(execute, bool):
            raise SeniorAssuranceError(
                "E_ACTIVATION_EXECUTE", "execute must be an explicit boolean"
            )
        if not execute:
            return {
                "schema": ACTIVATION_EXPERIMENT_SCHEMA,
                "status": "NOT_RUN",
                "reason": "EXPLICIT_EXECUTION_REQUIRED",
                "request_sha256": request_sha256,
                "execution_authority": "none",
            }
        return _activation_protocol(body, request_sha256, hooks)
    except Exception as exc:
        code = getattr(exc, "code", "")
        safe_code = (
            code
            if isinstance(code, str) and re.fullmatch(r"E_[A-Z0-9_]{1,64}", code)
            else type(exc).__name__
        )
        return {
            "schema": ACTIVATION_EXPERIMENT_SCHEMA,
            "status": "INCOMPLETE",
            "reason": safe_code,
            "execution_authority": "none",
        }


def _recall_fields(value, keys, subject):
    if not isinstance(value, dict) or set(value) != set(keys.split()):
        raise BenchmarkError("E_RECALL_CONTRACT", f"Unexpected {subject} fields")


def _recall_site(value):
    _recall_fields(value, "rule line", "finding site")
    line = value["line"]
    if type(line) is not int or not 1 <= line <= 10_000_000:
        raise BenchmarkError("E_RECALL_CONTRACT", "Finding line is out of bounds")
    return require_str(value["rule"], "rule", maximum=512), line


def _recall_binding(row):
    return relative_path(row["path"]), require_digest(row["source_sha256"], "source")


def _recall_cases(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 500:
        raise BenchmarkError("E_RECALL_CONTRACT", "Cases must contain 1..500 entries")
    cases, positive_sites, known_sources = {}, set(), {}
    for row in value:
        _recall_fields(row, "id category path source_sha256 truth expected", "case")
        case_id = require_str(row["id"], "case id", maximum=160)
        category = require_str(row["category"], "category", maximum=80)
        truth = row["truth"]
        if case_id in cases or truth not in ("POSITIVE", "CLEAN", "UNCLEAR"):
            raise BenchmarkError("E_RECALL_CONTRACT", "Duplicate case or invalid truth")
        if truth != "POSITIVE" and row["expected"] is not None:
            raise BenchmarkError(
                "E_RECALL_CONTRACT", "Only positives have an expected site"
            )
        site = _recall_site(row["expected"]) if truth == "POSITIVE" else None
        binding = _recall_binding(row)
        if truth != "UNCLEAR":
            previous = known_sources.get(binding)
            if previous is not None and "CLEAN" in (previous, truth):
                raise BenchmarkError(
                    "E_RECALL_CONTRACT", "Duplicate or contradictory clean control"
                )
            known_sources[binding] = truth
        if (binding, site) in positive_sites:
            raise BenchmarkError(
                "E_RECALL_CONTRACT", "Duplicate positive source and site"
            )
        if site is not None:
            positive_sites.add((binding, site))
        cases[case_id] = (category, truth, binding, site)
    return cases


def _recall_population(value):
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > 2048:
        raise BenchmarkError(
            "E_RECALL_CONTRACT", "Expected a bounded finding population"
        )
    return {_recall_site(site) for site in value}


def _recall_capture(row, binding):
    _recall_fields(row, "path source_sha256 report_sha256 raw admitted", "capture")
    if _recall_binding(row) != binding:
        raise BenchmarkError("E_RECALL_BINDING", "Capture path or source hash differs")
    report = require_digest(row["report_sha256"], "report")
    raw, admitted = (_recall_population(row[key]) for key in ("raw", "admitted"))
    if admitted is not None and (raw is None or not admitted <= raw):
        raise BenchmarkError(
            "E_RECALL_BINDING", "Admitted findings must be in raw capture"
        )
    return report, raw, admitted


def _recall_disposition(truth, site, findings):
    if truth == "UNCLEAR":
        return "UNCLEAR"
    if findings is None:
        return "UNOBSERVED"
    if truth == "CLEAN":
        return "FLAGGED" if findings else "CLEAN"
    return "DETECTED" if site in findings else "MISSED"


def _recall_case_row(case_id, case, captures, populations, report_sources):
    category, truth, binding, site = case
    report, raw, admitted = (None, None, None)
    if case_id in captures:
        report, raw, admitted = _recall_capture(captures[case_id], binding)
        if report_sources.setdefault((report, binding[0]), binding[1]) != binding[1]:
            raise BenchmarkError(
                "E_RECALL_BINDING", "Report binds multiple source digests for one path"
            )
        if populations.setdefault(binding, (report, raw, admitted)) != (
            report,
            raw,
            admitted,
        ):
            raise BenchmarkError(
                "E_RECALL_BINDING",
                "Conflicting populations or reports for the same source binding",
            )
    return {
        "id": case_id,
        "category": category,
        "truth": truth,
        "source_sha256": binding[1],
        "report_sha256": report,
        "raw": _recall_disposition(truth, site, raw),
        "admitted": _recall_disposition(truth, site, admitted),
    }


def _recall_arm(positives, clean, arm):
    detected = sum(row[arm] == "DETECTED" for row in positives)
    missed = sum(row[arm] == "MISSED" for row in positives)
    denominator = len(positives)
    unobserved = denominator - detected - missed
    observed = classification_metrics({"tp": detected, "fn": missed, "fp": 0, "tn": 0})
    return {
        "denominator": denominator,
        "detected": detected,
        "false_negatives": missed,
        "unobserved": unobserved,
        "recall": None if unobserved else observed["recall"],
        "recall_ci95_wilson": None if unobserved else observed["recall_ci95_wilson"],
        "recall_lower_bound": detected / denominator if denominator else None,
        "recall_upper_bound": (detected + unobserved) / denominator
        if denominator
        else None,
        "clean_controls": {
            "denominator": len(clean),
            "flagged": sum(row[arm] == "FLAGGED" for row in clean),
            "clean": sum(row[arm] == "CLEAN" for row in clean),
            "unobserved": sum(row[arm] == "UNOBSERVED" for row in clean),
        },
    }


def _recall_metrics(rows):
    positives = [row for row in rows if row["truth"] == "POSITIVE"]
    clean = [row for row in rows if row["truth"] == "CLEAN"]
    return {
        "known_positives": len(positives),
        "unclear_truth": len(rows) - len(positives) - len(clean),
        **{arm: _recall_arm(positives, clean, arm) for arm in ("raw", "admitted")},
    }


def evaluate_source_bound_recall(manifest, observations, *, out=None):
    """Measure a frozen truth panel against supplied, sealed captures."""
    _recall_fields(
        manifest,
        "schema benchmark_id version partition scanner_sha256 configuration_sha256 observations_sha256 cases",
        "recall manifest",
    )
    _recall_fields(
        observations, "schema scanner_sha256 configuration_sha256 cases", "observations"
    )
    if (
        manifest["schema"] != RECALL_SCHEMA
        or observations["schema"] != RECALL_OBSERVATIONS_SCHEMA
        or manifest["partition"] not in ("public", "holdout")
    ):
        raise BenchmarkError(
            "E_RECALL_CONTRACT", "Unknown observation schema or partition"
        )
    bindings = {
        name: require_digest(manifest[name], name)
        for name in ("scanner_sha256", "configuration_sha256", "observations_sha256")
    }
    if any(
        observations[key] != bindings[key]
        for key in ("scanner_sha256", "configuration_sha256")
    ):
        raise BenchmarkError(
            "E_RECALL_BINDING", "Frozen scanner or configuration differs"
        )
    cases = _recall_cases(manifest["cases"])
    captures = observations["cases"]
    if not isinstance(captures, dict) or not captures.keys() <= cases.keys():
        raise BenchmarkError("E_RECALL_BINDING", "Capture contains unregistered cases")
    populations, report_sources = {}, {}
    rows = [
        _recall_case_row(case_id, case, captures, populations, report_sources)
        for case_id, case in cases.items()
    ]
    if _sha(observations) != bindings["observations_sha256"]:
        raise BenchmarkError("E_RECALL_BINDING", "Frozen observations digest differs")
    overall = _recall_metrics(rows)
    groups = {row["category"] for row in rows}
    receipt = {
        "schema": RECALL_RECEIPT_SCHEMA,
        "benchmark_id": require_str(
            manifest["benchmark_id"], "benchmark id", maximum=160
        ),
        "version": require_str(manifest["version"], "version", maximum=40),
        "partition": manifest["partition"],
        "manifest_sha256": _sha(manifest),
        **bindings,
        "cases": rows,
        "metrics": {
            "overall": overall,
            "by_category": {
                group: _recall_metrics(
                    [row for row in rows if row["category"] == group]
                )
                for group in sorted(groups)
            },
        },
        "decision": "MEASURED"
        if all(overall[arm]["recall"] is not None for arm in ("raw", "admitted"))
        else "INCOMPLETE",
        "authority": "none",
        "release_approval": False,
        "claim_boundary": "Evaluates bound supplied captures. Independent labels, blinded collection and execution provenance require separate evidence.",
    }
    receipt["receipt_sha256"] = _sha(receipt)
    return _write_json(out, receipt)


# Read-only projection for the 0.46.3 senior-engineering receipts.
#
# The projection is intentionally narrower than the four CLI adapters: it reads
# only bounded JSON receipts already written below ``.factory/senior`` and
# recomputes their local integrity hashes.  It never executes a replay, reuses a
# proof, or grants release authority.  Graph Ops can therefore show the state of
# the new controls without turning the visual surface into another gate runner.
ROOT_RELATIVE = Path(".factory") / "senior"
MAX_RECEIPTS = 256
MAX_BYTES = 1_048_576
_SCHEMAS = {
    "factory.execution-attestation.v1",
    "factory.execution-attestation-verification.v1",
    "factory.runtime-boundary-attestation.v1",
    "factory.runtime-boundary-verification.v1",
    "factory.supply-chain-receipt.v1",
    "factory.supply-chain-verification.v1",
    "factory.defect-benchmark-receipt.v1",
    "factory.incremental-plan.v1",
    "factory.incremental-shadow.v1",
    "factory.replay-receipt.v1",
    "factory.repair-comparison.v1",
    "factory.evidence-reuse.v1",
    "factory.failure-brief.v1",
}

_HASH_FIELDS = {
    "factory.defect-benchmark-receipt.v1": "receipt_sha256",
    "factory.incremental-plan.v1": "plan_sha256",
    "factory.incremental-shadow.v1": "receipt_sha256",
    "factory.replay-receipt.v1": "receipt_sha256",
    "factory.repair-comparison.v1": "receipt_sha256",
    "factory.evidence-reuse.v1": "receipt_sha256",
    "factory.failure-brief.v1": "brief_sha256",
    "factory.runtime-boundary-attestation.v1": "attestation_sha256",
    "factory.runtime-boundary-verification.v1": "verification_sha256",
    "factory.supply-chain-receipt.v1": "receipt_sha256",
    "factory.supply-chain-verification.v1": "verification_sha256",
}

_STATE_FIELDS = {
    "factory.execution-attestation-verification.v1": "state",
    "factory.runtime-boundary-verification.v1": "state",
    "factory.supply-chain-verification.v1": "state",
    "factory.replay-receipt.v1": "state",
    "factory.repair-comparison.v1": "state",
    "factory.failure-brief.v1": "state",
}

_DECISION_FIELDS = {
    "factory.defect-benchmark-receipt.v1": "decision",
}

_OUTPUT_HASH_FIELDS = {
    "factory.runtime-boundary-attestation.v1": "attestation_sha256",
    "factory.runtime-boundary-verification.v1": "verification_sha256",
}


def _digest(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _integrity(value: dict[str, Any]) -> tuple[bool, str | None]:
    """Return local self-hash status for receipts that define one."""
    field = _HASH_FIELDS.get(value.get("schema"))
    if field is None:
        return True, None
    supplied = value.get(field)
    core = {key: item for key, item in value.items() if key != field}
    expected = _digest(core)
    if not isinstance(supplied, str):
        return False, "SELF_HASH_MISSING"
    if supplied != expected:
        return False, "SELF_HASH_MISMATCH"
    return True, supplied


def _status_for_state(value: dict[str, Any], schema: str) -> str | None:
    field = _STATE_FIELDS.get(schema)
    return str(value.get(field, "UNKNOWN")) if field is not None else None


def _status_for_decision(value: dict[str, Any], schema: str) -> str | None:
    if schema == "factory.supply-chain-receipt.v1":
        return "PASS" if value.get("decision") == "PASS" else "BLOCKED"
    field = _DECISION_FIELDS.get(schema)
    return str(value.get(field, "UNKNOWN")) if field is not None else None


def _status_for_isolation(value: dict[str, Any], schema: str) -> str | None:
    if schema != "factory.runtime-boundary-attestation.v1":
        return None
    isolation = value.get("isolation")
    return (
        str(isolation.get("state", "UNKNOWN"))
        if isinstance(isolation, dict)
        else "UNKNOWN"
    )


def _status_for_counts(value: dict[str, Any], schema: str) -> str | None:
    if schema not in {
        "factory.incremental-plan.v1",
        "factory.evidence-reuse.v1",
    }:
        return None
    counts = value.get("counts")
    return (
        "BLOCKED" if isinstance(counts, dict) and counts.get("BLOCK", 0) else "PLANNED"
    )


def _status(value: dict[str, Any], schema: str, valid: bool) -> str:
    if not valid:
        return "INVALID"
    if schema == "factory.incremental-shadow.v1":
        return "EQUIVALENT" if value.get("shadow_equivalent") is True else "MISMATCH"
    for resolver in (
        _status_for_state,
        _status_for_decision,
        _status_for_isolation,
        _status_for_counts,
    ):
        status = resolver(value, schema)
        if status is not None:
            return status
    return "PLANNED"


def _unrecognized_summary(
    path: Path, root: Path, schema: object
) -> tuple[dict[str, Any], bool]:
    return (
        {
            "path": _relative(root, path),
            "schema": schema if isinstance(schema, str) else None,
            "status": "UNRECOGNIZED",
            "error": "SCHEMA_UNRECOGNIZED",
        },
        False,
    )


def _unauthorized_summary(
    path: Path, root: Path, schema: str, value: dict[str, Any]
) -> tuple[dict[str, Any], bool]:
    return (
        {
            "path": _relative(root, path),
            "schema": schema,
            "status": "INVALID",
            "error": "AUTHORITY_NOT_NONE",
            "authority": value.get("authority"),
        },
        False,
    )


def _base_summary(
    path: Path, root: Path, value: dict[str, Any], schema: str
) -> tuple[dict[str, Any], bool, str | None, bool]:
    integrity_ok, digest = _integrity(value)
    status = _status(value, schema, integrity_ok)
    valid = integrity_ok and status not in {"UNKNOWN", "INVALID"}
    item: dict[str, Any] = {
        "path": _relative(root, path),
        "schema": schema,
        "status": status,
        "valid": valid,
        "authority": value.get("authority", "none"),
    }
    return item, valid, digest, integrity_ok


def _add_integrity_fields(
    item: dict[str, Any],
    value: dict[str, Any],
    schema: str,
    digest: str | None,
    integrity_ok: bool,
) -> None:
    if digest:
        field = _OUTPUT_HASH_FIELDS.get(schema, "receipt_sha256")
        item[field] = digest
    if integrity_ok:
        return
    field = _HASH_FIELDS.get(schema, "receipt_sha256")
    item["error"] = "SELF_HASH_MISMATCH" if value.get(field) else "SELF_HASH_MISSING"


def _add_execution_attestation_fields(
    item: dict[str, Any], value: dict[str, Any], schema: str
) -> None:
    if schema not in {
        "factory.execution-attestation.v1",
        "factory.execution-attestation-verification.v1",
    }:
        return
    item["attestation_id"] = value.get("attestation_id")
    item["assurance_level"] = value.get("assurance_level")


def _add_runtime_boundary_fields(
    item: dict[str, Any], value: dict[str, Any], schema: str
) -> None:
    if schema == "factory.runtime-boundary-attestation.v1":
        item["attestation_id"] = value.get("attestation_id")
        item["requested_isolation"] = value.get("requested_isolation")
        isolation = value.get("isolation")
        item["observed_backend"] = (
            isolation.get("backend") if isinstance(isolation, dict) else None
        )
    elif schema == "factory.runtime-boundary-verification.v1":
        item["attestation_id"] = value.get("attestation_id")
        item["requested_isolation"] = value.get("requested_isolation")
        item["observed_backend"] = value.get("observed_backend")


def _add_supply_chain_fields(
    item: dict[str, Any], value: dict[str, Any], schema: str
) -> None:
    if schema == "factory.supply-chain-receipt.v1":
        item["attestation_id"] = value.get("attestation_id")
        item["candidate_sha256"] = value.get("candidate_sha256")
        facts = value.get("facts")
        item["artifact_count"] = (
            facts.get("artifact_count") if isinstance(facts, dict) else None
        )
        unresolved = facts.get("unresolved") if isinstance(facts, dict) else None
        item["unresolved_high"] = (
            unresolved.get("high") if isinstance(unresolved, dict) else None
        )
    elif schema == "factory.supply-chain-verification.v1":
        item["attestation_id"] = value.get("attestation_id")
        item["candidate_sha256"] = value.get("candidate_sha256")
        item["collector"] = value.get("collector")


def _add_benchmark_fields(
    item: dict[str, Any], value: dict[str, Any], schema: str
) -> None:
    if schema != "factory.defect-benchmark-receipt.v1":
        return
    benchmark = value.get("benchmark")
    item["benchmark_id"] = (
        benchmark.get("benchmark_id") if isinstance(benchmark, dict) else None
    )


def _add_incremental_fields(
    item: dict[str, Any], value: dict[str, Any], schema: str
) -> None:
    if schema == "factory.incremental-plan.v1":
        item["plan_id"] = value.get("plan_id")
        counts = value.get("counts")
        item["counts"] = counts if isinstance(counts, dict) else {}
    elif schema == "factory.incremental-shadow.v1":
        item["shadow_equivalent"] = value.get("shadow_equivalent") is True


def _add_replay_fields(
    item: dict[str, Any], value: dict[str, Any], schema: str
) -> None:
    if schema == "factory.replay-receipt.v1":
        item["replay_id"] = value.get("replay_id")
        item["executed"] = value.get("executed") is True
    elif schema == "factory.repair-comparison.v1":
        item["comparison_id"] = value.get("comparison_id")
        item["executed"] = value.get("executed") is True


def _add_reuse_fields(item: dict[str, Any], value: dict[str, Any], schema: str) -> None:
    if schema != "factory.evidence-reuse.v1":
        return
    item["request_id"] = value.get("request_id")
    counts = value.get("counts")
    item["counts"] = counts if isinstance(counts, dict) else {}


def _add_failure_brief_fields(
    item: dict[str, Any], value: dict[str, Any], schema: str
) -> None:
    if schema != "factory.failure-brief.v1":
        return
    item["state"] = value.get("state")
    findings = value.get("what_broke", [])
    item["finding_count"] = len(findings) if isinstance(findings, list) else 0


def _summarize(
    path: Path, root: Path, value: dict[str, Any]
) -> tuple[dict[str, Any], bool]:
    schema = value.get("schema")
    if schema not in _SCHEMAS:
        return _unrecognized_summary(path, root, schema)
    if value.get("authority") != "none":
        return _unauthorized_summary(path, root, schema, value)
    item, valid, digest, integrity_ok = _base_summary(path, root, value, schema)
    _add_integrity_fields(item, value, schema, digest, integrity_ok)
    _add_execution_attestation_fields(item, value, schema)
    _add_runtime_boundary_fields(item, value, schema)
    _add_supply_chain_fields(item, value, schema)
    _add_benchmark_fields(item, value, schema)
    _add_incremental_fields(item, value, schema)
    _add_replay_fields(item, value, schema)
    _add_reuse_fields(item, value, schema)
    _add_failure_brief_fields(item, value, schema)
    return item, valid


def _receipt_paths(workspace: Path, errors: list[dict[str, str]]) -> list[Path]:
    directory = workspace / ROOT_RELATIVE
    if directory.is_symlink():
        errors.append({"path": ROOT_RELATIVE.as_posix(), "code": "SYMLINK_REFUSED"})
        paths = []
    else:
        paths = sorted(directory.glob("*.json")) if directory.is_dir() else []
    if len(paths) > MAX_RECEIPTS:
        errors.append({"path": ROOT_RELATIVE.as_posix(), "code": "RECEIPT_LIMIT"})
        paths = paths[:MAX_RECEIPTS]
    return paths


def _read_receipt(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if path.is_symlink():
        return None, "SYMLINK_REFUSED"
    try:
        if path.stat().st_size > MAX_BYTES:
            return None, "SOURCE_TOO_LARGE"
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "SOURCE_UNREADABLE"
    if not isinstance(value, dict):
        return None, "SOURCE_NOT_OBJECT"
    return value, None


def _collect_receipts(
    paths: list[Path], workspace: Path
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    receipts: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in paths:
        relative = _relative(workspace, path)
        value, error = _read_receipt(path)
        if error is not None or value is None:
            errors.append({"path": relative, "code": error or "SOURCE_NOT_OBJECT"})
            continue
        item, valid = _summarize(path, workspace, value)
        receipts.append(item)
        if not valid:
            errors.append(
                {"path": relative, "code": item.get("error", "REVIEW_REQUIRED")}
            )
    return receipts, errors


def _verified_count(receipts: list[dict[str, Any]]) -> int:
    verified_schemas = {
        "factory.execution-attestation-verification.v1",
        "factory.runtime-boundary-verification.v1",
        "factory.supply-chain-receipt.v1",
        "factory.supply-chain-verification.v1",
        "factory.defect-benchmark-receipt.v1",
        "factory.replay-receipt.v1",
        "factory.repair-comparison.v1",
        "factory.evidence-reuse.v1",
        "factory.failure-brief.v1",
    }
    return sum(
        item.get("schema") in verified_schemas and item.get("valid") is True
        for item in receipts
    )


def _incremental_counts(receipts: list[dict[str, Any]]) -> tuple[int, int]:
    plans = [
        item for item in receipts if item.get("schema") == "factory.incremental-plan.v1"
    ]
    run_count = sum(item.get("counts", {}).get("RUN", 0) > 0 for item in plans)
    reuse_count = sum(item.get("counts", {}).get("REUSE", 0) > 0 for item in plans)
    return run_count, reuse_count


def _projection_counts(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    run_count, reuse_count = _incremental_counts(receipts)
    return {
        "receipt_count": len(receipts),
        "invalid_count": sum(not item.get("valid", False) for item in receipts),
        "verified_count": _verified_count(receipts),
        "blocked_count": sum(
            item.get("status") in {"BLOCKED", "MISMATCH", "INVALID"}
            for item in receipts
        ),
        "run_count": run_count,
        "reuse_count": reuse_count,
        "shadow_mismatch_count": sum(
            item.get("schema") == "factory.incremental-shadow.v1"
            and item.get("status") == "MISMATCH"
            for item in receipts
        ),
        "authority_false": True,
    }


def senior_engineering_projection(root: Path) -> dict[str, Any]:
    """Project bounded senior receipts with explicit review-only semantics."""
    workspace = Path(root).resolve()
    errors: list[dict[str, str]] = []
    paths = _receipt_paths(workspace, errors)
    receipts, receipt_errors = _collect_receipts(paths, workspace)
    errors.extend(receipt_errors)
    counts = _projection_counts(receipts)
    return {
        "schema": "factory.senior-engineering-projection.v1",
        "marker": "SENIOR_ENGINEERING_READ_ONLY",
        **counts,
        "claim_boundary": "Projects supplied senior-engineering receipts; does not execute tests, verify external runners, or grant release authority.",
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "signing": False,
            "messaging": False,
            "credential": False,
            "connector": False,
        },
        "receipts": sorted(receipts, key=lambda item: item["path"]),
        "errors": sorted(errors, key=lambda item: (item["path"], item["code"])),
    }


# Plan temporal failure schedules from a sealed graph lineage without running them.
RESILIENCE_PLAN_SCHEMA = "factory.temporal-resilience-plan.v1"
MAX_SCHEDULES = 64


class ResilienceError(CodedError):
    pass


def _lineage_relative(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        raise ResilienceError(
            "RESILIENCE_PATH_INVALID", "lineage path must stay inside the workspace"
        ) from exc


def _lineage(root: Path, path: Path) -> tuple[dict[str, Any], str]:
    candidate = Path(path).resolve()
    relative = _lineage_relative(root, candidate)
    try:
        verification = verify_graph_lineage(candidate)
    except GraphForensicsError as exc:
        raise ResilienceError(exc.code, str(exc)) from exc
    if not verification.get("valid"):
        raise ResilienceError(
            "RESILIENCE_LINEAGE_INVALID",
            "lineage must pass hash and bounds verification",
        )
    try:
        payload = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ResilienceError(
            "RESILIENCE_LINEAGE_UNREADABLE", f"lineage cannot be read: {exc}"
        ) from exc
    return payload, relative


def _schedule(
    schedule_id: str,
    kind: str,
    *,
    node_id: str,
    sequence: int,
    state_key: str | None = None,
    effect_id: str | None = None,
) -> dict[str, Any]:
    return {
        "id": schedule_id,
        "kind": kind,
        "node_id": node_id,
        "sequence": sequence,
        "state_key": state_key,
        "effect_id": effect_id,
        "execution": "locked",
        "expected_marker": {
            "stale_read": "STALE_READ",
            "parallel_write": "PARALLEL_WRITE_CONFLICT",
            "duplicate_effect": "DUPLICATE_SIDE_EFFECT",
            "retry_replay": "UNSAFE_RETRY",
            "checkpoint_replay": "UNSAFE_CHECKPOINT_REPLAY",
        }[kind],
    }


def _schedules(lineage: dict[str, Any]) -> list[dict[str, Any]]:
    plans: list[dict[str, Any]] = []
    writes: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for step in lineage["steps"]:
        sequence, node_id = int(step["sequence"]), str(step["node_id"])
        for item in step.get("reads", []):
            plans.append(
                _schedule(
                    f"stale-{sequence}-{item['key']}",
                    "stale_read",
                    node_id=node_id,
                    sequence=sequence,
                    state_key=item["key"],
                )
            )
        for effect in step.get("side_effects", []):
            effect_id = str(effect["effect_id"])
            plans.append(
                _schedule(
                    f"duplicate-{sequence}-{effect_id}",
                    "duplicate_effect",
                    node_id=node_id,
                    sequence=sequence,
                    effect_id=effect_id,
                )
            )
            plans.append(
                _schedule(
                    f"retry-{sequence}-{effect_id}",
                    "retry_replay",
                    node_id=node_id,
                    sequence=sequence,
                    effect_id=effect_id,
                )
            )
        for item in step.get("writes", []):
            writes.setdefault((int(step["superstep"]), str(item["key"])), []).append(
                {"node_id": node_id, "sequence": sequence, "item": item}
            )
            plans.append(
                _schedule(
                    f"checkpoint-{sequence}-{item['key']}",
                    "checkpoint_replay",
                    node_id=node_id,
                    sequence=sequence,
                    state_key=item["key"],
                )
            )
    for (_, key), members in writes.items():
        if len(members) > 1:
            for member in members:
                plans.append(
                    _schedule(
                        f"parallel-{member['sequence']}-{key}",
                        "parallel_write",
                        node_id=member["node_id"],
                        sequence=member["sequence"],
                        state_key=key,
                    )
                )
    ordered = sorted(
        {item["id"]: item for item in plans}.values(), key=lambda item: item["id"]
    )
    return ordered[:MAX_SCHEDULES]


def compile_temporal_resilience_plan(root: Path, lineage_path: Path) -> dict[str, Any]:
    """Derive bounded replay-risk schedules from sealed lineage without executing a graph."""
    workspace = Path(root).resolve()
    lineage, relative = _lineage(workspace, lineage_path)
    schedules = _schedules(lineage)
    core = {
        "schema": RESILIENCE_PLAN_SCHEMA,
        "marker": "TEMPORAL_RESILIENCE_PLAN_COMPILED",
        "source": {
            "path": relative,
            "lineage_sha256": lineage["lineage_sha256"],
            "graph_id": lineage["graph_id"],
            "run_id": lineage["run_id"],
        },
        "schedules": schedules,
        "facts": {
            "schedule_count": len(schedules),
            "kinds": sorted({item["kind"] for item in schedules}),
        },
        "authority": {
            "execution": False,
            "checkpoint_mutation": False,
            "source_write": False,
            "repair": False,
            "approval": False,
        },
        "scope_limits": [
            "Schedules are fault hypotheses derived from declared lineage only.",
            "The planner cannot invoke a graph, replay a checkpoint, or establish production resilience.",
        ],
    }
    return {**core, "plan_sha256": _lineage_digest(core)}


def _read_resilience_plan(root: Path, plan_path: Path) -> dict[str, Any]:
    candidate = Path(plan_path).resolve()
    _lineage_relative(root, candidate)
    try:
        plan = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ResilienceError(
            "RESILIENCE_PLAN_UNREADABLE", f"plan cannot be read: {exc}"
        ) from exc
    if not isinstance(plan, dict) or plan.get("schema") != RESILIENCE_PLAN_SCHEMA:
        raise ResilienceError(
            "RESILIENCE_PLAN_INVALID", f"plan must use {RESILIENCE_PLAN_SCHEMA}"
        )
    return plan


def _resilience_plan_hash(plan: dict[str, Any]) -> str | None:
    supplied = plan.get("plan_sha256")
    core = {key: value for key, value in plan.items() if key != "plan_sha256"}
    return (
        supplied
        if isinstance(supplied, str) and supplied == _lineage_digest(core)
        else None
    )


def _resilience_source(plan: dict[str, Any]) -> dict[str, Any]:
    source = plan.get("source")
    if not isinstance(source, dict) or not isinstance(source.get("path"), str):
        raise ResilienceError("RESILIENCE_PLAN_INVALID", "plan source is invalid")
    return source


def _resilience_comparison(
    plan: dict[str, Any], expected: dict[str, Any], supplied: str
) -> dict[str, Any]:
    if expected["source"] != plan["source"]:
        return {
            "schema": RESILIENCE_PLAN_SCHEMA,
            "marker": "TEMPORAL_RESILIENCE_SOURCE_STALE",
            "ok": False,
        }
    if expected["schedules"] != plan.get("schedules"):
        count = (
            len(plan.get("schedules", []))
            if isinstance(plan.get("schedules"), list)
            else None
        )
        return {
            "schema": RESILIENCE_PLAN_SCHEMA,
            "marker": "TEMPORAL_RESILIENCE_PLAN_INCOMPLETE",
            "ok": False,
            "expected_schedule_count": len(expected["schedules"]),
            "actual_schedule_count": count,
        }
    return {
        "schema": RESILIENCE_PLAN_SCHEMA,
        "marker": "TEMPORAL_RESILIENCE_PLAN_VERIFIED",
        "ok": True,
        "schedule_count": len(expected["schedules"]),
        "plan_sha256": supplied,
    }


def verify_temporal_resilience_plan(root: Path, plan_path: Path) -> dict[str, Any]:
    """Verify plan integrity, lineage freshness, and complete deterministic schedule coverage."""
    workspace = Path(root).resolve()
    plan = _read_resilience_plan(workspace, plan_path)
    supplied = _resilience_plan_hash(plan)
    if supplied is None:
        return {
            "schema": RESILIENCE_PLAN_SCHEMA,
            "marker": "TEMPORAL_RESILIENCE_PLAN_TAMPERED",
            "ok": False,
        }
    source = _resilience_source(plan)
    expected = compile_temporal_resilience_plan(workspace, workspace / source["path"])
    return _resilience_comparison(plan, expected, supplied)
