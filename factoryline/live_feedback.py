"""Change-aware feedback for fast local development loops.

The live surface turns a signed, read-only check manifest into a compact
impact plan and, when explicitly requested, runs only affected checks in the
existing fresh-workspace replay boundary.  It never edits source, commits,
approves, publishes, deploys, signs, or uses credentials.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event
from hashlib import sha256
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess
from time import monotonic
from typing import Any

from .contract import load_json_object
from .deep_audit_io import strict_json
from .repo_coordination import _static_scan_cache_dir, git_environment_without_overrides
from .runtime_audit_common import canonical_bytes, exact_keys, reject_secret_material
from .senior_assurance import (
    SeniorAssuranceError,
    _source_digest,
    run_replay,
    validate_capture_outputs,
)
from . import PrefixedCodedError, compat_sha
import shutil


SCHEMA = "factory.live-feedback.v1"
RECEIPT_SCHEMA = "factory.live-feedback-receipt.v1"
MAX_CHECKS = 64
MAX_PATHS = 256
MAX_CHECK_PATHS = 128
MAX_ARGV = 64
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_DENIED_EXECUTABLES = {
    "curl",
    "docker",
    "git",
    "invoke-webrequest",
    "npm",
    "pip",
    "powershell",
    "pwsh",
    "python",  # allowed below only when it is a test runner/module command
    "wget",
}
_DENIED_ARGUMENTS = {
    "clone",
    "install",
    "publish",
    "push",
    "upload",
    "webrequest",
}


class LiveFeedbackError(PrefixedCodedError):
    """Stable fail-closed live-feedback validation error."""


def _sha(value: object) -> str:
    return sha256(canonical_bytes(value)).hexdigest()


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise LiveFeedbackError("E_LIVE_DIGEST", f"{label} must be a SHA-256 digest")
    return value


def _normalize_live_path(raw: Any, label: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise LiveFeedbackError("E_LIVE_PATHS", f"{label} contains an invalid path")
    path = raw.replace("\\", "/").strip()
    if path.startswith("/") or path.startswith("../") or "/../" in f"/{path}/":
        raise LiveFeedbackError("E_LIVE_PATH_ESCAPE", f"unsafe path: {raw}")
    normalized = "/".join(part for part in path.split("/") if part not in {"", "."})
    if not normalized:
        raise LiveFeedbackError("E_LIVE_PATHS", f"{label} contains the workspace root")
    return normalized


def _paths(value: object, label: str, *, maximum: int = MAX_PATHS) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= maximum:
        raise LiveFeedbackError(
            "E_LIVE_PATHS", f"{label} must contain 1..{maximum} paths"
        )
    result: list[str] = []
    for raw in value:
        result.append(_normalize_live_path(raw, label))
    if len(set(result)) != len(result):
        raise LiveFeedbackError("E_LIVE_PATHS", f"{label} must be unique")
    return sorted(result)


def _intersects(left: str, right: str) -> bool:
    a = tuple(part for part in left.split("/") if part)
    b = tuple(part for part in right.split("/") if part)
    return (
        a == b
        or (len(a) < len(b) and b[: len(a)] == a)
        or (len(b) < len(a) and a[: len(b)] == b)
    )


def _argv(value: object, label: str) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_ARGV:
        raise LiveFeedbackError(
            "E_LIVE_ARGV", f"{label} must contain 1..{MAX_ARGV} strings"
        )
    if any(
        not isinstance(item, str) or not item.strip() or len(item) > 512
        for item in value
    ):
        raise LiveFeedbackError("E_LIVE_ARGV", f"{label} contains an invalid argument")
    executable = Path(value[0]).name.lower()
    arguments = {item.lower().lstrip("-") for item in value[1:]}
    if executable in _DENIED_EXECUTABLES and executable != "python":
        raise LiveFeedbackError(
            "E_LIVE_SIDE_EFFECT", f"{executable} is not an approved live check runner"
        )
    if executable == "python" and arguments & _DENIED_ARGUMENTS:
        raise LiveFeedbackError(
            "E_LIVE_SIDE_EFFECT", "live checks cannot install, publish, upload, or push"
        )
    return list(value)


def _validate_live_contract_shape(value: dict[str, Any]) -> None:
    try:
        exact_keys(
            value,
            {"schema", "live_id", "contract_sha256", "changed_paths", "checks"},
            {"description"},
        )
    except Exception as exc:
        raise LiveFeedbackError("E_LIVE_CONTRACT", str(exc)) from exc
    if value.get("schema") != SCHEMA:
        raise LiveFeedbackError("E_LIVE_SCHEMA", f"schema must be {SCHEMA}")


def _live_check_list(value: dict[str, Any]) -> list[Any]:
    checks = value.get("checks")
    if not isinstance(checks, list) or not 1 <= len(checks) <= MAX_CHECKS:
        raise LiveFeedbackError(
            "E_LIVE_CHECKS", f"checks must contain 1..{MAX_CHECKS} items"
        )
    return checks


def _live_check_shape(check: Any, index: int) -> dict[str, Any]:
    if not isinstance(check, dict):
        raise LiveFeedbackError("E_LIVE_CHECK", f"checks[{index}] must be an object")
    try:
        exact_keys(
            check,
            {
                "id",
                "paths",
                "argv",
                "expected_exit",
                "timeout_seconds",
                "max_output_bytes",
            },
            {"env", "description", "capture_outputs"},
        )
    except Exception as exc:
        raise LiveFeedbackError("E_LIVE_CHECK", f"checks[{index}]: {exc}") from exc
    return check


def _live_check_id(check: dict[str, Any], index: int, ids: set[str]) -> str:
    check_id = check.get("id")
    if (
        not isinstance(check_id, str)
        or not check_id.strip()
        or len(check_id) > 128
        or check_id in ids
    ):
        raise LiveFeedbackError(
            "E_LIVE_CHECK", f"checks[{index}].id must be unique and non-empty"
        )
    return check_id


def _live_check_limits(check: dict[str, Any], check_id: str) -> tuple[int, int, int]:
    expected, timeout, output = (
        check.get("expected_exit"),
        check.get("timeout_seconds"),
        check.get("max_output_bytes"),
    )
    if type(expected) is not int or not -255 <= expected <= 255:
        raise LiveFeedbackError(
            "E_LIVE_CHECK", f"{check_id}.expected_exit must be between -255 and 255"
        )
    if type(timeout) is not int or not 1 <= timeout <= 300:
        raise LiveFeedbackError(
            "E_LIVE_CHECK", f"{check_id}.timeout_seconds must be 1..300"
        )
    if type(output) is not int or not 1 <= output <= 1_048_576:
        raise LiveFeedbackError(
            "E_LIVE_CHECK", f"{check_id}.max_output_bytes must be 1..1048576"
        )
    return expected, timeout, output


def _live_check_environment(check: dict[str, Any], check_id: str) -> dict[str, str]:
    env = check.get("env", {})
    if (
        not isinstance(env, dict)
        or len(env) > 32
        or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in env.items()
        )
    ):
        raise LiveFeedbackError(
            "E_LIVE_ENV", f"{check_id}.env must be a bounded string map"
        )
    return env


def _normalized_live_check(check: Any, index: int, ids: set[str]) -> dict[str, Any]:
    check = _live_check_shape(check, index)
    check_id = _live_check_id(check, index, ids)
    paths = _paths(
        check.get("paths"), f"checks[{index}].paths", maximum=MAX_CHECK_PATHS
    )
    argv = _argv(check.get("argv"), f"checks[{index}].argv")
    expected, timeout, output = _live_check_limits(check, check_id)
    env = _live_check_environment(check, check_id)
    ids.add(check_id)
    return {
        "id": check_id,
        "paths": paths,
        "argv": argv,
        "expected_exit": expected,
        "timeout_seconds": timeout,
        "max_output_bytes": output,
        "env": env,
        "description": check.get("description"),
        **(
            {"capture_outputs": validate_capture_outputs(check["capture_outputs"])}
            if "capture_outputs" in check
            else {}
        ),
    }


def validate_live_manifest(
    root: Path, value: dict[str, Any], *, changed_paths: list[str] | None = None
) -> dict[str, Any]:
    """Validate and normalize a live feedback contract without executing checks."""
    if not isinstance(value, dict):
        raise LiveFeedbackError("E_LIVE_CONTRACT", "manifest must be an object")
    reject_secret_material(value, path="live")
    _validate_live_contract_shape(value)
    live_id = value.get("live_id")
    if not isinstance(live_id, str) or not live_id.strip() or len(live_id) > 128:
        raise LiveFeedbackError("E_LIVE_CONTRACT", "live_id must be a non-empty string")
    contract_sha256 = _digest(value.get("contract_sha256"), "contract_sha256")
    selected_paths = _paths(
        changed_paths if changed_paths is not None else value.get("changed_paths"),
        "changed_paths",
    )
    checks = _live_check_list(value)
    normalized = []
    ids: set[str] = set()
    for index, check in enumerate(checks):
        normalized.append(_normalized_live_check(check, index, ids))
    return {
        "schema": SCHEMA,
        "live_id": live_id,
        "contract_sha256": contract_sha256,
        "changed_paths": selected_paths,
        "checks": normalized,
    }


def _run_check(
    root: Path, check: dict[str, Any], source_sha256: str, contract_sha256: str
) -> dict[str, Any]:
    replay = {
        "schema": "factory.replay-manifest.v1",
        "replay_id": f"live-{check['id']}",
        "source_root": ".",
        "source_sha256": source_sha256,
        "dependencies_sha256": contract_sha256,
        "policy_sha256": contract_sha256,
        "input_files": [],
        "argv": check["argv"],
        "env": check["env"],
        "expected_exit": check["expected_exit"],
        "timeout_seconds": check["timeout_seconds"],
        "max_output_bytes": check["max_output_bytes"],
        "contract_sha256": contract_sha256,
    }
    if "capture_outputs" in check:
        replay["capture_outputs"] = check["capture_outputs"]
    return run_replay(root, replay, execute=True)


def _live_check_row(
    root: Path,
    check: dict[str, Any],
    changed_paths: list[str],
    execute: bool,
    source_sha256: str,
    contract_sha256: str,
) -> dict[str, Any]:
    affected = any(
        _intersects(changed, path)
        for changed in changed_paths
        for path in check["paths"]
    )
    base = {"id": check["id"], "affected_paths": check["paths"], "affected": affected}
    if not affected:
        return {
            **base,
            "state": "SKIPPED",
            "reason": "NO_AFFECTED_PATH",
            "next_action": "No check required for this change.",
        }
    if not execute:
        return {
            **base,
            "state": "READY",
            "reason": "AFFECTED_CHECK_PENDING",
            "next_action": "Run the same manifest with --execute to collect fresh evidence.",
        }
    try:
        receipt = _run_check(root, check, source_sha256, contract_sha256)
    except (SeniorAssuranceError, OSError, ValueError) as exc:
        return {
            **base,
            "state": "BLOCKED",
            "reason": getattr(exc, "code", "LIVE_CHECK_ERROR"),
            "message": str(exc),
            "next_action": "Review the bounded check contract before retrying.",
        }
    state = "PASS" if receipt.get("state") == "PASS" else "FAIL"
    action = (
        "Inspect the linked replay receipt and open CF Fix."
        if state == "FAIL"
        else "Continue coding; no affected check failed."
    )
    return {
        **base,
        "state": state,
        "reason": receipt.get("failure_reason") or "CHECK_PASSED",
        "receipt_sha256": receipt.get("receipt_sha256"),
        "duration_ms": receipt.get("duration_ms"),
        "executed": receipt.get("executed") is True,
        "cleanup": receipt.get("cleanup") is True,
        "observed_exit": receipt.get("observed_exit"),
        **(
            {"captured_outputs": receipt["captured_outputs"]}
            if "captured_outputs" in receipt
            else {}
        ),
        "next_action": action,
    }


def _live_feedback_rows(
    root: Path,
    normalized: dict[str, Any],
    execute: bool,
    source_sha256: str,
) -> list[dict[str, Any]]:
    return [
        _live_check_row(
            root,
            check,
            normalized["changed_paths"],
            execute,
            source_sha256,
            normalized["contract_sha256"],
        )
        for check in normalized["checks"]
    ]


def _live_feedback_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    return {
        state: sum(row["state"] == state for row in rows)
        for state in ("PASS", "FAIL", "READY", "SKIPPED", "BLOCKED")
    }


def _live_feedback_receipt(
    normalized: dict[str, Any],
    source_sha256: str,
    execute: bool,
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    core = {
        "schema": RECEIPT_SCHEMA,
        "marker": "LIVE_FEEDBACK_IMPACT_RECEIPT",
        "live_id": normalized["live_id"],
        "contract_sha256": normalized["contract_sha256"],
        "source_sha256": source_sha256,
        "changed_paths": normalized["changed_paths"],
        "changed_paths_sha256": _sha(normalized["changed_paths"]),
        "mode": "execute" if execute else "plan",
        "checks": rows,
        "counts": _live_feedback_counts(rows),
        "authority": "none",
        "release_approval": False,
        "claim_boundary": "Change-aware local feedback and fresh replay evidence only; no source mutation, approval, merge, publication, deployment, signing, or credentials.",
    }
    return {**core, "receipt_sha256": _sha(core)}


def run_live_feedback(
    root: Path,
    manifest: dict[str, Any],
    *,
    execute: bool = False,
    changed_paths: list[str] | None = None,
    out: Path | None = None,
) -> dict[str, Any]:
    """Create a compact change impact receipt and optionally execute affected checks."""
    root = Path(root).resolve()
    normalized = validate_live_manifest(root, manifest, changed_paths=changed_paths)
    try:
        source_sha256, _ = _source_digest(root)
    except SeniorAssuranceError as exc:
        raise LiveFeedbackError(exc.code, exc.message) from exc
    rows = _live_feedback_rows(root, normalized, execute, source_sha256)
    result = _live_feedback_receipt(normalized, source_sha256, execute, rows)
    if out is not None:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_bytes(canonical_bytes(result) + b"\n")
    return result


def load_live_json(path: Path) -> dict[str, Any]:
    """Load one bounded live-feedback manifest or receipt from JSON."""
    return load_json_object(path, LiveFeedbackError, "E_LIVE_JSON")


_INCIDENT_SCHEMA = "factory.incident-regression.v1"
_INCIDENT_FIELDS = {
    "schema",
    "incident_id",
    "deployment_revision",
    "affected_file",
    "test_nodeid",
    "changed_function",
    "acceptance",
}
_REVISION = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?")
_INCIDENT_FILE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*[.]py")
_TEST_NODE = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\[[A-Za-z0-9_.-]+\])?")


def _read_incident_record(path: Path, expected: str) -> dict[str, str]:
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(4097)
    except OSError as exc:
        raise LiveFeedbackError(
            "E_INCIDENT_RECORD", "Cannot read incident record"
        ) from exc
    if len(raw) > 4096 or sha256(raw).hexdigest() != expected:
        raise LiveFeedbackError(
            "E_INCIDENT_RECORD", "Incident record digest or size differs"
        )
    record = strict_json(raw, max_bytes=4096)
    if (
        record.keys() != _INCIDENT_FIELDS
        or record["schema"] != _INCIDENT_SCHEMA
        or any(not isinstance(value, str) for value in record.values())
    ):
        raise LiveFeedbackError("E_INCIDENT_RECORD", "Invalid scrubbed incident fields")
    return record


def _invalid_incident_target(record: dict[str, str]) -> bool:
    test_path, _, node = record["test_nodeid"].partition("::")
    affected = record["affected_file"]
    return (
        any(
            not _INCIDENT_FILE.fullmatch(name)
            or any(part in {".", ".."} for part in name.split("/"))
            for name in (affected, test_path)
        )
        or affected == test_path
        or len(record["test_nodeid"]) > 256
        or not _TEST_NODE.fullmatch(node)
        or not re.fullmatch(
            r"[A-Za-z_]\w*(?:[.][A-Za-z_]\w*)*", record["changed_function"]
        )
        or len(record["changed_function"]) > 128
    )


def load_incident_regression(path: Path, expected_sha256: str) -> dict[str, Any]:
    """Load an externally pinned, scrubbed incident regression record."""
    expected = _digest(expected_sha256, "incident record")
    record = _read_incident_record(path, expected)
    acceptance = record["acceptance"]
    if (
        not re.fullmatch(r"[A-Z0-9][A-Z0-9_.-]{0,63}", record["incident_id"])
        or not _REVISION.fullmatch(record["deployment_revision"])
        or _invalid_incident_target(record)
        or not re.fullmatch(r"[A-Za-z][A-Za-z0-9 ,()._'-]{4,179}", acceptance)
        or re.search(r"(?<!\d)(?:\d{1,3}[.]){3}\d{1,3}(?!\d)", acceptance)
    ):
        raise LiveFeedbackError(
            "E_INCIDENT_RECORD", "Incident must specify a scrubbed regression"
        )
    return {**record, "record_sha256": expected}


def _incident_git(root: Path, deadline: float, *args: str) -> bytes:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise LiveFeedbackError(
            "E_INCIDENT_SNAPSHOT", "Incident proof deadline exhausted"
        )
    env = git_environment_without_overrides()
    env.update(GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
    try:
        result = subprocess.run(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
            cwd=root,
            env=env,
            capture_output=True,
            timeout=remaining,
            check=True,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise LiveFeedbackError(
            "E_INCIDENT_SNAPSHOT", "Cannot verify committed incident evidence"
        ) from exc
    return result.stdout


def _incident_content(root: Path, deadline: float, revision: str, path: str) -> bytes:
    entry = _incident_git(root, deadline, "ls-tree", "-z", revision, "--", path)
    match = re.fullmatch(
        rb"100(?:644|755) blob ([0-9a-f]{40}(?:[0-9a-f]{24})?)\t([^\0]+)\0", entry
    )
    if not match or match[2] != path.encode():
        raise LiveFeedbackError(
            "E_INCIDENT_SNAPSHOT", "Incident path is not a regular committed file"
        )
    return match[1]


def _incident_dirty(root: Path, deadline: float) -> bool:
    generated = (
        b"?? .factory/ops/lifecycle/",
        b"?? .factory/adoption/events/",
        b"?? .factory/adoption/first-proof/",
    )
    rows = _incident_git(
        root, deadline, "status", "--porcelain=v1", "-z", "--untracked-files=all"
    ).split(b"\0")
    return any(
        row
        and not row.startswith(generated)
        and row != b"?? .factory/cache/security-sensors.v1.json"
        for row in rows
    )


def _incident_activation(incident: dict, activation: dict) -> tuple[str, str]:
    receipt = _digest(activation.get("receipt_sha256"), "First Proof activation")
    inner = _digest(activation.get("proof_receipt_sha256"), "First Proof receipt")
    subject = activation.get("subject")
    expected_function = f"{incident['affected_file']}:{incident['changed_function']}"
    interpreter = subject.get("interpreter") if isinstance(subject, dict) else None
    if (
        activation.get("schema") != "factory.first-proof.v1"
        or activation.get("demo") is not False
        or activation.get("marker") != "TEST_CAUGHT_BREAK"
        or not isinstance(interpreter, str)
        or not Path(interpreter).is_absolute()
        or subject.get("test") != incident["test_nodeid"]
        or subject.get("function") != expected_function
        or compat_sha(
            {key: value for key, value in activation.items() if key != "receipt_sha256"}
        )
        != receipt
    ):
        raise LiveFeedbackError(
            "E_INCIDENT_PROOF",
            "First Proof did not verify this exact incident regression",
        )
    return receipt, inner


_INCIDENT_RUNNER = """
import json
import os
from pathlib import Path
import sys

import pytest

node, affected, function, marker = sys.argv[1:]
target = Path(affected).resolve()
test = Path(node.partition("::")[0]).resolve()
sys.path[:0] = [str(Path.cwd()), str(Path.cwd() / "src")]
phases = {}
called = False
collected = []

def profile(frame, event, arg):
    global called
    if event == "call" and frame.f_code.co_name == function:
        called |= Path(frame.f_code.co_filename).resolve() == target

class Evidence:
    def pytest_collection_finish(self, session):
        collected.extend(item.nodeid for item in session.items)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item):
        previous = sys.getprofile()
        sys.setprofile(profile)
        try:
            yield
        finally:
            sys.setprofile(previous)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        outcome = yield
        report = outcome.get_result()
        state = report.outcome
        if (call.when == "call" and report.failed and call.excinfo
                and isinstance(call.excinfo.value, AssertionError)
                and any(Path(str(row.path)).resolve() == test for row in call.excinfo.traceback)):
            state = "assertion_failed"
        if item.nodeid == node and not getattr(report, "wasxfail", False):
            phases[call.when] = state

code = int(pytest.main([node, "-q", "-p", "no:cacheprovider"], plugins=[Evidence()]))
Path(marker).write_text(json.dumps({
    "exact": collected == [node], "affected_function_called": called, "phases": phases,
}), encoding="utf-8")
sys.exit(code)
"""
_INCIDENT_COPY_LIMIT = 300 * 1024 * 1024
_INCIDENT_BLOB_LIMIT = 2_000_000


def _incident_blob(root: Path, deadline: float, oid: bytes) -> bytes:
    name = oid.decode("ascii")
    size = int(_incident_git(root, deadline, "cat-file", "-s", name))
    if size > _INCIDENT_BLOB_LIMIT:
        raise LiveFeedbackError(
            "E_INCIDENT_REPLAY", "Incident replay input exceeds proof budget"
        )
    return _incident_git(root, deadline, "cat-file", "blob", name)


def _incident_extract(archive: Path, target: Path, deadline: float) -> None:
    import tarfile

    if archive.stat().st_size > _INCIDENT_COPY_LIMIT:
        raise LiveFeedbackError(
            "E_INCIDENT_REPLAY", "Incident snapshot exceeds proof budget"
        )
    target.mkdir()
    seen: set[str] = set()
    with tarfile.open(archive, mode="r:") as material:
        for item in material:
            if monotonic() >= deadline:
                raise LiveFeedbackError(
                    "E_INCIDENT_REPLAY", "Incident replay deadline exhausted"
                )
            name = PurePosixPath(item.name)
            parts = name.parts
            if (
                not parts
                or name.is_absolute()
                or ".." in parts
                or any(
                    ":" in part
                    or "\\" in part
                    or part.lower() == ".git"
                    or part.rstrip(" .") != part
                    or PureWindowsPath(part).is_reserved()
                    for part in parts
                )
                or name.as_posix().casefold() in seen
                or not (item.isdir() or item.isreg())
            ):
                raise LiveFeedbackError(
                    "E_INCIDENT_REPLAY", "Unsafe incident snapshot entry"
                )
            seen.add(name.as_posix().casefold())
            destination = target.joinpath(*parts)
            if item.isdir():
                destination.mkdir(parents=True, exist_ok=True)
            else:
                destination.parent.mkdir(parents=True, exist_ok=True)
                with (
                    material.extractfile(item) as source,
                    destination.open("xb") as output,
                ):
                    shutil.copyfileobj(source, output)
                destination.chmod(item.mode & 0o777)


def _incident_run_copy(
    interpreter: str,
    runner: Path,
    workspace: Path,
    marker: Path,
    incident: dict,
    deadline: float,
    *,
    expected_error: bool,
) -> dict[str, Any]:
    from .assembly_process import proof_child_environment, run_cli_detailed

    remaining = deadline - monotonic()
    if remaining <= 0:
        raise LiveFeedbackError(
            "E_INCIDENT_REPLAY", "Incident replay deadline exhausted"
        )
    env = {
        key: value
        for key, value in proof_child_environment().items()
        if key.upper() not in {"PYTEST_ADDOPTS", "PYTEST_PLUGINS"}
    }
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    run = run_cli_detailed(
        interpreter,
        [
            "-E",
            "-B",
            str(runner),
            incident["test_nodeid"],
            incident["affected_file"],
            incident["changed_function"].rsplit(".", 1)[-1],
            str(marker),
        ],
        workspace,
        timeout=remaining,
        env=env,
        max_stream_bytes=65_536,
    )
    try:
        with marker.open("rb") as stream:
            marker_bytes = stream.read(1025)
        observed = strict_json(marker_bytes, max_bytes=1024)
    except (OSError, ValueError) as exc:
        raise LiveFeedbackError(
            "E_INCIDENT_REPLAY", "Incident replay produced no valid test outcome"
        ) from exc
    call = "assertion_failed" if expected_error else "passed"
    if (
        monotonic() >= deadline
        or run["cleanup_confirmed"] is not True
        or run["reason"]
        or run["exit_code"] != int(expected_error)
        or observed
        != {
            "exact": True,
            "affected_function_called": True,
            "phases": {"setup": "passed", "call": call, "teardown": "passed"},
        }
    ):
        message = (
            "Previous deployment module did not fail by assertion"
            if expected_error
            else "Current regression did not pass"
        )
        raise LiveFeedbackError("E_INCIDENT_REPLAY", message)
    return {
        "outcome": call,
        "observation_sha256": sha256(marker_bytes).hexdigest(),
        "stdout_sha256": sha256(run["stdout"]).hexdigest(),
        "stderr_sha256": sha256(run["stderr"]).hexdigest(),
    }


def _incident_replay(
    root: Path,
    deadline: float,
    head: str,
    incident: dict,
    interpreter: str,
    current_oid: bytes,
    deployed_oid: bytes,
    test_oid: bytes,
    activation_sha256: str,
) -> dict[str, Any]:
    from tempfile import TemporaryDirectory
    import tarfile

    affected = incident["affected_file"]
    test = incident["test_nodeid"].partition("::")[0]
    current, deployed, test_source = (
        _incident_blob(root, deadline, oid)
        for oid in (current_oid, deployed_oid, test_oid)
    )
    try:
        with TemporaryDirectory(prefix="factory-incident-") as directory:
            scratch = Path(directory)
            archive = scratch / "snapshot.tar"
            runner = scratch / "runner.py"
            runner.write_text(_INCIDENT_RUNNER, encoding="utf-8")
            _incident_git(
                root, deadline, "archive", "--format=tar", f"--output={archive}", head
            )
            results = {}
            for side, module in (("current", current), ("deployment_module", deployed)):
                isolated = scratch / side
                _incident_extract(archive, isolated, deadline)
                for name, raw in ((affected, module), (test, test_source)):
                    path = isolated / name
                    if not path.is_file():
                        raise LiveFeedbackError(
                            "E_INCIDENT_REPLAY",
                            "Incident input is missing from committed archive",
                        )
                    path.write_bytes(raw)
                results[side] = {
                    "module_sha256": sha256(module).hexdigest(),
                    **_incident_run_copy(
                        interpreter,
                        runner,
                        isolated,
                        scratch / f"{side}.json",
                        incident,
                        deadline,
                        expected_error=side == "deployment_module",
                    ),
                }
    except (OSError, tarfile.TarError) as exc:
        raise LiveFeedbackError(
            "E_INCIDENT_REPLAY", "Cannot materialize isolated incident replay"
        ) from exc
    core = {
        "scope": "current committed snapshot with only the affected module substituted in the negative control",
        "incident_record_sha256": incident["record_sha256"],
        "deployment_revision": incident["deployment_revision"],
        "snapshot_revision": head,
        "first_proof_activation_sha256": activation_sha256,
        "subject_sha256": _sha(
            {
                "test": incident["test_nodeid"],
                "function": f"{affected}:{incident['changed_function']}",
                "interpreter": interpreter,
            }
        ),
        "test_sha256": sha256(test_source).hexdigest(),
        **results,
    }
    return {**core, "replay_sha256": _sha(core)}


def _incident_revisions(incident: dict, snapshot: dict) -> tuple[str, str, str]:
    deployment, head, base = (
        incident["deployment_revision"],
        snapshot.get("head"),
        snapshot.get("base"),
    )
    paths = snapshot.get("paths")
    affected = incident["affected_file"]
    if (
        any(
            not isinstance(rev, str) or not _REVISION.fullmatch(rev)
            for rev in (deployment, head, base)
        )
        or not isinstance(paths, list)
        or affected not in paths
        or deployment == head
    ):
        raise LiveFeedbackError(
            "E_INCIDENT_SNAPSHOT",
            "Incident file must be selected in a committed snapshot",
        )
    return deployment, head, base


def verify_incident_regression(
    root: Path,
    incident: dict[str, Any],
    activation: dict[str, Any],
    *,
    snapshot: dict[str, Any],
    deadline: float,
) -> dict[str, Any]:
    """Bind an exact First Proof result to an unchanged clean snapshot and incident."""
    record = _digest(incident.get("record_sha256"), "incident record")
    receipt, inner = _incident_activation(incident, activation)
    deployment, head, base = _incident_revisions(incident, snapshot)
    affected = incident["affected_file"]
    test_path = incident["test_nodeid"].partition("::")[0]
    _incident_git(root, deadline, "merge-base", "--is-ancestor", deployment, head)
    if base != deployment:
        _incident_git(root, deadline, "merge-base", "--is-ancestor", base, head)
    current = _incident_content(root, deadline, head, affected)
    deployed = _incident_content(root, deadline, deployment, affected)
    baseline = (
        deployed
        if base == deployment
        else _incident_content(root, deadline, base, affected)
    )
    if current in {deployed, baseline}:
        raise LiveFeedbackError(
            "E_INCIDENT_SNAPSHOT", "Incident file contents have not changed"
        )
    test_oid = _incident_content(root, deadline, head, test_path)
    if _incident_git(
        root, deadline, "rev-parse", "--verify", "HEAD"
    ).decode().strip() != head or _incident_dirty(root, deadline):
        raise LiveFeedbackError(
            "E_INCIDENT_SNAPSHOT", "Incident proof snapshot changed"
        )
    replay = _incident_replay(
        root,
        deadline,
        head,
        incident,
        activation["subject"]["interpreter"],
        current,
        deployed,
        test_oid,
        receipt,
    )
    return {
        "state": "VERIFIED",
        "negative_control": replay,
        "incident_id": incident["incident_id"],
        "record_sha256": record,
        "first_proof_activation_sha256": receipt,
        "first_proof_receipt_sha256": inner,
        "deployment_revision": deployment,
        "snapshot_revision": head,
    }


@contextmanager
def viewer_prewarm(root, directory, background, policy, claim):
    """Only attached IDE sessions may prepare offline observations. Never run checks."""
    stop = Event()
    with ThreadPoolExecutor(max_workers=2) as pool:
        if (
            background
            and os.environ.get("FACTORY_LIVE_APP")
            and os.environ.get("FACTORY_LIVE_PREWARM", "1") == "1"
            and (root / ".git").exists()
            and _static_scan_cache_dir() is not None
        ):
            pool.submit(_watch_prewarm, root, directory, policy, claim, pool, stop)
        try:
            yield
        finally:
            stop.set()


def _watch_prewarm(root, directory, policy, claim, pool, stop):
    from concurrent.futures import wait
    from . import cli_ops as ops

    state = ops._audit_directory(root)
    while not stop.is_set():
        with claim(state, "prewarm.lock") as owned:
            if not owned:
                stop.wait(1)
                continue
            watcher = ops.AutoAudit(root, directory, None, pool, None, policy=policy)
            watcher.stop = stop
            previous = None
            try:
                for names in ops._audit_events(root):
                    if stop.is_set():
                        break
                    mode, watcher.paused = policy(root)
                    watcher.manual = mode != "auto_resolve_safe"
                    stamp = ops._audit_revision(*watcher.git)
                    if names or stamp != previous:
                        previous = stamp
                        watcher._rearm_prewarm()
                    watcher._maybe_prewarm()
            finally:
                stop.set()
                task = watcher.prewarm_task
                if task and not task.cancel():
                    wait([task])
            return
