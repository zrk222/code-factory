"""Native, proof-by-sabotage E2E command-pair verification.

The E2E Proof Gate intentionally does not implement a browser, call a hosted
test vendor, or infer that a green test establishes production readiness.  It
runs an explicit, human-approved local command pair: a positive check expected
to exit zero and a negative mutation expected to exit non-zero.  The resulting
receipt binds only the commands, captured output digests, and declared local
artifacts supplied for that run.
"""

from __future__ import annotations

from . import canonical_json_compat_bytes as _canonical
from .prd_grill import ProductMissionError

import ast
import copy
import io
import tokenize
from tempfile import TemporaryDirectory
import concurrent.futures
from base64 import b64decode
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any
from . import sha256_hex as _sha_bytes
from .assembly_process import proof_child_environment as proof_child_environment
from .assembly_process import run_captured_command as _run_command
from .assembly_process import run_supervised_command as run_supervised_command
from .journey_proof import (
    E2E_PROOF_AUTHORITY as AUTHORITY,
    E2E_PROOF_RECEIPT_SCHEMA as E2E_PROOF_RECEIPT_SCHEMA,
    E2EProofError as E2EProofError,
    _e2e_markdown as _markdown,
    _e2e_mermaid as _mermaid,
    _reject_e2e_proof as _reject,
    validate_e2e_proof_receipt as validate_e2e_proof_receipt,
)
from .repo_coordination import (
    git_environment_without_overrides,
    run_workspace_git,
    workspace_path_without_links,
)
from .run_metrics import AdoptionError, record_adoption_event
from . import compat_sha
from .contract import write_atomic_json
from .runtime_audit_common import validate_production_mutation_trial
import shutil
import stat
import time


E2E_PROOF_MANIFEST_SCHEMA = "factory.e2e_proof_manifest.v1"
MAX_TIMEOUT_SECONDS = 900
MAX_ARGV_ITEMS = 64
MAX_ARGV_ITEM_CHARS = 4096
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")


def _sha(value: object) -> str:
    return _sha_bytes(_canonical(value))


def _workspace_path(
    root: Path, value: object, field: str, *, directory: bool = False
) -> Path:
    if not isinstance(value, str) or not value.strip():
        _reject(
            "E2E_MANIFEST_INVALID",
            f"{field} must be a non-empty workspace-relative path",
        )
    raw = value.replace("\\", "/").strip()
    if (
        raw.startswith("/")
        or re.match(r"^[A-Za-z]:/", raw)
        or any(part == ".." for part in raw.split("/"))
    ):
        _reject("E2E_MANIFEST_INVALID", f"{field} must stay inside the workspace")
    resolved = (root / raw).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        _reject("E2E_MANIFEST_INVALID", f"{field} resolves outside the workspace")
    if directory and not resolved.is_dir():
        _reject(
            "E2E_MANIFEST_INVALID", f"{field} must name an existing workspace directory"
        )
    return resolved


def _relative(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root).as_posix()


def _text(
    value: object,
    field: str,
    *,
    pattern: re.Pattern[str] | None = None,
    limit: int = 128,
) -> str:
    if not isinstance(value, str) or not value.strip():
        _reject("E2E_MANIFEST_INVALID", f"{field} must be a non-empty string")
    result = value.strip()
    if len(result) > limit:
        _reject("E2E_MANIFEST_INVALID", f"{field} must be at most {limit} characters")
    if pattern and not pattern.fullmatch(result):
        _reject("E2E_MANIFEST_INVALID", f"{field} has an unsupported format")
    return result


def _argv(value: object, field: str) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > MAX_ARGV_ITEMS:
        _reject(
            "E2E_MANIFEST_INVALID",
            f"{field} must contain 1 through {MAX_ARGV_ITEMS} argv items",
        )
    result: list[str] = []
    for index, item in enumerate(value):
        if (
            not isinstance(item, str)
            or not item
            or "\x00" in item
            or len(item) > MAX_ARGV_ITEM_CHARS
        ):
            _reject(
                "E2E_MANIFEST_INVALID",
                f"{field}[{index}] must be a non-empty argv string of at most {MAX_ARGV_ITEM_CHARS} characters",
            )
        result.append(item)
    return result


def _load_manifest(root: Path, manifest_path: Path) -> tuple[dict[str, Any], Path, str]:
    candidate = Path(manifest_path).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        _reject("E2E_MANIFEST_INVALID", "manifest path must stay inside the workspace")
    if not candidate.is_file():
        _reject("E2E_MANIFEST_INVALID", "manifest path must name a readable JSON file")
    raw = candidate.read_bytes()
    try:
        source = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        _reject("E2E_MANIFEST_INVALID", f"manifest cannot be decoded as JSON: {exc}")
    if not isinstance(source, dict):
        _reject("E2E_MANIFEST_INVALID", "manifest must contain one JSON object")
    return source, candidate, _sha_bytes(raw)


def _validate_manifest_shape(source: dict[str, Any]) -> None:
    allowed = {
        "schema",
        "id",
        "approval",
        "working_directory",
        "timeout_seconds",
        "network_egress",
        "positive",
        "negative",
        "artifact_paths",
    }
    if set(source) != allowed:
        _reject(
            "E2E_MANIFEST_INVALID",
            "manifest must contain exactly schema, id, approval, working_directory, timeout_seconds, network_egress, positive, negative, and artifact_paths",
        )
    if source.get("schema") != E2E_PROOF_MANIFEST_SCHEMA:
        _reject("E2E_MANIFEST_INVALID", f"schema must be {E2E_PROOF_MANIFEST_SCHEMA}")


def _validate_approval(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"state", "approved_by"}:
        _reject(
            "E2E_MANIFEST_INVALID",
            "approval must contain exactly state and approved_by",
        )
    if value.get("state") != "approved":
        _reject(
            "E2E_MANIFEST_UNAPPROVED",
            "approval.state must be approved before commands can run",
        )
    return {
        "state": "approved",
        "approved_by": _text(value.get("approved_by"), "approval.approved_by"),
    }


def _validate_timeout(value: object) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= MAX_TIMEOUT_SECONDS
    ):
        _reject(
            "E2E_MANIFEST_INVALID",
            f"timeout_seconds must be an integer from 1 through {MAX_TIMEOUT_SECONDS}",
        )
    return value


def _validate_commands(source: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    commands: dict[str, dict[str, list[str]]] = {}
    for name in ("positive", "negative"):
        command = source.get(name)
        if not isinstance(command, dict) or set(command) != {"argv"}:
            _reject("E2E_MANIFEST_INVALID", f"{name} must contain exactly argv")
        commands[name] = {"argv": _argv(command.get("argv"), f"{name}.argv")}
    return commands


def _validate_artifact_paths(root: Path, value: object) -> list[str]:
    if not isinstance(value, list):
        _reject("E2E_MANIFEST_INVALID", "artifact_paths must be an array")
    relative_paths = [
        _relative(root, _workspace_path(root, item, "artifact_paths")) for item in value
    ]
    if len(relative_paths) != len(set(relative_paths)):
        _reject("E2E_MANIFEST_INVALID", "artifact_paths must not contain duplicates")
    return relative_paths


def validate_e2e_proof_manifest(root: Path, manifest_path: Path) -> dict[str, Any]:
    """Validate one approved, local-only E2E proof command-pair manifest."""
    workspace = Path(root).resolve()
    source, path, manifest_sha256 = _load_manifest(workspace, manifest_path)
    _validate_manifest_shape(source)
    approval = _validate_approval(source.get("approval"))
    working_directory = _workspace_path(
        workspace, source.get("working_directory"), "working_directory", directory=True
    )
    if source.get("network_egress") != "not_granted":
        _reject(
            "E2E_EGRESS_NOT_GRANTED",
            "network_egress must be not_granted; this runner cannot enforce host egress",
        )
    return {
        "schema": E2E_PROOF_MANIFEST_SCHEMA,
        "id": _text(source.get("id"), "id", pattern=_IDENTIFIER),
        "approval": approval,
        "working_directory": _relative(workspace, working_directory),
        "timeout_seconds": _validate_timeout(source.get("timeout_seconds")),
        "network_egress": "not_granted",
        **_validate_commands(source),
        "artifact_paths": _validate_artifact_paths(
            workspace, source.get("artifact_paths")
        ),
        "manifest_path": _relative(workspace, path),
        "manifest_sha256": manifest_sha256,
    }


def _artifact_hashes(
    root: Path, artifact_paths: list[str]
) -> tuple[list[dict[str, str]], list[str]]:
    found: list[dict[str, str]] = []
    missing: list[str] = []
    for relative in artifact_paths:
        path = _workspace_path(root, relative, "artifact_paths")
        if not path.is_file():
            missing.append(relative)
            continue
        found.append({"path": relative, "sha256": _sha_bytes(path.read_bytes())})
    return found, missing


def _terminal(
    positive: dict[str, Any], negative: dict[str, Any], missing_artifacts: list[str]
) -> tuple[str, str, bool]:
    if positive["status"] == "timed_out":
        return "positive_timeout", "E2E_POSITIVE_TIMEOUT", False
    if positive["status"] == "spawn_error" or positive["exit_code"] != 0:
        return "positive_nonzero", "E2E_POSITIVE_FAILED", False
    if negative["status"] == "timed_out":
        return "negative_timeout", "E2E_NEGATIVE_TIMEOUT", False
    if negative["status"] == "spawn_error" or negative["exit_code"] == 0:
        return "negative_zero", "HOLLOW_E2E_TEST", False
    if missing_artifacts:
        return "artifact_missing", "E2E_ARTIFACT_MISSING", False
    return "proof_pass", "E2E_PROOF_PASS", True


def _public(receipt: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in receipt.items() if key != "_captures"}


def verify_e2e_proof(
    root: Path, manifest_path: Path, *, parallel: bool = False
) -> dict[str, Any]:
    """Run the exact approved E2E command pair and return a bounded receipt."""

    workspace = Path(root).resolve()
    manifest = validate_e2e_proof_manifest(workspace, manifest_path)
    cwd = _workspace_path(
        workspace, manifest["working_directory"], "working_directory", directory=True
    )
    if parallel and not manifest["artifact_paths"]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            pos_future = pool.submit(
                _run_command,
                manifest["positive"]["argv"],
                cwd=cwd,
                timeout_seconds=manifest["timeout_seconds"],
            )
            neg_future = pool.submit(
                _run_command,
                manifest["negative"]["argv"],
                cwd=cwd,
                timeout_seconds=manifest["timeout_seconds"],
            )
            positive, positive_captures = pos_future.result()
            negative, negative_captures = neg_future.result()
    else:
        positive, positive_captures = _run_command(
            manifest["positive"]["argv"],
            cwd=cwd,
            timeout_seconds=manifest["timeout_seconds"],
        )
        negative, negative_captures = _run_command(
            manifest["negative"]["argv"],
            cwd=cwd,
            timeout_seconds=manifest["timeout_seconds"],
        )
    artifacts, missing_artifacts = _artifact_hashes(
        workspace, manifest["artifact_paths"]
    )
    run_state, marker, ok = _terminal(positive, negative, missing_artifacts)
    core = {
        "schema": E2E_PROOF_RECEIPT_SCHEMA,
        "marker": marker,
        "ok": ok,
        "run_state": run_state,
        "manifest": manifest,
        "commands": {"positive": positive, "negative": negative},
        "artifacts": artifacts,
        "missing_artifacts": missing_artifacts,
        "authority": AUTHORITY,
        "scope_limits": [
            "Commands are caller-approved argv arrays executed locally with shell=False; this receipt does not grant merge, release, deployment, signing, credential, connector, or message authority.",
            "network_egress not_granted is a manifest declaration; this runner does not enforce host or process network isolation.",
            "The receipt proves the declared positive command exited zero and the declared negative command exited non-zero only when marker is E2E_PROOF_PASS.",
            "A passing command pair does not establish browser isolation, production coverage, quality, security, or release readiness.",
        ],
    }
    receipt = {**core, "receipt_sha256": _sha(core)}
    receipt["mermaid"] = _mermaid(receipt)
    receipt["receipt_markdown"] = _markdown(receipt)
    receipt["_captures"] = {
        "positive": positive_captures,
        "negative": negative_captures,
    }
    return receipt


def _atomic_bytes(path: Path, content: bytes) -> str:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_bytes(content)
    temporary.replace(path)
    return _sha_bytes(content)


def write_e2e_proof_artifacts(receipt: dict, out_dir: Path) -> dict:
    """Write public receipt views and captured command output below one explicit directory."""
    receipt = validate_e2e_proof_receipt(receipt)
    captures = receipt.get("_captures")
    if captures is None:
        raise E2EProofError(
            "E2E_PROOF_CAPTURE_UNAVAILABLE",
            "captured output is unavailable; run the proof in this process before writing artifacts",
        )
    destination = Path(out_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    stem = f"e2e-proof-{receipt['receipt_sha256'][:12]}"
    paths = {
        "json": destination / f"{stem}.json",
        "markdown": destination / f"{stem}.md",
        "mermaid": destination / f"{stem}.mmd",
        "positive_stdout": destination / f"{stem}.positive.stdout.log",
        "positive_stderr": destination / f"{stem}.positive.stderr.log",
        "negative_stdout": destination / f"{stem}.negative.stdout.log",
        "negative_stderr": destination / f"{stem}.negative.stderr.log",
    }
    public = _public(receipt)
    contents = {
        "json": json.dumps(public, ensure_ascii=False, indent=2, sort_keys=True).encode(
            "utf-8"
        )
        + b"\n",
        "markdown": receipt["receipt_markdown"].encode("utf-8"),
        "mermaid": receipt["mermaid"].encode("utf-8"),
        "positive_stdout": b64decode(captures["positive"]["stdout"].encode("ascii")),
        "positive_stderr": b64decode(captures["positive"]["stderr"].encode("ascii")),
        "negative_stdout": b64decode(captures["negative"]["stdout"].encode("ascii")),
        "negative_stderr": b64decode(captures["negative"]["stderr"].encode("ascii")),
    }
    digests = {
        name: _atomic_bytes(paths[name], content) for name, content in contents.items()
    }
    return {
        "marker": "E2E_PROOF_ARTIFACTS_WRITTEN",
        "paths": {name: str(path) for name, path in paths.items()},
        "sha256": digests,
    }


def public_e2e_proof_receipt(receipt: dict) -> dict:
    """Return the JSON-safe receipt projection without captured command bytes."""
    validate_e2e_proof_receipt(receipt)
    return _public(receipt)


_NATIVE_SUFFIX = {
    "ruby": ".rb",
    "go": ".go",
    "php": ".php",
    "java": ".java",
    "kotlin": ".kt",
    "rust": ".rs",
    "swift": ".swift",
    "c": ".c",
    "cpp": ".cpp",
}
_C_FAMILY_COMPILERS = {"c": ("clang", "c17"), "cpp": ("clang++", "c++17")}
_MAVEN_PROOF_LANGUAGES = {"java", "kotlin"}
_NATIVE_FLIPS = {
    "===": "!==",
    "!==": "===",
    "<=": "<",
    ">=": ">",
    "<": "<=",
    ">": ">=",
    "==": "!=",
    "!=": "==",
    "&&": "||",
    "||": "&&",
    "true": "false",
    "false": "true",
}
_NATIVE_FLIP_RE = re.compile(r"===|!==|<=|>=|!=|==|&&|\|\||<|>|\btrue\b|\bfalse\b")


def read_native_manifest(root: Path, manifest_path: Path) -> tuple[bytes, dict]:
    """Validate a reviewed production mutation and a single named test."""
    from .runtime_audit_process import bounded_file_sha256

    path = workspace_path_without_links(root, manifest_path)
    if not path.is_file():
        raise ValueError("manifest must be a regular file")
    _, raw = bounded_file_sha256(path, 64_000, include_bytes=True)
    manifest = json.loads(raw)
    required = {
        "schema",
        "language",
        "source_path",
        "test_path",
        "test_name",
        "original",
        "replacement",
    }
    if (
        not isinstance(manifest, dict)
        or not required <= manifest.keys()
        or manifest.keys() - required - {"timeout_s"}
        or manifest["schema"] != "factory.native-mutant.v1"
    ):
        raise ValueError("expected one factory.native-mutant.v1 reviewed mutation")
    _validate_native_tool(manifest)
    _validate_native_paths(root, manifest)
    _validate_native_selection(manifest)
    _validate_native_flip(manifest)
    return raw, manifest


def _validate_native_tool(manifest):
    language = manifest["language"]
    timeout = manifest.get("timeout_s", 60)
    if (
        not isinstance(language, str)
        or language not in _NATIVE_SUFFIX
        or type(timeout) is not int
        or not 1 <= timeout <= 120
    ):
        raise ValueError("unsupported native language or timeout")


def _validate_native_paths(root, manifest):
    language = manifest["language"]
    for key in ("test_path", "source_path"):
        relative = manifest[key]
        if (
            not isinstance(relative, str)
            or not re.fullmatch(r"[\w./-]+", relative)
            or any(part in {"", ".", "..", ".git"} for part in relative.split("/"))
            or Path(relative).suffix
            not in (
                {".cpp", ".cc", ".cxx"}
                if language == "cpp"
                else {_NATIVE_SUFFIX[language]}
            )
        ):
            raise ValueError("invalid relative native source or test path")
        if not workspace_path_without_links(root, Path(relative)).is_file():
            raise ValueError("selected test and source must be regular files")


def _validate_native_selection(manifest):
    if manifest["source_path"] == manifest["test_path"]:
        raise ValueError("select distinct production and test files")
    source = Path(manifest["source_path"])
    if {"test", "tests", "spec"} & {
        part.lower() for part in source.parts
    } or source.stem.lower().endswith(("_test", "test", "_spec")):
        raise ValueError("mutation must target a production file")
    if not isinstance(manifest["test_name"], str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]{0,127}", manifest["test_name"]
    ):
        raise ValueError("select one named test method or function")


def _validate_native_flip(manifest):
    old, new = manifest["original"], manifest["replacement"]
    if not isinstance(old, str) or not isinstance(new, str) or not 0 < len(old) <= 4096:
        raise ValueError("invalid reviewed mutation text")
    if not any(
        old[: m.start()] + _NATIVE_FLIPS[m.group()] + old[m.end() :] == new
        for m in _NATIVE_FLIP_RE.finditer(old)
    ):
        raise ValueError("review one comparison boundary, equality or boolean flip")


def _native_snapshot_paths(root, paths):
    if paths is None:
        env = git_environment_without_overrides()
        if run_workspace_git(root, "rev-parse", "--show-prefix", env=env).strip():
            raise ValueError("run native first-proof from the Git project root")
        paths = (
            run_workspace_git(root, "ls-files", "--cached", "-z", env=env)
            .decode()
            .split("\0")[:-1]
        )
    if len(paths) > 4096:
        raise ValueError("native snapshot exceeds 4096 files")
    return paths


def _native_entry_path(root, name):
    relative = Path(name)
    if (
        relative.is_absolute()
        or relative.drive
        or ".." in relative.parts
        or ".git" in relative.parts
    ):
        raise ValueError("invalid native snapshot path")
    path = workspace_path_without_links(root, relative)
    if not path.is_file():
        raise ValueError("snapshot entry must be a regular file")
    return path


def _native_files(root, paths):
    from .runtime_audit_process import bounded_file_sha256

    files = {}
    total = 0
    for name in _native_snapshot_paths(root, paths):
        path = _native_entry_path(root, name)
        _, data = bounded_file_sha256(
            path, min(4_000_000, 32_000_000 - total), include_bytes=True
        )
        files[name] = data
        total += len(data)
    return files


def _native_inputs_digest(files):
    return compat_sha(
        [
            {"path": name, "sha256": _sha_bytes(data)}
            for name, data in sorted(files.items())
        ]
    )


def native_snapshot_sha256(root: Path, snapshot_paths=None) -> str:
    """Recompute the reviewed project input binding without executing its code."""
    from .runtime_audit_process import bounded_file_sha256

    resolved = root.resolve(strict=True)
    digests = []
    total = 0
    for name in sorted(_native_snapshot_paths(resolved, snapshot_paths)):
        path = _native_entry_path(resolved, name)
        size = path.stat().st_size
        budget = min(4_000_000, 32_000_000 - total)
        digest = bounded_file_sha256(path, budget)
        total += size
        digests.append({"path": name, "sha256": digest})
    return compat_sha(digests)


MAX_MAVEN_REPOSITORY_BYTES = 300 * 1024 * 1024
MAX_MAVEN_REPOSITORY_ENTRIES = 50_000
MAX_MAVEN_COPY_WORKERS = 8
MAX_MAVEN_COPY_QUEUE = 64


def _maven_reap(futures, *, block=False):
    if not futures:
        return
    if block:
        finished, _ = concurrent.futures.wait(
            futures, return_when=concurrent.futures.FIRST_COMPLETED
        )
    else:
        finished = {future for future in futures if future.done()}
    for future in finished:
        future.result()
    futures.difference_update(finished)


def _maven_entry_identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
        getattr(info, "st_file_attributes", 0),
    )


def _maven_posix_copy_stream(original, copied_file, expected):
    copied = 0
    while chunk := original.read(min(1024 * 1024, expected[3] - copied + 1)):
        copied += len(chunk)
        if copied > expected[3]:
            raise ValueError("Maven cache entry grew during isolated copy")
        copied_file.write(chunk)
    if _maven_entry_identity(os.fstat(original.fileno())) != expected:
        raise ValueError("Maven cache entry changed during isolated copy")
    if copied != expected[3]:
        raise ValueError("Maven cache entry changed during isolated copy")


def _maven_posix_copy_file(descriptor, target, expected):
    output, original, created = None, None, False
    try:
        if _maven_entry_identity(os.fstat(descriptor)) != expected:
            raise ValueError("Maven cache entry changed during isolated copy")
        original = os.fdopen(descriptor, "rb")
        descriptor = -1
        output = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        with original, os.fdopen(output, "wb") as copied_file:
            output = None
            _maven_posix_copy_stream(original, copied_file, expected)
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        if original is not None:
            original.close()
        if output is not None:
            os.close(output)
        if created:
            target.unlink(missing_ok=True)
        raise


def _maven_posix_open_directory(root, relative, identities):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor, current = os.dup(root), Path()
    try:
        for name in relative.parts:
            current /= name
            child = os.open(name, flags, dir_fd=descriptor)
            if _maven_entry_identity(os.fstat(child)) != identities[current]:
                os.close(child)
                raise ValueError("Maven cache directory changed during isolated copy")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _maven_windows_api():
    import ctypes as c
    from ctypes import wintypes as w

    class FileTime(c.Structure):
        _fields_ = [("low", w.DWORD), ("high", w.DWORD)]

    class HandleInfo(c.Structure):
        _fields_ = [
            ("attributes", w.DWORD),
            ("creation", FileTime),
            ("access", FileTime),
            ("write", FileTime),
            ("volume", w.DWORD),
            ("size_high", w.DWORD),
            ("size_low", w.DWORD),
            ("links", w.DWORD),
            ("index_high", w.DWORD),
            ("index_low", w.DWORD),
        ]

    class BasicInfo(c.Structure):
        _fields_ = [
            ("creation", c.c_longlong),
            ("access", c.c_longlong),
            ("write", c.c_longlong),
            ("change", c.c_longlong),
            ("attributes", w.DWORD),
        ]

    class DirectoryInfo(c.Structure):
        _fields_ = [
            ("next", w.DWORD),
            ("index", w.DWORD),
            ("creation", c.c_longlong),
            ("access", c.c_longlong),
            ("write", c.c_longlong),
            ("change", c.c_longlong),
            ("size", c.c_longlong),
            ("allocation", c.c_longlong),
            ("attributes", w.DWORD),
            ("name_length", w.DWORD),
            ("ea_size", w.DWORD),
            ("short_length", c.c_ubyte),
            ("short_name", w.WCHAR * 12),
            ("file_id", c.c_longlong),
            ("name", w.WCHAR * 1),
        ]

    class UnicodeString(c.Structure):
        _fields_ = [
            ("length", w.USHORT),
            ("maximum_length", w.USHORT),
            ("buffer", w.LPWSTR),
        ]

    class ObjectAttributes(c.Structure):
        _fields_ = [
            ("length", w.ULONG),
            ("root_directory", w.HANDLE),
            ("object_name", c.POINTER(UnicodeString)),
            ("attributes", w.ULONG),
            ("security_descriptor", w.LPVOID),
            ("security_quality_of_service", w.LPVOID),
        ]

    class IoStatusUnion(c.Union):
        _fields_ = [("status", c.c_long), ("pointer", c.c_void_p)]

    class IoStatusBlock(c.Structure):
        _anonymous_ = ("value",)
        _fields_ = [("value", IoStatusUnion), ("information", c.c_size_t)]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateFileW": (
            [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE],
            w.HANDLE,
        ),
        "GetFileInformationByHandle": ([w.HANDLE, c.POINTER(HandleInfo)], w.BOOL),
        "GetFileInformationByHandleEx": (
            [w.HANDLE, c.c_int, w.LPVOID, w.DWORD],
            w.BOOL,
        ),
        "ReadFile": (
            [w.HANDLE, w.LPVOID, w.DWORD, c.POINTER(w.DWORD), w.LPVOID],
            w.BOOL,
        ),
        "CloseHandle": ([w.HANDLE], w.BOOL),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(kernel, name)
        function.argtypes, function.restype = arguments, result
    ntdll = c.WinDLL("ntdll")
    ntdll.NtCreateFile.argtypes = [
        c.POINTER(w.HANDLE),
        w.DWORD,
        c.POINTER(ObjectAttributes),
        c.POINTER(IoStatusBlock),
        c.c_void_p,
        w.DWORD,
        w.DWORD,
        w.DWORD,
        w.DWORD,
        c.c_void_p,
        w.DWORD,
    ]
    ntdll.NtCreateFile.restype = c.c_long
    ntdll.RtlNtStatusToDosError.argtypes = [c.c_long]
    ntdll.RtlNtStatusToDosError.restype = w.ULONG
    return {
        "kernel": kernel,
        "ntdll": ntdll,
        "handle_info": HandleInfo,
        "basic_info": BasicInfo,
        "directory_info": DirectoryInfo,
        "unicode_string": UnicodeString,
        "object_attributes": ObjectAttributes,
        "io_status_block": IoStatusBlock,
    }


def _maven_windows_handle_info(api, handle):
    import ctypes as c

    kernel = api["kernel"]
    info = api["handle_info"]()
    basic = api["basic_info"]()
    if not kernel.GetFileInformationByHandle(handle, c.byref(info)):
        raise c.WinError(c.get_last_error())
    if not kernel.GetFileInformationByHandleEx(
        handle, 0, c.byref(basic), c.sizeof(basic)
    ):
        raise c.WinError(c.get_last_error())
    return {
        "volume": info.volume,
        "file_id": (info.index_high << 32) | info.index_low,
        "attributes": info.attributes,
        "size": (info.size_high << 32) | info.size_low,
        "creation": basic.creation,
        "write": basic.write,
        "change": basic.change,
    }


def _maven_windows_validate(info, directory, expected=None, volume=None):
    if info["attributes"] & 0x00000400 or bool(info["attributes"] & 0x10) != directory:
        raise ValueError("Maven cache contains a link or changed entry")
    if volume is not None and info["volume"] != volume:
        raise ValueError("Maven cache entry changed during isolated copy")
    if expected is not None:
        keys = ("file_id", "attributes")
        if not directory:
            keys += ("size", "creation", "write", "change")
        changed = [key for key in keys if info[key] != expected[key]]
        if changed:
            raise ValueError(
                "Maven cache entry changed during isolated copy: " + ", ".join(changed)
            )


def _maven_windows_open_relative(
    api, parent, name, directory, expected=None, volume=None
):
    import ctypes as c

    from ctypes import wintypes as w

    if not name or name in {".", ".."} or any(char in name for char in "\\/\0"):
        raise ValueError("Maven cache entry is not a single path component")
    name_buffer = c.create_unicode_buffer(name)
    name_length = len(name.encode("utf-16-le"))
    unicode_name = api["unicode_string"](
        name_length,
        name_length + 2,
        c.cast(name_buffer, w.LPWSTR),
    )
    attributes = api["object_attributes"](
        c.sizeof(api["object_attributes"]),
        parent,
        c.pointer(unicode_name),
        0x00000040,  # OBJ_CASE_INSENSITIVE
        None,
        None,
    )
    io_status = api["io_status_block"]()
    handle = w.HANDLE()
    access = 0x0001 | 0x0080 | 0x00100000
    options = 0x00200000 | 0x00000020 | (0x00000001 if directory else 0x00000040)
    status = api["ntdll"].NtCreateFile(
        c.byref(handle),
        access,
        c.byref(attributes),
        c.byref(io_status),
        None,
        0x00000080,  # FILE_ATTRIBUTE_NORMAL
        0x00000001,  # FILE_SHARE_READ
        0x00000001,  # FILE_OPEN
        options,
        None,
        0,
    )
    if status < 0:
        raise c.WinError(api["ntdll"].RtlNtStatusToDosError(status))
    try:
        info = _maven_windows_handle_info(api, handle)
        _maven_windows_validate(info, directory, expected, volume)
        return handle, info
    except BaseException:
        api["kernel"].CloseHandle(handle)
        raise


def _maven_windows_open_root(api, source):
    import ctypes as c

    anchor = source.anchor
    if not anchor:
        raise ValueError("Maven cache path must be absolute")
    kernel = api["kernel"]
    handle = kernel.CreateFileW(
        anchor,
        0x0001 | 0x0080 | 0x00100000,
        0x00000001,
        None,
        3,
        0x00200000 | 0x02000000,
        None,
    )
    if not handle or handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        info = _maven_windows_handle_info(api, handle)
        _maven_windows_validate(info, True)
        for part in source.parts[1:]:
            child, child_info = _maven_windows_open_relative(
                api, handle, part, True, volume=info["volume"]
            )
            kernel.CloseHandle(handle)
            handle, info = child, child_info
        return handle, info
    except BaseException:
        kernel.CloseHandle(handle)
        raise


def _maven_windows_directory_entries(api, handle):
    import ctypes as c

    kernel = api["kernel"]
    info_type = api["directory_info"]
    size, query_class = 64 * 1024, 11
    while True:
        buffer = c.create_string_buffer(size)
        if not kernel.GetFileInformationByHandleEx(handle, query_class, buffer, size):
            error = c.get_last_error()
            if error == 18:
                return
            if error in {122, 234} and size < 16 * 1024 * 1024:
                size *= 2
                continue
            raise c.WinError(error)
        offset = 0
        while True:
            entry = c.cast(c.addressof(buffer) + offset, c.POINTER(info_type)).contents
            name = c.wstring_at(
                c.addressof(buffer) + offset + info_type.name.offset,
                entry.name_length // 2,
            )
            if name not in {".", ".."}:
                yield (
                    name,
                    {
                        "file_id": entry.file_id & 0xFFFFFFFFFFFFFFFF,
                        "attributes": entry.attributes,
                        "size": entry.size,
                        "creation": entry.creation,
                        "write": entry.write,
                        "change": entry.change,
                    },
                )
            if not entry.next:
                break
            offset += entry.next
        query_class, size = 10, 64 * 1024


def _maven_windows_copy_file(api, handle, expected, target):
    import ctypes as c
    from ctypes import wintypes as w

    kernel = api["kernel"]
    created = False
    try:
        copied = 0
        data, read = c.create_string_buffer(1024 * 1024), w.DWORD()
        with target.open("xb") as output:
            created = True
            while True:
                if not kernel.ReadFile(handle, data, len(data), c.byref(read), None):
                    raise c.WinError(c.get_last_error())
                if not read.value:
                    break
                copied += read.value
                if copied > expected["size"]:
                    raise ValueError("Maven cache entry grew during isolated copy")
                output.write(data.raw[: read.value])
        if (
            copied != expected["size"]
            or _maven_windows_handle_info(api, handle) != expected
        ):
            raise ValueError("Maven cache entry changed during isolated copy")
    except BaseException:
        if created:
            target.unlink(missing_ok=True)
        raise
    finally:
        kernel.CloseHandle(handle)


def _maven_windows_handle_key(handle):
    return handle.value if hasattr(handle, "value") else handle


def _maven_windows_copy_entry(api, handle, name, entry, relative, volume, state, pool):
    state["entries"] += 1
    if state["entries"] > MAX_MAVEN_REPOSITORY_ENTRIES:
        raise ValueError("Maven cache exceeds the entry isolated-copy limit")
    if entry["attributes"] & 0x00000400:
        raise ValueError("Maven cache contains a symbolic or reparse link")
    target_relative = relative / name
    key = target_relative.as_posix().casefold()
    if key in state["seen"]:
        raise ValueError("Maven cache has colliding destination paths")
    state["seen"].add(key)
    target = state["destination"] / target_relative
    volume = state["volume"] if volume is None else volume
    if entry["attributes"] & 0x10:
        child_handle, _ = _maven_windows_open_relative(
            api, handle, name, True, entry, volume
        )
        try:
            target.mkdir()
        except BaseException:
            api["kernel"].CloseHandle(child_handle)
            raise
        state["open_directories"][_maven_windows_handle_key(child_handle)] = (
            child_handle
        )
        state["pending"].append((target_relative, entry, volume, child_handle))
        return
    state["copied_bytes"] += entry["size"]
    if state["copied_bytes"] > MAX_MAVEN_REPOSITORY_BYTES:
        raise ValueError("Maven cache exceeds the byte isolated-copy limit")
    file_handle, file_info = _maven_windows_open_relative(
        api, handle, name, False, entry, volume
    )
    try:
        state["futures"].add(
            pool.submit(_maven_windows_copy_file, api, file_handle, file_info, target)
        )
    except BaseException:
        api["kernel"].CloseHandle(file_handle)
        raise
    if len(state["futures"]) >= MAX_MAVEN_COPY_QUEUE:
        _maven_reap(state["futures"], block=True)


def _maven_windows_scan_directory(api, handle, relative, expected, volume, state, pool):
    current = _maven_windows_handle_info(api, handle)
    _maven_windows_validate(
        current, True, expected, None if expected is None else volume
    )
    for name, entry in _maven_windows_directory_entries(api, handle):
        _maven_windows_copy_entry(
            api, handle, name, entry, relative, volume, state, pool
        )
    if _maven_windows_handle_info(api, handle) != current:
        raise ValueError("Maven cache directory changed during isolated copy")


def _maven_windows_repository(source, destination):
    api = _maven_windows_api()
    try:
        root_handle, root_info = _maven_windows_open_root(api, source)
    except OSError as exc:
        if getattr(exc, "winerror", None) in {2, 3}:
            return
        raise
    state = {
        "destination": destination,
        "volume": root_info["volume"],
        "pending": [(Path(), None, root_info["volume"], root_handle)],
        "open_directories": {_maven_windows_handle_key(root_handle): root_handle},
        "futures": set(),
        "seen": set(),
        "copied_bytes": 0,
        "entries": 0,
    }
    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=MAX_MAVEN_COPY_WORKERS
        ) as pool:
            while state["pending"]:
                relative, expected, volume, handle = state["pending"].pop()
                try:
                    _maven_windows_scan_directory(
                        api, handle, relative, expected, volume, state, pool
                    )
                finally:
                    api["kernel"].CloseHandle(handle)
                    state["open_directories"].pop(
                        _maven_windows_handle_key(handle), None
                    )
                _maven_reap(state["futures"])
            _maven_reap(state["futures"], block=True)
    finally:
        for handle in state["open_directories"].values():
            api["kernel"].CloseHandle(handle)


def _maven_posix_open_root(source, directory_flags):
    parent = os.open("/", directory_flags)
    try:
        for name in source.parts[1:-1]:
            child = os.open(name, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        root = os.open(source.name, directory_flags, dir_fd=parent)
    finally:
        os.close(parent)
    return root


def _maven_posix_open_entry(
    current, name, info, is_directory, directory_flags, file_flags
):
    try:
        descriptor = os.open(
            name, directory_flags if is_directory else file_flags, dir_fd=current
        )
    except OSError as exc:
        raise ValueError("Maven cache entry changed during isolated copy") from exc
    identity = _maven_entry_identity(os.fstat(descriptor))
    if identity != _maven_entry_identity(info):
        os.close(descriptor)
        raise ValueError("Maven cache entry changed during isolated copy")
    return descriptor, identity


def _maven_posix_copy_entry(current, name, relative, state, pool):
    try:
        info = os.stat(name, dir_fd=current, follow_symlinks=False)
    except OSError as exc:
        raise ValueError("Maven cache entry changed during isolated copy") from exc
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
    ):
        raise ValueError("Maven cache contains a symbolic or reparse link")
    target_relative = relative / name
    target = state["destination"] / target_relative
    is_directory = stat.S_ISDIR(info.st_mode)
    descriptor, identity = _maven_posix_open_entry(
        current, name, info, is_directory, state["directory_flags"], state["file_flags"]
    )
    if is_directory:
        os.close(descriptor)
        target.mkdir()
        state["identities"][target_relative] = identity
        state["pending"].append(target_relative)
        return
    if not stat.S_ISREG(info.st_mode):
        os.close(descriptor)
        raise ValueError("Maven cache contains a non-regular file")
    state["copied_bytes"] += info.st_size
    if state["copied_bytes"] > MAX_MAVEN_REPOSITORY_BYTES:
        os.close(descriptor)
        raise ValueError("Maven cache exceeds the byte isolated-copy limit")
    try:
        state["futures"].add(
            pool.submit(_maven_posix_copy_file, descriptor, target, identity)
        )
    except BaseException:
        os.close(descriptor)
        raise
    if len(state["futures"]) >= MAX_MAVEN_COPY_QUEUE:
        _maven_reap(state["futures"], block=True)


def _maven_posix_scan_directory(current, relative, expected, state, pool):
    with os.scandir(current) as children:
        for child in children:
            state["entries"] += 1
            if state["entries"] > MAX_MAVEN_REPOSITORY_ENTRIES:
                raise ValueError("Maven cache exceeds the entry isolated-copy limit")
            _maven_posix_copy_entry(current, child.name, relative, state, pool)
    if _maven_entry_identity(os.fstat(current)) != expected:
        raise ValueError("Maven cache directory changed during isolated copy")


def _maven_posix_verify_directories(root, state):
    for relative, expected in state["identities"].items():
        current = _maven_posix_open_directory(root, relative, state["identities"])
        try:
            if _maven_entry_identity(os.fstat(current)) != expected:
                raise ValueError("Maven cache directory changed during isolated copy")
        finally:
            os.close(current)


def _maven_posix_repository(source, destination):
    if not all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY")):
        raise ValueError("safe Maven-cache isolation is unavailable on this platform")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    root = _maven_posix_open_root(source, directory_flags)
    state = {
        "destination": destination,
        "directory_flags": directory_flags,
        "file_flags": file_flags,
        "identities": {Path(): _maven_entry_identity(os.fstat(root))},
        "pending": [Path()],
        "futures": set(),
        "copied_bytes": 0,
        "entries": 0,
    }
    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=MAX_MAVEN_COPY_WORKERS
        ) as pool:
            while state["pending"]:
                relative = state["pending"].pop()
                current = _maven_posix_open_directory(
                    root, relative, state["identities"]
                )
                try:
                    _maven_posix_scan_directory(
                        current, relative, state["identities"][relative], state, pool
                    )
                finally:
                    os.close(current)
                _maven_reap(state["futures"])
            _maven_reap(state["futures"], block=True)
        _maven_posix_verify_directories(root, state)
    finally:
        os.close(root)


def _private_maven_repository(parent, phase):
    """Copy the bounded offline cache to isolated, identity-checked files."""

    source = Path.home() / ".m2" / "repository"
    destination = parent / (phase + "-maven-repository")
    destination.mkdir()
    if os.name == "nt":
        _maven_windows_repository(source, destination)
        return destination
    try:
        _maven_posix_repository(source, destination)
    except FileNotFoundError:
        return destination
    return destination


def _cargo_proof_tool(tool):
    # A rustup shim cannot find the user's installation under the trial home.
    rustup = Path(tool).with_name("rustup" + Path(tool).suffix)
    if not rustup.is_file():
        rustc = shutil.which("rustc")
        if not rustc:
            raise ValueError("rustc unavailable")
        return tool, Path(rustc).resolve()

    with TemporaryDirectory(prefix="cf-rustup-") as neutral:
        result = subprocess.run(
            [str(rustup), "which", "cargo"],
            cwd=neutral,
            timeout=10,
            check=True,
            capture_output=True,
            text=True,
        )
    cargo = Path(result.stdout.strip()).resolve(strict=True)
    return str(cargo), cargo.with_name("rustc" + cargo.suffix).resolve(strict=True)


def _cargo_proof_command(tool, test, name, reports):
    if test.parent != Path("tests") or not re.fullmatch(r"[\w-]+", test.stem):
        raise ValueError("select a root Cargo integration test under tests/")
    cargo, rustc = _cargo_proof_tool(tool)
    return [
        cargo,
        "--config",
        "build.rustc=" + json.dumps(rustc.as_posix()),
        "test",
        "--offline",
        "--locked",
        "--color=never",
        "--target-dir",
        str(reports / "build"),
        "--test",
        test.stem,
        "--message-format=json",
        name,
        "--",
        "--exact",
        "--test-threads=1",
    ]


def _swift_proof_command(tool, test, name, reports):
    if not test.parts or test.parts[0] != "Tests" or not test.stem.isidentifier():
        raise ValueError("select an XCTest class file under Tests/")

    return [
        tool,
        "test",
        "--disable-swift-testing",
        "--disable-dependency-cache",
        "--skip-update",
        "--parallel",
        "--num-workers",
        "1",
        "--jobs",
        "1" if os.name == "nt" else "2",
        "--scratch-path",
        str(reports / "build"),
        "--filter",
        rf"(?:^|\.){re.escape(test.stem)}[./]{name}$",
        "--xunit-output",
        str(reports / "result.xml"),
    ]


def _native_command(manifest, reports, maven_repository=None):
    language = manifest["language"]
    test = Path(manifest["test_path"])
    name = manifest["test_name"]
    executable = {
        "ruby": "ruby",
        "go": "go",
        "php": "phpunit",
        "java": "mvn",
        "kotlin": "mvn",
        "rust": "cargo",
        "swift": "swift",
    }[language]
    tool = shutil.which(executable)
    if not tool:
        raise ValueError(f"{executable} unavailable")
    if language == "rust":
        return _cargo_proof_command(tool, test, name, reports)
    if language == "swift":
        return _swift_proof_command(tool, test, name, reports)
    if language == "ruby":
        args = [
            "-Ilib",
            "-Itest",
            "--",
            "./" + test.as_posix(),
            "--name",
            name,
            "--verbose",
        ]
    elif language == "go":
        args = [
            "test",
            "-mod=readonly",
            "-vet=off",
            "-json",
            "-count=1",
            "-run",
            f"^{name}$",
            "./" + test.parent.as_posix(),
        ]
    elif language == "php":
        args = [
            "--filter",
            f"/::{name}$/",
            "--log-junit",
            str(reports / "result.xml"),
            "./" + test.as_posix(),
        ]
    else:
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", test.stem):
            raise ValueError("invalid Maven test class")
        if maven_repository is None:
            raise ValueError("a disposable Maven repository is required")
        args = [
            "--offline",
            "--batch-mode",
            "-Dmaven.repo.local=" + str(maven_repository),
            *(["-Dkotlin.compiler.daemon=false"] if language == "kotlin" else []),
            f"-Dtest={test.stem}#{name}",
            "test",
        ]
    return [tool, *args]


_XML_ASSERTION_RE = re.compile(
    r"(Assertion(Failed)?Error|AssertJError|ExpectationFailedException|ComparisonFailure)$"
)
_GO_ASSERTION_RE = re.compile(
    r"\.\s*(?:Errorf?|Fatalf?|Fail(?:Now)?)\s*\(|\b(?:assert|require)\.[A-Z]\w*\s*\("
)


def _xml_failure_is_assertion(language, failure):
    kind = (failure.get("type") or "").strip()
    if language == "swift":
        body = (failure.text or "") + "\n" + (failure.get("message") or "")
        return bool(re.search(r"\bXCTAssert\w* failed\b|\bXCTFail failed\b", body))
    if kind:
        return bool(_XML_ASSERTION_RE.search(kind))
    if language == "php":
        body = (failure.text or "") + "\n" + (failure.get("message") or "")
        return "Failed asserting that" in body
    return False


def _native_xml_result(language, reports, trial, test, name, *, stdout=""):
    from xml.etree import ElementTree
    from .runtime_audit_process import bounded_file_sha256, regular_target_within

    files = (
        [reports / "result.xml"]
        if language in {"php", "swift"}
        else list((trial / "target/surefire-reports").glob("TEST-*.xml"))
    )
    if len(files) != 1:
        return "incomplete"
    base = trial if language in _MAVEN_PROOF_LANGUAGES else reports
    if not regular_target_within(base, files[0]):
        return "incomplete"
    _, raw = bounded_file_sha256(files[0], 2_000_000, include_bytes=True)
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        return "incomplete"
    try:
        cases = ElementTree.fromstring(raw).findall(".//testcase")
    except ElementTree.ParseError:
        return "incomplete"
    if len(cases) != 1:
        return "incomplete"
    case = cases[0]
    classname = re.split(r"[.\\]", case.get("classname") or case.get("class", ""))[-1]
    case_name = (case.get("name") or "").removesuffix("()")
    if (
        case_name != name
        or classname != test.stem
        or any(case.find(tag) is not None for tag in ("error", "skipped"))
    ):
        return "incomplete"
    failure = case.find("failure")
    if failure is None:
        return "passed"
    if language == "swift":
        return _swift_assertion(failure, stdout, test, name)
    return "assertion" if _xml_failure_is_assertion(language, failure) else "incomplete"


def _swift_assertion(failure, stdout, test, name):
    # SwiftPM may emit only "failed" in xUnit, with the assertion in stdout.
    if _xml_failure_is_assertion("swift", failure):
        return "assertion"
    assertion = r"XCTAssert\w* failed|XCTFail failed"
    file = re.escape(test.as_posix())
    selector = rf"\b{re.escape(test.stem)}(?:[. /]){re.escape(name)}\b"
    pattern = (
        rf"(?m)^.*{file}:\d+(?::\d+)?: error: [^\n]*{selector}[^\n]*: (?:{assertion})\b"
    )
    if re.search(pattern, stdout.replace("\\", "/")):
        return "assertion"
    return "incomplete"


def _cargo_observation(stdout, trial, test, name):
    messages = [
        json.loads(line)
        for line in stdout.splitlines()
        if line.startswith('{"reason":')
    ]
    if not any(
        row.get("reason") == "build-finished" and row.get("success") is True
        for row in messages
    ):
        return "incomplete"
    matches = [row for row in messages if _cargo_test_artifact(row, trial / test)]
    outcomes = re.findall(
        rf"^test {re.escape(name)} \.\.\. (ok|FAILED|ignored)$", stdout, re.M
    )
    if len(matches) != 1 or len(outcomes) != 1:
        return "incomplete"
    if outcomes == ["ok"] and re.search(
        r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", stdout, re.M
    ):
        return "passed"
    return _cargo_assertion(stdout, trial, test, name)


def _cargo_test_artifact(row, test):
    target = row.get("target", {})
    return (
        row.get("reason") == "compiler-artifact"
        and "test" in target.get("kind", [])
        and Path(target.get("src_path", "")).resolve() == test.resolve()
        and bool(row.get("executable"))
    )


def _cargo_assertion(stdout, trial, test, name):
    pattern = (
        rf"thread '{re.escape(name)}'.* panicked at ([^\n]+):(\d+):\d+:\n(assertion .*)"
    )
    failure = re.search(pattern, stdout)
    if not failure or not re.search(
        r"^test result: FAILED\. 0 passed; 1 failed; 0 ignored;", stdout, re.M
    ):
        return "incomplete"
    if (trial / failure[1]).resolve() != (trial / test).resolve():
        return "incomplete"
    lines = (trial / test).read_text(encoding="utf-8").splitlines()
    line = int(failure[2])
    if 1 <= line <= len(lines) and re.search(
        r"\b(?:debug_)?assert(?:_eq|_ne)?!\s*\(", lines[line - 1]
    ):
        return "assertion"
    return "incomplete"


def _native_observation(manifest, stdout, reports, trial):
    language, name = manifest["language"], manifest["test_name"]
    test = Path(manifest["test_path"])
    if language in _MAVEN_PROOF_LANGUAGES or language in {"php", "swift"}:
        return _native_xml_result(language, reports, trial, test, name, stdout=stdout)
    if language == "rust":
        return _cargo_observation(stdout, trial, test, name)
    if language == "ruby":
        return _native_ruby_observation(stdout, test, name)
    return _native_go_observation(stdout, trial, test, name)


def _native_ruby_observation(stdout, test, name):
    normalized = stdout.replace("\r\n", "\n")
    escaped = re.escape(name)
    if not re.search(rf"#{escaped}\s*=", normalized):
        return "incomplete"
    if re.search(
        r"\b1 runs?, [1-9]\d* assertions?, 0 failures?, 0 errors?, 0 skips?", normalized
    ):
        return "passed"
    if re.search(
        r"\b1 runs?, [1-9]\d* assertions?, 1 failures?, 0 errors?, 0 skips?", normalized
    ) and re.search(
        rf"Failure:\s*\w[\w:]*#{escaped}\s+\[[^\]\n]*{re.escape(test.name)}:\d+\]",
        normalized,
    ):
        return "assertion"
    return "incomplete"


def _native_go_observation(stdout, trial, test, name):
    try:
        events = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    except json.JSONDecodeError:
        return "incomplete"
    if not all(isinstance(event, dict) for event in events):
        return "incomplete"
    selected = [event for event in events if event.get("Test") == name]
    outcomes = [
        row["Action"]
        for row in selected
        if row.get("Action") in {"pass", "fail", "skip"}
    ]
    if outcomes == ["pass"]:
        return "passed"
    output = "".join(row.get("Output", "") for row in selected)
    if outcomes == ["fail"] and "panic:" not in output:
        lines = (trial / test).read_text(encoding="utf-8").splitlines()
        for match in re.finditer(rf"(?m)^\s*{re.escape(test.name)}:(\d+):", output):
            index = int(match[1]) - 1
            if 0 <= index < len(lines) and _GO_ASSERTION_RE.search(lines[index]):
                return "assertion"
    return "incomplete"


def _write_trial_tree(trial: Path, files: dict[str, bytes]) -> None:
    created_dirs: set[Path] = {trial}
    for name, data in files.items():
        target = trial / name
        parent_dir = target.parent
        if parent_dir not in created_dirs:
            parent_dir.mkdir(parents=True, exist_ok=True)
            created_dirs.add(parent_dir)
        target.write_bytes(data)


def _windows_swift_sdk() -> Path | None:
    """Locate the installed SDK for SwiftPM's native XCTest discovery."""

    # SwiftPM discovers the Windows XCTest overlay from SDKROOT. The --sdk
    # option selects a custom toolchain and disables that discovery.
    sdk = os.environ.get("SDKROOT") if os.name == "nt" else None
    return Path(sdk).resolve(strict=True) if sdk else None


def _windows_c_sdk_args() -> list[str]:
    # The bounded runner strips inherited compiler environment variables.
    # Forward the configured SDK search paths as explicit tool arguments.
    return [
        arg
        for variable, flag in (("INCLUDE", "-isystem"), ("LIB", "-L"))
        for directory in dict.fromkeys(
            map(Path, os.environ.get(variable, "").split(os.pathsep))
        )
        if directory.is_absolute() and directory.is_dir()
        for arg in (flag, str(directory))
    ]


def _c_family_trial(trial, reports, phase, manifest):
    """Build and execute just the two reviewed translation units and a named harness."""

    from .runtime_audit_process import (
        bounded_file_sha256,
        run_bounded_command,
        validate_production_mutation_process,
    )

    compiler, standard = _C_FAMILY_COMPILERS[manifest["language"]]
    tool = shutil.which(compiler)
    if not tool:
        raise ValueError(f"{compiler} unavailable")
    name = manifest["test_name"]
    wrapper = reports / (".factory-driver" + _NATIVE_SUFFIX[manifest["language"]])
    wrapper.write_text(
        "#include <stdio.h>\n"
        f"int {name}(void);\n"
        f"int main(void) {{ int status = {name}(); "
        f'printf("FACTORY_NATIVE_TEST {name} %d\\n", status); return status; }}\n',
        encoding="utf-8",
    )
    binary = reports / ("native-test.exe" if os.name == "nt" else "native-test")
    timeout = manifest.get("timeout_s", 60)
    deadline = time.monotonic() + timeout
    build = run_bounded_command(
        [
            tool,
            f"-std={standard}",
            "-I.",
            f"-I{Path(manifest['source_path']).parent}",
            *(_windows_c_sdk_args() if os.name == "nt" else ()),
            "./" + manifest["source_path"],
            "./" + manifest["test_path"],
            str(wrapper),
            "-o",
            str(binary),
        ],
        trial,
        timeout,
        reports / "build-runtime",
        windows_compiler_discovery=os.name == "nt",
    )
    result = {
        "phase": phase,
        "observation": "incomplete",
        "process": build,
        "build": build,
    }
    remaining = int(deadline - time.monotonic())
    if not (
        validate_production_mutation_process(build)
        and build["exit_code"] == 0
        and binary.is_file()
        and remaining > 0
    ):
        return {
            **result,
            "reason": "compiler failed, produced no executable, or exhausted the trial budget",
        }
    result["binary_sha256"] = bounded_file_sha256(binary, 64 * 1024 * 1024)
    stdout = reports / "stdout"
    process = run_bounded_command(
        [str(binary)], trial, remaining, reports / "test-runtime", stdout_path=stdout
    )
    result["process"] = process
    if validate_production_mutation_process(process):
        code = process["exit_code"]
        lines = stdout.read_text(encoding="utf-8", errors="replace").splitlines()
        observations = [
            line for line in lines if line.startswith("FACTORY_NATIVE_TEST ")
        ]
        if observations == [f"FACTORY_NATIVE_TEST {name} {code}"]:
            result["observation"] = "passed" if code == 0 else "assertion"
            return result
    result["reason"] = (
        "selected native test did not report a matching assertion outcome"
    )
    return result


def _native_trial(parent, phase, files, manifest):
    from .runtime_audit_process import (
        run_bounded_command,
        validate_production_mutation_process,
    )

    trial, reports = parent / phase, parent / (phase + "-reports")
    reports.mkdir()
    trial.mkdir()
    _write_trial_tree(trial, files)
    if manifest["language"] in _C_FAMILY_COMPILERS:
        return _c_family_trial(trial, reports, phase, manifest)
    uses_maven = manifest["language"] in _MAVEN_PROOF_LANGUAGES
    if uses_maven and (trial / "target/surefire-reports").exists():
        raise ValueError("pre-existing Surefire reports in native snapshot")
    try:
        maven_repository = (
            _private_maven_repository(parent, phase) if uses_maven else None
        )
    except (OSError, ValueError) as exc:
        return {
            "phase": phase,
            "observation": "incomplete",
            "process": {"exit_code": None, "isolation_error": str(exc)},
        }
    argv = _native_command(manifest, reports, maven_repository)
    stdout = reports / "stdout"
    kwargs = {"go_cache": parent / "go-cache"} if manifest["language"] == "go" else {}
    if manifest["language"] == "swift":
        kwargs["swift_sdk"] = _windows_swift_sdk()
    process = run_bounded_command(
        argv,
        trial,
        manifest.get("timeout_s", 60),
        parent / (phase + "-runtime"),
        stdout_path=stdout,
        **kwargs,
    )
    observed = "incomplete"
    exit_code = process.get("exit_code")
    if manifest["language"] == "rust" and exit_code == 101:
        exit_code = 1
    if validate_production_mutation_process({**process, "exit_code": exit_code}):
        observed = _native_observation(
            manifest,
            stdout.read_text(encoding="utf-8", errors="replace"),
            reports,
            trial,
        )
    return {"phase": phase, "observation": observed, "process": process}


_DEFAULT_NATIVE_TRIAL = _native_trial


def _reviewed_native_change(files, manifest, hashes):
    source, test = manifest["source_path"], manifest["test_path"]
    if any(
        name not in files or hashes[name] != _sha_bytes(files[name]) for name in hashes
    ):
        raise ValueError("source and test must be present in the captured snapshot")
    if manifest["language"] == "rust" and "Cargo.lock" not in files:
        raise ValueError(
            "Rust First Proof requires a root Cargo.lock in the Git snapshot. "
            "Generate it with cargo generate-lockfile if needed, then stage it."
        )
    test_pattern = {
        "go": r"(?m)^\s*func\s+%s\s*\(",
        "java": r"\bvoid\s+%s\s*\(",
        "kotlin": r"\bfun\s+%s\s*\(",
        "php": r"\bfunction\s+%s\s*\(",
        "ruby": r"(?m)^\s*def\s+%s\b",
        "rust": r"(?m)^\s*fn\s+%s\s*\(",
        "swift": r"\bfunc\s+%s\s*\(",
        "c": r"\bint\s+%s\s*\(\s*(?:void\s*)?\)\s*\{",
        "cpp": r"\bint\s+%s\s*\(\s*(?:void\s*)?\)\s*\{",
    }[manifest["language"]]
    if not re.search(test_pattern % manifest["test_name"], files[test].decode("utf-8")):
        raise ValueError("selected test declaration missing from reviewed test file")
    old, new = manifest["original"].encode(), manifest["replacement"].encode()
    if files[source].count(old) != 1:
        raise ValueError("mutation must match production bytes exactly once")
    return files[source].replace(old, new, 1)


def _run_reviewed_trials(files, manifest, mutant, phases):
    source = manifest["source_path"]
    status = "INCOMPLETE"
    with TemporaryDirectory(prefix="cf-polyglot-oracle-") as temp:
        base_dir = Path(temp).resolve()
        baseline = _native_trial(base_dir, "baseline", files, manifest)
        phases.append(baseline)
        if (baseline["observation"], baseline["process"]["exit_code"]) == (
            "passed",
            0,
        ):
            mutant_inputs = {**files, source: mutant}
            if _native_trial is _DEFAULT_NATIVE_TRIAL:
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    mut_fut = pool.submit(
                        _native_trial, base_dir, "mutant", mutant_inputs, manifest
                    )
                    rec_fut = pool.submit(
                        _native_trial, base_dir, "recheck", files, manifest
                    )
                    phases.extend((mut_fut.result(), rec_fut.result()))
            else:
                phases.append(
                    _native_trial(base_dir, "mutant", mutant_inputs, manifest)
                )
                phases.append(_native_trial(base_dir, "recheck", files, manifest))
    outcomes = [(row["observation"], row["process"]["exit_code"]) for row in phases]
    if len(outcomes) == 3 and outcomes[0] == outcomes[2] == ("passed", 0):
        failure_code = 101 if manifest["language"] == "rust" else 1
        status = {("assertion", failure_code): "CAUGHT", ("passed", 0): "MISSED"}.get(
            outcomes[1], "INCOMPLETE"
        )
    return status


def run_native_first_proof(
    root: Path, manifest_path: Path, *, out_dir: Path | None = None, snapshot_paths=None
) -> dict:
    """Execute baseline, reviewed mutant and clean recheck in separate disposable trees."""
    from .runtime_audit_process import bounded_file_sha256

    root = root.resolve(strict=True)
    raw, manifest = read_native_manifest(root, manifest_path)
    source, test = manifest["source_path"], manifest["test_path"]
    hashes = {
        name: bounded_file_sha256(root / name, 4_000_000) for name in (source, test)
    }
    manifest_file = workspace_path_without_links(root, manifest_path)
    destination = workspace_path_without_links(
        root, out_dir or Path(".factory/first-proof"), missing=True
    )
    snapshot_sha256 = None
    status, reason, phases = "INCOMPLETE", "", []
    try:
        files = _native_files(root, snapshot_paths)
        snapshot_sha256 = _native_inputs_digest(files)
        mutant = _reviewed_native_change(files, manifest, hashes)
        status = _run_reviewed_trials(files, manifest, mutant, phases)
        if status == "INCOMPLETE":
            reason = next((row["reason"] for row in phases if "reason" in row), "")
        if snapshot_sha256 != native_snapshot_sha256(root, snapshot_paths):
            raise ValueError("captured project inputs changed during proof")
        if bounded_file_sha256(manifest_file, 64_000) != _sha_bytes(raw) or any(
            bounded_file_sha256(
                workspace_path_without_links(root, Path(name)), 4_000_000
            )
            != digest
            for name, digest in hashes.items()
        ):
            raise ValueError("manifest, source or test changed during proof")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        status, reason = "INCOMPLETE", str(exc)
    core = {
        "schema": "factory.first-proof.native.v1",
        "status": status,
        "language": manifest["language"],
        "manifest_path": manifest_file.relative_to(root).as_posix(),
        "manifest_sha256": _sha_bytes(raw),
        "source_path": source,
        "source_sha256": hashes[source],
        "test_path": test,
        "test_sha256": hashes[test],
        "test_name": manifest["test_name"],
        "snapshot_sha256": snapshot_sha256,
        "phases": phases,
        "reason": reason,
    }
    receipt = {**core, "receipt_sha256": compat_sha(core)}
    path = destination / (receipt["receipt_sha256"] + ".native.json")
    write_atomic_json(path, receipt)
    if status != "INCOMPLETE":
        record_adoption_event(
            root, "first_proof_completed", evidence_sha256=receipt["receipt_sha256"]
        )
    return {**receipt, "receipt_path": str(path)}


# Shared First Proof mutation and sandbox primitives for capture and repair replay.
FIRST_PROOF_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        ".env",
        "node_modules",
        ".factory",
        "__pycache__",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "build",
        "dist",
        "site-packages",
        ".eggs",
    }
)
FIRST_PROOF_MAX_SITES = 24
FIRST_PROOF_MAX_COPY_BYTES = 300 * 1024 * 1024
FIRST_PROOF_MAX_FUNCTION_LINES = 120


def _first_proof_flip_ops() -> dict[type, type]:
    pairs = [
        (ast.Gt, ast.LtE),
        (ast.Lt, ast.GtE),
        (ast.Eq, ast.NotEq),
        (ast.In, ast.NotIn),
        (ast.Is, ast.IsNot),
    ]
    flips: dict[type, type] = {}
    for left, right in pairs:
        flips[left], flips[right] = right, left
    return flips


def _first_proof_site_kind(node: Any, flips: dict[type, type]) -> int | None:
    """0 = comparison, 1 = and/or, 2 = non-None return; None when not mutable."""
    if isinstance(node, ast.Compare) and type(node.ops[0]) in flips:
        return 0
    if isinstance(node, ast.BoolOp):
        return 1
    if isinstance(node, ast.Return) and node.value is not None:
        if not (isinstance(node.value, ast.Constant) and node.value.value is None):
            return 2
    return None


def _ignored_mutant_lines(source):
    marker = "# factory: ignore-mutant"
    if marker not in source:
        return set()
    return {
        token.start[0]
        for token in tokenize.generate_tokens(io.StringIO(source).readline)
        if token.type == tokenize.COMMENT and token.string.rstrip() == marker
    }


def _proof_noise(node):
    """Only discard the non-runtime branch, never its runtime sibling."""
    match node:
        case ast.If(
            test=ast.Name(id="TYPE_CHECKING")
            | ast.Attribute(value=ast.Name(id="typing"), attr="TYPE_CHECKING")
        ):
            return node.body
        case ast.Expr(value=ast.Call(func=ast.Attribute(value=receiver, attr=method))):
            if method in {
                "debug",
                "info",
                "warning",
                "warn",
                "error",
                "exception",
                "critical",
                "log",
            } and ast.unparse(receiver) in {
                "logging",
                "logger",
                "log",
                "LOGGER",
                "LOG",
                "self.logger",
                "self.log",
            }:
                return [node]
        case ast.JoinedStr():
            return [node]
        case ast.Call(
            func=ast.Attribute(value=ast.Constant(value=str()), attr="format")
        ):
            return [node]
        case ast.BinOp(left=ast.Constant(value=str()), op=ast.Mod()):
            return [node]
    return []


def _semantic_return(value):
    """Change a scalar or drop a term without skipping calls or attribute reads."""
    match value:
        case ast.Constant(value=number) if type(number) in (int, float, bool):
            return ast.Constant(value=type(number)(not number))
        case ast.BinOp(left=ast.Name() as left, op=ast.Add() | ast.Sub(), right=term):
            if isinstance(term, ast.Name) or (
                isinstance(term, ast.Constant)
                and type(term.value) in (int, float)
                and term.value != 0
            ):
                return left
    return None


def first_proof_mutation_sites(func: Any, source: str = "") -> list[dict[str, Any]]:
    """Mutable sites in one function: walk index, kind and absolute line number."""
    flips = _first_proof_flip_ops()
    ignored = _ignored_mutant_lines(source)
    excluded = set()
    sites = []
    for index, node in enumerate(ast.walk(func)):
        if node in excluded:
            continue
        for subtree in _proof_noise(node):
            excluded.update(ast.walk(subtree))
        kind = _first_proof_site_kind(node, flips)
        if kind is not None and node.lineno not in ignored:
            if kind == 2 and _semantic_return(node.value) is not None:
                sites.append({"index": index, "kind": 3, "line": node.lineno})
            sites.append({"index": index, "kind": kind, "line": node.lineno})
    # Preserve legacy site IDs for replay, but spend the cap on real mutations first.
    sites.sort(
        key=lambda site: (site["kind"] == 2, site["kind"], site["line"], site["index"])
    )
    return sites[:FIRST_PROOF_MAX_SITES]


def first_proof_apply_site(
    source: str, func: Any, site: dict[str, Any]
) -> tuple[str, str, str]:
    """Return (original, broken, new module source) for one mutation site."""
    clone = copy.deepcopy(func)
    node = list(ast.walk(clone))[site["index"]]
    before = ast.unparse(node)
    if site["kind"] == 0:
        flips = _first_proof_flip_ops()
        node.ops = [flips[type(node.ops[0])]()] + node.ops[1:]
    elif site["kind"] == 1:
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
    elif site["kind"] == 3:
        node.value = _semantic_return(node.value)
    else:
        node.value = ast.Constant(value=None)
    after = ast.unparse(node)
    lines = source.splitlines(keepends=True)
    start = min([func.lineno] + [d.lineno for d in func.decorator_list]) - 1
    end = func.end_lineno or func.lineno
    indent = " " * func.col_offset
    body = "".join(
        indent + line + "\n" if line else "\n"
        for line in ast.unparse(clone).splitlines()
    )
    return before, after, "".join(lines[:start]) + body + "".join(lines[end:])


def _first_proof_parse(path: Path, cache: dict[Path, Any]) -> Any:
    if path not in cache:
        try:
            if path.is_symlink():
                cache[path] = None
                return None
            text = path.read_text(encoding="utf-8")
            cache[path] = (text, ast.parse(text))
        except (OSError, SyntaxError, UnicodeDecodeError, ValueError):
            cache[path] = None
    return cache[path]


def _first_proof_function(
    module: Path, func_name: str, cache: dict[Path, Any]
) -> tuple[ast.FunctionDef, list[dict[str, Any]]] | None:
    """Find a small top-level function and enumerate its mutation sites."""
    parsed = _first_proof_parse(module, cache)
    tree = parsed[1] if parsed else None
    func = next(
        (
            n
            for n in (tree.body if tree else [])
            if isinstance(n, ast.FunctionDef) and n.name == func_name
        ),
        None,
    )
    if func is None:
        return None
    span = (func.end_lineno or func.lineno) - func.lineno
    if span > FIRST_PROOF_MAX_FUNCTION_LINES:
        return None
    sites = first_proof_mutation_sites(func, parsed[0])
    return (func, sites) if sites else None


def _first_proof_copy_one(
    src_file: Path, dst_file: Path, total: int, *, hardlink: bool, max_bytes: int
) -> int:
    if src_file.is_symlink():
        if dst_file.exists() or dst_file.is_symlink():
            dst_file.unlink()
        os.symlink(os.readlink(src_file), dst_file)
        return total
    st = src_file.stat()
    total += st.st_size
    if total > max_bytes:
        raise AdoptionError(
            "E_FIRST_PROOF_REPO_TOO_LARGE",
            "repository is too large to copy for a first proof",
        )
    if hardlink:
        try:
            dst_file.unlink(missing_ok=True)
            os.link(src_file, dst_file)
            return total
        except OSError:
            pass
    shutil.copy2(src_file, dst_file)
    return total


def _first_proof_copy(
    root: Path,
    dest: Path,
    *,
    hardlink: bool = False,
    exclude: Path | None = None,
    max_bytes: int = FIRST_PROOF_MAX_COPY_BYTES,
) -> None:
    """Copy ``root`` to ``dest``, never descending into ``exclude`` (the run's
    out dir, which may sit inside the repository) or ``dest`` itself."""

    total = 0
    pending = []
    dest.mkdir(parents=True, exist_ok=True)
    root = root.resolve()
    skip = {
        os.path.normcase(str(p.resolve())) for p in (dest, exclude) if p is not None
    }

    def flush():
        if len(pending) < 16:
            for src, dst, size in pending:
                _first_proof_copy_one(src, dst, 0, hardlink=hardlink, max_bytes=size)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futures = [
                    pool.submit(
                        _first_proof_copy_one,
                        src,
                        dst,
                        0,
                        hardlink=hardlink,
                        max_bytes=size,
                    )
                    for src, dst, size in pending
                ]
                for future in futures:
                    future.result()
        pending.clear()

    for current, dirs, files in os.walk(root, topdown=True):
        dirs[:] = [
            d
            for d in dirs
            if d not in FIRST_PROOF_SKIP_DIRS
            and os.path.normcase(os.path.join(current, d)) not in skip
        ]
        rel = os.path.relpath(current, root)
        target_dir = dest if rel == "." else dest / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in files:
            if name.endswith(".pyc"):
                continue
            src = Path(current) / name
            size = 0 if src.is_symlink() else src.stat().st_size
            total += size
            if total > max_bytes:
                raise AdoptionError(
                    "E_FIRST_PROOF_REPO_TOO_LARGE",
                    "repository is too large to copy for a first proof",
                )
            pending.append((src, target_dir / name, size))
            if len(pending) == 128:
                flush()
    flush()


# The paired First Proof fixtures use the same extension for source and test.
_NODE_EXTENSIONS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
_NODE_FLIPS = {">=": ">", "<=": "<", ">": ">=", "<": "<=", "===": "!==", "!==": "==="}


def _node_pair(root, name, candidates):
    source = Path(name)
    if (
        source.suffix not in _NODE_EXTENSIONS
        or source.is_absolute()
        or ".." in source.parts
    ):
        raise ValueError("Unsupported Node source")
    paired = source.with_suffix(".test" + source.suffix).as_posix()
    choices = candidates or [
        paired,
        source.with_suffix(".spec" + source.suffix).as_posix(),
    ]
    for choice in choices:
        test = Path(choice)
        if test.suffix != source.suffix or test.is_absolute() or ".." in test.parts:
            continue
        if not (root / test).is_file() or test == source:
            continue
        content = (root / test).read_text(encoding="utf-8")
        for target in re.findall(
            r"""(?:from\s+|require\(\s*)['"](\.[^'"]+)['"]""", content
        ):
            if (root / test.parent / target).resolve() == (root / source).resolve():
                return test.as_posix()
    raise ValueError(f"No paired Node test imports {name}")


_NODE_BODY = re.compile(
    r"^[ \t]*(?:export\s+)?function\s+([\w$]+)\s*\([\w$:,\s]*\)\s*\{\s*"
    r"(?:if\s*\([\w$. !]+\)\s*)?return\s+[\w$.]+\s*(>=|<=|===|!==|>|<)\s*"
    r"(?:-?\d+(?:\.\d+)?|[\w$.]+)\s*;?\s*}[ \t\r]*$",
    re.M,
)


def _node_sites(name, content, lines, test):
    if "/*" in content or "`" in content:
        raise ValueError("Unsupported Node lexical scope")
    source_lines = content.splitlines()
    for match in _NODE_BODY.finditer(content):
        number = content.count("\n", 0, match.start(2)) + 1
        if number not in lines:
            continue
        line = source_lines[number - 1]
        start = match.start(2) - content.rfind("\n", 0, match.start(2)) - 1
        mutated = line[:start] + _NODE_FLIPS[match[2]] + line[start + len(match[2]) :]
        site = dict(
            file=name,
            function=match[1],
            line=number,
            operator="flip_comparison",
            original_code=line,
            mutated_code=mutated,
        )
        yield dict(
            site,
            mutant_id="mut_" + _sha(site)[:12],
            priority="HIGH",
            tests_executed_and_still_passed=[test],
            action_hint="Assert the result at the comparison boundary and on both sides.",
        )


_NODE_REPORTER = """
import { AssertionError } from 'node:assert';
import { run } from 'node:test';
import { resolve, relative } from 'node:path';
const events = run({files: [resolve(process.argv[2])], isolation: 'none'});
async function* report(events) {
  for await (const {type, data} of events) {
    if (!['test:pass', 'test:fail'].includes(type)) continue;
    const error = data.details.error;
    const cause = error?.cause ?? error;
    let status = 'pass';
    if (error) {
      status = cause instanceof AssertionError ? 'assertion' :
        cause.code === 'CF_NODE_REACHED' ? 'probe' : 'error';
    }
    if (data.skip || data.todo || data.details.type !== 'test') status = 'unsupported';
    if (error) process.exitCode = 1;
    const name = data.name === data.file ? relative(process.cwd(), data.file) : data.name;
    yield JSON.stringify([name, data.line, data.column, data.testNumber, status]) + '\\n';
  }
}
for await (const row of report(events)) process.stdout.write(row);
"""


def _node_results(result, captures):
    if result["status"] != "completed":
        raise ValueError("Node proof " + result["status"])
    output = b64decode(captures["stdout"]).decode("utf-8")
    cases = {}
    for row in output.splitlines():
        *identity, status = json.loads(row)
        key = tuple(identity)
        if key in cases or status not in {"pass", "assertion", "probe"}:
            raise ValueError("Node runner failed or returned unsupported test results")
        cases[key] = status
    if not cases or result["exit_code"] != int(
        any(v != "pass" for v in cases.values())
    ):
        raise ValueError("Inconsistent Node test results")
    return cases


def _node_trial(files, test, deadline, site):
    with TemporaryDirectory(prefix="cf-node-proof-") as folder:
        trial = Path(folder)
        _write_trial_tree(trial, files)
        if site:
            path = trial / site["file"]
            lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
            index = site["line"] - 1
            lines[index] = lines[index].replace(
                site["original_code"], site["mutated_code"], 1
            )
            path.write_text("".join(lines), encoding="utf-8")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Node proof timeout")
        reporter = trial / "cf-proof-reporter.mjs"
        reporter.write_text(_NODE_REPORTER, encoding="utf-8")
        result, captures = _run_command(
            ["node", "./cf-proof-reporter.mjs", "./" + test],
            cwd=trial,
            timeout_seconds=remaining,
        )
    return _node_results(result, captures)


def _node_snapshot(root, name, test):
    paths = {Path(name), Path(test)}
    for item in tuple(paths):
        paths.update(parent / "package.json" for parent in item.parents)
    files = {}
    for path in paths:
        full = root / path
        if path.name == "package.json" and not full.exists():
            continue
        if full.resolve() != full or not full.is_file():
            raise ValueError("Unsupported Node proof path")
        files[path.as_posix()] = full.read_bytes()
    return files


def node_mutant_proof(root, changed, max_mutants, deadline, candidate_tests):
    root = Path(root).resolve()
    tested = 0
    survivors = []
    for name, lines in sorted(changed.items()):
        test = _node_pair(root, name, candidate_tests)
        files = _node_snapshot(root, name, test)
        sites = list(_node_sites(name, files[name].decode("utf-8"), lines, test))
        if not sites or len(sites) + tested > max_mutants:
            raise ValueError("Unsupported Node mutation or mutant limit exceeded")
        baseline = _node_trial(files, test, deadline, None)
        if set(baseline.values()) != {"pass"}:
            raise ValueError("Node baseline failed")
        for site in sites:
            probe = dict(
                site,
                mutated_code=re.sub(
                    r"\breturn\s+",
                    'return (() => { throw Object.assign(new Error(), {code:"CF_NODE_REACHED"}) })() || ',
                    site["original_code"],
                    count=1,
                ),
            )
            reached = _node_trial(files, test, deadline, probe)
            if reached.keys() != baseline.keys() or "probe" not in reached.values():
                raise ValueError("Unverified Node coverage")
            mutant = _node_trial(files, test, deadline, site)
            if mutant.keys() != baseline.keys() or "probe" in mutant.values():
                raise ValueError("Unmatched Node test results")
            if mutant == baseline:
                survivors.append(
                    dict(
                        site,
                        tests_executed_and_still_passed=[
                            f"{test}::{case[0]}" for case in baseline
                        ],
                    )
                )
            elif any(
                reached[case] != "probe"
                for case in mutant
                if mutant[case] == "assertion"
            ):
                raise ValueError("Node assertion failed outside the covered test")
            tested += 1
    if not tested:
        raise ValueError("No Node mutation sites")
    return dict(
        status="SURVIVING_MUTANTS" if survivors else "PROVEN",
        runner="node_test",
        mutants_tested=tested,
        mutants_killed=tested - len(survivors),
        mutants_survived=len(survivors),
        surviving_mutants=survivors,
    )


# Daily verification binds the E2E pair to the exact mission sources and criteria.
DAILY_VERIFICATION_SCHEMA = "factory.mission.daily-verification.v1"
MAX_COMPLETION_EVIDENCE = 100
MAX_DAILY_SOURCE_BYTES = 1_000_000
MAX_DAILY_TOTAL_SOURCE_BYTES = 16_000_000
MAX_DAILY_RECEIPT_BYTES = 1_000_000


def _sha_path(path: Path) -> str:
    return _sha_bytes(Path(path).read_bytes())


def _load_json(path: Path, schema: str | None = None) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProductMissionError(
            "ARTIFACT_INVALID", f"cannot read JSON artifact {path}: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise ProductMissionError(
            "ARTIFACT_INVALID", f"artifact must be a JSON object: {path}"
        )
    if schema and value.get("schema") != schema:
        raise ProductMissionError("SCHEMA_UNSUPPORTED", f"expected {schema}: {path}")
    return value


def _daily_source_manifest(
    value: Any, root: Path, gaps: list[str]
) -> tuple[list[dict[str, str]], str | None, list[Path]]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_COMPLETION_EVIDENCE:
        gaps.append("candidate_source_manifest_missing_or_unbounded")
        return [], None, []
    rows, paths = [], []
    total_bytes = 0
    seen = set()
    for item in value:
        identity = _daily_source_identity(item, gaps)
        if identity is None:
            continue
        path_text, digest = identity
        resolved = _daily_source_path(path_text, root, seen, gaps)
        if resolved is None:
            continue
        normalized, path = resolved
        row = {"path": normalized, "sha256": digest}
        rows.append(row)
        seen.add(normalized)
        total_bytes = _check_daily_source_file(
            path, normalized, digest, total_bytes, paths, gaps
        )
    rows.sort(key=lambda row: row["path"])
    if len(rows) != len(value):
        return rows, None, paths
    return rows, _sha_bytes(_canonical(rows)), paths


def _local_capture_contract(
    contract: dict[str, Any], mission: dict[str, Any], root: Path
) -> tuple[dict[str, Any], dict[str, str], str]:
    if (
        set(contract)
        != {
            "schema",
            "candidate_sha256",
            "source_manifest",
            "scope_closure",
            "criteria",
        }
        or contract.get("schema") != DAILY_VERIFICATION_SCHEMA
    ):
        raise ProductMissionError(
            "DAILY_VERIFICATION_DRIFT", "daily contract schema is invalid"
        )
    gaps: list[str] = []
    rows, candidate_sha, _ = _daily_source_manifest(
        contract.get("source_manifest"), root, gaps
    )
    source_map = {item["path"]: item["sha256"] for item in rows}
    expected = {item["id"] for item in mission["completion_contract"]["criteria"]}
    criteria = contract.get("criteria")
    actual = _local_capture_criterion_ids(criteria)
    case_ids = _local_capture_case_ids(criteria, source_map)
    if (
        contract.get("candidate_sha256") != candidate_sha
        or contract.get("scope_closure") != "declared_only"
        or actual != expected
        or len(case_ids) != len(set(case_ids))
        or gaps
    ):
        raise ProductMissionError(
            "DAILY_VERIFICATION_DRIFT", "daily contract is not current and complete"
        )
    return contract, {item["path"]: item["sha256"] for item in rows}, candidate_sha


def _local_capture_criterion_ids(criteria):
    if not isinstance(criteria, list):
        return set()
    if any(
        not isinstance(item, dict) or set(item) != {"criterion_id", "cases"}
        for item in criteria
    ):
        return set()
    return {item["criterion_id"] for item in criteria}


def _local_capture_case_ids(criteria, source_map):
    if not isinstance(criteria, list):
        return []
    identities = []
    for item in criteria:
        cases = item.get("cases") if isinstance(item, dict) else None
        if not isinstance(cases, list) or not 2 <= len(cases) <= 8:
            return []
        polarities = set()
        for case in cases:
            if not _local_capture_case_well_formed(case, source_map):
                return []
            polarities.add(case["polarity"])
            identities.append(case["case_id"])
        if polarities != {"positive", "negative"}:
            return []
    return identities


def _local_capture_case_well_formed(case, source_map):
    fields = {
        "case_id",
        "polarity",
        "input_paths",
        "input_sha256",
        "expected_outcome",
        "observed_outcome",
        "evidence",
    }
    if not isinstance(case, dict) or set(case) != fields:
        return False
    paths = case.get("input_paths")
    if not isinstance(case.get("case_id"), str) or not case["case_id"].strip():
        return False
    if case.get("polarity") not in {"positive", "negative"}:
        return False
    if (
        not isinstance(paths, list)
        or not paths
        or any(path not in source_map for path in paths)
    ):
        return False
    if len(paths) != len(set(paths)):
        return False
    rows = [{"path": path, "sha256": source_map[path]} for path in paths]
    if case.get("input_sha256") != _sha_bytes(_canonical(rows)):
        return False
    evidence = case.get("evidence")
    return evidence in ({}, None) or (
        isinstance(evidence, dict)
        and set(evidence) == {"kind", "path", "sha256", "role"}
        and evidence.get("kind") == "local_production_mutation"
        and evidence.get("role") in {"target", "control"}
    )


def _mission_capture_case_binding(case, polarity, path, digest):
    return {
        "case_id": case["case_id"],
        "polarity": polarity,
        "input_paths": list(case["input_paths"]),
        "input_sha256": case["input_sha256"],
        "expected_outcome": "baseline_assertion_pass_mutant_assertion_fail"
        if polarity == "positive"
        else "baseline_assertion_pass_mutant_assertion_pass",
        "evidence_path": path.name,
        "evidence_sha256": digest,
    }


def _read_local_capture(path):
    try:
        from .runtime_audit_process import bounded_file_sha256

        _, data = bounded_file_sha256(path, MAX_DAILY_RECEIPT_BYTES, include_bytes=True)
        value = json.loads(data.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("capture must be an object")
        return value
    except (OSError, UnicodeError, ValueError) as exc:
        raise ProductMissionError(
            "LOCAL_CAPTURE_INCOMPLETE", "local capture is unreadable or oversized"
        ) from exc


def _capture_pair_same_inputs(target, control):
    return (
        all(
            target.get(key) == control.get(key)
            for key in (
                "source_manifest",
                "source_manifest_sha256",
                "production_mutation",
                "configuration_context_sha256",
            )
        )
        and target.get("status") == "OBSERVED"
        and control.get("status") == "INCOMPLETE"
    )


def _validate_unaffected_control_capture(control, target, root):
    from .runtime_audit_process import validate_production_mutation_process
    from .runtime_audit_runner import _candidate_manifest

    try:
        manifest = _candidate_manifest(control)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    selection, mutation = (
        control.get("selection", {}),
        control.get("production_mutation", {}),
    )
    selector, line = selection.get("nodeid_selector"), selection.get("assertion_line")
    if not _capture_pair_same_inputs(target, control) or not control.get(
        "source_unchanged"
    ):
        return False
    if (
        not isinstance(control.get("cleanup"), dict)
        or control["cleanup"].get("removed") is not True
    ):
        return False
    if not all(
        validate_production_mutation_process(control.get(name, {}).get("process", {}))
        and control[name]["process"].get("exit_code") == 0
        for name in ("baseline", "mutant")
    ):
        return False
    observations = [
        control.get("baseline_observation"),
        control.get("mutant_observation"),
    ]
    return (
        all(
            isinstance(item, dict)
            and validate_production_mutation_trial(
                item, selector, line, "passed", False
            )
            and _local_capture_observation_manifest(item, manifest, mutation, name)
            for item, name in zip(observations, ("baseline", "mutant"), strict=True)
        )
        and observations[0].get("collected") == observations[1].get("collected")
        and _local_capture_current_source(control, root, manifest)
        and _local_capture_current_source(target, root, manifest)
    )


def _validate_target_local_capture(target, root):
    from .runtime_audit_process import validate_production_mutation_process
    from .runtime_audit_runner import _candidate_manifest

    try:
        manifest = _candidate_manifest(target)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    selection = target.get("selection", {})
    selector, line = selection.get("nodeid_selector"), selection.get("assertion_line")
    baseline, mutant = target.get("baseline", {}), target.get("mutant", {})
    observations = [
        target.get("baseline_observation"),
        target.get("mutant_observation"),
    ]
    if not all(
        (
            target.get("status") == "OBSERVED",
            target.get("source_unchanged") is True,
            isinstance(target.get("cleanup"), dict),
            target["cleanup"].get("removed") is True,
            validate_production_mutation_process(baseline.get("process", {})),
            baseline["process"].get("exit_code") == 0,
            validate_production_mutation_process(mutant.get("process", {})),
            # The observer worker exits zero after recording a natural assertion
            # failure; the pytest outcome is carried in the bound trial record.
            mutant["process"].get("exit_code") == 0,
        )
    ):
        return False
    return (
        all(
            isinstance(item, dict)
            and validate_production_mutation_trial(
                item, selector, line, outcome, visible
            )
            and _local_capture_observation_manifest(
                item, manifest, target["production_mutation"], name
            )
            for item, name, outcome, visible in zip(
                observations,
                ("baseline", "mutant"),
                ("passed", "failed"),
                (False, True),
                strict=True,
            )
        )
        and observations[0].get("collected") == observations[1].get("collected")
        and _local_capture_current_source(target, root, manifest)
    )


def _local_capture_observation_manifest(observation, manifest, mutation, name):
    run_manifest = dict(manifest)
    if name == "mutant":
        run_manifest[mutation["path"]] = mutation["mutant_sha256"]
    digest = _sha_bytes(
        json.dumps(run_manifest, sort_keys=True, separators=(",", ":")).encode()
    )
    if observation.get("executed_source_manifest_sha256") != digest:
        return False
    cases = set(observation.get("collected", []))
    required_paths = {mutation.get("path"), *(case.split("::", 1)[0] for case in cases)}
    required = {(path, case) for path in required_paths for case in cases}
    rows = observation.get("executed_modules")
    found = set()
    if (
        not isinstance(rows, list)
        or observation.get("origin_status") != "BOUND"
        or observation.get("origin_limit_exceeded") is not False
    ):
        return False
    for row in rows:
        if not isinstance(row, dict) or row.get("phase") != "call":
            continue
        path, case = row.get("path"), row.get("nodeid")
        if not all(
            (
                case in cases,
                path in manifest,
                row.get("origin") == path,
                row.get("status") == "BOUND",
                row.get("observation_kind") == "executed_frame",
                row.get("source_sha256") == run_manifest.get(path),
            )
        ):
            return False
        found.add((path, case))
    return required <= found


def _local_capture_current_source(capture, root, manifest):
    from .runtime_audit_contract import (
        _challenge_runtime_context,
        _challenge_source_binding,
        _challenge_source_inventory,
    )

    try:
        return (
            _challenge_source_inventory(root) == manifest
            and capture.get("source_manifest_sha256") == _challenge_source_binding(root)
            and capture.get("configuration_context_sha256")
            == _challenge_runtime_context(root)
        )
    except (OSError, RuntimeError, ValueError):
        return False


def _mission_capture_contract_evidence(
    contract, target_id, control_id, record_path, root
):
    updated = json.loads(json.dumps(contract))
    for criterion in updated["criteria"]:
        for case in criterion["cases"]:
            if case["case_id"] in {target_id, control_id}:
                role = "target" if case["case_id"] == target_id else "control"
                outcome = (
                    "baseline_assertion_pass_mutant_assertion_fail"
                    if role == "target"
                    else "baseline_assertion_pass_mutant_assertion_pass"
                )
                case["observed_outcome"] = outcome
                case["evidence"] = {
                    "kind": "local_production_mutation",
                    "path": record_path.relative_to(root).as_posix(),
                    "sha256": _sha_path(record_path),
                    "role": role,
                }
    return updated


def _check_daily_source_file(
    path: Path,
    normalized: str,
    digest: str,
    total_bytes: int,
    paths: list[Path],
    gaps: list[str],
) -> int:
    try:
        if not path.is_file():
            gaps.append("candidate_source_stale:" + normalized)
            return total_bytes
        size = path.stat().st_size
        if size > MAX_DAILY_SOURCE_BYTES:
            gaps.append("candidate_source_size_limit:" + normalized)
        elif total_bytes + size > MAX_DAILY_TOTAL_SOURCE_BYTES:
            gaps.append("candidate_source_total_size_limit")
        else:
            total_bytes += size
            paths.append(path)
            if _sha_path(path) != digest:
                gaps.append("candidate_source_stale:" + normalized)
    except OSError:
        gaps.append("candidate_source_unreadable:" + normalized)
    return total_bytes


def _daily_source_identity(item: Any, gaps: list[str]) -> tuple[str, str] | None:
    if (
        not isinstance(item, dict)
        or set(item) != {"path", "sha256"}
        or not isinstance(item.get("path"), str)
        or not _valid_sha256(item.get("sha256"))
    ):
        gaps.append("candidate_source_manifest_malformed")
        return None
    path_text = item["path"].replace("\\", "/")
    if not path_text or path_text.startswith("/") or ".." in path_text.split("/"):
        gaps.append("candidate_source_path_invalid")
        return None
    return path_text, item["sha256"]


def _daily_source_path(
    path_text: str, root: Path, seen: set[str], gaps: list[str]
) -> tuple[str, Path] | None:
    try:
        path = (Path(root).resolve() / path_text).resolve()
        normalized = path.relative_to(Path(root).resolve()).as_posix()
    except (OSError, RuntimeError, ValueError):
        gaps.append("candidate_source_path_outside_root")
        return None
    if normalized in seen:
        gaps.append("candidate_source_path_duplicate")
        return None
    return normalized, path


def _valid_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _daily_criteria(
    value: Any,
    expected: set[str],
    source_rows: list[dict[str, str]],
    root: Path,
    gaps: list[str],
    oracle_cache: dict[tuple[str, str, str, str], dict[str, Any] | None],
    mission: dict[str, Any],
    candidate_sha: str | None,
    mission_path: Path | None,
) -> tuple[list[dict[str, Any]], list[Path]]:
    if not isinstance(value, list) or len(value) != len(expected):
        gaps.append("criterion_case_coverage_missing")
        return [], []
    source_map = {row["path"]: row["sha256"] for row in source_rows}
    seen_criteria, results, evidence_paths = set(), [], []
    for criterion in value:
        if not isinstance(criterion, dict) or set(criterion) != {
            "criterion_id",
            "cases",
        }:
            gaps.append("criterion_case_record_malformed")
            continue
        criterion_id = criterion.get("criterion_id")
        cases = criterion.get("cases")
        if (
            not isinstance(criterion_id, str)
            or criterion_id not in expected
            or criterion_id in seen_criteria
        ):
            gaps.append("criterion_case_identity_invalid")
            continue
        seen_criteria.add(criterion_id)
        case_results = _daily_cases(
            cases,
            source_map,
            root,
            gaps,
            oracle_cache,
            mission,
            criterion_id,
            candidate_sha,
            mission_path,
        )
        criterion_definition = next(
            item
            for item in mission["completion_contract"]["criteria"]
            if item["id"] == criterion_id
        )
        result_row = {"criterion_id": criterion_id, "cases": case_results}
        if criterion_definition.get("verification_kind") == "deterministic_tool":
            gate_observation = _daily_native_gate_observation(
                criterion_definition,
                case_results,
                mission,
                candidate_sha,
                source_map,
                root,
                gaps,
            )
            if gate_observation is not None:
                result_row["native_gate_observation"] = gate_observation
        results.append(result_row)
        for case in case_results:
            evidence_paths.extend(case.pop("_evidence_paths", []))
    if seen_criteria != expected:
        gaps.append("criterion_case_coverage_missing")
    return results, evidence_paths


def _daily_native_gate_observation(
    criterion, cases, mission, candidate_sha, source_map, root, gaps
):
    gate = criterion["id"].partition(":")[2]
    if gate not in {"unit", "requirement-mutation", "receipt-trace"}:
        gaps.append("native_gate_unsupported:" + criterion["id"])
        return None
    sides = {case.get("polarity"): case for case in cases}
    if len(cases) != 2 or set(sides) != {"positive", "negative"}:
        gaps.append("native_gate_cases_incomplete:" + criterion["id"])
        return None
    positive, negative = sides["positive"], sides["negative"]
    if not _native_gate_cases_share_receipt(positive, negative):
        gaps.append("native_gate_receipt_mismatch:" + criterion["id"])
        return None
    path = Path(positive["execution_receipt_path"])
    try:
        receipt = _load_json(path, "factory.mission.local-mutation-capture.v1")
        facts = _native_gate_receipt_facts(
            receipt,
            positive,
            negative,
            criterion["id"],
            gate,
            mission,
            candidate_sha,
            source_map,
            root,
            gaps,
        )
    except (OSError, ProductMissionError, TypeError, ValueError, KeyError):
        facts = None
    if facts is None:
        gaps.append("native_gate_receipt_invalid:" + criterion["id"])
        return None
    return {
        "schema": "factory.daily-native-gate-observation.v1",
        "gate": gate,
        "status": "OBSERVED",
        "mission_id": mission["id"],
        "mission_sha256": mission["mission_sha256"],
        "criterion_id": criterion["id"],
        "candidate_sha256": candidate_sha,
        "source_manifest_sha256": receipt["source_manifest_sha256"],
        "evidence": facts,
        "claim_boundary": "Derived from current unsigned local pytest and mutation receipts; it proves selected local execution and receipt lineage under the writable-host trust assumption only.",
    }


def _native_gate_cases_share_receipt(positive, negative):
    fields = ("execution_receipt_path", "execution_receipt_sha256")
    return (
        all(positive.get(key) == negative.get(key) for key in fields)
        and positive.get("execution_evidence_kind") == "local_production_mutation"
        and negative.get("execution_evidence_kind") == "local_production_mutation"
        and positive.get("disposition") == "local_mutation_target_observed"
        and negative.get("disposition") == "local_mutation_control_observed"
    )


def _native_gate_receipt_facts(
    receipt,
    positive,
    negative,
    criterion_id,
    gate,
    mission,
    candidate_sha,
    source_map,
    root,
    gaps,
):
    expected = (
        receipt.get("status") == "OBSERVED"
        and receipt.get("authority") == "none"
        and receipt.get("mission_id") == mission["id"]
        and receipt.get("mission_sha256") == mission["mission_sha256"]
        and receipt.get("criterion_id") == criterion_id
        and receipt.get("candidate_sha256") == candidate_sha
        and receipt.get("target_case", {}).get("case_id") == positive["case_id"]
        and receipt.get("control_case", {}).get("case_id") == negative["case_id"]
    )
    if not expected:
        return None
    snapshot_ref = receipt.get("daily_contract_snapshot", {})
    snapshot_path = _daily_local_evidence_path(
        snapshot_ref.get("path"),
        snapshot_ref.get("sha256"),
        root,
        gaps,
        "native_gate_contract_snapshot",
    )
    capture_paths = _daily_local_capture_paths(receipt, root, gaps)
    if snapshot_path is None or not isinstance(capture_paths, list):
        return None
    target_path, control_path = capture_paths
    target, control = (
        _read_local_capture(target_path),
        _read_local_capture(control_path),
    )
    if receipt.get("source_manifest_sha256") != target.get(
        "source_manifest_sha256"
    ) or receipt.get("source_manifest_sha256") != control.get("source_manifest_sha256"):
        return None
    if not _native_gate_snapshot_matches(
        receipt,
        snapshot_path,
        positive,
        negative,
        mission,
        candidate_sha,
        source_map,
        root,
    ):
        return None
    if gate == "unit":
        observed = _native_gate_unit_observation(target)
    elif gate == "requirement-mutation":
        observed = _native_gate_mutation_observation(target, control)
    else:
        observed = _native_gate_trace_observation(
            receipt, target_path, control_path, target, control, root
        )
    if observed is None:
        return None
    return [
        {
            "role": "mission_case",
            "path": str(Path(positive["execution_receipt_path"]).resolve()),
            "sha256": positive["execution_receipt_sha256"],
        },
        {
            "role": "daily_contract_snapshot",
            "path": str(snapshot_path.resolve()),
            "sha256": snapshot_ref["sha256"],
        },
        *observed,
    ]


def _native_gate_snapshot_matches(
    receipt, path, positive, negative, mission, candidate_sha, source_map, root
):
    try:
        snapshot, observed_sources, digest = _local_capture_contract(
            _load_json(path, DAILY_VERIFICATION_SCHEMA), mission, root
        )
        criteria = {
            item["criterion_id"]: item["cases"] for item in snapshot["criteria"]
        }
        cases = {case["case_id"]: case for case in criteria[receipt["criterion_id"]]}
        before = receipt["daily_contract_sha256_before_capture"]
        return (
            _sha_path(path) == before
            and digest == candidate_sha
            and observed_sources == source_map
            and set(cases) == {positive["case_id"], negative["case_id"]}
            and all(
                cases[row["case_id"]]["polarity"] == row["polarity"]
                and cases[row["case_id"]]["input_paths"] == row["input_paths"]
                and cases[row["case_id"]]["input_sha256"] == row["input_sha256"]
                and cases[row["case_id"]]["observed_outcome"] == "unknown"
                and cases[row["case_id"]]["evidence"] == {}
                for row in (positive, negative)
            )
        )
    except (KeyError, OSError, ProductMissionError, TypeError, ValueError):
        return False


def _native_gate_unit_observation(target):
    observation = target.get("baseline_observation", {})
    selection = target.get("selection", {})
    reports = observation.get("reports")
    phases = (
        {row.get("phase"): row for row in reports if isinstance(row, dict)}
        if isinstance(reports, list)
        else {}
    )
    selector = selection.get("nodeid_selector")
    if (
        target.get("status") != "OBSERVED"
        or target.get("baseline", {}).get("process", {}).get("exit_code") != 0
        or observation.get("collected") != [selector]
        or observation.get("collection_incomplete") is not False
        or set(phases) != {"setup", "call", "teardown"}
        or any(
            row.get("outcome") != "passed" or row.get("xfail") is True
            for row in phases.values()
        )
    ):
        return None
    return [
        {
            "role": "unit_pytest_baseline",
            "path": selection["test_path"],
            "sha256": selection["test_sha256"],
            "selector": selector,
        }
    ]


def _native_gate_mutation_observation(target, control):
    target_mutant = target.get("mutant_observation", {})
    control_runs = (
        control.get("baseline_observation", {}),
        control.get("mutant_observation", {}),
    )
    reports = target_mutant.get("reports")
    failed = isinstance(reports, list) and any(
        isinstance(row, dict)
        and row.get("phase") == "call"
        and row.get("outcome") == "failed"
        and row.get("xfail") is False
        for row in reports
    )
    if not failed or any(
        not isinstance(run.get("reports"), list)
        or any(
            row.get("outcome") != "passed"
            for row in run["reports"]
            if isinstance(row, dict)
        )
        for run in control_runs
    ):
        return None
    mutation = target.get("production_mutation", {})
    if mutation.get("mutation_applied") is not True or mutation.get(
        "original_sha256"
    ) == mutation.get("mutant_sha256"):
        return None
    return [
        {
            "role": "target_mutant_pytest",
            "path": mutation["path"],
            "sha256": mutation["mutant_sha256"],
        }
    ]


def _native_gate_trace_observation(
    receipt, target_path, control_path, target, control, root
):
    refs = (receipt.get("target_capture", {}), receipt.get("control_capture", {}))
    actual = (target_path, control_path)
    if any(
        ref.get("path") != path.relative_to(Path(root).resolve()).as_posix()
        for ref, path in zip(refs, actual, strict=True)
    ):
        return None
    return [
        {"role": role, "path": str(path.resolve()), "sha256": ref["sha256"]}
        for role, path, ref in zip(
            ("target_capture", "control_capture"), actual, refs, strict=True
        )
    ]


def _daily_cases(
    value: Any,
    source_map: dict[str, str],
    root: Path,
    gaps: list[str],
    oracle_cache: dict[tuple[str, str, str, str], dict[str, Any] | None],
    mission: dict[str, Any],
    criterion_id: str,
    candidate_sha: str | None,
    mission_path: Path | None,
) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        gaps.append("required_positive_negative_cases_missing")
        return []
    if not 2 <= len(value) <= 8:
        gaps.append("required_positive_negative_cases_missing")
    results, ids, polarities = [], set(), set()
    for item in value:
        result, paths = _daily_case(
            item,
            source_map,
            root,
            gaps,
            oracle_cache,
            mission,
            criterion_id,
            candidate_sha,
            mission_path,
        )
        if result is None:
            continue
        case_id = result["case_id"]
        if case_id in ids:
            gaps.append("case_id_duplicate")
        ids.add(case_id)
        polarities.add(result["polarity"])
        result["_evidence_paths"] = paths
        results.append(result)
    if polarities != {"positive", "negative"}:
        gaps.append("required_positive_negative_cases_missing")
    return results


def _daily_case(
    item: Any,
    source_map: dict[str, str],
    root: Path,
    gaps: list[str],
    oracle_cache: dict[tuple[str, str, str, str], dict[str, Any] | None],
    mission: dict[str, Any],
    criterion_id: str,
    candidate_sha: str | None,
    mission_path: Path | None,
) -> tuple[dict[str, Any] | None, list[Path]]:
    fields = {
        "case_id",
        "polarity",
        "input_paths",
        "input_sha256",
        "expected_outcome",
        "observed_outcome",
        "evidence",
    }
    if not isinstance(item, dict) or set(item) != fields:
        gaps.append("case_record_malformed")
        return None, []
    case_id, polarity = item.get("case_id"), item.get("polarity")
    if (
        not isinstance(case_id, str)
        or not case_id.strip()
        or len(case_id) > 96
        or not isinstance(polarity, str)
        or polarity not in {"positive", "negative"}
    ):
        gaps.append("case_identity_invalid")
        return None, []
    input_paths = item.get("input_paths")
    if (
        not isinstance(input_paths, list)
        or not input_paths
        or any(not isinstance(path, str) for path in input_paths)
        or any(path not in source_map for path in input_paths)
        or len(set(input_paths)) != len(input_paths)
    ):
        gaps.append("case_input_unbound")
        input_rows = []
    else:
        input_rows = [
            {"path": path, "sha256": source_map[path]} for path in input_paths
        ]
    input_digest = _sha_bytes(_canonical(input_rows)) if input_rows else None
    if input_digest is None or item.get("input_sha256") != input_digest:
        gaps.append("case_input_digest_mismatch")
    expected = item.get("expected_outcome")
    claimed_observed = item.get("observed_outcome")
    evidence = item.get("evidence")
    oracle_evidence = isinstance(evidence, dict) and evidence.get("kind") == (
        "signed_test_oracle_v3"
    )
    local_evidence = isinstance(evidence, dict) and evidence.get("kind") == (
        "local_production_mutation"
    )
    allowed_outcomes = (
        {"baseline_assertion_pass_mutant_assertion_fail"}
        if oracle_evidence
        else {
            "baseline_assertion_pass_mutant_assertion_fail",
            "baseline_assertion_pass_mutant_assertion_pass",
        }
        if local_evidence
        else {"exit_zero", "exit_nonzero"}
    )
    if (
        not isinstance(expected, str)
        or expected not in allowed_outcomes
        or (
            not isinstance(claimed_observed, str)
            or claimed_observed not in allowed_outcomes | {"unknown"}
        )
    ):
        gaps.append("case_outcome_claim_malformed")
    if oracle_evidence:
        observed, paths = _daily_oracle_observation(
            evidence, item, source_map, root, gaps, oracle_cache
        )
        disposition = "signer_attested_baseline_and_mutant"
    elif local_evidence:
        observed, paths = _daily_local_mutation_observation(
            evidence,
            item,
            source_map,
            root,
            gaps,
            mission,
            criterion_id,
            candidate_sha,
            mission_path,
        )
        disposition = (
            "local_mutation_target_observed"
            if evidence.get("role") == "target"
            else "local_mutation_control_observed"
        )
    else:
        observed, path = _daily_e2e_observation(
            evidence, polarity, source_map, root, gaps
        )
        paths = [path] if path is not None else []
        disposition = "command_pair_observed"
    if observed is None or item.get("observed_outcome") != observed:
        gaps.append("case_observed_outcome_unverified")
    if expected != observed:
        gaps.append("case_expected_outcome_mismatch")
    return (
        {
            "case_id": case_id,
            "polarity": polarity,
            "input_paths": list(input_paths) if isinstance(input_paths, list) else [],
            "input_sha256": input_digest,
            "expected_outcome_claim": expected,
            "observed_outcome_claim": claimed_observed,
            "observed_outcome": observed,
            "execution_receipt_path": str(paths[0]) if paths else None,
            "execution_receipt_sha256": _sha_path(paths[0]) if paths else None,
            "execution_evidence_kind": evidence.get("kind")
            if isinstance(evidence, dict)
            else None,
            "trust_root_path": evidence.get("trust_root_path")
            if oracle_evidence
            else None,
            "trust_root_sha256": evidence.get("trust_root_sha256")
            if oracle_evidence
            else None,
            "environment_sha256": evidence.get("environment_sha256")
            if oracle_evidence
            else None,
            "oracle_case_id": evidence.get("oracle_case_id")
            if oracle_evidence
            else None,
            "oracle_test_path": evidence.get("test_path") if oracle_evidence else None,
            "oracle_test_line": evidence.get("test_line") if oracle_evidence else None,
            "oracle_test_symbol": evidence.get("test_symbol")
            if oracle_evidence
            else None,
            "application_output_observed": None
            if oracle_evidence or local_evidence
            else observed,
            "disposition": disposition
            if observed is not None and expected == observed
            else "unverified",
        },
        paths,
    )


def _daily_e2e_observation(
    evidence: Any,
    polarity: str,
    source_map: dict[str, str],
    root: Path,
    gaps: list[str],
) -> tuple[str | None, Path | None]:
    if (
        not isinstance(evidence, dict)
        or set(evidence) != {"kind", "path", "sha256", "result"}
        or evidence.get("kind") != "e2e_command_pair"
    ):
        gaps.append("execution_evidence_unsupported")
        return None, None
    receipt, path = _daily_e2e_receipt(evidence, root, gaps)
    if receipt is None:
        return None, path
    _daily_e2e_artifacts(receipt, source_map, root, gaps)
    if evidence.get("result") != polarity:
        gaps.append("execution_result_side_mismatch")
        return None, path
    return _daily_e2e_command_outcome(receipt, polarity, gaps), path


def _daily_local_mutation_observation(
    evidence,
    case,
    source_map,
    root,
    gaps,
    mission,
    criterion_id,
    candidate_sha,
    mission_path,
):
    fields = {"kind", "path", "sha256", "role"}
    if not isinstance(evidence, dict) or set(evidence) != fields:
        gaps.append("execution_evidence_unsupported")
        return None, []
    path = _daily_local_evidence_path(
        evidence.get("path"),
        evidence.get("sha256"),
        root,
        gaps,
        "local_mutation_receipt",
    )
    if path is None:
        return None, []
    try:
        receipt = _load_json(path, "factory.mission.local-mutation-capture.v1")
        target_path, control_path = _daily_local_capture_paths(receipt, root, gaps)
        target, control = (
            _read_local_capture(target_path),
            _read_local_capture(control_path),
        )
        _verify_local_capture_pair(
            receipt,
            target,
            control,
            case,
            source_map,
            candidate_sha,
            mission,
            criterion_id,
            mission_path,
            root,
            gaps,
        )
        snapshot_path = _daily_capture_contract_snapshot(
            receipt, case, criterion_id, mission, source_map, candidate_sha, root, gaps
        )
        if snapshot_path is None:
            raise ValueError("pre-capture case contract is missing or stale")
        binding = (
            receipt["target_case"]
            if evidence["role"] == "target"
            else receipt["control_case"]
        )
        capture_path = target_path if evidence["role"] == "target" else control_path
        expected_role = "positive" if evidence["role"] == "target" else "negative"
        if (
            evidence["role"] not in {"target", "control"}
            or binding["case_id"] != case["case_id"]
            or binding["polarity"] != expected_role
            or binding["input_paths"] != case["input_paths"]
            or binding["input_sha256"] != case["input_sha256"]
            or binding["evidence_sha256"] != _sha_path(capture_path)
        ):
            raise ValueError("capture case binding mismatch")
        outcome = binding["expected_outcome"]
        paths = [path, target_path, control_path]
        for capture_path, capture in ((target_path, target), (control_path, control)):
            diff_path = (
                capture_path.parent / capture["production_mutation"]["diff_path"]
            )
            if (
                not _valid_sha256(capture["production_mutation"].get("diff_sha256"))
                or _sha_path(diff_path) != capture["production_mutation"]["diff_sha256"]
            ):
                raise ValueError("capture diff is stale")
            paths.append(diff_path)
        paths.append(snapshot_path)
        return outcome, paths
    except (KeyError, OSError, ProductMissionError, TypeError, ValueError):
        gaps.append("execution_local_capture_invalid_or_stale")
        return None, [path]


def _daily_capture_contract_snapshot(
    receipt, case, criterion_id, mission, source_map, candidate_sha, root, gaps
):
    reference = receipt.get("daily_contract_snapshot", {})
    path = _daily_local_evidence_path(
        reference.get("path"),
        reference.get("sha256"),
        root,
        gaps,
        "local_capture_contract_snapshot",
    )
    if path is None or reference.get("sha256") != receipt.get(
        "daily_contract_sha256_before_capture"
    ):
        return None
    try:
        snapshot, observed_sources, observed_candidate = _local_capture_contract(
            _load_json(path, DAILY_VERIFICATION_SCHEMA), mission, root
        )
        criteria = {
            item["criterion_id"]: item["cases"] for item in snapshot["criteria"]
        }
        saved_case = next(
            row for row in criteria[criterion_id] if row["case_id"] == case["case_id"]
        )
        return (
            path
            if (
                observed_sources == source_map
                and observed_candidate == candidate_sha
                and saved_case["polarity"] == case["polarity"]
                and saved_case["input_paths"] == case["input_paths"]
                and saved_case["input_sha256"] == case["input_sha256"]
                and saved_case["observed_outcome"] == "unknown"
                and saved_case["evidence"] == {}
            )
            else None
        )
    except (
        KeyError,
        OSError,
        ProductMissionError,
        StopIteration,
        TypeError,
        ValueError,
    ):
        return None


def _daily_local_capture_paths(receipt, root, gaps):
    paths = []
    for key in ("target_capture", "control_capture"):
        binding = receipt.get(key)
        if not isinstance(binding, dict) or set(binding) != {"path", "sha256"}:
            gaps.append("execution_local_capture_binding_malformed")
            return None, None
        path = _daily_local_evidence_path(
            binding.get("path"),
            binding.get("sha256"),
            root,
            gaps,
            "local_mutation_capture",
        )
        if path is None:
            return None, None
        paths.append(path)
    return paths


def _verify_local_capture_pair(
    receipt,
    target,
    control,
    case,
    source_map,
    candidate_sha,
    mission,
    criterion_id,
    mission_path,
    root,
    gaps,
):
    from .runtime_audit_runner import project_local_production_mutation_v3_candidate

    mission_file = Path(mission_path).resolve() if mission_path else None
    mission_file_sha = (
        _sha_path(mission_file) if mission_file and mission_file.is_file() else None
    )
    mission_bound_path = receipt.get("mission_path")
    mission_bound_file = _local_receipt_mission_path(mission_bound_path, root)
    mission_bound_file_sha = (
        _sha_path(mission_bound_file) if mission_bound_file else None
    )
    budget = receipt.get("execution_budget")
    if not all(
        (
            receipt.get("status") == "OBSERVED",
            receipt.get("authority") == "none",
            receipt.get("local_execution_observed") is True,
            receipt.get("mission_id") == mission.get("id"),
            receipt.get("mission_sha256") == mission.get("mission_sha256"),
            receipt.get("mission_file_sha256") == mission_file_sha,
            receipt.get("mission_file_sha256") == mission_bound_file_sha,
            mission_bound_file == mission_file,
            receipt.get("criterion_id") == criterion_id,
            receipt.get("candidate_sha256") == candidate_sha,
            receipt.get("captures_same_candidate_and_mutation") is True,
            receipt.get("claim_boundary", "").startswith(
                "Explicit operator-invoked local process observation"
            ),
            _local_capture_budget_valid(budget),
        )
    ):
        raise ValueError("local observation identity or trust boundary mismatch")
    source_manifest = _candidate_manifest_for_local_capture(target)
    if source_manifest != _candidate_manifest_for_local_capture(control):
        raise ValueError("target and control source manifests differ")
    if any(source_manifest.get(path) != digest for path, digest in source_map.items()):
        raise ValueError("capture source manifest differs from candidate inputs")
    target_projection = project_local_production_mutation_v3_candidate(target)
    if target_projection.get("status") != "CANDIDATE":
        raise ValueError("target natural assertion is not observed")
    if not _validate_unaffected_control_capture(control, target, root):
        raise ValueError("unaffected control did not pass under the candidate mutation")
    if not all(
        _local_capture_current_source(item, root, source_manifest)
        for item in (target, control)
    ):
        raise ValueError(
            "capture no longer matches current source and runtime configuration"
        )
    mutation = target.get("production_mutation", {})
    selection = target.get("selection", {})
    if (
        selection.get("test_path") not in case.get("input_paths", [])
        or mutation.get("path") not in case.get("input_paths", [])
        or mutation.get("path") not in source_map
        or source_manifest.get(mutation.get("path")) != mutation.get("original_sha256")
    ):
        raise ValueError("target test or production source is not bound to this case")
    if receipt.get("source_manifest_sha256") != target.get("source_manifest_sha256"):
        raise ValueError("receipt source manifest binding differs")


def _local_receipt_mission_path(value, root):
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        return None
    try:
        workspace = Path(root).resolve()
        candidate = (workspace / value).resolve(strict=True)
        candidate.relative_to(workspace)
        return candidate if candidate.is_file() else None
    except (OSError, RuntimeError, ValueError):
        return None


def _local_capture_budget_valid(value):
    if not isinstance(value, dict) or set(value) != {
        "overall_timeout_seconds",
        "target_child_timeout_seconds",
        "control_child_timeout_seconds",
        "maximum_child_processes",
    }:
        return False
    overall = value.get("overall_timeout_seconds")
    target, control = (
        value.get("target_child_timeout_seconds"),
        value.get("control_child_timeout_seconds"),
    )
    return (
        all(type(item) is int for item in (overall, target, control))
        and 1 <= target <= 300
        and 1 <= control <= 300
        and max(target, control) <= overall <= 1200
        and value.get("maximum_child_processes") == 4
    )


def _candidate_manifest_for_local_capture(capture):
    from .runtime_audit_runner import _candidate_manifest

    return _candidate_manifest(capture)


def _daily_oracle_observation(
    evidence: Any,
    case: dict[str, Any],
    source_map: dict[str, str],
    root: Path,
    gaps: list[str],
    cache: dict[tuple[str, str, str, str], dict[str, Any] | None],
) -> tuple[str | None, list[Path]]:
    fields = {
        "kind",
        "path",
        "sha256",
        "trust_root_path",
        "trust_root_sha256",
        "environment_sha256",
        "test_path",
        "test_line",
        "test_symbol",
        "oracle_case_id",
    }
    if not isinstance(evidence, dict) or set(evidence) != fields:
        gaps.append("execution_evidence_unsupported")
        return None, []
    receipt_path = _daily_local_evidence_path(
        evidence.get("path"), evidence.get("sha256"), root, gaps, "oracle_receipt"
    )
    trust_path = _daily_local_evidence_path(
        evidence.get("trust_root_path"),
        evidence.get("trust_root_sha256"),
        root,
        gaps,
        "oracle_trust_root",
    )
    if receipt_path is None or trust_path is None:
        return None, [path for path in (receipt_path, trust_path) if path is not None]
    environment_sha = evidence.get("environment_sha256")
    if not _valid_sha256(environment_sha):
        gaps.append("execution_environment_pin_invalid")
        return None, [receipt_path, trust_path]
    source_rows = [
        {"path": path, "sha256": digest} for path, digest in sorted(source_map.items())
    ]
    source_sha = _sha_bytes(_canonical(source_rows))
    cache_key = (
        str(receipt_path),
        str(trust_path),
        evidence["trust_root_sha256"],
        environment_sha,
    )
    if cache_key not in cache:
        try:
            from .runtime_attestation import (
                TEST_ORACLE_VERIFICATION_SCHEMA_V3,
                verify_signed_test_oracles,
            )

            verified = verify_signed_test_oracles(
                receipt_path,
                trust_path,
                trust_root_sha256=evidence["trust_root_sha256"],
                source_manifest_sha256=source_sha,
                environment_sha256=environment_sha,
            )
            cache[cache_key] = (
                verified
                if verified.get("schema") == TEST_ORACLE_VERIFICATION_SCHEMA_V3
                and verified.get("source_manifest_sha256") == source_sha
                and verified.get("environment_sha256") == environment_sha
                else None
            )
            if cache[cache_key] is None:
                gaps.append("execution_oracle_v3_required")
        except (OSError, TypeError, ValueError, KeyError, RuntimeError):
            cache[cache_key] = None
            gaps.append("execution_oracle_invalid_or_stale")
    verified = cache[cache_key]
    if verified is None:
        if "execution_oracle_invalid_or_stale" not in gaps:
            gaps.append("execution_oracle_invalid_or_stale")
        return None, [receipt_path, trust_path]
    row = _daily_oracle_case_row(evidence, verified, case, source_map, gaps)
    if row is None:
        return None, [receipt_path, trust_path]
    return "baseline_assertion_pass_mutant_assertion_fail", [
        receipt_path,
        trust_path,
    ]


def _daily_local_evidence_path(
    value: Any,
    digest: Any,
    root: Path,
    gaps: list[str],
    label: str,
) -> Path | None:
    if not isinstance(value, str) or not value.strip() or not _valid_sha256(digest):
        gaps.append(label + "_missing_or_malformed")
        return None
    supplied = Path(value)
    candidate = supplied if supplied.is_absolute() else Path(root).resolve() / supplied
    try:
        path = candidate.resolve()
        path.relative_to(Path(root).resolve())
        if not path.is_file() or path.stat().st_size > MAX_DAILY_RECEIPT_BYTES:
            raise ValueError("evidence is missing or oversized")
        if _sha_path(path) != digest:
            raise ValueError("evidence digest is stale")
    except (OSError, RuntimeError, ValueError):
        gaps.append(label + "_invalid_or_stale")
        return None
    return path


def _daily_oracle_case_row(
    evidence: dict[str, Any],
    verified: dict[str, Any],
    case: dict[str, Any],
    source_map: dict[str, str],
    gaps: list[str],
) -> dict[str, Any] | None:
    test_path = evidence.get("test_path")
    line = evidence.get("test_line")
    symbol = evidence.get("test_symbol")
    oracle_case_id = evidence.get("oracle_case_id")
    rows = [
        row
        for row in verified.get("tests", [])
        if isinstance(row, dict)
        and (row.get("path"), row.get("line"), row.get("symbol"))
        == (test_path, line, symbol)
    ]
    if (
        not isinstance(test_path, str)
        or type(line) is not int
        or not isinstance(evidence.get("test_symbol"), str)
        or not isinstance(oracle_case_id, str)
        or len(rows) != 1
    ):
        gaps.append("execution_oracle_test_identity_unmatched")
        return None
    row = rows[0]
    baseline, mutation = row.get("baseline"), row.get("mutation")
    if not isinstance(baseline, dict) or not isinstance(mutation, dict):
        gaps.append("execution_oracle_case_missing")
        return None
    catalogs = [baseline.get("collection_catalog"), mutation.get("collection_catalog")]
    source_paths = _daily_oracle_catalog_sources(catalogs, source_map)
    if source_paths is None or not _daily_oracle_run_matches(
        row, baseline, mutation, test_path, oracle_case_id, source_map, catalogs
    ):
        gaps.append("execution_oracle_sources_or_case_unbound")
        return None
    source_paths.update({test_path, mutation.get("source_path")})
    input_paths = case.get("input_paths")
    if not isinstance(input_paths, list) or not source_paths <= set(input_paths):
        gaps.append("execution_oracle_inputs_not_bound_to_case")
        return None
    return row


def _daily_oracle_run_matches(
    row, baseline, mutation, test_path, case_id, source_map, catalogs
):
    return (
        baseline.get("status") == "PASS"
        and mutation.get("status") == "FAIL"
        and baseline.get("phase") == "call"
        and mutation.get("phase") == "call"
        and baseline.get("setup_status") == "PASS"
        and mutation.get("setup_status") == "PASS"
        and baseline.get("teardown_status") == "PASS"
        and mutation.get("teardown_status") == "PASS"
        and source_map.get(test_path) == row.get("test_sha256")
        and source_map.get(mutation.get("source_path")) == mutation.get("source_sha256")
        and case_id in baseline.get("case_ids", [])
        and case_id in mutation.get("case_ids", [])
        and mutation.get("failure_kind") == "assertion"
        and all(isinstance(item, dict) for item in catalogs)
        and _daily_oracle_assertions_match(baseline, mutation, case_id)
    )


def _daily_oracle_catalog_sources(catalogs, source_map):
    source_paths = set()
    for catalog in catalogs:
        if not isinstance(catalog, dict):
            return None
        config = catalog.get("config_manifest")
        if not isinstance(config, list):
            return None
        if catalog.get("config_identity") != (
            "manifest" if config else "pytest-default"
        ):
            return None
        for item in config:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                return None
            path, digest = item["path"], item.get("sha256")
            if source_map.get(path) != digest:
                return None
            source_paths.add(path)
    return source_paths


def _daily_oracle_assertions_match(
    baseline: dict[str, Any], mutation: dict[str, Any], case_id: str
) -> bool:
    baseline_rows = baseline.get("assertion_observations")
    mutation_rows = mutation.get("assertion_observations")
    return (
        isinstance(baseline_rows, list)
        and isinstance(mutation_rows, list)
        and any(
            isinstance(row, dict)
            and row.get("case_id") == case_id
            and row.get("outcome") == "PASS"
            and row.get("failure_visible") is False
            for row in baseline_rows
        )
        and any(
            isinstance(row, dict)
            and row.get("case_id") == case_id
            and row.get("outcome") == "FAIL"
            and row.get("failure_visible") is True
            for row in mutation_rows
        )
    )


def _daily_e2e_receipt(
    evidence: dict[str, Any], root: Path, gaps: list[str]
) -> tuple[dict[str, Any] | None, Path | None]:
    path_text = evidence.get("path")
    if not isinstance(path_text, str) or not path_text.strip():
        gaps.append("execution_evidence_path_missing")
        return None, None
    path = Path(path_text)
    path = path if path.is_absolute() else Path(root).resolve() / path
    try:
        path = path.resolve()
        path.relative_to(Path(root).resolve())
    except (OSError, RuntimeError, ValueError):
        gaps.append("execution_evidence_outside_root")
        return None, None
    if not path.is_file() or not _valid_sha256(evidence.get("sha256")):
        gaps.append("execution_evidence_missing_or_malformed")
        return None, None
    if path.stat().st_size > MAX_DAILY_RECEIPT_BYTES:
        gaps.append("execution_evidence_size_limit")
        return None, path
    if _sha_path(path) != evidence["sha256"]:
        gaps.append("execution_evidence_stale")
        return None, None
    try:
        receipt = validate_e2e_proof_receipt(_load_json(path))
    except (ValueError, KeyError, TypeError, OSError, RuntimeError):
        gaps.append("execution_evidence_invalid")
        return None, None
    return receipt, path


def _daily_e2e_command_outcome(
    receipt: dict[str, Any], polarity: str, gaps: list[str]
) -> str | None:
    commands = receipt.get("commands")
    command = commands.get(polarity) if isinstance(commands, dict) else None
    if not isinstance(command, dict) or command.get("status") != "completed":
        gaps.append("execution_infrastructure_failure")
        return None
    exit_code = command.get("exit_code")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        gaps.append("execution_infrastructure_failure")
        return None
    if receipt.get("ok") is not True or receipt.get("run_state") != "proof_pass":
        gaps.append("execution_receipt_not_green")
        return None
    return "exit_zero" if exit_code == 0 else "exit_nonzero"


def _daily_e2e_artifacts(
    receipt: dict[str, Any],
    source_map: dict[str, str],
    root: Path,
    gaps: list[str],
) -> None:
    for artifact in receipt.get("artifacts", []):
        if not isinstance(artifact, dict) or not isinstance(artifact.get("path"), str):
            gaps.append("execution_artifact_manifest_malformed")
            continue
        try:
            artifact_path = (Path(root).resolve() / artifact["path"]).resolve()
            artifact_path.relative_to(Path(root).resolve())
        except (OSError, RuntimeError, ValueError):
            gaps.append("execution_artifact_outside_root")
            continue
        if (
            not artifact_path.is_file()
            or not _valid_sha256(artifact.get("sha256"))
            or artifact_path.stat().st_size > MAX_DAILY_SOURCE_BYTES
            or _sha_path(artifact_path) != artifact["sha256"]
        ):
            gaps.append("execution_artifact_stale")
    source_artifacts = {
        artifact.get("path"): artifact.get("sha256")
        for artifact in receipt.get("artifacts", [])
        if isinstance(artifact, dict) and isinstance(artifact.get("path"), str)
    }
    if any(
        source_artifacts.get(source) != digest for source, digest in source_map.items()
    ):
        gaps.append("execution_candidate_source_binding_missing")
