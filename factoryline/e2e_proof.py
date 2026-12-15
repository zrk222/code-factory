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

import ast
import copy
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
    from concurrent.futures import ThreadPoolExecutor

    workspace = Path(root).resolve()
    manifest = validate_e2e_proof_manifest(workspace, manifest_path)
    cwd = _workspace_path(
        workspace, manifest["working_directory"], "working_directory", directory=True
    )
    if parallel and not manifest["artifact_paths"]:
        with ThreadPoolExecutor(max_workers=2) as pool:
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
    from . import compat_sha

    return compat_sha(
        [
            {"path": name, "sha256": _sha_bytes(data)}
            for name, data in sorted(files.items())
        ]
    )


def native_snapshot_sha256(root: Path, snapshot_paths=None) -> str:
    """Recompute the reviewed project input binding without executing its code."""
    from . import compat_sha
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
    import concurrent.futures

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
    import os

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
    import os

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
    import os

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
    import concurrent.futures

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
    import os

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
    import os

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
    import os
    import stat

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
    import os

    with os.scandir(current) as children:
        for child in children:
            state["entries"] += 1
            if state["entries"] > MAX_MAVEN_REPOSITORY_ENTRIES:
                raise ValueError("Maven cache exceeds the entry isolated-copy limit")
            _maven_posix_copy_entry(current, child.name, relative, state, pool)
    if _maven_entry_identity(os.fstat(current)) != expected:
        raise ValueError("Maven cache directory changed during isolated copy")


def _maven_posix_verify_directories(root, state):
    import os

    for relative, expected in state["identities"].items():
        current = _maven_posix_open_directory(root, relative, state["identities"])
        try:
            if _maven_entry_identity(os.fstat(current)) != expected:
                raise ValueError("Maven cache directory changed during isolated copy")
        finally:
            os.close(current)


def _maven_posix_repository(source, destination):
    import concurrent.futures
    import os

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
    import os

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
    import shutil

    # A rustup shim cannot find the user's installation under the trial home.
    rustup = Path(tool).with_name("rustup" + Path(tool).suffix)
    if not rustup.is_file():
        rustc = shutil.which("rustc")
        if not rustc:
            raise ValueError("rustc unavailable")
        return tool, Path(rustc).resolve()
    from tempfile import TemporaryDirectory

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
    import os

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
    import shutil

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
    import os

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
    import shutil
    import time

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
    from concurrent.futures import ThreadPoolExecutor
    from tempfile import TemporaryDirectory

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
                with ThreadPoolExecutor(max_workers=2) as pool:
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
    from . import compat_sha
    from .contract import write_atomic_json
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


def first_proof_mutation_sites(func: Any) -> list[dict[str, Any]]:
    """Mutable sites in one function: walk index, kind and absolute line number."""
    flips = _first_proof_flip_ops()
    sites = []
    for index, node in enumerate(ast.walk(func)):
        kind = _first_proof_site_kind(node, flips)
        if kind is not None:
            sites.append({"index": index, "kind": kind, "line": node.lineno})
    sites.sort(key=lambda site: (site["kind"], site["line"], site["index"]))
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
    sites = first_proof_mutation_sites(func)
    return (func, sites) if sites else None


def _first_proof_copy_one(
    src_file: Path, dst_file: Path, total: int, *, hardlink: bool, max_bytes: int
) -> int:
    import shutil

    if src_file.is_symlink():
        if dst_file.exists() or dst_file.is_symlink():
            dst_file.unlink()
        os.symlink(os.readlink(src_file), dst_file)
        return total
    try:
        st = src_file.stat()
    except OSError:
        return total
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
    dest.mkdir(parents=True, exist_ok=True)
    root = root.resolve()
    skip = {
        os.path.normcase(str(p.resolve())) for p in (dest, exclude) if p is not None
    }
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
            if not name.endswith(".pyc"):
                total = _first_proof_copy_one(
                    Path(current) / name,
                    target_dir / name,
                    total,
                    hardlink=hardlink,
                    max_bytes=max_bytes,
                )
