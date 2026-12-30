"""Content-addressed, fail-closed reuse for read-only proof gates."""

from __future__ import annotations

from . import canonical_ascii_json_compat_bytes as _canonical

from datetime import datetime, timezone
import ast
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
from collections import defaultdict, deque
import re
import shutil
import stat
import tempfile
import time
from typing import Any, Iterable

from .service_boundaries import _db_adapter_owners, _db_adapter_sources
from .run_metrics import _atomic_json
from .savings import record_savings_pair
from . import sha256_hex as _sha_bytes
from . import CodedError, PrefixedCodedError, fast_ast_nodes
from .runtime_audit_common import (
    canonical_bytes,
    exact_keys,
    reject_secret_material,
    require_str,
    require_unique_strings,
)


REQUEST_SCHEMA = "factory.proof-request.v1"
RECEIPT_SCHEMA = "factory.proof-receipt.v1"
PLAN_SCHEMA = "factory.proof-plan.v1"
READ_CHUNK_BYTES = 1_048_576
PAIR_NONCE_MODULUS = 1_000_000_000
SNAPSHOT_CACHE_ENTRY_LIMIT = 512


def _safe_input(name):
    return (
        isinstance(name, str)
        and name.isprintable()
        and not any(part in {"", ".", ".."} for part in name.split("/"))
        and ":" not in name
        and "\\" not in name
    )


def _db_stage_paths(names):
    folded = set(map(str.casefold, names))
    if sum(map(len, names)) > 23_000 or len(folded) != len(names):
        raise ValueError("Duplicate database migration path")
    for name in names:
        if not (
            _safe_input(name)
            and name.lower().endswith(".sql")
            and all(
                re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", p) and not p.endswith(".")
                for p in name.split("/")
            )
            and not any(PureWindowsPath(part).is_reserved() for part in name.split("/"))
        ):
            raise ValueError("Unsafe database migration path")
    return names


def _db_adapter_support(paths):
    """Return only reviewed provider paths required by these exact consumers."""
    groups = _db_adapter_owners()
    owners = {module: name for name, modules in groups.items() for module in modules}
    owners.update(
        {
            "factoryline.meta_connector_api": "connector",
            "tests.test_hosted_postgres": "hosted",
            "tests.test_commercial_packaging": "billing",
        }
    )
    consumers = {
        module.replace(".", "/") + ".py": key for module, key in owners.items()
    }
    required = {
        provider.replace(".", "/") + ".py"
        for path in paths
        if path in consumers
        for provider in groups[consumers[path]]
    }
    return sorted(required.difference(paths))


def _db_adapter_rows(root, commits, names, load_rows):
    """Withhold off-diff providers if the same Git snapshot shadows a binding."""

    providers = _db_adapter_support(names)
    rows = load_rows(root, commits, providers)
    if not rows:
        return []
    shadows = {"psycopg.py", "psycopg/__init__.py", "sqlite3.py", "sqlite3/__init__.py"}
    for module in _db_adapter_sources():
        base = module.replace(".", "/")
        if base + ".py" in names or base + ".py" in providers:
            shadows.add(base + "/__init__.py")
    return [] if load_rows(root, commits, sorted(shadows - names)) else rows


class ProofReuseError(CodedError):
    """A typed unsafe or invalid proof-reuse request."""


def _identity_from_stat(value: os.stat_result) -> dict[str, int]:
    """Return the portable regular-file identity used by proof receipts."""
    return {
        "device": int(value.st_dev),
        "inode": int(value.st_ino),
        "size": int(value.st_size),
        "mtime_ns": int(value.st_mtime_ns),
    }


def _path_has_symlink(root: Path, raw: str) -> bool:
    """Return whether a workspace-relative path traverses a symlink."""
    root = Path(root).resolve()
    supplied = Path(raw)
    lexical = Path(
        os.path.abspath(
            os.fspath(supplied if supplied.is_absolute() else root / supplied)
        )
    )
    try:
        relative = lexical.relative_to(root)
    except ValueError:
        return False
    current = root
    for part in relative.parts:
        current /= part
        if current.is_symlink():
            return True
    return False


def _stable_file_read(path: Path, *, label: str) -> tuple[dict[str, int], str]:
    """Read and hash one regular file while proving its identity stayed stable."""
    candidate = Path(path)
    try:
        link_stat = candidate.lstat()
    except FileNotFoundError as error:
        raise ProofReuseError(
            "PROOF_INPUT_MISSING", f"{label} path is not a regular file: {candidate}"
        ) from error
    except OSError as error:
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED", f"{label} identity could not be read: {error}"
        ) from error
    if stat.S_ISLNK(link_stat.st_mode):
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED", f"{label} path became a symlink: {candidate}"
        )
    if not stat.S_ISREG(link_stat.st_mode):
        raise ProofReuseError(
            "PROOF_INPUT_MISSING", f"{label} path is not a regular file: {candidate}"
        )
    before = _identity_from_stat(link_stat)
    closed, digest = _read_open_file(candidate, before, label)
    _verify_file_after_read(candidate, before, closed, label)
    return before, digest


def _read_open_file(
    candidate: Path, before: dict[str, int], label: str
) -> tuple[dict[str, int], str]:
    digest = hashlib.sha256()
    try:
        with candidate.open("rb") as handle:
            opened = _identity_from_stat(os.fstat(handle.fileno()))
            if opened != before:
                raise ProofReuseError(
                    "PROOF_REUSE_BLOCKED",
                    f"{label} file identity changed while opening: {candidate}",
                )
            while True:
                chunk = handle.read(READ_CHUNK_BYTES)
                if not chunk:
                    break
                digest.update(chunk)
            closed = _identity_from_stat(os.fstat(handle.fileno()))
    except ProofReuseError:
        raise
    except FileNotFoundError as error:
        raise ProofReuseError(
            "PROOF_INPUT_MISSING", f"{label} path disappeared during read: {candidate}"
        ) from error
    except OSError as error:
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED", f"{label} could not be read stably: {error}"
        ) from error
    return closed, digest.hexdigest()


def _verify_file_after_read(
    candidate: Path, before: dict[str, int], closed: dict[str, int], label: str
) -> None:
    if closed != before:
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED",
            f"{label} file was replaced or truncated during read: {candidate}",
        )
    try:
        after_stat = candidate.lstat()
    except OSError as error:
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED", f"{label} path changed after read: {candidate}"
        ) from error
    if stat.S_ISLNK(after_stat.st_mode):
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED",
            f"{label} path became a symlink after read: {candidate}",
        )
    after = _identity_from_stat(after_stat)
    if after != before:
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED",
            f"{label} file identity changed during read: {candidate}",
        )


def _sha_file(path: Path) -> str:
    """Return a stable digest for one regular file."""
    return _stable_file_read(Path(path), label="file")[1]


def _normalized_mapping(value: object, label: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ProofReuseError("PROOF_IDENTITY_INVALID", f"{label} must be an object")
    result = {}
    for key, item in sorted(value.items()):
        if (
            not isinstance(key, str)
            or not key.strip()
            or not isinstance(item, (str, int, float, bool))
        ):
            raise ProofReuseError(
                "PROOF_IDENTITY_INVALID", f"{label} entries must be scalar and named"
            )
        result[key.strip()] = str(item)
    return result


def _relative_file(
    root: Path,
    raw: str,
    label: str,
    *,
    require_file: bool = True,
) -> tuple[str, Path]:
    if not isinstance(raw, str) or not raw.strip():
        raise ProofReuseError(
            "PROOF_INPUT_INVALID", f"{label} path must be a non-empty string"
        )
    root = Path(root).resolve()
    candidate = (
        (root / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
    )
    try:
        relative = candidate.relative_to(root)
    except ValueError as error:
        raise ProofReuseError(
            "PROOF_PATH_ESCAPE", f"{label} path escapes the workspace"
        ) from error
    if candidate.exists() and not candidate.is_file():
        raise ProofReuseError(
            "PROOF_INPUT_MISSING",
            f"{label} path is not a regular file: {relative.as_posix()}",
        )
    if require_file and not candidate.is_file():
        raise ProofReuseError(
            "PROOF_INPUT_MISSING",
            f"{label} path is not a regular file: {relative.as_posix()}",
        )
    return relative.as_posix(), candidate


def _snapshot(
    root: Path,
    paths: object,
    label: str,
    *,
    cache: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(paths, list) or not paths:
        raise ProofReuseError(
            "PROOF_INPUT_INVALID", f"{label} must contain at least one file"
        )
    seen = set()
    rows = []
    for raw in paths:
        if _path_has_symlink(Path(root), raw):
            raise ProofReuseError(
                "PROOF_REUSE_BLOCKED", f"{label} path traverses a symlink: {raw}"
            )
        relative, candidate = _relative_file(root, raw, label)
        if relative in seen:
            continue
        seen.add(relative)
        key = (label, relative)
        row = cache.get(key) if cache is not None else None
        if row is None:
            identity, digest = _stable_file_read(candidate, label=label)
            row = {"path": relative, "sha256": digest, "identity": identity}
            if cache is not None and len(cache) < SNAPSHOT_CACHE_ENTRY_LIMIT:
                cache[key] = row
        rows.append(dict(row))
    return sorted(rows, key=lambda item: item["path"])


def _command_digest(command: object) -> str:
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(item, str) and item for item in command)
    ):
        raise ProofReuseError(
            "PROOF_COMMAND_INVALID", "command must be a non-empty argv string array"
        )
    return _sha_bytes(_canonical(command))


def _absent_input(root: Path, raw: str) -> dict[str, Any]:
    if _path_has_symlink(root, raw):
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED", f"absent input traverses a symlink: {raw}"
        )
    relative, candidate = _relative_file(root, raw, "absent input", require_file=False)
    try:
        candidate.lstat()
    except FileNotFoundError:
        return {"path": relative, "absent": True}
    except OSError as error:
        raise ProofReuseError(
            "PROOF_REUSE_BLOCKED", f"cannot verify absent input: {relative}"
        ) from error
    raise ProofReuseError(
        "PROOF_REUSE_BLOCKED", f"expected input to be absent: {relative}"
    )


def _proof_inputs(
    root: Path,
    gate: dict[str, Any],
    cache: dict[tuple[str, str], dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    present = _snapshot(root, gate.get("inputs"), "inputs", cache=cache)
    absent = gate.get("absent_inputs", [])
    if not isinstance(absent, list) or not all(
        isinstance(path, str) and path.strip() for path in absent
    ):
        raise ProofReuseError(
            "PROOF_INPUT_INVALID", "absent_inputs must be a list of paths"
        )
    absent_rows = [_absent_input(root, path) for path in absent]
    rows = present + absent_rows
    if len({row["path"] for row in rows}) != len(rows):
        raise ProofReuseError(
            "PROOF_INPUT_INVALID", "absent input declarations must be unique"
        )
    return sorted(rows, key=lambda row: row["path"])


def _proof_key(facts: dict[str, Any]) -> str:
    # Older harness keys cannot distinguish direct observations from historic heal imports.
    if str(facts.get("gate", "")).startswith("harness:"):
        return _sha_bytes(_canonical(["harness-observation-v2", facts]))
    return _sha_bytes(_canonical(facts))


def proof_facts(
    root: Path,
    gate: dict[str, Any],
) -> dict[str, Any]:
    """Return canonical proof facts without retaining raw command text."""
    return _proof_facts(Path(root), gate)


def _proof_facts(
    root: Path,
    gate: dict[str, Any],
    *,
    snapshot_cache: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build proof facts, optionally reusing an invocation-local input snapshot."""
    if not isinstance(gate, dict):
        raise ProofReuseError("PROOF_GATE_INVALID", "gate must be an object")
    name = gate.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 120:
        raise ProofReuseError(
            "PROOF_GATE_INVALID", "gate name must contain 1 to 120 characters"
        )
    return {
        "schema": RECEIPT_SCHEMA,
        "gate": name.strip(),
        "command_sha256": _command_digest(gate.get("command")),
        "inputs": _proof_inputs(Path(root), gate, snapshot_cache),
        "toolchain": _normalized_mapping(gate.get("toolchain"), "toolchain"),
        "environment": _normalized_mapping(gate.get("environment"), "environment"),
    }


def proof_key(root: Path, gate: dict[str, Any]) -> str:
    """Compute the content-addressed key for a proof gate."""
    return _proof_key(proof_facts(root, gate))


def _proof_directory(root: Path) -> Path:
    return Path(root).resolve() / ".factory" / "proofs"


def _plan_directory(root: Path) -> Path:
    return Path(root).resolve() / ".factory" / "proof-plans"


def _validate_record_observation(
    gate: dict[str, Any], elapsed_ms: int, tokens: int | None, status: str
) -> None:
    if gate.get("read_only") is not True:
        raise ProofReuseError(
            "PROOF_SIDE_EFFECT_REUSE_REFUSED",
            "only explicitly read-only gates can be recorded for reuse",
        )
    if (
        not isinstance(elapsed_ms, int)
        or isinstance(elapsed_ms, bool)
        or elapsed_ms <= 0
    ):
        raise ProofReuseError(
            "PROOF_ELAPSED_INVALID", "elapsed_ms must be a positive integer"
        )
    if tokens is not None and (
        not isinstance(tokens, int) or isinstance(tokens, bool) or tokens < 0
    ):
        raise ProofReuseError(
            "PROOF_TOKENS_INVALID", "tokens must be a non-negative integer or null"
        )
    if status != "green":
        raise ProofReuseError(
            "PROOF_STATUS_NOT_GREEN", "only green proofs can be reused"
        )


def _authority() -> dict[str, bool]:
    return {
        "validation_reuse": True,
        "publish": False,
        "deploy": False,
        "sign": False,
        "approve": False,
        "external_message": False,
    }


def record_proof(
    root: Path,
    gate: dict[str, Any],
    *,
    elapsed_ms: int,
    tokens: int | None = None,
    status: str = "green",
    replace: bool = False,
) -> dict[str, Any]:
    """Record one completed, read-only proof observation."""
    _validate_record_observation(gate, elapsed_ms, tokens, status)
    facts = proof_facts(Path(root), gate)
    outputs = _snapshot(Path(root), gate.get("outputs"), "outputs")
    key = _proof_key(facts)
    core = {
        "schema": RECEIPT_SCHEMA,
        "marker": "PROOF_RECEIPT_ATOMIC",
        "markers": [
            "PROOF_KEY_CONTENT_ADDRESSED",
            "PROOF_RECEIPT_ATOMIC",
            "PROOF_PUBLICATION_AUTHORITY_UNCHANGED",
        ],
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "proof_key": key,
        "gate": facts["gate"],
        "command_sha256": facts["command_sha256"],
        "read_only": True,
        "status": "green",
        "inputs": facts["inputs"],
        "outputs": outputs,
        "toolchain": facts["toolchain"],
        "environment": facts["environment"],
        "baseline": {"elapsed_ms": elapsed_ms, "tokens": tokens},
        "authority": _authority(),
    }
    receipt = {**core, "receipt_sha256": _sha_bytes(_canonical(core))}
    destination = _proof_directory(Path(root)) / f"{key}.json"
    if destination.exists() and not replace:
        raise ProofReuseError(
            "PROOF_OVERWRITE_REFUSED", "proof receipt exists; pass replace explicitly"
        )
    _atomic_json(destination, receipt)
    return {**receipt, "receipt": str(destination)}


def _load_receipt(receipt_path: Path) -> tuple[dict[str, Any] | None, list[str]]:
    try:
        payload = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return None, [f"receipt unreadable: {error}"]
    return payload, []


class _ReceiptBatch:
    """Share reads inside one plan only. Rehash shared rows before returning it."""

    def __init__(self):
        self.index = 0
        self.files = {}

    def read(self, path, field, relative):
        key = field, relative
        if key in self.files:
            identity, digest, consumers = self.files[key]
            consumers.add(self.index)
            _verify_file_after_read(path, identity, identity, field)
            return identity, digest
        identity, digest = _stable_file_read(path, label=field)
        if len(self.files) < SNAPSHOT_CACHE_ENTRY_LIMIT:
            self.files[key] = identity, digest, {self.index}
        return identity, digest

    def recheck(self, root, items):
        for (field, relative), (identity, digest, consumers) in self.files.items():
            row = dict(path=relative, sha256=digest, identity=identity)
            try:
                if len(consumers) == 1:
                    _verify_file_after_read(root / relative, identity, identity, field)
                    continue
                changed = _verify_row(root, row, field)
            except (OSError, RuntimeError, ProofReuseError):
                changed = True
            if changed:
                for index in consumers:
                    _invalidate_shared_proof(items[index])


def _invalidate_shared_proof(item):
    if item["disposition"] == "REUSE":
        item.update(
            disposition="RUN", receipt_sha256=None, reason="shared artifact changed"
        )
        markers = set(item["markers"]) - {"PROOF_RECEIPT_REUSED"}
        item["markers"] = sorted(markers | {"PROOF_EXECUTION_REQUIRED"})


def _verify_rows(
    root: Path, payload: dict[str, Any], field: str, batch=None
) -> list[str]:
    rows = payload.get(field)
    if not isinstance(rows, list) or not rows:
        return [f"{field} are missing"]
    errors = []
    for row in rows:
        if not isinstance(row, dict):
            errors.append(f"{field}: artifact row must be an object")
            continue
        error = _verify_row(Path(root), row, field, batch)
        if error:
            errors.append(error)
    return errors


def _declared_output_paths(root: Path, paths: object) -> list[str]:
    """Validate and normalize a gate's literal output paths for receipt matching."""
    if not isinstance(paths, list) or not paths:
        raise ProofReuseError(
            "PROOF_INPUT_INVALID", "outputs must contain at least one file"
        )
    seen = set()
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            raise ProofReuseError(
                "PROOF_INPUT_INVALID", "outputs paths must be non-empty strings"
            )
        if _path_has_symlink(Path(root), raw):
            raise ProofReuseError(
                "PROOF_REUSE_BLOCKED", f"outputs path traverses a symlink: {raw}"
            )
        relative, _ = _relative_file(Path(root), raw, "outputs", require_file=False)
        seen.add(relative)
    return sorted(seen)


def _verify_row(root: Path, row: dict[str, Any], field: str, batch=None) -> str | None:
    if field == "inputs" and row.get("absent") is True:
        return _verify_absent_input(root, row)
    try:
        raw_path = row.get("path")
        if isinstance(raw_path, str) and _path_has_symlink(root, raw_path):
            raise ProofReuseError(
                "PROOF_REUSE_BLOCKED", f"{field} path traverses a symlink: {raw_path}"
            )
        relative, candidate = _relative_file(root, row.get("path"), field)
        expected_identity = row.get("identity")
        if not isinstance(expected_identity, dict):
            raise ProofReuseError(
                "PROOF_REUSE_BLOCKED", f"{field} identity is missing: {relative}"
            )
        identity, digest = (
            batch.read(candidate, field, relative)
            if batch is not None
            else _stable_file_read(candidate, label=field)
        )
        if identity != expected_identity:
            raise ProofReuseError(
                "PROOF_REUSE_BLOCKED", f"{field} file identity changed: {relative}"
            )
        if digest != row.get("sha256"):
            raise ProofReuseError(
                "PROOF_REUSE_BLOCKED", f"{field} digest changed: {relative}"
            )
    except ProofReuseError as error:
        if error.code == "PROOF_REUSE_BLOCKED":
            return f"PROOF_REUSE_BLOCKED: {error}"
        return f"{field}: {error}"
    except (TypeError, ValueError) as error:
        return f"{field}: {error}"
    if relative != row.get("path"):
        return f"{field} path mismatch: {relative}"
    return None


def _verify_absent_input(root: Path, row: dict[str, Any]) -> str | None:
    raw = row.get("path")
    if not isinstance(raw, str) or not raw.strip() or set(row) != {"path", "absent"}:
        return "inputs: invalid absent input record"
    try:
        if _absent_input(root, raw) != row:
            return "inputs: absent input path mismatch"
    except (ProofReuseError, OSError, RuntimeError, ValueError) as error:
        return f"inputs: {error}"
    return None


def _receipt_facts(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "gate": payload.get("gate"),
        "command_sha256": payload.get("command_sha256"),
        "inputs": payload.get("inputs"),
        "toolchain": payload.get("toolchain"),
        "environment": payload.get("environment"),
    }


def _verify_proof_receipt(
    root: Path,
    receipt_path: Path,
    *,
    expected_outputs: list[str] | None = None,
    batch=None,
) -> dict[str, Any]:
    """Verify receipt integrity and, when supplied, its output declaration."""
    payload, errors = _load_receipt(receipt_path)
    if payload is None:
        return {
            "valid": False,
            "errors": errors,
            "marker": "PROOF_INPUT_INTEGRITY_REQUIRED",
        }
    if payload.get("schema") != RECEIPT_SCHEMA:
        errors.append("unsupported receipt schema")
    core = {key: value for key, value in payload.items() if key != "receipt_sha256"}
    if _sha_bytes(_canonical(core)) != payload.get("receipt_sha256"):
        errors.append("receipt hash mismatch")
    if payload.get("read_only") is not True or payload.get("status") != "green":
        errors.append("receipt is not a green read-only proof")
    errors.extend(_verify_rows(Path(root), payload, "inputs", batch))
    errors.extend(_verify_rows(Path(root), payload, "outputs", batch))
    if expected_outputs is not None:
        rows = payload.get("outputs")
        receipt_outputs = (
            [row.get("path") for row in rows]
            if isinstance(rows, list) and all(isinstance(row, dict) for row in rows)
            else None
        )
        if (
            receipt_outputs is None
            or not all(isinstance(path, str) for path in receipt_outputs)
            or sorted(set(receipt_outputs)) != expected_outputs
        ):
            errors.append("outputs do not match current gate declaration")
    if _proof_key(_receipt_facts(payload)) != payload.get("proof_key"):
        errors.append("proof key mismatch")
    blocked = any(error.startswith("PROOF_REUSE_BLOCKED:") for error in errors)
    return {
        "schema": "factory.proof-verification.v1",
        "marker": "PROOF_REUSE_BLOCKED"
        if blocked
        else (
            "PROOF_RECEIPT_VERIFIED" if not errors else "PROOF_INPUT_INTEGRITY_REQUIRED"
        ),
        "valid": not errors,
        "blocked": blocked,
        "proof_key": payload.get("proof_key"),
        "receipt_sha256": payload.get("receipt_sha256"),
        "errors": errors,
    }


def verify_proof_receipt(root: Path, receipt_path: Path) -> dict[str, Any]:
    """Verify receipt integrity and all current input/output hashes."""
    return _verify_proof_receipt(Path(root), Path(receipt_path))


def _normalize_changed(paths: Iterable[str]) -> list[str]:
    """Normalize path segments without stripping leading dots from real names."""
    if isinstance(paths, str):
        paths = [paths]
    result = set()
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise ProofReuseError(
                "PROOF_PATH_INVALID", "Expected a relative changed path"
            )
        path = PureWindowsPath(raw)
        if path.anchor or not path.parts or ".." in path.parts:
            raise ProofReuseError("PROOF_PATH_INVALID", "Unsafe changed path")
        result.add(path.as_posix())
    return sorted(result)


def _relevant(gate, changes, inputs, outputs) -> bool | None:
    """A relevance filter may widen, but never hide, declared artifact scope."""
    relevant = gate.get("relevant_paths")
    if (
        not changes
        or gate.get("safe_to_skip") is not True
        or not isinstance(relevant, list)
    ):
        return None
    try:
        paths = _normalize_changed(relevant)
    except ProofReuseError:
        return None
    if not paths or any(re.search(r"[*?\[\]]", p) for p in paths):
        return None
    paths.extend(row["path"] for row in inputs)
    paths.extend(outputs)
    return any(_overlaps_change(changes, path) for path in paths)


def _reuse_savings(
    root: Path, receipt_path: Path, routing_elapsed_ms: int
) -> dict[str, Any] | None:
    payload = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    baseline = payload.get("baseline") or {}
    elapsed = baseline.get("elapsed_ms")
    if not isinstance(elapsed, int) or elapsed <= 0 or routing_elapsed_ms <= 0:
        return None
    baseline_tokens = baseline.get("tokens")
    # Routing does not observe model-token usage. Keep the paired observation
    # unknown even when the historical baseline contained a token count.
    observed_tokens = None
    pair_id = f"proof-{payload['proof_key']}-{time.time_ns() % PAIR_NONCE_MODULUS}"
    result = record_savings_pair(
        Path(root),
        pair_id,
        {"elapsed_ms": elapsed, "tokens": baseline_tokens},
        {"elapsed_ms": routing_elapsed_ms, "tokens": observed_tokens},
        equivalent_outcome=True,
        evidence=Path(receipt_path),
    )
    return {
        "marker": "PROOF_AUTO_SAVINGS_EXACT",
        "measurement_basis": "historical_baseline_estimate",
        "baseline_elapsed_ms": elapsed,
        "routing_elapsed_ms": routing_elapsed_ms,
        "paired_benchmark": False,
        "time_saved_ms": result["savings"]["time_saved_ms"],
        "tokens_saved": result["savings"]["tokens_saved"],
        "token_marker": "PROOF_TOKEN_SAVINGS_UNKNOWN"
        if result["savings"]["tokens_saved"] is None
        else "PROOF_TOKEN_SAVINGS_EXACT",
    }


def _route_gate(
    root: Path,
    gate: object,
    changes: dict,
    auto_savings: bool,
    *,
    snapshot_cache: dict[tuple[str, str], dict[str, Any]] | None = None,
    batch=None,
) -> dict[str, Any]:
    started = time.perf_counter_ns()
    name = gate.get("name") if isinstance(gate, dict) else None
    markers = ["PROOF_PLAN_DISPOSITION_EXACT", "PROOF_PUBLICATION_AUTHORITY_UNCHANGED"]
    item = {
        "gate": name if isinstance(name, str) else "invalid",
        "proof_key": None,
        "receipt_sha256": None,
        "savings": None,
    }
    if not isinstance(gate, dict) or gate.get("read_only") is not True:
        item.update(disposition="BLOCK", reason="gate is not explicitly read-only")
        markers.append("PROOF_SIDE_EFFECT_REUSE_REFUSED")
        return _finish_route(item, markers, started)
    try:
        facts = _proof_facts(root, gate, snapshot_cache=snapshot_cache)
        proof = _proof_key(facts)
        expected_outputs = _declared_output_paths(root, gate.get("outputs"))
    except ProofReuseError as error:
        item.update(disposition="BLOCK", reason=error.code)
        markers.append("PROOF_INPUT_INTEGRITY_REQUIRED")
        return _finish_route(item, markers, started)
    item["proof_key"] = proof
    relevance = _relevant(gate, changes, facts["inputs"], expected_outputs)
    if relevance is False:
        item.update(
            disposition="SKIP", reason="reviewed relevance matcher returned unaffected"
        )
        markers.append("PROOF_IRRELEVANT_CHANGE")
        return _finish_route(item, markers, started)
    return _route_receipt(
        root,
        proof,
        relevance,
        auto_savings,
        item,
        markers,
        started,
        expected_outputs=expected_outputs,
        batch=batch,
    )


def _route_receipt(
    root: Path,
    proof: str,
    relevance: bool | None,
    auto_savings: bool,
    item: dict[str, Any],
    markers: list[str],
    started: int,
    *,
    expected_outputs: list[str],
    batch=None,
) -> dict[str, Any]:
    receipt_path = _proof_directory(root) / f"{proof}.json"
    verification = (
        _verify_proof_receipt(
            root, receipt_path, expected_outputs=expected_outputs, batch=batch
        )
        if receipt_path.exists()
        else None
    )
    if not verification or not verification["valid"]:
        item.update(
            disposition="RUN",
            reason="no exact verified green receipt"
            if verification is None
            else "receipt verification failed",
        )
        markers.append("PROOF_EXECUTION_REQUIRED")
        if relevance is None:
            markers.append("PROOF_RELEVANCE_FAIL_CLOSED")
        return _finish_route(item, markers, started)
    item.update(
        disposition="REUSE",
        reason="exact green receipt verified",
        receipt_sha256=verification["receipt_sha256"],
    )
    markers.append("PROOF_RECEIPT_REUSED")
    routing_ms = max(1, (time.perf_counter_ns() - started) // 1_000_000)
    if auto_savings:
        item["savings"] = _reuse_savings(root, receipt_path, routing_ms)
        if item["savings"]:
            markers.extend([item["savings"]["marker"], item["savings"]["token_marker"]])
    return _finish_route(item, markers, started, routing_ms)


def _finish_route(
    item: dict[str, Any],
    markers: list[str],
    started: int,
    elapsed_ms: int | None = None,
) -> dict[str, Any]:
    item["routing_elapsed_ms"] = elapsed_ms or max(
        1, (time.perf_counter_ns() - started) // 1_000_000
    )
    item["markers"] = sorted(set(markers))
    return item


def _validated_gates(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(manifest, dict) or manifest.get("schema") != REQUEST_SCHEMA:
        raise ProofReuseError(
            "PROOF_MANIFEST_INVALID", f"manifest schema must be {REQUEST_SCHEMA}"
        )
    gates = manifest.get("gates")
    if not isinstance(gates, list) or not gates or len(gates) > 500:
        raise ProofReuseError(
            "PROOF_MANIFEST_INVALID", "manifest must contain 1 to 500 gates"
        )
    return gates


def plan_proofs(
    root: Path,
    manifest: dict[str, Any],
    *,
    changed_paths: Iterable[str] = (),
    auto_savings: bool = False,
    out: Path | None = None,
) -> dict[str, Any]:
    """Route every requested proof to RUN, REUSE, SKIP, or BLOCK."""
    plan = evaluate_proofs(
        root,
        manifest,
        changed_paths=changed_paths,
        auto_savings=auto_savings,
    )
    destination = (
        Path(out).resolve()
        if out
        else _plan_directory(Path(root)) / f"{plan['plan_sha256']}.json"
    )
    _atomic_json(destination, plan)
    return {**plan, "plan": str(destination)}


def _evaluate_gate_safely(
    root: Path,
    gate: object,
    changes: dict,
    auto_savings: bool,
    snapshot_cache: dict[tuple[str, str], dict[str, Any]],
    batch=None,
) -> dict[str, Any]:
    started = time.perf_counter_ns()
    try:
        return _route_gate(
            root,
            gate,
            changes,
            auto_savings,
            snapshot_cache=snapshot_cache,
            batch=batch,
        )
    except Exception as error:
        name = gate.get("name") if isinstance(gate, dict) else None
        item = {
            "gate": name if isinstance(name, str) else "invalid",
            "proof_key": None,
            "receipt_sha256": None,
            "savings": None,
            "disposition": "RUN",
            "reason": getattr(error, "code", "PROOF_EXECUTION_REQUIRED"),
        }
        return _finish_route(
            item,
            [
                "PROOF_EXECUTION_REQUIRED",
                "PROOF_PLAN_DISPOSITION_EXACT",
                "PROOF_PUBLICATION_AUTHORITY_UNCHANGED",
            ],
            started,
        )


def evaluate_proofs(
    root: Path,
    manifest: dict[str, Any],
    *,
    changed_paths: Iterable[str] = (),
    auto_savings: bool = False,
) -> dict[str, Any]:
    """Evaluate without saving the plan; auto_savings may save a separate pair."""
    from .ops_telemetry import _measure_phase

    with _measure_phase("proof_evaluation"):
        gates = _validated_gates(manifest)
        changed = _normalize_changed(changed_paths)
        changes = _changed_path_index(changed)
        root = Path(root).resolve()
        snapshot_cache: dict[tuple[str, str], dict[str, Any]] = {}
        # Auto-savings can persist a pair immediately and needs independent reads.
        batch = _ReceiptBatch() if not auto_savings and len(gates) > 1 else None
        items = []
        for index, gate in enumerate(gates):
            if batch is not None:
                batch.index = index
            items.append(
                _evaluate_gate_safely(
                    root, gate, changes, auto_savings, snapshot_cache, batch
                )
            )
        if batch is not None:
            batch.recheck(root, items)
        counts = {
            name: sum(item["disposition"] == name for item in items)
            for name in ("RUN", "REUSE", "SKIP", "BLOCK")
        }
        core = {
            "schema": PLAN_SCHEMA,
            "marker": "PROOF_PLAN_COMPACT",
            "markers": [
                "PROOF_PLAN_DISPOSITION_EXACT",
                "PROOF_PLAN_COMPACT",
                "PROOF_PUBLICATION_AUTHORITY_UNCHANGED",
                "RELEASE_023_SYNCHRONIZED",
            ],
            "manifest_sha256": _sha_bytes(_canonical(manifest)),
            "changed_paths_sha256": _sha_bytes(_canonical(changed)),
            "counts": counts,
            "items": items,
            "scope": [
                "The plan never executes gate commands.",
                "REUSE is limited to verified read-only validation receipts.",
                "Publication and other external side-effect authority are unchanged.",
            ],
        }
        plan_sha = _sha_bytes(_canonical(core))
        return {**core, "plan_sha256": plan_sha}


def load_manifest(path: Path) -> dict[str, Any]:
    """Load one proof-request JSON object and reject unreadable or non-object input."""
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProofReuseError("PROOF_MANIFEST_INVALID", str(error)) from error
    if not isinstance(payload, dict):
        raise ProofReuseError("PROOF_MANIFEST_INVALID", "manifest must be an object")
    return payload


def _copy_challenge_artifacts(
    root: Path, challenge_root: Path, payload: dict[str, Any]
) -> None:
    for field in ("inputs", "outputs"):
        for row in payload.get(field, []):
            if field == "inputs" and row.get("absent") is True:
                error = _verify_absent_input(root, row)
                if error:
                    raise ProofReuseError("PROOF_REUSE_BLOCKED", error)
                continue
            relative, source = _relative_file(root, row["path"], field)
            destination = challenge_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)


def _rebind_challenge_receipt(
    payload: dict[str, Any], challenge_root: Path
) -> dict[str, Any]:
    # The challenge copy has different filesystem identities. Rebind only
    # those identities while preserving the receipt's other signed facts.
    challenged = json.loads(json.dumps(payload))
    for field in ("inputs", "outputs"):
        for row in challenged.get(field, []):
            if field == "inputs" and row.get("absent") is True:
                continue
            copied = challenge_root / row["path"]
            identity, digest = _stable_file_read(copied, label=field)
            row["identity"] = identity
            row["sha256"] = digest
    challenged["proof_key"] = _proof_key(_receipt_facts(challenged))
    challenged_core = {
        key: value for key, value in challenged.items() if key != "receipt_sha256"
    }
    challenged["receipt_sha256"] = _sha_bytes(_canonical(challenged_core))
    return challenged


def _mutate_challenge(
    challenge_root: Path, receipt_path: Path, rows: list[Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    baseline = verify_proof_receipt(challenge_root, receipt_path)
    first_row = next(iter(rows))
    target = challenge_root / first_row["path"]
    target.parent.mkdir(parents=True, exist_ok=True)
    original = b"" if first_row.get("absent") is True else target.read_bytes()
    target.write_bytes(original + b"\nproof-mutation")
    mutated = verify_proof_receipt(challenge_root, receipt_path)
    return baseline, mutated


def challenge_proof_receipt(root: Path, receipt_path: Path) -> dict[str, Any]:
    """Prove one isolated input mutation invalidates the receipt."""
    payload = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    rows = payload.get("inputs") or []
    if not rows:
        raise ProofReuseError(
            "PROOF_INPUT_INVALID", "receipt has no challengeable input"
        )
    with tempfile.TemporaryDirectory() as temporary:
        challenge_root = Path(temporary)
        _copy_challenge_artifacts(Path(root), challenge_root, payload)
        challenged = _rebind_challenge_receipt(payload, challenge_root)
        challenged_receipt = challenge_root / "challenge-receipt.json"
        challenged_receipt.write_text(json.dumps(challenged), encoding="utf-8")
        baseline, mutated = _mutate_challenge(challenge_root, challenged_receipt, rows)
    passed = baseline["valid"] and not mutated["valid"]
    return {
        "schema": "factory.proof-challenge.v1",
        "marker": "PROOF_MUTATION_REJECTED" if passed else "HOLLOW_PROOF_REUSE",
        "passed": passed,
        "baseline_valid": baseline["valid"],
        "mutated_valid": mutated["valid"],
        "disposition_after_mutation": "RUN" if not mutated["valid"] else "REUSE",
        "mutation": (
            "restore one isolated absent input"
            if rows[0].get("absent") is True
            else "append bytes to one isolated declared input"
        ),
    }


HARNESS_HEAL_SCHEMAS = frozenset({"hsf.harness-heal.v1", "hsf.harness-heal.v2"})
HARNESS_RECEIPT_LIMIT = 1_048_576


def _load_heal_receipt(root: Path, heal_path: Path) -> tuple[str, dict[str, Any], str]:
    """Read one HSF heal receipt: workspace-contained, no symlinked ancestor, at most 1 MiB, known schema."""
    try:
        relative, path = _relative_file(Path(root), str(heal_path), "heal receipt")
        if (
            _path_has_symlink(Path(root).resolve(), str(heal_path))
            or path.stat().st_size > HARNESS_RECEIPT_LIMIT
        ):
            raise ProofReuseError(
                "PROOF_HARNESS_RECEIPT_INVALID",
                "heal receipt is linked or larger than 1 MiB",
            )
        raw = path.read_bytes()
        receipt = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, ProofReuseError) as error:
        raise ProofReuseError(
            "PROOF_HARNESS_RECEIPT_INVALID", f"heal receipt is unreadable: {error}"
        ) from error
    if (
        not isinstance(receipt, dict)
        or receipt.get("schema") not in HARNESS_HEAL_SCHEMAS
    ):
        raise ProofReuseError(
            "PROOF_HARNESS_RECEIPT_INVALID", "not an hsf.harness-heal.v1/v2 receipt"
        )
    if not isinstance(receipt.get("rounds"), list) or receipt.get("status") not in {
        "healthy",
        "unhealthy",
    }:
        raise ProofReuseError(
            "PROOF_HARNESS_RECEIPT_INVALID", "heal receipt lacks status or rounds"
        )
    return relative, receipt, hashlib.sha256(raw).hexdigest()


def _existing_heal_ingest(root: Path, feature: str, digest: str) -> str | None:
    for path in sorted(
        (Path(root) / "receipts").glob(f"hsf-{feature}-harness-heal-*.json")
    ):
        try:
            if (
                json.loads(path.read_text(encoding="utf-8"))["inputs"]["heal_receipt"][
                    "sha256"
                ]
                == digest
            ):
                return path.relative_to(Path(root)).as_posix()
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return None


def _validate_heal_destination(root: Path, name: object) -> None:
    if not isinstance(name, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name
    ):
        raise ProofReuseError(
            "PROOF_HARNESS_FEATURE_INVALID", "feature must be a safe identifier"
        )
    directory = root / "receipts"
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise ProofReuseError(
            "PROOF_PATH_ESCAPE", "cannot validate receipt directory"
        ) from error
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ProofReuseError(
            "PROOF_PATH_ESCAPE", "receipt directory must be a local directory"
        )


def ingest_harness_heal(
    root: Path, heal_path: Path, *, feature: str | None = None
) -> dict[str, Any]:
    """Import historical heal evidence. The supported schemas lack execution-time proof fingerprints."""
    from .contract import Receipt

    root = Path(root).resolve()
    relative, receipt, digest = _load_heal_receipt(root, heal_path)
    name = feature if feature is not None else receipt.get("harness", "harness")
    _validate_heal_destination(root, name)
    existing = _existing_heal_ingest(root, name, digest)
    if existing is not None:
        return {
            "schema": "factory.harness-ingest.v1",
            "receipt": existing,
            "proofs": [],
            "already_ingested": True,
        }
    healthy = receipt["status"] == "healthy"
    rounds = [
        {key: row.get(key) for key in ("round", "action", "guard_ok", "changed")}
        for row in receipt["rounds"]
        if isinstance(row, dict)
    ]
    written = Receipt(
        module="hsf",
        stage="harness-heal",
        feature=name,
        ok=healthy,
        inputs={"heal_receipt": {"path": relative, "sha256": digest}},
        outputs={
            "stop_reason": receipt.get("stop_reason"),
            "repair_attempts": receipt.get("repair_attempts"),
            "remaining_failures": receipt.get("remaining_failures"),
            "rounds": rounds,
            "kept_changes": receipt.get("kept_changes"),
            "authority": "none",
        },
        attribution=receipt.get("attribution")
        if isinstance(receipt.get("attribution"), dict)
        else None,
    ).write(root)
    return {
        "schema": "factory.harness-ingest.v1",
        "receipt": written.relative_to(root).as_posix(),
        "ok": healthy,
        "proofs": [],
        "already_ingested": False,
    }


# Read-only dependency planning shares the same proof evaluator as direct reuse.
SCHEDULE_SCHEMA = "factory.incremental-plan.v1"
ASSURANCE_LEVELS = ("supervised_local", "isolated_worker", "hardened_vm")


class SchedulerError(PrefixedCodedError):
    """Stable, fail-closed schedule manifest error."""


def _paths(
    value: object, field: str, *, minimum: int = 1, maximum: int = 500
) -> list[str]:
    try:
        paths = require_unique_strings(value, field, minimum=minimum, maximum=maximum)
    except Exception as exc:
        raise SchedulerError(
            getattr(exc, "code", "E_SCHEDULE_PATHS"), str(exc)
        ) from exc
    normalized = []
    for raw in paths:
        path = raw.replace("\\", "/").strip()
        windows_path = PureWindowsPath(path)
        parts = path.split("/")
        if (
            not path
            or "\x00" in path
            or windows_path.drive
            or windows_path.root
            or all(part in {"", "."} for part in parts)
            or any(part == ".." for part in parts)
        ):
            raise SchedulerError(
                "E_SCHEDULE_PATHS", f"{field} contains an unsafe path: {raw}"
            )
        normalized.append("/".join(part for part in parts if part not in {"", "."}))
    return sorted(set(normalized))


def paths_intersect(left: str, right: str) -> bool:
    """Conservatively match equal/ancestor paths across Windows and POSIX.

    Comparison is case-insensitive to avoid stale proof reuse when a manifest
    moves between case-sensitive and case-insensitive filesystems. This may
    rerun extra gates for case-distinct POSIX names, never skip them.
    """
    a = tuple(
        part.casefold()
        for part in left.replace("\\", "/").strip("/").split("/")
        if part and part != "."
    )
    b = tuple(
        part.casefold()
        for part in right.replace("\\", "/").strip("/").split("/")
        if part and part != "."
    )
    return bool(a and b) and (
        a == b
        or (len(a) < len(b) and b[: len(a)] == a)
        or (len(b) < len(a) and a[: len(b)] == b)
    )


def _validate_gate(gate: object, index: int, ids: set[str]) -> dict[str, Any]:
    value = _gate_object(gate, index)
    gate_id = _unique_gate_id(value, index, ids)
    dependencies = _gate_dependencies(value, gate_id)
    side_effects = _gate_side_effects(value, gate_id)
    proof = _gate_proof(value, gate_id)
    ids.add(gate_id)
    return {
        "id": gate_id,
        "depends_on": dependencies,
        "side_effects": side_effects,
        "proof": proof,
    }


def _gate_object(gate: object, index: int) -> dict[str, Any]:
    if not isinstance(gate, dict):
        raise SchedulerError("E_SCHEDULE_CONTRACT", f"gate {index} must be an object")
    try:
        exact_keys(gate, {"id", "depends_on", "side_effects", "proof"})
    except Exception as exc:
        raise SchedulerError("E_SCHEDULE_CONTRACT", f"gate {index}: {exc}") from exc
    return gate


def _unique_gate_id(gate: dict[str, Any], index: int, ids: set[str]) -> str:
    gate_id = require_str(gate.get("id"), f"gates[{index}].id", maximum=160)
    if gate_id in ids:
        raise SchedulerError("E_SCHEDULE_CONTRACT", f"duplicate gate id: {gate_id}")
    return gate_id


def _gate_dependencies(gate: dict[str, Any], gate_id: str) -> list[str]:
    deps = gate.get("depends_on")
    if (
        not isinstance(deps, list)
        or any(not isinstance(dep, str) or not dep.strip() for dep in deps)
        or len(deps) > 500
        or len(set(deps)) != len(deps)
    ):
        raise SchedulerError(
            "E_SCHEDULE_DEPENDENCY", f"{gate_id}.depends_on must be a unique list"
        )
    if gate_id in deps:
        raise SchedulerError("E_SCHEDULE_CYCLE", f"gate {gate_id} depends on itself")
    return sorted(deps)


def _gate_side_effects(gate: dict[str, Any], gate_id: str) -> bool:
    side_effects = gate.get("side_effects")
    if type(side_effects) is not bool:
        raise SchedulerError(
            "E_SCHEDULE_SIDE_EFFECTS", f"{gate_id}.side_effects must be boolean"
        )
    return side_effects


def _gate_proof(gate: dict[str, Any], gate_id: str) -> dict[str, Any] | None:
    proof = gate.get("proof")
    if proof is not None and not isinstance(proof, dict):
        raise SchedulerError(
            "E_SCHEDULE_PROOF", f"{gate_id}.proof must be an object or null"
        )
    return proof


def _validate_closure(value: object) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        raise SchedulerError(
            "E_SCHEDULE_CONTRACT", "dependency_closure must be an object"
        )
    normalized = {}
    for key, paths in value.items():
        if not isinstance(key, str) or not key.strip():
            raise SchedulerError(
                "E_SCHEDULE_CONTRACT", "dependency closure ids must be non-empty"
            )
        normalized[key] = _paths(paths, f"dependency_closure.{key}")
    return normalized


def validate_schedule_manifest(value: dict[str, Any]) -> dict[str, Any]:
    """Validate a bounded DAG and normalize all path and gate identifiers."""
    if not isinstance(value, dict):
        raise SchedulerError("E_SCHEDULE_CONTRACT", "manifest must be an object")
    reject_secret_material(value, path="schedule")
    try:
        exact_keys(
            value,
            {
                "schema",
                "plan_id",
                "assurance_level",
                "changed_paths",
                "dependency_closure",
                "gates",
            },
        )
    except Exception as exc:
        raise SchedulerError("E_SCHEDULE_CONTRACT", str(exc)) from exc
    if value.get("schema") != SCHEDULE_SCHEMA:
        raise SchedulerError("E_SCHEDULE_CONTRACT", f"schema must be {SCHEDULE_SCHEMA}")
    assurance = value.get("assurance_level")
    if assurance not in ASSURANCE_LEVELS:
        raise SchedulerError("E_SCHEDULE_ASSURANCE", "unsupported assurance level")
    gates = value.get("gates")
    if not isinstance(gates, list) or not 1 <= len(gates) <= 500:
        raise SchedulerError("E_SCHEDULE_CONTRACT", "gates must contain 1..500 entries")
    ids: set[str] = set()
    normalized_gates = [
        _validate_gate(gate, index, ids) for index, gate in enumerate(gates)
    ]
    unknown = sorted(
        {
            dep
            for gate in normalized_gates
            for dep in gate["depends_on"]
            if dep not in ids
        }
    )
    if unknown:
        raise SchedulerError(
            "E_SCHEDULE_DEPENDENCY", f"unknown dependencies: {unknown}"
        )
    return {
        "schema": SCHEDULE_SCHEMA,
        "plan_id": require_str(value.get("plan_id"), "plan_id", maximum=160),
        "assurance_level": assurance,
        "changed_paths": _paths(value.get("changed_paths"), "changed_paths"),
        "dependency_closure": _validate_closure(value.get("dependency_closure")),
        "gates": normalized_gates,
    }


def _topological(gates: list[dict[str, Any]]) -> list[str]:
    indegree = {gate["id"]: len(gate["depends_on"]) for gate in gates}
    dependents: dict[str, list[str]] = defaultdict(list)
    for gate in gates:
        for dep in gate["depends_on"]:
            dependents[dep].append(gate["id"])
    ready = deque(sorted(item for item, degree in indegree.items() if degree == 0))
    order = []
    while ready:
        current = ready.popleft()
        order.append(current)
        for child in sorted(dependents[current]):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)
    if len(order) != len(gates):
        raise SchedulerError("E_SCHEDULE_CYCLE", "dependency graph contains a cycle")
    return order


def _changed_path_index(paths: list[str]) -> dict:
    """Index validated paths by folded segments. Empty keys mark whole subtrees."""
    tree: dict = {}
    for path in paths:
        node = tree
        for part in path.casefold().split("/"):
            node = node.setdefault(part, {})
        node[""] = True
    return tree


def _overlaps_change(tree: dict, path: str) -> bool:
    """A terminal ancestor or a surviving prefix means the dependency changed."""
    for part in path.casefold().split("/"):
        if "" in tree:
            return True
        if part not in tree:
            return False
        tree = tree[part]
    return bool(tree)


def _schedule_reason(gate, closure, changes, assurance):
    if gate["side_effects"]:
        return "PROOF_SIDE_EFFECT_REUSE_REFUSED"
    if not closure:
        return "PROOF_RELEVANCE_FAIL_CLOSED"
    if any(_overlaps_change(changes, path) for path in closure):
        return "DEPENDENCY_CLOSURE_CHANGED"
    proof = gate.get("proof")
    if not proof:
        return "PROOF_EXECUTION_REQUIRED"
    if proof.get("assurance_level") not in (None, assurance):
        return "PROOF_ASSURANCE_MISMATCH"
    return None


def _schedule_items(root, contract, order, by_id):
    changes = _changed_path_index(contract["changed_paths"])
    items = {}
    pending = []
    for gate_id in order:
        gate = by_id[gate_id]
        closure = contract["dependency_closure"].get(gate_id, [])
        reason = _schedule_reason(gate, closure, changes, contract["assurance_level"])
        if reason is None:
            pending.append(gate_id)
        items[gate_id] = {
            "id": gate_id,
            "depends_on": gate["depends_on"],
            "dependency_paths": closure,
            "disposition": "BLOCK"
            if reason == "PROOF_SIDE_EFFECT_REUSE_REFUSED"
            else "RUN",
            "reason": reason,
            "proof": None,
        }
    if pending:
        batch = evaluate_proofs(
            root,
            {"schema": REQUEST_SCHEMA, "gates": [by_id[k]["proof"] for k in pending]},
            changed_paths=contract["changed_paths"],
        )
        for gate_id, row in zip(pending, batch["items"], strict=True):
            items[gate_id].update(
                disposition=row["disposition"],
                reason=row["reason"],
                proof={
                    "proof_key": row.get("proof_key"),
                    "receipt_sha256": row.get("receipt_sha256"),
                },
            )
    return items


def reconcile_schedule(plan, run_reason):
    """Apply upstream changes to topologically ordered rows after every refinement."""
    rows = plan["items"]
    by_id = {row["id"]: row for row in rows}
    for item in rows:
        states = {by_id[dep]["disposition"] for dep in item["depends_on"]}
        if "BLOCK" in states:
            item.update(
                disposition="BLOCK", reason="SCHEDULER_DEPENDENCY_BLOCKED", proof=None
            )
        elif "RUN" in states and item["disposition"] in {"REUSE", "SKIP"}:
            item.update(disposition="RUN", reason=run_reason, proof=None)
    plan["counts"] = {
        name: sum(row["disposition"] == name for row in rows)
        for name in ("RUN", "REUSE", "SKIP", "BLOCK")
    }
    plan["findings"] = {
        row["id"]: {"disposition": row["disposition"], "reason": row["reason"]}
        for row in rows
    }


def plan_incremental(
    root: Path, manifest: dict[str, Any], *, out: Path | None = None
) -> dict[str, Any]:
    """Produce a topological RUN/REUSE/SKIP/BLOCK plan without executing gates."""
    contract = validate_schedule_manifest(manifest)
    root = Path(root).resolve()
    order = _topological(contract["gates"])
    by_id = {gate["id"]: gate for gate in contract["gates"]}
    items = _schedule_items(root, contract, order, by_id)
    rows = [items[gate_id] for gate_id in order]
    core = {
        "schema": SCHEDULE_SCHEMA,
        "marker": "INCREMENTAL_PLAN_COMPACT",
        "plan_id": contract["plan_id"],
        "assurance_level": contract["assurance_level"],
        "changed_paths_sha256": hashlib.sha256(
            canonical_bytes(contract["changed_paths"])
        ).hexdigest(),
        "order": order,
        "items": rows,
        "obligations": order,
        "authority": "none",
        "release_approval": False,
        "claim_boundary": "Plans dependency-aware proof routing; never executes gates or grants publication authority.",
    }
    reconcile_schedule(core, "SCHEDULER_DEPENDENCY_RUN")
    result = {**core, "plan_sha256": hashlib.sha256(canonical_bytes(core)).hexdigest()}
    if out is not None:
        destination = Path(out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(canonical_bytes(result) + b"\n")
    return result


_SAFE_BODY_LIT_RE = re.compile(
    rb"(?i)(?:select|insert|update|delete|create|alter|drop|table|pragma|sqlite|postgres|http://|https://|secret|token|password|api[_-]?key|begin\s+private|\{|\})"
)


def _safe_print_arg(stmt, lines):
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return None
    call = stmt.value
    if not (
        isinstance(call.func, ast.Name)
        and call.func.id == "print"
        and not call.keywords
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Constant)
        and type(call.args[0].value) is str
    ):
        return None
    arg = call.args[0]
    if arg.lineno != arg.end_lineno:
        return None
    seg = lines[arg.lineno - 1][arg.col_offset : arg.end_col_offset]
    val_bytes = arg.value.encode("utf-8", "replace")
    return (
        None
        if _SAFE_BODY_LIT_RE.search(seg) or _SAFE_BODY_LIT_RE.search(val_bytes)
        else (arg.lineno, arg.col_offset, arg.end_col_offset, b'""')
    )


def _fn_body_stmts(fn):
    stack = list(fn.body)
    skip = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, skip):
            continue
        yield stmt
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list):
                stack.extend(sub)
        for handler in getattr(stmt, "handlers", ()) or ():
            stack.extend(handler.body)


def _body_literal_spans(tree, data):
    """Safe literal-only spans inside undecorated function bodies (non-return, non-SQL/secret)."""
    if (
        b"coding:" in data
        or b"coding=" in data
        or b"\r" in data.replace(b"\r\n", b"")
        or data.startswith(b"\xef\xbb\xbf")
    ):
        return []
    lines, spans = data.split(b"\n"), []
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            continue
        for stmt in _fn_body_stmts(fn):
            if isinstance(stmt, ast.Return) and stmt in fn.body:
                vals = (
                    ast.iter_child_nodes(stmt.value)
                    if isinstance(stmt.value, ast.BinOp)
                    else (stmt.value,)
                )
                for node in vals:
                    if isinstance(node, ast.Constant) and type(node.value) is int:
                        spans.append(
                            (node.lineno, node.col_offset, node.end_col_offset, b"?")
                        )
            elif hit := _safe_print_arg(stmt, lines):
                spans.append(hit)
    return spans


def _node_shadows_print(node):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == "print"
    if isinstance(node, ast.arg):
        return node.arg == "print"
    if isinstance(node, ast.Name):
        return (
            node.id == "print" and isinstance(node.ctx, (ast.Store, ast.Del))
        ) or node.id in {"builtins", "__builtins__"}
    if isinstance(node, ast.Attribute):
        return node.attr == "print" and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        if (getattr(node, "module", None) or "").partition(".")[0] == "builtins":
            return True
        return any(
            (a.asname or a.name.partition(".")[0]) in {"print", "builtins", "*"}
            or a.name.partition(".")[0] == "builtins"
            for a in node.names
        )
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name == "print"
    return isinstance(node, ast.MatchMapping) and node.rest == "print"


def _print_is_shadowed(tree):
    return any(_node_shadows_print(node) for node in fast_ast_nodes(tree))


def _repo_mutates_print_builtin(snapshots):
    for tree in snapshots.values():
        if not isinstance(tree, ast.Module):
            continue
        for node in fast_ast_nodes(tree):
            if isinstance(node, ast.Attribute) and node.attr == "print":
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    return True
            elif isinstance(node, ast.Name) and node.id in {"builtins", "__builtins__"}:
                return True
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                if (getattr(node, "module", None) or "").partition(".")[
                    0
                ] == "builtins" or any(
                    a.name.partition(".")[0] == "builtins" for a in node.names
                ):
                    return True
    return False


def _mask_spans(data, spans):
    lines = data.split(b"\n")
    changed = False
    for line, start, end, repl in sorted(spans, reverse=True):
        raw = lines[line - 1]
        if repl == b"?" and not raw[start:end].isdigit():
            continue
        lines[line - 1] = raw[:start] + repl + raw[end:]
        changed = True
    return hashlib.sha256(b"\n".join(lines)).hexdigest() if changed else None


def _tree_has_safe_edit_candidate(tree):
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            continue
        for stmt in _fn_body_stmts(fn):
            if isinstance(stmt, ast.Return) and stmt in fn.body:
                return True
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Name)
                and stmt.value.func.id == "print"
                and not stmt.value.keywords
                and len(stmt.value.args) == 1
                and isinstance(stmt.value.args[0], ast.Constant)
                and type(stmt.value.args[0].value) is str
            ):
                return True
    return False


_LOCAL_ARITHMETIC = (
    ast.Assign,
    ast.If,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.Constant,
    ast.BinOp,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Compare,
    ast.Gt,
    ast.Lt,
    ast.GtE,
    ast.LtE,
)


def _local_arithmetic(fn, result):
    """Permit local arithmetic only, with no calls, external names or extra exits."""
    args = {a.arg for a in fn.args.args}
    assigned = set()
    reads = set()
    for stmt in fn.body[:-1]:
        for node in fast_ast_nodes(stmt):
            if not isinstance(node, _LOCAL_ARITHMETIC):
                return False
            if isinstance(node, ast.Constant) and type(node.value) is not int:
                return False
            if isinstance(node, ast.Name):
                (assigned if isinstance(node.ctx, ast.Store) else reads).add(node.id)
    return result in assigned - args and reads <= args | assigned


def _arithmetic_body_digest(tree, data):
    """Mask only a single local computation, preserving the exact signature and return."""
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.FunctionDef):
        return None
    fn = tree.body[0]
    if fn.decorator_list or fn.name.startswith(("__", "test_", "pytest_")):
        return None
    if len(fn.body) < 2 or not isinstance(fn.body[-1], ast.Return):
        return None
    result = fn.body[-1].value
    if not isinstance(result, ast.Name) or not _local_arithmetic(fn, result.id):
        return None
    first, last = fn.body[0].lineno, fn.body[-1].lineno
    lines = data.split(b"\n")
    if (
        first <= fn.lineno
        or first >= last
        or any(b"#" in line or b";" in line for line in lines[first - 1 : last - 1])
    ):
        return None
    return hashlib.sha256(
        b"\n".join(lines[: first - 1] + lines[last - 1 :])
    ).hexdigest()[:32]


def safe_edit_shapes(root, retained, snapshots, reader=None):
    """Bind return digits, unshadowed print strings or restricted local arithmetic."""
    shapes = {}
    if not snapshots:
        return shapes
    allow_prt = None
    items = retained.items() if retained else snapshots.items()
    for path, item in items:
        tree = snapshots.get(path) if retained else item
        if tree is None or path.name == "__init__.py":
            continue
        rel = path.relative_to(root).as_posix()
        if retained:
            data = item
        else:
            if reader is None or not _tree_has_safe_edit_candidate(tree):
                continue
            data = reader(root, rel)
            expected = getattr(tree, "_oracle_source_sha256", None)
            if (
                not isinstance(data, bytes)
                or not expected
                or hashlib.sha256(data).hexdigest() != expected
            ):
                continue
        spans = _body_literal_spans(tree, data)
        body_h = _arithmetic_body_digest(tree, data)
        ret_spans = [s for s in spans if s[3] == b"?"]
        prt_spans = [s for s in spans if s[3] == b'""']
        if prt_spans and allow_prt is None:
            allow_prt = not _repo_mutates_print_builtin(snapshots)
        if prt_spans and (not allow_prt or _print_is_shadowed(tree)):
            prt_spans = []
        ret_h = _mask_spans(data, ret_spans) if ret_spans else None
        prt_h = _mask_spans(data, prt_spans) if prt_spans else None
        if ret_h or prt_h or body_h:
            shapes[rel] = (ret_h, prt_h, body_h)
    return shapes


def _context_value(value, remaining, depth=0):
    """Freeze supported evidence without losing types, source positions or nested data."""
    remaining[0] -= 1
    if remaining[0] < 0 or depth > 48:
        raise ValueError("context exceeds reuse budget")

    def visit(item):
        return _context_value(item, remaining, depth + 1)

    kind = type(value)
    if value is None or kind in (str, int, bool, float):
        return value
    if isinstance(value, Path):
        return ("path", value.as_posix())
    if isinstance(value, ast.AST) and getattr(ast, kind.__name__, None) is kind:
        names = (*value._fields, *value._attributes, "_oracle_source_sha256")
        return (
            "ast",
            kind.__name__,
            [(k, visit(getattr(value, k))) for k in names if hasattr(value, k)],
        )
    if kind is dict:
        return (
            "map",
            sorted(((visit(k), visit(v)) for k, v in value.items()), key=repr),
        )
    if kind in (set, frozenset):
        return (kind.__name__, sorted(map(visit, value), key=repr))
    if kind in (list, tuple):
        return (kind.__name__, list(map(visit, value)))
    raise TypeError("unknown context value")


def _inventory_pins(sources, contexts):
    """Compute the shared inventory once, requiring identical provider capabilities."""
    if not contexts or not sources:
        return None
    paths = next(iter(contexts.values())).get("mock_provider_capability_paths")
    if (
        type(paths) is not list
        or paths != sorted(set(paths))
        or not sources.keys() >= set(paths)
    ):
        return None
    capable = set(paths)
    rows = [
        dict(
            path=name,
            state="read",
            retained=True,
            sha256=digest,
            mock_provider_capability=name in capable,
        )
        for name, digest in sources.items()
    ]
    source_bytes = json.dumps(sorted(sources.items()), separators=(",", ":")).encode()
    provider_bytes = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    return (
        paths,
        hashlib.sha256(source_bytes).hexdigest(),
        hashlib.sha256(provider_bytes).hexdigest(),
    )


def _verified_context(evidence, pins):
    """Normalize only redundant inventory fields verified against captured bytes."""
    paths, source_digest, provider_digest = pins
    profile = evidence.get("fixed_program_workspace")
    if type(profile) is not dict or profile.get("complete") is not True:
        raise ValueError("incomplete workspace profile")
    if profile.get("sources_sha256") != source_digest:
        raise ValueError("workspace inventory mismatch")
    count = profile.get("nodes_examined")
    if type(count) is not int or not 0 < count <= 200_000:
        raise ValueError("invalid node count")
    if (
        evidence.get("provider_source_inventory_complete") is not True
        or evidence.get("mock_provider_capability_paths") != paths
        or evidence.get("mock_provider_inventory_sha256") != provider_digest
    ):
        raise ValueError("provider inventory mismatch")
    clean = dict(evidence)
    del clean["mock_provider_inventory_sha256"]
    clean["fixed_program_workspace"] = {
        k: v
        for k, v in profile.items()
        if k not in ("sources_sha256", "nodes_examined")
    }
    return clean


def _context_digests(root, contexts, sources=None):
    """Leave a module unpinned if its evidence cannot be represented exactly."""
    out = {}
    if type(contexts) is not dict:
        return out
    if sources is not None:
        try:
            pins = _inventory_pins(sources, contexts)
        except (AttributeError, TypeError, ValueError):
            return out
        if pins is None:
            return out
    for path, evidence in contexts.items():
        if not isinstance(path, Path) or type(evidence) is not dict:
            continue
        try:
            key = path.relative_to(root).as_posix()
            if sources is not None:
                evidence = _verified_context(evidence, pins)
            frozen = _context_value(evidence, [65536])
            blob = json.dumps(frozen, allow_nan=False, separators=(",", ":"))
            out[key] = hashlib.sha256(blob.encode("ascii")).hexdigest()
        except (AttributeError, TypeError, ValueError, RecursionError, OverflowError):
            continue
    return out


def stale_contexts(peers, old, new):
    if type(old) is not dict or type(new) is not dict:
        return peers
    return [
        p
        for p in peers
        if type(old.get(p)) is not str
        or old[p] != new.get(p)
        or not re.fullmatch("[0-9a-f]{64}", old[p])
    ]


def _merge_structural_maps(maps, value_cls, join_fn):
    missing = value_cls(unknown=True)
    if len(maps) == 2:
        m0, m1 = maps
        out = {}
        for name in m0.keys() | m1.keys():
            a, b = m0.get(name, missing), m1.get(name, missing)
            if (
                (a is b or a == b)
                and type(a) is type(b) is value_cls
                and not a._exact_scalar
                and len(a.trace) <= 64
            ):
                out[name] = a
            else:
                out[name] = join_fn([a, b])
        return out
    out = {}
    for name in set().union(*maps):
        vals = [m.get(name, missing) for m in maps]
        first = vals[0]
        if (
            len(vals) <= 2
            and type(first) is type(vals[-1]) is value_cls
            and not first._exact_scalar
            and len(first.trace) <= 64
            and (first is vals[-1] or first == vals[-1])
        ):
            out[name] = first
        else:
            out[name] = join_fn(vals)
    return out


def _scope_has_relative_import(owner, head, body_fn):
    cached = getattr(owner, "_security_rel_import_names", None)
    if cached is None:
        names = set()
        for stmt in body_fn(owner):
            if isinstance(stmt, ast.ImportFrom) and getattr(stmt, "level", 0):
                for alias in stmt.names:
                    names.add(alias.asname or alias.name.partition(".")[0])
        cached = frozenset(names)
        if isinstance(owner, ast.AST):
            owner._security_rel_import_names = cached
    return head in cached or "*" in cached


def _relative_binding_impl(node, head, module_scope_fn, body_fn, bound_names_fn):
    scope = getattr(node, "_security_lexical_scope", None)
    module = module_scope_fn(scope)
    if not any(
        o is not None and _scope_has_relative_import(o, head, body_fn)
        for o in (scope, module)
    ):
        return False
    for owner in (scope, module):
        relative = None
        for statement in body_fn(owner):
            if owner is scope and statement is getattr(
                node, "_security_flow_statement", None
            ):
                break
            if isinstance(
                statement, (ast.Import, ast.ImportFrom)
            ) and head in bound_names_fn(statement):
                relative = bool(getattr(statement, "level", 0))
        if relative is not None:
            return relative
    return False


def _reset_scan_tree_sidecars(tree, nodes, sidecars):
    """Reset transient state and retain security dispatch order, including shared nodes."""
    tree._oracle_layout = None
    tree.__dict__.pop("_security_rel_import_names", None)
    stmt_cls, call_cls = ast.stmt, ast.Call
    scope_cls = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    assign_cls, handler_cls = (ast.Assign, ast.AnnAssign), ast.ExceptHandler
    targets = []
    for node in nodes:
        if isinstance(node, call_cls):
            targets.append(node)
            nd = node.__dict__
            nd.pop("_security_supported_precondition", None)
            nd.pop("_security_structural_values", None)
        elif isinstance(node, stmt_cls):
            if sidecars or "_scan_bound_names" in node.__dict__:
                node._scan_bound_names = None
            if isinstance(node, assign_cls):
                targets.append(node)
            elif isinstance(node, scope_cls):
                node._oracle_layout = None
                node._oracle_module = tree
                node.__dict__.pop("_security_rel_import_names", None)
        elif isinstance(node, handler_cls):
            targets.append(node)
    return targets


def _db_verified_trees(
    root, python_sources, oracle_snapshots, streamed_trees, released
):
    if oracle_snapshots is None and not released:
        return None
    return streamed_trees | {
        p.relative_to(root).as_posix(): tree
        for p, raw in python_sources.items()
        if isinstance((tree := (oracle_snapshots or {}).get(p)), ast.Module)
        and getattr(tree, "_oracle_source_sha256", None)
        == hashlib.sha256(raw).hexdigest()
    }


def _enroll_stmt_bound_names(tree):
    for node in fast_ast_nodes(tree):
        if isinstance(node, ast.stmt):
            node.__dict__["_scan_bound_names"] = None


def _sqlite_tree_status(tree, drivers, safe_fn):
    imports, calls = set(), []
    for node in fast_ast_nodes(tree):
        if isinstance(node, ast.alias):
            imports.add(node.name)
        elif isinstance(node, ast.ImportFrom):
            imports.add(node.module)
        elif isinstance(node, ast.Call):
            calls.append(node)
    if any(name and name.startswith(drivers) for name in imports):
        return None
    has_sqlite, has_exec = "sqlite3" in imports, False
    for node in calls:
        if not safe_fn(node, imports, drivers):
            return None
        if has_sqlite and getattr(node.func, "attr", "") == "execute":
            has_exec = True
    return has_exec
