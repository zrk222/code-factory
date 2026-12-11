"""Bounded local artifact access and HSF decision proof verification."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from . import sha256_hex as _guided_digest


class StudioRequestError(ValueError):
    def __init__(self, code: str, message: str, status: int = 400):
        from .failure_guidance import explain_failure

        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.status = status
        self.guidance = explain_failure(code, message)


def _guided_relative(relative: Any) -> Path:
    if (
        not isinstance(relative, str)
        or not relative
        or "\\" in relative
        or "\x00" in relative
    ):
        raise StudioRequestError("PATH_REJECTED", "artifact path must be relative")
    rel = Path(relative)
    if rel.is_absolute() or rel.drive or any(part in {".", ".."} for part in rel.parts):
        raise StudioRequestError(
            "PATH_REJECTED", "artifact path must stay in Studio root"
        )
    return rel


def _guided_path(root: Path, relative: Any, *, required: bool = False) -> Path:
    rel = _guided_relative(relative)
    base = Path(root).resolve()
    path = base
    for part in rel.parts:
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise StudioRequestError("PATH_REJECTED", "artifact path contains a link")
    if not path.is_relative_to(base) or (required and not path.is_file()):
        raise StudioRequestError(
            "ARTIFACT_NOT_FOUND",
            "guided artifact is missing or outside Studio root",
            409,
        )
    return path


def _guided_read(path: Path, limit: int = 32 * 1024) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise StudioRequestError(
                    "ARTIFACT_SIZE_INVALID",
                    "guided artifact exceeds its regular-file bound",
                    409,
                )
            data = stream.read(limit + 1)
    except OSError as exc:
        raise StudioRequestError(
            "ARTIFACT_INVALID", "guided artifact cannot be read", 409
        ) from exc
    if len(data) > limit:
        raise StudioRequestError(
            "ARTIFACT_SIZE_INVALID", "guided artifact exceeds its byte bound", 409
        )
    return data


def _guided_write(root: Path, relative: str, data: bytes) -> Path:
    path = _guided_path(root, relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    _guided_path(root, relative)
    if path.exists():
        if _guided_read(path, max(len(data), 64 * 1024)) == data:
            return path
        raise StudioRequestError(
            "ARTIFACT_EXISTS", "refusing to replace immutable guided artifact", 409
        )
    try:
        descriptor = os.open(
            path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError as exc:
        raise StudioRequestError(
            "ARTIFACT_EXISTS", "guided artifact already exists", 409
        ) from exc
    _guided_path(root, relative, required=True)
    return path


def _guided_rel(root: Path, path: Path) -> str:
    return path.resolve().relative_to(Path(root).resolve()).as_posix()


def _decision_rows(workflow: str, raw: bytes) -> list[str]:
    """Name every declared branch row with the compiler's emitted trace format."""
    import yaml

    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ValueError("Malformed decision table source") from exc
    return [
        f"{workflow}.yaml#{step['id']}.rules[{index}]"
        for step in document["steps"]
        if step["type"] == "branch"
        for index, _ in enumerate(step["rules"])
    ]


def _decision_coverage(challenge: dict, workflow: str, rows: list[str]) -> list[str]:
    """Return uncovered branch rows after checking the native mutation receipt."""
    if (
        challenge.get("schema"),
        challenge.get("brick"),
        challenge.get("feature"),
        challenge.get("stage"),
    ) != ("factory.challenge.v1", "hsf", workflow, "decision_counterfactual"):
        raise ValueError("HSF row challenge belongs to a different table")
    mutations = challenge["mutations"]
    observed = {row["trace"]: row["killed"] for row in mutations}
    uncovered = [row for row in rows if observed.get(row) is not True]
    if (
        not rows
        or len(observed) != len(mutations)
        or set(observed) - {*rows, "runtime.injection"}
        or observed.get("runtime.injection") is not True
        or challenge["mutants_total"] != len(mutations)
        or challenge["mutants_killed"]
        != sum(value is True for value in observed.values())
        or (not uncovered and challenge.get("passed") is not True)
    ):
        raise ValueError("Invalid HSF decision row challenge")
    return uncovered


def _decision_proof(
    native: dict, workflow: str, source_hash: str, artifact: bytes
) -> int:
    gates = {row["gate"]: row for row in native["gates"]}
    accuracy = gates["accuracy"]["evidence"]
    checked = accuracy["n"]
    runtime = native["token_meter"]["runtime"]
    normalized = artifact.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    if not all(
        (
            native["spec_id"] == workflow,
            native["shipped"] is True,
            native.get("spec_file_sha256") == source_hash,
            native["artifact_sha"] == _guided_digest(normalized),
            set(gates) == {"security", "syntax", "execution", "accuracy"},
            all(gate["passed"] is True for gate in gates.values()),
            type(checked) is int,
            checked > 0,
            accuracy["correct"] == checked,
            runtime["model_calls_per_tx"] == runtime["tokens_per_tx"] == 0,
        )
    ):
        raise ValueError(
            f"HSF did not produce a verified zero-model decision table: {workflow}"
        )
    return checked


def verify_hsf_decision(root: Path, path: Path) -> dict:
    """Recheck the HSF receipt and its bound artifacts without compiling or running them."""
    path = _guided_path(root, _guided_rel(root, path), required=True)
    proof_bytes = _guided_read(path)
    record = json.loads(proof_bytes)
    if record.get("schema") not in {
        "factory.hsf-decision-proof.v1",
        "factory.hsf-decision-proof.v2",
    }:
        raise StudioRequestError("DECISION_RECEIPT_INVALID", "invalid decision receipt")
    row = {
        "workflow": record["workflow"],
        "compiled_at": record["compiled_at"],
        "receipt": _guided_rel(root, path),
        "source": record["source"]["path"],
        "input_sha256": {
            record[key]["path"]: record[key]["sha256"] for key in ("source", "goldens")
        },
        "receipt_sha256": _guided_digest(proof_bytes),
        "golden_cases": record["golden_cases"],
        "state": "blocked",
        "changed": [],
    }
    if record["schema"] == "factory.hsf-decision-proof.v1":
        return {**row, "changed": ["challenge"]}
    changed, bound = _decision_inputs(root, record)
    if changed:
        return {**row, "state": "drifted", "changed": changed}
    return {
        **row,
        **_decision_status(
            record, bound, _decision_coverage, _decision_proof, _decision_rows
        ),
    }


def _decision_inputs(root: Path, record: dict) -> tuple[list[str], dict]:
    """Read each bound receipt input from the workspace and flag stale bytes."""
    changed = []
    bound = {}
    for label in ("source", "goldens", "artifact", "native_receipt", "challenge"):
        pin = record[label]
        try:
            current = _guided_read(
                _guided_path(root, pin["path"], required=True), 1_048_576
            )
        except StudioRequestError:
            changed.append(label)
            continue
        if _guided_digest(current) != pin["sha256"]:
            changed.append(label)
        else:
            bound[label] = current
    return changed, bound


def _decision_status(record, bound, coverage, prove, declared_rows):
    """Recompute verification fields from exact inputs for Studio readback."""
    native = json.loads(bound["native_receipt"])
    checks = prove(
        native, record["workflow"], record["source"]["sha256"], bound["artifact"]
    )
    rows = declared_rows(record["workflow"], bound["source"])
    challenge = json.loads(bound["challenge"])
    uncovered = coverage(challenge, record["workflow"], rows)
    expected = {key: record[key]["sha256"] for key in ("source", "goldens", "artifact")}
    if (
        checks != record["golden_cases"]
        or native.get("goldens_sha256") != record["goldens"]["sha256"]
        or len(rows) != record["decision_rows"]
        or uncovered != record["uncovered_rows"]
        or challenge["bindings"] != {**expected, "compiler": record["compiler"]}
    ):
        raise StudioRequestError(
            "DECISION_RECEIPT_INVALID", "decision evidence differs"
        )
    return {
        "state": "blocked" if uncovered else "active",
        "compiler": record["compiler"],
        "decision_rows": len(rows),
        "uncovered_rows": uncovered,
    }
