"""PRD-to-app scaffolding for Factoryline.

This module is deliberately deterministic. It does not call a model or claim to
finish bespoke product logic. It turns a PRD or prompt into a full-stack starter
repo with a blueprint, handoff plan, smoke hooks, and docs that downstream agents
can harden through the existing factory gates.
"""

from __future__ import annotations

import xml.etree.ElementTree as ElementTree
from typing import Callable

import json
import os
import re
import secrets
import shutil
import stat
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Iterable
from . import canonical_ascii_json_compat_bytes as _studio_json

from .assembly_process import run_cli_detailed
from .redteam_bridge import Runner, md_cell, upsert_sticky_comment
from .product_missions import (
    ProductMissionError,
    execute_mission_repair,
    verify_mission_candidate,
)
from .redteam_bridge import lane_sabotage
from itertools import islice

APP_SCHEMA = "factory.app_blueprint.v1"
STUDIO_JOURNEY_SCHEMA = "factory.studio.journey.v1"
STUDIO_ACTION_PLAN_SCHEMA = "factory.studio.action-plan.v1"
STUDIO_JOURNEY_MARKERS = tuple(f"STUDIO_JOURNEY_R{i}" for i in range(1, 10))
_STUDIO_MAX_LOG = 65_536
_STUDIO_MAX_PREVIEW = 8 * 1024
_STUDIO_MAX_TIME = 120
_STUDIO_MAX_MEMORY = 512
_STUDIO_MAX_PIDS = 64

STACKS = {
    "nextjs-fastapi-postgres": {
        "frontend": "Next.js",
        "backend": "FastAPI",
        "database": "Postgres",
        "test": "pytest + route smoke",
    },
    "react-fastapi-sqlite": {
        "frontend": "React + Vite",
        "backend": "FastAPI",
        "database": "SQLite",
        "test": "pytest + route smoke",
    },
    "react-fastapi-postgres": {
        "frontend": "React",
        "backend": "FastAPI",
        "database": "Postgres",
        "test": "pytest + route smoke",
    },
}

PURPOSE_DEFAULTS = {
    "healthcare": {
        "roles": ["patient", "clinician", "admin"],
        "workflows": ["submit_request", "clinical_review", "audit_decision"],
        "logic": ["eligibility_gate", "denial_reason_codes"],
    },
    "fintech": {
        "roles": ["customer", "analyst", "admin"],
        "workflows": ["submit_case", "risk_review", "audit_action"],
        "logic": ["risk_tier_gate", "approval_limit_rules"],
    },
    "saas": {
        "roles": ["user", "manager", "admin"],
        "workflows": ["create_record", "review_record", "export_receipt"],
        "logic": ["plan_limit_gate", "approval_policy"],
    },
    "marketplace": {
        "roles": ["buyer", "seller", "moderator"],
        "workflows": ["create_listing", "request_order", "resolve_dispute"],
        "logic": ["listing_quality_gate", "dispute_routing_rules"],
    },
    "developer": {
        "roles": ["developer", "maintainer", "reviewer"],
        "workflows": ["create_project", "run_checks", "publish_receipt"],
        "logic": ["gate_selection_rules", "release_readiness_rules"],
    },
}


@dataclass(frozen=True)
class AppBlueprint:
    name: str
    purpose: str
    stack: str
    prompt_source: str
    roles: list[str]
    workflows: list[str]
    deterministic_logic: list[str]
    required_gates: list[str]
    generated_at: str

    def to_dict(self) -> dict:
        """Serialize the blueprint as the stable public application schema."""
        return {
            "schema": APP_SCHEMA,
            "app": {
                "name": self.name,
                "purpose": self.purpose,
                "stack": {
                    "key": self.stack,
                    **STACKS[self.stack],
                },
                "prompt_source": self.prompt_source,
                "roles": self.roles,
                "workflows": self.workflows,
                "deterministic_logic": self.deterministic_logic,
                "required_gates": self.required_gates,
            },
            "generated_at": self.generated_at,
        }


def _slug(value: str) -> str:
    text = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return text[:48] or "factory-app"


def _extract_name(text: str, fallback: str | None = None) -> str:
    if fallback:
        return _slug(fallback)
    heading = re.search(r"^#\s+(.+)$", text, re.M)
    if heading:
        return _slug(heading.group(1))
    words = re.findall(r"[a-zA-Z][a-zA-Z0-9-]+", text.lower())
    stop = {"build", "create", "make", "an", "a", "the", "with", "for", "and"}
    useful = [word for word in words if word not in stop]
    return _slug("-".join(useful[:5]) or "factory-app")


def _purpose_from_text(text: str, explicit: str) -> str:
    if explicit != "auto":
        return explicit
    low = text.lower()
    if any(
        term in low
        for term in ("clinical", "patient", "hipaa", "prior-auth", "prior auth")
    ):
        return "healthcare"
    if any(term in low for term in ("payment", "invoice", "bank", "risk", "fintech")):
        return "fintech"
    if any(term in low for term in ("marketplace", "seller", "buyer", "listing")):
        return "marketplace"
    if any(term in low for term in ("api", "cli", "developer", "github")):
        return "developer"
    return "saas"


def build_blueprint(
    text: str,
    *,
    source: str,
    name: str | None = None,
    stack: str = "nextjs-fastapi-postgres",
    purpose: str = "auto",
) -> AppBlueprint:
    """Build a deterministic application blueprint or reject an unknown stack."""
    if stack not in STACKS:
        raise ValueError(f"unknown stack: {stack}")
    resolved_purpose = _purpose_from_text(text, purpose)
    defaults = PURPOSE_DEFAULTS.get(resolved_purpose, PURPOSE_DEFAULTS["saas"])
    return AppBlueprint(
        name=_extract_name(text, name),
        purpose=resolved_purpose,
        stack=stack,
        prompt_source=source,
        roles=list(defaults["roles"]),
        workflows=list(defaults["workflows"]),
        deterministic_logic=list(defaults["logic"]),
        required_gates=[
            "prd_optimized",
            "strict_spec",
            "hollow_validators",
            "architecture_gate",
            "hollow_tests",
            "runtime_smoke",
            "design_brief",
            "design_audit",
            "pr_pack",
        ],
        generated_at=datetime.now(timezone.utc).isoformat(),
    )


def _studio_sha(value: object) -> str:
    return sha256(_studio_json(value)).hexdigest()


def _studio_argv(argv: object) -> list[str]:
    shells = {
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
    if (
        not isinstance(argv, list)
        or not argv
        or any(
            not isinstance(arg, str) or not arg or len(arg) > 4096 or "\x00" in arg
            for arg in argv
        )
    ):
        raise ValueError("approved argv is malformed")
    executable = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    if executable in shells:
        raise ValueError("shell commands are not permitted in the isolated runner")
    return argv


def _studio_log(value: object) -> str:
    text = (
        value.decode("utf-8", errors="replace")
        if isinstance(value, bytes)
        else str(value or "")
    )
    return text.encode("utf-8", errors="replace")[:8_192].decode(
        "utf-8", errors="ignore"
    )


def _studio_file(path: Path, anchor: Path, maximum: int) -> Path:
    """Resolve one regular file under anchor while rejecting links and reparse points."""
    anchor = anchor.resolve(strict=True)
    raw = Path(os.path.abspath(path))
    if not raw.is_relative_to(anchor):
        raise ValueError("Studio file must be beneath its declared root")
    current = anchor
    for part in raw.relative_to(anchor).parts:
        current = current / part
        info = current.lstat()
        if current.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Studio files cannot traverse links or reparse points")
    info = raw.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise ValueError("Studio file must be a bounded regular file")
    return raw


def _studio_evidence_dir(root: Path, *, create: bool = False) -> Path:
    root = root.resolve(strict=True)
    factory_dir = root / ".factory"
    directory = factory_dir / "studio-journey"
    for path in (factory_dir, directory):
        if path.exists() and (
            path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400
        ):
            raise ValueError("Studio evidence directory cannot be a link")
    if create:
        directory.mkdir(parents=True, exist_ok=True)
    if not directory.exists() or not directory.resolve(strict=True).is_relative_to(
        root
    ):
        raise ValueError(
            "Studio evidence directory is unavailable or outside the workspace"
        )
    return directory.resolve(strict=True)


def _studio_binding(root: Path, payload: dict) -> tuple[Path, str, dict, dict]:
    root = root.resolve(strict=True)
    binding_value = payload.get("binding_path")
    if not isinstance(binding_value, str) or not binding_value:
        raise ValueError("binding_path is required")
    given = Path(binding_value)
    binding_path = _studio_file(
        given if given.is_absolute() else root / given, root, 1_048_576
    )
    owner = payload.get("owner")
    if (
        not isinstance(owner, str)
        or not owner.strip()
        or not binding_path.is_relative_to(root)
    ):
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID", "binding or owner is invalid"
        )
    verification = verify_mission_candidate(binding_path, root, owner=owner)
    binding = json.loads(binding_path.read_text(encoding="utf-8"))
    return binding_path, owner, verification, binding


def _studio_revalidate(
    root: Path, payload: dict, expected: str
) -> tuple[Path, str, dict, dict]:
    current = _studio_binding(root, payload)
    if current[2]["binding_sha256"] != expected:
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID", "candidate binding changed"
        )
    return current


def _studio_write(root: Path, kind: str, value: dict) -> Path:
    root = root.resolve(strict=True)
    directory = _studio_evidence_dir(root, create=True)
    digest = _studio_sha(value)
    path = (
        directory / f"{kind}-{time.time_ns()}-{secrets.token_hex(6)}-{digest[:12]}.json"
    )
    envelope = {"receipt": value, "receipt_sha256": digest}
    serialized = _studio_json(envelope)
    if len(serialized) > 65_536:
        raise ValueError("Studio stage receipt exceeds 65536 bytes")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(serialized)
    return path


def _studio_retained_attempts(root: Path) -> list[dict]:
    raw_directory = root.resolve() / ".factory" / "studio-journey"
    directory = _studio_evidence_dir(root) if raw_directory.exists() else None
    attempts = []
    if directory is not None:
        for path in sorted(directory.glob("attempt-*.json"))[-24:]:
            try:
                receipt_path = _studio_file(path, directory.resolve(), 65_536)
                envelope = json.loads(receipt_path.read_text(encoding="utf-8"))
                attempt = envelope["receipt"]
                if envelope.get("receipt_sha256") == _studio_sha(attempt):
                    attempts.append(attempt)
            except (OSError, ValueError, KeyError, TypeError):
                continue
    return attempts[-24:]


def studio_journey_status(root: Path, payload: dict) -> dict:
    """Read journey receipts and current candidate binding without dispatch."""

    _, _, verification, binding = _studio_binding(root, payload)
    attempts = _studio_retained_attempts(root)
    stages = {
        name: {"state": "missing_evidence", "attempts": []}
        for name in ("build", "preview", "verification", "repair")
    }
    for attempt in attempts:
        stage = attempt.get("stage")
        if stage == "verify":
            stage = "verification"
        if (
            stage in stages
            and attempt.get("candidate_sha256") == verification["candidate_sha256"]
            and attempt.get("binding_sha256") == verification["binding_sha256"]
        ):
            stages[stage]["attempts"].append(
                {
                    key: attempt.get(key)
                    for key in (
                        "stage",
                        "candidate_sha256",
                        "binding_sha256",
                        "plan_sha256",
                        "exit_code",
                        "ok",
                        "timed_out",
                        "cleanup_confirmed",
                        "container_removed",
                        "candidate_unchanged",
                        "path",
                    )
                }
            )
            stages[stage]["state"] = "executed" if attempt.get("ok") else "failed"
    for stage in stages.values():
        stage["attempts"] = stage["attempts"][-8:]
    response = {
        "schema": STUDIO_JOURNEY_SCHEMA,
        "candidate_sha256": verification["candidate_sha256"],
        "binding_sha256": verification["binding_sha256"],
        "stages": stages,
        "commands": [row["argv"] for row in binding["declaration"]["commands"]],
        "complete_application": False,
        "markers": list(STUDIO_JOURNEY_MARKERS),
        "invariants": {
            marker: "checked"
            if marker
            in {
                "STUDIO_JOURNEY_R1",
                "STUDIO_JOURNEY_R2",
                "STUDIO_JOURNEY_R8",
                "STUDIO_JOURNEY_R9",
            }
            else "not_applicable"
            for marker in STUDIO_JOURNEY_MARKERS
        },
        "limits": [
            "Status reads retained local receipts only; it does not execute project commands."
        ],
    }
    if len(_studio_json(response)) > 65_536:
        raise ValueError(
            "approved command manifest exceeds the Studio status response bound"
        )
    return response


def studio_journey_plan(root: Path, payload: dict) -> dict:
    """Create a digest-bound plan for one exact approved candidate argv."""

    binding_path, _, verification, binding = _studio_binding(root, payload)
    stage = payload.get("stage")
    if stage not in {"build", "verify"}:
        raise ValueError("stage must be build or verify")
    commands = binding["declaration"]["commands"]
    index = payload.get("command_index")
    if type(index) is not int or not 0 <= index < len(commands):
        raise ValueError("command_index is outside the approved manifest")
    command = commands[index]
    _studio_argv(command["argv"])
    if command.get("stage") not in {None, stage}:
        raise ValueError("selected command is not declared for this stage")
    image = payload.get("image")
    if not isinstance(image, str) or not re.fullmatch(
        r"[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}", image
    ):
        raise ValueError("image must be digest-pinned")
    plan = {
        "schema": STUDIO_ACTION_PLAN_SCHEMA,
        "stage": stage,
        "binding_path": str(binding_path),
        "binding_sha256": verification["binding_sha256"],
        "candidate_sha256": verification["candidate_sha256"],
        "candidate_files": binding["files"],
        "workspace": binding["workspace"],
        "command_id": command["id"],
        "argv": command["argv"],
        "image": image,
        "limits": {
            "timeout_seconds": _STUDIO_MAX_TIME,
            "memory_mib": _STUDIO_MAX_MEMORY,
            "pids": _STUDIO_MAX_PIDS,
            "network": "none",
            "workspace_mount": "read-only",
            "logs_per_stream_bytes": _STUDIO_MAX_LOG,
        },
    }
    plan["plan_sha256"] = _studio_sha(plan)
    path = _studio_write(root, "plan", plan)
    return {
        **plan,
        "path": str(path),
        "confirmation_required": {
            "argv": command["argv"],
            "candidate_sha256": verification["candidate_sha256"],
            "image": image,
        },
    }


def _studio_read_plan(root: Path, payload: dict) -> tuple[dict, str]:
    plan_input = payload.get("plan_path") or payload.get("plan")
    if not isinstance(plan_input, str) or not plan_input:
        raise ValueError("plan_path is required")
    raw_plan = Path(plan_input)
    evidence_dir = _studio_evidence_dir(root)
    plan_path = _studio_file(
        raw_plan if raw_plan.is_absolute() else root / raw_plan, evidence_dir, 65_536
    )
    stored = json.loads(plan_path.read_text(encoding="utf-8"))
    plan = stored.get("receipt") if isinstance(stored, dict) else None
    if not isinstance(plan, dict) or stored.get("receipt_sha256") != _studio_sha(plan):
        raise ValueError("action plan receipt integrity differs")
    plan = dict(plan)
    digest = plan.pop("plan_sha256", None)
    if digest != payload.get("plan_sha256") or _studio_sha(plan) != digest:
        raise ValueError("action plan digest differs")
    plan["plan_sha256"] = digest
    required = {
        "schema",
        "stage",
        "binding_path",
        "binding_sha256",
        "candidate_sha256",
        "candidate_files",
        "workspace",
        "command_id",
        "argv",
        "image",
        "limits",
        "plan_sha256",
    }
    if set(plan) != required or plan.get("schema") != STUDIO_ACTION_PLAN_SCHEMA:
        raise ValueError("action plan schema or fields are invalid")
    if (
        plan["stage"] not in {"build", "verify"}
        or not isinstance(plan["image"], str)
        or not re.fullmatch(r"[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}", plan["image"])
    ):
        raise ValueError("action plan stage or pinned image is invalid")
    expected_limits = {
        "timeout_seconds": _STUDIO_MAX_TIME,
        "memory_mib": _STUDIO_MAX_MEMORY,
        "pids": _STUDIO_MAX_PIDS,
        "network": "none",
        "workspace_mount": "read-only",
        "logs_per_stream_bytes": _STUDIO_MAX_LOG,
    }
    if plan["limits"] != expected_limits:
        raise ValueError("action plan limits differ from enforced constants")
    return plan, digest


def _studio_bind_plan(root: Path, payload: dict, plan: dict) -> tuple[dict, dict]:
    if payload.get("confirmed") is not True:
        raise ValueError(
            "explicit confirmation of exact argv, candidate and image is required"
        )
    supplied_binding = payload.get("binding_path")
    if (
        supplied_binding is not None
        and (
            Path(supplied_binding)
            if Path(supplied_binding).is_absolute()
            else root / supplied_binding
        ).resolve()
        != Path(plan["binding_path"]).resolve()
    ):
        raise ValueError("confirmed binding differs from the planned candidate")
    binding_payload = {
        "binding_path": plan["binding_path"],
        "owner": payload.get("owner"),
    }
    _, _, verification, binding = _studio_revalidate(
        root, binding_payload, plan["binding_sha256"]
    )
    if (
        verification["candidate_sha256"] != plan["candidate_sha256"]
        or binding["files"] != plan["candidate_files"]
    ):
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID",
            "candidate source hashes changed after planning",
        )
    command = next(
        (
            row
            for row in binding["declaration"]["commands"]
            if row["id"] == plan["command_id"]
        ),
        None,
    )
    if command is None or command["argv"] != plan["argv"]:
        raise ValueError("planned argv is no longer approved")
    _studio_argv(plan["argv"])
    return verification, binding


def _studio_bound_preview_bytes(
    binding: dict, relative_path: str, content: bytes
) -> None:
    bound_file = next(
        (item for item in binding["files"] if item["path"] == relative_path), None
    )
    if (
        bound_file is None
        or bound_file["state"] != "existing"
        or sha256(content).hexdigest() != bound_file["sha256"]
    ):
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID",
            "preview asset differs from bound candidate bytes",
        )


def _studio_validated_plan(
    root: Path, payload: dict
) -> tuple[dict, str, dict, dict, dict]:
    root = root.resolve(strict=True)
    plan, digest = _studio_read_plan(root, payload)
    verification, binding = _studio_bind_plan(root, payload, plan)
    return (
        plan,
        digest,
        {"binding_path": plan["binding_path"], "owner": payload.get("owner")},
        verification,
        binding,
    )


def _studio_snapshot(workspace: Path, entries: list[dict]) -> Path:
    snapshot = Path(tempfile.mkdtemp(prefix="factory-studio-snapshot-"))
    try:
        for entry in entries:
            if entry["state"] != "existing":
                continue
            source = _studio_file(
                workspace / entry["path"], workspace, 16 * 1024 * 1024
            )
            if not stat.S_ISREG(source.lstat().st_mode):
                raise ProductMissionError(
                    "MISSION_CANDIDATE_INVALID",
                    "candidate snapshot contains a link or special file",
                )
            source_bytes = source.read_bytes()
            if sha256(source_bytes).hexdigest() != entry["sha256"]:
                raise ProductMissionError(
                    "MISSION_CANDIDATE_INVALID",
                    "candidate source changed during snapshot",
                )
            target = snapshot / entry["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source_bytes)
    except BaseException:
        import shutil

        shutil.rmtree(snapshot, ignore_errors=True)
        raise
    return snapshot


def _studio_container(snapshot: Path, workspace: Path, plan: dict) -> tuple[dict, bool]:
    name = "studio-" + secrets.token_hex(10)
    argv = plan["argv"]
    if not argv or argv[0].startswith("-"):
        raise ValueError("approved command must begin with an explicit executable")
    args = [
        "run",
        "--name",
        name,
        "--network=none",
        "--read-only",
        "--memory=512m",
        "--pids-limit=64",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--mount",
        f"type=bind,src={snapshot},dst=/workspace,readonly",
        "--workdir",
        "/workspace",
        "--entrypoint",
        argv[0],
        plan["image"],
        *argv[1:],
    ]
    try:
        result = run_cli_detailed(
            "docker",
            args,
            workspace,
            timeout=_STUDIO_MAX_TIME,
            max_stream_bytes=_STUDIO_MAX_LOG,
        )
    except Exception as error:
        result = {
            "ok": False,
            "exit_code": None,
            "reason": type(error).__name__,
            "output": str(error),
            "cleanup_confirmed": False,
            "streams_closed": False,
        }
    try:
        cleanup = run_cli_detailed(
            "docker",
            ["rm", "--force", name],
            workspace,
            timeout=10,
            max_stream_bytes=4096,
        )
        inspect = run_cli_detailed(
            "docker",
            ["inspect", "--type", "container", name],
            workspace,
            timeout=10,
            max_stream_bytes=4096,
        )
    except Exception:
        cleanup, inspect = {}, {"output": "container absence not verified"}
    detail = (
        str(inspect.get("output", ""))
        + bytes(inspect.get("stderr", b"")).decode("utf-8", errors="replace")
    ).lower()
    removed = bool(
        ("no such container" in detail or "no such object" in detail)
        and cleanup.get("ok") is True
        and cleanup.get("exit_code") == 0
        and cleanup.get("cleanup_confirmed") is True
        and cleanup.get("streams_closed") is True
    )
    result["container_removed"] = removed
    result["ok"] = (
        bool(result.get("ok"))
        and result.get("exit_code") == 0
        and result.get("streams_closed") is True
        and removed
    )
    return result, removed


def _studio_after_execution(
    root: Path, payload: dict, plan: dict, verification: dict
) -> tuple[bool, str | None]:
    try:
        _, _, after, binding_after = _studio_revalidate(
            root, payload, plan["binding_sha256"]
        )
        return after["candidate_sha256"] == verification[
            "candidate_sha256"
        ] and binding_after["files"] == plan["candidate_files"], None
    except (OSError, ValueError, ProductMissionError) as error:
        return False, type(error).__name__


def _studio_telemetry(stage: str, result: dict, duration: float) -> dict:
    from .operations import TelemetryRecorder

    recorder = TelemetryRecorder("local-workspace", service="factory.studio")
    span = recorder.span(
        f"studio.{stage}",
        status="OK" if result.get("ok") is True else "ERROR",
        duration_ms=max(0, round(duration * 1000)),
        attributes={
            "stage": stage,
            "result_sha256": _studio_sha(result),
            "receipt_schema": "factory.studio.attempt.v1",
        },
    )
    return {
        key: span[key]
        for key in (
            "schema",
            "trace_id",
            "span_id",
            "name",
            "status",
            "duration_ms",
            "attributes",
            "span_sha256",
        )
    }


def _studio_execute_plan(root: Path, payload: dict) -> dict:
    root = root.resolve(strict=True)
    plan, digest, binding_payload, verification, binding = _studio_validated_plan(
        root, payload
    )
    workspace = Path(binding["workspace"]).resolve(strict=True)
    started = time.monotonic()
    snapshot = _studio_snapshot(workspace, plan["candidate_files"])
    try:
        _, _, before, _ = _studio_revalidate(
            root, binding_payload, plan["binding_sha256"]
        )
        if before["candidate_sha256"] != verification["candidate_sha256"]:
            raise ProductMissionError(
                "MISSION_CANDIDATE_INVALID", "candidate changed before execution"
            )
        result, container_removed = _studio_container(snapshot, workspace, plan)
    finally:
        import shutil

        shutil.rmtree(snapshot, ignore_errors=True)
    unchanged, drift = _studio_after_execution(
        root, binding_payload, plan, verification
    )
    attempt = {
        "schema": "factory.studio.attempt.v1",
        "stage": "verification" if plan["stage"] == "verify" else plan["stage"],
        "candidate_sha256": verification["candidate_sha256"],
        "binding_sha256": verification["binding_sha256"],
        "plan_sha256": digest,
        "argv": plan["argv"],
        "image": plan["image"],
        "exit_code": result.get("exit_code"),
        "ok": bool(result.get("ok")) and unchanged and container_removed,
        "timed_out": result.get("reason") == "timeout",
        "duration_seconds": round(time.monotonic() - started, 3),
        "cleanup_confirmed": result.get("cleanup_confirmed") is True
        and result.get("streams_closed") is True
        and container_removed,
        "container_removed": container_removed,
        "stdout": _studio_log(result.get("stdout", result.get("output", ""))),
        "stderr": _studio_log(result.get("stderr", b"")),
        "candidate_unchanged": unchanged,
        "post_execution_drift": drift,
        "markers": list(STUDIO_JOURNEY_MARKERS),
        "invariants": {
            marker: (
                "checked"
                if marker
                in {
                    "STUDIO_JOURNEY_R2",
                    "STUDIO_JOURNEY_R3",
                    "STUDIO_JOURNEY_R4",
                    "STUDIO_JOURNEY_R5",
                    "STUDIO_JOURNEY_R8",
                }
                else "not_applicable"
            )
            for marker in STUDIO_JOURNEY_MARKERS
        },
    }
    attempt["telemetry"] = _studio_telemetry(
        attempt["stage"], attempt, attempt["duration_seconds"]
    )
    receipt_path = _studio_write(root, "attempt", attempt)
    return {**attempt, "path": str(receipt_path)}


def serve_studio_preview_asset(
    root: Path,
    binding_path: Path,
    owner: str,
    relative_path: str,
    *,
    max_bytes: int = _STUDIO_MAX_PREVIEW,
) -> dict:
    """Read one current, declared regular-file preview asset from the candidate."""
    root = Path(root).resolve(strict=True)
    binding_given = Path(binding_path)
    binding_path = _studio_file(
        binding_given if binding_given.is_absolute() else root / binding_given,
        root,
        1_048_576,
    )
    verification = verify_mission_candidate(binding_path, root, owner=owner)
    binding = json.loads(binding_path.read_text(encoding="utf-8"))
    if (
        not isinstance(relative_path, str)
        or relative_path not in binding["declaration"]["paths"]
    ):
        raise ValueError("preview asset is not declared by the current candidate")
    candidate = Path(binding["workspace"]).resolve(strict=True)
    path = _studio_file(
        candidate / relative_path, candidate, min(max_bytes, _STUDIO_MAX_PREVIEW)
    )
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("preview asset must be a bounded regular candidate file")
    content = path.read_bytes()
    _studio_bound_preview_bytes(binding, relative_path, content)
    after = verify_mission_candidate(binding_path, root, owner=owner)
    if after["candidate_sha256"] != verification["candidate_sha256"]:
        raise ProductMissionError(
            "MISSION_CANDIDATE_INVALID", "candidate changed while reading preview"
        )
    text_extensions = {".html", ".htm", ".css", ".js", ".json", ".svg", ".txt", ".md"}
    if path.suffix.lower() not in text_extensions:
        raise ValueError("binary preview assets are not returned as text")
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("preview asset must be UTF-8 text") from error
    media = {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
    }
    csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'"
    if path.suffix.lower() in {".html", ".htm"}:
        meta = f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        referrer = '<meta name="referrer" content="no-referrer">'
        text = re.sub(
            r"<head\b[^>]*>",
            lambda match: match.group(0) + meta,
            text,
            count=1,
            flags=re.IGNORECASE,
        )
        text = re.sub(
            r"<head\b[^>]*>",
            lambda match: match.group(0) + referrer,
            text,
            count=1,
            flags=re.IGNORECASE,
        )
        if meta not in text:
            text = f"<!doctype html><html><head>{meta}{referrer}</head><body>{text}</body></html>"
    return {
        "candidate_sha256": verification["candidate_sha256"],
        "path": relative_path,
        "content_type": media.get(path.suffix.lower(), "text/plain; charset=utf-8"),
        "content": text,
        "sandbox": "allow-scripts",
        "parent_origin_access": False,
        "csp": csp,
    }


def studio_journey(root: Path, payload: dict) -> dict:
    """Dispatch a bounded Studio journey action over an existing approved mission."""
    action = payload.get("action")
    if action == "status":
        return studio_journey_status(root, payload)
    if action == "plan":
        return studio_journey_plan(root, payload)
    if action == "execute":
        return _studio_execute_plan(root, payload)
    if action == "preview":
        _, owner, verification, _ = _studio_binding(root, payload)
        result = serve_studio_preview_asset(
            root, Path(payload["binding_path"]), owner, payload.get("path", "")
        )
        receipt = {
            "schema": "factory.studio.attempt.v1",
            "stage": "preview",
            "candidate_sha256": verification["candidate_sha256"],
            "binding_sha256": verification["binding_sha256"],
            "ok": True,
            "path": result["path"],
            "markers": list(STUDIO_JOURNEY_MARKERS),
            "invariants": {
                marker: (
                    "checked"
                    if marker
                    in {
                        "STUDIO_JOURNEY_R2",
                        "STUDIO_JOURNEY_R3",
                        "STUDIO_JOURNEY_R6",
                        "STUDIO_JOURNEY_R8",
                    }
                    else "not_applicable"
                )
                for marker in STUDIO_JOURNEY_MARKERS
            },
        }
        response = {
            "schema": "factory.studio.preview.v1",
            **result,
            "receipt_path": str(_studio_write(root, "attempt", receipt)),
        }
        if len(_studio_json(response)) > 65_536:
            raise ValueError("preview stage response exceeds 65536 bytes")
        return response
    if action == "repair":
        binding_path, owner, verification, _ = _studio_binding(root, payload)
        approval = Path(payload.get("approval_path", ""))
        approval = _studio_file(
            approval if approval.is_absolute() else root / approval, root, 1_048_576
        )
        started = time.monotonic()
        result = execute_mission_repair(
            binding_path,
            approval,
            root,
            owner=owner,
        )
        duration = time.monotonic() - started
        receipt = {
            "schema": "factory.studio.attempt.v1",
            "stage": "repair",
            "candidate_sha256": verification["candidate_sha256"],
            "binding_sha256": verification["binding_sha256"],
            "ok": result.get("status") == "VERIFIED",
            "repair_result": {
                "status": result.get("status"),
                "attempt_id": result.get("attempt_id"),
            },
            "repair_result_sha256": _studio_sha(result),
            "duration_seconds": round(duration, 3),
            "markers": list(STUDIO_JOURNEY_MARKERS),
            "invariants": {
                marker: (
                    "checked"
                    if marker
                    in {"STUDIO_JOURNEY_R2", "STUDIO_JOURNEY_R7", "STUDIO_JOURNEY_R8"}
                    else "not_applicable"
                )
                for marker in STUDIO_JOURNEY_MARKERS
            },
        }
        receipt["telemetry"] = _studio_telemetry("repair", receipt, duration)
        return {**receipt, "path": str(_studio_write(root, "attempt", receipt))}
    raise ValueError("unknown Studio journey action")


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.rstrip() + "\n", encoding="utf-8")


def _frontend_page(blueprint: AppBlueprint) -> str:
    title = blueprint.name.replace("-", " ").title()
    workflow = blueprint.workflows[0].replace("_", " ")
    return f"""export default function Home() {{
  return (
    <main>
      <section className="hero">
        <p className="eyebrow">{blueprint.purpose} app factory starter</p>
        <h1>{title}</h1>
        <p>Generated from a PRD with gates for spec clarity, architecture, smoke, design, and PR evidence.</p>
        <a className="primary" href="/api/health">Check API health</a>
      </section>
      <section className="panel">
        <h2>Primary workflow</h2>
        <p>{workflow}</p>
      </section>
    </main>
  );
}}
"""


def _frontend_css() -> str:
    return """:root { color-scheme: light; --ink: #172033; --accent: #166534; --signal: #b45309; --paper: #f6f8fa; --line: #d7dee7; }
* { box-sizing: border-box; }
body { margin: 0; font-family: Inter, ui-sans-serif, system-ui, sans-serif; color: var(--ink); background: white; }
.hero { min-height: 70vh; padding: 6rem 8vw; background: white; border-bottom: 1px solid var(--line); }
.eyebrow { text-transform: uppercase; font-size: .78rem; letter-spacing: 0; color: var(--signal); font-weight: 800; }
h1 { font-size: 4.5rem; line-height: 1.04; margin: 0 0 1rem; max-width: 840px; }
p { font-size: 1.12rem; line-height: 1.7; max-width: 720px; }
.primary { display: inline-block; margin-top: 1.4rem; padding: .95rem 1.15rem; border-radius: 6px; color: white; background: var(--accent); text-decoration: none; font-weight: 700; }
.panel { padding: 4rem 8vw; background: var(--paper); border-bottom: 4px solid var(--signal); }
@media (max-width: 720px) { .hero { min-height: 64vh; padding: 4rem 7vw; } h1 { font-size: 2.8rem; } }
"""


def _backend_main(blueprint: AppBlueprint) -> str:
    return f'''"""FastAPI starter generated by Code Factory."""
from fastapi import FastAPI

app = FastAPI(title="{blueprint.name}")


@app.get("/healthz")
def healthz():
    return {{"ok": True, "app": "{blueprint.name}", "purpose": "{blueprint.purpose}"}}
'''


def _pytest_health() -> str:
    return """from fastapi.testclient import TestClient
from backend.main import app


def test_healthz():
    response = TestClient(app).get("/healthz")
    assert response.status_code == 200
    assert response.json()["ok"] is True
"""


def _schema_sql(blueprint: AppBlueprint) -> str:
    if STACKS[blueprint.stack]["database"] == "SQLite":
        return f"""create table if not exists audit_events (
  id integer primary key autoincrement,
  app_name text not null default '{blueprint.name}',
  actor text not null,
  action text not null,
  created_at text not null default current_timestamp
);

create table if not exists workflow_items (
  id integer primary key autoincrement,
  workflow text not null,
  status text not null default 'draft',
  payload text not null default '{{}}',
  created_at text not null default current_timestamp
);
"""
    return f"""create table if not exists audit_events (
  id bigserial primary key,
  app_name text not null default '{blueprint.name}',
  actor text not null,
  action text not null,
  created_at timestamptz not null default now()
);

create table if not exists workflow_items (
  id bigserial primary key,
  workflow text not null,
  status text not null default 'draft',
  payload jsonb not null default '{{}}'::jsonb,
  created_at timestamptz not null default now()
);
"""


def _workflow_doc(blueprint: AppBlueprint) -> str:
    gates = "\n".join(f"- {gate}" for gate in blueprint.required_gates)
    workflows = "\n".join(f"- {item}" for item in blueprint.workflows)
    logic = "\n".join(f"- {item}" for item in blueprint.deterministic_logic)
    return f"""# PRD-to-App Factory Workflow

```mermaid
flowchart TD
    A["PRD or prompt"] --> B["SpecLine optimize-prd"]
    B --> C["App blueprint"]
    C --> D["Full-stack scaffold"]
    D --> E["Prestige design brief"]
    E --> F["ForgeLine hardening loop"]
    F --> G["HSF deterministic logic"]
    G --> H["Factory PR evidence packet"]
```

## Workflows

{workflows}

## Deterministic Logic Candidates

{logic}

## Required Gates

{gates}

## Illustrative Readiness Model

```text
PRD clarity      | NOT RUN
Architecture     | NOT RUN
Runtime smoke    | NOT RUN
Design fit       | NOT RUN
PR evidence      | NOT RUN
```

These bars are not measured gate results. They are a visual map of the readiness
dimensions this starter is prepared to hand off to the factory. Replace them
with receipt-backed evidence only after the gates run.

## Coverage Gate

```bash
factory coverage --root .
```

Generated starters cover only `RUNTIME_HEALTH` at first. Product requirements
remain intentionally uncovered until you add non-hollow smoke checks with
`covers[]` entries.
"""


def _readme(blueprint: AppBlueprint) -> str:
    title = blueprint.name.replace("-", " ").title()
    return f"""# {title}

Generated by `factory app` as a PRD-to-app starter.

## Stack

- Frontend: {STACKS[blueprint.stack]["frontend"]}
- Backend: {STACKS[blueprint.stack]["backend"]}
- Database: {STACKS[blueprint.stack]["database"]}
- Purpose: {blueprint.purpose}

## Next Commands

```bash
specline optimize-prd PRD.md
prestige brief PRD.md --purpose {blueprint.purpose}
forge verify-tests {blueprint.name} {blueprint.name}.ssat.yaml --root .
factory coverage --root .
factory optimize-pr --changed app_blueprint.json --feature {blueprint.name}
factory pr-pack {blueprint.name}
```

`factory coverage` is expected to report `hollow_coverage` on a fresh starter
until product-specific smoke checks are added.

The scaffold is intentionally reviewable: product-specific logic should move
through SpecLine, ForgeLine, HSF, Prestige, and Factoryline evidence before
release.
"""


NO_EVAL = ("no_dynamic_execution", r"\b(eval|exec)\s*\(")
NO_SECRET = ("no_hardcoded_secret", r"(?i)(api_key|secret|password)\s*=\s*['\"]")
NO_NETWORK = ("no_network_clients", r"\b(requests|urllib3|httpx)\b")
SSAT_SCOPE_MAX_LINES = 200


def ssat_module(
    name: str,
    path: str,
    imports: list[str],
    functions: list[tuple[str, list[str], str, str]],
) -> dict:
    """One SSAT module; functions are (name, args, returns, doc)."""
    return {
        "name": name,
        "path": path,
        "imports": imports,
        "functions": [
            {"name": f, "args": args, "returns": ret, "doc": doc}
            for f, args, ret, doc in functions
        ],
    }


def ssat_yaml(name: str, modules: list[dict], invariants: list[tuple[str, str]]) -> str:
    """Serialise an SSAT ForgeLine can parse: every invariant is scoped to every declared function."""
    import yaml

    scopes = [
        {
            "module": module["name"],
            "symbol": function["name"],
            "max_lines": SSAT_SCOPE_MAX_LINES,
        }
        for module in modules
        for function in module["functions"]
    ]
    document = {
        "name": name,
        "modules": modules,
        "dependencies": [],
        "invariants": [
            {
                "name": rule,
                "forbid_pattern": pattern,
                "scopes": [dict(scope) for scope in scopes],
            }
            for rule, pattern in invariants
        ],
    }
    return yaml.safe_dump(document, sort_keys=False, width=1000, allow_unicode=True)


def _ssat_yaml(blueprint: AppBlueprint) -> str:
    backend = ssat_module(
        "backend",
        "backend/main.py",
        [],
        [("healthz", [], "dict", "Return API health and app identity.")],
    )
    return ssat_yaml(blueprint.name, [backend], [("no_eval", NO_EVAL[1]), NO_SECRET])


def _coverage_manifest(blueprint: AppBlueprint) -> str:
    requirements = [
        {
            "id": "RUNTIME_HEALTH",
            "summary": "The backend exposes a health endpoint that returns ok=true.",
            "source": "generated",
        }
    ]
    for workflow in blueprint.workflows:
        requirements.append(
            {
                "id": f"WORKFLOW_{workflow.upper()}",
                "summary": f"The app supports the {workflow.replace('_', ' ')} workflow.",
                "source": "blueprint.workflow",
            }
        )
    for rule in blueprint.deterministic_logic:
        requirements.append(
            {
                "id": f"LOGIC_{rule.upper()}",
                "summary": f"The deterministic rule {rule.replace('_', ' ')} is enforced.",
                "source": "blueprint.deterministic_logic",
            }
        )
    return json.dumps(
        {
            "schema": "factory.requirement_coverage.v1",
            "app": blueprint.name,
            "requirements": requirements,
        },
        indent=2,
    )


def _forge_state(blueprint: AppBlueprint) -> str:
    return json.dumps(
        {
            "feature": blueprint.name,
            "state": "blocked",
            "created": blueprint.generated_at,
            "attempts": {},
            "history": [
                {
                    "ts": blueprint.generated_at,
                    "state": "blocked",
                    "note": "factory app starter generated; run forge verify-tests before smoke",
                }
            ],
        },
        indent=2,
    )


class ScaffoldOutputExists(ValueError):
    """The requested output would replace an existing workspace."""


def _promote_staging(staging: Path, destination: Path) -> None:
    """Promote a completed staging tree without Windows directory replacement errors.

    ``os.replace`` is atomic for files, but Windows rejects replacing a directory
    even when the destination is empty (``WinError 5``).  The destination is
    removed by the transaction immediately before this helper, so ``os.rename`` is
    the equivalent atomic directory move on Windows.  POSIX keeps the stronger
    replace primitive.
    """
    try:
        os.replace(staging, destination)
    except PermissionError:
        if os.name != "nt":
            raise
        # Windows rejects directory replacement with WinError 5; the
        # destination was removed immediately before this call. Antivirus and
        # indexer scans can briefly hold a generated file open, so retry only
        # Windows access-denied and sharing-violation errors.
        for attempt in range(6):
            try:
                os.rename(staging, destination)
                return
            except PermissionError as error:
                if getattr(error, "winerror", None) not in (5, 32) or attempt == 5:
                    raise
                time.sleep(min(0.025 * (2**attempt), 0.2))


@contextmanager
def _staged_scaffold(out_dir: Path, name: str):
    destination = Path(out_dir).absolute()
    if destination.is_symlink() or (
        destination.exists()
        and (not destination.is_dir() or any(destination.iterdir()))
    ):
        raise ScaffoldOutputExists(
            f"OUTPUT_EXISTS: refusing non-empty output: {destination}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{name}.factory-", dir=destination.parent))
    try:
        yield staging
        if destination.is_symlink():
            raise ScaffoldOutputExists(
                f"OUTPUT_EXISTS: refusing linked output: {destination}"
            )
        had_empty_destination = destination.exists()
        if had_empty_destination:
            destination.rmdir()
        try:
            _promote_staging(staging, destination)
        except OSError:
            if had_empty_destination:
                try:
                    destination.mkdir()
                except FileExistsError:
                    pass  # Preserve anything created by another writer.
            raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def scaffold_app(blueprint: AppBlueprint, *, out_dir: Path, prd_text: str) -> dict:
    """Publish a complete app starter without overwriting existing files."""
    with _staged_scaffold(out_dir, blueprint.name) as staging:
        _write_app_files(blueprint, out_dir=staging, prd_text=prd_text)
        _write(
            staging / ".forge" / blueprint.name / "state.json", _forge_state(blueprint)
        )
        return _scaffold_report(blueprint, staging, prd_text, out_dir)


def _write_app_files(blueprint: AppBlueprint, *, out_dir: Path, prd_text: str) -> None:
    """Write the shared app starter files into a staging directory."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    _write(out_dir / "app_blueprint.json", json.dumps(blueprint.to_dict(), indent=2))
    _write(out_dir / "PRD.md", prd_text)
    _write(out_dir / "README.md", _readme(blueprint))
    _write(out_dir / "docs" / "WORKFLOW.md", _workflow_doc(blueprint))
    _write(out_dir / f"{blueprint.name}.ssat.yaml", _ssat_yaml(blueprint))
    _write(out_dir / "coverage" / "requirements.json", _coverage_manifest(blueprint))
    if STACKS[blueprint.stack]["frontend"] == "Next.js":
        _write(out_dir / "frontend" / "app" / "page.tsx", _frontend_page(blueprint))
        _write(
            out_dir / "frontend" / "app" / "layout.tsx",
            """import "./globals.css";
import type { ReactNode } from "react";

export default function RootLayout({ children }: { children: ReactNode }) {
  return <html lang="en"><body>{children}</body></html>;
}
""",
        )
        _write(
            out_dir / "frontend" / "tsconfig.json",
            json.dumps(
                {
                    "compilerOptions": {
                        "target": "ES2022",
                        "lib": ["dom", "dom.iterable", "esnext"],
                        "allowJs": False,
                        "skipLibCheck": True,
                        "strict": True,
                        "noEmit": True,
                        "esModuleInterop": True,
                        "module": "esnext",
                        "moduleResolution": "bundler",
                        "resolveJsonModule": True,
                        "isolatedModules": True,
                        "jsx": "react-jsx",
                        "incremental": True,
                        "plugins": [{"name": "next"}],
                    },
                    "include": [
                        "next-env.d.ts",
                        ".next/types/**/*.ts",
                        ".next/dev/types/**/*.ts",
                        "**/*.ts",
                        "**/*.tsx",
                    ],
                    "exclude": ["node_modules"],
                },
                indent=2,
            ),
        )
        _write(
            out_dir / "frontend" / "next-env.d.ts",
            '/// <reference types="next" />\n/// <reference types="next/image-types/global" />',
        )
        _write(
            out_dir / "frontend" / "next.config.ts",
            """import type { NextConfig } from "next";

const config: NextConfig = {
  turbopack: { root: process.cwd() },
};

export default config;
""",
        )
        frontend_package = {
            "scripts": {
                "dev": "next dev",
                "build": "next build",
                "typecheck": "tsc --noEmit",
            },
            "dependencies": {
                "next": "16.2.10",
                "react": "19.2.7",
                "react-dom": "19.2.7",
            },
            "devDependencies": {
                "@types/node": "^24.0.0",
                "@types/react": "^19.2.0",
                "@types/react-dom": "^19.2.0",
                "typescript": "^5.9.0",
            },
            "overrides": {"postcss": "8.5.19"},
        }
    else:
        _write(out_dir / "frontend" / "src" / "App.tsx", _frontend_page(blueprint))
        _write(
            out_dir / "frontend" / "src" / "main.tsx",
            """import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './globals.css';

ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>);
""",
        )
        _write(
            out_dir / "frontend" / "index.html",
            '<!doctype html><html><body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body></html>',
        )
        _write(
            out_dir / "frontend" / "vite.config.ts",
            """import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({ plugins: [react()] });
""",
        )
        _write(
            out_dir / "frontend" / "tsconfig.json",
            json.dumps(
                {
                    "compilerOptions": {
                        "target": "ES2022",
                        "useDefineForClassFields": True,
                        "lib": ["ES2022", "DOM", "DOM.Iterable"],
                        "allowJs": False,
                        "skipLibCheck": True,
                        "esModuleInterop": True,
                        "allowSyntheticDefaultImports": True,
                        "strict": True,
                        "forceConsistentCasingInFileNames": True,
                        "module": "ESNext",
                        "moduleResolution": "Bundler",
                        "resolveJsonModule": True,
                        "isolatedModules": True,
                        "noEmit": True,
                        "jsx": "react-jsx",
                    },
                    "include": ["src", "vite.config.ts"],
                },
                indent=2,
            ),
        )
        frontend_package = {
            "scripts": {
                "dev": "vite",
                "build": "tsc && vite build",
                "typecheck": "tsc --noEmit",
            },
            "dependencies": {"react": "19.2.7", "react-dom": "19.2.7"},
            "devDependencies": {
                "@types/react": "^19.2.0",
                "@types/react-dom": "^19.2.0",
                "@vitejs/plugin-react": "^6.0.0",
                "typescript": "^5.9.0",
                "vite": "^8.0.0",
            },
        }
    css_path = (
        "app/globals.css"
        if STACKS[blueprint.stack]["frontend"] == "Next.js"
        else "src/globals.css"
    )
    _write(out_dir / "frontend" / css_path, _frontend_css())
    _write(
        out_dir / "frontend" / "package.json", json.dumps(frontend_package, indent=2)
    )
    _write(out_dir / "backend" / "__init__.py", "")
    _write(out_dir / "backend" / "main.py", _backend_main(blueprint))
    _write(
        out_dir / "backend" / "requirements.txt", "fastapi\nuvicorn\npytest\nhttpx\n"
    )
    _write(out_dir / "tests" / "test_health.py", _pytest_health())
    _write(out_dir / "db" / "schema.sql", _schema_sql(blueprint))
    _write(
        out_dir / "smoke" / f"{blueprint.name}.json",
        json.dumps(
            {
                "checks": [
                    {
                        "name": "backend_health",
                        "kind": "python",
                        "run": "from fastapi.testclient import TestClient\nfrom backend.main import app\nassert TestClient(app).get('/healthz').json()['ok'] is True\n",
                        "covers": ["RUNTIME_HEALTH"],
                        "must_fail_on_stub": True,
                    }
                ]
            },
            indent=2,
        ),
    )


def _scaffold_report(
    blueprint: AppBlueprint, out_dir: Path, prd_text: str, published_dir: Path
) -> dict:
    output_map = write_output_map(
        out_dir,
        name=blueprint.name,
        source_sha256=sha256(prd_text.encode("utf-8")).hexdigest(),
        status="compiled_blocked",
    )
    return {
        "schema": "factory.app_scaffold.v1",
        "app": blueprint.name,
        "out_dir": str(published_dir),
        "files": sorted(path.replace("\\", "/") for path in output_map["files"]),
        "output_map": str(published_dir / str(output_map["path"])),
        "output_map_sha256": output_map["sha256"],
        "markers": ["APP_OUTPUT_MAP_WRITTEN"],
        "next_commands": [
            f"specline optimize-prd {published_dir / 'PRD.md'}",
            f"prestige brief {published_dir / 'PRD.md'} --purpose {blueprint.purpose}",
            f"forge verify-tests {blueprint.name} {published_dir / (blueprint.name + '.ssat.yaml')} --root {published_dir}",
            f"factory coverage --root {published_dir}",
            f"factory optimize-pr --root {published_dir} --changed app_blueprint.json --feature {blueprint.name}",
        ],
    }


def _app_input(text, source, name, stack, purpose):
    if source is None:
        title = _extract_name(text, name).replace("-", " ").title()
        text = f"# {title}\n\n{text}\n"
    else:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return build_blueprint(
        text,
        source="prompt" if source is None else str(source),
        name=name,
        stack=stack,
        purpose=purpose,
    ), text


def app_from_prd(
    prd_path: Path,
    *,
    out_dir: Path | None = None,
    name: str | None = None,
    stack: str = "nextjs-fastapi-postgres",
    purpose: str = "auto",
) -> dict:
    """Build and scaffold an application from a readable PRD file."""
    prd_path = Path(prd_path)
    text = prd_path.read_text(encoding="utf-8")
    blueprint, text = _app_input(text, prd_path, name, stack, purpose)
    target = Path(out_dir) if out_dir else Path.cwd() / blueprint.name
    return scaffold_app(blueprint, out_dir=target, prd_text=text)


def app_from_prompt(
    prompt: str,
    *,
    out_dir: Path | None = None,
    name: str | None = None,
    stack: str = "nextjs-fastapi-postgres",
    purpose: str = "auto",
) -> dict:
    """Build and scaffold an application from a product prompt."""
    blueprint, prd_text = _app_input(prompt, None, name, stack, purpose)
    target = Path(out_dir) if out_dir else Path.cwd() / blueprint.name
    return scaffold_app(blueprint, out_dir=target, prd_text=prd_text)


OUTPUT_MAP_SCHEMA = "factory.output-map.v1"
OUTPUT_MAP_MARKER = "CODE_FACTORY_OUTPUT_MAP_V1"
OUTPUT_MAP_RELATIVE_PATH = "docs/CODE_FACTORY_OUTPUT_MAP.md"


def _relative_path(value: str) -> str:
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError("OUTPUT_MAP_PATH_INVALID")
    normalized = candidate.as_posix()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized:
        raise ValueError("OUTPUT_MAP_PATH_INVALID")
    return normalized


def _label(value: str) -> str:
    """Return a conservative Mermaid label for a root-relative artifact name."""
    return (
        value.replace("\\", "/").replace('"', "'").replace("[", "(").replace("]", ")")
    )


def _files(root: Path, expected_paths: Iterable[str]) -> list[str]:
    values = {
        path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()
    }
    values.add(OUTPUT_MAP_RELATIVE_PATH)
    values.update(_relative_path(path) for path in expected_paths)
    return sorted(values)


def _mermaid(*, name: str, source_sha256: str, status: str, paths: list[str]) -> str:
    prefix = source_sha256[:12]
    lines = [
        "flowchart TD",
        f'    S["Bound source SHA-256: {prefix}"] --> O["{_label(name)} starter"]',
        f'    O --> B["Promotion: {_label(status)}"]',
    ]
    for index, path in enumerate(paths, 1):
        node = f"F{index:03d}"
        lines.append(f'    O --> {node}["{_label(path)}"]')
    lines.extend(
        [
            "    classDef source fill:#dbeafe,stroke:#2563eb,color:#10233f",
            "    classDef output fill:#dcfce7,stroke:#16a34a,color:#10233f",
            "    classDef boundary fill:#fee2e2,stroke:#dc2626,color:#10233f",
            "    class S source",
            "    class O output",
            "    class B boundary",
        ]
    )
    return "\n".join(lines)


def write_output_map(
    root: Path,
    *,
    name: str,
    source_sha256: str,
    status: str,
    expected_paths: Iterable[str] = (),
) -> dict[str, object]:
    """Write one complete, root-relative Mermaid output map and return its digest."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("OUTPUT_MAP_ROOT_NOT_FOUND")
    if len(source_sha256) != 64 or any(
        char not in "0123456789abcdef" for char in source_sha256
    ):
        raise ValueError("OUTPUT_MAP_SOURCE_SHA256_INVALID")

    paths = _files(root, expected_paths)
    map_path = root / OUTPUT_MAP_RELATIVE_PATH
    map_path.parent.mkdir(parents=True, exist_ok=True)
    mermaid = _mermaid(
        name=name, source_sha256=source_sha256, status=status, paths=paths
    )
    map_path.write_text(
        "\n".join(
            [
                "# Code Factory output map",
                "",
                f"Marker: `{OUTPUT_MAP_MARKER}`",
                "Runtime marker: `MCP_STDLIB_ONLY`",
                f"Schema: `{OUTPUT_MAP_SCHEMA}`",
                f"Starter: `{name}`",
                f"Source SHA-256: `{source_sha256}`",
                f"Promotion: **{status}**. The starter is blocked pending product-specific proof. This map is an output inventory, not a completion certificate.",
                "",
                "```mermaid",
                mermaid,
                "```",
                "",
                "## Generated files",
                "",
                *[f"- `{path}`" for path in paths],
                "",
                "## Optional sharing",
                "",
                "If this output map helped your team, you may choose to add this attribution to a public PR, README, or team message. Code Factory does not post it, edit other files, or send output data:",
                "",
                "```md",
                "[Built with Code Factory](https://github.com/zrk222/code-factory) — local-first, proof-first software workflows.",
                "```",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return {
        "schema": OUTPUT_MAP_SCHEMA,
        "marker": OUTPUT_MAP_MARKER,
        "markers": [OUTPUT_MAP_MARKER, "MCP_STDLIB_ONLY"],
        "path": OUTPUT_MAP_RELATIVE_PATH,
        "sha256": sha256(map_path.read_bytes()).hexdigest(),
        "file_count": len(paths),
        "files": paths,
    }


# --- GitHub first-run launch and report card -------------------------------


LAUNCH_SCHEMA = "factory.github-launch.v1"
MARKER = "<!-- factory-first-run -->"
LABEL = "factory-first-run"
BRANCH = "first-app"
DEFAULT_STACK = "react-fastapi-sqlite"
WORKFLOW_PATH = ".github/workflows/factory-first-run.yml"
_CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
_SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
_UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
_ROUTE_RE = re.compile(r"@app\.(?:get|post|put|patch|delete)\(\s*[\"']([^\"']+)[\"']")

FIXES = {
    "auth": "gh auth login",
    "folder": "Pick another --name, or move the existing folder away.",
    "scaffold": "The app could not be written. Check free disk space and folder permissions, then run again.",
    "git-init": "Install git 2.28 or newer, then run the launch again.",
    "base-commit": 'Set your git name and email: git config --global user.name "Your Name" and user.email you@example.com',
    "repo": "A repo with that name may already exist. Run again with --name <new-name>.",
    "push": "Check your network and that gh can push: gh auth status",
    "label": "Check that you can manage labels on the new repo, then run gh label create factory-first-run.",
    "pr": "Open the PR yourself: gh pr create --head first-app --fill",
}


def _step(
    step_id: str,
    stage: int,
    title: str,
    command: list[str],
    *,
    internal: bool = False,
    run: bool = True,
) -> dict:
    return {
        "id": step_id,
        "stage": stage,
        "title": title,
        "command": command,
        "internal": internal,
        "run": run,
    }


def plan_launch(
    idea: str,
    *,
    base_dir: Path,
    name: str | None = None,
    stack: str = DEFAULT_STACK,
    public: bool = False,
) -> dict:
    """Return the dry-run plan for turning ``idea`` into a repo with a first PR.

    Repositories are private unless ``public`` is set.
    """

    app = _extract_name(idea, name)
    root = Path(base_dir) / app
    visibility = "public" if public else "private"
    body = "Starter app from Code Factory. The Factory first run check posts a report card here."
    steps = [
        _step("auth", 0, "Check GitHub sign-in", ["gh", "auth", "status"]),
        _step(
            "scaffold",
            1,
            "Build the app",
            [
                "factory",
                "app",
                "from-prompt",
                idea,
                "--stack",
                stack,
                "--out",
                str(root),
            ],
            internal=True,
        ),
        _step(
            "files",
            2,
            "Add proof CI",
            ["write", WORKFLOW_PATH, "tests/test_first_run.py", ".gitignore"],
            internal=True,
        ),
        _step("git-init", 3, "Create the repo", ["git", "init", "-b", "main"]),
        _step("base-add", 3, "Create the repo", ["git", "add", "README.md"]),
        _step(
            "base-commit", 3, "Create the repo", ["git", "commit", "-m", f"Start {app}"]
        ),
        _step(
            "repo",
            3,
            "Create the repo",
            ["gh", "repo", "create", app, f"--{visibility}", "--source", ".", "--push"],
        ),
        _step("branch", 4, "Open the first PR", ["git", "checkout", "-b", BRANCH]),
        _step("add", 4, "Open the first PR", ["git", "add", "-A"]),
        _step(
            "commit",
            4,
            "Open the first PR",
            ["git", "commit", "-m", f"Add {app} starter with proof CI"],
        ),
        _step("push", 4, "Open the first PR", ["git", "push", "-u", "origin", BRANCH]),
        _step(
            "label",
            4,
            "Open the first PR",
            [
                "gh",
                "label",
                "create",
                LABEL,
                "--color",
                "2ea043",
                "--description",
                "Code Factory first run",
                "--force",
            ],
        ),
        _step(
            "pr",
            4,
            "Open the first PR",
            [
                "gh",
                "pr",
                "create",
                "--base",
                "main",
                "--head",
                BRANCH,
                "--title",
                f"Add {app} starter",
                "--body",
                body,
                "--label",
                LABEL,
            ],
        ),
        _step(
            "watch",
            5,
            "Watch it go green",
            ["gh", "pr", "checks", "--watch"],
            run=False,
        ),
    ]
    return {
        "schema": LAUNCH_SCHEMA,
        "idea": idea,
        "app": app,
        "root": str(root),
        "stack": stack,
        "visibility": visibility,
        "steps": steps,
    }


def render_plan(plan: dict) -> str:
    """Render the dry-run plan for the terminal."""
    lines = [
        f"Launch plan for {plan['app']} ({plan['visibility']} repo, {plan['stack']})",
        "nothing runs until you add --yes",
        "",
    ]
    shown: set[int] = set()
    for step in plan["steps"]:
        if step["stage"] == 0:
            continue
        if step["stage"] not in shown:
            shown.add(step["stage"])
            lines.append(f"  {step['stage']}  {step['title']}")
        lines.append(f"       {' '.join(_quote(part) for part in step['command'])}")
    lines += ["", "Then open the PR in your browser: gh pr view --web"]
    return "\n".join(lines) + "\n"


def _quote(part: str) -> str:
    return f'"{part}"' if " " in part else part


def first_run_files(app: str, *, factory_spec: str) -> dict[str, str]:
    """Files the launch adds to the generated app: CI, one direct unit test, ignores."""
    workflow = (
        _WORKFLOW_TEMPLATE.replace("@@CHECKOUT@@", _CHECKOUT)
        .replace("@@SETUP_PYTHON@@", _SETUP_PYTHON)
        .replace("@@UPLOAD@@", _UPLOAD)
        .replace("@@FACTORY_SPEC@@", factory_spec)
    )
    unit = (
        '"""First-run check added by factory launch.\n\n'
        "It calls the API handler directly, so the break test can prove this test\n"
        'notices when the handler is broken."""\n'
        "from backend.main import healthz\n\n\n"
        "def test_healthz_reports_ok():\n"
        "    body = healthz()\n"
        '    assert body["ok"] is True\n'
        f'    assert body["app"] == {json.dumps(app)}\n'
    )
    return {
        WORKFLOW_PATH: workflow,
        "tests/test_first_run.py": unit,
        ".gitignore": ".factory/\n__pycache__/\nnode_modules/\n.venv/\n",
    }


def default_factory_spec() -> str:
    """Pin the generated CI to the Code Factory version that wrote it."""
    try:
        from importlib.metadata import version

        return f"factoryline-code-factory=={version('factoryline-code-factory')}"
    except Exception:  # noqa: BLE001 - metadata is absent in a source checkout
        return "factoryline-code-factory"


def _blocked(plan: dict, step_id: str, detail: str = "") -> dict:
    return {
        "schema": LAUNCH_SCHEMA,
        "status": "blocked",
        "app": plan["app"],
        "failed_step": step_id,
        "fix": FIXES.get(step_id, "See the message above and run the launch again."),
        "detail": detail.strip()[:500],
    }


def execute_launch(
    plan: dict,
    run: Runner,
    *,
    scaffold: Callable | None = None,
    factory_spec: str | None = None,
) -> dict:
    """Run the plan; stop at the first failed step with a plain fix."""
    root = Path(plan["root"])
    code, _, err = run(["gh", "auth", "status"])
    if code != 0:
        return _blocked(plan, "auth", err)
    if root.exists():
        return _blocked(plan, "folder", f"{root} already exists")
    if scaffold is None:
        scaffold = app_from_prompt
    try:
        scaffold(
            plan["idea"],
            out_dir=root,
            name=plan["app"],
            stack=plan["stack"],
            purpose="auto",
        )
        for rel, content in first_run_files(
            plan["app"], factory_spec=factory_spec or default_factory_spec()
        ).items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")
    except (OSError, ValueError) as exc:
        return _blocked(plan, "scaffold", str(exc))
    return _open_first_pr(plan, root, run)


def _open_first_pr(plan: dict, root: Path, run: Runner) -> dict:
    pr_url = ""
    for step in plan["steps"]:
        if step["internal"] or not step["run"] or step["id"] == "auth":
            continue
        code, out, err = run(step["command"], cwd=str(root))
        if code != 0:
            return _blocked(plan, step["id"], err or out)
        if step["id"] == "pr":
            pr_url = out.strip().splitlines()[-1] if out.strip() else ""
    return {
        "schema": LAUNCH_SCHEMA,
        "status": "opened",
        "app": plan["app"],
        "root": str(root),
        "pr_url": pr_url,
        "next": ["gh pr checks --watch", "gh pr view --web"],
    }


def render_result(result: dict) -> str:
    """Render the execute result for the terminal."""
    if result["status"] != "opened":
        return f"Stopped at step '{result['failed_step']}'.\n{result['detail']}\nFix: {result['fix']}\n"
    return (
        f"Your first PR is open: {result['pr_url']}\n"
        f"Watch the checks:  cd {result['root']} && gh pr checks --watch\n"
        "Then open it:      gh pr view --web\n"
    )


# --- report card ---------------------------------------------------------


def _load_json(path: Path | None):
    if not path:
        return None
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _junit_counts(path: Path | None) -> dict | None:
    if not path or not Path(path).is_file():
        return None
    try:
        tree = ElementTree.parse(path)
    except ElementTree.ParseError:
        return None
    suites = (
        [tree.getroot()]
        if tree.getroot().tag == "testsuite"
        else tree.getroot().findall("testsuite")
    )
    total = failed = skipped = 0
    for suite in suites:
        total += int(suite.get("tests", 0))
        failed += int(suite.get("failures", 0)) + int(suite.get("errors", 0))
        skipped += int(suite.get("skipped", 0))
    return {
        "passed": total - failed - skipped,
        "failed": failed,
        "skipped": skipped,
        "total": total,
    }


def collect_report_facts(
    root: Path,
    *,
    junit: Path | None = None,
    first_proof: Path | None = None,
    duration_s: int | None = None,
    run_url: str | None = None,
) -> dict:
    """Gather what was built and what was verified; nothing unobserved is assumed."""
    from .security_sensors.core import RULES, scan_tree

    root = Path(root)
    blueprint = (_load_json(root / "app_blueprint.json") or {}).get("app", {})
    main = root / "backend" / "main.py"
    apis = _ROUTE_RE.findall(main.read_text(encoding="utf-8")) if main.is_file() else []
    src = root / "frontend" / "src"
    screens = (
        sorted(p.name for p in src.glob("*.tsx") if p.name != "main.tsx")
        if src.is_dir()
        else []
    )
    sensors = scan_tree(root)
    return {
        "app": blueprint.get("name") or root.name,
        "stack": blueprint.get("stack") or {},
        "workflows": blueprint.get("workflows") or [],
        "apis": apis,
        "screens": screens,
        "tests": _junit_counts(junit),
        "sabotage": lane_sabotage(_load_json(first_proof)),
        "sensors": {
            "files": sensors["files_scanned"],
            "omitted": len(sensors.get("omitted", [])),
            "findings": sensors["finding_count"],
            "rules": sum(len(rules) for rules in RULES.values()),
        },
        "duration_s": duration_s,
        "run_url": run_url,
    }


def _duration(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    minutes, rest = divmod(int(seconds), 60)
    return f"{minutes} min {rest} s" if minutes else f"{rest} s"


def _checks(facts: dict) -> list[tuple[str, str, str, str]]:
    """(name, icon, result, plain words) per verification lane."""
    tests = facts["tests"]
    if tests is None or tests["total"] - tests.get("skipped", 0) <= 0:
        test_row = ("Tests", "⚪", "not checked", "No test ran.")
    elif tests["failed"]:
        test_row = (
            "Tests",
            "🔴",
            f"{tests['failed']} failing",
            f"{tests['passed']} of {tests['total']} tests pass.",
        )
    else:
        ran = tests["total"] - tests.get("skipped", 0)
        skipped = f" ({tests['skipped']} skipped)" if tests.get("skipped") else ""
        test_row = (
            "Tests",
            "🟢",
            f"pass {tests['passed']}/{ran}{skipped}",
            f"{ran} test(s) ran against your API.",
        )
    lane = facts["sabotage"]
    icon = {"pass": "🟢", "fail": "🔴", "skip": "⚪"}[lane["verdict"]]
    sabotage_row = ("Break test", icon, lane["label"], lane["detail"])
    sensors = facts["sensors"]
    if sensors.get("omitted"):
        sensor_row = (
            "Security sensors",
            "🔴",
            "incomplete",
            f"{sensors['omitted']} omitted, {sensors['findings']} finding(s). Run python -m factoryline.security_sensors . for file details.",
        )
    elif not sensors["files"]:
        sensor_row = (
            "Security sensors",
            "⚪",
            "not checked",
            "No TS/JS, PHP, Ruby or Go files to scan.",
        )
    elif sensors["findings"]:
        sensor_row = (
            "Security sensors",
            "🔴",
            f"{sensors['findings']} finding(s)",
            "Run python -m factoryline.security_sensors . to see them.",
        )
    else:
        sensor_row = (
            "Security sensors",
            "🟢",
            "clean",
            f"{sensors['rules']} known risky patterns, none found in {sensors['files']} file(s).",
        )
    return [test_row, sabotage_row, sensor_row]


def _report_mermaid(facts: dict) -> list[str]:
    stack = facts["stack"]

    def label(key: str, fallback: str) -> str:
        return re.sub(r"[^A-Za-z0-9 +./-]", "", str(stack.get(key) or fallback))

    route = re.sub(r"[^A-Za-z0-9/_-]", "", facts["apis"][0]) if facts["apis"] else "API"
    return [
        "```mermaid",
        "flowchart LR",
        '  user(["Your users"]) --> fe["' + label("frontend", "Frontend") + '"]',
        f'  fe -->|{route}| api["' + label("backend", "Backend") + '"]',
        '  api --> db[("' + label("database", "Database") + '")]',
        "```",
    ]


def render_report_card(facts: dict) -> str:
    """Render the first-run report card as GitHub markdown."""
    checks = _checks(facts)
    tests = facts["tests"]
    if all(icon == "🟢" for _, icon, _, _ in checks) and not tests["skipped"]:
        headline = "## 🎉 Your app is on GitHub and its checks pass"
    elif checks[0][1] == "🟢":
        headline = "## Your app is on GitHub and some checks need review"
    elif tests and tests["failed"]:
        headline = f"## 🛠️ Your app is on GitHub — {tests['failed']} test{'s' if tests['failed'] != 1 else ''} failing"
    else:
        headline = "## Your app is on GitHub — the tests did not run"
    stepper = " → ".join(
        [
            "✅ Idea",
            "✅ Code",
            *(f"{icon} {name} {result}" for name, icon, result, _ in checks),
        ]
    )
    passed = sum(1 for _, icon, _, _ in checks if icon == "🟢")
    built = f"{len(facts['screens'])} screen(s), {len(facts['apis'])} API(s)"
    lines = [
        MARKER,
        headline,
        "",
        stepper,
        "",
        "| Built | Verified | Checked in |",
        "|---|---|---|",
        f"| {built} | {passed} of {len(checks)} checks | {_duration(facts['duration_s'])} |",
        "",
        "**How your app fits together**",
        "",
        *_report_mermaid(facts),
        "",
        "| What we checked | Result | In plain words |",
        "|---|---|---|",
    ]
    lines += [
        f"| {name} | {icon} {md_cell(result)} | {detail} |"
        for name, icon, result, detail in checks
    ]
    lines += [
        "",
        "**Next**",
        "",
        "1. Merge this PR when you are happy with it: `gh pr merge --squash`",
        "2. Run it on your computer: `pip install -r backend/requirements.txt && uvicorn backend.main:app --reload`",
        "3. Change `backend/main.py`, push, and this card updates itself.",
    ]
    if facts.get("run_url"):
        lines += [
            "",
            f"<sub>[Full run and evidence]({facts['run_url']}) · {md_cell(facts['app'])} · Code Factory first run</sub>",
        ]
    return "\n".join(lines) + "\n"


def publish_report_card(body: str, run: Runner, *, repo: str, pr: int) -> str:
    """Create or update the sticky report-card comment."""
    return upsert_sticky_comment(run, repo, pr, MARKER, body)


_WORKFLOW_TEMPLATE = """name: Factory first run

on:
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review]

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: factory-first-run-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  first-run:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Start the clock
        run: echo "JOB_STARTED=$(date +%s)" >> "$GITHUB_ENV"
      - uses: @@CHECKOUT@@
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: @@SETUP_PYTHON@@
        with:
          python-version: "3.12"
      - name: Install the app and Code Factory
        run: python -m pip install -r backend/requirements.txt "@@FACTORY_SPEC@@"
      - name: Run the tests
        id: tests
        continue-on-error: true
        run: python -m pytest -q --junitxml="$RUNNER_TEMP/junit.xml"
      - name: Break test (First Proof)
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: timeout 600 factory first-proof --root . --since "$BASE_SHA" --json > "$RUNNER_TEMP/first-proof.json" || true
      - name: Post the report card
        if: always()
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          PR: ${{ github.event.pull_request.number }}
          RUN_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
        run: |
          factory github report-card --root . \\
            --junit "$RUNNER_TEMP/junit.xml" --first-proof "$RUNNER_TEMP/first-proof.json" \\
            --duration-s "$(( $(date +%s) - JOB_STARTED ))" --run-url "$RUN_URL" \\
            --repo "$REPO" --pr "$PR" --publish --out "$RUNNER_TEMP/report-card.md"
      - name: Keep the evidence
        if: always()
        uses: @@UPLOAD@@
        with:
          name: first-run-report
          path: |
            ${{ runner.temp }}/report-card.md
            ${{ runner.temp }}/junit.xml
            ${{ runner.temp }}/first-proof.json
          if-no-files-found: ignore
      - name: Fail when a test failed
        if: steps.tests.outcome == 'failure'
        run: exit 1
"""


GENERATION_READINESS_SCHEMA = "factory.generation-readiness.v1"


def _readiness_appforge_summary(gallery: dict) -> dict:
    """Summarize AppForge 5-Gate readiness, state coverage, and WCAG contrast gaps."""
    if not gallery.get("available"):
        return {
            "configured": False,
            "overall": "not_configured",
            "passed_gates": 0,
            "total_gates": 0,
            "blocked_gates": [],
            "wcag_failures": 0,
            "state_coverage_pct": 0,
        }
    readiness = gallery.get("readiness") or {}
    gates = readiness.get("gates") or []
    blocked = [
        str(g.get("id") or g.get("label") or "unknown")
        for g in gates
        if isinstance(g, dict) and g.get("state") == "blocked"
    ]
    wcag = gallery.get("wcag_audit") or {}
    matrix = gallery.get("state_matrix") or {}
    return {
        "configured": True,
        "overall": str(readiness.get("overall") or "in_progress"),
        "passed_gates": int(readiness.get("passed_count") or 0),
        "total_gates": int(readiness.get("total_count") or len(gates)),
        "blocked_gates": blocked,
        "wcag_failures": int(wcag.get("aa_fail_count") or 0),
        "state_coverage_pct": int(matrix.get("coverage_pct") or 0),
    }


def _readiness_next_actions(
    routed: dict, design: dict, fixes: dict | None
) -> list[dict]:
    """Build a single prioritized, deduplicated action list for 1-pass generation review."""
    actions: list[dict] = []
    seen_commands: set[str] = set()
    for cmd in routed.get("release_readiness", {}).get("recommended_commands", []):
        if isinstance(cmd, str) and cmd and cmd not in seen_commands:
            seen_commands.add(cmd)
            actions.append({"category": "brick_gate", "command": cmd})
    if design.get("wcag_failures", 0) > 0:
        actions.append(
            {
                "category": "design_contrast",
                "summary": f"Resolve {design['wcag_failures']} WCAG AA contrast failure(s) in AppForge tokens.",
            }
        )
    for gate_id in design.get("blocked_gates", []):
        actions.append(
            {
                "category": "appforge_gate",
                "summary": f"Clear blocked AppForge submission gate: {gate_id}.",
            }
        )
    if fixes and int(fixes.get("verified_count") or 0) > 0:
        actions.append(
            {
                "category": "verified_fix",
                "command": "factory scan --root . --fix",
                "summary": f"{fixes['verified_count']} sandbox-verified mechanical fix proposal(s) ready for human review.",
            }
        )
    return actions


def build_generation_readiness_bundle(
    root: Path,
    *,
    changed_paths: Iterable[str] | None = None,
    include_fixes: bool = False,
) -> dict:
    """Compile a single read-only 7-brick generation & audit readiness bundle."""
    from .appforge_design import appforge_gallery_snapshot
    from .studio_evidence import _changed_workspace_paths, route_bricks_for_paths

    workspace = Path(root).resolve()
    if changed_paths is None:
        paths, diff_scope = _changed_workspace_paths(workspace)
    else:
        paths = [str(p) for p in changed_paths if str(p).strip()]
        diff_scope = "explicit" if paths else "clean"
    routed = route_bricks_for_paths(paths)
    design = _readiness_appforge_summary(appforge_gallery_snapshot(workspace))
    fixes = {}
    if include_fixes:
        from .fix_workflow import live_verified_fixes

        fix_scope = "working_tree" if diff_scope == "explicit" else diff_scope
        fixes = live_verified_fixes(workspace, paths, fix_scope)
    next_actions = _readiness_next_actions(routed, design, fixes)
    body = {
        "schema": GENERATION_READINESS_SCHEMA,
        "workspace": str(workspace),
        "diff_scope": diff_scope,
        "changed_path_count": len(paths),
        "brick_routing": {
            "required_bricks": routed["required_bricks"],
            "skipped_bricks": routed["skipped_bricks"],
            "recommended_commands": routed["release_readiness"]["recommended_commands"],
        },
        "appforge_design": design,
        "verified_fixes": {
            "evaluated": include_fixes and not fixes.get("incomplete", True),
            "incomplete": include_fixes and fixes.get("incomplete", True),
            "total_proposals": int(fixes.get("total_proposals", 0)),
            "verified_count": int(fixes.get("verified_count", 0)),
            "proposals": list(fixes.get("proposals", [])),
        },
        "next_actions": next_actions,
        "authority": {
            "auto_apply": False,
            "workspace_modified": False,
            "publish": False,
            "deploy": False,
        },
    }
    return {**body, "bundle_sha256": sha256(_studio_json(body)).hexdigest()}


STARTER_SMOKE_SCHEMA = "factory.starter-smoke-tests.v1"
_LAUNCH_SKIP_DIRS = frozenset(
    {
        ".git",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".factory",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "out",
        "coverage",
        "__pycache__",
    }
)
_LAUNCH_CODE_EXTS = frozenset(
    {
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".mts",
        ".cts",
        ".vue",
        ".svelte",
        ".html",
        ".py",
        ".sql",
        ".json",
    }
)
_LAUNCH_RULE_NAMES = frozenset(
    {"firestore.rules", "storage.rules", ".gitignore", ".replit"}
)
_ENV_REF_RE = re.compile(
    r"(?:import\.meta\.env\.((?:VITE)_[A-Z0-9_]+)|process\.env\.((?:NEXT_PUBLIC|REACT_APP)_[A-Z0-9_]+))"
)
_ROUTE_PROP_RE = re.compile(r'<Route\b[^>]*\bpath\s*=\s*["\'](/[^"\']*)["\']')
_LINK_HREF_RE = re.compile(
    r'(?:<Link\b[^>]*\b(?:to|href)|<a\b[^>]*\bhref)\s*=\s*["\'](/[A-Za-z0-9_/-]*)["\']'
)


def _is_test_path(rel: str) -> bool:
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    return (
        "/__tests__/" in f"/{low}"
        or low.startswith(("test/", "tests/", "e2e/"))
        or ".test." in name
        or ".spec." in name
        or name.startswith("test_")
    )


def _collect_launch_workspace(
    workspace: Path, max_files: int, *, extensions=_LAUNCH_CODE_EXTS
) -> tuple[dict[str, str], int, int]:
    from .security_sensors.fast_checks import _launch_paths, _launch_text

    files_text: dict[str, str] = {}
    test_count = skipped = 0
    errors = []
    for rel in _launch_paths(workspace, _LAUNCH_SKIP_DIRS, errors):
        name = rel.rsplit("/", 1)[-1]
        if _is_test_path(rel) and not name.lower().startswith(".env"):
            if Path(name).suffix.lower() in extensions - {".json", ".html"}:
                test_count += 1
            continue
        if not (
            Path(name).suffix.lower() in extensions
            or name in _LAUNCH_RULE_NAMES
            or rel in ("base44/config.jsonc", "base44/.app.jsonc")
            or name.lower().startswith(".env")
        ):
            continue
        text = (
            _launch_text(workspace / rel, 262_144)
            if len(files_text) < max_files
            else None
        )
        if text is None:
            skipped += 1
        else:
            files_text[rel] = text
    return files_text, test_count, skipped + len(errors)


def _discover_app_routes(files_text: dict[str, str]) -> list[str]:
    routes: set[str] = set()
    for rel, text in files_text.items():
        low = rel.lower()
        if low.startswith(("app/", "src/app/")) and low.rsplit("/", 1)[-1].startswith(
            "page."
        ):
            sub = rel[low.index("app/") + 4 :].rpartition("/")[0]
            route = "/" + "/".join(
                p for p in sub.split("/") if p and not p.startswith("(")
            )
            routes.add(route or "/")
        elif low.startswith(("pages/", "src/pages/")) and not low.rsplit("/", 1)[
            -1
        ].startswith("_"):
            sub = rel[low.index("pages/") + 6 :].rsplit(".", 1)[0]
            if not sub.startswith("api/"):
                route = "/" if sub == "index" else "/" + sub.removesuffix("/index")
                routes.add(route)
        for match in _ROUTE_PROP_RE.finditer(text):
            routes.add(match.group(1))
    return sorted(routes)


def _builder_dependencies(text):
    try:
        pkg = json.loads(text)
    except (ValueError, RecursionError):
        return set()
    if not isinstance(pkg, dict):
        return set()
    return {
        name
        for key in ("dependencies", "devDependencies")
        if isinstance(pkg.get(key), dict)
        for name in pkg[key]
    }


def _detect_stack_tags(pkg_text: str, names: set[str]) -> list[str]:
    packages = _builder_dependencies(pkg_text)
    checks = (
        ("replit", ".replit" in names),
        ("lovable", bool(packages & {"lovable-tagger", "@lovable.dev/cloud-auth-js"})),
        (
            "base44",
            bool(
                packages & {"@base44/sdk", "@base44/vite-plugin"}
                or names & {"base44/config.jsonc", "base44/.app.jsonc"}
            ),
        ),
        (
            "nextjs",
            "next" in pkg_text or any(n.startswith("next.config.") for n in names),
        ),
        (
            "vite",
            "vite" in pkg_text or any(n.startswith("vite.config.") for n in names),
        ),
        ("react", '"react"' in pkg_text),
        (
            "supabase",
            "@supabase/" in pkg_text or any(n.startswith("supabase/") for n in names),
        ),
        (
            "firebase",
            '"firebase"' in pkg_text
            or bool(
                names & {"firebase.json", "firestore.rules", "database.rules.json"}
            ),
        ),
        ("python", any(n.endswith(".py") for n in names)),
    )
    return [tag for tag, matched in checks if matched]


def detect_vibe_app_stack(
    root: Path,
    *,
    files_text: dict[str, str] | None = None,
    test_count: int | None = None,
) -> dict:
    """Detect supported app builder and framework markers and test presence."""
    workspace = Path(root).resolve()
    if files_text is None or test_count is None:
        files_text, test_count, _ = _collect_launch_workspace(workspace, 256)
    return {
        "stacks": _detect_stack_tags(
            files_text.get("package.json", ""), set(files_text)
        ),
        "has_tests": bool(test_count),
        "test_file_count": int(test_count),
        "source_file_count": len(files_text),
        "routes": _discover_app_routes(files_text),
    }


def _find_missing_env_refs(
    files_text: dict[str, str], defined_env: set[str]
) -> dict[str, str]:
    referenced: dict[str, str] = {}
    for rel, text in files_text.items():
        if not rel.lower().endswith((".ts", ".tsx", ".js", ".jsx", ".mjs")):
            continue
        for match in _ENV_REF_RE.finditer(text):
            var = match.group(1) or match.group(2)
            if var and var not in defined_env and var not in referenced:
                line = text.count("\n", 0, match.start()) + 1
                referenced[var] = f"{rel}:{line}"
    return referenced


def _scan_env_hygiene(workspace, files_text: dict[str, str]) -> tuple[list[dict], int]:
    from .appforge_quality_audit import launch_finding

    from .security_sensors.fast_checks import (
        _gitignored,
        _private_env_name,
        _launch_env_finding,
    )

    findings: list[dict] = []
    ignored, unreadable, tracked = _gitignored(workspace, captured=files_text)
    defined_env: set[str] = set()
    has_env = False
    for rel, text in files_text.items():
        name = rel.rsplit("/", 1)[-1]
        if not name.lower().startswith(".env"):
            continue
        has_env = True
        for line in text.splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                defined_env.add(line.split("=", 1)[0].strip())
        if not _private_env_name(name.lower()):
            continue
        in_index = tracked(rel)
        if in_index or not ignored(rel):
            finding = _launch_env_finding(rel, tracked=in_index)
            if not in_index:
                finding["id"] = f"unignored_env_{name.replace('.', '_')}"
            findings.append(finding)
    if not has_env:
        return findings, 0
    referenced = _find_missing_env_refs(files_text, defined_env)
    if referenced:
        missing = sorted(referenced)[:6]
        findings.append(
            launch_finding(
                "missing_env_vars",
                category="config",
                blocker=False,
                title=f"Missing environment variable(s): {', '.join(missing)}",
                consequence="Your app reads these settings at runtime, so features using them will fail after deploy.",
                where=referenced[missing[0]],
                fix_label="Add the missing keys to .env.example and your hosting dashboard",
                fix_preview="\n".join(f"{k}=" for k in missing) + "\n",
                undoable=True,
            )
        )
    return findings, len(unreadable)


def _scan_broken_links(files_text: dict[str, str], routes: list[str]) -> list[dict]:
    from .appforge_quality_audit import is_launch_client_path, launch_finding

    if not routes or any("[" in r or ":" in r for r in routes):
        return []
    known = set(routes)
    findings: list[dict] = []
    for rel, text in files_text.items():
        if not is_launch_client_path(rel):
            continue
        for match in _LINK_HREF_RE.finditer(text):
            target = match.group(1).rstrip("/") or "/"
            if target not in known:
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    launch_finding(
                        f"broken_link_{target.strip('/').replace('/', '_') or 'root'}",
                        category="routes",
                        blocker=False,
                        title=f"Link to '{target}' has no matching page",
                        consequence=f"Users clicking '{target}' will hit a broken 404 page.",
                        where=f"{rel}:{line}",
                        fix_label=f"Create the '{target}' page or point this link to an existing route",
                        fix_preview=f"# Existing routes: {', '.join(routes[:6])}",
                        undoable=True,
                    )
                )
                break
    return findings


def run_no_test_launch_check(
    root: Path, *, max_files: int = 256, live_url: str | None = None
) -> dict:
    """Run a fast, plain-English Launch Check that works even when an app has zero tests."""
    workspace = Path(root).resolve()
    return _launch_report(
        workspace, *_collect_launch_workspace(workspace, max_files), live_url
    )


def _launch_report(workspace, files_text, test_count, skipped, live_url):
    from .appforge_quality_audit import (
        scan_launch_file_security,
        translate_launch_report,
    )

    stack = detect_vibe_app_stack(
        workspace, files_text=files_text, test_count=test_count
    )
    is_supabase = "supabase" in stack["stacks"]
    findings: list[dict] = []
    for rel, text in files_text.items():
        findings.extend(scan_launch_file_security(rel, text, is_supabase=is_supabase))
    env_findings, missing = _scan_env_hygiene(workspace, files_text)
    findings.extend(env_findings)
    skipped += missing
    findings.extend(_scan_broken_links(files_text, stack["routes"]))
    return translate_launch_report(
        stack, findings, skipped_files=skipped, live_url=live_url
    )


_EXPORT_CHECKS = {
    "lovable": (
        "Lovable",
        "Check sign-in redirects, stored files and database access on the new host.",
    ),
    "replit": (
        "Replit",
        "Check runtime secrets, database connection and the start command outside Replit.",
    ),
    "base44": (
        "Base44",
        "Confirm the Base44 app ID, access rules, entities and functions before using live data.",
    ),
    "supabase": (
        "Supabase",
        "Verify migrations and row access with two separate test accounts.",
    ),
    "firebase": ("Firebase", "Verify sign-in and storage rules with test accounts."),
}


def _handoff_step(report, secrets, incomplete):
    if secrets:
        return "Keep private settings outside the app folder. Rotate any exposed secrets before opening an agent."
    if incomplete:
        return "Review incomplete static checks and any skipped files before opening an agent."
    if report["coverage"] != "OK":
        return "Choose an exported app folder with readable files and review skipped inputs."
    if report["blocker_count"] or report["warning_count"]:
        return "Review the local Launch Check findings before changing the app."
    if report["no_tests_detected"]:
        return (
            "Add one test for a real user action and prove it catches a broken result."
        )
    return (
        "Run the existing tests in a trusted copy and check that a broken result fails."
    )


def _handoff_sql_gap(tree, covered):
    """Track query aliases without asserting that an unknown receiver is a database."""
    import ast

    from .runtime_audit_tenant import (
        SQL_EXEC_METHODS,
        _sql_binding,
        _sql_imports,
        _sql_literal_fragments,
        _sql_statement,
    )

    literals = _sql_literal_fragments(tree)

    def inspect(node, aliases, queries):
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            aliases, queries = aliases.copy(), {}
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in SQL_EXEC_METHODS
            and node.lineno not in covered
            and node.args
            and _sql_statement(node.args[0], aliases, queries, literals)
        ):
            return True
        # Conditional writes may add possible dynamic queries but cannot clear them.
        branch = isinstance(
            node,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar, ast.Match),
        )
        local = queries.copy() if branch else queries
        for child in ast.iter_child_nodes(node):
            if inspect(child, aliases, local):
                return True
            if branch:
                queries.update(local)
                local.update(queries)
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                _sql_binding(target, node.value, aliases, {}, queries, literals)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            aliases.update(_sql_imports([node]))
        return False

    return inspect(tree, {}, {})


def _handoff_python(root, name, text):
    import ast
    import warnings

    from .review_audits import _security_scan_tree
    from .the_janitor_core import scan_credentials_shared

    # Syntax warnings may quote source lines on stderr.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(text)
    rows = _security_scan_tree(
        root, root / name, tree, security_only=True, source_text=text
    )
    codes = {row["code"] for row in rows}
    if "SECURITY_HARDCODED_SECRET" not in codes and scan_credentials_shared(
        text, language="python"
    ):
        codes.add("CRED_LITERAL")
    # The scoped SQL sensor requires a known receiver. Do not clear unbound calls.
    covered = {r["line"] for r in rows if r["code"] == "SECURITY_SQL_INJECTION"}
    if _handoff_sql_gap(tree, covered):
        codes.add("SECURITY_SQL_RECEIVER_UNRESOLVED")
    return codes


def _handoff_area(code):
    if any(token in code for token in ("CRED", "SECRET", "PASSWORD")):
        return "secrets"
    return "SQL" if "SQL" in code else "code security"


def _handoff_security(root, files, report, areas):
    from .security_sensors.core import EXT_LANG, _scan_text

    counts = {"python": 0, "js_ts": 0, "incomplete": 0}
    for name, text in files.items():
        language = EXT_LANG.get(Path(name).suffix.lower())
        if not language:
            continue
        try:
            if "\0" in text:
                raise ValueError("Binary source")
            codes = {hit.rule_id for hit in _scan_text(text, language, name)}
            if language == "python":
                codes.update(_handoff_python(root, name, text))
        except (
            AttributeError,
            LookupError,
            TypeError,
            SyntaxError,
            ValueError,
            RuntimeError,
            OSError,
            ImportError,
            OverflowError,
        ):
            counts["incomplete"] += 1
            continue
        if "SECURITY_SQL_RECEIVER_UNRESOLVED" in codes:
            counts["incomplete"] += 1
        else:
            lane = "js_ts" if language == "ts_js" else language
            counts[lane] = counts.get(lane, 0) + 1
        areas.update(map(_handoff_area, codes))
        report["blocker_count"] += len(codes)
    if counts["incomplete"]:
        report["coverage"] = "INCOMPLETE"
        areas.add("incomplete static checks")
    return counts


def app_handoff(root: Path) -> dict:
    """Summarize a local export without uploading, launching or echoing project data."""
    from .security_sensors.core import EXT_LANG
    from .security_sensors.fast_checks import _private_env_name

    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected an app folder.")
    files, tests, skipped = _collect_launch_workspace(
        root, 256, extensions=_LAUNCH_CODE_EXTS.union(EXT_LANG)
    )
    report = _launch_report(root, files, tests, skipped, None)
    stack = report["stack"]
    tags = set(stack["stacks"])
    selected = [v for k, v in _EXPORT_CHECKS.items() if k in tags]
    issues = report["blockers"] + report["warnings"]
    areas = {issue["category"] for issue in issues}
    static = _handoff_security(root, files, report, areas)
    # Git ignore rules do not prevent a local editor from reading private settings.
    if "secrets" not in areas and any(
        _private_env_name(Path(name).name.lower()) for name in files
    ):
        areas.add("secrets")
        report["blocker_count"] += 1
    manifest = {
        name: sha256(body.encode()).hexdigest()
        for name, body in files.items()
        if not Path(name).name.lower().startswith(".env")
    }
    return {
        "schema": "factory.app-handoff.v1",
        "static_checks": static,
        "source_sha256": sha256(_studio_json(manifest)).hexdigest(),
        "builders": [
            v[0]
            for k, v in _EXPORT_CHECKS.items()
            if k in tags and k in {"lovable", "replit", "base44"}
        ],
        "files_checked": len(files),
        "skipped": report["skipped_files"],
        "coverage": report["coverage"],
        "test_files": tests,
        "tests_run": False,
        "routes": len(stack["routes"]),
        "blockers": report["blocker_count"],
        "warnings": report["warning_count"],
        "review": sorted(areas),
        "verify_separately": [item for _, item in selected]
        or ["Check hosting settings, sign-in and data access with test accounts."],
        "hosted_verified": False,
        "release_approval": False,
        "next_step": _handoff_step(report, "secrets" in areas, static["incomplete"]),
    }


def _js_smoke_test_source(routes: list[str]) -> str:
    route_list = json.dumps(routes or ["/"])
    return (
        'import { test, expect } from "@playwright/test";\n\n'
        f"const ROUTES = {route_list};\n"
        'const BASE_URL = process.env.LAUNCH_CHECK_URL || "http://127.0.0.1:3000";\n\n'
        "for (const route of ROUTES) {\n"
        "  test(`loads ${route} cleanly on desktop and mobile (390x844)`, async ({ page }) => {\n"
        "    const errors = [];\n"
        '    page.on("pageerror", (err) => errors.push(err.message));\n'
        '    page.on("console", (msg) => {\n'
        '      if (msg.type() === "error") errors.push(msg.text());\n'
        "    });\n"
        "    await page.setViewportSize({ width: 390, height: 844 });\n"
        '    const response = await page.goto(BASE_URL + route, { waitUntil: "networkidle" });\n'
        "    expect(response?.status() ?? 500).toBeLessThan(400);\n"
        '    await expect(page.locator("body")).not.toBeEmpty();\n'
        "    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2);\n"
        "    expect(overflow).toBeFalsy();\n"
        "    expect(errors).toEqual([]);\n"
        "  });\n"
        "}\n"
    )


def _py_smoke_test_source(app_name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_]", "_", app_name) or "app"
    return (
        "from pathlib import Path\n\n"
        f"def test_{safe}_workspace_files_parse_cleanly():\n"
        "    import ast\n\n"
        '    for path in Path(".").rglob("*.py"):\n'
        '        if any(p in {".venv", "venv", "node_modules", ".git"} for p in path.parts):\n'
        "            continue\n"
        '        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))\n'
    )


def generate_starter_smoke_tests(
    root: Path, *, launch_report: dict | None = None
) -> dict:
    """Generate a read-only minimal starter smoke test preview for apps with zero tests."""
    import difflib

    workspace = Path(root).resolve()
    report = (
        launch_report
        if isinstance(launch_report, dict) and "stack" in launch_report
        else run_no_test_launch_check(workspace)
    )
    stack = report["stack"]
    stacks = set(stack.get("stacks") or [])
    is_js = (
        bool(stacks & {"nextjs", "vite", "react", "lovable", "replit"})
        or (workspace / "package.json").is_file()
    )
    routes = list(stack.get("routes") or ["/"])[:12]
    if is_js:
        rel_path = "tests/launch-smoke.spec.mjs"
        content = _js_smoke_test_source(routes)
        run_cmd = "npx playwright test tests/launch-smoke.spec.mjs"
        framework = "playwright"
    else:
        rel_path = "tests/test_launch_smoke.py"
        content = _py_smoke_test_source(workspace.name)
        run_cmd = "pytest -q tests/test_launch_smoke.py"
        framework = "pytest"
    existing_file = workspace / rel_path
    existing_lines = (
        existing_file.read_text(encoding="utf-8", errors="replace").splitlines(
            keepends=True
        )
        if existing_file.is_file()
        else []
    )
    diff = "".join(
        difflib.unified_diff(
            existing_lines,
            content.splitlines(keepends=True),
            fromfile=f"a/{rel_path}" if existing_lines else "/dev/null",
            tofile=f"b/{rel_path}",
            n=2,
        )
    )
    return {
        "schema": STARTER_SMOKE_SCHEMA,
        "framework": framework,
        "target_path": rel_path,
        "routes_covered": routes,
        "run_command": run_cmd,
        "content": content,
        "unified_diff": diff,
        "content_sha256": sha256(content.encode("utf-8")).hexdigest(),
        "already_exists": bool(existing_lines),
        "authority": {
            "auto_apply": False,
            "workspace_modified": False,
            "requires_human_approval": True,
        },
    }


FACTORY_SETTINGS_SCHEMA = "factory.turbo-settings.v1"
TURBO_BATCH_SCHEMA = "factory.turbo-batch-launch.v1"
_PACE_WORKERS = {"calm": 1, "balanced": 4, "turbo": 8}
_COMFORT_PROFILES = frozenset({"comfortable", "compact", "focus"})


def resolve_factory_settings(
    *,
    mode: str = "launch",
    pace: str = "turbo",
    comfort: str = "comfortable",
    max_workers: int | None = None,
    generate_smoke_tests: bool = True,
    strict_gates: bool | None = None,
) -> dict:
    """Resolve dual-mode Code Factory settings for Launch Mode vs Senior Turbo Engineer Mode."""
    clean_mode = mode if mode in {"launch", "engineer"} else "launch"
    clean_pace = pace if pace in _PACE_WORKERS else "turbo"
    clean_comfort = comfort if comfort in _COMFORT_PROFILES else "comfortable"
    default_workers = _PACE_WORKERS[clean_pace]
    workers = (
        default_workers if max_workers is None else max(1, min(int(max_workers), 8))
    )
    engineer = clean_mode == "engineer"
    return {
        "schema": FACTORY_SETTINGS_SCHEMA,
        "mode": clean_mode,
        "pace": clean_pace,
        "comfort": clean_comfort,
        "max_workers": workers,
        "plain_english_primary": not engineer,
        "show_crypto_proofs": engineer,
        "show_brick_controls": engineer,
        "strict_gates": bool(engineer if strict_gates is None else strict_gates),
        "generate_smoke_tests": bool(generate_smoke_tests),
        "authority": {
            "auto_apply": False,
            "publish": False,
            "deploy": False,
        },
    }


def _audit_one_target(target_root: Path, settings: dict) -> dict:
    report = run_no_test_launch_check(target_root)
    smoke = (
        generate_starter_smoke_tests(target_root, launch_report=report)
        if settings["generate_smoke_tests"] and report["no_tests_detected"]
        else None
    )
    return {
        "workspace": str(target_root),
        "name": target_root.name,
        "verdict": report["verdict"],
        "headline": report["headline"],
        "blocker_count": report["blocker_count"],
        "warning_count": report["warning_count"],
        "no_tests_detected": report["no_tests_detected"],
        "report": report,
        "starter_smoke_preview": smoke,
    }


def run_turbo_batch_launch_check(
    roots: Iterable[Path],
    *,
    mode: str = "engineer",
    pace: str = "turbo",
    comfort: str = "comfortable",
    max_workers: int | None = None,
    generate_smoke_tests: bool = True,
) -> dict:
    """Run bounded parallel Launch Check + smoke-test preview across multiple generated apps/services."""
    from concurrent.futures import ThreadPoolExecutor

    settings = resolve_factory_settings(
        mode=mode,
        pace=pace,
        comfort=comfort,
        max_workers=max_workers,
        generate_smoke_tests=generate_smoke_tests,
    )
    window = list(islice(roots, 33))
    truncated = len(window) > 32
    resolved = [Path(r).resolve() for r in window[:32]]
    workers = max(1, min(settings["max_workers"], len(resolved) or 1))
    if workers > 1 and len(resolved) > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            items = list(pool.map(lambda p: _audit_one_target(p, settings), resolved))
    else:
        items = [_audit_one_target(p, settings) for p in resolved]
    total_blockers = sum(item["blocker_count"] for item in items)
    ready_count = sum(1 for item in items if item["verdict"] == "ready")
    incomplete = sum(item["report"]["coverage"] != "OK" for item in items)
    body = {
        "schema": TURBO_BATCH_SCHEMA,
        "coverage": "INCOMPLETE" if truncated or incomplete or not items else "OK",
        "truncated": truncated,
        "incomplete_target_count": incomplete,
        "settings": settings,
        "target_count": len(items),
        "ready_count": ready_count,
        "blocked_target_count": sum(
            1 for item in items if item["verdict"] == "not_ready"
        ),
        "total_blockers": total_blockers,
        "targets": items,
        "authority": {
            "auto_apply": False,
            "workspace_modified": False,
            "publish": False,
            "deploy": False,
        },
    }
    return {**body, "batch_sha256": sha256(_studio_json(body)).hexdigest()}


def _prestige_misses(design: dict, challenge: dict) -> list[dict]:
    misses = [
        {
            "priority": 1,
            "check": mutant["unit"],
            "evidence": mutant["evidence"],
            "remediation": f"Strengthen source rule check for '{mutant['unit']}' ({mutant['evidence']}).",
        }
        for mutant in challenge["mutations"]
        if not mutant["killed"]
    ]
    misses.extend(
        {
            "priority": 2,
            "check": f"{mutant['group']}:{mutant['token']}",
            "evidence": mutant["failure_class"],
            "remediation": f"Exercise design token {mutant['group']}:{mutant['token']} in HTML/CSS ({mutant['failure_class']}).",
        }
        for mutant in design["mutations"]["mutations"]
        if not mutant["killed"]
    )
    return sorted(misses, key=lambda row: (row["priority"], row["check"]))


def _prestige_browser_binding_matches(expected: dict, observed: dict) -> bool:
    return observed.get("css") == expected["css"] and all(
        (observed.get(label) or {}).get(field) == expected[label][field]
        for label in ("html", "contract")
        for field in ("path", "sha256")
    )
