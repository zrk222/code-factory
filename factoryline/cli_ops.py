"""Bounded, lazily loaded enterprise operations CLI."""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from . import repo_coordination
from .repo_coordination import (
    WORKSPACE_GIT_ERRORS,
    _janitor_head as _janitor_head,
    _janitor_selected as _janitor_selected,
    _janitor_changed as _janitor_changed,
    _janitor_blob as _janitor_blob,
    is_workspace_link as _janitor_link,
    run_workspace_git as _janitor_git,
    workspace_path_without_links as _janitor_inside,
)

from .signed_receipts import (
    _janitor_public as _janitor_public,
    _janitor_trust as _janitor_trust,
    _janitor_verify as _janitor_verify,
    _janitor_release_worktree_clean as _janitor_release_worktree_clean,
    _janitor_release_receipt as _janitor_release_receipt,
    verify_janitor_release_guard as verify_janitor_release_guard,
)
from .the_janitor_core import (
    LEAD_FAMILIES,
    SCHEMA_BASE as _JANITOR,
    _janitor_scope_binding as _janitor_scope_binding,
    _janitor_release_findings as _janitor_release_findings,
    _janitor_complete_guard as _janitor_complete_guard,
)
from . import CodedRuntimeError
from . import canonical_sha
from . import compat_sha
from . import file_sha256
from . import is_sha256_hex
from . import sha256_hex
from . import utc_iso
from .enterprise_receipts import EnterpriseReceiptError
from .enterprise_receipts import _b64e
from .enterprise_receipts import _json_loads
from .enterprise_receipts import _load_private_key
from .enterprise_receipts import generate_key_material
from .repo_coordination import install_local_ignore
from .the_janitor_core import _lead_paths
from .the_janitor_core import guard
from .the_janitor_core import ir_phases
from .the_janitor_core import receipt_payload
from .the_janitor_core import rotation_check
from .the_janitor_core import sweep
from collections import Counter
from contextlib import ExitStack
from dataclasses import asdict
from io import BytesIO
from itertools import chain
from itertools import islice
from types import SimpleNamespace
import hashlib
import os
import re
import shutil

COMMAND_GROUP = "ops"
OWNER = "operations-controls-maintainers"


def add_parser(sub: Any) -> None:
    """Register enterprise operations commands without loading execution engines."""
    ops = sub.add_parser("ops", help="run the local enterprise operations golden path")
    ops_sub = ops.add_subparsers(dest="ops_cmd", required=True)
    _add_janitor_ops(
        ops_sub.add_parser("janitor", help="run defensive workspace hygiene")
    )
    ops_init = ops_sub.add_parser(
        "init", help="initialize a tenant-bound evidence and operations workspace"
    )
    ops_init.add_argument("--root", default=".")
    ops_init.add_argument("--tenant", required=True)
    ops_init.add_argument("--owner", required=True)
    ops_init.add_argument("--retention-days", type=int, default=90)
    ops_init.add_argument("--force", action="store_true")
    ops_init.add_argument("--json", action="store_true")
    ops_status = ops_sub.add_parser(
        "status",
        help="show evidence, identity, runner, outcome, SLA, and next-action state",
    )
    ops_status.add_argument("--root", default=".")
    ops_status.add_argument(
        "--json",
        action="store_true",
        help="accepted for compatibility; output is always JSON",
    )
    ops_identity = ops_sub.add_parser(
        "identity", help="provision, suspend, or revoke a local identity"
    )
    ops_identity.add_argument("subject")
    ops_identity.add_argument("--root", default=".")
    ops_identity.add_argument("--tenant", required=True)
    ops_identity.add_argument("--role", required=True)
    ops_identity.add_argument(
        "--status", default="active", choices=["active", "suspended", "revoked"]
    )
    ops_identity.add_argument("--actor", required=True)
    ops_identity.add_argument("--json", action="store_true")
    ops_evidence = ops_sub.add_parser(
        "evidence", help="record one immutable tenant evidence payload"
    )
    ops_evidence.add_argument("payload", help="JSON evidence object path")
    ops_evidence.add_argument("--root", default=".")
    ops_evidence.add_argument("--tenant", required=True)
    ops_evidence.add_argument("--subject", required=True)
    ops_evidence.add_argument("--evidence-id")
    ops_evidence.add_argument("--json", action="store_true")
    ops_export = ops_sub.add_parser(
        "export", help="export aggregate-safe evidence metadata"
    )
    ops_export.add_argument("--root", default=".")
    ops_export.add_argument("--out", required=True)
    ops_export.add_argument("--json", action="store_true")
    ops_run = ops_sub.add_parser(
        "run", help="run one bounded proof argv with explicit isolation posture"
    )
    ops_run.add_argument("--root", default=".")
    ops_run.add_argument("--backend", choices=["docker", "process"], default="docker")
    ops_run.add_argument("--command", nargs="+")
    ops_run.add_argument(
        "--command-json",
        help="JSON argv list; use this when an argument begins with '-' ",
    )
    ops_run.add_argument("--timeout-seconds", type=int, default=120)
    ops_run.add_argument("--output-limit", type=int, default=65536)
    ops_run.add_argument("--allow-process-boundary", action="store_true")
    ops_run.add_argument("--json", action="store_true")
    ops_checks = ops_sub.add_parser(
        "checks", help="evaluate required proof checks for changed paths"
    )
    ops_checks.add_argument("--root", default=".")
    ops_checks.add_argument("--changed", action="append", required=True)
    ops_checks.add_argument("--proof", action="append", default=[])
    ops_checks.add_argument("--json", action="store_true")
    ops_checks.add_argument("--janitor-sweep-scope", type=Path)
    ops_checks.add_argument("--signing-key", type=Path)
    ops_outcome = ops_sub.add_parser(
        "outcome", help="append one allowlisted deployment or incident outcome"
    )
    ops_outcome.add_argument("--root", default=".")
    ops_outcome.add_argument("--tenant", required=True)
    ops_outcome.add_argument("--subject", required=True)
    ops_outcome.add_argument("--service", required=True)
    ops_outcome.add_argument("--environment", required=True)
    ops_outcome.add_argument("--result", required=True)
    ops_outcome.add_argument("--duration-ms", required=True, type=int)
    ops_outcome.add_argument("--deployed", action="store_true")
    ops_outcome.add_argument("--incident", action="store_true")
    ops_outcome.add_argument("--rollback", action="store_true")
    ops_outcome.add_argument("--json", action="store_true")
    ops_summary = ops_sub.add_parser(
        "summary", help="summarize hash-linked outcome telemetry"
    )
    ops_summary.add_argument("--root", default=".")
    ops_summary.add_argument("--json", action="store_true")
    ops_otel = ops_sub.add_parser(
        "otel", help="export aggregate-safe outcome telemetry in OTLP-shaped JSON"
    )
    ops_otel.add_argument("--root", default=".")
    ops_otel.add_argument("--out", required=True)
    ops_otel.add_argument(
        "--endpoint", help="also POST spans to this OTLP/HTTP JSON collector"
    )
    ops_otel.add_argument("--json", action="store_true")
    ops_sla = ops_sub.add_parser(
        "sla", help="evaluate seven evidence gates without activating an SLA"
    )
    ops_sla.add_argument("--root", default=".")
    ops_sla.add_argument("--manifest")
    ops_sla.add_argument("--out")
    ops_sla.add_argument("--json", action="store_true")
    ops_ci = ops_sub.add_parser(
        "ci-failure", help="sign one failed CI job log and recall verified repairs"
    )
    ops_ci.add_argument("--log", required=True)
    ops_ci.add_argument("--workflow", required=True)
    ops_ci.add_argument("--job", required=True)
    ops_ci.add_argument("--step", default="")
    ops_ci.add_argument("--index", default=".factory/ci-failures.jsonl")
    ops_ci.add_argument("--remember", help="executed, passing fix-workflow receipt")
    ops_ci.add_argument("--json", action="store_true")
    ops_policy = ops_sub.add_parser(
        "policy", help="compile explicit policy rules into deterministic checks"
    )
    ops_policy.add_argument("policy", help="factory.policy.v1 JSON path")
    ops_policy.add_argument("--root", default=".")
    ops_policy.add_argument("--out", help="workspace-contained compiled manifest path")
    ops_policy.add_argument("--json", action="store_true")
    ops_metadata = ops_sub.add_parser(
        "metadata",
        help="audit local Codex/workflow metadata for unbound or contradictory claims",
    )
    ops_metadata.add_argument("--root", default=".")
    ops_metadata.add_argument(
        "--path",
        action="append",
        help="workspace-contained metadata file or directory; repeatable",
    )
    ops_metadata.add_argument(
        "--out", help="workspace-contained metadata audit receipt path"
    )
    ops_metadata.add_argument(
        "--scope",
        choices=["active", "archive", "all"],
        default="active",
        help="audit active records by default; choose archive or all explicitly",
    )
    ops_metadata.add_argument("--json", action="store_true")
    ops_receipts = ops_sub.add_parser(
        "receipts", help="index receipts and produce a non-destructive retention plan"
    )
    ops_receipts.add_argument("--root", default=".")
    ops_receipts.add_argument("--out")
    ops_receipts.add_argument("--hot-days", type=int, default=30)
    ops_receipts.add_argument("--max-files", type=int, default=2000)
    ops_receipts.add_argument("--json", action="store_true")


_FAILED = object()
_INPUT_ERRORS = (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError)


def _guard(operation: Any) -> Any:
    """Render a fail-closed error receipt for expected input and I/O failures."""
    try:
        return operation()
    except _INPUT_ERRORS as exc:
        error = {
            "schema": "factory.enterprise-ops.error.v1",
            "marker": "EOPS_FAIL_CLOSED",
            "status": "failed",
            "code": getattr(exc, "code", "E_OPS_INPUT"),
            "message": getattr(exc, "message", str(exc)),
        }
        print(json.dumps(error, indent=2, sort_keys=True), file=sys.stderr)
        return _FAILED


def _lifecycle_result(args: Any) -> Any:
    """Run workspace setup, status, identity, or evidence commands."""
    from .enterprise_ops import (
        initialize_workspace,
        provision_identity,
        put_evidence,
        workspace_status,
    )

    root = Path(args.root)
    if args.ops_cmd == "init":
        return _guard(
            lambda: initialize_workspace(
                root,
                args.tenant,
                args.owner,
                retention_days=args.retention_days,
                force=args.force,
            )
        )
    if args.ops_cmd == "status":
        return _guard(lambda: workspace_status(root))
    if args.ops_cmd == "identity":
        return _guard(
            lambda: provision_identity(
                root,
                args.tenant,
                args.subject,
                args.role,
                actor=args.actor,
                status=args.status,
            )
        )
    return _guard(
        lambda: put_evidence(
            root,
            args.tenant,
            args.subject,
            json.loads(Path(args.payload).read_text(encoding="utf-8")),
            evidence_id=args.evidence_id,
        )
    )


def _execution_result(args: Any) -> Any:
    """Run evidence export, proof execution, or required-check evaluation."""
    from .enterprise_ops import evaluate_required_checks, export_evidence, run_proof

    root = Path(args.root)
    if args.ops_cmd == "export":
        return _guard(lambda: export_evidence(root, Path(args.out)))
    if args.ops_cmd == "run":
        return _guard(
            lambda: run_proof(
                root,
                json.loads(args.command_json) if args.command_json else args.command,
                backend=args.backend,
                timeout_seconds=args.timeout_seconds,
                output_limit=args.output_limit,
                allow_process_boundary=args.allow_process_boundary,
            )
        )
    return _guard(lambda: _janitor_readiness(args, evaluate_required_checks))


def _outcome_result(args: Any) -> Any:
    """Run outcome recording, summaries, telemetry export, or SLA evaluation."""
    from .enterprise_ops import (
        evaluate_sla,
        export_otel,
        outcome_summary,
        push_otel,
        record_outcome,
    )

    root = Path(args.root)
    if args.ops_cmd == "outcome":
        return _guard(
            lambda: record_outcome(
                root,
                args.tenant,
                args.subject,
                service=args.service,
                environment=args.environment,
                result=args.result,
                duration_ms=args.duration_ms,
                deployed=args.deployed,
                incident=args.incident,
                rollback=args.rollback,
            )
        )
    if args.ops_cmd == "summary":
        return _guard(lambda: outcome_summary(root))
    if args.ops_cmd == "otel":
        if args.endpoint:
            return _guard(lambda: push_otel(root, Path(args.out), args.endpoint))
        return _guard(lambda: export_otel(root, Path(args.out)))
    manifest = Path(args.manifest) if args.manifest else None
    output = Path(args.out) if args.out else None
    return _guard(lambda: evaluate_sla(root, manifest, out=output))


def _policy_result(args: Any) -> Any:
    """Compile policy rules into a local deterministic manifest."""
    from .policy_compiler import write_compiled_policy

    output = Path(args.out) if args.out else None
    return _guard(
        lambda: write_compiled_policy(Path(args.root), Path(args.policy), output)
    )


def _metadata_result(args: Any) -> Any:
    """Audit selected Codex or workflow metadata."""
    from .codex_metadata import write_metadata_audit

    selected = [Path(item) for item in args.path] if args.path else None
    output = Path(args.out) if args.out else None
    return _guard(
        lambda: write_metadata_audit(
            Path(args.root), selected, output, scope=args.scope
        )
    )


def _receipt_result(args: Any) -> Any:
    """Build a non-destructive receipt retention index."""
    from .receipt_index import write_receipt_index

    output = Path(args.out) if args.out else None
    return _guard(
        lambda: write_receipt_index(
            Path(args.root), output, hot_days=args.hot_days, max_files=args.max_files
        )
    )


def _verify_result(args: Any) -> Any:
    """Verify an operations workspace when no explicit action is selected."""
    from .enterprise_ops import verify_workspace

    return _guard(lambda: verify_workspace(Path(args.root)))


def _dispatch(args: Any) -> Any:
    """Route the command to its lazily imported execution family."""
    if args.ops_cmd in {"init", "status", "identity", "evidence"}:
        return _lifecycle_result(args)
    if args.ops_cmd in {"export", "run", "checks"}:
        return _execution_result(args)
    if args.ops_cmd in {"outcome", "summary", "otel", "sla"}:
        return _outcome_result(args)
    if args.ops_cmd == "policy":
        return _policy_result(args)
    if args.ops_cmd == "metadata":
        return _metadata_result(args)
    if args.ops_cmd == "receipts":
        return _receipt_result(args)
    if args.ops_cmd == "ci-failure":
        return _guard(lambda: _ci_failure_result(args))
    return _verify_result(args)


def _ci_failure_result(args: Any) -> dict[str, Any]:
    """Sign a failed job log; remember an executed passing repair or recall earlier ones."""
    from .failure_guidance import (
        ci_failure_signature,
        remember_ci_repair,
        triage_ci_failure,
    )

    log = Path(args.log).read_text(encoding="utf-8", errors="replace")
    signature = ci_failure_signature(log, args.workflow, args.job, args.step)
    if args.remember:
        receipt = json.loads(Path(args.remember).read_text(encoding="utf-8"))
        return remember_ci_repair(
            Path(args.index), signature, receipt, receipt_path=args.remember
        )
    return triage_ci_failure(Path(args.index), signature)


def _exit_code(command: str, result: dict[str, Any]) -> int:
    """Apply the existing command-specific readiness exit rules."""
    expected = {
        "run": ("status", "passed"),
        "checks": ("decision", "READY_FOR_HUMAN_REVIEW"),
        "sla": ("status", "READY_FOR_CONTRACT"),
        "policy": ("status", "COMPILED"),
        "metadata": ("status", "VERIFIED"),
    }
    if command in {"summary", "otel", "export"}:
        return 0 if result.get("integrity", {}).get("valid", True) else 1
    key, value = expected.get(command, (None, None))
    return 0 if key is None or result.get(key) == value else 1


def run(args: Any) -> int:
    """Execute one operations command and render its deterministic receipt."""
    if args.ops_cmd == "janitor":
        return _run_janitor(args)
    result = _dispatch(args)
    if result is _FAILED:
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return _exit_code(args.ops_cmd, result)


_JANITOR_LIMIT = 4096
_JANITOR_FILE_BYTES = 2_000_000


def _janitor_args(parser: Any) -> None:
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--signing-key", type=Path, help="private key from factory ops janitor keygen"
    )
    parser.add_argument("--receipt-out", type=Path)
    parser.add_argument(
        "--json", action="store_true", help="print the signed JSON receipt"
    )


def _janitor_rotation_args(parser: Any) -> None:
    parser.add_argument("--ledger", type=Path)
    parser.add_argument("--ledger-receipt", type=Path)
    parser.add_argument("--ledger-public-key", type=Path)
    parser.add_argument("--as-of", help="ISO date or timezone-aware timestamp")


def _add_janitor_ops(parser: Any) -> None:
    actions = parser.add_subparsers(dest="janitor_cmd", required=True)
    keygen = actions.add_parser("keygen", help="create a local Janitor signing key")
    keygen.add_argument("--out-dir", type=Path, help="create a new private directory")
    keygen.add_argument("--json", action="store_true", help="print key paths in JSON")
    guard = actions.add_parser(
        "guard", help="record leads and separate credential findings"
    )
    _janitor_args(guard)
    inputs = guard.add_mutually_exclusive_group()
    inputs.add_argument("--staged", action="store_true")
    inputs.add_argument(
        "--history",
        action="store_true",
        help="scan bounded local Git history for advisory leads",
    )
    inputs.add_argument("--base", help="compare committed paths to this Git revision")
    guard.add_argument(
        "--ci", action="store_true", help="fail on classified credential findings"
    )
    guard.add_argument(
        "--pre-commit", action="store_true", help="use the local staged hook setup"
    )
    guard.add_argument("--allowlist", type=Path)
    guard.add_argument("--allowlist-public-key", type=Path)
    allowlist = actions.add_parser(
        "bind-allowlist", help="sign a reviewed, expiring advisory lead exception"
    )
    _janitor_args(allowlist)
    for option in ("fingerprint", "who", "why", "expires"):
        allowlist.add_argument(f"--{option}", required=True)
    sweep = actions.add_parser(
        "sweep", help="inspect a bounded cleanup scope for readiness"
    )
    _janitor_args(sweep)
    sweep.add_argument("scope", type=Path)
    sweep_action = sweep.add_mutually_exclusive_group()
    sweep_action.add_argument(
        "--execute",
        action="store_true",
        help="quarantine reviewed disposable files after human confirmation",
    )
    sweep_action.add_argument(
        "--purge",
        type=Path,
        metavar="RECEIPT",
        help="permanently remove a signed quarantine after human confirmation",
    )
    sweep.add_argument("--plan", type=Path, help="receipt from the preceding dry run")
    rotate = actions.add_parser(
        "rotation-check", help="evaluate the signed credential metadata ledger"
    )
    _janitor_args(rotate)
    _janitor_rotation_args(rotate)
    ledger = actions.add_parser(
        "bind-ledger", help="sign a reviewed credential metadata ledger"
    )
    _janitor_args(ledger)
    ledger.add_argument("ledger", type=Path)
    verify = actions.add_parser(
        "verify", help="verify a saved Janitor signature against a pinned public key"
    )
    verify.add_argument("receipt", type=Path)
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument(
        "--json", action="store_true", help="print signature status in JSON"
    )


def janitor_command(argv: list[str]) -> int:
    """Installed console entry points owned by the ops group."""
    import argparse

    command = argv[0]
    parser = argparse.ArgumentParser(prog=f"factory {command}")
    _janitor_args(parser)
    if command == "blame":
        parser.add_argument("path", type=Path)
    else:
        parser.add_argument("--run-id", required=True)
        parser.add_argument("--sweep-scope", type=Path)
        parser.add_argument("--human-public-key", type=Path, required=True)
        step = parser.add_mutually_exclusive_group()
        step.add_argument("--resume", action="store_true")
        step.add_argument("--record-revocation", type=Path, metavar="EVIDENCE")
        step.add_argument("--verify", type=Path, metavar="SIGNED_REPLACEMENT")
        step.add_argument(
            "--record-replacement", type=Path, metavar="PROVIDER_EVIDENCE"
        )
        step.add_argument("--record-lessons", type=Path, metavar="REVIEWED_NOTES")
        parser.add_argument("--provider", help="Provider named in the signed ledger")
        parser.add_argument(
            "--revoked-id", help="Revoked credential metadata identifier"
        )
        parser.add_argument(
            "--replacement-id", help="New credential metadata identifier"
        )
        parser.add_argument("--updated-ledger", type=Path)
        parser.add_argument("--updated-ledger-receipt", type=Path)
        parser.add_argument("--human-signing-key", type=Path)
        _janitor_rotation_args(parser)
    args = parser.parse_args(argv[1:])
    args.janitor_cmd = command
    return _run_janitor(args)


def _janitor_key_directory() -> Path:
    return Path.home() / ".factoryline" / "janitor"


def _janitor_key(path: Path | None, *, pre_commit: bool = False) -> Any:
    configured = os.getenv("FACTORY_JANITOR_SIGNING_KEY")
    if path is not None or configured:
        return _load_private_key(path if path is not None else Path(configured))
    directory = _janitor_key_directory()
    try:
        directory.lstat()
    except FileNotFoundError:
        if pre_commit:
            return None
        raise ValueError(
            "Run factory ops janitor keygen or provide an existing key with "
            "--signing-key or FACTORY_JANITOR_SIGNING_KEY."
        ) from None
    return _load_private_key(directory / "janitor.private.pem")


def _janitor_keygen(args: Any) -> int:
    directory = (args.out_dir or _janitor_key_directory()).expanduser().absolute()
    try:
        directory.mkdir(parents=True, mode=0o700)
    except FileExistsError as exc:
        raise ValueError(
            "The Janitor key directory already exists. Reuse the existing key or choose a fresh --out-dir."
        ) from exc
    keys = generate_key_material(
        out_dir=directory, keyid="janitor", identity="janitor", issuer="local"
    )
    Path(keys["private_key"]).chmod(0o600)
    if _janitor_json_output(args):
        print(json.dumps(keys, sort_keys=True))
    else:
        print(
            f"Janitor key created. Pass {keys['private_key']} to --signing-key. "
            f"Public key {keys['public_key']}."
        )
    return 0


def _janitor_seal(body: dict, key: Any) -> dict:
    packet = receipt_payload(body, actor=body["actor"])
    public = _janitor_public(key.public_key())
    signature = key.sign(packet["signable_input"].encode("utf-8"))
    return {
        "schema": body["schema"],
        "body": body,
        "receipt": packet,
        "signature": {
            "algorithm": "ed25519",
            "keyid": sha256_hex(public),
            "public_key": _b64e(public),
            "sig": _b64e(signature),
        },
    }


def _janitor_body(kind: str, **fields: Any) -> dict:
    from uuid import uuid4

    return {
        "schema": f"{_JANITOR}.{kind}.v1",
        "actor": "janitor",
        "recorded_at": utc_iso(),
        "receipt_id": uuid4().hex,
        **fields,
    }


def _janitor_load(path: Path) -> Any:
    if not path.is_file() or path.stat().st_size > 32_000_000:
        raise ValueError("Janitor JSON must be a bounded file")
    return _json_loads(path.read_bytes())


def _janitor_store(
    root: Path, body: dict, key: Any, output: Path | None = None
) -> dict:
    from .contract import write_atomic_json

    if output is not None and output.suffix.lower() != ".json":
        raise ValueError("Janitor receipt output must use a .json path")
    envelope = _janitor_seal({**body, "workspace": str(root.resolve())}, key)
    default = Path(".factory", "janitor", "receipts", body["receipt_id"] + ".json")
    target = (
        output.absolute() if output else _janitor_inside(root, default, missing=True)
    )
    write_atomic_json(target, envelope, durable=True)
    return envelope


def _janitor_blame(target: Path) -> dict:
    requested = target.absolute()
    cwd = next(path for path in (requested, *requested.parents) if path.is_dir())
    repository = Path(
        _janitor_private_git(cwd, "rev-parse", "--show-toplevel").decode().strip()
    ).resolve()
    target = _janitor_inside(repository, requested, missing=True)
    names = _janitor_private_git(repository, "remote").decode().splitlines()
    remotes = [
        {
            "name": _janitor_safe_metadata(name),
            "url_sha256": sha256_hex(
                _janitor_private_git(
                    repository, "remote", "get-url", "--", name
                ).strip()
            ),
        }
        for name in names
    ]
    branch = (
        _janitor_private_git(repository, "rev-parse", "--abbrev-ref", "HEAD")
        .decode()
        .strip()
    )
    snapshot = _janitor_history_snapshot(repository)
    if target.is_dir():
        paths = [
            path
            for path in _lead_paths(repository)
            if (repository / path).is_relative_to(target)
        ]
        traced = [_janitor_lineage(repository, path) for path in paths]
    else:
        relative = target.relative_to(repository).as_posix()
        row = _janitor_lineage(repository, relative)
        if not row["observed_introductions"] and not row["observed_path_removals"]:
            _janitor_private_git(
                repository,
                "--literal-pathspecs",
                "ls-files",
                "--error-unmatch",
                "--",
                relative,
            )
        row["head_lead_evidence"] = _janitor_blame_head_leads(
            repository, snapshot, relative
        )
        traced = [row]
    if snapshot != _janitor_history_snapshot(repository):
        raise ValueError("Janitor Git refs changed during provenance capture")
    return _janitor_body(
        "blame",
        repo=str(repository),
        branch=None if branch == "HEAD" else _janitor_safe_metadata(branch),
        head=snapshot.partition(b"\n")[0].decode("ascii") or None,
        remotes=remotes,
        traced=traced,
        next_action="Review matched blob ancestry and use the history guard for prior credential versions.",
    )


def _janitor_private_git(root: Path, *args: str, **options: Any) -> bytes:
    return _janitor_git(root, *args, **options, env=_janitor_history_git_env())


def _janitor_history_git_env() -> dict:
    """Keep historical reads local, even when the repository is a partial clone."""
    return {
        **_janitor_sandbox_git(),
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _janitor_safe_metadata(value: str) -> str:
    if any(re.search(pattern, value) for pattern, _ in LEAD_FAMILIES):
        return "[redacted]"
    return value


def _janitor_lineage(root: Path, path: str) -> dict:
    def events(*options: str) -> tuple[list[dict], bool]:
        raw = _janitor_private_git(
            root,
            "--literal-pathspecs",
            "log",
            *options,
            "--no-show-signature",
            "--no-textconv",
            "--no-ext-diff",
            "-z",
            "--max-count=101",
            "--format=%H%x00%an%x00%aI",
            "--",
            path,
        )
        fields = raw.decode("utf-8", "replace").removesuffix("\x00").split("\x00")
        rows = [
            {"commit": commit, "author": _janitor_safe_metadata(author), "date": date}
            for commit, author, date in zip(fields[::3], fields[1::3], fields[2::3])
        ]
        return rows[:100], len(rows) > 100

    # Follow renames for the selected HEAD history. Report deletion events for the
    # exact requested path across local refs, independently of the HEAD lineage.
    introductions, intro_limited = events("--follow", "--diff-filter=A")
    removals, removal_limited = events("--all", "--full-history", "--diff-filter=D")
    shallow = (
        _janitor_private_git(root, "rev-parse", "--is-shallow-repository").strip()
        == b"true"
    )
    first = (
        introductions[-1] if introductions and not (intro_limited or shallow) else {}
    )
    ancestry = {"local_refs": [], "remote_tracking_refs": []}
    if first:
        refs = (
            _janitor_private_git(
                root,
                "for-each-ref",
                "--count=101",
                "--format=%(refname) %(symref)",
                "--contains",
                first["commit"],
                "refs/heads",
                "refs/tags",
                "refs/remotes",
            )
            .decode("utf-8", "replace")
            .splitlines()
        )
        for record in refs[:100]:
            ref, _, symbolic = record.partition(" ")
            if not symbolic:
                target = (
                    "remote_tracking_refs"
                    if ref.startswith("refs/remotes/")
                    else "local_refs"
                )
                ancestry[target].append(_janitor_safe_metadata(ref))
    else:
        refs = []
    return {
        "file": _janitor_safe_metadata(path),
        "introducing_commit": first.get("commit"),
        "introduced_by": first.get("author"),
        "introduced_at": first.get("date"),
        "observed_introductions": introductions,
        "observed_path_removals": removals,
        **ancestry,
        "coverage": "INCOMPLETE"
        if not first or shallow or intro_limited or removal_limited or len(refs) > 100
        else "OBSERVED",
        "historical_push": "UNKNOWN",
        "downstream_exposure": "UNKNOWN",
        "ref_evidence": "File-addition ancestry at scan time, including local remote-tracking refs.",
        "event_evidence": "File additions in HEAD lineage and exact-path deletions in locally reachable history.",
    }


def _janitor_commit(root: Path, revision: str) -> str:
    return (
        _janitor_git(
            root, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}"
        )
        .decode()
        .strip()
    )


def _janitor_sandbox_git() -> dict:
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    return {**env, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def _db_stage_config(target):
    from .context_efficiency import _database_configuration

    gaps = []
    data, _ = _database_configuration(target, lambda r, n: (r / n).read_bytes(), gaps)
    if gaps:
        raise ValueError("Invalid Git database configuration")
    return data.get("migration_order") or []


def _db_stage_copy(root, target, rows, budget):
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}
    sizes = list(_janitor_capture_sizes(root, rows, env))
    total = sum(size for _, _, size in sizes)
    if total > budget or any(size > 1_000_000 for _, _, size in sizes):
        raise ValueError("Database supporting inputs exceed the snapshot budget")
    for name, raw in _janitor_capture_blobs(root, sizes, env):
        path = _janitor_inside(target, Path(name), missing=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
    return total


def _janitor_capture(
    root: Path,
    stage: Path,
    rows: list[tuple[str, str]],
    *,
    source_env: dict[str, str] | None = None,
) -> tuple[list[dict], list[str]]:
    if len(rows) > _JANITOR_LIMIT:
        raise ValueError(
            "Too many Janitor guard paths; supply a reviewed narrower commit range"
        )
    env = _janitor_sandbox_git()
    _janitor_git(stage, "init", "--template=", env=env)
    packets, excluded = [], []
    selected = []
    total = 0
    for name, oid, size in _janitor_capture_sizes(root, rows, source_env):
        if size > _JANITOR_FILE_BYTES:
            excluded.append(name)
            continue
        total += size
        if total > 96_000_000:
            raise ValueError("Janitor guard snapshot exceeds the byte budget")
        selected.append((name, oid, size))
    for name, raw in _janitor_capture_blobs(root, selected, source_env):
        path = _janitor_inside(stage, Path(name), missing=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        packets.append({"path": name, "sha256": sha256_hex(raw)})
    _janitor_git(stage, "add", "-f", "--", ".", env=env)
    return packets, excluded


def _janitor_capture_sizes(
    root: Path, rows: list[tuple[str, str]], env: dict[str, str] | None
) -> Iterator[tuple[str, str, int]]:
    if not rows:
        return
    request = "".join(f"{oid}\n" for _, oid in rows).encode("ascii")
    headers = _janitor_git(root, "cat-file", "--batch-check", input=request, env=env)
    for (name, oid), header in zip(
        rows, headers.decode("ascii").splitlines(), strict=True
    ):
        fields = header.split()
        if fields[:2] != [oid, "blob"] or len(fields) != 3:
            raise ValueError("Janitor capture needs a complete set of Git blobs")
        yield name, oid, int(fields[2])


def _janitor_capture_blobs(
    root: Path, rows: list[tuple[str, str, int]], env: dict[str, str] | None
) -> Iterator[tuple[str, bytes]]:
    if not rows:
        return
    request = "".join(f"{oid}\n" for _, oid, _ in rows).encode("ascii")
    contents = BytesIO(
        _janitor_git(root, "cat-file", "--batch", input=request, env=env)
    )
    for name, oid, size in rows:
        if contents.readline() != f"{oid} blob {size}\n".encode("ascii"):
            raise ValueError("Git blob header does not match the capture inventory")
        raw = contents.read(size)
        if len(raw) != size or contents.read(1) != b"\n":
            raise ValueError("Git blob capture is incomplete")
        yield name, raw


def _janitor_credential_index(report, sources):
    """Verify the native ledger once per captured tree, never per historical blob."""
    from .primitive_observation_binding import _native_finding_digest, _tier_sha256

    tiers = report.get("finding_tier_report", {})
    rows = tiers.get("ledger")
    if (
        report.get("selected_defect_policy") != "source-role-v3"
        or report.get("finding_conservation", {}).get("state") != "PASS"
        or not isinstance(rows, list)
        or tiers.get("ledger_sha256") != _tier_sha256(rows)
    ):
        return None
    indexed = {}
    for row in rows:
        raw = row["raw_finding"]
        if raw.get("code") != "SECURITY_HARDCODED_SECRET":
            continue
        path = raw["path"]
        identity = row["source_identity"]
        if (
            path not in sources
            or identity["source_sha256"] != sources[path]
            or identity["identity_sha256"]
            != _native_finding_digest(path, sources[path], raw)
        ):
            return None
        indexed.setdefault((path, raw["line"]), []).append(row)
    return indexed


def _janitor_classify(
    stage: Path, leads: list[dict], sources: dict
) -> tuple[list[dict], str, dict]:
    from .review_audits import security_scan

    matches = {
        (lead["path"], lead["line"]): lead for lead in leads if lead["tracked_in_git"]
    }
    if not any(path.endswith(".py") for path, _ in matches):
        return [], "ADVISORY" if leads else "NO_LEADS", {}
    report = security_scan(
        stage, defect_policy="source-role-v3", security_only=True, cache_enabled=False
    )
    if not report.get("audit_coverage", {}).get("complete"):
        return [], "INCOMPLETE", {}
    try:
        indexed = _janitor_credential_index(report, sources)
    except (KeyError, TypeError, AttributeError):
        indexed = None
    if indexed is None:
        return [], "INCOMPLETE", {}
    return _janitor_admitted(indexed, matches), "CLASSIFIED", indexed


def _janitor_admitted(indexed: dict, matches: dict) -> list[dict]:
    findings = []
    for entry in chain.from_iterable(indexed.values()):
        raw = entry.get("raw_finding", {})
        lead = matches.get((raw.get("path"), raw.get("line")))
        if (
            lead is None
            or raw.get("code") != "SECURITY_HARDCODED_SECRET"
            or entry.get("tier") != "SUPPORTED_DEFECT"
            or entry.get("source_role_review")
        ):
            continue
        findings.append(
            {
                "classification": "real_secret",
                "code": raw["code"],
                "path": lead["path"],
                "line": lead["line"],
                "lead_snippet_hash": lead["snippet_hash"],
                "finding_sha256": entry["source_identity"]["identity_sha256"],
                "classifier": "source-role-v3",
            }
        )
    return findings


def _janitor_review_text(value: Any, limit: int) -> bool:
    from .context_efficiency import _SECRET_BYTES

    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value) <= limit
        and value.isprintable()
        and _janitor_safe_metadata(value) == value
        and not any(pattern.search(value.encode()) for pattern in _SECRET_BYTES)
    )


def _janitor_allowlist_fields(
    fingerprint: str, who: str, why: str, expires: str
) -> dict:
    if re.fullmatch(r"[a-f0-9]{64}", fingerprint) is None:
        raise ValueError("Use the exact lead fingerprint from a Janitor guard receipt")
    for label, value, limit in (("who", who, 120), ("why", why, 360)):
        if not _janitor_review_text(value, limit):
            raise ValueError(
                f"Provide bounded, non-credential allowlist metadata for {label}"
            )
    try:
        expiry = datetime.fromisoformat(expires)
    except ValueError:
        raise ValueError(
            "Provide an ISO 8601 allowlist expiration with a timezone"
        ) from None
    if expiry.utcoffset() is None:
        raise ValueError("Provide an ISO 8601 allowlist expiration with a timezone")
    return {
        "fingerprint": fingerprint,
        "who": who,
        "why": why,
        "expires": expiry.isoformat(),
    }


def _janitor_load_allowlist(root: Path, args: Any) -> dict | None:
    if args.allowlist is None and args.allowlist_public_key is None:
        return None
    if args.history or args.allowlist is None or args.allowlist_public_key is None:
        raise ValueError(
            "A current-source guard allowlist requires a receipt and pinned public key"
        )
    body = _janitor_verify(
        _janitor_load(args.allowlist),
        _janitor_trust(args.allowlist_public_key),
        "allowlist",
    )
    if body.get("workspace") != str(root):
        raise ValueError("Allowlist belongs to a different workspace")
    _janitor_allowlist_fields(
        *(body[field] for field in ("fingerprint", "who", "why", "expires"))
    )
    return body


def _janitor_review_basis(entries: list[dict]) -> tuple[str, str]:
    for entry in entries:
        scope = entry.get("credential_authority_observation", {}).get("proof_scope")
        facts = entry["raw_finding"].get("facts", {})
        if scope == "source_bound_archive_redaction_manifest":
            return "REVIEW_ARCHIVE", "Bound archive manifest records redaction."
        if entry.get("tier") == "PROVEN_PRIMITIVE" and facts.get("disposition") in {
            "TEST_OWNED_APPLICATION_CREDENTIAL",
            "TEST_OWNED_LOCAL_FIXTURE",
            "PROVEN_LOCAL_CRYPTO_TEST_PRIMITIVE",
        }:
            return (
                "REVIEW_TEST_CREDENTIAL",
                "Source-bound evidence identifies a test credential role.",
            )
        if entry.get("tier") == "PROVEN_PRIMITIVE":
            return (
                "REVIEW_PROVEN_PRIMITIVE",
                "The passive policy supports a bounded source role.",
            )
    if entries:
        if any(
            entry.get("material_observation", {}).get("kind")
            == "KNOWN_CREDENTIAL_FORMAT"
            for entry in entries
        ):
            return (
                "REVIEW_CREDENTIAL_OWNER",
                "Static policy recognized a credential format. Validity remains unassessed.",
            )
        return (
            "REVIEW_CONTEXT",
            "The passive policy did not support a credential finding at this location.",
        )
    return (
        "REVIEW_UNCLASSIFIED",
        "Pattern lead has no matching credential policy evidence.",
    )


def _janitor_lead_reviews(
    leads: list[dict],
    findings: list[dict],
    indexed: dict,
    allowlist: dict | None,
    sources: dict,
) -> list[dict]:
    supported = {(row["path"], row["line"]) for row in findings}
    reviews = []
    expired = allowlist is not None and _janitor_time(
        allowlist["expires"]
    ) <= _janitor_time(None)
    for lead in leads:
        identity = {
            field: lead[field] for field in ("path", "line", "kind", "snippet_hash")
        }
        identity["source_sha256"] = sources[lead["path"]]
        location = lead["path"], lead["line"]
        identity["classifier_evidence_sha256"] = sorted(
            entry["source_identity"]["identity_sha256"]
            for entry in indexed.get(location, [])
        )
        fingerprint = canonical_sha(["factory.janitor.review.v2", identity])
        if location in supported:
            disposition, basis = (
                "SUPPORTED_FINDING",
                "The passive policy supported a credential finding.",
            )
        else:
            disposition, basis = _janitor_review_basis(indexed.get(location, []))
        review = {
            **identity,
            "fingerprint": fingerprint,
            "disposition": disposition,
            "basis": basis,
        }
        if (
            allowlist is not None
            and allowlist["fingerprint"] == fingerprint
            and location not in supported
        ):
            review["allowlist_receipt_id"] = allowlist["receipt_id"]
            review["allowlist_status"] = "EXPIRED" if expired else "SUPPRESSED_ADVISORY"
        reviews.append(review)
    return reviews


def _janitor_json(executable, arguments, directory, failure, *, env=None):
    from .assembly_process import run_cli_detailed

    result = run_cli_detailed(executable, arguments, directory, timeout=90, env=env)
    if not result["ok"]:
        raise ValueError(failure)
    return json.loads(result["stdout"])


def _janitor_core_guard(stage: Path) -> list[dict]:
    if not any(name.startswith("GIT_") for name in os.environ):
        return guard(stage)
    source = str(Path(__file__).resolve().parent.parent)
    code = (
        "import json,sys;sys.path.insert(0,sys.argv[1]);"
        "from factoryline.the_janitor_core import guard;"
        "print(json.dumps(guard(sys.argv[2])))"
    )
    return _janitor_json(
        sys.executable,
        ["-I", "-c", code, source, str(stage)],
        Path.cwd(),
        "Could not review the isolated Git snapshot",
        env=_janitor_sandbox_git(),
    )


_JANITOR_HISTORY_COMMITS = 500
_JANITOR_HISTORY_OBJECTS = 5_000
_JANITOR_HISTORY_BYTES = 96_000_000
_JANITOR_HISTORY_LEADS = 2_000
_JANITOR_HISTORY_EVIDENCE_BLOBS = 25
_JANITOR_HISTORY_EVIDENCE_COMMITS = 40
_JANITOR_HISTORY_ROLE_SNAPSHOTS = 4
_JANITOR_HISTORY_ROLE_FILES = 1_000
_JANITOR_HISTORY_ROLE_BYTES = 8_388_608


def _janitor_history_snapshot(root: Path) -> bytes:
    refs = _janitor_private_git(
        root, "for-each-ref", "--format=%(objectname) %(refname)"
    )
    try:
        head = _janitor_private_git(root, "rev-parse", "--verify", "HEAD").strip()
    except ValueError:
        head = b""
    return head + b"\n" + refs


def _janitor_history(root: Path) -> dict:
    snapshot = _janitor_history_snapshot(root)
    head = snapshot.partition(b"\n")[0].decode("ascii") or None
    scan = _janitor_history_scan(root, snapshot)
    if snapshot != _janitor_history_snapshot(root):
        raise ValueError("Janitor Git refs changed during history capture")
    return _janitor_body(
        "guard",
        root=str(root),
        head=head,
        source="history",
        scope="objects reaching local Git refs and HEAD, within scan budgets",
        ref_snapshot_sha256=sha256_hex(snapshot),
        **scan,
        findings=[],
        blocked=False,
        classification="ADVISORY" if scan["leads"] else "NO_LEADS",
        next_action=_janitor_guard_next(
            scan["leads"], [], scan["state"] == "INCOMPLETE"
        ),
    )


def _janitor_history_tips(snapshot: bytes) -> bytes:
    tips = dict.fromkeys(
        line.split(b" ", 1)[0] for line in snapshot.splitlines() if line
    )
    return b"".join(tip + b"\n" for tip in tips)


def _janitor_history_objects(
    root: Path, snapshot: bytes
) -> tuple[list[tuple[str, str, int]], set[str]]:
    limits = set()
    if (
        _janitor_private_git(root, "rev-parse", "--is-shallow-repository").strip()
        == b"true"
    ):
        limits.add("shallow_history")
    tips = _janitor_history_tips(snapshot)
    if not tips:
        return [], limits
    source = _janitor_private_git(
        root,
        "rev-list",
        "--objects",
        "--stdin",
        f"--max-count={_JANITOR_HISTORY_COMMITS + 1}",
        input=tips,
    )
    rows = _janitor_history_paths(source, limits)
    if not rows:
        return [], limits
    inventory = _janitor_private_git(
        root, "cat-file", "--batch-check", input=b"\n".join(rows) + b"\n"
    )
    blobs = []
    for record in inventory.splitlines():
        oid, kind, *length = record.split()
        if kind == b"missing":
            limits.add("missing_object")
        if kind == b"blob":
            blobs.append((oid.decode("ascii"), rows[oid], int(length[0])))
    return blobs, limits


def _janitor_history_paths(source: bytes, limits: set[str]) -> dict[bytes, str]:
    rows: dict[bytes, str] = {}
    commits = 0
    for line in source.split(b"\n"):
        oid, sep, path = line.partition(b" ")
        if re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})", oid) is None:
            continue
        if not sep:
            commits += 1
            continue
        if len(rows) == _JANITOR_HISTORY_OBJECTS:
            limits.add("object_budget")
            break
        rows.setdefault(oid, path.decode("utf-8", "replace"))
    if commits > _JANITOR_HISTORY_COMMITS:
        limits.add("commit_budget")
    return rows


def _janitor_historical_leads(raw: bytes, path: str) -> list[dict]:
    from .the_janitor_core import (
        _DESIGN_TOKEN_HEAD,
        _KEYFILE_NAMES,
        _RULESET_NAMES,
        Lead,
        _scan_lines_for_leads,
        _snippet_hash,
    )

    name = path.rsplit("/", 1)[-1]
    safe_path = _janitor_safe_metadata(path)
    contents = raw.decode("utf-8", "replace")
    if name in _KEYFILE_NAMES:
        if name.endswith(".json") and _DESIGN_TOKEN_HEAD.match(contents[:220]):
            return []
        return [
            asdict(
                Lead(
                    safe_path,
                    "keyfile-tracked",
                    1,
                    _snippet_hash(contents[:80]),
                    True,
                    "credential-named file was git-tracked; verify intended",
                )
            )
        ]
    if _RULESET_NAMES.search(name):
        return []
    return _scan_lines_for_leads(contents, safe_path, True)


def _janitor_history_events(root: Path, snapshot: bytes, oid: str, path: str) -> dict:
    unknown = {
        "coverage": "INCOMPLETE",
        "present_at_head": None,
        "observed_introduction_commits": [],
        "observed_removal_commits": [],
        "observed_event_times": {},
        "ref_ancestry": [],
        "historical_push": "UNKNOWN",
        "downstream_exposure": "UNKNOWN",
    }
    if not path or "\ufffd" in path:
        return {**unknown, "limitation": "representative_path_unavailable"}
    head = snapshot.partition(b"\n")[0]
    try:
        raw = _janitor_private_git(
            root,
            "--literal-pathspecs",
            "log",
            "--stdin",
            "--full-history",
            "--root",
            "--no-renames",
            "--diff-merges=first-parent",
            "--no-ext-diff",
            "--no-textconv",
            "--no-show-signature",
            "--no-abbrev",
            "--raw",
            "-z",
            "--format=%x00commit:%H:%ct",
            f"--max-count={_JANITOR_HISTORY_EVIDENCE_COMMITS + 1}",
            f"--find-object={oid}",
            "--",
            path,
            input=_janitor_history_tips(snapshot),
        )
        at_head = _janitor_head_blob(root, head, path) == oid if head else None
    except WORKSPACE_GIT_ERRORS:
        return {**unknown, "limitation": "git_evidence_unavailable"}
    events = {**unknown, **_janitor_history_event_rows(raw, path, oid, at_head)}
    commits = events["observed_introduction_commits"]
    if not commits:
        return events
    try:
        refs, limited = _janitor_history_ref_ancestry(root, snapshot, commits)
    except WORKSPACE_GIT_ERRORS:
        return {
            **events,
            "coverage": "INCOMPLETE",
            "limitation": "git_ref_evidence_unavailable",
        }
    if limited:
        events.update(coverage="INCOMPLETE", limitation="ref_evidence_budget")
    return {**events, "ref_ancestry": refs[:100]}


def _janitor_head_blob(root: Path, head: bytes, path: str) -> str | None:
    tree = _janitor_private_git(
        root,
        "--literal-pathspecs",
        "ls-tree",
        "-z",
        head.decode("ascii"),
        "--",
        path,
    )
    header, _, name = tree.removesuffix(b"\0").partition(b"\t")
    fields = header.split()
    if (
        len(fields) == 3
        and fields[1] == b"blob"
        and name.decode("utf-8", "replace") == path
    ):
        return fields[2].decode("ascii")
    return None


def _janitor_blame_head_leads(root: Path, snapshot: bytes, path: str) -> dict:
    head = snapshot.partition(b"\n")[0]
    if not head:
        return {"coverage": "INCOMPLETE", "limitation": "head_unavailable"}
    try:
        oid = _janitor_head_blob(root, head, path)
        if oid is None:
            return {"coverage": "NO_HEAD_BLOB"}
        size = int(_janitor_private_git(root, "cat-file", "-s", oid))
        if size > _JANITOR_FILE_BYTES:
            return {"coverage": "INCOMPLETE", "limitation": "oversized_blob"}
        raw = _janitor_private_git(root, "cat-file", "blob", oid)
        if b"\0" in raw:
            return {"coverage": "INCOMPLETE", "limitation": "binary_blob"}
        matches = _janitor_historical_leads(raw, path)
        if not matches:
            return {"coverage": "NO_HEAD_LEADS"}
        shallow = (
            _janitor_private_git(root, "rev-parse", "--is-shallow-repository").strip()
            == b"true"
        )
    except WORKSPACE_GIT_ERRORS:
        return {"coverage": "INCOMPLETE", "limitation": "git_evidence_unavailable"}
    events = _janitor_history_events(root, snapshot, oid, path)
    if (shallow or len(matches) > _JANITOR_HISTORY_LEADS) and not events["limitation"]:
        events.update(
            coverage="INCOMPLETE",
            limitation="shallow_history" if shallow else "lead_budget",
        )
    return {
        "blob": oid,
        "sha256": sha256_hex(raw),
        "lead_snippet_hashes": sorted(
            {lead["snippet_hash"] for lead in matches[:_JANITOR_HISTORY_LEADS]}
        ),
        **events,
    }


def _janitor_history_ref_ancestry(
    root: Path, snapshot: bytes, commits: list[str]
) -> tuple[list[dict], bool]:
    captured = {}
    for record in snapshot.splitlines()[1:]:
        oid, _, ref = record.partition(b" ")
        captured[ref] = oid
    raw = _janitor_private_git(
        root,
        "for-each-ref",
        "--count=101",
        "--format=%(objectname) %(refname) %(symref)",
        *(f"--contains={commit}" for commit in commits),
        "refs/heads",
        "refs/tags",
        "refs/remotes",
    )
    refs = []
    records = raw.splitlines()
    for record in records:
        tip, ref, symbolic = record.split(b" ", 2)
        if not symbolic and captured.get(ref) == tip:
            refs.append(
                {
                    "ref": _janitor_safe_metadata(ref.decode("utf-8", "replace")),
                    "tip": tip.decode("ascii"),
                    "kind": "remote_tracking"
                    if ref.startswith(b"refs/remotes/")
                    else "local",
                    "basis": "Tip contains an observed exact-path blob introduction in local Git ancestry.",
                }
            )
    return refs, len(records) > 100


def _janitor_history_event_rows(
    raw: bytes, path: str, oid: str, at_head: bool | None
) -> dict:
    introduced: set[str] = set()
    removed: set[str] = set()
    records = iter(raw.split(b"\0"))
    visits = 0
    commit = ""
    times = {}
    for record in records:
        if record.startswith(b"commit:"):
            visits += 1
            if visits > _JANITOR_HISTORY_EVIDENCE_COMMITS:
                break
            oid_bytes, _, time_bytes = record[7:].partition(b":")
            commit = oid_bytes.decode("ascii")
            times[commit] = int(time_bytes)
        elif record.lstrip(b"\n").startswith(b":"):
            changed = next(records, b"").decode("utf-8", "replace")
            if changed != path or not commit:
                continue
            _, _, old, new, _ = record.decode("ascii").split()
            if new == oid and old != oid:
                introduced.add(commit)
            if old == oid and new != oid:
                removed.add(commit)
    limitation = None
    if visits > _JANITOR_HISTORY_EVIDENCE_COMMITS:
        limitation = "event_commit_budget"
    elif not introduced and not removed:
        limitation = "path_events_unavailable"
    return {
        "coverage": "INCOMPLETE" if limitation else "OBSERVED",
        "present_at_head": at_head,
        "observed_introduction_commits": sorted(introduced),
        "observed_removal_commits": sorted(removed),
        "observed_event_times": {
            commit: times[commit]
            for commit in sorted(introduced | removed)
            if commit in times
        },
        "limitation": limitation,
    }


def _janitor_history_byte_budget(blobs: list, limits: set[str]) -> list:
    selected = []
    total = 0
    for oid, path, size in blobs:
        if size > _JANITOR_FILE_BYTES:
            limits.add("oversized_blob")
            continue
        if total + size > _JANITOR_HISTORY_BYTES:
            limits.add("byte_budget")
            break
        selected.append((oid, path, size))
        total += size
    return selected


def _janitor_history_role_inventory(root: Path, commit: str) -> list[tuple[str, str]]:
    """Reject historical trees that cannot be reproduced safely as regular files."""
    from .deep_audit_io import relative_path

    raw = _janitor_private_git(root, "ls-tree", "-r", "-z", commit)
    entries = raw.split(b"\0")[:-1]
    if len(entries) > _JANITOR_HISTORY_ROLE_FILES:
        raise ValueError("Historical role snapshot exceeds the file budget")
    rows = []
    spellings = {}
    for entry in entries:
        item = _janitor_blob(entry, False)
        if item is None:
            raise ValueError("Historical role snapshot requires regular files")
        name, _ = item
        path = Path(relative_path(name))
        if any(
            spellings.setdefault(part.as_posix().casefold(), part.as_posix())
            != part.as_posix()
            for part in (path, *path.parents)
        ) or ".git" in name.casefold().split("/"):
            raise ValueError("Historical role snapshot has an ambiguous path")
        rows.append(item)
    return rows


def _janitor_history_role_snapshot(
    root: Path, commit: str, leads: list[dict]
) -> tuple[str, dict, dict]:
    """Run the existing passive classifier on the bounded introducing tree."""
    env = _janitor_history_git_env()
    try:
        rows = _janitor_history_role_inventory(root, commit)
        identities = dict(rows)
        bindings = {}
        sizes = list(_janitor_capture_sizes(root, rows, env))
        if sum(size for _, _, size in sizes) > _JANITOR_HISTORY_ROLE_BYTES:
            return "SNAPSHOT_BUDGET", {}, {}
        with TemporaryDirectory(prefix="factory-janitor-history-") as folder:
            stage = Path(folder)
            for name, raw in _janitor_capture_blobs(root, sizes, env):
                target = _janitor_inside(stage, Path(name), missing=True)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(raw)
                bindings[name] = (identities[name], sha256_hex(raw))
            _, state, report = _janitor_classify(
                stage, leads, {name: pair[1] for name, pair in bindings.items()}
            )
    except WORKSPACE_GIT_ERRORS:
        return "SNAPSHOT_UNAVAILABLE", {}, {}
    status = "CAPTURED" if state == "CLASSIFIED" else "CLASSIFIER_INCOMPLETE"
    return status, report, bindings


def _janitor_history_role_reviews(
    root: Path, packet: dict, leads: list[dict], events: dict, snapshots: dict
) -> list[dict]:
    """Bind advisory reviews to the blob and one observed introducing commit."""
    if not leads:
        return []
    introductions = events.get("observed_introduction_commits", [])
    commit = introductions[0] if introductions else None
    report = {}
    if not packet["path"].endswith(".py"):
        status = "UNSUPPORTED_SOURCE"
    elif commit is None:
        status = "INTRODUCTION_UNAVAILABLE"
    elif commit not in snapshots and len(snapshots) == _JANITOR_HISTORY_ROLE_SNAPSHOTS:
        status = "SNAPSHOT_BUDGET"
    else:
        if commit not in snapshots:
            snapshots[commit] = _janitor_history_role_snapshot(root, commit, leads)
        status, report, bindings = snapshots[commit]
        if status == "CAPTURED" and bindings.get(packet["path"]) != (
            packet["blob"],
            packet["sha256"],
        ):
            status, report = "BLOB_UNBOUND", {}
    return [
        {
            **review,
            "blob": packet["blob"],
            "source_sha256": packet["sha256"],
            "source_role_commit": commit,
            "source_role_status": status,
        }
        for review in _janitor_lead_reviews(
            leads, [], report, None, {packet["path"]: packet["sha256"]}
        )
    ]


def _janitor_history_capture(root: Path, blobs: list, limits: set[str]) -> Iterator:
    """Read matched object bytes once and preserve capture limitations."""

    selected = _janitor_history_byte_budget(blobs, limits)
    request = "".join(f"{oid}\n" for oid, _, _ in selected).encode("ascii")
    contents = BytesIO(
        _janitor_private_git(root, "cat-file", "--batch", input=request)
        if request
        else b""
    )
    for oid, path, size in selected:
        header = contents.readline()
        if header != f"{oid} blob {size}\n".encode("ascii"):
            limits.add("unavailable_blob")
            break
        raw = contents.read(size)
        if len(raw) != size or contents.read(1) != b"\n":
            limits.add("unavailable_blob")
            break
        if b"\0" in raw:
            limits.add("binary_blob")
            continue
        yield oid, path, raw


def _janitor_history_scan(root: Path, snapshot: bytes) -> dict:
    blobs, limits = _janitor_history_objects(root, snapshot)
    leads: list[dict] = []
    inputs = []
    evidence = []
    reviews = []
    snapshots = {}
    for oid, path, raw in _janitor_history_capture(root, blobs, limits):
        packet = {
            "blob": oid,
            "path": _janitor_safe_metadata(path),
            "sha256": sha256_hex(raw),
        }
        inputs.append(packet)
        matches = _janitor_historical_leads(raw, path)
        capacity = _JANITOR_HISTORY_LEADS - len(leads)
        retained = matches[:capacity]
        leads.extend(retained)
        events = {}
        if retained and len(evidence) < _JANITOR_HISTORY_EVIDENCE_BLOBS:
            events = _janitor_history_events(root, snapshot, oid, path)
            if "shallow_history" in limits and not events["limitation"]:
                events.update(coverage="INCOMPLETE", limitation="shallow_history")
            if events["limitation"]:
                limits.add(events["limitation"])
            evidence.append(
                {
                    **packet,
                    **events,
                    "lead_snippet_hashes": sorted(
                        {lead["snippet_hash"] for lead in retained}
                    ),
                }
            )
        elif retained:
            limits.add("lead_evidence_budget")
        reviews.extend(
            _janitor_history_role_reviews(root, packet, retained, events, snapshots)
        )
        if len(matches) > capacity:
            limits.add("lead_budget")
            break
    return {
        "state": "INCOMPLETE" if limits else "OBSERVED",
        "limitations": sorted(limits),
        "scope_limits": [
            "One representative Git path per deduplicated blob. Path aliases and omitted lead evidence remain unknown.",
            "Event evidence compares the exact path and blob against a commit's first parent.",
            "Local refs only. Unreachable objects, Git LFS contents and submodule repositories are outside scope.",
        ],
        "inputs": inputs,
        "leads": leads,
        "lead_evidence": evidence,
        "lead_reviews": reviews,
        "classifier_policy": "source-role-v3",
    }


def _janitor_guard(
    root: Path,
    *,
    staged: bool = False,
    base: str | None = None,
    history: bool = False,
    allowlist: dict | None = None,
) -> dict:
    if history:
        return _janitor_history(root)

    from .security_sensors.fast_checks import captured_patterns

    head = _janitor_head(root)
    base = _janitor_commit(root, base) if base else None
    selection = _janitor_selected(root, staged=staged, base=base)
    with TemporaryDirectory(prefix="factory-janitor-guard-") as folder:
        stage = Path(folder).resolve()
        packets, excluded = _janitor_capture(root, stage, selection)
        leads = _janitor_core_guard(stage)
        sources = {row["path"]: row["sha256"] for row in packets}
        findings, classification, report = _janitor_classify(stage, leads, sources)
        patterns = captured_patterns(stage, sources, excluded)
    if head != _janitor_head(root) or selection != _janitor_selected(
        root, staged=staged, base=base
    ):
        raise ValueError("Janitor source changed during guard capture")
    incomplete = bool(excluded) or classification == "INCOMPLETE"
    reviews = _janitor_lead_reviews(
        leads, findings, report, None if incomplete else allowlist, sources
    )
    pending = [
        row for row in reviews if row.get("allowlist_status") != "SUPPRESSED_ADVISORY"
    ]
    next_action = (
        "Review the signed advisory exception before it expires."
        if reviews and not pending
        else _janitor_guard_next(pending, findings, incomplete)
    )
    return _janitor_body(
        "guard",
        head=head,
        root=str(root),
        source="staged" if staged else "committed",
        inputs=packets,
        excluded_paths=excluded,
        leads=leads,
        lead_reviews=reviews,
        **({"pattern_review": patterns} if patterns else {}),
        findings=findings,
        blocked=bool(findings),
        classification=classification,
        state="INCOMPLETE" if incomplete else "OBSERVED",
        next_action=next_action,
        **_janitor_scope_binding(selection, staged=staged, base=base),
    )


def _janitor_guard_next(leads: list, findings: list, uncovered: bool) -> str:
    if findings:
        return "Review supported findings in CF before approving a repair. Use the incident runbook for exposed credentials."
    if uncovered:
        return "Review advisory leads and uncovered paths before closing the credential check."
    if leads:
        return "Review the advisory leads and their source context."
    return "No matched leads in the captured inputs. Continue the required readiness checks."


def _janitor_inventory(scope: Path) -> tuple[set[str], list[Path]]:
    entries = set()
    directories = []
    total_bytes = 0
    for path in _janitor_scope_paths(scope):
        relative = path.relative_to(scope).as_posix()
        if path.is_dir():
            directories.append(path)
            continue
        if not path.is_file():
            raise ValueError("Janitor sweep expects regular files and directories")
        total_bytes += path.stat().st_size
        if total_bytes > 96_000_000:
            raise ValueError("Janitor sweep scope exceeds the byte budget")
        entries.add(relative)
    return entries, directories


def _janitor_scope_paths(scope: Path):
    count = 0
    pending = [scope]
    while pending:
        with os.scandir(pending.pop()) as children:
            for child in children:
                count += 1
                if count > _JANITOR_LIMIT:
                    raise ValueError("Janitor sweep scope exceeds the entry budget")
                path = Path(child.path)
                if path.name == ".git" or _janitor_link(path):
                    raise ValueError(
                        "Janitor sweep scope includes Git metadata or a link"
                    )
                if child.is_dir(follow_symlinks=False):
                    pending.append(path)
                yield path


def _janitor_sweep_plan(root: Path, scope_arg: Path) -> dict:
    scope = _janitor_inside(root, scope_arg)
    if (
        scope == root
        or not scope.is_dir()
        or scope.relative_to(root).parts[0] == ".janitor"
    ):
        raise ValueError("Choose a bounded subdirectory for Janitor readiness")
    entries, directories = _janitor_inventory(scope)
    dry = sweep(scope, execute=False)
    tracked = set(
        _janitor_git(root, "ls-files", "-z", "--", scope.relative_to(root).as_posix())
        .decode("utf-8")
        .split("\0")
    )
    chosen, emptyable = _janitor_sweep_selection(scope, dry, entries, directories)
    prefix = scope.relative_to(root).as_posix() + "/"
    files, protected, leads = _janitor_sweep_guard(
        scope, {name for name in chosen if prefix + name not in tracked}
    )
    return {
        "root": str(root),
        "head": _janitor_head(root),
        "scope": scope.relative_to(root).as_posix(),
        "files": files,
        "protected": protected,
        "guard_leads": leads,
        "directories": emptyable,
        "dry_run": True,
        "deleted": [],
    }


def _janitor_sweep_guard(scope: Path, names: set[str]) -> tuple[dict, dict, list]:
    from .the_janitor_core import _KEYFILE_NAMES, _scan_lines_for_leads

    files, protected, leads = {}, {}, []
    for name in sorted(names):
        try:
            path = _janitor_inside(scope, Path(name))
            with path.open("rb") as stream:
                raw = stream.read(_JANITOR_FILE_BYTES + 1)
        except (OSError, ValueError):
            protected[name] = "Guard could not read the reviewed path"
            continue
        if len(raw) > _JANITOR_FILE_BYTES:
            protected[name] = "Guard byte limit"
            continue
        matched = _scan_lines_for_leads(
            raw.decode("utf-8", errors="replace"), name, False
        )
        if matched or path.name in _KEYFILE_NAMES:
            protected[name] = "Credential lead requires review"
        else:
            files[name] = sha256_hex(raw)
        leads.extend(
            {**row, "basis": "Credential pattern in a sweep candidate"}
            for row in matched
        )
    return files, protected, leads


def _janitor_sweep_selection(
    scope: Path, dry: dict, entries: set[str], directories: list
) -> tuple[set, list]:
    allowed = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
    chosen = {
        Path(row["path"]).as_posix()
        for row in dry["candidate_files"]
        if Path(row["path"]).as_posix() in entries
    }
    cache_roots = {
        Path(row["path"]).as_posix()
        for row in dry["candidate_dirs"]
        if Path(row["path"]).name in allowed
    }
    chosen.update(name for name in entries if _janitor_cache_path(name, cache_roots))
    emptyable = [
        name
        for path in directories
        if _janitor_cache_path(name := path.relative_to(scope).as_posix(), cache_roots)
    ]
    return chosen, sorted(emptyable, key=lambda path: (-path.count("/"), path))


def _janitor_cache_path(name: str, cache_roots: set[str]) -> bool:
    path = Path(name)
    return any(parent.as_posix() in cache_roots for parent in (path, *path.parents))


def _janitor_confirm(challenge: str, prompt: str) -> None:
    if not sys.stdin.isatty():
        raise ValueError(
            "Janitor requires a human confirmation at an interactive terminal"
        )
    print(f"{prompt}\nType {challenge} to confirm:", file=sys.stderr)
    if input().strip() != challenge:
        raise ValueError("Human confirmation did not match the reviewed operation")


def _janitor_posix_parent(path: Path, held: Any) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/", flags)
    held.callback(os.close, parent)
    for name in path.parts[1:-1]:
        parent = os.open(name, flags, dir_fd=parent)
        held.callback(os.close, parent)
    return parent


def _janitor_posix_remove(path: Path, expected: str) -> bool:
    with ExitStack() as held:
        parent = _janitor_posix_parent(path, held)
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        stream = held.enter_context(os.fdopen(descriptor, "rb"))
        actual = os.fstat(descriptor)
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if digest.hexdigest() != expected or _janitor_file_identity(
            actual
        ) != _janitor_file_identity(current):
            return False
        os.unlink(path.name, dir_fd=parent)
        return True


def _janitor_file_identity(stat: Any) -> tuple[int, ...]:
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


def _janitor_windows_api() -> Any:
    import ctypes as c
    from ctypes import wintypes as w

    dll = c.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateFileW": (
            [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE],
            w.HANDLE,
        ),
        "GetFinalPathNameByHandleW": ([w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD], w.DWORD),
        "ReadFile": (
            [w.HANDLE, w.LPVOID, w.DWORD, c.POINTER(w.DWORD), w.LPVOID],
            w.BOOL,
        ),
        "SetFileInformationByHandle": ([w.HANDLE, c.c_int, w.LPVOID, w.DWORD], w.BOOL),
        "CloseHandle": ([w.HANDLE], w.BOOL),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(dll, name)
        function.argtypes, function.restype = arguments, result
    return dll


def _janitor_windows_hash(dll: Any, handle: Any) -> str:
    import ctypes as c
    from ctypes import wintypes as w

    digest = hashlib.sha256()
    data = c.create_string_buffer(65536)
    read = w.DWORD()
    while dll.ReadFile(handle, data, len(data), c.byref(read), None):
        if not read.value:
            return digest.hexdigest()
        digest.update(data.raw[: read.value])
    raise c.WinError(c.get_last_error())


def _janitor_windows_remove(path: Path, expected: str) -> bool:
    import ctypes as c
    from ctypes import wintypes as w

    kernel = _janitor_windows_api()
    # Open the target itself, with DELETE access and no share-write or share-delete.
    access = 0x10000 | 0x80000000
    handle = kernel.CreateFileW(str(path), access, 1, None, 3, 0x02200000, None)
    if not handle or handle == c.c_void_p(-1).value:
        return False
    try:
        final = c.create_unicode_buffer(32768)
        length = kernel.GetFinalPathNameByHandleW(handle, final, len(final), 0)
        if not length or length >= len(final):
            return False
        actual = final.value.removeprefix(chr(92) * 2 + "?" + chr(92))
        if os.path.normcase(actual) != os.path.normcase(str(path)) or _janitor_link(
            path
        ):
            return False
        if _janitor_windows_hash(kernel, handle) != expected:
            return False
        delete = w.BOOL(True)
        return bool(
            kernel.SetFileInformationByHandle(
                handle, 4, c.byref(delete), c.sizeof(delete)
            )
        )
    finally:
        kernel.CloseHandle(handle)


def _janitor_remove(scope: Path, name: str, expected: str) -> bool:
    try:
        path = _janitor_inside(scope, Path(name))
        if not path.is_file():
            return False
        if os.name == "nt":
            return _janitor_windows_remove(path, expected)
        return _janitor_posix_remove(path, expected)
    except (OSError, ValueError):
        return False


def _janitor_sweep(root: Path, args: Any, key: Any) -> dict:
    purge = getattr(args, "purge", None)
    if purge is not None:
        output = getattr(args, "receipt_out", None)
        if output is not None and output.resolve() == purge.resolve():
            raise ValueError("Purge result must not overwrite its quarantine receipt")
        return _janitor_purge(root, args.scope, purge, key)
    plan = _janitor_sweep_plan(root, args.scope)
    if not args.execute:
        return _janitor_body(
            "sweep",
            plan=plan,
            next_action="Review the cleanup manifest and its protected files before approving quarantine.",
        )
    if args.plan is None:
        raise ValueError("Execute requires a signed --plan from the sweep dry run")
    approved = _janitor_verify(_janitor_load(args.plan), key.public_key(), "sweep")
    if (
        approved["plan"] != plan
        or approved.get("workspace") != str(root)
        or approved.get("dry_run") is False
    ):
        raise ValueError("Cleanup plan changed; make and review a fresh dry run")
    digest = receipt_payload(plan)["payload_digest"]
    _janitor_confirm(
        digest[:16], f"Quarantine reviewed disposable files under {plan['scope']}"
    )
    if _janitor_sweep_plan(root, args.scope) != plan:
        raise ValueError("Cleanup plan changed during human confirmation")
    output = getattr(args, "receipt_out", None)
    if output is not None and output.resolve() == args.plan.resolve():
        raise ValueError("Cleanup result must not overwrite its signed approval plan")
    intent = _janitor_body("sweep-intent", plan=plan, approved_sha256=digest)
    quarantine_id = receipt_payload(intent)["payload_digest"]
    _janitor_store(root, intent, key)
    if output is not None:
        _janitor_store(root, intent, key, output)
    return _janitor_apply_sweep(root, plan, digest, quarantine_id)


def _janitor_apply_sweep(
    root: Path, plan: dict, digest: str, quarantine_id: str
) -> dict:
    scope = _janitor_inside(root, Path(plan["scope"]))
    quarantine = _janitor_quarantine(root, quarantine_id)
    entries, retained, recovery = [], [], []
    for name, expected in plan["files"].items():
        entry = _janitor_quarantine_file(scope, quarantine, name, expected)
        if entry is None:
            retained.append(name)
            continue
        entry["quarantine_path"] = (quarantine / name).relative_to(root).as_posix()
        (entries if entry["sha256"] == expected else recovery).append(entry)
    return _janitor_body(
        "sweep",
        plan=plan,
        approved_sha256=digest,
        quarantine_id=quarantine_id,
        dry_run=False,
        quarantined=entries,
        retained=retained,
        recovery_required=recovery,
        next_action="Review changed quarantine bytes before any purge."
        if recovery
        else "Review the quarantine receipt for recovery paths and a separate purge option.",
    )


def _janitor_quarantine(root: Path, digest: str, *, create: bool = True) -> Path:
    if not is_sha256_hex(digest):
        raise ValueError("Invalid Janitor quarantine digest")
    base = _janitor_inside(root, Path(".janitor", "quarantine"), missing=True)
    target = _janitor_inside(base, Path(digest), missing=create)
    if not create:
        return target
    if _janitor_git(root, "ls-files", "-z", "--", ".janitor/quarantine"):
        raise ValueError("Janitor quarantine must stay outside Git tracking")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    marker = _janitor_inside(base, Path(".gitignore"), missing=True)
    if not marker.exists():
        with marker.open("x", encoding="ascii") as stream:
            stream.write("*\n")
    _janitor_git(
        root,
        "check-ignore",
        "-q",
        "--no-index",
        "--",
        f".janitor/quarantine/{digest}/file",
    )
    target.mkdir(mode=0o700)
    return target


def _janitor_quarantine_file(
    scope: Path, quarantine: Path, name: str, expected: str
) -> dict | None:
    try:
        source = _janitor_inside(scope, Path(name))
        target = _janitor_inside(quarantine, Path(name), missing=True)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if target.exists() or file_sha256(source) != expected:
            return None
        _janitor_move_quarantine(source, target)
    except (OSError, ValueError):
        return None
    try:
        digest = file_sha256(target) if not _janitor_link(target) else None
    except OSError:
        digest = None
    return {"path": name, "sha256": digest}


def _janitor_move_quarantine(source: Path, target: Path) -> None:
    if os.name == "nt":
        os.rename(source, target)
        return
    with ExitStack() as held:
        left = _janitor_posix_parent(source, held)
        right = _janitor_posix_parent(target, held)
        os.rename(source.name, target.name, src_dir_fd=left, dst_dir_fd=right)


def _janitor_purge(root: Path, scope: Path, receipt: Path, key: Any) -> dict:
    envelope = _janitor_load(receipt)
    approval = _janitor_verify(envelope, key.public_key(), "sweep")
    if (
        approval.get("workspace") != str(root)
        or approval.get("dry_run") is not False
        or _janitor_inside(root, scope).relative_to(root).as_posix()
        != approval["plan"]["scope"]
        or not approval.get("quarantined")
    ):
        raise ValueError("Purge needs the signed result of a quarantine in this scope")
    target = _janitor_quarantine(root, approval["quarantine_id"], create=False)
    digest = envelope["receipt"]["payload_digest"]
    _janitor_confirm(digest[-16:], "Permanently purge this reviewed quarantine")
    items = approval["quarantined"]
    intent = _janitor_body("purge-intent", quarantine_receipt=approval["receipt_id"])
    _janitor_store(root, intent, key)
    isolated = target / ".purge" / intent["receipt_id"]
    isolated.mkdir(mode=0o700, parents=True)
    purged, recovery = [], []
    for row in items:
        name = row["path"]
        entry = _janitor_quarantine_file(target, isolated, name, row["sha256"])
        if entry is None:
            continue
        if entry["sha256"] == row["sha256"] and _janitor_remove(
            isolated, name, row["sha256"]
        ):
            purged.append(name)
        else:
            recovery.append(
                {
                    **entry,
                    "quarantine_path": (isolated / name).relative_to(root).as_posix(),
                }
            )
    return _janitor_body(
        "sweep-purge",
        quarantine_receipt=approval["receipt_id"],
        purged=purged,
        retained=[row["path"] for row in items if row["path"] not in purged],
        recovery_required=recovery,
    )


def _janitor_ledger(path: Path) -> tuple[list[dict], str]:
    if path.name != "mcp_full_keys.json" or path.stat().st_size > 2_000_000:
        raise ValueError("Expected a bounded mcp_full_keys.json")
    raw = path.read_bytes()
    data = _json_loads(raw)
    rows = data.get("keys") if isinstance(data, dict) else data
    if not isinstance(rows, list) or len(rows) > 128:
        raise ValueError("Janitor ledger requires up to 128 key records")
    projected = [_janitor_metadata(row) for row in rows]
    if len({(row["source"], row["identity"]) for row in projected}) != len(projected):
        raise ValueError("Janitor ledger contains duplicate credential identifiers")
    return projected, sha256_hex(raw)


def _janitor_metadata(row: Any) -> dict:
    if (
        not isinstance(row, dict)
        or set(row) - {"identity", "source", "created"}
        or not row.get("identity")
        or not row.get("source")
    ):
        raise ValueError(
            "Janitor ledger accepts metadata-only records with identity and source"
        )
    projected = {}
    for key in ("identity", "source", "created"):
        value = row.get(key)
        if value is not None and (
            not isinstance(value, str)
            or not re.fullmatch(r"[A-Za-z0-9 ._:@+/-]{1,128}", value)
        ):
            raise ValueError("Janitor ledger contains invalid metadata")
        projected[key] = value
    if projected["created"]:
        try:
            projected["created"] = _janitor_time(projected["created"]).isoformat()
        except ValueError:
            pass
    return projected


def _janitor_time(value: str | None) -> Any:
    now = (
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        if value
        else datetime.now(timezone.utc)
    )
    return now.astimezone(timezone.utc).replace(tzinfo=None) if now.tzinfo else now


def _janitor_hsf_command(executable: str, directory: Path, arguments: list[str]) -> Any:
    return _janitor_json(
        executable,
        arguments,
        directory,
        "Janitor HSF policy failed its compile or structured execution gate",
    )


def _janitor_hsf_stage(directory: Path, key: Any) -> tuple[Path, Path, Path]:
    from importlib.resources import files

    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    support = files("factoryline").joinpath("data").joinpath("janitor")
    spec = directory / "specs" / "janitor-rotation.yml"
    cases = directory / "goldens" / "janitor_rotation" / "cases.jsonl"
    for target, resource in (
        (spec, support / "specs" / "janitor-rotation.yml"),
        (cases, support / "goldens" / "janitor_rotation" / "cases.jsonl"),
    ):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(resource.read_bytes())
    private = directory / "runtime-signing.key"
    with open(private, "xb", opener=_janitor_secure_file) as stream:
        stream.write(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    return spec, cases, private


def _janitor_secure_file(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def _janitor_hsf_compile(
    executable: str, directory: Path, spec: Path, cases: Path, key_path: Path
) -> dict:
    from .studio_evidence import _decision_proof

    options = [
        "compile",
        str(spec),
        "--root",
        str(directory),
        "--engine",
        "template",
        "--remediation",
        "off",
        "--signing-key",
        str(key_path),
        "--expected-spec-file-sha256",
        file_sha256(spec),
        "--expected-goldens-sha256",
        file_sha256(cases),
        "--json",
    ]
    _janitor_hsf_command(executable, directory, options)
    (artifact,) = (directory / "registry_store").glob("*.py")
    (receipt,) = (directory / "receipts").glob("*.receipt.json")
    native = _janitor_load(receipt)
    checked = _decision_proof(
        native, "janitor_rotation", file_sha256(spec), artifact.read_bytes()
    )
    return {
        "artifact": artifact,
        "artifact_sha256": file_sha256(artifact),
        "spec_sha256": file_sha256(spec),
        "goldens_sha256": file_sha256(cases),
        "native_receipt_sha256": file_sha256(receipt),
        "golden_cases": checked,
        "model_calls": 0,
    }


def _janitor_rotation_policy(ages: set) -> tuple[dict, dict]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    executable = shutil.which("hsf")
    if not executable:
        raise ValueError("Janitor requires the HSF compiler")
    with TemporaryDirectory(prefix="factory-janitor-hsf-") as temp:
        directory = Path(temp).resolve()
        spec, cases, private = _janitor_hsf_stage(directory, key)
        proof = _janitor_hsf_compile(executable, directory, spec, cases, private)
        public = directory / "verification.key"
        public.write_bytes(_janitor_public(key.public_key()))
        outputs = _janitor_policy_run(executable, directory, proof, public, ages)
    return proof, outputs


def _janitor_policy_run(
    executable: str, directory: Path, proof: dict, public: Path, ages: set
) -> dict:
    artifact = str(proof.pop("artifact"))
    options = [
        "run",
        artifact,
        "--structured-only",
        "--expected-sha",
        proof["artifact_sha256"],
        "--trusted-public-key",
        str(public),
        "--extracted",
    ]
    outputs = {}
    for age in sorted(ages, key=lambda value: (value is None, value or 0)):
        data = json.dumps({"known_age": age is not None, "age_days": age or 0})
        observed = _janitor_hsf_command(executable, directory, [*options, data])
        outputs[age] = {
            ("APPROVED", "Under 60 days old"): "HOLD",
            ("APPROVED", "At least 60 days old"): "WARN",
            ("DENIED", "At least 90 days old"): "ROTATE",
            ("HUMAN_REVIEW", "Creation date unavailable"): "UNKNOWN_AGE",
            ("HUMAN_REVIEW", "Suspicious age_days"): "REVIEW_BOUNDS",
        }[(observed["status"], observed["reason"])]
    return outputs


def _janitor_bound_ledger(root: Path, args: Any) -> tuple[list[dict], str, dict]:
    ledger = args.ledger or root / "mcp_full_keys.json"
    rows, ledger_digest = _janitor_ledger(ledger)
    bound = _janitor_verify(
        _janitor_load(args.ledger_receipt or ledger.with_suffix(".receipt.json")),
        _janitor_trust(args.ledger_public_key),
        "ledger",
    )
    if bound["ledger_sha256"] != ledger_digest or bound.get("workspace") != str(
        root.resolve()
    ):
        raise ValueError("Janitor ledger bytes differ from the signed ledger")
    return rows, ledger_digest, bound


def _janitor_rotation(root: Path, args: Any) -> dict:
    rows, ledger_digest, bound = _janitor_bound_ledger(root, args)
    as_of = _janitor_time(args.as_of)
    recommendations = rotation_check(rows, as_of)
    for row in recommendations:
        if row["recommendation"] == "HOLD" and row["age_days"] >= 60:
            row["recommendation"] = "WARN"
    proof, outputs = _janitor_rotation_policy(
        {row["age_days"] for row in recommendations}
    )
    if any(
        row["recommendation"] != outputs[row["age_days"]] for row in recommendations
    ):
        raise ValueError("HSF and Janitor disagree on the rotation boundary")
    return _janitor_body(
        "rotation",
        as_of=as_of.isoformat(),
        ledger_sha256=ledger_digest,
        ledger_receipt_id=bound["receipt_id"],
        policy=proof,
        recommendations=recommendations,
        counts=dict(Counter(row["recommendation"] for row in recommendations)),
        next_action="Plan upcoming rotations, rotate due credentials at their providers, and complete missing ledger dates.",
    )


_IR_PHASES = ("guard", "revoke", "sweep", "rotate", "verify", "lessons")


def _janitor_ir_phases(guard: dict) -> list[dict]:
    return [
        *ir_phases(guard),
        {
            "order": 5,
            "name": "verify",
            "human_required": True,
            "reversible": True,
            "description": "Recheck local sources and verify independent provider follow-through evidence",
        },
        {
            "order": 6,
            "name": "lessons",
            "human_required": True,
            "reversible": True,
            "description": "Record reviewed lessons for a later ForgeLine policy review",
        },
    ]


def _janitor_run_directory(root: Path, run_id: str) -> Path:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", run_id):
        raise ValueError(
            "Janitor run ID must be 1–64 letters, numbers, underscores or hyphens"
        )
    path = _janitor_inside(
        root, Path(".factory", "janitor", "ir", run_id), missing=True
    )
    path.mkdir(parents=True, exist_ok=True)
    return path


def _janitor_ir_step(
    root: Path, state: dict, phase: str, payload: dict, key: Any
) -> dict:
    ordinal = _IR_PHASES.index(phase)
    phases = state["phases"]
    completed = state["completed"]
    previous = completed[-1]["receipt"]["payload_digest"] if completed else None
    status = {
        "guard": "PAUSED_HUMAN",
        "rotate": "AWAITING_VERIFICATION",
        "verify": "VERIFIED",
        "lessons": "COMPLETE",
    }.get(phase, "IN_PROGRESS")
    body = _janitor_body(
        "ir-phase",
        run_id=state["run_id"],
        root=str(root),
        head=state["head"],
        phase=phases[ordinal],
        previous_sha256=previous,
        status=status,
        result=payload,
    )
    target = state["directory"] / f"{ordinal + 1}-{phase}.json"
    if target.exists():
        raise ValueError("Janitor refuses to overwrite a recorded phase")
    envelope = _janitor_store(root, body, key, target)
    completed.append(envelope)
    return envelope


def _janitor_worktree_binding(root: Path) -> dict:
    flags = ("diff", "--no-ext-diff", "--no-textconv", "--binary")
    return {
        "staged_sha256": sha256_hex(
            _janitor_git(root, *flags, "--cached", "HEAD", "--")
        ),
        "unstaged_sha256": sha256_hex(_janitor_git(root, *flags, "--")),
    }


def _janitor_ir_start(root: Path, args: Any, state: dict, key: Any) -> dict:
    if args.sweep_scope is None:
        raise ValueError("Choose --sweep-scope before creating an incident mission")
    if any(state["directory"].glob("[1-6]-*.json")):
        raise ValueError("This Janitor incident already exists; use --resume")
    scope = _janitor_inside(root, args.sweep_scope).relative_to(root).as_posix()
    planned = _janitor_sweep_plan(root, Path(scope))
    guard = _janitor_guard(root)
    state["phases"] = _janitor_ir_phases(guard)
    return _janitor_ir_step(
        root,
        state,
        "guard",
        {
            "stages": state["phases"],
            "sweep_scope": scope,
            "sweep_plan": planned,
            "worktree": _janitor_worktree_binding(root),
            "guard": guard,
            "human_keyid": state["human_keyid"],
            "next": "Record an independently signed human revocation confirmation before resuming.",
        },
        key,
    )


def _janitor_phase_bindings(
    root: Path, state: dict, previous: str | None, phase: str
) -> dict:
    return {
        "run_id": state["run_id"],
        "root": str(root),
        "head": state["head"],
        "phase": phase,
        "previous_sha256": previous,
    }


def _janitor_ir_prefix(root: Path, state: dict, key: Any) -> None:
    previous, seen_gap = None, False
    for index, phase in enumerate(_IR_PHASES, start=1):
        path = _janitor_inside(
            state["directory"], Path(f"{index}-{phase}.json"), missing=True
        )
        if not path.exists():
            seen_gap = True
            continue
        payload = _janitor_load(path)
        body = _janitor_verify(payload, key.public_key(), "ir-phase")
        if index == 1:
            state["head"] = body.get("head")
            guard = body["result"]["guard"]
            if state["head"] != guard["head"] or guard["root"] != str(root):
                raise ValueError("Janitor guard and incident source bindings disagree")
            state["phases"] = _janitor_ir_phases(guard)
            if body["result"]["stages"] not in (state["phases"], state["phases"][:4]):
                raise ValueError("Janitor incident phase evidence changed")
        expected = _janitor_phase_bindings(root, state, previous, phase)
        actual = {name: body.get(name) for name in expected}
        actual["phase"] = body["phase"]["name"]
        if (
            seen_gap
            or actual != expected
            or body["phase"] != state["phases"][index - 1]
        ):
            raise ValueError("Janitor incident phase order or source binding changed")
        state["completed"].append(payload)
        previous = payload["receipt"]["payload_digest"]
    if not state["completed"]:
        raise ValueError("Start the Janitor incident before resuming it")


def _janitor_recheck_guard(root: Path, state: dict) -> dict:
    recorded = state["completed"][0]["body"]["result"]
    if state["human_keyid"] != recorded["human_keyid"]:
        raise ValueError("Janitor human authority changed since the incident paused")
    if _janitor_worktree_binding(root) != recorded["worktree"]:
        raise ValueError(
            "Janitor staged or working changes differ from the paused incident"
        )
    current = _janitor_guard(root)
    old = recorded["guard"]
    fields = ("head", "root", "inputs", "excluded_paths", "leads", "findings")
    if any(old[field] != current[field] for field in fields):
        raise ValueError(
            "Janitor incident source evidence changed; start a new reviewed mission"
        )
    return recorded


def _janitor_revoke_binding(state: dict) -> dict:
    phase = state["phases"][1]
    if phase["name"] != "revoke" or not phase["human_required"] or phase["reversible"]:
        raise ValueError("Janitor revoke must remain a non-reversible human checkpoint")
    return {
        "run_id": state["run_id"],
        "checkpoint_sha256": state["completed"][0]["receipt"]["payload_digest"],
        "human_required": True,
        "reversible": False,
    }


def _janitor_record_revoke(root: Path, state: dict, args: Any) -> dict:
    confirmation = _janitor_revoke_binding(state)
    target = state["directory"] / "human-revocation.json"
    if target.exists() or len(state["completed"]) != 1:
        raise ValueError("This incident already has a revocation record")
    if args.human_signing_key is None:
        raise ValueError("The human revocation record needs --human-signing-key")
    signer = _janitor_key(args.human_signing_key)
    if _janitor_public(signer.public_key()) != _janitor_public(state["human"]):
        raise ValueError("Human key differs from the pinned incident authority")
    evidence = args.record_revocation.resolve(strict=True)
    digest = _janitor_revocation_digest(evidence)
    _janitor_confirm(
        confirmation["checkpoint_sha256"][:16],
        "Confirm you personally completed revocation at the provider and reviewed its evidence",
    )
    if _janitor_revocation_digest(evidence) != digest:
        raise ValueError("Human revocation evidence changed during confirmation")
    body = _janitor_body(
        "revoke-confirmation",
        **confirmation,
        evidence_sha256=digest,
        evidence_path=str(evidence),
        actor="human-operator",
    )
    return _janitor_store(root, body, signer, target)


def _janitor_revocation_digest(path: Path) -> str:
    if (
        not path.is_absolute()
        or _janitor_link(path)
        or not path.is_file()
        or path.stat().st_size > _JANITOR_FILE_BYTES
    ):
        raise ValueError("Revocation evidence must be a bounded regular file")
    return file_sha256(path)


def _janitor_recheck_revocation(state: dict) -> dict | None:
    target = _janitor_inside(
        state["directory"], Path("human-revocation.json"), missing=True
    )
    completed = state["completed"]
    if not target.exists():
        if len(completed) == 1:
            return None
        raise ValueError("Previously completed revoke no longer has its human evidence")
    signed = _janitor_load(target)
    confirmed = _janitor_verify(signed, state["human"], "revoke-confirmation")
    binding = _janitor_revoke_binding(state)
    if any(
        confirmed.get(name) != expected for name, expected in binding.items()
    ) or not is_sha256_hex(confirmed.get("evidence_sha256")):
        raise ValueError("Signed human revocation does not match this checkpoint")
    if (
        _janitor_revocation_digest(Path(confirmed["evidence_path"]))
        != confirmed["evidence_sha256"]
    ):
        raise ValueError("Human revocation evidence drifted")
    return {
        "human_receipt_sha256": signed["receipt"]["payload_digest"],
        "evidence_sha256": confirmed["evidence_sha256"],
        "confirmed": True,
    }


def _janitor_resume_ir(
    root: Path, state: dict, args: Any, key: Any, recorded: dict
) -> dict:
    completed = state["completed"]
    revoke = _janitor_recheck_revocation(state)
    if revoke is None:
        return completed[0]
    _janitor_reuse_phase(root, state, "revoke", revoke, key)
    sweep = _janitor_sweep_plan(root, Path(recorded["sweep_scope"]))
    planned = recorded["sweep_plan"]
    legacy_fields = {
        name: value
        for name, value in sweep.items()
        if name not in {"guard_leads", "protected"}
    }
    if sweep != planned and legacy_fields != planned:
        raise ValueError("Janitor cleanup scope changed since the incident was planned")
    previous_sweep = completed[2]["body"]["result"] if len(completed) == 3 else None
    _janitor_reuse_phase(
        root,
        state,
        "sweep",
        legacy_fields if previous_sweep == legacy_fields else sweep,
        key,
    )
    rotation = _janitor_rotation(root, args)
    return _janitor_ir_step(root, state, "rotate", rotation, key)


def _janitor_ir_replacement_binding(
    root: Path, state: dict, args: Any
) -> tuple[dict, list]:
    if not args.updated_ledger or not args.ledger_public_key:
        raise ValueError(
            "Janitor closure needs --updated-ledger and --ledger-public-key"
        )
    rows, digest, attestation = _janitor_bound_ledger(
        root,
        SimpleNamespace(
            ledger=args.updated_ledger,
            ledger_receipt=args.updated_ledger_receipt,
            ledger_public_key=args.ledger_public_key,
        ),
    )
    rotation = state["completed"][3]
    original = rotation["body"]["result"]
    if (
        digest == original["ledger_sha256"]
        or attestation["receipt_id"] == original["ledger_receipt_id"]
    ):
        raise ValueError("Janitor closure requires an updated signed ledger")
    if _janitor_time(attestation["recorded_at"]) < _janitor_time(
        rotation["body"]["recorded_at"]
    ):
        raise ValueError("Janitor closure ledger predates the rotation checkpoint")
    return {
        "run_id": state["run_id"],
        "workspace": str(root),
        "previous_sha256": rotation["receipt"]["payload_digest"],
        "ledger_sha256": digest,
        "ledger_receipt_id": attestation["receipt_id"],
        "old_key_revoked": True,
        "new_key_issued": True,
    }, rows


def _janitor_ir_check_replacement(
    state: dict, body: dict, binding: dict, rows: list
) -> None:
    if (
        any(body.get(name) != expected for name, expected in binding.items())
        or body.get("old_key_revoked") is not True
        or body.get("new_key_issued") is not True
    ):
        raise ValueError(
            "Signed replacement does not match this incident and updated ledger"
        )
    provider, old, new = (
        body.get(name) for name in ("provider", "revoked_id", "replacement_id")
    )
    if (
        not all(isinstance(value, str) and value for value in (provider, old, new))
        or old == new
    ):
        raise ValueError("Janitor requires distinct credential metadata identifiers")
    original = state["completed"][3]["body"]["result"]
    original_ids = {
        (row["source"], row["identity"]) for row in original["recommendations"]
    }
    updated = {(row["source"], row["identity"]): row["created"] for row in rows}
    if (
        (provider, old) not in original_ids
        or (provider, old) in updated
        or (provider, new) in original_ids
        or not updated.get((provider, new))
    ):
        raise ValueError(
            "Updated ledger must retire the original identifier and add a dated replacement"
        )
    try:
        _janitor_time(updated[(provider, new)])
    except ValueError:
        raise ValueError(
            "Janitor closure requires a valid replacement creation date"
        ) from None
    previous_evidence = state["completed"][1]["body"]["result"]["evidence_sha256"]
    if body["evidence_sha256"] == previous_evidence:
        raise ValueError(
            "Janitor closure needs new provider evidence covering replacement issuance"
        )
    if (
        _janitor_revocation_digest(Path(body["evidence_path"]))
        != body["evidence_sha256"]
    ):
        raise ValueError("Replacement provider evidence drifted")


def _janitor_ir_record_replacement(root: Path, state: dict, args: Any) -> dict:
    binding, rows = _janitor_ir_replacement_binding(root, state, args)
    target = _janitor_inside(
        state["directory"], Path("human-replacement.json"), missing=True
    )
    if target.exists() or len(state["completed"]) != 4:
        raise ValueError(
            "This incident already has a replacement record or verified closure"
        )
    if args.human_signing_key is None:
        raise ValueError("The replacement record needs --human-signing-key")
    signer = _janitor_key(args.human_signing_key)
    if _janitor_public(signer.public_key()) != _janitor_public(state["human"]):
        raise ValueError("Human key differs from the pinned incident authority")
    evidence = args.record_replacement.absolute()
    body = _janitor_body(
        "replacement-confirmation",
        **binding,
        actor="human-operator",
        provider=args.provider,
        revoked_id=args.revoked_id,
        replacement_id=args.replacement_id,
        evidence_path=str(evidence),
        evidence_sha256=_janitor_revocation_digest(evidence),
    )
    _janitor_ir_check_replacement(state, body, binding, rows)
    _janitor_confirm(
        binding["previous_sha256"][:16],
        "Confirm provider evidence that the old credential was revoked and its replacement was issued",
    )
    current, rows = _janitor_ir_replacement_binding(root, state, args)
    _janitor_ir_check_replacement(state, body, current, rows)
    return _janitor_store(root, body, signer, target)


def _janitor_ir_verify(
    root: Path, state: dict, args: Any, key: Any, replacement: Path
) -> dict:
    from . import canonical_json_bytes, sha256_hex

    binding, rows = _janitor_ir_replacement_binding(root, state, args)
    signed = _janitor_load(replacement)
    body = _janitor_verify(signed, state["human"], "replacement-confirmation")
    _janitor_ir_check_replacement(state, body, binding, rows)
    current = _janitor_guard(root)
    inventory = _janitor_git(root, "ls-tree", "-r", "-z", current["head"])
    dirty = _janitor_git(
        root,
        "-c",
        "core.fsmonitor=false",
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=no",
    )
    index = _janitor_git(root, "ls-files", "-v", "-z")
    omitted = any(
        entry[:1] == b"S" or entry[:1].islower() for entry in index.split(b"\0")
    )
    if (
        dirty
        or omitted
        or current["head"] != _janitor_head(root)
        or len(current["inputs"]) != inventory.count(b"\0")
        or current["state"] != "OBSERVED"
        or current["excluded_paths"]
    ):
        raise ValueError(
            "Janitor closure requires a complete clean tracked-source recheck"
        )
    if current["leads"] or current["findings"]:
        raise ValueError(
            "Janitor closure requires resolving remaining tracked-source leads and findings"
        )
    result = {
        **binding,
        "replacement_receipt_sha256": signed["receipt"]["payload_digest"],
        "replacement_receipt_path": str(replacement.absolute()),
        "evidence_sha256": body["evidence_sha256"],
        "source_head": current["head"],
        "source_scope": "clean committed tracked source",
        "source_inputs_sha256": sha256_hex(canonical_json_bytes(current["inputs"])),
        "source_paths_checked": len(current["inputs"]),
        "local_absence": "No credential leads or findings in the tracked sources rechecked",
        "historical_presence": "A revoked credential may still be present in Git history",
    }
    _janitor_reuse_phase(root, state, "verify", result, key)
    return state["completed"][4]


def _janitor_ir_lessons(root: Path, state: dict, args: Any, key: Any) -> dict:
    if len(state["completed"]) < 5:
        raise ValueError("Verify closure before recording Janitor lessons")
    verified = state["completed"][4]
    notes = args.record_lessons.absolute()
    digest = _janitor_revocation_digest(notes)
    details = _janitor_load(notes)
    sizes = {"root_cause": 360, "prevention": 360, "forgeline_gate": 120}
    if (
        not isinstance(details, dict)
        or details.keys() != sizes.keys()
        or any(
            not _janitor_review_text(details[name], size)
            for name, size in sizes.items()
        )
    ):
        raise ValueError(
            "Janitor lessons require reviewed root_cause, prevention and forgeline_gate fields"
        )
    if len(state["completed"]) < 6:
        _janitor_confirm(
            verified["receipt"]["payload_digest"][:16],
            "Confirm these lessons for later reviewed ForgeLine policy changes",
        )
        if _janitor_revocation_digest(notes) != digest:
            raise ValueError("Janitor lessons changed during confirmation")
    _janitor_ir_verify(
        root,
        state,
        args,
        key,
        Path(verified["body"]["result"]["replacement_receipt_path"]),
    )
    if _janitor_revocation_digest(notes) != digest:
        raise ValueError("Janitor lessons evidence drifted")
    result = {
        "lessons": details,
        "evidence_sha256": digest,
        "evidence_path": str(notes),
        "disposition": "FORGELINE_REVIEW_REQUIRED",
    }
    _janitor_reuse_phase(root, state, "lessons", result, key)
    return state["completed"][5]


def _janitor_reuse_phase(
    root: Path, state: dict, phase: str, result: dict, key: Any
) -> None:
    completed = state["completed"]
    index = _IR_PHASES.index(phase)
    if len(completed) <= index:
        _janitor_ir_step(root, state, phase, result, key)
    elif completed[index]["body"]["result"] != result:
        raise ValueError(
            "An already completed Janitor phase has different current evidence"
        )


def _janitor_ir(root: Path, args: Any, key: Any) -> dict:
    human = _janitor_trust(args.human_public_key)
    if _janitor_public(human) == _janitor_public(key.public_key()):
        raise ValueError(
            "Janitor execution and human revocation must have distinct signing keys"
        )
    directory = _janitor_run_directory(root, args.run_id)
    state = {
        "run_id": args.run_id,
        "directory": directory,
        "head": _janitor_head(root),
        "human": human,
        "human_keyid": sha256_hex(_janitor_public(human)),
        "completed": [],
    }
    from .enterprise_ops import _acquire_file_lock, _release_file_lock, _thread_lock_for

    marker = _janitor_inside(directory, Path(".lock"), missing=True)
    with _thread_lock_for(marker), marker.open("a+b") as stream:
        backend = _acquire_file_lock(stream)
        try:
            return _janitor_ir_locked(root, state, args, key)
        finally:
            _release_file_lock(stream, backend)


def _janitor_ir_locked(root: Path, state: dict, args: Any, key: Any) -> dict:
    verify = getattr(args, "verify", None)
    replacement = getattr(args, "record_replacement", None)
    lessons = getattr(args, "record_lessons", None)
    if not (args.resume or args.record_revocation or verify or replacement or lessons):
        return _janitor_ir_start(root, args, state, key)
    _janitor_ir_prefix(root, state, key)
    completed = state["completed"]
    if state["human_keyid"] != completed[0]["body"]["result"]["human_keyid"]:
        raise ValueError("Janitor human authority changed since the incident paused")
    if verify or replacement or lessons:
        if len(completed) < 4:
            raise ValueError(
                "Complete rotation planning before verifying incident closure"
            )
        _janitor_reuse_phase(
            root, state, "revoke", _janitor_recheck_revocation(state), key
        )
        if verify:
            return _janitor_ir_verify(root, state, args, key, verify)
        if replacement:
            return _janitor_ir_record_replacement(root, state, args)
        return _janitor_ir_lessons(root, state, args, key)
    if len(completed) >= 4 and not args.record_revocation:
        return _janitor_ir_resume_closure(root, state, args, key)
    recorded = _janitor_recheck_guard(root, state)
    if args.record_revocation:
        return _janitor_record_revoke(root, state, args)
    return _janitor_resume_ir(root, state, args, key, recorded)


def _janitor_ir_resume_closure(root: Path, state: dict, args: Any, key: Any) -> dict:
    completed = state["completed"]
    _janitor_reuse_phase(root, state, "revoke", _janitor_recheck_revocation(state), key)
    if len(completed) == 4 and completed[3]["body"]["status"] == "COMPLETE":
        raise ValueError(
            "Legacy rotation receipt records planning only. Use --verify with signed replacement evidence."
        )
    if len(completed) >= 5:
        verified = completed[4]["body"]["result"]
        _janitor_ir_verify(
            root, state, args, key, Path(verified["replacement_receipt_path"])
        )
    if len(completed) == 6:
        lessons = completed[5]["body"]["result"]
        if (
            _janitor_revocation_digest(Path(lessons["evidence_path"]))
            != lessons["evidence_sha256"]
        ):
            raise ValueError("Janitor lessons evidence drifted")
    return completed[-1]


def _janitor_dispatch(root: Path, args: Any, key: Any) -> dict:
    match args.janitor_cmd:
        case "blame":
            return _janitor_blame(args.path)
        case "sweep":
            return _janitor_sweep(root, args, key)
        case "rotation-check":
            return _janitor_rotation(root, args)
        case "bind-ledger":
            rows, digest = _janitor_ledger(args.ledger)
            return _janitor_body(
                "ledger",
                ledger_sha256=digest,
                records=len(rows),
                actor="ledger-custodian",
            )
        case "bind-allowlist":
            fields = _janitor_allowlist_fields(
                args.fingerprint, args.who, args.why, args.expires
            )
            if _janitor_time(fields["expires"]) <= _janitor_time(None):
                raise ValueError("Allowlist expiration must be in the future")
            return _janitor_body("allowlist", **fields)
        case _:
            raise ValueError("Unsupported Janitor operation")


def _run_janitor(args: Any) -> int:
    try:
        if args.janitor_cmd == "keygen":
            return _janitor_keygen(args)
        if args.janitor_cmd == "verify":
            return _janitor_verify_command(args)
        root = Path(args.root).resolve(strict=True)
        if args.janitor_cmd == "guard":
            return _janitor_guard_entry(root, args)
        key = _janitor_key(args.signing_key)
        if args.janitor_cmd == "ir-runbook":
            result = _janitor_ir(root, args, key)
        else:
            body = _janitor_dispatch(root, args, key)
            workspace = Path(body["repo"]) if args.janitor_cmd == "blame" else root
            result = _janitor_store(workspace, body, key, args.receipt_out)
    except (
        *WORKSPACE_GIT_ERRORS,
        TypeError,
        KeyError,
        CodedRuntimeError,
        EnterpriseReceiptError,
    ) as exc:
        message = (
            str(exc)
            if isinstance(exc, (ValueError, CodedRuntimeError, EnterpriseReceiptError))
            else type(exc).__name__
        )
        print(f"Janitor: {message}", file=sys.stderr)
        return 2
    _janitor_emit(args, result)
    return 0


def _janitor_verify_command(args: Any) -> int:
    envelope = _janitor_load(args.receipt)
    schema = re.fullmatch(r"factory\.janitor\.([a-z-]+)\.v1", envelope["schema"])
    if not schema:
        raise ValueError("Expected a versioned Janitor receipt schema")
    body = _janitor_verify(envelope, _janitor_trust(args.public_key), schema.group(1))
    if _janitor_json_output(args):
        print(
            json.dumps(
                {
                    "valid": True,
                    "schema": body["schema"],
                    "receipt_id": body["receipt_id"],
                }
            )
        )
    else:
        print(f"Janitor receipt {body['receipt_id']} verified.")
    return 0


def _janitor_guard_entry(root: Path, args: Any) -> int:
    if args.pre_commit and not args.staged:
        raise ValueError("--pre-commit requires --staged")
    hook_setup = args.pre_commit and not any(
        (
            args.ci,
            args.allowlist,
            args.allowlist_public_key,
            args.receipt_out,
            args.json,
        )
    )
    key = _janitor_key(args.signing_key, pre_commit=hook_setup)
    if key is None:
        print(
            "Janitor staged review skipped. Run factory ops janitor keygen "
            "to enable signed staged review.",
            file=sys.stderr,
        )
        return 0
    return _janitor_guard_command(root, args, key)


def _janitor_guard_command(root: Path, args: Any, key: Any) -> int:
    allowlist = _janitor_load_allowlist(root, args)
    try:
        body = _janitor_guard(
            root,
            staged=args.staged,
            base=args.base,
            history=args.history,
            allowlist=allowlist,
        )
    except WORKSPACE_GIT_ERRORS as error:
        body = _janitor_body(
            "guard",
            root=str(root),
            head=_janitor_head(root),
            source="history"
            if args.history
            else "staged"
            if args.staged
            else "committed",
            state="INCOMPLETE",
            error=type(error).__name__,
            leads=[],
            findings=[],
            blocked=False,
            next_action="Restore the Git snapshot or narrow the guard scope before retrying.",
        )
        result = _janitor_store(root, body, key, args.receipt_out)
        _janitor_emit(args, result)
        return 2
    result = _janitor_store(root, body, key, args.receipt_out)
    _janitor_emit(args, result)
    if not args.ci:
        return 0
    if body["blocked"]:
        return 1
    return 2 if body["state"] == "INCOMPLETE" else 0


def _janitor_json_output(args: Any) -> bool:
    return getattr(args, "json", False) or not sys.stdout.isatty()


def _janitor_emit(args: Any, envelope: dict) -> None:
    body = envelope["body"]
    kind = body["schema"].split(".")[2]
    if _janitor_json_output(args):
        print(json.dumps(envelope, sort_keys=True, indent=2))
        if kind == "guard" and args.ci and not getattr(args, "json", False):
            print(f"Janitor {_janitor_ci_message(body)}.", file=sys.stderr)
        return
    summary = _janitor_summary_row(kind, body)
    counts = ", ".join(
        f"{count} {label.lower()}" for label, count in summary["counts"].items()
    )
    status = summary["status"].replace("_", " ").capitalize()
    if kind == "guard" and args.ci:
        status = _janitor_ci_message(body)
    location = _janitor_result_location(args, body)
    parts = [status, summary["next_action"], counts, f"Evidence {location}"]
    print("Janitor " + ". ".join(part.rstrip(".") for part in parts if part) + ".")


def _janitor_ci_message(body: dict) -> str:
    if body["blocked"]:
        return "CI blocked by supported credential findings"
    if body["state"] == "INCOMPLETE":
        return "CI needs a complete credential check"
    if body["leads"]:
        reasons = sorted({row["basis"] for row in body.get("lead_reviews", [])})
        reason = (
            reasons[0].rstrip(".")
            if len(reasons) == 1
            else "Review the signed lead details"
        )
        return f"CI passed with advisory leads. {reason}. The gate requires supported source evidence"
    review = body.get("pattern_review", {})
    if review.get("state") == "INCOMPLETE":
        return "Credential CI passed. Offline pattern coverage is incomplete"
    if review.get("lead_count"):
        return "Credential CI passed. Review advisory patterns with factory scan"
    return "CI passed"


def _janitor_result_location(args: Any, body: dict) -> Path:
    base = Path(body["workspace"]) / ".factory" / "janitor"
    if args.janitor_cmd == "ir-runbook":
        return base / "ir" / body["run_id"]
    return args.receipt_out or base / "receipts" / f"{body['receipt_id']}.json"


def _janitor_readiness(args: Any, evaluate: Any) -> dict:
    root = Path(args.root).resolve(strict=True)
    cleanup = None
    if args.janitor_sweep_scope is not None:
        key = _janitor_key(args.signing_key)
        plan = _janitor_sweep_plan(root, args.janitor_sweep_scope)
        cleanup = _janitor_store(root, _janitor_body("sweep", plan=plan), key)
    result = evaluate(root, args.changed, proof_receipts=args.proof)
    if cleanup is not None:
        result["janitor_cleanup_manifest"] = cleanup
    return result


def janitor_workspace_summary(root: Path) -> dict:
    """Provide a small read-only projection checked against the operator's key."""

    root = root.resolve(strict=True)
    configured = os.getenv("FACTORY_JANITOR_PUBLIC_KEY")
    if not configured:
        return {
            "state": "trust-required",
            "records": [],
            "next_action": "Set FACTORY_JANITOR_PUBLIC_KEY to your trusted Janitor public key and reopen Studio.",
        }
    try:
        public = _janitor_trust(Path(configured))
        files = _janitor_recent_receipts(root)
    except (OSError, ValueError, CodedRuntimeError, EnterpriseReceiptError):
        return {
            "state": "unavailable",
            "records": [],
            "next_action": "Check the configured public key and local receipt directory.",
        }
    records, rejected = [], 0
    for path in files:
        try:
            envelope = _janitor_load(path)
            kind = envelope["schema"].split(".")[2]
            body = _janitor_verify(envelope, public, kind)
            if body.get("workspace") != str(root):
                raise ValueError("Receipt belongs to another workspace")
            records.append(_janitor_summary_row(kind, body))
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            CodedRuntimeError,
            EnterpriseReceiptError,
        ):
            rejected += 1
    return {
        "state": "ready",
        "records": records,
        "rejected": rejected,
        "next_action": "Run a Janitor check to see a verified receipt here.",
    }


def _janitor_recent_receipts(root: Path) -> list[Path]:
    from heapq import nlargest

    base = _janitor_inside(root, Path(".factory", "janitor"), missing=True)
    files = list(_janitor_recent_json(base / "receipts"))
    missions = base / "ir"
    if missions.is_dir() and not _janitor_link(missions):
        recent = nlargest(
            12,
            islice(missions.iterdir(), 4096),
            key=lambda path: path.lstat().st_mtime_ns,
        )
        for mission in recent:
            files.extend(_janitor_recent_json(mission, "[1-6]-*.json"))
    return nlargest(12, files, key=lambda path: path.lstat().st_mtime_ns)


def _janitor_recent_json(directory: Path, pattern: str = "*.json") -> list[Path]:
    if not directory.is_dir() or _janitor_link(directory):
        return []
    return [
        path
        for path in islice(directory.glob(pattern), 4096)
        if path.is_file() and not _janitor_link(path)
    ]


def _janitor_summary_row(kind: str, body: dict) -> dict:
    summary = {
        "kind": kind,
        "id": body["receipt_id"],
        "at": body["recorded_at"],
        "next_action": body.get("next_action"),
        "status": body.get("status") or body.get("state") or "RECORDED",
        "counts": {},
    }
    match kind:
        case "guard":
            summary["source"] = body.get("source")
            summary["counts"] = {
                "Leads": len(body["leads"]),
                "Supported findings": len(body["findings"]),
                "Skipped files": len(body.get("excluded_paths", [])),
            }
            if summary["source"] == "history":
                summary["counts"] = {
                    "Historical leads": len(body["leads"]),
                    "Git blobs inspected": len(body.get("inputs", [])),
                    "Coverage limits": len(body.get("limitations", [])),
                }
            if review := body.get("pattern_review"):
                summary["counts"]["Advisory pattern leads"] = review.get(
                    "lead_count", 0
                )
                summary["counts"]["Unchecked pattern files"] = review["omitted_count"]
        case "sweep":
            summary["counts"] = {
                "Candidates": len(body["plan"]["files"]),
                "Protected": len(body["plan"].get("protected", {})),
                "Quarantined": len(body.get("quarantined", [])),
            }
        case "sweep-purge":
            summary["counts"] = {
                "Purged": len(body["purged"]),
                "Retained": len(body["retained"]),
            }
        case "rotation":
            summary["counts"] = {
                "Approaching rotation": body["counts"].get("WARN", 0),
                "Due for rotation": body["counts"].get("ROTATE", 0),
                "Missing dates": body["counts"].get("UNKNOWN_AGE", 0),
            }
        case "blame":
            summary["counts"] = {"Files traced": len(body["traced"])}
        case "ir-phase":
            summary["phase"] = body["phase"]["name"]
            if summary["phase"] == "rotate":
                summary["status"] = "AWAITING_VERIFICATION"
            summary["run_id"] = body["run_id"]
            summary["next_action"] = _janitor_ir_direction(body)
    return summary


def _janitor_ir_direction(body: dict) -> str:
    if body["status"] == "PAUSED_HUMAN":
        return "Revoke affected credentials at their provider and record the signed human confirmation."
    if body["phase"]["name"] == "rotate":
        return "Record independent provider follow-through and verify current tracked source."
    if body["phase"]["name"] == "verify":
        return "Record reviewed lessons for a later ForgeLine policy review."
    if body["phase"]["name"] == "lessons":
        return "Review any proposed policy changes through ForgeLine."
    return "Resume the runbook from this verified phase."


# Auto-audit owns observation only. A JSON projection never authorizes a build.
def _audit_directory(root):
    from .live_activity import _local_directory, live_directory

    directory = _local_directory(
        live_directory(root, create=True) / "auto-audit", create=True
    )
    install_local_ignore(directory / ".gitignore", b"*\n")
    return directory


def _publish_audit(directory, summary, staged=None):
    from .live_activity import write_live_record

    root = directory.parents[2]
    _janitor_inside(root, directory)
    if staged and summary.get("scope") == "save":
        summary = {**summary, "staged": staged}
    write_live_record(directory / "status.json", {**summary, "observed": time.time()})


def _audit_copy(root, name):
    """Capture one bounded save without writing to the shared workspace."""
    path = Path(name)
    if path.anchor or ".." in path.parts or not path.parts:
        raise ValueError("Unsafe save path")
    source = _janitor_inside(root, path)
    if not source.is_file() or source.stat().st_size > 512 * 1024:
        raise ValueError("Save outside local capture bounds")
    with source.open("rb") as stream:
        raw = stream.read(512 * 1024 + 1)
    if len(raw) > 512 * 1024:
        raise ValueError("Oversized save")
    return raw


def _save_python(root, names):
    from .review_audits import security_scan

    expected = sum(Path(n).suffix == ".py" for n in names)
    if not expected:
        return 0, False
    result = security_scan(root, security_only=True)
    coverage = result["audit_coverage"]
    partial = not coverage["complete"] or coverage["files_audited"] != expected
    return len(result["findings"]), partial or result["state"] == "INCOMPLETE"


def _save_scan(root, names, cache):
    from .live_activity import _scope
    from .security_sensors.core import save_sensor_identity
    from .security_sensors.fast_checks import (
        check_staged_text,
        run_fast_checks,
        EXT_LANG,
    )

    if not 0 < len(names) <= 64:
        raise ValueError("Save batch outside capture bounds")
    # Only digests and counts survive the batch. Bound transient bytes to 64 x 512 KiB.
    batch = {n: _audit_copy(root, n) for n in sorted(names)}
    captured = {n: hashlib.sha256(data).hexdigest() for n, data in batch.items()}
    key = (root, _scope()[0], save_sensor_identity(), tuple(captured.items()))
    if key in cache:
        return (*cache[key], True)
    with TemporaryDirectory(prefix="factory-save-") as temp:
        scratch = Path(temp)
        for name in captured:
            target = scratch / name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(batch.pop(name))
        text = check_staged_text(scratch, list(captured), 64)
        fast = run_fast_checks(scratch, captured=captured, deps=False)
        python_count, partial = _save_python(scratch, names)
    limited = any(fast[k]["state"] != "OK" for k in ("patterns", "launch"))
    unknown = any(
        Path(n).suffix.lower() not in EXT_LANG and not n.endswith(".py") for n in names
    )
    incomplete = partial or limited or text["omitted_count"] or unknown
    count = python_count + len(fast["findings"])
    state = (
        "INCOMPLETE" if incomplete else "WARN" if count or text["findings"] else "PASS"
    )
    if not incomplete:
        if len(cache) >= 32:
            cache.pop(next(iter(cache)))
        cache[key] = (state, count)
    return state, count, False


def _save_feedback(root, names, cache=None):
    start = time.monotonic()
    try:
        state, count, reused = _save_scan(root, names, {} if cache is None else cache)
    except (OSError, KeyError, ValueError, RuntimeError):
        state, count, reused = "INCOMPLETE", None, False
    return dict(
        state=state,
        scope="save",
        reused_scan=reused,
        files=len(names),
        security_findings=count,
        elapsed_ms=round((time.monotonic() - start) * 1000),
    )


def _audit_survivor(subject):
    if not subject:
        return []
    from .receipt_index import _audit_mutants

    change = subject["mutation"]
    mutation = f"{change['original']} -> {change['broken']}"
    path = subject["function"].rsplit(":", 1)[0]
    return _audit_mutants([dict(path=path, line=change["line"], mutation=mutation)])


def _staged_feedback(report):
    scan = next((row for row in report["lanes"] if row["lane"] == "scan"), {})
    proof = next(
        (row["state"] for row in report["lanes"] if row["lane"] == "first-proof"),
        "NOT_RUN",
    )
    return dict(
        first_proof=proof,
        state=report["verdict"],
        scope="staged",
        files=len(report.get("snapshot", {}).get("paths", [])),
        security_findings=scan["leads"] + scan.get("static_findings", 0)
        if scan
        else None,
        elapsed_ms=report["elapsed_ms"],
        reused_scan=report.get("reused_scan", False),
        surviving_mutants=_audit_survivor(report.get("survivor")),
        receipt_sha256=report["receipt_sha256"],
    )


def _audit_stamp(path):
    try:
        row = path.stat()
        return row.st_ino, row.st_size, row.st_mtime_ns
    except FileNotFoundError:
        return None


def _audit_git_paths(root):
    raw = repo_coordination._check_git(
        root,
        time.monotonic() + 5,
        "rev-parse",
        "--absolute-git-dir",
        "--git-common-dir",
    )
    git, common = (root / os.fsdecode(line) for line in raw.splitlines())
    return git, common


def _audit_revision(git, common):
    # Linked worktrees have their own index/HEAD but share packed and loose refs.
    head = git / "HEAD"
    with head.open("rb") as stream:
        ref = stream.read(1024).strip()
    paths = [
        git / "index",
        head,
        common / "packed-refs",
        common / "config",
        git / "config.worktree",
    ]
    if ref.startswith(b"ref: refs/"):
        name = Path(ref[5:].decode())
        if name.anchor or ".." in name.parts:
            raise ValueError("Unsafe Git ref")
        paths.append(common / name)
    return tuple(map(_audit_stamp, paths))


def _audit_source(relative):
    return _AUDIT_IGNORED.isdisjoint(relative.parts) and not relative.name.endswith(
        ("~", ".swp", ".tmp")
    )


_AUDIT_IGNORED = frozenset(
    ".git .factory .venv node_modules __pycache__ .pytest_cache .ruff_cache".split()
)


def _audit_poll(root):
    """No watcher extra installed. Use Git's own tracked and untracked inventory."""

    before = {}
    while True:
        raw = repo_coordination._check_git(
            root, time.monotonic() + 5, "ls-files", "-mo", "--exclude-standard", "-z"
        )
        names = (Path(os.fsdecode(p)) for p in raw.split(b"\0") if p)
        current = {
            p.as_posix(): _audit_stamp(root / p) for p in names if _audit_source(p)
        }
        yield {p for p in current if p not in before or before[p] != current[p]} | (
            before.keys() - current.keys()
        )
        before = current
        time.sleep(1.25)


def _audit_events(root):
    try:
        from watchfiles import watch
    except ImportError:
        yield from _audit_poll(root)
        return
    for batch in watch(
        root, debounce=150, step=50, rust_timeout=300, yield_on_timeout=True
    ):
        relative = (Path(path).relative_to(root) for _, path in batch)
        yield {p.as_posix() for p in relative if _audit_source(p)}


def _assembly_result(result):
    if not result["cleanup_confirmed"] or result["reason"]:
        return "BLOCKED"
    try:
        response = json.loads(result["stdout"])
        if not isinstance(response, dict):
            return "BLOCKED"
        if result["exit_code"] == 3 and response.get("status") == "waiting_for_human":
            return "WAITING"
        if result["exit_code"] == 0 and response.get("status") == "completed":
            return "FINISHED"
    except (ValueError, RecursionError):
        pass
    return "BLOCKED"


def _audit_handoff(root, directory, feature, report):
    """Dispatch at most one selected feature. Never replay a telemetry projection."""
    from .assembly_process import run_cli_detailed
    from .live_activity import write_live_record

    repo_coordination._check_digest(report, "receipt_sha256")
    snapshot = report["snapshot"]
    if (
        report["schema"] != "factory.auto-audit.v1"
        or report["verdict"] != "PASS"
        or not snapshot["paths"]
    ):
        return "BLOCKED"
    if (
        repo_coordination._check_snapshot(root, time.monotonic() + 5, None, True)
        != snapshot
    ):
        return "BLOCKED"
    package = Path(__file__).resolve().parents[1]
    launch = (
        "import sys;sys.path.insert(0,sys.argv.pop(1));"
        "from factoryline.cli_bootstrap import main;sys.exit(main())"
    )
    result = run_cli_detailed(
        sys.executable,
        ["-I", "-c", launch, str(package), "assemble", feature, "--root", str(root)],
        package,
        timeout=300,
    )
    state = _assembly_result(result)
    try:
        # Assembly may create drafts. They are never covered by the input audit.
        if (
            repo_coordination._check_snapshot(root, time.monotonic() + 5, None, False)
            != snapshot
        ):
            state = "BLOCKED"
    except (OSError, ValueError, TimeoutError):
        state = "BLOCKED"
    facts = dict(
        schema="factory.auto-audit.handoff.v1",
        feature=feature,
        audit_sha256=report["receipt_sha256"],
        snapshot_sha256=compat_sha(snapshot),
        output_sha256=hashlib.sha256(result["stdout"]).hexdigest(),
        assembly=state,
        release_approval=False,
    )
    _janitor_inside(root, directory)
    write_live_record(
        directory / "handoff.json", {**facts, "receipt_sha256": compat_sha(facts)}
    )
    return state


def _record_auto_audit(root, directory, row, report):
    """Retain the last bounded staged projection, never feed it back as approval."""
    from .live_activity import write_live_record

    _janitor_inside(root, directory)
    facts = dict(
        schema="factory.auto-audit.summary.v1",
        audit=row,
        snapshot_sha256=compat_sha(report.get("snapshot", {})),
        lanes=[
            {k: v for k, v in lane.items() if k in {"lane", "state", "receipt_sha256"}}
            for lane in report["lanes"]
        ],
        release_approval=False,
    )
    write_live_record(
        directory / "last-staged.json", {**facts, "receipt_sha256": compat_sha(facts)}
    )


def _foreground_active(directory):
    """Check recent heartbeats only, including jobs behind newer completions."""
    from . import live_activity as live

    now = datetime.now(timezone.utc)
    cutoff = now.timestamp() - live.STALE_AFTER_SECONDS
    try:
        for path in live._operation_paths(directory, since=cutoff):
            row = live.live_record(path)
            if row.get("status") != "finished":
                stamp = live._parse_time(row.get("heartbeat_at"))
                if stamp is None or stamp.timestamp() >= cutoff:
                    return True
    except OSError:
        return True
    return False


class AutoAudit:
    """Serialize local checks. The opt-in assembly runs in a separate bounded child."""

    def __init__(self, root, directory, request, pool, feature, *, policy=None):
        from threading import Event, Lock

        self.stop, self.control = Event(), Lock()
        self.policy = policy
        mode, self.paused = policy(root) if policy else ("auto_resolve_safe", False)
        self.manual = mode == "human_approval"
        self.queued = self.busy = False
        self.prewarm = self.warm_on_change = False
        self.prewarm_task = self.prewarm_stamp = None
        self.prewarm_retries = 2
        self.auto_count = 0
        self.saves = {}
        self.root, self.directory, self.request = root, directory, request
        self.pool, self.feature = pool, feature
        self.job = self.staged = self.stamp = self.assembly = None
        self.current = {"state": "WATCHING"}
        self.last_update = 0
        self.git = _audit_git_paths(root)
        self._touch()

    def _touch(self):
        self.last_activity = time.monotonic()

    def _idle(self):
        with self.control:
            if (
                self.busy
                or self.queued
                or self.job
                or time.monotonic() - self.last_activity < 900
            ):
                return False
            self.stop.set()
            return True

    def ops_status(self):
        """Expose only the local controls available in this monitoring session."""
        with self.control:
            return dict(
                factoryd=True,
                paused=self.paused,
                resolution_mode="human_approval"
                if self.manual
                else "auto_resolve_safe",
                auto_rechecks_triggered=self.auto_count,
                last_verdict=(self.staged or {}).get("state"),
            )

    def status(self, *, foreground=False):
        """Report current work and whether a staged recheck is queued."""
        with self.control:
            return {"state": "CHECKING" if self.busy or self.queued else "READY"}

    @staticmethod
    def _validate_policy(resolution_mode, paused, reset_breaker):
        if resolution_mode not in (None, "human_approval", "auto_resolve_safe"):
            raise ValueError("Unknown audit mode")
        if paused is not None and type(paused) is not bool:
            raise ValueError("Invalid pause")
        if reset_breaker is not False:
            raise ValueError("No reset available")

    def set_policy(self, *, resolution_mode=None, paused=None, reset_breaker=False):
        """Pause or resume the local watcher without granting new execution rights."""
        self._validate_policy(resolution_mode, paused, reset_breaker)
        with self.control:
            if self.stop.is_set():
                raise ValueError("Audit session ended")
            self._touch()
            mode = resolution_mode or (
                "human_approval" if self.manual else "auto_resolve_safe"
            )
            next_paused = self.paused if paused is None else paused
            if self.policy and (resolution_mode is not None or paused is not None):
                self.policy(self.root, (mode, next_paused))
            self.manual = mode == "human_approval"
            self.paused = next_paused
            self.queued = not (self.manual or self.paused)
        return self.ops_status()

    def recheck(self):
        """Queue one staged check and coalesce duplicate requests."""
        with self.control:
            if self.stop.is_set() or self.paused or self.queued or self.busy:
                return False
            self.queued = True
            return True

    def _admit(self, names):
        if names:
            self._touch()
        with self.control:
            if self.paused or (self.manual and not self.queued):
                return not names and self.stamp == _audit_revision(*self.git)
            if self.queued:
                self.stamp = None
                self.queued = False
            self.busy = True
        try:
            self.tick(names)
        finally:
            with self.control:
                self.busy = False
        return True

    def publish(self):
        """Persist a bounded snapshot and refresh the local heartbeat."""

        _publish_audit(self.directory, self.current, self.staged)
        self.last_update = time.monotonic()

    def _check(self):
        from concurrent.futures import wait

        self._touch()
        if self.prewarm_task is not None:
            # Interrupt the supervised child before admitting foreground work.
            if not wait([self.prewarm_task], timeout=4).done:
                raise TimeoutError("Python prewarm did not stop.")
            self.prewarm_task = None
        self.current = {"scope": "staged", "state": "CHECKING"}
        self.publish()
        self.staged = None
        self.auto_count += 1

        task = self.pool.submit(self.request, "check")
        while not wait([task], timeout=4).done:
            self.publish()
        report = task.result()
        self._touch()
        if report.get("snapshot_changed") or self.stamp != _audit_revision(*self.git):
            self.current = {"scope": "staged", "state": "STALE"}
            self.stamp = None
            return
        self.staged = self.current = _staged_feedback(report)
        _record_auto_audit(self.root, self.directory, self.staged, report)
        if self.feature and report["verdict"] == "PASS" and not self.job:
            self.job_receipt = report["receipt_sha256"]
            self.staged["assembly"] = "RUNNING"
            self.job = self.pool.submit(
                _audit_handoff, self.root, self.directory, self.feature, report
            )

    def _finish(self):
        try:
            state = self.job.result()
        except (OSError, ValueError, RuntimeError, TimeoutError):
            state = "BLOCKED"
        if not self.staged or self.staged.get("receipt_sha256") != self.job_receipt:
            state = "BLOCKED"
        self.assembly = self.current["assembly"] = state
        if self.staged:
            self.staged["assembly"] = state
        self.job = None
        self.feature = None
        self._touch()
        self.publish()

    def tick(self, names, *, once=False):
        """Process one change batch and reconcile staged evidence with the index."""

        stamp = _audit_revision(*self.git)
        if stamp != self.stamp:
            self.stamp = stamp
            self.saves.clear()
            self._check()
            self.publish()
        if names:
            self.current = _save_feedback(self.root, names, self.saves)
            self._touch()
            self.publish()
        if self.job and (once or self.job.done()):
            self._finish()
        if time.monotonic() - self.last_update >= 5:
            self.publish()

    def _resume_prewarm(self):
        """Admit another idle window only after a durable checkpoint on this revision."""
        task = self.prewarm_task
        if task is None or not task.done():
            return
        self.prewarm_task = None
        if (
            not task.cancelled()
            and self.prewarm_retries
            and self.last_activity == self.prewarm_stamp
            and task.exception() is None
            and task.result() == "checkpoint"
        ):
            self.prewarm_retries -= 1
            self.prewarm = True
            self._touch()

    def _maybe_prewarm(self):
        """A save, staged check or shutdown takes priority over preparation."""
        self._resume_prewarm()
        if not (self.prewarm_task or self.prewarm):
            return
        folder = self.directory
        if _foreground_active(folder.parent if folder.name == "auto-audit" else folder):
            self._touch()
            self.prewarm = True
            self.prewarm_stamp = None
            return
        if self.prewarm_task or time.monotonic() - self.last_activity < 5:
            return

        stamp = self.prewarm_stamp = self.last_activity

        def keep_running():
            idle = not (self.paused or self.manual or self.queued or self.job)
            valid = stamp == self.last_activity == self.prewarm_stamp
            return idle and valid and not self.stop.is_set()

        if keep_running():
            self.prewarm = False
            self.prewarm_task = self.pool.submit(
                prewarm_python, self.root, keep_running
            )

    def _rearm_prewarm(self):
        self._touch()
        self.prewarm = True
        self.prewarm_retries = 2

    def _process_event(self, names):
        if self.warm_on_change and names:
            self._rearm_prewarm()
        try:
            if not self._admit(names) and self.current["state"] != "STALE":
                self.current = {"state": "STALE"}
                self.publish()
            if self.job and self.job.done():
                self._finish()
        except (ValueError, OSError, RuntimeError, TimeoutError):
            self.current = {"state": "ERROR"}
            self.publish()

    def run(self, once):
        """Drive the audit loop until shutdown or completion of a single pass."""
        if once:
            self.tick(set(), once=True)
            return self.current
        for names in _audit_events(self.root):
            if self.stop.is_set():
                break
            self._process_event(names)
            if self._idle():
                break
            self._maybe_prewarm()
        if self.assembly:
            self.current["assembly"] = self.assembly
        return self.current


def prewarm_python(root, keep_running):
    """Prepare local Python observations only. Never produce an audit verdict."""

    from .assembly_process import _SCAN_LAUNCH, run_cli_detailed
    from .worker_budget import _PREWARM_SECONDS, _ScanProgress

    if not keep_running() or not repo_coordination._static_scan_cache_dir():
        return "disabled"
    deadline = time.monotonic() + _PREWARM_SECONDS
    progress = _ScanProgress({})
    package = Path(__file__).resolve().parents[1]
    launch = _SCAN_LAUNCH + (
        "from factoryline.worker_budget import run_prewarm_child;"
        "from factoryline.repo_scan_lanes import _prewarm_observations;"
        "print(run_prewarm_child(_prewarm_observations, sys.argv[1], float(sys.argv[2])))"
    )
    child = run_cli_detailed(
        sys.executable,
        ["-I", "-c", launch, str(package), str(root), str(deadline)],
        package,
        heartbeat=keep_running,
        timeout=_PREWARM_SECONDS,
        stderr_line=progress.observe,
    )
    if not child["ok"]:
        if not keep_running():
            return "interrupted"
        if (
            child.get("cleanup_confirmed") is True
            and child.get("reason") == "stage timed out"
            and progress.stats.get("checkpoint_gain", 0) > 0
        ):
            return "checkpoint"
        return "unavailable"
    state = child["stdout"].decode("ascii", errors="replace").strip()
    return state if state in {"stored", "reused"} else "unavailable"
