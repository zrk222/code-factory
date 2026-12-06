"""Bounded, lazily loaded enterprise operations CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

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
    ops_status.add_argument("--json", action="store_true")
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
    from .failure_guidance import ci_failure_signature, remember_ci_repair
    from .failure_guidance import triage_ci_failure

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


_JANITOR = "factory.janitor"
_JANITOR_LIMIT = 4096
_JANITOR_FILE_BYTES = 2_000_000


def _janitor_args(parser: Any) -> None:
    parser.add_argument("--root", default=".")
    parser.add_argument("--signing-key", type=Path)
    parser.add_argument("--receipt-out", type=Path)


def _janitor_rotation_args(parser: Any) -> None:
    parser.add_argument("--ledger", type=Path)
    parser.add_argument("--ledger-receipt", type=Path)
    parser.add_argument("--ledger-public-key", type=Path)
    parser.add_argument("--as-of", help="ISO date or timezone-aware timestamp")


def _add_janitor_ops(parser: Any) -> None:
    actions = parser.add_subparsers(dest="janitor_cmd", required=True)
    guard = actions.add_parser(
        "guard", help="record leads and separate credential findings"
    )
    _janitor_args(guard)
    inputs = guard.add_mutually_exclusive_group()
    inputs.add_argument("--staged", action="store_true")
    inputs.add_argument("--base", help="compare committed paths to this Git revision")
    guard.add_argument(
        "--ci", action="store_true", help="fail on classified credential findings"
    )
    sweep = actions.add_parser(
        "sweep", help="inspect a bounded cleanup scope for readiness"
    )
    _janitor_args(sweep)
    sweep.add_argument("scope", type=Path)
    sweep.add_argument(
        "--execute",
        action="store_true",
        help="prompt for approval of the reviewed manifest",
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
        parser.add_argument("--human-signing-key", type=Path)
        _janitor_rotation_args(parser)
    args = parser.parse_args(argv[1:])
    args.janitor_cmd = command
    return _run_janitor(args)


def _janitor_git(root: Path, *arguments: str, **options: Any) -> bytes:
    import subprocess

    result = subprocess.run(
        ["git", "-C", str(root), *arguments], capture_output=True, timeout=30, **options
    )
    if result.returncode:
        raise ValueError(f"Janitor Git operation failed: {arguments[0]}")
    return result.stdout


def _janitor_head(root: Path) -> str | None:
    try:
        return _janitor_git(root, "rev-parse", "--verify", "HEAD").decode().strip()
    except ValueError:
        return None


def _janitor_link(path: Path) -> bool:
    stat = path.lstat()
    return path.is_symlink() or bool(getattr(stat, "st_file_attributes", 0) & 0x400)


def _janitor_inside(root: Path, path: Path, *, missing: bool = False) -> Path:
    current = path if path.is_absolute() else root / path
    relative = current.relative_to(root)
    if ".." in relative.parts:
        raise ValueError("Janitor path escapes its workspace")
    cursor = root
    for part in relative.parts:
        cursor = cursor / part
        try:
            if _janitor_link(cursor):
                raise ValueError("Janitor cannot follow symbolic links or junctions")
        except FileNotFoundError:
            if not missing:
                raise
    return current


def _janitor_key(path: Path | None) -> Any:
    import os

    from .enterprise_receipts import _load_private_key

    configured = os.getenv("FACTORY_JANITOR_SIGNING_KEY")
    if path is None and not configured:
        raise ValueError(
            "Provide an Ed25519 key with --signing-key or FACTORY_JANITOR_SIGNING_KEY"
        )
    return _load_private_key(path or Path(configured))


def _janitor_public(key: Any) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def _janitor_trust(path: Path | None) -> Any:
    from .enterprise_receipts import _load_public_key

    if path is None:
        raise ValueError("An independently pinned Ed25519 public key is required")
    return _load_public_key(path.read_text(encoding="ascii").strip())


def _janitor_seal(body: dict, key: Any) -> dict:
    from . import sha256_hex
    from .enterprise_receipts import _b64e
    from .the_janitor_core import receipt_payload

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


def _janitor_verify(envelope: dict, key: Any, kind: str) -> dict:
    from cryptography.exceptions import InvalidSignature

    from . import sha256_hex
    from .enterprise_receipts import _b64d, _b64e
    from .the_janitor_core import receipt_payload

    body = envelope["body"]
    receipt = envelope["receipt"]
    signature = envelope["signature"]
    public = _janitor_public(key)
    expected = receipt_payload(body, actor=body["actor"])
    schema = f"{_JANITOR}.{kind}.v1"
    if (
        envelope["schema"] != schema
        or body["schema"] != schema
        or receipt["schema"] != expected["schema"]
        or receipt["actor"] != expected["actor"]
        or receipt["signable_input"] != expected["signable_input"]
        or receipt["payload_digest"] != expected["payload_digest"]
        or receipt["payload_bytes"] != expected["payload_bytes"]
        or signature["algorithm"] != "ed25519"
        or signature["keyid"] != sha256_hex(public)
        or signature["public_key"] != _b64e(public)
    ):
        raise ValueError("Janitor receipt binding differs from the trusted input")
    try:
        key.verify(
            _b64d(signature["sig"], "signature"),
            expected["signable_input"].encode("utf-8"),
        )
    except InvalidSignature:
        raise ValueError("Janitor signature verification failed") from None
    return body


def _janitor_body(kind: str, **fields: Any) -> dict:
    from uuid import uuid4

    from . import utc_iso

    return {
        "schema": f"{_JANITOR}.{kind}.v1",
        "actor": "janitor",
        "recorded_at": utc_iso(),
        "receipt_id": uuid4().hex,
        **fields,
    }


def _janitor_load(path: Path) -> Any:
    from .enterprise_receipts import _json_loads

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
    from . import sha256_hex
    from .the_janitor_core import blame

    requested = target.absolute()
    cwd = requested if requested.is_dir() else requested.parent
    repository = Path(
        _janitor_git(cwd, "rev-parse", "--show-toplevel").decode().strip()
    ).resolve()
    target = _janitor_inside(repository, requested)
    core = blame(repository)
    if target.is_file():
        relative = target.relative_to(repository).as_posix()
        _janitor_git(repository, "ls-files", "--error-unmatch", "--", relative)
        paths = [relative]
    else:
        paths = [
            row["file"]
            for row in core["traced"]
            if (repository / row["file"]).is_relative_to(target)
        ]
    names = _janitor_git(repository, "remote").decode().splitlines()
    remotes = [
        {
            "name": name,
            "url_sha256": sha256_hex(
                _janitor_git(repository, "remote", "get-url", "--", name).strip()
            ),
        }
        for name in names
    ]
    branch = (
        _janitor_git(repository, "rev-parse", "--abbrev-ref", "HEAD").decode().strip()
    )
    return _janitor_body(
        "blame",
        repo=str(repository),
        branch=None if branch == "HEAD" else branch,
        head=_janitor_head(repository),
        remotes=remotes,
        traced=[_janitor_lineage(repository, path) for path in paths],
        next_action="Review file introduction and recorded remote refs when scoping exposure.",
    )


def _janitor_lineage(root: Path, path: str) -> dict:
    data = _janitor_git(
        root,
        "log",
        "--follow",
        "--no-show-signature",
        "--format=%H%x00%an%x00%aI",
        "--",
        path,
    )
    rows = data.decode("utf-8", "replace").splitlines()
    commit, author, introduced = rows[-1].split("\x00") if rows else (None, None, None)
    remote_refs = (
        _janitor_git(
            root,
            "for-each-ref",
            "--format=%(refname:short)",
            "--contains",
            commit,
            "refs/remotes",
        )
        .decode()
        .splitlines()
        if commit
        else []
    )
    return {
        "file": path,
        "introducing_commit": commit,
        "introduced_by": author,
        "introduced_at": introduced,
        "remote_tracking_refs": remote_refs,
    }


def _janitor_selected(
    root: Path, *, staged: bool, base: str | None
) -> list[tuple[str, str]]:
    head = _janitor_head(root)
    if head is None and not staged:
        raise ValueError("Janitor guard needs a commit, or --staged")
    if staged:
        inventory = _janitor_git(root, "ls-files", "--stage", "-z")
        selected = _janitor_git(
            root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"
        )
    else:
        inventory = _janitor_git(root, "ls-tree", "-r", "-z", head)
        selected = _janitor_changed(root, base, head) if base else None
    names = set(selected.split(b"\0")) if selected is not None else None
    entries = (_janitor_blob(item, staged) for item in inventory.split(b"\0") if item)
    return sorted(
        item
        for item in entries
        if item and (names is None or item[0].encode("utf-8") in names)
    )


def _janitor_changed(root: Path, base: str, head: str) -> bytes:
    ancestor = (
        _janitor_git(
            root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}"
        )
        .decode()
        .strip()
    )
    return _janitor_git(
        root, "diff", "--name-only", "--diff-filter=ACMR", "-z", ancestor, head, "--"
    )


def _janitor_blob(entry: bytes, staged: bool) -> tuple[str, str] | None:
    prefix, path = entry.split(b"\t", 1)
    fields = prefix.decode("ascii").split()
    if fields[0] not in {"100644", "100755"} or (staged and fields[2] != "0"):
        return None
    return path.decode("utf-8"), fields[1 if staged else 2]


def _janitor_sandbox_git() -> dict:
    import os

    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    return {**env, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def _janitor_capture(
    root: Path, stage: Path, rows: list[tuple[str, str]]
) -> tuple[list[dict], list[str]]:
    from . import sha256_hex

    if len(rows) > _JANITOR_LIMIT:
        raise ValueError(
            "Too many Janitor guard paths; supply a reviewed narrower commit range"
        )
    env = _janitor_sandbox_git()
    _janitor_git(stage, "init", "--template=", env=env)
    packets, excluded = [], []
    total = 0
    for name, oid in rows:
        path = _janitor_inside(stage, Path(name), missing=True)
        size = int(_janitor_git(root, "cat-file", "-s", oid))
        if size > _JANITOR_FILE_BYTES:
            excluded.append(name)
            continue
        total += size
        if total > 96_000_000:
            raise ValueError("Janitor guard snapshot exceeds the byte budget")
        raw = _janitor_git(root, "cat-file", "blob", oid)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        packets.append({"path": name, "sha256": sha256_hex(raw)})
    _janitor_git(stage, "add", "-f", "--", ".", env=env)
    return packets, excluded


def _janitor_classify(stage: Path, leads: list[dict]) -> tuple[list[dict], str]:
    from .review_audits import security_scan

    matches = {
        (lead["path"], lead["line"]): lead for lead in leads if lead["tracked_in_git"]
    }
    if not any(path.endswith(".py") for path, _ in matches):
        return [], "ADVISORY" if leads else "NO_LEADS"
    report = security_scan(
        stage, defect_policy="source-role-v3", security_only=True, cache_enabled=False
    )
    if not report.get("audit_coverage", {}).get("complete"):
        return [], "INCOMPLETE"
    return _janitor_admitted(report, matches), "CLASSIFIED"


def _janitor_admitted(report: dict, matches: dict) -> list[dict]:
    findings = []
    for entry in report.get("finding_tier_report", {}).get("ledger", []):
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
                "classifier": "source-role-v3",
            }
        )
    return findings


def _janitor_core_guard(stage: Path) -> list[dict]:
    import os
    import subprocess

    from .the_janitor_core import guard

    if not any(name.startswith("GIT_") for name in os.environ):
        return guard(stage)
    source = str(Path(__file__).resolve().parent.parent)
    code = (
        "import json,sys;sys.path.insert(0,sys.argv[1]);"
        "from factoryline.the_janitor_core import guard;"
        "print(json.dumps(guard(sys.argv[2])))"
    )
    process = subprocess.run(
        [sys.executable, "-I", "-c", code, source, str(stage)],
        env=_janitor_sandbox_git(),
        capture_output=True,
        timeout=180,
        check=False,
    )
    if process.returncode:
        raise ValueError("Could not review the isolated Git snapshot")
    return json.loads(process.stdout)


def _janitor_guard(
    root: Path, *, staged: bool = False, base: str | None = None
) -> dict:
    from tempfile import TemporaryDirectory

    head = _janitor_head(root)
    selection = _janitor_selected(root, staged=staged, base=base)
    with TemporaryDirectory(prefix="factory-janitor-guard-") as folder:
        stage = Path(folder).resolve()
        packets, excluded = _janitor_capture(root, stage, selection)
        leads = _janitor_core_guard(stage)
        findings, classification = _janitor_classify(stage, leads)
    if head != _janitor_head(root) or selection != _janitor_selected(
        root, staged=staged, base=base
    ):
        raise ValueError("Janitor source changed during guard capture")
    return _janitor_body(
        "guard",
        head=head,
        root=str(root),
        source="staged" if staged else "committed",
        inputs=packets,
        excluded_paths=excluded,
        leads=leads,
        findings=findings,
        blocked=bool(findings),
        classification=classification,
        state="INCOMPLETE"
        if excluded or classification == "INCOMPLETE"
        else "OBSERVED",
        next_action=_janitor_guard_next(
            leads, findings, excluded or classification == "INCOMPLETE"
        ),
    )


def _janitor_guard_next(leads: list, findings: list, uncovered: bool) -> str:
    if findings:
        return "Review supported findings in CF before approving a repair. Use the incident runbook for exposed credentials."
    if leads or uncovered:
        return "Review advisory leads and uncovered paths before closing the credential check."
    return "No matched leads in the captured inputs. Continue the required readiness checks."


def _janitor_inventory(scope: Path) -> tuple[dict[str, str], list[Path]]:
    from . import file_sha256

    entries = {}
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
        entries[relative] = file_sha256(path)
    return entries, directories


def _janitor_scope_paths(scope: Path):
    import os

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
    from .the_janitor_core import sweep

    scope = _janitor_inside(root, scope_arg)
    if scope == root or not scope.is_dir():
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
    files = {name: entries[name] for name in chosen if prefix + name not in tracked}
    return {
        "root": str(root),
        "head": _janitor_head(root),
        "scope": scope.relative_to(root).as_posix(),
        "files": files,
        "directories": emptyable,
        "dry_run": True,
        "deleted": [],
    }


def _janitor_sweep_selection(
    scope: Path, dry: dict, entries: dict, directories: list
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


def _janitor_posix_remove(scope: Path, path: Path, expected: str | None) -> bool:
    import hashlib
    import os
    from contextlib import ExitStack

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    pieces = path.relative_to(scope).parts
    with ExitStack() as held:
        parent = os.open("/", flags)
        held.callback(os.close, parent)
        for name in (*scope.parts[1:], *pieces[:-1]):
            parent = os.open(name, flags, dir_fd=parent)
            held.callback(os.close, parent)
        if expected is None:
            os.rmdir(pieces[-1], dir_fd=parent)
            return True
        descriptor = os.open(pieces[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        stream = held.enter_context(os.fdopen(descriptor, "rb"))
        actual = os.fstat(descriptor)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        current = os.stat(pieces[-1], dir_fd=parent, follow_symlinks=False)
        if digest != expected or (actual.st_dev, actual.st_ino) != (
            current.st_dev,
            current.st_ino,
        ):
            return False
        os.unlink(pieces[-1], dir_fd=parent)
        return True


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
    import hashlib
    from ctypes import wintypes as w

    digest = hashlib.sha256()
    data = c.create_string_buffer(65536)
    read = w.DWORD()
    while dll.ReadFile(handle, data, len(data), c.byref(read), None):
        if not read.value:
            return digest.hexdigest()
        digest.update(data.raw[: read.value])
    raise c.WinError(c.get_last_error())


def _janitor_windows_remove(path: Path, expected: str | None) -> bool:
    import ctypes as c
    import os
    from ctypes import wintypes as w

    kernel = _janitor_windows_api()
    # Open the target itself, with DELETE access and no share-write or share-delete.
    access = 0x10000 | (0x80000000 if expected is not None else 0x80)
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
        if expected is not None and _janitor_windows_hash(kernel, handle) != expected:
            return False
        delete = w.BOOL(True)
        return bool(
            kernel.SetFileInformationByHandle(
                handle, 4, c.byref(delete), c.sizeof(delete)
            )
        )
    finally:
        kernel.CloseHandle(handle)


def _janitor_remove(scope: Path, name: str, expected: str | None = None) -> bool:
    import os

    try:
        path = _janitor_inside(scope, Path(name))
        if expected is not None and not path.is_file():
            return False
        if os.name == "nt":
            return _janitor_windows_remove(path, expected)
        return _janitor_posix_remove(scope, path, expected)
    except (OSError, ValueError):
        return False


def _janitor_sweep(root: Path, args: Any, key: Any) -> dict:
    from .the_janitor_core import receipt_payload

    plan = _janitor_sweep_plan(root, args.scope)
    if not args.execute:
        return _janitor_body(
            "sweep",
            plan=plan,
            next_action="Review the bounded cleanup manifest before approving any deletions.",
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
        digest[:16], f"Remove reviewed disposable files only under {plan['scope']}"
    )
    if _janitor_sweep_plan(root, args.scope) != plan:
        raise ValueError("Cleanup plan changed during human confirmation")
    output = getattr(args, "receipt_out", None)
    if output is not None and output.absolute() == args.plan.absolute():
        raise ValueError("Cleanup result must not overwrite its signed approval plan")
    intent = _janitor_body("sweep-intent", plan=plan, approved_sha256=digest)
    _janitor_store(root, intent, key)
    if output is not None:
        _janitor_store(root, intent, key, output)
    return _janitor_apply_sweep(root, plan, digest)


def _janitor_apply_sweep(root: Path, plan: dict, digest: str) -> dict:
    scope = _janitor_inside(root, Path(plan["scope"]))
    removed, retained = [], []
    for name, expected in plan["files"].items():
        (removed if _janitor_remove(scope, name, expected) else retained).append(name)
    removed_dirs = [
        name for name in plan["directories"] if _janitor_remove(scope, name)
    ]
    return _janitor_body(
        "sweep",
        plan=plan,
        approved_sha256=digest,
        dry_run=False,
        removed=removed,
        retained=retained,
        removed_directories=removed_dirs,
    )


def _janitor_ledger(path: Path) -> tuple[list[dict], str]:
    from . import sha256_hex
    from .enterprise_receipts import _json_loads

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
    import re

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
    from datetime import datetime, timezone

    now = (
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        if value
        else datetime.now(timezone.utc)
    )
    return now.astimezone(timezone.utc).replace(tzinfo=None) if now.tzinfo else now


def _janitor_hsf_command(executable: str, directory: Path, arguments: list[str]) -> Any:
    import subprocess

    result = subprocess.run(
        [executable, *arguments],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
        timeout=90,
    )
    if result.returncode:
        raise ValueError(
            "Janitor HSF policy failed its compile or structured execution gate"
        )
    return json.loads(result.stdout)


def _janitor_hsf_stage(directory: Path, key: Any) -> tuple[Path, Path, Path]:
    from importlib.resources import files

    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    support = files("factoryline").joinpath("data")
    spec = directory / "specs" / "janitor-rotation.yml"
    cases = directory / "goldens" / "janitor_rotation" / "cases.jsonl"
    for target, resource in (
        (spec, "janitor-rotation.yml"),
        (cases, "janitor-rotation.jsonl"),
    ):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(support.joinpath(resource).read_bytes())
    private = directory / "runtime-signing.key"
    with open(private, "xb", opener=_janitor_secure_file) as stream:
        stream.write(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    return spec, cases, private


def _janitor_secure_file(path: str, flags: int) -> int:
    import os

    return os.open(path, flags, 0o600)


def _janitor_hsf_compile(
    executable: str, directory: Path, spec: Path, cases: Path, key_path: Path
) -> dict:
    from . import file_sha256
    from .cli_studio import _decision_proof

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
    import shutil
    from tempfile import TemporaryDirectory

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
            "APPROVED": "HOLD",
            "DENIED": "ROTATE",
            "HUMAN_REVIEW": "UNKNOWN_AGE",
        }[observed["status"]]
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
    from collections import Counter

    from .the_janitor_core import rotation_check

    rows, ledger_digest, bound = _janitor_bound_ledger(root, args)
    as_of = _janitor_time(args.as_of)
    recommendations = rotation_check(rows, as_of)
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
        next_action="Rotate due credentials through their providers and complete missing ledger dates.",
    )


_IR_PHASES = ("guard", "revoke", "sweep", "rotate")


def _janitor_run_directory(root: Path, run_id: str) -> Path:
    import re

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
    status = {"guard": "PAUSED_HUMAN", "rotate": "COMPLETE"}.get(phase, "IN_PROGRESS")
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
    from . import sha256_hex

    flags = ("diff", "--no-ext-diff", "--no-textconv", "--binary")
    return {
        "staged_sha256": sha256_hex(
            _janitor_git(root, *flags, "--cached", "HEAD", "--")
        ),
        "unstaged_sha256": sha256_hex(_janitor_git(root, *flags, "--")),
    }


def _janitor_ir_start(root: Path, args: Any, state: dict, key: Any) -> dict:
    from .the_janitor_core import ir_phases

    if args.sweep_scope is None:
        raise ValueError("Choose --sweep-scope before creating an incident mission")
    if any(state["directory"].glob("[1-4]-*.json")):
        raise ValueError("This Janitor incident already exists; use --resume")
    scope = _janitor_inside(root, args.sweep_scope).relative_to(root).as_posix()
    planned = _janitor_sweep_plan(root, Path(scope))
    guard = _janitor_guard(root)
    state["phases"] = ir_phases(guard)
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
        expected = _janitor_phase_bindings(root, state, previous, phase)
        actual = {name: body.get(name) for name in expected}
        actual["phase"] = body["phase"]["name"]
        if seen_gap or actual != expected:
            raise ValueError("Janitor incident phase order or source binding changed")
        state["completed"].append(payload)
        previous = payload["receipt"]["payload_digest"]
    if not state["completed"]:
        raise ValueError("Start the Janitor incident before resuming it")


def _janitor_recheck_guard(root: Path, state: dict) -> dict:
    from .the_janitor_core import ir_phases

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
    state["phases"] = ir_phases(current)
    if state["phases"] != recorded["stages"]:
        raise ValueError("Janitor incident phase evidence changed")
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
    from . import file_sha256

    if (
        not path.is_absolute()
        or _janitor_link(path)
        or not path.is_file()
        or path.stat().st_size > _JANITOR_FILE_BYTES
    ):
        raise ValueError("Revocation evidence must be a bounded regular file")
    return file_sha256(path)


def _janitor_resume_ir(
    root: Path, state: dict, args: Any, key: Any, recorded: dict
) -> dict:
    from . import is_sha256_hex

    target = _janitor_inside(
        state["directory"], Path("human-revocation.json"), missing=True
    )
    completed = state["completed"]
    if not target.exists():
        if len(completed) == 1:
            return completed[0]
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
    revoke = {
        "human_receipt_sha256": signed["receipt"]["payload_digest"],
        "evidence_sha256": confirmed["evidence_sha256"],
        "confirmed": True,
    }
    _janitor_reuse_phase(root, state, "revoke", revoke, key)
    sweep = _janitor_sweep_plan(root, Path(recorded["sweep_scope"]))
    if sweep != recorded["sweep_plan"]:
        raise ValueError("Janitor cleanup scope changed since the incident was planned")
    _janitor_reuse_phase(root, state, "sweep", sweep, key)
    if len(completed) > 3:
        _janitor_recheck_rotation(root, args, completed[-1]["body"]["result"])
        return completed[-1]
    rotation = _janitor_rotation(root, args)
    return _janitor_ir_step(root, state, "rotate", rotation, key)


def _janitor_recheck_rotation(root: Path, args: Any, recorded: dict) -> None:
    from importlib.resources import files

    from . import sha256_hex

    _, digest, attestation = _janitor_bound_ledger(root, args)
    data = files("factoryline").joinpath("data")
    proof = recorded["policy"]
    if (
        digest != recorded["ledger_sha256"]
        or attestation["receipt_id"] != recorded["ledger_receipt_id"]
        or (
            args.as_of is not None
            and _janitor_time(args.as_of).isoformat() != recorded["as_of"]
        )
        or sha256_hex(data.joinpath("janitor-rotation.yml").read_bytes())
        != proof["spec_sha256"]
        or sha256_hex(data.joinpath("janitor-rotation.jsonl").read_bytes())
        != proof["goldens_sha256"]
    ):
        raise ValueError(
            "Completed rotation evidence changed; start a new reviewed mission"
        )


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
    from . import sha256_hex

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
    if not args.resume and not args.record_revocation:
        return _janitor_ir_start(root, args, state, key)
    _janitor_ir_prefix(root, state, key)
    recorded = _janitor_recheck_guard(root, state)
    if args.record_revocation:
        return _janitor_record_revoke(root, state, args)
    return _janitor_resume_ir(root, state, args, key, recorded)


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
        case _:
            raise ValueError("Unsupported Janitor operation")


def _run_janitor(args: Any) -> int:
    from subprocess import TimeoutExpired

    from . import CodedRuntimeError

    try:
        if args.janitor_cmd == "verify":
            return _janitor_verify_command(args)
        key = _janitor_key(args.signing_key)
        root = Path(args.root).resolve(strict=True)
        if args.janitor_cmd == "ir-runbook":
            result = _janitor_ir(root, args, key)
        elif args.janitor_cmd == "guard":
            return _janitor_guard_command(root, args, key)
        else:
            body = _janitor_dispatch(root, args, key)
            workspace = Path(body["repo"]) if args.janitor_cmd == "blame" else root
            result = _janitor_store(workspace, body, key, args.receipt_out)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        TimeoutExpired,
        CodedRuntimeError,
    ) as exc:
        message = (
            str(exc)
            if isinstance(exc, (ValueError, CodedRuntimeError))
            else type(exc).__name__
        )
        print(f"Janitor: {message}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


def _janitor_verify_command(args: Any) -> int:
    import re

    envelope = _janitor_load(args.receipt)
    schema = re.fullmatch(r"factory\.janitor\.([a-z-]+)\.v1", envelope["schema"])
    if not schema:
        raise ValueError("Expected a versioned Janitor receipt schema")
    body = _janitor_verify(envelope, _janitor_trust(args.public_key), schema.group(1))
    print(
        json.dumps(
            {"valid": True, "schema": body["schema"], "receipt_id": body["receipt_id"]}
        )
    )
    return 0


def _janitor_guard_command(root: Path, args: Any, key: Any) -> int:
    from subprocess import TimeoutExpired

    try:
        body = _janitor_guard(root, staged=args.staged, base=args.base)
    except (OSError, ValueError, TimeoutExpired) as error:
        body = _janitor_body(
            "guard",
            root=str(root),
            head=_janitor_head(root),
            source="staged" if args.staged else "committed",
            state="INCOMPLETE",
            error=type(error).__name__,
            leads=[],
            findings=[],
            blocked=False,
            next_action="Restore the Git snapshot or narrow the guard scope before retrying.",
        )
        result = _janitor_store(root, body, key, args.receipt_out)
        print(json.dumps(result, sort_keys=True, indent=2))
        return 2
    result = _janitor_store(root, body, key, args.receipt_out)
    print(json.dumps(result, sort_keys=True, indent=2))
    return int(args.ci and body["blocked"])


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
    import os

    from . import CodedRuntimeError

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
    except (OSError, ValueError, CodedRuntimeError):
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
    from itertools import islice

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
            files.extend(_janitor_recent_json(mission, "[1-4]-*.json"))
    return nlargest(12, files, key=lambda path: path.lstat().st_mtime_ns)


def _janitor_recent_json(directory: Path, pattern: str = "*.json") -> list[Path]:
    from itertools import islice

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
            summary["counts"] = {
                "Leads": len(body["leads"]),
                "Supported findings": len(body["findings"]),
                "Skipped files": len(body.get("excluded_paths", [])),
            }
        case "sweep":
            summary["counts"] = {
                "Candidates": len(body["plan"]["files"]),
                "Removed": len(body.get("removed", [])),
            }
        case "rotation":
            summary["counts"] = {
                "Due for rotation": body["counts"].get("ROTATE", 0),
                "Missing dates": body["counts"].get("UNKNOWN_AGE", 0),
            }
        case "blame":
            summary["counts"] = {"Files traced": len(body["traced"])}
        case "ir-phase":
            summary["phase"] = body["phase"]["name"]
            summary["run_id"] = body["run_id"]
            summary["next_action"] = _janitor_ir_direction(body)
    return summary


def _janitor_ir_direction(body: dict) -> str:
    if body["status"] == "PAUSED_HUMAN":
        return "Revoke affected credentials at their provider and record the signed human confirmation."
    if body["status"] == "COMPLETE":
        return "Review the rotation recommendations and confirm the provider follow-through."
    return "Resume the runbook from this verified phase."
