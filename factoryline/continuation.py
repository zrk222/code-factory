"""State-aware continuation of the Code Factory assembly line."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import time
from typing import Any

from .assembly import _bounded_json, assemble, resolve_continuation_release_contract
from . import compat_sha, file_sha256, is_sha256_hex
from .contract import _ssat_contract, publish_file_exclusive, write_atomic_json
from .repo_coordination import workspace_path_without_links
from .run_metrics import _normalize_usage, retry_count, write_run_receipt
import os
import shutil
import subprocess
import sys
import tempfile


FEATURE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}")


class ContinuationError(ValueError):
    def __init__(self, code: str, message: str, candidates: list[str] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.candidates = candidates or []


def discover_features(root: Path) -> list[str]:
    """Return exact feature identifiers found in specs or Forge state directories."""
    root = Path(root).resolve()
    names = {
        path.stem
        for path in (root / "specs").glob("*.md")
        if FEATURE_PATTERN.fullmatch(path.stem)
    }
    names.update(
        path.name
        for path in (root / ".forge").glob("*")
        if path.is_dir() and FEATURE_PATTERN.fullmatch(path.name)
    )
    return sorted(names)


def resolve_feature(root: Path, feature: str | None) -> tuple[str, bool]:
    """Validate an explicit feature or infer one only from a single exact candidate."""
    if feature:
        if not FEATURE_PATTERN.fullmatch(feature):
            raise ContinuationError(
                "FEATURE_INVALID",
                "feature must use letters, digits, hyphens, or underscores",
            )
        return feature, False
    candidates = discover_features(root)
    if len(candidates) != 1:
        raise ContinuationError(
            "FEATURE_SELECTION_REQUIRED",
            f"expected exactly one discoverable feature; found {len(candidates)}",
            candidates,
        )
    return candidates[0], True


def resolve_ssat(root: Path, feature: str) -> Path | None:
    """Return the first supported exact SSAT contract path, never a fuzzy match."""
    path = _ssat_contract(Path(root).resolve(), feature)
    return path if path.is_file() else None


def _next_action(paused_at: str, feature: str) -> dict[str, Any]:
    actions = {
        "author_spec": ("human", "Complete the feature spec and plan", None),
        "architecture_contract": (
            "human",
            "Complete the SSAT architecture contract",
            None,
        ),
        "architecture_approval": (
            "command",
            "Approve the architecture gate",
            f"forge gate architected {feature}",
        ),
        "implementation_fill": (
            "human",
            "Implement the scaffold and record the fill gate",
            None,
        ),
        "decision_goldens": (
            "human",
            "Review the decision table and supply expected outcomes",
            None,
        ),
        "scrutiny_floor": (
            "command",
            "Scrutiny drift breached the floor; obtain a second independent approver",
            "factory habituation status --allow-block",
        ),
        "nfr_conflict": (
            "command",
            "Resolve the NFR contradiction or record an expiring override",
            f"factory cdte resolve {feature} <conflict-id> --decision ... --approved-by ...",
        ),
    }
    kind, label, command = actions.get(
        paused_at, ("human", "Review the assembly boundary", None)
    )
    return {"kind": kind, "label": label, "command": command, "requires_human": True}


def assembly_outcome(report: dict, feature: str) -> dict:
    """Use the same explicit status and recovery action in CLI and Studio."""
    import shlex

    command_line = subprocess.list2cmdline if os.name == "nt" else shlex.join
    if report.get("halted_at"):
        stage = report["halted_at"]
        commands = {
            "specline:strict": ["specline", "strict", feature, "--root", "."],
            "specline:intent": ["specline", "strict", feature, "--root", "."],
        }
        argv = report.get("next_argv") or commands.get(stage)
        return {
            "status": "halted",
            "next_action": _halted_assembly_action(report, stage, argv, command_line),
        }
    if report.get("paused_at"):
        action = _next_action(report["paused_at"], feature)
        action["next_argv"] = report.get("next_argv")
        if action["next_argv"]:
            action["command"] = command_line(action["next_argv"])
        else:
            action["command"] = report.get("next_command") or action["command"]
        action["resume_argv"] = [
            "factory",
            "continue",
            feature,
            "--root",
            report.get("root", "."),
        ]
        return {"status": "waiting_for_human", "next_action": action}
    if report.get("dry_run"):
        return {"status": "planned", "next_action": None}
    return {"status": "completed", "next_action": None}


def _halted_assembly_action(report, stage, argv, command_line):
    return {
        "kind": "command" if argv else "inspect",
        "label": report.get("next_command") or f"Inspect failed stage {stage}",
        "command": command_line(argv) if argv else None,
        "next_argv": argv,
        "requires_human": True,
    }


def continuation_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Project an existing assembly result for a caller with a small context."""
    stage_fields = (
        "module",
        "stage",
        "status",
        "evidence_complete",
        "receipt",
        "intent_receipt",
        "prior_receipt",
    )
    resumed = (report.get("resumed_sequence") or {}).get("receipts", [])
    if report.get("resume_refusal"):
        resumed = []
    action = report["next_action"]
    if (
        action
        and action.get("resume_argv")
        and "--summary-json" not in action["resume_argv"]
    ):
        action = {**action, "resume_argv": [*action["resume_argv"], "--summary-json"]}
    return {
        "schema": "factory.assembly-continuation.summary.v1",
        **(
            {"continue_argv": report["continue_argv"]}
            if report.get("continue_argv")
            else {}
        ),
        "feature": report["feature"],
        "run_id": report["run_id"],
        "status": report["status"],
        "halted_at": report.get("halted_at"),
        "paused_at": report.get("paused_at"),
        "next_action": action,
        "receipt": report.get("receipt"),
        "stages": [
            {key: stage[key] for key in stage_fields if key in stage}
            for stage in (*resumed, *report["stages"])
        ],
    }


def _print_package_report(report):
    print(f"{report['feature']}: {report['status']}")
    if report.get("checkpoint"):
        print(_next_action(report["checkpoint"], report["feature"])["label"])
    if report.get("detail"):
        print(" ".join(report["detail"].split()))
    print(report["next_action"])
    if report.get("resume_argv"):
        print(" ".join(report["resume_argv"]))
    if report.get("package"):
        print(report["package"])


def print_continuation_report(args, report: dict[str, Any]) -> None:
    """Render one presentation of the authoritative continuation outcome."""
    if report.get("schema") == _PERSISTED_RESULT:
        if args.summary_json or args.json:
            print(json.dumps(report, separators=(",", ":")))
        else:
            _print_package_report(report)
        return
    if args.summary_json:
        print(json.dumps(continuation_summary(report), separators=(",", ":")))
        return
    if args.json:
        print(json.dumps(report, indent=2))
        return
    print("factory continuation")
    print(f"feature : {report['feature']}")
    print(f"status  : {report['status']}")
    print(f"stages  : {len(report['stages'])}")
    action = report.get("next_action")
    if action:
        print(f"next    : {action['label']}")
        if action.get("command"):
            print(f"command : {action['command']}")
    if report.get("receipt"):
        print(f"receipt : {report['receipt']}")


def continue_assembly(
    root: Path,
    feature: str | None = None,
    *,
    dry_run: bool = False,
    usage: dict[str, Any] | None = None,
    release_contract_path: Path | str | None = None,
) -> dict[str, Any]:
    """Run installed safe stages and return at completion, failure, or a human boundary."""
    resolved_root = Path(root).resolve()
    selected, inferred = resolve_feature(resolved_root, feature)
    if usage is not None:
        _normalize_usage(usage)
    started = time.monotonic()
    if release_contract_path is None:
        report = assemble(resolved_root, selected, dry_run=dry_run)
    else:
        report = assemble(
            resolved_root,
            selected,
            dry_run=dry_run,
            release_contract_path=Path(release_contract_path),
        )
    elapsed_ms = round((time.monotonic() - started) * 1000)
    outcome = assembly_outcome(report, selected)
    terminal = outcome["status"]
    result = {
        **report,
        "schema": "factory.assembly-continuation.v1",
        "marker": "ASSEMBLY_CONTINUE_COMMAND",
        "markers": [
            "ASSEMBLY_CONTINUE_COMMAND",
            *([] if not inferred else ["FEATURE_AUTO_SELECTED"]),
            *([] if dry_run else ["SAFE_STAGE_EXECUTED"]),
            {
                "waiting_for_human": "HUMAN_BOUNDARY_EXPLICIT",
                "halted": "ASSEMBLY_HALTED_EXACT",
                "completed": "ASSEMBLY_COMPLETED",
                "planned": "ASSEMBLY_PLANNED",
            }[terminal],
        ],
        **outcome,
        "elapsed_ms": elapsed_ms,
    }
    if not dry_run:
        receipt = write_run_receipt(
            resolved_root,
            {
                "run_id": report["run_id"],
                "feature": selected,
                "terminal": terminal,
                "elapsed_ms": elapsed_ms,
                "command_count": sum(
                    stage.get("status") in {"ok", "failed"}
                    for stage in report["stages"]
                ),
                "stage_count": len(report["stages"]),
                "retry_count": retry_count(resolved_root, selected),
                "result_bytes": len(json.dumps(result, sort_keys=True).encode("utf-8")),
                "usage": usage,
            },
        )
        result["receipt"] = str(receipt)
        result["markers"].append("ASSEMBLY_RUN_RECEIPTED")
    return result


def continue_cli(
    root: Path | str,
    feature: str | None,
    dry_run: bool,
    usage: dict[str, Any] | None,
    release_contract_path: Path | str | None,
    *,
    persist_intent: bool = False,
    package_path: Path | str | None = None,
) -> dict[str, Any]:
    """Normalize CLI values and forward them to state-aware continuation."""
    if persist_intent:
        if dry_run or usage is not None or not feature:
            raise ValueError(
                "--persist-intent requires an explicit feature and a live run"
            )
        return persist_release_intent(
            Path(root), feature, release_contract_path, package_path
        )
    if package_path is not None:
        raise ValueError("--package requires --persist-intent")
    return continue_assembly(
        Path(root),
        feature,
        dry_run=dry_run,
        usage=usage,
        release_contract_path=Path(release_contract_path)
        if release_contract_path
        else None,
    )


_PERSISTED_INTENT = "factory.continuation-intent.v1"
_PERSISTED_RESULT = "factory.continuation-package-result.v1"
_COMPLETED_RUN = "factory.continuation-completed-run.v1"
_PACKAGE_INTENT = "factory.release-package.v1"
_READY = "LOCAL_PACKAGE_READY"
_WAITING = "WAITING_FOR_HUMAN"
_BLOCKED = "BLOCKED"
_PACKAGE_ACTIONS = {
    _READY: "Hand the verified local package receipt to the release owner.",
    _WAITING: "Complete the Assembly human gate and rerun with --persist-intent.",
    _BLOCKED: "Restore the original verified inputs or resolve the failed release gate, then rerun.",
}


def _intent_directory(root: Path, feature: str) -> Path:
    if not FEATURE_PATTERN.fullmatch(feature):
        raise ValueError("an exact feature identifier is required")
    return workspace_path_without_links(
        root, Path(".factory/continuation") / feature, missing=True
    )


def _intent_path(root: Path, path: Path | str, *, missing: bool = False) -> Path:
    resolved = workspace_path_without_links(root, Path(path), missing=missing)
    if any(":" in part for part in resolved.relative_to(root).parts):
        raise ValueError("persisted intent paths must use regular workspace filenames")
    if not missing and not resolved.is_file():
        raise ValueError("persisted intent inputs must be regular workspace files")
    return resolved


def _read_intent_state(root: Path, path: Path, schema: str) -> dict:
    value, _ = _bounded_json(_intent_path(root, path))
    if not isinstance(value, dict) or value.get("schema") != schema:
        raise ValueError("persisted intent state schema is invalid")
    if value.get("state_sha256") != compat_sha(
        {key: item for key, item in value.items() if key != "state_sha256"}
    ):
        raise ValueError("persisted intent state digest does not match")
    return value


def _sealed(value: dict) -> dict:
    return {**value, "state_sha256": compat_sha(value)}


def _package_manifest(root: Path, contract: dict) -> tuple[dict, str]:
    from .oracle_firewall import verify_oracle_contract

    path = _intent_path(root, contract["oracle_contract"])
    verified = verify_oracle_contract(root, path)
    oracle = verified.get("contract", {})
    if (
        not verified.get("ok")
        or oracle.get("contract_sha256") != contract["oracle_contract_sha256"]
    ):
        raise ValueError("release Oracle evidence changed")
    sources = [item for item in oracle["sources"] if item["id"] == "release-package"]
    if len(sources) != 1 or sources[0]["origin"] != "human_confirmed":
        raise ValueError("the Oracle must bind one release-package manifest source")
    source = sources[0]
    manifest, raw = _bounded_json(_intent_path(root, source["path"]))
    if (
        not isinstance(manifest, dict)
        or hashlib.sha256(raw).hexdigest() != source["sha256"]
    ):
        raise ValueError("Oracle package manifest digest does not match")
    return manifest, source["sha256"]


def _manifest_digest(
    root: Path, package: Path, manifest: dict, candidate: dict, allow_missing: bool
) -> str:
    declaration = manifest.get("package", {})
    digest = declaration.get("sha256") if isinstance(declaration, dict) else None
    if not is_sha256_hex(digest) or manifest != {
        "schema": _PACKAGE_INTENT,
        "candidate": candidate,
        "package": {"path": package.relative_to(root).as_posix(), "sha256": digest},
    }:
        raise ValueError("package is not bound to the Oracle-approved candidate")
    if package.exists() or not allow_missing:
        if file_sha256(_intent_path(root, package)) != digest:
            raise ValueError("package bytes do not match the Oracle-approved candidate")
    return digest


def _require_clean_candidate(root, commit):
    """Recheck both trees. An unchanged HEAD alone can hide staged or local drift."""
    from .repo_coordination import _check_git

    deadline = time.monotonic() + 5
    if _check_git(root, deadline, "rev-parse", "HEAD").decode().strip() != commit:
        raise ValueError("release candidate must match the current source commit")
    try:
        for flags in (("--cached", commit), ()):
            _check_git(
                root,
                deadline,
                "diff",
                "--quiet",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=none",
                *flags,
                "--",
            )
    except ValueError as exc:
        raise ValueError(
            "cannot confirm clean tracked inputs for the approved commit"
        ) from exc


def _package_inputs(
    root: Path, feature: str, contract_path: Path, package: Path, *, allow_missing: bool
) -> dict:
    path, contract, contract_sha = resolve_continuation_release_contract(
        root, feature, contract_path
    )
    if path != contract_path or not contract or not contract_sha:
        raise ValueError(
            "persisted intent requires the original verified release contract"
        )
    candidate = contract.get("candidate")
    if not candidate:
        raise ValueError("the release contract needs a candidate")
    _require_clean_candidate(root, candidate["source_commit"])
    manifest, manifest_sha = _package_manifest(root, contract)
    digest = _manifest_digest(root, package, manifest, candidate, allow_missing)
    return _sealed(
        {
            "schema": _PERSISTED_INTENT,
            "feature": feature,
            "contract": contract_path.relative_to(root).as_posix(),
            "contract_sha256": contract_sha,
            "policy_digest": contract["policy_digest"],
            "source_commit": candidate["source_commit"],
            "oracle_sha256": contract["oracle_contract_sha256"],
            "manifest_sha256": manifest_sha,
            "package_source": package.relative_to(root).as_posix(),
            "package_sha256": digest,
            "allow_missing_package": allow_missing,
        }
    )


def _bound_intent(root: Path, feature: str, directory: Path, contract, package) -> dict:
    pin = _intent_path(root, directory / "intent.json", missing=True)
    previous = (
        _read_intent_state(root, pin, _PERSISTED_INTENT) if pin.exists() else None
    )
    if previous:
        contract = contract or previous["contract"]
        package = package or previous["package_source"]
    if contract is None or package is None:
        raise ValueError("first use requires --release-contract and --package")
    contract_path = _intent_path(root, contract)
    package_path = _intent_path(root, package, missing=True)
    if package_path.is_relative_to(directory) or contract_path.is_relative_to(
        directory
    ):
        raise ValueError(
            "persisted inputs must be outside the continuation output directory"
        )
    allow_missing = (
        previous["allow_missing_package"] if previous else not package_path.exists()
    )
    current = _package_inputs(
        root, feature, contract_path, package_path, allow_missing=allow_missing
    )
    if previous is None:
        write_atomic_json(pin, current, durable=True, exclusive=True)
    elif previous != current:
        raise ValueError("pinned release intent or input path changed")
    return current


def _blocker_codes(blockers):
    return sorted(
        {
            row["code"]
            for row in blockers
            if isinstance(row, dict)
            and isinstance(row.get("code"), str)
            and re.fullmatch("[A-Z0-9_]{1,80}", row["code"])
        }
    )


def _strict_package_evidence(root: Path, intent: dict, run_id: str) -> str:
    from .verification import verify_feature

    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("a complete Assembly sequence is required")
    evidence = verify_feature(
        root,
        intent["feature"],
        strict_release=True,
        release_contract_path=root / intent["contract"],
        sequence_run_id=run_id,
    )
    sequence = evidence.get("sequence", {})
    if evidence.get("release_ready") is not True or sequence.get("ok") is not True:
        codes = _blocker_codes(
            sequence.get("blockers") or evidence.get("blockers") or []
        )
        reason = ", ".join(codes[:3]) or "check the selected run and its stage receipts"
        raise ValueError(
            f"strict release verification is incomplete for the pinned run ({reason})"
        )
    policy = evidence["release_contract"]
    if (policy.get("policy_digest"), policy.get("oracle_contract_sha256")) != (
        intent["policy_digest"],
        intent["oracle_sha256"],
    ):
        raise ValueError("strict release verification used a different policy")
    _require_clean_candidate(root, intent["source_commit"])
    stages = [row["receipt_sha256"] for row in sequence["stages"]]
    if not stages or not all(map(is_sha256_hex, stages)):
        raise ValueError("the pinned sequence is missing stage receipt digests")
    return compat_sha(stages)


def _copy_release_package(root: Path, source: Path, target: Path, digest: str) -> None:
    target = _intent_path(root, target, missing=True)
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
            temporary = Path(output.name)
        try:
            with source.open("rb") as original, temporary.open("wb") as output:
                shutil.copyfileobj(original, output, length=1024 * 1024)
                output.flush()
                os.fsync(output.fileno())
            if file_sha256(temporary) != digest:
                raise ValueError("source package changed during local packaging")
            try:
                publish_file_exclusive(temporary, target)
            except FileExistsError:
                pass
        finally:
            temporary.unlink(missing_ok=True)
    if file_sha256(_intent_path(root, target)) != digest:
        raise ValueError("local package is present with different bytes")


def _persisted_result(feature: str, status: str, **evidence) -> dict:
    return _sealed(
        {
            "schema": _PERSISTED_RESULT,
            "feature": feature,
            "status": status,
            "next_action": _PACKAGE_ACTIONS[status],
            **evidence,
        }
    )


def _completed_checkpoint(intent: dict, run_id: str, evidence_sha: str) -> dict:
    return _sealed(
        dict(
            schema=_COMPLETED_RUN,
            intent_sha256=intent["state_sha256"],
            run_id=run_id,
            sequence_receipts_sha256=evidence_sha,
        )
    )


def _package_receipt(root: Path, directory: Path, intent: dict, run_id: str) -> dict:
    evidence_sha = _strict_package_evidence(root, intent, run_id)
    completed = _intent_path(root, directory / "completed-run.json", missing=True)
    checkpoint = _completed_checkpoint(intent, run_id, evidence_sha)
    if not completed.exists():
        write_atomic_json(completed, checkpoint, durable=True, exclusive=True)
    elif _read_intent_state(root, completed, _COMPLETED_RUN) != checkpoint:
        raise ValueError("the verified stage sequence changed during delivery")
    source = _intent_path(root, intent["package_source"])
    target = directory / "deliverable" / source.name
    _copy_release_package(root, source, target, intent["package_sha256"])
    if _bound_intent(root, intent["feature"], directory, None, None) != intent:
        raise ValueError("release inputs changed during delivery")
    receipt = _persisted_result(
        intent["feature"],
        _READY,
        run_id=run_id,
        package=target.relative_to(root).as_posix(),
        package_sha256=intent["package_sha256"],
        intent_sha256=intent["state_sha256"],
        oracle_sha256=intent["oracle_sha256"],
        contract_sha256=intent["contract_sha256"],
        sequence_receipts_sha256=evidence_sha,
    )
    target_receipt = _intent_path(
        root, directory / "package-receipt.json", missing=True
    )
    try:
        write_atomic_json(target_receipt, receipt, durable=True, exclusive=True)
    except FileExistsError:
        if _read_intent_state(root, target_receipt, _PERSISTED_RESULT) != receipt:
            raise ValueError(
                "local package receipt does not match the pinned release"
            ) from None
    return receipt


def persist_release_intent(
    root: Path, feature: str, contract=None, package=None
) -> dict:
    """Resume an Oracle-bound local package workflow using native Assembly gates."""
    from .integrations import _issue_file_lock

    root = root.resolve()
    resolve_feature(root, feature)
    try:
        directory = _intent_directory(root, feature)
        directory.mkdir(parents=True, exist_ok=True)
        lock_path = _intent_path(root, directory / "continuation.lock", missing=True)
        with _issue_file_lock(
            lock_path, "continuation is busy; retry after the active run"
        ):
            return _persist_release_intent_locked(
                root, feature, directory, contract, package
            )
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return _persisted_result(feature, _BLOCKED, run_id=None, detail=str(exc)[:240])


def _persist_release_intent_locked(
    root: Path, feature: str, directory: Path, contract, package
) -> dict:
    last = _intent_path(root, directory / "last-result.json", missing=True)
    evidence: dict = {"run_id": None}
    try:
        intent = _bound_intent(root, feature, directory, contract, package)
        evidence.update(
            intent_sha256=intent["state_sha256"],
            oracle_sha256=intent["oracle_sha256"],
            contract_sha256=intent["contract_sha256"],
        )
        result = _resume_package(root, directory, intent, evidence)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        result = _persisted_result(feature, _BLOCKED, detail=str(exc)[:240], **evidence)
    write_atomic_json(last, result, durable=True)
    return result


_PACKAGE_CHECKPOINTS = (
    "author_spec",
    "architecture_contract",
    "architecture_approval",
    "implementation_fill",
    "decision_goldens",
    "scrutiny_floor",
    "nfr_conflict",
)


def _package_stop(feature, report, evidence):
    """Only provide locally derived guidance. Never replay an embedded command."""
    waiting = report["status"] == "waiting_for_human"
    checkpoint = report.get("paused_at")
    if waiting and checkpoint in _PACKAGE_CHECKPOINTS:
        evidence["checkpoint"] = checkpoint
    stage = report.get("halted_at")
    if (
        not waiting
        and isinstance(stage, str)
        and re.fullmatch("[A-Za-z0-9_-]+:[A-Za-z0-9_-]{1,64}", stage)
    ):
        evidence["detail"] = f"Inspect the failed {stage} stage."
    return _persisted_result(
        feature,
        _WAITING if waiting else _BLOCKED,
        resume_argv=["factory", "continue", feature, "--persist-intent"],
        **evidence,
    )


def _resume_package(root: Path, directory: Path, intent: dict, evidence: dict) -> dict:
    receipt_path = _intent_path(root, directory / "package-receipt.json", missing=True)
    if receipt_path.exists():
        receipt = _read_intent_state(root, receipt_path, _PERSISTED_RESULT)
        evidence["run_id"] = receipt["run_id"]
        if not _current_package_result(root, directory, intent, receipt):
            raise ValueError("local package or its release evidence changed")
        return receipt
    completed = _intent_path(root, directory / "completed-run.json", missing=True)
    if completed.exists():
        record = _read_intent_state(root, completed, _COMPLETED_RUN)
        if record["intent_sha256"] != intent["state_sha256"]:
            raise ValueError("completed Assembly does not match the pinned intent")
        evidence["run_id"] = record["run_id"]
        return _package_receipt(root, directory, intent, record["run_id"])
    feature = intent["feature"]
    report = continue_assembly(
        root, feature, release_contract_path=root / intent["contract"]
    )
    evidence["run_id"] = report["run_id"]
    if report["status"] != "completed":
        return _package_stop(feature, report, evidence)
    _bound_intent(root, feature, directory, None, None)
    return _package_receipt(root, directory, intent, report["run_id"])


def intent_status(root: Path, feature: str) -> dict:
    """A missing pin is different from a stale or unreadable one."""
    if not feature or not FEATURE_PATTERN.fullmatch(feature):
        raise ValueError("select a feature for intent readback")
    root = Path(root).resolve(strict=True)
    directory = _intent_directory(root, feature)
    if not directory.exists():
        return {"state": "not_started"}
    current = persisted_intent_view(root, feature)
    return current or {"state": "stale"}


def _audit_checkpoint(check, repair):
    """Offer local recovery only. An observed audit never authorizes another one."""
    if repair not in ("red_team", "red_team_missing"):
        return ""
    audit = check.get("audit_at_check")
    if check.get("scope") != "pr" or check.get("verdict") != "BLOCK":
        return ""
    if repair == "red_team_missing" and not audit:
        action = "Required RED-TEAM evidence is missing. Request the existing audit receipt and its independent digest."
    elif repair == "red_team" and audit and audit.get("verdict") == "failed":
        action = (
            "The RED-TEAM audit failed at this check. Review the bound report, "
            "repair the affected code locally and request an authorized retest on the new revision."
        )
    else:
        action = "RED-TEAM evidence is unverified. Check the receipt against its independent digest and the current revision."
    return (
        f"Polymath priority security. PR check SHA-256 {check['receipt_sha256']}. {action} "
        "Match the project, test and environment before rechecking. "
        "Do not start an audit, spend credits or resume packaging on this evidence. "
    )


def _polymath_handoff(root, feature):
    """Require a verified current binding. Only local policy text can reach a hook."""
    from .live_activity import (
        _review_context,
        _review_summary,
        _workspace_operations,
        app_scope,
        client_app,
    )

    with app_scope(client_app("claude")):
        _, check = _workspace_operations(root)
        if not check or check.get("receipt_bound") is not True:
            return ""
        if not re.fullmatch("[a-f0-9]{64}", check.get("receipt_sha256") or ""):
            return ""
        guidance = _review_summary(check.get("review"))
        if not guidance or guidance["priority"] == "continue":
            return ""
        context = _review_context(root, check)
        if context.get("state") != "match" or check["receipt_sha256"] != context.get(
            "receipt"
        ):
            return ""
    if checkpoint := _audit_checkpoint(check, guidance["repair"]):
        return checkpoint
    return (
        f"Polymath priority {guidance['priority']}. {guidance['next_action']} "
        + _local_repair(feature)
    )


def _local_repair(feature):
    return (
        "Inspect the current failure, complete safe local repairs and rerun the affected checks. "
        f"Reuse the approved intent with factory continue {feature} --persist-intent --json "
        "only if its inputs still match. "
    )


def _stop_decision(view, event, root, feature):
    """Request one further bounded turn. Never evaluate agent-supplied instructions."""
    if not isinstance(event, dict) or event.get("hook_event_name") != "Stop":
        raise ValueError("expected a Stop event")
    cwd = event.get("cwd")
    if not isinstance(cwd, str) or Path(cwd).resolve(strict=True) != root:
        raise ValueError("hook and workspace roots must match")
    if event.get("stop_hook_active") is not False:
        return {}
    if view.get("status") in (_READY, _WAITING):
        return {}
    if view.get("state") == "not_started":
        # An opted-in hook never adopts a different feature or creates an intent.
        return {}
    guidance = _polymath_handoff(root, feature) or _local_repair(feature)
    return {
        "decision": "block",
        "reason": (
            f"Code Factory still has unfinished work for {feature}. {guidance}"
            "Never change approval, authority or scope. If progress needs a decision, "
            "report the exact outstanding evidence and checkpoint together."
        ),
    }


def intent_readback(args):
    """Read-only editor status or a bounded Claude Code Stop hook response."""

    if (
        args.persist_intent
        or args.dry_run
        or args.package
        or args.release_contract
        or args.usage_json
    ):
        raise ValueError("intent readback cannot run or modify a mission")
    root = Path(args.root).resolve(strict=True)
    view = intent_status(root, args.feature)
    if args.stop_hook:
        raw = sys.stdin.read(65537)
        if len(raw) > 65536:
            raise ValueError("oversized stop notification")
        view = _stop_decision(view, json.loads(raw), root, args.feature)
    print(json.dumps(view, sort_keys=True))
    return 0


def persisted_intent_view(root: Path, feature: str) -> dict | None:
    """Read bounded current outcome metadata without exposing workspace paths."""
    try:
        return _current_intent_view(Path(root).resolve(), feature)
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _current_intent_view(root: Path, feature: str) -> dict | None:
    resolve_feature(root, feature)
    directory = _intent_directory(root, feature)
    result = _read_intent_state(root, directory / "last-result.json", _PERSISTED_RESULT)
    pin = _read_intent_state(root, directory / "intent.json", _PERSISTED_INTENT)
    current = _package_inputs(
        root,
        feature,
        _intent_path(root, pin["contract"]),
        _intent_path(root, pin["package_source"], missing=True),
        allow_missing=pin["allow_missing_package"],
    )
    if current != pin or result.get("intent_sha256") != pin["state_sha256"]:
        return None
    if result["status"] == _READY and not _current_package_result(
        root, directory, pin, result
    ):
        return None
    if (
        result["feature"] != feature
        or _PACKAGE_ACTIONS.get(result["status"]) != result["next_action"]
    ):
        return None
    if result["run_id"] is not None and not re.fullmatch(
        r"[a-f0-9]{32}", result["run_id"]
    ):
        return None
    fields = (
        "schema",
        "feature",
        "status",
        "next_action",
        "run_id",
        "intent_sha256",
        "oracle_sha256",
        "contract_sha256",
        "package_sha256",
        "sequence_receipts_sha256",
        "state_sha256",
    )
    view = {key: result[key] for key in fields if key in result}
    if (
        result["status"] == _WAITING
        and result.get("checkpoint") in _PACKAGE_CHECKPOINTS
    ):
        view["checkpoint"] = result["checkpoint"]
    return view


def _current_package_result(
    root: Path, directory: Path, pin: dict, result: dict
) -> bool:
    receipt = _read_intent_state(
        root, directory / "package-receipt.json", _PERSISTED_RESULT
    )
    target = directory / "deliverable" / Path(pin["package_source"]).name
    return (
        receipt == result
        and result.get("feature") == pin["feature"]
        and result.get("status") == _READY
        and result.get("next_action") == _PACKAGE_ACTIONS[_READY]
        and _intent_path(root, pin["package_source"]).is_file()
        and result["intent_sha256"] == pin["state_sha256"]
        and result["oracle_sha256"] == pin["oracle_sha256"]
        and result["contract_sha256"] == pin["contract_sha256"]
        and target.relative_to(root).as_posix() == result["package"]
        and result["package_sha256"] == pin["package_sha256"]
        and file_sha256(_intent_path(root, target)) == result["package_sha256"]
        and _read_intent_state(root, directory / "completed-run.json", _COMPLETED_RUN)
        == _completed_checkpoint(
            pin, result["run_id"], result["sequence_receipts_sha256"]
        )
        and _strict_package_evidence(root, pin, result["run_id"])
        == result["sequence_receipts_sha256"]
    )
