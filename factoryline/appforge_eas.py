"""Credential-free mobile CI preflight and completed-artifact continuity.

This module checks local build inputs and binds the resulting
handoff packet to one release candidate.  It never reads Expo, Apple, or CI
credentials; builds, TestFlight upload, App Store Connect submission, and
Apple approval remain separate user-authorized actions.
"""

from __future__ import annotations

from . import read_yaml
from .contract import bounded_text
from .revenue_evidence import read_receipt, receipt_paths, receipts_by_age

from .contract import AtomicOutputExistsError, write_atomic_json as _atomic_json

import hashlib
import json
from pathlib import Path
import re
import sys
import shutil
from typing import Any

from .appforge_evidence_kit import (
    _read_candidate,
    _candidate_snapshot,
    resolve_source_commit,
)
from .revenueforge import _artifact_local, _artifact_json
from .revenueforge import AUTHORITY, RevenueForgeError
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha


PREFLIGHT_SCHEMA = "factory.appforge.eas-preflight.v1"
RECEIPT_SCHEMA = "factory.appforge.eas-preflight-receipt.v1"
MAX_BYTES = 1_048_576
PROVIDER_RETURN_SCHEMA = "factory.appforge.provider-return.v1"
PROVIDER_EXPORT_PLAN_SCHEMA = "factory.appforge.provider-export-plan.v1"
CODEMAGIC_PREFLIGHT_SCHEMA = "factory.appforge.codemagic-preflight.v1"
PROVIDER_PREFLIGHTS = {
    "eas:ios": RECEIPT_SCHEMA,
    "codemagic:ios": CODEMAGIC_PREFLIGHT_SCHEMA,
    "codemagic:android": CODEMAGIC_PREFLIGHT_SCHEMA,
    "fastlane:ios": "factory.appforge.fastlane-capture-receipt.v1",
}
_ARTIFACT_ROLES = {
    "build_report",
    "test_report",
    "update_manifest",
    "submission_report",
}
_MEDIA_ROLES = {"media_contract", "media_evidence"}
_PROVIDER_IDENTITY_FIELDS = {
    "eas": {"build", "submit", "asc_app_id"},
    "codemagic": {"workflow"},
    "fastlane": {"capture_mode"},
}
SENSITIVE_KEYS = {
    "token",
    "password",
    "privatekey",
    "private_key",
    "clientsecret",
    "client_secret",
    "apikey",
    "api_key",
}


def _local(root: Path, path: Path, *, exists: bool = True) -> Path:
    return _artifact_local(Path(root), path, "APPFORGE_EAS", exists)


def _text(value: object, field: str, *, limit: int = 120) -> str:
    return bounded_text(
        value,
        field,
        limit=limit,
        error_type=RevenueForgeError,
        code="APPFORGE_EAS_PROFILE_INVALID",
    )


def _read_eas_config(root: Path, path: Path) -> tuple[dict[str, Any], Path]:
    source = _local(root, path)
    value = _artifact_json(
        source,
        "APPFORGE_EAS",
        MAX_BYTES,
        object_message="eas.json must be a JSON object",
        large_message="eas.json exceeds 1 MiB",
        invalid_message="eas.json must be valid JSON",
    )
    return value, source


def _secret_findings(value: object, prefix: str = "") -> list[str]:
    findings: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = str(key).replace("-", "").lower()
            location = f"{prefix}.{key}" if prefix else str(key)
            if (
                normalized in SENSITIVE_KEYS
                or "token" in normalized
                or "password" in normalized
                or "secret" in normalized
            ):
                findings.append(location)
            findings.extend(_secret_findings(item, location))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            findings.extend(_secret_findings(item, f"{prefix}[{index}]"))
    return findings


def _eas_profile_findings(
    config: dict[str, Any], build_name: str, submit_name: str
) -> tuple[list[dict[str, str]], object]:
    """Inspect local EAS profiles and return actionable configuration findings."""
    findings: list[dict[str, str]] = []
    secret_paths = _secret_findings(config)
    if secret_paths:
        findings.append(
            {
                "code": "APPFORGE_EAS_SECRET_IN_CONFIG",
                "detail": "credential-like keys are forbidden in eas.json: "
                + ", ".join(secret_paths),
            }
        )
    build = config.get("build")
    if not isinstance(build, dict) or not isinstance(build.get(build_name), dict):
        findings.append(
            {
                "code": "APPFORGE_EAS_BUILD_PROFILE_MISSING",
                "detail": f"build.{build_name} is required",
            }
        )
    submit = config.get("submit")
    submit_entry = submit.get(submit_name) if isinstance(submit, dict) else None
    ios = submit_entry.get("ios") if isinstance(submit_entry, dict) else None
    asc_app_id = ios.get("ascAppId") if isinstance(ios, dict) else None
    if not isinstance(asc_app_id, (str, int)) or not str(asc_app_id).strip().isdigit():
        findings.append(
            {
                "code": "APPFORGE_EAS_ASC_APP_ID_MISSING",
                "detail": f"submit.{submit_name}.ios.ascAppId must be a numeric App Store Connect app id",
            }
        )
    return findings, asc_app_id


def verify_eas_preflight(
    root: Path,
    candidate_path: Path,
    eas_config_path: Path,
    build_profile: str,
    submit_profile: str,
    *,
    out: Path | None = None,
) -> dict[str, Any]:
    """Validate a candidate-bound EAS handoff without invoking Expo or Apple."""
    workspace = Path(root).resolve()
    candidate, candidate_source = _read_candidate(workspace, candidate_path)
    config, source = _read_eas_config(workspace, eas_config_path)
    build_name = _text(build_profile, "build_profile")
    submit_name = _text(submit_profile, "submit_profile")
    findings, asc_app_id = _eas_profile_findings(config, build_name, submit_name)
    core: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_EAS_PREFLIGHT_READY"
        if not findings
        else "APPFORGE_EAS_PREFLIGHT_BLOCKED",
        "ok": not findings,
        "action_summary": "Check that one exact release candidate has named local EAS build and iOS submission profiles while deliberately keeping credentials, builds, uploads, submission, and approval outside Code Factory.",
        "candidate": candidate,
        "candidate_source": candidate_source.relative_to(workspace).as_posix(),
        "candidate_source_sha256": hashlib.sha256(
            candidate_source.read_bytes()
        ).hexdigest(),
        "eas_config": {
            "path": source.relative_to(workspace).as_posix(),
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        },
        "profiles": {
            "build": build_name,
            "submit": submit_name,
            "asc_app_id": str(asc_app_id).strip()
            if not findings and asc_app_id is not None
            else None,
        },
        "findings": findings,
        "human_handoff": [
            "Run the reviewed EAS build profile from the developer's own authenticated environment.",
            "Inspect the completed build and candidate binding before choosing a submit action.",
            "Authorize any EAS submit or App Store Connect action separately; this receipt is not that authorization.",
        ],
        "authority": {
            **AUTHORITY,
            "credential_access": False,
            "eas_build_execute": False,
            "testflight_upload": False,
            "app_store_connect_write": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Local EAS configuration preflight only. It does not read environment variables or credential files, invoke EAS, create a build, upload to TestFlight, submit to App Review, inspect App Store Connect, or guarantee Apple approval.",
    }
    receipt = {**core, "receipt_sha256": _sha(core)}
    if out is not None:
        target = _local(workspace, Path(out), exists=False)
        if target.exists():
            raise RevenueForgeError(
                "APPFORGE_EAS_OUTPUT_EXISTS",
                "preflight receipt destination already exists",
            )
        _atomic_json(target, receipt)
        return {**receipt, "path": target.relative_to(workspace).as_posix()}
    return receipt


def _cloud_packet(commit, digest, platform, framework):
    """Only fixed vocabulary and hashes can cross the Codex task boundary."""
    if not (
        isinstance(commit, str)
        and re.fullmatch("[0-9a-f]{40}", commit)
        and isinstance(digest, str)
        and re.fullmatch("[0-9a-f]{64}", digest)
        and platform in ("ios", "android", "both")
        and framework in ("native", "expo", "flutter", "kmp")
    ):
        raise RevenueForgeError(
            "APPFORGE_CLOUD_INVALID", "Invalid mobile build identity"
        )
    targets = ("android", "ios") if platform == "both" else (platform,)
    return {
        "schema": "factory.appforge.codex-cloud.v1",
        "source_commit": commit,
        "candidate_sha256": digest,
        "framework": framework,
        "platform": platform,
        "tasks": {
            target: (
                "Use the reviewed Android debug build and unit tests. Return the APK digest and test report."
                if target == "android"
                else "Use an unsigned simulator build and tests on macOS with Xcode. Return the build and test reports."
            )
            for target in targets
        },
    }


def _cloud_checkout(root, commit, local_input):
    try:
        head, _ = resolve_source_commit(root, None, local_input=local_input)
    except RevenueForgeError:
        raise RevenueForgeError(
            "APPFORGE_CLOUD_DIRTY",
            "Use a clean checkout with local evidence outside Git inventory.",
        ) from None
    if head != commit:
        raise RevenueForgeError(
            "APPFORGE_CLOUD_DRIFT",
            "Check out the exact candidate commit before continuing.",
        )


def _cloud_requirements(packet):
    common = {"flutter": ["flutter"], "expo": ["node"], "kmp": ["java"]}.get(
        packet["framework"], []
    )
    missing = {}
    for target in packet["tasks"]:
        tools = ["java", "adb"] if target == "android" else ["xcodebuild", "xcrun"]
        absent = [
            tool for tool in dict.fromkeys(common + tools) if not shutil.which(tool)
        ]
        if target == "ios" and sys.platform != "darwin":
            absent.append("macOS")
        if absent:
            missing[target] = absent
    return missing


def _cloud_preflight(root, path, expected):
    """Reconstruct the whole task before trusting any field from the handoff."""
    source = _local(root, path)
    data = _artifact_json(source, "APPFORGE_CLOUD", MAX_BYTES)
    if not isinstance(data, dict) or not expected or _sha(data) != expected:
        raise RevenueForgeError(
            "APPFORGE_CLOUD_DRIFT", "Check the original handoff digest"
        )
    packet = _cloud_packet(
        data.get("source_commit"),
        data.get("candidate_sha256"),
        data.get("platform"),
        data.get("framework"),
    )
    if packet != data:
        raise RevenueForgeError(
            "APPFORGE_CLOUD_INVALID", "Unexpected cloud task content"
        )
    _cloud_checkout(root, packet["source_commit"], source)
    missing = _cloud_requirements(packet)
    return {
        "ok": not missing,
        "marker": "APPFORGE_CLOUD_TOOLS_MISSING"
        if missing
        else "APPFORGE_CLOUD_PREFLIGHT_OK",
        "handoff_sha256": expected,
        "missing": missing,
        "ready": [target for target in packet["tasks"] if target not in missing],
        "authority": {**AUTHORITY, "native_build": False, "cloud_dispatch": False},
        "next_action": "Route missing targets to a compatible runner."
        if missing
        else "Run the reviewed build and tests. Preflight alone supplies no build evidence.",
    }


def codex_cloud_handoff(root, args):
    """Create a portable task locally or check it in a selected cloud checkout."""
    if args.verify:
        if args.out or not args.sha256:
            raise RevenueForgeError(
                "APPFORGE_CLOUD_INVALID", "Verification needs --sha256 and no --out"
            )
        return _cloud_preflight(root, Path(args.verify), args.sha256)
    if not args.out or args.sha256:
        raise RevenueForgeError(
            "APPFORGE_CLOUD_INVALID", "Preparation needs --out and no --sha256"
        )
    data, source, digest = _candidate_snapshot(root, Path(args.candidate))
    workflow = data.get("mobile_workflow")
    if not isinstance(workflow, dict):
        raise RevenueForgeError(
            "APPFORGE_CLOUD_INVALID",
            "Run appforge init with --platform and --framework",
        )
    packet = _cloud_packet(
        data["candidate"]["source_commit"],
        digest,
        workflow.get("platform"),
        workflow.get("framework"),
    )
    _cloud_checkout(root, packet["source_commit"], source)
    target = _local(root, Path(args.out), exists=False)
    _atomic_json(target, packet, exclusive=True)
    identity = _sha(packet)
    return {
        "marker": "APPFORGE_CLOUD_HANDOFF_PREPARED",
        "handoff_sha256": identity,
        "path": target.relative_to(root).as_posix(),
        "authority": {**AUTHORITY, "native_build": False, "cloud_dispatch": False},
        "next_action": (
            f"Select the repository in Codex Cloud at {packet['source_commit']}. "
            "Copy only the handoff JSON to .factory/appforge/cloud.json in the clean checkout. "
            "Run factory appforge cloud --verify .factory/appforge/cloud.json "
            f"--sha256 {identity} --json before building. "
            "Use the repository's reviewed commands for ready targets. Report missing tools, "
            "test results and artifact hashes. Do not sign, submit, deploy or access credentials."
        ),
    }


def _return_error(message: str) -> RevenueForgeError:
    return RevenueForgeError("APPFORGE_PROVIDER_RESULT_BLOCKED", message)


def _provider_ref(root: Path, ref: object, schema: str) -> dict:
    from .appforge_mobile_evidence import _read_pinned_report

    if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
        raise _return_error("provide an artifact path and reviewed SHA-256")
    if not isinstance(ref["path"], str):
        raise _return_error("provide a workspace-relative artifact path")
    return _read_pinned_report(root, ref["path"], ref["sha256"], schema)


def _native_preflight(value: dict, marker: str) -> None:
    core = {key: item for key, item in value.items() if key != "receipt_sha256"}
    if (
        value.get("ok") is not True
        or value.get("marker") != marker
        or value.get("receipt_sha256") != _sha(core)
    ):
        raise _return_error("the pinned preflight did not pass integrity and readiness")


def _eas_return_identity(root: Path, preflight: dict) -> dict:
    _native_preflight(preflight, "APPFORGE_EAS_PREFLIGHT_READY")
    config = preflight["eas_config"]
    profiles = preflight["profiles"]
    current = verify_eas_preflight(
        root,
        Path(preflight["candidate_source"]),
        Path(config["path"]),
        profiles["build"],
        profiles["submit"],
    )
    if current["receipt_sha256"] != preflight["receipt_sha256"]:
        raise _return_error("EAS configuration, profile or candidate changed")
    return profiles


def _codemagic_return_identity(root: Path, preflight: dict, verified: dict) -> dict:
    import yaml

    from .appforge_mobile_evidence import _tool_artifact

    if set(preflight) != {"schema", "candidate", "config", "workflow"}:
        raise _return_error("Codemagic preflight must name its config and workflow")
    workflow = _text(preflight["workflow"], "Codemagic workflow")
    config = _tool_artifact(root, preflight["config"], MAX_BYTES, verified)
    if config.name != "codemagic.yaml":
        raise _return_error("Codemagic preflight must bind codemagic.yaml")
    # This file is already pinned by byte digest. Parse those same bounded bytes
    # before using its workflow names, and keep provider config out of the result.
    with config.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if hashlib.sha256(raw).hexdigest() != preflight["config"]["sha256"]:
        raise _return_error("Codemagic configuration changed during verification")
    try:
        document = read_yaml(raw)
    except (yaml.YAMLError, RecursionError) as exc:
        raise _return_error("Codemagic configuration is invalid YAML") from exc
    workflows = document.get("workflows") if isinstance(document, dict) else None
    if not isinstance(workflows, dict) or not isinstance(workflows.get(workflow), dict):
        raise _return_error(
            "reviewed Codemagic workflow is absent from the configuration"
        )
    return {"workflow": workflow}


def _validate_return_wrapper(
    result: dict, candidate: dict, key: str, anchor: dict
) -> None:
    required = {
        "schema",
        "candidate",
        "provider",
        "platform",
        "status",
        "run_id",
        "preflight_sha256",
        "identity",
        "binary",
        "artifacts",
    }
    provider, platform = key.split(":")
    if (
        set(result) != required
        or result["candidate"] != candidate
        or result["provider"] != provider
        or result["platform"] != platform
        or result["status"] != "completed"
        or result["preflight_sha256"] != anchor["sha256"]
    ):
        raise _return_error(
            "completed result must match the exact preflight and candidate"
        )
    run_id = result["run_id"]
    if (
        not isinstance(run_id, str)
        or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}", run_id) is None
    ):
        raise _return_error("provider run id must be a plain identifier")


def _build_artifact_digests(root: Path, items: object, verified: dict) -> dict:
    from .appforge_mobile_evidence import _MAX_TOOL_BYTES, _tool_artifact

    if not isinstance(items, dict) or not 1 <= len(items) <= len(_ARTIFACT_ROLES):
        raise _return_error("artifact roles must include a completed build report")
    if "build_report" not in items or set(items) - _ARTIFACT_ROLES:
        raise _return_error("use the fixed mobile CI artifact roles")
    for ref in items.values():
        _tool_artifact(root, ref, _MAX_TOOL_BYTES, verified)
    return {role: ref["sha256"] for role, ref in sorted(items.items())}


def _fastlane_media_receipt(root: Path, preflight: dict, result: dict) -> dict:
    from .appforge_fastlane_capture import create_fastlane_capture_contract
    from .appforge_store_media import (
        CONTRACT_SCHEMA,
        EVIDENCE_SCHEMA,
        verify_store_media,
    )

    _native_preflight(preflight, "APPFORGE_FASTLANE_CAPTURE_READY")
    if result["identity"] != {"capture_mode": preflight["capture_mode"]}:
        raise _return_error("Fastlane result uses another capture mode")
    sources = preflight["sources"]
    args = ("candidate", "surface_matrix", "storefront_story", "capture_contract")
    current = create_fastlane_capture_contract(
        root, *(Path(sources[key]["path"]) for key in args), None
    )
    if current["receipt_sha256"] != preflight["receipt_sha256"]:
        raise _return_error(
            "Fastlane capture inputs differ from the reviewed preflight"
        )
    artifacts = result["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != {
        "media_contract",
        "media_evidence",
    }:
        raise _return_error("provide the Store Media contract and reviewed evidence")
    contract, evidence = artifacts["media_contract"], artifacts["media_evidence"]
    _provider_ref(root, contract, CONTRACT_SCHEMA)
    _provider_ref(root, evidence, EVIDENCE_SCHEMA)
    media = verify_store_media(
        root, Path(contract["path"]), Path(evidence["path"]), None
    )
    expected = {(row["set_id"], row["capture_id"]) for row in preflight["captures"]}
    actual = {
        (set_id, row["id"])
        for set_id, media_set in media["media_sets"].items()
        for row in media_set["captures"]
    }
    if (
        not media["ok"]
        or media["candidate"] != result["candidate"]
        or media["contract_sha256"] != contract["sha256"]
        or media["evidence_sha256"] != evidence["sha256"]
        or not expected
        or expected != actual
    ):
        raise _return_error("Store Media must verify the exact Fastlane scene set")
    return {"store_media_receipt": media["receipt_sha256"]}


def _return_artifacts(
    root: Path, key: str, preflight: dict, result: dict, verified: dict
) -> dict:
    if key.startswith("fastlane:"):
        return _fastlane_media_receipt(root, preflight, result)
    identity = (
        _eas_return_identity(root, preflight)
        if key.startswith("eas:")
        else _codemagic_return_identity(root, preflight, verified)
    )
    if result["identity"] != identity:
        raise _return_error(
            "completed build used a different reviewed profile or workflow"
        )
    return _build_artifact_digests(root, result["artifacts"], verified)


def verify_provider_return(
    root: Path,
    candidate: dict,
    key: str,
    anchor: dict,
    returned: dict,
    *,
    verified: dict,
    binaries: dict,
) -> dict:
    """Replay a completed export against a separately pinned preflight and binary."""
    from .appforge_mobile_evidence import _MAX_BINARY_BYTES, _tool_artifact

    preflight = _provider_ref(root, anchor, PROVIDER_PREFLIGHTS[key])
    result = _provider_ref(root, returned, PROVIDER_RETURN_SCHEMA)
    _validate_return_wrapper(result, candidate, key, anchor)
    if preflight.get("candidate") != candidate:
        raise _return_error("preflight references a different release candidate")
    platform = result["platform"]
    binary = result["binary"]
    if not isinstance(binary, dict) or binary.get("sha256") != binaries.get(platform):
        raise _return_error("exported binary differs from the mobile evidence binary")
    _tool_artifact(root, binary, _MAX_BINARY_BYTES, verified)
    artifacts = _return_artifacts(root, key, preflight, result, verified)
    return {
        "provider": key,
        "state": "BOUND",
        "preflight_sha256": anchor["sha256"],
        "result_sha256": returned["sha256"],
        "binary_sha256": binary["sha256"],
        "run_sha256": _sha(result["run_id"]),
        "artifacts": artifacts,
    }


def _export_inputs(value: dict, candidate: dict) -> dict:
    from .appforge_mobile_evidence import _digest

    key = f"{value.get('provider')}:{value.get('platform')}"
    if key not in PROVIDER_PREFLIGHTS:
        raise _return_error("select a supported export provider and platform")
    digest = _digest(value.get("preflight_sha256"), "reviewed preflight SHA-256")
    _validate_return_wrapper(value, candidate, key, {"sha256": digest})
    identity = value["identity"]
    if (
        not isinstance(identity, dict)
        or identity.keys() != _PROVIDER_IDENTITY_FIELDS[value["provider"]]
    ):
        raise _return_error("include the observed build profile or capture identity")
    if any(
        not isinstance(item, str)
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,119}", item)
        for item in identity.values()
    ):
        raise _return_error("export identity values must be plain identifiers")
    return {**value, "schema": PROVIDER_RETURN_SCHEMA}


def _export_paths(root: Path, value: dict) -> dict:
    from .appforge_mobile_evidence import (
        _MAX_BINARY_BYTES,
        _MAX_TOOL_BYTES,
        _artifact_digest,
    )

    def bind(raw: object, byte_limit: int) -> dict:
        if not isinstance(raw, str):
            raise _return_error(
                "export artifact inputs must be workspace-relative file paths"
            )
        path = _local(root, Path(_text(raw, "export artifact path", limit=512)))
        digest, size = _artifact_digest(path, byte_limit)
        if size == 0:
            raise _return_error("export artifact is empty")
        return {"path": path.relative_to(root).as_posix(), "sha256": digest}

    artifacts = value["artifacts"]
    if not isinstance(artifacts, dict):
        raise _return_error("name the exported evidence by artifact role")
    roles = artifacts.keys()
    if value["provider"] == "fastlane":
        if roles != _MEDIA_ROLES:
            raise _return_error("include both the Store Media contract and evidence")
    elif "build_report" not in roles or roles - _ARTIFACT_ROLES:
        raise _return_error("include a build report and supported evidence roles")
    return {
        **value,
        "binary": bind(value["binary"], _MAX_BINARY_BYTES),
        "artifacts": {
            role: bind(file, _MAX_TOOL_BYTES)
            for role, file in sorted(artifacts.items())
        },
    }


def pack_provider_return(
    root: Path, plan_path: Path, candidate_path: Path, out: Path
) -> dict:
    """Hash completed CI artifacts and write the export referenced by Mobile Evidence."""
    from .appforge_mobile_evidence import _artifact_digest

    workspace = root.resolve()
    candidate, _ = _read_candidate(workspace, candidate_path)
    source = _local(workspace, plan_path)
    value = _artifact_json(
        source,
        "APPFORGE_PROVIDER_EXPORT",
        MAX_BYTES,
        schema=PROVIDER_EXPORT_PLAN_SCHEMA,
    )
    exported = _export_paths(workspace, _export_inputs(value, candidate))
    destination = _local(workspace, out, exists=False)
    try:
        _atomic_json(
            destination, exported, ensure_ascii=True, durable=True, exclusive=True
        )
    except AtomicOutputExistsError as exc:
        raise RevenueForgeError(
            "APPFORGE_ASSURANCE_OUTPUT_EXISTS",
            f"{destination.name} is immutable or is being published; choose a new path",
        ) from exc
    digest, _ = _artifact_digest(destination, MAX_BYTES)
    relative = destination.relative_to(workspace).as_posix()
    return {
        "marker": "APPFORGE_PROVIDER_EXPORT_WRITTEN",
        "ok": True,
        "path": relative,
        "provider": f"{exported['provider']}:{exported['platform']}",
        "reference": {"path": relative, "sha256": digest},
        "next_action": "Add the reference to provider_results, then run Mobile Evidence.",
    }


def appforge_eas_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Read hash-valid local EAS preflight receipts without changing release state."""
    workspace = Path(root).resolve()
    current: list[dict[str, Any]] = []
    invalid: list[str] = []
    for path in receipts_by_age(
        receipt_paths(workspace, "*eas-preflight*.json", inventory)
    )[-100:]:
        try:
            value = read_receipt(workspace, path)
            supplied = value.pop("receipt_sha256", None)
            if (
                value.get("schema") == RECEIPT_SCHEMA
                and isinstance(supplied, str)
                and _sha(value) == supplied
            ):
                current.append(
                    {
                        "path": path.relative_to(workspace).as_posix(),
                        "marker": value.get("marker"),
                        "ok": value.get("ok"),
                        "candidate": value.get("candidate"),
                        "profiles": value.get("profiles"),
                        "receipt_sha256": supplied,
                    }
                )
            else:
                invalid.append(path.relative_to(workspace).as_posix())
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):
            invalid.append(path.relative_to(workspace).as_posix())
    return {
        "schema": "factory.appforge.eas-preflight-projection.v1",
        "marker": "APPFORGE_EAS_PREFLIGHT_READ_ONLY",
        "current_count": len(current),
        "invalid_count": len(invalid),
        "latest": current[-1] if current else None,
        "invalid": invalid,
        "authority": {
            **AUTHORITY,
            "credential_access": False,
            "eas_build_execute": False,
            "testflight_upload": False,
            "app_store_connect_write": False,
            "app_review_submit": False,
            "apple_approval_claim": False,
        },
        "claim_boundary": "Hash-verified local EAS profile status only; not an EAS execution, TestFlight state, App Store Connect state, App Review submission, or Apple approval.",
    }
