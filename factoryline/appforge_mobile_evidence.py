"""Provider-neutral mobile evidence normalization and release-readiness gate.

This module accepts only hash-bound, workspace-local exports.  It deliberately
does not execute Xcode, Gradle, ADB, Fastlane, a device cloud, a telemetry
vendor, or either store console.  It turns their supplied evidence into one
candidate-bound receipt while preserving unobserved external state as a block
or an explicit ``not_attempted`` release stage.
"""

from __future__ import annotations

from .revenue_evidence import read_receipt, receipt_paths

from .contract import write_atomic_json

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from .appforge_evidence_kit import _candidate_input, _mobile_workflow
from .revenueforge import _artifact_local, _artifact_json
from .revenueforge import AUTHORITY, RevenueForgeError
from . import canonical_json_bytes as _canonical  # noqa: F401 - module encoder contract
from . import canonical_sha as _sha


CONTRACT_SCHEMA = "factory.appforge.mobile-evidence-contract.v1"
EVIDENCE_SCHEMA = "factory.appforge.mobile-evidence-input.v1"
TOOL_REPORT_SCHEMA = "factory.appforge.tool-report.v1"
PRIVACY_INVENTORY_SCHEMA = "factory.appforge.privacy-inventory.v1"
RECEIPT_SCHEMA = "factory.appforge.mobile-evidence-receipt.v1"
MAX_BYTES = 1_048_576
_MAX_TOOL_BYTES = 50 * MAX_BYTES
_MAX_BINARY_BYTES = 1024 * MAX_BYTES
_MAX_EVIDENCE_BYTES = 2300 * MAX_BYTES
PLATFORMS = frozenset({"ios", "android"})
TOOLS = frozenset(
    {
        "xcodebuild",
        "xctest",
        "android_gradle",
        "adb",
        "fastlane",
        "device_cloud",
        "crashlytics",
        "sentry",
        "metrickit",
        "android_vitals",
        "apk_analyzer",
        "espresso",
        "flutter_test",
        "mobsf",
        "xcode_cloud",
    }
)
CHECKS = frozenset(
    {
        "build",
        "tests",
        "snapshot",
        "device_frames",
        "layout",
        "contrast",
        "accessibility",
        "store_assets",
        "permissions",
        "privacy_manifest",
        "tracking_disclosure",
        "entitlements",
        "runtime_network",
        "listing_metadata",
        "design_system_conformance",
        "adaptive_layout",
        "r8_permissions",
        "play_metadata",
    }
)
RELEASE_STAGES = (
    "build",
    "signing",
    "upload",
    "processing",
    "tester_group",
    "tester_invitation",
    "review_submission",
    "store_decision",
)
STAGE_STATES = frozenset(
    {"not_attempted", "observed", "passed", "failed", "not_applicable"}
)
METRICS = ("crash_free_rate", "anr_rate", "hang_rate", "startup_ms")
PASS = "passed"
_MOBILE_OBLIGATIONS = {
    "mobile-permissions",
    "mobile-privacy",
    "mobile-tracking",
    "mobile-export",
    "mobile-deep-links",
    "mobile-offline",
}
_BUILD_TOOLS = {"xcodebuild", "android_gradle", "xcode_cloud"}
_VISUAL_TOOLS = {
    "adb",
    "fastlane",
    "device_cloud",
    "xcode_cloud",
    "espresso",
    "xctest",
    "flutter_test",
}
_INVENTORY_TOOLS = {"mobsf", "apk_analyzer", "xcodebuild", "android_gradle", "adb"}
_STORE_TOOLS = {"fastlane", "device_cloud", "xcode_cloud"}
_METRIC_TOOLS = {"crashlytics", "sentry", "metrickit", "android_vitals"}
_CLAIM_TOOLS = {
    **dict.fromkeys(("build",), _BUILD_TOOLS),
    **dict.fromkeys(("tests",), _BUILD_TOOLS | {"xctest", "espresso", "flutter_test"}),
    **dict.fromkeys(
        (
            "snapshot",
            "device_frames",
            "layout",
            "contrast",
            "accessibility",
            "adaptive_layout",
            "design_system_conformance",
        ),
        _VISUAL_TOOLS | _BUILD_TOOLS,
    ),
    **dict.fromkeys(
        (
            "permissions",
            "privacy_manifest",
            "tracking_disclosure",
            "entitlements",
            "runtime_network",
            "r8_permissions",
        ),
        _INVENTORY_TOOLS,
    ),
    **dict.fromkeys(
        ("store_assets", "listing_metadata", "play_metadata"), _STORE_TOOLS
    ),
}


def _file_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1_048_576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _text(value: object, field: str, *, limit: int = 512) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_INVALID",
            f"{field} must be a non-empty bounded string",
        )
    return value.strip()


def _digest(value: object, field: str) -> str:
    result = _text(value, field, limit=64).lower()
    if len(result) != 64 or any(
        character not in "0123456789abcdef" for character in result
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_INVALID", f"{field} must be a lowercase SHA-256"
        )
    return result


def _local(root: Path, path: Path, *, exists: bool = True) -> Path:
    return _artifact_local(Path(root), path, "APPFORGE_MOBILE_EVIDENCE", exists)


def _read(root: Path, path: Path, schema: str) -> tuple[dict[str, Any], Path]:
    source = _local(root, path)
    value = _artifact_json(
        source,
        "APPFORGE_MOBILE_EVIDENCE",
        MAX_BYTES,
        schema=schema,
        invalid_message="input must be valid UTF-8 JSON",
    )
    return value, source


def _atomic(path: Path, payload: dict[str, Any]) -> None:
    write_atomic_json(path, payload, durable=True)


def _validate_contract_identity(
    value: dict[str, Any], candidate: dict[str, str]
) -> None:
    fields = {
        "schema",
        "candidate",
        "platforms",
        "user_design_input_sha256",
        "required_checks",
        "production_thresholds",
    }
    if value.get("candidate_reports_required") is True:
        fields.add("candidate_reports_required")
        if value.get("release_workflow_required") is True:
            fields.add("release_workflow_required")
        if "provider_preflights" in value:
            fields.add("provider_preflights")
    if set(value) != fields or value.get("candidate") != candidate:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_CONTRACT_INVALID",
            "contract must have exact fields and bind the exact candidate",
        )


def _contract_platforms(value: dict[str, Any]) -> list[str]:
    platforms = value.get("platforms")
    if (
        not isinstance(platforms, list)
        or not platforms
        or len(platforms) != len(set(platforms))
        or set(platforms) - PLATFORMS
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_CONTRACT_INVALID",
            "platforms must be a unique non-empty ios/android list",
        )
    return sorted(platforms)


def _validate_required_checks(value: dict[str, Any]) -> None:
    required = value.get("required_checks")
    if (
        not isinstance(required, dict)
        or set(required) != CHECKS
        or any(required.get(key) is not True for key in CHECKS)
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_CONTRACT_INVALID",
            "every named mobile proof check must be explicitly required",
        )


def _numeric_thresholds(thresholds: dict[str, Any]) -> dict[str, float]:
    numeric: dict[str, float] = {}
    for key, raw in thresholds.items():
        if (
            isinstance(raw, bool)
            or not isinstance(raw, (int, float))
            or not math.isfinite(float(raw))
        ):
            raise RevenueForgeError(
                "APPFORGE_MOBILE_EVIDENCE_CONTRACT_INVALID", f"{key} must be numeric"
            )
        numeric[key] = float(raw)
    return numeric


def _contract_thresholds(value: dict[str, Any]) -> dict[str, float]:
    thresholds = value.get("production_thresholds")
    if not isinstance(thresholds, dict) or set(thresholds) != {
        "crash_free_rate_min",
        "anr_rate_max",
        "hang_rate_max",
        "startup_ms_max",
    }:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_CONTRACT_INVALID",
            "production thresholds must use the fixed metric fields",
        )
    numeric = _numeric_thresholds(thresholds)
    if not 0 <= numeric["crash_free_rate_min"] <= 100 or any(
        numeric[key] < 0 for key in ("anr_rate_max", "hang_rate_max", "startup_ms_max")
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_CONTRACT_INVALID",
            "production thresholds contain an invalid range",
        )
    return numeric


def _contract(value: dict[str, Any], candidate: dict[str, str]) -> dict[str, Any]:
    _validate_contract_identity(value, candidate)
    platforms = _contract_platforms(value)
    _validate_required_checks(value)
    numeric = _contract_thresholds(value)
    return {
        "candidate": candidate,
        "platforms": platforms,
        "user_design_input_sha256": _digest(
            value["user_design_input_sha256"], "user_design_input_sha256"
        ),
        "required_checks": sorted(CHECKS),
        "production_thresholds": numeric,
        "candidate_reports_required": value.get("candidate_reports_required") is True,
        "release_workflow_required": value.get("release_workflow_required") is True,
        "provider_preflights": _provider_preflights(
            value["provider_preflights"], platforms
        )
        if "provider_preflights" in value
        else {},
    }


def _provider_preflights(value: object, platforms: list[str]) -> dict:
    from .appforge_eas import PROVIDER_PREFLIGHTS

    if (
        not isinstance(value, dict)
        or not value
        or set(value) - set(PROVIDER_PREFLIGHTS)
        or any(key.split(":")[1] not in platforms for key in value)
    ):
        raise RevenueForgeError(
            "APPFORGE_PROVIDER_RESULT_BLOCKED",
            "configure a supported CI provider for each named platform",
        )
    return value


def _candidate_workflow(value: dict, contract: dict) -> None:
    settings = _mobile_workflow(None, None, value.get("mobile_workflow"))
    if not settings:
        return
    platform = settings["mobile_workflow"]["platform"]
    expected = ["android", "ios"] if platform == "both" else [platform]
    if contract["platforms"] != expected or not contract["release_workflow_required"]:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_WORKFLOW_UNBOUND",
            "the selected mobile workflow requires its declared platforms, strict reports, intent and device proof",
        )


def _report_source(
    root: Path, item: dict[str, Any], index: int, *, max_bytes: int
) -> tuple[str, Path, str]:
    tool = _text(item["tool"], f"reports[{index}].tool", limit=64)
    if tool not in TOOLS:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_TOOL_REJECTED", "tool is unsupported"
        )
    path = _local(
        root, Path(_text(item["source_path"], f"reports[{index}].source_path"))
    )
    supplied = _digest(item["source_sha256"], f"reports[{index}].source_sha256")
    if _artifact_digest(path, max_bytes)[0] != supplied:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_SOURCE_STALE",
            "source report does not match its supplied digest",
        )
    return tool, path, supplied


def _report_platforms(value: object) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or len(value) != len(set(value))
        or set(value) - PLATFORMS
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_REPORT_INVALID",
            "report platforms are invalid",
        )
    return sorted(value)


def _report_checks(value: object) -> dict[str, str]:
    if (
        not isinstance(value, dict)
        or set(value) - CHECKS
        or any(
            status not in {PASS, "failed", "not_observed", "not_applicable"}
            for status in value.values()
        )
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_REPORT_INVALID", "report checks are invalid"
        )
    return dict(sorted(value.items()))


def _report_stages(value: object) -> dict[str, str]:
    if (
        not isinstance(value, dict)
        or set(value) != set(RELEASE_STAGES)
        or any(status not in STAGE_STATES for status in value.values())
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_REPORT_INVALID", "release stages are invalid"
        )
    return {key: value[key] for key in RELEASE_STAGES}


def _report_signals(value: object) -> dict[str, float]:
    if (
        not isinstance(value, dict)
        or set(value) - set(METRICS)
        or any(
            isinstance(signal, bool)
            or not isinstance(signal, (int, float))
            or not math.isfinite(float(signal))
            for signal in value.values()
        )
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_REPORT_INVALID",
            "production signals are invalid",
        )
    return {key: float(signal) for key, signal in sorted(value.items())}


def _normalize_report(
    root: Path, item: dict[str, Any], index: int, *, max_bytes: int
) -> dict[str, Any]:
    tool, path, supplied = _report_source(root, item, index, max_bytes=max_bytes)
    return {
        "tool": tool,
        "source_path": path.relative_to(root).as_posix(),
        "source_sha256": supplied,
        "platforms": _report_platforms(item["platforms"]),
        "checks": _report_checks(item["checks"]),
        "release_stages": _report_stages(item["release_stages"]),
        "production_signals": _report_signals(item["production_signals"]),
    }


def _artifact_digest(path: Path, limit: int) -> tuple[str, int]:
    """Hash without allocating artifact-sized memory or overrunning the budget."""
    digest = hashlib.sha256()
    count = 0
    try:
        if path.stat().st_size > limit:
            raise RevenueForgeError(
                "APPFORGE_TOOL_ARTIFACT_LIMIT", "artifact exceeded its read budget"
            )
        with path.open("rb") as handle:
            while chunk := handle.read(min(MAX_BYTES, limit - count + 1)):
                count += len(chunk)
                if count > limit:
                    raise RevenueForgeError(
                        "APPFORGE_TOOL_ARTIFACT_LIMIT",
                        "artifact exceeded its read budget",
                    )
                digest.update(chunk)
    except OSError as exc:
        raise RevenueForgeError(
            "APPFORGE_TOOL_ARTIFACT_STALE", "artifact cannot be read"
        ) from exc
    return digest.hexdigest(), count


def _tool_artifact(
    root: Path, ref: object, limit: int, verified: dict[Path, tuple[str, int]]
) -> Path:
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
        raise RevenueForgeError(
            "APPFORGE_TOOL_ARTIFACT_INVALID", "artifact must bind a path and SHA-256"
        )
    path = _local(root, Path(_text(ref["path"], "tool artifact path")))
    expected = _digest(ref["sha256"], "tool artifact SHA-256")
    if path not in verified:
        budget = _MAX_EVIDENCE_BYTES - sum(size for _, size in verified.values())
        verified[path] = _artifact_digest(path, min(limit, budget))
    actual, size = verified[path]
    if actual != expected or not 0 < size <= limit:
        raise RevenueForgeError(
            "APPFORGE_TOOL_ARTIFACT_STALE", "artifact bytes or size do not match"
        )
    return path


def _candidate_tool_report(
    root: Path, row: dict, candidate: dict[str, str], verified: dict, binaries: dict
) -> dict[str, Any]:
    value = _read_pinned_report(
        root, row["source_path"], row["source_sha256"], TOOL_REPORT_SCHEMA
    )
    claims = {
        key: item
        for key, item in row.items()
        if key not in {"source_path", "source_sha256"}
    }
    expected = {"schema", "candidate", "binary", "artifact", "claims"}
    if (
        set(value) != expected
        or value["candidate"] != candidate
        or value["claims"] != claims
    ):
        raise RevenueForgeError(
            "APPFORGE_TOOL_REPORT_UNBOUND",
            "producer report must name this candidate and the exact claims",
        )
    _check_producer_scope(row)
    formats = {"ios": {".ipa"}, "android": {".apk", ".aab"}}
    platform = row["platforms"][0]
    if len(row["platforms"]) != 1 or not isinstance(value["binary"], dict):
        raise RevenueForgeError(
            "APPFORGE_TOOL_REPORT_UNBOUND",
            "producer report must bind a binary for one platform",
        )
    digest = _digest(value["binary"].get("sha256"), "binary SHA-256")
    if platform in binaries and binaries[platform] != digest:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_BINARY_CONFLICT",
            f"{platform} reports must identify the same binary",
        )
    binary = _tool_artifact(root, value["binary"], _MAX_BINARY_BYTES, verified)
    if binary.suffix.lower() not in formats[platform]:
        raise RevenueForgeError(
            "APPFORGE_TOOL_REPORT_UNBOUND",
            "binary type does not match the report platform",
        )
    _tool_artifact(root, value["artifact"], _MAX_TOOL_BYTES, verified)
    binaries[platform] = digest
    return {
        **row,
        "artifact_binding": "VERIFIED_ARTIFACT_BINDING",
        "binary_sha256": digest,
    }


def _read_pinned_report(root: Path, path: str | Path, digest: str, schema: str) -> dict:
    from .runtime_audit_process import bounded_file_sha256

    try:
        actual, raw = bounded_file_sha256(
            _local(root, Path(path)), MAX_BYTES, include_bytes=True
        )
        result = json.loads(raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise RevenueForgeError(
            "APPFORGE_TOOL_REPORT_INVALID", "expected bounded JSON report bytes"
        ) from exc
    if (
        actual != _digest(digest, "report SHA-256")
        or not isinstance(result, dict)
        or result.get("schema") != schema
    ):
        raise RevenueForgeError(
            "APPFORGE_TOOL_REPORT_UNBOUND", "report schema or reviewed bytes differ"
        )
    return result


def _check_producer_scope(row: dict) -> None:
    tool = row["tool"]
    allowed_platform = {
        "metrickit": ["ios"],
        "xctest": ["ios"],
        "android_vitals": ["android"],
        "espresso": ["android"],
        "adb": ["android"],
        "apk_analyzer": ["android"],
    }
    if (
        tool in allowed_platform
        and allowed_platform[tool] != row["platforms"]
        or any(tool not in _CLAIM_TOOLS[check] for check in row["checks"])
        or row["production_signals"]
        and tool not in _METRIC_TOOLS
    ):
        raise RevenueForgeError(
            "APPFORGE_TOOL_CLAIM_SCOPE",
            "producer scope does not cover the declared claims",
        )
    for stage, state in row["release_stages"].items():
        capable = (
            _BUILD_TOOLS | _STORE_TOOLS
            if stage in {"build", "signing"}
            else _STORE_TOOLS
        )
        if state not in {"not_attempted", "not_applicable"} and tool not in capable:
            raise RevenueForgeError(
                "APPFORGE_TOOL_CLAIM_SCOPE",
                "producer scope does not cover the declared release stage",
            )


def _privacy_inventory(
    root: Path,
    ref: object,
    candidate: dict[str, str],
    platform: str,
    role: str,
    binary_sha: str | None,
    verified: dict,
) -> dict[str, set[str]]:
    source = _tool_artifact(root, ref, MAX_BYTES, verified)
    value = _read_pinned_report(root, source, ref["sha256"], PRIVACY_INVENTORY_SCHEMA)
    if (
        set(value)
        != {
            "schema",
            "candidate",
            "platform",
            "role",
            "inventory",
            "artifacts",
            "binary_sha256",
        }
        or (value["candidate"], value["platform"], value["role"])
        != (candidate, platform, role)
        or binary_sha is None
        or _digest(value["binary_sha256"], "privacy binary SHA-256") != binary_sha
    ):
        raise RevenueForgeError(
            "APPFORGE_PRIVACY_INVENTORY_UNBOUND",
            "privacy evidence must bind this candidate, platform and role",
        )
    artifacts = value["artifacts"]
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= 12:
        raise RevenueForgeError(
            "APPFORGE_PRIVACY_INVENTORY_UNBOUND",
            "inventory needs 1-12 backing artifacts",
        )
    for artifact in artifacts:
        _tool_artifact(root, artifact, _MAX_TOOL_BYTES, verified)
    inventory = value["inventory"]
    if not isinstance(inventory, dict) or set(inventory) != {
        "sdks",
        "network_hosts",
        "consent_purposes",
    }:
        raise RevenueForgeError(
            "APPFORGE_PRIVACY_INVENTORY_INVALID", "use fixed privacy dimensions"
        )
    return {key: _privacy_values(values) for key, values in inventory.items()}


def _privacy_values(values: object) -> set[str]:
    if not isinstance(values, list) or len(values) > 200:
        raise RevenueForgeError(
            "APPFORGE_PRIVACY_INVENTORY_INVALID",
            "inventory dimensions permit at most 200 values",
        )
    return {_text(value, "privacy inventory value", limit=200) for value in values}


def _privacy_findings(
    contract: dict, value: object, root: Path, verified: dict, binaries: dict
) -> list[dict[str, str]]:
    if not isinstance(value, dict) or set(value) != set(contract["platforms"]):
        return [
            {
                "code": "APPFORGE_PRIVACY_INVENTORY_MISSING",
                "detail": "supply declared and observed inventory for every platform",
            }
        ]
    findings = []
    for platform, pair in sorted(value.items()):
        if not isinstance(pair, dict) or set(pair) != {"declared", "observed"}:
            raise RevenueForgeError(
                "APPFORGE_PRIVACY_INVENTORY_UNBOUND",
                "both inventory roles are required",
            )
        declared, observed = (
            _privacy_inventory(
                root,
                pair[role],
                contract["candidate"],
                platform,
                role,
                binaries.get(platform),
                verified,
            )
            for role in ("declared", "observed")
        )
        for dimension, expected in declared.items():
            if observed[dimension] != expected:
                findings.append(
                    {
                        "code": "APPFORGE_PRIVACY_INVENTORY_MISMATCH",
                        "detail": f"{platform}:{dimension} has {len(observed[dimension] - expected)} undeclared and {len(expected - observed[dimension])} unobserved entries",
                    }
                )
    return findings


def _report(
    root: Path,
    item: object,
    contract: dict[str, Any],
    index: int,
    verified: dict,
    binaries: dict,
) -> tuple[dict[str, Any] | None, list[dict[str, str]]]:
    findings: list[dict[str, str]] = []
    fields = {
        "tool",
        "source_path",
        "source_sha256",
        "platforms",
        "checks",
        "release_stages",
        "production_signals",
    }
    if not isinstance(item, dict) or set(item) != fields:
        return None, [
            {
                "code": "APPFORGE_MOBILE_EVIDENCE_REPORT_INVALID",
                "detail": f"reports[{index}] must have exact fields",
            }
        ]
    try:
        strict = contract["candidate_reports_required"]
        report = _normalize_report(
            root, item, index, max_bytes=MAX_BYTES if strict else _MAX_TOOL_BYTES
        )
        if strict:
            report = _candidate_tool_report(
                root, report, contract["candidate"], verified, binaries
            )
        return report, findings
    except RevenueForgeError as exc:
        findings.append({"code": exc.code, "detail": str(exc)})
        return None, findings


def _required_evidence(platforms: list[str]) -> dict[str, set[str]]:
    gates = {
        "visual_truth": {
            "snapshot",
            "device_frames",
            "layout",
            "contrast",
            "accessibility",
            "store_assets",
        },
        "privacy_store_consistency": {
            "permissions",
            "privacy_manifest",
            "tracking_disclosure",
            "entitlements",
            "runtime_network",
            "listing_metadata",
        },
        "design_system_conformance": {"design_system_conformance"},
    }
    if "ios" in platforms:
        gates["ios_native"] = {"build", "tests", "accessibility"}
    if "android" in platforms:
        gates["android_parity"] = {
            "build",
            "tests",
            "adaptive_layout",
            "accessibility",
            "r8_permissions",
            "play_metadata",
        }
    return gates


def _provider_findings(
    root: Path, contract: dict, evidence: dict, verified: dict, binaries: dict
) -> tuple[list[dict], list[dict]]:
    from .appforge_eas import verify_provider_return

    preflights = contract["provider_preflights"]
    if not preflights:
        return [], []
    returned = evidence.get("provider_results")
    code = "APPFORGE_PROVIDER_RESULT_BLOCKED"
    if not isinstance(returned, dict) or returned.keys() != preflights.keys():
        return [], [
            {"code": code, "detail": "export a result for every pinned CI preflight"}
        ]
    results, findings = [], []
    for key, anchor in sorted(preflights.items()):
        try:
            results.append(
                verify_provider_return(
                    root,
                    contract["candidate"],
                    key,
                    anchor,
                    returned[key],
                    verified=verified,
                    binaries=binaries,
                )
            )
        except (
            RevenueForgeError,
            OSError,
            TypeError,
            ValueError,
            KeyError,
            AttributeError,
        ):
            findings.append(
                {
                    "code": code,
                    "detail": f"{key} export is invalid, stale or differs from its reviewed preflight",
                }
            )
    return results, findings


def _mobile_evidence_fields(contract: dict) -> set[str]:
    fields = {"schema", "candidate", "contract_sha256", "reports"}
    if contract["candidate_reports_required"]:
        fields.add("privacy")
    if contract["release_workflow_required"]:
        fields.update(("mobile_spec", "device_proofs"))
    return fields


def _validate_reports(
    contract: dict[str, Any], evidence: dict[str, Any], root: Path
) -> tuple[list[dict], list[dict], list[dict]]:
    findings: list[dict[str, str]] = []
    fields = _mobile_evidence_fields(contract)
    if contract["provider_preflights"] and "provider_results" in evidence:
        fields.add("provider_results")
    if set(evidence) != fields or evidence.get("candidate") != contract["candidate"]:
        return (
            [],
            [],
            [
                {
                    "code": "APPFORGE_MOBILE_EVIDENCE_BINDING_INVALID",
                    "detail": "evidence must bind the exact candidate and fixed fields",
                }
            ],
        )
    supplied = _digest(evidence.get("contract_sha256"), "evidence.contract_sha256")
    if supplied != contract["contract_sha256"]:
        findings.append(
            {
                "code": "APPFORGE_MOBILE_EVIDENCE_CONTRACT_MISMATCH",
                "detail": "evidence names a different mobile evidence contract",
            }
        )
    raw_reports = evidence.get("reports")
    if not isinstance(raw_reports, list) or not raw_reports or len(raw_reports) > 32:
        return (
            [],
            [],
            findings
            + [
                {
                    "code": "APPFORGE_MOBILE_EVIDENCE_REPORTS_MISSING",
                    "detail": "evidence must contain 1-32 source-bound reports",
                }
            ],
        )
    reports: list[dict[str, Any]] = []
    verified: dict[Path, tuple[str, int]] = {}
    binaries: dict[str, str] = {}
    for index, item in enumerate(raw_reports):
        report, errors = _report(root, item, contract, index, verified, binaries)
        findings.extend(errors)
        if report:
            reports.append(report)
    if contract["candidate_reports_required"]:
        findings.extend(
            _candidate_evidence_findings(
                contract, evidence["privacy"], root, verified, binaries
            )
        )
    if contract["release_workflow_required"]:
        findings.extend(
            _mobile_workflow_findings(root, contract, evidence, verified, binaries)
        )
    returned, provider_issues = _provider_findings(
        root, contract, evidence, verified, binaries
    )
    return reports, findings + provider_issues, returned


def _verify_mobile_spec(
    root: Path, ref: object, contract: dict, verified: dict
) -> None:
    from .specforge_promotion import _spec_findings, _validate_spec

    source = _tool_artifact(root, ref, MAX_BYTES, verified)
    spec, _ = _read(root, source, "factory.specline.delivery-packet.v1")
    _validate_spec(spec)
    if _spec_findings(spec):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_SPEC_UNAPPROVED",
            "approve the complete mobile SpecLine packet",
        )
    _text(spec["approval"].get("approved_by"), "mobile spec approver", limit=150)
    intent = spec["intent"]
    ids = [row["id"] for row in spec["obligations"]]
    if (
        intent.get("candidate") != contract["candidate"]
        or intent.get("platforms") != contract["platforms"]
        or intent.get("user_design_input_sha256")
        != contract["user_design_input_sha256"]
        or not all(isinstance(name, str) for name in ids)
        or not _MOBILE_OBLIGATIONS <= set(ids)
        or len(ids) != len(set(ids))
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_SPEC_UNBOUND",
            "mobile spec lacks the candidate or required obligations",
        )


def _verify_mobile_device_proof(
    root: Path,
    ref: object,
    platform: str,
    candidate: dict,
    binary: str | None,
    verified: dict,
) -> None:
    from .appforge_device_reality import verify_device_first_proof

    source = _tool_artifact(root, ref, MAX_BYTES, verified)
    proof = verify_device_first_proof(root, source, expected_sha256=ref["sha256"])
    if (
        not proof["ok"]
        or proof["candidate"] != candidate
        or proof["platform"] != platform
        or proof["runs"][0]["binary_sha256"] != binary
        or not {"screenshot", "accessibility_tree"} <= set(proof["oracles"])
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_DEVICE_PROOF_BLOCKED",
            f"{platform} needs a matching CAUGHT proof with visual and accessibility evidence",
        )


def _mobile_workflow_findings(
    root: Path, contract: dict, evidence: dict, verified: dict, binaries: dict
) -> list[dict[str, str]]:
    findings = []
    try:
        _verify_mobile_spec(root, evidence["mobile_spec"], contract, verified)
    except RevenueForgeError as exc:
        findings.append({"code": exc.code, "detail": str(exc)})
    proofs = evidence["device_proofs"]
    if not isinstance(proofs, dict) or set(proofs) != set(contract["platforms"]):
        return [
            *findings,
            {
                "code": "APPFORGE_MOBILE_DEVICE_PROOF_MISSING",
                "detail": "each platform needs imported device proof",
            },
        ]
    for platform, ref in sorted(proofs.items()):
        try:
            _verify_mobile_device_proof(
                root,
                ref,
                platform,
                contract["candidate"],
                binaries.get(platform),
                verified,
            )
        except RevenueForgeError as exc:
            findings.append({"code": exc.code, "detail": str(exc)})
    return findings


def _candidate_evidence_findings(
    contract: dict, privacy: object, root: Path, verified: dict, binaries: dict
) -> list[dict[str, str]]:
    findings = []
    for platform in contract["platforms"]:
        if platform not in binaries:
            findings.append(
                {
                    "code": "APPFORGE_MOBILE_BINARY_CONFLICT",
                    "detail": f"{platform} needs one candidate binary digest",
                }
            )
    try:
        findings.extend(_privacy_findings(contract, privacy, root, verified, binaries))
    except RevenueForgeError as exc:
        findings.append({"code": exc.code, "detail": str(exc)})
    return findings


def _platform_checks(
    reports: list[dict[str, Any]], platform: str
) -> dict[str, set[str]]:
    """Return every observed status for each check on one declared platform."""
    observed: dict[str, set[str]] = {}
    for report in reports:
        if platform not in report["platforms"]:
            continue
        for check, status in report["checks"].items():
            observed.setdefault(check, set()).add(status)
    return observed


def _platform_gate_findings(
    platform: str, observed: dict[str, set[str]]
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for check, statuses in sorted(observed.items()):
        if "failed" in statuses:
            findings.append(
                {
                    "code": "APPFORGE_MOBILE_EVIDENCE_CHECK_FAILED",
                    "detail": f"{platform}:{check} has failed evidence",
                }
            )
        if PASS in statuses and "failed" in statuses:
            findings.append(
                {
                    "code": "APPFORGE_MOBILE_EVIDENCE_CHECK_CONFLICT",
                    "detail": f"{platform}:{check} has conflicting passed and failed evidence",
                }
            )
    for gate, required in _required_evidence([platform]).items():
        missing = sorted(
            check for check in required if PASS not in observed.get(check, set())
        )
        if missing:
            findings.append(
                {
                    "code": "APPFORGE_MOBILE_EVIDENCE_GATE_INCOMPLETE",
                    "detail": f"{platform}:{gate} lacks passed evidence for: {', '.join(missing)}",
                }
            )
    return findings


def _tool_findings(
    platform: str, reports: list[dict[str, Any]]
) -> list[dict[str, str]]:
    tools = {report["tool"] for report in reports if platform in report["platforms"]}
    findings: list[dict[str, str]] = []
    requirements = (
        (
            platform == "ios" and not tools & {"xcodebuild", "xctest"},
            "APPFORGE_MOBILE_EVIDENCE_IOS_TOOL_MISSING",
            "iOS readiness needs an xcodebuild or XCTest source report",
        ),
        (
            platform == "android" and not tools & {"android_gradle", "adb"},
            "APPFORGE_MOBILE_EVIDENCE_ANDROID_TOOL_MISSING",
            "Android readiness needs an Android Gradle or ADB source report",
        ),
        (
            not tools & {"fastlane", "device_cloud"},
            "APPFORGE_MOBILE_EVIDENCE_VISUAL_TRANSPORT_MISSING",
            f"{platform} visual truth needs a Fastlane or device-cloud source report",
        ),
    )
    for missing, code, detail in requirements:
        if missing:
            findings.append({"code": code, "detail": detail})
    return findings


def _stage_findings(
    platform: str, reports: list[dict[str, Any]]
) -> list[dict[str, str]]:
    observed: dict[str, set[str]] = {stage: set() for stage in RELEASE_STAGES}
    for report in reports:
        if platform in report["platforms"]:
            for stage, status in report["release_stages"].items():
                observed[stage].add(status)
    findings: list[dict[str, str]] = []
    for stage in ("build", "signing"):
        statuses = observed[stage]
        if PASS not in statuses or "failed" in statuses:
            findings.append(
                {
                    "code": "APPFORGE_MOBILE_EVIDENCE_RELEASE_CHAIN_INCOMPLETE",
                    "detail": f"{platform} release stage {stage} is absent, not passed, or failed",
                }
            )
    for stage, statuses in observed.items():
        if "failed" in statuses:
            findings.append(
                {
                    "code": "APPFORGE_MOBILE_EVIDENCE_RELEASE_CHAIN_FAILED",
                    "detail": f"{platform} release stage {stage} is failed",
                }
            )
    return findings


def _production_signals(
    reports: list[dict[str, Any]],
) -> dict[str, dict[str, list[float]]]:
    platforms = {platform for report in reports for platform in report["platforms"]}
    signals = {platform: {metric: [] for metric in METRICS} for platform in platforms}
    for report in reports:
        for platform in report["platforms"]:
            if platform in signals:
                for metric, value in report["production_signals"].items():
                    signals[platform][metric].append(value)
    return signals


def _production_findings(
    contract: dict[str, Any], reports: list[dict[str, Any]]
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    signals_by_platform = _production_signals(reports)
    thresholds = contract["production_thresholds"]
    comparisons = {
        "crash_free_rate": (min, thresholds["crash_free_rate_min"], "below"),
        "anr_rate": (max, thresholds["anr_rate_max"], "above"),
        "hang_rate": (max, thresholds["hang_rate_max"], "above"),
        "startup_ms": (max, thresholds["startup_ms_max"], "above"),
    }
    for platform in contract["platforms"]:
        for metric, (aggregate, limit, direction) in comparisons.items():
            values = signals_by_platform.get(platform, {}).get(metric, [])
            if not values:
                findings.append(
                    {
                        "code": "APPFORGE_MOBILE_EVIDENCE_PRODUCTION_SIGNAL_MISSING",
                        "detail": f"{platform} production signal {metric} is missing",
                    }
                )
            elif _signal_regressed(aggregate(values), limit, direction):
                findings.append(
                    {
                        "code": "APPFORGE_MOBILE_EVIDENCE_PRODUCTION_REGRESSION",
                        "detail": f"{platform} production signal {metric} is {direction} its sealed threshold",
                    }
                )
    return findings


def _signal_regressed(value: float, limit: float, direction: str) -> bool:
    if direction == "below":
        return value < limit
    return value > limit


def _findings(
    contract: dict[str, Any], reports: list[dict[str, Any]]
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for platform in contract["platforms"]:
        observed = _platform_checks(reports, platform)
        findings.extend(_platform_gate_findings(platform, observed))
        findings.extend(_tool_findings(platform, reports))
        findings.extend(_stage_findings(platform, reports))
    findings.extend(_production_findings(contract, reports))
    return findings


def verify_mobile_evidence(
    root: Path,
    candidate_path: Path,
    contract_path: Path,
    evidence_path: Path,
    out_path: Path,
) -> dict[str, Any]:
    """Normalize source-bound mobile evidence into one deterministic readiness receipt."""
    workspace = Path(root).resolve()
    candidate_input, candidate_source = _candidate_input(workspace, candidate_path)
    candidate = candidate_input["candidate"]
    raw_contract, contract_source = _read(workspace, contract_path, CONTRACT_SCHEMA)
    contract = _contract(raw_contract, candidate)
    _candidate_workflow(candidate_input, contract)
    contract["contract_sha256"] = _file_sha(contract_source)
    evidence, evidence_source = _read(workspace, evidence_path, EVIDENCE_SCHEMA)
    reports, findings, returned = _validate_reports(contract, evidence, workspace)
    findings.extend(_findings(contract, reports))
    findings.sort(key=lambda item: (item["code"], item["detail"]))
    core: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "marker": "APPFORGE_MOBILE_EVIDENCE_READY"
        if not findings
        else "APPFORGE_MOBILE_EVIDENCE_BLOCKED",
        "ok": not findings,
        "action_summary": "Normalize hash-bound iOS and Android tool reports into one candidate-bound mobile evidence receipt covering visual truth, privacy-to-store consistency, release-chain state, design conformance, production signals, and Android parity without executing a tool or accessing a provider.",
        "candidate": candidate,
        "candidate_source": {
            "path": candidate_source.relative_to(workspace).as_posix(),
            "sha256": _file_sha(candidate_source),
        },
        "contract": {
            "path": contract_source.relative_to(workspace).as_posix(),
            "sha256": contract["contract_sha256"],
            "platforms": contract["platforms"],
            "user_design_input_sha256": contract["user_design_input_sha256"],
            "production_thresholds": contract["production_thresholds"],
        },
        "evidence_source": {
            "path": evidence_source.relative_to(workspace).as_posix(),
            "sha256": _file_sha(evidence_source),
        },
        "reports": reports,
        **({"provider_returns": returned} if contract["provider_preflights"] else {}),
        "findings": findings,
        "release_chain_states": {
            stage: sorted({report["release_stages"][stage] for report in reports})
            for stage in RELEASE_STAGES
        },
        "authority": {
            **AUTHORITY,
            "execution": False,
            "device_access": False,
            "provider_access": False,
            "store_write": False,
            "app_review_submit": False,
            "approval_claim": False,
        },
        "claim_boundary": "Local structural and hash validation only. Report contents remain supplied evidence; this receipt does not execute Xcode, XCTest, Gradle, ADB, Fastlane, a device cloud, Crashlytics, Sentry, MetricKit, Android Vitals, App Store Connect, or Play Console, and it does not prove runtime behavior, external state, submission, policy certification, or store approval.",
    }
    result = {**core, "receipt_sha256": _sha(core)}
    destination = _local(workspace, out_path, exists=False)
    if destination.exists():
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_OUTPUT_EXISTS",
            "output receipt is immutable; choose a new path",
        )
    _atomic(destination, result)
    return {**result, "path": destination.relative_to(workspace).as_posix()}


def _read_mobile_receipt(workspace: Path, receipt_path: Path) -> dict[str, Any]:
    source = _local(workspace, receipt_path)
    if source.stat().st_size > MAX_BYTES:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_RECEIPT_INVALID", "receipt exceeds 1 MiB"
        )
    value = json.loads(source.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict) or value.get("schema") != RECEIPT_SCHEMA:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_RECEIPT_INVALID", "receipt schema is invalid"
        )
    return value


def _receipt_digest(value: dict[str, Any]) -> str:
    supplied = value.get("receipt_sha256")
    payload = {key: item for key, item in value.items() if key != "receipt_sha256"}
    if (
        not isinstance(supplied, str)
        or len(supplied) != 64
        or _sha(payload) != supplied
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_RECEIPT_INVALID", "receipt digest is invalid"
        )
    return supplied


def _require_ready_receipt(value: dict[str, Any]) -> None:
    if (
        value.get("marker") != "APPFORGE_MOBILE_EVIDENCE_READY"
        or value.get("ok") is not True
    ):
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_NOT_READY",
            "receipt is not a ready mobile-evidence result",
        )


def _source_binding(info: object, label: str) -> tuple[Path, str]:
    detail = f"{label} source binding is missing"
    if (
        not isinstance(info, dict)
        or not isinstance(info.get("path"), str)
        or not isinstance(info.get("sha256"), str)
    ):
        raise RevenueForgeError("APPFORGE_MOBILE_EVIDENCE_RECEIPT_INVALID", detail)
    return Path(info["path"]), info["sha256"]


def _bound_candidate(workspace: Path, info: object, expected: object) -> dict[str, Any]:
    path, digest = _source_binding(info, "candidate")
    value, source = _candidate_input(workspace, path)
    if value["candidate"] != expected or _file_sha(source) != digest:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_RECEIPT_STALE", "candidate source changed"
        )
    return value


def _bound_contract(
    workspace: Path, info: object, candidate: dict[str, str]
) -> dict[str, Any]:
    path, digest = _source_binding(info, "contract")
    raw, source = _read(workspace, path, CONTRACT_SCHEMA)
    if _file_sha(source) != digest:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_RECEIPT_STALE", "mobile contract changed"
        )
    contract = _contract(raw, candidate)
    contract["contract_sha256"] = _file_sha(source)
    return contract


def _bound_evidence(workspace: Path, info: object) -> tuple[dict[str, Any], Path]:
    path, digest = _source_binding(info, "evidence")
    evidence, source = _read(workspace, path, EVIDENCE_SCHEMA)
    if _file_sha(source) != digest:
        raise RevenueForgeError(
            "APPFORGE_MOBILE_EVIDENCE_RECEIPT_STALE", "evidence input changed"
        )
    return evidence, source


def _mobile_receipt_success(supplied: str, candidate: dict[str, str]) -> dict[str, Any]:
    return {
        "ok": True,
        "marker": "APPFORGE_MOBILE_EVIDENCE_READY",
        "receipt_sha256": supplied,
        "candidate": candidate,
    }


def _mobile_receipt_review(exc: Exception) -> dict[str, Any]:
    return {
        "ok": False,
        "marker": "APPFORGE_MOBILE_EVIDENCE_REVIEW_REQUIRED",
        "reason": str(exc)[:240],
    }


def _rank_mobile_receipts(
    workspace: Path,
    inventory: tuple[Path, ...] | None,
) -> tuple[list[tuple[int, Path]], bool, list[str]]:
    candidates = list(receipt_paths(workspace, "*mobile-evidence*.json", inventory))
    truncated = len(candidates) > 1_000
    ranked: list[tuple[int, Path]] = []
    invalid: list[str] = []
    for path in candidates[:1_000]:
        try:
            ranked.append((path.stat().st_mtime_ns, path))
        except OSError:
            invalid.append(path.relative_to(workspace).as_posix())
    return ranked, truncated, invalid


def _project_mobile_receipt(workspace: Path, path: Path) -> dict[str, Any] | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError("mobile evidence receipt exceeds 1 MiB")
        value = read_receipt(workspace, path)
        verified = verify_mobile_evidence_receipt(workspace, path)
        if not verified.get("ok"):
            return None
        return {
            "path": path.relative_to(workspace).as_posix(),
            "marker": value.get("marker"),
            "ok": value.get("ok"),
            "candidate": value.get("candidate"),
            "receipt_sha256": value.get("receipt_sha256"),
            "finding_count": len(value.get("findings", [])),
            "provider_returns": [
                {"provider": item["provider"], "state": item["state"]}
                for item in verified.get("provider_returns", [])
            ],
        }
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
        RevenueForgeError,
    ):
        return None


def _projection_marker(truncated: bool, invalid: list[str]) -> str:
    if truncated or invalid:
        return "APPFORGE_MOBILE_EVIDENCE_REVIEW_REQUIRED"
    return "APPFORGE_MOBILE_EVIDENCE_READ_ONLY"


def verify_mobile_evidence_receipt(root: Path, receipt_path: Path) -> dict[str, Any]:
    """Replay a mobile receipt against its candidate, contract, and sources.

    A self-hash alone only proves that a JSON blob was edited consistently.  A
    release projection must also prove that the referenced inputs still exist,
    still hash to the values recorded at capture time, and still produce the
    same findings when the deterministic validators are rerun.
    """
    workspace = Path(root).resolve()
    try:
        value = _read_mobile_receipt(workspace, receipt_path)
        supplied = _receipt_digest(value)
        _require_ready_receipt(value)
        candidate_input = _bound_candidate(
            workspace, value.get("candidate_source"), value.get("candidate")
        )
        candidate = candidate_input["candidate"]
        contract = _bound_contract(workspace, value.get("contract"), candidate)
        _candidate_workflow(candidate_input, contract)
        evidence, _source = _bound_evidence(workspace, value.get("evidence_source"))
        reports, findings, returned = _validate_reports(contract, evidence, workspace)
        findings.extend(_findings(contract, reports))
        findings.sort(key=lambda item: (item["code"], item["detail"]))
        if (
            findings
            or reports != value.get("reports")
            or returned != value.get("provider_returns", [])
        ):
            raise RevenueForgeError(
                "APPFORGE_MOBILE_EVIDENCE_RECEIPT_STALE",
                "replayed evidence differs from the sealed receipt",
            )
        return {
            **_mobile_receipt_success(supplied, candidate),
            "release_workflow_required": contract["release_workflow_required"],
            **({"provider_returns": returned} if returned else {}),
        }
    except (
        RevenueForgeError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        return _mobile_receipt_review(exc)


def mobile_evidence_projection(
    root: Path, *, inventory: tuple[Path, ...] | None = None
) -> dict[str, Any]:
    """Read valid mobile evidence receipts without invoking tools or providers."""
    workspace = Path(root).resolve()
    current: list[dict[str, Any]] = []
    ranked, truncated, invalid = _rank_mobile_receipts(workspace, inventory)
    # Recheck only the newest candidate. Replaying historical receipts would
    # repeatedly hash prior release binaries on every status refresh.
    for _mtime, path in sorted(ranked, key=lambda item: (item[0], item[1].as_posix()))[
        -1:
    ]:
        projected = _project_mobile_receipt(workspace, path)
        if projected is None:
            invalid.append(path.relative_to(workspace).as_posix())
        else:
            current.append(projected)
    if truncated:
        invalid.append(".factory/appforge/<scan-truncated>")
    # Any malformed/newer stale receipt invalidates the aggregate view; do not
    # surface an older READY value that could be mistaken for current state.
    latest = current[-1] if current and not invalid and not truncated else None
    marker = _projection_marker(truncated, invalid)
    return {
        "schema": "factory.appforge.mobile-evidence-projection.v1",
        "marker": marker,
        "current_count": len(current),
        "invalid_count": len(invalid),
        "truncated": truncated,
        "latest": latest,
        "invalid": invalid,
        "authority": {
            **AUTHORITY,
            "execution": False,
            "device_access": False,
            "provider_access": False,
            "store_write": False,
            "app_review_submit": False,
            "approval_claim": False,
        },
        "claim_boundary": "Read-only local mobile evidence status; not tool execution, a device test, a provider-state readback, submission, or approval.",
    }
