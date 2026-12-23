"""Strict, provider-neutral validation for the Full-Stack UX Harness SSAT.

The repository's checked-in ``specs/ssat/full-stack-ux-harness-v1.ssat.yaml`` predates the
mobile evidence contract.  This adapter accepts that established SSAT shape and
the explicit ``code-factory.io/v1alpha1`` shape from the public integration
blueprint, then emits one canonical, hash-bound receipt.  It validates contract
structure only; it never executes Xcode, Gradle, Fastlane, a device cloud, or a
store provider.
"""

from __future__ import annotations


from collections import Counter
import json
import os
from pathlib import Path, PureWindowsPath
import re
import tempfile
from typing import Any

import yaml
from . import utc_iso as _now
from . import canonical_json_bytes as _canonical  # noqa: F401 - module encoder contract
from . import canonical_or_bytes_sha as _sha
from . import CodedMessageError
from . import load_plain_yaml


SPEC_SCHEMA = "factory.full-stack-ux-harness.spec.v1"
RECEIPT_SCHEMA = "factory.full-stack-ux-harness.spec-receipt.v1"
DIRECT_API_VERSION = "code-factory.io/v1alpha1"
DIRECT_KIND = "FullStackUXHarness"
LEGACY_FEATURE = "full-stack-ux-harness-v1"
MAX_BYTES = 1_048_576
MAX_ITEMS = 64
SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")

MOBILE_CATEGORIES = (
    "visual_media",
    "privacy_to_listing",
    "release_chain",
    "design_system",
    "production_signal",
    "android_parity",
)

MOBILE_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    "visual_media": (
        "snapshot",
        "device_frames",
        "layout",
        "contrast",
        "accessibility",
        "store_assets",
    ),
    "privacy_to_listing": (
        "permissions",
        "privacy_manifest",
        "tracking_disclosure",
        "entitlements",
        "runtime_network",
        "listing_metadata",
    ),
    "release_chain": (
        "build",
        "signing",
        "upload",
        "processing",
        "tester_group",
        "tester_invitation",
        "review_submission",
        "store_decision",
    ),
    "design_system": (
        "design_system_conformance",
        "hierarchy_rules",
        "user_design_input",
    ),
    "production_signal": ("crash_free_rate", "anr_rate", "hang_rate", "startup_ms"),
    "android_parity": (
        "build",
        "tests",
        "adaptive_layout",
        "accessibility",
        "r8_permissions",
        "play_metadata",
    ),
}

LEGACY_REQUIREMENTS = frozenset(
    {
        "REQ_HARNESS_CLOSED_SET",
        "REQ_HARNESS_PROVENANCE",
        "REQ_HARNESS_HUMAN_BOUNDARY",
        "REQ_HARNESS_ROUTING",
    }
)


_YAML_SPECIAL_KEYS = {"tag:yaml.org,2002:merge", "tag:yaml.org,2002:value"}
_YAML_SEQUENCE = "tag:yaml.org,2002:seq"
# PyYAML raises these, not YAMLError, for a scalar that does not fit its tag.
_YAML_VALUE_ERRORS = (
    ArithmeticError,
    AttributeError,
    LookupError,
    RecursionError,
    TypeError,
    ValueError,
)
MAX_YAML_DEPTH = 100


class FullStackUXSpecError(CodedMessageError):
    """Stable fail-closed error for an unavailable or unsafe SSAT source."""


def _compose_yaml(raw):
    if yaml.__with_libyaml__:
        return yaml.compose(raw, Loader=yaml.CSafeLoader)
    return yaml.compose(raw, Loader=yaml.SafeLoader)


def load_unique_yaml(raw: str | bytes) -> Any:
    """Read plain YAML, refusing repeated keys, merges, cycles and special collections."""
    try:
        _require_bounded_depth(_yaml_events(raw))
        node = _compose_yaml(raw)
        _refuse_special_keys(node)
        value = load_plain_yaml(raw)
        _require_unique_keys(node, value, set(), set())
    except (yaml.YAMLError, FullStackUXSpecError):
        raise
    except _YAML_VALUE_ERRORS as exc:
        raise yaml.YAMLError("YAML value does not match its tag") from exc
    return value


def _yaml_events(raw):
    if yaml.__with_libyaml__:
        return yaml.parse(raw, Loader=yaml.CSafeLoader)
    return yaml.parse(raw, Loader=yaml.SafeLoader)


def _require_bounded_depth(events) -> None:
    """Refuse nesting that could exhaust the stack of the recursive YAML reader."""
    depth = 0
    for event in events:
        if isinstance(event, yaml.CollectionStartEvent):
            depth += 1
        elif isinstance(event, yaml.CollectionEndEvent):
            depth -= 1
        if depth > MAX_YAML_DEPTH:
            raise yaml.YAMLError("YAML is nested too deeply")


def _refuse_special_keys(root) -> None:
    """Refuse merges before loading, which would expand nested ones exponentially."""
    pending, seen = [root], set()
    while pending:
        node = pending.pop()
        if id(node) in seen or not isinstance(node, yaml.CollectionNode):
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            pending.extend(node.value)
            continue
        for key, child in node.value:
            if key.tag in _YAML_SPECIAL_KEYS:
                raise yaml.YAMLError("YAML merge and value keys are not supported")
            pending.extend((key, child))


def _require_unique_keys(node, value, active: set[int], checked: set[int]) -> None:
    """Compare the parsed structure with the data; a repeated key loses an entry."""
    if node is None or isinstance(node, yaml.ScalarNode) or id(node) in checked:
        return
    if id(node) in active:
        raise yaml.YAMLError("recursive YAML is not supported")
    active.add(id(node))
    if isinstance(node, yaml.MappingNode) and isinstance(value, dict):
        children = _unique_children(node, value)
    elif isinstance(node, yaml.SequenceNode) and node.tag == _YAML_SEQUENCE:
        children = zip(node.value, value, strict=True)
    else:
        raise yaml.YAMLError("unsupported YAML collection")
    for child, item in children:
        _require_unique_keys(child, item, active, checked)
    active.remove(id(node))
    checked.add(id(node))


def _unique_children(node, value):
    keys = [key for key, _ in node.value]
    if len(keys) != len(value):
        counts = Counter(str(key.value) for key in keys)
        repeated = next((name for name, n in counts.items() if n > 1), "same value")
        raise FullStackUXSpecError(
            "E_UX_SPEC_DUPLICATE_KEY", f"duplicate YAML key: {repeated}"
        )
    return zip((child for _, child in node.value), value.values(), strict=True)


def _text(value: object, field: str, *, limit: int = 512) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise FullStackUXSpecError(
            "E_UX_SPEC_FIELD_INVALID", f"{field} must be a non-empty bounded string"
        )
    return value.strip()


def _mapping(
    value: object, field: str, expected: set[str], *, optional: set[str] | None = None
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", f"{field} must be an object")
    optional = optional or set()
    missing = sorted(expected - set(value))
    unexpected = sorted(set(value) - expected - optional)
    if missing or unexpected:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA",
            f"{field} keys invalid; missing={missing}, unexpected={unexpected}",
        )
    return value


def _bool(value: object, field: str, *, default: bool | None = None) -> bool:
    if value is None and default is not None:
        return default
    if not isinstance(value, bool):
        raise FullStackUXSpecError(
            "E_UX_SPEC_FIELD_INVALID", f"{field} must be boolean"
        )
    return value


def _sha256(value: object, field: str) -> str:
    result = _text(value, field, limit=71)
    if not SHA256_RE.fullmatch(result):
        raise FullStackUXSpecError(
            "E_UX_SPEC_HASH_INVALID", f"{field} must be a SHA-256 digest"
        )
    return result.lower()


def _relative_path(root: Path, value: object, field: str) -> str:
    raw = _text(value, field, limit=512)
    relative = Path(raw)
    if relative.is_absolute() or PureWindowsPath(raw).drive or ".." in relative.parts:
        raise FullStackUXSpecError(
            "E_UX_SPEC_PATH_REJECTED", f"{field} must stay inside the workspace"
        )
    resolved = (root / relative).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise FullStackUXSpecError(
            "E_UX_SPEC_PATH_REJECTED", f"{field} escapes the workspace"
        ) from exc
    return relative.as_posix()


def _safe_source(root: Path, spec_path: Path) -> tuple[dict[str, Any], Path, bytes]:
    workspace = Path(root).resolve()
    source = spec_path if spec_path.is_absolute() else workspace / spec_path
    source = source.resolve()
    try:
        source.relative_to(workspace)
    except ValueError as exc:
        raise FullStackUXSpecError(
            "E_UX_SPEC_PATH_REJECTED", "specification must stay inside the workspace"
        ) from exc
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise FullStackUXSpecError(
            "E_UX_SPEC_INPUT_UNAVAILABLE",
            f"cannot read specification: {source.relative_to(workspace).as_posix()}",
        ) from exc
    if not data or len(data) > MAX_BYTES:
        raise FullStackUXSpecError(
            "E_UX_SPEC_INPUT_SIZE", f"specification must contain 1 to {MAX_BYTES} bytes"
        )
    try:
        value = load_unique_yaml(data.decode("utf-8-sig"))
    except FullStackUXSpecError:
        raise
    except (UnicodeError, yaml.YAMLError) as exc:
        raise FullStackUXSpecError(
            "E_UX_SPEC_YAML", "specification must be valid UTF-8 YAML"
        ) from exc
    if not isinstance(value, dict):
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", "specification must be a mapping"
        )
    return value, source, data


def _categories(*, source: str) -> list[dict[str, Any]]:
    return [
        {
            "category": category,
            "required_evidence": list(MOBILE_REQUIREMENTS[category]),
            "source": source,
        }
        for category in MOBILE_CATEGORIES
    ]


def _direct_normalize(
    root: Path, value: dict[str, Any], spec_name: str
) -> dict[str, Any]:
    metadata = _direct_metadata(value, spec_name)
    config = _mapping(
        value["harnessConfig"],
        "harnessConfig",
        {
            "visualMedia",
            "privacyToListing",
            "releaseChain",
            "designSystem",
            "productionSignal",
            "androidParity",
        },
    )
    visual_norm = _normalize_direct_visual(root, config)
    privacy_norm = _normalize_direct_privacy(config)
    release_norm = _normalize_direct_release(root, config)
    design_norm = _normalize_direct_design(config)
    signal_norm = _normalize_direct_signal(config)
    android_norm = _normalize_direct_android(config)
    triage = _normalize_direct_triage(value["triageRules"])
    return {
        "apiVersion": DIRECT_API_VERSION,
        "kind": DIRECT_KIND,
        "metadata": metadata,
        "harnessConfig": {
            "visualMedia": visual_norm,
            "privacyToListing": privacy_norm,
            "releaseChain": release_norm,
            "designSystem": design_norm,
            "productionSignal": signal_norm,
            "androidParity": android_norm,
        },
        "triageRules": triage,
        "mobileCategories": _categories(source="explicit_harness_config"),
    }


def _direct_metadata(value: dict[str, Any], spec_name: str) -> dict[str, str]:
    _mapping(
        value,
        "specification",
        {"apiVersion", "kind", "metadata", "harnessConfig", "triageRules"},
    )
    if (
        value.get("apiVersion") != DIRECT_API_VERSION
        or value.get("kind") != DIRECT_KIND
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA",
            f"apiVersion/kind must be {DIRECT_API_VERSION}/{DIRECT_KIND}",
        )
    metadata = _mapping(
        value["metadata"],
        "metadata",
        {"name", "targetAppId", "version"},
        optional={"specFile"},
    )
    name = _text(metadata.get("name"), "metadata.name", limit=128)
    target = _text(metadata.get("targetAppId"), "metadata.targetAppId", limit=256)
    version = _text(metadata.get("version"), "metadata.version", limit=64)
    spec_file = _text(
        metadata.get("specFile", spec_name), "metadata.specFile", limit=256
    )
    return {
        "name": name,
        "specFile": spec_file,
        "targetAppId": target,
        "version": version,
    }


def _normalize_direct_visual(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    visual = _mapping(
        config["visualMedia"],
        "harnessConfig.visualMedia",
        {"storyboardManifest", "screenshotPaths"},
        optional={"requireIpadMedia"},
    )
    screenshot_paths = visual.get("screenshotPaths")
    if (
        not isinstance(screenshot_paths, list)
        or not 1 <= len(screenshot_paths) <= MAX_ITEMS
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA",
            "harnessConfig.visualMedia.screenshotPaths must contain 1-64 paths",
        )
    visual_norm = {
        "storyboardManifest": _relative_path(
            root,
            visual.get("storyboardManifest"),
            "harnessConfig.visualMedia.storyboardManifest",
        ),
        "requireIpadMedia": _bool(
            visual.get("requireIpadMedia"),
            "harnessConfig.visualMedia.requireIpadMedia",
            default=True,
        ),
        "screenshotPaths": [
            _relative_path(root, path, "harnessConfig.visualMedia.screenshotPaths")
            for path in screenshot_paths
        ],
    }
    return visual_norm


def _normalize_direct_privacy(config: dict[str, Any]) -> dict[str, Any]:
    privacy = _mapping(
        config["privacyToListing"],
        "harnessConfig.privacyToListing",
        {"declaredPermissions", "appStorePrivacyLabelHash"},
    )
    permissions = privacy.get("declaredPermissions")
    if (
        not isinstance(permissions, list)
        or not 1 <= len(permissions) <= MAX_ITEMS
        or not all(isinstance(item, str) and item.strip() for item in permissions)
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", "declaredPermissions must contain 1-64 strings"
        )
    privacy_norm = {
        "declaredPermissions": sorted(set(item.strip() for item in permissions)),
        "appStorePrivacyLabelHash": _sha256(
            privacy.get("appStorePrivacyLabelHash"),
            "harnessConfig.privacyToListing.appStorePrivacyLabelHash",
        ),
    }
    return privacy_norm


def _normalize_direct_release(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    release = _mapping(
        config["releaseChain"],
        "harnessConfig.releaseChain",
        {"xcodeSigningVerified"},
        optional={"fastlaneReceiptPath", "easPreflightPassed"},
    )
    release_norm: dict[str, Any] = {
        "xcodeSigningVerified": _bool(
            release.get("xcodeSigningVerified"),
            "harnessConfig.releaseChain.xcodeSigningVerified",
        ),
        "easPreflightPassed": _bool(
            release.get("easPreflightPassed"),
            "harnessConfig.releaseChain.easPreflightPassed",
            default=False,
        ),
    }
    if release.get("fastlaneReceiptPath") is not None:
        release_norm["fastlaneReceiptPath"] = _relative_path(
            root,
            release["fastlaneReceiptPath"],
            "harnessConfig.releaseChain.fastlaneReceiptPath",
        )
    return release_norm


def _normalize_direct_design(config: dict[str, Any]) -> dict[str, Any]:
    design = _mapping(
        config["designSystem"],
        "harnessConfig.designSystem",
        {"designTokensHash", "hierarchyRulesVerified"},
    )
    design_norm = {
        "designTokensHash": _sha256(
            design.get("designTokensHash"),
            "harnessConfig.designSystem.designTokensHash",
        ),
        "hierarchyRulesVerified": _bool(
            design.get("hierarchyRulesVerified"),
            "harnessConfig.designSystem.hierarchyRulesVerified",
        ),
    }
    return design_norm


def _normalize_direct_signal(config: dict[str, Any]) -> dict[str, Any]:
    signal = _mapping(
        config["productionSignal"],
        "harnessConfig.productionSignal",
        {"telemetryProvider", "crashReportingVerified"},
    )
    signal_norm = {
        "telemetryProvider": _text(
            signal.get("telemetryProvider"),
            "harnessConfig.productionSignal.telemetryProvider",
            limit=128,
        ),
        "crashReportingVerified": _bool(
            signal.get("crashReportingVerified"),
            "harnessConfig.productionSignal.crashReportingVerified",
        ),
    }
    return signal_norm


def _normalize_direct_android(config: dict[str, Any]) -> dict[str, Any]:
    android = _mapping(
        config["androidParity"],
        "harnessConfig.androidParity",
        {"gradleBuildVariant", "adbDeviceLogsHash"},
    )
    android_norm = {
        "gradleBuildVariant": _text(
            android.get("gradleBuildVariant"),
            "harnessConfig.androidParity.gradleBuildVariant",
            limit=128,
        ),
        "adbDeviceLogsHash": _sha256(
            android.get("adbDeviceLogsHash"),
            "harnessConfig.androidParity.adbDeviceLogsHash",
        ),
    }
    return android_norm


def _normalize_direct_triage(raw_triage: Any) -> list[dict[str, str]]:
    if not isinstance(raw_triage, list) or not 1 <= len(raw_triage) <= MAX_ITEMS:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", "triageRules must contain 1-64 rules"
        )
    triage: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_triage):
        row = _mapping(
            item,
            f"triageRules[{index}]",
            {"ruleId", "category", "severity", "failureMessage"},
        )
        rule_id = _text(row.get("ruleId"), f"triageRules[{index}].ruleId", limit=128)
        if rule_id in seen:
            raise FullStackUXSpecError(
                "E_UX_SPEC_SCHEMA", f"duplicate triage rule: {rule_id}"
            )
        seen.add(rule_id)
        category = _text(
            row.get("category"), f"triageRules[{index}].category", limit=64
        )
        if category not in MOBILE_CATEGORIES:
            raise FullStackUXSpecError(
                "E_UX_SPEC_SCHEMA", f"triageRules[{index}].category is unsupported"
            )
        severity = _text(
            row.get("severity"), f"triageRules[{index}].severity", limit=16
        )
        if severity not in {"BLOCKER", "WARNING", "INFO"}:
            raise FullStackUXSpecError(
                "E_UX_SPEC_SCHEMA", f"triageRules[{index}].severity is unsupported"
            )
        triage.append(
            {
                "ruleId": rule_id,
                "category": category,
                "severity": severity,
                "failureMessage": _text(
                    row.get("failureMessage"),
                    f"triageRules[{index}].failureMessage",
                    limit=512,
                ),
            }
        )
    return sorted(triage, key=lambda item: item["ruleId"])


def _legacy_normalize(value: dict[str, Any], spec_name: str) -> dict[str, Any]:
    _mapping(
        value,
        "legacy SSAT",
        {"feature", "version", "intent", "requirements", "gates"},
        optional={"name", "language", "modules", "dependencies"},
    )
    architecture = _legacy_architecture(value)
    if value.get("feature") != LEGACY_FEATURE:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", f"feature must be {LEGACY_FEATURE}"
        )
    version = _text(value.get("version"), "version", limit=32)
    _text(value.get("intent"), "intent", limit=2048)
    normalized_requirements = _normalized_legacy_requirements(value.get("requirements"))
    normalized_gates = _normalized_legacy_gates(value.get("gates"))
    return {
        "apiVersion": DIRECT_API_VERSION,
        "kind": DIRECT_KIND,
        "metadata": {
            "name": LEGACY_FEATURE,
            "specFile": spec_name,
            "targetAppId": "not-declared",
            "version": version,
        },
        "legacy": {
            "feature": LEGACY_FEATURE,
            "intent": value["intent"].strip(),
            "requirements": normalized_requirements,
            "gates": normalized_gates,
            **({"architecture": architecture} if architecture else {}),
        },
        "mobileCategories": _categories(source="derived_from_legacy_harness"),
    }


def _legacy_architecture(value: dict[str, Any]) -> dict[str, Any]:
    """Validate optional Forge declarations without claiming executable coverage."""
    keys = {"name", "language", "modules", "dependencies"}
    if not keys.intersection(value):
        return {}
    if (
        not keys <= value.keys()
        or value["name"] != LEGACY_FEATURE
        or value["language"] != "python"
    ):
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "incomplete Forge declaration")
    modules = value["modules"]
    if not isinstance(modules, list) or len(modules) != 1:
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "one harness module required")
    module = _mapping(modules[0], "module", {"name", "path", "functions"})
    if (
        module["name"] != "full_stack_ux_harness"
        or module["path"] != "factoryline/full_stack_ux_harness.py"
    ):
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "unexpected harness module")
    functions = module["functions"]
    if not isinstance(functions, list) or not 1 <= len(functions) <= 16:
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "bounded functions required")
    names = [_legacy_function(function) for function in functions]
    if len(set(names)) != len(names):
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "duplicate function")
    dependencies = value["dependencies"]
    if not isinstance(dependencies, list) or len(dependencies) > 32:
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "bounded dependencies required")
    for edge in dependencies:
        edge = _mapping(edge, "dependency", {"from", "to"})
        if (
            edge["from"] != module["name"]
            or not _text(edge["to"], "dependency.to", limit=128)
            .replace(".", "_")
            .isidentifier()
        ):
            raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "invalid dependency")
    return {key: value[key] for key in sorted(keys)}


def _legacy_function(function: object) -> str:
    function = _mapping(function, "function", {"name", "args", "returns"})
    name = _text(function["name"], "function.name", limit=128)
    args = function["args"]
    if (
        not name.isidentifier()
        or not isinstance(args, list)
        or len(args) > 16
        or any(not isinstance(arg, str) or not arg.isidentifier() for arg in args)
    ):
        raise FullStackUXSpecError("E_UX_SPEC_SCHEMA", "invalid function signature")
    _text(function["returns"], "function.returns", limit=128)
    return name


def _normalized_legacy_requirements(raw_requirements: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_requirements, list) or len(raw_requirements) != len(
        LEGACY_REQUIREMENTS
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", "legacy SSAT must contain exactly four requirements"
        )
    normalized = []
    seen: set[str] = set()
    for index, item in enumerate(raw_requirements):
        normalized.append(_normalized_legacy_requirement(item, index, seen))
    if seen != LEGACY_REQUIREMENTS:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", "legacy SSAT is missing a closed requirement"
        )
    return sorted(normalized, key=lambda item: item["id"])


def _normalized_legacy_requirement(
    item: Any, index: int, seen: set[str]
) -> dict[str, Any]:
    row = _mapping(
        item, f"requirements[{index}]", {"id", "description", "invariant", "checks"}
    )
    identifier = _text(row.get("id"), f"requirements[{index}].id", limit=128)
    if identifier in seen or identifier not in LEGACY_REQUIREMENTS:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA",
            "legacy SSAT requirement identifiers must be unique and closed",
        )
    seen.add(identifier)
    checks = row.get("checks")
    if (
        not isinstance(checks, list)
        or not 1 <= len(checks) <= MAX_ITEMS
        or not all(isinstance(check, str) and check.strip() for check in checks)
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA",
            f"requirements[{index}].checks must be a string list",
        )
    return {
        "id": identifier,
        "description": _text(
            row.get("description"), f"requirements[{index}].description", limit=2048
        ),
        "invariant": _text(
            row.get("invariant"), f"requirements[{index}].invariant", limit=128
        ),
        "checks": sorted(set(check.strip() for check in checks)),
    }


def _normalized_legacy_gates(raw_gates: Any) -> list[dict[str, str]]:
    if not isinstance(raw_gates, list) or not 1 <= len(raw_gates) <= MAX_ITEMS:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", "gates must contain 1-64 entries"
        )
    normalized = [
        _normalized_legacy_gate(item, index) for index, item in enumerate(raw_gates)
    ]
    if {gate["type"] for gate in normalized} != {"test", "smoke"}:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", "legacy SSAT needs both test and smoke gates"
        )
    return sorted(normalized, key=lambda item: item["type"])


def _normalized_legacy_gate(item: Any, index: int) -> dict[str, str]:
    row = _mapping(item, f"gates[{index}]", {"type", "command"})
    gate_type = _text(row.get("type"), f"gates[{index}].type", limit=32)
    if gate_type not in {"test", "smoke"}:
        raise FullStackUXSpecError(
            "E_UX_SPEC_SCHEMA", f"gates[{index}].type must be test or smoke"
        )
    return {
        "type": gate_type,
        "command": _text(row.get("command"), f"gates[{index}].command", limit=512),
    }


def _normalize(root: Path, value: dict[str, Any], spec_name: str) -> dict[str, Any]:
    if value.get("apiVersion") is not None or value.get("kind") is not None:
        return _direct_normalize(root, value, spec_name)
    return _legacy_normalize(value, spec_name)


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _output_path(root: Path, out: Path | None, source: Path) -> Path:
    workspace = Path(root).resolve()
    destination = (
        out
        if out is not None
        else Path(".factory") / "quality-harness" / f"{source.stem}.spec-receipt.json"
    )
    destination = destination if destination.is_absolute() else workspace / destination
    destination = destination.resolve()
    try:
        destination.relative_to(workspace)
    except ValueError as exc:
        raise FullStackUXSpecError(
            "E_UX_SPEC_OUTPUT_PATH", "receipt must stay inside the workspace"
        ) from exc
    if destination == source:
        raise FullStackUXSpecError(
            "E_UX_SPEC_OUTPUT_PATH", "receipt destination must differ from source"
        )
    if destination.exists():
        raise FullStackUXSpecError(
            "E_UX_SPEC_OUTPUT_EXISTS",
            "spec receipt is immutable; choose a new output path",
        )
    return destination


def _core_from_receipt(value: dict[str, Any]) -> dict[str, Any]:
    return {
        key: item
        for key, item in value.items()
        if key not in {"receipt_sha256", "generated_at"}
    }


def validate_ux_harness_spec(
    root: Path, spec_path: Path, *, out: Path | None = None
) -> dict[str, Any]:
    """Validate one SSAT/YAML contract and write an immutable local receipt."""
    workspace = Path(root).resolve()
    raw, source, data = _safe_source(workspace, Path(spec_path))
    findings: list[dict[str, str]] = []
    normalized: dict[str, Any] | None = None
    try:
        normalized = _normalize(workspace, raw, source.name)
    except FullStackUXSpecError as exc:
        findings.append({"code": exc.code, "detail": exc.message})
    core = {
        "schema": RECEIPT_SCHEMA,
        "marker": "FULL_STACK_UX_HARNESS_SPEC_VALIDATED"
        if not findings
        else "FULL_STACK_UX_HARNESS_SPEC_BLOCKED",
        "ok": not findings,
        "action_summary": "Validate the Full-Stack UX Harness contract, reject ambiguous or unsafe YAML, and map six mobile evidence categories to one local receipt without executing tools or providers.",
        "source": {
            "path": source.relative_to(workspace).as_posix(),
            "sha256": _sha(data),
            "bytes": len(data),
        },
        "normalized_spec": normalized,
        "mobile_categories": normalized.get("mobileCategories", [])
        if normalized
        else [],
        "findings": findings,
        "authority": {
            "execution": False,
            "provider_access": False,
            "device_access": False,
            "source_modification": False,
            "approval": False,
            "deployment": False,
            "publication": False,
            "credential_access": False,
        },
        "claim_boundary": "Contract structure and source binding only. A validated SSAT does not prove mobile behavior, accessibility, privacy compliance, signing, TestFlight, store submission, or store approval; run the named native evidence producers and preserve human release authority.",
    }
    receipt = {**core, "receipt_sha256": _sha(core), "generated_at": _now()}
    destination = _output_path(workspace, out, source)
    _atomic_json(destination, receipt)
    return {**receipt, "path": destination.relative_to(workspace).as_posix()}


def verify_ux_harness_spec_receipt(root: Path, receipt_path: Path) -> dict[str, Any]:
    """Replay a spec receipt against its current source and self-digest."""
    workspace = Path(root).resolve()
    try:
        receipt_source = _receipt_source_path(workspace, receipt_path)
        value = json.loads(receipt_source.read_text(encoding="utf-8-sig"))
        supplied, source_info = _validated_receipt(value)
        _replay_receipt_source(workspace, source_info, value.get("normalized_spec"))
        return {
            "ok": True,
            "marker": value["marker"],
            "receipt_sha256": supplied,
            "source": source_info["path"],
        }
    except (
        FullStackUXSpecError,
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        return {
            "ok": False,
            "marker": "FULL_STACK_UX_HARNESS_SPEC_REVIEW_REQUIRED",
            "reason": str(exc)[:240],
        }


def _receipt_source_path(workspace: Path, receipt_path: Path) -> Path:
    source = Path(receipt_path)
    source = source if source.is_absolute() else workspace / source
    source = source.resolve()
    source.relative_to(workspace)
    if source.stat().st_size > MAX_BYTES:
        raise FullStackUXSpecError("E_UX_SPEC_RECEIPT_INVALID", "receipt exceeds 1 MiB")
    return source


def _validated_receipt(value: Any) -> tuple[str, dict[str, Any]]:
    if not isinstance(value, dict) or value.get("schema") != RECEIPT_SCHEMA:
        raise FullStackUXSpecError(
            "E_UX_SPEC_RECEIPT_INVALID", "receipt schema is invalid"
        )
    supplied = value.get("receipt_sha256")
    if not isinstance(supplied, str) or supplied != _sha(_core_from_receipt(value)):
        raise FullStackUXSpecError(
            "E_UX_SPEC_RECEIPT_INVALID", "receipt digest is invalid"
        )
    if (
        value.get("ok") is not True
        or value.get("marker") != "FULL_STACK_UX_HARNESS_SPEC_VALIDATED"
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_NOT_VALIDATED", "receipt is not a validated contract"
        )
    source_info = value.get("source")
    if (
        not isinstance(source_info, dict)
        or not isinstance(source_info.get("path"), str)
        or not isinstance(source_info.get("sha256"), str)
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_RECEIPT_INVALID", "source binding is missing"
        )
    return supplied, source_info


def _replay_receipt_source(
    workspace: Path, source_info: dict[str, Any], expected_normalized: Any
) -> None:
    raw, source, data = _safe_source(workspace, Path(source_info["path"]))
    if _sha(data) != source_info["sha256"]:
        raise FullStackUXSpecError("E_UX_SPEC_STALE", "specification source changed")
    normalized = _normalize(workspace, raw, source.name)
    if (
        normalized != expected_normalized
        or source.relative_to(workspace).as_posix() != source_info["path"]
    ):
        raise FullStackUXSpecError(
            "E_UX_SPEC_STALE", "replayed specification differs from receipt"
        )
