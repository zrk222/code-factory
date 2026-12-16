"""Offline import and comparison of external runtime-test evidence.

This module is intentionally an evidence boundary, not a provider client.  A
runner adapter (for example, a TestSprite export adapter) must produce the
small normalized bundle accepted here.  Code Factory verifies the bundle and
its referenced artifacts, then records what was observed without executing a
provider, retaining source, or granting release/repair authority.
"""

from __future__ import annotations

from . import canonical_json_bytes as _canonical_encode
from collections import Counter
from collections.abc import Iterable, Iterator
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any
from xml.etree import ElementTree as ET
from xml.parsers import expat
from . import sha256_hex as _sha_bytes
from . import PrefixedCodedError


BUNDLE_SCHEMA = "factory.external-runtime-bundle.v1"
RECEIPT_SCHEMA = "factory.external-runtime-receipt.v1"
DIFF_SCHEMA = "factory.external-runtime-diff.v1"
MAX_SOURCE_BYTES = 1_048_576
MAX_ARTIFACT_BYTES = 1_048_576
MAX_ARTIFACTS = 100
MAX_TEXT = 512
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA = re.compile(r"^[a-f0-9]{64}$")
_PROVIDER = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")
_VERDICTS = frozenset({"passed", "failed", "blocked", "unknown"})
_FAILURE_KINDS = frozenset(
    {"none", "assertion", "timeout", "environment", "network", "unknown"}
)

_BUNDLE_FIELDS = frozenset(
    {
        "schema",
        "provider",
        "project_id",
        "test_id",
        "run_id",
        "snapshot_id",
        "code_version",
        "environment",
        "verdict",
        "failure_kind",
        "first_failed_step",
        "hypothesis",
        "recommended_fix",
        "artifacts",
        "observed_at",
    }
)
_ENVIRONMENT_FIELDS = frozenset({"fingerprint", "label"})
_STEP_FIELDS = frozenset({"index", "label"})
_ARTIFACT_FIELDS = frozenset({"path", "sha256", "kind"})

_AUTHORITY = {
    "execution": False,
    "test_execution": False,
    "approval": False,
    "repair": False,
    "source_write": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class ExternalEvidenceError(PrefixedCodedError):
    """Stable fail-closed error for an external evidence boundary."""


def _canonical(value: object) -> bytes:
    try:
        return _canonical_encode(value)
    except (TypeError, ValueError) as exc:
        raise ExternalEvidenceError(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"value is not canonical JSON: {exc}"
        ) from exc


def _sha(value: object) -> str:
    return sha256(_canonical(value)).hexdigest()


def _reject(code: str, message: str) -> None:
    raise ExternalEvidenceError(code, message)


def _safe_filename(value: str) -> str:
    """Keep a deterministic default filename valid on Windows and POSIX."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", value)[:64] or "run"


def _workspace_file(
    root: Path, value: object, field: str, *, exists: bool = True
) -> tuple[Path, str]:
    if not isinstance(value, (str, Path)) or not str(value).strip():
        _reject(
            "EXTERNAL_EVIDENCE_PATH_INVALID",
            f"{field} must be a non-empty workspace-relative path",
        )
    raw = Path(value)
    candidate = raw.resolve() if raw.is_absolute() else (root / raw).resolve()
    try:
        relative = candidate.relative_to(root).as_posix()
    except ValueError as exc:
        _reject(
            "EXTERNAL_EVIDENCE_PATH_OUTSIDE_ROOT",
            f"{field} must stay inside the workspace",
        )
        raise AssertionError from exc
    if not relative or relative == "." or relative.startswith("../"):
        _reject("EXTERNAL_EVIDENCE_PATH_INVALID", f"{field} must be a file path")
    if exists and (not candidate.is_file()):
        _reject("EXTERNAL_EVIDENCE_PATH_INVALID", f"{field} must name a readable file")
    return candidate, relative


def _load_json(
    path: Path, field: str, *, max_bytes: int = MAX_SOURCE_BYTES
) -> tuple[dict[str, Any], bytes]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        _reject("EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} cannot be read: {exc}")
    return _decode_json(raw, field, max_bytes=max_bytes), raw


def _decode_json(
    raw: bytes, field: str, *, max_bytes: int = MAX_SOURCE_BYTES, strict: bool = False
) -> dict[str, Any]:
    if len(raw) > max_bytes:
        _reject("EXTERNAL_EVIDENCE_SIZE_LIMIT", f"{field} exceeds {max_bytes} bytes")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_members if strict else None,
        )
    except (ValueError, RecursionError) as exc:
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} must be UTF-8 JSON: {exc}"
        )
    if not isinstance(value, dict):
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} must contain one JSON object"
        )
    return value


def _unique_members(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON member")
    return value


def _redteam_workspace_read(root: Path, value: object, field: str) -> tuple[bytes, str]:
    from .meta_connector_api import _workspace_bytes
    from .runtime_audit_common import RuntimeAuditError, local_file, relative_path

    try:
        if not isinstance(value, (str, Path)):
            raise ValueError("invalid file reference")
        path = Path(value)
        relative = (
            path.relative_to(root).as_posix() if path.is_absolute() else str(value)
        )
        relative = relative_path(
            relative.replace("\\", "/") if isinstance(value, Path) else relative
        )
        raw = _workspace_bytes(root, local_file(root, relative))
    except (OSError, ValueError, RuntimeError, RuntimeAuditError) as exc:
        raise ExternalEvidenceError(
            "EXTERNAL_EVIDENCE_PATH_INVALID",
            f"{field} must be a readable workspace file",
        ) from exc
    if len(raw) > MAX_SOURCE_BYTES:
        _reject("EXTERNAL_EVIDENCE_SIZE_LIMIT", f"{field} exceeds the size limit")
    return raw, relative


def _text(
    value: object, field: str, *, identifier: bool = False, allow_empty: bool = False
) -> str:
    if not isinstance(value, str):
        _reject("EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} must be a string")
    result = value.strip()
    if not result and not allow_empty:
        _reject("EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} must not be empty")
    if len(result) > MAX_TEXT:
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} exceeds {MAX_TEXT} characters"
        )
    if identifier and not _ID.fullmatch(result):
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} has an unsupported identifier"
        )
    return result


def _hash(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        _reject(
            "EXTERNAL_EVIDENCE_ARTIFACT_INVALID", f"{field} must be a lowercase SHA-256"
        )
    return value


def _normalize_step(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != _STEP_FIELDS:
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID",
            "first_failed_step must contain index and label",
        )
    index = value.get("index")
    if index is not None and (
        isinstance(index, bool) or not isinstance(index, int) or index < 0
    ):
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID",
            "first_failed_step.index must be a non-negative integer or null",
        )
    label = value.get("label")
    if label is not None:
        label = _text(label, "first_failed_step.label")
    return {"index": index, "label": label}


def _normalize_artifacts(
    root: Path, value: object, *, read=None
) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_ARTIFACTS:
        _reject(
            "EXTERNAL_EVIDENCE_ARTIFACT_INVALID",
            f"artifacts must contain at most {MAX_ARTIFACTS} entries",
        )
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, dict) or set(item) != _ARTIFACT_FIELDS:
            _reject(
                "EXTERNAL_EVIDENCE_ARTIFACT_INVALID",
                f"artifacts[{index}] must contain path, sha256, and kind",
            )
        raw, relative = _receipt_bytes(
            root, item.get("path"), f"artifacts[{index}].path", read
        )
        digest = _hash(item.get("sha256"), f"artifacts[{index}].sha256")
        actual = _sha_bytes(raw)
        if actual != digest:
            _reject(
                "EXTERNAL_EVIDENCE_ARTIFACT_STALE",
                f"artifact {relative} bytes do not match its SHA-256",
            )
        kind = _text(item.get("kind"), f"artifacts[{index}].kind", identifier=True)
        if relative in seen:
            _reject(
                "EXTERNAL_EVIDENCE_ARTIFACT_INVALID",
                f"artifact path {relative} is repeated",
            )
        seen.add(relative)
        rows.append({"path": relative, "sha256": digest, "kind": kind})
    return sorted(rows, key=lambda item: (item["path"], item["sha256"], item["kind"]))


def _normalize_bundle(root: Path, value: object, *, read=None) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != _BUNDLE_FIELDS:
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", "bundle has an unsupported field set"
        )
    if value.get("schema") != BUNDLE_SCHEMA:
        _reject("EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"schema must be {BUNDLE_SCHEMA}")
    provider = _text(value.get("provider"), "provider", identifier=True)
    if not _PROVIDER.fullmatch(provider):
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", "provider has an unsupported identifier"
        )
    for field in ("project_id", "test_id", "run_id", "snapshot_id", "code_version"):
        _text(value.get(field), field, identifier=True)
    environment = value.get("environment")
    if not isinstance(environment, dict) or set(environment) != _ENVIRONMENT_FIELDS:
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID",
            "environment must contain fingerprint and label",
        )
    environment = {
        "fingerprint": _text(
            environment.get("fingerprint"), "environment.fingerprint", identifier=True
        ),
        "label": _text(environment.get("label"), "environment.label"),
    }
    verdict = _text(value.get("verdict"), "verdict", identifier=True).lower()
    if verdict not in _VERDICTS:
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID",
            f"verdict must be one of {sorted(_VERDICTS)}",
        )
    failure_kind = _text(
        value.get("failure_kind"), "failure_kind", identifier=True
    ).lower()
    if failure_kind not in _FAILURE_KINDS:
        _reject(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID",
            f"failure_kind must be one of {sorted(_FAILURE_KINDS)}",
        )
    return {
        "schema": BUNDLE_SCHEMA,
        "provider": provider,
        "project_id": _text(value.get("project_id"), "project_id", identifier=True),
        "test_id": _text(value.get("test_id"), "test_id", identifier=True),
        "run_id": _text(value.get("run_id"), "run_id", identifier=True),
        "snapshot_id": _text(value.get("snapshot_id"), "snapshot_id", identifier=True),
        "code_version": _text(
            value.get("code_version"), "code_version", identifier=True
        ),
        "environment": environment,
        "verdict": verdict,
        "failure_kind": failure_kind,
        "first_failed_step": _normalize_step(value.get("first_failed_step")),
        "hypothesis": _text(value.get("hypothesis"), "hypothesis", allow_empty=True),
        "recommended_fix": _text(
            value.get("recommended_fix"), "recommended_fix", allow_empty=True
        ),
        "artifacts": _normalize_artifacts(root, value.get("artifacts"), read=read),
        "observed_at": _text(value.get("observed_at"), "observed_at"),
    }


def _receipt_core(value: dict[str, Any]) -> dict[str, Any]:
    return {key: value[key] for key in value if key != "receipt_sha256"}


def _receipt_from_bundle(
    bundle: dict[str, Any], source_path: str, source_digest: str
) -> dict[str, Any]:
    core: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "marker": "EXTERNAL_EVIDENCE_IMPORTED",
        "provider": bundle["provider"],
        "project_id": bundle["project_id"],
        "test_id": bundle["test_id"],
        "run_id": bundle["run_id"],
        "snapshot_id": bundle["snapshot_id"],
        "code_version": bundle["code_version"],
        "environment": bundle["environment"],
        "verdict": bundle["verdict"],
        "failure_kind": bundle["failure_kind"],
        "first_failed_step": bundle["first_failed_step"],
        "hypothesis": bundle["hypothesis"],
        "recommended_fix": bundle["recommended_fix"],
        "artifacts": bundle["artifacts"],
        "observed_at": bundle["observed_at"],
        "source_bundle": {"path": source_path, "sha256": source_digest},
        "freshness": {
            "source_bundle_sha256": source_digest,
            "code_version": bundle["code_version"],
            "environment_fingerprint": bundle["environment"]["fingerprint"],
        },
        "authority": dict(_AUTHORITY),
        "trust": "observed_external",
        "markers": [
            "EXTERNAL_EVIDENCE_IMPORTED",
            "EXTERNAL_EVIDENCE_NO_PROVIDER_CALL",
            "EXTERNAL_EVIDENCE_RELEASE_AUTHORITY_RETAINED",
        ],
    }
    return {**core, "receipt_sha256": _sha(core)}


def _receipt_bytes(root, value, field, read):
    if read is not None:
        return read(root, value, field)
    path, relative = _workspace_file(root, value, field)
    from . import read_bounded

    try:
        with path.open("rb") as stream:
            raw = read_bounded(stream, MAX_SOURCE_BYTES)
    except OSError as exc:
        raise ExternalEvidenceError(
            "EXTERNAL_EVIDENCE_BUNDLE_INVALID", f"{field} cannot be read"
        ) from exc
    if len(raw) > MAX_SOURCE_BYTES:
        _reject("EXTERNAL_EVIDENCE_SIZE_LIMIT", f"{field} exceeds the size limit")
    return raw, relative


def _load_and_verify_receipt(
    root: Path, receipt_path: Path, *, read=None, verify_scope=None
) -> tuple[dict[str, Any], str]:
    raw, relative = _receipt_bytes(root, receipt_path, "receipt", read)
    value = _decode_json(raw, "receipt", strict=read is not None)
    if value.get("schema") != RECEIPT_SCHEMA:
        _reject(
            "EXTERNAL_EVIDENCE_RECEIPT_INVALID",
            f"receipt schema must be {RECEIPT_SCHEMA}",
        )
    expected = value.get("receipt_sha256")
    if not isinstance(expected, str) or _sha(_receipt_core(value)) != expected:
        _reject(
            "EXTERNAL_EVIDENCE_RECEIPT_STALE",
            "receipt canonical bytes do not match receipt_sha256",
        )
    if verify_scope is not None:
        verify_scope(value, relative)
    source = value.get("source_bundle")
    if not isinstance(source, dict) or set(source) != {"path", "sha256"}:
        _reject(
            "EXTERNAL_EVIDENCE_RECEIPT_INVALID",
            "source_bundle must contain path and sha256",
        )
    source_digest = _hash(source.get("sha256"), "source_bundle.sha256")
    source_raw, _ = _receipt_bytes(root, source.get("path"), "source_bundle.path", read)
    if _sha_bytes(source_raw) != source_digest:
        _reject("EXTERNAL_EVIDENCE_BUNDLE_STALE", "source bundle bytes changed")
    source_value = _decode_json(source_raw, "source_bundle", strict=read is not None)
    normalized = _normalize_bundle(root, source_value, read=read)
    if (
        _receipt_from_bundle(
            normalized, str(source["path"]).replace("\\", "/"), source_digest
        )
        != value
    ):
        _reject(
            "EXTERNAL_EVIDENCE_RECEIPT_STALE",
            "receipt no longer matches its source bundle",
        )
    # Re-run artifact checks against current bytes to catch a changed fixture.
    _normalize_artifacts(root, normalized["artifacts"], read=read)
    if (
        value.get("authority") != _AUTHORITY
        or value.get("trust") != "observed_external"
    ):
        _reject(
            "EXTERNAL_EVIDENCE_AUTHORITY_INVALID",
            "external evidence cannot carry execution or release authority",
        )
    return value, relative


def import_external_runtime_bundle(
    root: Path, bundle: Path, provider: str, out: Path | None = None
) -> dict[str, Any]:
    """Validate one local bundle and write one idempotent receipt."""
    workspace = Path(root).resolve()
    source_path, source_relative = _workspace_file(workspace, bundle, "bundle")
    source_value, source_raw = _load_json(source_path, "bundle")
    normalized = _normalize_bundle(workspace, source_value)
    requested_provider = _text(provider, "provider", identifier=True).lower()
    if normalized["provider"] != requested_provider:
        _reject(
            "EXTERNAL_EVIDENCE_PROVIDER_MISMATCH",
            "bundle provider does not match --provider",
        )
    receipt = _receipt_from_bundle(normalized, source_relative, _sha_bytes(source_raw))
    if out is None:
        out = (
            workspace
            / ".factory"
            / "external-evidence"
            / (
                f"{normalized['provider']}-{_safe_filename(normalized['run_id'])}-{receipt['receipt_sha256'][:12]}.json"
            )
        )
    out_path, out_relative = _workspace_file(workspace, out, "out", exists=False)
    if not out_relative.startswith(".factory/external-evidence/"):
        _reject(
            "EXTERNAL_EVIDENCE_OUTPUT_INVALID",
            "receipt output must be below .factory/external-evidence/",
        )
    encoded = _canonical(receipt) + b"\n"
    if out_path.exists():
        try:
            existing = out_path.read_bytes()
        except OSError as exc:
            _reject(
                "EXTERNAL_EVIDENCE_OUTPUT_INVALID",
                f"existing output cannot be read: {exc}",
            )
        if existing != encoded:
            _reject(
                "EXTERNAL_EVIDENCE_OUTPUT_EXISTS",
                "output exists with different evidence",
            )
        return {
            "status": "idempotent",
            "marker": "EXTERNAL_EVIDENCE_IMPORTED",
            "path": out_relative,
            "receipt": receipt,
        }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(encoded)
    return {
        "status": "written",
        "marker": "EXTERNAL_EVIDENCE_IMPORTED",
        "path": out_relative,
        "receipt": receipt,
    }


def diff_external_runtime_receipts(
    root: Path, left: Path, right: Path
) -> dict[str, Any]:
    """Compare two verified receipts without treating either as an authority."""
    workspace = Path(root).resolve()
    left_value, left_relative = _load_and_verify_receipt(workspace, Path(left))
    right_value, right_relative = _load_and_verify_receipt(workspace, Path(right))
    same_identity = (
        left_value["provider"] == right_value["provider"]
        and left_value["project_id"] == right_value["project_id"]
        and left_value["test_id"] == right_value["test_id"]
        and left_value["run_id"] != right_value["run_id"]
    )
    identity = {
        "provider": left_value["provider"],
        "project_id": left_value["project_id"],
        "test_id": left_value["test_id"],
        "run_ids": [left_value["run_id"], right_value["run_id"]],
        "comparable": same_identity,
    }
    if not same_identity:
        core = {
            "schema": DIFF_SCHEMA,
            "marker": "EXTERNAL_DIFF_INCOMPARABLE",
            "comparable": False,
            "left": {
                "path": left_relative,
                "receipt_sha256": left_value["receipt_sha256"],
            },
            "right": {
                "path": right_relative,
                "receipt_sha256": right_value["receipt_sha256"],
            },
            "identity": identity,
            "deltas": {},
            "authority": dict(_AUTHORITY),
        }
        return {**core, "diff_sha256": _sha(core)}

    left_artifacts = {item["path"]: item["sha256"] for item in left_value["artifacts"]}
    right_artifacts = {
        item["path"]: item["sha256"] for item in right_value["artifacts"]
    }
    added = sorted(path for path in right_artifacts if path not in left_artifacts)
    removed = sorted(path for path in left_artifacts if path not in right_artifacts)
    changed = sorted(
        path
        for path in left_artifacts
        if path in right_artifacts and left_artifacts[path] != right_artifacts[path]
    )
    deltas = {
        "verdict": {
            "from": left_value["verdict"],
            "to": right_value["verdict"],
            "changed": left_value["verdict"] != right_value["verdict"],
        },
        "failure_kind": {
            "from": left_value["failure_kind"],
            "to": right_value["failure_kind"],
            "changed": left_value["failure_kind"] != right_value["failure_kind"],
        },
        "first_failed_step": {
            "from": left_value["first_failed_step"],
            "to": right_value["first_failed_step"],
            "changed": left_value["first_failed_step"]
            != right_value["first_failed_step"],
        },
        "code_version": {
            "from": left_value["code_version"],
            "to": right_value["code_version"],
            "changed": left_value["code_version"] != right_value["code_version"],
        },
        "environment": {
            "from": left_value["environment"],
            "to": right_value["environment"],
            "changed": left_value["environment"] != right_value["environment"],
        },
        "artifacts": {"added": added, "removed": removed, "changed": changed},
    }
    core = {
        "schema": DIFF_SCHEMA,
        "marker": "EXTERNAL_DIFF_COMPARABLE",
        "comparable": True,
        "left": {"path": left_relative, "receipt_sha256": left_value["receipt_sha256"]},
        "right": {
            "path": right_relative,
            "receipt_sha256": right_value["receipt_sha256"],
        },
        "identity": identity,
        "deltas": deltas,
        "authority": dict(_AUTHORITY),
    }
    return {**core, "diff_sha256": _sha(core)}


def verify_external_runtime_receipt(root: Path, receipt: Path) -> dict[str, Any]:
    """Return a read-only verification projection for Graph Ops and callers."""
    value, relative = _load_and_verify_receipt(Path(root).resolve(), Path(receipt))
    return {
        "valid": True,
        "marker": "EXTERNAL_EVIDENCE_IMPORTED",
        "path": relative,
        "receipt": value,
    }


_REDTEAM_SCOPE_FIELDS = frozenset(
    {"project_id", "test_id", "snapshot_id", "code_version", "environment_fingerprint"}
)


def _verified_redteam_scope(value, relative, expected, scope):
    if not relative.startswith(".factory/external-evidence/"):
        _reject("EXTERNAL_EVIDENCE_RECEIPT_INVALID", "an imported receipt is required")
    if value["receipt_sha256"] != expected:
        _reject(
            "EXTERNAL_EVIDENCE_RECEIPT_STALE",
            "receipt does not match the trusted SHA-256",
        )
    if value.get("provider") != "red-team":
        _reject("EXTERNAL_EVIDENCE_PROVIDER_MISMATCH", "a RED-TEAM report is required")
    environment = value.get("environment")
    bound = {key: value.get(key) for key in scope if key != "environment_fingerprint"}
    bound["environment_fingerprint"] = (
        environment.get("fingerprint") if isinstance(environment, dict) else None
    )
    if bound != scope:
        _reject(
            "EXTERNAL_EVIDENCE_SCOPE_MISMATCH",
            "receipt scope differs from the requested scope",
        )
    _require_redteam_outcome(value)


def _require_redteam_outcome(value):
    verdict = value.get("verdict")
    if verdict not in ("passed", "failed") or not value.get("artifacts"):
        _reject(
            "EXTERNAL_EVIDENCE_VERDICT_UNSUPPORTED",
            "report needs a supported completed verdict and evidence artifacts",
        )
    if verdict == "passed" and (
        value.get("failure_kind") != "none"
        or value.get("first_failed_step") != {"index": None, "label": None}
        or value.get("hypothesis")
        or value.get("recommended_fix")
    ):
        _reject(
            "EXTERNAL_EVIDENCE_VERDICT_UNSUPPORTED",
            "passed report contains failure details",
        )


def verify_imported_redteam_report(
    root: Path, receipt: Path, *, receipt_sha256: str, scope: dict
) -> dict[str, Any]:
    """Bind an imported observation to a caller-supplied digest and exact audit scope."""
    expected = _hash(receipt_sha256, "receipt_sha256")
    if (
        not isinstance(scope, dict)
        or set(scope) != _REDTEAM_SCOPE_FIELDS
        or any(
            not isinstance(item, str) or not _ID.fullmatch(item)
            for item in scope.values()
        )
    ):
        _reject(
            "EXTERNAL_EVIDENCE_SCOPE_MISMATCH", "complete exact audit scope is required"
        )

    scope = dict(scope)
    value, _ = _load_and_verify_receipt(
        Path(root).resolve(),
        receipt,
        read=_redteam_workspace_read,
        verify_scope=lambda row, path: _verified_redteam_scope(
            row, path, expected, scope
        ),
    )
    return {
        "status": "verified",
        "provider": "red-team",
        "verdict": value["verdict"],
        "receipt_sha256": expected,
        "scope": dict(scope),
        "trust": "observed_external",
        "authority": dict(_AUTHORITY),
    }


__all__ = [
    "BUNDLE_SCHEMA",
    "RECEIPT_SCHEMA",
    "DIFF_SCHEMA",
    "MAX_SOURCE_BYTES",
    "MAX_ARTIFACT_BYTES",
    "ExternalEvidenceError",
    "import_external_runtime_bundle",
    "diff_external_runtime_receipts",
    "verify_external_runtime_receipt",
    "verify_imported_redteam_report",
]


def _java_declarations(java):
    tokens = r"""
        (//[^\r\n]* | /\*[\s\S]*?\*/ | "{3}[\s\S]*?"{3} | '(?:\\.|[^'\\])*')
        | "(?:\\.|[^"\\])*"
    """

    def keep_parameter_name(match):
        token = match[0]
        if not match[1] and re.fullmatch(r'"[A-Za-z_]\w*"', token):
            return token
        return re.sub(r"[^\r\n]", " ", token)

    return re.sub(tokens, keep_parameter_name, java, flags=re.X)


sql_noncode = re.compile(
    r"""--[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|'(?:\\.|''|[^'\\])*(?:'|\Z)|"(?:\\.|""|[^"\\])*(?:"|\Z)|\x60(?:\x60\x60|[^\x60])*(?:\x60|\Z)"""
)


def _mapper_statement_locations(xml):
    parser = expat.ParserCreate(namespace_separator="}")
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.ExternalEntityRefHandler = lambda *_: 0
    locations = {}
    depth = 0
    fragments = None

    def start(tag, attributes):
        nonlocal depth, fragments
        depth += 1
        if depth == 2 and "id" in attributes:
            fragments = []
            locations[tag, attributes["id"]] = (
                {
                    "line": parser.CurrentLineNumber,
                    "byte_offset": parser.CurrentByteIndex,
                },
                fragments,
            )

    def end(_):
        nonlocal depth, fragments
        if depth == 2:
            fragments = None
        depth -= 1

    def text(value):
        if fragments is not None:
            fragments.append((value, parser.CurrentByteIndex, parser.CurrentLineNumber))

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    parser.Parse(xml, True)
    return locations


def _mapper_substitution_location(xml, sql, match, fragments):
    if "".join(text for text, _, _ in fragments) != sql:
        return None
    offset = match.start(1)
    token = match[1].encode("utf-8")
    for text, start, line in fragments:
        if offset >= len(text):
            offset -= len(text)
            continue
        prefix = text[:offset].encode("utf-8")
        physical = start + len(prefix)
        if xml[start : physical + len(token)] == prefix + token:
            return {
                "line": line + prefix.count(b"\n"),
                "byte_offset": physical,
                "bytes": len(token),
                "sha256": _sha_bytes(token),
            }
        return None


def _mapper_source_path(path, extension):
    return (
        path.endswith(extension)
        and "\\" not in path
        and "\0" not in path
        and not any(part in ("", ".", "..") for part in path.split("/"))
    )


def _mapper_java_context(path, java_source, limit):
    if not _mapper_source_path(path, ".java") or len(java_source) > limit:
        return None
    try:
        java = _java_declarations(java_source.decode("utf-8-sig"))
    except UnicodeDecodeError:
        return None
    package = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", java)
    interface = re.search(r"(?m)^\s*(?:public\s+)?interface\s+(\w+)\b", java)
    if (
        not package
        or not interface
        or path.rsplit("/", 1)[-1] != interface[1] + ".java"
    ):
        return None
    qualified_param = r"org\.apache\.ibatis\.annotations\.Param"
    imported = re.search(r"(?m)^\s*import\s+" + qualified_param + r"\s*;", java)
    if not imported and not re.search(r"@" + qualified_param + r"\b", java):
        return None
    annotation = r"(?:" + qualified_param + r"|Param)" if imported else qualified_param
    namespace = package[1] + "." + interface[1]

    return java, annotation, namespace


def _unique_mapper_xml(xml_sources, namespace, limit):
    candidates = []
    for logical, xml in xml_sources:
        if not _mapper_source_path(logical, ".xml") or len(xml) > limit:
            continue
        if b"<!ENTITY" in xml or b"\0" in xml:
            continue
        try:
            root = ET.fromstring(xml)
        except ET.ParseError:
            continue
        if root.tag == "mapper" and root.get("namespace") == namespace:
            candidates.append((logical, xml, root))
    return candidates[0] if len(candidates) == 1 else None


def _mapper_parameter_style(stmt, param, sql, live_sql):
    name = param[1]
    substitution = r"\$\{\s*" + re.escape(name) + r"\s*\}"
    raw = re.search(r"\b(?i:IN)\s*\(\s*(" + substitution + r")\s*\)", live_sql)
    bound = not re.search(r"\$\{", sql) and any(
        loop.get("collection") == name
        and loop.get("item")
        and re.search(
            r"#\{\s*" + re.escape(loop.get("item")) + r"\s*(?:,[^}]+)?\}",
            sql_noncode.sub(" ", "".join(loop.itertext())),
        )
        for loop in stmt.iter("foreach")
    )
    return raw, bound


def _mapper_candidates(java, annotation, root):
    ids = Counter(x.get("id") for x in root)
    for stmt in root:
        method = stmt.get("id", "")
        if (
            stmt.tag not in ("select", "update", "delete", "insert")
            or not re.fullmatch(r"\w+", method)
            or ids[method] != 1
        ):
            continue
        signatures = list(
            re.finditer(r"\b" + re.escape(method) + r"\s*\(([^;{}]*)\)\s*;", java)
        )
        if len(signatures) != 1:
            continue
        signature = signatures[0]
        params = list(
            re.finditer(
                r"@" + annotation + r'\s*\(\s*"([A-Za-z_]\w*)"\s*\)', signature[1]
            )
        )
        counts = Counter(param[1] for param in params)
        sql = "".join(stmt.itertext())
        live_sql = sql_noncode.sub(lambda match: " " * len(match[0]), sql)
        for param in params:
            if counts[param[1]] == 1:
                raw, bound = _mapper_parameter_style(stmt, param, sql, live_sql)
                if raw or bound:
                    yield stmt.tag, method, signature, param, sql, raw


def mapper_file_bindings(
    path: str,
    java_source: bytes,
    xml_sources: Iterable[tuple[str, bytes]],
    *,
    limit: int,
) -> Iterator[dict]:
    """Verify source-bound MyBatis statement bindings using Java and mapper XML bytes."""
    context = _mapper_java_context(path, java_source, limit)
    if context is None:
        return
    java, annotation, namespace = context
    selected = _unique_mapper_xml(xml_sources, namespace, limit)
    if selected is None:
        return
    xml_path, xml, root = selected
    java_sha256, xml_sha256 = _sha_bytes(java_source), _sha_bytes(xml)
    locations = None
    for tag, method, signature, param, sql, raw in _mapper_candidates(
        java, annotation, root
    ):
        name = param[1]
        if locations is None:
            try:
                locations = _mapper_statement_locations(xml)
            except expat.ExpatError:
                locations = {}
        mapped = locations.get((tag, method))
        if mapped is None:
            continue
        location, fragments = mapped
        line = java.count("\n", 0, signature.start(1) + param.start()) + 1
        record = {
            "namespace": namespace,
            "statement": method,
            "parameter": name,
            "interface": {"path": path, "sha256": java_sha256, "line": line},
            "mapper": {"path": xml_path, "sha256": xml_sha256, **location},
            "binding": "raw_in_list" if raw else "bound_collection",
        }
        if raw:
            sink = _mapper_substitution_location(xml, sql, raw, fragments)
            if sink:
                record["substitution"] = sink
        yield record
