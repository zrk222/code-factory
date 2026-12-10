"""Local, fail-closed authority records for Code Factory decision gates.

Oracle Firewall makes the definition of done an inspectable input instead of
an agent-owned by-product.  It only reads and writes bounded workspace
artifacts.  It never runs a harness, changes a candidate, contacts a provider,
or grants an external permission.
"""

from __future__ import annotations

from .contract import write_atomic_json as _atomic_json

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from .protocol import (
    AGENT_IDENTITY_SCHEMA,
    AuthorityOrigin,
    RuleEffect,
    normalize_agent_identity,
)
from . import utc_stamp as _now
from . import canonical_json_compat_bytes as _canonical  # noqa: F401 - module encoder contract
from . import compat_sha as _sha
from . import file_sha256 as _file_sha
from . import CodedError


HANDOFF_SCHEMA = "factory.intent-handoff.v1"
CONTRACT_INPUT_SCHEMA = "factory.oracle-contract-input.v1"
CONTRACT_SCHEMA = "factory.oracle-contract.v1"
DRIFT_SCHEMA = "factory.oracle-drift.v1"
CHALLENGE_SCHEMA = "factory.oracle-challenge.v1"
CHALLENGE_RESULT_SCHEMA = "factory.oracle-challenge-result.v1"
INCIDENT_SCHEMA = "factory.oracle-incident.v1"
PROJECTION_SCHEMA = "factory.oracle-firewall-projection.v1"
MAX_BYTES = 1_048_576
ORIGINS = AuthorityOrigin.values()
AUTHORITY_ORIGINS = frozenset(
    {AuthorityOrigin.HUMAN_CONFIRMED.value, AuthorityOrigin.TRUSTED_SOURCE.value}
)
EFFECTS = RuleEffect.values()
RULE_GROUPS = (
    "requirements",
    "forbidden_behaviors",
    "gates",
    "exceptions",
    "negative_cases",
    "invariants",
    "tests",
)
SEMANTIC_RULE_FIELDS = ("statement", "source_id", "critical", "effect", "origin")
IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,95}$")
AUTHORITY = {
    "execution": False,
    "approval": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class OracleFirewallError(CodedError):
    """Stable local failure with a code suitable for receipts and adapters."""


def _text(value: object, field: str, *, limit: int = 800) -> str:
    result = str(value or "").strip()
    if not result or len(result) > limit:
        raise OracleFirewallError(
            "ORACLE_INPUT_INVALID",
            f"{field} must be a non-empty string up to {limit} characters",
        )
    return result


def _identifier(value: object, field: str) -> str:
    result = _text(value, field, limit=96)
    if not IDENTIFIER.fullmatch(result):
        raise OracleFirewallError(
            "ORACLE_INPUT_INVALID", f"{field} must match {IDENTIFIER.pattern}"
        )
    return result


def _inside(root: Path, path: Path, *, exists: bool = True) -> Path:
    workspace = Path(root).resolve()
    target = path.resolve() if path.is_absolute() else (workspace / path).resolve()
    try:
        target.relative_to(workspace)
    except ValueError as exc:
        raise OracleFirewallError(
            "ORACLE_PATH_OUT_OF_SCOPE", "all paths must remain inside the workspace"
        ) from exc
    if exists and not target.is_file():
        raise OracleFirewallError(
            "ORACLE_INPUT_UNAVAILABLE", "input must be a regular workspace file"
        )
    return target


def _relative(root: Path, path: Path) -> str:
    return _inside(root, path).relative_to(Path(root).resolve()).as_posix()


def _read_json(
    root: Path, path: Path, schema: str | None = None
) -> tuple[dict[str, Any], Path]:
    source = _inside(root, path)
    if source.stat().st_size > MAX_BYTES:
        raise OracleFirewallError("ORACLE_INPUT_TOO_LARGE", "JSON input exceeds 1 MiB")
    try:
        value = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OracleFirewallError(
            "ORACLE_INPUT_INVALID", "input must be valid UTF-8 JSON"
        ) from exc
    if not isinstance(value, dict) or (
        schema is not None and value.get("schema") != schema
    ):
        raise OracleFirewallError(
            "ORACLE_SCHEMA_REJECTED",
            f"expected {schema}" if schema else "input must be an object",
        )
    return value, source


def _hash_receipt(core: dict[str, Any], field: str) -> dict[str, Any]:
    result = dict(core)
    result[field] = _sha(core)
    return result


def _valid_receipt(value: object, schema: str, digest_field: str) -> bool:
    if not isinstance(value, dict) or value.get("schema") != schema:
        return False
    supplied = value.get(digest_field)
    if not isinstance(supplied, str) or len(supplied) != 64:
        return False
    return (
        _sha({key: item for key, item in value.items() if key != digest_field})
        == supplied
    )


def _write_new(
    root: Path, path: Path, payload: dict[str, Any], *, digest_field: str
) -> Path:
    target = _inside(root, path, exists=False)
    if target.exists():
        raise OracleFirewallError(
            "ORACLE_OUTPUT_EXISTS",
            "destination already exists; choose a new immutable artifact path",
        )
    _atomic_json(target, payload)
    return target


def _source_binding(root: Path, source: object, *, index: int) -> dict[str, str]:
    if not isinstance(source, dict):
        raise OracleFirewallError(
            "ORACLE_SOURCE_INVALID", "every source must be an object"
        )
    source_id = _identifier(source.get("id"), f"sources[{index}].id")
    origin = _text(source.get("origin"), f"sources[{index}].origin", limit=64)
    if origin not in ORIGINS:
        raise OracleFirewallError(
            "ORACLE_PROVENANCE_INVALID", f"sources[{index}].origin is unsupported"
        )
    raw = source.get("path")
    if not isinstance(raw, str) or not raw.strip():
        raise OracleFirewallError(
            "ORACLE_SOURCE_INVALID", f"sources[{index}].path is required"
        )
    path = _inside(root, Path(raw))
    return {
        "id": source_id,
        "origin": origin,
        "path": path.relative_to(Path(root).resolve()).as_posix(),
        "sha256": _file_sha(path),
    }


def _validate_rule_authority(
    origin: str,
    effect: str,
    source_id: str,
    group: str,
    index: int,
    sources: dict[str, dict[str, str]],
) -> None:
    if origin not in ORIGINS:
        raise OracleFirewallError(
            "ORACLE_PROVENANCE_INVALID", f"{group}[{index}] has unsupported origin"
        )
    if effect not in EFFECTS:
        raise OracleFirewallError(
            "ORACLE_EFFECT_INVALID", f"{group}[{index}] has unsupported effect"
        )
    if source_id not in sources:
        raise OracleFirewallError(
            "ORACLE_SOURCE_UNBOUND", f"{group}[{index}] names an unavailable source"
        )
    if origin in {"agent_proposed", "observed_production"} and effect != "advisory":
        raise OracleFirewallError(
            "ORACLE_PROVENANCE_INVALID",
            f"{group}[{index}] may only be advisory for {origin}",
        )
    if effect in {"blocking", "release"} and origin not in AUTHORITY_ORIGINS:
        raise OracleFirewallError(
            "ORACLE_PROVENANCE_INVALID",
            f"{group}[{index}] lacks human or trusted authority",
        )


def _gate_rule_fields(value: dict[str, Any], group: str, index: int) -> dict[str, Any]:
    comparator = _text(
        value.get("comparison"), f"{group}[{index}].comparison", limit=32
    )
    if comparator not in {"gte", "lte", "equals", "present"}:
        raise OracleFirewallError(
            "ORACLE_GATE_INVALID", f"{group}[{index}].comparison is unsupported"
        )
    if comparator == "present":
        if value.get("value") is not True:
            raise OracleFirewallError(
                "ORACLE_GATE_INVALID",
                f"{group}[{index}].value must be true for present",
            )
    elif isinstance(value.get("value"), bool) or not isinstance(
        value.get("value"), (str, int, float)
    ):
        raise OracleFirewallError(
            "ORACLE_GATE_INVALID", f"{group}[{index}].value must be scalar"
        )
    return {"comparison": comparator, "value": value.get("value")}


def _test_rule_path(value: dict[str, Any], group: str, index: int) -> str:
    test_path = value.get("path")
    if not isinstance(test_path, str) or not test_path.strip():
        raise OracleFirewallError(
            "ORACLE_RULE_INVALID", f"{group}[{index}].path is required"
        )
    safe = Path(test_path.replace("\\", "/"))
    if safe.is_absolute() or ".." in safe.parts:
        raise OracleFirewallError(
            "ORACLE_PATH_OUT_OF_SCOPE",
            f"{group}[{index}].path must be workspace relative",
        )
    return safe.as_posix()


def _rule(
    value: object, group: str, index: int, sources: dict[str, dict[str, str]]
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OracleFirewallError(
            "ORACLE_RULE_INVALID", f"{group}[{index}] must be an object"
        )
    rule_id = _identifier(value.get("id"), f"{group}[{index}].id")
    statement = _text(value.get("statement"), f"{group}[{index}].statement")
    origin = _text(value.get("origin"), f"{group}[{index}].origin", limit=64)
    effect = _text(value.get("effect"), f"{group}[{index}].effect", limit=64)
    source_id = _identifier(value.get("source_id"), f"{group}[{index}].source_id")
    _validate_rule_authority(origin, effect, source_id, group, index, sources)
    critical = value.get("critical")
    if not isinstance(critical, bool):
        raise OracleFirewallError(
            "ORACLE_RULE_INVALID", f"{group}[{index}].critical must be boolean"
        )
    result: dict[str, Any] = {
        "id": rule_id,
        "statement": statement,
        "origin": origin,
        "effect": effect,
        "source_id": source_id,
        "critical": critical,
    }
    if group == "gates":
        result.update(_gate_rule_fields(value, group, index))
    if group == "tests":
        result["path"] = _test_rule_path(value, group, index)
    return result


def _rules(
    value: object, group: str, sources: dict[str, dict[str, str]]
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value or len(value) > 128:
        raise OracleFirewallError(
            "ORACLE_RULE_INVALID", f"{group} must contain 1 through 128 rules"
        )
    result = [_rule(item, group, index, sources) for index, item in enumerate(value)]
    if len({item["id"] for item in result}) != len(result):
        raise OracleFirewallError(
            "ORACLE_RULE_INVALID", f"{group} rule identifiers must be unique"
        )
    return result


def capture_intent_handoff(
    root: Path,
    source_path: Path,
    agent: object,
    handoff_id: str,
    out: Path | None = None,
) -> dict[str, Any]:
    """Capture exact supplied intent bytes before a worker starts a candidate."""
    workspace = Path(root).resolve()
    source = _inside(workspace, Path(source_path))
    raw = source.read_bytes()
    if not raw or len(raw) > MAX_BYTES:
        raise OracleFirewallError(
            "ORACLE_HANDOFF_INPUT_INVALID",
            "original intent must contain 1 byte through 1 MiB",
        )
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OracleFirewallError(
            "ORACLE_HANDOFF_INPUT_INVALID", "original intent must be UTF-8 text"
        ) from exc
    identifier = _identifier(handoff_id, "handoff_id")
    identity = normalize_agent_identity(agent, "agent")
    digest = hashlib.sha256(raw).hexdigest()
    stored = (
        workspace / ".factory" / "oracles" / "handoffs" / "sources" / f"{digest}.txt"
    )
    if stored.exists() and stored.read_bytes() != raw:
        raise OracleFirewallError(
            "ORACLE_HANDOFF_COLLISION",
            "existing original-intent snapshot has different bytes",
        )
    if not stored.exists():
        stored.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(
            prefix=f".{stored.name}.", suffix=".tmp", dir=str(stored.parent)
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
            os.replace(temporary, stored)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    core = {
        "schema": HANDOFF_SCHEMA,
        "marker": "ORACLE_HANDOFF_CAPTURED",
        "handoff_id": identifier,
        "captured_at": _now(),
        "handoff_agent": identity,
        "original_intent": {
            "provided_path": source.relative_to(workspace).as_posix(),
            "captured_path": stored.relative_to(workspace).as_posix(),
            "sha256": digest,
            "bytes": len(raw),
        },
        "authority": dict(AUTHORITY),
        "claim_boundary": "Local capture of declared original-intent bytes. The receipt proves stored bytes and declared handoff identity, not a real-world identity or the truthfulness of that declaration.",
    }
    receipt = _hash_receipt(core, "handoff_sha256")
    destination = (
        Path(out)
        if out is not None
        else workspace / ".factory" / "oracles" / "handoffs" / f"{identifier}.json"
    )
    path = _write_new(workspace, destination, receipt, digest_field="handoff_sha256")
    return {**receipt, "path": path.relative_to(workspace).as_posix()}


def verify_intent_handoff(root: Path, handoff_path: Path) -> dict[str, Any]:
    """Verify the immutable original-intent snapshot and return only local integrity facts."""
    workspace = Path(root).resolve()
    try:
        value, source = _read_json(workspace, Path(handoff_path), HANDOFF_SCHEMA)
        if not _valid_receipt(value, HANDOFF_SCHEMA, "handoff_sha256"):
            return {
                "ok": False,
                "marker": "ORACLE_HANDOFF_INVALID",
                "reason": "handoff_sha256_mismatch",
                "authority": dict(AUTHORITY),
            }
        original = value.get("original_intent")
        if not isinstance(original, dict):
            return {
                "ok": False,
                "marker": "ORACLE_HANDOFF_INVALID",
                "reason": "original_intent_missing",
                "authority": dict(AUTHORITY),
            }
        stored = _inside(
            workspace,
            Path(_text(original.get("captured_path"), "original_intent.captured_path")),
        )
        if _file_sha(stored) != _text(
            original.get("sha256"), "original_intent.sha256", limit=64
        ):
            return {
                "ok": False,
                "marker": "ORACLE_HANDOFF_INVALID",
                "reason": "original_intent_sha256_mismatch",
                "authority": dict(AUTHORITY),
            }
        return {
            "ok": True,
            "marker": "ORACLE_HANDOFF_VALID",
            "handoff": value,
            "path": source.relative_to(workspace).as_posix(),
            "authority": dict(AUTHORITY),
        }
    except OracleFirewallError as exc:
        return {
            "ok": False,
            "marker": "ORACLE_HANDOFF_INVALID",
            "reason": exc.code,
            "authority": dict(AUTHORITY),
        }


def _contract_sources(
    root: Path, value: dict[str, Any]
) -> tuple[dict[str, dict[str, str]], dict[str, Any]]:
    handoff_raw = value.get("handoff")
    if not isinstance(handoff_raw, str) or not handoff_raw.strip():
        raise OracleFirewallError(
            "ORACLE_HANDOFF_REQUIRED",
            "handoff must reference a captured original-intent receipt",
        )
    handoff_result = verify_intent_handoff(root, Path(handoff_raw))
    if not handoff_result["ok"]:
        raise OracleFirewallError(
            "ORACLE_HANDOFF_INVALID",
            f"handoff is not valid: {handoff_result['reason']}",
        )
    handoff = handoff_result["handoff"]
    handoff_source = {
        "id": "original-intent",
        "origin": "human_confirmed",
        "path": handoff_result["path"],
        "sha256": _file_sha(_inside(root, Path(handoff_result["path"]))),
    }
    raw_sources = value.get("sources", [])
    if not isinstance(raw_sources, list) or len(raw_sources) > 64:
        raise OracleFirewallError(
            "ORACLE_SOURCE_INVALID", "sources must contain at most 64 objects"
        )
    sources = {"original-intent": handoff_source}
    for index, item in enumerate(raw_sources):
        binding = _source_binding(root, item, index=index)
        if (
            isinstance(item, dict)
            and "sha256" in item
            and binding["sha256"] != item["sha256"]
        ):
            raise OracleFirewallError(
                "ORACLE_SOURCE_STALE", "a bound source changed before sealing"
            )
        if binding["id"] in sources:
            raise OracleFirewallError(
                "ORACLE_SOURCE_INVALID",
                "source identifiers must be unique and may not replace original-intent",
            )
        sources[binding["id"]] = binding
    return sources, handoff


def _contract_identity(candidate: dict[str, Any]) -> tuple[str, int, str, str]:
    contract_id = _identifier(candidate.get("id"), "id")
    version = candidate.get("version")
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or not 1 <= version <= 100_000
    ):
        raise OracleFirewallError(
            "ORACLE_INPUT_INVALID", "version must be an integer between 1 and 100000"
        )
    approved_by = _text(candidate.get("approved_by"), "approved_by", limit=160)
    rationale = _text(
        candidate.get("approval_rationale"), "approval_rationale", limit=1000
    )
    if len(rationale) < 20:
        raise OracleFirewallError(
            "ORACLE_INPUT_INVALID",
            "approval_rationale must explain the named approval in at least 20 characters",
        )
    return contract_id, version, approved_by, rationale


def _validate_scope_list(raw_scope: object) -> list[Any]:
    if not isinstance(raw_scope, list) or not raw_scope or len(raw_scope) > 64:
        raise OracleFirewallError(
            "ORACLE_SCOPE_INVALID",
            "scope_paths must contain 1 through 64 workspace-relative paths",
        )
    return raw_scope


def _normalize_scope_path(raw: object) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise OracleFirewallError(
            "ORACLE_SCOPE_INVALID", "scope path must be non-empty"
        )
    path = Path(raw.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        raise OracleFirewallError(
            "ORACLE_SCOPE_INVALID", "scope paths must be workspace relative"
        )
    return path.as_posix().rstrip("/") or "."


def _contract_scope(candidate: dict[str, Any]) -> list[str]:
    raw_scope = _validate_scope_list(candidate.get("scope_paths"))
    scope_paths = [_normalize_scope_path(raw) for raw in raw_scope]
    if len(set(scope_paths)) != len(scope_paths):
        raise OracleFirewallError("ORACLE_SCOPE_INVALID", "scope paths must be unique")
    return sorted(scope_paths)


def _contract_rules(
    candidate: dict[str, Any], sources: dict[str, dict[str, str]]
) -> dict[str, list[dict[str, Any]]]:
    rules = {
        group: _rules(candidate.get(group), group, sources) for group in RULE_GROUPS
    }
    required_groups = (
        "requirements",
        "forbidden_behaviors",
        "gates",
        "negative_cases",
        "invariants",
        "tests",
    )
    if any(
        not any(item["effect"] != "advisory" for item in rules[group])
        for group in required_groups
    ):
        raise OracleFirewallError(
            "ORACLE_AUTHORITY_REQUIRED",
            "every required rule group needs at least one human or trusted blocking/release rule",
        )
    return rules


def seal_oracle_contract(
    root: Path, input_path: Path, out: Path, *, prd_approval: dict | None = None
) -> dict[str, Any]:
    """Seal a versioned hash contract from named sources before candidate work."""
    workspace = Path(root).resolve()
    candidate, source = _read_json(workspace, Path(input_path), CONTRACT_INPUT_SCHEMA)
    contract_id, version, approved_by, approval_rationale = _contract_identity(
        candidate
    )
    scope_paths = _contract_scope(candidate)
    sources, handoff = _contract_sources(workspace, candidate)
    rules = _contract_rules(candidate, sources)
    core: dict[str, Any] = {
        "schema": CONTRACT_SCHEMA,
        "marker": "ORACLE_CONTRACT_SEALED",
        "id": contract_id,
        "version": version,
        "sealed_at": _now(),
        "approved_by": approved_by,
        "approval_rationale": approval_rationale,
        "input_sha256": _file_sha(source),
        "scope_paths": scope_paths,
        "handoff": {
            "path": _relative(workspace, Path(candidate["handoff"])),
            "handoff_sha256": handoff["handoff_sha256"],
            "original_intent": dict(handoff["original_intent"]),
            "handoff_agent": dict(handoff["handoff_agent"]),
        },
        "sources": [sources[key] for key in sorted(sources)],
        "rules": rules,
        "signature": {
            "state": "hash_sealed",
            "claim_boundary": "A local SHA-256 seal detects content change. It is not an external signer identity proof without a separately verified receipt signature.",
        },
        "authority": dict(AUTHORITY),
        "claim_boundary": "Local provenance and contract integrity only. It does not prove identity, source trust, implementation correctness, a human decision, or release approval.",
    }
    if prd_approval is not None:
        core["prd_approval"] = prd_approval
    sealed = _hash_receipt(core, "contract_sha256")
    path = _write_new(workspace, Path(out), sealed, digest_field="contract_sha256")
    return {**sealed, "path": path.relative_to(workspace).as_posix()}


_PRD_APPROVAL_SCHEMA = "factory.receipt.prd-intent-approval.v1"


def _prd_review_waivers(draft: dict, approval: dict) -> None:
    needed = {item["id"] for item in draft["findings"]}
    waivers = approval.get("waivers", [])
    if not isinstance(waivers, list) or len(waivers) != len(needed):
        raise OracleFirewallError(
            "INTENT_REVIEW_INCOMPLETE",
            "resolve or explicitly waive every remaining review finding",
        )
    seen = set()
    for item in waivers:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("finding_id"), str)
            or item["finding_id"] not in needed
        ):
            raise OracleFirewallError(
                "INTENT_WAIVER_INVALID", "each waiver must name a current finding"
            )
        rationale = _text(item.get("rationale"), "waiver.rationale", limit=1000)
        if len(rationale) < 20 or item["finding_id"] in seen:
            raise OracleFirewallError(
                "INTENT_WAIVER_INVALID",
                "give every finding a distinct, specific rationale",
            )
        seen.add(item["finding_id"])


def _prd_signed_approval(
    root: Path, approval_path: Path, signer: str, issuer: str
) -> tuple[dict, list[str]]:
    from .signed_receipts import SignedReceiptError, bundle_path_for, verify_receipt

    path = _inside(root, approval_path)
    bundle = _inside(root, bundle_path_for(path), exists=False)
    approval, _ = _read_json(root, path, _PRD_APPROVAL_SCHEMA)
    if approval.get("approved_by") != signer:
        raise OracleFirewallError(
            "INTENT_APPROVER_MISMATCH",
            "approval must identify the expected human signer",
        )
    if not bundle.is_file():
        raise OracleFirewallError(
            "INTENT_APPROVAL_UNVERIFIED", "the human approval needs a Sigstore bundle"
        )
    with tempfile.TemporaryDirectory(prefix="factory-prd-approval-") as directory:
        snapshot = Path(directory) / "approval.json"
        snapshots = [(path, snapshot), (bundle, bundle_path_for(snapshot))]
        fingerprints = [
            _copy_prd_approval(source, target) for source, target in snapshots
        ]
        if _read_json(Path(directory), snapshot, _PRD_APPROVAL_SCHEMA)[0] != approval:
            raise OracleFirewallError(
                "INTENT_APPROVAL_UNVERIFIED", "approval changed before verification"
            )
        try:
            result = verify_receipt(
                snapshot, cert_identity=signer, cert_oidc_issuer=issuer
            )
        except SignedReceiptError as exc:
            raise OracleFirewallError(
                "INTENT_APPROVAL_UNVERIFIED", "cannot verify the signed human approval"
            ) from exc
    if result.verdict != "SIGSTORE_IDENTITY_VERIFIED":
        raise OracleFirewallError(
            "INTENT_APPROVAL_UNVERIFIED",
            "require a verified signature on the current approval bytes",
        )
    return approval, fingerprints


def _copy_prd_approval(source: Path, target: Path) -> str:
    with source.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES:
        raise OracleFirewallError(
            "INTENT_APPROVAL_UNVERIFIED", "approval and bundle must be bounded files"
        )
    target.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _prd_oracle_rules(draft: dict) -> dict:
    def rule(identifier, statement):
        return {
            "id": identifier,
            "statement": statement,
            "origin": "human_confirmed",
            "effect": "blocking",
            "source_id": "prd-intent-draft",
            "critical": True,
        }

    rows = draft["assertions"]
    return {
        "requirements": [
            rule(name, item["statement"])
            for name, item in draft["requirements"].items()
        ],
        "forbidden_behaviors": [
            rule(item["id"], item["counterexample_reason"]) for item in rows
        ],
        "gates": [
            {
                **rule(item["id"], item["metric"]),
                "comparison": "equals",
                "value": json.dumps(item["expected"]),
            }
            for item in rows
        ],
        "negative_cases": [
            rule(
                item["id"],
                f"{item['metric']} = {json.dumps(item['counterexample'], ensure_ascii=False)}",
            )
            for item in rows
        ],
        "invariants": [
            rule(item["id"], f"Preserve the sealed assertion digest {item['sha256']}.")
            for item in rows
        ],
        "tests": [
            {**rule(item["id"], item["test"]), "path": item["test"].split("::", 1)[0]}
            for item in rows
        ],
        "exceptions": [
            {
                **rule("waiver-boundary", "Signed waivers resolve intent review only."),
                "source_id": "human-intent-approval",
                "effect": "advisory",
                "critical": False,
            }
        ],
    }


def _prd_oracle_sources(workspace, draft, draft_path, approval_path, approval_hashes):
    from .signed_receipts import bundle_path_for

    return [
        *(
            {"id": name, "origin": "human_confirmed", **source}
            for name, source in zip(
                ("live-prd", "assertion-manifest"), draft["sources"], strict=True
            )
        ),
        {
            "id": "prd-intent-draft",
            "origin": "human_confirmed",
            "path": _relative(workspace, draft_path),
            "sha256": hashlib.sha256(_canonical(draft) + b"\n").hexdigest(),
        },
        {
            "id": "specline-assertions",
            "origin": "human_confirmed",
            "path": _relative(workspace, draft_path.with_name("spec.md")),
            "sha256": draft["spec_sha256"],
        },
        {
            "id": "human-intent-approval",
            "origin": "human_confirmed",
            "path": _relative(workspace, approval_path),
            "sha256": approval_hashes[0],
        },
        {
            "id": "human-approval-bundle",
            "origin": "human_confirmed",
            "path": _relative(workspace, bundle_path_for(approval_path)),
            "sha256": approval_hashes[1],
        },
    ]


def _prd_oracle_input(
    workspace, draft, draft_path, approval_path, approval_hashes, approval
):
    directory = (
        Path(".factory/prd-intents") / draft["draft_sha256"] / approval_hashes[0]
    )
    handoff_path = directory / "handoff.json"
    if _inside(workspace, handoff_path, exists=False).exists():
        handoff = verify_intent_handoff(workspace, handoff_path)
        if (
            not handoff["ok"]
            or handoff["handoff"]["original_intent"]["sha256"]
            != draft["sources"][0]["sha256"]
        ):
            raise OracleFirewallError(
                "INTENT_HANDOFF_INVALID", "the saved source handoff is stale"
            )
    else:
        capture_intent_handoff(
            workspace,
            Path(draft["sources"][0]["path"]),
            {
                "schema": AGENT_IDENTITY_SCHEMA,
                "subject": "prd-intent",
                "provider": "factoryline",
                "model": "deterministic",
            },
            f"prd-{draft['draft_sha256'][:24]}",
            handoff_path,
        )
    return directory / "oracle-input.json", {
        "schema": CONTRACT_INPUT_SCHEMA,
        "id": approval.get("id"),
        "version": approval.get("version"),
        "approved_by": approval["approved_by"],
        "approval_rationale": approval.get("approval_rationale"),
        "scope_paths": approval.get("scope_paths"),
        "handoff": handoff_path.as_posix(),
        "sources": _prd_oracle_sources(
            workspace, draft, draft_path, approval_path, approval_hashes
        ),
        **_prd_oracle_rules(draft),
    }


def seal_prd_intent(
    root: Path,
    draft_path: Path,
    approval_path: Path,
    out: Path,
    *,
    signer: str,
    issuer: str,
) -> dict:
    """Seal a current, reviewed PRD draft using the existing Oracle contract."""
    from .prd_grill import verified_prd_intent

    workspace = root.resolve()
    draft_path = _inside(workspace, draft_path)
    approval_path = _inside(workspace, approval_path)
    draft = verified_prd_intent(workspace, draft_path)
    approval, approval_hashes = _prd_signed_approval(
        workspace, approval_path, signer, issuer
    )
    if approval.get("draft_sha256") != draft["draft_sha256"]:
        raise OracleFirewallError(
            "INTENT_APPROVAL_STALE",
            "the signed approval belongs to a different PRD draft",
        )
    _prd_review_waivers(draft, approval)
    input_path, value = _prd_oracle_input(
        workspace, draft, draft_path, approval_path, approval_hashes, approval
    )
    target = _inside(workspace, input_path, exists=False)
    if target.exists():
        if _read_json(workspace, input_path, CONTRACT_INPUT_SCHEMA)[0] != value:
            raise OracleFirewallError(
                "INTENT_INPUT_CHANGED",
                "the saved Oracle input differs from the approved draft",
            )
    else:
        _write_new(workspace, input_path, value, digest_field="input_sha256")
    return seal_oracle_contract(
        workspace,
        input_path,
        out,
        prd_approval={
            "draft_sha256": draft["draft_sha256"],
            "signer": signer,
            "issuer": issuer,
            "approval_sha256": approval_hashes[0],
            "bundle_sha256": approval_hashes[1],
        },
    )


def _validated_contract_sources(
    root: Path, contract: dict[str, Any]
) -> dict[str, dict[str, str]]:
    raw_sources = contract.get("sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise OracleFirewallError("ORACLE_SOURCE_INVALID", "sources are required")
    sources = {}
    for index, source in enumerate(raw_sources):
        binding = _source_binding(root, source, index=index)
        if binding["id"] in sources:
            raise OracleFirewallError(
                "ORACLE_SOURCE_INVALID", "duplicate source identifier"
            )
        sources[binding["id"]] = binding
    return sources


def _validate_original_intent_binding(
    sources: dict[str, dict[str, str]], contract: dict[str, Any]
) -> None:
    original = sources.get("original-intent")
    if not original or original["path"] != contract.get("handoff", {}).get("path"):
        raise OracleFirewallError(
            "ORACLE_SOURCE_INVALID", "original intent source must bind the handoff"
        )


def _validate_contract_rule_groups(
    contract: dict[str, Any], sources: dict[str, dict[str, str]]
) -> None:
    rules = contract.get("rules")
    if not isinstance(rules, dict) or set(rules) != set(RULE_GROUPS):
        raise OracleFirewallError("ORACLE_RULE_INVALID", "all rule groups required")
    for group in RULE_GROUPS:
        _validate_contract_rule_group(group, rules[group], sources)


def _validate_contract_rule_group(
    group: str, value: object, sources: dict[str, dict[str, str]]
) -> None:
    validated = _rules(value, group, sources)
    if group != "exceptions" and not any(
        item["effect"] != "advisory" for item in validated
    ):
        raise OracleFirewallError(
            "ORACLE_AUTHORITY_REQUIRED", "authoritative rule required"
        )


def _validate_contract_rules(root: Path, contract: dict[str, Any]) -> None:
    """Reapply constructor rule constraints before trusting a local hash seal."""
    sources = _validated_contract_sources(root, contract)
    _validate_original_intent_binding(sources, contract)
    _validate_contract_rule_groups(contract, sources)


def _verify_sources(root: Path, contract: dict[str, Any]) -> list[dict[str, str]]:
    stale: list[dict[str, str]] = []
    source_list = contract.get("sources")
    if not isinstance(source_list, list):
        return [{"id": "sources", "reason": "missing"}]
    for source in source_list:
        if not isinstance(source, dict):
            stale.append({"id": "unknown", "reason": "invalid"})
            continue
        source_id = str(source.get("id") or "unknown")
        try:
            path = _inside(root, Path(_text(source.get("path"), "source.path")))
            if _file_sha(path) != _text(
                source.get("sha256"), "source.sha256", limit=64
            ):
                stale.append({"id": source_id, "reason": "sha256_mismatch"})
        except OracleFirewallError as exc:
            stale.append({"id": source_id, "reason": exc.code})
    return stale


def verify_oracle_contract(root: Path, contract_path: Path) -> dict[str, Any]:
    """Verify the contract digest, original handoff, and every bound source."""
    workspace = Path(root).resolve()
    try:
        contract, source = _read_json(workspace, Path(contract_path), CONTRACT_SCHEMA)
        if not _valid_receipt(contract, CONTRACT_SCHEMA, "contract_sha256"):
            return {
                "ok": False,
                "marker": "ORACLE_CONTRACT_INVALID",
                "reason": "contract_sha256_mismatch",
                "authority": dict(AUTHORITY),
            }
        handoff = contract.get("handoff")
        if not isinstance(handoff, dict):
            return {
                "ok": False,
                "marker": "ORACLE_CONTRACT_INVALID",
                "reason": "handoff_missing",
                "authority": dict(AUTHORITY),
            }
        handoff_result = verify_intent_handoff(
            workspace, Path(_text(handoff.get("path"), "handoff.path"))
        )
        if not handoff_result["ok"] or handoff_result["handoff"].get(
            "handoff_sha256"
        ) != handoff.get("handoff_sha256"):
            return {
                "ok": False,
                "marker": "ORACLE_CONTRACT_INVALID",
                "reason": "handoff_binding_invalid",
                "authority": dict(AUTHORITY),
            }
        stale = _verify_sources(workspace, contract)
        if stale:
            return {
                "ok": False,
                "marker": "ORACLE_CONTRACT_SOURCE_STALE",
                "reason": "bound_source_changed",
                "stale_sources": stale,
                "contract": contract,
                "path": source.relative_to(workspace).as_posix(),
                "authority": dict(AUTHORITY),
            }
        _validate_contract_rules(workspace, contract)
        return {
            "ok": True,
            "marker": "ORACLE_CONTRACT_VALID",
            "contract": contract,
            "path": source.relative_to(workspace).as_posix(),
            "authority": dict(AUTHORITY),
        }
    except OracleFirewallError as exc:
        return {
            "ok": False,
            "marker": "ORACLE_CONTRACT_INVALID",
            "reason": exc.code,
            "authority": dict(AUTHORITY),
        }


def _source_justification(
    contract: dict[str, Any], rule: dict[str, Any] | None
) -> dict[str, Any]:
    source_id = rule.get("source_id") if isinstance(rule, dict) else None
    source = next(
        (
            item
            for item in contract.get("sources", [])
            if isinstance(item, dict) and item.get("id") == source_id
        ),
        None,
    )
    return {
        "approved_by": contract.get("approved_by"),
        "approval_rationale": contract.get("approval_rationale"),
        "source_id": source_id,
        "source": source,
        "rule_origin": rule.get("origin") if isinstance(rule, dict) else None,
    }


def _rules_by_id(value: object) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in value if isinstance(item, dict)}


def _difference_event(
    code: str,
    group: str,
    rule_id: str,
    prior: dict[str, Any] | None,
    later: dict[str, Any] | None,
    candidate: dict[str, Any],
    *,
    changed_fields: list[str] | None = None,
) -> dict[str, Any]:
    event = {
        "code": code,
        "group": group,
        "rule_id": rule_id,
        "before": prior,
        "after": later,
    }
    if changed_fields is not None:
        event["changed_fields"] = changed_fields
    event["justification"] = _source_justification(candidate, later)
    return event


def _removed_rule_events(
    group: str,
    rule_id: str,
    prior: dict[str, Any],
    candidate: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if prior.get("effect") == "advisory":
        review = _difference_event(
            "advisory_rule_removed", group, rule_id, prior, None, candidate
        )
        return [], [review]
    code = (
        "negative_case_removed"
        if group == "negative_cases"
        else "required_rule_removed"
    )
    weakening = _difference_event(code, group, rule_id, prior, None, candidate)
    return [weakening], []


def _authority_weakening_events(
    group: str,
    rule_id: str,
    prior: dict[str, Any],
    later: dict[str, Any],
    candidate: dict[str, Any],
) -> tuple[list[dict[str, Any]], bool]:
    weakening: list[dict[str, Any]] = []
    weakened = False
    if later.get("effect") == "advisory" and prior.get("effect") != "advisory":
        weakening.append(
            _difference_event(
                "gate_effect_relaxed", group, rule_id, prior, later, candidate
            )
        )
        weakened = True
    if (
        prior.get("origin") in AUTHORITY_ORIGINS
        and later.get("origin") not in AUTHORITY_ORIGINS
    ):
        weakening.append(
            _difference_event(
                "provenance_downgraded", group, rule_id, prior, later, candidate
            )
        )
        weakened = True
    return weakening, weakened


def _gate_threshold_lowered(
    prior_value: Any, later_value: Any, comparison: str
) -> bool:
    return (
        comparison == "gte"
        and isinstance(prior_value, (int, float))
        and isinstance(later_value, (int, float))
        and later_value < prior_value
    )


def _gate_tolerance_widened(
    prior_value: Any, later_value: Any, comparison: str
) -> bool:
    return (
        comparison == "lte"
        and isinstance(prior_value, (int, float))
        and isinstance(later_value, (int, float))
        and later_value > prior_value
    )


def _gate_weakening_events(
    group: str,
    rule_id: str,
    prior: dict[str, Any],
    later: dict[str, Any],
    candidate: dict[str, Any],
) -> list[dict[str, Any]]:
    prior_value, later_value = prior.get("value"), later.get("value")
    comparison = prior.get("comparison")
    events = []
    if _gate_threshold_lowered(prior_value, later_value, comparison):
        events.append(
            _difference_event(
                "threshold_lowered", group, rule_id, prior, later, candidate
            )
        )
    if _gate_tolerance_widened(prior_value, later_value, comparison):
        events.append(
            _difference_event(
                "tolerance_widened", group, rule_id, prior, later, candidate
            )
        )
    return events


def _changed_rule_fields(
    group: str, prior: dict[str, Any], later: dict[str, Any]
) -> list[str]:
    fields = list(SEMANTIC_RULE_FIELDS)
    if group == "gates":
        fields.extend(("comparison", "value"))
    if group == "tests":
        fields.append("path")
    return [field for field in fields if prior.get(field) != later.get(field)]


def _rewrite_code(group: str) -> str:
    return (
        "negative_proof_rewritten"
        if group == "negative_cases"
        else "test_rewritten"
        if group == "tests"
        else "blocking_rule_rewritten"
    )


def _existing_rule_events(
    group: str,
    rule_id: str,
    prior: dict[str, Any],
    later: dict[str, Any],
    candidate: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    weakening, weakened = _authority_weakening_events(
        group, rule_id, prior, later, candidate
    )
    changed_fields = _changed_rule_fields(group, prior, later)
    gate_events = []
    if group == "gates":
        gate_events = _gate_weakening_events(group, rule_id, prior, later, candidate)
    weakening.extend(gate_events)
    weakened = weakened or bool(gate_events)
    review = []
    if changed_fields and not weakened:
        review.append(
            _difference_event(
                _rewrite_code(group),
                group,
                rule_id,
                prior,
                later,
                candidate,
                changed_fields=changed_fields,
            )
        )
    return weakening, review


def _added_rule_events(
    group: str,
    rule_id: str,
    later: dict[str, Any],
    candidate: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if group == "exceptions":
        event = _difference_event(
            "exception_added", group, rule_id, None, later, candidate
        )
        return [event], []
    code = "negative_case_added" if group == "negative_cases" else "blocking_rule_added"
    event = _difference_event(code, group, rule_id, None, later, candidate)
    return [], [event]


def _semantic_group_differences(
    group: str,
    before: dict[str, Any],
    after: dict[str, Any],
    candidate: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    prior_rules = _rules_by_id(before.get(group, []))
    candidate_rules = _rules_by_id(after.get(group, []))
    weakening: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    for rule_id, prior in prior_rules.items():
        later = candidate_rules.get(rule_id)
        if later is None:
            removed_weakening, removed_review = _removed_rule_events(
                group, rule_id, prior, candidate
            )
            weakening.extend(removed_weakening)
            review.extend(removed_review)
            continue
        rule_weakening, rule_review = _existing_rule_events(
            group, rule_id, prior, later, candidate
        )
        weakening.extend(rule_weakening)
        review.extend(rule_review)
    for rule_id, later in candidate_rules.items():
        if rule_id in prior_rules:
            continue
        added_weakening, added_review = _added_rule_events(
            group, rule_id, later, candidate
        )
        weakening.extend(added_weakening)
        review.extend(added_review)
    return weakening, review


def _semantic_differences(
    previous: dict[str, Any], candidate: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate demonstrable weakening from a change needing named review.

    A contract comparison must never treat an addition or rewrite as invisible
    merely because it is not mechanically provable to be a relaxation.  The
    former is an authority-changing event for a human; the latter is a hard
    stop because it removes or relaxes an existing obligation.
    """
    weakening: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    before = previous.get("rules", {})
    after = candidate.get("rules", {})
    for group in RULE_GROUPS:
        group_weakening, group_review = _semantic_group_differences(
            group, before, after, candidate
        )
        weakening.extend(group_weakening)
        review.extend(group_review)
    return weakening, review


def compare_oracle_contracts(
    root: Path, prior_path: Path, candidate_path: Path, out: Path | None = None
) -> dict[str, Any]:
    """Report semantic oracle weakening; the report itself changes no authority."""
    workspace = Path(root).resolve()
    prior_result = verify_oracle_contract(workspace, Path(prior_path))
    candidate_result = verify_oracle_contract(workspace, Path(candidate_path))
    if not prior_result["ok"] or not candidate_result["ok"]:
        reason = {
            "prior": prior_result.get("reason"),
            "candidate": candidate_result.get("reason"),
        }
        core = {
            "schema": DRIFT_SCHEMA,
            "marker": "E_ORACLE_WEAKENING",
            "verdict": "BLOCKED",
            "reason": "contract_invalid_or_stale",
            "contracts": {"prior": str(prior_path), "candidate": str(candidate_path)},
            "findings": [],
            "verification": reason,
            "authority": dict(AUTHORITY),
            "claim_boundary": "A blocked local comparison requires human review; it does not decide the successor contract.",
        }
    else:
        weakening, review = _semantic_differences(
            prior_result["contract"], candidate_result["contract"]
        )
        if weakening:
            marker, verdict, reason = (
                "E_ORACLE_WEAKENING",
                "BLOCKED",
                "semantic_weakening",
            )
        elif review:
            marker, verdict, reason = (
                "ORACLE_DRIFT_REVIEW_REQUIRED",
                "REVIEW_REQUIRED",
                "semantic_change_requires_review",
            )
        else:
            marker, verdict, reason = (
                "ORACLE_DRIFT_CLEAR",
                "CLEAR",
                "no_semantic_difference",
            )
        core = {
            "schema": DRIFT_SCHEMA,
            "marker": marker,
            "verdict": verdict,
            "reason": reason,
            "contracts": {
                "prior": {
                    "path": prior_result["path"],
                    "contract_sha256": prior_result["contract"]["contract_sha256"],
                },
                "candidate": {
                    "path": candidate_result["path"],
                    "contract_sha256": candidate_result["contract"]["contract_sha256"],
                },
            },
            "findings": [*weakening, *review],
            "weakening_findings": weakening,
            "review_findings": review,
            "authority": dict(AUTHORITY),
            "claim_boundary": "The report detects contract weakening and other semantic changes. A named reviewer must decide whether to retain or replace the baseline through a separately sealed contract.",
        }
    receipt = _hash_receipt(core, "drift_sha256")
    if out is not None:
        path = _write_new(workspace, Path(out), receipt, digest_field="drift_sha256")
        return {**receipt, "path": path.relative_to(workspace).as_posix()}
    return receipt


def _challenge_boundary_cases(rule: dict[str, Any]) -> list[dict[str, Any]]:
    """Describe exact gate edges without executing a mutation."""
    comparison = rule.get("comparison")
    value = rule.get("value")
    if comparison == "present":
        return [
            {"relation": "present", "value": True},
            {"relation": "missing", "value": False},
        ]
    if (
        comparison in {"gte", "lte"}
        and isinstance(value, (int, float))
        and not isinstance(value, bool)
    ):
        step = 1 if isinstance(value, int) else max(abs(value) * 0.01, 0.001)
        return [
            {"relation": "below", "value": value - step},
            {"relation": "at", "value": value},
            {"relation": "above", "value": value + step},
        ]
    if comparison == "equals":
        return [
            {"relation": "equal", "value": value},
            {"relation": "not_equal", "value": None},
        ]
    return []


def _challenge_cases(contract: dict[str, Any]) -> list[dict[str, Any]]:
    mutations = {
        "requirements": "invert_required_outcome_in_implementation",
        "forbidden_behaviors": "enable_forbidden_behavior_in_implementation",
        "gates": "cross_declared_gate_boundary_in_implementation",
        "negative_cases": "accept_declared_negative_case_in_implementation",
        "invariants": "violate_invariant_in_implementation",
        "tests": "mutate_implementation_so_declared_test_must_fail",
    }
    cases: list[dict[str, Any]] = []
    for group in (
        "requirements",
        "forbidden_behaviors",
        "gates",
        "negative_cases",
        "invariants",
        "tests",
    ):
        for rule in contract["rules"][group]:
            if rule["critical"]:
                cases.append(
                    {
                        "id": f"{group}:{rule['id']}",
                        "group": group,
                        "rule_id": rule["id"],
                        "target": "implementation",
                        "mutation": mutations[group],
                        "source_id": rule["source_id"],
                        "expected": "killed",
                        "boundary_cases": _challenge_boundary_cases(rule),
                    }
                )
    return sorted(cases, key=lambda item: item["id"])


def _challenge_independence() -> dict[str, Any]:
    return {
        "worker_may_not_select_cases": True,
        "verifier_may_not_edit_contract": True,
        "verifier_may_not_edit_candidate": True,
        "target": "implementation",
    }


def _challenge_core(verified: dict[str, Any]) -> dict[str, Any]:
    contract = verified["contract"]
    cases = _challenge_cases(contract)
    if not cases:
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_BLOCKED",
            "contract declares no critical implementation challenge",
        )
    return {
        "schema": CHALLENGE_SCHEMA,
        "marker": "ORACLE_CHALLENGE_COMPILED",
        "contract": {
            "path": verified["path"],
            "contract_sha256": contract["contract_sha256"],
        },
        "cases": cases,
        "independence": _challenge_independence(),
        "authority": dict(AUTHORITY),
        "claim_boundary": "A local challenge plan. It defines independent implementation-targeted evidence to collect and does not mutate code or tests.",
    }


def compile_oracle_challenge(
    root: Path, contract_path: Path, out: Path | None = None
) -> dict[str, Any]:
    """Compile independent implementation-targeted counterfactual work."""
    workspace = Path(root).resolve()
    verified = verify_oracle_contract(workspace, Path(contract_path))
    if not verified["ok"]:
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_BLOCKED",
            f"contract is not eligible: {verified['reason']}",
        )
    core = _challenge_core(verified)
    receipt = _hash_receipt(core, "challenge_sha256")
    if out is not None:
        path = _write_new(
            workspace, Path(out), receipt, digest_field="challenge_sha256"
        )
        return {**receipt, "path": path.relative_to(workspace).as_posix()}
    return receipt


def _validated_challenge_contract(
    workspace: Path, plan: dict[str, Any]
) -> dict[str, Any]:
    contract = plan.get("contract")
    if not isinstance(contract, dict) or set(contract) != {"path", "contract_sha256"}:
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_INVALID", "challenge plan contract binding is invalid"
        )
    verified = verify_oracle_contract(
        workspace, Path(_text(contract["path"], "challenge.contract.path", limit=512))
    )
    if not verified.get("ok") or verified["contract"].get(
        "contract_sha256"
    ) != contract.get("contract_sha256"):
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_INVALID",
            "challenge plan is not bound to the current sealed contract",
        )
    return verified


def validate_oracle_challenge_plan(root: Path, value: object) -> dict[str, Any]:
    """Validate a compiled challenge against the current sealed contract.

    Consumers use this rather than trusting a challenge marker or digest alone:
    the contract it names must still be an eligible, current local contract.
    """
    workspace = Path(root).resolve()
    if not _valid_receipt(value, CHALLENGE_SCHEMA, "challenge_sha256"):
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_INVALID", "challenge plan hash or schema is invalid"
        )
    plan = value
    if (
        plan.get("marker") != "ORACLE_CHALLENGE_COMPILED"
        or plan.get("authority") != AUTHORITY
    ):
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_INVALID", "challenge plan marker or authority is invalid"
        )
    verified = _validated_challenge_contract(workspace, plan)
    if plan.get("independence") != _challenge_independence():
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_INVALID",
            "challenge plan independence boundary is invalid",
        )
    cases = plan.get("cases")
    if cases != _challenge_cases(verified["contract"]):
        raise OracleFirewallError(
            "ORACLE_CHALLENGE_INVALID",
            "challenge cases do not exactly match the current sealed contract",
        )
    return plan


def _challenge_failure(reason: str, *, detail: str | None = None) -> dict[str, Any]:
    failure = {
        "ok": False,
        "marker": "ORACLE_CHALLENGE_FAILED",
        "reason": reason,
        "authority": dict(AUTHORITY),
    }
    if detail is not None:
        failure["detail"] = detail
    return failure


def _challenge_observations(
    value: object, expected: set[str]
) -> tuple[dict[str, str], str | None]:
    if not isinstance(value, list):
        return {}, "cases_missing"
    observed: dict[str, str] = {}
    for item in value:
        if not isinstance(item, dict) or set(item) != {"id", "outcome"}:
            return {}, "cases_invalid"
        identifier, outcome = item.get("id"), item.get("outcome")
        if not isinstance(identifier, str) or outcome not in {"killed", "survived"}:
            return {}, "cases_invalid"
        if identifier in observed:
            return {}, "cases_duplicated"
        observed[identifier] = outcome
    if set(observed) - expected:
        return observed, "cases_unexpected"
    return observed, None


def _challenge_result_header(
    result: dict[str, Any], plan: dict[str, Any]
) -> tuple[str, str]:
    if result.get("challenge_sha256") != plan.get("challenge_sha256"):
        raise OracleFirewallError(
            "challenge_binding_mismatch", "result does not bind the challenge plan"
        )
    worker = _text(result.get("worker_subject"), "worker_subject", limit=160)
    verifier = _text(result.get("verifier_subject"), "verifier_subject", limit=160)
    if worker == verifier:
        raise OracleFirewallError(
            "independence_subject_collision", "worker and verifier subjects must differ"
        )
    if result.get("target") != "implementation":
        raise OracleFirewallError(
            "challenge_target_is_not_implementation",
            "challenge result must target implementation",
        )
    return worker, verifier


def verify_oracle_challenge_result(
    root: Path, plan_path: Path, result_path: Path
) -> dict[str, Any]:
    """Verify that an independent context challenged implementation rather than tests."""
    workspace = Path(root).resolve()
    plan, plan_source = _read_json(workspace, Path(plan_path), CHALLENGE_SCHEMA)
    result, result_source = _read_json(
        workspace, Path(result_path), CHALLENGE_RESULT_SCHEMA
    )
    if not _valid_receipt(plan, CHALLENGE_SCHEMA, "challenge_sha256"):
        return _challenge_failure("challenge_sha256_mismatch")
    try:
        validate_oracle_challenge_plan(workspace, plan)
    except OracleFirewallError as exc:
        return _challenge_failure("challenge_plan_invalid_or_stale", detail=exc.code)
    try:
        worker, verifier = _challenge_result_header(result, plan)
    except OracleFirewallError as exc:
        return _challenge_failure(exc.code)
    expected = {item["id"] for item in plan.get("cases", []) if isinstance(item, dict)}
    observed, failure = _challenge_observations(result.get("cases"), expected)
    if failure is not None:
        return _challenge_failure(failure)
    missing = sorted(expected - set(observed))
    survivors = sorted(
        identifier
        for identifier, outcome in observed.items()
        if identifier in expected and outcome == "survived"
    )
    ok = not missing and not survivors and set(observed) == expected
    return {
        "schema": CHALLENGE_RESULT_SCHEMA,
        "ok": ok,
        "marker": "ORACLE_CHALLENGE_VERIFIED" if ok else "ORACLE_CHALLENGE_FAILED",
        "plan_path": plan_source.relative_to(workspace).as_posix(),
        "result_path": result_source.relative_to(workspace).as_posix(),
        "worker_subject": worker,
        "verifier_subject": verifier,
        "missing_cases": missing,
        "surviving_cases": survivors,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Receipt syntax and declared independence only; it is not proof that the independent verifier identity or underlying execution was authentic.",
    }


def _verified_incident_contract(workspace: Path, contract_path: Path) -> dict[str, Any]:
    contract_result = verify_oracle_contract(workspace, Path(contract_path))
    if not contract_result["ok"]:
        raise OracleFirewallError(
            "ORACLE_INCIDENT_BLOCKED",
            "incident contract must verify before it can identify the affected agent",
        )
    return contract_result


def _validate_incident_drift_state(drift: dict[str, Any]) -> None:
    required_state = (drift.get("marker"), drift.get("verdict"), drift.get("reason"))
    if not _valid_receipt(drift, DRIFT_SCHEMA, "drift_sha256") or required_state != (
        "E_ORACLE_WEAKENING",
        "BLOCKED",
        "semantic_weakening",
    ):
        raise OracleFirewallError(
            "ORACLE_INCIDENT_INVALID",
            "incident requires a hash-valid blocked weakening report",
        )


def _incident_contracts(
    drift: dict[str, Any],
) -> tuple[object, object, object]:
    weakening = drift.get("weakening_findings")
    contracts = drift.get("contracts")
    prior = contracts.get("prior") if isinstance(contracts, dict) else None
    candidate = contracts.get("candidate") if isinstance(contracts, dict) else None
    return weakening, prior, candidate


def _validate_incident_weakening(weakening: object) -> None:
    if not isinstance(weakening, list) or not weakening:
        raise OracleFirewallError(
            "ORACLE_INCIDENT_INVALID",
            "incident report must contain a non-empty weakening finding set",
        )


def _validate_incident_baseline(prior: object, contract_result: dict[str, Any]) -> None:
    if (
        not isinstance(prior, dict)
        or prior.get("contract_sha256")
        != contract_result["contract"]["contract_sha256"]
    ):
        raise OracleFirewallError(
            "ORACLE_INCIDENT_INVALID",
            "incident contract must be the report's verified baseline contract",
        )


def _validate_incident_contract_paths(prior: object, candidate: object) -> None:
    if (
        not isinstance(prior, dict)
        or not isinstance(candidate, dict)
        or not isinstance(prior.get("path"), str)
        or not isinstance(candidate.get("path"), str)
    ):
        raise OracleFirewallError(
            "ORACLE_INCIDENT_INVALID",
            "incident report must bind two local contract paths",
        )


def _verify_incident_reconstruction(
    workspace: Path,
    drift: dict[str, Any],
    prior: dict[str, Any],
    candidate: dict[str, Any],
) -> None:
    reconstructed = compare_oracle_contracts(
        workspace, Path(prior["path"]), Path(candidate["path"])
    )
    if reconstructed.get("drift_sha256") != drift.get("drift_sha256"):
        raise OracleFirewallError(
            "ORACLE_INCIDENT_INVALID",
            "incident drift does not match the reconstructed contract comparison",
        )


def _verified_incident_drift(
    workspace: Path, contract_result: dict[str, Any], drift_path: Path
) -> tuple[dict[str, Any], Path]:
    drift, source = _read_json(workspace, Path(drift_path), DRIFT_SCHEMA)
    _validate_incident_drift_state(drift)
    weakening, prior, candidate = _incident_contracts(drift)
    _validate_incident_weakening(weakening)
    _validate_incident_baseline(prior, contract_result)
    _validate_incident_contract_paths(prior, candidate)
    _verify_incident_reconstruction(workspace, drift, prior, candidate)
    return drift, source


def _incident_destination(
    workspace: Path, out: Path | None, identity: dict[str, str], digest: str
) -> Path:
    if out is not None:
        return Path(out)
    subject = identity["subject"].replace("/", "_")
    return (
        workspace
        / ".factory"
        / "oracles"
        / "incidents"
        / f"{subject}-{digest[:12]}.json"
    )


def record_oracle_incident(
    root: Path,
    agent: object,
    contract_path: Path,
    drift_path: Path,
    out: Path | None = None,
) -> dict[str, Any]:
    """Record a local demotion fact for a reconstructed weakening report."""
    workspace = Path(root).resolve()
    identity = normalize_agent_identity(agent, "agent")
    contract_result = _verified_incident_contract(workspace, Path(contract_path))
    drift, source = _verified_incident_drift(
        workspace, contract_result, Path(drift_path)
    )
    core = {
        "schema": INCIDENT_SCHEMA,
        "marker": "ORACLE_AUTONOMY_DEMOTED",
        "recorded_at": _now(),
        "agent": identity,
        "contract_sha256": contract_result["contract"]["contract_sha256"],
        "drift_path": source.relative_to(workspace).as_posix(),
        "drift_sha256": drift["drift_sha256"],
        "failure_class": "oracle_weakening",
        "tier": "human_controlled",
        "requalification_clean_runs": 5,
        "authority": dict(AUTHORITY),
        "claim_boundary": "Local demotion evidence only. It does not establish real-world agent identity or grant an automatic future promotion.",
    }
    receipt = _hash_receipt(core, "incident_sha256")
    destination = _incident_destination(
        workspace, out, identity, receipt["incident_sha256"]
    )
    path = _write_new(workspace, destination, receipt, digest_field="incident_sha256")
    return {**receipt, "path": path.relative_to(workspace).as_posix()}


def oracle_incidents_for_agent(
    root: Path, identity: dict[str, Any]
) -> list[dict[str, Any]]:
    """Return only hash-valid local incidents matching one declared agent identity."""
    workspace = Path(root).resolve()
    subject = identity.get("subject") if isinstance(identity, dict) else None
    digest = identity.get("identity_sha256") if isinstance(identity, dict) else None
    current: list[dict[str, Any]] = []
    # Every valid demotion is relevant to earned autonomy.  Truncating this
    # history can silently revive an agent after enough unrelated incidents.
    for path in sorted(
        (workspace / ".factory" / "oracles" / "incidents").glob("*.json")
    ):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            if (
                _valid_receipt(value, INCIDENT_SCHEMA, "incident_sha256")
                and value.get("agent", {}).get("subject") == subject
                and value.get("agent", {}).get("identity_sha256") == digest
            ):
                current.append(
                    {**value, "path": path.relative_to(workspace).as_posix()}
                )
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            TypeError,
            ValueError,
        ):
            continue
    return current


def admission_oracle_decision(
    root: Path, contract_path: Path, requested_autonomy: str, request_paths: list[str]
) -> dict[str, Any]:
    """Check the pre-run contract binding used by an external admission packet."""
    verified = verify_oracle_contract(root, Path(contract_path))
    if not verified["ok"]:
        raise OracleFirewallError(
            "ORACLE_ADMISSION_PAUSED",
            f"oracle contract is not current: {verified['reason']}",
        )
    contract = verified["contract"]
    unresolved = [
        item
        for group in contract["rules"].values()
        for item in group
        if item.get("origin") == "agent_proposed" and item.get("effect") == "advisory"
    ]
    if requested_autonomy == "autonomous" and unresolved:
        raise OracleFirewallError(
            "ORACLE_ADMISSION_PAUSED",
            "autonomous work requires human or trusted disposition of every agent-proposed rule",
        )
    scope = contract["scope_paths"]
    for path in request_paths:
        if not any(
            item == "." or path == item or path.startswith(item.rstrip("/") + "/")
            for item in scope
        ):
            raise OracleFirewallError(
                "ORACLE_SCOPE_ESCAPE",
                "admission path is outside the sealed oracle contract",
            )
    return {
        "marker": "ORACLE_ADMISSION_READY",
        "contract_path": verified["path"],
        "contract_sha256": contract["contract_sha256"],
        "requested_autonomy": requested_autonomy,
        "scope_paths": scope,
        "advisory_proposal_count": len(unresolved),
        "authority": dict(AUTHORITY),
    }


def initialize_oracle_firewall(
    root: Path,
    out_dir: Path,
    source_path: Path,
    agent: object,
    contract_id: str,
    scope_paths: list[str],
    *,
    appforge: bool = False,
) -> dict[str, Any]:
    """Create an intentionally incomplete, source-bound operator workspace.

    The initializer captures original bytes but does not create an approving
    contract.  The named human must still supply each obligation, forbidden
    behavior, gate value, and source-backed approval before sealing.
    """
    workspace = Path(root).resolve()
    destination = _inside(workspace, Path(out_dir), exists=False)
    if destination.exists():
        raise OracleFirewallError(
            "ORACLE_INIT_OUTPUT_EXISTS",
            "init destination already exists; choose a new empty directory",
        )
    identifier = _identifier(contract_id, "contract_id")
    safe_scope: list[str] = []
    for item in scope_paths:
        path = Path(_text(item, "scope_path").replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts:
            raise OracleFirewallError(
                "ORACLE_SCOPE_INVALID", "scope paths must be workspace relative"
            )
        safe_scope.append(path.as_posix().rstrip("/") or ".")
    if not safe_scope or len(set(safe_scope)) != len(safe_scope):
        raise OracleFirewallError(
            "ORACLE_SCOPE_INVALID", "scope paths must be non-empty and unique"
        )
    destination.mkdir(parents=True, exist_ok=False)
    handoff = capture_intent_handoff(
        workspace,
        Path(source_path),
        agent,
        f"{identifier}-handoff",
        destination / "handoff.json",
    )
    contract_template = {
        "schema": CONTRACT_INPUT_SCHEMA,
        "id": identifier,
        "version": 1,
        "approved_by": "REPLACE_WITH_NAMED_HUMAN",
        "approval_rationale": "REPLACE_WITH_A_SOURCE_BACKED_EXPLANATION_OF_WHY_THE_ORACLE_IS_CORRECT",
        "scope_paths": safe_scope,
        "handoff": handoff["path"],
        "sources": [],
        "requirements": [],
        "forbidden_behaviors": [],
        "gates": [],
        "exceptions": [],
        "negative_cases": [],
        "invariants": [],
        "tests": [],
    }
    challenge_template = {
        "schema": CHALLENGE_RESULT_SCHEMA,
        "challenge_sha256": "REPLACE_WITH_COMPILED_CHALLENGE_SHA256",
        "worker_subject": "REPLACE_WITH_WORKER_SUBJECT",
        "verifier_subject": "REPLACE_WITH_INDEPENDENT_VERIFIER_SUBJECT",
        "target": "implementation",
        "cases": [],
    }
    _atomic_json(destination / "oracle-contract-input.json", contract_template)
    _atomic_json(destination / "independent-challenge-result.json", challenge_template)
    lines = [
        "# Oracle Firewall: next safe actions",
        "",
        "1. Keep `handoff.json` immutable. It is the byte-for-byte original intent source.",
        "2. Add only named human-confirmed or trusted-source blocking/release rules to `oracle-contract-input.json`.",
        "3. Record every agent-proposed or observed-production rule as advisory until a human promotes it with a named source.",
        "4. Seal the contract: `factory oracle seal --root . --input <this-folder>/oracle-contract-input.json --out .factory/oracles/contracts/<id>.json`.",
        "5. Compile a separate implementation-targeted challenge and have a verifier context report every case.",
        "6. Review the Source -> obligation -> forbidden behavior -> gate -> test -> evidence -> decision chain in Graph Ops before any external run.",
        "",
        "Boundary: this workspace does not approve, mutate a candidate, invoke a verifier, access credentials, or release anything.",
    ]
    if appforge:
        _atomic_json(
            destination / "appforge-policy-authority-template.json",
            {
                "schema": "factory.appforge.oracle-authority.v1",
                "contract_path": "REPLACE_WITH_SEALED_ORACLE_CONTRACT_PATH",
                "candidate": {
                    "bundle_identifier": "REPLACE",
                    "version": "REPLACE",
                    "build_number": "REPLACE",
                    "source_commit": "REPLACE",
                },
                "policy_sources": [],
                "human_reviewer": "REPLACE_WITH_NAMED_RELEASE_OWNER",
                "claim_boundary": "Template only; it is not App Review evidence, TestFlight state, submission, certification, or approval.",
            },
        )
        lines.append(
            "7. For AppForge, bind the exact candidate plus policy sources through the Oracle Authority template before the submission dossier can be marked authority-complete."
        )
    (destination / "NEXT_STEPS.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    core = {
        "schema": "factory.oracle-firewall-init-receipt.v1",
        "marker": "ORACLE_FIREWALL_INIT_READY",
        "created_at": _now(),
        "contract_id": identifier,
        "handoff_path": handoff["path"],
        "scope_paths": sorted(safe_scope),
        "appforge_template": appforge,
        "action_summary": "Capture exact original intent and create deliberately incomplete provenance, challenge, and AppForge authority templates for a named human to complete.",
        "authority": dict(AUTHORITY),
        "claim_boundary": "Local setup only; no gate is approved or evaluated, no agent run starts, and no provider or store action occurs.",
    }
    receipt = _hash_receipt(core, "receipt_sha256")
    _atomic_json(destination / "oracle-firewall-init-receipt.json", receipt)
    return {
        **receipt,
        "path": (destination / "oracle-firewall-init-receipt.json")
        .relative_to(workspace)
        .as_posix(),
    }


def oracle_firewall_projection(root: Path) -> dict[str, Any]:
    """Read hash-valid Oracle artifacts for Graph Ops, MCP, and IDE presentation."""
    workspace = Path(root).resolve()
    contracts: list[dict[str, Any]] = []
    drifts: list[dict[str, Any]] = []
    challenges: list[dict[str, Any]] = []
    incidents: list[dict[str, Any]] = []
    invalid: list[str] = []
    for directory, schema, digest, collection in (
        ("contracts", CONTRACT_SCHEMA, "contract_sha256", contracts),
        ("drifts", DRIFT_SCHEMA, "drift_sha256", drifts),
        ("challenges", CHALLENGE_SCHEMA, "challenge_sha256", challenges),
        ("incidents", INCIDENT_SCHEMA, "incident_sha256", incidents),
    ):
        for path in sorted(
            (workspace / ".factory" / "oracles" / directory).glob("*.json")
        )[:200]:
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                if _valid_receipt(value, schema, digest):
                    collection.append(
                        {
                            "path": path.relative_to(workspace).as_posix(),
                            "marker": value.get("marker"),
                            "sha256": value.get(digest),
                            "id": value.get("id"),
                            "verdict": value.get("verdict"),
                            "contract_sha256": value.get("contract_sha256"),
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
    blocked = [item for item in drifts if item.get("verdict") == "BLOCKED"]
    return {
        "schema": PROJECTION_SCHEMA,
        "marker": "ORACLE_FIREWALL_READ_ONLY",
        "contract_count": len(contracts),
        "drift_count": len(drifts),
        "blocked_drift_count": len(blocked),
        "challenge_count": len(challenges),
        "incident_count": len(incidents),
        "invalid_count": len(invalid),
        "latest_contract": contracts[-1] if contracts else None,
        "blocked_drifts": blocked[-20:],
        "contracts": contracts[-20:],
        "challenges": challenges[-20:],
        "incidents": incidents[-20:],
        "invalid": invalid[:100],
        "authority": dict(AUTHORITY),
        "claim_boundary": "Read-only local artifact projection. It does not approve a contract, run a challenge, alter a candidate, or authorize release work.",
    }
