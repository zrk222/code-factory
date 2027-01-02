"""Supervised runtime proof cards for one declared product behavior.

Reality Check deliberately composes the existing proof-by-sabotage E2E runner.
It makes the user-visible promise and its negative case explicit, but it never
invents commands, grants approval, repairs code, or turns one local run into a
production-readiness claim.
"""

from __future__ import annotations

from . import canonical_json_compat_bytes as _canonical

from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any

from .e2e_proof import (
    E2EProofError,
    public_e2e_proof_receipt,
    validate_e2e_proof_receipt,
    verify_e2e_proof,
)
from .prd_grill import IntentQualityError, require_clear
from . import compat_sha as _sha
from . import CodedError
import ast
import os
from . import file_sha256 as _file_sha


REALITY_CHECK_MANIFEST_SCHEMA = "factory.reality-check-manifest.v1"
REALITY_CHECK_RECEIPT_SCHEMA = "factory.reality-check-receipt.v1"
MAX_TEXT = 600
MAX_ASSERTIONS = 16
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_SHA = re.compile(r"^[a-f0-9]{64}$")
AUTHORITY = {
    "execution": True,
    "test_execution": True,
    "approval": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
    "source_write": False,
    "repair": False,
}


class RealityCheckError(CodedError):
    """Raised when a Reality Check contract or receipt is malformed."""


def _reject(code: str, message: str) -> None:
    raise RealityCheckError(code, message)


def _relative_file(root: Path, value: object, field: str) -> tuple[Path, str]:
    if not isinstance(value, str) or not value.strip():
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            f"{field} must be a non-empty workspace-relative path",
        )
    raw = value.replace("\\", "/").strip()
    if raw.startswith("/") or re.match(r"^[A-Za-z]:/", raw) or ".." in raw.split("/"):
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID", f"{field} must stay inside the workspace"
        )
    path = (root / raw).resolve()
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID", f"{field} resolves outside the workspace"
        )
    if not path.is_file():
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID", f"{field} must name a readable JSON file"
        )
    return path, relative


def _text(value: object, field: str, *, identifier: bool = False) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > MAX_TEXT:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            f"{field} must be a non-empty string of at most {MAX_TEXT} characters",
        )
    result = value.strip()
    if identifier and not _ID.fullmatch(result):
        _reject("REALITY_CHECK_MANIFEST_INVALID", f"{field} has an unsupported format")
    return result


def _clear_intent(value: str, field: str, *, observable: bool = False) -> str:
    """Reject unresolved or non-observable behavior text before execution."""
    try:
        require_clear(
            value, field=field, require_action=True, require_observable=observable
        )
    except IntentQualityError as exc:
        _reject("REALITY_CHECK_INTENT_UNCLEAR", f"{field}: {exc.message}")
    return value


def _load(root: Path, manifest_path: Path) -> tuple[dict[str, Any], str, str]:
    path = Path(manifest_path).resolve()
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID", "manifest must stay inside the workspace"
        )
    if not path.is_file():
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID", "manifest must name a readable JSON file"
        )
    raw = path.read_bytes()
    try:
        source = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            f"manifest cannot be decoded as JSON: {exc}",
        )
    if not isinstance(source, dict):
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID", "manifest must contain one JSON object"
        )
    return source, relative, sha256(raw).hexdigest()


def _intent_assertions(value: object) -> list[dict[str, str]]:
    if not isinstance(value, list) or not 2 <= len(value) <= MAX_ASSERTIONS:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            f"intent_assertions must contain 2 through {MAX_ASSERTIONS} assertions",
        )
    assertions: list[dict[str, str]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict) or set(item) != {"id", "statement", "evidence"}:
            _reject(
                "REALITY_CHECK_MANIFEST_INVALID",
                f"intent_assertions[{index}] must contain exactly id, statement, and evidence",
            )
        evidence = item.get("evidence")
        if evidence not in {"positive", "negative"}:
            _reject(
                "REALITY_CHECK_MANIFEST_INVALID",
                f"intent_assertions[{index}].evidence must be positive or negative",
            )
        assertions.append(
            {
                "id": _text(
                    item.get("id"), f"intent_assertions[{index}].id", identifier=True
                ),
                "statement": _text(
                    item.get("statement"), f"intent_assertions[{index}].statement"
                ),
                "evidence": evidence,
            }
        )
    if len({item["id"] for item in assertions}) != len(assertions) or {
        item["evidence"] for item in assertions
    } != {"positive", "negative"}:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            "intent assertions require unique ids and at least one positive plus one negative assertion",
        )
    return assertions


def validate_reality_check_manifest(root: Path, manifest_path: Path) -> dict[str, Any]:
    """Validate a human-approved, local-only behavioral contract."""
    workspace = Path(root).resolve()
    source, path, digest = _load(workspace, manifest_path)
    required = {
        "schema",
        "id",
        "approval",
        "behavior",
        "intent_assertions",
        "e2e_manifest",
    }
    if set(source) != required or source.get("schema") != REALITY_CHECK_MANIFEST_SCHEMA:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            "manifest must contain exactly schema, id, approval, behavior, intent_assertions, and e2e_manifest",
        )
    approval = source.get("approval")
    if not isinstance(approval, dict) or set(approval) != {"state", "approved_by"}:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            "approval must contain exactly state and approved_by",
        )
    if approval.get("state") != "approved":
        _reject(
            "REALITY_CHECK_UNAPPROVED",
            "approval.state must be approved before the declared checks can run",
        )
    behavior = source.get("behavior")
    if not isinstance(behavior, dict) or set(behavior) != {
        "promise",
        "happy_path",
        "failure_case",
    }:
        _reject(
            "REALITY_CHECK_MANIFEST_INVALID",
            "behavior must contain exactly promise, happy_path, and failure_case",
        )
    e2e_path, e2e_relative = _relative_file(
        workspace, source.get("e2e_manifest"), "e2e_manifest"
    )
    _clear_intent(behavior["promise"], "behavior.promise")
    _clear_intent(behavior["happy_path"], "behavior.happy_path", observable=True)
    _clear_intent(behavior["failure_case"], "behavior.failure_case", observable=True)
    validated_assertions = _intent_assertions(source.get("intent_assertions"))
    for assertion in validated_assertions:
        _clear_intent(
            assertion["statement"],
            f"intent_assertions[{assertion['id']}].statement",
            observable=True,
        )
    return {
        "schema": REALITY_CHECK_MANIFEST_SCHEMA,
        "id": _text(source.get("id"), "id", identifier=True),
        "approval": {
            "state": "approved",
            "approved_by": _text(approval.get("approved_by"), "approval.approved_by"),
        },
        "behavior": {
            name: _text(behavior.get(name), f"behavior.{name}")
            for name in ("promise", "happy_path", "failure_case")
        },
        "intent_assertions": validated_assertions,
        "e2e_manifest": {
            "path": e2e_relative,
            "sha256": sha256(e2e_path.read_bytes()).hexdigest(),
        },
        "manifest_path": path,
        "manifest_sha256": digest,
    }


def inspect_reality_intent(root: Path, manifest_path: Path) -> dict[str, Any]:
    """Validate a behavior's declared positive and negative proof coverage without running commands."""
    manifest = validate_reality_check_manifest(root, manifest_path)
    assertions = manifest["intent_assertions"]
    positive = [item["id"] for item in assertions if item["evidence"] == "positive"]
    negative = [item["id"] for item in assertions if item["evidence"] == "negative"]
    return {
        "schema": "factory.reality-intent-inspection.v1",
        "marker": "REALITY_INTENT_CONTRACT_READY",
        "manifest": manifest,
        "assertion_count": len(assertions),
        "positive_assertion_ids": positive,
        "negative_assertion_ids": negative,
        "execution": False,
        "scope_limits": [
            "Inspection validates declared intent-to-evidence coverage only; it does not run commands or establish behavior."
        ],
    }


def _terminal(e2e: dict[str, Any]) -> tuple[str, str, bool]:
    if e2e["marker"] == "E2E_PROOF_PASS":
        return "verified", "REALITY_CHECK_VERIFIED", True
    if e2e["marker"] == "HOLLOW_E2E_TEST":
        return "hollow", "REALITY_CHECK_HOLLOW", False
    return "blocked", "REALITY_CHECK_BLOCKED", False


def _assertion_results(
    manifest: dict[str, Any], e2e: dict[str, Any]
) -> list[dict[str, Any]]:
    verified = e2e["marker"] == "E2E_PROOF_PASS"
    return [
        {**item, "verified": verified, "e2e_marker": e2e["marker"]}
        for item in manifest["intent_assertions"]
    ]


def _mermaid(receipt: dict[str, Any]) -> str:
    return "\n".join(
        [
            "flowchart LR",
            '  P["Declared product promise"] --> H["Approved happy path"]',
            '  F["Declared failure case"] --> N["Negative check"]',
            '  H --> G["Reality Check"]',
            "  N --> G",
            f'  G --> R["{receipt["marker"]}"]',
            '  R --> X["Human release decision remains external"]',
            "",
        ]
    )


def _markdown(receipt: dict[str, Any]) -> str:
    behavior = receipt["manifest"]["behavior"]
    return "\n".join(
        [
            "# Factory Reality Check",
            "",
            f"- Check ID: `{receipt['manifest']['id']}`",
            f"- Promise: {behavior['promise']}",
            f"- Happy path: {behavior['happy_path']}",
            f"- Failure case: {behavior['failure_case']}",
            f"- Result: `{receipt['marker']}`",
            f"- Receipt SHA-256: `{receipt['receipt_sha256']}`",
            "",
            "This card proves only the declared local command pair and named behavioral contract. It does not establish browser isolation, production coverage, security, or release readiness.",
            "",
        ]
    )


def run_reality_check(root: Path, manifest_path: Path) -> dict[str, Any]:
    """Run one already-approved E2E pair and bind it to a behavior promise."""
    workspace = Path(root).resolve()
    manifest = validate_reality_check_manifest(workspace, manifest_path)
    try:
        e2e_private = verify_e2e_proof(
            workspace, workspace / manifest["e2e_manifest"]["path"]
        )
    except E2EProofError as exc:
        _reject(exc.code, str(exc))
    e2e = public_e2e_proof_receipt(e2e_private)
    state, marker, ok = _terminal(e2e)
    core = {
        "schema": REALITY_CHECK_RECEIPT_SCHEMA,
        "marker": marker,
        "ok": ok,
        "run_state": state,
        "manifest": manifest,
        "e2e_receipt": e2e,
        "intent_verification": _assertion_results(manifest, e2e),
        "authority": AUTHORITY,
        "scope_limits": [
            "Reality Check runs only the approved E2E argv pair with shell=False; it does not invent browser actions or commands.",
            "A verified check proves only the declared happy and negative command outcomes plus supplied artifacts.",
            "Reality Check cannot repair source, approve, merge, publish, deploy, sign, message, access credentials, or grant connectors.",
        ],
    }
    receipt = {**core, "receipt_sha256": _sha(core)}
    receipt["mermaid"] = _mermaid(receipt)
    receipt["receipt_markdown"] = _markdown(receipt)
    return receipt


def _receipt_shape(value: object) -> tuple[dict[str, Any], set[str]]:
    if (
        not isinstance(value, dict)
        or value.get("schema") != REALITY_CHECK_RECEIPT_SCHEMA
    ):
        _reject(
            "REALITY_CHECK_RECEIPT_INVALID",
            f"a {REALITY_CHECK_RECEIPT_SCHEMA} payload is required",
        )
    required = {
        "schema",
        "marker",
        "ok",
        "run_state",
        "manifest",
        "e2e_receipt",
        "intent_verification",
        "authority",
        "scope_limits",
        "receipt_sha256",
        "mermaid",
        "receipt_markdown",
    }
    if set(value) != required or value.get("authority") != AUTHORITY:
        _reject(
            "REALITY_CHECK_RECEIPT_INVALID",
            "receipt has unsupported fields or a changed authority boundary",
        )
    return value, required


def _validate_receipt_manifest_header(value: object) -> None:
    if not isinstance(value, dict):
        _reject("REALITY_CHECK_RECEIPT_INVALID", "receipt manifest must be an object")
    required = {
        "schema",
        "id",
        "approval",
        "behavior",
        "intent_assertions",
        "e2e_manifest",
        "manifest_path",
        "manifest_sha256",
    }
    if set(value) != required or value.get("schema") != REALITY_CHECK_MANIFEST_SCHEMA:
        _reject(
            "REALITY_CHECK_RECEIPT_INVALID", "receipt manifest has unsupported fields"
        )


def _validate_manifest_approval(approval: object) -> None:
    if (
        not isinstance(approval, dict)
        or approval.get("state") != "approved"
        or set(approval) != {"state", "approved_by"}
    ):
        _reject("REALITY_CHECK_RECEIPT_INVALID", "receipt manifest approval is invalid")
    _text(approval.get("approved_by"), "receipt manifest approved_by")


def _validate_manifest_behavior(behavior: object) -> None:
    if not isinstance(behavior, dict) or set(behavior) != {
        "promise",
        "happy_path",
        "failure_case",
    }:
        _reject("REALITY_CHECK_RECEIPT_INVALID", "receipt manifest behavior is invalid")
    for field in ("promise", "happy_path", "failure_case"):
        _text(behavior.get(field), f"receipt manifest behavior.{field}")
    _clear_intent(behavior["promise"], "receipt manifest behavior.promise")
    _clear_intent(
        behavior["happy_path"], "receipt manifest behavior.happy_path", observable=True
    )
    _clear_intent(
        behavior["failure_case"],
        "receipt manifest behavior.failure_case",
        observable=True,
    )


def _validate_manifest_e2e_binding(e2e_manifest: object) -> None:
    if (
        not isinstance(e2e_manifest, dict)
        or set(e2e_manifest) != {"path", "sha256"}
        or not isinstance(e2e_manifest.get("sha256"), str)
        or not _SHA.fullmatch(e2e_manifest["sha256"])
    ):
        _reject(
            "REALITY_CHECK_RECEIPT_INVALID", "receipt manifest E2E binding is invalid"
        )
    _text(e2e_manifest.get("path"), "receipt manifest E2E path")


def _validate_manifest_intent_assertions(raw_assertions: object) -> None:
    assertions = _intent_assertions(raw_assertions)
    for assertion in assertions:
        _clear_intent(
            assertion["statement"],
            f"receipt intent_assertions[{assertion['id']}].statement",
            observable=True,
        )


def _receipt_manifest(value: object) -> dict[str, Any]:
    _validate_receipt_manifest_header(value)
    approval = value.get("approval")
    behavior = value.get("behavior")
    e2e_manifest = value.get("e2e_manifest")
    _validate_manifest_approval(approval)
    _validate_manifest_behavior(behavior)
    _validate_manifest_e2e_binding(e2e_manifest)
    _text(value.get("id"), "receipt manifest id", identifier=True)
    _text(value.get("manifest_path"), "receipt manifest path")
    if not isinstance(value.get("manifest_sha256"), str) or not _SHA.fullmatch(
        value["manifest_sha256"]
    ):
        _reject("REALITY_CHECK_RECEIPT_INVALID", "receipt manifest SHA-256 is invalid")
    _validate_manifest_intent_assertions(value.get("intent_assertions"))
    return value


def _receipt_result(value: dict[str, Any]) -> None:
    e2e = validate_e2e_proof_receipt(value["e2e_receipt"])
    state, marker, ok = _terminal(e2e)
    if (value["run_state"], value["marker"], value["ok"]) != (state, marker, ok):
        _reject(
            "REALITY_CHECK_RECEIPT_INVALID",
            "marker, state, and E2E result are inconsistent",
        )
    if value["intent_verification"] != _assertion_results(
        _receipt_manifest(value["manifest"]), e2e
    ):
        _reject(
            "REALITY_CHECK_RECEIPT_INVALID",
            "intent assertion verification does not match the declared E2E result",
        )


def _receipt_hash_and_views(value: dict[str, Any], required: set[str]) -> None:
    core = {
        key: value[key]
        for key in required - {"receipt_sha256", "mermaid", "receipt_markdown"}
    }
    if (
        not isinstance(value["receipt_sha256"], str)
        or not _SHA.fullmatch(value["receipt_sha256"])
        or value["receipt_sha256"] != _sha(core)
    ):
        _reject("REALITY_CHECK_RECEIPT_INVALID", "receipt SHA-256 does not match")
    if value["mermaid"] != _mermaid(value) or value["receipt_markdown"] != _markdown(
        value
    ):
        _reject(
            "REALITY_CHECK_RECEIPT_INVALID", "receipt views do not match receipt facts"
        )


def validate_reality_check_receipt(value: object) -> dict[str, Any]:
    """Validate a hash-bound Reality Check receipt and its deterministic views."""
    receipt, required = _receipt_shape(value)
    _receipt_hash_and_views(receipt, required)
    _receipt_result(receipt)
    return receipt


def write_reality_check_artifacts(
    receipt: dict[str, Any], out_dir: Path
) -> dict[str, str]:
    """Write canonical receipt, Markdown, and Mermaid artifacts below one output directory."""
    receipt = validate_reality_check_receipt(receipt)
    destination = Path(out_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    stem = f"reality-check-{receipt['receipt_sha256'][:12]}"
    outputs = {
        "receipt": destination / f"{stem}.reality.json",
        "markdown": destination / f"{stem}.md",
        "mermaid": destination / f"{stem}.mmd",
    }
    for name, path in outputs.items():
        value = (
            receipt
            if name == "receipt"
            else receipt["receipt_markdown"]
            if name == "markdown"
            else receipt["mermaid"]
        )
        path.write_bytes(
            _canonical(value) if name == "receipt" else value.encode("utf-8")
        )
    return {name: str(path) for name, path in outputs.items()}


# Deterministic, inert Gauntlet promise discovery from repository structure.
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


GAUNTLET_DRAFT_SCHEMA = "factory.gauntlet-draft.v1"
GAUNTLET_SOURCE_DRAFT_SCHEMA = "factory.gauntlet-source.draft.v1"
E2E_DRAFT_SCHEMA = "factory.e2e-proof-draft.v1"
_DRAFT_ID = re.compile(r"^[a-z][a-z0-9-]{0,95}$")
_ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_SKIP = {".git", ".factory", "__pycache__", "node_modules", ".venv", "venv"}
_AUTHORITY = {
    "execution": False,
    "approval": False,
    "admission": False,
    "repair": False,
    "merge": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class GauntletDraftError(CodedError):
    pass


def _write(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = _canonical(payload) + b"\n"
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)
    return path


def _project_scripts(root: Path) -> list[dict[str, str]]:
    path = root / "pyproject.toml"
    if not path.is_file():
        return []
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    scripts = (
        value.get("project", {}).get("scripts", {})
        if isinstance(value.get("project"), dict)
        else {}
    )
    if not isinstance(scripts, dict):
        return []
    return [
        {"name": name, "target": target, "evidence_path": "pyproject.toml"}
        for name, target in sorted(scripts.items())
        if isinstance(name, str) and isinstance(target, str)
    ]


def _routes(root: Path) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for path in sorted(root.rglob("*.py")):
        if _SKIP.intersection(path.relative_to(root).parts):
            continue
        tree = _parse_python_file(path)
        if tree is None:
            continue
        for node in ast.walk(tree):
            found.extend(_node_routes(root, path, node))
    return sorted(
        found,
        key=lambda item: (
            item["evidence_path"],
            item["route"],
            item["method"],
            item["handler"],
        ),
    )


def _parse_python_file(path: Path) -> ast.AST | None:
    try:
        return ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError):
        return None


def _node_routes(root: Path, path: Path, node: ast.AST) -> list[dict[str, str]]:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    routes = []
    for decorator in node.decorator_list:
        route = _route_record(root, path, node, decorator)
        if route is not None:
            routes.append(route)
    return routes


def _route_record(
    root: Path,
    path: Path,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    decorator: ast.expr,
) -> dict[str, str] | None:
    if not isinstance(decorator, ast.Call) or not isinstance(
        decorator.func, ast.Attribute
    ):
        return None
    method = decorator.func.attr.lower()
    if method not in _ROUTE_METHODS or not decorator.args:
        return None
    route = decorator.args[0]
    if not isinstance(route, ast.Constant) or not isinstance(route.value, str):
        return None
    return {
        "method": method.upper(),
        "route": route.value,
        "handler": node.name,
        "evidence_path": path.relative_to(root).as_posix(),
    }


def _tests(root: Path) -> list[str]:
    paths: list[str] = []
    for pattern in (
        "tests/test_*.py",
        "test_*.py",
        "**/*.test.ts",
        "**/*.spec.ts",
        "**/*.test.js",
        "**/*.spec.js",
    ):
        for path in root.glob(pattern):
            if path.is_file() and not _SKIP.intersection(path.relative_to(root).parts):
                paths.append(path.relative_to(root).as_posix())
    return sorted(set(paths))


def _pack_templates(root: Path) -> list[dict[str, str]]:
    templates = _registered_templates()
    _apply_pack_entrypoints(root, templates)
    return sorted(templates, key=lambda item: item["target_pack"])


def _registered_templates() -> list[dict[str, str]]:
    templates: list[dict[str, str]] = []
    registry = (
        Path(__file__).resolve().parent / "data" / "gauntlet_target_promises.json"
    )
    try:
        registered = json.loads(registry.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        registered = {}
    for item in registered.get("templates", []) if isinstance(registered, dict) else []:
        if isinstance(item, dict) and isinstance(item.get("target_pack"), str):
            templates.append(
                {
                    **item,
                    "evidence_path": "factoryline/data/gauntlet_target_promises.json",
                }
            )
    return templates


def _apply_pack_entrypoints(root: Path, templates: list[dict[str, str]]) -> None:
    base = root / "factoryline" / "builtin_packs"
    for path in sorted(base.glob("target-*/pack.yaml")) if base.is_dir() else []:
        pack = _pack_identity(path)
        if pack is None:
            continue
        entrypoint, pack_id = pack
        for template in templates:
            if template.get("target_pack") == pack_id:
                template["entrypoint"] = entrypoint
                template["pack_evidence_path"] = path.relative_to(root).as_posix()


def _pack_identity(path: Path) -> tuple[str, str] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    entrypoint = value.get("entrypoint")
    if not isinstance(entrypoint, str) or not entrypoint.strip():
        return None
    pack_id = str(value.get("id", path.parent.name))
    return entrypoint.strip(), pack_id


def draft_gauntlet(root: Path, source_id: str) -> dict[str, Any]:
    """Write review-only promise candidates; never execute or approve them."""
    workspace = Path(root).resolve()
    if not workspace.is_dir() or not _DRAFT_ID.fullmatch(source_id):
        raise GauntletDraftError(
            "GAUNTLET_DRAFT_INVALID", "root and lowercase source_id are required"
        )
    scripts, routes, tests, packs = (
        _project_scripts(workspace),
        _routes(workspace),
        _tests(workspace),
        _pack_templates(workspace),
    )
    target = workspace / ".factory" / "gauntlet" / "drafts" / source_id
    promises: list[dict[str, Any]] = []
    manifests: list[dict[str, Any]] = []
    for script in scripts:
        safe_id = (
            re.sub(r"[^a-z0-9-]+", "-", script["name"].lower()).strip("-")[:64] or "cli"
        )
        manifest_core = {
            "schema": E2E_DRAFT_SCHEMA,
            "id": f"{safe_id}-cli-contract",
            "status": "DRAFT",
            "working_directory": ".",
            "timeout_seconds": 60,
            "network_egress": "not_granted",
            "positive": {"argv": [script["name"], "--help"]},
            "negative": {"argv": [script["name"], "--__factory-invalid-option__"]},
            "artifact_paths": [],
            "evidence": script,
            "review_required": [
                "Confirm --help is a supported positive contract.",
                "Replace or confirm the structurally generated invalid-option sabotage.",
                "Name an approver when promoting to factory.e2e_proof_manifest.v1.",
            ],
        }
        manifest = {**manifest_core, "draft_sha256": _sha(manifest_core)}
        manifest_path = _write(target / f"{safe_id}.e2e.draft.json", manifest)
        manifests.append(
            {
                "path": manifest_path.relative_to(workspace).as_posix(),
                "sha256": _file_sha(manifest_path),
                "id": manifest["id"],
            }
        )
        promises.append(
            {
                "id": f"{safe_id}-cli-availability",
                "statement": f"The declared {script['name']} CLI entrypoint exposes a working command contract.",
                "evidence": script,
                "e2e_draft": manifest_path.relative_to(workspace).as_posix(),
                "status": "DRAFT",
            }
        )
    source_core = {
        "schema": GAUNTLET_SOURCE_DRAFT_SCHEMA,
        "id": source_id,
        "status": "DRAFT",
        "promises": promises,
        "unresolved_http_routes": [
            {
                **route,
                "marker": "HTTP_COMMAND_WITHHELD",
                "reason": "No explicit positive and sabotage argv pair is derivable from a route decorator alone.",
            }
            for route in routes
        ],
        "existing_tests": tests,
        "target_pack_shapes": packs,
        "promotion_requirements": [
            "Human review of every promise statement.",
            "Named approval in each E2E manifest.",
            "Promotion to factory.gauntlet-source.v1 before factory gauntlet plan.",
            "A separate expiring Gauntlet admission before execution.",
        ],
    }
    source = {**source_core, "draft_sha256": _sha(source_core)}
    source_path = _write(target / "gauntlet-source.draft.json", source)
    receipt_core = {
        "schema": GAUNTLET_DRAFT_SCHEMA,
        "marker": "GAUNTLET_DRAFT_CREATED",
        "markers": ["GAUNTLET_DRAFT_CREATED", "GAUNTLET_DRAFT_INERT"],
        "status": "DRAFT",
        "source_id": source_id,
        "source": {
            "path": source_path.relative_to(workspace).as_posix(),
            "sha256": _file_sha(source_path),
        },
        "manifests": manifests,
        "facts": {
            "cli_entrypoint_count": len(scripts),
            "http_route_count": len(routes),
            "existing_test_count": len(tests),
            "target_pack_count": len(packs),
            "runnable_manifest_count": 0,
        },
        "authority": dict(_AUTHORITY),
        "scope_limits": [
            "Drafting is static repository inspection only.",
            "DRAFT artifacts are inert and rejected by the executable Gauntlet schemas.",
            "No HTTP test command is inferred from prose or from a route decorator alone.",
        ],
    }
    receipt = {**receipt_core, "receipt_sha256": _sha(receipt_core)}
    receipt_path = _write(target / "draft-receipt.json", receipt)
    return {
        "draft": receipt,
        "path": str(receipt_path),
        "source_path": str(source_path),
    }
