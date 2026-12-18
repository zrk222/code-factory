"""Compile explicit FactoryLine policy into deterministic required checks.

The compiler is intentionally boring: it accepts the versioned JSON policy
already used by ``factory policy`` and emits a stable, hash-bound check
manifest.  It never interprets prose, calls a model, runs a check, or grants
authority.  Unknown or malformed policy rules remain visible as review-needed
items instead of being silently ignored.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence
import hashlib
import json
import sys
from . import CodedMessageError

try:
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    try:
        import tomli as _tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        _tomllib = None


POLICY_SCHEMA = "factory.policy.v1"
COMPILED_SCHEMA = "factory.enterprise-policy-checks.v1"

_BOOL_RULES: dict[tuple[str, str], tuple[str, str]] = {
    ("release", "require_ci"): ("ci", "required-evidence"),
    ("release", "require_clean_install"): ("clean-install", "required-evidence"),
    ("release", "require_license"): ("license", "required-evidence"),
    ("quality", "require_hollow_tests"): ("hollow-tests", "verification"),
    ("quality", "require_hollow_validators"): ("hollow-validators", "verification"),
    ("tokens", "require_meter"): ("meter", "required-evidence"),
    ("design", "require_prestige_audit"): ("prestige-audit", "verification"),
}
_NUMBER_RULES: dict[tuple[str, str], tuple[str, str, str]] = {
    ("quality", "min_goldens"): ("goldens", "gte", "threshold"),
    ("quality", "max_complexity_delta"): ("complexity-delta", "lte", "threshold"),
    ("tokens", "max_estimated_cost_usd"): ("estimated-cost-usd", "lte", "threshold"),
}
_KNOWN_SECTIONS = frozenset(
    {"schema", "risk", "quality", "tokens", "design", "release"}
)
_KNOWN_RISK_KEYS = frozenset({"default", "require_human_approval_for"})
_KNOWN_KEYS = {
    "risk": _KNOWN_RISK_KEYS,
    "quality": frozenset(
        {key for section, key in (*_BOOL_RULES, *_NUMBER_RULES) if section == "quality"}
    ),
    "tokens": frozenset(
        {key for section, key in (*_BOOL_RULES, *_NUMBER_RULES) if section == "tokens"}
    ),
    "design": frozenset({"purpose_profile", "require_prestige_audit"}),
    "release": frozenset({key for section, key in _BOOL_RULES if section == "release"}),
}
_KNOWN_ENUMS = {"risk.default": frozenset({"human", "supervised", "autonomous"})}


class PolicyCompileError(CodedMessageError):
    """Stable fail-closed policy compiler error."""


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PolicyCompileError(
            "E_POLICY_NOT_CANONICAL", f"policy is not canonical JSON: {exc}"
        ) from exc


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _load_policy(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyCompileError(
            "E_POLICY_INPUT_INVALID", f"unable to read policy: {exc}"
        ) from exc
    if not isinstance(value, dict) or value.get("schema") != POLICY_SCHEMA:
        raise PolicyCompileError(
            "E_POLICY_SCHEMA_UNSUPPORTED", f"policy schema must be {POLICY_SCHEMA}"
        )
    return value


def _workspace_path(root: Path, supplied: Path) -> Path:
    workspace = Path(root).resolve()
    path = supplied if supplied.is_absolute() else workspace / supplied
    resolved = path.resolve()
    try:
        resolved.relative_to(workspace)
    except ValueError as exc:
        raise PolicyCompileError(
            "E_POLICY_PATH_ESCAPE", "policy path must remain inside the workspace"
        ) from exc
    return resolved


def _section(
    policy: dict[str, Any], name: str, review: list[dict[str, Any]]
) -> dict[str, Any]:
    value = policy.get(name, {})
    if value is None:
        return {}
    if not isinstance(value, dict):
        review.append({"path": name, "reason": "section must be an object"})
        return {}
    return value


def _sections(
    policy: dict[str, Any], review: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Return typed known sections and retain malformed-section findings."""
    sections = {
        name: _section(policy, name, review)
        for name in ("risk", "quality", "tokens", "design", "release")
    }
    unknown_sections = sorted(set(policy) - _KNOWN_SECTIONS)
    for name in unknown_sections:
        review.append({"path": name, "reason": "unsupported policy section"})
    for section_name, section in sections.items():
        for key in sorted(set(section) - _KNOWN_KEYS[section_name]):
            review.append(
                {"path": f"{section_name}.{key}", "reason": "unsupported policy rule"}
            )
    return sections


def _compile_boolean_checks(
    sections: dict[str, dict[str, Any]], review: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for (section_name, key), (check_name, kind) in sorted(_BOOL_RULES.items()):
        section = sections[section_name]
        if key not in section:
            continue
        value = section[key]
        if not isinstance(value, bool):
            review.append(
                {"path": f"{section_name}.{key}", "reason": "rule must be boolean"}
            )
            continue
        checks.append(
            {
                "id": f"policy.{section_name}.{key}",
                "name": check_name,
                "kind": kind,
                "enabled": value,
                "evidence_key": check_name,
            }
        )
    return checks


def _compile_numeric_checks(
    sections: dict[str, dict[str, Any]], review: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for (section_name, key), (check_name, operator, kind) in sorted(
        _NUMBER_RULES.items()
    ):
        section = sections[section_name]
        if key not in section:
            continue
        value = section[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            review.append(
                {
                    "path": f"{section_name}.{key}",
                    "reason": "rule must be a non-negative number",
                }
            )
            continue
        checks.append(
            {
                "id": f"policy.{section_name}.{key}",
                "name": check_name,
                "kind": kind,
                "enabled": True,
                "operator": operator,
                "value": value,
                "evidence_key": check_name,
            }
        )
    return checks


def _compile_risk_gates(
    risk: dict[str, Any], review: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    human_gates: list[dict[str, Any]] = []
    default = risk.get("default")
    if default is not None:
        if not isinstance(default, str) or default not in _KNOWN_ENUMS["risk.default"]:
            review.append(
                {
                    "path": "risk.default",
                    "reason": "must be human, supervised, or autonomous",
                }
            )
        else:
            human_gates.append(
                {"id": "policy.risk.default", "mode": default, "authority": "none"}
            )
    requested = risk.get("require_human_approval_for", [])
    if requested is not None:
        if not isinstance(requested, list) or not all(
            isinstance(item, str) and item.strip() for item in requested
        ):
            review.append(
                {
                    "path": "risk.require_human_approval_for",
                    "reason": "rule must be a list of non-empty strings",
                }
            )
        else:
            for action in sorted(set(item.strip() for item in requested)):
                human_gates.append(
                    {
                        "id": f"policy.risk.human-approval.{action}",
                        "action_class": action,
                        "authority": "human-required",
                    }
                )
    return human_gates


def _compile_purpose_gate(
    design: dict[str, Any], review: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    human_gates: list[dict[str, Any]] = []
    purpose = design.get("purpose_profile")
    if purpose is not None:
        if not isinstance(purpose, str) or not purpose.strip():
            review.append(
                {
                    "path": "design.purpose_profile",
                    "reason": "purpose profile must be a non-empty string",
                }
            )
        else:
            human_gates.append(
                {
                    "id": "policy.design.purpose-profile",
                    "purpose": purpose.strip(),
                    "authority": "none",
                }
            )
    return human_gates


def _markers(
    checks: list[dict[str, Any]],
    human_gates: list[dict[str, Any]],
    review: list[dict[str, Any]],
) -> list[str]:
    markers = ["POLICY_INPUT_ACCEPTED", "POLICY_MANIFEST_BOUND"]
    if checks:
        markers.append("POLICY_RULE_COMPILED")
    if human_gates:
        markers.append("POLICY_GATE_EXPLICIT")
    if review:
        markers.append("POLICY_REVIEW_REQUIRED")
    return markers


def compile_policy(root: Path, policy: Path) -> dict[str, Any]:
    """Compile one policy file into a stable, reviewable check manifest."""
    path = _workspace_path(root, Path(policy))
    supplied = _load_policy(path)
    review: list[dict[str, Any]] = []
    sections = _sections(supplied, review)
    checks = _compile_boolean_checks(sections, review) + _compile_numeric_checks(
        sections, review
    )
    human_gates = _compile_risk_gates(sections["risk"], review) + _compile_purpose_gate(
        sections["design"], review
    )
    checks.sort(key=lambda item: item["id"])
    human_gates.sort(key=lambda item: item["id"])
    review.sort(key=lambda item: (item["path"], item["reason"]))
    markers = _markers(checks, human_gates, review)
    body = {
        "schema": COMPILED_SCHEMA,
        "source_schema": POLICY_SCHEMA,
        "source_path": path.relative_to(Path(root).resolve()).as_posix(),
        "policy_sha256": _sha(supplied),
        "checks": checks,
        "human_gates": human_gates,
        "review_required": review,
        "status": "REVIEW_REQUIRED" if review else "COMPILED",
        "markers": markers,
        "authority": {
            "execute": False,
            "merge": False,
            "deploy": False,
            "release": False,
            "billing": False,
        },
        "claim_boundary": "compiled policy intent only; no check execution or authority is granted",
    }
    body["manifest_sha256"] = _sha(
        {
            key: value
            for key, value in body.items()
            if key not in {"manifest_sha256", "source_path"}
        }
    )
    return body


def write_compiled_policy(
    root: Path, policy: Path, out: Path | None = None
) -> dict[str, Any]:
    """Compile and optionally write a policy manifest beneath the workspace."""
    result = compile_policy(root, policy)
    if out is not None:
        destination = _workspace_path(root, Path(out))
        destination.parent.mkdir(parents=True, exist_ok=True)
        final = {
            **result,
            "marker": "POLICY_CLI_WRITTEN",
            "markers": [*result["markers"], "POLICY_CLI_WRITTEN"],
            "path": str(destination),
        }
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        try:
            temporary.write_text(
                json.dumps(final, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            temporary.replace(destination)
        except OSError as exc:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise PolicyCompileError(
                "E_POLICY_OUTPUT", f"unable to write compiled policy: {exc}"
            ) from exc
        result = final
    return result


WAIVER_EVAL_SCHEMA = "factory.policy-waiver-eval.v1"
ONBOARD_PLAN_SCHEMA = "factory.onboard-plan.v1"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_WAIVER_DAYS = 90
_REQUIRED_WAIVER_FIELDS = (
    "id",
    "code",
    "path",
    "reason",
    "ticket",
    "approver",
    "expires_utc",
)


def _parse_toml_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in {"true", "false"}:
        return val == "true"
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return json.loads(val) if val.startswith('"') else val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        return json.loads(val)
    return int(val)


def _fallback_parse_toml(text: str) -> dict[str, Any]:
    """Minimal fail-closed TOML parser for Python 3.10 when tomllib/tomli are absent."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[[") and line.endswith("]]"):
            parts = [p.strip() for p in line[2:-2].split(".") if p.strip()]
            node = root
            for p in parts[:-1]:
                node = node.setdefault(p, {})
            arr = node.setdefault(parts[-1], [])
            current = {}
            arr.append(current)
        elif line.startswith("[") and line.endswith("]"):
            parts = [p.strip() for p in line[1:-1].split(".") if p.strip()]
            node = root
            for p in parts:
                node = node.setdefault(p, {})
            current = node
        elif "=" in line:
            key, val = line.split("=", 1)
            current[key.strip()] = _parse_toml_scalar(val)
        else:
            raise ValueError(f"unsupported TOML line: {line}")
    return root


def load_policy_toml(path: Path) -> dict[str, Any]:
    """Load an enterprise policy/waiver document from TOML or JSON (fail-closed)."""
    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise PolicyCompileError(
            "E_POLICY_INPUT_INVALID", f"unable to read policy file: {exc}"
        ) from exc
    try:
        text = raw.decode("utf-8")
        if target.suffix.lower() == ".json":
            parsed = json.loads(text)
        elif _tomllib is not None:
            parsed = _tomllib.loads(text)
        else:
            parsed = _fallback_parse_toml(text)
    except Exception as exc:
        raise PolicyCompileError(
            "E_POLICY_PARSE_ERROR", f"malformed policy file {target.name}: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise PolicyCompileError(
            "E_POLICY_SCHEMA_UNSUPPORTED", "policy root must be a table/object"
        )
    return parsed


def _parse_utc_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _normalize_rel_path(value: Any) -> str:
    return str(value or "").replace("\\", "/").lstrip("./").strip()


def _validate_single_waiver(
    waiver: Any, now: datetime, max_days: int
) -> tuple[str, dict[str, Any]]:
    if not isinstance(waiver, dict):
        return "invalid", {"reason": "waiver entry must be an object"}
    missing = [
        key
        for key in _REQUIRED_WAIVER_FIELDS
        if not isinstance(waiver.get(key), str) or not waiver[key].strip()
    ]
    if missing:
        return "invalid", {
            "id": str(waiver.get("id") or ""),
            "reason": f"missing required fields: {', '.join(missing)}",
        }
    rel_path = _normalize_rel_path(waiver["path"])
    if not rel_path or "*" in rel_path or ".." in rel_path.split("/"):
        return "invalid", {
            "id": waiver["id"].strip(),
            "reason": "waiver path must be an explicit non-wildcard relative path",
        }
    expires = _parse_utc_iso(waiver["expires_utc"])
    if expires is None:
        return "invalid", {
            "id": waiver["id"].strip(),
            "reason": "expires_utc must be an ISO-8601 UTC timestamp with timezone",
        }
    record = {
        "id": waiver["id"].strip(),
        "code": waiver["code"].strip(),
        "path": rel_path,
        "reason": waiver["reason"].strip(),
        "ticket": waiver["ticket"].strip(),
        "approver": waiver["approver"].strip(),
        "expires_utc": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if expires <= now:
        return "expired", {**record, "status": "expired"}
    if expires - now > timedelta(days=max_days):
        return "invalid", {
            **record,
            "reason": f"waiver expiry exceeds maximum {max_days} days",
        }
    return "active", {**record, "status": "active"}


def evaluate_time_bounded_waivers(
    findings: Sequence[dict[str, Any]],
    waivers: Sequence[dict[str, Any]],
    *,
    now_utc: datetime | None = None,
    max_days: int = MAX_WAIVER_DAYS,
) -> dict[str, Any]:
    """Evaluate time-bounded waivers fail-closed; expired or invalid waivers never suppress."""
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    buckets: dict[str, list[dict[str, Any]]] = {
        "active": [],
        "expired": [],
        "invalid": [],
    }
    for entry in waivers:
        status, record = _validate_single_waiver(entry, now, max_days)
        buckets[status].append(record)
    active_index = {(w["code"], w["path"]): w for w in buckets["active"]}
    suppressed: list[dict[str, Any]] = []
    remaining: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        code = str(finding.get("code") or "")
        rel = _normalize_rel_path(finding.get("path") or finding.get("file"))
        matched = active_index.get((code, rel))
        if matched is not None:
            suppressed.append({"finding": finding, "waiver": matched})
        else:
            remaining.append(finding)
    payload: dict[str, Any] = {
        "schema": WAIVER_EVAL_SCHEMA,
        "evaluated_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "max_waiver_days": max_days,
        "active_waivers": buckets["active"],
        "expired_waivers": buckets["expired"],
        "invalid_waivers": buckets["invalid"],
        "waived_count": len(suppressed),
        "remaining_count": len(remaining),
        "suppressed_findings": suppressed,
        "remaining_findings": remaining,
        "authority": {"auto_approve": False, "expired_waivers_fail_closed": True},
    }
    payload["evaluation_sha256"] = _sha(
        {k: v for k, v in payload.items() if k != "evaluation_sha256"}
    )
    return payload


def _sarif_level(severity: Any) -> str:
    val = str(severity or "warning").lower()
    if val in {"critical", "high", "error", "block"}:
        return "error"
    if val in {"low", "info", "note"}:
        return "note"
    return "warning"


def _sarif_result_entry(
    finding: dict[str, Any], active_index: dict[tuple[str, str], dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any]]:
    code = str(finding.get("code") or "CF_FINDING")
    rel = _normalize_rel_path(finding.get("path") or finding.get("file") or "workspace")
    line = int(finding.get("line") or 1)
    if line < 1:
        line = 1
    message = str(finding.get("message") or finding.get("summary") or code)
    fp = hashlib.sha256(f"{code}:{rel}:{line}".encode("utf-8")).hexdigest()[:32]
    entry: dict[str, Any] = {
        "ruleId": code,
        "level": _sarif_level(finding.get("severity")),
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": rel},
                    "region": {"startLine": line},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fp},
    }
    waiver = active_index.get((code, rel))
    if waiver is not None:
        entry["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": (
                    f"Waiver {waiver['id']} ({waiver['ticket']}, approved by "
                    f"{waiver['approver']}, expires {waiver['expires_utc']}): "
                    f"{waiver['reason']}"
                ),
            }
        ]
    rule = {
        "id": code,
        "shortDescription": {"text": code},
        "defaultConfiguration": {"level": entry["level"]},
    }
    return entry, rule


def security_scan_to_sarif(
    report: dict[str, Any], *, waiver_evaluation: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Convert a Code Factory security_scan/repo-scan report into SARIF 2.1.0."""
    raw_findings = report.get("findings")
    if not isinstance(raw_findings, list):
        static = report.get("static_security")
        raw_findings = static.get("findings", []) if isinstance(static, dict) else []
    active_index = {
        (w["code"], w["path"]): w
        for w in (waiver_evaluation or {}).get("active_waivers", [])
        if isinstance(w, dict) and w.get("code") and w.get("path")
    }
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        res, rule = _sarif_result_entry(item, active_index)
        rules_by_id.setdefault(rule["id"], rule)
        results.append(res)
    properties: dict[str, Any] = {
        "verdict": report.get("verdict"),
        "audit_sha256": report.get("audit_sha256"),
    }
    if waiver_evaluation is not None:
        properties["waiver_evaluation_sha256"] = waiver_evaluation.get(
            "evaluation_sha256"
        )
        properties["expired_waiver_count"] = len(
            waiver_evaluation.get("expired_waivers", [])
        )
        properties["invalid_waiver_count"] = len(
            waiver_evaluation.get("invalid_waivers", [])
        )
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Code Factory",
                        "informationUri": "https://github.com/zrk222/code-factory",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
                "properties": properties,
            }
        ],
    }


def write_sarif_report(
    root: Path,
    report: dict[str, Any],
    out_path: Path,
    *,
    waiver_evaluation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write a SARIF 2.1.0 document atomically inside the workspace."""
    destination = _workspace_path(root, Path(out_path))
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = security_scan_to_sarif(report, waiver_evaluation=waiver_evaluation)
    encoded = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    try:
        temporary.write_text(encoded, encoding="utf-8")
        temporary.replace(destination)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise PolicyCompileError(
            "E_SARIF_OUTPUT", f"unable to write SARIF report: {exc}"
        ) from exc
    return {
        "path": str(destination),
        "sarif_sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
        "result_count": len(document["runs"][0]["results"]),
    }


_STARTER_POLICY_TOML = """# Code Factory Enterprise Policy (starter generated by `factory doctor --fix --apply`)
schema = "factory.policy.v1"

[risk]
default = "supervised"
require_human_approval_for = ["deploy", "publish", "sign", "credentials"]

[quality]
require_hollow_tests = true
require_hollow_validators = true

[waivers]
max_days = 90
# Example time-bounded waiver (expired or >90d waivers fail closed automatically):
# [[waivers.entries]]
# id = "W-2027-001"
# code = "SECURITY_UNSAFE_YAML"
# path = "scripts/legacy_loader.py"
# reason = "Tracked migration to yaml.safe_load"
# ticket = "SEC-142"
# approver = "security-lead@example.com"
# expires_utc = "2027-03-01T00:00:00Z"
"""


def _detect_workspace_stacks(workspace: Path) -> list[str]:
    markers = (
        ("python", ("pyproject.toml", "setup.py", "requirements.txt")),
        ("node", ("package.json", "tsconfig.json")),
        ("rust", ("Cargo.toml",)),
        ("go", ("go.mod",)),
        ("jvm", ("build.gradle.kts", "build.gradle", "pom.xml")),
    )
    found = [
        stack
        for stack, files in markers
        if any((workspace / name).exists() for name in files)
    ]
    if (workspace / ".github" / "workflows").is_dir():
        found.append("github-actions")
    return found


def build_onboard_plan(root: Path, *, apply: bool = False) -> dict[str, Any]:
    """Build a deterministic dry-run onboarding & hygiene plan (applies starter TOML only on apply=True)."""
    workspace = Path(root).resolve()
    stacks = _detect_workspace_stacks(workspace)
    policy_path = workspace / "factory.policy.toml"
    has_git = (workspace / ".git").exists()
    has_policy = policy_path.is_file()
    has_changelog = (workspace / "CHANGELOG.md").is_file()
    actions: list[dict[str, Any]] = []
    applied: list[str] = []
    if not has_policy:
        actions.append(
            {
                "id": "scaffold-policy-toml",
                "status": "applied" if apply else "planned",
                "path": "factory.policy.toml",
                "summary": "Create starter factory.policy.toml with fail-closed 90-day waiver rules",
            }
        )
        if apply:
            policy_path.write_text(_STARTER_POLICY_TOML, encoding="utf-8")
            applied.append("factory.policy.toml")
    if not has_changelog:
        actions.append(
            {
                "id": "add-changelog",
                "status": "advisory",
                "path": "CHANGELOG.md",
                "summary": "Add CHANGELOG.md to track release notes and prevent release-discipline drift",
            }
        )
    snippets = {
        "vscode_cursor": "factory live --root . --host vscode",
        "claude_code_mcp": "factory mcp --root .",
        "github_actions_sarif": (
            "factory scan --root . --sarif-out .factory/code-factory.sarif "
            "--policy-waivers factory.policy.toml"
        ),
    }
    return {
        "schema": ONBOARD_PLAN_SCHEMA,
        "workspace": str(workspace),
        "dry_run": not apply,
        "git_repository": has_git,
        "detected_stacks": stacks,
        "policy_present": has_policy or ("factory.policy.toml" in applied),
        "changelog_present": has_changelog,
        "actions": actions,
        "applied_files": applied,
        "integration_snippets": snippets,
        "authority": {
            "mutates_without_apply": False,
            "overwrites_existing_policy": False,
        },
    }


def run_doctor_fix_cli(root: Path, *, apply: bool, as_json: bool) -> int:
    """Render or apply the deterministic onboarding plan for `factory doctor --fix`."""
    plan = build_onboard_plan(root, apply=apply)
    if as_json:
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0
    mode = "APPLIED" if not plan["dry_run"] else "DRY-RUN (re-run with --fix --apply)"
    print(f"Code Factory onboarding & hygiene plan [{mode}]")
    print(f"  Workspace : {plan['workspace']}")
    print(f"  Stacks    : {', '.join(plan['detected_stacks']) or 'generic'}")
    print(f"  Policy    : {'present' if plan['policy_present'] else 'missing'}")
    print(f"  Changelog : {'present' if plan['changelog_present'] else 'missing'}")
    for item in plan["actions"]:
        print(f"  [{item['status']:>8}] {item['path']} — {item['summary']}")
    print("  Snippets:")
    for label, cmd in plan["integration_snippets"].items():
        print(f"    {label}: {cmd}")
    return 0


def _evaluate_policy_waivers_for_scan(
    root: Path, waiver_file: str, result: dict[str, Any]
) -> dict[str, Any]:
    """Load a TOML waiver policy file and evaluate active waivers against scan findings."""
    policy_path = (
        Path(waiver_file) if Path(waiver_file).is_absolute() else root / waiver_file
    )
    policy_doc = load_policy_toml(policy_path)
    waiver_section = policy_doc.get("waivers")
    is_map = isinstance(waiver_section, dict)
    entries = waiver_section.get("entries", []) if is_map else []
    max_days = (
        int(waiver_section.get("max_days", MAX_WAIVER_DAYS))
        if is_map
        else MAX_WAIVER_DAYS
    )
    findings = result.get("findings")
    if not isinstance(findings, list):
        static = result.get("static_security")
        findings = static.get("findings", []) if isinstance(static, dict) else []
    waiver_eval = evaluate_time_bounded_waivers(
        findings,
        entries if isinstance(entries, list) else [],
        max_days=min(max_days, MAX_WAIVER_DAYS),
    )
    result["waiver_evaluation"] = waiver_eval
    return waiver_eval


def apply_scan_waivers_and_sarif(args: Any, result: dict[str, Any]) -> int:
    """Apply optional --policy-waivers and --sarif-out on `factory scan` results."""
    waiver_file = getattr(args, "policy_waivers", None)
    sarif_out = getattr(args, "sarif_out", None)
    if not waiver_file and not sarif_out:
        return 0
    root = Path(args.root).resolve()
    waiver_eval: dict[str, Any] | None = None
    try:
        if waiver_file:
            waiver_eval = _evaluate_policy_waivers_for_scan(root, waiver_file, result)
        if sarif_out:
            result["sarif_export"] = write_sarif_report(
                root, result, Path(sarif_out), waiver_evaluation=waiver_eval
            )
    except (PolicyCompileError, ValueError, TypeError) as exc:
        print(f"scan policy/sarif error: {exc}", file=sys.stderr)
        return 2
    return 0
