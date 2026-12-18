"""Compile explicit FactoryLine policy into deterministic required checks.

The compiler is intentionally boring: it accepts the versioned JSON policy
already used by ``factory policy`` and emits a stable, hash-bound check
manifest.  It never interprets prose, calls a model, runs a check, or grants
authority.  Unknown or malformed policy rules remain visible as review-needed
items instead of being silently ignored.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
import hashlib
import json
import os
import sys
from . import CodedMessageError

try:
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 without tomllib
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
_POLICY_SECTIONS = ("risk", "quality", "tokens", "design", "release", "waivers")
_KNOWN_SECTIONS = frozenset({"schema", *_POLICY_SECTIONS})
# Waivers are scan-baseline acceptances; a policy may tighten their rules.
MAX_WAIVER_DAYS = 90
_WAIVER_RULES = {
    "max_days": MAX_WAIVER_DAYS,
    "require_ticket": False,
    "require_approver": False,
    "allow_disputes": True,
}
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
    "waivers": frozenset(_WAIVER_RULES),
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


def _parse_policy(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() != ".toml":
        return json.loads(text)
    if _tomllib is None:
        raise PolicyCompileError(
            "E_POLICY_TOML_UNAVAILABLE",
            "reading a TOML policy needs Python 3.11+ or the tomli package",
        )
    try:
        return _tomllib.loads(text)
    except _tomllib.TOMLDecodeError as exc:
        raise PolicyCompileError(
            "E_POLICY_PARSE_ERROR", f"malformed TOML policy {path.name}: {exc}"
        ) from exc


def _load_policy(path: Path) -> dict[str, Any]:
    try:
        value = _parse_policy(path)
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
    sections = {name: _section(policy, name, review) for name in _POLICY_SECTIONS}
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


def _check_waiver_rules(waivers: dict[str, Any], review: list[dict[str, Any]]) -> None:
    for key, default in sorted(_WAIVER_RULES.items()):
        value = waivers.get(key, default)
        if type(default) is bool:
            if type(value) is not bool:
                review.append({"path": f"waivers.{key}", "reason": "must be boolean"})
        elif type(value) is not int or not 0 < value <= MAX_WAIVER_DAYS:
            review.append(
                {
                    "path": f"waivers.{key}",
                    "reason": f"must be an integer from 1 to {MAX_WAIVER_DAYS}",
                }
            )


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
    return _compile_loaded(root, path, _load_policy(path))


def _compile_loaded(root: Path, path: Path, supplied: dict[str, Any]) -> dict[str, Any]:
    review: list[dict[str, Any]] = []
    sections = _sections(supplied, review)
    checks = _compile_boolean_checks(sections, review) + _compile_numeric_checks(
        sections, review
    )
    human_gates = _compile_risk_gates(sections["risk"], review) + _compile_purpose_gate(
        sections["design"], review
    )
    _check_waiver_rules(sections["waivers"], review)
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


def load_waiver_policy(root: Path, relative: str) -> dict[str, Any]:
    """Load the [waivers] rules of a workspace policy, refusing anything unclear.

    The file must be a regular workspace file. Any unknown key, wrong type or
    unsupported schema fails closed instead of being reported for review.
    """
    from .first_lap import _scan_baseline_file

    try:
        path = _scan_baseline_file(root, str(relative or ""), "policy file")
    except ValueError as exc:
        raise PolicyCompileError("E_POLICY_PATH_ESCAPE", str(exc)) from exc
    supplied = _load_policy(path)
    compiled = _compile_loaded(root, path, supplied)
    problems = [
        f"{item['path']} {item['reason']}" for item in compiled["review_required"]
    ]
    if problems:
        raise PolicyCompileError(
            "E_POLICY_INVALID", f"policy {relative}: " + "; ".join(problems)
        )
    waivers = supplied.get("waivers")
    if not isinstance(waivers, dict):
        raise PolicyCompileError(
            "E_POLICY_INVALID", f"policy {relative} needs a [waivers] table"
        )
    return {
        "path": path.relative_to(Path(root).resolve()).as_posix(),
        "sha256": compiled["policy_sha256"],
        **{key: waivers.get(key, default) for key, default in _WAIVER_RULES.items()},
    }


ONBOARD_PLAN_SCHEMA = "factory.onboard-plan.v1"
POLICY_FILE = "factory.policy.toml"
_STARTER_POLICY_TOML = """# Code Factory policy (starter written by `factory doctor --fix --apply`)
schema = "factory.policy.v1"

[risk]
default = "supervised"
require_human_approval_for = ["deploy", "publish", "sign", "credentials"]

[quality]
require_hollow_tests = true
require_hollow_validators = true

# Waivers are scan-baseline acceptances. With --policy-waivers factory.policy.toml,
# `factory scan --update-baseline --owner O --reason R --ticket T --approver A`
# records each one; CRITICAL and secret findings can never be waived.
[waivers]
max_days = 90
require_ticket = true
require_approver = true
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


def _existing_policy(path: Path) -> bool:
    """Report whether the policy exists; refuse links and reparse points."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    reparse = getattr(info, "st_file_attributes", 0) & 0x400
    if path.is_symlink() or reparse or not path.is_file():
        raise PolicyCompileError(
            "E_POLICY_LINK",
            f"{path.name} is a link or special file; refusing to follow it",
        )
    return True


def _create_starter_policy(path: Path) -> bool:
    """Create the starter policy exclusively; never follow or replace a file."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags | getattr(os, "O_BINARY", 0), 0o644)
    except FileExistsError:
        return False
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(_STARTER_POLICY_TOML.encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())
    return True


def build_onboard_plan(root: Path, *, apply: bool = False) -> dict[str, Any]:
    """Build a deterministic onboarding plan; apply=True only adds a missing policy."""
    workspace = Path(root).resolve()
    has_policy = _existing_policy(workspace / POLICY_FILE)
    has_changelog = (workspace / "CHANGELOG.md").is_file()
    applied = (
        [POLICY_FILE]
        if apply and not has_policy and _create_starter_policy(workspace / POLICY_FILE)
        else []
    )
    actions: list[dict[str, Any]] = []
    if not has_policy:
        actions.append(
            {
                "id": "scaffold-policy-toml",
                "status": "applied" if applied else "planned",
                "path": POLICY_FILE,
                "summary": "Create a starter policy whose waivers need a ticket, "
                "an approver and at most 90 days",
            }
        )
    if not has_changelog:
        actions.append(
            {
                "id": "add-changelog",
                "status": "advisory",
                "path": "CHANGELOG.md",
                "summary": "Add CHANGELOG.md to track release notes",
            }
        )
    return {
        "schema": ONBOARD_PLAN_SCHEMA,
        "workspace": str(workspace),
        "dry_run": not apply,
        "git_repository": (workspace / ".git").exists(),
        "detected_stacks": _detect_workspace_stacks(workspace),
        "policy_present": has_policy or bool(applied),
        "changelog_present": has_changelog,
        "actions": actions,
        "applied_files": applied,
        "integration_snippets": {
            "vscode_cursor": "factory live --root . --host vscode",
            "claude_code_mcp": "factory mcp --root .",
            "github_actions_sarif": (
                "factory scan --root . --sarif-out .factory/code-factory.sarif "
                "--policy-waivers factory.policy.toml"
            ),
        },
        "authority": {
            "mutates_without_apply": False,
            "overwrites_existing_policy": False,
        },
    }


def _print_onboard_plan(plan: dict[str, Any]) -> None:
    mode = "APPLIED" if not plan["dry_run"] else "DRY-RUN (re-run with --fix --apply)"
    print(f"Code Factory onboarding & hygiene plan [{mode}]")
    print(f"  Workspace : {plan['workspace']}")
    print(f"  Stacks    : {', '.join(plan['detected_stacks']) or 'generic'}")
    print(f"  Policy    : {'present' if plan['policy_present'] else 'missing'}")
    print(f"  Changelog : {'present' if plan['changelog_present'] else 'missing'}")
    for item in plan["actions"]:
        print(f"  [{item['status']:>8}] {item['path']} - {item['summary']}")
    print("  Snippets:")
    for label, command in plan["integration_snippets"].items():
        print(f"    {label}: {command}")


def run_doctor_fix_cli(root: Path, *, fix: bool, apply: bool, as_json: bool) -> int:
    """Render, or with --apply create, the `factory doctor --fix` plan."""
    if apply and not fix:
        print("doctor: --apply needs --fix", file=sys.stderr)
        return 2
    try:
        plan = build_onboard_plan(root, apply=apply)
    except (OSError, PolicyCompileError) as exc:
        print(f"doctor --fix refused: {exc}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        _print_onboard_plan(plan)
    return 0
