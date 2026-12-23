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
import re
import sys
from . import CodedMessageError
from .meter import (
    WIN_BELOW_NORMAL,
    WIN_IDLE,
    faster_power_scheme,
    parse_power_schemes,
    run_local_command,
    run_powercfg,
    win32_priority_class,
    win32_set_below_normal,
    win32_terminate_pid,
    windows_processes,
)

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
        descriptor = os.open(path, flags | getattr(os, "O_BINARY", 0), 0o600)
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


CPU_OPTIMIZATION_SCHEMA = "factory.doctor-cpu.v1"
_CPU_STATE_REL = Path(".factory") / "cpu-opt-state.json"
_CF_WORKER_CMD_RE = re.compile(
    r"multiprocessing\.spawn|factoryline\.cli_|-m\s+(?:factoryline|pytest)|execnet|"
    r"import sys;exec\(eval\(sys\.stdin\.readline\(\)\)\)",
    re.IGNORECASE,
)
_ORPHAN_PLAYWRIGHT_RE = re.compile(r"playwright\\driver\\node\.exe", re.IGNORECASE)


def cpu_power_advisory(
    *, platform: str | None = None, runner=None
) -> dict[str, Any] | None:
    """Return a non-mutating 1-line Windows power-plan advisory if a faster plan exists."""
    if (sys.platform if platform is None else platform) != "win32":
        return None
    exec_runner = run_local_command if runner is None else runner
    rc_act, out_act, _ = exec_runner(["powercfg", "/getactivescheme"], 5.0)
    rc_lst, out_lst, _ = exec_runner(["powercfg", "/list"], 5.0)
    if rc_act != 0 or rc_lst != 0:
        return None
    active = parse_power_schemes(out_act)
    if not active:
        return None
    active_guid, active_name = active[0]
    target = faster_power_scheme(parse_power_schemes(out_lst), active_guid)
    return (
        None
        if target is None
        else {
            "active_power_plan": active_name,
            "available_power_plan": target[1],
            "command": "factory doctor --optimize-cpu --apply",
        }
    )


def _save_cpu_state(root: Path | None, before: tuple, target: tuple) -> None:
    if root is None:
        return
    path = root / _CPU_STATE_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    names = ("previous_guid", "previous_name", "applied_guid", "applied_name")
    state = dict(zip(names, (*before, *target), strict=True))
    path.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _power_plan_step(apply: bool, runner, root: Path | None, warnings) -> dict:
    active_text = run_powercfg(runner, warnings, "/getactivescheme") or ""
    list_text = run_powercfg(runner, warnings, "/list") or ""
    before = next(iter(parse_power_schemes(active_text)), (None, None))
    target = faster_power_scheme(parse_power_schemes(list_text), before[0])
    result = {
        "power_plan_before": {"guid": before[0], "name": before[1]},
        "power_plan_after_guid": before[0],
        "revert_command": None,
    }
    if target is None:
        return result | {"actions": []}
    status = "planned"
    if apply:
        done = run_powercfg(runner, warnings, "/setactive", target[0]) is not None
        status = "applied" if done else "failed"
        if done:
            result["power_plan_after_guid"] = target[0]
        if done and before[0]:
            result["revert_command"] = f"powercfg /setactive {before[0]}"
            _save_cpu_state(root, before, target)
    action = {
        "id": "windows_power_plan",
        "status": status,
        "from": before[1] or before[0],
        "to": target[1],
        "target_guid": target[0],
    }
    return result | {"actions": [action]}


def _is_headless_orphan(row: dict[str, Any], live: set[int]) -> bool:
    driver = row["name"] == "node.exe" and _ORPHAN_PLAYWRIGHT_RE.search(row["command"])
    headless = row["name"] == "chrome-headless-shell.exe" or bool(driver)
    return headless and row["parent"] not in live


def _worker_step(
    apply: bool, runner, warnings, get_priority, set_below_normal, terminate_pid
) -> dict:
    rows = [row for row in windows_processes(runner, warnings) if row["pid"]]
    live = {row["pid"] for row in rows}
    orphans = [row["pid"] for row in rows if _is_headless_orphan(row, live)]
    busy = [
        row["pid"]
        for row in rows
        if row["name"] == "python.exe"
        and row["pid"] != os.getpid()
        and _CF_WORKER_CMD_RE.search(row["command"])
        and get_priority(row["pid"]) not in (WIN_BELOW_NORMAL, WIN_IDLE)
    ]
    lowered = [pid for pid in busy if apply and set_below_normal(pid)]
    reaped = [pid for pid in orphans if apply and terminate_pid(pid)]
    status = "applied" if apply else "planned"
    actions: list[dict[str, Any]] = []
    if busy:
        actions.append(
            {
                "id": "deprioritize_cf_python_workers",
                "status": status,
                "candidate_pids": busy,
                "applied_pids": lowered,
                "priority": "BelowNormal",
            }
        )
    if orphans:
        actions.append(
            {
                "id": "reap_dead_parent_headless_orphans",
                "status": status,
                "candidate_pids": orphans,
                "reaped_pids": reaped,
            }
        )
    workers = {
        "deprioritize_candidates": busy,
        "deprioritized_pids": lowered,
        "orphan_candidates": orphans,
        "reaped_orphan_pids": reaped,
    }
    return {"workers": workers, "actions": actions}


def _cpu_action_summary(plan: dict[str, Any]) -> str:
    parts: list[str] = []
    for action in plan.get("actions") or []:
        if action["id"] == "windows_power_plan":
            parts.append(str(action.get("to") or "High performance"))
            continue
        lowering = action["id"] == "deprioritize_cf_python_workers"
        done = action.get("applied_pids" if lowering else "reaped_pids")
        count = len(done or action.get("candidate_pids") or [])
        noun = ("worker" if lowering else "orphan") + ("s" if count != 1 else "")
        parts.append(f"{count} {noun} {'-> BelowNormal' if lowering else 'reaped'}")
    return " · ".join(parts) if parts else "Windows CPU optimized"


def _other_platform_cpu(plat: str, workers: int) -> dict[str, Any]:
    try:
        load = [round(value, 2) for value in os.getloadavg()]
    except (AttributeError, OSError):
        load = None
    return {
        "platform_remediation_supported": False,
        "load_avg": load,
        "actions": [],
        "warnings": [],
        "guidance": f"Windows powercfg/priority remediation is not applicable on {plat}; "
        f"cap parallel test/scan workers to {workers} to avoid oversubscription.",
    }


def build_cpu_optimization_plan(
    *,
    apply: bool = False,
    platform: str | None = None,
    runner=None,
    root: Path | None = None,
    get_priority=win32_priority_class,
    set_below_normal=win32_set_below_normal,
    terminate_pid=win32_terminate_pid,
) -> dict[str, Any]:
    """Inspect CPU/worker pressure and, on Windows with apply=True, apply safe non-admin remediations."""
    plat = platform or sys.platform
    logical = os.cpu_count() or 1
    plan: dict[str, Any] = {
        "schema": CPU_OPTIMIZATION_SCHEMA,
        "mode": "applied" if apply else "dry_run",
        "authority": "local_user_opt_in",
        "platform": plat,
        "cpu_logical_count": logical,
        "recommended_max_workers": max(2, logical // 3),
        "limits": [
            "Non-admin user-level remediations only. Power plan changes can be reverted.",
            "Never modifies registry Run keys, Windows Defender exclusions, or unrelated user applications.",
            "Dry-run by default; pass --apply to execute planned actions.",
        ],
        "ok": True,
    }
    if plat == "win32":
        run, warnings = runner or run_local_command, []
        power = _power_plan_step(apply, run, root, warnings)
        workers = _worker_step(
            apply, run, warnings, get_priority, set_below_normal, terminate_pid
        )
        plan |= {"platform_remediation_supported": True, "warnings": warnings}
        plan |= power | workers | {"actions": power["actions"] + workers["actions"]}
    else:
        plan |= _other_platform_cpu(plat, plan["recommended_max_workers"])
    return plan | {"summary": _cpu_action_summary(plan)}


def _saved_power_plan(path: Path) -> dict[str, Any] | None:
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    guid = str(saved.get("previous_guid")) if isinstance(saved, dict) else ""
    return (
        saved
        if re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", guid)
        else None
    )


def revert_cpu_optimization(
    root: Path, *, platform: str | None = None, runner=None
) -> dict[str, Any]:
    """Restore the previous Windows power plan saved by `factory doctor --optimize-cpu --apply`."""
    plat = platform or sys.platform
    result = {
        "schema": CPU_OPTIMIZATION_SCHEMA,
        "mode": "reverted",
        "ok": False,
        "platform": plat,
    }
    if plat != "win32":
        return result | {
            "message": f"Power-plan revert is only supported on Windows (current: {plat})."
        }
    saved = _saved_power_plan(root / _CPU_STATE_REL)
    if saved is None:
        return result | {
            "message": "No saved power-plan state found in .factory/cpu-opt-state.json."
        }
    warnings: list[str] = []
    run, guid = runner or run_local_command, saved["previous_guid"]
    if run_powercfg(run, warnings, "/setactive", guid) is None:
        return result | {"message": warnings[0]}
    (root / _CPU_STATE_REL).unlink(missing_ok=True)
    return result | {
        "ok": True,
        "restored_guid": guid,
        "restored_name": saved.get("previous_name"),
    }


def _cpu_action_line(action: dict[str, Any]) -> str:
    if action["id"] == "windows_power_plan":
        text = f"Power plan: {action.get('from')} -> {action.get('to')}"
    elif action["id"] == "deprioritize_cf_python_workers":
        pids = action.get("applied_pids") or action.get("candidate_pids") or []
        text = f"CF/pytest workers: {len(pids)} -> BelowNormal"
    else:
        pids = action.get("reaped_pids") or action.get("candidate_pids") or []
        text = f"Dead-parent headless orphans: {len(pids)}"
    return f"  - [{action['status']}] {text}"


def _print_cpu_optimization_plan(plan: dict[str, Any]) -> None:
    print(
        f"factory doctor --optimize-cpu ({plan['mode']}) · {plan['platform']} "
        f"· {plan['cpu_logical_count']} logical CPUs · recommended max workers: {plan['recommended_max_workers']}"
    )
    if not plan.get("platform_remediation_supported"):
        print(f"  {plan.get('guidance', 'No platform remediation available.')}")
        return
    before = plan.get("power_plan_before") or {}
    actions = plan.get("actions") or []
    lines = [
        f"  Power plan : {before.get('name') or before.get('guid') or 'unknown'}",
        *map(_cpu_action_line, actions),
    ]
    if not actions:
        lines.append(
            "  Status     : already optimal (no safe CPU remediations needed)."
        )
    if plan.get("revert_command"):
        lines.append(
            f"  Revert     : factory doctor --optimize-cpu --revert  ({plan['revert_command']})"
        )
    lines += [f"  Warning    : {warning}" for warning in plan.get("warnings") or []]
    if plan["mode"] == "dry_run" and actions:
        lines.append("  Next step  : factory doctor --optimize-cpu --apply")
    print("\n".join(lines))


def _print_cpu_revert(result: dict[str, Any]) -> None:
    name = result.get("restored_name") or result.get("restored_guid")
    print(
        f"Restored Windows power plan: {name}"
        if result["ok"]
        else f"doctor --optimize-cpu --revert: {result['message']}"
    )


def _emit(payload: dict[str, Any], as_json: bool, render) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        render(payload)


def _doctor_fix_error(fix: bool, apply: bool, cpu: bool, revert: bool) -> str | None:
    if revert and not cpu:
        return "doctor: --revert needs --optimize-cpu"
    if apply and not (fix or cpu):
        return "doctor: --apply needs --fix or --optimize-cpu"
    if revert and apply:
        return "doctor: use --apply or --revert, not both"
    return None


def run_doctor_fix_cli(
    root: Path,
    *,
    fix: bool,
    apply: bool,
    as_json: bool,
    optimize_cpu: bool = False,
    revert: bool = False,
) -> int:
    """Render, or with --apply/--revert execute, `factory doctor --fix` / `--optimize-cpu`."""
    if problem := _doctor_fix_error(fix, apply, optimize_cpu, revert):
        print(problem, file=sys.stderr)
        return 2
    if revert:
        result = revert_cpu_optimization(root)
        _emit(result, as_json, _print_cpu_revert)
        return 0 if result["ok"] else 2
    steps: list[tuple[str, dict[str, Any], Any]] = []
    if fix:
        try:
            onboard = build_onboard_plan(root, apply=apply)
        except (OSError, PolicyCompileError) as exc:
            print(f"doctor --fix refused: {exc}", file=sys.stderr)
            return 2
        steps.append(("onboard", onboard, _print_onboard_plan))
    if optimize_cpu:
        plan = build_cpu_optimization_plan(apply=apply, root=root)
        steps.append(("cpu_optimization", plan, _print_cpu_optimization_plan))
    if as_json and len(steps) > 1:
        _emit({name: payload for name, payload, _render in steps}, True, None)
        return 0
    for _name, payload, render in steps:
        _emit(payload, as_json, render)
    return 0


def run_doctor_fix_args(args: Any) -> int:
    """Dispatch parsed `factory doctor` remediation arguments."""
    return run_doctor_fix_cli(
        Path(args.root),
        fix=args.fix,
        apply=args.apply,
        as_json=args.json,
        optimize_cpu=args.optimize_cpu,
        revert=args.revert,
    )


def _apply_cpu_plan(root: Path | None) -> dict[str, Any]:
    plan = build_cpu_optimization_plan(apply=True, root=root)
    failed = any(a.get("status") == "failed" for a in plan.get("actions", []))
    completed = bool(plan.get("ok")) and not failed
    return {**plan, "completed": completed, "needs_optimization": not completed}


def cpu_panel_state(root: Path, *, apply: bool = False) -> dict[str, Any]:
    """CPU row for the Antigravity pane: a cheap check, or one clicked apply."""
    if apply:
        plan = _apply_cpu_plan(root)
        return {
            key: plan.get(key)
            for key in ("completed", "needs_optimization", "summary", "warnings")
        }
    advisory = cpu_power_advisory()
    summary = f"Switch to {advisory['available_power_plan']}" if advisory else ""
    return {"needs_optimization": advisory is not None, "summary": summary}


def _trusted_cpu_post(handler: Any) -> bool:
    headers = handler.headers
    return bool(
        handler._has_local_host()
        and headers.get_all("Origin") == ["http://" + headers["Host"]]
        and headers.get_all("Sec-Fetch-Site") == ["same-origin"]
        and headers.get_all("Content-Length") == ["0"]
        and "Transfer-Encoding" not in headers
        and handler._has_valid_token()
    )


def live_cpu_optimize_response(handler: Any, *, apply: bool) -> None:
    """Serve loopback-authenticated GET/POST `/api/live/optimize-cpu` for CF Live."""
    assisted = getattr(handler, "assistant", None) is not None
    if apply:
        if not _trusted_cpu_post(handler):
            handler._reject_post(403, "REFUSED", "Use the local assisted tab.")
            return
        plan = _apply_cpu_plan(getattr(handler, "studio_root", None))
        handler._json(200, {**plan, "assisted": assisted})
        return
    same = handler.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
    if not (handler._has_local_host() and handler._has_valid_token() and same):
        handler._error(403, "TOKEN_REQUIRED", "Use the local activity tab")
        return
    plan = build_cpu_optimization_plan(apply=False)
    supported = plan.get("platform_remediation_supported") and plan.get("actions")
    handler._json(
        200,
        {
            **plan,
            "assisted": assisted,
            "needs_optimization": bool(assisted and supported),
        },
    )
