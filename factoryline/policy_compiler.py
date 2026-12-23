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
import ctypes
import hashlib
import json
import os
import re
import subprocess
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
_POWERCFG_GUID_RE = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+\(([^)]+)\)"
)
_CF_WORKER_CMD_RE = re.compile(
    r"multiprocessing\.spawn|factoryline\.cli_|-m\s+(?:factoryline|pytest)|execnet|"
    r"import sys;exec\(eval\(sys\.stdin\.readline\(\)\)\)",
    re.IGNORECASE,
)
_ORPHAN_PLAYWRIGHT_RE = re.compile(r"playwright\\driver\\node\.exe", re.IGNORECASE)
_WIN_BELOW_NORMAL, _WIN_IDLE = 0x00004000, 0x00000040
_WIN_QUERY_LIMITED, _WIN_SET_INFO, _WIN_TERMINATE = 0x1000, 0x0200, 0x0001
_WIN_PROC_LIST_PS = (
    "Get-CimInstance Win32_Process | "
    "Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress"
)


def _default_cpu_runner(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def _win32_handle_call(pid: int, access: int, fn) -> Any:
    if sys.platform != "win32":
        return None
    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(access, False, int(pid))
    if not handle:
        return None
    try:
        return fn(k32, handle)
    finally:
        k32.CloseHandle(handle)


def _win32_priority_class(pid: int) -> int | None:
    return _win32_handle_call(
        pid, _WIN_QUERY_LIMITED, lambda k, h: int(k.GetPriorityClass(h)) or None
    )


def _win32_set_below_normal(pid: int) -> bool:
    return bool(
        _win32_handle_call(
            pid, _WIN_SET_INFO, lambda k, h: k.SetPriorityClass(h, _WIN_BELOW_NORMAL)
        )
    )


def _win32_terminate_pid(pid: int) -> bool:
    return bool(
        _win32_handle_call(pid, _WIN_TERMINATE, lambda k, h: k.TerminateProcess(h, 1))
    )


def _parse_power_schemes(text: str) -> list[tuple[str, str]]:
    return [
        (m.group(1).lower(), m.group(2).strip())
        for m in _POWERCFG_GUID_RE.finditer(text)
    ]


def _select_target_power_scheme(
    schemes: list[tuple[str, str]], active_guid: str | None
) -> tuple[str, str] | None:
    for want in ("ultimate performance", "high performance"):
        for guid, name in schemes:
            if name.lower() == want:
                return None if guid == active_guid else (guid, name)
    return None


def cpu_power_advisory(
    *, platform: str | None = None, runner=None
) -> dict[str, Any] | None:
    """Return a non-mutating 1-line Windows power-plan advisory if a faster plan exists."""
    if (sys.platform if platform is None else platform) != "win32":
        return None
    exec_runner = _default_cpu_runner if runner is None else runner
    rc_act, out_act, _ = exec_runner(["powercfg", "/getactivescheme"], 5.0)
    rc_lst, out_lst, _ = exec_runner(["powercfg", "/list"], 5.0)
    if rc_act != 0 or rc_lst != 0:
        return None
    active = _parse_power_schemes(out_act)
    if not active:
        return None
    active_guid, active_name = active[0]
    target = _select_target_power_scheme(_parse_power_schemes(out_lst), active_guid)
    return (
        None
        if target is None
        else {
            "active_power_plan": active_name,
            "available_power_plan": target[1],
            "command": "factory doctor --optimize-cpu --apply",
        }
    )


def _windows_cpu_optimization(
    apply: bool,
    runner,
    *,
    root: Path | None = None,
    get_priority=_win32_priority_class,
    set_below_normal=_win32_set_below_normal,
    terminate_pid=_win32_terminate_pid,
) -> dict[str, Any]:
    actions: list[dict[str, Any]] = []
    warnings: list[str] = []
    rc_act, out_act, err_act = runner(["powercfg", "/getactivescheme"], 10.0)
    active = _parse_power_schemes(out_act) if rc_act == 0 else []
    active_guid, active_name = active[0] if active else (None, None)
    if rc_act != 0 and err_act:
        warnings.append(f"powercfg /getactivescheme failed: {err_act.strip()}")

    rc_lst, out_lst, err_lst = runner(["powercfg", "/list"], 10.0)
    schemes = _parse_power_schemes(out_lst) if rc_lst == 0 else []
    if rc_lst != 0 and err_lst:
        warnings.append(f"powercfg /list failed: {err_lst.strip()}")

    target = _select_target_power_scheme(schemes, active_guid)
    active_after, revert_command = active_guid, None
    if target is not None:
        target_guid, target_name = target
        status = "planned"
        if apply:
            rc_set, _, err_set = runner(["powercfg", "/setactive", target_guid], 10.0)
            if rc_set == 0:
                status, active_after = "applied", target_guid
                if active_guid:
                    revert_command = f"powercfg /setactive {active_guid}"
                    if root is not None:
                        sp = root / _CPU_STATE_REL
                        sp.parent.mkdir(parents=True, exist_ok=True)
                        state = {
                            "previous_guid": active_guid,
                            "previous_name": active_name,
                            "applied_guid": target_guid,
                            "applied_name": target_name,
                        }
                        sp.write_text(
                            json.dumps(state, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8",
                        )
            else:
                status = "failed"
                warnings.append(f"powercfg /setactive failed: {err_set.strip()}")
        actions.append(
            {
                "id": "windows_power_plan",
                "status": status,
                "from": active_name or active_guid,
                "to": target_name,
                "target_guid": target_guid,
            }
        )

    worker_info: dict[str, list[int]] = {
        "deprioritize_candidates": [],
        "deprioritized_pids": [],
        "orphan_candidates": [],
        "reaped_orphan_pids": [],
    }
    rc_ps, out_ps, err_ps = runner(
        ["powershell", "-NoProfile", "-Command", _WIN_PROC_LIST_PS], 20.0
    )
    if rc_ps == 0 and out_ps.strip():
        try:
            raw_procs = json.loads(out_ps.strip())
            rows = [raw_procs] if isinstance(raw_procs, dict) else list(raw_procs or [])
            live_pids = {int(r["ProcessId"]) for r in rows if r.get("ProcessId")}
            self_pid = os.getpid()
            for r in rows:
                pid = int(r.get("ProcessId") or 0)
                if not pid or pid == self_pid:
                    continue
                ppid = int(r.get("ParentProcessId") or 0)
                name = str(r.get("Name") or "").lower()
                cmd = str(r.get("CommandLine") or "")
                is_orphan = (
                    name == "chrome-headless-shell.exe"
                    or (name == "node.exe" and bool(_ORPHAN_PLAYWRIGHT_RE.search(cmd)))
                ) and ppid not in live_pids
                if is_orphan:
                    worker_info["orphan_candidates"].append(pid)
                    if apply and terminate_pid(pid):
                        worker_info["reaped_orphan_pids"].append(pid)
                elif name == "python.exe" and _CF_WORKER_CMD_RE.search(cmd):
                    if get_priority(pid) not in (_WIN_BELOW_NORMAL, _WIN_IDLE):
                        worker_info["deprioritize_candidates"].append(pid)
                        if apply and set_below_normal(pid):
                            worker_info["deprioritized_pids"].append(pid)
        except (ValueError, TypeError) as exc:
            warnings.append(f"worker inspection parse error: {exc}")
    elif rc_ps != 0:
        warnings.append(f"worker inspection failed: {err_ps.strip()}")

    st = "applied" if apply else "planned"
    if worker_info["deprioritize_candidates"]:
        actions.append(
            {
                "id": "deprioritize_cf_python_workers",
                "status": st,
                "candidate_pids": worker_info["deprioritize_candidates"],
                "applied_pids": worker_info["deprioritized_pids"],
                "priority": "BelowNormal",
            }
        )
    if worker_info["orphan_candidates"]:
        actions.append(
            {
                "id": "reap_dead_parent_headless_orphans",
                "status": st,
                "candidate_pids": worker_info["orphan_candidates"],
                "reaped_pids": worker_info["reaped_orphan_pids"],
            }
        )

    return {
        "platform_remediation_supported": True,
        "power_plan_before": {"guid": active_guid, "name": active_name},
        "power_plan_after_guid": active_after,
        "revert_command": revert_command,
        "workers": worker_info,
        "actions": actions,
        "warnings": warnings,
    }


def _cpu_action_summary(plan: dict[str, Any]) -> str:
    parts: list[str] = []
    for a in plan.get("actions") or []:
        if a["id"] == "windows_power_plan":
            parts.append(str(a.get("to") or "High performance"))
        elif a["id"] == "deprioritize_cf_python_workers":
            n = len(a.get("applied_pids") or a.get("candidate_pids") or [])
            parts.append(f"{n} worker{'s' if n != 1 else ''} -> BelowNormal")
        elif a["id"] == "reap_dead_parent_headless_orphans":
            n = len(a.get("reaped_pids") or a.get("candidate_pids") or [])
            parts.append(f"{n} orphan{'s' if n != 1 else ''} reaped")
    return " · ".join(parts) if parts else "Windows CPU optimized"


def build_cpu_optimization_plan(
    *,
    apply: bool = False,
    platform: str | None = None,
    runner=None,
    root: Path | None = None,
    get_priority=_win32_priority_class,
    set_below_normal=_win32_set_below_normal,
    terminate_pid=_win32_terminate_pid,
) -> dict[str, Any]:
    """Inspect CPU/worker pressure and (on Windows with apply=True) apply safe non-admin remediations."""
    plat = sys.platform if platform is None else platform
    exec_runner = _default_cpu_runner if runner is None else runner
    logical = os.cpu_count() or 1
    recommended_workers = max(2, logical // 3)
    base: dict[str, Any] = {
        "schema": CPU_OPTIMIZATION_SCHEMA,
        "mode": "applied" if apply else "dry_run",
        "authority": "local_user_opt_in",
        "platform": plat,
        "cpu_logical_count": logical,
        "recommended_max_workers": recommended_workers,
        "limits": [
            "Non-admin, reversible user-level remediations only.",
            "Never modifies registry Run keys, Windows Defender exclusions, or unrelated user applications.",
            "Dry-run by default; pass --apply to execute planned actions.",
        ],
        "ok": True,
    }
    if plat == "win32":
        base.update(
            _windows_cpu_optimization(
                apply=apply,
                runner=exec_runner,
                root=root,
                get_priority=get_priority,
                set_below_normal=set_below_normal,
                terminate_pid=terminate_pid,
            )
        )
    else:
        load_avg = None
        if hasattr(os, "getloadavg"):
            try:
                load_avg = [round(v, 2) for v in os.getloadavg()]
            except OSError:
                load_avg = None
        base.update(
            {
                "platform_remediation_supported": False,
                "load_avg": load_avg,
                "actions": [],
                "warnings": [],
                "guidance": (
                    f"Windows powercfg/priority remediation is not applicable on {plat}; "
                    f"cap parallel test/scan workers to {recommended_workers} to avoid oversubscription."
                ),
            }
        )
    base["summary"] = _cpu_action_summary(base)
    return base


def revert_cpu_optimization(
    root: Path, *, platform: str | None = None, runner=None
) -> dict[str, Any]:
    """Restore the previous Windows power plan saved by `factory doctor --optimize-cpu --apply`."""
    plat = sys.platform if platform is None else platform
    state_path = root / _CPU_STATE_REL
    if plat != "win32" or not state_path.is_file():
        msg = (
            f"Power-plan revert is only supported on Windows (current: {plat})."
            if plat != "win32"
            else "No saved power-plan state found in .factory/cpu-opt-state.json."
        )
        return {
            "schema": CPU_OPTIMIZATION_SCHEMA,
            "mode": "reverted",
            "ok": False,
            "platform": plat,
            "message": msg,
        }
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    prev_guid = str(saved.get("previous_guid") or "")
    rc, _, err = (_default_cpu_runner if runner is None else runner)(
        ["powercfg", "/setactive", prev_guid], 10.0
    )
    out = {
        "schema": CPU_OPTIMIZATION_SCHEMA,
        "mode": "reverted",
        "ok": rc == 0,
        "platform": plat,
    }
    if rc != 0:
        return {
            **out,
            "message": f"powercfg /setactive {prev_guid} failed: {err.strip()}",
        }
    state_path.unlink(missing_ok=True)
    return {
        **out,
        "restored_guid": prev_guid,
        "restored_name": saved.get("previous_name"),
    }


def _print_cpu_optimization_plan(plan: dict[str, Any]) -> None:
    if plan.get("mode") == "reverted":
        msg = (
            f"Restored Windows power plan: {plan.get('restored_name') or plan.get('restored_guid')}"
            if plan.get("ok")
            else f"doctor --optimize-cpu --revert: {plan.get('message')}"
        )
        print(msg)
        return
    print(
        f"factory doctor --optimize-cpu ({plan['mode']}) · {plan['platform']} "
        f"· {plan['cpu_logical_count']} logical CPUs · recommended max workers: {plan['recommended_max_workers']}"
    )
    if not plan.get("platform_remediation_supported"):
        print(f"  {plan.get('guidance', 'No platform remediation available.')}")
        return
    before = plan.get("power_plan_before") or {}
    print(f"  Power plan : {before.get('name') or before.get('guid') or 'unknown'}")
    actions = plan.get("actions") or []
    if not actions:
        print("  Status     : already optimal (no safe CPU remediations needed).")
    for a in actions:
        if a["id"] == "windows_power_plan":
            print(f"  - [{a['status']}] Power plan: {a.get('from')} -> {a.get('to')}")
        elif a["id"] == "deprioritize_cf_python_workers":
            pids = a.get("applied_pids") or a.get("candidate_pids") or []
            print(f"  - [{a['status']}] CF/pytest workers: {len(pids)} -> BelowNormal")
        elif a["id"] == "reap_dead_parent_headless_orphans":
            pids = a.get("reaped_pids") or a.get("candidate_pids") or []
            print(f"  - [{a['status']}] Dead-parent headless orphans: {len(pids)}")
    if plan.get("revert_command"):
        print(
            f"  Revert     : factory doctor --optimize-cpu --revert  ({plan['revert_command']})"
        )
    for warn in plan.get("warnings") or []:
        print(f"  Warning    : {warn}")
    if plan["mode"] == "dry_run" and actions:
        print("  Next step  : factory doctor --optimize-cpu --apply")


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
    if revert:
        if not optimize_cpu:
            print("doctor: --revert needs --optimize-cpu", file=sys.stderr)
            return 2
        res = revert_cpu_optimization(root)
        print(
            json.dumps(res, indent=2, sort_keys=True)
        ) if as_json else _print_cpu_optimization_plan(res)
        return 0 if res.get("ok") else 2
    if apply and not (fix or optimize_cpu):
        print("doctor: --apply needs --fix or --optimize-cpu", file=sys.stderr)
        return 2
    payload: dict[str, Any] = {}
    if fix:
        try:
            onboard = build_onboard_plan(root, apply=apply)
        except (OSError, PolicyCompileError) as exc:
            print(f"doctor --fix refused: {exc}", file=sys.stderr)
            return 2
        if not optimize_cpu:
            print(
                json.dumps(onboard, indent=2, sort_keys=True)
            ) if as_json else _print_onboard_plan(onboard)
            return 0
        payload["onboard"] = onboard
    if optimize_cpu:
        cpu_plan = build_cpu_optimization_plan(apply=apply, root=root)
        if not fix:
            print(
                json.dumps(cpu_plan, indent=2, sort_keys=True)
            ) if as_json else _print_cpu_optimization_plan(cpu_plan)
            return 0
        payload["cpu_optimization"] = cpu_plan
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if "onboard" in payload:
            _print_onboard_plan(payload["onboard"])
        if "cpu_optimization" in payload:
            _print_cpu_optimization_plan(payload["cpu_optimization"])
    return 0


def run_doctor_fix_args(args: Any) -> int:
    """Dispatch parsed `factory doctor` remediation arguments."""
    return run_doctor_fix_cli(
        Path(args.root),
        fix=bool(getattr(args, "fix", False)),
        apply=bool(getattr(args, "apply", False)),
        as_json=bool(getattr(args, "json", False)),
        optimize_cpu=bool(getattr(args, "optimize_cpu", False)),
        revert=bool(getattr(args, "revert", False)),
    )


def live_cpu_optimize_response(handler: Any, *, apply: bool) -> None:
    """Serve loopback-authenticated GET/POST `/api/live/optimize-cpu` for CF Live."""
    assisted = getattr(handler, "assistant", None) is not None
    if apply:
        if not (
            handler._has_local_host()
            and handler.headers.get_all("Origin")
            == ["http://" + handler.headers["Host"]]
            and handler.headers.get_all("Sec-Fetch-Site") == ["same-origin"]
            and handler.headers.get_all("Content-Length") == ["0"]
            and "Transfer-Encoding" not in handler.headers
            and handler._has_valid_token()
        ):
            handler._reject_post(403, "REFUSED", "Use the local assisted tab.")
            return
        plan = build_cpu_optimization_plan(
            apply=True, root=getattr(handler, "studio_root", None)
        )
        completed = bool(
            plan.get("ok")
            and not any(a.get("status") == "failed" for a in plan.get("actions", []))
        )
        handler._json(
            200,
            {
                **plan,
                "assisted": assisted,
                "completed": completed,
                "needs_optimization": not completed,
            },
        )
        return
    same = handler.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
    if not (handler._has_local_host() and handler._has_valid_token() and same):
        handler._error(403, "TOKEN_REQUIRED", "Use the local activity tab")
        return
    plan = build_cpu_optimization_plan(apply=False)
    needs = bool(
        assisted and plan.get("platform_remediation_supported") and plan.get("actions")
    )
    handler._json(200, {**plan, "assisted": assisted, "needs_optimization": needs})
