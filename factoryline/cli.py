"""factoryline CLI — drive the code factory from any IDE / agent / OS.

factory doctor            # which Lego pieces are installed + how to get the rest
factory plan              # print the assembly pipeline (no execution)
factory assemble <feat>   # run the chain for a feature (skips missing modules)
factory mvp <outcome>     # compile a contained local web MVP starter
factory meter [--runs N --baseline T]   # real savings summary from your runs
factory trace <feat>      # write a hash-linked proof-carrying PR trace
factory graph ops         # inspect the unified local Graph Ops result
factory init <root>       # create the shared factory layout
"""

from __future__ import annotations
import argparse
import json
import os
import shutil
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any
from functools import lru_cache, partial
from importlib import import_module
from . import SCAN_LEGEND
from .cli_foundations import (
    COMMON_PARSERS,
    CommandParser,
    explicit_root,
    add_app_parser,
    add_parser as add_foundation_parsers,
    add_deep_audit_parser,
    add_github_parser,
    add_integrations_parser,
    add_telemetry_parser,
    cli_command as _cli_command,
    emit_version as _emit_version,
    project_script_inventory as _project_typescript_inventory,
)
from .cli_foundations import _run_canary_batch, _run_doctor_checks, add_launch_parser
from . import protocol
from .protocol import cached_which


def _run_cli_bounded(cli: str, args: list[str], cwd: Path, *, timeout: float, env=None):
    """Run a child through FactoryLine's bounded, cleanup-confirming runner."""
    result = _lazy_import("assembly_process", "run_cli_detailed")(
        cli,
        args,
        cwd,
        timeout=timeout,
        max_stream_bytes=1024 * 1024,
        env=env,
    )
    result["ok"] = bool(
        result.get("ok")
        and result.get("cleanup_confirmed")
        and result.get("streams_closed")
    )
    return result


_FEATURE_CANARY_FIXTURES = {
    "py": ("def recall(id):\n    return id\n", "[id]"),
    "mjs": (
        "/** Recall a verified value. */\nexport function recall(id) { return id; }\n",
        "[id]",
    ),
    "ts": (
        "/** Recall a verified value. */\nexport function recall(id: string): string { return id; }\n",
        '["id: string"]',
    ),
    "tsx": (
        "/** Recall a verified value. */\nexport function recall(id: string): string { const view = <span>{id}</span>; return id; }\n",
        '["id: string"]',
    ),
}


@lru_cache(maxsize=256)
def _lazy_import(module: str, symbol: str):
    """Load command implementation symbols only when their command runs."""
    return getattr(import_module(f".{module or ''}", __package__), symbol)


def _canary_version(module) -> tuple[dict | None, dict | None]:
    if not module.installed:
        return None, {"ok": False, "reason": "package not installed"}
    if not getattr(module, "cli_reachable", True):
        return None, {"ok": False, "reason": "CLI entry point unavailable"}
    try:
        version = _run_cli_bounded(
            _cli_command(module.cli), ["--version", "--json"], Path.cwd(), timeout=20
        )
    except (OSError, ValueError) as error:
        return None, {"ok": False, "reason": type(error).__name__}
    if not version["ok"]:
        return None, {
            "ok": False,
            "reason": _lazy_import("runtime_audit_policy", "version_fault")(version),
        }
    try:
        payload = json.loads(version["stdout"].decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None, {"ok": False, "reason": "version command was not JSON"}
    return payload, None


def _canary_provenance(payload: dict) -> tuple[bool | None, dict | None]:
    required = {
        "package",
        "version",
        "build_hash",
        "install_origin",
        "runtime",
        "receipt_schema",
    }
    missing = sorted(name for name in required if not payload.get(name))
    if missing:
        return None, {
            "ok": False,
            "provenance_ok": False,
            "reason": f"incomplete provenance: {', '.join(missing)}",
            "provenance": payload,
        }
    complete = bool(payload.get("identity_complete") and payload.get("source_commit"))
    return complete, None


def _typescript_node_path(search_roots: list[Path] | None = None) -> str | None:
    """Expose a workspace TypeScript compiler to temporary QA canaries."""
    node = shutil.which("node")
    if node is None:
        return None
    project_root = Path.cwd().resolve()
    candidates = [project_root, *project_root.parents, *(search_roots or [])]
    unique_candidates = list(dict.fromkeys(str(path) for path in candidates))
    resolver = (
        "const roots = JSON.parse(require('fs').readFileSync(process.argv[1], 'utf8')); "
        "for (const root of roots) { try { process.stdout.write(require.resolve('typescript', {paths: [root]})); process.exit(0); } catch (_) {} } "
        "process.exit(1);"
    )
    try:
        with tempfile.TemporaryDirectory(prefix="factory-ts-roots-") as directory:
            roots_file = Path(directory) / "roots.json"
            roots_file.write_text(json.dumps(unique_candidates), encoding="utf-8")
            result = _run_cli_bounded(
                node, ["-e", resolver, str(roots_file)], project_root, timeout=10
            )
    except (OSError, ValueError):
        return None
    stdout = result["stdout"].decode("utf-8", errors="replace")
    if not result["ok"] or not stdout.strip():
        return None
    module = Path(stdout.strip())
    return next(
        (str(parent) for parent in module.parents if parent.name == "node_modules"),
        None,
    )


def _canary_metrics_ok(metrics: object) -> bool:
    return isinstance(metrics, dict) and (
        metrics.get("coverage_assessment"),
        metrics.get("behavioral_proof_status"),
    ) in (
        ("measured", None),
        ("measured", "available"),
        ("static_name_match", "not_measured_static_only"),
    )


def _run_feature_canary(
    module,
    root: Path,
    payload: dict,
    provenance_ok: bool,
    suffix: str,
    typescript_roots: list[Path] | None = None,
    *,
    compiler_path=None,
) -> dict | None:
    fixture = "ts" if suffix in {"mts", "cts"} else suffix
    source, args = _FEATURE_CANARY_FIXTURES[fixture]
    target = root / "services" / f"canary.{suffix}"
    target.write_text(source, encoding="utf-8")
    (root / "services" / f"canary.test.{suffix}").write_text(
        "from services.canary import recall\ndef test_recall():\n    assert recall('ok') == 'ok'\n"
        if suffix == "py"
        else f"import {{ recall }} from './canary.{suffix}';\nrecall('ok');\n",
        encoding="utf-8",
    )
    ssat = root / f"canary-{suffix}.ssat.yaml"
    ssat.write_text(
        f"name: canary-{suffix}\nmodules:\n  - name: canary\n    path: services/canary.{suffix}\n    functions:\n      - name: recall\n        args: {args}\n        returns: string\ndependencies: []\ninvariants: []\n",
        encoding="utf-8",
    )
    env = os.environ.copy()
    typescript_node_path = (
        (compiler_path() if compiler_path else _typescript_node_path(typescript_roots))
        if suffix != "py"
        else None
    )
    if typescript_node_path:
        env["NODE_PATH"] = os.pathsep.join(
            item for item in (typescript_node_path, env.get("NODE_PATH", "")) if item
        )
    result = _run_cli_bounded(
        _cli_command(module.cli),
        [
            "qa",
            f"canary-{suffix}",
            "--ssat",
            str(ssat),
            "--root",
            str(root),
            "--strict",
        ],
        Path.cwd(),
        env=env,
        timeout=30,
    )
    stdout = result["stdout"].decode("utf-8", errors="replace")
    stderr = result["stderr"].decode("utf-8", errors="replace")
    failure = {"ok": False, "provenance_ok": provenance_ok, "provenance": payload}
    if not result["ok"]:
        return failure | {
            "reason": f"{suffix} feature canary failed",
            "output": str(result["output"])[-1000:] or (stdout + stderr)[-1000:],
        }
    try:
        qa = json.loads(stdout)
    except json.JSONDecodeError:
        return failure | {"reason": f"{suffix} feature canary was not JSON"}
    if not isinstance(qa, dict) or qa.get("passed") is not True:
        return failure | {
            "reason": f"{suffix} feature QA did not pass",
            "output": stdout[-1000:],
        }
    if not _canary_metrics_ok(qa.get("metrics")):
        return failure | {"reason": f"{suffix} symbols were not measured"}
    return None


def _forgeline_feature_canaries(module, payload: dict, provenance_ok: bool) -> dict:
    provenance = dict(provenance_ok=provenance_ok, provenance=payload)
    info = {}
    ts_suffixes, ts_roots, complete = _project_typescript_inventory(
        Path.cwd(), diagnostics=info
    )
    if not complete:
        return {
            **provenance,
            "ok": False,
            "reason": f"Script source inventory incomplete: {info['reason']}",
            "inventory_path": info["path"],
        }
    suffixes = ["py", "mjs"] if ts_suffixes else ["py"]
    suffixes.extend(
        suffix for suffix in ("ts", "tsx", "mts", "cts") if f".{suffix}" in ts_suffixes
    )

    @lru_cache(maxsize=1)
    def compiler_path():
        return _typescript_node_path(ts_roots)

    with tempfile.TemporaryDirectory(prefix="factory-doctor-") as directory:
        base_root = Path(directory)

        def run_one(suffix: str) -> dict | None:
            sub_root = base_root / suffix
            (sub_root / "services").mkdir(parents=True, exist_ok=True)
            return _run_feature_canary(
                module,
                sub_root,
                payload,
                provenance_ok,
                suffix,
                ts_roots,
                compiler_path=compiler_path,
            )

        failures = _run_canary_batch(
            suffixes,
            run_one,
            compiler_path,
            parallel=_run_feature_canary is _DEFAULT_RUN_FEATURE_CANARY,
        )

        for suffix, failure in zip(suffixes, failures):
            if failure is not None:
                if suffix != "py" and compiler_path() is None:
                    failure["remediation"] = (
                        "With Node.js installed, make the TypeScript compiler available "
                        "from the project root: npm install --no-save --no-package-lock "
                        "typescript@5.9.3. Set NODE_PATH to reuse a shared compiler."
                    )
                return failure
    return {
        **provenance,
        "ok": True,
        "canary": f"feature-qa:{'+'.join(suffixes)}",
        "tested_capabilities": suffixes,
        "optional_not_tested": [s for s in ("mjs", "ts", "tsx") if s not in suffixes],
    }


def _workflow_canary(module) -> dict:
    """Run a bounded, non-mutating behavior check rather than trusting --help."""
    payload, error = _canary_version(module)
    if error is not None:
        return error
    provenance_ok, error = _canary_provenance(payload)
    if error is not None:
        return error
    if module.name != "forgeline":
        return {"ok": True, "provenance_ok": provenance_ok, "provenance": payload}
    return _forgeline_feature_canaries(module, payload, provenance_ok)


def _home(
    root: Path = Path("."), as_json: bool = False, schedule: str | None = None
) -> int:
    """Show local code audit state and its next action."""
    modules = _lazy_import("assembly", "detect")()
    factory_root = root / ".factory"
    counts = {
        name: len(list((factory_root / directory).glob("*.json")))
        if factory_root.exists()
        else 0
        for name, directory in (
            ("receipts", "receipts"),
            ("traces", "traces"),
            ("challenges", "challenges"),
            ("passports", "passports"),
            ("loop_passports", "loop-passports"),
        )
    }
    installed = sum(module.installed for module in modules)
    from .mission_control_status import read_daily_action

    daily_action = read_daily_action(root, schedule)
    next_command = daily_action["primary_action"]["command"]
    payload = {
        "bin": str(Path(sys.argv[0]).resolve()),
        "description": "Local code audit and next action",
        "root": str(root.resolve()),
        "bricks": {"installed": installed, "total": len(modules)},
        "proof": counts,
        "daily_action": daily_action,
        "next": [next_command] if next_command else [],
    }
    if as_json:
        payload["today"] = _lazy_import("cli_first_lap", "daily_view")(root)
        print(json.dumps(payload, indent=2))
    else:
        action = {
            **daily_action,
            "primary_action": {
                **daily_action["primary_action"],
                "command": next_command,
            },
        }
        lines = _lazy_import("mission_control_status", "_daily_action_lines")(
            action, root, (installed, len(modules)), counts
        )
        print("\n".join(lines))
    return int("INCOMPLETE" in daily_action.values())


def _doctor_binary(cli: str) -> str | None:
    """The executable doctor actually probes, resolved, so a non-venv binary is visible."""

    command = _cli_command(cli)
    located = command if os.path.sep in command else cached_which(command)
    return str(Path(located).resolve()) if located else None


def _probe_module_help(module: Any) -> str | None:
    if not module.installed or not getattr(module, "cli_reachable", True):
        return None
    p = _run_cli_bounded(_cli_command(module.cli), ["--help"], Path.cwd(), timeout=20)
    return (
        (p["stdout"] + p["stderr"]).decode("utf-8", errors="replace") if p["ok"] else ""
    )


def _doctor_module_check(
    module: Any, *, cache: dict | None = None, cache_out: dict | None = None
) -> tuple[Any, dict]:
    """Probe one companion for help text, workflow canary, and compatibility."""
    from .cli_foundations import _build_doctor_check_result, _doctor_probe_module

    binary = (
        _doctor_binary(module.cli)
        if getattr(module, "cli_reachable", module.installed)
        else None
    )
    help_text, workflow = _doctor_probe_module(
        module,
        binary,
        _probe_module_help,
        partial(_lazy_import("runtime_audit_policy", "retry_canary"), _workflow_canary),
        cache,
        cache_out,
    )
    return _build_doctor_check_result(module, binary, help_text, workflow)


def _doctor_checks(*, no_cache: bool = False, inventory=False) -> tuple[list, list]:
    if inventory:
        return _lazy_import("cli_setup", "doctor_inventory")()
    return _run_doctor_checks(
        _lazy_import("assembly", "detect")(),
        _doctor_module_check,
        no_cache=no_cache,
        default_hooks=_run_cli_bounded is _D_RUN and _workflow_canary is _D_CANARY,
    )


_D_RUN = _run_cli_bounded
_D_CANARY = _workflow_canary
_DEFAULT_RUN_FEATURE_CANARY = _run_feature_canary


def _doctor_module_mark(module: Any, check: Any, workflow: dict) -> str:
    if workflow.get("inventory") and check.ok:
        return "compatible"
    if check.ok and workflow["ok"] and workflow.get("provenance_ok"):
        return "compatible"
    if check.ok and workflow["ok"]:
        return "provenance-incomplete"
    if not check.installed:
        return "missing"
    if not getattr(check, "cli_reachable", True):
        return "unreachable"
    return "workflow-failed" if check.ok else "incompatible"


def doctor_fixes(failed: list, live: dict, *, pinned: str = "") -> list[str]:
    """Separate PATH repairs from missing packages."""
    hints, upgrades = [], []
    for item in failed:
        if getattr(item, "installed", False) and not getattr(
            item, "cli_reachable", True
        ):
            hints.append(
                f"{item.package}: add the virtualenv bin/Scripts directory to PATH or repair its CLI entry point."
            )
        else:
            upgrades.append(
                f'python -m pip install --upgrade "{item.package}>={item.minimum}"'
            )
    if upgrades and pinned:
        hints.append(pinned)
    hints.extend(upgrades)
    if not live["ok"]:
        hints.append(f"{live['reason']} {live['remediation']}")
    return hints


def doctor_install_hints(failed: list) -> list[str]:
    """Give PATH repairs and pinned install commands for failed bricks."""
    if sys.version_info < (3, 11):
        return [
            'Use Python 3.11+ in a fresh environment, then python -m pip install "factoryline-code-factory[factory]"'
        ]
    own = protocol.package_version("factoryline-code-factory") or "<version>"
    pinned = f'python -m pip install "factoryline-code-factory[factory]=={own}"'
    return doctor_fixes(failed, {"ok": True}, pinned=pinned)


def _doctor(
    strict: bool = False, as_json: bool = False, *, no_cache: bool = False, options=None
) -> int:
    return _lazy_import("cli_setup", "run_doctor")(
        sys.modules[__name__], strict, as_json, no_cache, options
    )


def _plan() -> int:
    print("factoryline assembly pipeline\n" + "=" * 44)
    installed = {m.name: m.cli_reachable for m in _lazy_import("assembly", "detect")()}
    for module, args in _lazy_import("assembly", "DEFAULT_CHAIN"):
        cli = _lazy_import("contract", "MODULES")[module]["cli"]
        tag = "" if installed.get(module) else "   (skipped - CLI unavailable)"
        if module == "prestige" and args[0] == "states":
            tag += "   (runs only when the release contract requires prestige:states)"
        elif module == "prestige":
            tag += "   (runs only when smoke/<feature>.ui declares UI scope)"
        print(f"  {module:<10} -> {cli} {' '.join(args)}{tag}")
    print(
        "\nEach arrow is a Lego seam: the output of one stage is the input of the next,"
    )
    print(
        "passed on disk under the shared factory layout (portable across IDE/agent/OS)."
    )
    return 0


def __getattr__(name: str):
    """Preserve legacy lazy imports for compatibility-tested CLI seams."""
    if name == "release_decision_card":
        from .release_integrity import release_decision_card

        return release_decision_card
    raise AttributeError(name)


_ALWAYS_JSON = "accepted for compatibility; output is always JSON"


class FactoryParser(CommandParser):
    def render_error(self, message: str) -> str:
        """Load command suggestions only when a parse error occurs."""
        return _lazy_import("cli_first_lap", "friendly_parse_error")(self, message)


def _root_from_argv(argv: list[str], fallback: Path) -> Path:
    if argv[:1] == ["scan"]:
        return _lazy_import("cli_first_lap", "_root_from_argv")(argv, fallback)
    return explicit_root(argv, fallback)


def _root_parser() -> argparse.ArgumentParser:
    return FactoryParser(
        prog="factory", description="Review code and collect evidence for changes."
    )


def _add_core_assembly_parsers(sub: Any) -> None:
    s = sub.add_parser("init", help="create the shared factory layout")
    s.add_argument("root", nargs="?", default=".")

    COMMON_PARSERS["assemble"](sub)
    _lazy_import("cli_proof_routes", "add_release_contract_parser")(sub)

    s = sub.add_parser("continue", help="resume assembly from the next safe stage")
    s.add_argument("feature", nargs="?")
    s.add_argument("--root", default=".")
    s.add_argument(
        "--handoff-id", help="verify the IDE workspace and spec before starting"
    )
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--usage-json", help="exact measured usage JSON file")
    s.add_argument("--release-contract")
    s.add_argument(
        "--persist-intent",
        action="store_true",
        help="pin and resume local release packaging",
    )
    s.add_argument(
        "--package", help="workspace-relative package bound by the release Oracle"
    )
    readback = s.add_mutually_exclusive_group()
    readback.add_argument(
        "--intent-status",
        action="store_true",
        help="read current persisted package evidence without running any stage",
    )
    readback.add_argument(
        "--stop-hook",
        action="store_true",
        help="check a Claude Code Stop event for an explicitly selected persisted feature",
    )
    continuation_output = s.add_mutually_exclusive_group()
    continuation_output.add_argument("--json", action="store_true")
    continuation_output.add_argument(
        "--summary-json",
        action="store_true",
        help="emit concise stage, receipt, and next-action JSON",
    )


def _add_meter_parser(sub: Any) -> None:
    s = sub.add_parser("meter", help="real savings summary from your runs")
    s.add_argument("--root", default=".")
    s.add_argument("--runs", type=int, default=1000, help="projected production runs")
    s.add_argument(
        "--baseline",
        type=int,
        default=4000,
        help="baseline tokens per run (declare your real agent cost)",
    )
    s.add_argument(
        "--json", action="store_true", help="emit a machine-readable current snapshot"
    )
    s.add_argument(
        "--watch",
        action="store_true",
        help="refresh the local meter as new stages finish",
    )
    s.add_argument(
        "--interval", type=float, default=1.0, help="watch refresh interval in seconds"
    )
    s.add_argument(
        "--max-updates",
        type=int,
        default=None,
        help="stop after N snapshots (useful for automation)",
    )
    s.add_argument(
        "--feature",
        default="local-observation",
        help="feature label for a captured local command",
    )
    s.add_argument(
        "--module", default="local", help="module label for a captured local command"
    )
    s.add_argument(
        "--stage", default="command", help="stage label for a captured local command"
    )
    s.add_argument(
        "--capture",
        action="store_true",
        help="run a command and append its measured local wall time",
    )


def _build_parser(
    *, common_only: bool = False, first_lap_only: bool = False
) -> argparse.ArgumentParser:
    p = _root_parser()
    sub = p.add_subparsers(dest="cmd")

    for name in ("home", "doctor", "plan"):
        COMMON_PARSERS[name](sub)
    if common_only:
        _lazy_import("cli_first_lap", "add_scan_parser")(sub)
        COMMON_PARSERS["assemble"](sub)
        return p

    add_foundation_parsers(sub)
    _lazy_import("cli_first_lap", "add_parser")(sub)
    if first_lap_only:
        return p
    _lazy_import("cli_setup", "add_parser")(sub)

    _lazy_import("cli_bridge_routes", "add_front_parsers")(sub)
    _lazy_import("cli_parser_checks", "add_quality_and_review_parsers")(sub)
    _lazy_import("cli_graph_routes", "add_gauntlet_parser")(sub)
    _lazy_import("cli_parser_checks", "add_governance_surface_parser")(sub)
    _lazy_import("cli_graph_routes", "add_team_pilot_parser")(sub)
    _add_core_assembly_parsers(sub)
    _lazy_import("cli_bridge_routes", "add_metrics_parsers")(sub)
    _lazy_import("cli_workspace_routes", "add_review_parsers")(sub)
    _lazy_import("cli_proof_routes", "add_proof_parsers")(sub)
    _add_meter_parser(sub)
    _lazy_import("cli_bridge_routes", "add_overhead_parser")(sub)
    _lazy_import("cli_trust_routes", "add_receipt_parsers")(sub)
    _lazy_import("cli_parser_checks", "add_enterprise_and_redteam_parsers")(sub)
    _lazy_import("cli_workspace_routes", "add_memory_parsers")(sub)
    _lazy_import("cli_parser_surfaces", "add_assurance_parser")(sub)
    _lazy_import("cli_trust_routes", "add_policy_parsers")(sub)
    _lazy_import("cli_proof_routes", "add_trace_parsers")(sub)
    _lazy_import("cli_workspace_routes", "add_workspace_parser")(sub)
    _lazy_import("cli_graph_routes", "add_graph_parser")(sub)
    _lazy_import("cli_parser_surfaces", "add_authority_parser")(sub)
    _lazy_import("cli_bridge_routes", "add_bridge_parsers")(sub)
    _lazy_import("cli_parser_delivery", "add_delivery_parsers")(
        sub,
        add_deep_audit_parser=add_deep_audit_parser,
        add_github_parser=add_github_parser,
        add_integrations_parser=add_integrations_parser,
        add_app_parser=add_app_parser,
        add_launch_parser=add_launch_parser,
        add_telemetry_parser=add_telemetry_parser,
    )
    _lazy_import("cli_workflow_parsers", "add_parser")(sub)
    return p


class _PreflightRefusal(int):
    """An operation rejected before execution cannot create workspace state."""


_UNHANDLED = object()


_DIRECT_ROUTES = {
    command: (module, "run")
    for module, commands in (
        ("cli_ops", "ops"),
        ("cli_blueprint", "blueprint"),
        ("update_notifier", "update"),
        ("cli_foundations", "architecture external journey efficiency telemetry"),
        ("cli_runtime_proof", "admission e2e reality"),
        ("cli_authority", "proof-continuity oracle semantic-authority"),
        (
            "cli_coordination",
            "operations-control lifecycle service-boundary repair-loop repo-coordinate",
        ),
        ("cli_domain", "ontology mission-control status"),
        ("cli_deep_audit", "deep-audit runtime-audit senior"),
        ("cli_studio", "studio"),
        ("cli_audit", "audit"),
        ("cli_first_lap", "first-lap first-proof scan check adopt"),
        ("cli_setup", "setup"),
        (
            "cli_review_surfaces",
            "proof-card adoption counterexample guardrail resilience explain undo config-init pulse",
        ),
        ("cli_governance_surfaces", "license combine"),
        ("cli_wrap", "wrap"),
        ("cli_governance", "memory intent judgment"),
        ("cli_evidence_chain", "change proof-ops proof-review"),
        ("cli_revenue", "revenue"),
        ("cli_github", "github"),
        ("cli_ide", "repair jetbrains"),
        ("cli_release", "release"),
        ("cli_integrations", "mcp junie issues muse share"),
        ("cli_enterprise", "enterprise"),
        ("cli_controls", "control controls"),
        ("cli_assurance", "assurance"),
        ("cli_app", "app"),
        ("platform_adapters", "precision"),
    )
    for command in commands.split()
}
_GROUP_HANDLERS = {
    command: (module, name)
    for module, name, commands in (
        (
            "cli_evidence_chain",
            "artifacts",
            "attest passport verify-passport challenge coverage policy",
        ),
        ("cli_evidence_chain", "pr", "pr-pack optimize-pr"),
        ("cli_evidence_chain", "verifier", "verifier"),
        ("cli_governance", "grill", "grill"),
        ("cli_assurance", "saas", "saas"),
        ("cli_blueprint", "pack", "pack"),
        ("cli_blueprint", "targets", "targets create mvp"),
        ("cli_blueprint", "proofsearch", "worklog proofsearch"),
    )
    for command in commands.split()
}
_DIRECT_ROUTES.update(
    {cmd: (module, f"run_{name}") for cmd, (module, name) in _GROUP_HANDLERS.items()}
)
_DIRECT_ROUTES.update(
    {
        "commercial": ("cli_enterprise", "run_commercial"),
        "redteam": ("redteam_bridge", "run_cli"),
        "launch": ("cli_app", "run_launch"),
        "appforge": ("cli_revenue", "run"),
        "evidence-audit": ("cli_quality", "run_evidence"),
        "quality-harness": ("cli_quality", "run_quality"),
    }
)


_EXTRACTED_ROUTES = {
    cmd: module
    for module, commands in (
        (
            "cli_bridge_routes",
            "atomic agent-bridge guide agui metrics update-check savings overhead",
        ),
        ("cli_graph_routes", "gauntlet team-pilot graph"),
        (
            "cli_proof_routes",
            "release-contract proofs verify sequence rollup trace verify-trace replay evidence risk-diff",
        ),
        (
            "cli_workspace_routes",
            "workspace habituation cdte evidence-memory continuity",
        ),
        (
            "cli_trust_routes",
            "override receipt verify-receipts verify-policy compliance privacy ci loop",
        ),
    )
    for cmd in commands.split()
}


_ROUTE_GROUP_INDEX: dict[str | None, str] = {
    cmd: f"_dispatch_route_group_{group}"
    for group, commands in (
        ("01", "version home doctor"),
        (
            "03",
            "prd intake product mission pr outcome opinion signal learning "
            "migration context langgraph provider agent",
        ),
        ("13", "plan"),
        ("14", "init"),
        ("16", "assemble"),
        ("17", "continue"),
        ("26", "meter"),
    )
    for cmd in commands.split()
} | {None: "_dispatch_route_group_01"}


def _live_brief(root, action):
    if os.getenv("FACTORY_LIVE_OPERATION"):
        from .cli_review_surfaces import architecture_brief_directory

        if directory := architecture_brief_directory(root, action):
            return partial(_lazy_import("savings", "record_context"), directory)
    return None


def _dispatch_routes(a, capture_command, p):
    if a.cmd == "architecture" and os.getenv("FACTORY_LIVE_OPERATION"):
        a.record_brief = _live_brief(Path(a.root), a.cmd)
    if a.cmd in _DIRECT_ROUTES:
        module, symbol = _DIRECT_ROUTES[a.cmd]
        return getattr(import_module("." + module, __package__), symbol)(a)
    if a.cmd in _EXTRACTED_ROUTES:
        mod = import_module("." + _EXTRACTED_ROUTES[a.cmd], __package__)
        result = mod.run(a, p)
        return _UNHANDLED if result is mod._UNHANDLED else result
    fn_name = _ROUTE_GROUP_INDEX.get(a.cmd)
    if fn_name is not None:
        return globals()[fn_name](a, capture_command, p)
    return _UNHANDLED


def _dispatch_route_group_01(a, capture_command, p):
    if a.cmd is None:
        entry = __import__("factoryline.cli_first_lap", fromlist=["run_entry"])
        code = entry.run_entry(Path("."))
        return _home() if code is None else code
    if a.cmd == "version":
        return _emit_version(a.json)
    if a.cmd == "home":
        return _home(Path(a.root), a.json, a.schedule)
    if a.cmd == "doctor":
        if a.fix or a.apply or a.optimize_cpu:
            return _lazy_import("policy_compiler", "run_doctor_fix_args")(a)
        return _doctor(a.strict, a.json, no_cache=a.no_cache, options=a)
    return _UNHANDLED


def _dispatch_route_group_03(a, capture_command, p):
    if a.cmd in {
        "prd",
        "intake",
        "product",
        "mission",
        "pr",
        "outcome",
        "opinion",
        "signal",
        "learning",
        "migration",
        "context",
        "langgraph",
        "provider",
        "agent",
    }:
        from .cli_domain import _UNHANDLED as domain_unhandled
        from .cli_domain import run_workflow_family

        result = run_workflow_family(a)
        return _UNHANDLED if result is domain_unhandled else result
    return _UNHANDLED


def _dispatch_route_group_13(a, capture_command, p):
    if a.cmd == "plan":
        if a.plan_cmd is None:
            return _plan()
        return _lazy_import("cli_graph_routes", "run_plan_verify")(a)
    return _UNHANDLED


def _dispatch_route_group_14(a, capture_command, p):
    if a.cmd == "init":
        _lazy_import("contract", "ensure_layout")(Path(a.root))
        _lazy_import("contract", "print_layout_created")(Path(a.root))
        return 0
    return _UNHANDLED


def _dispatch_route_group_16(a, capture_command, p):
    if a.cmd == "assemble":
        if not a.dry_run:
            try:
                _lazy_import("mcp_setup", "require_assembly_ready")(
                    a.root, a.assembly_args
                )
            except ValueError as exc:
                _lazy_import("cli_agent", "_note_not_run")()
                print(json.dumps({"ok": False, "reason": str(exc)}), file=sys.stderr)
                return 2
        report = _lazy_import("assembly", "assemble_cli")(
            a.root,
            a.feature,
            a.dry_run,
            a.release_contract,
            restart_failed=a.restart_failed,
        )
        if report.get("schema") == "factory.release-contract.error.v1":
            print(json.dumps(report, indent=2), file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2))
        return _continuation_exit_code(report)
    return _UNHANDLED


def _continuation_error(a, exc: Exception) -> int:
    code = getattr(exc, "code", "CONTINUATION_INPUT_INVALID")
    payload = {
        "schema": "factory.assembly-continuation.error.v1",
        "code": code,
        "message": str(exc),
    }
    error_type = _lazy_import("continuation", "ContinuationError")
    if isinstance(exc, error_type):
        payload["candidates"] = exc.candidates
    print(
        json.dumps(payload, indent=2)
        if a.json or a.summary_json
        else f"continue failed: {code}: {exc}",
        file=sys.stderr,
    )
    return 2


def _continuation_exit_code(report: dict) -> int:
    if report["status"] in {"waiting_for_human", "WAITING_FOR_HUMAN"}:
        return 3
    return 1 if report["status"] in {"halted", "BLOCKED"} else 0


def _continuation_preflight(a):
    """Bind a terminal preview before Assembly sees the spec or runs a stage."""
    preview = a.summary_json and a.dry_run and not (a.release_contract or a.usage_json)
    if a.handoff_id is not None:
        if a.persist_intent or a.package or a.release_contract or a.usage_json:
            raise ValueError(
                "An IDE handoff cannot add packaging, policy or usage inputs."
            )
        if not preview:
            _lazy_import("mcp_setup", "verify_assembly_handoff")(
                a.root, a.feature, a.handoff_id, a.assembly_args
            )
    elif not preview and (not a.dry_run or a.summary_json):
        _lazy_import("mcp_setup", "require_assembly_ready")(a.root, a.assembly_args)
    if preview:
        a.feature, _ = _lazy_import("continuation", "resolve_feature")(
            a.root, a.feature
        )
        handoff = _lazy_import("mcp_setup", "assembly_handoff")(
            Path(a.root).resolve(), a.feature
        )
        argv = handoff["continue_argv"]
        if a.handoff_id is not None and (not argv or a.handoff_id != argv[-1]):
            raise ValueError(
                "Workspace or spec changed. Request a fresh Assembly handoff."
            )
        preview_argv = handoff["preview_argv"]
        _lazy_import("mcp_setup", "require_assembly_ready")(
            a.root,
            argv[1:] if argv else (),
            preview_argv[1:] if preview_argv else (),
            a.assembly_args,
        )
        return argv
    return None


def _dispatch_route_group_17(a, capture_command, p):
    if a.cmd != "continue":
        return _UNHANDLED
    try:
        if a.intent_status or a.stop_hook:
            return _lazy_import("continuation", "intent_readback")(a)
        try:
            preview = _continuation_preflight(a)
        except ValueError as exc:
            _lazy_import("cli_agent", "_note_not_run")()
            return _PreflightRefusal(_continuation_error(a, exc))
        usage = (
            json.loads(Path(a.usage_json).read_text(encoding="utf-8"))
            if a.usage_json
            else None
        )
        report = _lazy_import("continuation", "continue_cli")(
            a.root,
            a.feature,
            a.dry_run,
            usage,
            a.release_contract,
            persist_intent=a.persist_intent,
            package_path=a.package,
        )
        if preview and report["status"] == "planned":
            report["continue_argv"] = preview
        action = report.get("next_action")
        if a.handoff_id and action and action.get("resume_argv"):
            action["resume_argv"] = ["factory", *a.assembly_args]
    except (
        _lazy_import("continuation", "ContinuationError"),
        ValueError,
        OSError,
        json.JSONDecodeError,
    ) as exc:
        return _continuation_error(a, exc)
    _lazy_import("continuation", "print_continuation_report")(a, report)
    return _continuation_exit_code(report)


def _validate_meter_args(a) -> bool:
    if a.interval <= 0:
        print("meter failed: --interval must be positive", file=sys.stderr)
        return False
    if a.max_updates is not None and a.max_updates <= 0:
        print("meter failed: --max-updates must be positive", file=sys.stderr)
        return False
    return True


def _capture_meter_command(a, capture_command: list[str] | None) -> int:
    if capture_command is None:
        return 0
    command = list(capture_command)
    if not command:
        print("meter failed: --capture requires a command after --", file=sys.stderr)
        return 2
    started = time.monotonic()
    try:
        proc = _run_cli_bounded(command[0], command[1:], Path(a.root), timeout=300)
        capture_exit = proc["exit_code"]
        capture_ok = bool(
            proc["ok"] and proc["cleanup_confirmed"] and proc["streams_closed"]
        )
        stdout = proc["stdout"].decode("utf-8", errors="replace")
        stderr = proc["stderr"].decode("utf-8", errors="replace")
        if stdout:
            print(stdout[-4000:], end="", file=sys.stdout)
        if stderr:
            print(stderr[-4000:], end="", file=sys.stderr)
        if not capture_ok:
            print(
                f"meter capture failed: exit={capture_exit!r}, cleanup_confirmed={proc['cleanup_confirmed']}, streams_closed={proc['streams_closed']}",
                file=sys.stderr,
            )
    except (FileNotFoundError, OSError, ValueError):
        print(
            f"meter capture failed: {type(sys.exc_info()[1]).__name__}", file=sys.stderr
        )
        capture_exit = 127
        capture_ok = False
    elapsed_ms = round((time.monotonic() - started) * 1000)
    from .meter import MeterLog, StageTiming

    MeterLog(Path(a.root)).record(
        StageTiming(
            module=a.module,
            stage=a.stage,
            wall_ms=elapsed_ms,
            model_calls=0,
            tokens_in=0,
            tokens_out=0,
            ok=capture_ok,
            feature=a.feature,
            run_id=uuid.uuid4().hex,
        )
    )
    if isinstance(capture_exit, int) and capture_exit != 0:
        return capture_exit
    if capture_exit is None and proc.get("reason") == "launch failed":
        return 127
    return 0 if capture_ok else 1


def _watch_meter(a) -> None:
    updates = 0
    while True:
        snapshot = _lazy_import("meter", "live_snapshot")(
            Path(a.root),
            baseline_tokens_per_run=a.baseline,
            runs_projected=a.runs,
        )
        if a.json:
            print(json.dumps(snapshot, sort_keys=True))
        else:
            print(_lazy_import("meter", "live_summary_table")(snapshot))
        updates += 1
        if not a.watch or (a.max_updates is not None and updates >= a.max_updates):
            break
        time.sleep(a.interval)


def _dispatch_route_group_26(a, capture_command, p):
    if a.cmd != "meter":
        return _UNHANDLED
    if not _validate_meter_args(a):
        return 2
    capture_exit = _capture_meter_command(a, capture_command)
    if capture_exit == 2 and capture_command == []:
        return 2
    _watch_meter(a)
    return capture_exit


# X-SPD-1: a group whose module registers only its own commands skips the full
# parser; unknown arguments fall back to it. Ownership derives from dispatch;
# scan uses the common parser and agent has its own renderer.
FAST_GROUP_MODULES = {
    command: module
    for command, (module, _) in _DIRECT_ROUTES.items()
    if command != "scan"
} | {"agent": "cli_agent"}

# These modules delegate registration to foundations. Keep their runtime
# dependencies unloaded on help and argument errors.
_PARSER_ONLY = {
    "cli_app": add_app_parser,
    "cli_deep_audit": add_deep_audit_parser,
    "cli_integrations": add_integrations_parser,
    "cli_github": add_github_parser,
}


def group_parser(command: str) -> argparse.ArgumentParser:
    """Build a fresh parser without loading unrelated command implementations."""
    module = FAST_GROUP_MODULES[command]
    register = _PARSER_ONLY.get(module)
    if command in _GROUP_HANDLERS:
        _, name = _GROUP_HANDLERS[command]
        register = getattr(
            import_module("." + module, __package__), f"add_{name}_parser"
        )
    elif command == "telemetry":
        register = add_telemetry_parser
    elif command == "launch":
        register = add_launch_parser
    elif register is None:
        symbol = "add_commercial_parser" if command == "commercial" else "add_parser"
        register = getattr(import_module("." + module, __package__), symbol)
    parser = _root_parser()
    register(parser.add_subparsers(dest="cmd"))
    return parser


def _parse_command(argv):
    """Defer global help, unknown commands and leftover arguments to the full CLI."""
    command = argv[0] if argv else None
    if command in COMMON_PARSERS or not argv:  # bare start screen
        parser = _root_parser()
        sub = parser.add_subparsers(dest="cmd")
        if argv:
            COMMON_PARSERS[command](sub)
    elif command == "scan" or FAST_GROUP_MODULES.get(command) == "cli_first_lap":
        from .cli_first_lap import DAILY_PARSERS

        parser = _root_parser()
        DAILY_PARSERS[command](parser.add_subparsers(dest="cmd"))
    elif command in FAST_GROUP_MODULES:
        parser = group_parser(command)
    else:
        parser = _build_parser()
        return parser, parser.parse_args(argv)
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser = _build_parser()
        args = parser.parse_args(argv)
    return parser, args


def _dispatch(argv=None) -> int:
    """Parse, route, and dispatch one FactoryLine command."""
    from .ops_telemetry import _measure_phase

    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--version"] or argv in (["version"], ["version", "--json"]):
        return _emit_version("--json" in argv)
    if argv[:1] == ["check"] or argv[:2] == ["audit", "precision-report"]:
        lap = import_module(".cli_first_lap", __package__)
        return _lazy_import("cli_parser_surfaces", "tiers")(argv, _parse_command, lap)
    # Extract child flags before argparse.
    capture_command = None
    if argv[:1] == ["meter"] and "--capture" in argv:
        capture_index = argv.index("--capture")
        capture_command = argv[capture_index + 1 :]
        if capture_command[:1] == ["--"]:
            capture_command = capture_command[1:]
        argv = argv[:capture_index]
    with _measure_phase("cli_parse"):
        p, a = _parse_command(argv)
        if argv[:1] in (["continue"], ["assemble"]):
            a.assembly_args = tuple(argv)

    with _measure_phase("cli_dispatch"):
        result = _dispatch_routes(a, capture_command, p)
    if result is not _UNHANDLED:
        return result
    p.print_help()
    return 0


def main(argv=None) -> int:
    """Record one lifecycle receipt around the command dispatcher."""
    from .ops_telemetry import is_read_only_command

    started = time.monotonic()
    values = list(sys.argv[1:] if argv is None else argv)
    if values[:3] == ["ops", "janitor", "doctor"]:
        values = ["doctor", "--janitor", *values[3:]]
    if values == ["scan", "--explain"]:
        print(SCAN_LEGEND)
        return 0
    root = _root_from_argv(values, Path.cwd())
    if values[:1] == ["setup"]:
        # Setup owns its reversible receipt. A lifecycle log would dirty dry runs
        # and recreate the state directory immediately after --remove.
        return int(_dispatch(values))
    read_only = values[:1] == ["doctor"] or is_read_only_command(values)
    run = partial(_run_recorded, values, root, started, read_only)
    if values[:1] == ["first-proof"] and not root.is_dir():
        print(
            f"first-proof: {root} is not a folder; nothing was created.",
            file=sys.stderr,
        )
        return 2
    if _requires_preflight(values, read_only):
        preflight = _lazy_import("cli_setup", "command_preflight")
        options = values[: values.index("--")] if "--" in values else values
        structured = not {"--json", "--sarif"}.isdisjoint(options)
        return preflight(root, values[0], run, as_json=structured)
    return run()


def _requires_preflight(values, read_only):
    options = values[: values.index("--")] if "--" in values else values
    if not options or {"--help", "-h"} & set(options):
        return False
    if values[0] == "scan":
        # Output contracts and generated hook examples never open the workspace.
        return not read_only or "--" in values
    return values[0] in {"first-proof", "check"}


def _run_recorded(values, root, started, read_only):
    try:
        result = _dispatch(values)
        if isinstance(result, _PreflightRefusal):
            return int(result)
        code = int(result)
    except BaseException as exc:
        # Help exits 0 before any command runs: nothing to record.
        if not (read_only or getattr(exc, "code", 1) in (0, None)):
            _record_exit(
                root, values, started, 2, "error", error_code=type(exc).__name__
            )
        raise
    if values[:2] != ["runtime-audit", "mutation-diff"]:
        _notify_interactive_update(values, code)
    if not read_only:
        _record_exit(
            root, values, started, code, "completed" if code == 0 else "blocked"
        )
    return code


def _record_exit(root, values, started, code, status, **details):
    from .ops_telemetry import record_lifecycle

    try:
        record_lifecycle(
            root,
            values,
            started_monotonic=started,
            exit_code=code,
            status=status,
            **details,
        )
    except Exception:
        # Telemetry must never change the command's release semantics.
        pass


def _notify_interactive_update(argv, exit_code: int) -> None:
    """Show a once-daily update notice only in successful human CLI sessions."""
    if exit_code != 0 or not _interactive_update_check_allowed(argv):
        return
    try:
        from .update_check import check_for_update, render, user_cache_path

        result = check_for_update(cache_path=user_cache_path())
        if result["status"] == "update_available":
            print(render(result), file=sys.stderr)
    except Exception:
        # Optional update discovery must never change a command's result.
        return


def _interactive_update_check_allowed(
    argv, *, stdin=None, stderr=None, environ=None
) -> bool:
    """Keep network checks out of automation, machine output, and server modes."""
    from .ops_telemetry import _scan_machine_option

    values = list(argv)
    if _scan_machine_option(
        values, ("--sarif", "--output-contract", "--pre-commit-config")
    ):
        return False
    environment = os.environ if environ is None else environ
    input_stream = sys.stdin if stdin is None else stdin
    error_stream = sys.stderr if stderr is None else stderr
    truthy = {"1", "true", "yes", "on"}
    if (
        str(environment.get("FACTORY_DISABLE_UPDATE_CHECK", "")).strip().lower()
        in truthy
    ):
        return False
    if any(
        str(environment.get(name, "")).strip().lower() in truthy
        for name in (
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "JENKINS_URL",
            "BUILDKITE",
            "TEAMCITY_VERSION",
            "TF_BUILD",
        )
    ):
        return False
    if not values or any(
        value
        in {
            "--json",
            "--sarif",
            "--output-contract",
            "--pre-commit-config",
            "--version",
            "-h",
            "--help",
        }
        for value in values
    ):
        return False
    if values[0] in {
        "check",
        "doctor",
        "update",
        "update-check",
        "version",
        "mcp",
        "hosted",
        "serve",
        "studio",
    }:
        return False
    try:
        return bool(input_stream.isatty() and error_stream.isatty())
    except (AttributeError, OSError):
        return False


if __name__ == "__main__":
    if sys.argv[1:2] == ["scan"]:
        from .worker_budget import console_scan

        sys.exit(console_scan(main, sys.argv[1:]))
    sys.exit(main())
