"""Install portable repository integrations from the existing CF client templates."""

import ast
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import json
import hashlib
from types import SimpleNamespace
import time
import subprocess
import tempfile
import sys
from importlib import import_module
from pathlib import Path

from . import __version__, mcp_setup
from . import cli_setup_plan, runtime_audit_policy as policy, update_check as probes
from .runtime_audit_policy import automatic_doctor as _gate
from .protocol import (
    compatibility,
    POLYGLOT_SUFFIXES,
    polyglot_language,
    source_matches,
)
from .contract import MODULES
from .cli_foundations import _print_doctor_module, _doctor_failures
from .cli_runtime_proof import _agent_hooks_payload
from .cli_setup_plan import apply_setup, git_output

_EDITORS = ("claude", "cursor", "codex", "t3", "vscode", "jetbrains")
# Same immutable revision for the hook catalog and reusable First Proof action.
_REVISION = "b221078d69bc00253642fd878ced490a5eb68425"


def add_parser(sub):
    """Register reversible setup options for local editors and GitHub CI."""
    parser = sub.add_parser(
        "setup", help="Install reversible local checks and GitHub CI"
    )
    parser.add_argument("--root", default=".")
    parser.add_argument("--hooks", choices=("pre-commit",), default="pre-commit")
    parser.add_argument("--ci", choices=("github",), default="github")
    parser.add_argument(
        "--editor", default="claude", help="Comma separated: " + ", ".join(_EDITORS)
    )
    parser.add_argument(
        "--mcp", action="store_true", help="Also prepare editor MCP settings"
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--remove",
        action="store_true",
        help="Remove only unchanged files installed here",
    )
    parser.add_argument("--json", action="store_true")


def _json(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def _editor_files(editor, hooks):
    if editor in {"claude", "cursor"}:
        item = hooks["claude_code" if editor == "claude" else editor]
        return {item["path"]: _json(item["config"])}
    if editor == "codex":
        return {
            "AGENTS.md": (
                "# Code Factory\n\nAfter edits, run "
                + hooks["codex"]["command"]
                + " in the trusted project. Report the receipt and any missing evidence.\n"
            ).encode()
        }
    if editor == "t3":
        actions = [
            {
                "name": "Check staged files",
                "command": "factory check --staged",
                "icon": "lint",
            },
            {
                "name": "Preview Assembly",
                "command": "factory continue --root . --dry-run --summary-json",
                "icon": "play",
            },
            {
                "name": "First Proof on checkpoint",
                "command": hooks["t3_code"]["command"],
                "icon": "test",
            },
        ]
        for action in actions:
            action["command"] = "factory live --root . -- " + action["command"]
        return {hooks["t3_code"]["path"]: _json({"scripts": actions})}
    if editor == "vscode":
        task = dict(
            label="Code Factory: check staged",
            type="process",
            command="factory",
            args=["check", "--staged"],
            group="test",
        )
        return {".vscode/tasks.json": _json({"version": "2.0.0", "tasks": [task]})}
    return {
        ".run/Code Factory.run.xml": b"""<component name="ProjectRunConfigurationManager">
  <configuration default="false" name="Code Factory" type="ShConfigurationType">
    <option name="SCRIPT_TEXT" value="factory check --staged" />
    <option name="INDEPENDENT_SCRIPT_PATH" value="true" />
    <option name="SCRIPT_WORKING_DIRECTORY" value="$PROJECT_DIR$" />
    <option name="EXECUTE_IN_TERMINAL" value="true" />
  </configuration>
</component>
"""
    }


def _mcp_files(root, editor):
    if editor == "codex":
        return {
            ".codex/config.toml": b'[mcp_servers.code-factory]\ncommand = "factory"\nargs = ["mcp", "serve", "--root", "."]\n'
        }
    payload = mcp_setup.mcp_connection_config(root, editor)
    config = payload["config"]
    entry = config["servers" if editor == "vscode" else "mcpServers"]["code-factory"]
    transport = entry.get("transport", entry)
    transport.update(command="factory", args=["mcp", "serve", "--root", "."])
    if editor == "vscode":
        return {".vscode/mcp.json": _json(config)}
    if editor in {"jetbrains", "t3"}:
        # These clients require the user to import settings in the host.
        return {f"code-factory-{editor}-mcp.json": _json(config)}
    return {payload["target"]: mcp_setup._merged_project_config({}, entry)}


def _templates(root, editors, mcp):
    hooks = _agent_hooks_payload()
    catalog = hooks["pre_commit"]
    hook = git_output(root, "rev-parse", "--git-path", "hooks/pre-commit")
    hook_path = Path(hook)
    if hook_path.is_absolute():
        hook_path = hook_path.relative_to(root)
    if ".." in hook_path.parts or hook_path.name != "pre-commit":
        raise ValueError("Git hook must belong to this checkout")
    files = {
        ".pre-commit-config.yaml": f"""repos:
  - repo: {catalog["repo"]}
    rev: {_REVISION}
    hooks:
      - id: code-factory-check
        args: [--reject-hollow]
      - id: code-factory-first-proof
        stages: [manual]
""".encode(),
        ".github/workflows/code-factory.yml": f"""name: Code Factory
on: [pull_request]
permissions:
  contents: read
jobs:
  proof:
    # The pinned workflow restricts its proof job to contents: read and skips
    # its separately permissioned comment job when comment is false.
    permissions:
      contents: read
      pull-requests: write
    uses: zrk222/code-factory/.github/workflows/first-proof-action.yml@{_REVISION}
    with:
      factory-version: "{__version__}"
      comment: false
""".encode(),
        hook_path.as_posix(): b"#!/bin/sh\nexec factory check --staged --reject-hollow\n",
    }
    for editor in editors:
        files.update(_editor_files(editor, hooks))
        if mcp:
            files.update(_mcp_files(root, editor))
    return files


def run(args):
    """Plan and apply the requested setup changes in the selected repository."""
    try:
        root = Path(args.root).resolve(strict=True)
        editors = sorted({name.strip() for name in args.editor.split(",")})
        if not set(editors) <= set(_EDITORS):
            raise ValueError("Choose editor names from " + ", ".join(_EDITORS))
        files = {} if args.remove else _templates(root, editors, args.mcp)
        report = apply_setup(root, files, remove=args.remove, dry_run=args.dry_run)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if args.json:
            print(json.dumps({"error": str(exc), "written": 0, "removed": 0}))
        else:
            print(f"setup failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["artifacts"]:
            print(item["action"], item["path"], item.get("note", ""))
    return 0


def doctor_ci_template() -> str:
    """Emit a pinned GitHub Actions workflow with one transient retry."""
    return """name: Code Factory Doctor
on:
  pull_request:
  push:
    branches: [main]
    tags: ["v*"]
  schedule:
    - cron: "0 6 * * *"
permissions:
  contents: read
jobs:
  doctor-strict:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest, windows-latest]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
        with:
          python-version: "3.12"
      - run: python -m pip install -e '.[factory]' pytest
      - name: Run Doctor
        shell: bash
        run: |
          rc=0
          python -I -m factoryline.cli doctor --strict --probe-scan --json || rc=$?
          if [ "$rc" -eq 3 ]; then
            sleep 3
            rc=0
            python -I -m factoryline.cli doctor --strict --probe-scan --json || rc=$?
          fi
          exit "$rc"
"""


def doctor_ide_template() -> str:
    """Emit an opt-in VS Code task using the selected Python interpreter."""
    task = {
        "label": "Code Factory: Doctor Preflight",
        "type": "process",
        "command": "${command:python.interpreterPath}",
        "args": ["-I", "-m", "factoryline.cli", "doctor"],
        "runOptions": {"runOn": "folderOpen"},
        "presentation": {"reveal": "silent", "panel": "shared"},
        "problemMatcher": [],
    }
    return _json({"version": "2.0.0", "tasks": [task]}).decode()


def _doctor_report(checks: list, live: dict) -> dict:
    installation_ok = live["ok"] and all(item[0].ok for item in checks)
    workflow_ok = all(item[1]["ok"] for item in checks)
    provenance_ok = all(item[1].get("provenance_ok", False) for item in checks)
    report = {
        "ok": installation_ok and workflow_ok and provenance_ok,
        "installation_ok": installation_ok,
        "workflow_ok": workflow_ok,
        "provenance_ok": provenance_ok,
        "live": live,
        "worker_setup": "factory adopt --verify-workers",
        "modules": [
            check.__dict__
            | {
                "installation_ok": check.ok,
                "binary": workflow.get("binary"),
                "version_mismatch": workflow.get("version_mismatch", False),
                "workflow": workflow,
            }
            for check, workflow in checks
        ],
    }
    return report


def doctor_inventory():
    """Read metadata without launching companion processes or trusting an unrun canary."""
    checks = []
    mods = []
    for name, meta in MODULES.items():
        check = compatibility(name, meta, None)
        mods.append(SimpleNamespace(name=name))
        checks.append(
            (
                check,
                dict(
                    ok=False,
                    inventory=True,
                    provenance_ok=False,
                    reason="not probed (run --strict for workflow proof)",
                ),
            )
        )
    return mods, checks


def _addons(checks):
    rows = []
    for check, workflow in checks:
        if not check.installed:
            state = "missing"
        elif not getattr(check, "cli_reachable", True):
            state = "unreachable"
        elif workflow.get("transient"):
            state = "transient"
        elif check.ok and (
            workflow.get("inventory")
            or (workflow["ok"] and workflow.get("provenance_ok"))
        ):
            state = "compatible"
        else:
            state = "incompatible"
        rows.append(
            {
                "brick": check.package,
                "state": state,
                "version": check.version,
                "canary": "not_run"
                if workflow.get("inventory")
                else workflow.get("canary", "version"),
            }
        )
    return rows


def _addon_probe(checks, live, *, managed=False):
    rows = _addons(checks)
    states = {r["state"] for r in rows}
    problems = [
        r["brick"] + " " + r["state"] for r in rows if r["state"] != "compatible"
    ]
    if not live["ok"]:
        problems.append("Live unavailable")
    status = "transient" if "transient" in states else "warn" if problems else "ok"
    if managed and live["ok"] and states == {"missing"}:
        status = "info"
    return probes._probe(
        "addons",
        status,
        ", ".join(problems) or "Companion versions available",
        {"bricks": rows},
        "Check the interpreter and CLI search path." if problems else "",
    )


def _janitor(root):
    """Only trust Janitor evidence verified for this workspace. Never quarantine from a hook."""
    summary = import_module(".cli_ops", __package__).janitor_workspace_summary(root)
    rejected = summary.get("rejected", 0)
    data = {
        "state": summary["state"],
        "verified_receipts": len(summary["records"]),
        "verified_types": sorted(set(r["kind"] for r in summary["records"])),
        "rejected": rejected,
    }
    state = "warn" if rejected or summary["state"] == "unavailable" else "info"
    return probes._probe(
        "janitor",
        state,
        f"Janitor {summary['state']}, {rejected} rejected",
        data,
        summary.get("next_action") or "Review the signed Janitor records.",
    )


def _doctor_action(options, root):
    if options.emit_ci or options.emit_ide:
        template = doctor_ci_template if options.emit_ci else doctor_ide_template
        print(template(), end="")
        return 0
    kwargs = dict(auto_repair=options.auto_repair is not False)
    if options.install_hooks:
        rows = cli_setup_plan.install_doctor_git_hooks(root, **kwargs)
    elif options.verify_hooks:
        rows = cli_setup_plan.verify_doctor_git_hooks(root, **kwargs)
    elif options.uninstall_hooks:
        rows = cli_setup_plan.uninstall_doctor_git_hooks(root)
    else:
        return None
    lines = (f"{name} {state}" for name, state in rows.items())
    print(json.dumps(rows, indent=2) if options.json else "\n".join(lines))
    return 0


def _coordination(root):
    with ThreadPoolExecutor(max_workers=2) as pool:
        observer = pool.submit(_observer, root)
        janitor = pool.submit(_janitor, root)
        return observer.result(), janitor.result()


def command_preflight(root, command, dispatch, *, as_json=False):
    """Share local diagnosis and process repairs across CLI and editor hosts."""
    return _gate(root, command, dispatch, partial(_coordination, root), as_json=as_json)


def _doctor_probes(root, cli, options):
    checks = list(_coordination(root))
    can_repair = (
        _automatic(options, root)
        and policy._safe_repairs(checks)
        and checks[0]["status"] != "transient"
    )
    inventory = _polyglot_probe(root, cli, getattr(options, "probe_scan", False))
    checks.extend(
        (inventory, _codeql_probe(root, cli, inventory), _database_probe(root, cli))
    )
    if config := getattr(options, "worker_config", None):
        inspect = cli._lazy_import("cli_scan_scope", "inspect_worker_config")
        plan = inspect(root, config)
        valid = plan["state"] == "SIGNATURE_VERIFIED"
        checks.append(
            probes._probe(
                "worker_plan",
                "ok" if valid else "fail",
                "Worker plan " + plan["state"],
                plan,
                ""
                if valid
                else "Verify the worker configuration, manifest and authorization.",
            )
        )
    if getattr(options, "probe_scan", False):
        checks.append(probes.probe_bounded_scan_smoke(root, probes._worker_sample))
    if getattr(options, "probe_scan", False) or getattr(options, "probe_sinks", False):
        scan = cli._lazy_import("review_audits", "_security_scan_tree")
        checks.append(_sink_probe(root, scan, automatic=can_repair))
    if getattr(options, "online", False):
        checks.append(probes.probe_online_registry_drift(__version__))
    return checks


def _doctor_details(cli, root, checks, live, report, strict):
    data = _doctor_report(checks, live)
    failed = _doctor_failures(checks)
    if report["exit_code"] or not live["ok"]:
        data["ok"] = False
    if not strict and any(w.get("inventory") for _, w in checks):
        failed = [c for c, _ in checks if not c.ok]
        data["ok"] = data["installation_ok"] and report["exit_code"] == 0
        data["workflow_ok"] = data["provenance_ok"] = None
    if failed and not strict and not any(w.get("inventory") for _, w in checks):
        report.update(exit_code=report["exit_code"] or 1, overall_status="degraded")
    data["fixes"] = cli.doctor_fixes(failed, live)
    full = (
        data
        | mcp_setup.doctor_notes()
        | report
        | {"diagnosis": _diagnosis(root, report)}
    )
    if record := cli._live_brief(root, "doctor"):
        stable = {
            k: v
            for k, v in full.items()
            if k not in {"timestamp_utc", "checks", "diagnosis", "repairs"}
        }
        record(stable, _brief(full))
    return full


def _print_doctor_summary(cli, failed: list) -> None:
    if failed:
        print("\nResolve incompatible bricks:")
        print(
            '  Optional setup: python -m pip install "factoryline-code-factory[factory]"'
        )
        for hint in cli.doctor_fixes(failed, {"ok": True}):
            print(f"  {hint}")
    else:
        print(
            "\nAll four companion bricks plus FactoryLine satisfy the five-brick factory protocol."
        )


def _doctor_header(live):
    print("factoryline doctor - Lego assembly compatibility\n" + "=" * 48)
    if live["ok"]:
        print("  [       ready]  Live imports and viewer files")
    else:
        print(f"  [ unavailable]  {live['reason']} {live['remediation']}")


def _doctor_text(
    cli, mods: list, checks: list, strict: bool, live: dict, elapsed: float
) -> int:
    inventory = not strict and any(w.get("inventory") for _, w in checks)
    if inventory and all(not c.installed for c, _ in checks) and live["ok"]:
        print("Core ready. Companion tools are optional for local checks.")
        print("Run factory doctor --strict to verify companion workflows.")
        return 0
    _doctor_header(live)
    for module, (check, workflow) in zip(mods, checks):
        _print_doctor_module(
            module, check, workflow, cli._doctor_module_mark(module, check, workflow)
        )
    failed = _doctor_failures(checks)
    if inventory:
        print("  Run factory doctor --strict to verify companion workflows.")
    elif failed or live["ok"]:
        _print_doctor_summary(cli, failed)
    mcp_setup.print_doctor_notes(elapsed)
    return int(bool(failed) or (strict and not live["ok"]))


def _doctor_output(cli, mods, checks, live, report, strict, as_json, started):
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        _doctor_text(cli, mods, checks, strict, live, time.perf_counter() - started)
        for row in report["checks"]:
            print(f"  [{row['status']:>12}]  {row['summary']}")
            if row["remediation"]:
                print("                 " + row["remediation"])
        for item in report["repairs"]:
            print(f"  Process repair {item['action']} verified={item['verified']}")
        for item in report["diagnosis"]["issues"]:
            print(f"  {item['cause']} -> {item['next']}")
        print("Doctor " + report["overall_status"].upper())
    return report["exit_code"]


def _automatic(options, root):
    enabled = getattr(options, "auto_repair", None) is not False
    return enabled and policy.recovery_enabled(root)


def _diagnose(cli, root, strict, as_json, no_cache, options):
    started = time.perf_counter()
    repair = _automatic(options, root)
    managed = getattr(options, "managed_hook", False)
    brief = getattr(options, "brief", False)
    as_json, context = as_json or brief, {}

    def extra():
        mods, checks = cli._doctor_checks(no_cache=no_cache, inventory=not strict)
        live = cli._lazy_import("cli_studio", "live_readiness")()
        context.update(mods=mods, checks=checks, live=live)
        addons = _addon_probe(checks, live, managed=managed)
        return [addons, *_doctor_probes(root, cli, options)]

    outcome = policy.preflight_doctor_trigger(
        root,
        command_name="doctor",
        strict=strict,
        ttl_s=0,
        auto_repair=repair,
        extra=extra,
    )
    if managed:
        return cli_setup_plan.doctor_hook_result(outcome)
    if not context:
        failure = outcome["report"]
        failure.update(ok=False, diagnosis=_diagnosis(root, failure))
        message = _brief(failure) if brief else failure
        print(json.dumps(message) if as_json else failure["checks"][0]["summary"])
        return outcome["exit_code"]
    mods, checks, live = context["mods"], context["checks"], context["live"]
    report = _doctor_details(cli, root, checks, live, outcome["report"], strict)
    if brief:
        print(json.dumps(_brief(report), separators=(",", ":")))
        return report["exit_code"]
    return _doctor_output(cli, mods, checks, live, report, strict, as_json, started)


def run_doctor(cli, strict, as_json, no_cache, options):
    """Run the offline health report or one explicitly selected local operation."""
    root = Path(getattr(options, "root", ".")).resolve()
    try:
        if options and (rc := _doctor_action(options, root)) is not None:
            return rc
        with policy.doctor_environment(_automatic(options, root)):
            return _diagnose(cli, root, strict, as_json, no_cache, options)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        failure = dict(
            ok=False, exit_code=2, overall_status="blocked", error=type(exc).__name__
        )
        hint = "Check workspace access and hook integrity."
        if str(exc) == "Doctor hook command mismatch":
            hint = "Review hook options. To upgrade, run factory doctor --uninstall-hooks then factory doctor --install-hooks."
            failure["remediation"] = hint
        text = f"Doctor blocked ({type(exc).__name__}). {hint}"
        print(
            json.dumps(failure) if as_json or getattr(options, "brief", False) else text
        )
        return 2


def _active_failures(live, events):
    rows = [{"heartbeat_at": None, **r} for r in events if r["status"] != "running"]
    live._command_activity(rows)
    return sorted(
        {
            hashlib.sha256(repr(live._retry_key(r)).encode()).hexdigest()
            for r in rows
            if live._needs_review(r)
            and not r.get("history_only")
            and not r.get("resolved")
        }
    )


def _observer(root):
    """Read current workspace attempts through Live's own scope matching rules."""
    live = import_module(".live_activity", __package__)
    try:
        events, _ = live._workspace_operations(root, strict=True)
        pending = _active_failures(live, events)
    except FileNotFoundError:
        return probes._probe(
            "observer", "info", "No Live history", {"state": "unobserved"}
        )
    except (ValueError, KeyError, OSError, TypeError, RecursionError):
        return probes._probe(
            "observer",
            "transient",
            "Live history unavailable",
            {"state": "unknown"},
            "Reconnect Live and inspect the original receipt.",
        )
    return probes._probe(
        "observer",
        "info",
        f"{len(pending)} open Live scopes",
        {
            "state": "open" if pending else "clear",
            "count": len(pending),
            "scopes": pending[:12],
        },
        "Recheck the original scopes. Doctor cannot close a failed scan."
        if pending
        else "",
    )


def _issue(row):
    details = row["details"]
    name = row["probe_id"]
    if name == "janitor" and details["state"] == "trust-required":
        return "janitor_trust", row["remediation"]
    if name == "observer" and details.get("count"):
        return "live_recheck", row["remediation"]
    if name == "token_meter" and details["state"] in ("stale", "unavailable"):
        return "meter_" + details["state"], row["remediation"]
    if row["status"] not in {"warn", "fail", "transient"}:
        return None
    if row["status"] == "transient":
        return (
            name + "_temporary",
            "Retry once after the local state or service settles.",
        )
    if name == "scan_survivability" and details.get("recommended_partitions", 1) > 1:
        return "memory_pressure", row["remediation"]
    return name, row["remediation"] or "Inspect the probe evidence."


def _diagnosis(root, report):
    """Prioritize blockers and correlate repairs with their original observation."""
    severity = {"fail": 0, "transient": 1, "warn": 2, "info": 3, "ok": 4}
    issues = []
    seen = set()
    for row in sorted(report["checks"], key=lambda c: severity[c["status"]]):
        issue = _issue(row)
        if not issue:
            continue
        cause, action = issue
        facts = {
            k: v
            for k, v in row["details"].items()
            if k
            not in {
                "last_brief_seconds_ago",
                "elapsed_ms",
                "elapsed_s",
                "duration_ms",
                "attempts",
            }
        }
        identity = (str(root), __version__, row["probe_id"], cause, facts)
        digest = hashlib.sha256(
            json.dumps(identity, sort_keys=True).encode()
        ).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        issues.append(
            dict(
                id=digest,
                cause=cause,
                probe=row["probe_id"],
                owner=_OWNERS.get(row["probe_id"], "workspace"),
                next=action,
            )
        )
    return {
        "issues": issues,
        "repair_attempts": len(report["repairs"]),
        "first_action": issues[0] if issues else None,
        "release_authority": False,
    }


_SINK_CASES = (
    (
        "SECURITY_SQL_INJECTION",
        "import mysql.connector",
        "mysql.connector.connect().cursor().execute('SELECT * FROM x WHERE id=' + value)",
        "mysql.connector.connect().cursor().execute('SELECT * FROM x WHERE id=%s', (value,))",
    ),
    ("SECURITY_PATH_TRAVERSAL", "import os", "open(value)", "open('sample.txt')"),
    (
        "SECURITY_SSRF",
        "import requests",
        "requests.get(value)",
        "requests.get('https://example.invalid')",
    ),
)


def _sink_sources():
    for rule, imports, positive, negative in _SINK_CASES:
        for flag, statement in ((True, positive), (False, negative)):
            source = f"from flask import request\n{imports}\ndef probe():\n    value = request.args['item']\n    {statement}\n"
            yield rule, flag, source


_OWNERS = {
    "database": "database owner",
    "codeql": "security tooling",
    "polyglot": "language checks",
    "worker_plan": "worker administrator",
    "observer": "verification",
    "janitor": "workspace administrator",
    "token_meter": "telemetry",
    "scan_survivability": "scan worker",
    "sink_funnel": "security scanner",
    "factory_hygiene": "workspace administrator",
}


def _brief(report):
    """Surface a short deterministic action without implying any check passed."""
    diagnosis = report["diagnosis"]
    return {
        "schema_version": "doctor.brief.v1",
        "core_version": __version__,
        "mode": report.get("mode", "preflight"),
        "ok": report["ok"],
        "exit_code": report["exit_code"],
        "overall_status": report["overall_status"],
        "issue_count": len(diagnosis["issues"]),
        "coordination": {
            c["probe_id"]: c["details"].get("state", "unknown")
            for c in report["checks"]
            if c["probe_id"] in ("janitor", "observer")
        },
        "polyglot": next(
            (c["summary"] for c in report["checks"] if c["probe_id"] == "polyglot"),
            None,
        ),
        "next_action": diagnosis["first_action"],
        "checks": {c["probe_id"]: c["status"] for c in report["checks"]},
        "repairs": [
            {
                "action": r["action"],
                "verified": r["verified"],
                "resolved": r["resolved"],
            }
            for r in report["repairs"]
        ],
        "release_authority": False,
    }


def _observe_sink(root, scan, rule, positive, source, automatic):
    record = dict(
        rule=rule, positive=positive, sha256=hashlib.sha256(source.encode()).hexdigest()
    )
    for attempt in range(1, 2 + int(automatic)):
        try:
            findings = scan(
                root,
                root / "canary.py",
                ast.parse(source),
                security_only=True,
                source_text=source,
            )
            matches = [(f["code"], f["line"]) for f in findings]
            expected = [(rule, 5)] if positive else []
            return record | dict(
                attempts=attempt,
                observed=len(matches),
                matched=matches == expected,
                at_line=matches.count((rule, 5)),
                leads=sum(r == rule for r, _ in matches),
            )
        except (TimeoutError, BlockingIOError) as exc:
            if attempt == 2 or not automatic:
                return record | dict(
                    attempts=attempt, temporary=True, error=type(exc).__name__
                )
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            SyntaxError,
            RuntimeError,
        ) as exc:
            return record | dict(
                attempts=attempt, temporary=False, error=type(exc).__name__
            )


def _sink_status(rows):
    if any(not r.get("matched") and not r.get("temporary") for r in rows):
        return "fail"
    return "transient" if any(r.get("temporary") for r in rows) else "ok"


def _sink_probe(root, scan, *, automatic=False):
    """Observe scanner output on isolated ASTs. Never execute a fixture or waive a lead."""
    rows = [_observe_sink(root, scan, *case, automatic) for case in _sink_sources()]
    positive = [r for r in rows if r["positive"] and "observed" in r]
    controls = [r for r in rows if not r["positive"] and "observed" in r]
    exact = sum(r["matched"] for r in positive)
    flagged = sum(bool(r["observed"]) for r in controls)
    state = _sink_status(rows)
    details = dict(
        scope="synthetic",
        cases=rows,
        expected=len(_SINK_CASES),
        exact=exact,
        controls_checked=len(controls),
        control_flags=flagged,
        missing=sum(not r["leads"] for r in positive),
        off_line=sum(bool(r["leads"]) and not r["at_line"] for r in positive),
        unobserved=len(rows) - len(positive) - len(controls),
        retries=sum(r["attempts"] - 1 for r in rows),
    )
    return probes._probe(
        "sink_funnel",
        state,
        f"Synthetic sinks {exact}/{len(_SINK_CASES)} exact, {flagged}/{len(controls)} controls flagged",
        details,
        ""
        if state == "ok"
        else "Inspect the failed rule and line. Rerun factory doctor --probe-sinks.",
    )


def _sample_polyglot_file(root, name, target):
    data = probes._sample_bytes(root, name, 131072)
    if not data:
        return None
    target.write_bytes(data)
    return dict(
        path=target.name, bytes=len(data), sha256=hashlib.sha256(data).hexdigest()
    )


def _copy_polyglot(root, folder, groups):
    result = []
    for lang, names in groups.items():
        for name in sorted(names)[:32]:
            sample = folder / (lang + Path(name).suffix.lower())
            row = _sample_polyglot_file(root, name, sample)
            if row:
                result.append(row)
                break
    return result


# Windows TEMP can use an 8.3 alias. Bind copies and reads to the same root.
def _polyglot_smoke(root, cli, groups):
    temp = Path(tempfile.gettempdir()).resolve(strict=True)
    if temp.is_relative_to(root.resolve(strict=True)):
        raise ValueError("Smoke directory must be external")
    policy_check = cli._lazy_import("security_sensors.fast_checks", "check_file_policy")
    with tempfile.TemporaryDirectory(dir=temp) as tmp:
        sample = _copy_polyglot(root, Path(tmp), groups)
        files = [dict(row) for row in sample]
        report = policy_check(Path(tmp), files, len(groups), polyglot_only=True)
    captured = {r["path"]: r for r in sample}
    rows = report["files"]
    observed = {
        polyglot_language(r["path"]): r["sha256"]
        for r in rows
        if r.get("handling") == "literal_policy"
        and r["path"] in captured
        and source_matches(r, captured[r["path"]])
    }
    if len(rows) != len(sample) or len(observed) != len(rows) or report["gaps"]:
        raise ValueError("Partial Polyglot evidence")
    return observed, len(report["leads"])


def _polyglot_probe(root, cli, smoke):
    """Use the scan inventory and local policy without claiming native execution."""
    groups = {}
    facts = dict(
        registered=sorted(POLYGLOT_SUFFIXES),
        tracked={},
        samples={},
        worker_coverage_verified=False,
    )
    try:
        facts["python"] = 0
        for name in probes._tracked_sources(root):
            if name.lower().endswith(".py"):
                facts["python"] += 1
            if lang := polyglot_language(name):
                groups.setdefault(lang, []).append(name)
        facts["tracked"] = {k: len(v) for k, v in sorted(groups.items())}
        if smoke and groups:
            facts["samples"], facts["leads"] = _polyglot_smoke(root, cli, groups)
    except (OSError, subprocess.SubprocessError) as exc:
        return probes._probe(
            "polyglot",
            "transient",
            "Polyglot inventory unavailable",
            facts | {"error": type(exc).__name__},
            "Recheck tracked files.",
        )
    except (ValueError, KeyError, TypeError) as exc:
        return probes._probe(
            "polyglot",
            "fail",
            "Invalid Polyglot evidence",
            facts | {"error": type(exc).__name__},
            "Inspect sampled sources and local policy.",
        )
    count = sum(facts["tracked"].values())
    summary = f"Polyglot {count} tracked files in {len(groups)} groups"
    if not smoke or not groups:
        return probes._probe("polyglot", "info", summary, facts)
    facts["unsampled"] = sorted(set(groups) - facts["samples"].keys())
    status = "fail" if facts["unsampled"] else "warn" if facts["leads"] else "ok"
    return probes._probe(
        "polyglot",
        status,
        summary
        + f", {len(facts['samples'])}/{len(groups)} local samples, {facts['leads']} leads",
        facts,
        "Inspect local samples with factory scan. Native coverage requires worker evidence."
        if status != "ok"
        else "",
    )


def _codeql_probe(root, cli, inventory):
    state = probes.codeql_location(root)
    groups = set(inventory["details"].get("tracked", {}))
    if inventory["details"].get("python"):
        groups.add("python")
    profiles = (
        cli._lazy_import("deep_audit_contract", "_STATIC_PROFILES") if groups else {}
    )
    data = dict(
        location=state,
        profiles=sorted(groups.intersection(profiles)),
        executed=False,
        coverage_verified=False,
    )
    unsafe = state in {"workspace_or_relative", "unavailable"}
    return probes._probe(
        "codeql",
        "warn" if unsafe else "info",
        f"CodeQL {state}, analysis not run",
        data,
        "Check the trusted CodeQL executable on PATH." if unsafe else "",
    )


def _database_probe(root, cli):
    gaps = []
    load = cli._lazy_import("context_efficiency", "_database_configuration")
    config, binding = load(root, probes._sample_bytes, gaps)
    dialect = config.get("dialect")
    data = dict(
        dialect=dialect, config_sha256=(binding or {}).get("sha256"), connected=False
    )
    if gaps:
        return probes._probe(
            "database",
            "fail",
            "Invalid database configuration",
            data,
            "Validate factory.database.json and its migration order.",
        )
    if not dialect:
        return probes._probe("database", "info", "No database contract declared", data)
    return probes._probe(
        "database", "ok", f"Database contract {dialect}, offline", data
    )
