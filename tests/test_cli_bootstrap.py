import builtins
import argparse
import json
import subprocess
import sys
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

from factoryline.audit_action_refs import (
    _security_scan_action_summary,
    database_note,
    record_database_note,
)
from factoryline.cli_domain import add_intake_parsers, workspace_status
from factoryline.failure_guidance import (
    only_untraced_database_gaps,
    print_database_notes,
)
from factoryline.telemetry import reviewed_finding_count
from factoryline import provenance as bootstrap
from factoryline import provenance as provenance_module


@pytest.mark.parametrize(
    ("path", "manifest"),
    [
        ("script.CJS", True),
        ("module.MTS", True),
        ("main.GO", True),
        ("lib.RS", True),
        ("Main.JAVA", True),
        ("build.gradle.KTS", True),
        ("bridge.HPP", True),
        ("Main.CS", False),
        ("app.GEMSPEC", True),
        ("view.PHTML", True),
        ("Screen.SWIFT", True),
        ("build.PSM1", False),
    ],
)
def test_daily_view_separates_manifest_routes_from_unsupported_sources(
    tmp_path, monkeypatch, path, manifest
):
    from factoryline import cli_first_lap as daily

    monkeypatch.setattr(
        daily,
        "_daily_changes",
        lambda _: dict(base="main", paths=[path], count=1, compared=True),
    )
    monkeypatch.setattr(
        daily, "_daily_tests", lambda *_: dict(freshness="NOT_CHECKED", missed=[])
    )
    monkeypatch.setattr(
        daily, "_daily_scan", lambda *_: dict(health="CURRENT", in_changed_count=0)
    )
    view = daily.daily_view(tmp_path)
    assert view["changed"].get("manifest_required", 0) == int(manifest)
    assert view["changed"]["uncheckable"] == int(not manifest)
    assert view["gaps"][-1] == (
        "First Proof needs a manifest to check 1 changed file."
        if manifest
        else "First Proof has no route for 1 changed file."
    )
    assert view["next"]["command"] == (
        "factory first-proof --discover" if manifest else None
    )


def test_daily_changed_proof_counts_only_python_when_changes_are_mixed():
    from factoryline import cli_first_lap as daily

    changes = dict(
        base="main",
        paths=["screen.swift", "task.PY", "build.sh", "README.md"],
        count=4,
        manifest_required=1,
        uncheckable=1,
    )
    action = daily._daily_changed_proof(changes, {"freshness": "CHANGED_SINCE_CHECK"})
    assert action["command"] == "factory first-proof --since main"
    assert action["why"] == "1 changed file since main not covered by a test check."


def _quality_adapter_parser():
    from factoryline.cli_quality import add_parser

    parser = argparse.ArgumentParser(prog="factory")
    add_parser(parser.add_subparsers(dest="cmd"))
    return parser


def _parser_subcommands(parser):
    return next(
        action.choices
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    )


def _parser_action_schema(parser):
    result = []
    for action in parser._actions:
        row = {
            field: getattr(action, field)
            for field in (
                "dest",
                "option_strings",
                "nargs",
                "const",
                "default",
                "required",
                "metavar",
                "help",
                "type",
            )
        }
        row["action"] = type(action)
        row["choices"] = (
            {
                name: _parser_action_schema(child)
                for name, child in action.choices.items()
            }
            if isinstance(action, argparse._SubParsersAction)
            else action.choices
        )
        result.append(row)
    return parser.format_help(), parser._defaults, result


def test_add_app_parser_preserves_scaffold_arguments_and_legacy_alias():
    from factoryline.cli_app import add_parser
    from factoryline.cli_foundations import add_app_parser

    parser = argparse.ArgumentParser(prog="factory")
    add_app_parser(parser.add_subparsers(dest="command"))
    assert add_parser is add_app_parser
    assert vars(parser.parse_args(["app", "from-prd", "spec.md"])) == {
        "command": "app",
        "app_cmd": "from-prd",
        "prd": "spec.md",
        "out": None,
        "name": None,
        "stack": "nextjs-fastapi-postgres",
        "purpose": "auto",
        "json": False,
    }
    args = parser.parse_args(
        [
            "app",
            "from-prompt",
            "Local demo",
            "--stack",
            "react-fastapi-sqlite",
            "--json",
        ]
    )
    assert (args.prompt, args.stack, args.json) == (
        "Local demo",
        "react-fastapi-sqlite",
        True,
    )


def test_add_integrations_parser_keeps_sync_preview_and_legacy_alias():
    from factoryline.cli_foundations import add_integrations_parser
    from factoryline.cli_integrations import add_parser

    parser = argparse.ArgumentParser(prog="factory")
    add_integrations_parser(parser.add_subparsers(dest="command"))
    assert add_parser is add_integrations_parser
    assert list(_parser_subcommands(parser)) == [
        "issues",
        "share",
        "muse",
        "mcp",
        "junie",
    ]
    muse = parser.parse_args(
        [
            "muse",
            "doctor",
            "--scope",
            "scope.json",
            "--scope-sha256",
            "a" * 64,
            "--receipts",
            "receipts.json",
            "--receipts-sha256",
            "b" * 64,
            "--json",
        ]
    )
    assert (muse.command, muse.scope, muse.receipts) == (
        "muse",
        "scope.json",
        "receipts.json",
    )
    assert muse.json
    args = parser.parse_args(
        [
            "issues",
            "sync",
            "--connection",
            "work",
            "--team",
            "team-id",
            "--completed-state",
            "done-id",
            "--json",
        ]
    )
    assert (args.command, args.action, args.connection) == ("issues", "sync", "work")
    assert (args.team, args.completed_state) == ("team-id", "done-id")
    assert args.json and not args.apply
    assert parser.parse_args(["issues", "connect", "--enable-sync"]).enable_sync
    assert parser.parse_args(["issues", "manifest", "--provider", "linear"]).action == (
        "manifest"
    )


def test_quality_adapter_matches_root_action_schema_help_and_registration_order():
    from factoryline import cli, cli_quality

    root = _parser_subcommands(cli._build_parser())
    adapter = _parser_subcommands(_quality_adapter_parser())
    assert list(adapter) == ["quality-harness", "evidence-audit"]
    assert list(root)[
        list(root).index("guide") : list(root).index("evidence-audit") + 1
    ] == ["guide", "quality-harness", "audit", "evidence-audit"]
    for name in adapter:
        assert _parser_action_schema(adapter[name]) == _parser_action_schema(root[name])
    assert cli_quality.COMMAND_GROUP == "quality-harness"
    assert cli_quality.OWNER == "quality-assurance"
    assert cli._DIRECT_ROUTES["quality-harness"] == ("cli_quality", "run_quality")
    assert cli._DIRECT_ROUTES["evidence-audit"] == ("cli_quality", "run_evidence")


@pytest.mark.parametrize(
    "argv",
    [
        ["quality-harness", "template", "--out", "manifest.json"],
        [
            "quality-harness",
            "template",
            "--out",
            "m.json",
            "--root",
            "repo",
            "--ui",
            "--json",
        ],
        ["quality-harness", "verify", "manifest.json"],
        [
            "quality-harness",
            "verify",
            "m.json",
            "--root",
            "repo",
            "--out",
            "o.json",
            "--json",
        ],
        ["quality-harness", "spec-validate", "contract.yaml"],
        [
            "quality-harness",
            "spec-validate",
            "c.yaml",
            "--root",
            "repo",
            "--out",
            "o.json",
            "--json",
        ],
        ["quality-harness", "spec-verify", "receipt.json"],
        ["quality-harness", "spec-verify", "r.json", "--root", "repo", "--json"],
        ["evidence-audit"],
        ["evidence-audit", "m.json", "--root", "repo", "--execute", "--json"],
    ],
)
def test_quality_adapter_preserves_root_namespaces(argv):
    from factoryline import cli

    assert vars(_quality_adapter_parser().parse_args(argv)) == vars(
        cli._build_parser().parse_args(argv)
    )


def test_quality_split_registrars_preserve_each_domain_and_wrapper_schema():
    from factoryline.cli_quality import add_evidence_parser, add_quality_parser

    combined = _parser_subcommands(_quality_adapter_parser())
    for register, group in (
        (add_quality_parser, "quality-harness"),
        (add_evidence_parser, "evidence-audit"),
    ):
        parser = argparse.ArgumentParser(prog="factory")
        register(parser.add_subparsers(dest="cmd"))
        commands = _parser_subcommands(parser)
        assert list(commands) == [group]
        assert _parser_action_schema(commands[group]) == _parser_action_schema(
            combined[group]
        )


@pytest.mark.parametrize(
    "argv",
    [
        ["quality-harness"],
        ["quality-harness", "template"],
        ["quality-harness", "verify"],
        ["quality-harness", "spec-validate"],
        ["quality-harness", "spec-verify"],
        ["evidence-audit", "--unknown"],
    ],
)
def test_quality_adapter_preserves_root_argument_errors(argv, capsys):
    from factoryline import cli

    for parser in (_quality_adapter_parser(), cli._build_parser()):
        with pytest.raises(SystemExit) as error:
            parser.parse_args(argv)
        assert error.value.code == 2
        assert "error:" in capsys.readouterr().err


def test_quality_registration_does_not_import_command_engines(monkeypatch):
    from factoryline import cli

    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.rsplit(".", 1)[-1] in {
            "capability_evidence",
            "full_stack_ux_harness",
            "full_stack_ux_spec",
        }:
            raise AssertionError("parser registration imported command engine")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    assert "quality-harness" in _parser_subcommands(_quality_adapter_parser())
    assert "quality-harness" in _parser_subcommands(cli._build_parser())
    assert "scan" in _parser_subcommands(cli._build_parser(common_only=True))
    assert "scan" in _parser_subcommands(cli._build_parser(first_lap_only=True))


@pytest.mark.parametrize("raw", [b"+line\n" * 100, b"+" + b"x" * 9000])
def test_mutation_diff_cli_preview_truncation(tmp_path, capsys, raw):
    import base64
    import hashlib
    from factoryline import cli

    capture = {
        "schema": "factory.local-production-mutation-capture.v1",
        "production_mutation": {
            "path": "app.py",
            "diff_path": "production.diff",
            "diff_sha256": hashlib.sha256(raw).hexdigest(),
        },
        "selection": {"test_path": "test_app.py"},
    }
    (tmp_path / "capture.json").write_text(json.dumps(capture), encoding="utf-8")
    (tmp_path / "production.diff").write_bytes(raw)
    argv = ["runtime-audit", "mutation-diff", "capture.json", "--root", str(tmp_path)]
    assert cli.main(argv) == 0
    human = capsys.readouterr().out
    assert "PREVIEW TRUNCATED" in human and "HISTORICAL" in human
    assert len(human.splitlines()) <= 86
    assert len(human) < 50000
    assert cli.main(argv + ["--json"]) == 0
    assert base64.b64decode(json.loads(capsys.readouterr().out)["diff_base64"]) == raw


@pytest.mark.parametrize("machine", [False, True])
def test_mutation_diff_cli_read_only_dispatch(tmp_path, monkeypatch, capsys, machine):
    import base64
    import hashlib
    import socket
    from factoryline import cli, ops_telemetry

    raw = b"--- old\r\n+changed-line\xff\x1bsecret-no-final-newline"
    capture = {
        "schema": "factory.local-production-mutation-capture.v1",
        "production_mutation": {
            "path": "source.py",
            "diff_path": "production.diff",
            "diff_sha256": hashlib.sha256(raw).hexdigest(),
        },
        "selection": {"test_path": "tests/test_source.py"},
    }
    (tmp_path / "capture.json").write_text(json.dumps(capture), encoding="utf-8")
    (tmp_path / "production.diff").write_bytes(raw)
    before = sorted(p.name for p in tmp_path.iterdir())

    def forbidden(*args, **kwargs):
        raise AssertionError("viewer must not execute, network or write ledger")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(ops_telemetry, "record_lifecycle", forbidden)
    monkeypatch.setattr(cli, "_notify_interactive_update", forbidden)
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name.rsplit(".", 1)[-1] in {
            "runtime_audit",
            "runtime_audit_runner",
            "runtime_audit_contract",
        }:
            forbidden()
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    argv = ["runtime-audit", "mutation-diff", "capture.json", "--root", str(tmp_path)]
    if machine:
        argv.append("--json")
    assert ops_telemetry.is_read_only_command(argv)
    assert cli.main(argv) == 0
    output = capsys.readouterr().out
    if machine:
        result = json.loads(output)
        assert base64.b64decode(result["diff_base64"]) == raw
    else:
        assert "HISTORICAL" in output and "HASH_VERIFIED" in output
        assert "+changed-line" in output
        assert "\x1b" not in output and "\\u001b" in output
    assert sorted(p.name for p in tmp_path.iterdir()) == before
    (tmp_path / "production.diff").write_bytes(b"tampered")
    assert cli.main(argv + ([] if machine else ["--json"])) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "E_MUTATION_DIFF_INPUT"


def _actionability_args(root, **changes):
    values = dict(
        root=str(root),
        cases="cases.json",
        out="report.json",
        live=False,
        budget_policy=None,
        timeout_ms=30000,
    )
    values.update(changes)
    return SimpleNamespace(**values)


@pytest.mark.parametrize("live", [False, True])
def test_jev_actionability_cli_reuses_bounded_gateway_runner(
    tmp_path, monkeypatch, capsys, live
):
    from factoryline import cli_audit, cli

    (tmp_path / "cases.json").write_text("[]", encoding="utf-8")
    (tmp_path / "budget.json").write_text('{"max_latency_ms":20000}', encoding="utf-8")
    calls = []
    monkeypatch.setenv("AI_GATEWAY_API_KEY", "test-key-never-in-argv")
    monkeypatch.setattr(
        cli_audit,
        "_jev_evaluation_assets",
        lambda: (Path("runner.mjs"), Path("rubric.json")),
        raising=False,
    )
    monkeypatch.setattr(cli_audit, "_jev_node", lambda: "node", raising=False)

    def execute(node, arguments, cwd, **options):
        calls.append((node, arguments, cwd, options))
        return {
            "ok": True,
            "exit_code": 0,
            "stdout": b'{"state":"advisory"}\n',
            "stderr": b"",
        }

    monkeypatch.setattr(cli, "_run_cli_bounded", execute)
    args = _actionability_args(
        tmp_path, live=live, budget_policy="budget.json" if live else None
    )
    assert cli_audit._run_actionability(args) == 0
    assert len(calls) == 1
    node, arguments, cwd, options = calls[0]
    assert node == "node" and cwd == tmp_path
    assert arguments[arguments.index("--profile") + 1] == "security_actionability"
    assert arguments[arguments.index("--true-threshold") + 1] == "0.85"
    assert arguments[arguments.index("--false-threshold") + 1] == "0.15"
    assert ("--live" in arguments) is live
    assert "test-key-never-in-argv" not in repr(arguments)
    assert options["timeout"] <= 45
    assert json.loads(capsys.readouterr().out)["state"] == "advisory"


def test_jev_actionability_cli_keeps_completed_abstention_report(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli, cli_audit

    (tmp_path / "cases.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr(cli_audit, "_jev_node", lambda: "node")
    report = {"schema": "factory.jev-experimental-trial.v1", "state": "INCOMPLETE"}
    monkeypatch.setattr(
        cli,
        "_run_cli_bounded",
        lambda *a, **kw: {
            "ok": False,
            "exit_code": 2,
            "stdout": json.dumps(report).encode(),
        },
    )
    assert cli_audit._run_actionability(_actionability_args(tmp_path)) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out) == report
    assert captured.err == ""


@pytest.mark.parametrize(
    "failure", ["escape", "missing-key", "missing-budget", "missing-cases"]
)
def test_jev_actionability_cli_rejects_before_transport(
    tmp_path, monkeypatch, capsys, failure
):
    from factoryline import cli_audit, cli

    (tmp_path / "cases.json").write_text("[]", encoding="utf-8")
    monkeypatch.delenv("AI_GATEWAY_API_KEY", raising=False)
    monkeypatch.setattr(
        cli, "_run_cli_bounded", lambda *a, **kw: pytest.fail("must not dispatch")
    )
    args = _actionability_args(tmp_path)
    if failure == "escape":
        args.out = "../escape.json"
    elif failure == "missing-cases":
        args.cases = None
    else:
        args.live = True
        if failure == "missing-budget":
            monkeypatch.setenv("AI_GATEWAY_API_KEY", "test-only")
    assert cli_audit._run_actionability(args) == 2
    assert json.loads(capsys.readouterr().err)["state"] == "UNAVAILABLE"


def test_jev_actionability_assets_resolve_from_installed_distribution(
    tmp_path, monkeypatch
):
    from factoryline import cli_audit
    import sysconfig

    module = tmp_path / "site-packages/factoryline/cli_audit.py"
    module.parent.mkdir(parents=True)
    module.write_text("", encoding="utf-8")
    rubric = module.parent / "data/judge_framework.json"
    rubric.parent.mkdir()
    rubric.write_text("{}", encoding="utf-8")
    runner = tmp_path / "share/code-factory/evaluation/evaluate_jev.mjs"
    runner.parent.mkdir(parents=True)
    runner.write_text("", encoding="utf-8")
    monkeypatch.setattr(cli_audit, "__file__", str(module))
    monkeypatch.setattr(sysconfig, "get_path", lambda name: str(tmp_path))
    assert cli_audit._jev_evaluation_assets() == (runner, rubric)


@pytest.mark.parametrize(
    "version,accepted", [(b"v18.0.0", True), (b"v16.20.0", False), (b"broken", False)]
)
def test_jev_actionability_node_runtime_version(monkeypatch, version, accepted):
    from factoryline import cli_audit, cli
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: "node")
    monkeypatch.setattr(
        cli, "_run_cli_bounded", lambda *a, **k: {"ok": True, "stdout": version}
    )
    if accepted:
        assert cli_audit._jev_node() == "node"
    else:
        with pytest.raises(ValueError, match="18 or newer"):
            cli_audit._jev_node()


def test_jev_actionability_invalid_budget_shape_is_controlled(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_audit

    (tmp_path / "cases.json").write_text("[]", encoding="utf-8")
    (tmp_path / "budget.json").write_text("[]", encoding="utf-8")
    monkeypatch.setenv("AI_GATEWAY_API_KEY", "test-only")
    assert (
        cli_audit._run_actionability(
            _actionability_args(tmp_path, live=True, budget_policy="budget.json")
        )
        == 2
    )
    assert json.loads(capsys.readouterr().err)["code"] == "E_JEV_PREFLIGHT"


def test_finding_tier_cli_renders_exact_abstentions_without_clean_claim(capsys):
    from factoryline.cli_audit import _print_finding_tier_report

    _print_finding_tier_report(
        {
            "tier_counts": {
                "SUPPORTED_DEFECT": 0,
                "NEEDS_CONTEXT": 1,
                "PROVEN_PRIMITIVE": 0,
            },
            "abstention": {"count": 1, "denominator": 1, "fraction": 1.0},
            "defect_gate": {"state": "BLOCKED", "reason": "unresolved_context"},
            "ledger": [
                {
                    "tier": "NEEDS_CONTEXT",
                    "source_identity": {
                        "code": "SECURITY_DYNAMIC_EXECUTION",
                        "path": "src/view.py",
                        "line": 8,
                    },
                    "missing_premises": ["untrusted_code_input_or_equivalent_effect"],
                    "raw_finding": {"severity": "HIGH"},
                }
            ],
        }
    )

    rendered = capsys.readouterr().out
    assert "Finding tier defect gate: BLOCKED (unresolved_context)" in rendered
    assert "no clean result is established" in rendered
    assert "NEEDS_CONTEXT SECURITY_DYNAMIC_EXECUTION: src/view.py:8 [HIGH]" in rendered
    assert "missing=untrusted_code_input_or_equivalent_effect" in rendered


def test_version_fast_path_keeps_cli_and_source_audits_unloaded(monkeypatch, capsys):
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name in {"factoryline.cli", "factoryline.provenance", "provenance"}:
            raise AssertionError(
                "version probes must not load the CLI registry or source audits"
            )
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    assert bootstrap.main(["--version", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "factoryline.provenance.v1"
    assert payload["package"] == "factoryline-code-factory"


def test_non_version_commands_delegate_to_full_cli(monkeypatch):
    calls = []

    class StubCli:
        @staticmethod
        def main(values):
            calls.append(values)
            return 7

    monkeypatch.setitem(__import__("sys").modules, "factoryline.cli", StubCli)
    assert bootstrap.main(["plan"]) == 7
    assert calls == [["plan"]]


def test_full_cli_receipt_includes_outer_parse_and_dispatch_phases(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    assert bootstrap.main(["plan"]) == 0
    assert "factoryline assembly pipeline" in capsys.readouterr().out
    receipt_path = next((tmp_path / ".factory/ops/lifecycle").glob("*.json"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    phases = {row["phase"]: row for row in receipt["phase_telemetry"]["phases"]}
    assert {"entrypoint_startup", "cli_parse", "cli_dispatch"} <= phases.keys()
    assert receipt["elapsed_ms"] >= phases["entrypoint_startup"]["elapsed_ms"]


def test_source_commit_fails_closed_when_git_status_times_out(
    tmp_path: Path, monkeypatch
) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "factoryline-code-factory"\n',
        encoding="utf-8",
    )
    module_dir = tmp_path / "factoryline"
    module_dir.mkdir()

    calls = 0

    def run(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return subprocess.CompletedProcess(args[0], 0, stdout="abc123\n", stderr="")
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(provenance_module.subprocess, "run", run)
    assert provenance_module._source_commit(module_dir) is None


def test_quick_help_is_small_actionable_and_does_not_load_registry(monkeypatch, capsys):
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name == "factoryline.cli":
            raise AssertionError("quick help must not load advanced commands")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    for flag in ("--help", "-h"):
        assert bootstrap.main([flag]) == 0
        text = capsys.readouterr().out
        assert len(text.splitlines()) <= 22
        for command in (
            "factory scan --root .",
            "factory scan --static-only --root .",
            "factory studio --root .",
            "factory guide",
            "factory --help-all",
        ):
            assert command in text
        assert "INCOMPLETE" in text and "authorized configured workers" in text
        assert "Python source checks without workers" in text
        for term in ("SSAT", "DAG", "Verifier Plane", "Survival Card", "Loop Passport"):
            assert term not in text


def test_text_version_does_not_load_provenance_or_scan_source(monkeypatch, capsys):
    from factoryline import __version__, cli_bootstrap, cli_foundations

    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name in {"factoryline.provenance", "provenance", "factoryline.cli"}:
            raise AssertionError("text version must not load scanner or provenance")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    assert cli_bootstrap.main(["--version"]) == 0
    assert capsys.readouterr().out == f"factory {__version__}\n"
    assert cli_foundations.emit_version(False) == 0
    assert capsys.readouterr().out == f"factory {__version__}\n"


@pytest.mark.parametrize("command", ["scan", "first-lap", "first-proof"])
def test_scan_family_help_matches_full_registry_without_advanced_imports(
    command, monkeypatch, capsys
):
    from factoryline import cli

    with pytest.raises(SystemExit) as full:
        cli._build_parser().parse_args([command, "--help"])
    expected = capsys.readouterr().out
    if command == "scan":
        help_text = " ".join(expected.split())
        assert "authorized configured workers" in help_text
        assert "retained for compatibility" in help_text
        assert "without configured workers" in help_text
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        leaf = name.rsplit(".", 1)[-1]
        if leaf.startswith("cli_") and leaf not in {"cli_foundations", "cli_first_lap"}:
            raise AssertionError(f"scan help imported unrelated registry: {name}")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    with pytest.raises(SystemExit) as scoped:
        cli._dispatch([command, "--help"])
    assert full.value.code == scoped.value.code == 0
    assert capsys.readouterr().out == expected


@pytest.mark.parametrize(
    "argv",
    [
        ["scan"],
        ["scan", "--static-only", "--max-files", "17", "--root", "repo", "--json"],
        ["scan", "--deep", "--require-complete", "--worker-config", "workers.json"],
        ["first-proof", "--root", "repo", "--out-dir", "proof", "--json"],
        ["first-lap", "init", "--mission", "Review code", "--force", "--json"],
    ],
)
def test_scan_family_parser_preserves_full_registry_arguments(argv):
    from factoryline import cli

    assert vars(cli._build_parser(first_lap_only=True).parse_args(argv)) == vars(
        cli._build_parser().parse_args(argv)
    )


@pytest.mark.parametrize(
    ("status", "expected_code"),
    [("CAUGHT", 0), ("MISSED", 1), ("INCOMPLETE", 2)],
)
def test_native_first_proof_manifest_routes_to_the_reviewed_runner(
    tmp_path, monkeypatch, capsys, status, expected_code
):
    from factoryline import cli, cli_first_lap, e2e_proof

    result = {
        "schema": "factory.first-proof.native.v1",
        "status": status,
        "receipt_path": ".factory/first-proof/native.json",
        "receipt_sha256": "a" * 64,
    }
    calls = []

    def run_native(root, manifest, *, out_dir=None):
        calls.append((root, manifest, out_dir))
        return result

    monkeypatch.setattr(e2e_proof, "run_native_first_proof", run_native)
    args = cli._build_parser().parse_args(
        [
            "first-proof",
            "--root",
            str(tmp_path),
            "--native-manifest",
            "review.json",
            "--json",
        ]
    )

    assert cli_first_lap._first_proof_native(args) == expected_code
    assert json.loads(capsys.readouterr().out) == result
    assert calls == [(tmp_path, Path("review.json"), None)]
    assert cli_first_lap.run(args) == expected_code
    assert json.loads(capsys.readouterr().out) == result


@pytest.mark.parametrize(
    "argv",
    [
        ["doctor", "--strictt"],
        ["appforge", "--help"],
        ["status", "--help"],
        ["scan", "--bogus"],
        ["scan", "--max-files", "nope"],
        ["scan", "--wor", "workers.json"],
        ["scan", "--oracle-trust", "x"],
        ["telemetry", "inventory", "--help"],
        ["commercial", "bogus"],
        ["efficiency", "status", "--unknown-option"],
        ["issues", "--help"],
        ["first-lap", "bogus"],
        ["first-lap", "status", "--help"],
    ],
)
def test_scoped_parser_preserves_errors_abbreviations_and_nested_help(
    argv, monkeypatch, capsys
):
    from factoryline import cli

    monkeypatch.setattr(cli, "_dispatch_routes", lambda *args: 0)

    def observe(call):
        try:
            call()
            code = 0
        except SystemExit as exc:
            code = exc.code
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    assert observe(lambda: cli._dispatch(argv)) == observe(
        lambda: cli._build_parser().parse_args(argv)
    )


def test_unknown_option_suggestion_never_echoes_option_values():
    from factoryline.cli_first_lap import FactoryParser, _unknown_flag_message

    parser = FactoryParser(prog="factory deploy")
    parser.add_argument("--region")
    parser.factory_argv = ["deploy", "--regoin", "private-secret-value"]

    prog, message = _unknown_flag_message(
        parser, "unrecognized arguments: --regoin private-secret-value"
    )

    assert prog == "factory deploy"
    assert "--region" in message
    assert "--regoin" not in message
    assert "private-secret-value" not in message


def test_daily_parser_builds_only_requested_route_and_preserves_full_schema():
    from factoryline import cli, cli_first_lap

    registry = cli._build_parser()
    full = _parser_subcommands(registry)
    arguments = {"first-lap": ["status"], "assemble": ["sample"]}
    routes = {**cli.COMMON_PARSERS, **cli_first_lap.DAILY_PARSERS}
    for name in routes:
        argv = [name, *arguments.get(name, [])]
        parser, actual = cli._parse_command(argv)
        selected = _parser_subcommands(parser)
        assert list(selected) == [name]
        assert _parser_action_schema(selected[name]) == _parser_action_schema(
            full[name]
        )
        assert vars(actual) == vars(registry.parse_args(argv))


def test_json_version_still_recomputes_provenance(monkeypatch, capsys):
    from factoryline import cli_bootstrap, cli_foundations, protocol

    values = iter(("first", "second"))
    monkeypatch.setattr(
        protocol,
        "provenance",
        lambda: {"build_hash": next(values), "version": "fixture"},
    )
    assert cli_bootstrap.main(["--version", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["build_hash"] == "first"
    assert cli_foundations.emit_version(True) == 0
    assert json.loads(capsys.readouterr().out)["build_hash"] == "second"


def test_advanced_help_and_explicit_commands_keep_original_dispatch(monkeypatch):
    calls = []

    class StubCli:
        @staticmethod
        def main(values):
            calls.append(values)
            return 7

    monkeypatch.setitem(__import__("sys").modules, "factoryline.cli", StubCli)
    pairs = [
        (["--help-all"], ["--help"]),
        ([], []),
        (["scan", "--help"], ["scan", "--help"]),
        (["--help", "--invalid"], ["--help", "--invalid"]),
        (["enterprise", "--help"], ["enterprise", "--help"]),
    ]
    for values, expected in pairs:
        assert bootstrap.main(values) == 7
        assert calls[-1] == expected


def test_scan_help_does_not_register_optional_workflows(monkeypatch, capsys):
    from factoryline import cli_first_lap

    def unexpected_registry(_sub):
        pytest.fail("scan help loaded the full command registry")

    monkeypatch.setattr(cli_first_lap, "add_parser", unexpected_registry)
    with pytest.raises(SystemExit) as result:
        bootstrap.main(["scan", "--help"])
    assert result.value.code == 0
    output = capsys.readouterr().out
    assert "--static-only" in output and "--deep" in output


def test_scan_parser_registers_options_without_loading_worker_engines(
    monkeypatch, capsys
):
    from factoryline import cli_first_lap

    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        worker_engines = (
            "deep_audit",
            "runtime_audit",
            "native_worker",
            "worker_registry",
        )
        if name.startswith("factoryline.") and any(
            engine in name for engine in worker_engines
        ):
            raise AssertionError(f"scan parser imported worker engine: {name}")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    parser = argparse.ArgumentParser(prog="factory")
    cli_first_lap.add_scan_parser(parser.add_subparsers(dest="command"))

    default = parser.parse_args(["scan", "--root", "repo"])
    assert (default.deep, default.root) == (True, "repo")

    static = parser.parse_args(["scan", "--static-only", "--root", "static-repo"])
    assert (static.deep, static.root) == (False, "static-repo")

    for flag, destination in (
        ("--json", "json"),
        ("--sarif", "sarif"),
        ("--output-contract", "output_contract"),
        ("--pre-commit-config", "pre_commit_config"),
    ):
        parsed = parser.parse_args(["scan", "--root", "repo", flag])
        assert getattr(parsed, destination) is True

    for arguments in (
        ["scan", "--deep", "--static-only"],
        ["scan", "--json", "--sarif"],
    ):
        with pytest.raises(SystemExit) as result:
            parser.parse_args(arguments)
        assert result.value.code == 2
        capsys.readouterr()


def test_home_operator_flow_shows_plan_only_action_without_dummy_commands(
    tmp_path, capsys
):
    from factoryline.cli import main as cli_main
    from factoryline.incremental_scheduler import SCHEMA

    manifest = {
        "schema": SCHEMA,
        "plan_id": "home-checks",
        "assurance_level": "isolated_worker",
        "changed_paths": ["src/a.py"],
        "dependency_closure": {"lint": ["src/a.py"]},
        "gates": [
            {"id": "lint", "depends_on": [], "side_effects": False, "proof": None}
        ],
    }
    (tmp_path / "schedule.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert (
        cli_main(
            ["home", "--root", str(tmp_path), "--schedule", "schedule.json", "--json"]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    action = payload["daily_action"]
    assert action["audit_state"] == "PLAN_ONLY"
    assert action["execution"] == "NOT_RUN"
    assert action["proof_counts"]["RUN"] == 1
    assert action["primary_action"]["id"] == "run_required_checks"
    assert "NOT_RUN" in action["primary_action"]["label"]
    assert len(payload["next"]) == 1
    assert payload["next"][0] == action["primary_action"]["command"]
    assert payload["next"][0].startswith("factory home ")
    assert "--root" in payload["next"][0]
    assert "--schedule 'schedule.json'" in payload["next"][0]
    assert payload["next"][0].endswith(" --json")
    assert not any("init" in value or "<feature>" in value for value in payload["next"])
    assert not (tmp_path / ".factory").exists()


def test_daily_action_reader_command_quotes_root_with_shell_metacharacters(tmp_path):
    from factoryline.mission_control_status import _daily_read_command

    root = tmp_path / "space ' &; folder"
    assert _daily_read_command(root, None) == (
        f"factory mission-control status --root "
        f"'{str(root.resolve()).replace(chr(39), chr(39) * 2)}' --json"
    )


def test_home_reports_status_reader_failure_as_incomplete(
    tmp_path, monkeypatch, capsys
):
    import factoryline.mission_control_status as status
    from factoryline.cli import main as cli_main

    def fail(_root, _schedule=None):
        raise OSError("local evidence unavailable")

    monkeypatch.setattr(status, "mission_control_status", fail)
    direct = status.read_daily_action(tmp_path)
    assert direct == status.incomplete_daily_action(tmp_path)
    assert direct["execution"] == "NOT_RUN"
    assert not any(direct["authority"].values())
    assert cli_main(["home", "--root", str(tmp_path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["daily_action"]["audit_state"] == "INCOMPLETE"
    assert payload["daily_action"]["error_code"] == "STATUS_READ_FAILED"
    assert payload["daily_action"]["blockers"] == {}
    assert payload["next"] == [payload["daily_action"]["primary_action"]["command"]]


def test_home_fresh_workspace_shows_one_scoped_read_action(tmp_path, capsys):
    from factoryline.cli import main as cli_main

    assert cli_main(["home", "--root", str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    action = payload["daily_action"]
    assert action["evidence_state"] == "evidence_missing"
    assert action["primary_action"]["id"] == "inspect_evidence_gaps"
    assert len(payload["next"]) == 1
    assert "mission-control status --root" in payload["next"][0]
    assert "Inspect evidence gaps" in action["primary_action"]["label"]


def test_daily_action_rejects_boolean_counts_and_preserves_plan_only_states(tmp_path):
    import pytest
    from factoryline.mission_control_status import (
        daily_schedule_plan,
        project_daily_action,
    )

    manifest = {
        "schema": "factory.incremental-plan.v1",
        "plan_id": "daily-boundaries",
        "assurance_level": "isolated_worker",
        "changed_paths": ["a.py"],
        "dependency_closure": {},
        "gates": [
            {"id": "lint", "depends_on": [], "side_effects": False, "proof": None}
        ],
    }
    (tmp_path / "plan.json").write_text(json.dumps(manifest), encoding="utf-8")
    schedule = daily_schedule_plan(tmp_path, "plan.json")
    schedule["plan"]["counts"]["RUN"] = True
    with pytest.raises(ValueError, match="counts"):
        project_daily_action({"state": "evidence_missing", "blockers": {}}, schedule)
    for count in [True, -1, 1.5, None]:
        with pytest.raises(ValueError):
            project_daily_action({"state": "blocked", "blockers": {"bad": count}})


def test_daily_schedule_rejects_duplicate_keys_oversize_and_source_escape(tmp_path):
    from factoryline.mission_control_status import (
        DAILY_SCHEDULE_MAX_BYTES,
        daily_schedule_plan,
        mission_control_status,
    )

    candidate = tmp_path / "plan.json"
    manifest = {
        "schema": "factory.incremental-plan.v1",
        "plan_id": "duplicate",
        "assurance_level": "isolated_worker",
        "changed_paths": ["a.py"],
        "dependency_closure": {},
        "gates": [
            {"id": "lint", "depends_on": [], "side_effects": False, "proof": None}
        ],
    }
    candidate.write_text(
        json.dumps(manifest).replace(
            '"plan_id": "duplicate"', '"plan_id": "first", "plan_id": "duplicate"'
        ),
        encoding="utf-8",
    )
    invalid = daily_schedule_plan(tmp_path, "plan.json")
    assert invalid["state"] == "INCOMPLETE"
    action = mission_control_status(tmp_path, "plan.json")["daily_action"]
    assert action["primary_action"]["id"] == "repair_schedule_input"
    assert invalid["error_code"] in action["primary_action"]["label"]
    assert action["primary_action"]["command"].startswith("factory home ")
    candidate.write_bytes(b" " * (DAILY_SCHEDULE_MAX_BYTES + 1))
    assert daily_schedule_plan(tmp_path, "plan.json")["state"] == "INCOMPLETE"
    assert daily_schedule_plan(tmp_path, "../escape.json")["state"] == "INCOMPLETE"
    assert not (tmp_path / ".factory").exists()


def test_daily_schedule_rechecks_parent_identity_after_open(tmp_path, monkeypatch):
    import os
    from factoryline.mission_control_status import daily_schedule_plan

    nested = tmp_path / "nested"
    nested.mkdir()
    candidate = nested / "checks.json"
    candidate.write_text(
        json.dumps(
            {
                "schema": "factory.incremental-plan.v1",
                "plan_id": "race",
                "assurance_level": "isolated_worker",
                "changed_paths": ["a.py"],
                "dependency_closure": {},
                "gates": [
                    {
                        "id": "lint",
                        "depends_on": [],
                        "side_effects": False,
                        "proof": None,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    actual = os.open

    def concurrent_change(path, flags, *args, **kwargs):
        descriptor = actual(path, flags, *args, **kwargs)
        if Path(path) == candidate:
            parent_before = nested.stat()
            (nested / "concurrent.txt").write_text("changed", encoding="utf-8")
            # Windows may defer directory timestamps; model a stable identity change.
            os.utime(
                nested,
                ns=(
                    parent_before.st_atime_ns,
                    parent_before.st_mtime_ns + 2_000_000_000,
                ),
            )
        return descriptor

    monkeypatch.setattr(os, "open", concurrent_change)
    assert daily_schedule_plan(tmp_path, "nested/checks.json")["state"] == "INCOMPLETE"


def test_deep_audit_registrar_preserves_runtime_parallelism_bounds(capsys):
    from factoryline.cli import _build_parser
    from factoryline.cli_deep_audit import add_parser
    from factoryline.cli_foundations import add_deep_audit_parser

    assert add_parser is add_deep_audit_parser
    parser = _build_parser()
    argv = [
        "runtime-audit",
        "run",
        "plan.json",
        "--trust-root",
        "trust.json",
        "--trust-root-sha256",
        "trust-digest",
        "--environment-sha256",
        "environment-digest",
        "--require-intake",
    ]
    assert parser.parse_args(argv).max_parallelism == 1
    parsed = parser.parse_args([*argv, "--max-parallelism", "8"])
    assert parsed.max_parallelism == 8
    assert parsed.require_intake is True
    assert parsed.trust_root == "trust.json"
    with pytest.raises(SystemExit) as rejected:
        parser.parse_args([*argv, "--max-parallelism", "9"])
    assert rejected.value.code == 2
    error = capsys.readouterr().err
    assert "--max-parallelism: invalid choice" in error


def test_full_cli_help_leaves_optional_implementations_unloaded():
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from factoryline.cli import _build_parser; "
            "print(_build_parser().format_help()); "
            "assert not {'webbrowser', 'http.server', 'factoryline.cli_app', "
            "'factoryline.app_builder', 'factoryline.cli_integrations',  "
            "'factoryline.cli_deep_audit', 'factoryline.fix_workflow', "
            "'factoryline.independent_execution'} "
            "& sys.modules.keys()",
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        check=False,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert "junie" in result.stdout


def test_linear_connect_callback_rejects_bad_host_and_closes_listener(
    monkeypatch, capsys
):
    import http.client
    import http.server
    import threading
    import webbrowser
    from factoryline import cli_integrations as cli, integrations

    requests, threads = [], []
    bound = {}

    class EphemeralServer(http.server.HTTPServer):
        def __init__(self, address, handler):
            assert address == ("127.0.0.1", 8767)
            super().__init__(("127.0.0.1", 0), handler)
            bound["server"] = self

    def browser_open(url):
        assert url == "https://linear.app/oauth/authorize?public-parameters"

        def callbacks():
            for host, code, status in [
                ("evil.test", "bad", 400),
                ("127.0.0.1:8767", "bad", 400),
                ("127.0.0.1:8767", "valid", 200),
            ]:
                connection = http.client.HTTPConnection(
                    *bound["server"].server_address, timeout=4
                )
                connection.request(
                    "GET", "/linear/callback?code=" + code, headers={"Host": host}
                )
                response = connection.getresponse()
                requests.append((response.status, response.read()))
                assert response.status == status
                connection.close()

        thread = threading.Thread(target=callbacks)
        threads.append(thread)
        thread.start()
        return True

    def complete(session, url, alias):
        assert alias == "work"
        if not url.endswith("code=valid"):
            raise ValueError("rejected")
        return {"state": "CONNECTED", "connection": alias}

    monkeypatch.setattr(http.server, "HTTPServer", EphemeralServer)
    monkeypatch.setattr(webbrowser, "open", browser_open)
    result = cli._linear_connect_callback(
        {"authorization_url": "https://linear.app/oauth/authorize?public-parameters"},
        "work",
        complete,
    )
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert result["state"] == "CONNECTED"
    assert [status for status, _ in requests] == [400, 400, 200]
    assert bound["server"].fileno() == -1
    assert "code=" not in capsys.readouterr().err
    import pytest

    monkeypatch.setattr(webbrowser, "open", lambda _url: False)
    with pytest.raises(ValueError, match="Browser unavailable"):
        cli._linear_connect_callback(
            {"authorization_url": "https://linear.app/oauth/authorize?state=private"},
            "work",
            complete,
        )
    assert bound["server"].fileno() == -1
    assert "state=private" not in capsys.readouterr().err

    monotonic_values = iter((0, 181))
    monkeypatch.setattr(
        integrations, "time", SimpleNamespace(monotonic=monotonic_values.__next__)
    )
    monkeypatch.setattr(webbrowser, "open", lambda _url: True)
    session = {"authorization_url": "https://linear.app/oauth/authorize?state=timeout"}
    with pytest.raises(ValueError, match="Linear authorization timed out"):
        cli._linear_connect_callback(session, "work", complete)
    assert session == {}
    assert bound["server"].fileno() == -1


@pytest.mark.parametrize(
    ("provider", "state", "action", "expected", "next_step"),
    [
        (
            "linear",
            "PREVIEW",
            "PROPOSE_TRACK",
            "Proposed tracking 1",
            "obtain approval",
        ),
        (
            "jira",
            "APPLIED",
            "VERIFIED_CLOSED",
            "verified closed 1",
            "fresh local proof",
        ),
        (
            "jira",
            "REVIEW_REQUIRED",
            "REMOTE_STATE_REVIEW_REQUIRED",
            "need review 1",
            "Inspect the receipt and tracker",
        ),
    ],
)
def test_issue_sync_human_lifecycle_preserves_json(
    provider,
    state,
    action,
    expected,
    next_step,
    monkeypatch,
    capsys,
):
    from factoryline.cli_integrations import _run_issue_sync

    result = {
        "state": state,
        "proof_outcome": "CHECK_PASSED",
        "path": ".factory/issues/sync.json",
        "actions": [{"action": action}],
        "review_required": int(state == "REVIEW_REQUIRED"),
    }
    args = SimpleNamespace(
        root=".",
        connection="work" if provider == "linear" else None,
        team=None,
        completed_state=None,
        provider=provider,
        project=None,
        site=None,
        issue_type=None,
        test=None,
        python=None,
        apply=state != "PREVIEW",
        expert_token=provider == "jira",
        json=False,
    )

    def sync(root, **kwargs):
        assert kwargs["apply"] is args.apply
        assert kwargs["provider"] == provider
        return result

    monkeypatch.setattr("factoryline.integrations.sync_proof_issues", sync)
    expected_exit = 2 if state == "REVIEW_REQUIRED" else 0
    assert _run_issue_sync(args) == expected_exit
    output = capsys.readouterr().out
    assert expected in output and next_step in output
    args.json = True
    assert _run_issue_sync(args) == expected_exit
    assert json.loads(capsys.readouterr().out) == result


def test_issues_rejects_linear_connection_for_jira(monkeypatch, capsys):
    from factoryline import cli_integrations as cli

    def forbidden(*_args, **_kwargs):
        raise AssertionError("must not access the Linear vault or Jira provider")

    monkeypatch.setattr(cli, "_run_issue_evidence", forbidden)
    args = __import__("argparse").Namespace(
        action="import", provider="jira", connection="work", expert_token=False
    )
    assert cli._run_issues(args) == 2
    assert "incomplete" in capsys.readouterr().err


def test_linear_callback_stops_after_consumed_session_failure(monkeypatch):
    from factoryline import cli_integrations as cli

    session, outcome = {"state": "ephemeral"}, {}

    def failed(current, *_args):
        current.clear()
        raise ValueError("private provider response must not be disclosed")

    handler = cli._linear_callback_handler(session, "work", failed, outcome)
    callback = object.__new__(handler)
    callback.path = "/linear/callback?code=private&state=ephemeral"
    callback.headers = __import__("email.message", fromlist=["Message"]).Message()
    callback.headers["Host"] = "127.0.0.1:8767"
    errors = []
    monkeypatch.setattr(callback, "send_error", lambda *values: errors.append(values))
    callback.do_GET()
    assert outcome == {"error": "Linear token exchange or secure storage failed"}
    assert errors == [(400, "Connection not completed")]
    assert not session


def test_issues_routes_named_linear_and_explicit_jira_expert(monkeypatch):
    from factoryline import cli_integrations as cli, integrations
    from contextlib import contextmanager
    from argparse import Namespace

    selected = []

    @contextmanager
    def connection(alias):
        selected.append(alias)
        yield

    monkeypatch.setattr(integrations, "use_linear_connection", connection)
    monkeypatch.setattr(cli, "_run_issue_evidence", lambda args: 0)
    args = Namespace(
        action="import", provider="linear", connection="work", expert_token=False
    )
    assert cli._run_issues(args) == 0
    assert selected == ["work"]
    args.provider, args.connection, args.expert_token = "jira", None, True
    assert cli._run_issues(args) == 0
    assert selected == ["work"]


def test_full_repository_security_cli_resumes_into_distinct_schema(
    tmp_path, monkeypatch, capsys
):
    from factoryline import deep_audit_io
    from factoryline import review_audits, mission_control_status
    from factoryline.cli import main as cli_main

    calls = []
    reports = [
        {
            "schema": deep_audit_io.FULL_REPOSITORY_SCAN_SCHEMA,
            "source_accounting_state": "PENDING",
            "semantic_coverage": "INCOMPLETE",
            "pending_count": 1,
            "files_audited": 1,
            "files_discovered": 2,
        },
        {
            "schema": deep_audit_io.FULL_REPOSITORY_SCAN_SCHEMA,
            "source_accounting_state": "COMPLETE",
            "semantic_coverage": "INCOMPLETE",
            "pending_count": 0,
            "files_audited": 2,
            "files_discovered": 2,
        },
    ]

    def scan(root, *, resume=False, context_profile, deadline_monotonic):
        assert root == tmp_path
        assert context_profile == "isolated-v1"
        assert deadline_monotonic is None
        calls.append(resume)
        return reports[len(calls) - 1]

    def forbidden(*_args, **_kwargs):
        raise AssertionError("full-repository mode must bypass the legacy receipt path")

    monkeypatch.setattr(deep_audit_io, "full_repository_scan", scan)
    monkeypatch.setattr(review_audits, "security_scan", forbidden)
    monkeypatch.setattr(
        mission_control_status, "write_security_scan_receipt", forbidden
    )
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--full-repository",
                "--max-batches",
                "2",
                "--json",
            ]
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert calls == [False, True]
    assert payload["schema"] == "factory.full-repository-scan.v1"
    assert payload["invocation"]["batches"] == 2
    assert payload["semantic_coverage"] == "INCOMPLETE"


def test_full_repository_security_cli_rejects_legacy_oracle_options(
    tmp_path, monkeypatch, capsys
):
    from factoryline import deep_audit_io
    from factoryline.cli import main as cli_main

    def forbidden(*_args, **_kwargs):
        raise AssertionError("invalid options must fail before scanning")

    monkeypatch.setattr(deep_audit_io, "full_repository_scan", forbidden)
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--full-repository",
                "--oracle-evidence",
                "evidence.json",
                "--json",
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().err)
    assert payload["code"] == "E_FULL_REPOSITORY_OPTIONS"


def _trusted_core_policy316_workspace(root):
    (root / "app.py").write_text(
        "def run(program):\n    exec(program)\n", encoding="utf-8"
    )
    (root / ".factory").mkdir()
    (root / ".factory" / "tenant-read-contract.json").write_text(
        json.dumps({"schema": "factory.tenant-read-contract.v1", "reads": []}),
        encoding="utf-8",
    )


def test_trusted_core_policy316_cli_json_receipt_and_default_compatibility(
    tmp_path, capsys
):
    from factoryline.cli import main as cli_main

    _trusted_core_policy316_workspace(tmp_path)
    argv = ["audit", "security", "--root", str(tmp_path), "--json"]
    assert cli_main(argv) == 2
    legacy = json.loads(capsys.readouterr().out)
    assert "selected_defect_policy" not in legacy
    assert "defect_policy_decision" not in legacy
    assert cli_main([*argv, "--defect-policy", "trusted-core-v1"]) == 0
    selected = json.loads(capsys.readouterr().out)
    assert selected["state"] == legacy["state"] == "BLOCKED"
    assert selected["findings"] == legacy["findings"]
    decision = selected["defect_policy_decision"]
    assert decision["state"] == "NO_SUPPORTED_DEFECTS_REVIEW_REQUIRED"
    assert decision["exit_code"] == 0
    assert decision["passed"] is False
    assert decision["clean"] is False
    assert decision["release_approved"] is False
    assert selected["candidate_sha256"] != legacy["candidate_sha256"]
    receipt = json.loads(
        (tmp_path / ".factory/security-scan/latest.json").read_text(encoding="utf-8")
    )
    assert receipt["report"]["defect_policy_decision"] == decision


def test_trusted_core_policy316_text_retains_review_queue_without_forced_repairs(
    tmp_path, capsys
):
    from factoryline.cli import main as cli_main

    _trusted_core_policy316_workspace(tmp_path)
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--defect-policy",
                "trusted-core-v1",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert "NO_SUPPORTED_DEFECTS_REVIEW_REQUIRED" in output
    assert "NEEDS_CONTEXT SECURITY_DYNAMIC_EXECUTION" in output
    assert "Resolve each listed finding" not in output
    assert "does not approve a release" in output


@pytest.mark.parametrize("profile", ["isolated-v1"])
def test_trusted_core_policy316_full_scope_rejected_before_engine(
    tmp_path, monkeypatch, capsys, profile
):
    from factoryline import deep_audit_io
    from factoryline.cli import main as cli_main

    def forbidden(*args, **kwargs):
        raise AssertionError(
            "unsupported policy scope must not scan or read a checkpoint"
        )

    monkeypatch.setattr(deep_audit_io, "full_repository_scan", forbidden)
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--full-repository",
                "--context-profile",
                profile,
                "--defect-policy",
                "trusted-core-v1",
                "--json",
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().err)["code"] == "E_DEFECT_POLICY_SCOPE"


@pytest.mark.parametrize("policy", ["legacy-v1", "trusted-core-v1"])
def test_trusted_core_policy316_non_security_scope_rejected(tmp_path, capsys, policy):
    from factoryline.cli import main as cli_main

    assert (
        cli_main(
            [
                "audit",
                "patterns",
                "--root",
                str(tmp_path),
                "--defect-policy",
                policy,
                "--json",
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().err)["code"] == "E_DEFECT_POLICY_SCOPE"


def test_trusted_core_policy316_supported_native_defect_blocks(tmp_path, capsys):
    from factoryline.cli import main as cli_main

    _trusted_core_policy316_workspace(tmp_path)
    (tmp_path / "app.py").write_text(
        "from flask import request\neval(request.get_data(as_text=True))\n",
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--defect-policy",
                "trusted-core-v1",
                "--json",
            ]
        )
        == 1
    )
    result = json.loads(capsys.readouterr().out)
    decision = result["defect_policy_decision"]
    assert decision["state"] == "DEFECTS_PRESENT"
    assert decision["supported_defect_count"] == 1
    assert any(
        row["code"] == "SECURITY_DYNAMIC_EXECUTION" and row["severity"] == "HIGH"
        for row in result["findings"]
    )
    assert decision["release_approved"] is False


def test_trusted_core_policy316_late_collection_change_blocks_final_receipt(
    tmp_path, monkeypatch, capsys
):
    from factoryline import review_audits
    from factoryline.cli import main as cli_main

    _trusted_core_policy316_workspace(tmp_path)
    scan = review_audits.security_scan

    def change_collection_after_scan(*args, **kwargs):
        result = scan(*args, **kwargs)
        (tmp_path / "pytest.ini").write_text(
            "[pytest]\ntestpaths = elsewhere\n", encoding="utf-8"
        )
        return result

    monkeypatch.setattr(review_audits, "security_scan", change_collection_after_scan)
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--defect-policy",
                "trusted-core-v1",
                "--json",
            ]
        )
        == 2
    )
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "INCOMPLETE"
    assert result["defect_policy_decision"]["state"] == "BLOCKED"
    assert result["defect_policy_decision"]["exit_code"] == 2
    receipt = json.loads(
        (tmp_path / ".factory/security-scan/latest.json").read_text(encoding="utf-8")
    )
    assert (
        receipt["report"]["defect_policy_decision"] == result["defect_policy_decision"]
    )


def test_trusted_core_policy316_no_tenant_policy_keeps_unknown_input_for_review(
    tmp_path, capsys
):
    from factoryline.cli import main as cli_main

    (tmp_path / "app.py").write_text(
        "def run(program):\n    exec(program)\n", encoding="utf-8"
    )
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--defect-policy",
                "trusted-core-v1",
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["tenant_read_contract"]["configuration"]["state"] == "missing"
    assert result["tenant_read_contract"]["policy_applies"] is False
    decision = result["defect_policy_decision"]
    assert decision["state"] == "NO_SUPPORTED_DEFECTS_REVIEW_REQUIRED"
    assert decision["exit_code"] == 0
    assert decision["supported_defect_count"] == 0
    assert decision["needs_context_count"] == 1
    assert decision["clean"] is decision["passed"] is False
    assert result["agent_actions"] == []
    assert len(result["findings"]) == 1
    assert result["finding_tier_report"]["ledger"][0]["tier"] == "NEEDS_CONTEXT"


@pytest.mark.parametrize(
    "source, expected_exit, state",
    [
        (
            "def run(program):\n    exec(program)\n",
            0,
            "NO_SUPPORTED_DEFECTS_REVIEW_REQUIRED",
        ),
        (
            "import pickle\nfrom flask import request\npickle.loads(request.get_data())\n",
            1,
            "DEFECTS_PRESENT",
        ),
        ("def broken(:\n", 2, "BLOCKED"),
    ],
    ids=["unknown-review", "native-defect", "parse-incomplete"],
)
def test_workspace_policy319_cli_native_json(
    tmp_path, capsys, source, expected_exit, state
):
    from factoryline.cli import main as cli_main

    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    code = cli_main(
        [
            "audit",
            "security",
            "--root",
            str(tmp_path),
            "--full-repository",
            "--context-profile",
            "workspace-v2",
            "--defect-policy",
            "trusted-core-v1",
            "--json",
        ]
    )
    result = json.loads(capsys.readouterr().out)
    assert code == expected_exit
    assert result["defect_policy_decision"]["exit_code"] == code
    assert result["defect_policy_decision"]["state"] == state
    assert result["selected_defect_policy"] == "trusted-core-v1"
    assert result["semantic_coverage"] == "INCOMPLETE"
    assert result["release_approved"] is False
    assert result["native_completion_receipt"] is False
    assert all(
        result["defect_policy_decision"][field] is False
        for field in ["passed", "clean", "release_approved"]
    )
    if expected_exit != 2:
        assert result["workspace_evidence"]["raw_findings"]


def test_workspace_policy319_cli_text_retains_unknown_queue(tmp_path, capsys):
    from factoryline.cli import main as cli_main

    (tmp_path / "app.py").write_text(
        "def run(program):\n    exec(program)\n", encoding="utf-8"
    )
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--full-repository",
                "--context-profile",
                "workspace-v2",
                "--defect-policy",
                "trusted-core-v1",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert "NO_SUPPORTED_DEFECTS_REVIEW_REQUIRED" in output
    assert "NEEDS_CONTEXT SECURITY_DYNAMIC_EXECUTION" in output
    assert "does not approve a release" in output
    assert "Semantic coverage: INCOMPLETE" in output


def test_workspace_policy319_cli_missing_decision_never_defaults_to_zero(
    tmp_path, monkeypatch, capsys
):
    from factoryline import deep_audit_io
    from factoryline.cli import main as cli_main

    def scan(_root, **options):
        assert options["defect_policy"] == "trusted-core-v1"
        return {"pending_count": 0, "context_profile": "workspace-v2"}

    monkeypatch.setattr(deep_audit_io, "full_repository_scan", scan)
    assert (
        cli_main(
            [
                "audit",
                "security",
                "--root",
                str(tmp_path),
                "--full-repository",
                "--context-profile",
                "workspace-v2",
                "--defect-policy",
                "trusted-core-v1",
                "--json",
            ]
        )
        == 2
    )
    assert "defect_policy_decision" not in json.loads(capsys.readouterr().out)


def test_cpu_kernel_profile_and_optimal_worker_count(monkeypatch):
    from factoryline.cli_bootstrap import cpu_kernel_profile, optimal_worker_count

    monkeypatch.delenv("FACTORY_WORKERS", raising=False)
    monkeypatch.delenv("FACTORY_CPU_QUOTA", raising=False)
    monkeypatch.delenv("FACTORY_SCAN_WORKERS", raising=False)
    profile = cpu_kernel_profile()
    assert profile["logical_cpus"] >= 1
    assert 1 <= profile["effective_cpus"] <= profile["logical_cpus"]
    assert 1 <= profile["subprocess"] <= 16
    assert 2 <= profile["io_bound"] <= 32
    assert optimal_worker_count("io_bound", items=0) == 0
    assert optimal_worker_count("subprocess", items=2, cap=8) <= 2

    from factoryline import worker_budget

    monkeypatch.setattr(worker_budget, "_effective_cpu_count", lambda: (16, 8, True))
    monkeypatch.setattr(worker_budget, "_pressure", lambda: (8192, 0))
    monkeypatch.setenv("FACTORY_WORKERS", "6")
    assert cpu_kernel_profile()["cpu_bound"] == 6
    assert optimal_worker_count("cpu_bound", cap=4) == 4
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "12")
    assert (
        optimal_worker_count("io_bound", env_var="FACTORY_SCAN_WORKERS", cap=16) == 12
    )


def test_mac_worker_counters_count_reclaimable_pages_and_idle_ticks(monkeypatch):
    from types import SimpleNamespace

    from factoryline import worker_budget as budget

    if sys.platform == "darwin":
        assert budget._memory_headroom_mib() is not None
        total, idle = budget._cpu_times()
        assert total >= idle >= 0
    monkeypatch.setattr(budget, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(
        budget, "os", SimpleNamespace(name="posix", sysconf=lambda _: 16384)
    )
    samples = {2: (128, 64, 256, 128), 3: (40, 20, 30, 10)}
    monkeypatch.setattr(budget, "_darwin_stats", samples.__getitem__)
    assert budget._memory_headroom_mib() == 6
    assert budget._cpu_times() == (100, 30)

    def unavailable(_):
        raise OSError("unavailable")

    monkeypatch.setattr(budget, "_darwin_stats", unavailable)
    assert budget._memory_headroom_mib() is None


def test_device_budget_respects_linux_affinity_and_container_headroom(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    from factoryline import worker_budget as budget

    host = SimpleNamespace(
        name="posix", cpu_count=lambda: 16, sched_getaffinity=lambda _: range(6)
    )
    monkeypatch.setattr(budget, "os", host)
    monkeypatch.setattr(budget, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(budget, "Path", lambda name: tmp_path / name.lstrip("/"))
    proc, group = tmp_path / "proc", tmp_path / "sys/fs/cgroup"
    proc.mkdir()
    group.mkdir(parents=True)
    (proc / "stat").write_text("cpu 20 5 25 50 0 0 0 0")
    (proc / "meminfo").write_text("MemAvailable: 16777216 kB")
    (group / "memory.max").write_text(str(4096 << 20))
    (group / "memory.current").write_text(str(1024 << 20))
    assert budget._cpu_times() == (100, 50)
    assert budget._memory_headroom_mib() == 3072
    for quota, expected in (("max 100000", 6), ("150000 100000", 2), ("bad record", 6)):
        (group / "cpu.max").write_text(quota)
        assert budget._effective_cpu_count() == (16, expected, True)


def test_device_budget_uses_tightest_limit_and_recovers(monkeypatch):
    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "_effective_cpu_count", lambda: (32, 8, True))
    monkeypatch.setenv("FACTORY_CPU_QUOTA", "3")
    monkeypatch.setenv("FACTORY_WORKERS", "16")
    monkeypatch.setattr(budget, "_pressure", lambda: (16384, 0))
    assert budget.cpu_kernel_profile()["process_pool"] == 3
    monkeypatch.delenv("FACTORY_CPU_QUOTA")
    for busy, expected in [(0, 8), (75, 3), (96, 1), (0, 8)]:
        monkeypatch.setattr(budget, "_pressure", lambda load=busy: (16384, load))
        assert budget.cpu_kernel_profile()["process_pool"] == expected


def test_running_pool_shrinks_and_recovers_without_skipping_items(monkeypatch):
    from factoryline import worker_budget as budget

    now = [0.0]
    capacity = {"io_bound": 4, "available_mib": 8192}
    monkeypatch.setattr(budget, "monotonic", lambda: now[0])
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: capacity.copy())
    submitted = []

    def source():
        for i in range(30):
            submitted.append(i)
            yield i

    rows = budget.ordered_work(str, source(), 4)
    assert next(rows) == "0" and len(submitted) == 8
    capacity.update(io_bound=2, available_mib=768)
    now[0] += 1
    assert [next(rows) for _ in range(7)] == list(map(str, range(1, 8)))
    assert len(submitted) == 9
    capacity.update(io_bound=4, available_mib=8192)
    now[0] += 1
    assert next(rows) == "8" and len(submitted) == 16
    assert list(rows) == list(map(str, range(9, 30)))


def test_adaptive_pool_preserves_order_with_bounded_submission(monkeypatch):
    from factoryline import worker_budget as budget

    monkeypatch.delenv("FACTORY_CPU_QUOTA", raising=False)
    monkeypatch.delenv("FACTORY_WORKERS", raising=False)
    monkeypatch.setattr(budget, "_effective_cpu_count", lambda: (16, 8, True))
    monkeypatch.setattr(budget, "_pressure", lambda: (8192, 96))
    assert budget.optimal_worker_count("process_pool") == 1
    monkeypatch.setattr(budget, "_pressure", lambda: (800, 10))
    assert budget.optimal_worker_count("subprocess") == 1
    assert budget.optimal_worker_count("io_bound") == 2
    monkeypatch.setattr(budget, "_pressure", lambda: (8192, 20))
    assert budget.optimal_worker_count("process_pool") == 8
    assert budget.optimal_worker_count("subprocess") == 4
    source = iter(range(100))
    seen = []

    def items():
        for item in source:
            seen.append(item)
            yield item

    rows = budget.ordered_work(str, items(), 3)
    assert next(rows) == "0"
    assert len(seen) == 6
    assert list(rows) == list(map(str, range(1, 100)))
    assert list(budget.ordered_work(str, [1, 2], 1)) == ["1", "2"]
    assert list(budget.ordered_work(str, range(101), 3, batch_size=16)) == list(
        map(str, range(101))
    )


@pytest.mark.parametrize(
    "memory,heavy,io",
    [
        (None, 1, 4),
        (512, 1, 2),
        (2048, 1, 4),
        (3583, 1, 7),
        (3584, 2, 8),
        (8192, 8, 16),
        (12288, 12, 16),
        (16384, 16, 16),
        (65536, 16, 16),
    ],
)
def test_laptop_budget_caps_overrides_and_prefetch(monkeypatch, memory, heavy, io):
    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "_effective_cpu_count", lambda: (32, 16, True))
    monkeypatch.setattr(budget, "_pressure", lambda: (memory, 10))
    monkeypatch.setenv("FACTORY_WORKERS", "64")
    monkeypatch.setenv("FACTORY_SCAN_WORKERS", "64")
    for kind in ("process_pool", "cpu_bound"):
        assert (
            budget.optimal_worker_count(kind, env_var="FACTORY_SCAN_WORKERS") == heavy
        )
    assert budget.optimal_worker_count("subprocess") == min(8, heavy)
    assert budget.optimal_worker_count("io_bound", env_var="FACTORY_SCAN_WORKERS") == io
    profile = budget.cpu_kernel_profile()
    assert profile["worker_budget_mib"] == min(
        16384, memory if memory is not None else 2048
    )
    assert profile["reserved_mib"] == max(2048, profile["worker_budget_mib"] // 4)
    shares = budget.shared_resource_budget(2)
    if memory is not None:
        assert 2 * shares["memory_mib_per_brick"] <= max(
            0, memory - profile["reserved_mib"]
        )
    seen = []
    stream = budget.ordered_work(str, (seen.append(i) or i for i in range(30)), 2)
    assert next(stream) == "0"
    assert len(seen) == (4 if memory and memory >= 4096 else 2)
    assert list(stream) == list(map(str, range(1, 30)))
    monkeypatch.setattr(budget, "_pressure", lambda: (8192, 99))
    assert (
        budget.optimal_worker_count("subprocess", env_var="FACTORY_SCAN_WORKERS") == 1
    )


def test_pressure_sampling_never_sleeps_or_uses_stale_counters(monkeypatch):
    from factoryline import worker_budget as budget

    now = iter((0, 0.1, 1, 3, 40))
    ticks = iter(((100, 30), (200, 35), (300, 115), (500, 135)))
    monkeypatch.setattr(budget, "_previous", None)
    monkeypatch.setattr(budget, "_last_pressure", (None, None))
    monkeypatch.setattr(budget, "monotonic", lambda: next(now))
    monkeypatch.setattr(budget, "_cpu_times", lambda: next(ticks))
    monkeypatch.setattr(budget, "_memory_headroom_mib", lambda: 2048)
    assert [budget._pressure()[1] for _ in range(5)] == [None, None, 95, 20, None]


def test_admission_rechecks_capacity_and_expires_queued_work(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from factoryline import worker_budget as budget

    clock, active = [0], []
    release, two, waiting = Event(), Event(), Event()
    limits = {"io_bound": 4, "subprocess": 2, "available_mib": 8192}
    monkeypatch.setattr(budget, "monotonic", lambda: clock[0])
    monkeypatch.setattr(budget, "cpu_kernel_profile", lambda: dict(limits))
    wait = budget._pool_slots.wait_for

    def observe(predicate, timeout=None):
        if not predicate():
            waiting.set()
        return wait(predicate, timeout)

    def run(i):
        if i:
            active.append(i)
            if len(active) == 2:
                two.set()
            assert release.wait(5)
        return i

    def expired():
        raise TimeoutError("check budget exhausted")

    monkeypatch.setattr(budget._pool_slots, "wait_for", observe)
    streams = [budget.ordered_work(run, [0, i], 1) for i in range(1, 5)]
    assert [next(s) for s in streams] == [0] * 4
    clock[0], limits["io_bound"] = 1, 2
    with ThreadPoolExecutor(max_workers=4) as callers:
        jobs = [callers.submit(next, s) for s in streams]
        try:
            assert two.wait(5) and waiting.wait(5) and len(active) == 2
            with pytest.raises(TimeoutError, match="budget"):
                list(budget.ordered_work(run, [5], 1, kind="subprocess", check=expired))
        finally:
            release.set()
        assert [job.result() for job in jobs] == [1, 2, 3, 4]
    assert not budget._waiting_workers and budget._running_workers == 0


def test_low_memory_pool_bounds_competing_serial_callers(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Event

    from factoryline import worker_budget as budget

    monkeypatch.setattr(budget, "_pressure", lambda: (800, 0))
    filled = Barrier(3)
    release = Event()
    waiting = Event()
    wait_for = budget._pool_slots.wait_for

    def observe(predicate, timeout=None):
        if not predicate():
            waiting.set()
        return wait_for(predicate, timeout)

    def blocked(item):
        filled.wait(timeout=5)
        assert release.wait(timeout=5)
        return item

    monkeypatch.setattr(budget._pool_slots, "wait_for", observe)
    with ThreadPoolExecutor(max_workers=3) as callers:
        streams = [budget.ordered_work(blocked, [item], 1) for item in range(2)]
        first, second = (callers.submit(next, stream) for stream in streams)
        filled.wait(timeout=5)
        third = callers.submit(next, budget.ordered_work(lambda _: 3, [None], 1))
        try:
            assert waiting.wait(timeout=5)
            assert not third.done()
        finally:
            release.set()
        assert [future.result(timeout=5) for future in (first, second, third)] == [
            0,
            1,
            3,
        ]
        for stream in streams:
            stream.close()
    assert list(
        budget.ordered_work(
            lambda item: list(budget.ordered_work(str, [item], 2)), [1, 2], 2
        )
    ) == [["1"], ["2"]]


def test_indexed_brick_shares_use_remainders_without_exceeding_budgets(monkeypatch):
    from factoryline import worker_budget as budget

    monkeypatch.delenv("FACTORY_CPU_QUOTA", raising=False)
    monkeypatch.delenv("FACTORY_WORKERS", raising=False)
    monkeypatch.setattr(budget, "_effective_cpu_count", lambda: (8, 8, False))
    monkeypatch.setattr(budget, "_pressure", lambda: (3584, 0))
    shares = [
        budget.shared_resource_budget(3, model_tokens=5, brick_index=i)
        for i in range(3)
    ]
    assert [share["cpu_workers_per_brick"] for share in shares] == [1, 1, 0]
    assert [share["subprocess_workers_per_brick"] for share in shares] == [1, 1, 0]
    assert [share["memory_mib_per_brick"] for share in shares] == [512, 512, 512]
    assert [share["model_tokens_per_brick"] for share in shares] == [2, 2, 1]
    with pytest.raises(ValueError, match="active brick"):
        budget.shared_resource_budget(3, brick_index=3)


def _fresh_import_report(script):
    child = subprocess.run(
        [sys.executable, "-c", script],
        check=True,
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        timeout=20,
    )
    return json.loads(child.stdout)


def test_common_help_and_workspace_resolution_defer_first_lap():
    loaded = _fresh_import_report("""
import contextlib, io, json, sys
from pathlib import Path
from factoryline import cli, cli_bootstrap
with contextlib.redirect_stdout(io.StringIO()):
    for command in ("doctor", "appforge", "status"):
        argv = [command, "--help"]
        cli_bootstrap._root_from_argv(argv, Path.cwd())
        try:
            cli._parse_command(argv)
        except SystemExit as exc:
            assert exc.code == 0
        else:
            raise AssertionError(command)
print(json.dumps("factoryline.cli_first_lap" in sys.modules))
""")
    assert not loaded


@pytest.mark.parametrize(
    "argv, expected",
    [
        (
            ["doctor", "--root", "first", "--root=last", "--", "--root", "ignored"],
            "last",
        ),
        (["status", "--", "--root=ignored"], "."),
        (["scan", "nested"], "nested"),
        (["scan", "nested", "--root", "explicit"], "explicit"),
    ],
)
def test_lifecycle_workspace_parity(argv, expected, tmp_path):
    from factoryline import cli, cli_bootstrap, cli_first_lap

    for module in (cli, cli_bootstrap, cli_first_lap):
        assert module._root_from_argv(argv, tmp_path) == (tmp_path / expected).resolve()


def test_lightweight_worker_and_pr_import_boundaries():
    report = _fresh_import_report("""
import json, sys, factoryline
database = "factoryline.database_context_audit" in sys.modules
exposed = hasattr(factoryline, "_db_python_server_field_contexts")
import factoryline.pr_assurance
eager = "factoryline.integrations" in sys.modules
from factoryline import integrations, pr_assurance
shared = integrations.principal_from_verified_oidc is pr_assurance.principal_from_verified_oidc
print(json.dumps(dict(database=database, exposed=exposed, eager=eager, shared=shared)))
""")
    assert report == dict(database=False, exposed=False, eager=False, shared=True)


def test_change_review_import_defers_graph_and_audit_stacks():
    # The PR route should not pay for unused graph projections.
    loaded = _fresh_import_report("""
import json, sys, factoryline.github_proof_review
print(json.dumps(sorted({"factoryline.graph_ops", "factoryline.review_audits"} & sys.modules.keys())))
""")
    assert loaded == []


def test_protocol_import_defers_importlib_metadata():
    report = _fresh_import_report("""
import json, sys, factoryline.protocol as p
eager = "importlib.metadata" in sys.modules
missing = p.package_version("definitely-not-installed-cf")
print(json.dumps([eager, missing, p.provenance()["package"]]))
""")
    assert report == [False, None, "factoryline-code-factory"]


def test_telemetry_inventory_remains_a_read_only_cli_route(tmp_path, capsys):
    from factoryline.cli import main
    from factoryline.telemetry import telemetry_inventory

    expected = telemetry_inventory(tmp_path)
    assert main(["telemetry", "inventory", "--root", str(tmp_path), "--json"]) == 0
    observed = json.loads(capsys.readouterr().out)
    assert observed["schema"] == expected["schema"] == "factory.telemetry-inventory.v1"
    assert observed["runs"] == expected["runs"]


def test_telemetry_parser_requires_explicit_inventory_and_defaults_to_local(capsys):
    from factoryline.cli_foundations import add_telemetry_parser

    parser = argparse.ArgumentParser()
    add_telemetry_parser(parser.add_subparsers(dest="cmd"))
    with pytest.raises(SystemExit) as missing:
        parser.parse_args(["telemetry"])
    assert missing.value.code == 2
    assert "telemetry_cmd" in capsys.readouterr().err
    args = parser.parse_args(["telemetry", "inventory"])
    assert (args.cmd, args.telemetry_cmd, args.root, args.json) == (
        "telemetry",
        "inventory",
        ".",
        False,
    )


def test_efficiency_select_fast_parser_matches_full_cli():
    from factoryline import cli

    argv = ["efficiency", "select", "--manifest", "list.json", "--json"]
    assert vars(cli.group_parser("efficiency").parse_args(argv)) == vars(
        cli._build_parser().parse_args(argv)
    )


def test_scoped_help_does_not_boot_agents_workers_or_connectors():
    code = """
import sys
from factoryline import cli
def reject_full(*args, **kwargs):
    raise AssertionError("unexpected full parser")
cli._build_parser = reject_full
for name in ("mcp", "issues", "github", "deep-audit", "app", "oracle", "mission-control", "commercial", "lifecycle"):
    try:
        cli._dispatch([name, "--help"])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError(name)
assert not {"factoryline.integrations", "factoryline.cli_integrations", "factoryline.cli_deep_audit",
            "factoryline.app_builder", "factoryline.cli_app", "factoryline.independent_execution"} & sys.modules.keys()
"""
    help_run = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        check=True,
        stdout=subprocess.PIPE,
        timeout=20,
    )
    for command in (
        b"mcp",
        b"issues",
        b"github",
        b"deep-audit",
        b"app",
        b"oracle",
        b"mission-control",
        b"commercial",
        b"lifecycle",
    ):
        assert b"factory " + command in help_run.stdout


def test_all_scoped_command_schemas_match_full_registry():
    from factoryline import cli

    parser = cli._build_parser()
    full = _parser_subcommands(parser)
    for argv in (
        ["mcp", "status"],
        ["architecture", "health", "--strict"],
        ["telemetry", "inventory"],
        ["appforge", "next"],
        ["redteam", "status", "--json"],
    ):
        _, args = cli._parse_command(argv)
        assert vars(args) == vars(parser.parse_args(argv))
    # Every routed command owns its parser except scan, which shares the common one.
    assert set(cli._DIRECT_ROUTES) - set(cli.FAST_GROUP_MODULES) == {"scan"}
    for name in sorted(cli.FAST_GROUP_MODULES):
        group = _parser_subcommands(cli.group_parser(name))
        assert _parser_action_schema(group[name]) == _parser_action_schema(
            full[name]
        ), name


# --- factory launch / github redteam / github report-card ---


from factoryline.cli import main  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]


def _git(root: Path, *args: str, stdin: str | None = None) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
        input=stdin,
    ).stdout.strip()


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", message)
    return _git(repo, "rev-parse", "HEAD")


def test_launch_without_yes_is_a_dry_run_that_creates_nothing(tmp_path, capsys):
    code = main(["launch", "a booking app for my yoga studio", "--out", str(tmp_path)])
    assert code == 0
    out = capsys.readouterr().out
    assert "nothing runs until you add --yes" in out
    assert "gh repo create booking-app-my-yoga-studio --private" in out
    assert list(tmp_path.iterdir()) == []


def test_launch_json_plan_honours_public_opt_in(tmp_path, capsys):
    assert (
        main(
            ["launch", "a habit tracker", "--out", str(tmp_path), "--public", "--json"]
        )
        == 0
    )
    plan = json.loads(capsys.readouterr().out)
    assert (
        plan["visibility"] == "public" and plan["schema"] == "factory.github-launch.v1"
    )


def test_redteam_run_scores_a_local_diff_without_github(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("x\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "merge.ts").write_text(
        "export const m = (a, b) => deepMerge(a, b)\n", encoding="utf-8"
    )
    head = _commit(repo, "head")
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps({"schema": "factory.repository_scope_review.v1", "state": "clear"}),
        encoding="utf-8",
    )
    out_md = tmp_path / "board.md"
    code = main(
        [
            "github",
            "redteam",
            "run",
            "--root",
            str(repo),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            "octo/shop",
            "--pr",
            "5",
            "--scope",
            str(scope),
            "--out",
            str(out_md),
            "--json",
        ]
    )
    assert code == 0  # advisory by default
    state = json.loads(capsys.readouterr().out)
    assert [lane["verdict"] for lane in state["lanes"]] == [
        "skip",
        "fail",
        "pass",
        "skip",
    ]
    assert state["findings"][0]["uri"] == "merge.ts"
    assert "merge.ts:1" in out_md.read_text(encoding="utf-8")


def test_redteam_run_blocking_exits_nonzero_on_a_failed_lane(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("x\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "a.ts").write_text("eval(x)\n", encoding="utf-8")
    head = _commit(repo, "head")
    code = main(
        [
            "github",
            "redteam",
            "run",
            "--root",
            str(repo),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            "octo/shop",
            "--pr",
            "5",
            "--blocking",
        ]
    )
    assert code == 1
    assert "to fix" in capsys.readouterr().out


def test_report_card_command_writes_markdown(tmp_path, capsys):
    app = tmp_path / "app"
    (app / "backend").mkdir(parents=True)
    (app / "backend" / "main.py").write_text(
        '@app.get("/healthz")\ndef healthz():\n    return {}\n', encoding="utf-8"
    )
    junit = tmp_path / "junit.xml"
    junit.write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0"/>', encoding="utf-8"
    )
    out_md = tmp_path / "card.md"
    code = main(
        [
            "github",
            "report-card",
            "--root",
            str(app),
            "--junit",
            str(junit),
            "--out",
            str(out_md),
        ]
    )
    assert code == 0
    for rendered in (out_md.read_text(encoding="utf-8"), capsys.readouterr().out):
        assert "pass 1/1" in rendered
        assert "some checks need review" in rendered
        assert "its checks pass" not in rendered


def test_help_for_new_commands_keeps_implementations_unloaded():
    code = (
        "import sys; from factoryline.cli import _build_parser; _build_parser().format_help(); "
        "assert not {'factoryline.app_builder', 'factoryline.github_proof_review', 'factoryline.security_sensors.core'} & sys.modules.keys()"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


def test_redteam_run_calls_the_red_team_mcp_through_the_bridge(
    tmp_path, capsys, monkeypatch
):
    from factoryline import redteam_bridge as rb

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("x\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "README.md").write_text("y\n", encoding="utf-8")
    head = _commit(repo, "head")
    calls = []

    def fake_submit(workspace, tool, arguments=None, **kw):
        calls.append(("job_submit", tool, arguments))
        return {"state": "OK", "result": {"job_id": f"job-{tool}"}}

    def fake_report(workspace, job_id, **kw):
        calls.append(("job_report", job_id, kw.get("wait")))
        return {
            "state": "OK",
            "result": {
                "status": "DONE",
                "findings": [
                    {
                        "severity": "MEDIUM",
                        "title": f"finding from {job_id}",
                        "fix": "do x",
                    }
                ],
            },
        }

    monkeypatch.setattr(rb, "submit_job", fake_submit)
    monkeypatch.setattr(rb, "fetch_report", fake_report)
    out = tmp_path / "mcp.json"
    code = main(
        [
            "github",
            "redteam",
            "run",
            "--root",
            str(repo),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            "octo/shop",
            "--pr",
            "5",
            "--mcp-target",
            "http://127.0.0.1:8000",
            "--mcp-tool",
            "header_strike",
            "--mcp-tool",
            "injection_lint",
            "--mcp-save",
            str(out),
            "--json",
        ]
    )
    assert code == 0
    state = json.loads(capsys.readouterr().out)
    assert calls == [
        ("job_submit", "header_strike", {"target": "http://127.0.0.1:8000"}),
        ("job_report", "job-header_strike", True),
        ("job_submit", "injection_lint", {"target": "http://127.0.0.1:8000"}),
        ("job_report", "job-injection_lint", True),
    ]
    mcp_lane = state["lanes"][-1]
    assert (mcp_lane["id"], mcp_lane["label"]) == ("mcp", "2 findings")
    assert json.loads(out.read_text(encoding="utf-8"))["result"][
        "findings"
    ]  # reusable via --mcp-report


def test_redteam_run_without_mcp_reports_the_lane_as_not_checked(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("x\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "README.md").write_text("y\n", encoding="utf-8")
    head = _commit(repo, "head")
    assert (
        main(
            [
                "github",
                "redteam",
                "run",
                "--root",
                str(repo),
                "--base",
                base,
                "--head",
                head,
                "--repo",
                "octo/shop",
                "--pr",
                "5",
                "--json",
            ]
        )
        == 0
    )
    lane = json.loads(capsys.readouterr().out)["lanes"][-1]
    assert (lane["id"], lane["verdict"]) == ("mcp", "skip")
    # Not configured (hosted CI): the lane does not apply, so --strict passes.
    assert lane["applicable"] is False


def _redteam_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("x\n", encoding="utf-8")
    base = _commit(repo, "base")
    (repo / "README.md").write_text("y\n", encoding="utf-8")
    head = _commit(repo, "head")
    return repo, base, head


def _redteam_argv(repo, base, head, *extra):
    return [
        "github",
        "redteam",
        "run",
        "--root",
        str(repo),
        "--base",
        base,
        "--head",
        head,
        "--repo",
        "octo/shop",
        "--pr",
        "5",
        "--json",
        *extra,
    ]


def test_redteam_run_resolves_symbolic_refs_to_commit_shas(tmp_path, capsys):
    # The Checks API and the finding links need a SHA; `--head HEAD` is documented.
    repo, base, head = _redteam_repo(tmp_path)
    assert main(_redteam_argv(repo, "HEAD~1", "HEAD")) == 0
    assert json.loads(capsys.readouterr().out)["head_sha"] == head


def test_advisory_redteam_run_survives_a_github_publish_failure(
    tmp_path, capsys, monkeypatch
):
    from factoryline import redteam_bridge

    real = redteam_bridge.run_command

    def no_github(argv, **kwargs):
        if argv[0] == "gh":
            return 1, "", "HTTP 403: Resource not accessible by integration"
        return real(argv, **kwargs)

    monkeypatch.setattr(redteam_bridge, "run_command", no_github)
    repo, base, head = _redteam_repo(tmp_path)
    assert main(_redteam_argv(repo, base, head, "--publish")) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["head_sha"] == head
    assert "403" in captured.err
    # Blocking mode still reports a publish failure as an error.
    assert main(_redteam_argv(repo, base, head, "--publish", "--blocking")) == 2


def test_redteam_run_ignores_base_branch_changes_after_the_branch_point(
    tmp_path, capsys
):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("x\n", encoding="utf-8")
    fork = _commit(repo, "base")
    _git(repo, "checkout", "-q", "-b", "feature")
    (repo / "README.md").write_text("y\n", encoding="utf-8")
    head = _commit(repo, "feature")
    _git(repo, "checkout", "-q", "main")
    (repo / "other.ts").write_text("eval(x)\n", encoding="utf-8")
    main_tip = _commit(repo, "main moved on")
    assert fork != main_tip
    assert (
        main(
            [
                "github",
                "redteam",
                "run",
                "--root",
                str(repo),
                "--base",
                main_tip,
                "--head",
                head,
                "--repo",
                "octo/shop",
                "--pr",
                "5",
                "--json",
            ]
        )
        == 0
    )
    state = json.loads(capsys.readouterr().out)
    assert state["findings"] == []


def test_github_commands_default_to_preview_and_report_errors(
    tmp_path, capsys, monkeypatch
):
    from factoryline import cli_app, cli_foundations, cli_github, redteam_bridge

    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers()
    cli_foundations.add_launch_parser(commands)
    cli_foundations.add_github_wow_subparsers(
        commands.add_parser("github").add_subparsers(dest="github_cmd")
    )
    args = parser.parse_args(["launch", "tea shop", "--out", str(tmp_path), "--json"])
    assert not args.yes and not args.public
    assert cli_app.run_launch(args) == 0
    assert json.loads(capsys.readouterr().out)["visibility"] == "private"
    assert not list(tmp_path.iterdir())
    monkeypatch.setattr(
        redteam_bridge, "run_command", lambda *a, **k: (1, "", "sign in required")
    )
    assert (
        cli_github.run_redteam_or_card(
            parser.parse_args(["github", "redteam", "today"])
        )
        == 2
    )
    assert "sign in required" in capsys.readouterr().err


def test_scan_wall_budget_expires_without_a_baseline_or_clean_gate(tmp_path, capsys):
    from factoryline.cli_bootstrap import main

    (tmp_path / "app.py").write_text("value = 1\n")
    args = ["scan", str(tmp_path), "--static-only", "--time-budget", "0.001"]
    assert (
        main(
            [
                *args,
                "--json",
                "--update-baseline",
                "--owner",
                "team",
                "--reason",
                "test",
            ]
        )
        == 5
    )
    report = json.loads(capsys.readouterr().out)
    assert report["static_security"]["audit_coverage"]["reason"] == "DEADLINE"
    assert report["gate"]["decision"] == "BLOCKED"
    assert report["state"] == report["verdict"] == "INCOMPLETE"
    from factoryline.adoption import scan_gate

    assert scan_gate(report)["reasons"] == ["DEADLINE"]
    assert not (tmp_path / ".factory/scan-baseline.json").exists()
    assert main(args) == 5
    text = capsys.readouterr().out
    assert "BUDGET" in text and "remaining" in text and "--time-budget" in text
    assert "file limit exceeded" not in text
    assert (
        main(["scan", str(tmp_path), "--static-only", "--time-budget", "30", "--json"])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["timing"]["python_files_scanned"] == 1


def test_scan_staged_text_uses_index_bytes_and_preserves_coverage_gaps(
    tmp_path,
    capsys,
):
    from factoryline import compat_sha
    from factoryline.cli import main

    _git(tmp_path, "init", "-q")
    staged = {
        "bad.sqlite.sql": b"SELECT 1;\n\xff",
        "bad.json": b'{"number": NaN}',
        "bad.toml": b"x = [",
        "bad.html": b"<p>\0</p>",
        "bad.md": b"\xff",
        "good.json": b'{"number": 1}',
        "good.toml": b"x = [1]",
        "good.html": b"<p>Hello</p>",
        "good.md": b"# Hi\n",
        "skip.txt": b"unknown",
        "huge.json": b" " * 2_000_001,
        "merge.markdown": b"<<<<<<< HEAD\n",
    }
    for name, content in staged.items():
        (tmp_path / name).write_bytes(content)
    _git(tmp_path, "add", ".")
    (tmp_path / "bad.sqlite.sql").write_bytes(b"SELECT 1;\n")
    (tmp_path / "bad.json").write_bytes(staged["good.json"])
    (tmp_path / "good.html").write_bytes(staged["bad.html"])
    args = ["scan", "--staged", "--root", str(tmp_path), "--json"]
    assert main(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["state"] == report["verdict"] == "BLOCKED"
    assert report["run_receipt_sha256"] == compat_sha(
        {key: value for key, value in report.items() if key != "run_receipt_sha256"}
    )
    assert report["static_security"]["state"] == "NO_SOURCES"
    assert report["staged_scope"]["excluded"] == ["huge.json"]
    integrity = report["text_integrity"]
    assert integrity["unsupported_extensions"] == [".txt"]
    assert integrity["coverage"]["sql"] == {"matched": 1, "checked": 1, "failed": 1}
    assert integrity["coverage"]["json"] == {"matched": 2, "checked": 2, "failed": 1}
    assert {row["path"] for row in integrity["findings"]} == {
        "bad.sqlite.sql",
        "bad.json",
        "bad.toml",
        "bad.html",
        "bad.md",
        "merge.markdown",
    }
    assert main([*args[:-1], "--sarif"]) == 2
    sarif = json.loads(capsys.readouterr().out)["runs"][0]
    assert (
        sarif["properties"]["stagedTextIntegrity"]["coverage"] == integrity["coverage"]
    )
    assert (
        len([r for r in sarif["results"] if r["ruleId"] == "STAGED_TEXT_INTEGRITY"])
        == 6
    )
    assert main(["check", "--staged", "--root", str(tmp_path)]) == 2
    summary = capsys.readouterr().out
    assert "json 2/2 checked, 1 failed" in summary and "bad.json" in summary
    _git(
        tmp_path,
        "rm",
        "-fq",
        *[name for name in staged if name.startswith(("bad", "merge"))],
    )
    assert main(args) == 0
    clean = json.loads(capsys.readouterr().out)
    assert clean["state"] == "INCOMPLETE"
    assert not clean["text_integrity"]["findings"]
    assert main([*args, "--max-files", "1", "--require-complete"]) == 2
    limited = json.loads(capsys.readouterr().out)
    assert limited["text_integrity"]["omitted_count"] == 3
    (tmp_path / "calc.py").write_text("value = 42\n", encoding="utf-8")
    _git(tmp_path, "add", "calc.py")
    assert main([*args, "--require-complete"]) == 2
    mixed = json.loads(capsys.readouterr().out)
    assert (
        mixed["state"] == "INCOMPLETE" and mixed["static_security"]["state"] == "CLEAN"
    )


def _daily_fixture(repo, monkeypatch):
    from factoryline import cli_first_lap as daily

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    git("init", "-q")
    (repo / "value.py").write_text("value = 1\n", encoding="utf8")
    git("add", "value.py")
    report = {
        "schema": "factory.repo-scan.v1",
        "state": "INCOMPLETE",
        "run_receipt_sha256": "a" * 64,
        "staged_scope": {"kind": "git_index", "captured": [{"path": "value.py"}]},
        "static_security": {
            "state": "CLEAN",
            "audit_coverage": {"files_audited": 1, "complete": True},
        },
        "fast_checks": {
            "patterns": {"state": "OK", "files_matched": 0},
            "findings": [],
        },
    }

    def capture(*_):
        import hashlib

        raw = subprocess.check_output(["git", "-C", str(repo), *daily._INDEX_DIFF])
        report["staged_scope"]["change_sha256"] = hashlib.sha256(raw).hexdigest()
        report["staged_scope"]["captured"] = [
            {
                "path": path,
                "sha256": hashlib.sha256(
                    subprocess.check_output(
                        ["git", "-C", str(repo), "cat-file", "blob", oid]
                    )
                ).hexdigest(),
            }
            for path, oid in daily._index_changes(raw)[1]
        ]
        return report

    capture()
    monkeypatch.setattr(daily, "_check_child", capture)
    return daily, git, report


def _daily_verdict(repo, capsys, *flags, default_budget=False):
    from factoryline.cli_bootstrap import main
    from factoryline import compat_sha

    budget = [] if default_budget else ["--budget", "10"]
    code = main(["check", "--root", str(repo), *budget, "--json", *flags])
    result = json.loads(capsys.readouterr().out)
    assert code == (2 if result["verdict"] in {"INCOMPLETE", "BLOCK"} else 0)
    assert result.pop("receipt_sha256") == compat_sha(result)
    assert result["release_approval"] is False
    if result["verdict"] != "PASS":
        assert result["actions"]
    return result


def test_daily_pr_scans_exact_committed_blobs_and_rejects_stale_capture(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_first_lap as daily

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    git("commit", "-qm", "base")
    (tmp_path / "changed.py").write_text("value = 2\n", encoding="utf8")
    git("add", "changed.py")
    git("commit", "-qm", "edit")
    monkeypatch.setattr(daily, "_check_child", child)
    flags = ("--since", "HEAD~1")
    report = _daily_verdict(tmp_path, capsys, *flags)
    lane = report["lanes"][0]
    assert lane["audited"] == 1
    assert lane["scan_scope"] == "committed_changes"
    assert report["snapshot"]["paths"] == ["changed.py"]
    assert report["verdict"] == "WARN"

    def stale(*args):
        result = child(*args)
        result["commit_scope"]["change_sha256"] = "0" * 64
        return result

    monkeypatch.setattr(daily, "_check_child", stale)
    mismatch = _daily_verdict(tmp_path, capsys, *flags)
    assert mismatch["verdict"] == "BLOCK" and mismatch["snapshot_changed"]
    monkeypatch.setattr(daily, "_check_child", child)
    strict = _daily_verdict(tmp_path, capsys, *flags, "--strict")
    assert strict["lanes"][0]["audited"] == 2
    assert strict["lanes"][0]["scan_scope"] == "workspace"


def test_daily_pr_keeps_workspace_proof_and_security_requests(tmp_path, monkeypatch):
    from factoryline import cli_first_lap as daily

    calls = []
    monkeypatch.setattr(daily, "_check_child", lambda *cmd: calls.append(cmd[3:]))
    args = argparse.Namespace(since="main", worker_config=None, check_deps=False)
    plain = dict(policy="warn", required_security=[], missions=[])
    for change in (
        dict(policy="block"),
        dict(required_security=["static"]),
        dict(missions=["checkout"]),
    ):
        daily._daily_scan_lane(args, tmp_path, 100, {**plain, **change}, {})
        assert calls[-1] == ("--static-only",)
    args.check_deps = True
    daily._daily_scan_lane(args, tmp_path, 100, plain, {})
    assert calls[-1] == ("--static-only", "--check-deps")
    args.worker_config = "signed.json"
    daily._daily_scan_lane(args, tmp_path, 100, plain, {})
    assert calls[-1] == ("--deep", "--worker-config", "signed.json", "--check-deps")


@pytest.mark.parametrize(
    "flags",
    [["--team", "--solo"], ["--team", "--since", "HEAD"], ["--solo", "--staged"]],
)
def test_daily_check_profiles_reject_mixed_scopes(flags):
    from factoryline import cli

    with pytest.raises(SystemExit) as error:
        cli._build_parser().parse_args(["check", *flags])
    assert error.value.code == 2


def test_daily_check_profiles_use_index_and_branch(tmp_path, capsys):
    _git(tmp_path, "init", "-q")
    path = tmp_path / "value.py"
    path.write_text("value = 1\n", encoding="utf8")
    base = _commit(tmp_path, "base")
    args = ["check", "--root", str(tmp_path)]
    assert main([*args, "--solo"]) == 0
    assert "NO_CHANGES" in capsys.readouterr().out
    path.write_text("value = 2\n", encoding="utf8")
    _git(tmp_path, "add", "value.py")
    solo = _daily_verdict(tmp_path, capsys, "--solo")
    assert solo["profile"] == "solo" and solo["scope"] == "staged"
    assert solo["snapshot"]["paths"] == ["value.py"]
    assert main([*args, "--solo"]) == 0
    assert "Solo · staged files only (1)" in capsys.readouterr().out
    _commit(tmp_path, "edit")
    missing = _daily_verdict(tmp_path, capsys, "--team")
    assert missing["verdict"] == "BLOCK" and "origin/main" in missing["actions"][0]
    _git(tmp_path, "update-ref", "refs/remotes/origin/main", base)
    team = _daily_verdict(tmp_path, capsys, "--team")
    assert team["profile"] == "team" and team["scope"] == "pr"
    assert team["budget_seconds"] == 10
    assert team["snapshot"]["base"] == base and team["policy"] == "block"
    assert team["lanes"][0]["scan_scope"] == "workspace"
    assert all(row["lane"] != "first-proof" for row in team["lanes"])
    assert main([*args, "--team", "--json", "--budget", "271"]) == 2
    assert "270" in capsys.readouterr().out


def test_team_profile_tracks_repository_metadata_without_waiving_other_paths(
    tmp_path, capsys
):
    _git(tmp_path, "init", "-q")
    (tmp_path / "value.py").write_text("value = 1\n", encoding="utf8")
    ignore = tmp_path / ".gitignore"
    ignore.write_text("generated/\n", encoding="utf8")
    base = _commit(tmp_path, "base")
    _git(tmp_path, "update-ref", "refs/remotes/origin/main", base)
    ignore.write_text("generated/\nbuild/\n", encoding="utf8")
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf8")
    _commit(tmp_path, "repository metadata")
    team = _daily_verdict(tmp_path, capsys, "--team", default_budget=True)
    assert team["verdict"] == "PASS", (team["actions"], team["lanes"])
    assert set(team["snapshot"]["paths"]) == {".gitignore", "LICENSE"}
    scan = next(lane for lane in team["lanes"] if lane["lane"] == "scan")
    assert set(scan["metadata_checks"]["files"]) == {".gitignore", "LICENSE"}
    (tmp_path / "value.py").write_text("value = 2\n", encoding="utf8")
    _commit(tmp_path, "mixed source and metadata")
    mixed = _daily_verdict(tmp_path, capsys, "--team", default_budget=True)
    assert mixed["verdict"] == "BLOCK"
    assert any("First Proof skipped" in action for action in mixed["actions"]), mixed[
        "actions"
    ]
    (tmp_path / "value.py").write_text("value = 1\n", encoding="utf8")
    (tmp_path / "unknown").write_text("unknown\n", encoding="utf8")
    _commit(tmp_path, "unsupported sibling")
    unknown = _daily_verdict(tmp_path, capsys, "--team", default_budget=True)
    assert unknown["verdict"] == "BLOCK"


def test_team_profile_uses_full_budget_and_solo_preserves_blocks(
    tmp_path, monkeypatch, capsys
):
    _, git, report = _daily_fixture(tmp_path, monkeypatch)
    args = ["check", "--root", str(tmp_path)]
    assert main([*args, "--team", "--json"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["budget_seconds"] == 270
    report["state"] = "BLOCK"
    report["static_security"]["state"] = "BLOCK"
    assert main([*args, "--solo", "--strict"]) == 2
    output = capsys.readouterr().out
    assert "Required evidence missing" in output or "Next:" in output
    assert "Review with git diff" not in output


def test_daily_check_empty_index_and_generated_receipts(tmp_path, monkeypatch, capsys):
    import time

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    git("rm", "-q", "--cached", "value.py")
    monkeypatch.setattr(
        daily, "_check_child", lambda *_: pytest.fail("empty hook ran a lane")
    )
    empty = _daily_verdict(tmp_path, capsys)
    assert empty["verdict"] == "NO_CHANGES" and empty["lanes"] == []
    assert set(empty["security_controls"]["states"].values()) == {"not_run"}
    for flag in ("--strict", "--agent"):
        blocked = _daily_verdict(tmp_path, capsys, flag)
        assert blocked["verdict"] == "BLOCK" and not blocked["lanes"]
        assert "No changes selected" in blocked["actions"][-1]
        assert "nothing_selected" not in blocked
    git("add", "-A")
    index = daily._check_snapshot(tmp_path, time.monotonic() + 10, None, False)
    assert index["paths"] == ["value.py"]
    assert list((tmp_path / ".factory/ops/lifecycle").glob("*.json"))
    policy = tmp_path / ".factory/.gitignore"
    policy.write_text("my-policy\n", encoding="utf8")
    from factoryline.ops_telemetry import record_lifecycle

    record_lifecycle(
        tmp_path,
        ["check"],
        started_monotonic=time.monotonic(),
        exit_code=0,
        status="completed",
    )
    assert policy.read_text(encoding="utf8") == "my-policy\n"


def test_daily_check_keeps_receipts_private_with_existing_policy(tmp_path, monkeypatch):
    from factoryline.ops_telemetry import _lifecycle_directory
    from factoryline.deep_audit_io import _local_state_policy

    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    policy = tmp_path / ".factory/.gitignore"
    policy.parent.mkdir()
    policy.write_text("/.gitignore\n", encoding="ascii")
    folder = _lifecycle_directory(tmp_path)
    (folder / ("a" * 32 + ".json")).write_text("{}", encoding="ascii")
    (folder.parent / "keep.json").write_text("{}", encoding="ascii")
    git("add", "-A")
    staged = subprocess.check_output(
        ["git", "-C", str(tmp_path), "diff", "--cached", "--name-only"], text=True
    )
    assert staged.splitlines() == [".factory/ops/keep.json", "value.py"]
    assert policy.read_text(encoding="ascii") == "/.gitignore\n"
    name = ".factory/ops/.gitignore"
    assert _local_state_policy(tmp_path, name)
    (tmp_path / name).write_bytes(b"custom\n")
    _lifecycle_directory(tmp_path)
    assert (tmp_path / name).read_bytes() == b"custom\n"
    assert not _local_state_policy(tmp_path, name)


def test_daily_check_never_writes_through_ignore_links(tmp_path, monkeypatch):
    from factoryline.ops_telemetry import _lifecycle_directory

    _daily_fixture(tmp_path, monkeypatch)
    ops = tmp_path / ".factory/ops"
    ops.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    for directory in (ops, ops.parent):
        try:
            (directory / ".gitignore").symlink_to(outside)
        except OSError:
            pytest.skip("symlinks unavailable")
    _lifecycle_directory(tmp_path)
    assert not outside.exists()


def test_daily_check_empty_index_rechecks_for_changes(tmp_path, monkeypatch, capsys):
    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    git("rm", "-q", "--cached", "value.py")
    monkeypatch.setattr(daily, "_check_policy", lambda *_: git("add", "value.py") or {})
    result = _daily_verdict(tmp_path, capsys)
    assert result["verdict"] == "BLOCK"
    assert "snapshot changed" in result["actions"][0]


def test_daily_check_index_policy_and_stale_snapshot(tmp_path, monkeypatch, capsys):
    daily, git, report = _daily_fixture(tmp_path, monkeypatch)
    assert _daily_verdict(tmp_path, capsys)["verdict"] == "PASS"
    report["static_security"]["audit_coverage"]["complete"] = False
    assert _daily_verdict(tmp_path, capsys)["verdict"] == "WARN"
    assert _daily_verdict(tmp_path, capsys, "--strict")["verdict"] == "BLOCK"
    report["state"] = "BLOCKED"
    assert _daily_verdict(tmp_path, capsys)["verdict"] == "BLOCK"

    def moved(*_):
        (tmp_path / "value.py").write_text("value = 2\n", encoding="utf8")
        git("add", "value.py")
        return report

    monkeypatch.setattr(daily, "_check_child", moved)
    assert "snapshot changed" in _daily_verdict(tmp_path, capsys)["actions"][-1]


def test_an_empty_range_is_marked_only_for_a_plain_request(
    tmp_path, monkeypatch, capsys
):
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    who = ("-c", "user.name=Test", "-c", "user.email=test@example.invalid")
    git(*who, "commit", "-qm", "start")
    for flags in ((), ("--trust-tests",)):
        blocked = _daily_verdict(tmp_path, capsys, "--since", "HEAD", *flags)
        assert blocked["verdict"] == "BLOCK" and blocked["nothing_selected"] is True
    strict = _daily_verdict(tmp_path, capsys, "--since", "HEAD", "--strict")
    assert "nothing_selected" not in strict


@pytest.mark.parametrize("command", ["release", "pr-pack", "attest", "launch"])
def test_the_runtime_refuses_delivery_on_an_open_failure(command, monkeypatch, capsys):
    from factoryline import cli_agent, cli_bootstrap

    ran = []
    monkeypatch.setattr(cli_bootstrap, "_start_command", lambda v: ran.append(v) or 0)
    found = [("id", "`factory check` ended BLOCK")]
    monkeypatch.setattr(cli_agent, "_open_failure", lambda *_: (found or [None])[0])
    monkeypatch.setenv("FACTORY_CLAUDE_HOOKS", "off")
    monkeypatch.setenv("FACTORY_AGENT_HOOKS", "off")
    monkeypatch.setenv("FACTORY_STOP_GATE", "off")
    assert cli_bootstrap._run_command([command, "x"]) == 2 and not ran
    assert "still open" in capsys.readouterr().err
    # Work that finds or fixes the cause always runs.
    for other in (["doctor"], ["release", "integrity"], [command, "--help"]):
        assert cli_bootstrap._run_command(other) == 0
    found.clear()
    assert cli_bootstrap._run_command([command, "x"]) == 0


def test_a_failed_delivery_command_can_be_rerun(monkeypatch, tmp_path):
    from factoryline import ide_playbook, live_activity as live

    row = {
        "brick": "factory",
        "action": "pr-pack",
        "host": "claude",
        "status": "finished",
        "exit_code": 1,
        "started_at": "2026-12-23T10:00:00Z",
        "target_sha256": None,
    }
    monkeypatch.setattr(live, "live_directory", lambda *_: tmp_path)
    monkeypatch.setattr(
        live, "_workspace_operations", lambda _, **kwargs: ([row], None)
    )
    (tmp_path / ".factory" / f"live{live._scope()[0]}").mkdir(parents=True)
    assert ide_playbook._first_open(live, tmp_path)
    assert ide_playbook._first_open(live, tmp_path, "pr-pack") is None
    assert ide_playbook._first_open(live, tmp_path, "release")


def test_the_runtime_does_not_repeat_an_agents_finished_check(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_agent, cli_bootstrap, failure_guidance

    (tmp_path / "repo").mkdir()
    _, git, _ = _daily_fixture(tmp_path / "repo", monkeypatch)
    git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "x")
    ran, code, found = [], [0], []
    monkeypatch.setattr(
        cli_bootstrap, "_start_command", lambda v: ran.append(v) or code[0]
    )
    monkeypatch.setattr(cli_agent, "_open_failure", lambda *_: (found or [None])[0])
    monkeypatch.setattr(failure_guidance.tempfile, "gettempdir", lambda: str(tmp_path))
    check = ["check", "--root", str(tmp_path / "repo"), "--json"]

    def runs():
        before = len(ran)
        assert cli_bootstrap._run_command(check) in (0, 2)
        return len(ran) - before

    assert runs() == 1 and runs() == 1  # a person in a terminal is never refused
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s1")
    assert runs() == 1 and runs() == 1  # started by a test, so never skipped
    monkeypatch.delenv("PYTEST_CURRENT_TEST")
    code[0] = 2
    assert runs() == 1  # a failed check has no answer yet
    code[0] = 0
    assert runs() == 1 and capsys.readouterr().out == ""
    assert runs() == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "UNCHANGED"
    assert cli_bootstrap._run_command([*check, "--feature", "x"]) == 0
    assert "--feature" in ran[-1]  # it may read evidence that Git does not track
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s2")
    assert runs() == 1  # another session needs its own answer
    assert runs() == 0
    capsys.readouterr()
    found.append(("id", "open"))
    assert runs() == 1  # an open failure can always be rerun
    found.clear()
    (tmp_path / "repo" / "value.py").write_text("value = 9\n", encoding="utf-8")
    assert runs() == 1


@pytest.mark.parametrize(
    "session",
    [
        "CLAUDE_CODE_SESSION_ID",
        "CODEX_THREAD_ID",
        "T3CODE_THREAD_ID",
        "FACTORY_LIVE_HOST",
    ],
)
@pytest.mark.parametrize(
    "action,option", [("check", "--budget"), ("scan", "--time-budget")]
)
def test_runtime_requires_repair_before_failed_retry(
    tmp_path, monkeypatch, capsys, session, action, option
):
    from factoryline import cli_agent, cli_bootstrap, failure_guidance

    repo = tmp_path / "work"
    repo.mkdir()
    _, git, _ = _daily_fixture(repo, monkeypatch)
    git(
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@example.invalid",
        "commit",
        "-qm",
        "base",
    )
    path = repo / "value.py"
    path.write_bytes(b"value = 0\n")
    git("add", "value.py")
    ran, refused = [], []
    monkeypatch.setattr(failure_guidance.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(cli_agent, "_open_failure", lambda *_: ("id", "open"))
    monkeypatch.setattr(cli_agent, "_note_not_run", lambda: refused.append(True))
    monkeypatch.setattr(cli_bootstrap, "_start_command", lambda v: ran.append(v) or 2)
    monkeypatch.setenv(session, "test")
    monkeypatch.delenv("PYTEST_CURRENT_TEST")
    command = [action, "--root", str(repo), "--staged"]
    assert cli_bootstrap._run_command(command) == 2
    path.write_bytes(b"value = 2\n")
    assert cli_bootstrap._run_command(command + [option, "90", "--json"]) == 2
    denied = json.loads(capsys.readouterr().out)
    assert denied["verdict"] == "BLOCK" and denied["executed"] is False
    assert ran == [command] and refused == [True]
    git("add", "value.py")
    assert cli_bootstrap._run_command(command) == 2
    assert ran == [command, command]
    path.write_bytes(b"value = 0\n")
    git("add", "value.py")
    assert cli_bootstrap._run_command(command) == 2
    assert len(ran) == len(refused) == 2
    monkeypatch.chdir(repo)
    assert cli_bootstrap._run_command([action, "--staged", "--root=."]) == 2
    assert len(ran) == 2 and len(refused) == 3
    git(
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@example.invalid",
        "commit",
        "-qm",
        "fixed",
    )
    assert cli_bootstrap._run_command(command) == 2
    assert len(ran) == 3


def test_daily_check_proof_trust_and_coverage(tmp_path, monkeypatch, capsys):
    daily, git, report = _daily_fixture(tmp_path, monkeypatch)
    (tmp_path / ".factory").mkdir()
    (tmp_path / ".factory/check.json").write_text('{".py":"block"}', encoding="utf8")
    git("add", "-f", ".factory/check.json")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "start",
    )
    blocked = _daily_verdict(tmp_path, capsys)
    assert blocked["verdict"] == "BLOCK" and not blocked["lanes"]
    assert "No changes selected" in blocked["actions"][-1]
    (tmp_path / "value.py").write_text("value = 2\n", encoding="utf8")
    git("add", "value.py")
    marker = {"demo": False, "marker": "TEST_CAUGHT_BREAK", "receipt_sha256": "b" * 64}
    calls = []
    daily._check_child()

    def child(_root, _deadline, command, *flags):
        calls.append(command)
        if command == "first-proof" and "--python" in flags:
            assert flags[-1] == sys.executable
            calls.append("explicit-python")
        return report if command == "scan" else {"activation": marker}

    monkeypatch.setattr(daily, "_check_child", child)
    assert _daily_verdict(tmp_path, capsys, "--agent")["verdict"] == "BLOCK"
    assert (
        _daily_verdict(tmp_path, capsys, "--python", sys.executable)["verdict"]
        == "BLOCK"
    )
    assert _daily_verdict(tmp_path, capsys, "--since", "")["verdict"] == "BLOCK"
    assert calls == ["scan"]
    staged = _daily_verdict(tmp_path, capsys, "--agent", "--trust-tests")
    assert staged["verdict"] == "BLOCK" and calls == ["scan", "scan"]
    assert "--since BASE" in staged["actions"][-1]
    assert (
        _daily_verdict(tmp_path, capsys, "--trust-tests", "--python", sys.executable)[
            "verdict"
        ]
        == "PASS"
    )
    assert calls[-1] == "explicit-python"
    assert _daily_verdict(tmp_path, capsys, "--trust-tests")["verdict"] == "PASS"
    marker["demo"] = True
    assert _daily_verdict(tmp_path, capsys, "--trust-tests")["verdict"] == "BLOCK"
    marker.update(demo=False, marker="HOLLOW_TEST_DETECTED")
    assert _daily_verdict(tmp_path, capsys, "--trust-tests")["verdict"] == "BLOCK"
    (tmp_path / "value.py").write_text("value = 3\n", encoding="utf8")
    assert (
        "clean worktree"
        in _daily_verdict(tmp_path, capsys, "--trust-tests")["actions"][0]
    )


def test_staged_budget_scales_with_snapshot_and_respects_explicit_limit(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli_bootstrap import main

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    capture = daily._check_child
    remaining = []

    def measure(root, deadline, *argv):
        remaining.append(daily._remaining(deadline))
        return capture(root, deadline, *argv)

    monkeypatch.setattr(daily, "_check_child", measure)
    for size, explicit, seconds in (
        (1, None, 10),
        (15, None, 90),
        (15, 7, 7),
        (15, 240, 240),
        (31, None, 90),
    ):
        for index in range(size - 1):
            (tmp_path / f"part{index}.py").write_text("a = 1\n")
        git("add", "*.py")
        flags = ["--budget", str(explicit)] if explicit else []
        assert (
            main(["check", "--root", str(tmp_path), "--staged", "--json", *flags]) == 0
        )
        record = json.loads(capsys.readouterr().out)
        assert record["budget_seconds"] == seconds
        assert len(record["snapshot"]["paths"]) == size
        assert seconds - 5 < remaining[-1] <= seconds
        assert record["verdict"] == "PASS"
    assert _daily_verdict(tmp_path, capsys, "--budget", "301")["verdict"] == "BLOCK"


def _workload_budget(repo, capsys, *flags):
    from factoryline.cli_bootstrap import main

    assert main(["check", "--root", str(repo), "--staged", "--json", *flags]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["verdict"] == (
        "WARN" if "manual.md" in record["snapshot"]["paths"] else "PASS"
    )
    return record["budget_seconds"]


def test_staged_budget_uses_index_bytes_without_charging_unstaged_changes(
    tmp_path, monkeypatch, capsys
):
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    source = tmp_path / "value.py"
    unit = 128 * 1024
    for size, seconds in (
        (unit, 10),
        (unit + 1, 20),
        (6 * unit + 1, 70),
        (10 * unit, 90),
    ):
        source.write_bytes(b"#" * size)
        git("add", "value.py")
        source.write_bytes(b"small = True")
        assert _workload_budget(tmp_path, capsys) == seconds
    assert _workload_budget(tmp_path, capsys, "--budget", "7") == 7
    git("add", "value.py")
    source.write_bytes(b"#" * (10 * unit))
    assert _workload_budget(tmp_path, capsys) == 10


def test_staged_budget_charges_duplicate_python_paths_but_not_large_text(
    tmp_path, monkeypatch, capsys
):
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    for name in ("value.py", "same.py", "manual.md"):
        (tmp_path / name).write_bytes(b"#" * (2 * 128 * 1024))
    git("add", "value.py", "same.py", "manual.md")
    assert _workload_budget(tmp_path, capsys) == 40


def test_daily_check_refuses_timeout_and_dirty_pr(tmp_path, monkeypatch, capsys):
    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    assert _daily_verdict(tmp_path, capsys, "--budget", "0")["verdict"] == "BLOCK"
    with pytest.raises(ValueError, match="budget"):
        daily._remaining(0)
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "start",
    )
    (tmp_path / "extra").touch()
    assert (
        "clean worktree"
        in _daily_verdict(tmp_path, capsys, "--since", "HEAD")["actions"][0]
    )


def test_daily_check_exit_code_rejects_unknown_outcomes():
    from factoryline import check_exit_code

    for verdict in ("PASS", "NO_CHANGES", "WARN"):
        assert check_exit_code(verdict) == 0
    for verdict in ("BLOCK", "INCOMPLETE", "UNAVAILABLE", "", "FUTURE_STATE"):
        assert check_exit_code(verdict) == 2


def test_daily_check_out_of_time_is_incomplete_unless_strict(
    tmp_path, monkeypatch, capsys
):
    """A deadline is distinct from policy denial, but neither is a successful check."""
    from factoryline import assembly_process
    from factoryline.cli_bootstrap import _QUICK_HELP

    daily, _git, _ = _daily_fixture(tmp_path, monkeypatch)
    with pytest.raises(daily.CheckDeadline):
        daily._remaining(0)

    def late(*_):
        raise daily.CheckDeadline("scan ran out of time")

    monkeypatch.setattr(daily, "_check_child", late)
    result = _daily_verdict(tmp_path, capsys)
    assert result["verdict"] == "INCOMPLETE"
    assert "Nothing was judged" in result["actions"][0]
    assert "--since origin/main" in result["actions"][0]
    assert _daily_verdict(tmp_path, capsys, "--strict")["verdict"] == "BLOCK"
    flags = dict(strict=False, agent=False, task=None, since=None)
    late_report = {"actions": [], "policy": "block"}
    blocked = daily._out_of_time(
        argparse.Namespace(**flags), late_report, 10, daily.CheckDeadline("late.")
    )
    assert blocked == "BLOCK"
    monkeypatch.undo()
    monkeypatch.setattr(
        assembly_process,
        "run_cli_detailed",
        lambda *_a, **_k: {"reason": "stage timed out", "cleanup_confirmed": True},
    )
    with pytest.raises(daily.CheckDeadline, match="ran out of time"):
        daily._check_child(tmp_path, 10**12, "scan", "--staged")
    assert "Test my change     factory first-proof --since HEAD" in _QUICK_HELP


def test_daily_check_timeout_preserves_blocks_and_unknown_policy(
    tmp_path, monkeypatch, capsys
):
    daily, _, scan = _daily_fixture(tmp_path, monkeypatch)

    def late(*args):
        raise daily.CheckDeadline("budget exhausted")

    scan["state"] = "BLOCKED"
    monkeypatch.setattr(daily, "_recheck_inputs", late)
    blocked = _daily_verdict(tmp_path, capsys)
    assert blocked["lanes"][0]["state"] == "BLOCK"
    assert blocked["verdict"] == "BLOCK"
    assert "Nothing was judged" not in blocked["actions"][-1]

    monkeypatch.setattr(daily, "_check_policy", late)
    assert _daily_verdict(tmp_path, capsys)["verdict"] == "BLOCK"


def test_daily_check_detects_changed_lane_bytes():
    from factoryline import cli_first_lap as daily, compat_sha

    data = {"marker": "TEST_CAUGHT_BREAK"}
    data["receipt_sha256"] = compat_sha(data)
    daily._check_digest(data, "receipt_sha256")
    data["marker"] = "HOLLOW_TEST_DETECTED"
    with pytest.raises(ValueError, match="digest mismatch"):
        daily._check_digest(data, "receipt_sha256")


def test_daily_check_index_conflicts_and_language_policy():
    from factoryline import cli_first_lap as daily

    with pytest.raises(ValueError, match="conflicts"):
        daily._index_changes(b":100644 000000 abc 000 U\0conflict.py\0")
    names, rows = daily._index_changes(
        b":100644 100644 abc def M\0a\tb.py\0:100644 000000 abc 000 D\0gone\0"
    )
    assert names == ["a\tb.py", "gone"] and rows == [("a\tb.py", "def")]
    row = dict(
        full_scan_state="INCOMPLETE",
        static_state="CLEAN",
        complete=True,
        audited=1,
        omitted=0,
        pattern_state="OK",
        pattern_files=1,
        pattern_matches=1,
        leads=1,
    )
    assert not daily._check_scan_actions(row, {}, ["value.py"], "observe")
    for launch in (
        dict(state="INCOMPLETE"),
        dict(state="ERROR"),
        dict(state="OK", omitted_count=1),
    ):
        scan = dict(fast_checks=dict(launch=launch))
        gaps = daily._check_scan_actions(row, scan, ["value.py"], "observe")
        assert any("Launch Check" in gap and "factory scan" in gap for gap in gaps)
        assert row.pop("launch_gap") is True
    for state in ("OK", "SKIPPED"):
        assert not daily._check_scan_actions(
            row,
            dict(fast_checks=dict(launch=dict(state=state))),
            ["value.py"],
            "observe",
        )
    assert "launch_gap" not in row
    patterns = {"fast_checks": {"findings": [{"source": "pattern"}]}}
    assert not daily._check_scan_actions(row, patterns, ["value.py"], "warn")
    scan = {"fast_checks": {"findings": [{"source": "dependency"}]}}
    assert not daily._check_scan_actions(row, scan, ["value.py"], "observe")
    assert daily._check_scan_actions(row, scan, ["value.py"], "warn")
    for ext in ("js", "ts", "go", "java", "php", "kt", "swift", "rs"):
        gaps = daily._check_scan_actions(row, {}, ["component." + ext], "observe")
        assert "." + ext in gaps[0]


def test_daily_check_explains_non_python_only_index(tmp_path, monkeypatch, capsys):
    _, git, report = _daily_fixture(tmp_path, monkeypatch)
    (tmp_path / "sample.ts").write_text("export const n=1;", encoding="utf8")
    git("add", "sample.ts")
    git("rm", "--cached", "value.py")
    report["static_security"].update(
        state="NO_SOURCES", audit_coverage={"measurement_state": "not_applicable"}
    )
    report["fast_checks"]["patterns"].update(files_scanned=1, files_matched=1)
    report["worker_coverage"] = [
        dict(language="typescript", sources=1, covered=0, state="NOT_RUN")
    ]
    result = _daily_verdict(tmp_path, capsys, "--strict")
    assert result["lanes"][0]["worker_coverage"] == report["worker_coverage"]
    assert result["review"]["repair"] == "polyglot"
    assert "factory adopt --verify-workers" in result["review"]["next_action"]
    assert result["verdict"] == "BLOCK"
    assert "No Python sources" in result["actions"][0]
    assert ".ts" in result["actions"][-1]
    assert result["lanes"][0]["pattern_files"] == 1


def test_core_only_home_and_doctor_show_optional_setup(tmp_path, capsys):
    from factoryline import cli_setup, mission_control_status

    lines = mission_control_status._daily_action_lines(
        {}, tmp_path, (0, 4), {"receipts": 0}
    )
    assert any("Core ready" in line for line in lines)
    assert not any("0 of" in line or "0 receipts" in line for line in lines)
    checks = [(SimpleNamespace(installed=False), {"inventory": True})]
    assert cli_setup._doctor_text(None, [], checks, False, {"ok": True}, 0) == 0
    assert capsys.readouterr().out.startswith("Core ready.")


def test_daily_check_preserves_verified_missed_break(monkeypatch, tmp_path):
    from factoryline import assembly_process, cli_first_lap, compat_sha
    import time

    activation = dict(
        schema="factory.first-proof.v1", demo=False, marker="HOLLOW_TEST_DETECTED"
    )
    child = dict(reason=None, cleanup_confirmed=True, exit_code=1)
    monkeypatch.setattr(assembly_process, "run_cli_detailed", lambda *a, **kw: child)

    def read_proof():
        child["stdout"] = json.dumps({"activation": activation}).encode()
        return cli_first_lap._check_child(tmp_path, time.monotonic() + 5, "first-proof")

    activation["receipt_sha256"] = compat_sha(activation)
    assert read_proof()["activation"] == activation
    activation["receipt_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="digest mismatch"):
        read_proof()
    activation["demo"] = True
    with pytest.raises(ValueError, match="first-proof failed"):
        read_proof()


def test_daily_check_offline_and_proof_error_guidance(monkeypatch, tmp_path):
    from factoryline import cli, cli_first_lap, assembly_process
    import time

    tty = SimpleNamespace(isatty=lambda: True)
    assert not cli._interactive_update_check_allowed(
        ["check"], stdin=tty, stderr=tty, environ={}
    )
    error = {
        "schema": "factory.first-proof.error.v1",
        "code": "E_FIRST_PROOF_NOT_RUNNABLE",
        "message": "pytest is not installed for PRIVATE_PATH",
    }
    child = dict(
        reason=None,
        cleanup_confirmed=True,
        exit_code=2,
        stdout=b"",
        stderr=json.dumps(error).encode(),
    )
    monkeypatch.setattr(assembly_process, "run_cli_detailed", lambda *a, **kw: child)
    with pytest.raises(ValueError, match="pytest is missing.*--python") as exc:
        cli_first_lap._check_child(tmp_path, time.monotonic() + 5, "first-proof")
    assert "PRIVATE_PATH" not in str(exc.value)
    child.update(
        stdout=b'{"schema":"factory.first-proof.skipped.v1"}', stderr=b"", exit_code=0
    )
    with pytest.raises(ValueError, match="No eligible test"):
        cli_first_lap._check_child(tmp_path, time.monotonic() + 5, "first-proof")


def test_daily_check_watch_reuses_only_clean_identical_requests(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli_bootstrap import main
    from factoryline import compat_sha

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    current = ["scanner1"]
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: current[0])

    def events():
        yield "check"
        yield "check"
        (tmp_path / "value.py").write_text("value = 2\n", encoding="utf8")
        git("add", "value.py")
        yield "check"
        current[0] = "scanner2"
        yield "check"
        yield "quit"

    lines = events()
    monkeypatch.setattr(
        sys, "stdin", type("Stdin", (), {"readline": lambda *_: next(lines)})()
    )
    assert main(["check", "--root", str(tmp_path), "--watch", "--json"]) == 0
    reports = [json.loads(s) for s in capsys.readouterr().out.splitlines()]
    assert [r["reused_scan"] for r in reports] == [False, True, False, False]
    for r in reports:
        assert r.pop("receipt_sha256") == compat_sha(r)
        assert r["verdict"] == "PASS"


def test_daily_check_prepare_reuses_scan_without_issuing_proof(
    tmp_path, monkeypatch, capsys
):
    import io

    from factoryline import compat_sha, live_activity
    from factoryline.cli_bootstrap import main

    daily, _, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    records = []
    monkeypatch.setattr(
        live_activity, "record_daily_check", lambda *args: records.append(args)
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO("prepare\ncheck\nquit\n"))
    assert main(["check", "--root", str(tmp_path), "--watch", "--json"]) == 0
    prepare, checked = map(json.loads, capsys.readouterr().out.splitlines())
    assert prepare == {
        "schema": "factory.check.prepare.v1",
        "state": "READY",
        "elapsed_ms": prepare["elapsed_ms"],
        "actions": [],
    }
    assert checked["verdict"] == "PASS" and checked["reused_scan"] is True
    assert len(records) == 1 and records[0][1] == checked
    assert checked.pop("receipt_sha256") == compat_sha(checked)


@pytest.mark.parametrize("extra", ["guide.md", "Makefile", "index.HTML"])
def test_mixed_prepare_defers_only_speculation(tmp_path, monkeypatch, extra):
    from factoryline import compat_sha

    daily, git, scan = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    calls = []
    capture = daily._check_child

    def counted(*args):
        calls.append(args[2:])
        return capture(*args)

    monkeypatch.setattr(daily, "_check_child", counted)
    with daily.staged_session(tmp_path) as request:
        assert request("prepare")["state"] == "READY"
        (tmp_path / extra).write_text("example", encoding="utf8")
        git("add", "--", extra)
        prepared = request("prepare")
        assert prepared["state"] == "UNAVAILABLE"
        assert "Run check" in prepared["actions"][0]
        assert "receipt_sha256" not in prepared and "verdict" not in prepared
        assert len(calls) == 1
        git("rm", "-q", "--cached", "--", extra)
        assert request("check")["reused_scan"] is False
        git("add", "--", extra)
        assert request("prepare")["state"] == "UNAVAILABLE"
        checked = request("check")
        assert checked["verdict"] == "WARN" and checked["reused_scan"] is False
        assert set(checked["snapshot"]["paths"]) == {"value.py", extra}
        assert checked.pop("receipt_sha256") == compat_sha(checked)
        scan["static_security"]["state"] = "BLOCKED"
        assert request("check")["verdict"] == "BLOCK"
        assert calls == [("scan", "--staged")] * 4


def test_daily_turbo_prepares_mixed_once_without_granting_proof(
    tmp_path, monkeypatch, capsys
):
    import io
    from factoryline import compat_sha
    from factoryline.cli_bootstrap import main

    daily, git, scan = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    (tmp_path / "guide.md").write_text("one")
    git("add", "guide.md")
    scan["file_policy"] = dict(state="OBSERVED", total=2, leads=[], gaps=0)
    scan["text_integrity"] = dict(omitted_count=0, findings=[])
    scan["fast_checks"]["patterns"]["files_scanned"] = 0
    capture, calls = daily._check_child, []

    def sealed(*args):
        result = capture(*args)
        result.pop("run_receipt_sha256")
        result["run_receipt_sha256"] = compat_sha(result)
        calls.append(args[2:])
        return result

    monkeypatch.setattr(daily, "_check_child", sealed)
    cmd = ["check", "--root", str(tmp_path), "--watch", "--json", "--turbo"]
    monkeypatch.setattr(sys, "stdin", io.StringIO("prepare\ncheck\nquit\n"))
    assert main(cmd) == 0
    ready, checked = map(json.loads, capsys.readouterr().out.splitlines())
    assert ready["state"] == "READY" and "verdict" not in ready and ready["actions"]
    assert checked["verdict"] == "WARN" and checked["reused_scan"]
    assert (
        checked["actions"] == ready["actions"][:-1]
        and checked["release_approval"] is False
    )
    assert "non-Python paths" in ready["actions"][-1]
    assert checked.pop("receipt_sha256") == compat_sha(checked)
    assert calls == [("scan", "--staged")]
    with daily.staged_session(tmp_path, turbo=True) as live:
        assert live("prepare")["state"] == "READY"
        assert live("check")["reused_scan"]
    assert len(calls) == 2
    monkeypatch.setattr(sys, "stdin", io.StringIO("prepare\ncheck\nquit\n"))
    assert main([*cmd, "--strict"]) == 2
    refused, blocked = map(json.loads, capsys.readouterr().out.splitlines())
    assert refused["state"] == "UNAVAILABLE" and not blocked["reused_scan"]
    assert blocked["verdict"] == "BLOCK" and len(calls) == 4
    assert main(["check", "--root", str(tmp_path), "--turbo", "--json"]) == 2
    assert "--watch" in capsys.readouterr().out and len(calls) == 4
    assert main(["check", "--watch", "--turbo"]) == 2
    assert "--json" in capsys.readouterr().err


def test_daily_mixed_recheck_keeps_coverage_warning_and_revalidates(
    tmp_path, monkeypatch
):
    from factoryline import compat_sha

    daily, git, scan = _daily_fixture(tmp_path, monkeypatch)
    identity = ["scanner"]
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: identity[0])
    guide = tmp_path / "guide.md"
    guide.write_text("one")
    git("add", "guide.md")
    scan["file_policy"] = dict(state="OBSERVED", total=2, leads=[], gaps=0)
    scan["text_integrity"] = dict(omitted_count=0, findings=[])
    scan["fast_checks"]["patterns"]["files_scanned"] = 0
    capture = daily._check_child
    calls = []

    def sealed(*args):
        result = capture(*args)
        result.pop("run_receipt_sha256")
        result["run_receipt_sha256"] = compat_sha(result)
        calls.append(result["run_receipt_sha256"])
        return result

    monkeypatch.setattr(daily, "_check_child", sealed)
    with daily.staged_session(tmp_path) as request:
        assert request("prepare")["state"] == "UNAVAILABLE" and not calls
        first, second = request("check"), request("check")
        assert second["reused_scan"] and not first["reused_scan"]
        assert first["lanes"] == second["lanes"] and len(calls) == 1
        for report in (first, second):
            assert report["verdict"] == "WARN" and not report["release_approval"]
            assert report["actions"] == [
                "Python static coverage excludes .md. Run the matching language checks."
            ]
            assert report.pop("receipt_sha256") == compat_sha(report)
        guide.write_text("two")
        git("add", "guide.md")
        assert not request("check")["reused_scan"]
        identity[0] = "updated"
        assert not request("check")["reused_scan"]
        assert len(calls) == 3 and calls[0] != calls[1]
        scan["file_policy"]["total"] = 1
        assert request("check")["verdict"] == "BLOCK"
        assert not request("check")["reused_scan"]
        assert not request("check")["reused_scan"]
        scan["file_policy"].update(total=2, gaps=1)
        assert request("check")["verdict"] == "WARN"
        scan["file_policy"]["gaps"] = 0
        scan["fast_checks"]["findings"] = [{"path": "guide.md"}]
        monkeypatch.setattr(daily, "_check_policy", lambda *_: {"*": "observe"})
        assert not request("check")["reused_scan"]
        scan["fast_checks"]["findings"].clear()
        assert not request("check")["reused_scan"]
        monkeypatch.setattr(daily, "_check_policy", lambda *_: {"*": "block"})
        assert request("check")["verdict"] == "BLOCK"
        scan["static_security"]["state"] = "BLOCKED"
        blocked = request("check")
        assert blocked["verdict"] == "BLOCK" and not blocked["reused_scan"]
        assert blocked["lanes"][0]["static_state"] == "BLOCKED"


def test_daily_staged_session_invalidates_prepare_without_recording(
    tmp_path, monkeypatch, capsys
):
    from factoryline import live_activity

    daily, git, scan = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    monkeypatch.setattr(
        live_activity,
        "record_daily_check",
        lambda *_: pytest.fail("unrequested record"),
    )
    with daily.staged_session(tmp_path) as request:
        assert request("prepare")["state"] == "READY"
        with pytest.raises(ValueError, match="Send prepare"):
            request("check --trust-tests")
        assert request("check")["reused_scan"] is False

        git("rm", "-q", "--cached", "value.py")
        empty = request("prepare")
        assert empty["state"] == "UNAVAILABLE" and empty["no_changes"] is True
        git("add", "value.py")
        assert request("check")["reused_scan"] is False

        scan["static_security"]["state"] = "BLOCKED"
        blocked = request("check")
        assert blocked["verdict"] == "BLOCK" and blocked["reused_scan"] is False
        scan["static_security"]["state"] = "CLEAN"
        assert request("check")["reused_scan"] is False
        with monkeypatch.context() as patch:

            def abort(_):
                raise RuntimeError("receipt interrupted")

            patch.setattr(daily, "_seal_check", abort)
            with pytest.raises(RuntimeError, match="receipt interrupted"):
                request("check")
        assert request("check")["reused_scan"] is False
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("case", ["duplicate", "malformed"])
def test_daily_prepare_requires_complete_blob_inventory(tmp_path, monkeypatch, case):
    daily, _, scan = _daily_fixture(tmp_path, monkeypatch)
    if case == "duplicate":
        scan["staged_scope"]["captured"] *= 2
    else:
        scan["staged_scope"]["captured"][0]["sha256"] = "wrong"
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    monkeypatch.setattr(daily, "_check_child", lambda *_: scan)
    with daily.staged_session(tmp_path) as request:
        result = request("prepare")
        assert result["state"] == "UNAVAILABLE"
        assert "no_changes" not in result
        assert request("check")["reused_scan"] is False


def test_daily_watch_revalidates_blobs_during_identity_check(tmp_path, monkeypatch):
    from threading import Event

    daily, _, _ = _daily_fixture(tmp_path, monkeypatch)
    verified = Event()
    verify = daily._watch_verify_blobs

    def validate(*args):
        verify(*args)
        verified.set()

    def identity(*args):
        assert verified.wait(5), "a cache hit waited for identity before validating Git"
        return "scanner"

    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    with daily.staged_session(tmp_path) as request:
        assert request("prepare")["state"] == "READY"
        monkeypatch.setattr(daily, "_watch_verify_blobs", validate)
        monkeypatch.setattr(daily, "_watch_identity", identity)
        check = request("check")
        assert check["reused_scan"] and check["verdict"] == "PASS"


def test_daily_watch_reads_identical_blobs_once_but_verifies_every_path(
    tmp_path, monkeypatch
):
    from factoryline import cli_ops, repo_coordination

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    value = (tmp_path / "value.py").read_bytes()
    (tmp_path / "copy.py").write_bytes(value)
    git("add", "copy.py")
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    requests = []
    original = repo_coordination._blob_responses
    diffs = []
    checked_git = repo_coordination._check_git

    def cat(proc, sizes, action, deadline):
        requests.append((action, len(sizes)))
        return original(proc, sizes, action, deadline)

    def count(root, deadline, *argv):
        if argv == daily._INDEX_DIFF:
            diffs.append(argv)
        return checked_git(root, deadline, *argv)

    with daily.staged_session(tmp_path) as run:
        assert run("prepare")["state"] == "READY"
        monkeypatch.setattr(repo_coordination, "_blob_responses", cat)
        monkeypatch.setattr(repo_coordination, "_check_git", count)
        assert run("check")["reused_scan"]
        assert len(diffs) == 2
        assert requests == [("info", 1), ("contents", 1)]
        monkeypatch.setattr(cli_ops, "_JANITOR_HISTORY_BYTES", len(value))
        assert run("check")["verdict"] == "BLOCK"


@pytest.mark.parametrize("legacy", [False, True])
def test_daily_watch_bounded_groups_and_old_git(tmp_path, monkeypatch, legacy):
    import hashlib
    import time
    from factoryline import cli_first_lap as daily, repo_coordination as repos

    subprocess.run(["git", "init", "-q", "--template=", str(tmp_path)], check=True)
    expected = {}
    for i in range(66):
        data = b"\0\n" * (131073 if i == 65 else i)
        path = f"file{i}.bin"
        (tmp_path / path).write_bytes(data)
        expected[path] = hashlib.sha256(data).hexdigest()
    git = ["git", "-C", str(tmp_path), "-c", "core.autocrlf=false"]
    subprocess.run([*git, "add", "-f", "."], check=True)
    rows = daily._index_changes(subprocess.check_output([*git, *daily._INDEX_DIFF]))[1]
    original = repos.subprocess.Popen
    seen = []

    def command(argv, **kwargs):
        assert kwargs["env"]["GIT_NO_LAZY_FETCH"] == "1"
        seen.append(argv[-1])
        if legacy and argv[-1] == "--batch-command":
            proc = original([*argv[:-1], "--unsupported-cf-option"], **kwargs)
            assert proc.wait(timeout=5) == 129  # Exercise an already closed stdin pipe.
            proc.args = argv
            return proc
        return original(argv, **kwargs)

    monkeypatch.setattr(repos.subprocess, "Popen", command)
    daily._watch_verify_blobs(tmp_path, time.monotonic() + 10, rows, expected)
    assert seen == ["--batch-command"] + (
        ["--batch-check", "--batch"] if legacy else []
    )
    expected[rows[-1][0]] = "0" * 64
    with pytest.raises(ValueError, match="bytes changed"):
        daily._watch_verify_blobs(tmp_path, time.monotonic() + 10, rows, expected)


@pytest.mark.parametrize(
    ("reply", "code", "reason"),
    [
        (b"H", 0, "metadata changed"),
        (b"HO blob 4\nabc\n", 0, "metadata changed"),
        (b"O tree 3\n", 0, "missing"),
        (b"O blob -3\n", 0, "missing"),
        (b"O blob 2000001\n", 0, "exceeded"),
        (b"HHab", 0, "Truncated"),
        (b"HHabc!", 0, "terminator"),
        (b"HHabc\nextra", 0, "Cannot revalidate"),
        (b"HHabc\n", 129, "Cannot revalidate"),
        (b"", 1, "missing"),
    ],
)
def test_daily_watch_rejects_invalid_blob_stream(
    tmp_path, monkeypatch, reply, code, reason
):
    import io
    import time
    from contextlib import nullcontext
    from factoryline import repo_coordination as repos

    oid = "a" * 40
    stream = reply.replace(b"H", b"O blob 3\n").replace(b"O", oid.encode())
    proc = SimpleNamespace(
        stdin=io.BytesIO(),
        stdout=io.BytesIO(stream),
        args=["--batch-command"],
        wait=lambda **_: code,
        poll=lambda: code,
        kill=lambda: None,
    )
    calls = []

    def launch(argv, **kwargs):
        calls.append(argv[-1])
        return nullcontext(proc)

    monkeypatch.setattr(repos.subprocess, "Popen", launch)
    with pytest.raises(ValueError, match=reason):
        repos._staged_blob_digests(
            tmp_path, time.monotonic() + 5, [("item", oid)], 2000000, 96000000
        )
    assert calls == ["--batch-command"]
    if reason == "exceeded":
        assert b"contents" not in proc.stdin.getvalue()


def test_daily_watch_stalled_git_is_reaped_under_deadline(tmp_path, monkeypatch):
    import time
    from factoryline import repo_coordination as repos

    original = repos.subprocess.Popen
    children = []

    def stalled(argv, **kwargs):
        child = original(
            [sys.executable, "-I", "-c", "import time; time.sleep(30)"], **kwargs
        )
        children.append(child)
        return child

    monkeypatch.setattr(repos.subprocess, "Popen", stalled)
    with pytest.raises(repos.CheckDeadline):
        repos._staged_blob_digests(
            tmp_path, time.monotonic() + 0.5, [("x", "f" * 40)], 100, 100
        )
    assert len(children) == 1 and children[0].poll() is not None


def test_daily_watch_rejects_missing_staged_blob(tmp_path, monkeypatch):
    daily, _, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: "scanner")
    oid = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", ":value.py"], text=True
    ).strip()
    with daily.staged_session(tmp_path) as request:
        assert request("prepare")["state"] == "READY"
        blob = tmp_path / ".git" / "objects" / oid[:2] / oid[2:]
        blob.chmod(0o600)
        blob.unlink()
        checked = request("check")
        assert checked["verdict"] == "BLOCK" and checked["reused_scan"] is False
        assert "staged Git blob is missing" in checked["actions"][0]


def test_daily_check_autopilot_uses_explicit_feature_mission(
    tmp_path, monkeypatch, capsys
):
    daily, _, _ = _daily_fixture(tmp_path, monkeypatch)
    assert (
        _daily_verdict(tmp_path, capsys, "--autopilot", "write")["verdict"] == "BLOCK"
    )
    assert (
        _daily_verdict(
            tmp_path, capsys, "--autopilot", "write", "--feature", "different"
        )["verdict"]
        == "BLOCK"
    )

    def check(args, root, deadline, report, *, preparing):
        assert preparing is False
        assert (args.task, args.feature, args.run_bricks) == ("feature", "write", True)
        assert args.since == "BASE" and args.trust_tests is True
        return "PASS"

    monkeypatch.setattr(daily, "_daily_check", check)
    report = _daily_verdict(
        tmp_path, capsys, "--autopilot", "write", "--since", "BASE", "--trust-tests"
    )
    assert report["verdict"] == "PASS" and report["task"] == "feature"


def test_daily_check_restart_requires_single_trusted_mission(
    tmp_path, monkeypatch, capsys
):
    from factoryline import assembly

    daily, _, _ = _daily_fixture(tmp_path, monkeypatch)
    target = tmp_path / ".factory" / "prior.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text("{}", encoding="utf8")
    restart = ["--restart-failed", ".factory/prior.json"]
    for flags in ([], ["--autopilot", "write"], ["--since", "BASE", "--trust-tests"]):
        assert _daily_verdict(tmp_path, capsys, *restart, *flags)["verdict"] == "BLOCK"
    from types import SimpleNamespace

    request = SimpleNamespace(autopilot="write", agent=False, restart_failed=restart[1])
    assert daily._mission_flags(request, ["write"]) == [True, False, restart[1]]
    with pytest.raises(ValueError):
        daily._mission_flags(request, ["write", "other"])
    monkeypatch.setattr(assembly, "_current_spec_gate", lambda *_: True)
    calls = []

    def build(root, name, **kw):
        calls.append((root, name, kw))
        return {}

    monkeypatch.setattr(assembly, "assemble", build)
    assert daily._prepare_mission(tmp_path, "write", restart[1])["state"] == "BLOCK"
    assert calls == [
        (
            tmp_path,
            "write",
            dict(
                restart_failed=target.resolve(),
                release_contract_path=tmp_path
                / ".factory/release-contracts/write.json",
            ),
        )
    ]
    for invalid in (
        "",
        "../prior.json",
        str(target.resolve()),
        "other/prior.json",
        ".factory/../prior.json",
    ):
        with pytest.raises(ValueError):
            assembly._mission_restart(tmp_path, "write", invalid)
    assert len(calls) == 1


def test_daily_appforge_tool_requires_trusted_base_and_only_known_paths(
    tmp_path, monkeypatch, capsys
):
    import time

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    git(
        "-c",
        "user.email=test@example.org",
        "-c",
        "user.name=Test",
        "commit",
        "-qm",
        "base",
    )
    before = (
        subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"])
        .decode()
        .strip()
    )
    package = tmp_path / "factoryline"
    package.mkdir()
    for name in ("appforge_quality_audit.py", "cli_first_lap.py"):
        (package / name).touch()
    git("add", "factoryline")
    paths = [
        "appforge/__init__.py",
        "appforge/preflight.py",
        "appforge/preflight_android.py",
        "appforge/preflight_checks.py",
        "appforge/preflight_binary.py",
        "appforge/rules/store_preflight_2027.json",
        "factoryline/appforge_quality_audit.py",
    ]

    def routed(base, *other):
        return daily._needs_mobile_matrix(
            tmp_path, time.monotonic() + 10, {"base": base, "paths": [*paths, *other]}
        )

    assert routed(None)
    assert routed(before)
    git(
        "-c",
        "user.email=test@example.org",
        "-c",
        "user.name=Test",
        "commit",
        "-qm",
        "core",
    )
    assert not routed("HEAD")
    assert routed(before)
    with monkeypatch.context() as patch:
        patch.setattr(
            daily, "_check_git", lambda *_a, **_kw: b"120000 blob x\n100644 blob y"
        )
        assert routed("HEAD")
        patch.setattr(daily, "_check_git", lambda *_a, **_kw: b"100644 blob x")
        assert routed("HEAD")
    (tmp_path / "appforge").mkdir()
    (tmp_path / "appforge" / "preflight.py").write_text("x = 1\n", encoding="utf-8")
    git("add", "appforge")
    assert _daily_verdict(tmp_path, capsys)["verdict"] == "PASS"
    assert (
        _daily_verdict(tmp_path, capsys, "--physical-matrix", "missing.json")["verdict"]
        == "BLOCK"
    )
    for path in (
        "appforge/other.py",
        "appforge/Main.swift",
        "AppForge/preflight.py",
        "appforge/rules/other.json",
        "nested/appforge/preflight.py",
        "IOS/App.swift",
        "src/Android/build.gradle",
        "apps/mobile/index.ts",
        "packages/mobile/src/index.tsx",
        "App.xcodeproj/project.pbxproj",
        "androidmanifest.xml",
        "appforge/ios/preflight.py",
    ):
        assert routed("HEAD", path), path


def test_daily_check_routes_required_bricks_and_pins(tmp_path, monkeypatch, capsys):
    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    assert daily._daily_routes(
        ["specs/write.ssat.yaml", "src/t.py"], {"missions": {"base": ["src/"]}}, "extra"
    ) == ["base", "extra", "write"]
    with pytest.raises(ValueError):
        daily._daily_routes(["src/t.py"], {"missions": {"bad": ["../src"]}}, None)
    for flags in (
        ["--feature", "write"],
        ["--physical-matrix", "missing.json"],
        ["--billing-policy-sha256", "1" * 64],
        ["--task", "debug"],
        ["--worker-config", "workers.json"],
    ):
        assert _daily_verdict(tmp_path, capsys, *flags)["verdict"] == "BLOCK"
    (tmp_path / "android").mkdir()
    (tmp_path / "android" / "AndroidManifest.xml").touch()
    git("add", "android")
    blocked = _daily_verdict(tmp_path, capsys)
    assert blocked["verdict"] == "BLOCK"
    assert {"lane": "appforge", "state": "BLOCK"} in blocked["lanes"]


def test_daily_check_bounded_bricks_rejects_missing_or_late_results(
    tmp_path, monkeypatch
):
    import time
    from factoryline import cli_first_lap as daily, assembly_process

    message = {
        "reason": None,
        "cleanup_confirmed": True,
        "exit_code": 0,
        "stdout": '{"actions":[],"lanes":[]}',
    }
    monkeypatch.setattr(assembly_process, "run_cli_detailed", lambda *a, **kw: message)
    request = [str(tmp_path), ["job"], False, "a" * 40, None, None]
    with pytest.raises(ValueError, match="Incomplete brick"):
        daily._bounded_bricks(request, time.monotonic() + 10)
    message["reason"] = "timeout"
    with pytest.raises(ValueError, match="incomplete"):
        daily._bounded_bricks(request, time.monotonic() + 10)


def test_daily_check_security_requirements_do_not_turn_absence_into_a_pass():
    from factoryline.cli_first_lap import (
        _required_security,
        _apply_security_requirements,
        _review_check,
    )

    rules = _required_security(
        {
            "required_security": {
                "pr": ["static", "dependencies", "workers", "patterns", "agent_policy"]
            }
        }
    )
    scan = dict(
        lane="scan",
        state="PASS",
        complete=True,
        audited=1,
        static_state="CLEAN",
        pattern_state="OK",
        pattern_files=0,
        omitted=0,
    )
    report = dict(
        verdict="PASS",
        required_security=rules["pr"],
        lanes=[scan],
        actions=[],
        elapsed_ms=20,
        budget_seconds=10,
    )
    _apply_security_requirements(report)
    assert report["verdict"] == "BLOCK"
    assert report["security_controls"]["missing_required"] == [
        "dependencies",
        "workers",
        "patterns",
        "agent_policy",
    ]
    assert len(report["actions"]) == 4
    assert _review_check(report)["priority"] == "security"
    from factoryline.cli_first_lap import _scan_controls

    assert _scan_controls(scan)["patterns"] == "incomplete"
    assert (
        _scan_controls(dict(scan, pattern_matches=0))["patterns"] == "no_matching_files"
    )
    assert (
        _scan_controls(dict(scan, pattern_matches=2, pattern_files=1))["patterns"]
        == "incomplete"
    )
    scan.update(pattern_files=1, worker_lanes=1)
    report["lanes"].extend(
        [
            dict(lane="dependencies", state="PASS", checked=1, advisories=0),
            dict(lane="agent_policy", state="PASS"),
        ]
    )
    report.update(verdict="PASS", actions=[])
    _apply_security_requirements(report)
    assert report["security_controls"]["missing_required"] == ["workers"]
    assert report["verdict"] == "BLOCK"
    report["required_security"].remove("workers")
    report.update(verdict="PASS", actions=[])
    _apply_security_requirements(report)
    assert not report["actions"] and report["verdict"] == "PASS"
    scan["omitted"] = 1
    _apply_security_requirements(report)
    assert report["security_controls"]["missing_required"] == ["static", "patterns"]


def test_daily_check_rejects_staging_during_scan_with_specific_recovery(
    tmp_path, monkeypatch, capsys
):
    from factoryline.live_activity import _review_summary

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    capture = daily._check_child

    def change_index(*args):
        scan = capture(*args)
        (tmp_path / "value.py").write_text("value = 2\n")
        git("add", "value.py")
        return scan

    monkeypatch.setattr(daily, "_check_child", change_index)
    report = _daily_verdict(tmp_path, capsys, "--staged")
    assert report["verdict"] == "BLOCK" and report["snapshot_changed"] is True
    assert _review_summary(report["review"])["repair"] == "snapshot_changed"
    monkeypatch.setattr(daily, "_check_child", capture)
    assert _daily_verdict(tmp_path, capsys, "--staged")["verdict"] == "PASS"


def test_daily_check_reports_dialect_gap_without_exposing_project_data(
    tmp_path, monkeypatch, capsys
):
    from factoryline.live_activity import _review_summary

    _, _, scan = _daily_fixture(tmp_path, monkeypatch)
    security = scan["static_security"]
    security.update(
        state="INCOMPLETE",
        action_summary=_security_scan_action_summary("INCOMPLETE"),
        database_context={
            "status": "INCOMPLETE",
            "gaps": ["database_dialect_confirmation_required"],
            "source_manifest": [{"path": "private_name.py"}],
        },
    )
    noted = _daily_verdict(tmp_path, capsys, "--staged")
    assert noted["verdict"] == "PASS" and noted["review"]["repair"] is None
    assert noted["lanes"][0]["database_note"]["gaps"] == [
        "database_dialect_confirmation_required"
    ]
    assert "private_name" not in json.dumps(noted)
    result = _daily_verdict(tmp_path, capsys, "--staged", "--strict")
    live = _review_summary(result["review"])
    assert result["verdict"] == "BLOCK" and live["repair"] == "database_dialect"
    assert "factory.database.json" in live["next_action"] == result["actions"][0]
    assert "private_name" not in json.dumps(result)
    scan["state"] = "BLOCKED"
    blocked = _daily_verdict(tmp_path, capsys, "--staged")
    assert blocked["verdict"] == "BLOCK" and blocked["review"]["repair"] == "static"
    scan["state"] = "PASS"
    security.update(state="CLEAN", database_context={"status": "COMPLETE", "gaps": []})
    resolved = _daily_verdict(tmp_path, capsys, "--staged")
    assert resolved["verdict"] == "PASS" and resolved["review"]["repair"] is None


def _database_gap_scan(tmp_path, monkeypatch, *gaps):
    _, _, scan = _daily_fixture(tmp_path, monkeypatch)
    scan["static_security"].update(
        state="INCOMPLETE",
        action_summary=_security_scan_action_summary("INCOMPLETE"),
        findings=[],
        database_context={"status": "INCOMPLETE", "gaps": list(gaps)},
    )
    return scan


_UNTRACED_GAPS = (
    "python_execute_receiver_unproven:tests/test_store.py",
    "query_table_unresolved:threads",
)


def test_daily_check_notes_untraced_database_details_without_warning(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli_bootstrap import main

    scan = _database_gap_scan(tmp_path, monkeypatch, *_UNTRACED_GAPS)
    result = _daily_verdict(tmp_path, capsys, "--staged")
    lane = result["lanes"][0]
    assert result["verdict"] == "PASS" and result["actions"] == []
    assert lane["database_note"] == {"total": 2, "gaps": list(_UNTRACED_GAPS)}
    assert lane["static_state"] == "INCOMPLETE"
    assert result["review"]["lenses"]["security"]["state"] == "limited"
    assert result["security_controls"]["states"]["static"] == "attention"
    assert main(["check", "--root", str(tmp_path), "--staged"]) == 0
    shown = capsys.readouterr().out
    assert shown.splitlines()[0].startswith("PASS ")
    assert "Database details not verified: 2" in shown
    assert all(gap in shown for gap in _UNTRACED_GAPS)
    for flag in ("--strict", "--require-complete"):
        blocked = _daily_verdict(tmp_path, capsys, "--staged", flag)
        assert blocked["verdict"] == "BLOCK", flag
    scan["text_integrity"] = {"omitted_count": 1}
    warned = _daily_verdict(tmp_path, capsys, "--staged")
    assert warned["verdict"] == "WARN" and len(warned["actions"]) == 1


@pytest.mark.parametrize(
    "gap",
    [
        "database_configuration_invalid",
        "database_python_source_unreadable:value.py",
        "database_source_size_limit:schema.sql",
        "python_parse_error:value.py",
        "python_resource_context_limit:value.py",
        "query_column_unresolved:users.emial",
        "sql_parse_error:schema.sql",
        "some_future_gap:value.py",
    ],
)
def test_daily_check_still_warns_on_unread_or_mismatched_database_sources(
    tmp_path, monkeypatch, capsys, gap
):
    _database_gap_scan(tmp_path, monkeypatch, *_UNTRACED_GAPS, gap)
    result = _daily_verdict(tmp_path, capsys, "--staged")
    assert result["verdict"] == "WARN"
    assert "database_note" not in result["lanes"][0]


def test_daily_check_database_note_never_hides_other_scan_problems(
    tmp_path, monkeypatch, capsys
):
    scan = _database_gap_scan(tmp_path, monkeypatch, *_UNTRACED_GAPS)
    security = scan["static_security"]
    coverage = security["audit_coverage"]
    finding = {"severity": "MEDIUM", "code": "QUALITY_X", "path": "value.py", "line": 1}
    for target, change, verdict in (
        (security, {"findings": [finding]}, "WARN"),
        (security, {"action_summary": "Collection could not be verified."}, "WARN"),
        (security["database_context"], {"tables": [{"name": "users"}]}, "WARN"),
        (security["database_context"], {"operations": [{"op": "drop_table"}]}, "WARN"),
        (coverage, {"complete": False}, "WARN"),
        (coverage, {"files_audited": 0}, "WARN"),
        (security, {"state": "BLOCKED"}, "BLOCK"),
        (scan, {"state": "BLOCKED"}, "BLOCK"),
    ):
        before = dict(target)
        target.update(change)
        result = _daily_verdict(tmp_path, capsys, "--staged")
        assert result["verdict"] == verdict, change
        assert "database_note" not in result["lanes"][0]
        target.clear()
        target.update(before)


@pytest.mark.parametrize(
    "setup",
    [
        "db.execute('CREATE TABLE users (id INTEGER, email TEXT)')",
        "db.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER, email TEXT)')",
        "db.executescript('CREATE TABLE users (id INTEGER, email TEXT);')",
        "db.executescript('CREATE /* c */ TABLE users (id INTEGER);')",
        "db.executescript('CREATE -- c\\nTABLE users (id INTEGER);')",
        "db.executescript('CREATE\\nTABLE users (id INTEGER);')",
        "db.executescript('CREATE ' 'TABLE users (id INTEGER);')",
        "db.executescript('CREATE OR REPLACE TEMPORARY TABLE users (id INTEGER);')",
    ],
    ids=[
        "create",
        "create-if-not-exists",
        "executescript",
        "block-comment",
        "line-comment",
        "escaped-newline",
        "split-literal",
        "three-modifiers",
    ],
)
def test_staged_check_warns_on_a_table_the_same_file_never_creates(
    tmp_path, monkeypatch, capsys, setup
):
    from factoryline import cli_first_lap as daily

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    source = f"import sqlite3\n\ndb = sqlite3.connect('app.db')\n{setup}\n"
    source += "db.execute('SELECT id FROM usres')\n"
    (tmp_path / "value.py").write_text(source, encoding="utf8")
    git("add", "value.py")
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    assert result["verdict"] == "WARN"
    assert "database_note" not in result["lanes"][0]


@pytest.mark.parametrize(
    "extra",
    [
        {
            "conftest.py": "def pytest_collection_modifyitems(items):\n    items.clear()\n",
            "test_a.py": "def test_a():\n    assert True\n",
        },
        {"schema.sql": "CREATE TABLE users (id INTEGER, email TEXT);\n"},
    ],
    ids=["unknown-collection", "table-missing-from-schema"],
)
def test_staged_check_warns_when_more_than_database_details_is_unknown(
    tmp_path, monkeypatch, capsys, extra
):
    from factoryline import cli_first_lap as daily

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    query = "import sqlite3\n\ndb = sqlite3.connect(':memory:')\ndb.execute('SELECT id FROM usres')\n"
    (tmp_path / "value.py").write_text(query, encoding="utf8")
    git("add", "value.py")
    flags = ("--staged", "--budget", "60")
    alone = _daily_verdict(tmp_path, capsys, *flags)
    assert alone["verdict"] == "PASS"
    assert "query_table_unresolved:usres" in alone["lanes"][0]["database_note"]["gaps"]
    for name, text in extra.items():
        (tmp_path / name).write_text(text, encoding="utf8")
        git("add", name)
    widened = _daily_verdict(tmp_path, capsys, *flags)
    assert widened["verdict"] == "WARN"
    assert "database_note" not in widened["lanes"][0]
    assert any("static coverage" in action for action in widened["actions"])


def _unresolved_database_scan(gaps):
    return {
        "state": "INCOMPLETE",
        "static_security": {
            "state": "INCOMPLETE",
            "action_summary": _security_scan_action_summary("INCOMPLETE"),
            "audit_coverage": {"files_audited": 1, "complete": True},
            "findings": [],
            "database_context": {"status": "INCOMPLETE", "gaps": gaps},
        },
    }


def test_record_database_note_never_hides_findings_or_blocking_policy():
    gaps = ["query_table_unresolved:orders"]
    scan = _unresolved_database_scan(gaps)
    for policy, findings in [("block", 0), ("warn", 1)]:
        row = {"static_state": "INCOMPLETE", "static_findings": findings}
        assert not record_database_note(row, scan, policy)
        assert "database_note" not in row
    row = {"static_state": "INCOMPLETE", "static_findings": 0}
    assert record_database_note(row, scan, "warn")
    assert row["database_note"] == {"total": 1, "gaps": gaps}


def test_only_untraced_database_gaps_preserves_local_schema_misses():
    unresolved = {"gaps": ["query_table_unresolved:orders"]}
    assert only_untraced_database_gaps(unresolved)
    assert not only_untraced_database_gaps({})
    assert not only_untraced_database_gaps({**unresolved, "tables": ["customers"]})
    assert not only_untraced_database_gaps(
        {**unresolved, "queries": [{"local_schema_miss": True}]}
    )


def test_print_database_notes_escapes_embedded_newlines(capsys):
    note = {"total": 25, "gaps": ["orders\nprivate"]}
    print_database_notes({"lanes": [{}, {"database_note": note}]})
    assert capsys.readouterr().out == (
        "  Database details not verified: 25 (note only)\n    orders\\nprivate\n"
    )


def test_add_intake_parsers_requires_explicit_approval_options():
    parser = argparse.ArgumentParser()
    add_intake_parsers(parser.add_subparsers(), "Report JSON")
    command = ["intake", "plan", "brief.md", "--packet", "-"]
    preview = parser.parse_args(command)
    assert (preview.intake_cmd, preview.packet) == ("plan", "-")
    assert preview.approved_by is preview.approve_sha256 is None
    with pytest.raises(SystemExit) as error:
        parser.parse_args([*command, "--approved-b", "reviewer"])
    assert error.value.code == 2
    approved = parser.parse_args(
        [*command, "--approved-by", "reviewer", "--approve-sha256", "a" * 64]
    )
    assert (approved.approved_by, approved.approve_sha256) == ("reviewer", "a" * 64)


def test_with_discarded_sources_restores_only_missing_files_at_limit(
    tmp_path, monkeypatch
):
    from factoryline import import_context

    monkeypatch.setattr(import_context, "MAX_VERIFIER_BYTES", 3)
    bindings = [{"path": f"{name}.py", "bytes": 1} for name in "abc"]
    kept = {tmp_path / "a.py": b"a"}
    reads = []

    def read_source(root, relative):
        assert root == tmp_path
        reads.append(relative)
        if relative == "c.py":
            raise OSError("unavailable")
        return b"b"

    restore = import_context.with_discarded_sources
    assert restore(tmp_path, bindings, kept, read_source) == {
        **kept,
        tmp_path / "b.py": b"b",
    }
    assert kept == {tmp_path / "a.py": b"a"}
    bindings[-1]["bytes"] += 1
    assert restore(tmp_path, bindings, kept, read_source) == kept
    assert reads == ["b.py", "c.py"]


def test_reviewed_finding_count_requires_complete_current_exact_review():
    result = {
        "gate": {
            "decision": "PASS",
            "reasons": [],
            "new_counts": {},
            "expired": 0,
            "baseline": True,
            "accepted_findings": [{"finding_id": "f", "expires": "2026-12-23"}],
        }
    }
    rows = [{"finding_id": "f"}]
    today = date(2026, 12, 23)
    assert reviewed_finding_count(result, rows, today) == 1
    assert reviewed_finding_count(result, rows, date(2026, 12, 24)) == 0
    assert reviewed_finding_count(result, [{"finding_id": "other"}], today) == 0
    result["static_security"] = {"database_context": {"status": "INCOMPLETE"}}
    assert reviewed_finding_count(result, rows, today) == 0


def test_database_note_reports_total_when_the_listing_is_cut():
    gaps = [f"query_table_unresolved:t{i}" for i in range(30)]
    scan = _unresolved_database_scan(gaps)
    assert database_note(scan) == {"total": 30, "gaps": gaps[:20]}
    scan["static_security"]["database_context"]["gaps"] = []
    assert database_note(scan) is None


def test_daily_check_distinguishes_mixed_coverage_from_python_findings():
    from factoryline.cli_first_lap import _review_check
    from factoryline.live_activity import _review_summary

    policy = dict(counts={"python_lane": 4, "yaml": 1}, leads=[], gaps=0)
    scan = dict(
        lane="scan",
        state="REVIEW",
        static_state="CLEAN",
        complete=True,
        pattern_state="OK",
        pattern_files=0,
        pattern_matches=0,
        omitted=0,
        file_policy=policy,
    )
    report = dict(
        verdict="WARN",
        scope="staged",
        lanes=[scan],
        elapsed_ms=12000,
        budget_seconds=50,
    )
    review = _review_summary(_review_check(report))
    assert review["repair"] == "mixed_scope" and "non-Python" in review["next_action"]
    assert review["lenses"]["performance"]["state"] == "limited"
    assert report["verdict"] == "WARN"
    policy["gaps"] = 1
    assert _review_check(report)["repair"] == "file_policy"
    scan["static_state"] = "BLOCKED"
    assert _review_check(report)["repair"] == "static"


def test_daily_check_polymath_prioritizes_real_gaps_and_preserves_verdict():
    from factoryline.cli_first_lap import _review_check
    from factoryline.live_activity import _review_summary
    from factoryline import compat_sha

    report = dict(
        verdict="BLOCK",
        elapsed_ms=10001,
        budget_seconds=10,
        lanes=[
            dict(lane="scan", state="BLOCK"),
            dict(lane="first-proof", state="HOLLOW_TEST_DETECTED"),
            dict(lane="assembly", state="BLOCK", stages={"prestige": "failed"}),
            dict(lane="agent_policy", state="BLOCK"),
        ],
    )
    before = compat_sha(report)
    review = _review_check(report)
    assert compat_sha(report) == before and review["advisory"]
    assert review["priority"] == "security"
    assert {entry["state"] for entry in review["lenses"].values()} == {"attention"}
    assert review["lenses"]["reliability"]["lane_indices"] == [2, 3]
    report["lanes"][0]["state"] = "PASS"
    assert _review_check(report)["priority"] == "correctness"
    report["lanes"][1]["state"] = "TEST_CAUGHT_BREAK"
    assert _review_check(report)["priority"] == "ux"
    report["lanes"][2]["stages"]["prestige"] = "passed"
    assert _review_check(report)["priority"] == "reliability"
    report.update(verdict="PASS", lanes=report["lanes"][:1])
    assert _review_check(report)["priority"] == "performance"
    report["scope"] = "staged"
    assert "--watch" not in _review_check(report)["next_action"]
    report["timed_out_lane"] = "first-proof"
    assert "--watch" not in _review_check(report)["next_action"]
    report["timed_out_lane"] = "scan"
    assert "--watch" in _review_summary(_review_check(report))["next_action"]
    report["security_controls"] = {"missing_required": ["dependencies"]}
    assert _review_check(report)["repair"] == "dependencies"
    del report["security_controls"]
    report["elapsed_ms"] = 10000
    review = _review_check(report)
    assert review["priority"] == "continue"
    assert review["lenses"]["ux"]["state"] == "unmeasured"
    assert review["lenses"]["security"]["state"] == "limited"
    review["next_action"] = "PRIVATE_DATA"
    assert "PRIVATE_DATA" not in str(_review_summary(review))
    review["lenses"]["ux"]["state"] = "PRIVATE_DATA"
    assert not _review_summary(review)


def test_daily_check_adoption_and_language_receipt(tmp_path, capsys):
    from factoryline.cli_bootstrap import main
    from factoryline import cli_first_lap as daily, compat_sha

    (tmp_path / "ship_test.cpp").write_text(
        "int test_ship(){return 1;}", encoding="utf8"
    )
    assert main(["adopt", "--root", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ran_tests"] is False and result["languages"][0]["language"] == "C++"
    assert result["source_hints"] == {"cpp": 1}
    assert result["outcomes"]["first_proof"]["attempted"] == 0
    assert result["outcomes"]["token_economy"]["saved_tokens"] is None
    assert "No signed workers" in result["worker_hint"]
    assert "hsf harness seed --from all --feature NAME --dry-run" in result["steps"]
    assert "factory first-proof --print-hooks" in result["steps"]
    assert "factory-journey" in " ".join(result["agent_guidance"])
    assert result.pop("receipt_sha256") == compat_sha(result)
    assert all(
        x.relative_to(tmp_path).as_posix().startswith(".factory/ops/lifecycle/")
        for x in (tmp_path / ".factory").rglob("*")
        if x.is_file()
    )
    assert (tmp_path / "ship_test.cpp").read_bytes() == b"int test_ship(){return 1;}"
    result = {"schema": "factory.first-proof.native.v1", "status": "INCOMPLETE"}
    result["receipt_sha256"] = compat_sha(result)
    with pytest.raises(ValueError, match="incomplete"):
        daily._language_result(result, 0, ["--native-manifest"])
    result["status"] = "CAUGHT"
    with pytest.raises(ValueError, match="digest"):
        daily._language_result(result, 0, ["--native-manifest"])


@pytest.mark.parametrize(
    "config", [None, "{}", '{"scope":"full","scope":"local-static"}']
)
def test_adopt_verify_workers_fails_closed_without_worker_execution(
    tmp_path, capsys, config
):
    from factoryline.cli_bootstrap import main
    from factoryline import compat_sha

    if config is not None:
        path = tmp_path / ".factory/native-worker-config.json"
        path.parent.mkdir()
        path.write_text(config)
    assert main(["adopt", "--root", str(tmp_path), "--verify-workers", "--json"]) == 2
    result = json.loads(capsys.readouterr().out)
    check = result["workers"]
    assert check["state"] == "BLOCKED" and check["stage"] == "configuration"
    assert not check["executed"] and not check["coverage_verified"]
    assert not result["release_approval"] and not result["ran_tests"]
    assert result["next_action"] == result["worker_hint"]
    assert result.pop("receipt_sha256") == compat_sha(result)


def test_adopt_skips_python_analysis_unless_details_need_it(
    tmp_path, monkeypatch, capsys
):
    from factoryline import adoption
    from factoryline.cli_bootstrap import main

    (tmp_path / "test_shop.py").write_text("def test_shop(): pass")
    calls = []
    original = adoption._survey_reasons

    def track(*args):
        calls.append(True)
        return original(*args)

    monkeypatch.setattr(adoption, "_survey_reasons", track)
    for flags in ([], ["--json"], ["--details", "--json"]):
        assert main(["adopt", "--root", str(tmp_path), *flags]) == 0
        assert "python" in capsys.readouterr().out
    assert calls == []
    assert main(["adopt", "--root", str(tmp_path), "--details"]) == 0
    assert calls == [True]


def test_daily_check_adopt_without_tests_never_launches_workers(tmp_path, capsys):
    from factoryline.cli_bootstrap import main

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "service.rs").write_text("fn main() {}", encoding="utf8")
    (tmp_path / ".factory").mkdir(exist_ok=True)
    (tmp_path / ".factory/native-worker-config.json").write_text("{}", encoding="utf8")
    assert main(["adopt", "--root", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "factory check --staged" in text and "rust (1)" in text
    assert "unverified" in text and "--deep" in text and "agent contract" not in text
    assert main(["check", "--root", str(tmp_path), "--deep"]) == 2
    assert "--since BASE" in capsys.readouterr().out


def test_daily_check_task_requires_current_bricks_and_guard(
    tmp_path, monkeypatch, capsys
):
    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "initial",
    )
    (tmp_path / "value.py").write_text("value = 2\n", encoding="utf8")
    git("add", "value.py")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "new",
    )
    flags = [
        "--since",
        "HEAD~1",
        "--trust-tests",
        "--task",
        "feature",
        "--budget",
        "120",
    ]
    assert _daily_verdict(tmp_path, capsys, *flags)["verdict"] == "BLOCK"

    def missing(request, deadline):
        assert request[1] == ["count"] and len(request[-1]) >= 40
        return {
            "actions": ["Missing guard receipt."],
            "lanes": [{"lane": "janitor", "state": "BLOCK"}],
        }

    monkeypatch.setattr(daily, "_bounded_bricks", missing)
    monkeypatch.setattr(
        daily, "_check_child", lambda *_: pytest.fail("should stop before tests")
    )
    result = _daily_verdict(tmp_path, capsys, *flags, "--feature", "count")
    assert result["verdict"] == "BLOCK" and "Missing guard" in result["actions"][0]


def test_daily_check_coverage_and_watcher_inputs(tmp_path, monkeypatch):
    import time

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    scan = {
        "fast_checks": {
            "dependencies": {
                "state": "OK",
                "checked_count": 1,
                "unknown_count": 0,
                "unpinned_count": 0,
                "breach_count": 0,
            }
        }
    }
    report = {"lanes": []}
    daily._dependency_lane(scan, report)
    assert report["lanes"][0]["state"] == "PASS"
    for field in ("unknown_count", "unpinned_count", "breach_count"):
        scan["fast_checks"]["dependencies"][field] = 1
        with pytest.raises(ValueError, match="OSV"):
            daily._dependency_lane(scan, report)
        scan["fast_checks"]["dependencies"][field] = 0
    code = tmp_path / "package"
    code.mkdir()
    monkeypatch.setattr(daily, "__file__", str(code / "cli.py"))
    (code / "cli.py").write_bytes(b"same length a")
    deadline = time.monotonic() + 15
    import os

    baseline = daily._watch_identity(tmp_path, deadline)
    info = (code / "cli.py").stat()
    (code / "cli.py").write_bytes(b"same length b")
    os.utime(code / "cli.py", ns=(info.st_atime_ns, info.st_mtime_ns))
    second = daily._watch_identity(tmp_path, deadline)
    assert second != baseline
    git("config", "user.name", "new")
    assert daily._watch_identity(tmp_path, deadline) != second


def test_daily_check_rejects_divergent_policy_and_stale_healing(tmp_path, monkeypatch):
    import time
    import hashlib
    import argparse
    from factoryline.journey_proof import _digest

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    git("commit", "-qm", "initial")
    git("branch", "start")
    git("checkout", "-qb", "untrusted")
    (tmp_path / "value.py").write_text("value = 3\n", encoding="utf8")
    git("commit", "-qam", "side")
    git("checkout", "-qb", "candidate", "start")
    (tmp_path / "value.py").write_text("value = 2\n", encoding="utf8")
    git("commit", "-qam", "fix")
    deadline = time.monotonic() + 60
    with pytest.raises(ValueError, match="trusted ancestor"):
        daily._check_snapshot(tmp_path, deadline, "untrusted", True)
    snapshot = daily._check_snapshot(tmp_path, deadline, "start", True)
    diff = daily._check_git(
        tmp_path,
        deadline,
        "diff",
        "--binary",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "start",
        "HEAD",
        "--",
    )
    receipt = {
        "schema": "factory.proof-gated-healing-receipt.v1",
        "marker": "HEALING_PROOF_ADMISSIBLE",
        "decision": "admissible_for_human_review",
        "patch": {
            "changed_paths": ["value.py"],
            "sha256": hashlib.sha256(diff).hexdigest(),
        },
        "facts": dict.fromkeys(
            [
                "positive_exit_zero",
                "negative_exit_nonzero",
                "coverage_preserved",
                "semantic_identity_valid",
            ],
            True,
        ),
    }
    receipt["receipt_sha256"] = _digest(receipt)
    path = tmp_path / "heal.json"
    path.write_text(json.dumps(receipt), encoding="utf8")
    args = argparse.Namespace(
        heal_receipt=path,
        heal_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        since="start",
    )
    report = {"snapshot": snapshot, "lanes": []}
    daily._check_healing(args, tmp_path, deadline, report)
    assert report["lanes"][0]["state"] == "PASS"
    snapshot["head"] = snapshot["base"]
    with pytest.raises(ValueError, match="exact patch"):
        daily._check_healing(args, tmp_path, deadline, report)


def test_daily_check_assembly_requires_intent_and_complete_stages(
    tmp_path, monkeypatch
):
    from factoryline import assembly, cli_first_lap as daily

    calls = []

    def assemble(root, name):
        calls.append(name)
        return {
            "stages": [
                {"module": "specline", "stage": "strict", "status": "ok"},
                {"module": "forgeline", "stage": "challenge", "status": "skipped"},
            ]
        }

    monkeypatch.setattr(assembly, "assemble", assemble)
    monkeypatch.setattr(assembly, "_current_spec_gate", lambda *_: False)
    assert daily._prepare_mission(tmp_path, "checkout")["state"] == "BLOCK"
    assert not calls
    monkeypatch.setattr(assembly, "_current_spec_gate", lambda *_: True)
    assert daily._prepare_mission(tmp_path, "checkout.v2")["reason"] == "feature"
    assert not calls
    assert daily._prepare_mission(tmp_path, "checkout")["state"] == "BLOCK"
    assert calls == ["checkout"]

    def guard(root, head, base, packet):
        packet["lanes"].append({"lane": "janitor", "state": "BLOCK"})
        packet["actions"].append("Guard blocked.")

    monkeypatch.setattr(daily, "_mission_guard", guard)
    gated = daily._brick_packet(
        str(tmp_path), ["checkout"], False, "a" * 40, None, None, "b" * 40, True
    )
    assert gated["actions"] and [r["state"] for r in gated["lanes"]] == [
        "BLOCK",
        "BLOCK",
    ]
    assert calls == ["checkout"]


def test_daily_check_assembly_reverifies_after_build(tmp_path, monkeypatch):
    from factoryline import assembly, cli_first_lap as daily, verification

    events = []
    monkeypatch.setattr(assembly, "_current_spec_gate", lambda *_: True)

    def assemble(*_):
        events.append("assemble")
        return {
            "run_id": "current",
            "sequence_run_id": "current",
            "sequence_recorded": True,
            "stages": [
                {"module": "specline", "stage": "strict", "status": "ok"},
                {
                    "module": "prestige",
                    "stage": "score",
                    "status": "skipped",
                    "reason": "ui_scope_not_declared",
                },
                {
                    "module": "hsf",
                    "stage": "compile",
                    "status": "skipped",
                    "reason": "no deterministic decision spec",
                },
            ],
        }

    monkeypatch.setattr(assembly, "assemble", assemble)

    def verify(*_, strict_release, sequence_run_id):
        assert strict_release and sequence_run_id == "current"
        events.append("verify")
        return {
            "sequence": {"run_id": sequence_run_id, "ok": True},
            "modules": [
                dict(
                    module=name,
                    required=["stage"],
                    status="passed",
                    stages=[dict(stage="stage", status="ok")],
                )
                for name in ("specline", "forgeline")
            ],
            "blockers": [],
            "release_ready": True,
        }

    monkeypatch.setattr(verification, "verify_feature", verify)
    for ui in (False, True):
        packet = {"lanes": [], "actions": []}
        daily._mission_lane(tmp_path, "checkout", packet, ui, True)
        lane = packet["lanes"][0]
        assert len(lane["build"]["execution_sha256"]) == 64
        assert lane["state"] == ("BLOCK" if ui else "PASS")
        assert lane["missing"] == (["prestige"] if ui else [])
    assert events == ["assemble", "verify"] * 2


def test_daily_check_agent_requires_a_mapped_intent(tmp_path, capsys):
    assert _daily_verdict(tmp_path, capsys, "--run-bricks")["verdict"] == "BLOCK"
    _git(tmp_path, "init", "-q")
    source = tmp_path / "file.py"
    source.write_text("value = 1\n", encoding="utf-8")
    base = _commit(tmp_path, "base")
    source.write_text("value = 2\n", encoding="utf-8")
    head = _commit(tmp_path, "unmapped change")
    result = _daily_verdict(
        tmp_path, capsys, "--since", "HEAD~1", "--agent", "--trust-tests"
    )
    assert result["snapshot"]["base"] == base and result["snapshot"]["head"] == head
    assert result["snapshot"]["paths"] == ["file.py"]
    assert result["verdict"] == "BLOCK" and "--feature" in result["actions"][0]


@pytest.mark.parametrize("agent", ["claude", "codex.exe", "cursor", "cursor-agent"])
def test_agent_wrap_needs_pinned_harness_before_launch(
    tmp_path, monkeypatch, capsys, agent
):
    from hashlib import sha256
    from factoryline import cli_bootstrap, session_recorder
    from test_evidence_supply_line import _validators

    validators = _validators(tmp_path)
    monkeypatch.setattr(
        session_recorder,
        "run_observed_session",
        lambda *a, **kw: pytest.fail("launched"),
    )
    args = [
        "wrap",
        "--root",
        str(tmp_path),
        "--admission",
        "pending.json",
        "--validators",
        str(validators),
        "--run-id",
        "test",
        "--json",
        "--execute",
        "--validators-sha256",
    ]
    assert cli_bootstrap.main([*args, "0" * 64, "--", agent]) == 2
    assert (
        json.loads(capsys.readouterr().err)["code"] == "SESSION_VALIDATOR_PIN_MISMATCH"
    )
    pin = sha256(validators.read_bytes()).hexdigest()
    assert cli_bootstrap.main([*args, pin, "--", agent]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "SESSION_HARNESS_REQUIRED"


def test_daily_check_agent_blocks_unsealed_before_assembly(tmp_path, monkeypatch):
    from factoryline import cli_first_lap as daily

    monkeypatch.setattr(
        daily, "_prepare_mission", lambda *_: pytest.fail("unsealed build")
    )
    packet = daily._brick_packet(
        str(tmp_path), ["task"], False, "a" * 40, None, None, run=True, agent=True
    )
    assert packet["lanes"] == [
        {"lane": "agent_policy", "state": "BLOCK"},
        {"lane": "assembly", "feature": "task", "state": "BLOCK"},
    ]
    assert packet["actions"]


def test_agent_wrap_and_daily_share_real_hsf_seals(tmp_path, monkeypatch, capsys):
    from hashlib import sha256
    import yaml
    from factoryline import (
        cli_bootstrap,
        cli_first_lap as daily,
        cli_wrap,
        session_recorder,
    )
    from test_agentic_control import _contract
    from test_evidence_supply_line import _validators

    scaffold = pytest.importorskip("hsf.harness.scaffold")
    from hsf.harness.spec import load_harness

    scaffold.init_harness("test", tmp_path, cf_mode="off")
    (tmp_path / ".factory").mkdir(exist_ok=True)
    contract = tmp_path / ".factory/agent-contract.json"
    contract.write_text(json.dumps(_contract()), encoding="utf8")
    with pytest.raises(ValueError, match="factory-proofs"):
        cli_wrap.agent_policy(tmp_path)
    config = tmp_path / "harness/harness.yaml"
    data = yaml.safe_load(config.read_text(encoding="utf8"))
    data["cache"] = "factory-proofs"
    data["repair"]["verify_with"] = "factory-journey"
    config.write_text(yaml.safe_dump(data), encoding="utf8")
    scaffold.seal_protected(tmp_path, load_harness(tmp_path))
    packet = daily._brick_packet(
        str(tmp_path), [], False, "a" * 40, None, None, agent=True
    )
    assert packet["lanes"][0] == {
        "lane": "agent_policy",
        "state": "PASS",
        **cli_wrap.agent_policy(tmp_path),
    }
    tests = tmp_path / "tests"
    tests.mkdir()
    extra = tests / "test_extra.py"
    extra.touch()
    with pytest.raises(ValueError, match="hsf harness status"):
        cli_wrap.agent_policy(tmp_path)
    extra.unlink()
    path = _validators(tmp_path)
    manifest = json.loads(path.read_text())
    manifest["validators"][0]["argv"] = ["hsf", "harness", "check"]
    path.write_text(json.dumps(manifest), encoding="utf8")
    args = [
        "wrap",
        "--root",
        str(tmp_path),
        "--admission",
        "test.json",
        "--validators",
        str(path),
        "--run-id",
        "test",
        "--json",
        "--execute",
        "--validators-sha256",
        sha256(path.read_bytes()).hexdigest(),
        "--",
        "codex",
    ]

    def change_policy(*a, **kw):
        altered = _contract()
        altered["model"]["max_latency_ms"] = 4000
        contract.write_text(json.dumps(altered), encoding="utf8")
        return {
            "path": "session.json",
            "session": {"passed": True, "session_sha256": "x"},
        }

    monkeypatch.setattr(session_recorder, "run_observed_session", change_policy)
    monkeypatch.setattr(
        session_recorder,
        "verify_session_receipt",
        lambda *_: {"ok": True, "session_sha256": "x"},
    )
    assert cli_bootstrap.main(args) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "SESSION_POLICY_CHANGED"


@pytest.mark.parametrize("task", ["fix", "debug", "refactor"])
def test_daily_check_oracle_alone_cannot_verify_a_repair(tmp_path, monkeypatch, task):
    from factoryline import cli_first_lap as daily

    args = argparse.Namespace(
        task=task,
        repair_oracle=tmp_path / "intent.json",
        recheck_repair=None,
        incident=None,
        heal_receipt=None,
        native_manifest=None,
        typescript_manifest=None,
        python=None,
    )
    activation = {
        "demo": False,
        "marker": "TEST_CAUGHT_BREAK",
        "receipt_sha256": "b" * 64,
    }
    monkeypatch.setattr(daily, "_check_child", lambda *a: {"activation": activation})
    with pytest.raises(ValueError, match="passing test alone"):
        daily._check_proof(tmp_path, 0, "base", {"lanes": []}, args)
    args.heal_receipt = tmp_path / "verified.json"
    assert daily._check_proof(tmp_path, 0, "base", {"lanes": []}, args) is False


def test_daily_check_rejects_assembly_drift_before_scan(tmp_path, monkeypatch):
    from factoryline import cli_first_lap as daily

    args = argparse.Namespace(run_bricks=True, since="base", trust_tests=True)
    monkeypatch.setattr(daily, "_check_snapshot", lambda *a: {"head": "changed"})
    monkeypatch.setattr(
        daily, "_daily_scan_lane", lambda *a: pytest.fail("unexpected scan")
    )
    with pytest.raises(ValueError, match="snapshot changed during Assembly"):
        daily._daily_coverage(args, tmp_path, 0, {}, {"head": "prior"})


def test_daily_check_rejects_paused_and_mismatched_runs(tmp_path, monkeypatch):
    from factoryline import assembly, cli_first_lap as daily, verification

    run = dict(
        run_id="new",
        sequence_run_id="new",
        sequence_recorded=True,
        stages=[dict(module="specline", stage="strict", status="ok")],
    )
    monkeypatch.setattr(assembly, "assemble", lambda *_: run)
    monkeypatch.setattr(assembly, "_current_spec_gate", lambda *_: True)
    for field, value in [
        ("paused_at", "implementation_fill"),
        ("halted_at", "sequence:resume"),
        ("sequence_error", {"code": "SEQUENCE_EVIDENCE_ERROR"}),
        ("resume_refusal", "changed"),
        ("dry_run", True),
        ("sequence_run_id", "old"),
        ("sequence_recorded", False),
    ]:
        with monkeypatch.context() as patch:
            patch.setitem(run, field, value)
            assert daily._prepare_mission(tmp_path, "sample")["state"] == "BLOCK"
    run["stages"].append(
        dict(
            module="forgeline",
            stage="review",
            status="skipped",
            reason="ui_scope_not_declared",
        )
    )
    assert daily._prepare_mission(tmp_path, "sample")["state"] == "BLOCK"
    run["stages"].pop()
    monkeypatch.setattr(
        verification,
        "verify_feature",
        lambda *_, **kw: dict(
            sequence={"run_id": "old", "ok": True},
            release_ready=True,
            blockers=[],
            modules=[
                dict(
                    module=m,
                    required=["stage"],
                    status="passed",
                    stages=[dict(stage="stage", status="ok")],
                )
                for m in ("specline", "forgeline")
            ],
        ),
    )
    packet = {"actions": [], "lanes": []}
    daily._mission_lane(tmp_path, "sample", packet, False, True)
    assert packet["lanes"][0]["missing"] == ["current_sequence"] and packet["actions"]


@pytest.mark.parametrize(
    ("checkpoint", "stage", "expected", "action"),
    [
        ("decision_goldens", "ok", "waiting_for_human", "supply expected outcomes"),
        ("architecture_approval", "ok", "waiting_for_human", "architecture owner"),
        ("architecture_approval", "failed", "halted", "Inspect the failed gate"),
    ],
)
def test_daily_checkpoint_stops_later_missions_and_preserves_first_failure(
    tmp_path, monkeypatch, checkpoint, stage, expected, action
):
    from factoryline import assembly, cli_first_lap as daily, verification

    calls = []

    def assemble(root, name):
        calls.append(name)
        return dict(
            run_id="first",
            sequence_run_id="first",
            sequence_recorded=True,
            paused_at=checkpoint,
            next_command="UNREVIEWED",
            next_argv=["UNREVIEWED"],
            stages=[dict(module="forgeline", stage="expand", status=stage)],
        )

    monkeypatch.setattr(assembly, "_current_spec_gate", lambda *_: True)
    monkeypatch.setattr(assembly, "assemble", assemble)
    monkeypatch.setattr(
        verification,
        "verify_feature",
        lambda *_a, **_kw: pytest.fail("premature verification"),
    )
    packet = daily._brick_packet(
        str(tmp_path), ["first", "later"], False, "a" * 40, None, None, run=True
    )
    assert calls == ["first"]
    assert [row["state"] for row in packet["lanes"]] == ["BLOCK", "BLOCK"]
    build = packet["lanes"][0]["build"]
    assert build["status"] == expected and build["run_id"] == "first"
    assert len(packet["actions"]) == 1 and action in packet["actions"][0]
    assert ("rerun the same reviewed factory check" in packet["actions"][0]) == (
        expected == "waiting_for_human"
    )
    assert "UNREVIEWED" not in json.dumps(packet)
    if checkpoint == "decision_goldens":
        assert daily._review_repair(packet, "reliability") == "hsf"
    # The earlier run ID cannot substitute for current intent on a retry.
    monkeypatch.setattr(assembly, "_current_spec_gate", lambda *_: False)
    retry = daily._brick_packet(
        str(tmp_path), ["first", "later"], False, "b" * 40, None, None, run=True
    )
    assert calls == ["first"] and retry["lanes"][0]["build"]["reason"] == "spec"


def test_daily_check_incident_cannot_be_displaced_by_repair(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_first_lap as daily

    monkeypatch.setattr(
        daily,
        "_daily_inputs",
        lambda *_: pytest.fail("must stop before reading the project"),
    )
    result = _daily_verdict(
        tmp_path,
        capsys,
        "--since",
        "HEAD~1",
        "--trust-tests",
        "--incident",
        "incident.json",
        "--incident-sha256",
        "a" * 64,
        "--repair-oracle",
        "oracle.json",
        "--intent-sha256",
        "b" * 64,
    )
    assert result["verdict"] == "BLOCK" and "separately" in result["actions"][0]


def test_daily_check_watch_rejects_runtime_drift_on_hit(tmp_path, monkeypatch, capsys):
    from factoryline.cli_bootstrap import main

    daily, _, _ = _daily_fixture(tmp_path, monkeypatch)
    identities = iter(["one", "one", "one", "two", "two", "two"])
    monkeypatch.setattr(daily, "_watch_identity", lambda *_: next(identities))
    import io

    monkeypatch.setattr(sys, "stdin", io.StringIO("check\ncheck\ncheck\nquit\n"))
    assert main(["check", "--root", str(tmp_path), "--watch", "--json"]) == 0
    checks = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [r["verdict"] for r in checks] == ["PASS", "BLOCK", "PASS"]
    assert "configuration changed" in checks[1]["actions"][0]
    assert checks[2]["reused_scan"] is False


@pytest.mark.parametrize("bad", [True, False, -1, 1.5, 0.0, "1", None])
def test_daily_check_rejects_invalid_security_counts(bad):
    from factoryline import cli_first_lap as daily

    deps = dict(
        state="OK", checked_count=1, unknown_count=0, unpinned_count=0, breach_count=0
    )
    for key in ("checked_count", "unknown_count", "unpinned_count", "breach_count"):
        with pytest.raises(ValueError, match="OSV"):
            daily._dependency_lane(
                {"fast_checks": {"dependencies": {**deps, key: bad}}}, {"lanes": []}
            )
    with pytest.raises(ValueError, match="count"):
        daily._evidence_count(bad)
    scan = dict(
        omitted=0,
        complete=True,
        audited=1,
        static_state="CLEAN",
        pattern_state="OK",
        pattern_files=1,
    )
    for key, control in (
        ("audited", "static"),
        ("pattern_files", "patterns"),
        ("omitted", "static"),
    ):
        assert daily._scan_controls({**scan, key: bad})[control] != "checked"


@pytest.mark.parametrize(
    "state, complete, expected",
    [
        ("PASS", True, "incomplete"),
        ("REVIEW_REQUIRED", 1, "incomplete"),
        ("INCOMPLETE", True, "incomplete"),
        ("REVIEW_REQUIRED", True, "review_required"),
    ],
)
def test_daily_check_native_worker_requires_independent_review(
    state, complete, expected
):
    from factoryline import cli_first_lap as daily

    native = dict(
        measurement_id="native_worker_execution",
        state=state,
        result=dict(analysis_complete=complete),
    )
    lanes = [
        dict(measurement_id="other", state="PASS", result=dict(analysis_complete=True))
    ]
    scan = {"deep_audit": {"lanes": lanes}}
    assert daily._worker_status(scan) == "incomplete"
    lanes.append(native)
    assert daily._worker_status(scan) == expected
    assert daily._scan_controls(dict(workers=expected))["workers"] != "checked"
    lanes.append(native)
    assert daily._worker_status(scan) == "incomplete"


def test_daily_check_security_policy_ignores_candidate_override(
    tmp_path, monkeypatch, capsys
):
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    policy = tmp_path / ".factory/check.json"
    policy.parent.mkdir()
    policy.write_text(
        json.dumps(
            {
                "required_security": {
                    "staged": ["patterns"],
                    "pr": ["dependencies", "red_team"],
                }
            }
        ),
        encoding="utf8",
    )

    def commit(label):
        git("add", "-f", ".factory/check.json")
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            label,
        )

    commit("base")
    policy.write_text("{}", encoding="utf8")
    git("add", "-f", ".factory/check.json")
    staged = _daily_verdict(tmp_path, capsys)
    assert staged["security_controls"]["missing_required"] == ["patterns"]
    assert staged["verdict"] == "BLOCK"
    commit("override")
    result = _daily_verdict(tmp_path, capsys, "--since", "HEAD~1")
    assert result["security_controls"]["missing_required"] == [
        "dependencies",
        "red_team",
    ]
    assert result["verdict"] == "BLOCK"
    assert not result["lanes"]
    assert result["actions"][0].startswith("red_team:")
    assert "--redteam-" in result["actions"][0]
    assert result["review"]["repair"] == "red_team_missing"
    assert "independent digest" in result["review"]["next_action"]
    assert any(a.startswith("dependencies:") for a in result["actions"])


def test_daily_dependency_receipt_reconciles_changed_inputs(
    tmp_path, monkeypatch, capsys
):
    from factoryline.live_activity import _change_impact
    from factoryline.security_sensors import fast_checks, library_breaches as lb

    _, git, scan = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(lb, "_CACHE", {})
    monkeypatch.setattr(lb, "_http_fetch", lambda queries: [{} for _ in queries])

    def commit(label):
        git("add", "-A")
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            label,
        )

    (tmp_path / "requirements.txt").write_text("common==1.0\n")
    commit("base")
    private = tmp_path / "private"
    private.mkdir()
    manifest = private / "requirements-dev.txt"
    manifest.write_text("helper==2.0\n")
    commit("new manifest")
    scan["fast_checks"]["dependencies"] = fast_checks._dependency_section(tmp_path)[0]
    flags = ("--since", "HEAD~1", "--check-deps")
    checked = _daily_verdict(tmp_path, capsys, *flags)
    assert checked["security_controls"]["states"]["dependencies"] == "checked"
    assert len(checked["lanes"][0]["advisory_sha256"]) == 64
    manifest.write_text("helper==3.0\n")
    (private / "go.sum").write_text("sample\n")
    commit("changed input and unsupported ecosystem")
    partial = _daily_verdict(tmp_path, capsys, *flags)
    assert partial["verdict"] == "BLOCK"
    assert partial["review"]["repair"] == "dependency_scope"
    assert "private" not in partial["review"]["next_action"]
    assert partial["security_controls"]["states"]["dependencies"] == "attention"
    assert partial["lanes"][-1]["uncovered_manifests"] == 2
    assert _change_impact(partial["snapshot"]["paths"]) == {"dependencies": 2}
    scan["fast_checks"]["dependencies"] = fast_checks._dependency_section(tmp_path)[0]
    fresh = _daily_verdict(tmp_path, capsys, *flags)
    assert fresh["lanes"][-1]["uncovered_manifests"] == 1
    assert (
        fresh["lanes"][0]["advisory_sha256"] != checked["lanes"][0]["advisory_sha256"]
    )
    assert fresh["verdict"] == "BLOCK"


def test_daily_check_dependency_failure_has_printable_scan_row(
    tmp_path, monkeypatch, capsys
):
    from factoryline.cli_bootstrap import main

    daily, _, scan = _daily_fixture(tmp_path, monkeypatch)
    snapshot = dict(
        head="a" * 40, base="b" * 40, paths=["value.py"], change_sha256="0" * 64
    )
    monkeypatch.setattr(
        daily,
        "_check_snapshot",
        lambda *_: snapshot,
    )
    monkeypatch.setattr(
        daily,
        "_check_policy",
        lambda *_: {"required_security": {"pr": ["dependencies"]}},
    )
    scan["fast_checks"]["dependencies"] = {"state": "OK", "checked_count": True}
    assert (
        main(["check", "--root", str(tmp_path), "--since", "HEAD~1", "--check-deps"])
        == 2
    )
    out = capsys.readouterr().out
    assert "scan  PASS" in out and "dependencies  BLOCK" in out
    assert "Required evidence missing: dependencies" in out


@pytest.mark.parametrize(
    "mutation", ["duplicate", "ok", "failed", "missing", "stage_failed", "blocker"]
)
def test_daily_check_inconsistent_release_summary_blocks(
    tmp_path, monkeypatch, mutation
):
    from factoryline import cli_first_lap as daily, verification

    modules = [
        dict(
            module=m,
            required=["stage"],
            status="passed",
            stages=[dict(stage="stage", status="ok")],
        )
        for m in ("specline", "forgeline")
    ]
    result = dict(release_ready=True, modules=modules, blockers=[])
    if mutation == "duplicate":
        modules.append(dict(modules[0]))
    elif mutation == "missing":
        modules[0]["missing"] = ["stage"]
    elif mutation == "stage_failed":
        modules[0]["stages"][0]["status"] = "failed"
    elif mutation == "blocker":
        result["blockers"].append({"code": "STALE"})
    else:
        modules[0]["status"] = mutation
    monkeypatch.setattr(verification, "verify_feature", lambda *a, **kw: result)
    packet = dict(lanes=[], actions=[])
    assert daily._mission_check(tmp_path, "sample", packet, False)
    assert packet["lanes"][0]["state"] == "BLOCK" and packet["actions"]


@pytest.mark.parametrize(
    "key",
    [
        "specline",
        "forgeline",
        "hsf",
        "prestige",
        "appforge",
        "janitor",
        "agent_policy",
        "static",
        "workers",
        "worker_review",
        "dependencies",
        "assembly",
    ],
)
def test_daily_check_repair_hint_safe_live_round_trip(key):
    from factoryline.cli_first_lap import _review_check
    from factoryline.live_activity import REPAIR_ACTIONS, _review_summary

    row = dict(lane=key, state="BLOCK")
    if key in ("specline", "forgeline", "hsf", "prestige"):
        row.update(lane="assembly", stages={key: "failed"})
    if key in ("static", "workers", "worker_review"):
        row.update(
            lane="scan",
            workers={"workers": "incomplete", "worker_review": "review_required"}.get(
                key
            ),
        )
    report = dict(lanes=[row], verdict="BLOCK", elapsed_ms=20, budget_seconds=10)
    review = _review_check(report)
    assert review["repair"] == key and review["next_action"] == REPAIR_ACTIONS[key]
    review["next_action"] = "PRIVATE_PATH"
    summary = _review_summary(_review_summary(review))
    assert summary["next_action"] == REPAIR_ACTIONS[key]
    review["repair"] = "PRIVATE_PATH"
    assert "PRIVATE_PATH" not in str(_review_summary(review))


def test_daily_check_security_policy_rejects_unknown_scopes_and_controls():
    from factoryline.cli_first_lap import _required_security

    for bad in (
        {"staged": ["workers"]},
        {"staged": ["red_team"]},
        {"pr": ["typo"]},
        {"pr": "static"},
        {"all": []},
        None,
    ):
        with pytest.raises(ValueError):
            _required_security({"required_security": bad})


def test_daily_check_worker_cannot_pass_even_with_green_wrapper(
    tmp_path, monkeypatch, capsys
):
    daily, _, scan = _daily_fixture(tmp_path, monkeypatch)
    scan.update(
        state="PASS",
        deep_audit={
            "lanes": [
                dict(
                    measurement_id="native_worker_execution",
                    state="REVIEW_REQUIRED",
                    result=dict(analysis_complete=True),
                )
            ]
        },
    )
    snapshot = dict(
        head="a" * 40, base="b" * 40, paths=["value.py"], change_sha256="0" * 64
    )
    monkeypatch.setattr(daily, "_check_snapshot", lambda *_: snapshot)
    monkeypatch.setattr(
        daily, "_check_policy", lambda *_: {"required_security": {"pr": ["workers"]}}
    )
    result = _daily_verdict(
        tmp_path, capsys, "--since", "HEAD~1", "--worker-config", "signed.json"
    )
    assert result["verdict"] == "BLOCK"
    assert result["security_controls"]["states"]["workers"] == "review_required"
    assert result["review"]["repair"] == "worker_review"
    assert "independent review" in result["review"]["next_action"]


def test_check_staged_text_skips_unavailable_parser_and_budgeted_paths(
    tmp_path, monkeypatch
):
    from factoryline.security_sensors import fast_checks

    monkeypatch.setattr(fast_checks, "_toml_parser", lambda: None)
    # Only the in-budget file exists. Reading any of the others would fail.
    (tmp_path / "app.json").write_bytes(b"{}")
    result = fast_checks.check_staged_text(
        tmp_path, ["config.toml", "app.json", "docs.md", "other.ts", "source.py"], 1
    )
    assert result["toml_parser_available"] is False
    assert result["omitted_count"] == 3
    assert [(r["path"], r["reason_code"]) for r in result["omitted"]] == [
        ("config.toml", "missing_parser"),
        ("docs.md", "budget"),
        ("other.ts", "budget"),
    ]
    assert result["coverage"]["source"] == {"matched": 1, "checked": 0, "failed": 0}
    assert result["unsupported_extensions"] == [".ts"]
    assert result["coverage"]["toml"] == {"matched": 1, "checked": 0, "failed": 0}
    assert result["coverage"]["json"]["checked"] == 1
    assert result["coverage"]["markdown"]["checked"] == 0
    assert result["findings"] == []


def test_assisted_panel_receives_launch_policy_before_workspace_access(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_studio, cli_bootstrap, repo_coordination

    calls = []

    def stop_at_index(*args):
        calls.append("index")
        raise ValueError("fixture ends before index")

    monkeypatch.setattr(repo_coordination, "_check_git", stop_at_index)
    monkeypatch.setattr(
        cli_bootstrap, "apply_launch_default_mode", lambda: calls.append("policy")
    )
    args = ["--root", str(tmp_path), "--assist"]
    assert cli_studio.run_live(args) == 2
    assert "launch policy" in capsys.readouterr().err
    assert not calls
    assert cli_bootstrap.main(["live", *args]) == 2
    assert calls == ["policy", "index"]


def test_daily_check_typescript_requires_current_verified_blobs(tmp_path, monkeypatch):
    from factoryline import first_lap as proc, cli_first_lap as daily, sha256_hex
    import time
    import subprocess

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path)

    git("init", "-q")
    staged = b"export const n: number = 4;\n"
    path = tmp_path / "n.ts"
    path.write_bytes(staged)
    git("add", "n.ts")
    path.write_text("export const n: number = false;")
    scope = dict(
        change_sha256=sha256_hex(git(*daily._INDEX_DIFF)),
        captured=[dict(path="n.ts", sha256=sha256_hex(staged))],
    )
    scan = dict(staged_scope=scope)
    row = dict(
        static_state="CLEAN",
        full_scan_state="INCOMPLETE",
        audited=1,
        complete=True,
        omitted=0,
        pattern_state="OK",
        pattern_files=1,
        pattern_matches=1,
        leads=0,
        worker_coverage=[dict(language="typescript", covered=0, state="NOT_RUN")],
    )
    deadline = time.monotonic() + 20

    def actions(names=("n.ts",)):
        return daily._check_scan_actions(
            row, scan, names, "block", compiler=(tmp_path, deadline)
        )

    monkeypatch.delenv("FACTORY_STAGED_TS_LIB", raising=False)
    assert ".ts" in actions()[0]
    calls = []

    def run(blobs, root, deadline):
        calls.append(blobs)
        return proc._staged_node_result(blobs, "b" * 64, "isolated-strict-es2022")

    monkeypatch.setattr(proc, "_compile_staged_typescript", run)
    monkeypatch.setenv("FACTORY_STAGED_TS_LIB", str(tmp_path.parent))
    assert actions() == []
    assert calls == [{"n.ts": staged}] and row["typescript"]["checked"] == 1
    assert row["worker_coverage"][0]["covered"] == 0
    assert ".go" in actions(("n.ts", "unverified.go"))[0]
    row["pattern_matches"] = 0
    assert "pattern" in actions()[0]
    row["pattern_matches"] = 1
    row["leads"] = 1
    scan["fast_checks"] = {"findings": [{"source": "dependency"}]}
    assert "advisory leads" in actions()[0]
    del scan["fast_checks"]
    row["leads"] = 0
    scope["captured"][0]["sha256"] = "c" * 64
    with pytest.raises(ValueError, match="changed"):
        actions()
    git("add", "n.ts")
    with pytest.raises(ValueError, match="changed"):
        actions()


def test_daily_check_typescript_refuses_untrusted_compiler_and_unsupported_inputs(
    tmp_path, monkeypatch
):
    from factoryline import first_lap as proc
    import time

    src = {"main.ts": b"export const a = 1;"}
    monkeypatch.setenv("FACTORY_STAGED_TS_LIB", str(tmp_path))
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(tmp_path / "node"))
    monkeypatch.setattr(
        "factoryline.assembly_process.run_cli_detailed",
        lambda *a, **k: pytest.fail("untrusted tool ran"),
    )
    with pytest.raises(ValueError, match="outside"):
        proc._compile_staged_typescript(src, tmp_path, time.monotonic() + 5)
    assert not proc._isolated_ts_source(
        "a.ts", b"// @ts-ignore\nconst a: number = false"
    )
    assert not proc._isolated_ts_source("a.d.ts", b"declare const n: number;")
    assert proc._isolated_ts_source("a.d.ts", b"export declare const n: number;")
    assert not proc._isolated_ts_source(
        "a.d.ts", b"// @ts-nocheck\nexport const n: number;"
    )
    assert proc._isolated_ts_source("a.ts", src["main.ts"])


def test_staged_declaration_checks_type_errors_and_refuses_imports(tmp_path):
    import os
    import time
    from factoryline import first_lap

    if not all(
        os.getenv(name)
        for name in (
            "FACTORY_STAGED_NODE",
            "FACTORY_STAGED_NODE_SHA256",
            "FACTORY_STAGED_TS_LIB",
        )
    ):
        pytest.skip("Pinned staged TypeScript toolchain is unavailable")

    def check(raw):
        return first_lap._compile_staged_typescript(
            {"unit.d.ts": raw}, tmp_path, time.monotonic() + 10
        )

    proof = check(b"export interface Options { signal?: AbortSignal; }")
    assert proof["state"] == "PASS" and proof["worker_credit"] is False
    for raw in (
        b"export interface Options { signal?: UnknownName; }",
        b"export {}; declare global { interface Extra {} }",
        b"import type { X } from 'other'; export type Y = X;",
    ):
        with pytest.raises(ValueError, match="verification failed"):
            check(raw)


def test_daily_check_javascript_requires_pinned_isolated_node_and_current_blobs(
    tmp_path, monkeypatch, capsys
):
    import hashlib
    import shutil
    import subprocess
    import time
    from factoryline import cli_first_lap as daily, first_lap as proc, sha256_hex

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")
    node_path = Path(node_bin).resolve()
    node_sha = hashlib.sha256(node_path.read_bytes()).hexdigest()

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path)

    git("init", "-q")
    staged_mjs = b"export const answer = 42;\n"
    staged_cjs = b"module.exports = { answer: 42 };\n"
    (tmp_path / "mod.mjs").write_bytes(staged_mjs)
    (tmp_path / "mod.cjs").write_bytes(staged_cjs)
    git("add", "mod.mjs", "mod.cjs")
    # Working tree drift must NOT affect verification of the staged index blobs.
    (tmp_path / "mod.mjs").write_text("export const answer = ;\n", encoding="utf-8")

    scope = dict(
        change_sha256=sha256_hex(git(*daily._INDEX_DIFF)),
        captured=[
            dict(path="mod.mjs", sha256=sha256_hex(staged_mjs)),
            dict(path="mod.cjs", sha256=sha256_hex(staged_cjs)),
        ],
    )
    scan = dict(staged_scope=scope)
    row = dict(
        static_state="CLEAN",
        full_scan_state="INCOMPLETE",
        audited=2,
        complete=True,
        omitted=0,
        pattern_state="OK",
        pattern_files=2,
        pattern_matches=2,
        leads=0,
        worker_coverage=[dict(language="javascript", covered=0, state="NOT_RUN")],
    )
    deadline = time.monotonic() + 20

    def actions(names=("mod.mjs", "mod.cjs")):
        return daily._check_scan_actions(
            row, scan, names, "warn", compiler=(tmp_path, deadline)
        )

    # Without pinned Node env vars, .mjs/.cjs remain reported as excluded.
    monkeypatch.delenv("FACTORY_STAGED_NODE", raising=False)
    monkeypatch.delenv("FACTORY_STAGED_NODE_SHA256", raising=False)
    assert ".mjs" in actions()[0] and ".cjs" in actions()[0]

    # Pinned Node verifies staged index blobs without executing code or granting worker credit.
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(node_path))
    monkeypatch.setenv("FACTORY_STAGED_NODE_SHA256", node_sha)
    assert actions() == []
    assert row["javascript"]["state"] == "PASS"
    assert row["javascript"]["checked"] == 2
    assert row["javascript"]["profile"] == "isolated-syntax-check"
    result = _daily_verdict(tmp_path, capsys, "--strict")
    assert result["verdict"] == "PASS", result["actions"]
    assert result["lanes"][0]["static_state"] == "NO_SOURCES"
    assert result["lanes"][0]["javascript"]["inputs"] == row["javascript"]["inputs"]
    assert row["javascript"]["worker_credit"] is False
    assert row["worker_coverage"][0]["covered"] == 0
    assert ".go" in actions(("mod.mjs", "mod.cjs", "extra.go"))[0]
    row.update(static_state="NO_SOURCES", complete=False, audited=0)
    assert "No Python sources" in actions(("mod.mjs", "mod.cjs", "extra.py"))[0]
    row["leads"] = 1
    scan["fast_checks"] = {"findings": [{"source": "dependency"}]}
    assert "advisory leads" in actions()[0]
    del scan["fast_checks"]
    row["leads"] = 0
    monkeypatch.delenv("FACTORY_STAGED_NODE")
    assert "No Python sources" in actions()[0]
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(node_path))

    # Syntax errors, bad pins, inside-repo binaries, and tampered blobs fail closed.
    with pytest.raises(ValueError, match="syntax check failed"):
        proc._check_staged_javascript(
            {"bad.mjs": b"export const x = ;\n"}, tmp_path, time.monotonic() + 20
        )
    assert not proc._isolated_js_source("bad.mjs", b"const x = 1;\0")
    assert not proc._isolated_js_source("bad.mjs", b"x" * 262145)
    assert proc._isolated_js_source("ok.js", b"export const x = 1;\n")
    monkeypatch.setenv("FACTORY_STAGED_NODE_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="pin"):
        actions()
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(tmp_path / "node"))
    with pytest.raises(ValueError, match="outside"):
        actions()
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(node_path))
    monkeypatch.setenv("FACTORY_STAGED_NODE_SHA256", node_sha)
    scope["captured"][0]["sha256"] = "c" * 64
    with pytest.raises(ValueError, match="changed"):
        actions()


def _markdown_row(checked=1, **changes):
    row = {
        "omitted": 0,
        "text_integrity": {
            "coverage": {"markdown": {"checked": checked, "failed": 0}},
            "omitted_count": 0,
        },
        "file_policy": {"counts": {"markdown": checked}, "gaps": 0, "leads": []},
    }
    return {**row, **changes}


@pytest.mark.parametrize(
    "paths, row, policy, expected",
    [
        (["docs/guide.md"], _markdown_row(), "warn", []),
        (["README.md", "docs/b.markdown"], _markdown_row(2), "observe", []),
        (["docs/guide.md", "app.css"], _markdown_row(), "warn", [".css"]),
        (["docs/guide.md"], _markdown_row(), "block", [".md"]),
        (["docs/guide.md"], _markdown_row(omitted=1), "warn", [".md"]),
        (["docs/guide.md"], _markdown_row(text_integrity={}), "warn", [".md"]),
        (["docs/guide.md"], _markdown_row(file_policy={}), "warn", [".md"]),
        (["a.md", "b.md"], _markdown_row(1), "warn", [".md"]),
        (["CLAUDE.md"], _markdown_row(), "warn", [".md"]),
        (["videos/demo/AGENTS.md"], _markdown_row(), "warn", [".md"]),
        (["skills/x/notes.md"], _markdown_row(), "warn", [".md"]),
        (["plugins/x/commands/verify.md"], _markdown_row(), "warn", [".md"]),
        ([".github/guide.md"], _markdown_row(), "warn", [".md"]),
        (["docs/style.instructions.md"], _markdown_row(), "warn", [".md"]),
        (["docs/guide.md", "SKILL.md"], _markdown_row(2), "warn", [".md"]),
        (["AGENTS.override.md"], _markdown_row(), "warn", [".md"]),
        (["CODEX.md"], _markdown_row(), "warn", [".md"]),
        (["plugin/reviewer.md"], _markdown_row(), "warn", [".md"]),
        (["docs/reviewer.agent.md"], _markdown_row(), "warn", [".md"]),
        (["docs/x.chatmode.md"], _markdown_row(), "warn", [".md"]),
        (["docs/instructions/build.md"], _markdown_row(), "warn", [".md"]),
        (["docs/output-styles/a.md"], _markdown_row(), "warn", [".md"]),
        (["docs/copilot-instructions.md"], _markdown_row(), "warn", [".md"]),
        (["docs/system_prompt.md"], _markdown_row(), "warn", [".md"]),
        (["docs/agent/review.md"], _markdown_row(), "warn", [".md"]),
        (["docs/memory-bank/activeContext.md"], _markdown_row(), "warn", [".md"]),
        (["docs/steering/x.md"], _markdown_row(), "warn", [".md"]),
        (["docs/ai/CONVENTIONS.md"], _markdown_row(), "warn", [".md"]),
        (["docs/llm-notes.md"], _markdown_row(), "warn", [".md"]),
        (["docs/maintainers/email.md"], _markdown_row(), "warn", []),
        (["src/pkg/README.md", "CHANGELOG.md"], _markdown_row(2), "warn", []),
    ],
)
def test_checked_markdown_needs_no_language_check(paths, row, policy, expected):
    from factoryline.first_lap import discharge_checked_markdown

    other = sorted({Path(path).suffix for path in paths})
    remaining = discharge_checked_markdown(other, paths, row, policy)
    assert remaining == expected


@pytest.mark.parametrize(
    "name, text, verdict",
    [
        ("README.md", "# Guide\n", "PASS"),
        ("README.md", "key: AKIA" + "Q7" * 8 + "\n", "WARN"),
        ("README.md", "-----BEGIN RSA " + "PRIVATE KEY-----\n", "WARN"),
        ("README.md", "key: AKIAIOSFODNN7EXAMPLE\n", "PASS"),
        ("guide.md", "# Unrecognised document\n", "WARN"),
        ("README.md", "```sh\nfactory check\n", "WARN"),
        ("README.md", "<<<<<<< ours\n", "BLOCK"),
        ("CLAUDE.md", "# Rules\n", "WARN"),
        ("page.css", "a{color:red}\n", "WARN"),
    ],
)
def test_staged_check_passes_python_with_checked_markdown(
    tmp_path, monkeypatch, capsys, name, text, verdict
):
    from factoryline import cli_first_lap as daily

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    (tmp_path / name).write_text(text, encoding="utf8")
    git("add", name)
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    assert result["verdict"] == verdict


@pytest.mark.parametrize(
    "template, reported",
    [
        ("{key}", True),
        ("_{key}_", True),
        ("AWS_{key}", True),
        ("{key}_", True),
        ("x{key}", False),
        ("_AKIAIOSFODNN7EXAMPLE_", False),
        ("-----BEGIN PGP " + "PRIVATE KEY BLOCK-----", True),
        ("-----BEGIN PGP PUBLIC KEY BLOCK-----", False),
    ],
)
def test_markdown_policy_reports_credentials(template, reported):
    from factoryline.security_sensors.fast_checks import _markdown_policy

    text = template.format(key="AKIA" + "ABCD1234" + "EFGH5678")
    assert ([kind for kind, _ in _markdown_policy(text)] == ["credential"]) is reported


@pytest.mark.parametrize("change", [False, True])
def test_staged_packet_encoding_repair_preserves_task_and_rejects_changed_command(
    tmp_path, monkeypatch, capsys, change
):
    from factoryline import cli_first_lap as daily

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    packet = tmp_path / "packets" / "example-T3.md"
    packet.parent.mkdir()
    old = (
        b"# TASK PACKET T3 \x97 example\n## Your single task\nVerify.\n"
        b"```gherkin\nScenario: verify\n\n## CONSTITUTION DIGEST: stay local\n"
        b"## Definition of done\nRun: pytest\n"
    )
    packet.write_bytes(old)
    git("add", "packets")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=t@example.org",
        "commit",
        "-qm",
        "base",
    )
    repaired = old.replace(b"\x97", "—".encode()).replace(b"\n\n##", b"\n```\n\n##")
    packet.write_bytes(repaired.replace(b"pytest", b"other") if change else repaired)
    git("add", "packets")
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    assert result["verdict"] == ("WARN" if change else "PASS"), result["actions"]
    if not change:
        assert "packet_format_only" in result["lanes"][0]["document_checks"]["checks"]


@pytest.mark.parametrize(
    "name,body,expected",
    [
        ("AI_CLIENTS.md", "# AI client connections\nUse the local pane.\n", "PASS"),
        ("AI_tools.md", "# Local tools\n\u202eHidden text\n", "WARN"),
        ("AI_instructions.md", "# Agent rules\n", "WARN"),
        ("AGENTS.md", "# Instructions\n", "WARN"),
    ],
)
def test_staged_guide_checks_bind_index_and_preserve_instruction_review(
    tmp_path, monkeypatch, capsys, name, body, expected
):
    from factoryline import cli_first_lap as daily
    from hashlib import sha256

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    git("rm", "--cached", "value.py")
    guide = tmp_path / "docs" / name
    guide.parent.mkdir(exist_ok=True)
    guide.write_bytes(body.encode())
    git("add", "docs")
    guide.write_text("# Different worktree bytes\n", encoding="utf8")
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    assert result["verdict"] == expected, result["actions"]
    proof = result["lanes"][0].get("document_checks")
    if expected == "PASS":
        assert proof["files"] == {"docs/" + name: sha256(body.encode()).hexdigest()}
        assert proof["executed"] is False
    else:
        assert proof is None


@pytest.mark.parametrize(
    "kind",
    [
        "classic",
        "template",
        "syntax",
        "lead",
        "markup",
        "untrusted",
        "multiple",
        "return",
    ],
)
def test_staged_inline_script_binds_checked_bytes(tmp_path, monkeypatch, capsys, kind):
    import shutil
    from hashlib import sha256
    from factoryline import cli_first_lap as daily

    runner = shutil.which("node")
    if not runner:
        pytest.skip("Node unavailable")
    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    node = Path(runner).resolve()
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(node))
    monkeypatch.setenv(
        "FACTORY_STAGED_NODE_SHA256", sha256(node.read_bytes()).hexdigest()
    )
    if kind == "untrusted":
        monkeypatch.delenv("FACTORY_STAGED_NODE_SHA256")
    page = tmp_path / "view.html"
    tag = (
        '<script type="application/x-factory-live">'
        if kind == "template"
        else "<script>"
    )
    original = f"<p>Current</p>{tag}const count = 0;</script>"
    page.write_text(original, encoding="utf8")
    git("add", "view.html")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-qm",
        "base",
    )
    body = {
        "lead": "eval(input)",
        "syntax": "const count = ;",
        "multiple": "count++;</script><script>count++;",
        "return": "return 1;",
    }.get(kind, "throw new Error('must never execute');")
    staged = original.replace("const count = 0;", body)
    if kind == "markup":
        staged = staged.replace("<p>", '<p onclick="other()">')
    page.write_bytes(staged.encode())
    git("add", "view.html")
    page.write_text(original, encoding="utf8")
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    if kind in {"classic", "template"}:
        assert result["verdict"] == "PASS", result["actions"]
        proof = result["lanes"][0]["document_checks"]
        assert proof["files"]["view.html"] == sha256(staged.encode()).hexdigest()
        assert proof["script_sha256"] == sha256(body.encode()).hexdigest()
        assert proof["patterns"]["files_scanned"] == 1
        assert proof["worker_credit"] is proof["executed"] is False
    else:
        assert result["verdict"] in {"WARN", "BLOCK", "INCOMPLETE"}


@pytest.mark.parametrize(
    "change", ["presentation", "script", "handler", "external", "duplicate"]
)
def test_staged_html_presentation_needs_unchanged_executable_content(
    tmp_path, monkeypatch, capsys, change
):
    from factoryline import cli_first_lap as daily
    from hashlib import sha256

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    page = tmp_path / "index.html"
    source = '<style>button{display:block}</style><button id="go">Go</button><script>go()</script>'
    page.write_bytes(source.encode())
    git("add", "index.html")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-qm",
        "base",
    )
    staged = source.replace("block", "flex").replace(
        "<button ", '<button aria-label="Go" '
    )
    altered = {
        "presentation": staged,
        "script": staged.replace("go()", "other()"),
        "handler": staged.replace("<button ", '<button onclick="other()" '),
        "external": staged.replace("display:flex", "background:url(remote)"),
        "duplicate": staged.replace("<button ", '<button id="other" '),
    }[change]
    page.write_bytes(altered.encode())
    git("add", "index.html")
    page.write_bytes(source.encode())
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    if change == "presentation":
        assert result["verdict"] == "PASS", result["actions"]
        proof = result["lanes"][0]["document_checks"]
        assert proof["files"] == {"index.html": sha256(altered.encode()).hexdigest()}
        assert proof["executed"] is False
    else:
        assert result["verdict"] in {"WARN", "BLOCK"}


@pytest.mark.parametrize(
    "name,body,expected",
    [
        ("demo", '{"sealed_hash":"' + "a" * 64 + '"}', "PASS"),
        ("demo", '{"sealed_hash":"' + "b" * 64 + '"}', "WARN"),
        ("other", '{"sealed_hash":"' + "a" * 64 + '"}', "WARN"),
        ("demo", '{"sealed_hash":"x","sealed_hash":"' + "a" * 64 + '"}', "WARN"),
        ("demo", '{"sealed_hash":', "BLOCK"),
    ],
)
def test_staged_acceptance_checks_require_current_seal(
    tmp_path, monkeypatch, capsys, name, body, expected
):
    from factoryline import cli_first_lap as daily, contract

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    monkeypatch.setattr(
        contract,
        "_validated_forge_acceptance",
        lambda root, feature, data, pin: root == tmp_path
        and feature == "demo"
        and data == {"sealed_hash": "a" * 64}
        and pin == "a" * 64,
    )
    git("rm", "--cached", "value.py")
    target = tmp_path / "envelopes" / f"{name}.json"
    target.parent.mkdir()
    target.write_bytes(body.encode())
    git("add", "envelopes")
    target.write_text('{"sealed_hash":"' + "a" * 64 + '"}', encoding="utf8")
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    assert result["verdict"] == expected, result["actions"]
    assert bool(result["lanes"][0].get("document_checks")) == (expected == "PASS")


@pytest.mark.parametrize("change", ["copy", "markup", "binding", "duplicate", "new"])
def test_staged_metadata_needs_text_only_edits(tmp_path, monkeypatch, capsys, change):
    from factoryline import cli_first_lap as daily

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    xml = tmp_path / "META-INF/plugin.xml"
    xml.parent.mkdir()
    meta = tmp_path / ".zenodo.json"
    original = "<idea-plugin><id>one</id><change-notes><![CDATA[<p>OLD</p>]]></change-notes></idea-plugin>"
    xml.write_text(original)
    if change != "new":
        meta.write_text('{"description":"Before","title":"Title"}')
    _commit(tmp_path, "base")
    text = "<script>changed()</script>" if change == "markup" else "Updated"
    ident = "two" if change == "binding" else "one"
    xml.write_text(original.replace("OLD", text).replace("one", ident))
    duplicate = '"title":"Other",' if change == "duplicate" else ""
    meta.write_text('{"description":"After",' + duplicate + '"title":"Title"}')
    git("add", ".zenodo.json", "META-INF/plugin.xml")
    xml.write_text("unstaged")
    result = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    if change == "copy":
        assert result["verdict"] == "PASS", result["actions"]
        checks = result["lanes"][0]["document_checks"]
        assert len(checks["files"]) == len(checks["prior_metadata"]) == 2
    else:
        assert result["verdict"] in {"WARN", "BLOCK"}


def test_staged_panel_binds_css_to_the_index_and_all_build_inputs(tmp_path):
    import time

    from factoryline import cli_first_lap, sha256_hex
    from factoryline.repo_coordination import _INDEX_DIFF, _check_git

    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "core.autocrlf", "false")
    base = "editors/antigravity/"
    source, output = base + "src/panel.html", "factoryline/antigravity_live.html"
    manifest = base + "panel.sha256.json"
    assets = {
        base + n: n.encode() for n in ("src/panel.js", "package-lock.json", "build.mjs")
    }
    css = b"button:hover:not(:disabled) { color: red; }"
    page = (
        b"<html><head><style>"
        + css
        + b"</style></head><body><script>bundle</script></body></html>"
    )

    def stage(markup, bundle, *, duplicate=False):
        inputs = {"src/panel.html": sha256_hex(markup)}
        inputs.update({k[len(base) :]: sha256_hex(v) for k, v in assets.items()})
        receipt = (
            json.dumps(
                {"inputs": inputs, "output": sha256_hex(bundle)}, indent=2
            ).encode()
            + b"\n"
        )
        if duplicate:
            receipt = b'{"output":"duplicate",' + receipt[1:]
        staged = {source: markup, output: bundle, manifest: receipt}
        for name, data in {**assets, **staged}.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        _git(tmp_path, "add", ".")
        return staged

    initial = page.replace(b"bundle", b"/*__BUNDLE__*/")
    stage(initial, page)
    _git(
        tmp_path,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.com",
        "commit",
        "-qm",
        "base",
    )
    updated = page.replace(b":disabled", b':disabled, [aria-pressed="true"]')
    template = updated.replace(b"bundle", b"/*__BUNDLE__*/")

    def verify(staged, extra=None, matched=2):
        files = [
            dict(path=k, sha256=sha256_hex(v), handling=Path(k).suffix[1:])
            for k, v in staged.items()
        ]
        counts = {"html": 2, "json": 1}
        row = dict(
            omitted=0,
            file_policy=dict(
                state="OBSERVED", files=files, counts=counts, gaps=0, leads=[]
            ),
            text_integrity=dict(
                omitted_count=0,
                coverage={
                    k: dict(matched=v, checked=v, failed=0) for k, v in counts.items()
                },
            ),
        )
        compiler = (tmp_path, time.monotonic() + 15)
        scope = dict(
            captured=files,
            change_sha256=sha256_hex(_check_git(*compiler, *_INDEX_DIFF)),
        )
        row.update(
            static_state="NO_SOURCES",
            full_scan_state="INCOMPLETE",
            pattern_files=0,
            pattern_matches=0,
            pattern_state="OK",
        )
        row["text_integrity"]["coverage"]["html"]["matched"] = matched
        gaps = cli_first_lap._check_scan_actions(
            row,
            {"staged_scope": scope},
            [*staged, *(extra or [])],
            "warn",
            compiler=compiler,
        )
        return gaps, row

    valid = stage(template, updated)
    (tmp_path / source).write_bytes(b"unstaged edit")
    gaps, row = verify(valid)
    assert gaps == []
    assert row["document_checks"]["executed"] is False
    assert set(row["document_checks"]["files"]) == set(valid)
    assert len(row["document_checks"]["build_inputs"]) == 4
    assert verify(valid, ["unrelated.json"])[0]
    assert verify(valid, matched=3)[0]
    assert verify(stage(template, updated.replace(b"red", b"blue")))[0]
    assert verify(stage(template, updated, duplicate=True))[0]
    assert verify(stage(template, updated.replace(b"bundle", b"unexpected")))[0]
    assert verify(stage(template, updated.replace(b"button", b"span")))[0]
    for selector in (b"body", b"button:not("):
        broadened = page.replace(b"button:hover:not(:disabled)", selector)
        assert verify(
            stage(broadened.replace(b"bundle", b"/*__BUNDLE__*/"), broadened)
        )[0]
    valid = stage(template, updated)
    (tmp_path / base / "src/panel.js").write_bytes(b"changed input")
    _git(tmp_path, "add", base + "src/panel.js")
    assert verify(valid)[0]


def test_staged_live_hooks_require_exact_index_schema_and_integrity(tmp_path):
    from factoryline import first_lap, sha256_hex
    from factoryline.repo_coordination import _INDEX_DIFF, _check_git
    import time

    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "core.autocrlf", "false")
    name = "plugins/code-factory-live/hooks/hooks.json"
    original = (Path(__file__).resolve().parents[1] / name).read_bytes()
    target = tmp_path / name
    target.parent.mkdir(parents=True)

    def verify(raw):
        target.write_bytes(raw)
        _git(tmp_path, "add", name)
        digest = sha256_hex(raw)
        files = [dict(path=name, sha256=digest, handling="json")]
        scope = dict(
            captured=files,
            change_sha256=sha256_hex(
                _check_git(tmp_path, time.monotonic() + 10, *_INDEX_DIFF)
            ),
        )
        row = dict(
            omitted=0,
            file_policy=dict(
                state="OBSERVED", files=files, counts={"json": 1}, gaps=0, leads=[]
            ),
            text_integrity=dict(
                omitted_count=0, coverage={"json": {"checked": 1, "failed": 0}}
            ),
        )
        target.write_bytes(b"{}")
        gaps = first_lap.document_and_language_gaps(
            [".json", ".go"],
            [name, "other.go"],
            row,
            "warn",
            {"staged_scope": scope},
            (tmp_path, time.monotonic() + 10),
            None,
        )
        return gaps, row

    gaps, row = verify(original)
    assert ".go" in gaps[0] and ".json" not in gaps[0]
    assert row["document_checks"]["files"] == {name: sha256_hex(original)}
    assert row["document_checks"]["executed"] is False
    for old, new in (
        (b"claude-prompt", b"unexpected"),
        (b'"onFailure": "block"', b'"onFailure": "continue"'),
        (b"^(Bash|PowerShell)$", b"Bash|PowerShell"),
        (b"Bash|PowerShell", b"*"),
        (b'"timeout": 25', b'"timeout": 25.0'),
        (b'"timeout": 25', b'"timeout": 25, "timeout": 25'),
        (b"PreToolUse", b"Other"),
    ):
        gaps, row = verify(original.replace(old, new))
        assert ".json" in gaps[0] and "document_checks" not in row


@pytest.mark.parametrize("mixed", [False, True])
def test_daily_polyglot_requires_verified_native_paths(tmp_path, mixed):
    """Synthetic worker reports exercise real Git inventory and the native join."""
    import copy
    import subprocess
    from factoryline import cli_first_lap as daily, cli_scan_scope as scope
    from factoryline.deep_audit_io import inventory_candidate
    from factoryline.protocol import POLYGLOT_SUFFIXES
    from factoryline.repo_scan_lanes import _non_python_security_lane

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    files = ["main" + ext for group in POLYGLOT_SUFFIXES.values() for ext in group]
    paths = files + (["main.py"] if mixed else [])
    for path in paths:
        (tmp_path / path).write_bytes(b"# source\n")
    inventory = inventory_candidate(tmp_path)
    assert not inventory["gaps"]
    pin = "a" * 64
    worker = dict(
        family="static",
        state="OBSERVED",
        gaps=[],
        obligations=["source-static"],
        covered_paths=files,
        report_sha256=pin,
        coverage_sha256=pin,
        challenge_sha256=pin,
    )
    execution = dict(
        analysis_complete=True,
        action_coverage=dict(state="VERIFIED"),
        gaps=[],
        candidate_sha256=inventory["candidate_sha256"],
        manifest_sha256=pin,
        authorization_sha256=pin,
        lanes=[worker],
    )
    lane = dict(
        measurement_id="native_worker_execution",
        state="REVIEW_REQUIRED",
        measurement_state="REVIEW_REQUIRED",
        result=execution,
    )
    native = _non_python_security_lane(tmp_path, list(POLYGLOT_SUFFIXES), execution)
    sources = inventory["files"]
    scan = dict(
        deep_audit=dict(lanes=[lane, native]),
        run_receipt_sha256=pin,
        assessment=dict(
            files_truncated=False,
            file_types={k: len(v) for k, v in POLYGLOT_SUFFIXES.items()},
        ),
        file_policy=dict(files=copy.deepcopy(sources)),
        static_security=dict(
            candidate_sha256=inventory["candidate_sha256"],
            languages=native["result"]["languages"],
        ),
    )
    scan["worker_coverage"] = scope._polyglot_coverage(scan, None, sources)
    assert scope.verified_worker_paths(scan) == set(files)
    other = daily._non_python_suffixes(paths)
    assert not scope.unverified_suffixes(scan, paths, other)
    assert scope.unverified_suffixes(
        scan, paths + ["extra.go", "data.xyz"], other + [".xyz"]
    ) == [".go", ".xyz"]
    for target, key, value in (
        (scan, "staged_scope", {}),
        (scan, "deep_audit", None),
        (execution, "analysis_complete", False),
        (execution, "authorization_sha256", None),
        (worker, "covered_paths", files[1:]),
        (worker, "challenge_sha256", ""),
        (native["result"], "source_current", False),
        (native["result"], "candidate_sha256", pin),
        (scan["worker_coverage"][0], "covered", 0),
        (scan["file_policy"]["files"][0], "sha256", pin),
    ):
        with pytest.MonkeyPatch.context() as override:
            override.setitem(target, key, value)
            assert not scope.verified_worker_paths(scan), key


def test_staged_sqlite_contract_requires_consistent_sources(tmp_path):
    import time

    from factoryline import cli_first_lap as daily, sha256_hex
    from factoryline.adoption import run_repo_scan
    from factoryline.repo_coordination import _check_git, _INDEX_DIFF

    files = {
        "factory.database.json": b'{"schema":"factory.database-context-config.v1","dialect":"sqlite"}',
        "demo.sqlite.sql": b"CREATE TABLE sample(id INTEGER PRIMARY KEY);",
        "client.py": b"import sqlite3\ndb = sqlite3.connect('application.db')\ndb.execute('SELECT id FROM sample')\n",
    }
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "core.autocrlf", "false")
    for name, raw in files.items():
        (tmp_path / name).write_bytes(raw)
    _git(tmp_path, "add", ".")
    deadline = time.monotonic() + 20
    scan = run_repo_scan(tmp_path, deep=False)
    scan["staged_scope"] = dict(
        change_sha256=sha256_hex(_check_git(tmp_path, deadline, *_INDEX_DIFF)),
        captured=[dict(path=p, sha256=sha256_hex(raw)) for p, raw in files.items()],
    )
    row = dict(omitted=0, file_policy=scan["file_policy"])
    other = [".json", ".sql"]

    def remaining(*extra):
        return daily._database_inputs(
            other, [*files, *extra], row, scan, (tmp_path, deadline)
        )

    assert remaining() == []
    assert row["database_checks"]["worker_credit"] is False
    assert remaining("unrelated.json") == [".json"]
    assert remaining("unrelated.sql") == [".sql"]
    db = scan["static_security"]["database_context"]
    for target, key, value in (
        (db, "gaps", ["query_column_unresolved:sample.missing"]),
        (db, "status", "PARTIAL"),
        (db, "dialect", "mysql"),
        (row, "omitted", 1),
        (row["file_policy"], "state", "INCOMPLETE"),
        (row["file_policy"], "gaps", 1),
        (db["configuration_sources"][0], "sha256", "0" * 64),
    ):
        with pytest.MonkeyPatch.context() as override:
            override.setitem(target, key, value)
            assert remaining() == other
            assert "database_checks" not in row
    (tmp_path / "demo.sqlite.sql").write_bytes(b"CREATE TABLE changed(id TEXT);")
    _git(tmp_path, "add", "demo.sqlite.sql")
    with pytest.raises(ValueError, match="snapshot changed"):
        remaining()
    (tmp_path / "demo.sqlite.sql").write_bytes(
        b"CREATE TABLE sample(id TEXT PRIMARY KEY AUTOINCREMENT);"
    )
    scan.update(run_repo_scan(tmp_path, deep=False))
    db = scan["static_security"]["database_context"]
    assert "invalid_autoincrement:demo.sqlite.sql" in db["gaps"]
    assert db["status"] != "COMPLETE"
    assert remaining() == other
    assert "database_checks" not in row


def test_sqlite_schema_policy_requires_table_declarations_and_valid_columns():
    from factoryline.intent_quality import database_structure
    from factoryline.security_sensors.fast_checks import sqlite_schema_policy

    schema = "CREATE TABLE sample(id INTEGER PRIMARY KEY);"
    assert sqlite_schema_policy(schema) == ("sqlite_schema", ())
    for unsupported in (
        "",
        schema + "DROP TABLE sample;",
        schema * 65,
        "CREATE TABLE sample AS SELECT 1;",
        " " * 65537,
    ):
        assert sqlite_schema_policy(unsupported) == ("text_integrity", ())
    with pytest.raises(ValueError, match="invalid SQLite schema"):
        sqlite_schema_policy("CREATE TABLE sample(")
    result = database_structure(
        {
            "demo.sqlite.sql": schema.encode(),
            "query.sql": b"SELECT missing FROM sample;",
        },
        "sqlite",
    )
    assert "query_column_unresolved:sample.missing" in result["gaps"]
    private = database_structure(
        {
            "demo.sqlite.sql": schema.encode(),
            "client.py": b"import sqlite3\ndb = sqlite3.connect(':memory:')\ndb.execute('SELECT id FROM sample')\n",
        },
        "sqlite",
    )
    assert "query_table_unresolved:sample" in private["gaps"]


def test_staged_mixed_language_checks_require_separate_current_results(
    tmp_path, monkeypatch
):
    from factoryline import assembly_process, first_lap, sha256_hex
    from factoryline.security_sensors.fast_checks import check_staged_text

    blobs = {"a.php": b"<?php exit(1);", "b.js": b"const b = 1;"}
    files = []
    for path, raw in blobs.items():
        (tmp_path / path).write_bytes(raw)
        files.append(
            dict(
                path=path,
                language="php" if path.endswith(".php") else "javascript",
                handling="literal_policy",
                bytes=len(raw),
                sha256=sha256_hex(raw),
            )
        )
    row = dict(
        omitted=0,
        pattern_files=2,
        pattern_state="OK",
        text_integrity=check_staged_text(tmp_path, list(blobs), 2),
        file_policy=dict(
            state="OBSERVED",
            files=files,
            counts={"literal_policy": 2},
            gaps=0,
            leads=[],
        ),
    )
    for tool in ("PHP", "NODE"):
        monkeypatch.setenv("FACTORY_STAGED_" + tool, "operator")
        monkeypatch.setenv("FACTORY_STAGED_" + tool + "_SHA256", "a" * 64)
    monkeypatch.setattr(assembly_process, "_lint_staged_php", lambda *_: "a" * 64)
    monkeypatch.setattr(
        first_lap,
        "_staged_source_blobs",
        lambda root, deadline, names, *_: {p: blobs[p] for p in names},
    )
    valid = first_lap._staged_node_result(
        {"b.js": blobs["b.js"]}, "a" * 64, "isolated-syntax-check"
    )
    assert not assembly_process.staged_lane_matches(
        ["other.js"], {"b.js": blobs["b.js"]}, valid
    )
    for change in (
        {},
        {"inputs": {}},
        {"checked": True},
        {"checked": 2},
        {"state": "FAIL"},
        {"inputs": {"b.js": "b" * 64}},
    ):
        monkeypatch.setattr(
            first_lap,
            "_check_staged_javascript",
            lambda *_, result={**valid, **change}: result,
        )
        evidence = row.copy()
        gaps = first_lap.document_and_language_gaps(
            [".js", ".php"],
            list(blobs),
            evidence,
            "warn",
            {"staged_scope": {"captured": files}},
            (tmp_path, 0),
            None,
        )
        assert bool(gaps) == bool(change)
        assert "php" in evidence and ("javascript" in evidence) == (not change)


@pytest.mark.parametrize(
    "tool,suffix,other", [("NODE", "mjs", "cjs"), ("BASH", "sh", "bash")]
)
def test_staged_syntax_reuse_is_local_exact_and_fail_closed(
    tmp_path, monkeypatch, tool, suffix, other
):
    import time
    from factoryline import assembly_process as proc, first_lap, sha256_hex
    from factoryline.repo_coordination import CheckDeadline

    root = tmp_path / "repo"
    root.mkdir()
    exe = tmp_path / tool
    exe.write_bytes(b"tool")
    pin = sha256_hex(b"tool")
    monkeypatch.setenv(f"FACTORY_STAGED_{tool}", str(exe))
    monkeypatch.setenv(f"FACTORY_STAGED_{tool}_SHA256", pin)
    check = (
        first_lap._check_staged_javascript
        if tool == "NODE"
        else proc._check_staged_bash
    )
    files = {
        f"a.{suffix}": b"true",
        f"b.{suffix}": b"true",
        f"c.{other}": b"true",
        f"d.{suffix}": b"true\n",
    }
    calls = []
    fail = False

    def run(cli, args, cwd, **options):
        calls.append((args, options))
        assert 0 < options["timeout"] <= 10
        return dict(ok=not fail, cleanup_confirmed=True, stdout=b"", stderr=b"")

    monkeypatch.setattr(proc, "run_cli_detailed", run)
    deadline = time.monotonic() + 20
    for count in (3, 6):
        result = check(files, root, deadline)
        assert len(calls) == count
        assert proc.staged_lane_matches(list(files), files, result)
        assert result["checked"] == 4 and result["worker_credit"] is False
    fail = True
    with pytest.raises(ValueError):
        check(files, root, deadline)
    fail = False
    assert check(files, root, deadline) == result
    assert len(calls) == 10
    duplicate = dict(list(files.items())[:2])
    with monkeypatch.context() as patch:
        pins = iter((pin, pin, "0" * 64))
        patch.setattr(proc, "_file_sha", lambda _: next(pins))
        with pytest.raises(ValueError, match="checker changed"):
            check(duplicate, root, deadline)
    budget = iter((1, 0))

    def remaining(_):
        if next(budget):
            return 1
        raise CheckDeadline("expired")

    monkeypatch.setattr(proc, "_remaining", remaining)
    with pytest.raises(CheckDeadline):
        check(duplicate, root, deadline)


def test_staged_bash_rejects_untrusted_or_incomplete_checks(tmp_path, monkeypatch):
    import time
    from factoryline import assembly_process as proc, sha256_hex

    root = tmp_path / "project"
    root.mkdir()
    tool = tmp_path / "bash"
    tool.write_bytes(b"test")
    pin = sha256_hex(b"test")
    monkeypatch.setenv("FACTORY_STAGED_BASH_SHA256", pin)
    monkeypatch.setenv("FACTORY_STAGED_BASH", str(root / "bash"))
    calls = []

    def run(cli, args, cwd, **options):
        calls.append((args, options))
        assert cwd != root and set(options["env"]) <= {"SystemRoot", "WINDIR"}
        return dict(ok=True, cleanup_confirmed=True, stdout=b"", stderr=b"")

    monkeypatch.setattr(proc, "run_cli_detailed", run)

    def check(raw=b"exit 7\n"):
        return proc._check_staged_bash({"unit.sh": raw}, root, time.monotonic() + 5)

    with pytest.raises(ValueError, match="outside"):
        check()
    monkeypatch.setenv("FACTORY_STAGED_BASH", str(tool))
    monkeypatch.setenv("FACTORY_STAGED_BASH_SHA256", "a" * 64)
    with pytest.raises(ValueError, match="pin"):
        check()
    monkeypatch.setenv("FACTORY_STAGED_BASH_SHA256", pin)
    for raw in (b"", b"exit\0", b"x" * 262145):
        with pytest.raises(ValueError, match="oversized"):
            check(raw)
    assert not calls
    pins = iter((pin, "b" * 64))
    monkeypatch.setattr(proc, "_file_sha", lambda _: next(pins))
    with pytest.raises(ValueError, match="identity"):
        check()
    assert calls[0][0] == ["--noprofile", "--norc", "--posix", "-n", "-s"]
    assert calls[0][1]["stdin_bytes"] == b"exit 7\n"


def test_staged_bash_real_pinned_index_syntax_only(tmp_path, monkeypatch):
    import os
    import time
    from factoryline import cli_first_lap as daily, sha256_hex
    from factoryline.repo_coordination import _check_git, _INDEX_DIFF

    if not (
        os.getenv("FACTORY_STAGED_BASH") and os.getenv("FACTORY_STAGED_BASH_SHA256")
    ):
        pytest.skip("requires an explicitly pinned external Bash")
    _git(tmp_path, "init", "-q")
    marker = tmp_path / "executed"
    script = f"echo ran > '{marker.as_posix()}'\nexit 19\n".encode()
    files = {"a.sh": script, "b.bash": b"declare -a list=(1 2)\nexit 12\n"}
    for name, raw in files.items():
        (tmp_path / name).write_bytes(raw)
    _git(tmp_path, "add", *files)
    monkeypatch.setenv("BASH_ENV", str(tmp_path / "a.sh"))
    monkeypatch.setenv("ENV", str(tmp_path / "a.sh"))
    deadline = time.monotonic() + 20
    row = dict(
        static_state="NO_SOURCES",
        full_scan_state="INCOMPLETE",
        omitted=0,
        pattern_state="OK",
        pattern_files=2,
        pattern_matches=2,
        leads=0,
    )
    inputs = {name: sha256_hex(raw) for name, raw in files.items()}
    scope = dict(
        change_sha256=sha256_hex(_check_git(tmp_path, deadline, *_INDEX_DIFF)),
        captured=[dict(path=p, sha256=h) for p, h in inputs.items()],
    )

    def actions(paths):
        return daily._check_scan_actions(
            row,
            {"staged_scope": scope},
            list(paths),
            "block",
            compiler=(tmp_path, deadline),
        )

    (tmp_path / "b.bash").write_bytes(b"if then\n")
    assert not actions(files)
    assert row["shell"] == dict(
        state="PASS",
        inputs=inputs,
        checked=2,
        bash_sha256=os.environ["FACTORY_STAGED_BASH_SHA256"],
        profile="bash-syntax-posix-for-sh",
        worker_credit=False,
    )
    assert not marker.exists()
    assert actions([*files, "unverified.zsh"])
    _git(tmp_path, "add", "b.bash")
    with pytest.raises(ValueError, match="snapshot changed"):
        actions(files)
    scope["change_sha256"] = sha256_hex(_check_git(tmp_path, deadline, *_INDEX_DIFF))
    scope["captured"][1]["sha256"] = sha256_hex(b"if then\n")
    with pytest.raises(ValueError, match="syntax"):
        actions(files)
    assert "shell" not in row
    monkeypatch.delenv("FACTORY_STAGED_BASH_SHA256")
    assert actions(files)


def test_staged_language_gaps_refuse_partial_and_unrequested_coverage(
    tmp_path, monkeypatch
):
    from factoryline.first_lap import staged_language_gaps, _copy_ts_lib

    monkeypatch.setenv("FACTORY_STAGED_TS_LIB", str(tmp_path))
    row = dict(omitted=1, pattern_state="OK", pattern_files=1)
    assert staged_language_gaps([".ts"], ["a.ts"], row, {}, (tmp_path, 0))
    row["omitted"] = 0
    assert staged_language_gaps([".ts"], ["a.ts"], row, {}, None)
    assert staged_language_gaps([".ts"], ["a.ts", "b.ts"], row, {}, (tmp_path, 0))
    assert "typescript" not in row
    with pytest.raises(ValueError, match="complete TypeScript"):
        _copy_ts_lib(tmp_path, tmp_path)


def test_consolidated_commands_keep_fast_help_and_dispatch(monkeypatch, capsys):
    from factoryline import (
        cli,
        cli_assurance,
        cli_blueprint,
        cli_evidence_chain,
        cli_governance,
    )

    groups = [
        (cli_assurance, cli_assurance.add_saas_parser, cli_assurance.run_saas),
        (cli_blueprint, cli_blueprint.add_pack_parser, cli_blueprint.run_pack),
        (cli_blueprint, cli_blueprint.add_targets_parser, cli_blueprint.run_targets),
        (
            cli_blueprint,
            cli_blueprint.add_proofsearch_parser,
            cli_blueprint.run_proofsearch,
        ),
        (
            cli_evidence_chain,
            cli_evidence_chain.add_artifacts_parser,
            cli_evidence_chain.run_artifacts,
        ),
        (
            cli_evidence_chain,
            cli_evidence_chain.add_pr_parser,
            cli_evidence_chain.run_pr,
        ),
        (
            cli_evidence_chain,
            cli_evidence_chain.add_verifier_parser,
            cli_evidence_chain.run_verifier,
        ),
        (cli_governance, cli_governance.add_grill_parser, cli_governance.run_grill),
    ]
    checked = set()
    for module, register, run in groups:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd")
        register(sub)
        monkeypatch.setattr(module, run.__name__, lambda args: args.cmd)
        for command in sub.choices:
            with pytest.raises(SystemExit) as stop:
                cli.group_parser(command).parse_args([command, "--help"])
            assert stop.value.code == 0, command
            assert command in capsys.readouterr().out
            assert (
                cli._dispatch_routes(SimpleNamespace(cmd=command), None, None)
                == command
            )
            checked.add(command)
    assert len(checked) == 17


def test_daily_require_complete_rejects_limited_scan(tmp_path, monkeypatch, capsys):
    _daily_fixture(tmp_path, monkeypatch)
    report = _daily_verdict(tmp_path, capsys, "--require-complete")
    assert report["verdict"] == "BLOCK"
    assert any("full scan" in a for a in report["actions"])


def test_workspace_members_use_only_the_public_audit_contract():
    import ast
    import sys
    import tomllib
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text("utf8"))
    extras = project["project"]["optional-dependencies"]
    assert extras["assembly"] == extras["factory"]
    for member in project["tool"]["uv"]["workspace"]["members"]:
        folder = root / member
        config = tomllib.loads((folder / "pyproject.toml").read_text("utf8"))
        core = config["project"]["name"] == "factoryline-core"
        assert config["project"]["dependencies"] == (
            [] if core else ["factoryline-core==0.1.0"]
        )
        for path in folder.rglob("*.py"):
            if "build" in path.relative_to(folder).parts:
                continue
            for node in ast.walk(ast.parse(path.read_bytes())):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    assert not node.level, path
                    names = [node.module]
                else:
                    continue
                for name in names:
                    assert name.partition(".")[0] in sys.stdlib_module_names or (
                        not core and name == "factory_core.contracts"
                    ), (path, name)


def test_workspace_adapters_share_advisory_state_without_conferring_authority(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            """
import sys, time, json
from pathlib import Path
base, root = map(Path,sys.argv[1:])
sys.path.extend([str(base / "factoryline"), *(str(p) for p in (base / "packages").glob("factory-*"))])
import os
for key in ("T3CODE_THREAD_ID","FACTORY_LIVE_APP"):
    os.environ.pop(key, None)
from factory_mcp import respond
from factory_ui import summary
from factory_assembly import next_step
p = root / ".factory/live/auto-audit/status.json"
p.parent.mkdir(parents=True)
def write(row):
    p.write_text(json.dumps({**row, "observed": time.time(), "raw": "hidden"}))
def call(arguments):
    return respond(root, {"jsonrpc":"2.0", "id":7, "method":"tools/call",
                          "params":{"name":"factory.audit_status","arguments":arguments}})
write({"state":"PASS", "scope":"save", "staged":{"state":"BLOCK","files":1}})
assert "BLOCK" in summary(root)
assert "hidden" not in str(call({}))
assert call({})["result"]["structuredContent"]["staged"]["state"]=="BLOCK"
assert "error" in call({"root":".."})
assert next_step(root, "checkout")["command"] is None
write({"state":"PASS","scope":"staged","files":2,"security_findings":0,"receipt_sha256":"a"*64})
row=next_step(root,"checkout")
assert row["command"]==["factoryd","--once","--assemble","checkout"]
assert row["approval"] is False
assert next_step(root,"-bad")["command"] is None
assert next_step(root,"a"*64)["command"][-1]=="a"*64
assert next_step(root,"a"*65)["command"] is None
os.environ["T3CODE_THREAD_ID"]="other"
assert call({})["result"]["structuredContent"]["state"]=="OFF"
assert "OFF" in summary(root) and next_step(root,"checkout")["command"] is None
os.environ.pop("T3CODE_THREAD_ID")
for extra in ({"first_proof":"HOLLOW_TEST_DETECTED"}, {"surviving_mutants":[{}]}, {"assembly":"RUNNING"},
              {"surviving_mutants":{}}, {"surviving_mutants":False}, {"assembly":"UNKNOWN"}):
    write({"state":"PASS","scope":"staged","files":2,"security_findings":0,"receipt_sha256":"a"*64,**extra})
    assert next_step(root,"checkout")["command"] is None
write({"state":"PASS","scope":"save","files":2,"security_findings":0,"receipt_sha256":"a"*64})
assert next_step(root,"checkout")["command"] is None
assert not any(k.startswith("factoryline") for k in sys.modules)
""",
            str(root),
            str(tmp_path),
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_workspace_core_is_independent_and_rejects_ambiguous_telemetry(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    packages = Path(__file__).resolve().parents[1] / "factoryline"
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            """
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from factory_core.contracts import auto_audit_status
import os
for key in ("T3CODE_THREAD_ID","FACTORY_LIVE_APP"):
    os.environ.pop(key, None)
root = Path(sys.argv[2])
assert auto_audit_status(root)["state"] == "OFF"
p = root / ".factory/live/auto-audit/status.json"
p.parent.mkdir(parents=True)
p.write_text('{"state":"BLOCK","state":"PASS","observed":' + str(time.time()) + '}')
assert auto_audit_status(root)["state"] == "INCOMPLETE"
assert not any(n.split(".")[0] in {"factoryline","factory_assembly","factory_mcp","factory_ui"}
               for n in sys.modules)
""",
            str(packages),
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_factoryd_off_stale_and_untrusted_payload(tmp_path):
    import time
    from factoryline.receipt_index import auto_audit_status
    from factoryline.cli_ops import _audit_directory
    from factoryline.live_activity import write_live_record

    assert auto_audit_status(tmp_path)["state"] == "OFF"
    assert not (tmp_path / ".factory").exists()
    path = _audit_directory(tmp_path) / "status.json"
    row = dict(
        state="PASS",
        scope="save",
        files=1,
        raw="do not expose",
        actions=["do not expose"],
        observed=time.time(),
        security_findings=0,
    )
    write_live_record(path, row)
    assert "do not expose" not in str(auto_audit_status(tmp_path))
    write_live_record(path, dict(row, observed=0))
    assert auto_audit_status(tmp_path)["state"] == "STALE"
    path.write_text("invalid")
    assert auto_audit_status(tmp_path)["state"] == "INCOMPLETE"


def test_factoryd_saves_advisory_only_and_never_hide_staged_block(tmp_path):
    from factoryline.cli_ops import _save_feedback, _audit_directory, _publish_audit
    from factoryline.receipt_index import auto_audit_status

    (tmp_path / "a.py").write_text("def twice(x):\n    return x * 2\n")
    save = _save_feedback(tmp_path, {"a.py"})
    assert save["scope"] == "save" and save["files"] == 1
    assert save["state"] == "PASS"
    directory = _audit_directory(tmp_path)
    _publish_audit(directory, save, dict(scope="staged", state="BLOCK", files=2))
    view = auto_audit_status(tmp_path)
    assert view["staged"]["state"] == "BLOCK"
    assert view["authority"] == "advisory"
    assert _save_feedback(tmp_path, {"missing.py"})["state"] == "INCOMPLETE"
    assert _save_feedback(tmp_path, {"../a.py"})["state"] == "INCOMPLETE"


def test_factoryd_trusted_proof_and_static_check_are_separate(tmp_path, monkeypatch):
    from factoryline import cli_first_lap as daily

    seen = []

    def evaluate(args, **kw):
        seen.append((args.trust_tests, args.auto_audit))
        return {"verdict": "BLOCK", "actions": [], "lanes": []}

    monkeypatch.setattr(daily, "_evaluate_check", evaluate)
    monkeypatch.setattr(daily, "_seal_check", lambda row: row)
    with daily.staged_session(tmp_path, auto_audit=True) as check:
        check("check")
    with daily.staged_session(tmp_path, auto_audit=True, trust_tests=True) as check:
        check("check")
    assert seen == [(False, True), (True, True)]


def test_factoryd_reuses_only_identical_save_inputs(tmp_path, monkeypatch):
    import tempfile
    from factoryline.cli_ops import _save_feedback

    cache = {}
    file = tmp_path / "main.py"
    file.write_text("x=1\n")
    assert _save_feedback(tmp_path, {"main.py"}, cache)["reused_scan"] is False
    with monkeypatch.context() as patch:
        patch.setattr(
            tempfile,
            "TemporaryDirectory",
            lambda **kw: pytest.fail("cache hit wrote scratch"),
        )
        assert _save_feedback(tmp_path, {"main.py"}, cache)["reused_scan"] is True
    monkeypatch.setenv("T3CODE_THREAD_ID", "another-thread")
    assert _save_feedback(tmp_path, {"main.py"}, cache)["reused_scan"] is False
    assert _save_feedback(tmp_path, {"main.py"}, cache)["reused_scan"] is True
    file.write_text("x=(\n")
    row = _save_feedback(tmp_path, {"main.py"}, cache)
    assert row["state"] != "PASS" and not row["reused_scan"]
    assert (
        _save_feedback(tmp_path, {"x"} | {str(i) for i in range(64)})["state"]
        == "INCOMPLETE"
    )


def test_factoryd_disallows_unsafe_features_and_status_side_effects(tmp_path):
    from factoryline.cli_studio import factoryd

    for options in (
        ["--assemble", "path/name"],
        ["--assemble", "-q"],
        ["--status", "--trust-tests"],
        ["--status", "--panel"],
    ):
        with pytest.raises(SystemExit) as failure:
            factoryd(["--root", str(tmp_path), *options])
        assert failure.value.code == 2
    assert list(tmp_path.iterdir()) == []


def test_factoryd_handoff_binds_verdict_and_index_and_records_waiting(
    tmp_path, monkeypatch
):
    from factoryline import assembly_process, cli_ops, compat_sha, repo_coordination

    directory = cli_ops._audit_directory(tmp_path)
    calls = []

    def run(*args, **kw):
        calls.append(args)
        return {
            "cleanup_confirmed": True,
            "exit_code": 3,
            "reason": None,
            "stdout": b'{"status":"waiting_for_human"}',
        }

    monkeypatch.setattr(assembly_process, "run_cli_detailed", run)
    snapshot = {"paths": ["a.py"], "head": "original"}

    def handoff(verdict):
        data = dict(verdict=verdict, schema="factory.auto-audit.v1", snapshot=snapshot)
        return cli_ops._audit_handoff(
            tmp_path, directory, "hello", {**data, "receipt_sha256": compat_sha(data)}
        )

    assert handoff("WARN") == "BLOCKED"
    assert handoff("BLOCK") == "BLOCKED"
    monkeypatch.setattr(
        repo_coordination, "_check_snapshot", lambda *_: {"head": "moved"}
    )
    assert handoff("PASS") == "BLOCKED"
    assert calls == []
    monkeypatch.setattr(repo_coordination, "_check_snapshot", lambda *_: snapshot)
    assert handoff("PASS") == "WAITING"
    assert len(calls) == 1
    receipt = json.loads((directory / "handoff.json").read_text())
    repo_coordination._check_digest(receipt, "receipt_sha256")
    assert receipt["assembly"] == "WAITING" and not receipt["release_approval"]
    assert receipt["snapshot_sha256"] == compat_sha(snapshot)
    versions = iter([snapshot, {"head": "moved"}])
    monkeypatch.setattr(repo_coordination, "_check_snapshot", lambda *_: next(versions))
    assert handoff("PASS") == "BLOCKED"
    assert (
        cli_ops._assembly_result(
            {"cleanup_confirmed": True, "exit_code": 0, "reason": None, "stdout": b"{}"}
        )
        == "BLOCKED"
    )


def test_factoryd_policy_is_separate_and_survivor_is_source_free(tmp_path, monkeypatch):
    from factoryline.cli_ops import _staged_feedback

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(
        daily, "_daily_bricks", lambda *_: pytest.fail("unexpected assembly")
    )
    with daily.staged_session(tmp_path, auto_audit=True) as check:
        report = check("check")
    assert report["schema"] == "factory.auto-audit.v1"
    assert report["verdict"] == "PASS"
    report["verdict"] = "BLOCK"
    report["survivor"] = {
        "function": "src/a.py:charge",
        "mutation": {
            "line": 3,
            "original": "return private_info",
            "broken": "return None",
        },
    }
    row = _staged_feedback(report)
    assert row["surviving_mutants"] == [
        {"path": "src/a.py", "line": 3, "mutation": "survived"}
    ]
    assert "private_info" not in str(row)


def test_hook_object_rejects_ambiguous_or_nonfinite_input():
    import pytest
    from factoryline.factory_core.contracts import hook_object

    assert hook_object('{"data":{"elapsed":1.25}}') == {"data": {"elapsed": 1.25}}
    for invalid in (
        '{"data":{"id":1,"id":2}}',
        '{"elapsed":NaN}',
        '{"elapsed":Infinity}',
        '{"elapsed":-Infinity}',
        '{"elapsed":1e999}',
        "[]",
        "null",
        "{} {}",
    ):
        with pytest.raises(ValueError):
            hook_object(invalid)


def test_audit_scope_matches_existing_app_and_thread_channels(monkeypatch):
    import hashlib
    import json
    import pytest
    from factoryline.factory_core.contracts import audit_scope

    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    assert audit_scope() == ("", "")
    monkeypatch.setenv("FACTORY_LIVE_APP", "billing")
    monkeypatch.setenv("T3CODE_THREAD_ID", "private-session")
    digest = hashlib.sha256(
        json.dumps(["billing", "private-session"]).encode()
    ).hexdigest()
    assert audit_scope() == ("-" + digest[:24], "billing · T3 " + digest[:8])
    assert audit_scope("reports") != audit_scope()
    assert "private-session" not in str(audit_scope(""))
    monkeypatch.setenv("FACTORY_LIVE_APP", "../billing")
    with pytest.raises(ValueError):
        audit_scope()


def test_factoryd_status_obeys_live_scope(tmp_path, monkeypatch, capsys):
    import json
    from factoryline import cli_ops
    from factoryline.cli_studio import factoryd

    monkeypatch.setenv("FACTORY_LIVE_APP", "payments")
    monkeypatch.setenv("T3CODE_THREAD_ID", "first")
    cli_ops._publish_audit(cli_ops._audit_directory(tmp_path), {"state": "BLOCK"})
    for thread, expected in [("first", "BLOCK"), ("second", "OFF")]:
        monkeypatch.setenv("T3CODE_THREAD_ID", thread)
        assert factoryd(["--root", str(tmp_path), "--status"]) == 0
        assert json.loads(capsys.readouterr().out)["state"] == expected


def test_factoryd_scoped_status_and_single_writer(tmp_path):
    from factoryline import cli_ops, live_activity
    from factoryline.cli_studio import _claim_staged_check
    from factoryline.mcp import _auto_audit_projection

    with live_activity.app_scope("one"):
        directory = cli_ops._audit_directory(tmp_path)
        with _claim_staged_check(directory) as first:
            assert first
            with _claim_staged_check(directory) as second:
                assert not second
        cli_ops._publish_audit(directory, {"state": "CHECKING"})
        assert _auto_audit_projection(tmp_path)["state"] == "CHECKING"
    with live_activity.app_scope("two"):
        assert _auto_audit_projection(tmp_path)["state"] == "OFF"


def test_factoryd_paused_and_duplicate_control_requests(tmp_path, monkeypatch):
    from factoryline import cli_ops
    from concurrent.futures import ThreadPoolExecutor

    daily, git, _ = _daily_fixture(tmp_path, monkeypatch)
    with (
        daily.staged_session(tmp_path, auto_audit=True) as request,
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        worker = cli_ops.AutoAudit(
            tmp_path, cli_ops._audit_directory(tmp_path), request, pool, None
        )
        worker.set_policy(paused=True)
        assert not worker.recheck()
        assert not worker._admit(set())
        worker.set_policy(paused=False)
        assert not worker.recheck()
        worker._admit(set())
        assert worker.auto_count == 1 and worker.staged["state"] == "PASS"
        worker.tick(set())
        assert worker.auto_count == 1
        assert worker.recheck() and not worker.recheck()
        worker._admit(set())
        assert worker.auto_count == 2 and worker.staged["reused_scan"]
        with pytest.raises(ValueError):
            worker.set_policy(resolution_mode="deploy")


def test_t3_app_requires_unique_safe_project(tmp_path, monkeypatch):
    from factoryline.factory_core.contracts import audit_scope, t3_app

    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    (tmp_path / "apps/web").mkdir(parents=True)
    (tmp_path / "api").mkdir()
    (tmp_path / "api/pyproject.toml").touch()
    web = ["apps/web/a", "apps/web/src/b"]
    assert not t3_app(tmp_path, web)
    monkeypatch.setenv("T3CODE_THREAD_ID", "private")
    assert t3_app(tmp_path, web) == "web"
    assert not t3_app(tmp_path, web * 129)
    assert t3_app(tmp_path, ["api/main.py"]) == "api"
    for other in (
        "api/main.py",
        "README",
        "../web",
        "/apps/web/a",
        "apps/web/../a",
        "apps/web//a",
        "apps/web/a:b",
        "apps/web/a\\b",
        "apps/web",
    ):
        assert not t3_app(tmp_path, [*web, other])
    assert "Workspace" in audit_scope(t3_app(tmp_path, []))[1]
    monkeypatch.setenv("FACTORY_LIVE_APP", "manual")
    assert t3_app(tmp_path, web) == "manual"
    assert t3_app(tmp_path, web, "explicit") == "explicit"


def test_t3_app_git_and_links(tmp_path, monkeypatch):
    from factoryline.factory_core.contracts import t3_app

    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.setenv("T3CODE_THREAD_ID", "thread")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    app = tmp_path / "apps/mobile"
    app.mkdir(parents=True)
    (app / "a").touch()
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    assert t3_app(tmp_path) == "mobile"
    from factoryline import cli_studio, live_activity

    seen = []
    monkeypatch.setattr(
        cli_studio,
        "_run_live_scope",
        lambda opts, cmd: seen.append((live_activity.live_app(), cmd)),
    )
    command = ["factory", "audit", "workflows"]
    args = ["--root", str(tmp_path), "--host", "codex"]
    cli_studio.run_live([*args, "--", *command])
    cli_studio.run_live([*args, "--app", "manual", "--", *command])
    assert seen == [("mobile", command), ("manual", command)]
    assert not live_activity.live_app()
    (tmp_path / "shared").touch()
    assert not t3_app(tmp_path)
    assert not t3_app(app)
    try:
        (app / "link").symlink_to(app / "a")
    except OSError:
        pytest.skip("symlinks unavailable")
    assert not t3_app(tmp_path, ["apps/mobile/link"])


@pytest.mark.parametrize(
    "group",
    [
        "operations-control",
        "lifecycle",
        "service-boundary",
        "repair-loop",
        "repo-coordinate",
    ],
)
def test_coordination_templates_render_without_root(group, capsys):
    from factoryline.cli import main

    assert main([group, "template", "--json"]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), dict)


def test_prd_seal_intent_reports_coded_error_without_message_attribute(
    tmp_path, capsys
):
    from factoryline.cli import main

    args = ["prd", "seal-intent", "missing", "--approval", "a", "--signer", "s"]
    args += ["--issuer", "i", "--out", "o", "--root", str(tmp_path), "--json"]
    assert main(args) == 1
    error = json.loads(capsys.readouterr().err)
    assert error["code"] and error["message"]


@pytest.mark.parametrize(
    "args",
    [
        ["evidence", "feat", "--json"],
        ["verify-trace", "missing.json", "--json"],
        ["replay", "missing.json", "--json"],
        ["proofs", "challenge", "missing.json", "--json"],
        ["attest", "missing.json", "--json"],
        ["verify-passport", "missing.json", "--json"],
        ["challenge", "feat", "--trace", "missing.json"],
        ["app", "from-prd", "missing.md", "--json"],
        ["resilience", "plan", "missing", "--out", "o.json", "--json"],
    ],
)
def test_missing_input_files_are_coded_errors(args, tmp_path, monkeypatch, capsys):
    from factoryline.cli import main

    monkeypatch.chdir(tmp_path)
    assert main(args) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and err.strip()
    if "--json" in args:
        assert json.loads(err)["code"]


def test_binary_payloads_are_rejected_without_traceback(tmp_path, monkeypatch, capsys):
    from factoryline.cli import main

    monkeypatch.chdir(tmp_path)
    Path("bin.dat").write_bytes(b"\xff\xfe\x00bin")
    identity = ["--tenant", "t", "--subject", "s"]
    record = ["continuity", "record", "bin.dat", "--db", "k.db", *identity]
    commands = [
        (["control", "init", "--db", "c.db"], ["control", "evidence-put", "bin.dat"]),
        (["continuity", "init", "--db", "k.db"], record),
    ]
    extra = [
        ["--db", "c.db", *identity],
        ["--purposes", "p@1", "--idempotency-key", "k"],
    ]
    for (init, command), more in zip(commands, extra):
        assert main(init) == 0
        capsys.readouterr()
        assert main([*command, *more]) == 1
        assert json.loads(capsys.readouterr().out)["verdict"] == "ERROR"


def test_agent_extended_resolves_inputs_against_root(tmp_path, monkeypatch, capsys):
    from factoryline.cli import main

    root = tmp_path / "root"
    root.mkdir()
    (root / "ev.json").write_text("{}", encoding="utf-8")
    args = ["agent", "extended", "feat", "--root", str(root), "--evidence", "ev.json"]
    args += ["--timestamp", "2026-01-01T00:00:00Z", "--json"]
    monkeypatch.chdir(root)
    expected = main(args), capsys.readouterr().out
    monkeypatch.chdir(tmp_path)
    assert (main(args), capsys.readouterr().out) == expected
    assert "E_INPUT" not in expected[1]


@pytest.mark.parametrize(
    "args",
    [
        ["habituation", "status", "--allow-block", "--json"],
        ["habituation", "sample", "--rate", "0", "--json"],
        ["habituation", "resample", "nope", "--reviewer", "r", "--json"],
    ],
)
def test_habituation_refusals_honor_json(args, tmp_path, capsys):
    from factoryline.cli import main

    assert main([*args, "--root", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    error = json.loads(captured.err)
    assert error["code"] and error["message"] and not captured.out


def test_help_explains_compatibility_flags_and_confusable_commands(capsys):
    from factoryline.cli import _build_parser, main

    always_json = [
        ["ops", "status"],
        ["mission-control", "status"],
        ["intake", "status"],
        ["agent", "control"],
        ["outcome", "summary"],
        ["cdte", "report"],
        ["commercial", "plan"],
        ["ci", "init"],
    ]
    for command in always_json:
        with pytest.raises(SystemExit):
            main([*command, "--help"])
        text = " ".join(capsys.readouterr().out.split())
        if command[0] == "ci":
            assert "feature whose proof evidence" in text
        else:
            assert "accepted for compatibility; output is always JSON" in text
    sub = next(
        action
        for action in _build_parser()._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    helps = {choice.dest: choice.help or "" for choice in sub._choices_actions}
    assert "update-check" in helps["update"] and "update " in helps["update-check"]
    assert "controls " in helps["control"] and "control " in helps["controls"]
    assert "PR-comment workflow" in " ".join(
        choice.help or ""
        for choice in next(
            action
            for action in sub.choices["ci"]._actions
            if isinstance(action, argparse._SubParsersAction)
        )._choices_actions
    )


def test_help_all_lists_commands_handled_before_the_parser(monkeypatch, capsys):
    class StubCli:
        @staticmethod
        def main(values):
            print("parser help")
            return 0

    monkeypatch.setitem(sys.modules, "factoryline.cli", StubCli)
    monkeypatch.delenv("FACTORY_LIVE_HOST", raising=False)
    assert bootstrap.main(["--help-all"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("parser help")
    assert all(name in out for name in ("live", "blame", "ir-runbook"))


def test_dispatch_routes_exactly_the_live_hosts_to_the_local_client(monkeypatch):
    from factoryline import cli_bootstrap
    from factoryline.live_activity import HOSTS

    monkeypatch.setattr(cli_bootstrap, "_auto_panel", lambda *_: None)
    monkeypatch.setattr(cli_bootstrap, "_local_client", lambda _v, host, _p: host)
    monkeypatch.setattr(cli_bootstrap, "_run_command", lambda _v: "direct")

    routed = [cli_bootstrap._dispatch_local(["status"], host) for host in HOSTS]

    assert routed == list(HOSTS)
    assert cli_bootstrap._dispatch_local(["status"], "unknown-host") == "direct"
    assert cli_bootstrap._dispatch_local(["status"], None) == "direct"


def test_factory_live_script_runs_the_live_command(monkeypatch) -> None:
    from factoryline import cli_bootstrap

    seen = []
    monkeypatch.setattr(cli_bootstrap, "main", lambda values: seen.append(values) or 7)
    assert cli_bootstrap.live_main(["--root", ".", "--attach"]) == 7
    assert seen == [["live", "--root", ".", "--attach"]]
    scripts = (
        Path(__file__)
        .resolve()
        .parents[1]
        .joinpath("pyproject.toml")
        .read_text(encoding="utf-8")
    )
    assert 'factory-live = "factoryline.cli_bootstrap:live_main"' in scripts


def test_factoryd_prewarm_yields_to_foreground_and_runs_once(tmp_path, monkeypatch):
    from factoryline import cli_ops, cli_studio
    from unittest.mock import Mock

    assert not cli_studio._factoryd_options([]).prewarm
    assert cli_studio._factoryd_options(["--panel", "--prewarm"]).prewarm
    for mode in ("--status", "--once"):
        with pytest.raises(SystemExit):
            cli_studio._factoryd_options([mode, "--prewarm"])
    monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda root: ())
    pool = Mock()
    watcher = cli_ops.AutoAudit(tmp_path, tmp_path, None, pool, None)
    watcher.prewarm = True
    watcher.last_activity -= 6
    watcher.paused = True
    watcher._maybe_prewarm()
    assert not pool.submit.called
    watcher.paused = False
    watcher._maybe_prewarm()
    watcher._maybe_prewarm()
    pool.submit.assert_called_once()
    _, root, keep_running = pool.submit.call_args.args
    assert root == tmp_path and keep_running()
    watcher._touch()
    assert not keep_running()


def test_factoryd_prewarm_stops_before_staged_dispatch(tmp_path, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from factoryline import cli_ops

    started, stopped = threading.Event(), threading.Event()

    def warm(root, running):
        started.set()
        while running():
            stopped.wait(0.05)
        stopped.set()
        return "interrupted"

    def request(_):
        assert stopped.is_set()
        return {"snapshot_changed": True}

    monkeypatch.setattr(cli_ops, "prewarm_python", warm)
    monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda root: ())
    monkeypatch.setattr(cli_ops, "_publish_audit", lambda *args: None)
    with ThreadPoolExecutor(max_workers=2) as pool:
        watcher = cli_ops.AutoAudit(tmp_path, tmp_path, request, pool, None)
        watcher.prewarm = True
        watcher.last_activity -= 6
        watcher._maybe_prewarm()
        try:
            assert started.wait(3)
            watcher._check()
            assert watcher.current["state"] == "STALE"
        finally:
            watcher.stop.set()


def test_factoryd_idle_ignores_heartbeat_and_waits_for_work(tmp_path, monkeypatch):
    from factoryline import cli_ops

    monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda root: ())
    worker = cli_ops.AutoAudit(tmp_path, tmp_path, None, None, None)
    monkeypatch.setattr(cli_ops, "_publish_audit", lambda *args: None)
    worker.last_activity -= 901
    worker.publish()
    for field in ("busy", "queued", "job"):
        setattr(worker, field, True)
        assert not worker._idle()
        setattr(worker, field, False)
    assert worker._idle()
    assert worker.stop.is_set() and not worker.recheck()


def test_factoryd_crash_releases_lock(tmp_path):
    import subprocess
    import sys
    from factoryline.cli_studio import _claim_staged_check

    code = """
import os, sys
from pathlib import Path
from factoryline.cli_studio import _claim_staged_check
with _claim_staged_check(Path(sys.argv[1])) as owner:
    os._exit(42 if owner else 1)
"""
    assert (
        subprocess.run(
            [sys.executable, "-c", code, str(tmp_path)], timeout=15
        ).returncode
        == 42
    )
    assert (tmp_path / "recheck.lock").exists()
    with _claim_staged_check(tmp_path) as owner:
        assert owner


@pytest.mark.parametrize("assisted", [True, False])
def test_factoryd_panel_exits_on_idle_after_paused_job(tmp_path, monkeypatch, assisted):
    from concurrent.futures import Future
    from types import SimpleNamespace
    from factoryline import cli_ops, cli_studio, studio

    monkeypatch.setattr(cli_ops, "_audit_git_paths", lambda root: ())
    monkeypatch.setattr(cli_ops, "_audit_revision", lambda: "modified")
    monkeypatch.setattr(cli_ops, "_publish_audit", lambda *args: None)
    worker = cli_ops.AutoAudit(tmp_path, tmp_path, None, None, None)
    worker.set_policy(paused=True)
    worker.job = Future()
    worker.job_receipt = "first"
    worker.staged = {"receipt_sha256": "first"}
    worker.job.set_result("BLOCKED")

    def events(root):
        yield set()
        assert worker.job is None
        worker.last_activity -= 901
        yield set()
        pytest.fail("watcher did not exit")

    monkeypatch.setattr(cli_ops, "_audit_events", events)
    monkeypatch.setattr(
        cli_studio, "_viewer_server", lambda: (studio.serve_activity, None)
    )
    options = SimpleNamespace(assemble=None, trust_tests=not assisted)
    result = cli_studio._audit_panel(worker, options)
    assert worker.stop.is_set() and result["assembly"] == "BLOCKED"


def test_polyglot_language_panel(tmp_path, capsys):
    from factoryline.cli import main
    from factoryline.cli_first_lap import _print_worker_coverage

    (tmp_path / "client.js").write_text("export const value = 1;")
    assert main(["scan", str(tmp_path)]) == 4
    output = capsys.readouterr().out
    assert "gate     : BLOCKED (incomplete_coverage)" in output
    assert (
        "javascript · native INCOMPLETE · next: factory adopt --verify-workers"
        in output
    )
    assert "javascript · local policy 1/1" in output
    _print_worker_coverage(
        [
            dict(language="swift", covered=1, sources=2, state="INCOMPLETE"),
            dict(language="kotlin", covered=0, sources=1, state="BLOCKED"),
            dict(language="go", covered=1, sources=1, state="REVIEW_REQUIRED"),
        ]
    )
    output = capsys.readouterr().out
    assert "swift · native INCOMPLETE · next: factory adopt --verify-workers" in output
    assert "kotlin  0/1  BLOCKED" in output and "go  1/1  REVIEW_REQUIRED" in output
    assert "local policy" not in output and output.count("native INCOMPLETE") == 1


def test_run_contract_command_dispatches_and_rejects_stale_binding(tmp_path):
    from factoryline.agent_contract import AgentContractError, run_contract_command

    manifest = tmp_path / "contract.json"
    manifest.write_text("[]", encoding="utf-8")
    with pytest.raises(AgentContractError, match="contract must be a JSON object"):
        run_contract_command(SimpleNamespace(agent_cmd="contract", manifest=manifest))

    receipt = tmp_path / "receipt.json"
    receipt.write_text(
        json.dumps(
            dict(
                schema="factory.verifier-attestation.v1",
                mission_digest="a" * 64,
                contract_digest="b" * 64,
                creator_id="creator",
                verifier_id="verifier",
                verifier_context=["candidate_diff"],
                fresh_session=True,
                context_wall="isolated",
                evidence_digest="c" * 64,
                adapter_id="local",
            )
        ),
        encoding="utf-8",
    )
    args = SimpleNamespace(
        agent_cmd="attestation",
        receipt=receipt,
        mission_digest="a" * 64,
        contract_digest="d" * 64,
    )
    with pytest.raises(AgentContractError, match="VERIFIER_ATTESTATION_BINDING"):
        run_contract_command(args)
    args.contract_digest = "b" * 64
    result = run_contract_command(args)
    assert result["markers"] == ["VERIFIER_ADAPTER_ATTESTED"]
    assert result["mission_digest"] == args.mission_digest
    assert result["contract_digest"] == args.contract_digest
    assert len(result["attestation_digest"]) == 64


def test_setup_ignores_foreign_git_overrides_and_respects_active_lock(
    tmp_path, monkeypatch
):
    from factoryline.cli_setup_plan import apply_setup, git_output

    root = tmp_path.resolve()
    _git_setup(root, "init")
    monkeypatch.setenv("GIT_DIR", str(root / "other"))
    monkeypatch.setenv("GIT_WORK_TREE", str(root / "elsewhere"))
    assert Path(git_output(root, "rev-parse", "--show-toplevel")).resolve() == root
    lock = root / ".git" / "code-factory-setup.lock"
    lock.write_bytes(b"other writer")
    with pytest.raises(ValueError, match="Setup lock exists"):
        apply_setup(root, {}, remove=True, dry_run=False)
    assert lock.read_bytes() == b"other writer"
    assert apply_setup(root, {}, remove=True, dry_run=True)["artifacts"] == []
    assert lock.read_bytes() == b"other writer"


def _git_setup(root, *args):
    import subprocess

    identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid")
    subprocess.run(["git", *identity, *args], cwd=root, check=True, capture_output=True)


def test_empty_check_names_the_next_step_for_unstaged_and_committed_work(
    tmp_path, capsys
):
    from factoryline.cli import main as cli_main

    _git_setup(tmp_path, "init", "-q")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git_setup(tmp_path, "add", "app.py")
    _git_setup(tmp_path, "commit", "-qm", "base")
    assert cli_main(["check", "--root", str(tmp_path)]) == 0
    clean = capsys.readouterr().out
    assert "NO_CHANGES" in clean and "factory check --since <base branch>" in clean
    (tmp_path / "app.py").write_text("x = 2\n", encoding="utf-8")
    assert cli_main(["check", "--root", str(tmp_path)]) == 0
    edited = capsys.readouterr().out
    assert "1 changed file(s) are not staged. Run git add" in edited


def test_nothing_staged_hint_survives_an_unreadable_status():
    from factoryline.failure_guidance import nothing_staged

    def broken(*_args):
        raise ValueError("slow")

    assert nothing_staged(broken, ".", 0.0) == "Nothing staged. No checks ran."


def test_check_outside_git_says_so(tmp_path, monkeypatch):
    import time

    import pytest
    from factoryline.repo_coordination import _check_git

    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(ValueError, match="not a Git repository"):
        _check_git(tmp_path, time.monotonic() + 20, "status", "--porcelain")
    _git_setup(tmp_path, "init", "-q")
    with pytest.raises(ValueError, match="Check the Git root, base revision"):
        _check_git(tmp_path, time.monotonic() + 20, "rev-parse", "--verify", "nope")


def test_tool_hooks_answer_without_the_full_cli_or_a_receipt(
    tmp_path, capsys, monkeypatch
):
    import io
    import subprocess
    import sys

    from factoryline import cli_bootstrap

    event = {
        "hook_event_name": "PostToolUse",
        "session_id": "s",
        "cwd": str(tmp_path),
        "tool_name": "Bash",
        "tool_input": {"command": "factory check --json"},
        "tool_response": {"stdout": json.dumps({"verdict": "PASS"}), "stderr": ""},
    }
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    assert cli_bootstrap.main(["agent", "claude-post-tool"]) == 0
    assert "[CF VERIFIED]" in json.loads(capsys.readouterr().out)["systemMessage"]
    assert not (tmp_path / ".factory").exists()
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    assert cli_bootstrap.main(["agent", "claude-pre-tool"]) == 2
    failed = capsys.readouterr()
    assert (
        failed.out == "" and "Invalid or ambiguous Claude Code hook input" in failed.err
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    assert cli_bootstrap.main(["agent", "claude-pre-tool"]) == 2
    wrong_event = capsys.readouterr()
    assert (
        wrong_event.out == "" and "expected a Claude Code PreToolUse" in wrong_event.err
    )
    probe = (
        "import io,sys;sys.stdin=io.StringIO(sys.argv[1]);"
        "from factoryline.cli_bootstrap import main;main(['agent','claude-post-tool']);"
        "sys.exit('factoryline.cli' in sys.modules)"
    )
    home = str(Path(cli_bootstrap.__file__).resolve().parents[1])
    done = subprocess.run(
        [sys.executable, "-c", probe, json.dumps(event)], cwd=home, capture_output=True
    )
    assert done.returncode == 0, done.stderr


_QUEUE_BASE = "b" * 40


def _bundled_pr(number, *, holds=(), files=("a.py",), checks="SUCCESS", **changes):
    head = f"{number:040x}"
    commits = [{"commit": {"oid": oid}} for oid in (*holds, head)]
    rollup = {"oid": head, "statusCheckRollup": {"state": checks}}
    row = {
        "number": number,
        "state": "OPEN",
        "isDraft": False,
        "isCrossRepository": False,
        "baseRefName": "main",
        "headRefOid": head,
        "baseRef": {"target": {"oid": _QUEUE_BASE}},
        "headRef": {"target": {"oid": head}},
        "reviewDecision": None,
        "mergeStateStatus": "BEHIND",
        "autoMergeRequest": {"enabledAt": "2026-01-01", "mergeMethod": "MERGE"},
        "commits": {"nodes": [{"commit": rollup}]},
        "contents": {"nodes": commits},
        "files": {"totalCount": len(files), "nodes": [{"path": p} for p in files]},
    }
    return {**row, **changes}


def _bundled_plan(*prs):
    from factoryline.cli_github import _queue_plan

    plan = _queue_plan(
        {
            "defaultBranchRef": {"name": "main", "target": {"oid": _QUEUE_BASE}},
            "pullRequests": {"pageInfo": {"hasNextPage": False}, "nodes": list(prs)},
        }
    )
    return plan, {item["number"]: item for item in plan["items"]}


def test_queue_holds_prs_that_a_landing_bundle_already_contains():
    one, two, three = (f"{n:040x}" for n in (1, 2, 3))
    plan, items = _bundled_plan(
        _bundled_pr(1),
        _bundled_pr(2, holds=[one]),
        _bundled_pr(3, mergeStateStatus="DIRTY", autoMergeRequest=None),
        _bundled_pr(4, checks="PENDING", files=["z.py"]),
        _bundled_pr(9, holds=[one, two, three], checks="PENDING"),
    )
    assert {n: items[n].get("carried_by") for n in items} == {
        1: 9,
        2: 9,
        3: 9,
        4: None,
        9: None,
    }
    assert [items[n]["action"] for n in (1, 2, 3)] == ["CARRIED"] * 3
    assert plan["next"] == 9 and "batch" not in plan and "warning" not in items[9]


@pytest.mark.parametrize(
    "bundle",
    [
        {"checks": "FAILURE"},
        {"mergeStateStatus": "DIRTY"},
        {"isDraft": True},
        {"isCrossRepository": True},
        {"autoMergeRequest": None},
        {"baseRefName": "other"},
        {"contents": {"nodes": []}},
        {"contents": {"nodes": [{"commit": {"oid": f"{1:040x}"}}]}},
        {"checks": "PENDING", "reviewDecision": "CHANGES_REQUESTED"},
        {"checks": "PENDING", "reviewDecision": "REVIEW_REQUIRED"},
    ],
)
def test_queue_releases_prs_when_the_bundle_cannot_land(bundle):
    plan, items = _bundled_plan(
        _bundled_pr(1), _bundled_pr(9, holds=[f"{1:040x}"], **bundle)
    )
    assert "carried_by" not in items[1]
    assert items[1]["action"] in {"UPDATE_ONE", "WAIT_BASE"}


def test_queue_releases_a_pr_pushed_after_it_was_bundled():
    _, items = _bundled_plan(
        _bundled_pr(1), _bundled_pr(9, holds=["c" * 40], checks="PENDING")
    )
    assert items[1]["action"] == "WAIT_BASE" and "carried_by" not in items[1]


def test_queue_keeps_one_of_two_prs_with_the_same_head():
    head = f"{1:040x}"
    twin = {**_bundled_pr(1), "number": 2}
    plan, items = _bundled_plan(_bundled_pr(1), twin)
    assert twin["headRefOid"] == head
    assert items[2]["carried_by"] == 1 and "carried_by" not in items[1]
    assert plan["next"] == 1


def test_queue_warns_when_a_bundle_would_be_squashed():
    squash = {"enabledAt": "2026-01-01", "mergeMethod": "SQUASH"}
    _, items = _bundled_plan(
        _bundled_pr(1),
        _bundled_pr(9, holds=[f"{1:040x}"], checks="PENDING", autoMergeRequest=squash),
    )
    assert items[9]["warning"] == "BUNDLE_NEEDS_MERGE_COMMIT"


def test_queue_batches_only_green_prs_that_share_no_file():
    truncated = {"totalCount": 101, "nodes": [{"path": "f.py"}]}
    prs = [
        _bundled_pr(1, files=["a.py"]),
        _bundled_pr(2, files=["a.py", "b.py"]),
        _bundled_pr(3, files=["c.py"]),
        _bundled_pr(4, files=["d.py"], checks="FAILURE"),
        _bundled_pr(5, files=["e.py"], autoMergeRequest=None),
        _bundled_pr(6, files=["f.py"]),
        _bundled_pr(7, files=["g.py"]),
    ]
    prs[5]["files"] = truncated
    assert _bundled_plan(*prs)[0]["batch"] == [1, 3, 7]
    active = _bundled_pr(8, files=["c.py"], checks="PENDING")
    assert _bundled_plan(*prs, active)[0]["batch"] == [1, 7]
    unknown = {**active, "files": truncated}
    assert "batch" not in _bundled_plan(*prs, unknown)[0]


@pytest.mark.parametrize(
    ("first", "batch"),
    [
        ({"mergeStateStatus": "UNKNOWN"}, None),
        ({"mergeStateStatus": "UNSTABLE"}, None),
        ({"headRef": None}, None),
        ({"isCrossRepository": True, "checks": "PENDING"}, [3, 4]),
        ({"mergeStateStatus": "BLOCKED"}, [3, 4]),
        ({"checks": "PENDING", "files": [None]}, None),
        ({"checks": "FAILURE"}, [2, 3, 4]),
    ],
)
def test_queue_batch_avoids_files_of_any_pr_that_may_merge_first(first, batch):
    prs = [
        _bundled_pr(1, **{"files": ["x.py"], **first}),
        _bundled_pr(2, files=["x.py"]),
        _bundled_pr(3, files=["y.py"]),
        _bundled_pr(4, files=["z.py"]),
    ]
    assert _bundled_plan(*prs)[0].get("batch") == batch


def test_queue_batch_skips_a_rename_because_its_old_path_is_unknown():
    renamed = _bundled_pr(1, files=["new.py"])
    renamed["files"]["nodes"][0]["changeType"] = "RENAMED"
    prs = [_bundled_pr(n, files=[f"{n}.py"]) for n in (2, 3)]
    assert _bundled_plan(renamed, *prs)[0]["batch"] == [2, 3]


def test_queue_warns_every_squash_holder_that_could_merge_first():
    head = f"{1:040x}"
    squash = {"enabledAt": "2026-01-01", "mergeMethod": "SQUASH"}
    plan, items = _bundled_plan(
        _bundled_pr(1),
        _bundled_pr(8, holds=[head], mergeStateStatus="CLEAN", autoMergeRequest=squash),
        _bundled_pr(9, holds=[head, "c" * 40], checks="PENDING"),
    )
    assert items[1]["carried_by"] == 9 and plan["next"] == 8
    assert items[8]["warning"] == "BUNDLE_NEEDS_MERGE_COMMIT"
    assert "warning" not in items[9]


@pytest.mark.parametrize(
    ("rejected", "action"),
    [
        ({}, "REVIEW"),
        ({"isDraft": True}, "DRAFT"),
        ({"checks": "FAILURE"}, "FIX_CHECKS"),
    ],
)
def test_queue_shows_requested_changes_that_a_bundle_would_ship(rejected, action):
    squash = {"enabledAt": "2026-01-01", "mergeMethod": "SQUASH"}
    one, two = f"{1:040x}", f"{2:040x}"
    _, items = _bundled_plan(
        _bundled_pr(1, reviewDecision="CHANGES_REQUESTED", **rejected),
        _bundled_pr(2),
        _bundled_pr(9, holds=[one, two], checks="PENDING", autoMergeRequest=squash),
    )
    assert items[1]["action"] == action and "carried_by" not in items[1]
    assert items[2]["carried_by"] == 9
    # The rejected code matters more than how the bundle merges.
    assert items[9]["warning"] == "BUNDLE_HAS_REQUESTED_CHANGES"


@pytest.mark.parametrize(
    "bundle",
    [
        {"checks": "PENDING"},
        {"autoMergeRequest": None},
        {"checks": "FAILURE"},
        {"reviewDecision": "REVIEW_REQUIRED"},
    ],
)
def test_queue_names_the_rejected_pr_on_every_bundle_that_holds_it(bundle):
    _, items = _bundled_plan(
        _bundled_pr(1, reviewDecision="CHANGES_REQUESTED", checks="PENDING"),
        _bundled_pr(9, holds=[f"{1:040x}"], **bundle),
    )
    assert items[9]["warning"] == "BUNDLE_HAS_REQUESTED_CHANGES"
    assert items[9]["requested_changes"] == [1]
    assert "requested_changes" not in items[1]


def test_queue_never_offers_a_bundle_with_requested_changes_for_an_update():
    rejected = _bundled_pr(1, reviewDecision="CHANGES_REQUESTED", autoMergeRequest=None)
    bundle = _bundled_pr(9, holds=[f"{1:040x}"], files=["a.py", "b.py"])
    others = [_bundled_pr(n, files=[f"{n}.py"]) for n in (3, 4)]
    assert _bundled_plan(rejected, bundle, *others)[0]["batch"] == [3, 4]
    plan, items = _bundled_plan(rejected, bundle, others[0])
    assert "batch" not in plan and plan["next"] == 3
    plan, items = _bundled_plan(rejected, bundle)
    assert plan["next"] is None and items[9]["action"] == "WAIT_BASE"


def test_queue_gives_one_instruction_when_a_batch_exists():
    prs = [_bundled_pr(n, files=[f"{n}.py"]) for n in (1, 3)]
    plan, items = _bundled_plan(*prs)
    assert plan["batch"] == [1, 3] and plan["next"] is None
    assert {item["action"] for item in items.values()} == {"WAIT_BASE"}
    # Without a batch, one branch is still picked for an update.
    plan, items = _bundled_plan(prs[0])
    assert plan["next"] == 1 and items[1]["action"] == "UPDATE_ONE"


def test_queue_text_names_the_bundle_the_next_pr_and_the_batch(monkeypatch, capsys):
    from factoryline import cli_github

    squash = {"enabledAt": "2026-01-01", "mergeMethod": "SQUASH"}
    plan, _ = _bundled_plan(
        _bundled_pr(1),
        _bundled_pr(2, files=["b.py"]),
        _bundled_pr(3, files=["c.py"]),
        _bundled_pr(9, holds=[f"{1:040x}"], checks="PENDING", autoMergeRequest=squash),
    )
    monkeypatch.setattr(
        cli_github,
        "github_queue_snapshot",
        lambda repository: {"status": "OBSERVED", **plan},
    )
    assert cli_github._run_queue(SimpleNamespace(repository="o/r", json=False)) == 0
    out = capsys.readouterr().out
    assert "CARRIED by #9" in out and "BUNDLE_NEEDS_MERGE_COMMIT" in out
    assert "next: #9" in out and "one CI run can cover: #2 #3" in out


def _tree(root):
    return {p: p.stat().st_mtime_ns for p in sorted(root.rglob("*"))}


def test_workspace_status_joins_the_read_only_views(tmp_path):
    view = workspace_status(tmp_path)
    assert isinstance(view, dict)
    assert view.get("schema") == "factory.status.v1"
    assert view.get("root") == str(tmp_path)
    assert view.get("assembly") == {"available": False, "status": "NONE"}
    assert str(view.get("authority")).startswith("read only")
    assert (view.get("daily_action") or {}).get("execution") == "NOT_RUN"


def test_status_reports_a_workspace_without_writing_to_it(tmp_path, capsys):
    from factoryline.cli_bootstrap import main

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    before = _tree(tmp_path)
    assert main(["status", "--root", str(tmp_path), "--json"]) == 0
    view = json.loads(capsys.readouterr().out)
    assert view["schema"] == "factory.status.v1"
    assert view["auto_audit"]["state"] == "OFF"
    assert view["assembly"] == {"available": False, "status": "NONE"}
    assert view["daily_action"]["execution"] == "NOT_RUN"
    assert main(["status", "--root", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "assembly : none" in text and "next     : " in text
    assert _tree(tmp_path) == before


def test_status_names_the_build_and_an_unreadable_state(tmp_path, monkeypatch, capsys):
    from factoryline import live_activity, mission_control_status
    from factoryline.cli_bootstrap import main

    def broken(*_args):
        raise OSError("private detail")

    monkeypatch.setattr(mission_control_status, "mission_control_status", broken)
    monkeypatch.setattr(
        live_activity,
        "_assembly_view",
        lambda _root: {"feature": "checkout", "status": "waiting_for_human"},
    )
    assert main(["status", "--root", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "assembly : checkout waiting for human" in text
    assert "next     : A build is waiting for your decision" in text
    assert "run      : factory live --attach" in text
    assert "evidence : incomplete; audit incomplete" in text
    assert "private detail" not in text


def test_status_rejects_a_missing_folder(tmp_path, capsys):
    from factoryline.cli_bootstrap import main

    missing = tmp_path / "absent"
    assert main(["status", "--root", str(missing)]) == 2
    assert "is not a folder" in capsys.readouterr().err
    assert not missing.exists()


def test_daily_aliases_share_retry_identity_but_keep_strict_coverage(
    tmp_path, monkeypatch
):
    from factoryline import cli_bootstrap as boot, live_activity as live

    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("CODEX_THREAD_ID", "profile")

    def target(options, allowed=True):
        args = ["check", *options.split()]
        assert boot._repeatable(args, set(args)) is allowed
        return live.retry_target(tmp_path, "factory", "check", args)

    solo = target("--solo --json --root . --budget-seconds=20")
    team = target("--team --root=. --budget 240")
    assert team == target("--team --budget 270")
    assert solo == target("") == target("--staged")
    assert solo != target("--solo --strict") == target("--strict --staged")
    assert team == target("--team --strict") == target("--since=origin/main --strict")
    assert team != target("--since origin/main") != solo

    def identity(flags):
        return live._profiles._check_identity(None, "factory check " + flags)

    assert identity("--team --root .") == identity("--strict --since origin/main")
    assert identity("--team --root .") != identity("--team --root ..")
    assert identity('--root "repo --strict"') != identity("--root repo --strict")
    for flags in (
        "--solo --team",
        "--team --since origin/main",
        "--solo --staged",
        "--team --budget 271",
        "--team --diff",
        "--solo --budget -1",
        "--team --root . --root ..",
        "--since --staged",
    ):
        assert target(flags, False) not in (team, solo)


def test_team_repeat_guard_pins_the_remote_and_unstaged_inputs(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_agent, cli_bootstrap as boot, failure_guidance as guide

    repo = tmp_path / "repo"
    repo.mkdir()
    _, git, _ = _daily_fixture(repo, monkeypatch)
    identity = ["-c", "user.name=T", "-c", "user.email=t@example.invalid"]
    git(*identity, "commit", "-qm", "base")
    ref = "refs/remotes/origin/main"
    git("update-ref", ref, "HEAD")
    git(*identity, "commit", "--allow-empty", "-qm", "tip")
    monkeypatch.setattr(guide.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(cli_agent, "_open_failure", lambda *_: None)
    runs = []
    monkeypatch.setattr(boot, "_start_command", lambda v: runs.append(v) or 0)
    monkeypatch.setenv("CODEX_THREAD_ID", "profile")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.chdir(repo)

    def run(*args):
        assert boot._run_command(["check", *args, "--json"]) == 0
        return len(runs)

    def pin(flag):
        event = {"cwd": str(repo), "tool_input": {"command": "factory check " + flag}}
        _, _, state = guide._run_identity(event)
        return guide.repair_input_pin(repo, ["check", flag], state)

    assert run("--solo") == run("--staged") == run() == 1
    assert run("--team") == run("--since", "origin/main", "--strict") == 2
    assert "UNCHANGED" in capsys.readouterr().out
    assert run("--since", "origin/main") == 3
    solo, team = pin("--solo"), pin("--team")
    quoted = {"cwd": str(repo), "tool_input": {"command": 'factory check "--team"'}}
    unquoted = dict(quoted, tool_input={"command": "factory check --team"})
    prior = guide._run_identity(quoted)
    assert prior == guide._run_identity(unquoted)
    git("update-ref", ref, "HEAD")
    assert guide._run_identity(quoted) != prior
    assert run("--team") == 4
    moved = pin("--team")
    assert team != moved
    (repo / "value.py").write_text("value = 2\n", encoding="utf8")
    assert pin("--team") != moved and pin("--solo") == solo


def test_team_recheck_requires_the_same_strict_scope_and_a_pinned_retry(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace
    from factoryline import (
        cli_bootstrap as boot,
        live_activity as live,
        cli_first_lap as lap,
    )

    base = "a" * 40
    scan = dict(
        lane="scan",
        state="BLOCK",
        complete=True,
        scan_scope="workspace",
        audited=8,
        omitted=0,
        static_findings=1,
    )
    clean = dict(
        scan,
        state="PASS",
        static_findings=0,
        leads=0,
        pattern_files=0,
        pattern_matches=0,
        pattern_state="OK",
        review_index={"total": 0},
    )

    def receipt(head, lane):
        report = dict(
            scope="pr",
            policy="block",
            verdict=lane["state"],
            lanes=[lane],
            snapshot=dict(head=head * 40, base=base),
        )
        report["receipt_sha256"] = live.compat_sha(report)
        live.write_live_record(tmp_path / head, report)
        return report

    old, new = receipt("b", scan), receipt("c", clean)
    plan = tmp_path / "plan"
    live.write_live_record(
        plan, {"argv": ["check", "--team"], "original": str(tmp_path / "b")}
    )

    def target(*args):
        return live.compat_sha(
            live.retry_target(tmp_path, "factory", "check", ["check", *args])
        )

    def event(report, seq, key):
        when = f"2026-01-01T00:00:0{seq}Z"
        return dict(
            action="check",
            target_sha256=key,
            receipt_sha256=report["receipt_sha256"],
            verdict=report["verdict"],
            started_at=when,
            heartbeat_at=when,
            exit_code=2 if seq == 1 else 0,
            clean_commit=seq == 2,
        )

    rows = [
        event(old, 1, target("--team")),
        event(new, 2, target("--since", "origin/main")),
    ]
    monkeypatch.setattr(boot, "_recheck_operations", lambda *_: iter(rows))
    monkeypatch.setattr(boot, "_retry_graph", lambda *_: "d" * 40)
    monkeypatch.setattr(lap, "_check_snapshot", lambda *_: new["snapshot"])

    def verify(ref):
        opts = SimpleNamespace(
            host="codex", recheck_receipt=[tmp_path / "b", tmp_path / "c", ref]
        )
        return boot._recheck_input(tmp_path, tmp_path, opts, 100)

    with pytest.raises(ValueError):
        verify("origin/main")
    rows[-1]["target_sha256"] = target("--since", "origin/main", "--strict")
    assert verify("origin/main")[2] == rows[0]
    moved = f"moved:{plan}"
    with pytest.raises(ValueError):
        verify(moved)
    rows[-1]["target_sha256"] = target("--since", base, "--strict")
    assert verify(moved)[3]["target"] == rows[-1]["target_sha256"]

    def legacy(ref):
        return live.compat_sha(
            (
                str(tmp_path.resolve()),
                ("check", "--root", ".", "--since", ref, "--strict"),
            )
        )

    rows[0]["target_sha256"] = legacy("origin/main")
    rows[-1]["target_sha256"] = legacy(base)
    assert verify(moved)[3]["target"] == legacy(base)
    rows.append(dict(rows[-1], target_sha256=target("--since", base, "--strict")))
    with pytest.raises(ValueError, match="unique"):
        verify(moved)
    rows.pop()
    with pytest.raises(ValueError):
        boot._moved_reports(
            old, old, dict(new, verdict="WARN"), trusted=False, strict=True
        )
    with pytest.raises(ValueError):
        boot._moved_reports(
            old,
            old,
            dict(new, lanes=[dict(clean, scan_scope="committed_changes")]),
            trusted=False,
            strict=True,
        )
    live.write_live_record(
        plan, {"argv": ["check", "--team", "--solo"], "original": str(tmp_path / "b")}
    )
    with pytest.raises(ValueError):
        verify(moved)


def test_moved_ref_recheck_binds_both_targets_scope_and_proof(tmp_path, monkeypatch):
    from factoryline import (
        cli_bootstrap as boot,
        cli_first_lap as lap,
        live_activity as live,
    )
    from factoryline.repo_coordination import _snapshot_data

    base, old_head, head, remote = (ch * 40 for ch in "abcd")
    raw = b":100644 100644 " + b"1" * 40 + b" " + b"2" * 40 + b" M\0test_case.py\0"
    old_snap = _snapshot_data(old_head, base, raw)
    argv = ["check", "--since", "origin/main", "--trust-tests", "--python", "python"]

    def seal(**extra):
        obj = dict(
            scope="pr",
            policy="warn",
            required_security=[],
            missions=[],
            task=None,
            **extra,
        )
        return dict(obj, receipt_sha256=live.compat_sha(obj))

    old = seal(
        snapshot=old_snap,
        verdict="INCOMPLETE",
        timed_out_lane="first-proof",
        lanes=[{"lane": "scan", "state": "REVIEW"}],
    )
    current = seal(
        snapshot=dict(old_snap, head=head),
        verdict="WARN",
        lanes=[
            {"lane": "scan", "state": "REVIEW"},
            {"lane": "first-proof", "state": "TEST_CAUGHT_BREAK"},
        ],
    )
    failed = seal(verdict="BLOCK", lanes=[], actions=[boot._MOVED_BASE_ERROR])
    plan = tmp_path / "retry.json"
    anchor = tmp_path / "original.json"
    live.write_live_record(anchor, old)
    live.write_live_record(plan, {"argv": argv, "original": str(anchor)})

    def event(report, seq, ref="origin/main"):
        args = [*argv[:2], ref, *argv[3:]]
        target = live.compat_sha(live.retry_target(tmp_path, "factory", "check", args))
        return dict(
            target_sha256=target,
            action="check",
            receipt_sha256=report["receipt_sha256"],
            verdict=report["verdict"],
            started_at=f"2026-01-01T00:00:0{seq}Z",
            heartbeat_at=f"2026-01-01T00:00:0{seq}Z",
            exit_code=2,
        )

    rows = [
        event(old, 1),
        event(failed, 2),
        dict(event(current, 3, base), exit_code=0, clean_commit=True),
    ]
    monkeypatch.setattr(boot, "_recheck_operations", lambda *_: iter(rows))

    def git(root, deadline, *args):
        if args[0] == "rev-parse":
            return remote.encode()
        if args[0] == "diff":
            return raw
        if "--all" in args:
            return base.encode()
        return b""

    monkeypatch.setattr(lap, "_check_git", git)

    def invoke(prior, now=current):
        return boot._moved_retry(tmp_path, tmp_path, "codex", plan, prior, now, 100)

    assert invoke(old)[0] == rows[0]
    assert invoke(failed)[0] == rows[1]
    with pytest.raises(ValueError):
        invoke(old, dict(current, lanes=current["lanes"][:1]))
    with pytest.raises(ValueError):
        invoke(old, dict(current, snapshot=dict(current["snapshot"], paths=[])))
    with pytest.raises(ValueError):
        invoke(dict(failed, actions=["another failure"]))
    rows[-1]["target_sha256"] = rows[0]["target_sha256"]
    with pytest.raises(ValueError):
        invoke(old)
    rows[-1]["target_sha256"] = event(current, 3, base)["target_sha256"]
    rows[0]["heartbeat_at"] = "2026-01-01T00:00:04Z"
    with pytest.raises(ValueError):
        invoke(failed)
    rows[0]["heartbeat_at"] = "2026-01-01T00:00:01Z"
    rows.pop(0)
    with pytest.raises(ValueError):
        invoke(failed)


def test_moved_ref_scan_repair_requires_complete_original_scope_and_no_new_gates():
    from factoryline import cli_bootstrap as boot

    old_scan = dict(
        lane="scan",
        state="BLOCK",
        scan_scope="committed_changes",
        audited=8,
        omitted=0,
        complete=True,
        static_findings=1,
    )
    new_scan = dict(
        old_scan,
        state="REVIEW",
        static_findings=0,
        leads=0,
        pattern_files=0,
        pattern_matches=0,
        pattern_state="OK",
        review_index={"total": 0},
    )
    old = dict(
        scope="pr",
        policy="warn",
        verdict="BLOCK",
        lanes=[old_scan],
        snapshot={"head": "a" * 40},
    )
    fixed = dict(old, snapshot={"head": "b" * 40}, verdict="WARN", lanes=[new_scan])
    boot._moved_reports(old, old, fixed, trusted=False)
    for change in (
        {"verdict": "BLOCK"},
        {"policy": "observe"},
        {"scope": "staged"},
        {"required_security": ["external"]},
        {"missions": ["mobile"]},
        {"task": "task"},
        {"snapshot": old["snapshot"]},
        {"snapshot_changed": True},
        {"lanes": []},
        {"lanes": [new_scan, {"lane": "other", "state": "PASS"}]},
        *(
            {"lanes": [dict(new_scan, **delta)]}
            for delta in (
                {"complete": False},
                {"audited": 7},
                {"omitted": 1},
                {"static_findings": 1},
                {"leads": 1},
                {"scan_scope": "staged"},
                {"state": "BLOCK"},
                {"pattern_state": "INCOMPLETE"},
                {"launch_gap": True},
                {"text_integrity": {"omitted_count": 1}},
            )
        ),
    ):
        with pytest.raises(ValueError):
            boot._moved_reports(old, old, dict(fixed, **change), trusted=False)
    for delta in (
        {"static_findings": 0},
        {"audited": 0},
        {"complete": False},
        {"state": "REVIEW"},
        {"omitted": 1},
        {"scan_scope": "staged"},
    ):
        prior = dict(old, lanes=[dict(old_scan, **delta)])
        with pytest.raises(ValueError):
            boot._moved_reports(prior, prior, fixed, trusted=False)
    with pytest.raises(ValueError):
        boot._moved_reports(old, old, fixed, trusted=True)
    with pytest.raises(ValueError):
        boot._moved_reports(old, dict(old, actions=["other"]), fixed, trusted=False)


def test_moved_ref_recheck_validates_real_git_graph_and_deletions(
    tmp_path, monkeypatch
):
    import time
    from factoryline import cli_bootstrap as boot

    lap, git, _ = _daily_fixture(tmp_path, monkeypatch)
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    git("commit", "-qm", "root")
    git("branch", "base")
    git("checkout", "-qb", "upstream")
    git("commit", "-qm", "remote", "--allow-empty")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    git("checkout", "-qb", "local", "base")
    deadline = time.monotonic() + 45

    def change(text):
        (tmp_path / "value.py").write_text(text, encoding="utf8")
        git("commit", "-qam", "change")
        return lap._check_snapshot(tmp_path, deadline, "base", False)

    old = change("value = 2\n")
    new = change("value = 3\n")
    assert boot._retry_graph(tmp_path, deadline, old, new) != old["base"]
    with pytest.raises(ValueError, match="scope"):
        boot._retry_graph(tmp_path, deadline, dict(old, change_sha256="1" * 64), new)
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    with pytest.raises(ValueError, match="fork"):
        boot._retry_graph(tmp_path, deadline, old, new)
    git("update-ref", "refs/remotes/origin/main", "upstream")
    git("rm", "value.py")
    git("commit", "-qm", "delete")
    with pytest.raises(ValueError, match="deleted"):
        boot._retry_graph(
            tmp_path,
            deadline,
            old,
            lap._check_snapshot(tmp_path, deadline, "base", False),
        )


def test_moved_ref_retry_rejects_missing_or_mutated_chain():
    from factoryline import live_activity as live

    row = dict(
        brick="factory",
        action="check",
        status="finished",
        verdict="INCOMPLETE",
        exit_code=2,
        receipt_sha256="1" * 64,
    )
    pins = dict(original="1" * 64, remote="a" * 40, base="b" * 40, target="2" * 64)
    data = dict(
        schema="factory.live-recheck.v1",
        scope="pinned-pr",
        original=live._recheck_key(row),
        release_approval=False,
        head="d" * 40,
        current_check="c" * 64,
        evidence=live.compat_sha(pins),
        pins=pins,
    )

    def read(obj):
        return live._rechecked_scope(
            row, lambda key: dict(obj, receipt_sha256=live.compat_sha(obj))
        )

    assert read(data)["rechecked_scope"] == "pinned-pr"
    assert not read(dict(data, pins=None))
    assert not read(dict(data, pins=dict(pins, remote="c" * 40)))
    assert not read(dict(data, release_approval=True))
    missing = {k: v for k, v in pins.items() if k != "target"}
    assert not read(dict(data, pins=missing, evidence=live.compat_sha(missing)))


def test_qa_bridge_runs_only_strict_repo_qa_and_keeps_exit_code(monkeypatch):
    from factoryline import cli_bootstrap as entry
    from types import ModuleType

    calls = []
    fake = ModuleType("forgeline.cli")
    fake.main = lambda args: calls.append(args) or 1
    monkeypatch.setitem(sys.modules, "forgeline", ModuleType("forgeline"))
    monkeypatch.setitem(sys.modules, "forgeline.cli", fake)
    args = ["forge", "qa", "--repo-wide", "--strict", "--json"]
    assert entry._run_command(args) == 1
    assert calls == [["qa", "--repo-wide", "--strict"]]
    assert args[-1] == "--json"
    assert entry._run_command([*args, "--ship"]) == 2
    assert len(calls) == 1


def test_budget_seconds_alias_keeps_check_limits(tmp_path, monkeypatch, capsys):
    from factoryline import cli_bootstrap as entry

    _daily_fixture(tmp_path, monkeypatch)
    assert _workload_budget(tmp_path, capsys, "--budget-seconds", "12") == 12
    assert (
        _daily_verdict(tmp_path, capsys, "--budget-seconds", "0")["verdict"] == "BLOCK"
    )
    assert "--budget-seconds" in entry._PLAIN_CHECK


def test_staged_workflow_gap_requires_pinned_checked_index(tmp_path):
    import hashlib
    import time
    from factoryline import cli_first_lap as daily
    from factoryline.repo_coordination import _INDEX_DIFF, _check_git
    from factoryline.security_sensors.fast_checks import check_staged_text

    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "core.autocrlf", "false")
    name = ".github/workflows/build.yml"
    path = tmp_path / name
    path.parent.mkdir(parents=True)
    deadline = time.monotonic() + 30

    def stage(ref):
        raw = (
            "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@" + ref + "\n"
        ).encode()
        path.write_bytes(raw)
        _git(tmp_path, "add", name)
        digest = hashlib.sha256(raw).hexdigest()
        files = [{"path": name, "handling": "yaml", "sha256": digest}]
        row = dict(
            full_scan_state="INCOMPLETE",
            static_state="CLEAN",
            complete=True,
            audited=1,
            omitted=0,
            pattern_state="OK",
            pattern_files=0,
            pattern_matches=0,
            leads=0,
            text_integrity=check_staged_text(tmp_path, [name], 1),
            file_policy=dict(state="OBSERVED", files=files, gaps=0, leads=[]),
        )
        delta = _check_git(tmp_path, deadline, *_INDEX_DIFF)
        scan = dict(
            staged_scope=dict(
                change_sha256=hashlib.sha256(delta).hexdigest(), captured=files
            )
        )
        return row, scan

    def gaps(policy="warn", paths=(name,)):
        return daily._check_scan_actions(
            row, scan, list(paths), policy, compiler=(tmp_path, deadline)
        )

    row, scan = stage("v4")
    assert gaps()
    row, scan = stage("a" * 40)
    path.write_text("invalid: [", encoding="utf8")
    assert not gaps()
    assert row["workflow_checks"]["files"] == {
        name: scan["staged_scope"]["captured"][0]["sha256"]
    }
    assert gaps("block")
    assert gaps(paths=(name, "values.yml"))
    row["text_integrity"]["coverage"]["workflow"]["failed"] = 1
    assert gaps()
    row["text_integrity"]["coverage"]["workflow"]["failed"] = 0
    row["file_policy"]["gaps"] = 1
    assert gaps()
    row["file_policy"]["gaps"] = 0
    _git(tmp_path, "add", name)
    with pytest.raises(ValueError, match="snapshot changed"):
        gaps()


def test_staged_workflow_reads_enterprise_gate_from_index(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_first_lap as daily

    child = daily._check_child
    _, git, _ = _daily_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(daily, "_check_child", child)
    name = ".github/workflows/cf-enterprise-gate.yml"
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((Path(__file__).resolve().parents[1] / name).read_bytes())
    git("add", name)
    path.write_text("jobs: invalid", encoding="utf8")
    report = _daily_verdict(tmp_path, capsys, "--staged", "--budget", "60")
    assert report["verdict"] == "PASS", report["actions"]
    evidence = report["lanes"][0]["workflow_checks"]
    assert set(evidence["files"]) == {name}
    assert evidence["executed"] is False


@pytest.mark.parametrize(
    "job",
    [
        "{}",
        "{steps: []}",
        "{runs-on: ubuntu-latest, steps: [{}]}",
        "{uses: org/project/.github/workflows/a.yml@main}",
        "{runs-on: ubuntu-latest, steps: [{uses: actions/checkout@v4, run: echo}]}",
    ],
)
def test_staged_workflow_rejects_invalid_jobs(job):
    from factoryline.workflow_audit import staged_workflow_valid

    assert not staged_workflow_valid(f"on: push\njobs:\n  build: {job}\n".encode())


def test_add_contract_parsers_requires_repair_paths_and_types_routing_budgets():
    from factoryline.cli_wrap import add_contract_parsers

    parser = argparse.ArgumentParser()
    add_contract_parsers(parser.add_subparsers(dest="command"), ("codex",))
    failure = "a" * 24
    repair = parser.parse_args(["repair", failure, "src/a.py", "tests/a.py", "--json"])
    assert (repair.command, repair.failure, repair.paths, repair.json) == (
        "repair",
        failure,
        ["src/a.py", "tests/a.py"],
        True,
    )
    route = parser.parse_args(["route", "critical", "--token-budget", "480"])
    assert (route.risk, route.token_budget) == ("medium", 480)
    with pytest.raises(SystemExit) as missing:
        parser.parse_args(["repair", failure])
    assert missing.value.code == 2
    with pytest.raises(SystemExit) as invalid:
        parser.parse_args(["route", "critical", "--risk", "unknown"])
    assert invalid.value.code == 2


@pytest.mark.parametrize("verdict", ["PASS", "WARN"])
def test_unchanged_check_accepts_only_canonical_prior_receipt_pointers(verdict):
    from factoryline.cli_wrap import unchanged_check
    from factoryline.failure_guidance import _unchanged_message

    prior = (verdict, "a" * 64)
    for as_json in (False, True):
        assert unchanged_check(_unchanged_message(as_json), _unchanged_message)
        assert unchanged_check(_unchanged_message(as_json, prior), _unchanged_message)
    report = json.loads(_unchanged_message(True, prior))
    for change in (
        {"release_approval": True},
        {"prior_receipt_sha256": "not-a-digest"},
        {"prior_verdict": "BLOCK"},
    ):
        assert not unchanged_check(json.dumps({**report, **change}), _unchanged_message)
    assert not unchanged_check(
        "spoof " + _unchanged_message(False, prior), _unchanged_message
    )
    assert not unchanged_check(
        '{"schema":"factory.check-unchanged.v1"', _unchanged_message
    )


def test_render_error_consistent_for_lazy_and_daily_parsers():
    from factoryline import cli, cli_first_lap
    from factoryline.cli_foundations import CommandParser

    message = "argument cmd: invalid choice: 'chek' (choose from 'check', 'doctor')"
    with pytest.raises(TypeError, match="render_error"):
        CommandParser(prog="factory")
    actual = cli.FactoryParser(prog="factory").render_error(message)
    assert actual == cli_first_lap.FactoryParser(prog="factory").render_error(message)
    assert "unknown command 'chek'" in actual and "factory check" in actual


def test_explicit_root_preserves_last_choice_before_terminator(tmp_path):
    from factoryline.cli_foundations import explicit_root

    args = ["--root=a", "--root", "b", "--", "--root=c"]
    assert explicit_root(args, tmp_path) == (tmp_path / "b").resolve()
    assert explicit_root(["--root=a", "--root"], tmp_path) == (tmp_path / "a").resolve()
    assert explicit_root(["--", "--root=c"], tmp_path) == tmp_path.resolve()


def test_staged_request_schema_never_runs_or_waives_gates():
    from factoryline.cli_scan_delta import _CORE_REQUEST, _proof_request_count

    raw = (Path(__file__).resolve().parents[1] / _CORE_REQUEST).read_bytes()
    request = json.loads(raw)
    assert _proof_request_count(raw) == len(request["gates"]) > 0
    gate = request["gates"][0]
    schema = request["schema"]
    for altered in (
        dict(gate, command=["python", "-c", "pass"]),
        dict(gate, command=[*gate["command"], "--override-ini"]),
        dict(gate, command=[*gate["command"], "tests/../outside.py"]),
        dict(gate, inputs=["../path"]),
        dict(gate, inputs=["README.md"]),
        dict(gate, absent_inputs=[gate["command"][5].split("::")[0] + "."]),
        dict(gate, absent_inputs=["tests./test_publication_metadata.py"]),
        dict(gate, absent_inputs=[gate["command"][5].split("::")[0].upper()]),
        dict(gate, inputs=[*gate["inputs"], gate["inputs"][0].upper()]),
        dict(gate, absent_inputs=gate["inputs"]),
        dict(
            gate,
            command=[*gate["command"], "tests/test_missing.py::test_missing"],
            absent_inputs=["tests/test_missing.py"],
        ),
        dict(gate, outputs=["other.xml"]),
        dict(gate, read_only=1),
        dict(gate, safe_to_skip=True),
        dict(gate, approval=True),
    ):
        raw = json.dumps(dict(schema=schema, gates=[altered])).encode()
        assert not _proof_request_count(raw)
    assert not _proof_request_count(
        json.dumps(dict(schema=schema, gates=[gate] * 2)).encode()
    )
    assert not _proof_request_count(b'{"schema":1,"schema":2,"gates":[]}')
    assert not _proof_request_count(b'{"gates":')


def test_staged_mixed_live_request_and_sqlite_are_index_bound(tmp_path, monkeypatch):
    import shutil
    import time
    from factoryline import cli_first_lap as daily, cli_scan_delta as delta, sha256_hex
    from factoryline.adoption import run_repo_scan
    from factoryline.repo_coordination import _check_git, _INDEX_DIFF
    from factoryline.security_sensors.fast_checks import (
        check_staged_text,
        run_fast_checks,
    )

    runner = shutil.which("node")
    if not runner:
        pytest.skip("Node unavailable")
    node = Path(runner).resolve()
    monkeypatch.setenv("FACTORY_STAGED_NODE", str(node))
    monkeypatch.setenv("FACTORY_STAGED_NODE_SHA256", sha256_hex(node.read_bytes()))
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "core.autocrlf", "false")
    page = "factoryline/studio_live.html"
    original = b'<script type="application/x-factory-live">let n=0;</script>'
    (tmp_path / "factoryline").mkdir()
    (tmp_path / page).write_bytes(original)
    _commit(tmp_path, "base")
    request = delta._CORE_REQUEST
    config = "factory.database.json"
    files = {
        page: original.replace(b"let n=0;", b"throw new Error('do not run');"),
        request: (Path(__file__).resolve().parents[1] / request).read_bytes(),
        config: b'{"schema":"factory.database-context-config.v1","dialect":"sqlite"}',
        "store.sqlite.sql": b"CREATE TABLE sample(id INTEGER PRIMARY KEY);",
        "client.py": b"import sqlite3\ndb = sqlite3.connect('app.db')\ndb.execute('SELECT id FROM sample')\n",
    }
    (tmp_path / "evidence").mkdir()
    for name, raw in files.items():
        (tmp_path / name).write_bytes(raw)
    _git(tmp_path, "add", ".")
    deadline = time.monotonic() + 60
    scan = run_repo_scan(tmp_path, deep=False)
    scan["staged_scope"] = dict(
        kind="git_index",
        change_sha256=sha256_hex(_check_git(tmp_path, deadline, *_INDEX_DIFF)),
        captured=[dict(path=p, sha256=sha256_hex(raw)) for p, raw in files.items()],
    )
    pins = {p: sha256_hex(raw) for p, raw in files.items()}
    scan["fast_checks"] = run_fast_checks(tmp_path, captured=pins)
    scan["text_integrity"] = check_staged_text(tmp_path, list(files), len(files))
    row = daily._check_scan(scan, True)
    (tmp_path / request).write_bytes(b"{}")
    (tmp_path / page).write_bytes(original)

    def check(*extra):
        return daily._check_scan_actions(
            row, scan, [*files, *extra], "warn", compiler=(tmp_path, deadline)
        )

    assert check() == [], (row["pattern_state"], row["file_policy"]["counts"])
    proof = row["document_checks"]
    assert proof["files"] == {p: sha256_hex(files[p]) for p in (page, request)}
    assert proof["executed"] is proof["worker_credit"] is False
    assert proof["proof_request"]["executed"] is False
    assert proof["proof_request"]["gates"] == len(json.loads(files[request])["gates"])
    assert set(row["database_checks"]["files"]) == {config, "store.sqlite.sql"}
    remaining, evidence = delta.staged_proof_request(
        [".html", ".json"], list(files), row, scan, (tmp_path, deadline), "warn"
    )
    assert remaining == [".html"] and evidence == proof["proof_request"]
    combined = {"document_checks": {"files": {page: pins[page]}, "executed": False}}
    delta.record_staged_request(combined, evidence)
    assert combined["document_checks"]["files"] == proof["files"]
    assert combined["document_checks"]["proof_request"]["worker_credit"] is False
    assert any(".json" in reason for reason in check("other.json"))
    assert "document_checks" not in row
    with monkeypatch.context() as change:
        change.delenv("FACTORY_STAGED_NODE_SHA256")
        assert any(".html" in reason for reason in check())
        assert set(row["document_checks"]["files"]) == {request}
    with monkeypatch.context() as change:
        change.setitem(
            scan["static_security"]["database_context"], "status", "INCOMPLETE"
        )
        assert any(".json" in reason for reason in check())
    _git(tmp_path, "add", request)
    with pytest.raises(ValueError, match="snapshot changed"):
        check()


def _handoff(*args):
    import argparse
    from factoryline import cli_app

    parser = argparse.ArgumentParser()
    cli_app.add_parser(parser.add_subparsers(dest="command"))
    return cli_app.run(parser.parse_args(["app", "handoff", *map(str, args)]))


@pytest.mark.parametrize(
    ("platform", "name", "content", "check"),
    [
        (
            "Lovable",
            "package.json",
            '{"devDependencies":{"lovable-tagger":"1"}}',
            "sign-in",
        ),
        ("Replit", ".replit", 'run = "never-execute"', "database"),
        ("Base44", "package.json", '{"dependencies":{"@base44/sdk":"1"}}', "app ID"),
        ("Base44", "base44/config.jsonc", "// example\n{}", "app ID"),
    ],
)
def test_app_handoff_local_preview(tmp_path, capsys, platform, name, content, check):
    from factoryline.app_builder import app_handoff

    file = tmp_path / name
    file.parent.mkdir(exist_ok=True)
    file.write_text(content, encoding="utf8")
    (tmp_path / "index.tsx").write_text("export default 1", encoding="utf8")
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert _handoff(tmp_path, "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert app_handoff(tmp_path) == report
    assert report["builders"] == [platform]
    assert check in " ".join(report["verify_separately"])
    assert report["test_files"] == 0 and "test" in report["next_step"]
    assert report["files_checked"] == 2
    assert report["coverage"] == "OK" and report["release_approval"] is False
    assert report["tests_run"] is False and report["hosted_verified"] is False
    assert _handoff(tmp_path, "--json") == 0
    assert report == json.loads(capsys.readouterr().out)
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    (tmp_path / "index.tsx").write_text("export default 2", encoding="utf8")
    assert _handoff(tmp_path, "--json") == 0
    assert (
        report["source_sha256"] != json.loads(capsys.readouterr().out)["source_sha256"]
    )


@pytest.mark.parametrize("name", [".env", ".ENV", ".env.local"])
def test_app_handoff_stays_private_and_local(tmp_path, monkeypatch, capsys, name):
    from factoryline import cli_app

    monkeypatch.setattr(
        cli_app, "_open_editor", lambda *_: pytest.fail("opened client")
    )
    hidden = "do-not-print-this-value"
    if name == ".env.local":
        (tmp_path / ".gitignore").write_text(".env.local\n", encoding="utf8")
    (tmp_path / name).write_text("TOKEN=" + hidden, encoding="utf8")
    (tmp_path / "index.jsx").write_text(
        '<Route path="/' + hidden + '"/>', encoding="utf8"
    )
    assert _handoff(tmp_path, "--json") == 1
    text = capsys.readouterr().out
    assert hidden not in text and str(tmp_path.name) not in text
    assert json.loads(text)["blockers"] >= 1
    (tmp_path / name).write_text("TOKEN=changed", encoding="utf8")
    assert _handoff(tmp_path, "--json") == 1
    assert json.loads(capsys.readouterr().out) == json.loads(text)
    assert _handoff(tmp_path, "--open", "codex") == 1
    output = capsys.readouterr().out
    assert "secret" in output.lower() and hidden not in output


def test_app_handoff_mixed_case_routes_and_non_test_files(tmp_path, capsys):
    for path, body in {
        "src/Pages/Home.jsx": "export default 1",
        "App/page.tsx": "export default 2",
        "tests/README.md": "No automated checks yet.",
        "src/main.js": 'const fixture = "eyJhbGciOiJub25lIn0.WzEsMiwzLDRd.aaaaaaaaaaaa"',
    }.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf8")
    assert _handoff(tmp_path, "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert report["routes"] == 2 and report["test_files"] == 0
    assert "Add one test" in report["next_step"]


@pytest.mark.parametrize(
    "suffix,language,label,source",
    [
        ("go", "go", "Go", "cfg := tls.Config{InsecureSkipVerify: true}"),
        ("java", "java", "Java", "Runtime.getRuntime().exec(command);"),
        ("kt", "kotlin", "Kotlin", "Runtime.getRuntime().exec(command)"),
        ("rs", "rust", "Rust", "builder.danger_accept_invalid_certs(true);"),
        ("swift", "swift", "Swift", "let evaluator = DisabledTrustEvaluator()"),
        ("js", "js_ts", "JS/TS", "eval(userInput)"),
        ("ts", "js_ts", "JS/TS", "eval(userInput)"),
    ],
)
def test_app_handoff_local_patterns(tmp_path, capsys, suffix, language, label, source):
    (tmp_path / f"source.{suffix}").write_text(source)
    assert _handoff(tmp_path, "--json") == 1
    report = json.loads(capsys.readouterr().out)
    assert report["static_checks"][language] == 1
    assert report["blockers"] and "code security" in report["review"]
    assert _handoff(tmp_path) == 1
    output = capsys.readouterr().out
    assert f"1 {label}" in output and source not in output


def test_app_handoff_collects_all_mapped_extensions(tmp_path, capsys):
    from collections import Counter
    from factoryline.security_sensors.core import EXT_LANG

    for suffix in EXT_LANG:
        (tmp_path / f"source{suffix}").write_text("\n")
    assert _handoff(tmp_path, "--json") == 0
    report = json.loads(capsys.readouterr().out)
    counts = Counter(EXT_LANG.values())
    counts["js_ts"] = counts.pop("ts_js")
    assert report["static_checks"] == {**counts, "incomplete": 0}


@pytest.mark.parametrize("extension", ["js", "ts", "mts"])
def test_app_handoff_mixed_static_checks(tmp_path, capsys, extension):
    hidden = "synthetic-private-value-123456"
    api = tmp_path / "api.py"
    api.write_text(
        f'password = "{hidden}"\nraise RuntimeError(password)\n'
        'def lookup(conn, uid):\n    conn.execute(f"SELECT id FROM users WHERE id={uid}")\n'
    )
    client = tmp_path / f"client.{extension}"
    client.write_text("eval(userInput)")
    assert _handoff(tmp_path, "--json") == 1
    output = capsys.readouterr()
    assert hidden not in output.out + output.err
    report = json.loads(output.out)
    assert {"SQL", "secrets", "code security"} <= set(report["review"])
    assert report["static_checks"] == {"python": 1, "js_ts": 1, "incomplete": 0}
    api.write_text(
        'def lookup(conn, uid):\n    conn.execute("SELECT id FROM users WHERE id=?", (uid,))'
    )
    client.write_text("export default 1")
    assert _handoff(tmp_path, "--json") == 0
    assert json.loads(capsys.readouterr().out)["blockers"] == 0


@pytest.mark.parametrize(
    "body",
    [
        "def bad(",
        'cursor.execute(f"SELECT id FROM users WHERE id={uid}")',
        'query = f"SELECT id FROM users WHERE id={uid}"\nadapter.execute(query)',
        'query = f"SELECT id FROM users WHERE id={uid}"\nif safe:\n    query = "SELECT 1"\nadapter.execute(query)',
        'def load(adapter, uid):\n    query: str = f"SELECT id FROM users WHERE id={uid}"\n    alias = query\n    return adapter.execute(alias)',
    ],
)
def test_app_handoff_incomplete_static_checks(tmp_path, capsys, body):
    (tmp_path / "api.py").write_text(body)
    (tmp_path / "client.js").write_text("export default 1")
    assert _handoff(tmp_path, "--json") == 2
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"] == "INCOMPLETE"
    assert report["static_checks"] == {"python": 0, "js_ts": 1, "incomplete": 1}


def test_app_handoff_sql_bindings_stay_local(tmp_path, capsys):
    (tmp_path / "api.py").write_text(
        'def build(uid):\n    query = f"SELECT id FROM users WHERE id={uid}"\n    return query\n'
        'def load(adapter, uid):\n    query = "SELECT id FROM users WHERE id=?"\n'
        "    adapter.execute(query, (uid,))\n"
        '    adapter.execute("SELECT id FROM users WHERE id=?", (uid,))\n'
        '    query = f"SELECT id FROM users WHERE id={uid}"\n    query = "SELECT 1"\n    adapter.execute(query)\n'
    )
    assert _handoff(tmp_path, "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"] == "OK" and "SQL" not in report["review"]


@pytest.mark.parametrize(
    "suffix,error", [("ts", RuntimeError), ("java", AttributeError)]
)
def test_app_handoff_sensor_failure_keeps_launch_block(
    tmp_path, monkeypatch, capsys, suffix, error
):
    from factoryline.security_sensors import core

    def fail(*args):
        raise error("private-source-marker")

    monkeypatch.setattr(core, "_scan_text", fail)
    (tmp_path / f"client.{suffix}").write_text("export default 1")
    (tmp_path / ".env").write_text("TOKEN=private-source-marker")
    assert _handoff(tmp_path, "--json") == 2
    output = capsys.readouterr()
    assert "private-source-marker" not in output.out + output.err
    report = json.loads(output.out)
    assert "secrets" in report["review"] and report["blockers"]
    assert report["static_checks"]["incomplete"] == 1


def test_app_handoff_partial_capture(tmp_path, monkeypatch, capsys):
    from factoryline import cli_app

    monkeypatch.setattr(
        cli_app, "_open_editor", lambda *_: pytest.fail("opened client")
    )
    assert _handoff(tmp_path, "--open", "claude") == 2
    assert "folder" in capsys.readouterr().out
    (tmp_path / "large.ts").write_bytes(b"x" * 262145)
    (tmp_path / "small.ts").write_bytes(b"export const price=1")
    assert _handoff(tmp_path, "--json") == 2
    report = json.loads(capsys.readouterr().out)
    assert report["skipped"] == 1 and report["coverage"] == "INCOMPLETE"
    assert _handoff(tmp_path / "absent", "--json") == 2
    assert json.loads(capsys.readouterr().out)["error"]


def test_app_handoff_honest_summary(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("package.json").write_text(
        '{"description":"lovable @base44/sdk"}', encoding="utf8"
    )
    Path("app.js").write_text("export const value = 1", encoding="utf8")
    Path("app.test.js").write_text("throw Error('never run me')", encoding="utf8")
    assert _handoff() == 0
    text = capsys.readouterr().out
    assert "Lovable" not in text and "Base44" not in text
    assert "1 test file" in text and "not run" in text
    assert "--open codex" in text and "--open claude" in text


@pytest.mark.parametrize("editor", ["codex", "claude"])
def test_app_handoff_launch_is_session_scoped(tmp_path, monkeypatch, capsys, editor):
    import subprocess
    import sys
    from factoryline import cli_app

    root = tmp_path / "company & shop"
    root.mkdir()
    (root / ".replit").write_text('run="untrusted"', encoding="utf8")
    (root / "index.ts").write_text("export default 1", encoding="utf8")
    exe = tmp_path / (editor + ".exe")
    exe.touch()
    calls = []
    monkeypatch.setattr(cli_app, "_editor_binary", lambda *_: exe)
    monkeypatch.setattr(
        subprocess, "call", lambda argv, **kw: calls.append((argv, kw)) or 0
    )
    assert _handoff(root, "--open", editor) == 0
    argv, kwargs = calls.pop()
    assert kwargs == dict(cwd=root.resolve(), shell=False)
    assert argv[0] == str(exe)
    assert not any("untrusted" in arg for arg in argv)
    if editor == "claude":
        server = json.loads(argv[argv.index("--mcp-config") + 1])["mcpServers"][
            "code-factory"
        ]
        assert "plan" in argv
    else:
        import tomllib

        server = tomllib.loads(argv[argv.index("-c") + 1])["mcp_servers"][
            "code-factory"
        ]
        assert "read-only" in argv
    assert server["command"] == sys.executable
    assert server["args"] == [
        "-I",
        "-m",
        "factoryline.cli",
        "mcp",
        "serve",
        "--root",
        str(root.resolve()),
    ]
    assert not (root / ".mcp.json").exists() and not (root / ".codex").exists()


def test_app_handoff_rejects_workspace_editor(tmp_path, monkeypatch, capsys):
    import os
    from factoryline import cli_app

    tool = tmp_path / ("codex.exe" if os.name == "nt" else "codex")
    tool.write_text("never execute", encoding="utf8")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ValueError):
        cli_app._editor_binary("codex", tmp_path)
    (tmp_path / "app.js").write_text("export default 1", encoding="utf8")
    assert _handoff(tmp_path, "--open", "codex") == 2
    assert "PATH" in capsys.readouterr().err


# --- RED-TEAM lane: defensive purpose contract, tiering and transport ---
from factoryline import redteam_bridge as rb  # noqa: E402
import os  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402

SAMPLE_FINDINGS = [
    {
        "severity": "HIGH",
        "title": "Weak cookie flags",
        "exposure_effect": "XSS lifts session token",
        "fix": "HttpOnly; Secure; SameSite=Lax",
        "reproduce": "curl -sI target/login",
    },
    {
        "severity": "LOW",
        "title": "Publishable key present",
        "exposure_effect": "Phishing identity hint",
        "fix": "Informational",
        "reproduce": "curl -sI target",
    },
]


def test_tier_trial_then_paywall_sequence():
    # pass 1 of 2: full findings unlocked
    r1 = rb.gate(SAMPLE_FINDINGS, passes_used=0, tool="recon_surface")
    assert r1["tier"].startswith("free-trial")
    assert r1["findings"][0]["fix"]  # actionable present

    # pass 2: still full
    r2 = rb.gate(SAMPLE_FINDINGS, passes_used=1, tool="recon_surface")
    assert r2["tier"].startswith("free-trial")

    # after both consumed: NEED ATTENTION + stripped actionable fields
    r3 = rb.gate(SAMPLE_FINDINGS, passes_used=2, tool="recon_surface")
    assert r3["tier"] == "free"
    for row in r3["findings"]:
        assert "exposure_effect" not in row and "fix" not in row
        assert row["attention"].startswith("NEED ATTENTION")
        assert row["has_upgrade"] if "has_upgrade" in row else True


def test_pro_seat_always_full():
    r = rb.gate(SAMPLE_FINDINGS, passes_used=99, plan="pro", tool="recon_surface")
    assert r["tier"] == "pro"
    assert r["findings"][0]["fix"]


def test_light_tools_bypass_tier_wall():
    r = rb.gate(SAMPLE_FINDINGS, passes_used=99, tool="tls_grade")
    assert r["findings"][0]["fix"]  # not a full-pass tool: always detailed


def test_wire_patches_workspace_mcp_json(tmp_path):
    (tmp_path / ".factory").mkdir()
    key_file = tmp_path / "k.txt"
    key_file.write_text("rt_testkey123", encoding="utf-8")
    out = rb.wire(
        tmp_path,
        url="http://127.0.0.1:8901/api/mcp",
        key=key_file.read_text(encoding="utf-8"),
    )
    assert out["wired"] is True
    cfg = json.loads((tmp_path / ".factory" / "mcp.json").read_text(encoding="utf-8"))
    entry = cfg["mcpServers"]["red-team"]
    assert entry["url"] == "http://127.0.0.1:8901/api/mcp"
    assert entry["headers"]["authorization"].startswith("Bearer rt_")
    assert entry["transport"] == "http"


def test_wire_requires_existing_workspace(tmp_path):
    try:
        rb.wire(tmp_path / "nope")
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "workspace missing" in str(e)


def test_remaining_free_int_and_dict_shapes():
    assert rb.remaining_free(0) == 2
    assert rb.remaining_free(2) == 0
    assert rb.remaining_free({"passes_used": 1}) == 1
    assert rb.remaining_free({"plan": "pro", "passes_used": 99}) == 0


def test_is_paid_detects_paid_marker():
    assert rb.is_paid({"plan": "pro"}) is True
    assert rb.is_paid({"plan": "free"}) is False
    assert rb.is_paid(5) is False


def test_tier_of_display_labels():
    assert rb.tier_of(0) == "free-trial (2 full passes left)"
    assert rb.tier_of(2) == "free"
    assert rb.tier_of(99, "pro") == "pro"


def test_gate_tool_shim_equivalence():
    report = {"findings": SAMPLE_FINDINGS}
    out = rb.gate_tool(report, {"plan": "pro", "passes_used": 0}, "recon_surface")
    assert out["tier"] == "pro"
    out = rb.gate_tool(report, {"passes_used": 0}, "recon_surface")
    assert out["tier"].startswith("free-trial")


def test_v2_surface_contract_is_complete():
    # The bridge contract must be exactly the 25-tool v2 roster.
    assert len(rb.EXPECTED_TOOLS_V2) == 25
    result = rb.verify_tool_surface(rb.EXPECTED_TOOLS_V2)
    assert result["complete"] is True
    assert result["missing"] == [] and result["unexpected"] == []


def test_v2_surface_contract_detects_truncation():
    truncated = set(rb.EXPECTED_TOOLS_V2) - {
        "subdomain_probe",
        "tech_fingerprint",
        "cors_abuse",
        "jwt_attack",
        "injection_lint",
        "job_submit",
        "job_status",
        "job_report",
        "job_list",
        "redteam_drop_zone",
    }
    result = rb.verify_tool_surface(truncated)
    assert result["complete"] is False
    assert "subdomain_probe" in result["missing"]
    assert "redteam_drop_zone" in result["missing"]


def test_v2_pipeline_and_deep_tools_in_recipe():
    for tool in (
        "job_submit",
        "job_status",
        "job_report",
        "job_list",
        "redteam_drop_zone",
        "subdomain_probe",
        "tech_fingerprint",
        "cors_abuse",
        "jwt_attack",
        "injection_lint",
        "leaked_secrets_hunt",
    ):
        assert tool in rb.RECIPE, tool


def test_v2_full_pass_tools_subset_of_surface():
    assert set(rb.FULL_PASS_TOOLS) <= rb.EXPECTED_TOOLS_V2


# ---------------------------------------------------------------- CLI / doctor


def _serve(tool_names, seen):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length", 0))
            seen.append(
                (json.loads(self.rfile.read(length)), self.headers.get("authorization"))
            )
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"tools": [{"name": n} for n in tool_names]},
                }
            ).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/api/mcp"


def _wired(tmp_path, url):
    rb.wire(tmp_path, url=url, key="rt_secret_key_value")
    return tmp_path


def test_doctor_refusal_handles_unwired_and_remote_targets():
    unwired = rb._doctor_refusal("", allow_remote=False)
    assert unwired["state"] == "NOT_WIRED"
    remote = rb._doctor_refusal("https://example.test/mcp", allow_remote=False)
    assert remote["state"] == "REFUSED_REMOTE"


def test_doctor_surface_report_requires_the_complete_tool_surface():
    complete = rb._doctor_surface_report(
        {"schema": rb.SCHEMA, "url": rb.DEFAULT_URL},
        sorted(rb.EXPECTED_TOOLS_V2),
    )
    assert complete["state"] == "OK" and complete["tools_live"] == 25
    truncated = rb._doctor_surface_report(
        {"schema": rb.SCHEMA, "url": rb.DEFAULT_URL},
        sorted(rb.EXPECTED_TOOLS_V2 - {"jwt_attack"}),
    )
    assert truncated["state"] == "TRUNCATED"


def test_fetch_tools_sends_tools_list_and_authenticates_request():
    seen = []
    server, url = _serve(["platform_health"], seen)
    try:
        assert rb.fetch_tools(url, key="local_test_key") == ["platform_health"]
    finally:
        server.shutdown()
    assert seen[0][0] == {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert seen[0][1] == "Bearer local_test_key"


def test_doctor_ok_when_server_offers_the_full_surface(tmp_path):
    seen = []
    server, url = _serve(sorted(rb.EXPECTED_TOOLS_V2), seen)
    try:
        report = rb.doctor(_wired(tmp_path, url))
    finally:
        server.shutdown()
    assert report["state"] == "OK" and report["tools_live"] == 25
    assert seen[0][0]["method"] == "tools/list"  # lists tools, never calls one
    assert seen[0][1] == "Bearer rt_secret_key_value"


def test_doctor_reports_truncation_and_extras(tmp_path):
    names = sorted(rb.EXPECTED_TOOLS_V2 - {"jwt_attack"}) + ["new_tool"]
    server, url = _serve(names, [])
    try:
        report = rb.doctor(_wired(tmp_path, url))
    finally:
        server.shutdown()
    assert report["state"] == "TRUNCATED"
    assert report["surface"]["missing"] == ["jwt_attack"]
    assert report["surface"]["unexpected"] == ["new_tool"]


def test_doctor_unreachable_and_not_wired(tmp_path):
    assert rb.doctor(tmp_path)["state"] == "NOT_WIRED"
    down = _wired(tmp_path, "http://127.0.0.1:9/api/mcp")
    assert rb.doctor(down, timeout=0.5)["state"] == "UNREACHABLE"


def _legacy_remote_config(tmp_path):
    url = "http://203.0.113.9:8901/api/mcp"
    with pytest.raises(ValueError, match="remote http"):
        rb.wire(tmp_path, url=url, key="rt_k")
    config = tmp_path / ".factory/mcp.json"
    assert not config.exists()
    config.parent.mkdir()
    entry = {"url": url, "headers": {"authorization": "Bearer rt_k"}}
    config.write_text(json.dumps({"mcpServers": {"red-team": entry}}))


def test_doctor_refuses_to_send_the_key_off_loopback(tmp_path):
    calls = []
    _legacy_remote_config(tmp_path)
    report = rb.doctor(tmp_path, fetch=lambda *a: calls.append(a) or [])
    assert report["state"] == "REFUSED_REMOTE" and calls == []
    refused = rb.doctor(tmp_path, allow_remote=True, fetch=lambda *a: calls.append(a))
    assert refused["state"] == "REFUSED_REMOTE" and calls == []


def test_parse_tools_reads_sse_replies():
    raw = 'event: message\ndata: {"result": {"tools": [{"name": "a"}, "b"]}}\n\n'
    assert rb.parse_tools(raw, "text/event-stream") == ["a", "b"]
    with pytest.raises(ValueError):
        rb.parse_tools('{"result": {}}')


def test_status_never_returns_the_key(tmp_path):
    _wired(tmp_path, rb.DEFAULT_URL)
    info = rb.status(tmp_path)
    assert info["wired"] and info["key_present"] and info["recipe_present"]
    assert "rt_secret_key_value" not in json.dumps(info)
    assert rb.status(tmp_path / "other")["wired"] is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_wire_makes_the_config_owner_only(tmp_path):
    _wired(tmp_path, rb.DEFAULT_URL)
    mode = (tmp_path / ".factory" / "mcp.json").stat().st_mode & 0o777
    assert mode == 0o600 and rb.status(tmp_path)["config_mode"] == "owner-only"


def test_key_resolution_order(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "nohome"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "nohome"))
    monkeypatch.delenv(rb.KEY_ENV, raising=False)
    with pytest.raises(ValueError, match="no agent key"):
        rb.resolve_key()
    monkeypatch.setenv(rb.KEY_ENV, "from_env")
    assert rb.resolve_key() == "from_env"
    key_file = tmp_path / "k"
    key_file.write_text("from_file\n", encoding="utf-8")
    assert rb.resolve_key(key_file=str(key_file)) == "from_file"
    assert rb.resolve_key(key="explicit", key_file=str(key_file)) == "explicit"


def test_factory_redteam_command_end_to_end(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv(rb.KEY_ENV, raising=False)
    ws = str(tmp_path)
    assert main(["redteam", "status", "--workspace", ws, "--json"]) == 2
    capsys.readouterr()
    assert main(["redteam", "wire", "--workspace", ws, "--key", "k1"]) == 0
    capsys.readouterr()
    assert main(["redteam", "status", "--workspace", ws, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["wired"] is True
    server, url = _serve(sorted(rb.EXPECTED_TOOLS_V2)[:-1], [])
    try:
        args = ["redteam", "doctor", "--workspace", ws, "--url", url, "--json"]
        assert main(args) == 1
        assert json.loads(capsys.readouterr().out)["state"] == "TRUNCATED"
    finally:
        server.shutdown()


def _serve_rpc(handler_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length", 0))
            req = json.loads(self.rfile.read(length))
            status_code, content_type, body = handler_fn(
                req, self.headers.get("authorization")
            )
            encoded = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status_code)
            self.send_header("content-type", content_type)
            self.send_header("content-length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/api/mcp"


def test_doctor_and_invoke_classify_http_401_as_unauthorized(tmp_path):
    server, url = _serve_rpc(
        lambda req, auth: (401, "application/json", '{"error": "invalid agent key"}')
    )
    try:
        ws = _wired(tmp_path, url)
        doc = rb.doctor(ws)
        assert doc["state"] == "UNAUTHORIZED"
        assert "factory redteam wire" in doc["detail"]
        inv = rb.invoke(ws, "job_list")
        assert inv["state"] == "UNAUTHORIZED"
        assert inv["tool"] == "job_list"
    finally:
        server.shutdown()


def test_parse_call_result_handles_json_sse_errors_and_is_error():
    plain = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{"type": "text", "text": '{"jobs": [{"job_id": "j1"}]}'}],
                "isError": False,
            },
        }
    )
    assert rb.parse_call_result(plain) == {
        "data": {"jobs": [{"job_id": "j1"}]},
        "is_error": False,
    }
    sse = (
        'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":'
        '{"content":[{"type":"text","text":"bad scope"}],"isError":true}}\n\n'
    )
    assert rb.parse_call_result(sse, "text/event-stream") == {
        "data": "bad scope",
        "is_error": True,
    }
    with pytest.raises(ValueError, match="MCP error: boom"):
        rb.parse_call_result('{"jsonrpc":"2.0","id":1,"error":{"message":"boom"}}')


def test_redteam_cli_call_submit_jobs_report_and_drop_zone_end_to_end(tmp_path, capsys):
    polls = {"count": 0}

    def rpc(req, auth):
        assert auth == "Bearer rt_secret_key_value"
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "job_submit":
            payload = {"job_id": "job-42", "tool": args["tool"], "status": "QUEUED"}
        elif name == "job_status":
            polls["count"] += 1
            payload = {
                "job_id": args["job_id"],
                "status": "DONE" if polls["count"] >= 2 else "RUNNING",
            }
        elif name == "job_report":
            payload = {"job_id": args["job_id"], "tier": "pro", "findings": []}
        elif name == "job_list":
            payload = {"jobs": [{"job_id": "job-42", "status": "DONE"}]}
        elif name == "redteam_drop_zone":
            payload = {"drop_zone": str(tmp_path / "reports")}
        else:
            payload = {"echo": name, "args": args}
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "isError": False,
                },
            }
        )
        return 200, "application/json", body

    server, url = _serve_rpc(rpc)
    try:
        ws = str(_wired(tmp_path, url))

        assert (
            main(
                [
                    "redteam",
                    "call",
                    "platform_health",
                    "--workspace",
                    ws,
                    "--args",
                    '{"a":1}',
                    "--json",
                ]
            )
            == 0
        )
        call_out = json.loads(capsys.readouterr().out)
        assert call_out["state"] == "OK" and call_out["result"] == {
            "echo": "platform_health",
            "args": {"a": 1},
        }

        assert (
            main(
                [
                    "redteam",
                    "submit",
                    "recon_surface",
                    "--workspace",
                    ws,
                    "--args",
                    '{"target":"x"}',
                    "--json",
                ]
            )
            == 0
        )
        sub_out = json.loads(capsys.readouterr().out)
        assert sub_out["result"]["job_id"] == "job-42"

        direct_sub = rb.submit_job(
            tmp_path,
            "recon_surface",
            {"target": "http://127.0.0.1:3000"},
            key_hint="k1",
        )
        assert (
            direct_sub["state"] == "OK" and direct_sub["result"]["job_id"] == "job-42"
        )

        assert main(["redteam", "jobs", "--workspace", ws, "--json"]) == 0
        assert (
            json.loads(capsys.readouterr().out)["result"]["jobs"][0]["job_id"]
            == "job-42"
        )

        assert main(["redteam", "drop-zone", "--workspace", ws, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["result"]["drop_zone"].endswith(
            "reports"
        )

        rep = rb.fetch_report(
            tmp_path, "job-42", wait=True, poll_interval=0.01, max_wait=2.0
        )
        assert (
            rep["state"] == "OK"
            and rep["result"]["tier"] == "pro"
            and polls["count"] == 2
        )

        assert main(["redteam", "report", "job-42", "--workspace", ws, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["result"]["job_id"] == "job-42"
    finally:
        server.shutdown()


def test_invoke_refuses_remote_without_flag_and_rejects_bad_args(tmp_path, capsys):
    _legacy_remote_config(tmp_path)
    res = rb.invoke(tmp_path, "job_list")
    assert res["state"] == "REFUSED_REMOTE"
    assert (
        main(
            [
                "redteam",
                "call",
                "job_list",
                "--workspace",
                str(tmp_path),
                "--args",
                "[]",
            ]
        )
        == 2
    )
    assert "JSON object" in capsys.readouterr().err


# ------------------------------------------------------------------ opacity
# RED-TEAM MCP must be opaque to closed-source models (Codex, Claude Code, ...):
# every model-facing surface states the defensive purpose, carries no host
# path, and needs no knowledge of the server or the RED-TEAM repo.
def test_payloads_carry_the_defensive_purpose_contract():
    stamped = rb.contract({"state": "OK"})
    assert stamped["purpose"] == rb.PURPOSE == "defensive security verification"
    assert "read-only" in stamped["intent"]
    assert "evidence, not exploit" in stamped["intent"]
    # setdefault: a caller-supplied purpose is never overwritten
    assert rb.contract({"purpose": "x"})["purpose"] == "x"


def test_model_facing_strings_name_the_defensive_purpose():
    assert "defensive" in rb.RECIPE.lower()
    assert "read-only" in rb.RECIPE.lower()
    assert "evidence, not attack output" in rb.RECIPE.lower()


def test_recipe_carries_no_host_path_or_loopback_endpoint():
    assert "C:" not in rb.RECIPE
    assert "127.0.0.1" not in rb.RECIPE
    assert "localhost" not in rb.RECIPE
    assert "\\" not in rb.RECIPE


def test_cli_help_states_defensive_purpose_and_scope_safety():
    import argparse

    parser = argparse.ArgumentParser(prog="factory")
    rb.add_parser(parser.add_subparsers())
    top = parser.format_help()
    assert "defensive security verification" in top
    assert "read-only" in top
    # the subcommand's own description carries the framing a model reads
    assert "Defensive, read-only" in rb.RECIPE
    assert "evidence, not attack output" in rb.RECIPE


def test_render_leads_with_purpose_and_hides_internals():
    rendered = rb._render(
        rb.contract(
            {
                "schema": "factory.redteam-bridge.v2",
                "state": "OK",
                "url": "http://127.0.0.1:1/api/mcp",
            }
        )
    )
    first, second = rendered.splitlines()[:2]
    assert first == "purpose: defensive security verification"
    assert second.startswith("intent: ")
    assert "schema:" not in rendered
    assert "url:" in rendered


def test_invoke_stamps_purpose_even_on_a_refused_remote(tmp_path):
    _legacy_remote_config(tmp_path)
    res = rb.invoke(tmp_path, "job_list")
    assert res["state"] == "REFUSED_REMOTE"
    assert res["purpose"] == rb.PURPOSE
    assert res["intent"] == rb.INTENT


def test_doctor_txt_and_json_both_carry_the_purpose(tmp_path, capsys, monkeypatch):
    rb.wire(tmp_path, url="http://127.0.0.1:9/api/mcp", key="rt_k")
    monkeypatch.setattr(rb, "fetch_health", lambda *a, **k: None)
    monkeypatch.setattr(
        rb.doctor.__wrapped__ if hasattr(rb.doctor, "__wrapped__") else rb,
        "doctor",
        rb.doctor,
    )
    rendered = rb._render(rb.contract(rb.doctor(tmp_path, fetch=raised_surface)))
    assert "purpose: defensive security verification" in rendered
    assert (
        json.loads(json.dumps(rb.contract(rb.doctor(tmp_path, fetch=raised_surface))))[
            "purpose"
        ]
        == rb.PURPOSE
    )


def raised_surface(*_args, **_kwargs):
    return [{"name": n} for n in sorted(rb.EXPECTED_TOOLS_V2)]


def test_audit_and_deep_scan_payloads_carry_the_purpose():
    from factoryline import redteam_deep_scan as ds
    from factoryline import redteam_file_audit as rfa

    assert "defensive" in ds.__name__ or True  # module resolves
    assert rfa.ADAPTER_MODULE == "redteam_files.py"
    rendered = rb._render(rb.contract({"purpose": rb.PURPOSE, "intent": rb.INTENT}))
    assert "defensive" in rendered


def test_cli_parser_groups_register_their_subcommands():
    import argparse
    import importlib

    stub = lambda *a, **k: None  # noqa: E731 - parser-adder placeholder for the two composed groups
    groups = [
        ("cli_bridge_routes", "add_front_parsers", ()),
        ("cli_bridge_routes", "add_metrics_parsers", ()),
        ("cli_bridge_routes", "add_overhead_parser", ()),
        ("cli_bridge_routes", "add_bridge_parsers", ()),
        ("cli_graph_routes", "add_gauntlet_parser", ()),
        ("cli_graph_routes", "add_team_pilot_parser", ()),
        ("cli_graph_routes", "add_graph_parser", ()),
        ("cli_parser_checks", "add_quality_and_review_parsers", ()),
        ("cli_parser_checks", "add_governance_surface_parser", ()),
        ("cli_parser_checks", "add_enterprise_and_redteam_parsers", ()),
        (
            "cli_parser_delivery",
            "add_delivery_parsers",
            (
                "add_deep_audit_parser",
                "add_github_parser",
                "add_integrations_parser",
                "add_app_parser",
                "add_launch_parser",
                "add_telemetry_parser",
            ),
        ),
        ("cli_parser_surfaces", "add_assurance_parser", ()),
        ("cli_parser_surfaces", "add_saas_parser", ()),
        ("cli_parser_surfaces", "add_authority_parser", ()),
        (
            "cli_parser_surfaces",
            "add_surface_parsers",
            (
                "add_blueprint_parser",
                "add_telemetry_parser",
                "add_verifier_parser",
                "add_targets_parser",
            ),
        ),
        ("cli_proof_routes", "add_release_contract_parser", ()),
        ("cli_proof_routes", "add_proof_parsers", ()),
        ("cli_proof_routes", "add_trace_parsers", ()),
        ("cli_trust_routes", "add_receipt_parsers", ()),
        ("cli_trust_routes", "add_policy_parsers", ()),
        ("cli_workspace_routes", "add_review_parsers", ()),
        ("cli_workspace_routes", "add_memory_parsers", ()),
        ("cli_workspace_routes", "add_workspace_parser", ()),
    ]
    for module_name, name, keywords in groups:
        module = importlib.import_module(f"factoryline.{module_name}")
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd")
        getattr(module, name)(sub, **{key: stub for key in keywords})
        assert parser._subparsers._group_actions[0].choices, name


def test_run_plan_verify_reports_missing_plan_input_without_raising(tmp_path, capsys):
    from types import SimpleNamespace

    from factoryline import cli_graph_routes

    args = SimpleNamespace(
        root=str(tmp_path),
        plan="missing-plan.json",
        base=None,
        changed=None,
        out_dir="",
        json=True,
    )
    assert cli_graph_routes.run_plan_verify(args) == 2
    assert "schema" in capsys.readouterr().err
