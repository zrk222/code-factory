import builtins
import datetime as _dt
import json as _json
import argparse
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from factoryline import the_janitor_core as _janitor
from factoryline.update_notifier import UpdateNotifierError, check_for_update

from factoryline import provenance as bootstrap
from factoryline import provenance as provenance_module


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
    return parser.format_help(), result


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
    _quality_adapter_parser()
    cli._build_parser()
    cli._build_parser(common_only=True)
    cli._build_parser(first_lap_only=True)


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
    "argv",
    [
        ["scan", "--bogus"],
        ["scan", "--max-files", "nope"],
        ["scan", "--wor", "workers.json"],
        ["scan", "--oracle-trust", "x"],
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


def test_linear_connect_callback_rejects_bad_host_and_closes_listener(
    monkeypatch, capsys
):
    import http.client
    import threading
    from http.server import HTTPServer
    from factoryline import cli_integrations as cli

    requests, threads = [], []
    bound = {}

    class EphemeralServer(HTTPServer):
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

    monkeypatch.setattr(cli, "HTTPServer", EphemeralServer)
    monkeypatch.setattr(cli.webbrowser, "open", browser_open)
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

    monkeypatch.setattr(cli.webbrowser, "open", lambda _url: False)
    with pytest.raises(ValueError, match="Browser unavailable"):
        cli._linear_connect_callback(
            {"authorization_url": "https://linear.app/oauth/authorize?state=private"},
            "work",
            complete,
        )
    assert bound["server"].fileno() == -1
    assert "state=private" not in capsys.readouterr().err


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


def _update_manifest():
    return {
        "schema": "factory.update-manifest.v1",
        "channel": "stable",
        "releases": [
            {
                "version": "0.46.9",
                "released_at": "2026-09-22T00:00:00Z",
                "summary": "Blueprint artifact-chain receipts.",
            },
            {
                "version": "0.46.7",
                "released_at": "2026-09-19T00:00:00Z",
                "summary": "Previous release.",
            },
        ],
    }


def test_update_notice_is_deterministic_and_authority_free() -> None:
    notice = check_for_update("0.46.7", _update_manifest())

    assert notice["marker"] == "UPDATE_AVAILABLE"

    assert notice["latest_version"] == "0.46.9"

    assert all(value is False for value in notice["authority"].values())

    assert check_for_update("0.46.9", _update_manifest())["marker"] == "UP_TO_DATE"


def test_update_manifest_rejects_wrong_channel_or_invalid_version() -> None:
    with pytest.raises(UpdateNotifierError, match="channel"):
        check_for_update("0.46.7", {**_update_manifest(), "channel": "nightly"})

    with pytest.raises(UpdateNotifierError, match="semantic version"):
        check_for_update("latest", _update_manifest())


# ---------------------------------------------------------------------------
# The Janitor (factoryline.the_janitor_core) — defensive hygiene core tests.
# Appended to this existing module per file-ceiling policy (one new module,
# tests live here). Covers: blame fields, leads-not-findings, sweep
# no-delete-without-flag, 90-day rotation boundary, IR phase order +
# human_required on revoke, receipt stability.
# ---------------------------------------------------------------------------


def _janitor_make_repo(tmp_path):
    (tmp_path / "a.py").write_text('token = "ghp_' + "x" * 36 + '"\n', encoding="utf-8")
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    _janitor._run_git(tmp_path, "init")
    _janitor._run_git(tmp_path, "add", "-A")
    _janitor._run_git(
        tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "seed"
    )


def test_janitor_blame_has_core_fields(tmp_path):
    _janitor_make_repo(tmp_path)
    result = _janitor.blame(tmp_path)
    assert result["schema"] == "factory.janitor.blame.v1"
    assert isinstance(result["remotes"], list)
    for entry in result["traced"]:
        assert {
            "file",
            "introduced_by",
            "introduced_at",
            "introducing_commit",
            "touch_commits",
        } <= set(entry)


def test_janitor_guard_returns_leads_not_findings(tmp_path):
    _janitor_make_repo(tmp_path)
    leads = _janitor.guard(tmp_path)
    assert isinstance(leads, list)
    for lead in leads:
        assert "basis" in lead and lead["basis"]
        assert "kind" in lead
        # Lead shape check: suspicion record carries no verdict field
        assert "severity" not in lead and "verdict" not in lead


def test_janitor_sweep_no_delete_without_flag(tmp_path):
    victim = tmp_path / "stale.pid"
    victim.write_text("123", encoding="utf-8")
    before = victim.read_text()
    _janitor.sweep(tmp_path)  # default: manifest only
    assert victim.exists() and victim.read_text() == before
    manifest = _janitor.sweep(tmp_path)
    assert manifest["deletion_executed"] is False
    assert any(c["path"].endswith("stale.pid") for c in manifest["candidate_files"])
    # explicit flag flips executed bit
    done = _janitor.sweep(tmp_path, execute=True)
    assert done["deletion_executed"] is True
    assert not victim.exists()


def test_janitor_rotation_90day_boundary():
    now = _dt.datetime(2026, 12, 6, 12, 0, 0)
    keys = [
        {
            "identity": "edge-89d",
            "created": "2026-09-08T12:00:00",
            "source": "t",
        },  # 89 days -> HOLD
        {
            "identity": "edge-90d",
            "created": "2026-09-07T12:00:00",
            "source": "t",
        },  # 90 days -> ROTATE
        {"identity": "no-date", "created": None, "source": "t"},
    ]
    out = _janitor.rotation_check(keys, now)
    by_id = {r["identity"]: r for r in out}
    assert by_id["edge-89d"]["recommendation"] == "HOLD"
    assert by_id["edge-89d"]["within_policy"] is True
    assert by_id["edge-90d"]["recommendation"] == "ROTATE"
    assert by_id["edge-90d"]["within_policy"] is False
    assert by_id["no-date"]["recommendation"] == "UNKNOWN_AGE"


def test_janitor_ir_phase_order_and_human_revoke():
    plan = _janitor.ir_phases({"leads": [1, 2], "severity": "HIGH"})
    orders = [p["order"] for p in plan]
    names = [p["name"] for p in plan]
    assert orders == sorted(orders) == [1, 2, 3, 4]
    assert names == ["guard", "revoke", "sweep", "rotate"]
    revoke = next(p for p in plan if p["name"] == "revoke")
    assert revoke["human_required"] is True and revoke["reversible"] is False
    others = [p for p in plan if p["name"] != "revoke"]
    assert all(not p["human_required"] for p in others)


def test_janitor_receipt_payload_stable_and_signable():
    obj = {"b": 2, "a": [1, 3]}
    r1 = _janitor.receipt_payload(obj)
    r2 = _janitor.receipt_payload(obj)
    assert r1["payload_digest"] == r2["payload_digest"]
    # canonical form must parse back
    _json.loads(r1["signable_input"])
    assert r1["schema"] == "factory.janitor.receipt.v1"


def test_janitor_guard_respects_validator_shapes(tmp_path):
    # code ABOUT keys (validators) must not become leads
    p = tmp_path / "validator.py"
    p.write_text(
        'assert blob.contains("-----BEGIN PRIVATE KEY-----")\n', encoding="utf-8"
    )
    _janitor._run_git(tmp_path, "add", "-A")
    _janitor._run_git(
        tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "v"
    )
    assert _janitor.guard(tmp_path) == []


@pytest.fixture
def janitor_signers(tmp_path):
    from factoryline.enterprise_receipts import generate_key_material

    signers = {}
    for name in ("workspace", "human", "ledger"):
        folder = tmp_path / name
        generate_key_material(
            out_dir=folder, keyid=name, identity=name, issuer="fixture"
        )
        signers[name] = (folder / f"{name}.private.pem", folder / f"{name}.public.b64")
    return signers


def test_janitor_bootstrap_blame_signs_exact_payload_and_binds_git(
    tmp_path, janitor_signers, capsys
):
    from base64 import urlsafe_b64decode

    from factoryline.cli_bootstrap import main
    from factoryline.cli_ops import _janitor_trust

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    fake_remote = "https://placeholder@example.invalid/project"
    _janitor._run_git(repo, "remote", "add", "origin", fake_remote)
    private, public = janitor_signers["workspace"]
    assert (
        main(
            [
                "blame",
                str(repo / "a.py"),
                "--root",
                str(repo),
                "--signing-key",
                str(private),
            ]
        )
        == 0
    )
    raw = capsys.readouterr().out
    envelope = json.loads(raw)
    traced = envelope["body"]["traced"][0]
    assert envelope["schema"] == "factory.janitor.blame.v1"
    assert len(traced["introducing_commit"]) == 40 and traced["introduced_at"]
    assert (
        envelope["body"]["branch"]
        and envelope["body"]["remotes"][0]["name"] == "origin"
    )
    assert fake_remote not in raw
    signature = envelope["signature"]["sig"]
    _janitor_trust(public).verify(
        urlsafe_b64decode(signature + "=" * (-len(signature) % 4)),
        envelope["receipt"]["signable_input"].encode("utf-8"),
    )


def test_janitor_precommit_uses_index_and_preserves_advisory_lead(
    tmp_path, janitor_signers, capsys
):
    from factoryline.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = "ghp_" + "37gZ" * 9
    target = repo / "pending.txt"
    target.write_text(f'value = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "pending.txt")
    target.write_text("unstaged replacement\n", encoding="utf-8")
    private, _ = janitor_signers["workspace"]
    assert (
        main(
            [
                "ops",
                "janitor",
                "guard",
                "--staged",
                "--ci",
                "--root",
                str(repo),
                "--signing-key",
                str(private),
            ]
        )
        == 0
    )
    raw = capsys.readouterr().out
    body = json.loads(raw)["body"]
    assert body["source"] == "staged" and not body["blocked"]
    assert [lead["path"] for lead in body["leads"]] == ["pending.txt"]
    assert set(body["leads"][0]) == set(_janitor.Lead.__dataclass_fields__)
    assert specimen not in raw


def test_janitor_only_admits_supported_source_role_finding():
    from factoryline.cli_ops import _janitor_admitted

    lead = {"path": "service.py", "line": 13, "snippet_hash": "abcdef"}
    raw = {
        "code": "SECURITY_HARDCODED_SECRET",
        "path": lead["path"],
        "line": lead["line"],
    }
    decision = {"raw_finding": raw, "tier": "SUPPORTED_DEFECT"}
    report = {
        "finding_tier_report": {
            "ledger": [
                {**decision, "tier": "NEEDS_CONTEXT"},
                decision,
                {**decision, "source_role_review": {"state": "unknown"}},
            ]
        }
    }
    result = _janitor_admitted(report, {("service.py", 13): lead})
    assert len(result) == 1 and result[0]["classification"] == "real_secret"


def test_janitor_signed_allowlist_suppresses_only_a_current_exact_advisory_lead(
    tmp_path, janitor_signers, capsys, monkeypatch
):
    from datetime import datetime, timedelta, timezone

    from factoryline import cli_ops
    from factoryline.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = "ghp_" + "37gZ" * 9
    fixture = repo / "fixture.py"
    fixture.write_text(f'value = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "fixture.py")
    private, workspace_public = janitor_signers["workspace"]
    reviewer, public = janitor_signers["human"]
    common = ["--root", str(repo), "--signing-key", str(private)]
    guard = ["ops", "janitor", "guard", "--staged", "--ci", *common]
    assert main(guard) == 0
    review = json.loads(capsys.readouterr().out)["body"]["lead_reviews"][0]
    assert review["disposition"] == "REVIEW_CREDENTIAL_OWNER"
    receipt = tmp_path / "allowlist.json"
    expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    assert (
        main(
            [
                "ops",
                "janitor",
                "bind-allowlist",
                "--root",
                str(repo),
                "--signing-key",
                str(reviewer),
                "--receipt-out",
                str(receipt),
                "--fingerprint",
                review["fingerprint"],
                "--who",
                "reviewer",
                "--why",
                "Synthetic fixture reviewed",
                "--expires",
                expiry,
            ]
        )
        == 0
    )
    approval = json.loads(capsys.readouterr().out)["body"]
    allowed_guard = [
        *guard,
        "--allowlist",
        str(receipt),
        "--allowlist-public-key",
        str(public),
    ]
    assert main([*allowed_guard[:-1], str(workspace_public)]) == 2
    rejected = capsys.readouterr()
    assert "binding differs" in rejected.err
    assert specimen not in rejected.err + rejected.out

    def observed(status, code=0):
        assert main(allowed_guard) == code
        raw = capsys.readouterr().out
        assert specimen not in raw
        output = json.loads(raw)["body"]
        assert output["lead_reviews"][0].get("allowlist_status") == status
        assert output["blocked"] == bool(code)
        return output["lead_reviews"][0]

    assert (
        observed("SUPPRESSED_ADVISORY")["allowlist_receipt_id"]
        == approval["receipt_id"]
    )
    fixture.write_text(f'\nvalue = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "fixture.py")
    assert observed(None)["fingerprint"] != review["fingerprint"]
    fixture.write_text(f'value = "{specimen}"\n', encoding="utf-8")
    _janitor._run_git(repo, "add", "fixture.py")
    expired = {**approval, "expires": "2025-01-01T00:00:00+00:00"}
    cli_ops._janitor_store(repo, expired, cli_ops._janitor_key(reviewer), receipt)
    assert observed("EXPIRED")["fingerprint"] == review["fingerprint"]
    cli_ops._janitor_store(repo, approval, cli_ops._janitor_key(reviewer), receipt)
    report = {
        "audit_coverage": {"complete": True},
        "finding_tier_report": {
            "ledger": [
                {
                    "tier": "SUPPORTED_DEFECT",
                    "raw_finding": {
                        "path": "fixture.py",
                        "line": 1,
                        "code": "SECURITY_HARDCODED_SECRET",
                        "message": specimen,
                    },
                }
            ]
        },
    }
    monkeypatch.setattr(
        "factoryline.review_audits.security_scan", lambda *a, **kw: report
    )
    assert observed(None, code=1)["disposition"] == "SUPPORTED_FINDING"


def test_janitor_sweep_refuses_drift_and_keeps_tracked_and_build_assets(
    tmp_path, janitor_signers, monkeypatch
):
    from factoryline import cli_ops

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    scope = repo / "sandbox"
    scope.mkdir()
    tracked = scope / "tracked.tmp"
    tracked.write_text("preserve", encoding="utf-8")
    _janitor._run_git(repo, "add", "sandbox/tracked.tmp")
    discard = scope / "scratch.tmp"
    discard.write_text("candidate", encoding="utf-8")
    unreadable = scope / "blocked.tmp"
    unreadable.write_text("recoverable", encoding="utf-8")
    open_path = Path.open

    def open_reviewed(path, *args, **kwargs):
        if path == unreadable and args == ("rb",):
            raise PermissionError("Fixture read refused")
        return open_path(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_reviewed)
    probe = scope / "probe.tmp"
    marker = "gh" + "p_" + "1234567890abcdefABCDEF1234567890abcd"
    probe.write_text(f"unexpected credential {marker}", encoding="utf-8")
    build = scope / ".next"
    build.mkdir()
    (build / "index.js").write_text("preserve build", encoding="utf-8")
    private, _ = janitor_signers["workspace"]
    key = cli_ops._janitor_key(private)
    output = tmp_path / "plan.json"
    args = SimpleNamespace(scope=Path("sandbox"), execute=False, plan=output)
    initial = cli_ops._janitor_sweep(repo.resolve(), args, key)
    cli_ops._janitor_store(repo.resolve(), initial, key, output)
    assert discard.exists() and initial["plan"]["directories"] == []
    assert (
        initial["plan"]["protected"]["probe.tmp"] == "Credential lead requires review"
    )
    assert (
        initial["plan"]["protected"]["blocked.tmp"]
        == "Guard could not read the reviewed path"
    )
    assert marker not in json.dumps(initial)
    args.execute = True

    def change_during_confirmation(*_):
        discard.write_text("replacement", encoding="utf-8")

    monkeypatch.setattr(cli_ops, "_janitor_confirm", change_during_confirmation)
    with pytest.raises(ValueError, match="changed during"):
        cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert discard.exists()
    args.execute = False
    cli_ops._janitor_store(
        repo.resolve(), cli_ops._janitor_sweep(repo.resolve(), args, key), key, output
    )
    args.execute = True
    monkeypatch.setattr(cli_ops, "_janitor_confirm", lambda *_: None)
    moved = cli_ops._janitor_sweep(repo.resolve(), args, key)
    [entry] = moved["quarantined"]
    assert entry["path"] == "scratch.tmp"
    recovered = repo / entry["quarantine_path"]
    assert recovered.read_text(encoding="utf-8") == "replacement"
    assert (
        not discard.exists()
        and tracked.exists()
        and probe.exists()
        and (build / "index.js").exists()
    )
    args.purge = tmp_path / "quarantine.json"
    cli_ops._janitor_store(repo.resolve(), moved, key, args.purge)
    monkeypatch.setattr(
        cli_ops,
        "_janitor_confirm",
        lambda *_: (_ for _ in ()).throw(ValueError("declined")),
    )
    with pytest.raises(ValueError, match="declined"):
        cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert recovered.exists()
    monkeypatch.setattr(cli_ops, "_janitor_confirm", lambda *_: None)
    purged = cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert purged["purged"] == ["scratch.tmp"]
    assert not recovered.exists() and probe.exists()
    discard.write_text("replacement", encoding="utf-8")
    first = args.purge
    args.purge = None
    again = cli_ops._janitor_sweep(repo.resolve(), args, key)
    assert again["quarantine_id"] != moved["quarantine_id"]
    args.purge = first
    assert cli_ops._janitor_sweep(repo.resolve(), args, key)["purged"] == []
    assert (repo / again["quarantined"][0]["quarantine_path"]).is_file()
    args.purge = None
    discard.write_text("replacement", encoding="utf-8")
    move = cli_ops._janitor_move_quarantine

    def move_changed(source, target):
        source.write_text("newer bytes", encoding="utf-8")
        move(source, target)

    monkeypatch.setattr(cli_ops, "_janitor_move_quarantine", move_changed)
    drifted = cli_ops._janitor_sweep(repo.resolve(), args, key)
    [entry] = drifted["recovery_required"]
    assert not drifted["quarantined"]
    assert (repo / entry["quarantine_path"]).read_text(
        encoding="utf-8"
    ) == "newer bytes"


def _janitor_fixture_ledger(home, cli_ops, signer):
    path = home / "mcp_full_keys.json"
    path.write_text(
        json.dumps(
            {
                "keys": [
                    {
                        "identity": "hold",
                        "source": "fixture",
                        "created": "2026-09-02",
                    },
                    {"identity": "due", "source": "fixture", "created": "2026-09-01"},
                    {"identity": "untracked", "source": "fixture"},
                ]
            }
        ),
        encoding="utf-8",
    )
    private, public = signer
    rows, digest = cli_ops._janitor_ledger(path)
    key = cli_ops._janitor_key(private)
    receipt = home / "ledger-receipt.json"
    cli_ops._janitor_store(
        home,
        cli_ops._janitor_body("ledger", ledger_sha256=digest, records=len(rows)),
        key,
        receipt,
    )
    return SimpleNamespace(
        ledger=path,
        ledger_receipt=receipt,
        ledger_public_key=public,
        as_of="2026-11-30",
    )


def test_janitor_hsf_rotation_uses_signed_ledger(tmp_path, janitor_signers):
    import shutil

    from factoryline import cli_ops

    if not shutil.which("hsf"):
        pytest.skip("HSF runtime is required for the compiled policy integration")
    args = _janitor_fixture_ledger(tmp_path, cli_ops, janitor_signers["ledger"])
    receipt = cli_ops._janitor_rotation(tmp_path, args)
    assert (
        receipt["policy"]["model_calls"] == 0 and receipt["policy"]["golden_cases"] == 6
    )
    assert [row["recommendation"] for row in receipt["recommendations"]] == [
        "WARN",
        "ROTATE",
        "UNKNOWN_AGE",
    ]
    assert "fixture token" not in json.dumps(receipt)
    args.ledger.write_text('{"keys":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="differ"):
        cli_ops._janitor_rotation(tmp_path, args)


@pytest.mark.parametrize("legacy", [False, True])
def test_janitor_incident_pauses_and_resumes_with_independent_human_evidence(
    tmp_path, janitor_signers, monkeypatch, legacy
):
    from factoryline import cli_ops

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    (repo / "sandbox").mkdir()
    evidence = tmp_path / "provider-confirmation.txt"
    evidence.write_text(
        "Synthetic proof that the human revoked the credential.", encoding="utf-8"
    )
    workspace, _ = janitor_signers["workspace"]
    human_key, human = janitor_signers["human"]
    args = SimpleNamespace(
        run_id="fixture",
        human_public_key=human,
        resume=False,
        record_revocation=None,
        human_signing_key=human_key,
        sweep_scope=Path("sandbox"),
    )
    key = cli_ops._janitor_key(workspace)
    paused = cli_ops._janitor_ir(repo.resolve(), args, key)
    mission = repo / ".factory/janitor/ir/fixture"
    if legacy:
        paused["body"]["result"]["stages"] = paused["body"]["result"]["stages"][:4]
        paused = cli_ops._janitor_store(
            repo, paused["body"], key, mission / "1-guard.json"
        )
    assert paused["body"]["status"] == "PAUSED_HUMAN"
    args.resume = True
    assert cli_ops._janitor_ir(repo.resolve(), args, key) == paused
    args.resume = False
    args.record_revocation = evidence
    attestations = []
    monkeypatch.setattr(
        cli_ops, "_janitor_confirm", lambda digest, *_: attestations.append(digest)
    )
    human_receipt = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert (
        human_receipt["body"]["human_required"]
        and not human_receipt["body"]["reversible"]
    )
    assert attestations == [paused["receipt"]["payload_digest"][:16]]
    args.resume = True
    args.record_revocation = None
    monkeypatch.setattr(
        cli_ops,
        "_janitor_rotation",
        lambda *_: {
            "recommendations": [{"source": "fixture", "identity": "due"}],
            "ledger_sha256": "a" * 64,
            "ledger_receipt_id": "old-ledger",
        },
    )
    rotation = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert rotation["body"]["status"] == "AWAITING_VERIFICATION"
    if legacy:
        rotation["body"]["status"] = "COMPLETE"
        rotation = cli_ops._janitor_store(
            repo, rotation["body"], key, mission / "4-rotate.json"
        )
        with pytest.raises(ValueError, match="planning only"):
            cli_ops._janitor_ir(repo.resolve(), args, key)
    assert len(list(mission.glob("[1-4]-*.json"))) == 4
    args.resume = False
    ledger = _janitor_fixture_ledger(repo, cli_ops, janitor_signers["ledger"])
    ledger.ledger.write_text(
        json.dumps(
            [{"identity": "replacement", "source": "fixture", "created": "2026-11-30"}]
        ),
        encoding="utf-8",
    )
    rows, digest = cli_ops._janitor_ledger(ledger.ledger)
    ledger_key = cli_ops._janitor_key(janitor_signers["ledger"][0])
    cli_ops._janitor_store(
        repo,
        cli_ops._janitor_body("ledger", ledger_sha256=digest, records=len(rows)),
        ledger_key,
        ledger.ledger_receipt,
    )
    args.updated_ledger = ledger.ledger
    args.updated_ledger_receipt = ledger.ledger_receipt
    args.ledger_public_key = ledger.ledger_public_key
    args.provider = "fixture"
    args.revoked_id = "due"
    args.replacement_id = "replacement"
    provider_evidence = tmp_path / "provider-replacement.txt"
    provider_evidence.write_text(
        "Synthetic provider replacement evidence", encoding="utf-8"
    )
    args.record_replacement = provider_evidence
    replacement = cli_ops._janitor_ir(repo.resolve(), args, key)
    args.record_replacement = None
    args.verify = mission / "wrong-run.json"
    signer = cli_ops._janitor_key(human_key)
    cli_ops._janitor_store(
        repo, {**replacement["body"], "run_id": "another-run"}, signer, args.verify
    )
    with pytest.raises(ValueError, match="does not match"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    args.verify = mission / "human-replacement.json"
    updated_ledger_receipt = ledger.ledger_receipt.read_bytes()
    cli_ops._janitor_store(
        repo,
        cli_ops._janitor_body("ledger", ledger_sha256=digest, records=len(rows)),
        ledger_key,
        ledger.ledger_receipt,
    )
    with pytest.raises(ValueError, match="does not match"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    ledger.ledger_receipt.write_bytes(updated_ledger_receipt)
    provider_evidence.write_text("changed provider evidence", encoding="utf-8")
    with pytest.raises(ValueError, match="Replacement provider evidence drifted"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    provider_evidence.write_text(
        "Synthetic provider replacement evidence", encoding="utf-8"
    )
    cli_ops._janitor_git(repo, "update-index", "--assume-unchanged", "clean.py")
    with pytest.raises(ValueError, match="complete clean tracked-source"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    cli_ops._janitor_git(repo, "update-index", "--no-assume-unchanged", "clean.py")
    (repo / "clean.py").write_text("x = 2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="complete clean tracked-source"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    cli_ops._janitor_git(repo, "add", "clean.py")
    cli_ops._janitor_git(
        repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "cleaned"
    )
    verified = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert verified["body"]["status"] == "VERIFIED"
    assert verified["body"]["result"]["source_head"] != paused["body"]["head"]
    assert verified == cli_ops._janitor_ir(repo.resolve(), args, key)
    args.verify = None
    args.resume = True
    provider_evidence.write_text("stale after verification", encoding="utf-8")
    with pytest.raises(ValueError, match="Replacement provider evidence drifted"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    provider_evidence.write_text(
        "Synthetic provider replacement evidence", encoding="utf-8"
    )
    assert verified == cli_ops._janitor_ir(repo.resolve(), args, key)
    args.resume = False
    args.record_lessons = tmp_path / "lessons.json"
    details = {
        "root_cause": "Missing source review",
        "prevention": "Review the source coverage",
        "forgeline_gate": "janitor-guard",
    }
    args.record_lessons.write_text(json.dumps(details), encoding="utf-8")
    complete = cli_ops._janitor_ir(repo.resolve(), args, key)
    assert complete["body"]["status"] == "COMPLETE"
    assert complete["body"]["result"]["disposition"] == "FORGELINE_REVIEW_REQUIRED"
    assert complete["body"]["result"]["lessons"] == details
    assert complete == cli_ops._janitor_ir(repo.resolve(), args, key)
    assert len(list(mission.glob("[1-6]-*.json"))) == 6
    receipts = {path: path.read_bytes() for path in mission.glob("[1-6]-*.json")}
    args.record_lessons = None
    args.resume = True
    assert complete == cli_ops._janitor_ir(repo.resolve(), args, key)
    (repo / "clean.py").write_text("x = 3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="complete clean tracked-source"):
        cli_ops._janitor_ir(repo.resolve(), args, key)
    assert all(path.read_bytes() == raw for path, raw in receipts.items())
    (mission / "human-revocation.json").unlink()
    with pytest.raises(ValueError, match="no longer"):
        cli_ops._janitor_ir(repo.resolve(), args, key)


def test_janitor_ci_blocks_native_bound_secret_and_leaves_leads_unchanged(
    tmp_path, janitor_signers, capsys
):
    from hashlib import sha256

    from factoryline.cli import main

    repo = tmp_path / "repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = (
        "ghp_" + sha256(b"synthetic Janitor scanner test material").hexdigest()[:36]
    )
    (repo / "config.py").write_text(f'SECRET_KEY = "{specimen}"\n', encoding="utf-8")
    (repo / "requirements.txt").write_text("flask\nflask-login\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import *\n"
        "from flask_login import LoginManager, login_user, login_required\n"
        "app = Flask(__name__)\n"
        "app.config.from_object('config')\n"
        "login_manager = LoginManager()\n"
        "login_manager.init_app(app)\n"
        "@app.route('/login', methods=['POST'])\n"
        "def login():\n"
        "    if user.check_password(password):\n"
        "        login_user(user)\n"
        "        return 'ok'\n"
        "    return 'denied'\n"
        "@app.route('/profile')\n"
        "@login_required\n"
        "def profile():\n"
        "    return current_user.id\n",
        encoding="utf-8",
    )
    _janitor._run_git(repo, "add", "config.py", "app.py", "requirements.txt")
    private, _ = janitor_signers["workspace"]
    exit_code = main(
        [
            "ops",
            "janitor",
            "guard",
            "--staged",
            "--ci",
            "--root",
            str(repo),
            "--signing-key",
            str(private),
        ]
    )
    raw = capsys.readouterr().out
    assert specimen not in raw
    data = json.loads(raw)["body"]
    assert exit_code == 1, data
    assert any(
        row["path"] == "config.py" and row["classification"] == "real_secret"
        for row in data["findings"]
    )
    assert all(
        set(row) == set(_janitor.Lead.__dataclass_fields__) for row in data["leads"]
    )


def test_janitor_studio_checks_signature_workspace_and_safe_projection(
    tmp_path, janitor_signers, monkeypatch
):
    from factoryline import cli_ops
    from factoryline.studio import _janitor_html

    repo = tmp_path / "repo"
    repo.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    private, public = janitor_signers["workspace"]
    key = cli_ops._janitor_key(private)
    assert cli_ops.janitor_workspace_summary(repo)["state"] == "trust-required"
    monkeypatch.setenv("FACTORY_JANITOR_PUBLIC_KEY", str(public))
    body = cli_ops._janitor_body(
        "guard",
        leads=[{"path": "private/path.py"}],
        findings=[],
        excluded_paths=[],
        next_action="Review one advisory lead.",
    )
    cli_ops._janitor_store(repo, body, key)
    location = repo / ".factory" / "janitor" / "receipts" / "foreign.json"
    cli_ops._janitor_store(foreign, body, key, location)
    result = cli_ops.janitor_workspace_summary(repo)
    assert result["rejected"] == 1
    assert result["records"][0]["counts"]["Leads"] == 1
    assert result["records"][0]["next_action"] == body["next_action"]
    assert "private/path" not in json.dumps(result)
    assert '"/api/janitor"' in _janitor_html("test-token")
    assert json.dumps("test-token") in _janitor_html("test-token")


def test_janitor_operational_error_is_receipted_without_creating_a_finding(
    tmp_path, janitor_signers, capsys
):
    from factoryline.cli import main
    from factoryline.cli_ops import _janitor_trust, _janitor_verify

    private, public = janitor_signers["workspace"]
    output = tmp_path / "incomplete.json"
    assert (
        main(
            [
                "ops",
                "janitor",
                "guard",
                "--root",
                str(tmp_path),
                "--ci",
                "--signing-key",
                str(private),
                "--receipt-out",
                str(output),
            ]
        )
        == 2
    )
    packet = json.loads(capsys.readouterr().out)
    assert packet == json.loads(output.read_text(encoding="utf-8"))
    body = _janitor_verify(packet, _janitor_trust(public), "guard")
    assert (
        body["state"] == "INCOMPLETE" and not body["blocked"] and body["findings"] == []
    )


def test_janitor_command_requires_an_independent_human_key(capsys):
    from factoryline.cli_ops import janitor_command

    with pytest.raises(SystemExit) as rejected:
        janitor_command(["ir-runbook", "--run-id", "incident-1"])
    assert rejected.value.code == 2
    assert "--human-public-key" in capsys.readouterr().err


def test_janitor_history_signs_deduplicated_advisory_leads(
    tmp_path, janitor_signers, capsys
):
    from factoryline.cli import main
    from factoryline.cli_ops import _janitor_git, _janitor_history

    repo = tmp_path / "history-repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    specimen = "ghp_" + "37gZ" * 9
    original = repo / "old.txt"
    original.write_text(specimen, encoding="utf-8")
    _janitor_git(repo, "add", "old.txt")
    _janitor_git(repo, "commit", "-m", "Add synthetic test data")
    oid = _janitor_git(repo, "rev-parse", "HEAD:old.txt").decode().strip()
    introduced = _janitor_git(repo, "rev-parse", "HEAD").decode().strip()
    assert _janitor_history(repo)["lead_evidence"][0]["present_at_head"] is True
    _janitor_git(repo, "mv", "old.txt", "new.txt")
    _janitor_git(repo, "commit", "-m", "Rename synthetic test data")
    renamed = _janitor_git(repo, "rev-parse", "HEAD").decode().strip()
    _janitor_git(repo, "rm", "new.txt")
    _janitor_git(repo, "commit", "-m", "Remove synthetic test data")
    removed = _janitor_git(repo, "rev-parse", "HEAD").decode().strip()
    private, _ = janitor_signers["workspace"]
    scope = ["--root", str(repo), "--signing-key", str(private)]
    assert main(["ops", "janitor", "guard", "--ci", *scope]) == 0
    assert json.loads(capsys.readouterr().out)["body"]["leads"] == []
    (repo / "untracked.txt").write_text("sk_test_" + "9gZ7" * 5, encoding="utf-8")
    assert main(["ops", "janitor", "guard", "--history", "--ci", *scope]) == 0
    raw = capsys.readouterr().out
    envelope = json.loads(raw)
    body = envelope["body"]
    assert body["source"] == "history" and body["state"] == "OBSERVED"
    assert specimen not in raw and "untracked.txt" not in raw
    assert oid in envelope["receipt"]["signable_input"]
    assert sum(record["blob"] == oid for record in body["inputs"]) == 1
    assert len(body["leads"]) == 1
    assert body["leads"][0]["path"] in ("old.txt", "new.txt")
    evidence = body["lead_evidence"][0]
    assert evidence["blob"] == oid and evidence["present_at_head"] is False
    assert evidence["path"] == body["leads"][0]["path"]
    assert evidence["lead_snippet_hashes"] == [body["leads"][0]["snippet_hash"]]
    exact_path_events = {
        "old.txt": (introduced, renamed),
        "new.txt": (renamed, removed),
    }
    introduction, removal = exact_path_events[evidence["path"]]
    assert evidence["observed_introduction_commits"] == [introduction]
    assert evidence["observed_removal_commits"] == [removal]
    assert body["findings"] == [] and body["blocked"] is False


def test_janitor_history_reports_budgets_and_shallow_clone(tmp_path, monkeypatch):
    from factoryline import cli_ops

    repo = tmp_path / "history-repo"
    repo.mkdir()
    _janitor_make_repo(repo)
    (repo / "next.txt").write_text("next", encoding="utf-8")
    cli_ops._janitor_git(repo, "add", "next.txt")
    cli_ops._janitor_git(repo, "commit", "-m", "Second fixture commit")
    shallow = tmp_path / "history-shallow"
    cli_ops._janitor_git(tmp_path, "clone", "--depth=1", repo.as_uri(), str(shallow))
    result = cli_ops._janitor_history(shallow)
    assert result["state"] == "INCOMPLETE"
    assert "shallow_history" in result["limitations"]
    monkeypatch.setattr(cli_ops, "_JANITOR_HISTORY_COMMITS", 1)
    monkeypatch.setattr(cli_ops, "_JANITOR_HISTORY_OBJECTS", 1)
    result = cli_ops._janitor_history(repo)
    assert result["state"] == "INCOMPLETE"
    assert {"commit_budget", "object_budget"} <= set(result["limitations"])

    def drift(root, snapshot):
        assert snapshot
        cli_ops._janitor_git(root, "branch", "concurrent-local-ref")
        return {"leads": [], "state": "OBSERVED"}

    monkeypatch.setattr(cli_ops, "_janitor_history_scan", drift)
    with pytest.raises(ValueError, match="refs changed"):
        cli_ops._janitor_history(repo)


def test_janitor_lineage_records_removal_and_bounds_remote_claims(tmp_path):
    from factoryline.cli_ops import _janitor_git, _janitor_lineage

    _janitor_make_repo(tmp_path)
    initial = _janitor_git(tmp_path, "rev-parse", "HEAD").decode().strip()
    _janitor_git(tmp_path, "branch", "starts/with-slash")
    _janitor_git(tmp_path, "update-ref", "refs/remotes/demo/seen", initial)
    _janitor_git(
        tmp_path, "symbolic-ref", "refs/remotes/demo/HEAD", "refs/remotes/demo/seen"
    )
    _janitor_git(tmp_path, "rm", "a.py")
    _janitor_git(tmp_path, "commit", "-m", "Remove fixture path")
    removal = _janitor_git(tmp_path, "rev-parse", "HEAD").decode().strip()
    result = _janitor_lineage(tmp_path, "a.py")
    assert result["introducing_commit"] == initial
    assert [row["commit"] for row in result["observed_path_removals"]] == [removal]
    assert "refs/heads/starts/with-slash" in result["local_refs"]
    assert result["remote_tracking_refs"] == ["refs/remotes/demo/seen"]
    assert result["historical_push"] == result["downstream_exposure"] == "UNKNOWN"


def test_janitor_history_tracks_credential_blob_edits_and_ref_ancestry(tmp_path):
    from factoryline.cli_ops import _janitor_blame, _janitor_git, _janitor_history

    _janitor_make_repo(tmp_path)
    clean = _janitor_git(tmp_path, "rev-parse", "HEAD").strip().decode()
    specimen = "ghp_" + "37gZ" * 9
    path = tmp_path / "clean.py"
    path.write_text("value = '" + specimen + "'\n", encoding="utf-8")
    _janitor_git(tmp_path, "add", "clean.py")
    _janitor_git(tmp_path, "commit", "-m", "Introduce synthetic blob")
    introduced = _janitor_git(tmp_path, "rev-parse", "HEAD").strip().decode()
    _janitor_git(tmp_path, "update-ref", "refs/remotes/demo/clean", clean)
    _janitor_git(tmp_path, "update-ref", "refs/remotes/demo/observed", introduced)
    [blamed] = _janitor_blame(path)["traced"]
    assert blamed["introducing_commit"] == clean
    assert blamed["head_lead_evidence"]["observed_introduction_commits"] == [introduced]
    assert blamed["head_lead_evidence"]["present_at_head"] is True
    assert "refs/remotes/demo/clean" not in {
        row["ref"] for row in blamed["head_lead_evidence"]["ref_ancestry"]
    }
    path.write_text("value = 'rotated fixture'\n", encoding="utf-8")
    _janitor_git(tmp_path, "add", "clean.py")
    _janitor_git(tmp_path, "commit", "-m", "Remove synthetic blob by editing")
    removed = _janitor_git(tmp_path, "rev-parse", "HEAD").strip().decode()
    body = _janitor_history(tmp_path)
    [evidence] = body["lead_evidence"]
    assert evidence["observed_introduction_commits"] == [introduced]
    assert evidence["observed_removal_commits"] == [removed]
    assert evidence["present_at_head"] is False
    remote_ancestry = {
        row["ref"]: row["tip"]
        for row in evidence["ref_ancestry"]
        if row["kind"] == "remote_tracking"
    }
    assert remote_ancestry == {"refs/remotes/demo/observed": introduced}
    assert evidence["historical_push"] == evidence["downstream_exposure"] == "UNKNOWN"
    assert specimen not in json.dumps(body)
