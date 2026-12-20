"""factory check --lanes: diff scoping, tool detection, skips, strict mode,
the sabotage fallback, oracle audits, receipts and Lefthook merging."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

import factoryline.cli_deep_audit as cda

APP = "def add(a, b):\n    return a + b\n\n\ndef sub(a, b):\n    return a - b\n"
APP_CHANGED = (
    "def add(a, b):\n    return a + b\n\n\n"
    "def sub(a, b):\n    result = a - b\n    return result\n"
)
TEST_ADD = "from app import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n"


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    )
    return done.stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository whose feature branch is cut from main."""
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "verify@example.com")
    _git(tmp_path, "config", "user.name", "verify")
    _git(tmp_path, "config", "core.autocrlf", "false")
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    (tmp_path / "gone.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text(TEST_ADD, encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    _git(tmp_path, "checkout", "-q", "-b", "feat")
    return tmp_path


def _no_tools(monkeypatch) -> None:
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: None)


def _recording_exec(calls: list, outputs: list[str] | None = None, state="pass"):
    """Stand-in for the bounded runner: records argv, replays canned stdout."""

    def fake(ctx, name, argv, ok=(0,), env=None):
        calls.append(list(argv))
        ctx["last_output"] = outputs.pop(0) if outputs else ""
        return cda._lane_step(name, state, "no problems found", tool="fake")

    return fake


def _args(root: Path, **overrides) -> SimpleNamespace:
    values = dict(
        root=str(root),
        diff=True,
        since="main",
        lanes=None,
        strict=False,
        receipt=None,
        install_hooks=False,
        json=True,
    )
    return SimpleNamespace(**{**values, **overrides})


# --- diff scoping -------------------------------------------------------------


def test_changed_lines_reads_zero_context_hunks():
    patch = (
        "+++ b/a.py\n@@ -1,0 +2,3 @@\n+x\n@@ -9 +12 @@\n+y\n"
        "+++ /dev/null\n@@ -1 +0,0 @@\n"
    )
    assert cda._lane_changed_lines(patch) == {"a.py": {2, 3, 4, 12}}


def test_diff_keeps_only_changed_files_lines_and_functions(repo):
    _git(repo, "checkout", "-q", "main")
    (repo / "later.py").write_text("z = 3\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "main moved on")
    _git(repo, "checkout", "-q", "feat")
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    (repo / "new.py").write_text("y = 2\n", encoding="utf-8")
    (repo / "gone.py").unlink()

    ctx = cda.lane_context(repo, "main")

    # Deleted files and later commits on main are not part of this change.
    assert ctx["files"] == ["app.py", "new.py"]
    assert ctx["py"] == ["app.py", "new.py"] and ctx["js"] == []
    assert ctx["lines"] == {"app.py": {6, 7}, "new.py": None}
    changed = cda._lane_changed_functions(ctx, "app.py")
    assert changed == [(None, "sub", 5, 7)]


@pytest.mark.parametrize("config", ["diff.noprefix", "diff.mnemonicPrefix"])
def test_diff_lines_ignore_diff_prefix_config(repo, config):
    _git(repo, "checkout", "-q", "feat")
    _git(repo, "config", config, "true")
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    assert cda.lane_context(repo, "main")["lines"]["app.py"] == {6, 7}


def test_unknown_base_is_a_clear_input_error(repo, capsys):
    assert cda.run_check_lanes(_args(repo, since="no-such-ref")) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["schema"] == "factory.check-lanes.error.v1"
    assert cda.run_check_lanes(_args(repo, since=None)) == 2
    assert "origin/main" in json.loads(capsys.readouterr().err)["message"]


def _pick(root, **flags):
    values = {"diff": False, "lanes": None, "root": str(root), **flags}
    return cda._lane_selection(SimpleNamespace(**values))


def test_lane_selection_reads_the_check_flags(tmp_path):
    every = sorted(unit for own in cda._LANE_UNITS.values() for unit in own)
    assert _pick(tmp_path, diff=True) == (["lint", "hollow", "security"], every)
    hollow_and_security = ["coverage", "fast-checks", "mutation", "oracles", "semgrep"]
    assert _pick(tmp_path, lanes="hollow, security") == (
        ["hollow", "security"],
        hollow_and_security,
    )
    assert _pick(tmp_path) is None
    for bad in (",", "lint,typo"):
        with pytest.raises(ValueError, match="choose from lint = lint,format,types"):
            _pick(tmp_path, lanes=bad)


def test_units_and_skip_pick_a_partial_check_and_factory_toml_sets_the_default(
    tmp_path,
):
    assert _pick(tmp_path, lanes="mutation,semgrep") == (
        ["hollow", "security"],
        ["mutation", "semgrep"],
    )
    assert _pick(tmp_path, diff=True, skip="hollow,semgrep") == (
        ["lint", "security"],
        ["fast-checks", "format", "lint", "types"],
    )
    with pytest.raises(ValueError, match="nothing left to run"):
        _pick(tmp_path, lanes="format", skip="lint")
    toml = tmp_path / "factory.toml"
    toml.write_text('[check]\nlanes = ["lint", "coverage"]\nskip = ["format"]\n')
    assert _pick(tmp_path, diff=True) == (
        ["lint", "hollow"],
        ["coverage", "lint", "types"],
    )
    # Flags win: --lanes replaces the default lanes, --skip "" clears the default skip.
    assert _pick(tmp_path, lanes="security") == (
        ["security"],
        ["fast-checks", "semgrep"],
    )
    assert _pick(tmp_path, diff=True, skip="")[1] == [
        "coverage",
        "format",
        "lint",
        "types",
    ]
    toml.write_text('[check]\nunits = ["lint"]\n')
    with pytest.raises(ValueError, match="supports lanes and skip"):
        _pick(tmp_path, diff=True)
    toml.write_text("[check\n")
    with pytest.raises(ValueError, match="not valid TOML"):
        _pick(tmp_path, diff=True)


def test_unselected_units_never_run_and_keep_the_last_full_hollow_run(
    repo, monkeypatch
):
    calls = []

    def unit(name, step_name, many=False):
        def run(ctx):
            calls.append(name)
            step = cda._lane_step(step_name, "pass", "stand-in")
            return [step] if many else step

        return run

    monkeypatch.setattr(cda, "_lane_coverage", unit("coverage", "diff coverage"))
    monkeypatch.setattr(cda, "_lane_mutation", unit("mutation", "mutation", True))
    monkeypatch.setattr(cda, "_lane_oracles", unit("oracles", "hollow tests"))
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    result = cda.run_lanes(repo, "main", ["hollow"], units=["coverage", "oracles"])
    assert calls == ["coverage", "oracles"]
    assert result["units"] == ["coverage", "oracles"] and "hollow" not in result
    assert "Selected units: coverage, oracles" in cda._lane_render(result)
    assert "hollow" in cda.run_lanes(repo, "main", ["hollow"])
    assert calls[-3:] == ["coverage", "mutation", "oracles"]


def test_skip_flag_reaches_the_check_command(repo, monkeypatch, capsys):
    from factoryline.cli import _parse_command

    assert _parse_command(["check", "--diff", "--skip", "hollow"])[1].skip == "hollow"
    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    args = _args(repo, skip="hollow,security,types")
    assert cda.run_check_lanes(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["units"] == ["format", "lint"]
    assert [stage["stage"] for stage in result["stages"]] == ["lint"]
    assert [step["name"] for step in result["stages"][0]["steps"]] == ["lint"]


def test_test_files_are_told_apart_from_sources():
    assert cda._lane_is_test("tests/test_app.py")
    assert cda._lane_is_test("pkg/app_test.py")
    assert cda._lane_is_test("src/price.test.ts")
    assert cda._lane_is_test("src/__tests__/price.ts")
    assert not cda._lane_is_test("src/price.ts")
    assert not cda._lane_is_test("factoryline/testing_tools.py")


# --- tool detection, skips and --strict --------------------------------------


def test_tool_detection_prefers_the_project_copy_then_path(tmp_path, monkeypatch):
    monkeypatch.setattr(
        shutil, "which", lambda name: f"/usr/bin/{name}" if name == "ruff" else None
    )
    assert cda._lane_tool(tmp_path, "ruff") == "/usr/bin/ruff"
    assert cda._lane_tool(tmp_path, "biome") is None
    local = tmp_path / "node_modules" / ".bin"
    local.mkdir(parents=True)
    shim = local / ("biome.cmd" if os.name == "nt" else "biome")
    shim.write_text("", encoding="utf-8")
    assert cda._lane_tool(tmp_path, "biome") == str(shim)


def test_missing_tools_skip_with_an_install_hint_and_never_fail(repo, monkeypatch):
    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")

    result = cda.run_lanes(repo, "main", ["lint"])

    stage = result["stages"][0]
    assert result["verdict"] == "PASS" and stage["state"] == "pass"
    assert [(s["name"], s["state"]) for s in stage["steps"]] == [
        ("lint", "skip"),
        ("types", "skip"),
    ]
    assert stage["steps"][0]["detail"] == "not installed - install ruff to enable"
    assert stage["steps"][1]["detail"] == "not installed - install pyright to enable"
    assert stage["verdict"].startswith("Lint and types passed in ")
    assert "2 check(s) skipped" in stage["verdict"]


def test_strict_turns_every_skip_into_a_failure(repo, monkeypatch):
    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")

    result = cda.run_lanes(repo, "main", ["lint"], strict=True)

    assert result["verdict"] == "FAIL"
    assert (
        "lint skipped (--strict), types skipped (--strict)"
        in (result["stages"][0]["verdict"])
    )


def test_type_checker_follows_project_configuration(tmp_path):
    assert cda._lane_type_checker(tmp_path) == "pyright"
    (tmp_path / "pyproject.toml").write_text("[tool.mypy]\n", encoding="utf-8")
    assert cda._lane_type_checker(tmp_path) == "mypy"
    (tmp_path / "pyrightconfig.json").write_text("{}", encoding="utf-8")
    assert cda._lane_type_checker(tmp_path) == "pyright"


def test_js_lint_uses_biome_then_eslint_then_skips(tmp_path, monkeypatch):
    calls: list = []
    available = {"eslint"}
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls))
    monkeypatch.setattr(
        cda, "_lane_tool", lambda root, name: name if name in available else None
    )
    ctx = {"root": tmp_path, "js": ["src/a.ts"]}

    cda._lane_js_lint(ctx)
    assert calls[-1] == ["eslint", "src/a.ts"]
    available.add("biome")
    cda._lane_js_lint(ctx)
    assert calls[-1] == ["biome", "check", "--no-errors-on-unmatched", "src/a.ts"]
    available.clear()
    assert cda._lane_js_lint(ctx)["state"] == "skip"


def test_tsc_uses_the_project_config_or_only_the_changed_files(tmp_path, monkeypatch):
    calls: list = []
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls))
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: name)
    ctx = {"root": tmp_path, "js": ["src/a.ts", "src/b.js"]}

    cda._lane_tsc(ctx)
    assert calls[-1] == ["tsc", "--noEmit", "src/a.ts"]
    (tmp_path / "tsconfig.json").write_text("{}", encoding="utf-8")
    cda._lane_tsc(ctx)
    assert calls[-1] == ["tsc", "--noEmit", "-p", "tsconfig.json"]
    assert cda._lane_tsc({**ctx, "js": ["src/b.js"]})["state"] == "n/a"


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
def test_real_ruff_run_reports_lint_problems_in_changed_files_only(repo):
    (repo / "app.py").write_text("import os\n" + APP, encoding="utf-8")

    result = cda.run_lanes(repo, "main", ["lint"])

    lint = result["stages"][0]["steps"][0]
    assert (lint["name"], lint["state"]) == ("lint", "fail")
    assert "app.py:1:8: F401" in lint["detail"]
    assert result["verdict"] == "FAIL"


def test_a_failed_stage_stops_the_later_stages(repo, monkeypatch):
    def boom(ctx):
        raise AssertionError("later stages must not run")

    runners = {
        "lint": lambda ctx: [cda._lane_step("lint", "fail", "E1 bad")],
        "hollow": boom,
        "security": boom,
    }
    monkeypatch.setattr(cda, "_LANE_RUNNERS", runners)

    result = cda.run_lanes(repo, "main")

    assert [s["state"] for s in result["stages"]] == ["fail", "not-run", "not-run"]
    assert result["stages"][1]["verdict"] == (
        "Anti-hollow did not run because Lint and types failed."
    )


# --- anti-hollow: mutation and the sabotage fallback ---------------------------


def _first_proof(marker: str) -> str:
    activation = {
        "schema": "factory.first-proof.v1",
        "demo": False,
        "marker": marker,
        "subject": {
            "function": "app.py:sub",
            "test": "tests/test_app.py::test_sub",
            "mutation": {"original": "return result", "broken": "return None"},
        },
    }
    return json.dumps({"activation": activation})


def _mutation_ctx(repo: Path) -> dict:
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    return cda.lane_context(repo, "main")


@pytest.mark.parametrize(
    ("marker", "state"),
    [("TEST_CAUGHT_BREAK", "pass"), ("HOLLOW_TEST_DETECTED", "fail")],
)
def test_sabotage_lane_runs_when_mutmut_is_absent(repo, monkeypatch, marker, state):
    """Mutant-kill: drop or mis-route the fallback and this test fails."""
    _no_tools(monkeypatch)
    calls: list = []
    outputs = [_first_proof(marker)]
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls, outputs))
    ctx = _mutation_ctx(repo)

    steps = cda._lane_mutation(ctx)

    assert len(calls) == 1
    argv = calls[0]
    assert argv[argv.index("first-proof") + 1 :][:4] == [
        "--root",
        str(ctx["root"]),
        "--since",
        ctx["merge_base"],
    ]
    [step] = steps
    assert step["state"] == state
    assert step["tool"] == "factory first-proof (sabotage lane)"
    assert step["detail"].startswith("mutmut not available (install to enable); ")
    assert (
        "used CF's sabotage lane: Changed `return result` to `return None`"
        in (step["detail"])
    )


def test_sabotage_lane_also_covers_mutmut_on_windows(repo, monkeypatch):
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_LANE_MUTMUT_NATIVE", False)
    calls: list = []
    outputs = [_first_proof("TEST_CAUGHT_BREAK")]
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls, outputs))

    [step] = cda._lane_mutation(_mutation_ctx(repo))

    assert "first-proof" in calls[0] and step["state"] == "pass"


def test_sabotage_without_a_verdict_is_a_warning_not_a_pass(repo, monkeypatch):
    _no_tools(monkeypatch)
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec([], ["not json"]))

    [step] = cda._lane_mutation(_mutation_ctx(repo))

    assert step["state"] == "warn"


def test_mutmut_runs_only_the_changed_functions_and_reports_survivors(
    repo, monkeypatch
):
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_LANE_MUTMUT_NATIVE", True)
    calls: list = []
    survivors = "app.x_sub__mutmut_1: survived\napp.x_add__mutmut_1: survived\n"
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls, ["", survivors]))

    [step] = cda._lane_mutation(_mutation_ctx(repo))

    assert calls == [["mutmut", "run", "app.x_sub__mutmut_*"], ["mutmut", "results"]]
    assert step["state"] == "fail"
    assert step["detail"].startswith("1 mutant(s) survived")
    assert "app.x_sub__mutmut_1" in step["detail"]
    assert "x_add" not in step["detail"]


def test_mutmut_names_follow_mutmut3_mangling(tmp_path):
    source = (
        "class Shop:\n    def total(self):\n        return 1\n\n\n"
        "def ship():\n    pass\n"
    )
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "mod.py").write_text(source, encoding="utf-8")
    ctx = {"root": tmp_path, "lines": {"src/pkg/mod.py": None}}

    patterns = cda._lane_mutmut_patterns(ctx, ["src/pkg/mod.py"])

    assert patterns == [
        "pkg.mod.x\u01c1Shop\u01c1total__mutmut_*",
        "pkg.mod.x_ship__mutmut_*",
    ]


def _stryker_report(root: Path, statuses: list[str]) -> None:
    folder = root / "reports" / "mutation"
    folder.mkdir(parents=True, exist_ok=True)
    mutants = [
        {"status": status, "location": {"start": {"line": 7}}} for status in statuses
    ]
    report = {"files": {"src/price.ts": {"mutants": mutants}}}
    (folder / "mutation.json").write_text(json.dumps(report), encoding="utf-8")


def test_stryker_mutates_changed_line_ranges_and_reads_its_report(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: name)
    calls: list = []
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls))
    ctx = {"root": tmp_path, "lines": {"src/price.ts": {6, 7, 9}}}

    _stryker_report(tmp_path, ["Killed", "Survived"])
    step = cda._lane_stryker(ctx, ["src/price.ts"])
    assert calls[-1][:3] == ["stryker", "run", "--incremental"]
    assert "src/price.ts:6-7,src/price.ts:9-9" in calls[-1]
    assert (step["state"], step["detail"]) == (
        "fail",
        "1 mutant(s) survived: src/price.ts:7",
    )

    _stryker_report(tmp_path, ["Killed", "Timeout"])
    assert cda._lane_stryker(ctx, ["src/price.ts"])["state"] == "pass"


def test_stryker_command_runner_runs_without_stale_incremental_results(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: name)
    calls: list = []
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls))
    (tmp_path / "stryker.config.json").write_text(
        '{"testRunner": "command"}', encoding="utf-8"
    )
    _stryker_report(tmp_path, ["Killed"])

    cda._lane_stryker({"root": tmp_path, "lines": {"a.ts": None}}, ["a.ts"])

    assert "--incremental" not in calls[-1]


def test_stryker_absent_hands_typescript_to_the_sabotage_lane(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    seen: list = []

    def sabotage(ctx, missing):
        seen.append(missing)
        return cda._lane_step("mutation", "pass", "")

    monkeypatch.setattr(cda, "_lane_sabotage", sabotage)
    ctx = {"root": tmp_path, "py": [], "js": ["src/a.ts"], "lines": {}}

    cda._lane_mutation(ctx)

    assert seen == [["@stryker-mutator/core"]]


# --- anti-hollow: coverage and oracle audits ----------------------------------


def test_derived_coverage_fails_when_changed_lines_never_run(repo):
    ctx = _mutation_ctx(repo)
    ctx["timeout"] = 120

    step = cda._lane_coverage(ctx)

    assert step["state"] == "fail", step
    assert step["detail"].startswith("0% of 2 changed lines ran")
    assert "never ran: app.py:6-7" in step["detail"]


def test_derived_coverage_passes_once_a_test_runs_the_change(repo):
    test = TEST_ADD.replace("import add", "import add, sub")
    test += "\n\ndef test_sub():\n    assert sub(3, 1) == 2\n"
    (repo / "tests" / "test_app.py").write_text(test, encoding="utf-8")
    ctx = _mutation_ctx(repo)
    ctx["timeout"] = 120

    step = cda._lane_coverage(ctx)

    assert step["state"] == "pass", step
    assert step["detail"] == "100% of 2 changed lines ran under the related tests"


def test_coverage_uses_diff_cover_when_a_report_exists(repo, monkeypatch):
    calls: list = []
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls))
    (repo / "coverage.xml").write_text("<coverage/>", encoding="utf-8")
    ctx = _mutation_ctx(repo)

    cda._lane_coverage(ctx)

    assert calls == [
        [
            "diff-cover",
            "coverage.xml",
            f"--compare-branch={ctx['merge_base']}",
            "--fail-under=80",
        ]
    ]


def test_oracle_audit_flags_only_weak_changed_tests(repo):
    weak = TEST_ADD + "\n\ndef test_add_runs():\n    add(1, 2)\n    assert True\n"
    (repo / "tests" / "test_app.py").write_text(weak, encoding="utf-8")
    ctx = cda.lane_context(repo, "main")

    step = cda._lane_oracles(ctx)

    assert step["state"] == "warn"
    assert step["detail"] == "tests/test_app.py:10 QUALITY_WEAK_TEST_ORACLE"


def test_oracle_audit_fails_a_hollow_changed_test(repo, monkeypatch):
    from factoryline import review_audits

    rows = [{"code": "QUALITY_HOLLOW_TEST", "line": 5}]
    monkeypatch.setattr(review_audits, "_security_scan_tree", lambda *a, **k: rows)
    (repo / "tests" / "test_app.py").write_text(
        TEST_ADD.replace("== 3", "== 1 + 2"), encoding="utf-8"
    )

    step = cda._lane_oracles(cda.lane_context(repo, "main"))

    assert step["state"] == "fail"
    assert "QUALITY_HOLLOW_TEST" in step["detail"]


# --- security -------------------------------------------------------------------


def test_semgrep_scans_against_the_merge_base(repo, monkeypatch):
    calls: list = []
    monkeypatch.setattr(cda, "_lane_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_lane_exec", _recording_exec(calls))
    ctx = _mutation_ctx(repo)

    cda._lane_semgrep(ctx)

    assert calls[-1] == [
        "semgrep",
        "scan",
        "--baseline-commit",
        ctx["merge_base"],
        "--error",
        "--quiet",
    ]


def test_fast_checks_cover_changed_files_only(repo):
    client_source = "const k = process.env.VITE_API_SECRET;\n"
    _git(repo, "checkout", "-q", "main")
    (repo / "old.js").write_text(client_source, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "an old finding")
    _git(repo, "checkout", "-q", "feat")
    _git(repo, "merge", "-q", "main")
    (repo / "app.js").write_text(client_source, encoding="utf-8")

    step = cda._lane_fast_checks(cda.lane_context(repo, "main"))

    assert step["state"] in {"warn", "fail"}
    assert "app.js:1 LAUNCH-KEY-002" in step["detail"]
    assert "old.js" not in step["detail"]


# --- output, receipt and CLI routing ------------------------------------------------


def test_json_result_and_optional_receipt(repo, monkeypatch, capsys):
    from factoryline import canonical_sha

    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")

    assert cda.run_check_lanes(_args(repo, diff=False, lanes="lint")) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.check-lanes.v1"
    assert result["changed_files"] == ["app.py"]
    assert not (repo / ".factory").exists()

    receipt = ".factory/receipts/check-lanes.json"
    assert (
        cda.run_check_lanes(_args(repo, diff=False, lanes="lint", receipt=receipt)) == 0
    )
    written = json.loads((repo / receipt).read_text(encoding="utf-8"))
    assert written["schema"] == "factory.check-lanes.receipt.v1"
    assert set(written["file_sha256"]) == {"app.py"}
    body = {key: value for key, value in written.items() if key != "sha256"}
    assert written["sha256"] == canonical_sha(body)


def test_receipt_cannot_escape_the_workspace(repo, monkeypatch):
    _no_tools(monkeypatch)
    args = _args(repo, diff=False, lanes="lint", receipt="../outside.json")
    assert cda.run_check_lanes(args) == 2
    assert not (repo.parent / "outside.json").exists()


def test_text_output_has_one_verdict_line_per_stage(repo, monkeypatch, capsys):
    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    monkeypatch.setattr(cda, "_lane_mutation", lambda ctx: [])
    monkeypatch.setattr(cda, "_lane_coverage", lambda ctx: cda._lane_na("c", "x"))

    code = cda.run_check_lanes(_args(repo, json=False))

    lines = capsys.readouterr().out.splitlines()
    skip = ("  ", "factory", "Verdict")
    verdicts = [line for line in lines if not line.startswith(skip)]
    assert [line.split(" passed")[0] for line in verdicts] == [
        "Lint and types",
        "Anti-hollow",
        "Security",
    ]
    assert lines[-1].startswith("Verdict: PASS") and code == 0


def test_check_routes_lane_flags_and_keeps_the_plain_fast_path(
    repo, monkeypatch, capsys
):
    from factoryline import cli, cli_first_lap

    _no_tools(monkeypatch)
    argv = ["check", "--root", str(repo), "--since", "main", "--json"]
    assert cli._dispatch([*argv, "--lanes", "lint"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "PASS"
    assert cli._dispatch([*argv, "--lanes", "lint,typo"]) == 2
    assert "unknown lane 'typo'" in json.loads(capsys.readouterr().err)["message"]

    monkeypatch.setattr(cda, "run_check_lanes", lambda a: pytest.fail("wrong route"))
    monkeypatch.setattr(cli_first_lap, "_evaluate_check", lambda args: {"plain": 1})
    monkeypatch.setattr(cli_first_lap, "_seal_check", lambda report: report)
    monkeypatch.setattr(cli_first_lap, "_emit_check", lambda args, report: 7)
    assert cli._dispatch(["check", "--root", str(repo), "--json"]) == 7


# --- Lefthook hooks -----------------------------------------------------------------

EXISTING_HOOKS = """\
# team hooks: keep this comment
pre-commit:
    parallel: true
    commands:
        format:
            run: npm run format
pre-push:
  jobs:
    - run: npm test
"""


def test_install_hooks_writes_a_new_config(tmp_path):
    result = cda.install_lane_hooks(tmp_path)

    config = yaml.safe_load((tmp_path / "lefthook.yml").read_text(encoding="utf-8"))
    assert result["state"] == "UPDATED"
    assert config["pre-commit"]["commands"]["factory-check-lint"]["run"] == (
        "factory check --lanes lint --since HEAD"
    )
    assert config["pre-push"]["commands"]["factory-check-hollow"]["run"] == (
        "factory check --lanes hollow"
    )


def test_install_hooks_merges_into_an_existing_config(tmp_path):
    path = tmp_path / "lefthook.yml"
    path.write_text(EXISTING_HOOKS, encoding="utf-8")
    before = yaml.safe_load(EXISTING_HOOKS)

    result = cda.install_lane_hooks(tmp_path)

    text = path.read_text(encoding="utf-8")
    after = yaml.safe_load(text)
    assert result["added"] == [
        "pre-commit.factory-check-lint",
        "pre-push.factory-check-hollow",
    ]
    assert text.startswith("# team hooks: keep this comment\n")
    assert after["pre-commit"]["parallel"] is True
    assert after["pre-commit"]["commands"]["format"] == {"run": "npm run format"}
    assert after["pre-push"]["jobs"] == before["pre-push"]["jobs"]
    assert "factory-check-lint" in after["pre-commit"]["commands"]
    assert "factory-check-hollow" in after["pre-push"]["commands"]

    again = cda.install_lane_hooks(tmp_path)
    assert again["state"] == "UNCHANGED"
    assert path.read_text(encoding="utf-8") == text


def test_install_hooks_keeps_windows_line_endings(tmp_path):
    path = tmp_path / ".lefthook.yml"
    path.write_bytes(b"pre-commit:\r\n  commands:\r\n    a:\r\n      run: x\r\n")

    result = cda.install_lane_hooks(tmp_path)

    data = path.read_bytes()
    assert result["path"] == ".lefthook.yml"
    assert b"\n" not in data.replace(b"\r\n", b"")
    assert yaml.safe_load(data)["pre-commit"]["commands"]["a"] == {"run": "x"}


def test_install_hooks_refuses_inline_yaml_without_writing(tmp_path):
    path = tmp_path / "lefthook.yml"
    original = "pre-commit: {commands: {a: {run: x}}}\n"
    path.write_text(original, encoding="utf-8")

    with pytest.raises(ValueError, match="inline YAML"):
        cda.install_lane_hooks(tmp_path)

    assert path.read_text(encoding="utf-8") == original


def test_install_hooks_cli_reports_what_it_added(tmp_path, capsys):
    args = _args(tmp_path, diff=False, install_hooks=True, json=False)

    assert cda.run_check_lanes(args) == 0

    out = capsys.readouterr().out
    assert "lefthook.yml: updated" in out
    assert "added pre-push.factory-check-hollow" in out


# --- review follow-ups ------------------------------------------------------------


def test_names_with_spaces_and_accents_keep_their_changed_lines(repo):
    names = ["my app.py", "caf\u00e9.py"]
    for name in names:
        (repo / name).write_text(APP, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "odd names")
    _git(repo, "branch", "-f", "main", "HEAD")
    for name in names:
        (repo / name).write_text(APP_CHANGED, encoding="utf-8")

    ctx = cda.lane_context(repo, "main")

    assert ctx["files"] == sorted(names)
    assert ctx["lines"] == {name: {6, 7} for name in names}


def test_default_base_falls_back_when_origin_main_is_missing(repo):
    main = _git(repo, "rev-parse", "main").strip()
    _git(repo, "update-ref", "refs/remotes/origin/HEAD", main)

    ctx = cda.lane_context(repo, "origin/main")

    assert (ctx["base"], ctx["merge_base"]) == ("origin/HEAD", main)
    with pytest.raises(ValueError, match="cannot compare with release"):
        cda.lane_context(repo, "release")


def test_functions_inside_blocks_and_their_decorators_count_as_changed(tmp_path):
    source = (
        "import functools\n"
        "if True:\n"
        "    @functools.cache\n"
        "    def cached():\n"
        "        return 1\n"
    )
    (tmp_path / "m.py").write_text(source, encoding="utf-8")
    ctx = {"root": tmp_path, "lines": {"m.py": {3}}}

    assert cda._lane_changed_functions(ctx, "m.py") == [(None, "cached", 3, 5)]


def test_ruff_format_runs_only_when_the_project_configures_it(tmp_path):
    assert not cda._lane_ruff_formats(tmp_path)
    (tmp_path / "ruff.toml").write_text("[format]\nquote-style = 'single'\n", "utf-8")
    assert cda._lane_ruff_formats(tmp_path)


def test_eslint_without_a_config_is_a_skip_not_a_failure(tmp_path, monkeypatch):
    def exec_with_exit_2(ctx, name, argv, ok=(0,), env=None):
        ctx["last_exit"] = 2
        return cda._lane_step(name, "fail", "No ESLint configuration found")

    monkeypatch.setattr(cda, "_lane_exec", exec_with_exit_2)
    monkeypatch.setattr(
        cda, "_lane_tool", lambda root, name: name if name == "eslint" else None
    )

    step = cda._lane_js_lint({"root": tmp_path, "js": ["a.js"]})

    assert step["state"] == "skip"


def test_coverage_threshold_is_exact_not_rounded(tmp_path, monkeypatch):
    monkeypatch.setattr(cda, "_lane_executable_lines", lambda path: set(range(1, 201)))
    ctx = {"root": tmp_path, "lines": {"a.py": None}}
    step = cda._lane_step("diff coverage", "pass", "")

    executed = {"t": list(range(1, 160))}
    below = cda._lane_coverage_verdict(ctx, ["a.py"], ["t"], executed, step)
    assert below["state"] == "fail" and below["detail"].startswith("79.5% of 200")
    executed = {"t": list(range(1, 161))}
    at = cda._lane_coverage_verdict(ctx, ["a.py"], ["t"], executed, step)
    assert at["state"] == "pass"


def test_stale_stryker_report_is_not_read_as_this_runs_result(tmp_path):
    _stryker_report(tmp_path, ["Killed"])
    report = tmp_path / "reports" / "mutation" / "mutation.json"
    os.utime(report, (1_000_000, 1_000_000))
    step = cda._lane_step("mutation", "pass", "")

    verdict = cda._lane_stryker_verdict({"root": tmp_path}, step, started=2e9)

    assert verdict["state"] == "error"


@pytest.mark.parametrize("target", [".git/config.json", "app.py", "notes.txt"])
def test_receipt_never_overwrites_git_or_project_files(repo, monkeypatch, target):
    _no_tools(monkeypatch)
    (repo / "notes.txt").write_text("keep\n", encoding="utf-8")
    before = {p: p.read_bytes() for p in (repo / "app.py", repo / "notes.txt")}

    assert (
        cda.run_check_lanes(_args(repo, diff=False, lanes="lint", receipt=target)) == 2
    )

    assert {p: p.read_bytes() for p in before} == before
    assert not (repo / ".git" / "config.json").exists()


def test_invalid_lefthook_yaml_is_an_input_error(tmp_path, capsys):
    (tmp_path / "lefthook.yml").write_text("pre-commit: [unclosed\n", "utf-8")
    args = _args(tmp_path, diff=False, install_hooks=True)

    assert cda.run_check_lanes(args) == 2
    assert "not valid YAML" in json.loads(capsys.readouterr().err)["message"]


def test_toml_lefthook_config_is_left_alone(tmp_path):
    (tmp_path / "lefthook.toml").write_text("[pre-commit]\n", "utf-8")

    with pytest.raises(ValueError, match="not YAML"):
        cda.install_lane_hooks(tmp_path)

    assert not (tmp_path / "lefthook.yml").exists()


def test_hooks_and_diff_together_print_one_json_document(repo, monkeypatch, capsys):
    _no_tools(monkeypatch)
    args = _args(repo, diff=False, lanes="lint", install_hooks=True)

    assert cda.run_check_lanes(args) == 0

    result = json.loads(capsys.readouterr().out)
    assert result["hooks"]["state"] == "UPDATED"
    assert result["schema"] == "factory.check-lanes.v1"


def test_run_check_lanes_without_any_lane_flag_is_an_input_error(repo, capsys):
    assert cda.run_check_lanes(_args(repo, diff=False)) == 2
    assert "give --diff, --lanes or --install-hooks" in capsys.readouterr().err


# --- hollow-test loop: survivor records and the MCP tool operations -----------


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path_factory, monkeypatch):
    """Hollow runs are cached in the user cache folder; keep tests out of it."""
    monkeypatch.setenv("FACTORYLINE_CACHE_DIR", str(tmp_path_factory.mktemp("cache")))


def test_mutmut_survivors_carry_diff_tests_and_a_stable_id(tmp_path):
    (tmp_path / "mutants" / "pkg").mkdir(parents=True)
    (tmp_path / "mutants" / "pkg" / "mod.py").write_text(
        "def x_sub__mutmut_orig(a, b):\n    return a - b\n\n\n"
        "def x_sub__mutmut_1(a, b):\n    return a + b\n",
        encoding="utf-8",
    )
    stats = {
        "tests_by_mangled_function_name": {"pkg.mod.x_sub": ["tests/t.py::test_sub"]}
    }
    (tmp_path / "mutants" / "mutmut-stats.json").write_text(json.dumps(stats))
    targets = [("pkg.mod.x_sub__mutmut_*", "pkg/mod.py", "x_sub", 5)]
    output = "pkg.mod.x_sub__mutmut_1: survived\npkg.mod.x_sub__mutmut_2: killed\n"
    step = cda._lane_step("mutation", "pass", "")
    verdict = cda._lane_mutmut_verdict(step, output, [targets[0][0]], tmp_path, targets)
    assert verdict["state"] == "fail" and "1 mutant(s) survived" in verdict["detail"]
    [row] = verdict["survivors"]
    assert (row["tool"], row["file"], row["symbol"], row["line"]) == (
        "mutmut",
        "pkg/mod.py",
        "sub",
        5,
    )
    assert "-    return a - b" in row["unified_diff"]
    assert "+    return a + b" in row["unified_diff"]
    assert row["covering_tests"] == ["tests/t.py::test_sub"]
    again = cda._lane_mutmut_verdict(step, output, [targets[0][0]], tmp_path, targets)
    assert again["survivors"][0]["mutant_id"] == row["mutant_id"]
    assert len(row["mutant_id"]) == 16


def test_stryker_survivors_read_the_report_source_and_covering_tests(tmp_path):
    location = {"start": {"line": 1, "column": 30}, "end": {"line": 1, "column": 35}}
    mutant = {
        "id": "1",
        "mutatorName": "ArithmeticOperator",
        "replacement": "a - b",
        "status": "Survived",
        "coveredBy": ["t1"],
        "location": location,
    }
    test = {
        "id": "t1",
        "name": "adds",
        "location": {"start": {"line": 3}, "end": {"line": 5}},
    }
    report = {
        "files": {
            "src/math.ts": {
                "source": "export const add = (a, b) => a + b;\n",
                "mutants": [mutant, {**mutant, "id": "2", "status": "Killed"}],
            }
        },
        "testFiles": {"test/math.spec.ts": {"tests": [test]}},
    }
    folder = tmp_path / "reports" / "mutation"
    folder.mkdir(parents=True)
    (folder / "mutation.json").write_text(json.dumps(report), encoding="utf-8")
    step = cda._lane_step("mutation", "pass", "")
    verdict = cda._lane_stryker_verdict({"root": tmp_path}, step, started=0)
    assert verdict["state"] == "fail"
    [row] = verdict["survivors"]
    assert (row["tool"], row["file"], row["line"]) == ("stryker", "src/math.ts", 1)
    assert "-export const add = (a, b) => a + b;" in row["unified_diff"]
    assert "+export const add = (a, b) => a - b;" in row["unified_diff"]
    assert row["covering_tests"] == ["test/math.spec.ts::adds"]
    assert row["test_locations"][0]["start_line"] == 3


def test_sabotage_survivor_only_for_a_real_missed_break():
    act = {
        "schema": "factory.first-proof.v1",
        "demo": False,
        "marker": "HOLLOW_TEST_DETECTED",
        "subject": {
            "test": "tests/test_app.py::test_sub",
            "function": "app.py:sub",
            "mutation": {
                "line": 7,
                "original": "    return result",
                "broken": "    return None",
            },
        },
    }
    [row] = cda._lane_sabotage_survivors({"activation": act})
    assert (row["tool"], row["file"], row["symbol"], row["line"]) == (
        "sabotage",
        "app.py",
        "sub",
        7,
    )
    assert "+    return None" in row["unified_diff"]
    assert row["covering_tests"] == ["tests/test_app.py::test_sub"]
    caught = {**act, "marker": "TEST_CAUGHT_BREAK"}
    assert cda._lane_sabotage_survivors({"activation": caught}) == []
    assert cda._lane_sabotage_survivors({"activation": {**act, "demo": True}}) == []
    assert cda._lane_sabotage_survivors(None) == []


def _hollow_repo(repo, monkeypatch):
    """A changed app.py and a stand-in hollow lane whose survivors a test controls."""
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    survivor = cda._lane_survivor(
        "sabotage",
        "app.py",
        "sub",
        6,
        "result -> None",
        "a diff",
        ["tests/test_app.py::t"],
    )
    alive = [survivor]

    def hollow(ctx):
        step = cda._lane_step("mutation", "fail" if alive else "pass", "stand-in")
        return [{**step, "survivors": list(alive)}]

    monkeypatch.setitem(cda._LANE_RUNNERS, "hollow", hollow)
    return survivor, alive


def test_hollow_loop_reports_diffs_rejects_stale_snapshots_and_verifies_kills(
    repo, monkeypatch
):
    survivor, alive = _hollow_repo(repo, monkeypatch)
    with pytest.raises(cda.HollowUnavailable, match="factory check --lanes hollow"):
        cda.hollow_status(repo)
    assert cda.run_lanes(repo, "main", ["hollow"])["hollow"]["survivors"] == 1
    status = cda.hollow_status(repo)
    assert status["state"] == "survivors"
    assert status["survivors"][0]["mutant_id"] == survivor["mutant_id"]
    snapshot = status["snapshot_sha"]
    detail = cda.hollow_mutant(repo, survivor["mutant_id"], snapshot)
    assert (
        detail["unified_diff"] == "a diff"
        and "Change tests only" in detail["instruction"]
    )
    with pytest.raises(cda.HollowUnavailable, match="not a survivor"):
        cda.hollow_mutant(repo, "0" * 16, snapshot)
    # A test-only fix makes the snapshot stale until verify_fix reruns the lane.
    test_file = repo / "tests" / "test_app.py"
    test_file.write_text(TEST_ADD + "\n\ndef test_sub():\n    pass\n", encoding="utf-8")
    assert cda.hollow_status(repo)["state"] == "stale"
    with pytest.raises(cda.HollowUnavailable, match="no longer current"):
        cda.hollow_mutant(repo, survivor["mutant_id"], snapshot)
    alive.clear()
    verified = cda.hollow_verify(repo, snapshot)
    assert verified["state"] == "killed"
    assert verified["killed"] == [survivor["mutant_id"]]
    assert cda.hollow_status(repo)["state"] == "clean"
    with pytest.raises(cda.HollowUnavailable, match="not the latest"):
        cda.hollow_verify(repo, snapshot)


def test_verify_fix_refuses_production_edits_and_opens_the_circuit(repo, monkeypatch):
    survivor, _ = _hollow_repo(repo, monkeypatch)
    cda.run_lanes(repo, "main", ["hollow"])
    cda.run_lanes(repo, "main", ["hollow"])  # a plain rerun is not a fix attempt
    status = cda.hollow_status(repo)
    assert status["survivors"][0]["fix_attempts"] == 0
    snapshot = status["snapshot_sha"]
    (repo / "app.py").write_text(
        APP_CHANGED.replace("a - b", "b - a"), encoding="utf-8"
    )
    with pytest.raises(cda.HollowUnavailable, match="Production file"):
        cda.hollow_verify(repo, snapshot)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    for _ in range(3):
        verified = cda.hollow_verify(repo, snapshot)
        snapshot = verified["snapshot_sha"]
    [row] = verified["surviving"]
    assert row["mutant_id"] == survivor["mutant_id"]
    assert row["fix_attempts"] == 3 and row["circuit_open"] is True
    assert "ask a human" in verified["next_action"]
    assert "ask a human" in cda.hollow_status(repo)["next_action"]
