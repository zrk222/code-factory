"""factory verify --diff: diff scoping, tool detection, skips, strict mode,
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

from factoryline import cli_deep_audit as cda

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
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: None)


def _recording_exec(calls: list, outputs: list[str] | None = None, state="pass"):
    """Stand-in for the bounded runner: records argv, replays canned stdout."""

    def fake(ctx, name, argv, ok=(0,), env=None):
        calls.append(list(argv))
        ctx["last_output"] = outputs.pop(0) if outputs else ""
        return cda._verify_step(name, state, "no problems found", tool="fake")

    return fake


def _args(root: Path, **overrides) -> SimpleNamespace:
    values = dict(
        root=str(root),
        diff=True,
        base="main",
        stage=None,
        strict=False,
        receipt=None,
        install_hooks=False,
        json=True,
        feature=None,
    )
    return SimpleNamespace(**{**values, **overrides})


# --- diff scoping -------------------------------------------------------------


def test_changed_lines_reads_zero_context_hunks():
    patch = (
        "+++ b/a.py\n@@ -1,0 +2,3 @@\n+x\n@@ -9 +12 @@\n+y\n"
        "+++ /dev/null\n@@ -1 +0,0 @@\n"
    )
    assert cda._verify_changed_lines(patch) == {"a.py": {2, 3, 4, 12}}


def test_diff_keeps_only_changed_files_lines_and_functions(repo):
    _git(repo, "checkout", "-q", "main")
    (repo / "later.py").write_text("z = 3\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "main moved on")
    _git(repo, "checkout", "-q", "feat")
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    (repo / "new.py").write_text("y = 2\n", encoding="utf-8")
    (repo / "gone.py").unlink()

    ctx = cda.verify_context(repo, "main")

    # Deleted files and later commits on main are not part of this change.
    assert ctx["files"] == ["app.py", "new.py"]
    assert ctx["py"] == ["app.py", "new.py"] and ctx["js"] == []
    assert ctx["lines"] == {"app.py": {6, 7}, "new.py": None}
    changed = cda._verify_changed_functions(ctx, "app.py")
    assert changed == [(None, "sub", 5, 7)]


def test_unknown_base_is_a_clear_input_error(repo, capsys):
    assert cda.run_verify_diff(_args(repo, base="no-such-ref")) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["schema"] == "factory.verify-diff.error.v1"


def test_test_files_are_told_apart_from_sources():
    assert cda._verify_is_test("tests/test_app.py")
    assert cda._verify_is_test("pkg/app_test.py")
    assert cda._verify_is_test("src/price.test.ts")
    assert cda._verify_is_test("src/__tests__/price.ts")
    assert not cda._verify_is_test("src/price.ts")
    assert not cda._verify_is_test("factoryline/testing_tools.py")


# --- tool detection, skips and --strict --------------------------------------


def test_tool_detection_prefers_the_project_copy_then_path(tmp_path, monkeypatch):
    monkeypatch.setattr(
        shutil, "which", lambda name: f"/usr/bin/{name}" if name == "ruff" else None
    )
    assert cda._verify_tool(tmp_path, "ruff") == "/usr/bin/ruff"
    assert cda._verify_tool(tmp_path, "biome") is None
    local = tmp_path / "node_modules" / ".bin"
    local.mkdir(parents=True)
    shim = local / ("biome.cmd" if os.name == "nt" else "biome")
    shim.write_text("", encoding="utf-8")
    assert cda._verify_tool(tmp_path, "biome") == str(shim)


def test_missing_tools_skip_with_an_install_hint_and_never_fail(repo, monkeypatch):
    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")

    result = cda.verify_diff(repo, "main", ["fast"])

    stage = result["stages"][0]
    assert result["verdict"] == "PASS" and stage["state"] == "pass"
    assert [(s["name"], s["state"]) for s in stage["steps"]] == [
        ("lint", "skip"),
        ("types", "skip"),
    ]
    assert stage["steps"][0]["detail"] == "not installed - install ruff to enable"
    assert stage["steps"][1]["detail"] == "not installed - install pyright to enable"
    assert stage["verdict"].startswith("Fast feedback passed in ")
    assert "2 check(s) skipped" in stage["verdict"]


def test_strict_turns_every_skip_into_a_failure(repo, monkeypatch):
    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")

    result = cda.verify_diff(repo, "main", ["fast"], strict=True)

    assert result["verdict"] == "FAIL"
    assert (
        "lint skipped (--strict), types skipped (--strict)"
        in (result["stages"][0]["verdict"])
    )


def test_type_checker_follows_project_configuration(tmp_path):
    assert cda._verify_type_checker(tmp_path) == "pyright"
    (tmp_path / "pyproject.toml").write_text("[tool.mypy]\n", encoding="utf-8")
    assert cda._verify_type_checker(tmp_path) == "mypy"
    (tmp_path / "pyrightconfig.json").write_text("{}", encoding="utf-8")
    assert cda._verify_type_checker(tmp_path) == "pyright"


def test_js_lint_uses_biome_then_eslint_then_skips(tmp_path, monkeypatch):
    calls: list = []
    available = {"eslint"}
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls))
    monkeypatch.setattr(
        cda, "_verify_tool", lambda root, name: name if name in available else None
    )
    ctx = {"root": tmp_path, "js": ["src/a.ts"]}

    cda._verify_js_lint(ctx)
    assert calls[-1] == ["eslint", "src/a.ts"]
    available.add("biome")
    cda._verify_js_lint(ctx)
    assert calls[-1] == ["biome", "check", "src/a.ts"]
    available.clear()
    assert cda._verify_js_lint(ctx)["state"] == "skip"


def test_tsc_uses_the_project_config_or_only_the_changed_files(tmp_path, monkeypatch):
    calls: list = []
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls))
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: name)
    ctx = {"root": tmp_path, "js": ["src/a.ts", "src/b.js"]}

    cda._verify_tsc(ctx)
    assert calls[-1] == ["tsc", "--noEmit", "src/a.ts"]
    (tmp_path / "tsconfig.json").write_text("{}", encoding="utf-8")
    cda._verify_tsc(ctx)
    assert calls[-1] == ["tsc", "--noEmit", "-p", "tsconfig.json"]
    assert cda._verify_tsc({**ctx, "js": ["src/b.js"]})["state"] == "n/a"


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
def test_real_ruff_run_reports_lint_problems_in_changed_files_only(repo):
    (repo / "app.py").write_text("import os\n" + APP, encoding="utf-8")

    result = cda.verify_diff(repo, "main", ["fast"])

    lint = result["stages"][0]["steps"][0]
    assert (lint["name"], lint["state"]) == ("lint", "fail")
    assert "F401" in lint["detail"] and "app.py" in lint["detail"]
    assert result["verdict"] == "FAIL"


def test_a_failed_stage_stops_the_later_stages(repo, monkeypatch):
    def boom(ctx):
        raise AssertionError("later stages must not run")

    runners = {
        "fast": lambda ctx: [cda._verify_step("lint", "fail", "E1 bad")],
        "anti-hollow": boom,
        "security": boom,
    }
    monkeypatch.setattr(cda, "_VERIFY_RUNNERS", runners)

    result = cda.verify_diff(repo, "main")

    assert [s["state"] for s in result["stages"]] == ["fail", "not-run", "not-run"]
    assert result["stages"][1]["verdict"] == (
        "Anti-hollow did not run because Fast feedback failed."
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
    return cda.verify_context(repo, "main")


@pytest.mark.parametrize(
    ("marker", "state"),
    [("TEST_CAUGHT_BREAK", "pass"), ("HOLLOW_TEST_DETECTED", "fail")],
)
def test_sabotage_lane_runs_when_mutmut_is_absent(repo, monkeypatch, marker, state):
    """Mutant-kill: drop or mis-route the fallback and this test fails."""
    _no_tools(monkeypatch)
    calls: list = []
    outputs = [_first_proof(marker)]
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls, outputs))
    ctx = _mutation_ctx(repo)

    steps = cda._verify_mutation(ctx)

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
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_VERIFY_MUTMUT_NATIVE", False)
    calls: list = []
    outputs = [_first_proof("TEST_CAUGHT_BREAK")]
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls, outputs))

    [step] = cda._verify_mutation(_mutation_ctx(repo))

    assert "first-proof" in calls[0] and step["state"] == "pass"


def test_sabotage_without_a_verdict_is_a_warning_not_a_pass(repo, monkeypatch):
    _no_tools(monkeypatch)
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec([], ["not json"]))

    [step] = cda._verify_mutation(_mutation_ctx(repo))

    assert step["state"] == "warn"


def test_mutmut_runs_only_the_changed_functions_and_reports_survivors(
    repo, monkeypatch
):
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_VERIFY_MUTMUT_NATIVE", True)
    calls: list = []
    survivors = "app.x_sub__mutmut_1: survived\napp.x_add__mutmut_1: survived\n"
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls, ["", survivors]))

    [step] = cda._verify_mutation(_mutation_ctx(repo))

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

    patterns = cda._verify_mutmut_patterns(ctx, ["src/pkg/mod.py"])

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
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: name)
    calls: list = []
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls))
    ctx = {"root": tmp_path, "lines": {"src/price.ts": {6, 7, 9}}}

    _stryker_report(tmp_path, ["Killed", "Survived"])
    step = cda._verify_stryker(ctx, ["src/price.ts"])
    assert calls[-1][:3] == ["stryker", "run", "--incremental"]
    assert "src/price.ts:6-7,src/price.ts:9-9" in calls[-1]
    assert (step["state"], step["detail"]) == (
        "fail",
        "1 mutant(s) survived: src/price.ts:7",
    )

    _stryker_report(tmp_path, ["Killed", "Timeout"])
    assert cda._verify_stryker(ctx, ["src/price.ts"])["state"] == "pass"


def test_stryker_command_runner_runs_without_stale_incremental_results(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: name)
    calls: list = []
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls))
    (tmp_path / "stryker.config.json").write_text(
        '{"testRunner": "command"}', encoding="utf-8"
    )
    _stryker_report(tmp_path, ["Killed"])

    cda._verify_stryker({"root": tmp_path, "lines": {"a.ts": None}}, ["a.ts"])

    assert "--incremental" not in calls[-1]


def test_stryker_absent_hands_typescript_to_the_sabotage_lane(tmp_path, monkeypatch):
    _no_tools(monkeypatch)
    seen: list = []

    def sabotage(ctx, missing):
        seen.append(missing)
        return cda._verify_step("mutation", "pass", "")

    monkeypatch.setattr(cda, "_verify_sabotage", sabotage)
    ctx = {"root": tmp_path, "py": [], "js": ["src/a.ts"], "lines": {}}

    cda._verify_mutation(ctx)

    assert seen == [["@stryker-mutator/core"]]


# --- anti-hollow: coverage and oracle audits ----------------------------------


def test_derived_coverage_fails_when_changed_lines_never_run(repo):
    ctx = _mutation_ctx(repo)
    ctx["timeout"] = 120

    step = cda._verify_coverage(ctx)

    assert step["state"] == "fail", step
    assert step["detail"].startswith("0% of 2 changed lines ran")
    assert "never ran: app.py:6-7" in step["detail"]


def test_derived_coverage_passes_once_a_test_runs_the_change(repo):
    test = TEST_ADD.replace("import add", "import add, sub")
    test += "\n\ndef test_sub():\n    assert sub(3, 1) == 2\n"
    (repo / "tests" / "test_app.py").write_text(test, encoding="utf-8")
    ctx = _mutation_ctx(repo)
    ctx["timeout"] = 120

    step = cda._verify_coverage(ctx)

    assert step["state"] == "pass", step
    assert step["detail"] == "100% of 2 changed lines ran under the related tests"


def test_coverage_uses_diff_cover_when_a_report_exists(repo, monkeypatch):
    calls: list = []
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls))
    (repo / "coverage.xml").write_text("<coverage/>", encoding="utf-8")
    ctx = _mutation_ctx(repo)

    cda._verify_coverage(ctx)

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
    ctx = cda.verify_context(repo, "main")

    step = cda._verify_oracles(ctx)

    assert step["state"] == "warn"
    assert step["detail"] == "tests/test_app.py:10 QUALITY_WEAK_TEST_ORACLE"


def test_oracle_audit_fails_a_hollow_changed_test(repo, monkeypatch):
    from factoryline import review_audits

    rows = [{"code": "QUALITY_HOLLOW_TEST", "line": 5}]
    monkeypatch.setattr(review_audits, "_security_scan_tree", lambda *a, **k: rows)
    (repo / "tests" / "test_app.py").write_text(
        TEST_ADD.replace("== 3", "== 1 + 2"), encoding="utf-8"
    )

    step = cda._verify_oracles(cda.verify_context(repo, "main"))

    assert step["state"] == "fail"
    assert "QUALITY_HOLLOW_TEST" in step["detail"]


# --- security -------------------------------------------------------------------


def test_semgrep_scans_against_the_merge_base(repo, monkeypatch):
    calls: list = []
    monkeypatch.setattr(cda, "_verify_tool", lambda root, name: name)
    monkeypatch.setattr(cda, "_verify_exec", _recording_exec(calls))
    ctx = _mutation_ctx(repo)

    cda._verify_semgrep(ctx)

    assert calls[-1] == [
        "semgrep",
        "scan",
        "--baseline-commit",
        ctx["merge_base"],
        "--error",
        "--quiet",
    ]


def test_fast_checks_cover_changed_files_only(repo):
    secret = "const k = process.env.VITE_API_SECRET;\n"
    _git(repo, "checkout", "-q", "main")
    (repo / "old.js").write_text(secret, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "an old finding")
    _git(repo, "checkout", "-q", "feat")
    _git(repo, "merge", "-q", "main")
    (repo / "app.js").write_text(secret, encoding="utf-8")

    step = cda._verify_fast_checks(cda.verify_context(repo, "main"))

    assert step["state"] in {"warn", "fail"}
    assert "app.js:1 LAUNCH-KEY-002" in step["detail"]
    assert "old.js" not in step["detail"]


# --- output, receipt and CLI routing ------------------------------------------------


def test_json_result_and_optional_receipt(repo, monkeypatch, capsys):
    from factoryline import canonical_sha

    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")

    assert cda.run_verify_diff(_args(repo, stage=["fast"])) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "factory.verify-diff.v1"
    assert result["changed_files"] == ["app.py"]
    assert not (repo / ".factory").exists()

    receipt = ".factory/receipts/verify-diff.json"
    assert cda.run_verify_diff(_args(repo, stage=["fast"], receipt=receipt)) == 0
    written = json.loads((repo / receipt).read_text(encoding="utf-8"))
    assert written["schema"] == "factory.verify-diff.receipt.v1"
    assert set(written["file_sha256"]) == {"app.py"}
    body = {key: value for key, value in written.items() if key != "sha256"}
    assert written["sha256"] == canonical_sha(body)


def test_receipt_cannot_escape_the_workspace(repo, monkeypatch):
    _no_tools(monkeypatch)
    args = _args(repo, stage=["fast"], receipt="../outside.json")
    assert cda.run_verify_diff(args) == 2
    assert not (repo.parent / "outside.json").exists()


def test_text_output_has_one_verdict_line_per_stage(repo, monkeypatch, capsys):
    _no_tools(monkeypatch)
    (repo / "app.py").write_text(APP_CHANGED, encoding="utf-8")
    monkeypatch.setattr(cda, "_verify_mutation", lambda ctx: [])
    monkeypatch.setattr(cda, "_verify_coverage", lambda ctx: cda._verify_na("c", "x"))

    code = cda.run_verify_diff(_args(repo, json=False))

    lines = capsys.readouterr().out.splitlines()
    skip = ("  ", "factory", "Verdict")
    verdicts = [line for line in lines if not line.startswith(skip)]
    assert [line.split(" passed")[0] for line in verdicts] == [
        "Fast feedback",
        "Anti-hollow",
        "Security",
    ]
    assert lines[-1].startswith("Verdict: PASS") and code == 0


def test_cli_routes_diff_and_feature_verification_separately(repo, monkeypatch, capsys):
    from factoryline import cli, verification

    _no_tools(monkeypatch)
    argv = ["verify", "--diff", "--root", str(repo), "--base", "main", "--json"]
    assert cli._dispatch([*argv, "--stage", "fast"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "PASS"
    assert cli._dispatch(["verify", "--root", str(repo)]) == 2

    monkeypatch.setattr(cda, "run_verify_diff", lambda a: pytest.fail("wrong route"))
    monkeypatch.setattr(verification, "verify_feature", lambda *a, **k: {"f": 1})
    monkeypatch.setattr(cli, "_verification_output", lambda a, result: None)
    monkeypatch.setattr(cli, "_verification_exit_code", lambda a, result: 7)
    assert cli._dispatch(["verify", "feature-x", "--root", str(repo)]) == 7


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
    result = cda.install_verify_hooks(tmp_path)

    config = yaml.safe_load((tmp_path / "lefthook.yml").read_text(encoding="utf-8"))
    assert result["state"] == "UPDATED"
    assert config["pre-commit"]["commands"]["factory-verify-fast"]["run"] == (
        "factory verify --diff --stage fast --base HEAD"
    )
    assert config["pre-push"]["commands"]["factory-verify-anti-hollow"]["run"] == (
        "factory verify --diff --stage anti-hollow"
    )


def test_install_hooks_merges_into_an_existing_config(tmp_path):
    path = tmp_path / "lefthook.yml"
    path.write_text(EXISTING_HOOKS, encoding="utf-8")
    before = yaml.safe_load(EXISTING_HOOKS)

    result = cda.install_verify_hooks(tmp_path)

    text = path.read_text(encoding="utf-8")
    after = yaml.safe_load(text)
    assert result["added"] == [
        "pre-commit.factory-verify-fast",
        "pre-push.factory-verify-anti-hollow",
    ]
    assert text.startswith("# team hooks: keep this comment\n")
    assert after["pre-commit"]["parallel"] is True
    assert after["pre-commit"]["commands"]["format"] == {"run": "npm run format"}
    assert after["pre-push"]["jobs"] == before["pre-push"]["jobs"]
    assert "factory-verify-fast" in after["pre-commit"]["commands"]
    assert "factory-verify-anti-hollow" in after["pre-push"]["commands"]

    again = cda.install_verify_hooks(tmp_path)
    assert again["state"] == "UNCHANGED"
    assert path.read_text(encoding="utf-8") == text


def test_install_hooks_keeps_windows_line_endings(tmp_path):
    path = tmp_path / ".lefthook.yml"
    path.write_bytes(b"pre-commit:\r\n  commands:\r\n    a:\r\n      run: x\r\n")

    result = cda.install_verify_hooks(tmp_path)

    data = path.read_bytes()
    assert result["path"] == ".lefthook.yml"
    assert b"\n" not in data.replace(b"\r\n", b"")
    assert yaml.safe_load(data)["pre-commit"]["commands"]["a"] == {"run": "x"}


def test_install_hooks_refuses_inline_yaml_without_writing(tmp_path):
    path = tmp_path / "lefthook.yml"
    original = "pre-commit: {commands: {a: {run: x}}}\n"
    path.write_text(original, encoding="utf-8")

    with pytest.raises(ValueError, match="inline YAML"):
        cda.install_verify_hooks(tmp_path)

    assert path.read_text(encoding="utf-8") == original


def test_install_hooks_cli_reports_what_it_added(tmp_path, capsys):
    args = _args(tmp_path, diff=False, install_hooks=True, json=False)

    assert cda.run_verify_diff(args) == 0

    out = capsys.readouterr().out
    assert "lefthook.yml: updated" in out
    assert "added pre-push.factory-verify-anti-hollow" in out
