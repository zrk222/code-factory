import hashlib
import json
import subprocess

import pytest

from factoryline.cli import main

HOOK = ".git/hooks/pre-commit"
CONFIG = ".pre-commit-config.yaml"
WORKFLOW = ".github/workflows/code-factory.yml"
CLAUDE = ".claude/settings.json"
STATE = ".factory/setup-state.json"
DEFAULTS = (HOOK, CONFIG, WORKFLOW, CLAUDE)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = tmp_path / "project with spaces"
    root.mkdir()
    monkeypatch.chdir(tmp_path)
    for name in ("HOME", "USERPROFILE", "T3CODE_HOME", "CODEX_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name))
    subprocess.run(["git", "init", "-q", "--template="], cwd=root, check=True)
    return root


def setup(root, capsys, *args):
    assert main(["setup", "--root", str(root), "--json", *args]) == 0
    return json.loads(capsys.readouterr().out)


def snapshot(root):
    return {
        path.relative_to(root): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in root.rglob("*")
        if path.is_file()
    }


def test_setup_round_trip(repo, capsys):
    before = snapshot(repo)
    result = setup(repo, capsys)
    assert result["written"] == len(result["artifacts"]) == 4
    state = (repo / STATE).read_text()
    for name in DEFAULTS:
        content = (repo / name).read_bytes()
        assert content
        assert hashlib.sha256(content).hexdigest() in state
    assert "code-factory-first-proof" in (repo / CONFIG).read_text()
    assert "first-proof-action" in (repo / WORKFLOW).read_text()
    assert "PostToolUse" in json.loads((repo / CLAUDE).read_text())["hooks"]
    installed = snapshot(repo)
    result = setup(repo, capsys)
    assert (result["written"], result["unchanged"]) == (0, 4)
    assert snapshot(repo) == installed
    assert setup(repo, capsys, "--remove")["removed"] == 4
    assert snapshot(repo) == before
    assert subprocess.check_output(["git", "status", "--porcelain"], cwd=repo) == b""


def test_dry_run_does_not_create_directories_or_remove_files(repo, capsys):
    before = set(repo.rglob("*"))
    assert len(setup(repo, capsys, "--dry-run")["artifacts"]) == 4
    assert set(repo.rglob("*")) == before
    setup(repo, capsys)
    installed = snapshot(repo)
    setup(repo, capsys, "--remove", "--dry-run")
    assert snapshot(repo) == installed


@pytest.mark.parametrize("owned", [False, True])
def test_conflict_preserves_entire_installation(repo, capsys, owned):
    if owned:
        setup(repo, capsys)
    target = repo / CLAUDE
    target.parent.mkdir(exist_ok=True)
    target.write_text('{"custom": true}')
    before = snapshot(repo)
    for args in ((), ("--remove",)) if owned else ((),):
        assert main(["setup", "--root", str(repo), *args]) != 0
        assert snapshot(repo) == before


def test_symlink_to_external_config_is_rejected(repo):
    external = repo.parent / "external.yaml"
    external.write_bytes(b"original")
    try:
        (repo / CONFIG).symlink_to(external)
    except OSError as exc:
        pytest.skip(str(exc))
    assert main(["setup", "--root", str(repo)]) != 0
    assert (repo / CONFIG).is_symlink()
    assert external.read_bytes() == b"original"
    assert not (repo / HOOK).exists()


def test_custom_git_hooks_path_and_text_output(repo, capsys):
    subprocess.run(["git", "config", "core.hooksPath", "hooks"], cwd=repo, check=True)
    assert (
        main(["setup", "--root", str(repo), "--hooks", "pre-commit", "--ci", "github"])
        == 0
    )
    assert (repo / "hooks/pre-commit").is_file()
    assert not (repo / HOOK).exists()
    lines = capsys.readouterr().out.splitlines()
    for name in ("hooks/pre-commit", CONFIG, WORKFLOW, CLAUDE):
        assert sum(name in line.replace("\\", "/") for line in lines) == 1


def test_all_editors_and_mcp(repo, capsys):
    args = ("--editor", "claude,cursor,codex,t3,vscode,jetbrains", "--mcp")
    result = setup(repo, capsys, *args)
    assert result["written"] > 4
    assert (repo / ".cursor/hooks.json").is_file()
    for name in (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"):
        assert "code-factory" in (repo / name).read_text()
    assert setup(repo, capsys, *args)["written"] == 0
    assert setup(repo, capsys, "--remove")["removed"] == result["written"]


def test_workflow_permissions_match_pinned_jobs(repo, capsys):
    setup(repo, capsys)
    workflow = (repo / WORKFLOW).read_text()
    assert "permissions:\n  contents: read\njobs:" in workflow
    assert (
        "    permissions:\n      contents: read\n      pull-requests: write\n"
        in workflow
    )
    assert "comment: false" in workflow


def test_concurrent_directory_creation_preserves_external_directory(repo, monkeypatch):
    from factoryline import cli_setup_plan as plan

    original = plan._mutate
    incoming = repo / ".claude"

    def interleave(*args):
        incoming.mkdir()
        original(*args)

    monkeypatch.setattr(plan, "_mutate", interleave)
    assert main(["setup", "--root", str(repo)]) != 0
    assert incoming.is_dir()
    assert not (repo / STATE).exists()


def test_changed_receipt_survives_removal(repo, capsys, monkeypatch):
    from factoryline import cli_setup_plan as plan

    setup(repo, capsys)
    original = plan._removals

    def interleave(*args):
        (repo / STATE).write_bytes(b"external edit")
        return original(*args)

    monkeypatch.setattr(plan, "_removals", interleave)
    assert main(["setup", "--root", str(repo), "--remove"]) != 0
    assert (repo / STATE).read_bytes() == b"external edit"
    assert all((repo / name).is_file() for name in DEFAULTS)


def test_competing_setup_refuses_active_lock(repo):
    lock = repo / ".git/code-factory-setup.lock"
    lock.write_bytes(b"owned by another setup")
    before = snapshot(repo)
    assert main(["setup", "--root", str(repo)]) != 0
    assert snapshot(repo) == before


@pytest.mark.parametrize(
    ("enabled", "code", "blocks"),
    [
        (True, "QUALITY_HOLLOW_TEST", True),
        (False, "QUALITY_HOLLOW_TEST", False),
        (True, "OTHER_FINDING", False),
    ],
)
def test_hook_rejects_only_requested_hollow_tests(enabled, code, blocks):
    from argparse import Namespace

    from factoryline.cli_setup_plan import extra_check_blocks

    finding = {
        "code": code,
        "path": "tests/test_basic.py",
        "line": 1977,
        "facts": {"symbol": "test_hollow"},
    }
    actions = []
    assert (
        extra_check_blocks(
            Namespace(reject_hollow=enabled),
            {"full_scan_state": "PASS"},
            {"static_security": {"findings": [finding]}},
            actions,
        )
        is blocks
    )
    assert any("test_hollow" in action for action in actions) is blocks


def test_setup_preserves_native_pretool_payload():
    from factoryline.cli_setup import _editor_files

    config = {"hooks": {"PreToolUse": [{"matcher": "Edit|Write"}]}}
    hooks = {"claude_code": {"path": CLAUDE, "config": config}}
    assert json.loads(_editor_files("claude", hooks)[CLAUDE]) == config
