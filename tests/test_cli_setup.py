import hashlib
import json
import subprocess
from pathlib import Path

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


@pytest.mark.parametrize("legacy", ["v0", "v0568", "v0569_recipe", "current"])
def test_setup_redteam_key_never_staged_or_reported(repo, capsys, legacy):
    from factoryline import LEGACY_PRIVATE_MCP_RULES, PRIVATE_MCP_RULES
    from factoryline.redteam_bridge import wire

    setup(repo, capsys)
    if legacy != "current":
        policy = repo / ".factory/.gitignore"
        raw = b"/setup-state.json\n/.gitignore\n"
        if legacy == "v0568":
            raw += LEGACY_PRIVATE_MCP_RULES
        elif legacy == "v0569_recipe":
            raw += PRIVATE_MCP_RULES.removesuffix(b"/redteam/\n")
        policy.write_bytes(raw)
        state = json.loads((repo / STATE).read_bytes())
        state["files"][".factory/.gitignore"] = hashlib.sha256(
            policy.read_bytes()
        ).hexdigest()
        record = json.dumps(state).encode()
        (repo / STATE).write_bytes(record)
        (repo / ".git/code-factory-setup.sha256").write_bytes(
            hashlib.sha256(record).hexdigest().encode()
        )
    path = ".factory/mcp.json"
    recipe = ".factory/red-team-recipe.md"
    report = ".factory/redteam/deep-scan-20270102-000000.json"
    wire(repo, key="fixture-bearer-only")
    (repo / report).parent.mkdir(parents=True, exist_ok=True)
    (repo / report).write_text('{"state":"passed"}\n', encoding="utf-8")
    assert setup(repo, capsys)["written"] == 0
    git = ["git", "-C", str(repo)]
    subprocess.run([*git, "add", "-A"], check=True)
    assert not subprocess.check_output([*git, "ls-files", "--", path, recipe, report])
    subprocess.run([*git, "read-tree", "--empty"], check=True)
    subprocess.run([*git, "add", "-f", "--", path], check=True)
    (repo / path).write_bytes(b"{}")
    assert main(["check", "--staged", "--root", str(repo), "--json"]) != 0
    output = capsys.readouterr().out
    assert "fixture-bearer-only" not in output
    assert json.loads(output)["verdict"] == "BLOCK"
    assert "PRIVATE_MCP_CONFIG" in output
    subprocess.run([*git, "read-tree", "--empty"], check=True)
    setup(repo, capsys, "--remove")
    for target in (path, recipe, report):
        subprocess.run([*git, "check-ignore", "-q", target], check=True)


def test_wire_worker_snapshot_keeps_private_state_out_and_blocks_tracked(repo):
    from factoryline.deep_audit_io import inventory_candidate
    from factoryline.ops_telemetry import install_governor_ignore
    from factoryline.redteam_bridge import wire

    (repo / ".factory").mkdir()
    install_governor_ignore(repo)
    (repo / "main.js").write_text("const value = 1;")
    wire(repo, key="local-fixture-only")
    path = ".factory/mcp.json"
    recipe = ".factory/red-team-recipe.md"
    snapshot = repo.parent / "worker"
    snapshot.mkdir()
    result = inventory_candidate(repo, snapshot=snapshot)
    assert not (snapshot / path).exists()
    assert not (snapshot / recipe).exists()
    assert (snapshot / "main.js").is_file()
    assert path not in result["ignored_paths"]
    assert recipe not in result["ignored_paths"]
    assert ".factory/.gitignore" not in result["ignored_paths"]
    assert result["gaps"] == []
    subprocess.run(["git", "add", "-f", "--", path], cwd=repo, check=True)
    blocked = inventory_candidate(repo)
    assert any(
        g["path"] == path and g["code"] == "E_RESERVED_SOURCE" for g in blocked["gaps"]
    )


def test_wire_keeps_worktree_clean_for_team_check(repo):
    import time
    from factoryline import LEGACY_PRIVATE_MCP_RULES, PRIVATE_MCP_RULES
    from factoryline.redteam_bridge import wire
    from factoryline.repo_coordination import _check_snapshot

    git = ["git", "-C", str(repo)]
    for key, val in (("user.name", "Test"), ("user.email", "test@example.invalid")):
        subprocess.run([*git, "config", key, val], check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run([*git, "add", "app.py"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "base"], check=True)
    base = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    subprocess.run([*git, "commit", "-qam", "change"], check=True)

    # Fresh redteam wire in a repo without .factory/ in top-level .gitignore.
    wire(repo, key="local-fixture-only")
    assert subprocess.check_output([*git, "status", "--porcelain"]) == b""
    snap = _check_snapshot(repo, time.monotonic() + 10, base, False)
    assert snap["paths"] == ["app.py"]

    # Legacy 0.56.8 workspace whose .factory/.gitignore predates red-team-recipe.md.
    ignore = repo / ".factory/.gitignore"
    ignore.write_bytes(b"/.gitignore\n" + LEGACY_PRIVATE_MCP_RULES)
    snap_legacy = _check_snapshot(repo, time.monotonic() + 10, base, False)
    assert snap_legacy["paths"] == ["app.py"]

    # Re-wiring upgrades .factory/.gitignore cleanly without duplicate rules.
    wire(repo, key="local-fixture-only")
    assert ignore.read_bytes() == b"/.gitignore\n" + PRIVATE_MCP_RULES
    assert subprocess.check_output([*git, "status", "--porcelain"]) == b""

    # Tracked edits to .factory/red-team-recipe.md are never exempted.
    subprocess.run([*git, "add", "-f", ".factory/red-team-recipe.md"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "track recipe"], check=True)
    (repo / ".factory/red-team-recipe.md").write_text("edited\n", encoding="utf-8")
    with pytest.raises(ValueError, match="clean worktree"):
        _check_snapshot(repo, time.monotonic() + 10, base, False)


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


def test_claude_setup_matches_live_without_post_edit_proof_storm(repo, capsys):
    setup(repo, capsys, "--editor", "claude")
    installed = json.loads((repo / CLAUDE).read_bytes())["hooks"]
    plugin = (
        Path(__file__).resolve().parents[1]
        / "plugins/code-factory-live/hooks/hooks.json"
    )
    assert installed == json.loads(plugin.read_bytes())["hooks"]
    assert installed["PreToolUse"][0]["hooks"][0]["onFailure"] == "block"
    assert installed["Stop"][0]["hooks"][0]["command"].endswith("stop-gate --strict")
    assert main(["first-proof", "--print-hooks", "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)["claude_code"]["config"]["hooks"]
    post_edit = printed["PostToolUse"].pop()
    assert post_edit["hooks"][0]["command"] == "factory first-proof --since HEAD"
    assert printed == installed


def test_strict_stop_install_repairs_synchronous_gate_and_never_downgrades(
    repo, capsys
):
    path = repo / CLAUDE
    path.parent.mkdir()
    custom = {"type": "command", "command": "echo local", "async": True}
    stale = dict(custom, command="factory agent stop-gate", asyncRewake=True, timeout=0)
    path.write_text(json.dumps({"hooks": {"Stop": [{"hooks": [custom, stale]}]}}))
    for flags in (["--strict"], [], ["--strict"]):
        assert (
            main(["agent", "stop-gate", "--install", "--root", str(repo), *flags]) == 0
        )
        result = json.loads(capsys.readouterr().out)
        assert "--strict" in result["command"]
        assert json.loads(path.read_bytes())["hooks"]["Stop"] == [
            {
                "hooks": [
                    custom,
                    {"type": "command", "command": result["command"], "timeout": 30},
                ]
            }
        ]


@pytest.mark.parametrize(
    "raw", ['{"hooks":{},"hooks":{}}', '{"hooks":{"Stop":[],"Stop":[]}}']
)
def test_claude_install_refuses_ambiguous_settings_without_rewriting(repo, raw):
    from factoryline.ide_playbook import _stop_gate_plan

    path = repo / CLAUDE
    path.parent.mkdir()
    path.write_bytes(raw.encode())
    with pytest.raises(ValueError, match="Duplicate keys"):
        _stop_gate_plan(repo, strict=True)
    assert path.read_bytes() == raw.encode()
