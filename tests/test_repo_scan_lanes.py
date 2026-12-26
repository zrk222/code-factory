import json
from hashlib import sha256
from pathlib import Path
import subprocess

from factoryline.cli import main


def test_changed_scan_matches_full_and_reuses_bound_sources(
    tmp_path, capsys, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("FACTORY_SCAN_CACHE_DIR", str(tmp_path / "cache"))

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    def scan(*flags):
        code = main(["scan", "--root", str(repo), "--json", *flags])
        return code, json.loads(capsys.readouterr().out)

    git("init", "-b", "main")
    for name in ("one.py", "two.py"):
        (repo / name).write_text("value = 42\n")
    config = repo / "pytest.ini"
    config.write_text("[pytest]\npython_files = test_*.py\n")
    git("add", ".")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "base",
    )
    assert scan()[1]["scope"] == "full"
    (repo / "one.py").write_text("SECRET_KEY = 'unreviewed-production-key'\n")
    full = scan("--full")[1]
    code, changed = scan()
    assert code == 2 and changed["scope"] == "changed"
    assert changed["changed_paths"] == ["one.py"]
    assert changed["assessment"]["files_discovered"] == 1
    assert [row["path"] for row in changed["file_policy"]["files"]] == ["one.py"]
    assert changed["supporting_inputs"] == {
        "pytest.ini": sha256(config.read_bytes()).hexdigest()
    }
    assert all(row["path"] == "one.py" for row in changed["fast_checks"]["findings"])
    assert (
        changed["static_security"]["oracle_context"]["static_pytest_collection"]["path"]
        == "pytest.ini"
    )
    findings = changed["static_security"]["findings"]
    assert findings and findings == full["static_security"]["findings"]
    again = scan()[1]
    assert again["static_security"]["findings"] == findings
    assert again["timing"]["python_files_reused"] == 1
    (repo / "pytest.ini").write_text("[pytest]\npython_files = custom_*.py\n")
    git("add", "pytest.ini")
    assert scan()[1]["timing"]["python_files_reused"] == 0
    assert scan("--strict")[1]["deep_audit"] is not None


def test_changed_inventory_measures_branch_index_and_untracked_bytes(tmp_path):
    from factoryline.repo_scan_lanes import scan_gate
    from factoryline.cli_scan_scope import (
        capture_changed_sources,
        changed_scan_paths,
    )

    repo = tmp_path / "work"
    repo.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    def commit(message):
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            message,
        )

    git("init", "-b", "main")
    for name in ("old.py", "modified.py", "index.py"):
        (repo / name).write_text("a = 1\n")
    git("add", ".")
    commit("base")
    git("checkout", "-b", "feature")
    (repo / "branch.py").write_text("b = 2\n")
    git("add", "branch.py")
    commit("branch")
    (repo / "index.py").write_text("a = 2\n")
    git("add", "index.py")
    (repo / "index.py").write_text("a = 1\n")
    (repo / "modified.py").write_text("a = 3\n")
    (repo / "old.py").unlink()
    (repo / "new.py").write_text("n = 1\n")
    (repo / ".factory").mkdir()
    (repo / ".factory" / "setup-state.json").write_text("{}")
    base, paths, divergent = changed_scan_paths(repo)
    assert paths == ["branch.py", "index.py", "modified.py", "new.py", "old.py"]
    assert divergent == ["index.py"]
    target = tmp_path / "capture"
    scope, _ = capture_changed_sources(repo, base, paths, divergent, target)
    assert scope["unavailable_paths"] == ["old.py"]
    assert scope["divergent_index_paths"] == ["index.py"]
    assert (target / "index.py").read_bytes() == (repo / "index.py").read_bytes()
    assert scan_gate(scope)["decision"] == "BLOCKED"
    assert scan_gate({**scope, "unavailable_paths": []})["decision"] == "BLOCKED"
    assert scan_gate({**scope, "divergent_index_paths": []})["decision"] == "BLOCKED"


def test_known_remote_default_without_common_ancestor_falls_back_to_full(tmp_path):
    from factoryline.cli_scan_scope import changed_scan_paths

    def git(*args):
        return subprocess.run(
            [
                "git",
                "-C",
                str(tmp_path),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                *args,
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "-b", "main")
    git("commit", "--allow-empty", "-m", "local")
    unrelated = git("commit-tree", "HEAD^{tree}", "-m", "unrelated remote history")
    git("update-ref", "refs/remotes/origin/trunk", unrelated)
    git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
    (tmp_path / "changed.py").write_text("x = 1")
    assert changed_scan_paths(tmp_path) == (None, [], [])


def test_changed_config_hashes_only_the_captured_read(tmp_path, monkeypatch):
    from factoryline import cli_scan_scope as scope

    root, target = tmp_path / "repo", tmp_path / "captured"
    root.mkdir()
    config = root / "pytest.ini"
    config.write_bytes(b"[pytest]\n")
    read_source = scope._source_bytes
    reads = []

    def read_once(path, name):
        reads.append(name)
        snapshot = read_source(path, name)
        config.write_bytes(b"[pytest]\npython_files = other*.py\n")
        return snapshot

    monkeypatch.setattr(scope, "_source_bytes", read_once)
    result, identity = scope.capture_changed_sources(
        root, None, ["pytest.ini"], [], target
    )
    expected = {"pytest.ini": sha256((target / "pytest.ini").read_bytes()).hexdigest()}
    assert reads == ["pytest.ini"]
    assert result["source_hashes"] == expected and result["supporting_inputs"] == {}
    assert identity == f"changed:{root}:{scope._sha(expected)}"
