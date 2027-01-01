"""Tests for scripts/install-pre-commit-hook.sh, the one-command hook installer."""

from __future__ import annotations

import os
import subprocess
import shutil
from pathlib import Path

import pytest

SHELL = shutil.which("sh") or str(Path(shutil.which("git")).parents[1] / "bin/sh.exe")
ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "install-pre-commit-hook.sh"


@pytest.fixture(autouse=True)
def _hooks_enabled(monkeypatch):
    """Some sandboxes disable git hooks globally; these tests need them on."""
    monkeypatch.delenv("GIT_CONFIG_PARAMETERS", raising=False)
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "a@b.c"], check=True
    )
    subprocess.run(["git", "-C", str(root), "config", "user.name", "t"], check=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "core.hooksPath", ".git/hooks"], check=True
    )
    (root / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-qm", "init"], check=True)
    return root


def _installer(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [SHELL, str(INSTALLER), *args],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )


def _hook(root: Path) -> Path:
    return root / ".git" / "hooks" / "pre-commit"


def test_install_writes_an_executable_hook(tmp_path):
    root = _repo(tmp_path)
    done = _installer(root)
    assert done.returncode == 0
    assert "installed" in done.stdout
    hook = _hook(root)
    assert hook.is_file()
    assert os.access(hook, os.X_OK)
    assert "code-factory pre-commit hook v1" in hook.read_text(encoding="utf-8")
    assert "installed" in _installer(root, "--status").stdout


def test_install_refuses_to_clobber_a_foreign_hook(tmp_path):
    root = _repo(tmp_path)
    hook = _hook(root)
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    done = _installer(root)
    assert done.returncode == 2
    assert hook.read_text(encoding="utf-8") == "#!/bin/sh\necho mine\n"

    forced = _installer(root, "--force")
    assert forced.returncode == 0
    assert (root / ".git" / "hooks" / "pre-commit.pre-code-factory").is_file()
    assert "pre-commit.pre-code-factory" in hook.read_text(encoding="utf-8")


def test_uninstall_restores_the_previous_hook(tmp_path):
    root = _repo(tmp_path)
    hook = _hook(root)
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    _installer(root, "--force")

    done = _installer(root, "--uninstall")
    assert done.returncode == 0
    assert hook.read_text(encoding="utf-8") == "#!/bin/sh\necho mine\n"


def test_installer_refuses_outside_a_git_repository(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    done = subprocess.run(
        [SHELL, str(INSTALLER)], cwd=plain, capture_output=True, text=True, check=False
    )
    assert done.returncode == 2
    assert "not a git repository" in done.stderr


def _fake_factory(tmp_path: Path, body: str) -> Path:
    binary = tmp_path / "bin"
    binary.mkdir(exist_ok=True)
    path = binary / "factory"
    path.write_bytes(("#!/bin/sh\n" + body).encode())
    path.chmod(0o755)
    return binary


def _run_hook(root: Path, path_prefix: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PATH": path_prefix, "HOME": str(root)}
    if os.name == "nt":
        env["PATH"] += ";" + str(Path(SHELL).parents[1] / "usr/bin")
    return subprocess.run(
        [SHELL, str(_hook(root))], capture_output=True, text=True, env=env, check=False
    )


PASS_JSON = (
    '{"verdict": "PASS", "elapsed_ms": 1625, "lanes": [{"lane": "scan", '
    '"file_policy": {"total": 2}, "review_index": {"total": 0, "items": []}}]}'
)
BLOCK_JSON = (
    '{"verdict": "BLOCK", "elapsed_ms": 1700, "lanes": [{"lane": "scan", '
    '"file_policy": {"total": 3}, "review_index": {"total": 1, "items": '
    '[["sha", "CRITICAL", "static", "unknown", "SECURITY_HARDCODED_SECRET", false]]}}]}'
)
BROKEN_JSON = '{"verdict": "BLOCK", "actions": ["Check the Git root."], "lanes": []}'


def test_hook_prints_one_line_and_allows_a_clean_commit(tmp_path):
    root = _repo(tmp_path)
    _installer(root)
    binary = _fake_factory(tmp_path, f"echo '{PASS_JSON}'\nexit 0\n")
    done = _run_hook(root, f"{binary}{os.pathsep}{os.environ['PATH']}")
    assert done.returncode == 0
    assert done.stdout.strip() == (
        "code-factory: checked 2 staged file(s), no findings (1625 ms)"
    )


def test_hook_blocks_on_a_blocking_finding(tmp_path):
    root = _repo(tmp_path)
    _installer(root)
    binary = _fake_factory(tmp_path, f"echo '{BLOCK_JSON}'\nexit 2\n")
    done = _run_hook(root, f"{binary}{os.pathsep}{os.environ['PATH']}")
    assert done.returncode == 1
    assert "1 finding(s) in 3 staged file(s)" in done.stdout
    assert "SECURITY_HARDCODED_SECRET" in done.stdout
    assert "commit blocked" in done.stdout


def test_hook_allows_the_commit_when_it_cannot_check(tmp_path):
    root = _repo(tmp_path)
    _installer(root)
    binary = _fake_factory(tmp_path, f"echo '{BROKEN_JSON}'\nexit 2\n")
    done = _run_hook(root, f"{binary}{os.pathsep}{os.environ['PATH']}")
    assert done.returncode == 0
    assert "could not check staged files" in done.stdout
    assert "commit allowed" in done.stdout


def test_hook_allows_the_commit_without_factory_installed(tmp_path):
    root = _repo(tmp_path)
    _installer(root)
    done = _run_hook(root, "/usr/bin:/bin")
    assert done.returncode == 0
    assert "factory is not on PATH" in done.stdout


def test_installer_subdirectory_and_backup_collision(tmp_path):
    root = _repo(tmp_path)
    child = root / "nested"
    child.mkdir()
    hook = _hook(root)
    backup = hook.with_name("pre-commit.pre-code-factory")
    hook.write_text("mine")
    backup.write_text("previous")
    assert _installer(child, "--force").returncode == 2
    assert hook.read_text() == "mine"
    assert backup.read_text() == "previous"
    backup.unlink()
    assert _installer(child, "--force").returncode == 0
    assert backup.read_text() == "mine"
    assert _installer(child, "--uninstall").returncode == 0
    assert hook.read_text() == "mine"
