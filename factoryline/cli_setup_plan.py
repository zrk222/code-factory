"""Plan every repository change before creating any file, including the Git hook."""

import hashlib
import json
import os
import stat
import subprocess
from contextlib import nullcontext
from pathlib import Path

from . import PRIVATE_MCP_RULES
from .repo_coordination import (
    git_environment_without_overrides,
    workspace_path_without_links,
)

_STATE = ".factory/setup-state.json"
_SEAL = ".git/code-factory-setup.sha256"
_IGNORE = ".factory/.gitignore"
_OLD_IGNORE = b"/setup-state.json\n/.gitignore\n"
_PROTECTED_IGNORE = _OLD_IGNORE + PRIVATE_MCP_RULES
_SCHEMA = "factory.setup.v1"


def extra_check_blocks(args, row, scan, actions):
    """Evaluate explicit hook policy against the same captured index as check."""
    blocked = False
    if getattr(args, "reject_hollow", False):
        for finding in scan["static_security"].get("findings", []):
            if finding.get("code") == "QUALITY_HOLLOW_TEST":
                symbol = finding.get("facts", {}).get("symbol", "?")
                actions.append(
                    f"Hollow test {ascii(symbol)} in {ascii(finding['path'])}:{finding['line']}. "
                    "Assert the expected behavior before committing."
                )
                blocked = True
    if getattr(args, "require_complete", False) and row["full_scan_state"] != "PASS":
        actions.append(
            "The full scan must pass. Review missing lanes with factory scan . --deep --explain."
        )
        blocked = True
    return blocked


def git_output(root, *args):
    """Read Git output in this repository without inherited Git path overrides."""
    result = subprocess.run(
        ["git", *args],
        cwd=root,
        capture_output=True,
        timeout=8,
        env=git_environment_without_overrides(),
    )
    if result.returncode:
        raise ValueError("Run setup at the root of an existing Git repository.")
    return result.stdout.decode("utf-8").rstrip("\r\n")


def _path(root, name):
    if Path(name).is_absolute() or ".." in Path(name).parts:
        raise ValueError(f"Outside repository: {name}")
    return workspace_path_without_links(root, Path(name), missing=True)


def _read(root, name):
    path = _path(root, name)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size > 128_000 or info.st_nlink != 1:
        raise ValueError(f"Unsafe or existing file: {name}")
    return path.read_bytes()


def _digest(content):
    return hashlib.sha256(content).hexdigest()


def _owned(root):
    # A checked-in manifest alone cannot authorize removal of any local file.
    stamp, data = _read(root, _SEAL), _read(root, _STATE)
    if stamp is None and data is None:
        return {}, [], {}
    if data is None or stamp != _digest(data).encode():
        raise ValueError(
            f"Unverified setup state. Preserve {_STATE} and inspect it first."
        )
    state = json.loads(data)
    if not isinstance(state, dict) or state.get("schema") != _SCHEMA:
        raise ValueError("Unknown setup record")
    for name, expected in state["files"].items():
        content = _read(root, name)
        if (
            name == _IGNORE
            and expected == _digest(_OLD_IGNORE)
            and content == _PROTECTED_IGNORE
        ):
            # A legacy setup can acquire exactly the two private rules during wire.
            state["files"][name] = _digest(content)
            continue
        if content is not None and _digest(content) != expected:
            raise ValueError(f"Edited since setup. Preserve or move {name} first.")
    return state["files"], state["directories"], {_STATE: data, _SEAL: stamp}


def _write(root, name, data):
    target = _path(root, name)
    mode = 0o755 if target.name == "pre-commit" else 0o644
    with target.open("xb") as handle:
        try:
            handle.write(data)
            handle.flush()
            if mode == 0o755:
                target.chmod(mode)
        except OSError:
            handle.close()
            target.unlink()
            raise


def _directories(root, files):
    parents = {p for name in files for p in Path(name).parents if p != Path(".")}
    return sorted(
        (p.as_posix() for p in parents if not _path(root, p).exists()),
        key=lambda name: (len(Path(name).parts), name),
    )


def _rollback(root, done, remove):
    for name, content in reversed(done.items()):
        if remove:
            _write(root, name, content)
        elif _read(root, name) == content:
            _path(root, name).unlink()


def _mutate(root, changes, directories, remove):
    # Use exclusive creates. A file arriving after the preflight is a conflict.
    made, done = [], {}
    try:
        if not remove:
            for name in directories:
                path = _path(root, name)
                path.mkdir()
                made.append(name)
        for name, content in changes.items():
            if remove:
                if _read(root, name) != content:
                    raise ValueError(f"File changed during removal: {name}")
                _path(root, name).unlink()
            else:
                _write(root, name, content)
            done[name] = content
    except (OSError, ValueError):
        _rollback(root, done, remove)
        _prune(root, made)
        raise
    if remove:
        _prune(root, directories)


def _prune(root, directories):
    for name in reversed(directories):
        try:
            _path(root, name).rmdir()
        except OSError:
            continue  # Keep nonempty directories and any later user files.


def _install(root, files, owned, directories):
    if not owned and not _path(root, _IGNORE).exists():
        files[_IGNORE] = _PROTECTED_IGNORE
    elif _IGNORE in owned:
        files[_IGNORE] = (
            _OLD_IGNORE if owned[_IGNORE] == _digest(_OLD_IGNORE) else _PROTECTED_IGNORE
        )
    hashes = {name: _digest(content) for name, content in files.items()}
    if owned and owned != hashes:
        raise ValueError(
            "Setup options or templates changed. Run factory setup --remove first."
        )
    pending = {}
    for name, content in files.items():
        existing = _read(root, name)
        if existing is None:
            pending[name] = content
        elif name not in owned or content != existing:
            raise ValueError(f"Existing file. Refusing to overwrite {name}.")
        elif Path(name).name == "pre-commit" and not os.access(root / name, os.X_OK):
            raise ValueError(f"Hook is not executable: {name}")
    if not owned:
        directories = _directories(root, [*files, _STATE])
        record = dict(schema=_SCHEMA, files=hashes, directories=directories)
        data = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
        pending[_STATE], pending[_SEAL] = data, _digest(data).encode()
    else:
        directories = _directories(root, pending)
    return pending, directories


def _removals(root, owned, records):
    if not owned:
        return {}
    result = {}
    for name in owned:
        if name == _IGNORE and _path(root, ".factory/mcp.json").exists():
            continue
        data = _read(root, name)
        if data is not None:
            if _digest(data) != owned[name]:
                raise ValueError(f"Edited since setup: {name}")
            result[name] = data
    result.update(records)
    return result


def _entry(name, changed, remove, dry_run):
    action = "unchanged"
    if changed:
        if dry_run:
            action = "would-remove" if remove else "would-write"
        else:
            action = "removed" if remove else "written"
    row = dict(path=name, action=action)
    if name.endswith("-mcp.json") and not remove:
        row["note"] = "Import this file in the editor's MCP settings."
    return row


def apply_setup(root, files, *, remove, dry_run):
    """Validate repository ownership and apply or preview the setup file plan."""
    if Path(git_output(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise ValueError("Use the repository root for setup.")
    if not _path(root, ".git").is_dir():
        raise ValueError(
            "Run setup from a primary checkout. Linked worktrees share Git hooks."
        )
    lock = _path(root, ".git/code-factory-setup.lock")
    try:
        handle = nullcontext() if dry_run else lock.open("xb")
    except FileExistsError as exc:
        raise ValueError(
            f"Setup lock exists. Check for another setup before removing {lock}."
        ) from exc
    with handle:
        try:
            return _apply_locked(root, files, remove, dry_run)
        finally:
            if not dry_run:
                handle.close()
                lock.unlink()


def _apply_locked(root, files, remove, dry_run):
    owned, directories, records = _owned(root)
    if remove:
        pending = _removals(root, owned, records)
    else:
        pending, directories = _install(root, files, owned, directories)
    entries = [
        _entry(name, name in pending, remove, dry_run)
        for name in sorted(owned if remove else files)
        if name != _IGNORE
    ]
    if pending and not dry_run:
        _mutate(root, pending, directories, remove)
    counts = {
        k: sum(row["action"] == k for row in entries)
        for k in ("written", "unchanged", "removed")
    }
    return dict(schema=_SCHEMA, dry_run=dry_run, artifacts=entries, **counts)
