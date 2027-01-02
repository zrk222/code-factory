"""Plan every repository change before creating any file, including the Git hook."""

import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager, nullcontext
from pathlib import Path

from . import LEGACY_PRIVATE_MCP_RULES, PRIVATE_MCP_RULES
from .factory_core.contracts import _plain_check
from .update_notifier import detect_author_provenance as detect_author_provenance
from .repo_coordination import (
    git_environment_without_overrides,
    is_workspace_link,
    workspace_path_without_links,
)

_STATE = ".factory/setup-state.json"
_SEAL = ".git/code-factory-setup.sha256"
_IGNORE = ".factory/.gitignore"
_OLD_IGNORE = b"/setup-state.json\n/.gitignore\n"
_LEGACY_PROTECTED_IGNORE = _OLD_IGNORE + LEGACY_PRIVATE_MCP_RULES
_RECIPE_PROTECTED_IGNORE = _OLD_IGNORE + PRIVATE_MCP_RULES.removesuffix(b"/redteam/\n")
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
            and expected
            in {
                _digest(_OLD_IGNORE),
                _digest(_LEGACY_PROTECTED_IGNORE),
                _digest(_RECIPE_PROTECTED_IGNORE),
            }
            and content == _PROTECTED_IGNORE
        ):
            # A legacy setup can acquire the private wire rules during wire.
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
        files[_IGNORE] = {
            _digest(_OLD_IGNORE): _OLD_IGNORE,
            _digest(_LEGACY_PROTECTED_IGNORE): _LEGACY_PROTECTED_IGNORE,
            _digest(_RECIPE_PROTECTED_IGNORE): _RECIPE_PROTECTED_IGNORE,
        }.get(owned[_IGNORE], _PROTECTED_IGNORE)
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
    with _setup_lock(root, dry_run):
        return _apply_locked(root, files, remove, dry_run)


@contextmanager
def _setup_lock(root, dry_run):
    lock = _path(root, ".git/code-factory-setup.lock")
    try:
        handle = nullcontext() if dry_run else lock.open("xb")
    except FileExistsError as exc:
        raise ValueError(
            f"Setup lock exists. Check for another setup before removing {lock}."
        ) from exc
    with handle:
        try:
            yield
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


_DOCTOR_HOOKS = {
    "pre-commit": "--strict",
    "pre-push": "--strict --probe-scan",
    "post-checkout": "--no-cache",
    "post-merge": "--no-cache",
}
_HOOK_START = "# >>> code-factory-doctor-managed >>>"
_HOOK_END = "# <<< code-factory-doctor-managed <<<"
_SHEBANG = b"#!/bin/sh\n"


def _doctor_hook_directory(root):
    root = Path(root).absolute()
    if any(is_workspace_link(path) for path in (root, *root.parents)):
        raise ValueError("Linked checkout path")
    if not _path(root, ".git").is_dir():
        raise ValueError("Use a primary checkout for Doctor hooks")
    if Path(git_output(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise ValueError("Use the repository root for Doctor hooks")
    hooks = Path(git_output(root, "rev-parse", "--git-path", "hooks"))
    if hooks.is_absolute():
        hooks = hooks.relative_to(root)
    if hooks == Path(".") or hooks == Path(".git"):
        raise ValueError("Unsafe Git hook directory")
    return root, _path(root, hooks)


def _doctor_command(name, py_exe, auto_repair):
    exe = Path(py_exe or sys.executable)
    if not exe.is_absolute() or any(ch in str(exe) for ch in "\r\n\0"):
        raise ValueError("Use an absolute Python executable path")
    flag = "--auto-repair" if auto_repair else "--no-auto-repair"
    flags = f"{_DOCTOR_HOOKS[name]} --managed-hook {flag}"
    return f"{shlex.quote(exe.as_posix())} -I -m factoryline.cli doctor {flags}"


def _doctor_block(name, command, mode):
    # Preserve the original mode and distinguish a generated script from a user shebang.
    # Git sends ref updates on stdin. Leave that stream untouched for user hooks.
    body = f"# original-mode: {mode:o}\n{command} </dev/null || exit $?\n".encode()
    digest = _digest(name.encode() + body)
    return (
        f"{_HOOK_START}\n# sha256: {digest}\n".encode()
        + body
        + f"{_HOOK_END}\n".encode()
    )


def _doctor_split(name, data):
    head, sep, tail = data.partition(b"\n")
    if not sep or not re.fullmatch(
        rb"#!(?:/bin/|/usr/bin/|/usr/bin/env )(?:sh|bash|dash)", head
    ):
        raise ValueError(f"Expected a shell hook: {name}")
    header = head + sep
    if b"code-factory-doctor-managed" not in data:
        return header, tail, None, None
    block, end, user = tail.partition((_HOOK_END + "\n").encode())
    block += end
    if (
        not block.startswith((_HOOK_START + "\n").encode())
        or not end
        or b"code-factory-doctor-managed" in user
    ):
        raise ValueError(f"Corrupt Doctor markers: {name}")
    lines = block.splitlines()
    if len(lines) != 5 or not re.fullmatch(rb"# original-mode: [0-7]{1,3}", lines[2]):
        raise ValueError(f"Corrupt Doctor block: {name}")
    mode = int(lines[2].split()[-1], 8)
    command = lines[3].decode().removesuffix(" </dev/null || exit $?")
    if block != _doctor_block(name, command, mode) or (not mode and header != _SHEBANG):
        raise ValueError(f"Changed Doctor block: {name}")
    return header, user, block, mode


def _doctor_plan(name, data, mode, operation, command):
    if data is not None and not data:
        raise ValueError(f"Empty hook: {name}")
    header, user, block, original = _doctor_split(name, data or _SHEBANG)
    if (
        block is not None
        and os.name != "nt"
        and mode != ((original or 0o644) | stat.S_IXUSR)
    ):
        raise ValueError(f"Changed Doctor hook permissions: {name}")
    if operation == "uninstall":
        return _uninstall_block(header, user, block, original, data, mode)
    if block is not None:
        expected = _doctor_block(name, command, original)
        if expected != block:
            raise ValueError("Doctor hook command mismatch")
        return "current", data, mode
    if operation == "verify":
        raise ValueError(f"Missing Doctor hook: {name}")
    if data is not None and (not mode or (os.name != "nt" and not mode & stat.S_IXUSR)):
        raise ValueError(f"Refusing to activate a disabled hook: {name}")
    content = header + _doctor_block(name, command, mode) + user
    return "installed", content, (mode or 0o644) | stat.S_IXUSR


def _doctor_write(root, path, before, after):
    name = path.relative_to(root)
    if _read(root, name) != before:
        raise ValueError(f"Hook changed during setup: {name}")
    data, mode = after
    if data is None:
        path.unlink()
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            temporary.chmod(mode)
            if before is None and os.name == "nt":
                temporary.rename(path)
            elif before is None:
                os.link(temporary, path)
            else:
                temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _doctor_apply(root, plans):
    pending = [(path, old, new) for path, (old, new) in plans.items() if old != new]
    directories = _directories(root, [path.relative_to(root) for path, _, _ in pending])
    made, done = [], []
    try:
        for name in directories:
            _path(root, name).mkdir()
            made.append(name)
        for path, old, new in pending:
            _doctor_write(root, path, old[0], new)
            done.append((path, old, new))
    except (OSError, ValueError):
        for path, old, new in reversed(done):
            _doctor_write(root, path, new[0], old)
        _prune(root, made)
        raise


def _doctor_hooks(root, hook_names, operation, py_exe=None, auto_repair=False):
    root, directory = _doctor_hook_directory(root)
    with _setup_lock(root, operation == "verify"):
        return _doctor_hook_plan(
            root, directory, hook_names, operation, py_exe, auto_repair
        )


def _doctor_hook_plan(root, directory, hook_names, operation, py_exe, auto_repair):
    names = tuple(hook_names)
    unique = set(names)
    if not names or len(unique) != len(names) or not unique <= _DOCTOR_HOOKS.keys():
        raise ValueError("Invalid Doctor hook names")
    if type(auto_repair) is not bool:
        raise ValueError("Expected boolean auto_repair")
    statuses, plans = {}, {}
    for name in names:
        path = directory / name
        data = _read(root, path.relative_to(root))
        mode = stat.S_IMODE(path.lstat().st_mode) if data is not None else 0
        if mode & 0o7000:
            raise ValueError(f"Unsafe hook mode: {name}")
        command = None
        if operation != "uninstall":
            command = _doctor_command(name, py_exe, auto_repair)
        plan = _doctor_plan(name, data, mode, operation, command)
        statuses[name], content, permissions = plan
        plans[path] = (data, mode), (content, permissions)
    _doctor_apply(root, plans)
    return statuses


def install_doctor_git_hooks(
    root, *, hook_names=tuple(_DOCTOR_HOOKS), py_exe=None, auto_repair=True
):
    """Install managed Doctor blocks before existing shell hook commands."""
    return _doctor_hooks(root, hook_names, "install", py_exe, auto_repair)


def verify_doctor_git_hooks(
    root, *, hook_names=tuple(_DOCTOR_HOOKS), py_exe=None, auto_repair=True
):
    """Check every requested Doctor block against the expected command."""
    return _doctor_hooks(root, hook_names, "verify", py_exe, auto_repair)


def uninstall_doctor_git_hooks(root, *, hook_names=tuple(_DOCTOR_HOOKS)):
    """Remove intact Doctor blocks and restore the original hook permissions."""
    return _doctor_hooks(root, hook_names, "uninstall")


def _uninstall_block(header, user, block, original, data, mode):
    if block is None:
        return "absent", data, mode
    if not original and not user:
        return "removed", None, 0
    return "stripped_block", header + user, original or mode


def doctor_hook_result(outcome, *, quiet=False):
    """Report managed Git hook failures and allow an absent optional runner."""
    code, report = outcome["exit_code"], outcome["report"]
    if not code:
        return 0
    problems = [c for c in report["checks"] if c["status"] not in ("ok", "info")]
    states = {(r["probe_id"], r["status"]) for r in problems}
    if code == 1 and states == {("runner_and_lanes", "warn")}:
        if not quiet:
            print("Doctor: optional test runner unavailable.", file=sys.stderr)
        return 0
    state = report["overall_status"]
    if not quiet:
        print(
            f"Doctor {state}. Run factory doctor --strict for details.", file=sys.stderr
        )
    return code


# Validate the arguments of repair commands requested through a host hook.
_P0_ARG = re.compile(
    r"""(?:"([\\\w .:/=+_-]+)"|'([\\\w .:/=+_-]+)'|([\\\w.:/=+_-]+))(?=\s|$)"""
)


def _p0_args(command):
    args = []
    while command:
        match = _P0_ARG.match(command)
        if not match:
            return []
        args.append(next(word for word in match.groups() if word is not None))
        command = command[match.end() :].lstrip()
    return args


def _scan_repair_args(args):
    """Normalize flag spellings only for validation. Live keeps the original scope."""
    for arg in args:
        if arg.startswith(("--root=", "--time-budget=")):
            yield from arg.split("=", 1)
        else:
            yield arg


def _p0_batch_args(args, cwd, root):
    if [word.lower() for word in args[:2]] == ["factory", "check"]:
        plain = _plain_check(["check", *args[2:]])
        if plain is None:
            return False
        return (
            (cwd / plain[2]).resolve() == root if plain[1] == "--root" else cwd == root
        )
    return _p0_other_args(args, cwd, root)


def _p0_other_args(args, cwd, root):
    switches = "--json --staged --strict --strict-release --deep --full --changed --quick --verify-workers".split()
    scan = [word.lower() for word in args[:2]] == ["factory", "scan"]
    if scan:
        switches.extend(("--static-only", "--worktree"))
    valued = "--root --contract --observations --time-budget --since".split()
    words = _scan_repair_args(args[2:]) if scan else iter(args[2:])
    selections = []
    for word in words:
        if word in valued:
            value = next(words, "")
            if not value or value.startswith("-"):
                return False
            if word == "--root":
                selections.append((cwd / value).resolve())
            if word == "--time-budget" and not re.fullmatch(r"[1-9][0-9]{0,3}", value):
                return False
            if word in {"--contract", "--observations"} and not (
                cwd / value
            ).resolve().is_relative_to(cwd / ".factory"):
                return False
        elif word.startswith("-") and word not in switches:
            return False
        elif scan and not word.startswith("-"):
            selections.append((cwd / word).resolve())
    return selections == [root] if selections else not scan or cwd == root


def _test_arg_ok(arg, cwd):
    if arg.startswith("-"):
        return arg in {"-q", "-v", "-vv", "-x", "--maxfail=1"}
    return (cwd / arg.split("::")[0]).resolve().is_relative_to(cwd)
