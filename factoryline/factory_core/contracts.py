"""Source-free, read-only contracts for the local audit daemon."""

from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import time


def audit_scope(app=None) -> tuple[str, str]:
    """Derive the same local channel for the daemon and standalone tools."""
    if app is None:
        app = os.environ.get("FACTORY_LIVE_APP", "")
    if app and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}", app):
        raise ValueError("Invalid live application")
    thread = os.environ.get("T3CODE_THREAD_ID", "")
    if not (thread or app):
        return "", ""
    identity = sha256(json.dumps([app, thread]).encode()).hexdigest()
    label = " · ".join(
        filter(None, (app or "Workspace", "T3 " + identity[:8] if thread else ""))
    )
    return "-" + identity[:24], label


def _unique_fields(pairs):
    row = dict(pairs)
    if len(pairs) != len(row):
        raise ValueError("Duplicate telemetry field")
    return row


def hook_object(text):
    """Read exactly one JSON object without ambiguous keys or nonfinite numbers."""
    import math

    def number(token):
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("Nonfinite hook data")
        return value

    row = json.loads(
        text,
        object_pairs_hook=_unique_fields,
        parse_constant=number,
        parse_float=number,
    )
    if not isinstance(row, dict):
        raise ValueError("Expected a hook object")
    return row


def _valid_digest(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{64}", value))


def _safe_relative(value):
    path = Path(value)
    return not path.anchor and ".." not in path.parts


_AUTO_ACTIONS = {
    "WARN": "Review coverage and findings with factory check --staged.",
    "BLOCK": "Fix the staged change and stage the repair to recheck it.",
    "INCOMPLETE": "Coverage is incomplete. Review the affected files and rerun the check.",
    "STALE": "Refresh this workspace with factoryd --once.",
    "ERROR": "Check the repository and restart factoryd.",
}
_ASSEMBLY_STATES = {"WAITING", "RUNNING", "FINISHED", "BLOCKED"}
_AUTO_STATES = {"PASS", "NO_CHANGES", "WATCHING", "CHECKING", "OFF", *_AUTO_ACTIONS}


def _audit_mutants(values):
    """Expose locations and operator names only. Never return source or test output."""
    if not isinstance(values, list):
        return []
    result = []
    for row in values[:8]:
        if not isinstance(row, dict):
            continue
        path, line = row.get("path"), row.get("line")
        if not isinstance(path, str) or not re.fullmatch(r"[\w./ -]{1,200}", path):
            continue
        if not _safe_relative(path) or not path.endswith(".py"):
            continue
        if type(line) is int and 0 < line < 100_000_000:
            op = str(row.get("mutation", ""))
            if not re.fullmatch(r"[<>=!+\-*/%]{1,3} -> [<>=!+\-*/%]{1,3}", op):
                op = "survived"
            result.append({"path": path, "line": line, "mutation": op})
    return result


def _audit_projection(row):
    state = row["state"]
    scope = row.get("scope", "staged")
    if state not in _AUTO_STATES or scope not in {"save", "staged"}:
        raise ValueError("Invalid automatic audit state")
    actions = [_AUTO_ACTIONS[state]] if state in _AUTO_ACTIONS else []
    result = dict(state=state, scope=scope, actions=actions)
    for key in ("files", "elapsed_ms", "security_findings"):
        value = row.get(key)
        if type(value) is int and 0 <= value <= 2**31:
            result[key] = value
    if _valid_digest(row.get("receipt_sha256")):
        result["receipt_sha256"] = row["receipt_sha256"]
    if row.get("first_proof") in {
        "HOLLOW_TEST_DETECTED",
        "TEST_CAUGHT_BREAK",
        "NOT_RUN",
    }:
        result["first_proof"] = row["first_proof"]
    result["reused_scan"] = row.get("reused_scan") is True
    result["surviving_mutants"] = _audit_mutants(row.get("surviving_mutants"))
    if state == "PASS" and (
        row.get("first_proof") == "HOLLOW_TEST_DETECTED"
        or row.get("surviving_mutants", []) != []
        or ("assembly" in row and row["assembly"] not in _ASSEMBLY_STATES)
    ):
        raise ValueError("Contradictory passing audit")
    if result["surviving_mutants"]:
        actions.insert(0, "Strengthen the assertion and re-run First Proof.")
    if row.get("assembly") in _ASSEMBLY_STATES:
        result["assembly"] = row["assembly"]
    return result


def _audit_read(path, suffix):
    for name in (".factory", "live" + suffix, "auto-audit", "status.json"):
        path = path / name
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked telemetry path")
    if not stat.S_ISREG(info.st_mode) or info.st_size > 16384 or info.st_nlink != 1:
        raise ValueError("Invalid telemetry record")
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Replaced telemetry record")
        data = stream.read(16385)
    if len(data) != info.st_size:
        raise ValueError("Changed telemetry record")
    return json.loads(data, object_pairs_hook=_unique_fields)


def auto_audit_status(root: Path, suffix=None) -> dict:
    """Read bounded local telemetry. No project code, Git, registration or writes."""

    try:
        if suffix is None:
            suffix = audit_scope()[0]
        if not re.fullmatch(r"(?:-[a-f0-9]{24})?", suffix):
            raise ValueError("Invalid workspace scope")
        row = _audit_read(Path(root).resolve(), suffix)
        if row["state"] != "OFF" and not 0 <= time.time() - row["observed"] <= 15:
            row = {"state": "STALE"}
        view = _audit_projection(row)
        if view["scope"] == "save" and isinstance(row.get("staged"), dict):
            view["staged"] = _audit_projection(row["staged"])
        return {**view, "authority": "advisory"}
    except FileNotFoundError:
        return {"state": "OFF", "authority": "advisory"}
    except (KeyError, OSError, ValueError, TypeError, RecursionError, OverflowError):
        return {"state": "INCOMPLETE", "authority": "advisory"}


def _t3_changes(root):
    if not (root / ".git").exists():
        return []
    raw = subprocess.check_output(
        [
            "git",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=all",
        ],
        cwd=root,
        env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        stderr=subprocess.DEVNULL,
        timeout=2,
    )
    return [row[3:] for row in raw.decode().split("\0") if row]


def _app_folder(root, name):
    if not isinstance(name, str):
        return ""
    parts = name.split("/")
    if any(not re.fullmatch(r"[\w. @+-]+", p) or p.endswith((" ", ".")) for p in parts):
        return ""
    depth = 2 if parts[0] == "apps" else 1
    if len(parts) <= depth or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}", parts[depth - 1]
    ):
        return ""
    path = root
    for part in parts:
        path /= part
        if path.is_symlink() or path.resolve() != path:
            return ""
    folder = root.joinpath(*parts[:depth])
    manifests = ("package.json", "pyproject.toml", "Cargo.toml", "go.mod", "app.json")
    if depth == 1 and not any(
        (folder / m).is_file() and not (folder / m).is_symlink() for m in manifests
    ):
        return ""
    return folder if folder.is_dir() else ""


def _single_app(root, names):
    if len(names) > 256:
        return ""
    folder = None
    for name in names:
        current = _app_folder(root, name)
        if not current or folder and current != folder:
            return ""
        folder = current
    return folder.name if folder else ""


def t3_app(root: Path, paths=None, app=None) -> str:
    """Select only an activity label. Never filter audit inputs."""
    selected = app or os.environ.get("FACTORY_LIVE_APP", "")
    if selected or not os.environ.get("T3CODE_THREAD_ID", "").strip():
        return selected
    try:
        if root.is_symlink():
            return ""
        root = root.resolve(strict=True)
        names = _t3_changes(root) if paths is None else paths
        return _single_app(root, names)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return ""
