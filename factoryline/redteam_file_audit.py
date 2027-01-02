"""Run the RED-TEAM local file-audit adapter on files Code Factory is handling.

Code Factory passes the files it is handling/processing (explicit workspace
paths or a workspace walk) to the RED-TEAM adapter over a bounded subprocess
contract. The adapter audits with the RED-TEAM CLASSIFIED rule deck and returns
masked classified-data findings (or SARIF 2.1.0). No shell, no network, no
source edits; paths remain relative to the workspace root.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA = "factory.redteam-file-audit.v1"
ADAPTER_ENV = "REDTEAM_CF_ADAPTER"
HOME_ENV = "REDTEAM_HOME"
ADAPTER_MODULE = "redteam_files.py"
VENDORED_DIR = "vendor-redteam"
MAX_STDOUT_BYTES = 2_000_000
DEFAULT_TIMEOUT_S = 30.0
MAX_FINDINGS_RETURNED = 200
_STATE_EXIT = {"passed": 0, "findings": 1}
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "COMSPEC",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
)

DETAIL_UNAVAILABLE = (
    "RED-TEAM file-audit adapter not found outside the target workspace; "
    f"set --adapter PATH, ${ADAPTER_ENV}, or ${HOME_ENV} to an external RED-TEAM path"
)


def _is_link(path: Path) -> bool:
    """True when path is a symlink, Windows reparse point, or cannot be stat'd."""
    try:
        info = path.lstat()
    except OSError:
        return True
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & _REPARSE_ATTR
    )


def _is_within(path: Path, root: Path) -> bool:
    try:
        return path.is_relative_to(root)
    except ValueError:
        return False


def _dir_or_file(path: Path) -> Path:
    if not _is_link(path) and path.is_dir():
        return path / ADAPTER_MODULE
    return path


def _absolute_env_candidate(var_name: str, *, as_home: bool = False) -> Path | None:
    raw = os.environ.get(var_name, "").strip()
    if not raw or "\x00" in raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        return None
    return (path / ADAPTER_MODULE) if as_home else _dir_or_file(path)


def _adapter_candidates(workspace: Path, adapter: str = "") -> list[Path]:
    raw = (adapter or "").strip()
    if raw:
        if "\x00" in raw:
            return []
        return [_dir_or_file(Path(raw))]
    cands: list[Path] = []
    env_adapter = _absolute_env_candidate(ADAPTER_ENV)
    if env_adapter is not None:
        cands.append(env_adapter)
    env_home = _absolute_env_candidate(HOME_ENV, as_home=True)
    if env_home is not None:
        cands.append(env_home)
    cands.append(Path(__file__).resolve().parent / VENDORED_DIR / ADAPTER_MODULE)
    try:
        home_cand = Path.home() / "RED-TEAM" / ADAPTER_MODULE
        if home_cand.is_absolute():
            cands.append(home_cand)
    except (KeyError, RuntimeError):
        pass
    return cands


def _safe_adapter_file(
    cand: Path, ws: Path, *, check_parent_link: bool = False
) -> Path | None:
    """Validate an adapter path: regular non-link file outside the target workspace."""
    try:
        if _is_link(cand) or (check_parent_link and _is_link(cand.parent)):
            return None
        info = cand.lstat()
        if not stat.S_ISREG(info.st_mode):
            return None
        if _is_within(cand.absolute(), ws):
            return None
        resolved = cand.resolve(strict=True)
        if _is_within(resolved, ws):
            return None
        return resolved
    except OSError:
        return None


def resolve_adapter(workspace: Path, adapter: str = "") -> Path | None:
    """Find a trusted external RED-TEAM file-audit adapter, or None."""
    ws = Path(workspace).resolve()
    auto = not (adapter or "").strip()
    for cand in _adapter_candidates(ws, adapter):
        safe = _safe_adapter_file(cand, ws, check_parent_link=auto)
        if safe is not None:
            return safe
    return None


def _parse_json_output(stdout: str) -> Any:
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    for line in reversed(text.splitlines()):
        try:
            return json.loads(line)
        except ValueError:
            continue
    return None


def _normalize_findings(rows: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(rows, list):
        return out
    for row in rows[:MAX_FINDINGS_RETURNED]:
        if not isinstance(row, dict):
            continue
        out.append(
            {
                "finding_id": row.get("finding_id", ""),
                "severity": row.get("severity", ""),
                "class": row.get("class") or row.get("title") or "",
                "path": row.get("path", ""),
                "line": row.get("line") if isinstance(row.get("line"), int) else 0,
                "sample": row.get("sample", ""),
                "fix": row.get("fix", ""),
                "breach_effect": row.get("breach_effect", ""),
            }
        )
    return out


def _adapter_command(
    adapter_path: Path,
    ws: Path,
    selected: list[str],
    sarif: bool,
    max_files: int,
) -> tuple[list[str], str | None]:
    """Build the isolated adapter argv and the stdin inventory for a file audit."""
    cmd = [sys.executable, "-I", str(adapter_path), "audit", "--root", str(ws)]
    if sarif:
        cmd.append("--sarif")
    if max_files and int(max_files) > 0:
        cmd.extend(["--max-files", str(int(max_files))])
    if not selected:
        return cmd, None
    stdin_payload = json.dumps(
        {
            "schema": "factory.deep-adapter-input.v1",
            "inventory": {"files": [{"path": p} for p in selected]},
        }
    )
    cmd.append("--stdin-inventory")
    return cmd, stdin_payload


def _selected_paths(ws: Path, paths: list[str] | None) -> list[str]:
    """Only workspace-relative, non-escaping, NUL-free paths reach the adapter."""
    out: list[str] = []
    for p in paths or []:
        if not isinstance(p, str) or not p.strip() or "\x00" in p:
            continue
        cand = Path(p)
        if cand.is_absolute():
            continue
        try:
            resolved = (ws / cand).resolve()
        except OSError:
            continue
        if resolved.is_relative_to(ws):
            out.append(p)
    return out


def _safe_adapter_env() -> dict[str, str]:
    """Minimal allowlisted environment: no secrets or Python import-path hooks."""
    env = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_ENV_KEYS}
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_adapter(
    cmd: list[str],
    adapter_dir: Path,
    stdin_payload: str | None,
    timeout: float,
) -> tuple[Any, str | None]:
    """Run the adapter subprocess outside the target workspace; returns (proc, failure detail)."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(adapter_dir),
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=max(1.0, min(float(timeout or DEFAULT_TIMEOUT_S), 300.0)),
            env=_safe_adapter_env(),
        )
    except subprocess.TimeoutExpired:
        return None, "adapter timed out"
    except OSError as exc:
        return None, str(exc)[:200]
    return proc, None


def _adapter_data(proc: Any) -> tuple[dict | None, str | None]:
    """Parse the adapter stdout into a dict, or explain why it did not parse."""
    stdout = (proc.stdout or "")[:MAX_STDOUT_BYTES]
    data = _parse_json_output(stdout)
    if isinstance(data, dict):
        return data, None
    detail = (proc.stderr or stdout or "no structured adapter output").strip()
    return None, detail[:300]


def _audit_error(
    state: str, ws: Path, detail: str, adapter_name: str = ""
) -> dict[str, Any]:
    """An audit result carrying a terminal state and the reason for it."""
    out: dict[str, Any] = {"schema": SCHEMA, "state": state, "workspace": str(ws)}
    if adapter_name:
        out["adapter"] = adapter_name
    out["detail"] = detail
    return out


def _audit_invalid(ws: Path, adapter_path: Path, data: dict) -> dict[str, Any]:
    """The adapter rejected the request; surface its detail, bounded."""
    err = data.get("error") if isinstance(data.get("error"), dict) else {}
    detail = str(err.get("detail") or "adapter rejected the request")
    return _audit_error("INVALID", ws, detail[:300], adapter_path.name)


def _sarif_report(ws: Path, adapter_path: Path, data: dict) -> dict[str, Any]:
    """The audit packet for a SARIF response: counts plus the document."""
    results = [
        row
        for run in (data.get("runs") or [])
        if isinstance(run, dict)
        for row in (run.get("results") or [])
    ]
    state = "findings" if results else "passed"
    return {
        "schema": SCHEMA,
        "state": state,
        "role": "first-class-operator",
        "workspace": str(ws),
        "adapter": adapter_path.name,
        "findings_total": len(results),
        "sarif": data,
    }


def _findings_report(ws: Path, adapter_path: Path, data: dict) -> dict[str, Any]:
    """The audit packet for a findings response, with the operator contract."""
    rows = data.get("findings") or []
    state = "findings" if rows else "passed"
    return {
        "schema": SCHEMA,
        "state": state,
        "role": "first-class-operator",
        "purpose": "defensive secret / classified-data audit",
        "intent": (
            "Local, read-only scan of the files this workspace handles for "
            "material meant to stay server-side (keys, DB URIs, treasury "
            "config). Samples are masked; findings are first-class security "
            "operator evidence."
        ),
        "workspace": str(ws),
        "adapter": adapter_path.name,
        "files_scanned": int(data.get("files_scanned") or 0),
        "findings_total": int(data.get("findings_total") or len(rows)),
        "severity_counts": data.get("severity_counts") or {},
        "findings": _normalize_findings(rows),
        "truncated": bool(data.get("truncated")),
        "limits": data.get("limits") or {},
        "authority": (
            "First-class RED-TEAM security operator file-audit evidence over "
            "audited workspace files; findings require remediation or explicit "
            "operator clearance. Local static file-audit only; not a "
            "full-depth verdict."
        ),
    }


def _adapter_failure(
    ws: Path, adapter_path: Path, proc: Any, data: dict
) -> dict[str, Any] | None:
    """Fail closed when the adapter exits with error or returns an error/malformed payload."""
    raw_state = str(data.get("state") or "").upper()
    if raw_state == "INVALID":
        return _audit_invalid(ws, adapter_path, data)
    if raw_state in {"ERROR", "FAILED", "UNAVAILABLE"} or data.get("error"):
        err = data.get("error")
        detail = (
            str(err.get("detail") or err.get("message") or err)
            if isinstance(err, dict)
            else str(err or data.get("detail") or f"adapter returned {raw_state}")
        )
        return _audit_error("INVALID", ws, detail[:300], adapter_path.name)
    code = getattr(proc, "returncode", 0)
    if isinstance(code, int) and code not in (0, 1):
        detail = (
            getattr(proc, "stderr", "") or f"adapter exited with code {code}"
        ).strip()
        return _audit_error("UNAVAILABLE", ws, detail[:300], adapter_path.name)
    return None


def audit_files(
    workspace: Path,
    paths: list[str] | None = None,
    *,
    adapter: str = "",
    timeout: float = DEFAULT_TIMEOUT_S,
    sarif: bool = False,
    max_files: int = 0,
) -> dict[str, Any]:
    """Run the RED-TEAM adapter against files the workspace is handling."""
    ws = Path(workspace).resolve()
    if not ws.is_dir():
        return _audit_error("INVALID", ws, f"workspace missing: {ws}")
    adapter_path = resolve_adapter(ws, adapter)
    if adapter_path is None:
        return _audit_error("UNAVAILABLE", ws, DETAIL_UNAVAILABLE)
    cmd, stdin_payload = _adapter_command(
        adapter_path, ws, _selected_paths(ws, paths), sarif, max_files
    )
    proc, failure = _run_adapter(cmd, adapter_path.parent, stdin_payload, timeout)
    if failure:
        return _audit_error("UNAVAILABLE", ws, failure, adapter_path.name)
    data, failure = _adapter_data(proc)
    if failure:
        return _audit_error("INVALID", ws, failure, adapter_path.name)
    failed = _adapter_failure(ws, adapter_path, proc, data)
    if failed is not None:
        return failed
    if sarif and isinstance(data.get("runs"), list):
        return _sarif_report(ws, adapter_path, data)
    if not isinstance(data.get("findings"), list):
        return _audit_error(
            "INVALID", ws, "adapter response missing findings list", adapter_path.name
        )
    return _findings_report(ws, adapter_path, data)


def exit_code(state: str) -> int:
    """Exit status for a file-audit state."""
    return _STATE_EXIT.get(str(state), 2)


def cli_audit_files(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """`redteam audit-files` entry: run the audit and map its state to a code."""
    res = audit_files(
        workspace,
        args.paths,
        adapter=args.adapter,
        timeout=args.timeout,
        sarif=args.sarif,
        max_files=args.max_files,
    )
    return res, exit_code(res.get("state", ""))
