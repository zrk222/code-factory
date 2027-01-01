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

DETAIL_UNAVAILABLE = (
    "RED-TEAM file-audit adapter not found; set --adapter PATH, "
    f"${ADAPTER_ENV}, or ${HOME_ENV} to the RED-TEAM repository"
)


def _adapter_candidates(workspace: Path, adapter: str = "") -> list[Path]:
    raw = (adapter or "").strip()
    if raw:
        p = Path(raw)
        return [p / ADAPTER_MODULE if p.is_dir() else p]
    cands: list[Path] = []
    env_adapter = os.environ.get(ADAPTER_ENV, "").strip()
    if env_adapter:
        p = Path(env_adapter)
        cands.append(p / ADAPTER_MODULE if p.is_dir() else p)
    env_home = os.environ.get(HOME_ENV, "").strip()
    if env_home:
        cands.append(Path(env_home) / ADAPTER_MODULE)
    resolved = workspace.resolve()
    for parent in (resolved, *resolved.parents):
        cands.append(parent / "RED-TEAM" / ADAPTER_MODULE)
        cands.append(parent / ADAPTER_MODULE)
        # vendored layout: the deck carried inside Code Factory itself
        cands.append(parent / "factoryline" / VENDORED_DIR / ADAPTER_MODULE)
    try:
        cands.append(Path.home() / "RED-TEAM" / ADAPTER_MODULE)
    except (KeyError, RuntimeError):
        pass
    return cands


def resolve_adapter(workspace: Path, adapter: str = "") -> Path | None:
    """Find the RED-TEAM file-audit adapter, or None."""
    for cand in _adapter_candidates(Path(workspace), adapter):
        try:
            if cand.is_file():
                return cand.resolve()
        except OSError:
            continue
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
    """Build the adapter argv and the stdin inventory for a file audit."""
    cmd = [sys.executable, str(adapter_path), "audit", "--root", str(ws)]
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


def _selected_paths(paths: list[str] | None) -> list[str]:
    """Only non-blank string paths are sent to the adapter."""
    return [str(p) for p in (paths or []) if isinstance(p, str) and p.strip()]


def _run_adapter(
    cmd: list[str],
    ws: Path,
    stdin_payload: str | None,
    timeout: float,
) -> tuple[Any, str | None]:
    """Run the adapter subprocess; returns (proc, failure detail)."""
    env = {k: v for k, v in os.environ.items() if k not in {"FACTORY_REDTEAM_KEY"}}
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ws),
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=max(1.0, min(float(timeout or DEFAULT_TIMEOUT_S), 300.0)),
            env=env,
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
    results = (data.get("runs") or [{}])[0].get("results") or []
    state = "findings" if results else "passed"
    return {
        "schema": SCHEMA,
        "state": state,
        "workspace": str(ws),
        "adapter": adapter_path.name,
        "findings_total": len(results),
        "sarif": data,
    }


def _findings_report(ws: Path, adapter_path: Path, data: dict) -> dict[str, Any]:
    """The audit packet for a findings response, with the purpose contract."""
    rows = data.get("findings") or []
    state = "findings" if rows else "passed"
    return {
        "schema": SCHEMA,
        "state": state,
        "purpose": "defensive secret / classified-data audit",
        "intent": (
            "Local, read-only scan of the files this workspace handles for "
            "material meant to stay server-side (keys, DB URIs, treasury "
            "config). Samples are masked; leads are advisory, not a verdict."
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
            "Advisory classified-data leads from the RED-TEAM adapter; "
            "not a release, compliance, or full-depth verdict."
        ),
    }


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
        adapter_path, ws, _selected_paths(paths), sarif, max_files
    )
    proc, failure = _run_adapter(cmd, ws, stdin_payload, timeout)
    if failure:
        return _audit_error("UNAVAILABLE", ws, failure, adapter_path.name)
    data, failure = _adapter_data(proc)
    if failure:
        return _audit_error("INVALID", ws, failure, adapter_path.name)
    if data.get("state") == "INVALID":
        return _audit_invalid(ws, adapter_path, data)
    if sarif and isinstance(data.get("runs"), list):
        return _sarif_report(ws, adapter_path, data)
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
