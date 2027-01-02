"""Tight Code Factory -> RED-TEAM MCP deep dynamic audit orchestration.

Runs a profile of RED-TEAM MCP probes for one authorized target as worker
jobs, collects the finished tier-gated reports over MCP, dedupes/normalizes
the findings and projects them into Code Factory's evidence + SARIF shape.
Communication is JSON-RPC only (no RED-TEAM imports, no shell, no direct
probe execution in this process).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import redteam_bridge as rb

SCHEMA = "factory.redteam-deep-scan.v1"
MAX_FINDINGS_RETURNED = 300
MAX_TOKEN_BYTES = 16_384
_PROFILE_TOOLS: dict[str, tuple[str, ...]] = {
    "jwt": ("jwt_attack",),
    "quick": ("header_strike", "tls_grade", "tech_fingerprint"),
    "standard": (
        "header_strike",
        "tls_grade",
        "tech_fingerprint",
        "auth_posture",
        "dotfile_sweep",
        "cors_abuse",
    ),
    "deep": (
        "recon_surface",
        "header_strike",
        "tls_grade",
        "tech_fingerprint",
        "auth_posture",
        "dotfile_sweep",
        "cors_abuse",
        "leaked_secrets_hunt",
        "subdomain_probe",
        "injection_lint",
    ),
}
_SEV_ORDER = {
    "CRIT-CONFISCATION": 0,
    "CRIT": 0,
    "HIGH": 1,
    "MED": 2,
    "LOW": 3,
    "INFO": 4,
}
_SARIF_LEVEL = {
    "CRIT": "error",
    "CRIT-CONFISCATION": "error",
    "HIGH": "error",
    "MED": "warning",
    "LOW": "note",
    "INFO": "note",
}
_STATE_EXIT = {"passed": 0, "findings": 1}


def _host_of(target: str) -> str:
    parsed = urlparse(target if "//" in target else "//" + target)
    return (parsed.hostname or "").lower()


def _lane_arguments(tool: str, target: str, host: str, token: str = "") -> dict:
    base = target.rstrip("/")
    if tool == "tls_grade":
        return {"host": host}
    if tool == "subdomain_probe":
        return {"root_domain": host, "max_queries": 12}
    if tool == "recon_surface":
        return {"base_url": base, "depth": "full"}
    if tool == "leaked_secrets_hunt":
        return {"base_url": base, "max_bundles": 6}
    if tool == "cors_abuse":
        return {"base_url": base}
    if tool == "injection_lint":
        return {"base_url": base, "endpoint_paths": ["/", "/search"]}
    if tool == "jwt_attack":
        args = {"token": token}
        if base and not base.startswith("offline://"):
            args["base_url"] = base
        return args
    return {"base_url": base}


def _clean_token(raw: str) -> str:
    text = (raw or "").strip()
    if text.lower().startswith("bearer "):
        text = text[7:].strip()
    return text


def _read_token_file(raw_path: str) -> tuple[str | None, str | None]:
    if raw_path == "-":
        return sys.stdin.read(MAX_TOKEN_BYTES + 1), None
    path = Path(raw_path)
    try:
        if path.is_symlink() or not path.is_file():
            return None, "token file must be an existing regular non-symlink file"
        data = path.read_bytes()
    except OSError as exc:
        return None, f"could not read token file: {exc.strerror or exc}"
    if len(data) > MAX_TOKEN_BYTES:
        return None, f"token file exceeds {MAX_TOKEN_BYTES} bytes"
    return data.decode("utf-8", errors="strict"), None


def _resolve_token(
    token: str = "", token_env: str = "", token_file: str = ""
) -> tuple[str, str | None]:
    """Resolve at most one safe JWT source and validate its compact JWT shape."""
    sources = sum(bool((v or "").strip()) for v in (token, token_env, token_file))
    if sources > 1:
        return "", "specify at most one of --token, --token-env, or --token-file"
    raw = token
    if token_env:
        raw = os.environ.get(token_env.strip(), "")
        if not raw.strip():
            return (
                "",
                f"token environment variable {token_env.strip()!r} is unset or empty",
            )
    elif token_file:
        loaded, err = _read_token_file(token_file.strip())
        if err is not None:
            return "", err
        raw = loaded or ""
    cleaned = _clean_token(raw)
    if not cleaned:
        return "", None
    if not rb.is_compact_jwt(cleaned):
        return "", "token is not a valid compact JWT (header.payload.signature)"
    return cleaned, None


def _scrub_value(value: Any, token: str) -> Any:
    if not token:
        return value
    if isinstance(value, str):
        return value.replace(token, "[REDACTED_JWT]")
    if isinstance(value, list):
        return [_scrub_value(v, token) for v in value]
    if isinstance(value, dict):
        return {k: _scrub_value(v, token) for k, v in value.items()}
    return value


def _norm_findings(tool: str, rows: Any) -> list[dict]:
    out: list[dict] = []
    if not isinstance(rows, list):
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        fid = str(row.get("finding_id") or "")
        if not fid:
            basis = (
                f"{tool}|{row.get('title') or row.get('class') or ''}|"
                f"{row.get('path') or ''}|{row.get('line') or ''}"
            )
            fid = "cf" + hashlib.sha1(basis.encode()).hexdigest()[:12]
        out.append(
            {
                "finding_id": fid,
                "tool": tool,
                "severity": str(row.get("severity") or "INFO"),
                "title": str(row.get("title") or row.get("class") or "finding"),
                "class": row.get("class") or row.get("title") or "",
                "path": row.get("path") or row.get("located") or "",
                "line": row.get("line") if isinstance(row.get("line"), int) else 0,
                "breach_effect": str(
                    row.get("breach_effect") or row.get("exposure_effect") or ""
                ),
                "fix": str(row.get("fix") or ""),
                "reproduce": str(row.get("reproduce") or ""),
            }
        )
    return out


def _sarif(target: str, findings: list[dict]) -> dict:
    rules, seen, results = [], set(), []
    for f in findings:
        rid = str(f.get("class") or f.get("title") or "finding")[:80]
        if rid not in seen:
            seen.add(rid)
            rules.append(
                {
                    "id": rid,
                    "shortDescription": {"text": rid},
                    "help": {"text": f.get("fix", "")},
                }
            )
        msg = f"{f.get('title')}: {f.get('breach_effect', '')}".strip()
        if f.get("fix"):
            msg += f" Fix: {f['fix']}"
        if f.get("reproduce"):
            msg += f" Reproduce: {f['reproduce']}"
        results.append(
            {
                "ruleId": rid,
                "level": _SARIF_LEVEL.get(f.get("severity", ""), "note"),
                "message": {"text": msg[:1000]},
                "properties": {
                    "severity": f.get("severity"),
                    "tool": f.get("tool"),
                    "finding_id": f.get("finding_id"),
                    "breach_effect": f.get("breach_effect"),
                    "fix": f.get("fix"),
                    "reproduce": f.get("reproduce"),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RED-TEAM-MCP-Deep-Scan",
                        "informationUri": "https://github.com/zrk222/RED-TEAM",
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": f"redteam/deep-scan/{target}"[:120]},
                "results": results,
                "properties": {"target": target, "findings_total": len(findings)},
            }
        ],
    }


def _lane_error(tool: str, state: str, detail: Any, job_id: str = "") -> dict:
    """A lane row describing why this probe produced no findings."""
    row: dict[str, Any] = {"tool": tool, "state": state, "detail": detail}
    if job_id:
        row["job_id"] = job_id
    return row


def _lane_payload(
    workspace: Path,
    tool: str,
    args: dict,
    common: dict,
    max_wait: float,
) -> tuple[str, dict | None, dict | None]:
    """Run one lane. Returns (job_id, payload, error_row)."""
    submitted = rb.invoke(
        workspace,
        "job_submit",
        {"tool": tool, "args": args, "wait_s": int(max(0, min(max_wait, 120)))},
        **common,
    )
    sub = submitted.get("result") if submitted.get("state") == "OK" else None
    if not isinstance(sub, dict):
        return (
            "",
            None,
            _lane_error(tool, "unavailable", submitted.get("state") or "submit_failed"),
        )
    job_id = str(sub.get("job_id") or "")
    payload = sub.get("report") if isinstance(sub.get("report"), dict) else None
    if payload is None:
        report = rb.fetch_report(
            workspace,
            job_id,
            wait=True,
            poll_interval=0.2,
            max_wait=max_wait,
            **common,
        )
        payload = report.get("result") if report.get("state") == "OK" else None
        if not isinstance(payload, dict):
            return (
                job_id,
                None,
                _lane_error(
                    tool, "incomplete", report.get("state") or "report_failed", job_id
                ),
            )
    lane_state = str(payload.get("state") or payload.get("status") or "").upper()
    if lane_state not in ("", "DONE", "OK") or payload.get("error"):
        return (
            job_id,
            None,
            _lane_error(
                tool,
                (lane_state or "failed").lower(),
                payload.get("detail") or payload.get("error"),
                job_id,
            ),
        )
    return job_id, payload, None


def _merge_findings(findings: list[dict], seen_ids: set[str], rows: list[dict]) -> None:
    """Append findings not already collected (deduped across lanes)."""
    for row in rows:
        if row["finding_id"] not in seen_ids:
            seen_ids.add(row["finding_id"])
            findings.append(row)


def _collect_lanes(
    workspace: Path,
    profile: str,
    target: str,
    host: str,
    token: str,
    common: dict,
    max_wait: float,
) -> tuple[list[dict], list[dict], bool]:
    """Run every probe in the profile and collect findings + lane rows."""
    lanes: list[dict] = []
    findings: list[dict] = []
    seen_ids: set[str] = set()
    incomplete = False
    tools = list(_PROFILE_TOOLS[profile])
    if token and "jwt_attack" not in tools:
        tools.append("jwt_attack")
    for tool in tools:
        if tool == "jwt_attack" and not token:
            continue
        args = _lane_arguments(tool, target, host, token)
        job_id, payload, error_row = _lane_payload(
            workspace, tool, args, common, max_wait
        )
        if error_row is not None:
            lanes.append(error_row)
            incomplete = True
            continue
        rows = _norm_findings(tool, payload.get("findings"))
        _merge_findings(findings, seen_ids, rows)
        lanes.append(
            {
                "tool": tool,
                "job_id": job_id,
                "state": "ok",
                "findings": len(rows),
                "tier": payload.get("tier"),
            }
        )
    return lanes, findings, incomplete


def _write_private_atomic(path: Path, body: str) -> None:
    """Write UTF-8 text atomically with private file permissions."""
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _ensure_redteam_dir_ignore(ws: Path, out_dir: Path) -> None:
    """Keep .factory/redteam/ reports ignored even when .factory/.gitignore is tracked."""
    ignore = out_dir / ".gitignore"
    if ignore.is_symlink():
        raise OSError("refusing to write .factory/redteam/.gitignore through a symlink")
    if not ignore.exists():
        _write_private_atomic(ignore, "*\n")
    if rb._in_git(ws):
        probe = ".factory/redteam/deep-scan-probe.json"
        if rb._wire_git(ws, "check-ignore", "-q", "--", probe).returncode != 0:
            raise OSError(
                "Git does not ignore .factory/redteam/; add /redteam/ to .factory/.gitignore"
            )


def _write_artifacts(workspace: Path, result: dict) -> None:
    """Write the JSON + SARIF artifacts for a saved deep scan safely."""
    try:
        ws = Path(workspace).resolve()
        fac_dir = ws / ".factory"
        out_dir = fac_dir / "redteam"
        if fac_dir.is_symlink() or out_dir.is_symlink():
            raise OSError("refusing to write deep-scan artifacts through a symlink")
        rb.ensure_private_ignore(ws)
        out_dir.mkdir(parents=True, exist_ok=True)
        if out_dir.resolve().parent != fac_dir.resolve():
            raise OSError("deep-scan artifact directory escapes .factory")
        _ensure_redteam_dir_ignore(ws, out_dir)
        stamp = f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        json_path = out_dir / f"deep-scan-{stamp}.json"
        sarif_path = out_dir / f"deep-scan-{stamp}.sarif"
        _write_private_atomic(json_path, json.dumps(result, indent=2, default=str))
        _write_private_atomic(sarif_path, json.dumps(result["sarif"], indent=2))
        result["artifacts"] = {
            "json": json_path.relative_to(ws).as_posix(),
            "sarif": sarif_path.relative_to(ws).as_posix(),
        }
    except (OSError, ValueError) as exc:
        result["artifacts"] = {"error": str(exc)[:160]}


def _target_and_host(raw: str) -> tuple[str, str] | None:
    """Normalize a target to (http(s) URL, host), or None when unusable."""
    target = (raw or "").strip()
    if not target:
        return None
    if "://" not in target:
        target = "https://" + target
    parsed = urlparse(target)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    host = _host_of(target)
    if not host:
        return None
    return target, host


def _engagement_id(
    workspace: Path, engagement_name: str, host: str, common: dict
) -> str:
    """Create the engagement for this scan and return its id (or empty)."""
    eng = rb.invoke(
        workspace,
        "engage_create",
        {
            "name": engagement_name or f"cf-deep-scan {host}",
            "in_scope_hosts": [host],
            "aggression": "active",
        },
        **common,
    )
    if eng.get("state") == "OK" and isinstance(eng.get("result"), dict):
        return str(eng["result"].get("engagement_id") or "")
    return ""


def _finish_scan(
    workspace: Path,
    target: str,
    host: str,
    profile: str,
    engagement_id: str,
    lanes: list[dict],
    findings: list[dict],
    incomplete: bool,
    save: bool,
    token: str = "",
) -> dict[str, Any]:
    """Sort, count and package the collected findings into the scan packet."""
    findings = _scrub_value(findings, token)
    lanes = _scrub_value(lanes, token)
    findings.sort(
        key=lambda r: (
            _SEV_ORDER.get(r["severity"], 9),
            r["tool"],
            r["title"],
            r["path"],
        )
    )
    counts: dict[str, int] = {}
    for row in findings:
        counts[row["severity"]] = counts.get(row["severity"], 0) + 1
    state = "findings" if findings else ("incomplete" if incomplete else "passed")
    capped = findings[:MAX_FINDINGS_RETURNED]
    result = {
        "schema": SCHEMA,
        "state": state,
        "role": "first-class-operator",
        "purpose": "defensive external-attack-surface scan",
        "intent": (
            "Read-only, scope-safe probe profile against an authorized "
            "target: what an outsider could reach right now. First-class "
            "security operator evidence with a fix per finding."
        ),
        "target": target,
        "host": host,
        "profile": profile,
        "token_analyzed": bool(token),
        "engagement_id": engagement_id,
        "lanes": lanes,
        "findings_total": len(findings),
        "severity_counts": counts,
        "findings": capped,
        "truncated": len(findings) > len(capped),
        "sarif": _sarif(target, capped),
        "authority": (
            "First-class RED-TEAM MCP security operator verdict aggregated "
            "by Code Factory; findings require remediation or explicit "
            "operator clearance."
        ),
    }
    if save:
        _write_artifacts(workspace, result)
    return result


def _validate_scan_inputs(
    target: str,
    profile: str,
    token: str,
    token_env: str,
    token_file: str,
) -> tuple[tuple[str, str, str] | None, dict[str, Any] | None]:
    if profile not in _PROFILE_TOOLS:
        return None, {
            "schema": SCHEMA,
            "state": "invalid",
            "detail": f"unknown profile {profile!r}",
        }
    clean_token, token_err = _resolve_token(token, token_env, token_file)
    if token_err is not None:
        return None, {"schema": SCHEMA, "state": "invalid", "detail": token_err}
    if profile == "jwt" and not clean_token:
        return None, {
            "schema": SCHEMA,
            "state": "invalid",
            "detail": "profile 'jwt' requires --token, --token-env, or --token-file",
        }
    if profile == "jwt" and not (target or "").strip():
        return ("offline://jwt", "offline", clean_token), None
    parsed = _target_and_host(target)
    if parsed is None:
        return None, {
            "schema": SCHEMA,
            "state": "invalid",
            "detail": "target must be a URL or hostname",
        }
    return (parsed[0], parsed[1], clean_token), None


def deep_scan(
    workspace: Path,
    target: str = "",
    *,
    profile: str = "standard",
    engagement_name: str = "",
    token: str = "",
    token_env: str = "",
    token_file: str = "",
    url: str = "",
    timeout: float = 120.0,
    allow_remote: bool = False,
    max_wait: float = 90.0,
    save: bool = False,
) -> dict[str, Any]:
    """Run a profile of deep MCP probes and aggregate a CF evidence packet."""
    resolved, err = _validate_scan_inputs(target, profile, token, token_env, token_file)
    if err is not None:
        return err
    target, host, clean_token = resolved
    common = {
        "url": url,
        "timeout": timeout,
        "allow_remote": allow_remote,
        "operator": True,
    }
    health = rb.invoke(workspace, "platform_health", {}, **common)
    if health.get("state") != "OK":
        return {
            "schema": SCHEMA,
            "state": "unavailable",
            "target": target,
            "detail": f"MCP preflight failed: {health.get('state')}",
            "preflight": health,
        }
    engagement_id = (
        ""
        if host == "offline"
        else _engagement_id(workspace, engagement_name, host, common)
    )
    lanes, findings, incomplete = _collect_lanes(
        workspace, profile, target, host, clean_token, common, max_wait
    )
    return _finish_scan(
        workspace,
        target=target,
        host=host,
        profile=profile,
        engagement_id=engagement_id,
        lanes=lanes,
        findings=findings,
        incomplete=incomplete,
        save=save,
        token=clean_token,
    )


def exit_code(state: str) -> int:
    """Exit status for a deep-scan state."""
    return _STATE_EXIT.get(str(state), 2)


def cli_deep_scan(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """`redteam deep-scan` entry: run the profile and map its state to a code."""
    res = deep_scan(
        workspace,
        getattr(args, "target", ""),
        profile=args.profile,
        engagement_name=args.engagement_name,
        token=getattr(args, "token", ""),
        token_env=getattr(args, "token_env", ""),
        token_file=getattr(args, "token_file", ""),
        url=args.url,
        timeout=args.timeout,
        allow_remote=args.allow_remote,
        max_wait=args.max_wait,
        save=args.save,
    )
    return res, exit_code(res.get("state", ""))
