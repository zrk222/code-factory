"""Deterministic retry and cache hints for one-shot MCP responses.

The hints are client-facing metadata only.  They do not create a replay
ledger, deduplicate requests on the server, or change the read-only MCP
authority boundary.
"""

from __future__ import annotations

from functools import partial
from hashlib import sha256
from html import escape as _xml_escape
import ast
import json
import re
import os
import string
from pathlib import Path
import stat
import time
from tempfile import NamedTemporaryFile
from typing import Any
from urllib.parse import quote as _url_quote

from . import compat_sha, repo_coordination as repo
from .repo_coordination import (
    workspace_path_without_links,
    _check_dirty,
    _check_git,
    is_workspace_link,
)
from .ops_telemetry import _strip_dot_slash


DEFAULT_CACHE_TTL_SECONDS = 300
MAX_CACHE_TTL_SECONDS = 900
_REQUEST_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_AUTHORITY = {
    "execution": False,
    "approval": False,
    "publication": False,
    "deployment": False,
    "signing": False,
    "messaging": False,
    "credential": False,
    "connector": False,
}


class McpReplayHintsError(ValueError):
    """Raised when replay metadata input is outside the bounded contract."""

    def __init__(self, message: str, marker: str = "MCP_REPLAY_HINTS_INVALID"):
        super().__init__(message)
        self.marker = marker


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _response_digest(response: object) -> str | None:
    if response is None:
        return None
    try:
        encoded = _canonical(response).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise McpReplayHintsError("response must be JSON-serializable") from exc
    return f"sha256:{sha256(encoded).hexdigest()}"


def build_stateless_replay_hints(
    request_sha256: str,
    response: object,
    *,
    ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    """Return bounded, deterministic client retry and cache metadata.

    ``request_sha256`` is the digest already bound to the stateless request.
    A successful response may be cached by a client for the short TTL; error
    and notification responses are not cacheable.  Fresh requests remain the
    only freshness mechanism because this adapter stores no replay state.
    """
    if not isinstance(request_sha256, str) or not _REQUEST_DIGEST.fullmatch(
        request_sha256
    ):
        raise McpReplayHintsError("request_sha256 must be a lowercase SHA-256 digest")
    if type(ttl_seconds) is not int or not 0 <= ttl_seconds <= MAX_CACHE_TTL_SECONDS:
        raise McpReplayHintsError(
            f"ttl_seconds must be an integer between 0 and {MAX_CACHE_TTL_SECONDS}"
        )

    response_digest = _response_digest(response)
    is_error = isinstance(response, dict) and isinstance(response.get("error"), dict)
    cacheable = response is not None and not is_error
    effective_ttl = ttl_seconds if cacheable else 0
    return {
        "schema": "factory.mcp.replay-hints.v1",
        "marker": "MCP_STATELESS_REPLAY_HINTS",
        "requestKey": f"sha256:{request_sha256}",
        "responseSha256": response_digest,
        "retry": {
            "safe": True,
            "scope": "one_request",
            "serverReplayStore": False,
            "duplicateExecution": False,
            "requiresFreshRequest": True,
        },
        "cache": {
            "mode": "client_hint_only",
            "cacheable": cacheable,
            "ttlSeconds": effective_ttl,
            "revalidate": "Repeat the request and compare responseSha256; no server cache or replay state exists.",
        },
        "authority": dict(_AUTHORITY),
        "claimBoundary": "Retry and cache metadata only; no server-side idempotency ledger, deduplication, execution, approval, publication, deployment, signing, credential, connector, or provider action ran.",
    }


RECEIPT_VERIFY_SCHEMA = "factory.receipt-verify.v1"


def _read_bounded_receipt(
    root: Path, rel_path: str
) -> tuple[str, bytes | None, str | None]:
    workspace = Path(root).resolve()
    clean = _strip_dot_slash(rel_path)
    if not clean or clean.startswith("/") or ".." in clean.split("/"):
        raise ValueError("receipt path must stay inside the workspace")

    limit = 2_000_000
    try:
        target = workspace_path_without_links(workspace, Path(clean))
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode):
            return clean, None, "receipt must be a regular file"
        if info.st_size > limit:
            return clean, None, "receipt exceeds 2MB verification bound"
        with target.open("rb") as handle:
            if not os.path.samestat(info, os.fstat(handle.fileno())):
                return clean, None, "receipt changed before verification"
            raw = handle.read(limit + 1)
    except (OSError, ValueError):
        return clean, None, "receipt is missing, inaccessible, or linked"
    if len(raw) > limit:
        return clean, None, "receipt exceeds 2MB verification bound"
    return clean, raw, None


def _verify_embedded_receipt_digest(
    doc: dict[str, Any],
) -> tuple[str | None, bool | None]:
    for field in ("evaluation_sha256", "manifest_sha256", "receipt_sha256"):
        val = doc.get(field)
        if not isinstance(val, str):
            continue
        if not _REQUEST_DIGEST.fullmatch(val):
            return field, False
        exclude = {field} | ({"source_path"} if field == "manifest_sha256" else set())
        body = {k: v for k, v in doc.items() if k not in exclude}
        return field, compat_sha(body) == val
    return None, None


def verify_workspace_receipt(
    root: Path, rel_path: str, *, expected_sha256: str | None = None
) -> dict[str, Any]:
    """Verify receipt signatures against a host-configured trust root."""
    from .enterprise_receipts import DSSE_SCHEMA, _json_loads

    clean, raw, error = _read_bounded_receipt(root, rel_path)
    result = {"schema": RECEIPT_VERIFY_SCHEMA, "path": clean, "verified": False}
    if error is not None or raw is None:
        return {**result, "status": "INVALID", "reason": error}
    file_sha = sha256(raw).hexdigest()
    result["file_sha256"] = file_sha
    if expected_sha256 is not None and file_sha != str(expected_sha256).strip().lower():
        return {
            **result,
            "status": "INVALID",
            "reason": "file SHA-256 does not match expected_sha256",
        }
    try:
        doc = _json_loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return {
            **result,
            "status": "INVALID",
            "reason": "receipt is not valid UTF-8 JSON",
        }
    if not isinstance(doc, dict):
        return {
            **result,
            "status": "INVALID",
            "reason": "receipt root must be a JSON object",
        }
    if doc.get("schema") == DSSE_SCHEMA:
        return {**result, **_verify_workspace_signature(doc)}
    return _unsigned_integrity(doc, result)


def _unsigned_integrity(doc: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    try:
        field, matches = _verify_embedded_receipt_digest(doc)
    except (ValueError, RecursionError):
        return {
            **result,
            "status": "INVALID",
            "reason": "receipt digest input cannot be canonicalized",
        }
    return {
        **result,
        "status": "UNSIGNED" if matches else "INVALID",
        "reason": "receipt is unsigned"
        if matches
        else "receipt digest is missing or invalid",
        "embedded_digest_field": field,
        "embedded_digest_verified": matches,
        "authority": {"grants_release_approval": False},
    }


def _verify_workspace_signature(doc: dict[str, Any]) -> dict[str, Any]:
    from .enterprise_receipts import EnterpriseReceiptError, verify_receipt_v2_envelope

    if not doc.get("signatures"):
        return {"status": "INVALID", "reason": "DSSE signature is missing"}
    trust = os.environ.get("FACTORY_MCP_RECEIPT_TRUST_ROOT")
    if not trust or not Path(trust).is_absolute():
        return {
            "status": "UNTRUSTED",
            "reason": "host receipt trust root is unavailable",
        }
    try:
        signature = verify_receipt_v2_envelope(doc, Path(trust))
    except EnterpriseReceiptError as exc:
        return {"status": "INVALID", "reason": exc.code}
    return {"status": "VERIFIED", "verified": True, "signature": signature}


def _markdown_data(value: object) -> str:
    return "".join(
        f"&#{ord(char)};" if char in string.punctuation else char
        for char in " ".join(str(value).split())
    )


def render_pr_cockpit_markdown(
    report: dict[str, Any],
    *,
    brick_router: dict[str, Any] | None = None,
    waiver_evaluation: dict[str, Any] | None = None,
    roi: dict[str, Any] | None = None,
) -> str:
    """Render an idempotent Sticky PR Cockpit Markdown comment from verified local facts."""
    verdict = _markdown_data(report.get("verdict") or "UNKNOWN")
    audit_sha = _markdown_data(str(report.get("audit_sha256") or "unsealed")[:16])
    findings = report.get("findings") or []
    lines = [
        "<!-- code-factory-cockpit -->",
        f"## Code Factory PR Cockpit — `{verdict}`",
        "",
        f"- **Receipt digest:** `{audit_sha}` | **Static findings:** `{len(findings)}`",
    ]
    if waiver_evaluation:
        lines.append(
            f"- **Time-bounded waivers:** `{_markdown_data(waiver_evaluation.get('waived_count', 0))}` active, "
            f"`{len(waiver_evaluation.get('expired_waivers', []))}` expired (fail-closed), "
            f"`{len(waiver_evaluation.get('invalid_waivers', []))}` invalid"
        )
    if roi and roi.get("measured_pairs"):
        lines.append(
            f"- **Measured paired ROI:** `{_markdown_data(roi.get('measured_pairs'))}` pair(s), "
            f"tokens delta `{_markdown_data(roi.get('token_delta', 'n/a'))}`, wall delta `{_markdown_data(roi.get('elapsed_delta_ms', 'n/a'))} ms`"
        )
    if brick_router and isinstance(brick_router.get("bricks"), list):
        lines.extend(
            [
                "",
                "| Brick | Status | Matched Files | Reason |",
                "| --- | --- | ---: | --- |",
            ]
        )
        for b in brick_router["bricks"]:
            lines.append(
                f"| **{_markdown_data(b.get('label', b.get('brick')))}** | `{_markdown_data(b.get('status', 'skipped'))}` "
                f"| {_markdown_data(b.get('matched_count', 0))} | {_markdown_data(b.get('reason', ''))} |"
            )
    lines.extend(
        [
            "",
            "_Local deterministic evidence only — human review required before merge._",
        ]
    )
    return "\n".join(lines) + "\n"


PROJECT_SHARE_SCHEMA = "factory.project-share-report.v1"
SHARE_PLATFORMS = ("x", "linkedin", "bluesky", "reddit", "markdown")
_SHARE_REPO_URL = "https://github.com/zrk222/code-factory"
_SHARE_BRICKS: tuple[tuple[str, str], ...] = (
    ("factory", "Code Factory"),
    ("specline", "SpecLine"),
    ("forge", "ForgeLine"),
    ("hsf", "HSF"),
    ("prestige", "Prestige"),
    ("appforge", "AppForge"),
    ("redteam", "RED-TEAM"),
)


def _sanitize_project_label(raw, include_project_name):
    if not include_project_name or not isinstance(raw, str):
        return "Private Project"
    label = " ".join(raw.split())
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}", label):
        return "Private Project"
    return label


def _current_share_file(workspace, entry, agui):
    relative = agui._agy_relative(workspace, entry.get("path"))
    if not relative or relative != entry["path"]:
        return False
    try:
        path = workspace / relative
        if not path.is_file() or path.stat().st_size > agui._AGY_MAX_FILE_BYTES:
            return False
        with path.open("rb") as stream:
            data = stream.read(agui._AGY_MAX_FILE_BYTES + 1)
    except OSError:
        return False
    return len(data) <= agui._AGY_MAX_FILE_BYTES and sha256(
        data
    ).hexdigest() == entry.get("source_sha256")


def _matched_check_paths(workspace, check, live):
    if not check.get("receipt_bound") or check.get("thread_state") not in (
        None,
        "match",
    ):
        return set()
    routed = []
    context = live._review_context(workspace, check, routed_paths=routed)
    if (
        context.get("impact", {}).get("dependencies")
        and check.get("dependency_check") != "PASS"
    ):
        return set()
    paths = set(routed)
    return (
        paths
        if context["state"] == "match" and context["count"] == len(paths)
        else set()
    )


def _share_check_matches(workspace, check, paths, live):
    return bool(paths) and _matched_check_paths(workspace, check, live) == paths


def _brief_panel_matches(workspace, panel, paths, agui):
    entries = panel["files"]
    if len(entries) != panel["totals"]["files"]:
        return False
    if entries and {row["path"] for row in entries} != paths:
        return False
    return all(
        row.get("state") == "audited"
        and not row.get("findings")
        and not row.get("omitted")
        and _current_share_file(workspace, row, agui)
        for row in entries
    )


def _brief_candidate(check, live):
    return (
        check.get("scope") == "staged"
        and check.get("verdict") == "PASS"
        and live._weekly_digest(check.get("receipt_sha256"))
        and check.get("receipt_bound") is True
        and not check.get("external")
        and not check.get("file_limits")
        and all(
            row["state"] == "REVIEW_REQUIRED" and row["covered"] == row["sources"]
            for row in check.get("worker_coverage", ())
        )
        and check.get("dependency_check") != "BLOCK"
    )


def staged_brief_receipt(workspace, panel, agui):
    """A local hint for the current index only. Never authorizes a gate."""
    from . import live_activity as live

    try:
        operations, check = live._workspace_operations(workspace, strict=True)
        if not check or not _brief_candidate(check, live):
            return None
        if any(row["status"] == "running" for row in operations):
            return None
        paths = _matched_check_paths(workspace, check, live)
        if not paths or not _brief_panel_matches(workspace, panel, paths, agui):
            return None
        git = partial(_check_git, workspace, time.monotonic() + 1.6, offline=True)
        if _check_dirty(git, None):
            return None
        receipt = {"receipt_sha256": check["receipt_sha256"], "files": len(paths)}
        if check.get("worker_coverage"):
            receipt["worker_review_required"] = True
        return receipt
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _share_activity(workspace, paths):
    from . import live_activity as live

    rows, check = live._workspace_operations(workspace)
    activity = live._command_activity(rows)
    states = {
        "RUNNING": "running",
        "COMPLETE": "complete",
        "RESOLVED": "complete",
        "REVIEWED": "review",
        "ATTENTION": "error",
        "INTERRUPTED": "error",
        "IDLE": "idle",
    }
    bricks = {
        key: states.get(live._brick_line(key, activity)[0], "review")
        for key, _ in _SHARE_BRICKS
    }
    verdict = (check or {}).get("verdict")
    if verdict == "PASS" and not _share_check_matches(workspace, check, paths, live):
        verdict = "INCOMPLETE"
    return verdict, bricks


def _share_verdict(files, blocking, findings, daily, bricks, complete):
    if blocking > 0 or daily == "BLOCK" or "error" in bricks.values():
        return "BLOCKED"
    if not complete or findings or daily not in {None, "PASS"}:
        return "NEEDS REVIEW"
    if {"review", "running"}.intersection(bricks.values()):
        return "NEEDS REVIEW"
    if not files:
        return "AUDIT READY"
    return "VERIFIED CLEAN" if daily == "PASS" else "NEEDS REVIEW"


def _collect_project_share_metrics(workspace: Path) -> dict[str, Any]:
    from . import agui

    panel = agui.antigravity_panel(workspace)
    totals = panel["totals"]
    entries = panel["files"]
    audited = [
        row
        for row in entries
        if row.get("state") == "audited" and _current_share_file(workspace, row, agui)
    ]
    files_audited = len(audited)
    clean_files = sum(
        not row.get("findings") and not row.get("omitted") for row in audited
    )
    complete = files_audited == len(entries) == totals["files"]
    blocking = int(totals.get("blocking", 0))
    new_findings = int(totals.get("new", 0))
    total_findings = int(totals.get("findings", 0))
    daily_verdict, bricks = _share_activity(workspace, {row["path"] for row in audited})
    verdict = _share_verdict(
        files_audited,
        blocking,
        total_findings or new_findings or clean_files != files_audited,
        daily_verdict,
        bricks,
        complete,
    )
    clean_rate = (
        round(clean_files * 100 / files_audited)
        if complete and files_audited and verdict == "VERIFIED CLEAN"
        else None
    )
    active_bricks = sum(1 for st in bricks.values() if st in {"complete", "running"})
    return {
        "verdict": verdict,
        "daily_verdict": daily_verdict,
        "files_audited": files_audited,
        "clean_files": clean_files,
        "clean_rate_pct": clean_rate,
        "blocking_findings": blocking,
        "new_findings": new_findings,
        "total_findings": total_findings,
        "bricks": bricks,
        "active_bricks_count": active_bricks,
    }


def _share_ring(facts, verdict):
    rate = facts.get("clean_rate_pct")
    rate_text = (
        f"{rate}%"
        if isinstance(rate, int)
        else ("100%" if verdict == "VERIFIED CLEAN" else "—")
    )
    ratio = (
        (rate / 100.0)
        if isinstance(rate, int)
        else (1.0 if verdict == "VERIFIED CLEAN" else 0.0)
    )
    circ = 2 * 3.14159265 * 62
    offset = round(circ * (1.0 - max(0.0, min(1.0, ratio))), 2)
    ring_center = (
        "&#10003;"
        if verdict == "VERIFIED CLEAN" and (rate is None or rate == 100)
        else _xml_escape(rate_text, quote=True)
    )

    return rate_text, circ, offset, ring_center


_SHARE_BRICK_COLORS = {
    "complete": ("#064e3b", "#10b981", "#ecfdf5"),
    "running": ("#1e3a8a", "#38bdf8", "#cbd5e1"),
    "error": ("#7f1d1d", "#ef4444", "#cbd5e1"),
}


def _share_brick_nodes(facts):
    bricks_map = facts.get("bricks") if isinstance(facts.get("bricks"), dict) else {}
    brick_nodes = []
    for idx, (key, label) in enumerate(_SHARE_BRICKS):
        bx = 64 + idx * 154
        st = str(bricks_map.get(key) or "idle")
        b_fill, b_stroke, b_txt = _SHARE_BRICK_COLORS.get(
            st, ("#1e293b", "#334155", "#cbd5e1")
        )
        brick_nodes.append(
            f'  <rect x="{bx}" y="456" width="142" height="44" rx="10" fill="{b_fill}" stroke="{b_stroke}" stroke-width="1.5"/>\n'
            f'  <text x="{bx + 71}" y="483" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" fill="{b_txt}">{_xml_escape(label, quote=True)}</text>'
        )
    return "\n".join(brick_nodes)


def _share_number(facts, key):
    return int(facts.get(key) or 0)


def render_project_share_svg(facts: dict[str, Any]) -> str:
    """Render a privacy-safe 1200x630 OpenGraph SVG social media audit card."""
    verdict = str(facts.get("verdict") or "AUDIT READY")
    palette = {
        "VERIFIED CLEAN": ("#10b981", "#064e3b", "#6ee7b7"),
        "NEEDS REVIEW": ("#f59e0b", "#78350f", "#fcd34d"),
        "BLOCKED": ("#ef4444", "#7f1d1d", "#fca5a5"),
        "AUDIT READY": ("#38bdf8", "#0c4a6e", "#bae6fd"),
    }
    accent, pill_bg, pill_fg = palette.get(verdict, ("#38bdf8", "#0c4a6e", "#bae6fd"))
    project = _xml_escape(str(facts.get("project") or "Local Project"), quote=True)
    verdict_xml = _xml_escape(verdict, quote=True)
    sha_short = _xml_escape(str(facts.get("evidence_sha256") or "")[:16], quote=True)
    files = _share_number(facts, "files_audited")
    blocking = _share_number(facts, "blocking_findings")
    fresh = _share_number(facts, "new_findings")
    rate_text, circ, offset, ring_center = _share_ring(facts, verdict)
    bricks_svg = _share_brick_nodes(facts)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="cf-title cf-desc">\n'
        f'  <title id="cf-title">Code Factory Audit Report — {project}</title>\n'
        f'  <desc id="cf-desc">Privacy-safe Code Factory audit report: {verdict_xml}. {files} files audited, {blocking} blocking, {fresh} new findings.</desc>\n'
        "  <defs>\n"
        '    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">\n'
        '      <stop offset="0%" stop-color="#0b1120"/>\n'
        '      <stop offset="100%" stop-color="#111827"/>\n'
        "    </linearGradient>\n"
        '    <radialGradient id="glow" cx="0.88" cy="0.16" r="0.55">\n'
        f'      <stop offset="0%" stop-color="{accent}" stop-opacity="0.24"/>\n'
        f'      <stop offset="100%" stop-color="{accent}" stop-opacity="0"/>\n'
        "    </radialGradient>\n"
        "  </defs>\n"
        '  <rect width="1200" height="630" rx="28" fill="url(#bg)"/>\n'
        '  <rect width="1200" height="630" rx="28" fill="url(#glow)"/>\n'
        '  <rect x="24" y="24" width="1152" height="582" rx="22" fill="none" stroke="#1e293b" stroke-width="2"/>\n'
        '  <text x="64" y="86" font-family="Segoe UI, Arial, sans-serif" font-size="20" font-weight="700" letter-spacing="2" fill="#94a3b8">CODE FACTORY · PROJECT AUDIT REPORT</text>\n'
        f'  <rect x="874" y="54" width="262" height="46" rx="23" fill="{pill_bg}" stroke="{accent}" stroke-width="2"/>\n'
        f'  <text x="1005" y="84" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="18" font-weight="800" fill="{pill_fg}">{verdict_xml}</text>\n'
        f'  <text x="64" y="168" font-family="Segoe UI, Arial, sans-serif" font-size="52" font-weight="800" fill="#f8fafc">{project}</text>\n'
        '  <text x="64" y="206" font-family="Segoe UI, Arial, sans-serif" font-size="21" fill="#94a3b8">Deterministic local code audit &amp; contract verification</text>\n'
        '  <circle cx="1010" cy="236" r="62" fill="none" stroke="#1e293b" stroke-width="12"/>\n'
        f'  <circle cx="1010" cy="236" r="62" fill="none" stroke="{accent}" stroke-width="12" stroke-linecap="round" stroke-dasharray="{circ:.2f}" stroke-dashoffset="{offset}" transform="rotate(-90 1010 236)"/>\n'
        f'  <text x="1010" y="247" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="34" font-weight="800" fill="#f8fafc">{ring_center}</text>\n'
        '  <text x="1010" y="326" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" letter-spacing="1.5" fill="#94a3b8">CLEAN SCORE</text>\n'
        '  <rect x="64" y="254" width="194" height="122" rx="16" fill="#0f172a" stroke="#1e293b" stroke-width="1.5"/>\n'
        '  <text x="86" y="294" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" fill="#94a3b8">FILES AUDITED</text>\n'
        f'  <text x="86" y="348" font-family="Segoe UI, Arial, sans-serif" font-size="42" font-weight="800" fill="#f8fafc">{files}</text>\n'
        '  <rect x="274" y="254" width="194" height="122" rx="16" fill="#0f172a" stroke="#1e293b" stroke-width="1.5"/>\n'
        '  <text x="296" y="294" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" fill="#94a3b8">BLOCKERS</text>\n'
        f'  <text x="296" y="348" font-family="Segoe UI, Arial, sans-serif" font-size="42" font-weight="800" fill="{"#ef4444" if blocking else "#10b981"}">{blocking}</text>\n'
        '  <rect x="484" y="254" width="194" height="122" rx="16" fill="#0f172a" stroke="#1e293b" stroke-width="1.5"/>\n'
        '  <text x="506" y="294" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" fill="#94a3b8">NEW FINDINGS</text>\n'
        f'  <text x="506" y="348" font-family="Segoe UI, Arial, sans-serif" font-size="42" font-weight="800" fill="{"#f59e0b" if fresh else "#f8fafc"}">{fresh}</text>\n'
        '  <rect x="694" y="254" width="194" height="122" rx="16" fill="#0f172a" stroke="#1e293b" stroke-width="1.5"/>\n'
        '  <text x="716" y="294" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" fill="#94a3b8">CLEAN RATE</text>\n'
        f'  <text x="716" y="348" font-family="Segoe UI, Arial, sans-serif" font-size="42" font-weight="800" fill="{accent}">{_xml_escape(rate_text, quote=True)}</text>\n'
        '  <text x="64" y="434" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" letter-spacing="1.5" fill="#94a3b8">VERIFICATION PIPELINE</text>\n'
        f"{bricks_svg}\n"
        '  <line x1="64" y1="532" x2="1136" y2="532" stroke="#1e293b" stroke-width="1.5"/>\n'
        f'  <text x="64" y="572" font-family="Segoe UI, Arial, sans-serif" font-size="17" fill="#94a3b8">Local audit summary · Review any custom label before sharing · SHA-256 {sha_short}</text>\n'
        '  <text x="1136" y="572" text-anchor="end" font-family="Segoe UI, Arial, sans-serif" font-size="17" font-weight="700" fill="#38bdf8">github.com/zrk222/code-factory</text>\n'
        "</svg>\n"
    )


def _trim_post(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _render_share_posts(
    facts: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    project = str(facts["project"])
    verdict = str(facts["verdict"])
    files = int(facts["files_audited"])
    blocking = int(facts["blocking_findings"])
    fresh = int(facts["new_findings"])
    rate = facts["clean_rate_pct"]
    rate_str = f"{rate}% clean" if isinstance(rate, int) else verdict
    sha_short = str(facts["evidence_sha256"])[:12]

    x_post = _trim_post(
        f"Audited {project} with Code Factory: {verdict} ({files} files, {blocking} blockers, {rate_str}). "
        f"Local audit summary · SHA-256 {sha_short} {_SHARE_REPO_URL} #CodeFactory #DevSecOps",
        280,
    )
    bsky_post = _trim_post(
        f"Code Factory audit for {project}: {verdict} — {files} files audited, {blocking} blocking findings, {rate_str}. "
        f"Deterministic local verification · SHA-256 {sha_short} {_SHARE_REPO_URL} #CodeFactory",
        300,
    )
    linkedin_post = (
        f"Project Audit Report — {project} ({verdict})\n\n"
        "Ran deterministic local verification with Code Factory:\n"
        f"• Status: {verdict}\n"
        f"• Files audited: {files} ({rate_str})\n"
        f"• Blocking findings: {blocking} | New findings: {fresh}\n"
        f"• Review your optional public label before sharing\n"
        f"• Evidence SHA-256: {sha_short}\n\n"
        f"Deterministic local auditing for daily engineering workflows: {_SHARE_REPO_URL}\n"
        "#CodeFactory #DevSecOps #SoftwareEngineering #CleanCode"
    )
    reddit_title = f"[Code Factory Audit] {project}: {verdict} ({files} files, {blocking} blockers)"
    reddit_body = (
        f"### Code Factory Project Audit — {project}\n\n"
        f"- **Verdict:** `{verdict}`\n"
        f"- **Files audited:** `{files}` (`{rate_str}`)\n"
        f"- **Blocking findings:** `{blocking}` | **New findings:** `{fresh}`\n"
        f"- **Evidence SHA-256:** `{facts['evidence_sha256']}`\n"
        "- **Scope** — Aggregate metrics and your optional public label.\n"
        f"- **Scope note:** {facts['scope_limit']}\n\n"
        f"Tool: {_SHARE_REPO_URL}"
    )
    brick_rows = "\n".join(
        f"| {label} | `{facts['bricks'].get(key, 'idle')}` |"
        for key, label in _SHARE_BRICKS
    )
    markdown = (
        f"# Code Factory Audit Report — {project}\n\n"
        f"> **Verdict:** `{verdict}` · **Clean Score:** `{rate_str}` · **SHA-256:** `{sha_short}`\n\n"
        "| Metric | Value |\n"
        "| --- | ---: |\n"
        f"| Files audited | `{files}` |\n"
        f"| Blocking findings | `{blocking}` |\n"
        f"| New findings | `{fresh}` |\n"
        f"| Clean rate | `{rate_str}` |\n\n"
        "## Verification Pipeline\n\n"
        "| Brick | State |\n"
        "| --- | --- |\n"
        f"{brick_rows}\n\n"
        "## Privacy & Evidence Boundary\n\n"
        "- Aggregate metrics and an optional public label. Check the label before sharing.\n"
        f"- Canonical evidence SHA-256: `{facts['evidence_sha256']}`\n"
        f"- {facts['scope_limit']}\n\n"
        f"Generated locally with [Code Factory]({_SHARE_REPO_URL}).\n"
    )
    posts: dict[str, Any] = {
        "x": x_post,
        "linkedin": linkedin_post,
        "bluesky": bsky_post,
        "reddit": {"title": reddit_title, "body": reddit_body},
        "markdown": markdown,
    }
    share_urls = {
        "x": f"https://x.com/intent/tweet?text={_url_quote(x_post)}",
        "linkedin": f"https://www.linkedin.com/feed/?shareActive=true&text={_url_quote(linkedin_post)}",
        "bluesky": f"https://bsky.app/intent/compose?text={_url_quote(bsky_post)}",
        "reddit": f"https://www.reddit.com/submit?title={_url_quote(reddit_title)}&text={_url_quote(reddit_body)}",
    }
    return posts, share_urls


def _write_share_pack(
    workspace: Path,
    out_dir: Path | str,
    facts: dict[str, Any],
    svg: str,
    markdown: str,
) -> dict[str, str]:
    raw_out = Path(out_dir)
    if raw_out.is_absolute() or ".." in raw_out.parts:
        raise ValueError("out_dir must be a workspace-relative directory without '..'")

    cursor = workspace
    for part in raw_out.parts:
        cursor = cursor / part
        if cursor.exists() and is_workspace_link(cursor):
            raise ValueError("out_dir must not traverse a symlink or junction")
    target_dir = (workspace / raw_out).resolve()
    if not target_dir.is_relative_to(workspace):
        raise ValueError("out_dir must remain inside the workspace")
    target_dir.mkdir(parents=True, exist_ok=True)
    stem = f"audit-share-{facts['evidence_sha256'][:12]}"
    written: dict[str, str] = {}
    for ext, content in (
        (
            "json",
            json.dumps(facts, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        ),
        ("svg", svg),
        ("md", markdown),
    ):
        dest = target_dir / f"{stem}.{ext}"
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_dir,
            prefix=".cf-share-",
            delete=False,
        ) as handle:
            tmp = Path(handle.name)
            handle.write(content)
        try:
            tmp.replace(dest)
        finally:
            tmp.unlink(missing_ok=True)
        written[ext] = dest.relative_to(workspace).as_posix()
    return written


def build_project_share_report(
    root: Path | str,
    *,
    project_name: str | None = None,
    platform: str = "all",
    include_project_name: bool | None = None,
    out_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Build a privacy-safe, hash-bound project audit report for social media sharing."""
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise ValueError("workspace root must be an existing directory")
    norm_platform = str(platform or "all").strip().lower()
    if norm_platform not in ("all", *SHARE_PLATFORMS):
        raise ValueError(f"platform must be one of: all, {', '.join(SHARE_PLATFORMS)}")
    metrics = _collect_project_share_metrics(workspace)
    project = _sanitize_project_label(project_name, include_project_name is not False)
    core = {
        "schema": PROJECT_SHARE_SCHEMA,
        "project": project,
        **metrics,
        "privacy": {
            "contains_source_code": False,
            "contains_file_paths": False,
            "contains_secrets": False,
            "contains_prompts_or_logs": False,
            "contains_user_identity": False,
            "anonymous_project": project == "Private Project",
            "label_review_required": project != "Private Project",
        },
        "authority": {
            "share": True,
            "approval": False,
            "merge": False,
            "deployment": False,
            "production_certificate": False,
        },
        "scope_limit": (
            "Summary of local static/live audit state only. Not a production-readiness, "
            "compliance, or third-party security certificate."
        ),
    }
    facts = {
        **core,
        "evidence_sha256": sha256(_canonical(core).encode("utf-8")).hexdigest(),
    }
    svg = render_project_share_svg(facts)
    all_posts, share_urls = _render_share_posts(facts)
    selected_posts = (
        all_posts
        if norm_platform == "all"
        else {norm_platform: all_posts[norm_platform]}
    )
    result: dict[str, Any] = {
        "marker": "FACTORY_PROJECT_SHARE_READY",
        "report": facts,
        "svg": svg,
        "posts": selected_posts,
        "share_urls": share_urls,
    }
    if out_dir is not None:
        result["paths"] = _write_share_pack(
            workspace, out_dir, facts, svg, all_posts["markdown"]
        )
    return result


_RECALL_MANIFEST = "docs/evidence/recall-registered-exposed-161-manifest.json"
_WORKER_IMAGE = "deploy/deep-adapters/Dockerfile"


def _brief_read(root, path):
    clean, raw, error = _read_bounded_receipt(root, path)
    if error or clean != path:
        raise ValueError(error or "Noncanonical target")
    return raw


def _brief_index(files, paths, targets, limit):
    from . import architecture_guard as guard
    from .import_context import context_call_evidence

    modules = {
        p[12:-3].replace("/", "."): p for p in paths if p.startswith("factoryline/")
    }
    stems = {Path(p).stem.encode() for p in targets}
    imports_pattern = re.compile(
        rb"\b(?:from|import) [^\n]*\b(" + b"|".join(map(re.escape, stems)) + rb")\b"
    )
    callers = {p: [] for p in targets}
    tests, remaining_bytes = set(), 8_000_000
    for path in paths:
        raw = files[path]
        if path.startswith("tests/"):
            if Path(path).stem[5:].encode() in stems or imports_pattern.search(raw):
                tests.add("pytest -q " + path)
            continue
        if not imports_pattern.search(raw):
            continue
        remaining_bytes -= len(raw)
        if remaining_bytes < 0:
            raise ValueError("Preflight importer budget exceeded")
        try:
            tree = ast.parse(raw)
        except SyntaxError:
            continue
        name = path[12:-3].replace("/", ".")
        package = "factoryline." + name.rpartition(".")[0]
        edges = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                edges.update(guard._package_imports(node, package.rstrip(".")))
        imports = guard._resolved_edges(edges, modules, name)
        imported = {modules[m] for m in imports}
        calls = context_call_evidence(path, tree, True)[1]
        for target in sorted(imported.intersection(targets)):
            remaining = limit - len(callers[target])
            matches = [
                f"{path}:{line} ({symbol})"
                for symbol, choices, _, line in calls
                if target in choices
            ]
            callers[target].extend((matches or [path])[:remaining])
    return guard._MODULARITY_LIMITS["lines"], callers, sorted(tests)


def _brief_target(path, raw, policy, bounds, callers, worker):
    lines = len(raw.splitlines())
    budgets = policy.get("file_size_guard", {}).get("files", {})
    cap = budgets.get(path, {}).get("max_lines", 1000)
    grade = "ABCDF"[sum(lines > bound for bound in bounds)]
    reachable = path in worker
    item = dict(
        path=path,
        lines_current=lines,
        lines_cap=cap,
        grade=grade,
        grade_scope="lines",
        headroom_lines=cap - lines,
        worker_reachable=reachable,
        risk_tier="apex" if reachable else "base",
        one_hop_callers=callers,
        forbidden_imports=["factoryline.cli", "factoryline.mcp"],
    )
    if cap - lines <= 50 or grade != "A":
        item["edit_guidance"] = "hook_only_extract_logic_to_leaf"
    return item


def _brief_inputs(root, targets):
    env = repo.git_environment_without_overrides()
    git = partial(repo.run_workspace_git, root, env=env)
    head = git("rev-parse", "--verify", "HEAD").strip().decode()
    tracked = git("ls-files", "-z").decode().split("\0")
    sources = {p for p in tracked if re.match(r"(factoryline/|tests/test_).*\.py$", p)}
    paths = sorted(sources.union(targets))
    if len(paths) > 2000:
        raise ValueError("Preflight source count exceeded")
    inputs = ["architecture-policy.json", "architecture-boundaries.json"]
    inputs.extend((_WORKER_IMAGE, _RECALL_MANIFEST))
    files, remaining = {}, 64_000_000
    for path in paths + [p for p in inputs if (root / p).exists()]:
        files[path] = _brief_read(root, path)
        remaining -= len(files[path])
        if remaining < 0:
            raise ValueError("Preflight source budget exceeded")
    hashes = {p: sha256(data).hexdigest() for p, data in files.items()}
    return paths, files, [str(root), head, hashes]


def _brief_payload(root, paths, files, targets, limit, recall):
    from .architecture_health import _module_classification

    policy = json.loads(files.get("architecture-policy.json", b"{}"))
    budgets = policy.get("budgets", {})
    domains = _module_classification(root, paths)[1]
    bounds, callers, tests = _brief_index(files, paths, targets, limit)
    worker = files.get(_WORKER_IMAGE, b"").decode().split()
    manifest = json.loads(files.get(_RECALL_MANIFEST, b"{}"))
    warnings = []
    for row in manifest.get("recall_warnings", []):
        if row.get("applies_to") in targets:
            warnings.append({k: row[k] for k in ("recall_id", "applies_to", "summary")})
    core = list(domains.values()).count("core")
    guardrails = dict(
        core_modules=dict(current=core, cap=budgets.get("max_core_modules", 140)),
        max_cycle_size=budgets.get("max_import_cycle", 1),
        max_c901_complexity=10,
        worker_closure_bytes_cap=1260000,
    )
    details = [
        _brief_target(p, files[p], policy, bounds, callers[p], worker) for p in targets
    ]
    return dict(
        schema_version="1",
        cached=False,
        repo_guardrails=guardrails,
        targets=details,
        recall_warnings=warnings[:recall],
        recommended_tests=tests[:5],
        verify_command="factory check --staged --json",
    )


_PREFLIGHT_CACHE = {}


def _validate_brief(target_paths, max_callers_per_file, max_recall_items):
    if not isinstance(target_paths, list) or not 1 <= len(target_paths) <= 8:
        raise ValueError("Expected one to eight targets")
    for path in target_paths:
        if not isinstance(path, str) or not re.fullmatch(r"[\w-][\w./-]{0,159}", path):
            raise ValueError("Invalid target path")
    for value, cap in ((max_callers_per_file, 8), (max_recall_items, 5)):
        if type(value) is not int or not 0 <= value <= cap:
            raise ValueError("Invalid preflight limit")


def factory_preflight_brief(
    root, target_paths, max_callers_per_file=8, max_recall_items=5
):
    """Return bounded local steering hints without running workspace code."""
    root = Path(root).resolve()
    _validate_brief(target_paths, max_callers_per_file, max_recall_items)
    targets = sorted(set(target_paths))
    paths, files, identity = _brief_inputs(root, targets)
    digest = _response_digest(
        [identity, targets, max_callers_per_file, max_recall_items]
    )
    if digest in _PREFLIGHT_CACHE:
        return dict(json.loads(_PREFLIGHT_CACHE[digest]), cached=True)
    packet = _brief_payload(
        root, paths, files, targets, max_callers_per_file, max_recall_items
    )
    packet["brief_sha"] = digest
    while len(_canonical(packet).encode()) > 3600:
        lists = [packet["recommended_tests"], packet["recall_warnings"]]
        lists.extend(t["one_hop_callers"] for t in packet["targets"])
        if not any(lists):
            raise ValueError("Target scope exceeds the brief budget")
        max(lists, key=len).pop()
    if len(_PREFLIGHT_CACHE) >= 16:
        _PREFLIGHT_CACHE.clear()
    _PREFLIGHT_CACHE[digest] = _canonical(packet)
    return json.loads(_PREFLIGHT_CACHE[digest])
