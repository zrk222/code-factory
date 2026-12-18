"""Deterministic retry and cache hints for one-shot MCP responses.

The hints are client-facing metadata only.  They do not create a replay
ledger, deduplicate requests on the server, or change the read-only MCP
authority boundary.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any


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


def _strip_dot_slash(value: Any) -> str:
    clean = str(value or "").replace("\\", "/").strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean


def _read_bounded_receipt(
    root: Path, rel_path: str
) -> tuple[str, bytes | None, str | None]:
    workspace = Path(root).resolve()
    clean = _strip_dot_slash(rel_path)
    if not clean or clean.startswith("/") or ".." in clean.split("/"):
        raise ValueError("receipt path must stay inside the workspace")
    target = (workspace / clean).resolve()
    try:
        target.relative_to(workspace)
    except ValueError as exc:
        raise ValueError("receipt path escapes workspace") from exc
    if not target.is_file() or target.is_symlink():
        return clean, None, "receipt file missing or symlinked"
    raw = target.read_bytes()
    if len(raw) > 2_000_000:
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
        canonical = json.dumps(
            body, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return field, sha256(canonical).hexdigest() == val
    return None, None


def verify_workspace_receipt(
    root: Path, rel_path: str, *, expected_sha256: str | None = None
) -> dict[str, Any]:
    """Verify a workspace JSON receipt's file hash and embedded self-digest fail-closed."""
    clean, raw, err = _read_bounded_receipt(root, rel_path)
    if err is not None or raw is None:
        return {
            "schema": RECEIPT_VERIFY_SCHEMA,
            "path": clean,
            "verified": False,
            "reason": err,
        }
    file_sha = sha256(raw).hexdigest()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {
            "schema": RECEIPT_VERIFY_SCHEMA,
            "path": clean,
            "file_sha256": file_sha,
            "verified": False,
            "reason": "receipt is not valid UTF-8 JSON",
        }
    if not isinstance(doc, dict):
        return {
            "schema": RECEIPT_VERIFY_SCHEMA,
            "path": clean,
            "file_sha256": file_sha,
            "verified": False,
            "reason": "receipt root must be a JSON object",
        }
    reasons: list[str] = []
    if expected_sha256 is not None:
        exp = str(expected_sha256).strip().lower()
        if not _REQUEST_DIGEST.fullmatch(exp) or file_sha != exp:
            reasons.append("file SHA-256 does not match expected_sha256")
    embedded_field, embedded_match = _verify_embedded_receipt_digest(doc)
    if embedded_match is False:
        reasons.append(
            f"embedded {embedded_field} failed canonical digest verification"
        )
    return {
        "schema": RECEIPT_VERIFY_SCHEMA,
        "path": clean,
        "file_sha256": file_sha,
        "embedded_digest_field": embedded_field,
        "embedded_digest_verified": embedded_match,
        "verified": not reasons,
        "reasons": reasons,
        "authority": {"grants_release_approval": False},
    }


def render_pr_cockpit_markdown(
    report: dict[str, Any],
    *,
    brick_router: dict[str, Any] | None = None,
    waiver_evaluation: dict[str, Any] | None = None,
    roi: dict[str, Any] | None = None,
) -> str:
    """Render an idempotent Sticky PR Cockpit Markdown comment from verified local facts."""
    verdict = str(report.get("verdict") or "UNKNOWN")
    audit_sha = str(report.get("audit_sha256") or "unsealed")[:16]
    findings = report.get("findings") or []
    lines = [
        "<!-- code-factory-cockpit -->",
        f"## Code Factory PR Cockpit — `{verdict}`",
        "",
        f"- **Receipt digest:** `{audit_sha}` | **Static findings:** `{len(findings)}`",
    ]
    if waiver_evaluation:
        lines.append(
            f"- **Time-bounded waivers:** `{waiver_evaluation.get('waived_count', 0)}` active, "
            f"`{len(waiver_evaluation.get('expired_waivers', []))}` expired (fail-closed), "
            f"`{len(waiver_evaluation.get('invalid_waivers', []))}` invalid"
        )
    if roi and roi.get("measured_pairs"):
        lines.append(
            f"- **Measured paired ROI:** `{roi.get('measured_pairs')}` pair(s), "
            f"tokens delta `{roi.get('token_delta', 'n/a')}`, wall delta `{roi.get('elapsed_delta_ms', 'n/a')} ms`"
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
                f"| **{b.get('label', b.get('brick'))}** | `{b.get('status', 'skipped')}` "
                f"| {b.get('matched_count', 0)} | {b.get('reason', '')} |"
            )
    lines.extend(
        [
            "",
            "_Local deterministic evidence only — human review required before merge._",
        ]
    )
    return "\n".join(lines) + "\n"
