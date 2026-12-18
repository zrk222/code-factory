"""Deterministic retry and cache hints for one-shot MCP responses.

The hints are client-facing metadata only.  They do not create a replay
ledger, deduplicate requests on the server, or change the read-only MCP
authority boundary.
"""

from __future__ import annotations

from hashlib import sha256
import json
import os
import string
from pathlib import Path
import re
import stat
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
    from .repo_coordination import workspace_path_without_links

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
        canonical = json.dumps(
            body, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return field, sha256(canonical).hexdigest() == val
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
