"""Enterprise platform adapters: per-module cache, agent gates, SARIF, DSSE, bundles, polyglot anchors & telemetry.

Zero-network, fail-closed Plane 1 implementation designed for autonomous coding
platforms (Devin, Blitzy, Factory.ai, Mastra) and enterprise AppSec pipelines:

1. ``ModuleCacheIndex``: per-module reverse-dependency invalidation with SHA-256
   and edge-integrity tamper rejection (SQLite WAL, ``BEGIN IMMEDIATE`` writes,
   read-only ``?mode=ro`` reads).
2. ``evaluate_agent_gate`` & ``render_sarif_210``: drop-in stop-hook gate with
   ``>= 1`` BLOCK cap, ``<= 180``-line micro-bundles, fail-closed coverage, and
   SARIF 2.1.0 export.
3. ``create_dsse_passport`` & ``verify_dsse_passport``: DSSE-signed in-toto v1
   verification passports with canonical PAE/base64, exact subject-set matching,
   commit binding, author provenance and active waiver hashes.
4. ``export_waiver_bundle`` & ``import_waiver_bundle``: signed org-wide
   Precision Memory bundles containing only redacted verified references.
5. ``polyglot_structural_anchor``: string-preserving lexer for comment/whitespace-
   invariant structural hash anchors across TS/JS, Go, Rust, SQL, and IaC.
6. ``compute_enterprise_telemetry``: validated deterministic CISO/VP-Eng KPI
   rollups by agent platform without exposing source text.
"""

from __future__ import annotations

import base64
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import threading
import time
from typing import Any, Iterable, Iterator, Mapping, Sequence

from . import CodedRuntimeError, utc_iso as _now
from .continuity import (
    ContinuityError,
    ContinuityPrincipal,
    recall_continuity_metadata_read_only,
)
from .hybrid_retrieval import HybridIndexError, split_source_lines
from .precision_memory import (
    BLOCK_CAP,
    MICRO_BUNDLE_MAX_LINES,
    PRECISION_PURPOSES,
    apply_precision_memory,
    detect_symmetry_gaps,
    finding_anchor,
    micro_bundle,
    route_findings,
)

DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PASSPORT_PREDICATE_TYPE = "https://codefactory.dev/VerificationPassport/v1"
WAIVER_BUNDLE_SCHEMA = "factory.precision-bundle.v1"
AGENT_GATE_SCHEMA = "factory.agent-gate.v1"
TELEMETRY_SCHEMA = "factory.enterprise-telemetry.v1"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
PLATFORMS = frozenset({"devin", "blitzy", "factory_ai", "mastra", "generic"})
PROVENANCES = frozenset({"human", "ai_assisted", "autonomous_agent"})
_VALID_PURPOSES = frozenset(PRECISION_PURPOSES.values())
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SEV_TO_SARIF = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
_POLYGLOT_EXT = {
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".go": "c_style",
    ".rs": "c_style",
    ".sql": "sql",
    ".tf": "hash_brace",
    ".yaml": "yaml",
    ".yml": "yaml",
}
_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:function|class|fn|func|pub\s+fn|resource|module|CREATE\s+(?:TABLE|VIEW|INDEX|FUNCTION))\s+([A-Za-z0-9_\"'\.-]+)",
    re.IGNORECASE,
)


class PlatformAdapterError(CodedRuntimeError):
    """Fail-closed platform adapter error with a stable machine-readable code."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _sha(value: Any) -> str:
    raw = value if isinstance(value, bytes) else _canonical(value)
    return hashlib.sha256(raw).hexdigest()


def _norm_path(rel_path: object) -> str | None:
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        return None
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        return None
    parts = [p for p in PurePosixPath(norm).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


# --------------------------------------------------------------------------
# 1. Per-Module Cache Invalidation Index (SQLite WAL + SHA-256 + Edge Check)
# --------------------------------------------------------------------------

_CACHE_LOCKS_GUARD = threading.Lock()
_CACHE_LOCKS: dict[str, threading.RLock] = {}


def _cache_lock(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _CACHE_LOCKS_GUARD:
        lock = _CACHE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _CACHE_LOCKS[key] = lock
        return lock


def _enable_wal(db: sqlite3.Connection) -> None:
    for attempt in range(8):
        try:
            mode = db.execute("PRAGMA journal_mode").fetchone()
            if mode and str(mode[0]).lower() == "wal":
                return
            db.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt == 7:
                raise
            time.sleep(0.02 * (attempt + 1))


@contextmanager
def _tx(db: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


class ModuleCacheIndex:
    """Per-module reverse-dependency invalidation store with tamper rejection."""

    def __init__(self, path: Path | str):
        self.path = Path(path).resolve()

    def _open_rw(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=15.0, isolation_level=None)
        try:
            db.execute("PRAGMA busy_timeout=15000")
            _enable_wal(db)
            db.execute("PRAGMA synchronous=NORMAL")
            with _tx(db):
                db.execute("""CREATE TABLE IF NOT EXISTS module_entries (
                    rel_path TEXT PRIMARY KEY,
                    source_sha256 TEXT NOT NULL,
                    deps_json TEXT NOT NULL,
                    payload_blob BLOB NOT NULL,
                    entry_sha256 TEXT NOT NULL,
                    updated_at TEXT NOT NULL)""")
                db.execute("""CREATE TABLE IF NOT EXISTS module_edges (
                    importer TEXT NOT NULL,
                    imported TEXT NOT NULL,
                    PRIMARY KEY (importer, imported))""")
                db.execute(
                    "CREATE INDEX IF NOT EXISTS module_edges_rev ON module_edges(imported)"
                )
        except BaseException:
            db.close()
            raise
        return db

    def _open_ro(self) -> sqlite3.Connection | None:
        if not self.path.is_file():
            return None
        try:
            db = sqlite3.connect(
                f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=15.0
            )
            db.execute("PRAGMA busy_timeout=15000")
            return db
        except sqlite3.Error:
            return None

    @staticmethod
    def _entry_digest(
        rel_path: str, source_sha256: str, deps: list[str], payload: bytes
    ) -> str:
        return _sha(
            {
                "rel_path": rel_path,
                "source_sha256": source_sha256,
                "deps": deps,
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
            }
        )

    def put(
        self,
        rel_path: str,
        source_sha256: str,
        deps: Iterable[str],
        payload: bytes,
    ) -> str:
        """Atomically store a module entry and its import edges."""
        norm = _norm_path(rel_path)
        if (
            norm is None
            or not isinstance(source_sha256, str)
            or not source_sha256.strip()
            or not isinstance(payload, bytes)
        ):
            raise PlatformAdapterError(
                "E_CACHE_INPUT", "valid rel_path, source_sha256 and bytes required"
            )
        clean_deps: list[str] = []
        for raw in deps:
            dep = _norm_path(raw)
            if dep is None:
                raise PlatformAdapterError(
                    "E_CACHE_INPUT", f"invalid dependency path: {raw!r}"
                )
            clean_deps.append(dep)
        clean_deps = sorted(set(clean_deps))
        digest = self._entry_digest(norm, source_sha256, clean_deps, payload)
        with _cache_lock(self.path):
            db = self._open_rw()
            try:
                with _tx(db):
                    db.execute(
                        """INSERT OR REPLACE INTO module_entries
                           (rel_path, source_sha256, deps_json, payload_blob, entry_sha256, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (
                            norm,
                            source_sha256,
                            json.dumps(clean_deps, separators=(",", ":")),
                            payload,
                            digest,
                            _now(),
                        ),
                    )
                    db.execute("DELETE FROM module_edges WHERE importer = ?", (norm,))
                    db.executemany(
                        "INSERT INTO module_edges(importer, imported) VALUES (?, ?)",
                        ((norm, dep) for dep in clean_deps),
                    )
            finally:
                db.close()
        return digest

    def _verify_cached_row(self, norm, expected_sha, row, edge_rows) -> bytes | None:
        if not row or row[0] != expected_sha or not isinstance(row[2], bytes):
            return None
        try:
            deps = json.loads(row[1])
        except json.JSONDecodeError:
            return None
        if not isinstance(deps, list) or sorted(r[0] for r in edge_rows) != sorted(
            deps
        ):
            return None
        expected = self._entry_digest(norm, row[0], deps, row[2])
        return row[2] if hmac.compare_digest(expected, str(row[3])) else None

    def get(self, rel_path: str, expected_source_sha256: str) -> bytes | None:
        """Return verified payload bytes or None on miss, drift, or entry/edge tamper."""
        norm = _norm_path(rel_path)
        db = (
            self._open_ro()
            if norm and isinstance(expected_source_sha256, str)
            else None
        )
        if db is None:
            return None
        try:
            row = db.execute(
                "SELECT source_sha256, deps_json, payload_blob, entry_sha256 FROM module_entries WHERE rel_path = ?",
                (norm,),
            ).fetchone()
            edge_rows = db.execute(
                "SELECT imported FROM module_edges WHERE importer = ? ORDER BY imported",
                (norm,),
            ).fetchall()
        except sqlite3.Error:
            return None
        finally:
            db.close()
        return self._verify_cached_row(norm, expected_source_sha256, row, edge_rows)

    def invalidate(self, changed_paths: Iterable[str]) -> set[str]:
        """Invalidate changed paths and their full transitive reverse-importer closure."""
        seeds = {d for raw in changed_paths if (d := _norm_path(raw))}
        if not seeds or not self.path.is_file():
            return set()
        with _cache_lock(self.path):
            db = self._open_rw()
            try:
                with _tx(db):
                    impacted = self._reverse_closure(db, seeds)
                    for path in sorted(impacted):
                        db.execute(
                            "DELETE FROM module_entries WHERE rel_path = ?", (path,)
                        )
                        db.execute(
                            "DELETE FROM module_edges WHERE importer = ? OR imported = ?",
                            (path, path),
                        )
            finally:
                db.close()
        return impacted

    @staticmethod
    def _reverse_closure(db: sqlite3.Connection, seeds: set[str]) -> set[str]:
        visited: set[str] = set()
        queue = list(sorted(seeds))
        while queue:
            current = queue.pop()
            if current in visited:
                continue
            visited.add(current)
            rows = db.execute(
                "SELECT importer FROM module_edges WHERE imported = ?", (current,)
            ).fetchall()
            queue.extend(r[0] for r in rows if r[0] not in visited)
        return visited


# --------------------------------------------------------------------------
# 2. Drop-In Agent Gate (Devin/Blitzy/Factory.ai/Mastra) + SARIF 2.1.0
# --------------------------------------------------------------------------


def _extract_findings(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(report, Mapping):
        raise PlatformAdapterError("E_REPORT_INVALID", "report must be a JSON object")
    if "findings" in report:
        raw = report["findings"]
    elif (
        isinstance(report.get("static_security"), Mapping)
        and "findings" in report["static_security"]
    ):
        raw = report["static_security"]["findings"]
    else:
        raise PlatformAdapterError("E_REPORT_INVALID", "report missing findings list")
    if not isinstance(raw, list) or any(not isinstance(item, Mapping) for item in raw):
        raise PlatformAdapterError(
            "E_REPORT_INVALID", "findings must be a list of objects"
        )
    return [dict(item) for item in raw]


def _coverage_complete(report: Mapping[str, Any]) -> bool:
    cov = report.get("audit_coverage")
    if cov is None and isinstance(report.get("static_security"), Mapping):
        cov = report["static_security"].get("audit_coverage")
    return isinstance(cov, Mapping) and cov.get("complete") is True


def _severity_default_p(severity: object) -> float:
    return {"CRITICAL": 0.96, "HIGH": 0.95, "MEDIUM": 0.75, "LOW": 0.50}.get(
        str(severity or "").upper(), 0.50
    )


def _normalize_finding_for_gate(row: Mapping[str, Any]) -> dict[str, Any]:
    # A caller's JSON cannot vouch for its own waiver, solver proof or execution.
    clean = {
        k: v for k, v in row.items() if k not in {"waived", "z3", "execution_verified"}
    }
    if row.get("waived") or row.get("z3"):
        clean["verifier_wants_dismiss"] = True
    raw_p = clean.get("calibrated_p")
    if raw_p is None:
        clean["calibrated_p"] = _severity_default_p(clean.get("severity"))
    elif (
        isinstance(raw_p, bool)
        or not isinstance(raw_p, (int, float))
        or not 0 <= raw_p <= 1
    ):
        raise PlatformAdapterError(
            "E_REPORT_INVALID", "calibrated_p must be a probability in [0, 1]"
        )
    clean["static_severity_block"] = str(row.get("severity")).upper() in {
        "HIGH",
        "CRITICAL",
    }
    clean["dual_blind_agreement"] = row.get("dual_blind_agreement") is True
    return clean


def _sibling_notes(files):
    for path, text in sorted((files or {}).items()):
        if not path.endswith(".py"):
            continue
        try:
            yield from detect_symmetry_gaps(text, path)
        except (SyntaxError, ValueError, RecursionError) as exc:
            raise PlatformAdapterError(
                "E_REVIEW_SOURCE", "Cannot parse requested Python source"
            ) from exc


def _attach_micro_bundles(
    blocks: list[dict[str, Any]], files: Mapping[str, str] | None
) -> None:
    if not files:
        return
    file_map = dict(files)
    for item in blocks:
        path, line = item.get("path"), item.get("line")
        if isinstance(path, str) and type(line) is int:
            item["micro_bundle"] = micro_bundle(
                file_map, path, line, max_lines=MICRO_BUNDLE_MAX_LINES
            )


def evaluate_agent_gate(
    report: Mapping[str, Any],
    *,
    root: Path | str,
    platform: str = "generic",
    max_blocks: int = BLOCK_CAP,
    db_path: Path | str | None = None,
    principal: ContinuityPrincipal | None = None,
    scope_ref: str | None = None,
    files: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Produce a fail-closed stop-hook decision with bounded micro-bundles."""
    if platform not in PLATFORMS:
        raise PlatformAdapterError(
            "E_PLATFORM_INVALID",
            f"platform must be one of {', '.join(sorted(PLATFORMS))}",
        )
    if type(max_blocks) is not int or not 1 <= max_blocks <= BLOCK_CAP:
        raise PlatformAdapterError("E_CAP_INVALID", "max_blocks must be in [1, 3]")
    findings = _extract_findings(report)
    findings.extend(_sibling_notes(files))
    complete = _coverage_complete(report)
    suppressed: list[dict[str, Any]] = []
    if db_path is not None:
        if principal is None or not scope_ref:
            raise PlatformAdapterError(
                "E_WAIVER_CONFIG",
                "principal and scope_ref required when db_path is set",
            )
        applied = apply_precision_memory(
            root, findings, db_path=db_path, principal=principal, scope_ref=scope_ref
        )
        if applied["status"] != "APPLIED":
            return _gate_payload(
                platform,
                "INCOMPLETE",
                2,
                [],
                [],
                [],
                applied.get("error", "LEDGER_UNAVAILABLE"),
            )
        findings, suppressed = applied["kept"], applied["suppressed"]
    enriched = [_normalize_finding_for_gate(row) for row in findings]
    routed = route_findings(enriched, block_cap=max_blocks)
    blocks = [r for r in routed["findings"] if r["tier"] == "BLOCK"]
    notes = [r for r in routed["findings"] if r["tier"] == "NOTE"]
    _attach_micro_bundles(blocks, files)
    if blocks:
        return _gate_payload(platform, "BLOCK", 1, blocks, notes, suppressed, None)
    if not complete:
        return _gate_payload(
            platform,
            "INCOMPLETE",
            2,
            [],
            notes,
            suppressed,
            "AUDIT_COVERAGE_INCOMPLETE",
        )
    return _gate_payload(platform, "PASS", 0, [], notes, suppressed, None)


def _gate_payload(platform, decision, exit_code, blocks, notes, suppressed, reason):
    body = {
        "schema": AGENT_GATE_SCHEMA,
        "platform": platform,
        "decision": decision,
        "exit_code": exit_code,
        "stop_hook_action": "allow_complete"
        if decision == "PASS"
        else "block_turn_and_remediate",
        "reason": reason,
        "counts": {
            "blocks": len(blocks),
            "notes": len(notes),
            "suppressed": len(suppressed),
        },
        "blocks": blocks,
        "notes": notes,
        "suppressed": suppressed,
    }
    return {**body, "gate_sha256": _sha(body)}


def render_sarif_210(
    findings: Sequence[Mapping[str, Any]],
    *,
    tool_name: str = "Code Factory",
    tool_version: str = "0.56.1",
) -> dict[str, Any]:
    """Export findings as a valid SARIF 2.1.0 document for GitHub/Wiz/Snyk/Jira."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for row in findings:
        rule_id = str(row.get("code") or row.get("rule_id") or "CF_UNKNOWN")
        level = _SEV_TO_SARIF.get(str(row.get("severity") or "").upper(), "warning")
        rules.setdefault(
            rule_id, {"id": rule_id, "shortDescription": {"text": rule_id}}
        )
        uri = _norm_path(row.get("path")) or str(row.get("path") or "unknown")
        line = (
            row.get("line")
            if type(row.get("line")) is int and row.get("line") >= 1
            else 1
        )
        fp = _sha([rule_id, uri, line])[:32]
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": str(row.get("message") or rule_id)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp},
            }
        )
    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "results": results,
            }
        ],
    }


# --------------------------------------------------------------------------
# 3. Signed DSSE / in-toto Verification Passports (PAE + HMAC-SHA256)
# --------------------------------------------------------------------------


def _pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + f"{len(pt)} ".encode()
        + pt
        + f" {len(payload)} ".encode()
        + payload
    )


def _require_key(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) < 16:
        raise PlatformAdapterError(
            "E_KEY_INVALID", "signing key must be at least 16 raw bytes"
        )
    return key


def _canonical_b64decode(encoded: str) -> bytes:
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise PlatformAdapterError("E_DSSE_INVALID", "invalid base64") from exc
    if base64.b64encode(raw).decode("ascii") != encoded:
        raise PlatformAdapterError("E_DSSE_INVALID", "non-canonical base64")
    return raw


def sign_dsse(
    payload_obj: Mapping[str, Any],
    *,
    key: bytes,
    keyid: str = "local-hmac",
    payload_type: str = DSSE_PAYLOAD_TYPE,
) -> dict[str, Any]:
    """Create a DSSE envelope with canonical PAE HMAC-SHA256 signature."""
    secret = _require_key(key)
    raw = _canonical(payload_obj)
    sig = hmac.new(secret, _pae(payload_type, raw), hashlib.sha256).digest()
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(raw).decode("ascii"),
        "signatures": [{"keyid": keyid, "sig": base64.b64encode(sig).decode("ascii")}],
    }


def _validate_envelope_shape(
    envelope: Mapping[str, Any], expected_payload_type: str
) -> tuple[bytes, list[Any]]:
    if (
        not isinstance(envelope, Mapping)
        or envelope.get("payloadType") != expected_payload_type
        or not isinstance(envelope.get("payload"), str)
        or not isinstance(envelope.get("signatures"), list)
        or not envelope["signatures"]
    ):
        raise PlatformAdapterError("E_DSSE_INVALID", "malformed DSSE envelope")
    return _canonical_b64decode(envelope["payload"]), envelope["signatures"]


def _signature_matches(
    signatures: list[Any], expected_sig: bytes, expected_keyid: str | None
) -> bool:
    for entry in signatures:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("sig"), str):
            continue
        if expected_keyid is not None and entry.get("keyid") != expected_keyid:
            continue
        try:
            got = _canonical_b64decode(entry["sig"])
        except PlatformAdapterError:
            continue
        if hmac.compare_digest(got, expected_sig):
            return True
    return False


def verify_dsse(
    envelope: Mapping[str, Any],
    *,
    key: bytes,
    expected_payload_type: str = DSSE_PAYLOAD_TYPE,
    expected_keyid: str | None = None,
) -> dict[str, Any]:
    """Verify a DSSE envelope in constant time and return decoded JSON payload."""
    secret = _require_key(key)
    raw, signatures = _validate_envelope_shape(envelope, expected_payload_type)
    expected_sig = hmac.new(
        secret, _pae(expected_payload_type, raw), hashlib.sha256
    ).digest()
    if not _signature_matches(signatures, expected_sig, expected_keyid):
        raise PlatformAdapterError(
            "E_DSSE_SIGNATURE", "DSSE signature verification failed"
        )
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlatformAdapterError(
            "E_DSSE_PAYLOAD", "payload is not valid JSON"
        ) from exc
    if not isinstance(decoded, dict):
        raise PlatformAdapterError("E_DSSE_PAYLOAD", "payload must be a JSON object")
    return decoded


def create_dsse_passport(
    *,
    commit_sha: str,
    subjects: Mapping[str, str],
    gate_result: Mapping[str, Any],
    author_provenance: str,
    key: bytes,
    agent_platform: str | None = None,
    keyid: str = "local-hmac",
) -> dict[str, Any]:
    """Issue a DSSE-signed in-toto v1 verification passport for a commit."""
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit_sha or ""):
        raise PlatformAdapterError("E_COMMIT_INVALID", "commit_sha must be hex")
    if author_provenance not in PROVENANCES:
        raise PlatformAdapterError(
            "E_PROVENANCE_INVALID", f"provenance must be one of {sorted(PROVENANCES)}"
        )
    subject_rows = [
        {"name": path, "digest": {"sha256": digest.lower()}}
        for path, digest in sorted(subjects.items())
        if isinstance(path, str)
        and path
        and isinstance(digest, str)
        and _HEX64.match(digest.lower())
    ]
    if not subject_rows or len(subject_rows) != len(subjects):
        raise PlatformAdapterError(
            "E_SUBJECTS_INVALID", "subjects must be non-empty name->sha256 mappings"
        )
    waivers = [
        {
            "record_id": w.get("record_id"),
            "memory_ref_sha256": w.get("memory_ref_sha256"),
            "ast_subtree_hash": w.get("ast_subtree_hash"),
        }
        for w in gate_result.get("suppressed", ())
        if isinstance(w, Mapping)
    ]
    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subject_rows,
        "predicateType": PASSPORT_PREDICATE_TYPE,
        "predicate": {
            "commit_sha": commit_sha.lower(),
            "author_provenance": author_provenance,
            "agent_platform": agent_platform,
            "gate_decision": gate_result.get("decision"),
            "gate_sha256": gate_result.get("gate_sha256"),
            "counts": gate_result.get("counts", {}),
            "active_waivers": waivers,
            "issued_at": _now(),
        },
    }
    return sign_dsse(statement, key=key, keyid=keyid)


def _parse_subjects(raw_subjects: Any) -> dict[str, str]:
    if not isinstance(raw_subjects, list) or not raw_subjects:
        raise PlatformAdapterError(
            "E_SUBJECTS_INVALID", "passport must declare subjects"
        )
    bound: dict[str, str] = {}
    for row in raw_subjects:
        if not isinstance(row, Mapping):
            raise PlatformAdapterError("E_SUBJECTS_INVALID", "invalid subject entry")
        name = row.get("name")
        digest_map = row.get("digest")
        digest = digest_map.get("sha256") if isinstance(digest_map, Mapping) else None
        if (
            not isinstance(name, str)
            or not name
            or name in bound
            or not isinstance(digest, str)
            or not _HEX64.match(digest)
        ):
            raise PlatformAdapterError(
                "E_SUBJECTS_INVALID", "duplicate or malformed subject entry"
            )
        bound[name] = digest
    return bound


def _verify_expected_subjects(
    bound: dict[str, str], expected_subjects: Mapping[str, str] | None
) -> None:
    if expected_subjects is None:
        return
    if set(bound) != set(expected_subjects):
        raise PlatformAdapterError(
            "E_SUBJECT_MISMATCH", "passport subject set differs from expected"
        )
    for path, digest in expected_subjects.items():
        if not isinstance(digest, str) or not hmac.compare_digest(
            bound[path], digest.lower()
        ):
            raise PlatformAdapterError(
                "E_SUBJECT_MISMATCH", f"subject digest mismatch for {path}"
            )


def verify_dsse_passport(
    envelope: Mapping[str, Any],
    *,
    key: bytes,
    expected_commit_sha: str | None = None,
    expected_subjects: Mapping[str, str] | None = None,
    expected_keyid: str | None = None,
    require_pass: bool = True,
) -> dict[str, Any]:
    """Verify DSSE passport signature, commit binding, exact subject set, and PASS gate."""
    stmt = verify_dsse(envelope, key=key, expected_keyid=expected_keyid)
    if (
        stmt.get("_type") != IN_TOTO_STATEMENT_TYPE
        or stmt.get("predicateType") != PASSPORT_PREDICATE_TYPE
        or not isinstance(stmt.get("predicate"), Mapping)
    ):
        raise PlatformAdapterError(
            "E_PASSPORT_SCHEMA", "unexpected in-toto passport schema"
        )
    bound = _parse_subjects(stmt.get("subject"))
    pred = stmt["predicate"]
    if (
        expected_commit_sha is not None
        and pred.get("commit_sha") != expected_commit_sha.lower()
    ):
        raise PlatformAdapterError(
            "E_COMMIT_MISMATCH", "passport commit_sha does not match HEAD"
        )
    if require_pass and pred.get("gate_decision") != "PASS":
        raise PlatformAdapterError(
            "E_GATE_NOT_PASS", "passport gate_decision is not PASS"
        )
    _verify_expected_subjects(bound, expected_subjects)
    return stmt


# --------------------------------------------------------------------------
# 4. Org-Wide Syncable Precision Memory Bundles (Redacted + Signed)
# --------------------------------------------------------------------------


def _is_expired(iso_ts: object) -> bool:
    if not isinstance(iso_ts, str) or not iso_ts.strip():
        return True
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
    except ValueError:
        return True
    if dt.tzinfo is None or dt.utcoffset() is None:
        return True
    return dt.astimezone(timezone.utc) <= datetime.now(timezone.utc)


def export_waiver_bundle(
    db_path: Path | str,
    principal: ContinuityPrincipal,
    *,
    scope_ref: str,
    key: bytes,
    keyid: str = "org-bundle",
) -> dict[str, Any]:
    """Export promoted, unexpired redacted waiver hashes as a signed DSSE bundle."""
    purposes = [
        p
        for p in sorted(_VALID_PURPOSES)
        if "*" in principal.purposes or p in principal.purposes
    ]
    if not purposes:
        raise PlatformAdapterError(
            "E_PURPOSE_DENIED", "principal has no authorized precision-memory purpose"
        )
    records: list[dict[str, Any]] = []
    for purpose_ref in purposes:
        try:
            recalled = recall_continuity_metadata_read_only(
                Path(db_path),
                principal,
                principal.tenant_id,
                purpose_ref=purpose_ref,
                scope_ref=scope_ref,
            )
        except ContinuityError as exc:
            raise PlatformAdapterError(exc.code, exc.message) from exc
        for rec in recalled["records"]:
            records.append(
                {
                    "record_id": rec["record_id"],
                    "purpose_ref": rec["purpose_ref"],
                    "memory_ref_sha256": rec["memory_ref_sha256"],
                    "evidence_sha256": rec["evidence_sha256"],
                    "expires_at": rec["expires_at"],
                    "promoted_by": rec["promoted_by"],
                }
            )
    payload = {
        "schema": WAIVER_BUNDLE_SCHEMA,
        "tenant_id": principal.tenant_id,
        "scope_ref": scope_ref,
        "exported_at": _now(),
        "records": records,
    }
    return sign_dsse(payload, key=key, keyid=keyid, payload_type=WAIVER_BUNDLE_SCHEMA)


def _active_waiver_pair(rec: Any) -> tuple[str, str] | None:
    if not isinstance(rec, Mapping):
        return None
    ref, rid = rec.get("memory_ref_sha256"), rec.get("record_id")
    if (
        isinstance(ref, str)
        and _HEX64.match(ref)
        and isinstance(rid, str)
        and rid.strip()
        and rec.get("purpose_ref") in _VALID_PURPOSES
        and not _is_expired(rec.get("expires_at"))
    ):
        return ref, rid
    return None


def import_waiver_bundle(
    envelope: Mapping[str, Any],
    *,
    key: bytes,
    expected_tenant_id: str,
    expected_scope_ref: str,
    expected_keyid: str | None = None,
) -> dict[str, str]:
    """Verify a signed org waiver bundle and return active ``memory_ref_sha256 -> record_id``."""
    doc = verify_dsse(
        envelope,
        key=key,
        expected_payload_type=WAIVER_BUNDLE_SCHEMA,
        expected_keyid=expected_keyid,
    )
    if doc.get("schema") != WAIVER_BUNDLE_SCHEMA or not isinstance(
        doc.get("records"), list
    ):
        raise PlatformAdapterError("E_BUNDLE_SCHEMA", "unexpected waiver bundle schema")
    if (
        doc.get("tenant_id") != expected_tenant_id
        or doc.get("scope_ref") != expected_scope_ref
    ):
        raise PlatformAdapterError(
            "E_BUNDLE_SCOPE", "bundle tenant_id or scope_ref does not match"
        )
    return dict(pair for rec in doc["records"] if (pair := _active_waiver_pair(rec)))


# --------------------------------------------------------------------------
# 5. Polyglot Structural Anchors (String-Preserving Lexer for TS/Go/Rust/SQL/IaC)
# --------------------------------------------------------------------------


def _strip_comments_lexer(text: str, style: str) -> str:
    """Strip line/block comments while preserving quoted string literals."""
    out: list[str] = []
    i, n = 0, len(text)
    quote: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if style in ("c_style", "sql") and ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if (
            (style == "c_style" and ch == "/" and nxt == "/")
            or (style == "sql" and ch == "-" and nxt == "-")
            or (style in ("hash_brace", "yaml") and ch == "#")
        ):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_code(text: str, style: str) -> str:
    stripped = _strip_comments_lexer(text, style)
    return "\n".join(
        " ".join(line.split()) for line in stripped.split("\n") if line.strip()
    )


def _brace_delta(line: str, style: str) -> tuple[int, bool]:
    """Count net ``{``/``}`` outside string literals and comments."""
    cleaned = _strip_comments_lexer(line, style)
    depth, saw, quote, i, n = 0, False, None, 0, len(cleaned)
    while i < n:
        ch = cleaned[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch == "{":
            depth += 1
            saw = True
        elif ch == "}":
            depth -= 1
            saw = True
        i += 1
    return depth, saw


def _enclosing_block(lines: list[str], line: int, style: str) -> tuple[int, int, str]:
    start, symbol = line, "<block>"
    for idx in range(line, 0, -1):
        match = _DECL_RE.match(lines[idx - 1])
        if match:
            start, symbol = idx, match.group(1)
            break
    if style == "sql":
        end = line
        for idx in range(start, len(lines) + 1):
            end = idx
            if ";" in _strip_comments_lexer(lines[idx - 1], style) and idx >= line:
                break
        return start, end, symbol
    if style == "yaml":
        return start, line, symbol
    depth, saw_brace, end = 0, False, line
    for idx in range(start, len(lines) + 1):
        delta, saw = _brace_delta(lines[idx - 1], style)
        depth += delta
        saw_brace = saw_brace or saw
        end = idx
        if saw_brace and depth <= 0:
            if idx < line:
                return line, line, "<block>"
            break
    return start, end, symbol


def _polyglot_style(norm: str) -> tuple[str, str] | None:
    name = PurePosixPath(norm).name
    if name == "Dockerfile":
        return "hash_brace", "dockerfile"
    ext = PurePosixPath(norm).suffix.lower()
    style = _POLYGLOT_EXT.get(ext)
    return (style, ext.lstrip(".")) if style else None


def polyglot_structural_anchor(
    rel_path: str, source: str, line: int
) -> dict[str, Any] | None:
    """Compute a comment/whitespace-invariant structural hash anchor for Python or polyglot files."""
    norm = _norm_path(rel_path)
    if norm is None or type(line) is not int or line < 1:
        return None
    if norm.endswith(".py"):
        anchor = finding_anchor(source, line)
        return {**anchor, "language": "python"} if anchor else None
    style_lang = _polyglot_style(norm)
    if style_lang is None:
        return None
    try:
        lines = split_source_lines(source)
    except HybridIndexError:
        return None
    if line > len(lines):
        return None
    style, lang = style_lang
    start, end, symbol = _enclosing_block(lines, line, style)
    normalized = _normalize_code("\n".join(lines[start - 1 : end]), style)
    if not normalized:
        return None
    return {
        "language": lang,
        "symbol": symbol,
        "span": [start, end],
        "stmt_index": line - start,
        "ast_subtree_hash": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
    }


# --------------------------------------------------------------------------
# 6. Enterprise Agent Velocity & Risk Telemetry
# --------------------------------------------------------------------------


def _non_neg_int(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise PlatformAdapterError(
            "E_TELEMETRY_INPUT", f"{label} must be a non-negative integer"
        )
    return value


def _record_gate_run(by_platform: dict[str, Counter[str]], run: Any) -> None:
    if not isinstance(run, Mapping):
        raise PlatformAdapterError(
            "E_TELEMETRY_INPUT", "each gate run must be an object"
        )
    c = by_platform[str(run.get("platform") or "generic")]
    c["prs_evaluated"] += 1
    decision = str(run.get("decision") or "")
    if decision == "BLOCK":
        c["prs_blocked"] += 1
    elif decision == "INCOMPLETE":
        c["prs_incomplete"] += 1
    counts = run.get("counts", {})
    if not isinstance(counts, Mapping):
        raise PlatformAdapterError("E_TELEMETRY_INPUT", "counts must be an object")
    c["total_blocks"] += _non_neg_int(counts.get("blocks", 0), "counts.blocks")
    c["total_notes"] += _non_neg_int(counts.get("notes", 0), "counts.notes")
    c["waivers_applied"] += _non_neg_int(
        counts.get("suppressed", 0), "counts.suppressed"
    )
    blocks = run.get("blocks", ())
    if not isinstance(blocks, (list, tuple)):
        raise PlatformAdapterError("E_TELEMETRY_INPUT", "blocks must be a list")
    c["execution_verified_blocks"] += sum(
        1
        for blk in blocks
        if isinstance(blk, Mapping) and blk.get("execution_verified")
    )


def compute_enterprise_telemetry(
    gate_runs: Sequence[Mapping[str, Any]],
    *,
    lines_of_code: int = 1000,
) -> dict[str, Any]:
    """Roll up deterministic CISO/VP-Eng KPIs per agent platform."""
    if type(lines_of_code) is not int or lines_of_code < 1:
        raise PlatformAdapterError("E_LOC_INVALID", "lines_of_code must be >= 1")
    by_platform: dict[str, Counter[str]] = defaultdict(Counter)
    for run in gate_runs:
        _record_gate_run(by_platform, run)
    summary = {
        plat: {
            **dict(c),
            "block_rate": round(c["prs_blocked"] / c["prs_evaluated"], 4),
            "blocks_per_kloc": round(1000.0 * c["total_blocks"] / lines_of_code, 4),
        }
        for plat, c in sorted(by_platform.items())
    }
    body = {
        "schema": TELEMETRY_SCHEMA,
        "total_runs": len(gate_runs),
        "by_platform": summary,
    }
    return {**body, "telemetry_sha256": _sha(body)}
