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

import ast
import base64
from collections import Counter, defaultdict
import configparser
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import functools
import hashlib
import hmac
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import sys
import threading
import time
import tomllib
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
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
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

_CACHE_STMTS = (
    """CREATE TABLE IF NOT EXISTS module_entries (
        rel_path TEXT PRIMARY KEY,
        source_sha256 TEXT NOT NULL,
        deps_json TEXT NOT NULL,
        payload_blob BLOB NOT NULL,
        entry_sha256 TEXT NOT NULL,
        updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS module_edges (
        importer TEXT NOT NULL,
        imported TEXT NOT NULL,
        PRIMARY KEY (importer, imported))""",
    "CREATE INDEX IF NOT EXISTS module_edges_rev ON module_edges(imported)",
)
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
                for stmt in _CACHE_STMTS:
                    db.execute(stmt)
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
    clean = {k: v for k, v in row.items() if k != "waived"}
    raw_p = clean.get("calibrated_p")
    if raw_p is None:
        clean["calibrated_p"] = _severity_default_p(clean.get("severity"))
    elif (
        isinstance(raw_p, bool)
        or not isinstance(raw_p, (int, float))
        or not math.isfinite(raw_p)
    ):
        raise PlatformAdapterError(
            "E_REPORT_INVALID", "calibrated_p must be a finite number"
        )
    if clean.get("dual_blind_agreement") is None:
        clean["dual_blind_agreement"] = True
    return clean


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
    if type(max_blocks) is not int or max_blocks < 1:
        raise PlatformAdapterError("E_CAP_INVALID", "max_blocks must be >= 1")
    findings = _extract_findings(report)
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


# --------------------------------------------------------------------------
# 7. CF-Governor v2: Zero-Authoring Ontology Compiler, LoopGuard & Shadow Certs
# --------------------------------------------------------------------------

ONTOLOGY_SCHEMA_VERSION = "cf.ontology.v1"
EVIDENCE_CERTIFICATE_SCHEMA = "cf.evidence_certificate.v1"
ROLLOUT_STAGES = frozenset({"SHADOW", "CANARY", "EXPANDED"})
_DEFAULT_THETA = 0.30
_HIGH_RISK_THETA = 0.90
_CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
_SEGMENT_RE = re.compile(r"[^a-zA-Z0-9_]+")
_DEFAULT_CASE_INSENSITIVE = os.name == "nt" or sys.platform == "darwin"
_PATH_RULES_LOCK = threading.Lock()
_PATH_RULES_CACHE: dict[
    tuple[str, int, str], tuple[tuple[str, str, tuple[str, ...], str], ...]
] = {}

_ONTOLOGY_STMTS = (
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS domain_nodes (
        domain_path TEXT PRIMARY KEY,
        theta_gov REAL NOT NULL,
        effective_theta REAL NOT NULL,
        requires_hitl INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS domain_closure (
        ancestor_path TEXT NOT NULL REFERENCES domain_nodes(domain_path),
        descendant_path TEXT NOT NULL REFERENCES domain_nodes(domain_path),
        depth INTEGER NOT NULL,
        PRIMARY KEY (ancestor_path, descendant_path))""",
    "CREATE INDEX IF NOT EXISTS idx_closure_desc ON domain_closure(descendant_path, depth)",
    """CREATE TABLE IF NOT EXISTS path_rules (
        rule_order INTEGER PRIMARY KEY,
        pattern TEXT NOT NULL,
        domain_path TEXT NOT NULL REFERENCES domain_nodes(domain_path),
        owners_json TEXT NOT NULL,
        source TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS import_contracts (
        name TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        spec_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS metric_bounds (
        name TEXT PRIMARY KEY,
        domain_path TEXT NOT NULL REFERENCES domain_nodes(domain_path),
        min_val REAL,
        max_val REAL,
        parametric_class TEXT NOT NULL CHECK (parametric_class IN ('PUBLIC_STANDARD', 'PROPRIETARY')))""",
    """CREATE TABLE IF NOT EXISTS roles (
        role_id TEXT PRIMARY KEY,
        denied_paths TEXT NOT NULL,
        denied_tools TEXT NOT NULL,
        max_loop_turns INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS skills (
        skill_id TEXT PRIMARY KEY,
        skill_name TEXT NOT NULL,
        capability_type TEXT NOT NULL,
        quality_score REAL NOT NULL,
        max_req_theta REAL NOT NULL,
        requires_hitl INTEGER NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1)""",
    "CREATE INDEX IF NOT EXISTS idx_skills_active_qual ON skills(is_active, quality_score)",
    """CREATE TABLE IF NOT EXISTS skill_domains (
        skill_id TEXT NOT NULL REFERENCES skills(skill_id),
        domain_path TEXT NOT NULL REFERENCES domain_nodes(domain_path),
        PRIMARY KEY (skill_id, domain_path))""",
    """CREATE TABLE IF NOT EXISTS skill_roles (
        skill_id TEXT NOT NULL REFERENCES skills(skill_id),
        role_id TEXT NOT NULL,
        PRIMARY KEY (skill_id, role_id))""",
)

_ONTOLOGY_TABLES = (
    "skill_roles",
    "skill_domains",
    "skills",
    "roles",
    "metric_bounds",
    "import_contracts",
    "path_rules",
    "domain_closure",
    "domain_nodes",
    "meta",
)


@dataclass(frozen=True)
class CompiledReceipt:
    """Receipt returned after compiling or validating ``.factory/ontology.sqlite3``."""

    db_path: Path
    policy_digest: str
    domain_count: int
    closure_rows: int
    path_rules: int
    import_contracts: int
    compile_ms: float
    rebuilt: bool = True


@dataclass
class _DomainSpec:
    theta_gov: float = _DEFAULT_THETA
    requires_hitl: int = 0


def _req_bool(val: Any, name: str) -> bool:
    if type(val) is not bool:
        raise PlatformAdapterError("E_GOV_TYPE", f"{name} must be a bool")
    return val


def _req_int(val: Any, name: str, *, minimum: int = 0) -> int:
    if type(val) is not int or val < minimum:
        raise PlatformAdapterError("E_GOV_TYPE", f"{name} must be int >= {minimum}")
    return val


def _req_finite(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise PlatformAdapterError("E_GOV_TYPE", f"{name} must be a finite number")
    out = float(val)
    if not math.isfinite(out):
        raise PlatformAdapterError("E_GOV_RANGE", f"{name} must be finite")
    return out


def _req_unit(val: Any, name: str) -> float:
    out = _req_finite(val, name)
    if out < 0.0 or out > 1.0:
        raise PlatformAdapterError("E_GOV_RANGE", f"{name} must be in [0.0, 1.0]")
    return out


def _req_text(val: Any, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise PlatformAdapterError("E_GOV_TYPE", f"{name} must be a non-empty string")
    return val.strip()


def _norm_pattern(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise PlatformAdapterError("E_GOV_PATH", f"invalid pattern: {raw!r}")
    norm = raw.replace("\\", "/").strip()
    if len(norm) >= 2 and norm[1] == ":":
        raise PlatformAdapterError("E_GOV_PATH", f"drive path disallowed: {raw!r}")
    anchored = norm.startswith("/")
    trailing = norm.endswith("/")
    parts = [p for p in norm.strip("/").split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise PlatformAdapterError("E_GOV_PATH", f"traversal disallowed: {raw!r}")
    joined = "/".join(parts)
    return f"{'/' if anchored else ''}{joined}{'/' if trailing and joined else ''}"


def _norm_changed_path(raw: str) -> str:
    cleaned = _norm_path(raw)
    if cleaned is None:
        raise PlatformAdapterError("E_GOV_PATH", f"invalid relative path: {raw!r}")
    return cleaned


def _ancestors(domain_path: str) -> list[tuple[str, int]]:
    parts = [p for p in domain_path.split(".") if p]
    return [(".".join(parts[:i]), len(parts) - i) for i in range(len(parts), 0, -1)]


def _pattern_to_domain(pattern: str) -> str:
    cleaned = _norm_pattern(pattern).lstrip("/")
    if not cleaned or cleaned in ("*", "**"):
        return "repo"
    parts = cleaned.split("/")
    segs: list[str] = []
    for idx, part in enumerate(parts):
        if not part or any(ch in part for ch in "*?["):
            break
        if "." in part and idx == len(parts) - 1:
            if segs:
                break
            part = part.rsplit(".", 1)[0]
        slug = _SEGMENT_RE.sub("_", part).strip("_").lower()
        if slug:
            segs.append(slug)
    return "repo." + ".".join(segs) if segs else "repo"


def _parse_codeowners_line(raw_line: str) -> tuple[str, str, list[str]] | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    tokens = re.split(r"(?<!\\)\s+", line)
    if len(tokens) < 2:
        return None
    owners: list[str] = []
    for tok in tokens[1:]:
        if tok.startswith("#"):
            break
        owners.append(tok)
    if not owners:
        return None
    pat = _norm_pattern(tokens[0].replace("\\ ", " "))
    return pat, _pattern_to_domain(pat), owners


def _harvest_codeowners(
    repo_root: Path,
) -> tuple[list[tuple[str, str, list[str]]], list[str]]:
    rules: list[tuple[str, str, list[str]]] = []
    digests: list[str] = []
    for rel in _CODEOWNERS_LOCATIONS:
        candidate = repo_root / rel
        if not candidate.is_file():
            continue
        raw = candidate.read_bytes()
        digests.append(f"codeowners:{rel}:{hashlib.sha256(raw).hexdigest()}")
        for raw_line in raw.decode("utf-8", errors="replace").splitlines():
            parsed = _parse_codeowners_line(raw_line)
            if parsed is not None:
                rules.append(parsed)
        break
    return rules, digests


def _load_toml(raw: bytes, label: str) -> dict[str, Any]:
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PlatformAdapterError(
            "E_ONTOLOGY_TOML", f"invalid {label}: {exc}"
        ) from exc


def _collect_il_modules(spec: Mapping[str, Any], discovered: set[str]) -> None:
    for key in ("source_modules", "forbidden_modules", "modules", "layers"):
        val = spec.get(key)
        items = (
            val if isinstance(val, list) else ([val] if isinstance(val, str) else [])
        )
        for mod in items:
            clean = str(mod).split(":", 1)[0].strip().strip(".")
            if clean:
                discovered.add(f"repo.{clean.lower()}")


def _add_contract(
    contracts: list[tuple[str, str, dict[str, Any]]],
    seen: set[str],
    name: str,
    kind: str,
    spec: dict[str, Any],
) -> None:
    if name in seen:
        raise PlatformAdapterError(
            "E_CONTRACT_DUPLICATE", f"duplicate import-linter contract: {name}"
        )
    seen.add(name)
    contracts.append((name, kind, spec))


def _harvest_pyproject_il(
    repo_root: Path,
    contracts: list[tuple[str, str, dict[str, Any]]],
    seen: set[str],
    discovered: set[str],
    digests: list[str],
) -> None:
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        return
    raw = pyproject.read_bytes()
    il = _load_toml(raw, "pyproject.toml").get("tool", {}).get("importlinter", {})
    if not il:
        return
    digests.append(f"importlinter:pyproject.toml:{hashlib.sha256(raw).hexdigest()}")
    for item in il.get("contracts", ()):
        name = str(item.get("name") or f"contract_{len(contracts)}")
        _add_contract(
            contracts, seen, name, str(item.get("type", "forbidden")), dict(item)
        )
        _collect_il_modules(item, discovered)


def _harvest_ini_il(
    repo_root: Path,
    contracts: list[tuple[str, str, dict[str, Any]]],
    seen: set[str],
    discovered: set[str],
    digests: list[str],
) -> None:
    for ini_name in (".importlinter", "setup.cfg"):
        ini_path = repo_root / ini_name
        if not ini_path.is_file():
            continue
        raw = ini_path.read_bytes()
        cp = configparser.ConfigParser()
        try:
            cp.read_string(raw.decode("utf-8", errors="replace"))
        except configparser.Error as exc:
            raise PlatformAdapterError(
                "E_ONTOLOGY_INI", f"invalid {ini_name}: {exc}"
            ) from exc
        found = False
        for sec in cp.sections():
            if not sec.startswith("importlinter:contract:"):
                continue
            found = True
            spec = {
                k: [ln.strip() for ln in v.splitlines() if ln.strip()]
                if "\n" in v
                else v.strip()
                for k, v in cp.items(sec)
            }
            name = str(spec.get("name") or sec.split(":", 2)[-1])
            _add_contract(
                contracts, seen, name, str(spec.get("type", "forbidden")), spec
            )
            _collect_il_modules(spec, discovered)
        if found:
            digests.append(f"importlinter:{ini_name}:{hashlib.sha256(raw).hexdigest()}")


def _harvest_invariants(repo_root: Path) -> tuple[dict[str, Any], list[str]]:
    inv_path = repo_root / ".factory" / "invariants.toml"
    if not inv_path.is_file():
        return {}, []
    raw = inv_path.read_bytes()
    return _load_toml(raw, ".factory/invariants.toml"), [
        f"invariants:{hashlib.sha256(raw).hexdigest()}"
    ]


def _ontology_source_digest(repo_root: Path) -> str:
    digests: list[str] = []
    _, co_digs = _harvest_codeowners(repo_root)
    digests.extend(co_digs)
    il_contracts: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[str] = set()
    il_domains: set[str] = set()
    _harvest_pyproject_il(repo_root, il_contracts, seen, il_domains, digests)
    _harvest_ini_il(repo_root, il_contracts, seen, il_domains, digests)
    _, inv_digs = _harvest_invariants(repo_root)
    digests.extend(inv_digs)
    return "sha256:" + hashlib.sha256("\n".join(sorted(digests)).encode()).hexdigest()


def _ensure_domain_hierarchy(domains: dict[str, _DomainSpec], domain_path: str) -> None:
    for anc, _ in _ancestors(domain_path):
        domains.setdefault(anc, _DomainSpec())


def _compute_closure(
    domains: dict[str, _DomainSpec],
) -> tuple[dict[str, tuple[float, int]], list[tuple[str, str, int]]]:
    effective: dict[str, tuple[float, int]] = {}
    closure_rows: list[tuple[str, str, int]] = []
    for dom in sorted(domains):
        ancs = _ancestors(dom)
        effective[dom] = (
            max(domains[a].theta_gov for a, _ in ancs),
            max(domains[a].requires_hitl for a, _ in ancs),
        )
        closure_rows.extend((anc, dom, depth) for anc, depth in ancs)
    return effective, closure_rows


def _register_invariant_domains(
    inv: Mapping[str, Any],
    domains: dict[str, _DomainSpec],
    path_rules: list[tuple[str, str, list[str], str]],
) -> None:
    for dom, cfg in inv.get("domains", {}).items():
        _ensure_domain_hierarchy(domains, dom)
        spec = domains[dom]
        if "theta_gov" in cfg:
            spec.theta_gov = _req_unit(cfg["theta_gov"], f"domains.{dom}.theta_gov")
        if "requires_hitl" in cfg:
            spec.requires_hitl = (
                1
                if _req_bool(cfg["requires_hitl"], f"domains.{dom}.requires_hitl")
                else 0
            )
        for pat in cfg.get("paths", ()):
            path_rules.append(
                (
                    _norm_pattern(str(pat)),
                    dom,
                    list(cfg.get("owners", ())),
                    "invariants",
                )
            )
    for cfg in inv.get("metrics", {}).values():
        _ensure_domain_hierarchy(domains, str(cfg.get("domain", "repo")))
    for sid, cfg in inv.get("skills", {}).items():
        tagged = [str(d) for d in cfg.get("domains", ())]
        if not tagged:
            raise PlatformAdapterError(
                "E_SKILL_DOMAINS", f"skill {sid!r} needs domains"
            )
        for dom in tagged:
            _ensure_domain_hierarchy(domains, dom)


def _build_metric_rows(
    inv: Mapping[str, Any],
) -> list[tuple[str, str, float | None, float | None, str]]:
    rows: list[tuple[str, str, float | None, float | None, str]] = []
    for name, cfg in inv.get("metrics", {}).items():
        lo = _req_finite(cfg["min"], f"metrics.{name}.min") if "min" in cfg else None
        hi = _req_finite(cfg["max"], f"metrics.{name}.max") if "max" in cfg else None
        if lo is not None and hi is not None and lo > hi:
            raise PlatformAdapterError("E_METRIC_RANGE", f"metrics.{name}: min > max")
        rows.append(
            (
                name,
                str(cfg.get("domain", "repo")),
                lo,
                hi,
                str(cfg.get("parametric_class", "PROPRIETARY")),
            )
        )
    return rows


def _build_role_rows(inv: Mapping[str, Any]) -> list[tuple[str, str, str, int]]:
    return [
        (
            rid,
            json.dumps([_norm_pattern(str(p)) for p in cfg.get("denied_paths", ())]),
            json.dumps(
                [
                    _req_text(t, f"roles.{rid}.denied_tools")
                    for t in cfg.get("denied_tools", ())
                ]
            ),
            _req_int(
                cfg.get("max_loop_turns", 12), f"roles.{rid}.max_loop_turns", minimum=1
            ),
        )
        for rid, cfg in inv.get("roles", {}).items()
    ]


def _build_skill_rows(
    inv: Mapping[str, Any], effective: Mapping[str, tuple[float, int]]
) -> tuple[list[tuple[Any, ...]], list[tuple[str, str]], list[tuple[str, str]]]:
    skills, skill_doms, skill_roles = [], [], []
    for sid, cfg in inv.get("skills", {}).items():
        tagged = [str(d) for d in cfg.get("domains", ())]
        qual = _req_unit(cfg.get("quality", 0.0), f"skills.{sid}.quality")
        active = _req_bool(cfg.get("active", True), f"skills.{sid}.active")
        skill_doms.extend((sid, dom) for dom in tagged)
        skills.append(
            (
                sid,
                str(cfg.get("name", sid)),
                str(cfg.get("capability", "general")),
                qual,
                max(effective[d][0] for d in tagged),
                max(effective[d][1] for d in tagged),
                1 if active else 0,
            )
        )
        skill_roles.extend((sid, str(r)) for r in cfg.get("roles", ()))
    return skills, skill_doms, skill_roles


def _ontology_content_digest(rows: Mapping[str, Any]) -> str:
    payload = {
        "domains": sorted(rows["domains"]),
        "closure": sorted(set(rows["closure"])),
        "path_rules": sorted(rows["path_rules"]),
        "contracts": sorted(rows["contracts"]),
        "metrics": sorted(rows["metrics"]),
        "roles": sorted(rows["roles"]),
        "skills": sorted(rows["skills"]),
        "skill_domains": sorted(set(rows["skill_domains"])),
        "skill_roles": sorted(set(rows["skill_roles"])),
    }
    return "sha256:" + _sha(payload)


def _db_content_digest(conn: sqlite3.Connection) -> str:
    rows = {
        "domains": conn.execute(
            "SELECT domain_path, theta_gov, effective_theta, requires_hitl FROM domain_nodes"
        ).fetchall(),
        "closure": conn.execute(
            "SELECT ancestor_path, descendant_path, depth FROM domain_closure"
        ).fetchall(),
        "path_rules": conn.execute(
            "SELECT rule_order, pattern, domain_path, owners_json, source FROM path_rules"
        ).fetchall(),
        "contracts": conn.execute(
            "SELECT name, kind, spec_json FROM import_contracts"
        ).fetchall(),
        "metrics": conn.execute(
            "SELECT name, domain_path, min_val, max_val, parametric_class FROM metric_bounds"
        ).fetchall(),
        "roles": conn.execute(
            "SELECT role_id, denied_paths, denied_tools, max_loop_turns FROM roles"
        ).fetchall(),
        "skills": conn.execute(
            "SELECT skill_id, skill_name, capability_type, quality_score, max_req_theta, requires_hitl, is_active FROM skills"
        ).fetchall(),
        "skill_domains": conn.execute(
            "SELECT skill_id, domain_path FROM skill_domains"
        ).fetchall(),
        "skill_roles": conn.execute(
            "SELECT skill_id, role_id FROM skill_roles"
        ).fetchall(),
    }
    return _ontology_content_digest(rows)


def _write_ontology_db(out_db: Path, rows: Mapping[str, Any]) -> None:
    with _cache_lock(out_db):
        conn = sqlite3.connect(str(out_db), timeout=15.0, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout=15000")
            _enable_wal(conn)
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            with _tx(conn):
                for stmt in _ONTOLOGY_STMTS:
                    conn.execute(stmt)
                for tbl in _ONTOLOGY_TABLES:
                    conn.execute(f"DELETE FROM {tbl}")
                conn.executemany(
                    "INSERT INTO domain_nodes VALUES (?, ?, ?, ?)", rows["domains"]
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO domain_closure VALUES (?, ?, ?)",
                    rows["closure"],
                )
                conn.executemany(
                    "INSERT INTO path_rules VALUES (?, ?, ?, ?, ?)", rows["path_rules"]
                )
                conn.executemany(
                    "INSERT INTO import_contracts VALUES (?, ?, ?)", rows["contracts"]
                )
                conn.executemany(
                    "INSERT INTO metric_bounds VALUES (?, ?, ?, ?, ?)", rows["metrics"]
                )
                conn.executemany("INSERT INTO roles VALUES (?, ?, ?, ?)", rows["roles"])
                conn.executemany(
                    "INSERT INTO skills VALUES (?, ?, ?, ?, ?, ?, ?)", rows["skills"]
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO skill_domains VALUES (?, ?)",
                    rows["skill_domains"],
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO skill_roles VALUES (?, ?)",
                    rows["skill_roles"],
                )
                conn.executemany("INSERT INTO meta VALUES (?, ?)", rows["meta"])
            conn.execute("PRAGMA optimize")
        finally:
            conn.close()


def compile_ontology(repo_root: Path, db_path: Path | None = None) -> CompiledReceipt:
    """Harvest CODEOWNERS, import-linter, and optional .factory/invariants.toml into .factory/ontology.sqlite3."""
    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    out_db = (
        Path(db_path) if db_path else root / ".factory" / "ontology.sqlite3"
    ).resolve()
    out_db.parent.mkdir(parents=True, exist_ok=True)
    domains: dict[str, _DomainSpec] = {"repo": _DomainSpec()}
    path_rules: list[tuple[str, str, list[str], str]] = []
    source_digests: list[str] = []
    co_rules, co_digs = _harvest_codeowners(root)
    source_digests.extend(co_digs)
    for pat, dom, owners in co_rules:
        _ensure_domain_hierarchy(domains, dom)
        path_rules.append((pat, dom, owners, "codeowners"))
    il_contracts: list[tuple[str, str, dict[str, Any]]] = []
    seen_contracts: set[str] = set()
    il_domains: set[str] = set()
    _harvest_pyproject_il(
        root, il_contracts, seen_contracts, il_domains, source_digests
    )
    _harvest_ini_il(root, il_contracts, seen_contracts, il_domains, source_digests)
    for dom in il_domains:
        _ensure_domain_hierarchy(domains, dom)
    inv, inv_digs = _harvest_invariants(root)
    source_digests.extend(inv_digs)
    _register_invariant_domains(inv, domains, path_rules)
    effective, closure_rows = _compute_closure(domains)
    skill_rows, skill_doms, skill_roles = _build_skill_rows(inv, effective)
    policy_digest = (
        "sha256:"
        + hashlib.sha256("\n".join(sorted(source_digests)).encode("utf-8")).hexdigest()
    )
    rows: dict[str, Any] = {
        "domains": [
            (d, domains[d].theta_gov, effective[d][0], effective[d][1])
            for d in sorted(domains)
        ],
        "closure": closure_rows,
        "path_rules": [
            (idx, pat, dom, json.dumps(owners), src)
            for idx, (pat, dom, owners, src) in enumerate(path_rules)
        ],
        "contracts": [
            (n, k, json.dumps(s, sort_keys=True)) for n, k, s in il_contracts
        ],
        "metrics": _build_metric_rows(inv),
        "roles": _build_role_rows(inv),
        "skills": skill_rows,
        "skill_domains": skill_doms,
        "skill_roles": skill_roles,
    }
    rows["meta"] = [
        ("policy_digest", policy_digest),
        ("content_digest", _ontology_content_digest(rows)),
        ("schema_version", ONTOLOGY_SCHEMA_VERSION),
    ]
    _write_ontology_db(out_db, rows)
    return CompiledReceipt(
        db_path=out_db,
        policy_digest=policy_digest,
        domain_count=len(domains),
        closure_rows=len(set(closure_rows)),
        path_rules=len(path_rules),
        import_contracts=len(il_contracts),
        compile_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        rebuilt=True,
    )


def _try_verified_ontology_receipt(
    out_db: Path, expected: str, t0: float
) -> CompiledReceipt | None:
    try:
        conn = sqlite3.connect(f"{out_db.as_uri()}?mode=ro", uri=True, timeout=3.0)
        try:
            stored = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            if (
                stored.get("policy_digest") != expected
                or stored.get("schema_version") != ONTOLOGY_SCHEMA_VERSION
                or stored.get("content_digest") != _db_content_digest(conn)
            ):
                return None
            dc = conn.execute("SELECT COUNT(*) FROM domain_nodes").fetchone()[0]
            cc = conn.execute("SELECT COUNT(*) FROM domain_closure").fetchone()[0]
            pc = conn.execute("SELECT COUNT(*) FROM path_rules").fetchone()[0]
            ic = conn.execute("SELECT COUNT(*) FROM import_contracts").fetchone()[0]
            return CompiledReceipt(
                db_path=out_db,
                policy_digest=expected,
                domain_count=dc,
                closure_rows=cc,
                path_rules=pc,
                import_contracts=ic,
                compile_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                rebuilt=False,
            )
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def ensure_ontology_compiled(
    repo_root: Path, db_path: Path | None = None
) -> CompiledReceipt:
    """Rebuild ``.factory/ontology.sqlite3`` only when source digests or table integrity drift."""
    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    out_db = (
        Path(db_path) if db_path else root / ".factory" / "ontology.sqlite3"
    ).resolve()
    expected = _ontology_source_digest(root)
    if out_db.is_file():
        verified = _try_verified_ontology_receipt(out_db, expected, t0)
        if verified is not None:
            return verified
    return compile_ontology(root, out_db)


@functools.lru_cache(maxsize=512)
def _compile_glob_regex(pat: str, case_insensitive: bool) -> re.Pattern[str]:
    anchored = pat.startswith("/")
    trailing = pat.endswith("/")
    body = pat.strip("/")
    out = ["^" if anchored or "/" in body else "(?:^|/)"]
    i, n = 0, len(body)
    while i < n:
        if body[i : i + 3] == "**/":
            out.append("(?:.+/)?")
            i += 3
        elif body[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif body[i] == "*":
            out.append("[^/]*")
            i += 1
        elif body[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(body[i]))
            i += 1
    out.append("(?:/.*)?$" if trailing or anchored or "/" in body else "$")
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile("".join(out), flags)


def _match_codeowners(
    rel_path: str, pattern: str, *, case_insensitive: bool | None = None
) -> bool:
    rel = _norm_changed_path(rel_path)
    pat = _norm_pattern(pattern)
    ci = _DEFAULT_CASE_INSENSITIVE if case_insensitive is None else case_insensitive
    return _compile_glob_regex(pat, ci).search(rel) is not None


def _cached_path_rules(
    conn: sqlite3.Connection,
) -> tuple[tuple[str, str, tuple[str, ...], str], ...]:
    row = conn.execute("SELECT value FROM meta WHERE key = 'policy_digest'").fetchone()
    digest = row[0] if row else ""
    dv_row = conn.execute("PRAGMA data_version").fetchone()
    data_ver = int(dv_row[0]) if dv_row else 0
    db_file = conn.execute("PRAGMA database_list").fetchone()
    db_key = str(db_file[2]) if db_file and db_file[2] else f"mem:{id(conn)}"
    key = (db_key, data_ver, digest)
    with _PATH_RULES_LOCK:
        cached = _PATH_RULES_CACHE.get(key)
        if cached is not None:
            return cached
    loaded = tuple(
        (pat, dom, tuple(json.loads(owners_json)), src)
        for pat, dom, owners_json, src in conn.execute(
            "SELECT pattern, domain_path, owners_json, source FROM path_rules ORDER BY rule_order DESC"
        ).fetchall()
    )
    with _PATH_RULES_LOCK:
        if len(_PATH_RULES_CACHE) > 32:
            _PATH_RULES_CACHE.clear()
        _PATH_RULES_CACHE[key] = loaded
    return loaded


def _resolve_path_domains(
    rules: tuple[tuple[str, str, tuple[str, ...], str], ...],
    changed_paths: Sequence[str],
    *,
    case_insensitive: bool | None = None,
) -> tuple[set[str], dict[str, list[str]]]:
    matched_domains: set[str] = set()
    owners_by_path: dict[str, list[str]] = {}
    fallback_owners: dict[str, list[str]] = {}
    for raw in changed_paths:
        rel = _norm_changed_path(raw)
        matched_domains.add(_pattern_to_domain(rel))
        for pat, dom, owners, src in rules:
            if _match_codeowners(rel, pat, case_insensitive=case_insensitive):
                matched_domains.add(dom)
                if src == "codeowners" and rel not in owners_by_path:
                    owners_by_path[rel] = list(owners)
                elif owners and rel not in fallback_owners:
                    fallback_owners[rel] = list(owners)
    for rel, owners in fallback_owners.items():
        owners_by_path.setdefault(rel, owners)
    return matched_domains, owners_by_path


def lookup_paths_max_rule(
    conn: sqlite3.Connection,
    changed_paths: Sequence[str],
    *,
    case_insensitive: bool | None = None,
) -> dict[str, Any]:
    """Resolve effective Max-Rule theta_gov, beta (requires_hitl), and owners across a diff in <1 ms."""
    rules = _cached_path_rules(conn)
    matched_domains, owners_by_path = _resolve_path_domains(
        rules, changed_paths, case_insensitive=case_insensitive
    )
    candidates = sorted(
        {anc for dom in matched_domains for anc, _ in _ancestors(dom)}
    ) or ["repo"]
    placeholders = ",".join("?" for _ in candidates)
    found = conn.execute(
        f"SELECT domain_path, effective_theta, requires_hitl FROM domain_nodes WHERE domain_path IN ({placeholders})",
        candidates,
    ).fetchall()
    if not found:
        found = conn.execute(
            "SELECT domain_path, effective_theta, requires_hitl FROM domain_nodes WHERE domain_path = 'repo'"
        ).fetchall()
    if not found:
        raise PlatformAdapterError(
            "E_DOMAIN_UNKNOWN", "ontology missing root 'repo' node"
        )
    return {
        "domains": sorted(r[0] for r in found),
        "effective_theta": max(float(r[1]) for r in found),
        "beta_requires_hitl": any(bool(r[2]) for r in found),
        "owners": owners_by_path,
    }


def _resolve_target_domain(
    conn: sqlite3.Connection, target_domain: str
) -> tuple[str, float, int]:
    for anc, _ in _ancestors(target_domain):
        row = conn.execute(
            "SELECT domain_path, effective_theta, requires_hitl FROM domain_nodes WHERE domain_path = ?",
            (anc,),
        ).fetchone()
        if row is not None:
            return str(row[0]), float(row[1]), int(row[2])
    raise PlatformAdapterError(
        "E_DOMAIN_UNKNOWN", f"unknown target domain: {target_domain}"
    )


def _role_denied_tools(conn: sqlite3.Connection, role_id: str) -> set[str]:
    row = conn.execute(
        "SELECT denied_tools FROM roles WHERE role_id = ?", (role_id,)
    ).fetchone()
    return set(json.loads(row[0])) if row else set()


def lookup_eligible_skills(
    conn: sqlite3.Connection,
    target_domain: str,
    role_id: str,
    required_capability: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """O(1)-indexed domain-hierarchical tool discovery + strict Max-Rule filter (<1 ms)."""
    dom_name = _req_text(target_domain, "target_domain")
    role = _req_text(role_id, "role_id")
    cap = (
        _req_text(required_capability, "required_capability")
        if required_capability is not None
        else None
    )
    lim = _req_int(limit, "limit", minimum=1)
    resolved_dom, target_theta, target_hitl = _resolve_target_domain(conn, dom_name)
    denied = _role_denied_tools(conn, role)
    rows = conn.execute(
        """
        WITH dom_match AS (
            SELECT sd.skill_id,
                   MAX(CASE WHEN dc.depth = 0 THEN 1.0 ELSE 0.5 END) AS d_score
            FROM skill_domains sd
            JOIN domain_closure dc
              ON dc.ancestor_path = sd.domain_path
             AND dc.descendant_path = ?
            GROUP BY sd.skill_id
        )
        SELECT s.skill_id, s.skill_name, s.quality_score, s.max_req_theta, s.requires_hitl,
               (0.45 * dm.d_score +
                0.30 * (CASE WHEN ? IS NOT NULL AND s.capability_type = ? THEN 1.0 ELSE 0.0 END) +
                0.25 * (CASE WHEN sr.role_id IS NOT NULL THEN 1.0 ELSE 0.0 END)) AS score
        FROM skills s
        INNER JOIN dom_match dm ON dm.skill_id = s.skill_id
        LEFT JOIN skill_roles sr ON sr.skill_id = s.skill_id AND sr.role_id = ?
        WHERE s.is_active = 1
          AND s.quality_score >= MAX(s.max_req_theta, ?)
          AND (? IS NULL OR s.capability_type = ?)
          AND (sr.role_id IS NOT NULL OR NOT EXISTS (
                SELECT 1 FROM skill_roles sr2 WHERE sr2.skill_id = s.skill_id))
        ORDER BY score DESC, s.quality_score DESC
        """,
        (resolved_dom, cap, cap, role, target_theta, cap, cap),
    ).fetchall()
    out = [
        {
            "skill_id": r[0],
            "skill_name": r[1],
            "quality_score": float(r[2]),
            "max_req_theta": max(float(r[3]), target_theta),
            "beta_requires_hitl": bool(r[4] or target_hitl),
            "score": round(float(r[5]), 4),
        }
        for r in rows
        if r[0] not in denied and r[1] not in denied
    ]
    return out[:lim]


class LoopGuardState:
    """Tier A (<50 ms) deterministic cycle, edit-revert oscillation, and turn-cap breaker."""

    def __init__(self, *, max_loop_turns: int = 12, max_repeat_failures: int = 3):
        self.max_loop_turns = _req_int(max_loop_turns, "max_loop_turns", minimum=1)
        self.max_repeat_failures = _req_int(
            max_repeat_failures, "max_repeat_failures", minimum=1
        )
        self.turns = 0
        self.halts_triggered = 0
        self._seen_states: set[str] = set()
        self._failure_counts: Counter[str] = Counter()

    def observe_turn(
        self, state_digest: str, *, failure_digest: str | None = None
    ) -> dict[str, Any]:
        """Record one agent turn and halt deterministically on any cycle, repeat failure, or cap."""
        digest = _req_text(state_digest, "state_digest")
        self.turns += 1
        reason = "OSCILLATION_DETECTED" if digest in self._seen_states else None
        self._seen_states.add(digest)
        if failure_digest is not None:
            f_dig = _req_text(failure_digest, "failure_digest")
            self._failure_counts[f_dig] += 1
            if (
                reason is None
                and self._failure_counts[f_dig] >= self.max_repeat_failures
            ):
                reason = "REPEAT_FAILURE"
        if reason is None and self.turns > self.max_loop_turns:
            reason = "MAX_TURNS_EXCEEDED"
        if reason is not None:
            self.halts_triggered += 1
        return {
            "halt": reason is not None,
            "reason": reason,
            "turns": self.turns,
            "halts_triggered": self.halts_triggered,
        }


def _stage1_ready(
    shadowed_prs: int,
    human_rejection_rate: float,
    post_merge_incidents: int,
    ben2_cleared: bool,
) -> bool:
    return (
        shadowed_prs >= 100
        and human_rejection_rate < 0.01
        and post_merge_incidents == 0
        and ben2_cleared
    )


def _stage2_ready(
    stage1_clean_days: int,
    post_merge_incidents: int,
    escape_rate_below_human_baseline: bool,
) -> bool:
    return (
        stage1_clean_days >= 30
        and post_merge_incidents == 0
        and escape_rate_below_human_baseline
    )


def evaluate_stage_promotion(
    current_stage: str,
    *,
    shadowed_prs: int,
    human_rejection_rate: float,
    post_merge_incidents: int,
    ben2_cleared: bool,
    beta_requires_hitl: bool,
    effective_theta: float,
    stage1_clean_days: int = 0,
    escape_rate_below_human_baseline: bool = False,
) -> dict[str, Any]:
    """Evaluate Staged Auto-Merge Governor promotion with permanent HITL lock on high-risk domains."""
    if current_stage not in ROLLOUT_STAGES:
        raise PlatformAdapterError("E_STAGE_INVALID", f"unknown stage: {current_stage}")
    prs = _req_int(shadowed_prs, "shadowed_prs")
    rej = _req_unit(human_rejection_rate, "human_rejection_rate")
    inc = _req_int(post_merge_incidents, "post_merge_incidents")
    ben2 = _req_bool(ben2_cleared, "ben2_cleared")
    beta = _req_bool(beta_requires_hitl, "beta_requires_hitl")
    theta = _req_unit(effective_theta, "effective_theta")
    days = _req_int(stage1_clean_days, "stage1_clean_days")
    below = _req_bool(
        escape_rate_below_human_baseline, "escape_rate_below_human_baseline"
    )
    if beta or theta >= _HIGH_RISK_THETA:
        return {
            "promoted": False,
            "next_stage": "SHADOW",
            "reason": "HIGH_RISK_PERMANENT_HITL",
        }
    if current_stage == "SHADOW":
        ok = _stage1_ready(prs, rej, inc, ben2)
        return {
            "promoted": ok,
            "next_stage": "CANARY" if ok else "SHADOW",
            "reason": "STAGE1_GATE_MET" if ok else "STAGE1_GATE_UNMET",
        }
    if current_stage == "CANARY":
        ok = _stage2_ready(days, inc, below)
        return {
            "promoted": ok,
            "next_stage": "EXPANDED" if ok else "CANARY",
            "reason": "STAGE2_GATE_MET" if ok else "STAGE2_GATE_UNMET",
        }
    return {"promoted": False, "next_stage": "EXPANDED", "reason": "ALREADY_EXPANDED"}


def check_circuit_breaker(
    current_stage: str,
    *,
    escaped_p0_p1_incidents: int,
    rolling_30d_revert_rate: float,
) -> dict[str, Any]:
    """Auto-demote immediately to Stage 0 SHADOW on any P0/P1 escape or >1% revert rate."""
    if current_stage not in ROLLOUT_STAGES:
        raise PlatformAdapterError("E_STAGE_INVALID", f"unknown stage: {current_stage}")
    esc = _req_int(escaped_p0_p1_incidents, "escaped_p0_p1_incidents")
    rev = _req_unit(rolling_30d_revert_rate, "rolling_30d_revert_rate")
    tripped = esc > 0 or rev > 0.01
    return {
        "tripped": tripped,
        "next_stage": "SHADOW" if tripped else current_stage,
        "page_owners": tripped,
        "reason": "CIRCUIT_BREAKER_DEMOTION" if tripped else "HEALTHY",
    }


def _certificate_limitations(rollout_stage: str, human_required: bool) -> list[str]:
    notes = [
        "Targeted mutation kill rate covers selected AST mutants only; does not prove general functional correctness.",
        "Z3 checks apply only within the extracted intraprocedural/depth-1 taint model.",
    ]
    if rollout_stage == "SHADOW":
        notes.append(
            "Shadow Mode certificate: human review and merge remain mandatory until Stage 1 promotion gate is met."
        )
    elif human_required:
        notes.append(
            "Human-in-the-loop required: high-risk domain or failed gate blocks auto-merge."
        )
    else:
        notes.append(
            "Evidence-Carrying certificate: bounded to declared checks and subject to automatic revert-on-incident."
        )
    return notes


def issue_evidence_certificate(
    *,
    rollout_stage: str,
    git_tree_sha: str,
    policy_digest: str,
    domain_max_theta: float,
    beta_policy_flag: bool,
    actor: Mapping[str, str],
    evidence_collected: Mapping[str, Any],
    loop_telemetry: Mapping[str, int],
    gate_passed: bool,
) -> dict[str, Any]:
    """Emit ``cf.evidence_certificate.v1`` with explicit Shadow safety and soundness limitations."""
    if rollout_stage not in ROLLOUT_STAGES:
        raise PlatformAdapterError("E_STAGE_INVALID", f"unknown stage: {rollout_stage}")
    tree = _req_text(git_tree_sha, "git_tree_sha")
    p_dig = _req_text(policy_digest, "policy_digest")
    theta = _req_unit(domain_max_theta, "domain_max_theta")
    beta = _req_bool(beta_policy_flag, "beta_policy_flag")
    passed = _req_bool(gate_passed, "gate_passed")
    if passed and not evidence_collected:
        raise PlatformAdapterError(
            "E_CERT_EVIDENCE", "gate_passed=True requires non-empty evidence_collected"
        )
    high_risk = beta or theta >= _HIGH_RISK_THETA
    human_required = rollout_stage == "SHADOW" or high_risk or not passed
    advisory = (
        "ESCALATE_HITL"
        if not passed or high_risk
        else (
            "WOULD_AUTO_MERGE_STAGE1"
            if rollout_stage == "SHADOW"
            else "AUTO_MERGE_ELIGIBLE"
        )
    )
    body = {
        "schema": EVIDENCE_CERTIFICATE_SCHEMA,
        "rollout_stage": rollout_stage,
        "advisory_verdict": advisory,
        "human_merge_required_now": human_required,
        "beta_policy_flag": beta,
        "git_tree_sha": tree,
        "policy_digest": p_dig,
        "domain_max_theta": theta,
        "actor": dict(actor),
        "evidence_collected": dict(evidence_collected),
        "soundness_limitations": _certificate_limitations(
            rollout_stage, human_required
        ),
        "loop_telemetry": dict(loop_telemetry),
    }
    return {**body, "certificate_sha256": _sha(body)}


# --------------------------------------------------------------------------
# 8. CF-Governor v2.5: Tier-A Turn Engine, Blast-Radius Escalation & Shadow Ledger
# --------------------------------------------------------------------------

SHADOW_OUTCOMES = frozenset(
    {"HUMAN_MERGED", "HUMAN_REJECTED", "REVERTED", "P0_P1_INCIDENT"}
)
_LEDGER_GENESIS = "sha256:" + ("0" * 64)

_SHADOW_LEDGER_STMTS = (
    """CREATE TABLE IF NOT EXISTS shadow_entries (
        seq INTEGER PRIMARY KEY,
        entry_type TEXT NOT NULL,
        pr_id TEXT NOT NULL,
        envelope TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        prev_sha256 TEXT NOT NULL,
        entry_sha256 TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_shadow_env ON shadow_entries(envelope, entry_type)",
)


def _path_to_module(rel_path: str) -> str:
    norm = _norm_changed_path(rel_path)
    if norm.endswith("/__init__.py"):
        norm = norm[: -len("/__init__.py")]
    elif norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".").strip(".")


def _module_matches(mod: str, prefix: str) -> bool:
    clean = prefix.split(":", 1)[0].strip().strip(".")
    return bool(clean) and (mod == clean or mod.startswith(clean + "."))


def _extract_python_imports(
    tree: ast.AST, current_module: str
) -> list[tuple[int, str]]:
    pkg_parts = current_module.split(".")[:-1]
    imports: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level > 0:
                keep = len(pkg_parts) - (node.level - 1)
                prefix = ".".join(pkg_parts[: max(0, keep)])
                base = f"{prefix}.{base}".strip(".") if prefix else base
            if base:
                imports.append((node.lineno, base))
    return imports


def _eval_forbidden_contract(
    name: str,
    spec: Mapping[str, Any],
    mod: str,
    imports: Sequence[tuple[int, str]],
    rel: str,
) -> list[dict[str, Any]]:
    srcs = spec.get("source_modules", ())
    forb = spec.get("forbidden_modules", ())
    if not any(_module_matches(mod, str(s)) for s in srcs):
        return []
    return [
        {"contract": name, "kind": "forbidden", "path": rel, "line": ln, "import": imp}
        for ln, imp in imports
        if any(_module_matches(imp, str(f)) for f in forb)
    ]


def _eval_layers_contract(
    name: str,
    spec: Mapping[str, Any],
    mod: str,
    imports: Sequence[tuple[int, str]],
    rel: str,
) -> list[dict[str, Any]]:
    layers = [str(x) for x in spec.get("layers", ())]
    src_idx = next((i for i, lyr in enumerate(layers) if _module_matches(mod, lyr)), -1)
    if src_idx <= 0:
        return []
    higher = layers[:src_idx]
    return [
        {"contract": name, "kind": "layers", "path": rel, "line": ln, "import": imp}
        for ln, imp in imports
        if any(_module_matches(imp, hi) for hi in higher)
    ]


def _eval_independence_contract(
    name: str,
    spec: Mapping[str, Any],
    mod: str,
    imports: Sequence[tuple[int, str]],
    rel: str,
) -> list[dict[str, Any]]:
    mods = [str(x) for x in spec.get("modules", ())]
    mine = next((m for m in mods if _module_matches(mod, m)), None)
    if mine is None:
        return []
    others = [m for m in mods if m != mine]
    return [
        {
            "contract": name,
            "kind": "independence",
            "path": rel,
            "line": ln,
            "import": imp,
        }
        for ln, imp in imports
        if any(_module_matches(imp, oth) for oth in others)
    ]


def check_import_contracts(
    conn: sqlite3.Connection, changed_sources: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Enforce SQLite ``import_contracts`` directly via stdlib ``ast.parse`` (<5 ms)."""
    contracts = [
        (name, kind, json.loads(spec_json))
        for name, kind, spec_json in conn.execute(
            "SELECT name, kind, spec_json FROM import_contracts ORDER BY name"
        ).fetchall()
    ]
    if not contracts or not changed_sources:
        return []
    evaluators = {
        "forbidden": _eval_forbidden_contract,
        "layers": _eval_layers_contract,
        "independence": _eval_independence_contract,
    }
    violations: list[dict[str, Any]] = []
    for raw_path, source in sorted(changed_sources.items()):
        rel = _norm_changed_path(raw_path)
        if not rel.endswith(".py"):
            continue
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError as exc:
            violations.append(
                {
                    "contract": "syntax",
                    "kind": "parse_error",
                    "path": rel,
                    "line": exc.lineno or 1,
                    "import": "",
                }
            )
            continue
        mod = _path_to_module(rel)
        imports = _extract_python_imports(tree, mod)
        for name, kind, spec in contracts:
            fn = evaluators.get(kind)
            if fn is not None:
                violations.extend(fn(name, spec, mod, imports, rel))
    return violations


def _literal_number(node: ast.AST) -> float | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
    ):
        return float(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        inner = _literal_number(node.operand)
        if inner is not None:
            return -inner if isinstance(node.op, ast.USub) else inner
    return None


def _extract_numeric_assignments(tree: ast.AST) -> list[tuple[str, int, float]]:
    found: list[tuple[str, int, float]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            val = _literal_number(node.value)
            if val is not None:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        found.append((tgt.id.lower(), node.lineno, val))
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            val = _literal_number(node.value)
            if val is not None:
                found.append((node.target.id.lower(), node.lineno, val))
    return found


def _metric_out_of_bounds(val: float, lo: float | None, hi: float | None) -> bool:
    if lo is not None and val < lo:
        return True
    return hi is not None and val > hi


def check_metric_bounds(
    conn: sqlite3.Connection, changed_sources: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Enforce SQLite ``metric_bounds`` numeric literals via stdlib ``ast.parse``."""
    bounds = {
        str(name).lower(): (str(name), lo, hi)
        for name, lo, hi in conn.execute(
            "SELECT name, min_val, max_val FROM metric_bounds"
        ).fetchall()
    }
    if not bounds or not changed_sources:
        return []
    violations: list[dict[str, Any]] = []
    for raw_path, source in sorted(changed_sources.items()):
        rel = _norm_changed_path(raw_path)
        if not rel.endswith(".py"):
            continue
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError:
            continue
        for key, ln, val in _extract_numeric_assignments(tree):
            if key in bounds:
                orig, lo, hi = bounds[key]
                if _metric_out_of_bounds(val, lo, hi):
                    violations.append(
                        {
                            "metric": orig,
                            "path": rel,
                            "line": ln,
                            "value": val,
                            "min": lo,
                            "max": hi,
                        }
                    )
    return violations


def _expand_reverse_dependents(
    direct: Sequence[str],
    reverse_deps: Mapping[str, Sequence[str]] | None,
    cache_index: ModuleCacheIndex | None,
) -> set[str]:
    affected: set[str] = set(direct)
    if cache_index is not None:
        affected.update(cache_index.reverse_dependents(direct))
    if reverse_deps:
        norm_rev = {
            _norm_changed_path(k): [_norm_changed_path(v) for v in vs]
            for k, vs in reverse_deps.items()
        }
        frontier = list(affected)
        while frontier:
            cur = frontier.pop()
            for dep in norm_rev.get(cur, ()):
                if dep not in affected:
                    affected.add(dep)
                    frontier.append(dep)
    return affected


def compute_blast_radius(
    conn: sqlite3.Connection,
    changed_paths: Sequence[str],
    *,
    reverse_deps: Mapping[str, Sequence[str]] | None = None,
    cache_index: ModuleCacheIndex | None = None,
    case_insensitive: bool | None = None,
) -> dict[str, Any]:
    """Escalate governance Max-Rule across transitive reverse dependents of changed files."""
    direct = sorted({_norm_changed_path(p) for p in changed_paths})
    all_affected = sorted(_expand_reverse_dependents(direct, reverse_deps, cache_index))
    direct_gov = lookup_paths_max_rule(conn, direct, case_insensitive=case_insensitive)
    blast_gov = lookup_paths_max_rule(
        conn, all_affected, case_insensitive=case_insensitive
    )
    escalated = blast_gov["effective_theta"] > direct_gov["effective_theta"] or (
        blast_gov["beta_requires_hitl"] and not direct_gov["beta_requires_hitl"]
    )
    return {
        "direct_paths": direct,
        "transitive_dependents": sorted(set(all_affected) - set(direct)),
        "direct_theta": direct_gov["effective_theta"],
        "effective_theta": blast_gov["effective_theta"],
        "beta_requires_hitl": blast_gov["beta_requires_hitl"],
        "escalated": escalated,
        "domains": blast_gov["domains"],
        "owners": blast_gov["owners"],
    }


def _load_role_policy(
    conn: sqlite3.Connection, role_id: str
) -> tuple[list[str], set[str], int]:
    row = conn.execute(
        "SELECT denied_paths, denied_tools, max_loop_turns FROM roles WHERE role_id = ?",
        (role_id,),
    ).fetchone()
    if row is None:
        return [], set(), 12
    return list(json.loads(row[0])), set(json.loads(row[1])), int(row[2])


def plan_minimal_unblock(
    *,
    decision: str,
    odrl_violations: Sequence[Mapping[str, Any]],
    import_violations: Sequence[Mapping[str, Any]],
    metric_violations: Sequence[Mapping[str, Any]],
    blast_radius: Mapping[str, Any],
    loop_state: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Produce deterministic, zero-LLM repair directives so agents fix violations in 1 turn."""
    if decision == "ALLOW":
        return []
    steps: list[dict[str, Any]] = []
    if loop_state.get("halt"):
        steps.append(
            {
                "action": "BREAK_LOOP_AND_ESCALATE",
                "reason": loop_state.get("reason"),
                "turns": loop_state.get("turns"),
            }
        )
    for v in odrl_violations:
        act = "STOP_TOOL" if v.get("kind") == "denied_tool" else "REVERT_DENIED_PATH"
        steps.append(
            {"action": act, "target": v.get("target"), "pattern": v.get("pattern")}
        )
    for v in import_violations:
        steps.append(
            {
                "action": "REMOVE_FORBIDDEN_IMPORT",
                "path": v.get("path"),
                "line": v.get("line"),
                "import": v.get("import"),
                "contract": v.get("contract"),
            }
        )
    for v in metric_violations:
        steps.append(
            {
                "action": "CLAMP_METRIC",
                "path": v.get("path"),
                "line": v.get("line"),
                "metric": v.get("metric"),
                "value": v.get("value"),
                "allowed_range": [v.get("min"), v.get("max")],
            }
        )
    if decision == "ESCALATE_HITL":
        steps.append(
            {
                "action": "REQUEST_DOMAIN_OWNERS",
                "effective_theta": blast_radius.get("effective_theta"),
                "escalated": bool(blast_radius.get("escalated")),
                "transitive_dependents": list(
                    blast_radius.get("transitive_dependents", ())
                ),
                "owners": dict(blast_radius.get("owners", {})),
            }
        )
    return steps


class GovernorSession:
    """Unified Tier-A (<50 ms) live hook engine: ODRL + Blast-Radius + AST Contracts + LoopGuard."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        role_id: str,
        *,
        max_repeat_failures: int = 3,
        case_insensitive: bool | None = None,
    ):
        self._conn = conn
        self.role_id = _req_text(role_id, "role_id")
        self._case_insensitive = case_insensitive
        denied_paths, denied_tools, max_turns = _load_role_policy(conn, self.role_id)
        self._denied_paths = denied_paths
        self._denied_tools = denied_tools
        self.loop_guard = LoopGuardState(
            max_loop_turns=max_turns, max_repeat_failures=max_repeat_failures
        )

    def _check_odrl(
        self, changed_paths: Sequence[str], tool_name: str | None
    ) -> list[dict[str, str]]:
        violations: list[dict[str, str]] = []
        if (
            tool_name is not None
            and _req_text(tool_name, "tool_name") in self._denied_tools
        ):
            violations.append({"kind": "denied_tool", "target": tool_name})
        for raw in changed_paths:
            rel = _norm_changed_path(raw)
            for pat in self._denied_paths:
                if _match_codeowners(rel, pat, case_insensitive=self._case_insensitive):
                    violations.append(
                        {"kind": "denied_path", "target": rel, "pattern": pat}
                    )
                    break
        return violations

    def evaluate_turn(
        self,
        *,
        state_digest: str,
        changed_paths: Sequence[str],
        tool_name: str | None = None,
        changed_sources: Mapping[str, str] | None = None,
        reverse_deps: Mapping[str, Sequence[str]] | None = None,
        cache_index: ModuleCacheIndex | None = None,
        failure_digest: str | None = None,
    ) -> dict[str, Any]:
        """Run all Tier-A deterministic checks in one fail-closed turn verdict + unblock plan."""
        t0 = time.perf_counter()
        odrl = self._check_odrl(changed_paths, tool_name)
        blast = compute_blast_radius(
            self._conn,
            changed_paths,
            reverse_deps=reverse_deps,
            cache_index=cache_index,
            case_insensitive=self._case_insensitive,
        )
        imp_v = check_import_contracts(self._conn, changed_sources or {})
        met_v = check_metric_bounds(self._conn, changed_sources or {})
        loop = self.loop_guard.observe_turn(state_digest, failure_digest=failure_digest)
        if loop["halt"]:
            decision = "HALT"
        elif odrl or imp_v or met_v:
            decision = "DENY"
        elif (
            blast["beta_requires_hitl"] or blast["effective_theta"] >= _HIGH_RISK_THETA
        ):
            decision = "ESCALATE_HITL"
        else:
            decision = "ALLOW"
        unblock = plan_minimal_unblock(
            decision=decision,
            odrl_violations=odrl,
            import_violations=imp_v,
            metric_violations=met_v,
            blast_radius=blast,
            loop_state=loop,
        )
        return {
            "decision": decision,
            "role_id": self.role_id,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "blast_radius": blast,
            "odrl_violations": odrl,
            "import_violations": imp_v,
            "metric_violations": met_v,
            "loop_state": loop,
            "unblock_plan": unblock,
        }


class ShadowLedger:
    """Append-only, hash-chained SQLite WAL ledger for empirical Stage 0 -> Stage 2 governance."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with _cache_lock(self.db_path):
            conn = sqlite3.connect(
                str(self.db_path), timeout=15.0, isolation_level=None
            )
            try:
                conn.execute("PRAGMA busy_timeout=15000")
                _enable_wal(conn)
                conn.execute("PRAGMA synchronous=NORMAL")
                with _tx(conn):
                    for stmt in _SHADOW_LEDGER_STMTS:
                        conn.execute(stmt)
            finally:
                conn.close()

    def _append(
        self, entry_type: str, pr_id: str, envelope: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        pr = _req_text(pr_id, "pr_id")
        env = _req_text(envelope, "envelope")
        now = _now()
        with _cache_lock(self.db_path):
            conn = sqlite3.connect(
                str(self.db_path), timeout=15.0, isolation_level=None
            )
            try:
                conn.execute("PRAGMA busy_timeout=15000")
                with _tx(conn):
                    row = conn.execute(
                        "SELECT seq, entry_sha256 FROM shadow_entries ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    seq = (int(row[0]) + 1) if row else 1
                    prev_sha = str(row[1]) if row else _LEDGER_GENESIS
                    payload_json = _canonical(dict(payload)).decode("utf-8")
                    entry_sha = "sha256:" + _sha(
                        {
                            "seq": seq,
                            "entry_type": entry_type,
                            "pr_id": pr,
                            "envelope": env,
                            "recorded_at": now,
                            "payload_json": payload_json,
                            "prev_sha256": prev_sha,
                        }
                    )
                    conn.execute(
                        "INSERT INTO shadow_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            seq,
                            entry_type,
                            pr,
                            env,
                            now,
                            payload_json,
                            prev_sha,
                            entry_sha,
                        ),
                    )
                return {"seq": seq, "prev_sha256": prev_sha, "entry_sha256": entry_sha}
            finally:
                conn.close()

    def record_certificate(
        self, pr_id: str, envelope: str, certificate: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Append an issued ``cf.evidence_certificate.v1`` to the hash-chained ledger."""
        if certificate.get("schema") != EVIDENCE_CERTIFICATE_SCHEMA:
            raise PlatformAdapterError("E_LEDGER_CERT", "invalid certificate schema")
        cert_sha = _req_text(
            certificate.get("certificate_sha256"), "certificate_sha256"
        )
        advisory = _req_text(certificate.get("advisory_verdict"), "advisory_verdict")
        return self._append(
            "CERTIFICATE",
            pr_id,
            envelope,
            {
                "certificate_sha256": cert_sha,
                "advisory_verdict": advisory,
                "rollout_stage": certificate.get("rollout_stage"),
                "git_tree_sha": certificate.get("git_tree_sha"),
            },
        )

    def record_outcome(self, pr_id: str, envelope: str, outcome: str) -> dict[str, Any]:
        """Append a ground-truth human/production outcome to the hash-chained ledger."""
        if outcome not in SHADOW_OUTCOMES:
            raise PlatformAdapterError(
                "E_LEDGER_OUTCOME", f"unknown outcome: {outcome}"
            )
        return self._append("OUTCOME", pr_id, envelope, {"outcome": outcome})

    def verify_chain(self) -> tuple[int, str]:
        """Verify every hash link from genesis; fail closed on any deletion or tamper."""
        conn = sqlite3.connect(
            f"{self.db_path.as_uri()}?mode=ro", uri=True, timeout=3.0
        )
        try:
            rows = conn.execute(
                "SELECT seq, entry_type, pr_id, envelope, recorded_at, payload_json, prev_sha256, entry_sha256 "
                "FROM shadow_entries ORDER BY seq ASC"
            ).fetchall()
        finally:
            conn.close()
        prev = _LEDGER_GENESIS
        for expected_seq, row in enumerate(rows, start=1):
            seq, etype, pr, env, ts, pjson, prev_sha, entry_sha = row
            if int(seq) != expected_seq or str(prev_sha) != prev:
                raise PlatformAdapterError(
                    "E_LEDGER_TAMPER", f"chain break at seq={seq}"
                )
            expected_sha = "sha256:" + _sha(
                {
                    "seq": int(seq),
                    "entry_type": etype,
                    "pr_id": pr,
                    "envelope": env,
                    "recorded_at": ts,
                    "payload_json": pjson,
                    "prev_sha256": prev_sha,
                }
            )
            if str(entry_sha) != expected_sha:
                raise PlatformAdapterError(
                    "E_LEDGER_TAMPER", f"digest mismatch at seq={seq}"
                )
            prev = expected_sha
        return len(rows), prev

    def _tally_envelope_rows(self, env: str) -> tuple[int, float, float, int]:
        conn = sqlite3.connect(
            f"{self.db_path.as_uri()}?mode=ro", uri=True, timeout=3.0
        )
        try:
            rows = conn.execute(
                "SELECT entry_type, pr_id, payload_json FROM shadow_entries WHERE envelope = ? ORDER BY seq ASC",
                (env,),
            ).fetchall()
        finally:
            conn.close()
        would_auto: set[str] = set()
        rejected: set[str] = set()
        reverted: set[str] = set()
        incidents = 0
        for etype, pr_id, pjson in rows:
            data = json.loads(pjson)
            if etype == "CERTIFICATE" and data.get("advisory_verdict") in (
                "WOULD_AUTO_MERGE_STAGE1",
                "AUTO_MERGE_ELIGIBLE",
            ):
                would_auto.add(str(pr_id))
            elif etype == "OUTCOME":
                out = data.get("outcome")
                if out == "HUMAN_REJECTED":
                    rejected.add(str(pr_id))
                elif out == "REVERTED":
                    reverted.add(str(pr_id))
                elif out == "P0_P1_INCIDENT":
                    incidents += 1
        total = len(would_auto)
        rej_rate = (len(rejected & would_auto) / total) if total else 0.0
        rev_rate = (len(reverted & would_auto) / total) if total else 0.0
        return total, rej_rate, rev_rate, incidents

    def evaluate_envelope_rollout(
        self,
        envelope: str,
        current_stage: str,
        *,
        ben2_cleared: bool,
        beta_requires_hitl: bool,
        effective_theta: float,
        stage1_clean_days: int = 0,
        escape_rate_below_human_baseline: bool = False,
    ) -> dict[str, Any]:
        """Derive Stage 0->1->2 promotion & circuit-breaker decision strictly from verified ledger rows."""
        env = _req_text(envelope, "envelope")
        verified_entries, head_sha = self.verify_chain()
        total, rej_rate, rev_rate, incidents = self._tally_envelope_rows(env)
        breaker = check_circuit_breaker(
            current_stage,
            escaped_p0_p1_incidents=incidents,
            rolling_30d_revert_rate=rev_rate,
        )
        promo = (
            {
                "promoted": False,
                "next_stage": "SHADOW",
                "reason": "CIRCUIT_BREAKER_DEMOTION",
            }
            if breaker["tripped"]
            else evaluate_stage_promotion(
                current_stage,
                shadowed_prs=total,
                human_rejection_rate=rej_rate,
                post_merge_incidents=incidents,
                ben2_cleared=ben2_cleared,
                beta_requires_hitl=beta_requires_hitl,
                effective_theta=effective_theta,
                stage1_clean_days=stage1_clean_days,
                escape_rate_below_human_baseline=escape_rate_below_human_baseline,
            )
        )
        return {
            "envelope": env,
            "verified_entries": verified_entries,
            "chain_head_sha256": head_sha,
            "shadowed_prs": total,
            "human_rejection_rate": round(rej_rate, 6),
            "revert_rate": round(rev_rate, 6),
            "p0_p1_incidents": incidents,
            "circuit_breaker": breaker,
            "promotion": promo,
        }


def _check_cert_digest_and_binding(
    certificate: Mapping[str, Any],
    expected_git_tree_sha: str,
    ontology_conn: sqlite3.Connection,
) -> list[str]:
    reasons: list[str] = []
    if certificate.get("schema") != EVIDENCE_CERTIFICATE_SCHEMA:
        reasons.append("INVALID_SCHEMA")
    claimed_sha = certificate.get("certificate_sha256")
    body = {k: v for k, v in certificate.items() if k != "certificate_sha256"}
    try:
        expected_sha = _sha(body)
    except (TypeError, ValueError):
        expected_sha = ""
    if not isinstance(claimed_sha, str) or not hmac.compare_digest(
        claimed_sha, expected_sha
    ):
        reasons.append("CERTIFICATE_DIGEST_MISMATCH")
    if certificate.get("git_tree_sha") != _req_text(
        expected_git_tree_sha, "expected_git_tree_sha"
    ):
        reasons.append("GIT_TREE_SHA_MISMATCH")
    row = ontology_conn.execute(
        "SELECT value FROM meta WHERE key = 'policy_digest'"
    ).fetchone()
    live_digest = str(row[0]) if row else ""
    if not live_digest or certificate.get("policy_digest") != live_digest:
        reasons.append("STALE_POLICY_DIGEST")
    return reasons


def _check_cert_ledger_state(
    shadow_ledger: ShadowLedger | None, envelope: str | None
) -> list[str]:
    if shadow_ledger is None:
        return []
    try:
        shadow_ledger.verify_chain()
    except PlatformAdapterError:
        return ["SHADOW_LEDGER_TAMPERED"]
    if envelope is None:
        return []
    _, _, rev_rate, incidents = shadow_ledger._tally_envelope_rows(
        _req_text(envelope, "envelope")
    )
    return ["CIRCUIT_BREAKER_TRIPPED"] if (incidents > 0 or rev_rate > 0.01) else []


def verify_merge_certificate(
    certificate: Mapping[str, Any],
    *,
    expected_git_tree_sha: str,
    ontology_conn: sqlite3.Connection,
    shadow_ledger: ShadowLedger | None = None,
    envelope: str | None = None,
) -> dict[str, Any]:
    """Fail-closed Merge-Queue verifier for ``cf.evidence_certificate.v1`` (digest, commit, policy & ledger)."""
    reasons = _check_cert_digest_and_binding(
        certificate, expected_git_tree_sha, ontology_conn
    )
    reasons.extend(_check_cert_ledger_state(shadow_ledger, envelope))
    stage = certificate.get("rollout_stage")
    if stage not in ROLLOUT_STAGES:
        reasons.append("UNKNOWN_ROLLOUT_STAGE")
    human_req = (
        bool(reasons)
        or stage == "SHADOW"
        or bool(certificate.get("human_merge_required_now", True))
    )
    return {
        "valid": not reasons,
        "reasons": reasons,
        "human_merge_required_now": human_req,
        "auto_merge_allowed": (not reasons) and (not human_req),
    }


def render_evidence_card(
    certificate: Mapping[str, Any],
    *,
    blast_radius: Mapping[str, Any] | None = None,
    violations_count: int = 0,
) -> str:
    """Render a 4-line human-review Evidence Card for HITL PRs."""
    stage = certificate.get("rollout_stage", "SHADOW")
    verdict = certificate.get("advisory_verdict", "ESCALATE_HITL")
    theta = certificate.get("domain_max_theta", 1.0)
    hitl = (
        "REQUIRED" if certificate.get("human_merge_required_now", True) else "OPTIONAL"
    )
    esc = ""
    if blast_radius and blast_radius.get("escalated"):
        deps = len(blast_radius.get("transitive_dependents", ()))
        esc = f" (ESCALATED via {deps} transitive dependent(s))"
    lims = certificate.get("soundness_limitations") or ("Bounded evidence only.",)
    return "\n".join(
        (
            f"[CF Evidence Card] stage={stage} | verdict={verdict} | human_merge={hitl}",
            f"Risk: effective_theta={theta:.2f} | beta={certificate.get('beta_policy_flag')}{esc}",
            f"Checks: violations={violations_count} | cert_sha={str(certificate.get('certificate_sha256', ''))[:16]}",
            f"Limitation: {lims[-1]}",
        )
    )
