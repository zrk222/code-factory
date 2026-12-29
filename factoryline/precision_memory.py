"""AST-hash-bound precision memory, ground-truth scoring and calibrated routing.

Precision memory stores *references* in the governed continuity ledger, never
source text or vectors.  A waiver's ``memory_ref`` is a digest over
``(rule, normalized path, enclosing symbol#occurrence, statement path, AST
subtree hash)``.  At audit time the current source is re-hashed and compared
with the SHA-256 of promoted, unexpired, tenant-, purpose- and scope-exact
records read through the ledger's read-only boundary.  Any AST change, sibling
statement shift, expiry, missing promotion, tenant or scope mismatch leaves the
finding in place (fail closed).

The module also carries the evaluation and routing helpers used around it:
blind human-label packets with Cohen's kappa, paired cohort reporting, a
bounded verification micro-bundle, Z3 guard refutation, a bounded no-network
counterexample runner, isotonic calibration and three-tier output routing.
"""

from __future__ import annotations

import ast
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import math
import os
import re
from pathlib import Path, PurePosixPath
import signal
import subprocess
import sys
import tempfile
import tokenize
from typing import Any, Callable, Iterable, Mapping, Sequence


from . import CodedRuntimeError, is_sha256_hex
from .runtime_audit_common import read_stable_json
from . import file_role as file_role
from .continuity import (
    CONTINUITY_RECORD_SCHEMA,
    ContinuityError,
    ContinuityPrincipal,
    ContinuityStore,
    _sha as _continuity_sha,
    recall_continuity_metadata_read_only,
)
from .hybrid_retrieval import (
    VECTOR_DIM,
    HybridIndex,
    HybridIndexError,
    _numpy,
    embed_text,
    split_source_lines,
)

PRECISION_SCHEMA = "factory.precision-memory.v1"
PRECISION_PURPOSES = {
    "false_positive": "precision.waiver@1",
    "accepted_risk": "precision.waiver@1",
    "framework_idiom": "precision.idiom@1",
    "sanitizer": "precision.sanitizer@1",
}
MAX_TTL_DAYS = 365
MAX_SOURCE_BYTES = 1_000_000
MAX_REPRO_OUTPUT_BYTES = 65_536
MICRO_BUNDLE_MAX_LINES = 180
BLOCK_CAP = 3
BLOCK_THRESHOLD = 0.95
NOTE_THRESHOLD = 0.70
COUNTEREXAMPLE_MARKER = "FACTORY_COUNTEREXAMPLE_CONFIRMED"
_MODEL_KEYS = frozenset(
    {
        "verdict",
        "model_verdict",
        "model_label",
        "confidence",
        "rationale",
        "score",
        "calibrated_p",
        "label",
    }
)
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


class PrecisionMemoryError(CodedRuntimeError):
    """Fail-closed precision-memory error with a stable code."""


def _sha(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _is_int(value: object) -> bool:
    return type(value) is int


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


def _normalize_rel_path(rel_path: object) -> str | None:
    """Normalize a workspace-relative path to canonical POSIX form or return None."""
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        return None
    normalized = rel_path.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return None
    parts = [part for part in PurePosixPath(normalized).parts if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    return "/".join(parts)


# --------------------------------------------------------------------------
# AST anchors and waivers
# --------------------------------------------------------------------------


def _span(node: ast.AST) -> tuple[int, int]:
    starts = [node.lineno, *(d.lineno for d in getattr(node, "decorator_list", ()))]
    return min(starts), node.end_lineno


def _child_suites(stmt: ast.AST) -> Iterable[tuple[str, Sequence[ast.stmt]]]:
    for field in ("body", "orelse", "finalbody"):
        suite = getattr(stmt, field, None)
        if isinstance(suite, list) and suite:
            yield field, suite
    for idx, handler in enumerate(getattr(stmt, "handlers", ()) or ()):
        if handler.body:
            yield f"handler[{idx}]", handler.body
    for idx, case in enumerate(getattr(stmt, "cases", ()) or ()):
        if case.body:
            yield f"case[{idx}]", case.body


def _walk_defs(
    body: Sequence[ast.stmt],
    prefix: str,
    seen: Counter[str] | None = None,
) -> Iterable[tuple[ast.AST, str]]:
    scope_seen = seen if seen is not None else Counter()
    for node in body:
        if isinstance(node, _DEFS):
            occ = scope_seen[node.name]
            scope_seen[node.name] += 1
            part = f"{node.name}#{occ}" if occ else node.name
            name = f"{prefix}.{part}" if prefix else part
            yield node, name
            yield from _walk_defs(node.body, name)
            continue
        for _, suite in _child_suites(node):
            yield from _walk_defs(suite, prefix, scope_seen)


def _stmt_path(body: Sequence[ast.stmt], line: int, prefix: str = "") -> str | None:
    for idx, stmt in enumerate(body):
        start, end = _span(stmt)
        if not (start <= line <= end):
            continue
        here = f"{prefix}[{idx}]" if prefix else f"body[{idx}]"
        if isinstance(stmt, _DEFS):
            return here
        for field, suite in _child_suites(stmt):
            deeper = _stmt_path(suite, line, f"{here}.{field}")
            if deeper is not None:
                return deeper
        return here
    return None


def finding_anchor(source: str, line: int) -> dict[str, Any] | None:
    """Bind a line to its innermost definition, statement path and AST hash."""
    if not _is_int(line) or line < 1:
        return None
    try:
        split_source_lines(source)
        tree = ast.parse(source)
    except (SyntaxError, ValueError, HybridIndexError):
        return None
    best, symbol = None, ""
    for node, qualname in _walk_defs(tree.body, ""):
        start, end = _span(node)
        if start <= line <= end and (best is None or start >= _span(best)[0]):
            best, symbol = node, qualname
    if best is None:
        return _module_anchor(tree, line)
    stmt_path = _stmt_path(best.body, line) or "header"
    return _anchor_payload(best, symbol, stmt_path)


def _module_anchor(tree: ast.Module, line: int) -> dict[str, Any] | None:
    for idx, stmt in enumerate(tree.body):
        start, end = _span(stmt)
        if start <= line <= end:
            path = _stmt_path([stmt], line, f"module[{idx}]") or f"module[{idx}]"
            return _anchor_payload(stmt, f"<module>#{idx}", path)
    return None


def _anchor_payload(node: ast.AST, symbol: str, stmt_path: str) -> dict[str, Any]:
    dump = ast.dump(node, annotate_fields=True, include_attributes=False)
    return {
        "symbol": symbol,
        "stmt_path": stmt_path,
        "ast_subtree_hash": hashlib.sha256(dump.encode("utf-8")).hexdigest(),
        "span": list(_span(node)),
    }


def waiver_memory_ref(
    rule_id: str, rel_path: str, symbol: str, subtree: str, stmt_path: str = ""
) -> str:
    """Opaque, fixed-length reference bound to rule, path, symbol, statement and AST."""
    binding = {
        "rule": rule_id,
        "path": rel_path,
        "symbol": symbol,
        "stmt": stmt_path,
        "ast": subtree,
    }
    return "precision-waiver:v2:" + _sha(binding)


# Polyglot Structural Anchors (String-Preserving Lexer for TS/Go/Rust/SQL/IaC)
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
    norm = _normalize_rel_path(rel_path)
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


def _read_source(root: Path, norm_path: str) -> str | None:
    try:
        current = root
        for part in PurePosixPath(norm_path).parts:
            current = current / part
            if current.is_symlink():
                return None
        candidate = current.resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            return None
        with candidate.open("rb") as stream:
            data = stream.read(MAX_SOURCE_BYTES + 1)
    except (OSError, ValueError):
        return None
    if len(data) > MAX_SOURCE_BYTES:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _purpose_parts(purpose_ref: str) -> dict[str, str]:
    purpose_id, _, version = purpose_ref.partition("@")
    return {"id": purpose_id, "version": version}


def dismiss_finding(
    store: ContinuityStore,
    principal: ContinuityPrincipal,
    *,
    root: Path | str,
    scope_ref: str,
    rule_id: str,
    rel_path: str,
    line: int,
    reason_class: str,
    evidence_refs: Sequence[str],
    ttl_days: int = 90,
    renewal: str = "",
) -> dict[str, Any]:
    """Record a draft, AST-bound waiver.  It has no effect until independently promoted."""
    if reason_class not in PRECISION_PURPOSES:
        raise PrecisionMemoryError(
            "E_REASON_INVALID",
            f"reason must be one of {', '.join(sorted(PRECISION_PURPOSES))}",
        )
    if not _is_int(ttl_days) or not 1 <= ttl_days <= MAX_TTL_DAYS:
        raise PrecisionMemoryError(
            "E_TTL_INVALID", f"ttl must be 1..{MAX_TTL_DAYS} days"
        )
    norm_path = _normalize_rel_path(rel_path)
    workspace = Path(root).resolve()
    source = _read_source(workspace, norm_path) if norm_path else None
    anchor = finding_anchor(source, line) if source is not None else None
    if anchor is None or norm_path is None:
        raise PrecisionMemoryError(
            "E_ANCHOR_UNAVAILABLE",
            "finding line cannot be bound to a parseable workspace AST node",
        )
    purpose_ref = PRECISION_PURPOSES[reason_class]
    memory_ref = waiver_memory_ref(
        rule_id,
        norm_path,
        anchor["symbol"],
        anchor["ast_subtree_hash"],
        anchor["stmt_path"],
    )
    expires = datetime.now(timezone.utc) + timedelta(days=ttl_days)
    payload = {
        "schema": CONTINUITY_RECORD_SCHEMA,
        "tenant_id": principal.tenant_id,
        "record_type": "exception",
        "memory_ref": memory_ref,
        "purpose": _purpose_parts(purpose_ref),
        "scope": {"repository_ref": scope_ref},
        "evidence_refs": [
            *evidence_refs,
            f"ast-subtree-sha256:{anchor['ast_subtree_hash']}",
            f"rule:{rule_id}"[:320],
        ],
        "summary": f"{reason_class}: {rule_id}"[:280],
        "expires_at": expires.isoformat().replace("+00:00", "Z"),
    }
    idem = _sha([memory_ref, purpose_ref, expires.date().isoformat(), renewal])[:64]
    record = store.record(principal, payload, idempotency_key=idem)
    return {
        "schema": PRECISION_SCHEMA,
        "record": record,
        "anchor": anchor,
        "effective": False,
        "requires": "independent continuity promotion",
    }


def _promoted_refs(db_path, principal, scope_ref) -> dict[str, str]:
    purposes = [
        purpose_ref
        for purpose_ref in sorted(set(PRECISION_PURPOSES.values()))
        if "*" in principal.purposes or purpose_ref in principal.purposes
    ]
    if not purposes:
        raise ContinuityError(
            "E_PURPOSE_DENIED",
            "principal has no authorized precision-memory purpose",
        )
    refs: dict[str, str] = {}
    for purpose_ref in purposes:
        recalled = recall_continuity_metadata_read_only(
            db_path,
            principal,
            principal.tenant_id,
            purpose_ref=purpose_ref,
            scope_ref=scope_ref,
        )
        for record in recalled["records"]:
            refs[record["memory_ref_sha256"]] = record["record_id"]
    return refs


def apply_precision_memory(
    root: Path | str,
    findings: Iterable[dict[str, Any]],
    *,
    db_path: Path | str,
    principal: ContinuityPrincipal,
    scope_ref: str,
) -> dict[str, Any]:
    """Suppress only findings whose current AST matches a promoted current waiver."""
    workspace = Path(root).resolve()
    rows = list(findings)
    try:
        promoted = _promoted_refs(Path(db_path), principal, scope_ref)
    except ContinuityError as exc:
        return {
            "schema": PRECISION_SCHEMA,
            "status": "LEDGER_UNAVAILABLE",
            "error": exc.code,
            "kept": rows,
            "suppressed": [],
            "unbound": [],
        }
    kept, suppressed, unbound = [], [], []
    for row in rows:
        match = _waiver_match(workspace, row, promoted)
        if match is None:
            kept.append(row)
            unbound.append(_location(row))
        elif match:
            suppressed.append({**_location(row), **match})
        else:
            kept.append(row)
    return {
        "schema": PRECISION_SCHEMA,
        "status": "APPLIED",
        "kept": kept,
        "suppressed": suppressed,
        "unbound": unbound,
    }


def _location(row):
    return {"code": row.get("code"), "path": row.get("path"), "line": row.get("line")}


def _waiver_match(workspace, row, promoted):
    """Return a suppression proof, ``{}`` for no waiver, or ``None`` when unbindable."""
    path, line, code = row.get("path"), row.get("line"), row.get("code")
    norm_path = _normalize_rel_path(path)
    if norm_path is None or not _is_int(line) or not isinstance(code, str) or not code:
        return None
    source = _read_source(workspace, norm_path)
    anchor = finding_anchor(source, line) if source is not None else None
    if anchor is None:
        return None
    memory_ref = waiver_memory_ref(
        code,
        norm_path,
        anchor["symbol"],
        anchor["ast_subtree_hash"],
        anchor["stmt_path"],
    )
    ref_sha = _continuity_sha({"memory_ref": memory_ref})
    if ref_sha not in promoted:
        return {}
    return {
        "record_id": promoted[ref_sha],
        "memory_ref_sha256": ref_sha,
        "ast_subtree_hash": anchor["ast_subtree_hash"],
        "stmt_path": anchor["stmt_path"],
    }


# --------------------------------------------------------------------------
# Ground truth: blind packets, Cohen's kappa, paired cohorts
# --------------------------------------------------------------------------


def finding_item_id(row: dict[str, Any]) -> str:
    """Stable identity for a finding independent of model verdict fields."""
    return _sha([row.get("code"), row.get("path"), row.get("line"), row.get("column")])[
        :24
    ]


def blind_packet(findings: Sequence[dict[str, Any]], *, sample_size: int, seed: str):
    """Severity-stratified deterministic sample with every model verdict removed."""
    if not _is_int(sample_size) or sample_size < 1:
        raise PrecisionMemoryError("E_SAMPLE_INVALID", "sample_size must be positive")
    strata: dict[str, list[dict[str, Any]]] = {}
    for row in findings:
        strata.setdefault(str(row.get("severity", "UNKNOWN")), []).append(row)
    for rows in strata.values():
        rows.sort(key=lambda r: _sha([seed, finding_item_id(r)]))
    picked: list[dict[str, Any]] = []
    while len(picked) < sample_size and any(strata.values()):
        for severity in sorted(strata):
            if strata[severity] and len(picked) < sample_size:
                picked.append(strata[severity].pop(0))
    items = [
        {
            "item_id": finding_item_id(r),
            **{k: v for k, v in r.items() if k not in _MODEL_KEYS},
        }
        for r in picked
    ]
    return {
        "schema": "factory.blind-label-packet.v1",
        "seed": seed,
        "population": len(findings),
        "items": items,
        "packet_sha256": _sha(items),
    }


def cohens_kappa(rater_a: Sequence[str], rater_b: Sequence[str]) -> float:
    """Cohen's kappa for two raters over the same items."""
    if not rater_a or len(rater_a) != len(rater_b):
        raise PrecisionMemoryError(
            "E_LABELS_INVALID", "raters need equal, non-empty labels"
        )
    total = len(rater_a)
    observed = sum(a == b for a, b in zip(rater_a, rater_b)) / total
    count_a, count_b = Counter(rater_a), Counter(rater_b)
    expected = (
        sum(count_a[c] * count_b[c] for c in set(count_a) | set(count_b)) / total**2
    )
    if expected == 1.0:
        return 1.0
    return (observed - expected) / (1.0 - expected)


def score_labels(
    packet, labels_a: dict[str, str], labels_b: dict[str, str] | None = None
):
    """Per-severity precision from human TP/FP labels; incomplete labels stay INCOMPLETE."""
    items = packet["items"]
    ids = [item["item_id"] for item in items]
    if not ids:
        return {"status": "INCOMPLETE", "missing_labels": 0, "labelled": 0}
    missing = [i for i in ids if labels_a.get(i) not in {"TP", "FP"}]
    if labels_b is not None:
        missing += [i for i in ids if labels_b.get(i) not in {"TP", "FP"}]
    if missing:
        return {
            "status": "INCOMPLETE",
            "missing_labels": len(missing),
            "labelled": len(ids),
        }
    by_severity: dict[str, Counter] = {}
    for item in items:
        by_severity.setdefault(str(item.get("severity", "UNKNOWN")), Counter())[
            labels_a[item["item_id"]]
        ] += 1
    severities = {
        severity: {
            "tp": c["TP"],
            "fp": c["FP"],
            "precision": c["TP"] / (c["TP"] + c["FP"]),
        }
        for severity, c in sorted(by_severity.items())
    }
    total_tp = sum(s["tp"] for s in severities.values())
    result = {
        "status": "COMPLETE",
        "labelled": len(ids),
        "precision": total_tp / len(ids),
        "by_severity": severities,
        "packet_sha256": packet["packet_sha256"],
    }
    if labels_b is not None:
        result["cohens_kappa"] = cohens_kappa(
            [labels_a[i] for i in ids], [labels_b[i] for i in ids]
        )
    return result


_COHORT_FIELDS = ("ruleset", "cohort", "detector_version", "found", "denominator")


def paired_cohort_report(
    dev: dict[str, Any], heldout: dict[str, Any]
) -> dict[str, Any]:
    """Report dev and held-out results only as an explicitly paired line."""
    lines = []
    for label, row in (("dev", dev), ("held-out", heldout)):
        if any(row.get(key) in (None, "") for key in _COHORT_FIELDS):
            raise PrecisionMemoryError(
                "E_COHORT_INCOMPLETE", f"{label} needs {_COHORT_FIELDS}"
            )
        found, denominator = int(row["found"]), int(row["denominator"])
        if denominator < 1 or not 0 <= found <= denominator:
            raise PrecisionMemoryError(
                "E_COHORT_INVALID", f"{label} counts are inconsistent"
            )
        lines.append(
            f"{label}: {found}/{denominator} ({found / denominator:.1%}) "
            f"ruleset={row['ruleset']} cohort={row['cohort']} detector={row['detector_version']}"
        )
    if dev["detector_version"] != heldout["detector_version"]:
        raise PrecisionMemoryError(
            "E_COHORT_UNPAIRED", "dev and held-out detectors differ"
        )
    return {
        "schema": "factory.paired-cohort.v1",
        "lines": lines,
        "report_sha256": _sha(lines),
    }


def healthy_repo_fp_rates(false_positives: int, pull_requests: int, lines_of_code: int):
    """Clean-repository false-positive rates per PR and per thousand lines."""
    if false_positives < 0 or pull_requests < 1 or lines_of_code < 1:
        raise PrecisionMemoryError("E_RATE_INVALID", "counts must be positive")
    return {
        "fp_per_pr": false_positives / pull_requests,
        "fp_per_kloc": 1000.0 * false_positives / lines_of_code,
    }


# --------------------------------------------------------------------------
# WS4: micro-bundle, Z3 refutation, counterexample runner, calibration, routing
# --------------------------------------------------------------------------


def _signature(rel_path: str, node: ast.AST) -> str:
    keyword = "class" if isinstance(node, ast.ClassDef) else "def"
    args = "" if isinstance(node, ast.ClassDef) else ast.unparse(node.args)
    return f"{rel_path}:{node.lineno} {keyword} {node.name}({args})"


def _calls_name(node: ast.AST, name: str) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Call):
            func = item.func
            called = (
                func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            )
            if called == name:
                return True
    return False


def _framing_spans(tree, lines):
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, *_DEFS)) or not node.body:
            continue
        first = node.body[0]
        if not isinstance(first, ast.Expr) or not isinstance(first.value, ast.Constant):
            continue
        if not isinstance(first.value.value, str):
            continue
        # AST columns are UTF-8 byte offsets. Tokenizer columns count characters.
        end = first.end_lineno
        start_col = len(lines[first.lineno - 1].encode()[: first.col_offset].decode())
        end_col = len(lines[end - 1].encode()[: first.end_col_offset].decode())
        yield (first.lineno, start_col), (end, end_col)


def strip_framing_preserve_lines(source: str, *, tree=None) -> str:
    """Mask non-executable framing in a review copy, retaining original positions."""
    lines = split_source_lines(source)
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    spans = list(_framing_spans(tree or ast.parse(source), lines))
    spans.extend((t.start, t.end) for t in tokens if t.type == tokenize.COMMENT)
    for (start, left), (end, right) in spans:
        for i in range(start, end + 1):
            raw = lines[i - 1]
            lo = left if i == start else 0
            hi = right if i == end else len(raw.rstrip("\r"))
            lines[i - 1] = raw[:lo] + " " * (hi - lo) + raw[hi:]
    return "\n".join(lines)


_GUARDS = (
    "require_",
    "check_",
    "verify_",
    "validate_",
    "authorize",
    "ensure_",
    "assert_",
    "permission_",
    "login_required",
)
_ROUTES = {"get", "post", "put", "patch", "delete", "route", "api_route"}


def _guard_names(fn):
    names = set()
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, (ast.Name, ast.Attribute)):
            name = ast.unparse(target)
            if name.rsplit(".", 1)[-1].startswith(_GUARDS):
                names.add("@" + name)
    pending = list(fn.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (*_DEFS, ast.Lambda)):
            continue
        if isinstance(node, ast.Call) and isinstance(
            node.func, (ast.Name, ast.Attribute)
        ):
            name = ast.unparse(node.func)
            if name.rsplit(".", 1)[-1].startswith(_GUARDS):
                names.add(name + "()")
        pending.extend(ast.iter_child_nodes(node))
    return names


def _sibling_groups(tree):
    groups = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            yield [
                fn
                for fn in node.body
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not fn.name.startswith("_")
            ]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr in _ROUTES
                ):
                    groups.setdefault(ast.unparse(dec.func), []).append(node)
                    break
    yield from groups.values()


def detect_symmetry_gaps(source, rel_path, min_peers=3, quorum=0.75):
    """Suggest missing guards within one class or matching router and method."""
    if (
        not _is_int(min_peers)
        or min_peers < 3
        or type(quorum) not in (float, int)
        or not 0.75 <= quorum <= 1
    ):
        raise PrecisionMemoryError(
            "E_QUORUM_INVALID", "Need three peers and at least 75% agreement"
        )
    findings = []
    for group in _sibling_groups(ast.parse(source)):
        if len(group) < min_peers:
            continue
        guards = {fn: _guard_names(fn) for fn in group}
        counts = Counter(g for names in guards.values() for g in names)
        common = {g for g, n in counts.items() if n >= len(group) * quorum}
        for fn in group:
            for guard in sorted(common - guards[fn]):
                findings.append(
                    dict(
                        code="SIBLING_GUARD_GAP",
                        path=rel_path,
                        line=fn.lineno,
                        guard=guard,
                        matching=counts[guard],
                        total=len(group),
                        tier="NOTE",
                        severity="MEDIUM",
                    )
                )
    return findings


def _direct_callers(files: dict[str, str], target_name: str, target_path: str):
    for rel_path in sorted(files):
        if file_role(rel_path) in {"test", "fixture"}:
            continue
        try:
            split_source_lines(files[rel_path])
            tree = ast.parse(files[rel_path])
        except (SyntaxError, ValueError, HybridIndexError):
            continue
        for node, qualname in _walk_defs(tree.body, ""):
            leaf = qualname.split(".")[-1].split("#")[0]
            if isinstance(node, ast.ClassDef) or (
                leaf == target_name and rel_path == target_path
            ):
                continue
            if _calls_name(node, target_name):
                yield rel_path, node, tree


def _masked_lines(files, path, tree, cache):
    if path not in cache:
        cache[path] = split_source_lines(
            strip_framing_preserve_lines(files[path], tree=tree)
        )
    return cache[path]


def micro_bundle(
    files: dict[str, str],
    target_path: str,
    target_line: int,
    *,
    max_lines: int = MICRO_BUNDLE_MAX_LINES,
) -> dict[str, Any]:
    """Target definition plus depth-1 callers, hard-capped at ``max_lines``."""
    if not _is_int(max_lines) or not 1 <= max_lines <= MICRO_BUNDLE_MAX_LINES:
        raise PrecisionMemoryError("E_CAP_INVALID", "max_lines must be in [1, 180]")
    source = files.get(target_path)
    anchor = finding_anchor(source, target_line) if source is not None else None
    if anchor is None:
        return {"status": "TARGET_UNBOUND", "lines": [], "line_count": 0}
    start, end = anchor["span"]
    if end - start + 2 > max_lines:
        return {
            "status": "TARGET_EXCEEDS_BUDGET",
            "lines": [],
            "line_count": 0,
            "target": anchor,
        }
    lines = split_source_lines(strip_framing_preserve_lines(source))
    masked = {target_path: lines}
    bundle = [f"# target {target_path}:{start}-{end}", *lines[start - 1 : end]]
    tiers = {"full": [], "signature": []}
    target_leaf = anchor["symbol"].split(".")[-1].split("#")[0]
    for rel_path, node, tree in _direct_callers(files, target_leaf, target_path):
        if len(bundle) >= max_lines:
            break
        first = _span(node)[0]
        if len(bundle) + node.end_lineno - first + 2 <= max_lines:
            caller_lines = _masked_lines(files, rel_path, tree, masked)[
                first - 1 : node.end_lineno
            ]
            bundle += [f"# caller {rel_path}:{first}", *caller_lines]
            tiers["full"].append(f"{rel_path}:{node.name}")
        else:
            bundle.append("# " + _signature(rel_path, node))
            tiers["signature"].append(f"{rel_path}:{node.name}")
    return {
        "status": "BOUNDED",
        "lines": bundle,
        "line_count": len(bundle),
        "target": anchor,
        "callers": tiers,
        "max_lines": max_lines,
    }


class _Unsupported(Exception):
    """Expression outside the decidable integer subset."""


def _z3_expr(node, z3, names):
    if isinstance(node, ast.BoolOp):
        parts = [_z3_expr(v, z3, names) for v in node.values]
        return z3.And(*parts) if isinstance(node.op, ast.And) else z3.Or(*parts)
    if isinstance(node, ast.UnaryOp):
        operand = _z3_expr(node.operand, z3, names)
        if isinstance(node.op, ast.Not):
            return z3.Not(operand)
        if isinstance(node.op, ast.USub):
            return -operand
        raise _Unsupported(type(node.op).__name__)
    if isinstance(node, ast.Compare):
        return _z3_compare(node, z3, names)
    if isinstance(node, ast.BinOp):
        return _z3_binop(node, z3, names)
    if isinstance(node, ast.Name):
        return names.setdefault(node.id, z3.Int(node.id))
    if isinstance(node, ast.Constant) and type(node.value) in (int, bool):
        return (
            z3.BoolVal(node.value)
            if type(node.value) is bool
            else z3.IntVal(node.value)
        )
    raise _Unsupported(type(node).__name__)


_COMPARE = {
    ast.Lt: "__lt__",
    ast.LtE: "__le__",
    ast.Gt: "__gt__",
    ast.GtE: "__ge__",
    ast.Eq: "__eq__",
    ast.NotEq: "__ne__",
}
_BINOP = {ast.Add: "__add__", ast.Sub: "__sub__", ast.Mult: "__mul__"}


def _z3_compare(node, z3, names):
    terms, left = [], _z3_expr(node.left, z3, names)
    for op, comparator in zip(node.ops, node.comparators):
        method = _COMPARE.get(type(op))
        if method is None:
            raise _Unsupported(type(op).__name__)
        right = _z3_expr(comparator, z3, names)
        terms.append(getattr(left, method)(right))
        left = right
    return z3.And(*terms) if len(terms) > 1 else terms[0]


def _z3_binop(node, z3, names):
    method = _BINOP.get(type(node.op))
    if method is None:
        raise _Unsupported(type(node.op).__name__)
    return getattr(_z3_expr(node.left, z3, names), method)(
        _z3_expr(node.right, z3, names)
    )


def z3_refute(guards: Sequence[str], sink_condition: str, *, timeout_ms: int = 2000):
    """Prove a sink unreachable under its guards (UNSAT) or keep it (SAT/UNKNOWN)."""
    try:
        import z3
    except ImportError:
        return {"verdict": "UNKNOWN", "reason": "z3 unavailable"}
    names: dict[str, Any] = {}
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    try:
        for index, guard in enumerate(guards):
            solver.assert_and_track(
                _z3_expr(ast.parse(guard, mode="eval").body, z3, names),
                f"guard_{index}",
            )
        solver.assert_and_track(
            _z3_expr(ast.parse(sink_condition, mode="eval").body, z3, names), "sink"
        )
    except (SyntaxError, ValueError, _Unsupported, z3.Z3Exception) as exc:
        return {"verdict": "UNKNOWN", "reason": f"unsupported expression: {exc}"}
    outcome = solver.check()
    if outcome == z3.unsat:
        core = sorted(str(item) for item in solver.unsat_core())
        verdict = "UNSAT" if "sink" in core else "UNSAT_VACUOUS"
        return {"verdict": verdict, "core": core}
    if outcome == z3.sat:
        model = solver.model()
        return {
            "verdict": "SAT",
            "witness": {str(d): str(model[d]) for d in model.decls()},
        }
    return {"verdict": "UNKNOWN", "reason": "solver timeout"}


_REPRO_WRAPPER = """
import socket as _fs, sys as _sys
def _denied(*_a, **_k):
    raise OSError('network disabled by counterexample runner')
for _n in ('socket', 'create_connection', 'create_server', 'fromfd',
           'getaddrinfo', 'gethostbyname', 'socketpair'):
    if hasattr(_fs, _n):
        setattr(_fs, _n, _denied)
_sys.modules['_socket'] = _fs
_src = open(_sys.argv[1], 'r', encoding='utf-8').read()
exec(compile(_src, '<repro>', 'exec'), {'__name__': '__main__'})
"""


def _kill_process_tree(proc: subprocess.Popen[Any]) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=0.5,
                check=False,
            )
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        pass
    # Restricted Windows hosts can deny taskkill even for our own child.
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=1)


def _validate_repro(code, timeout_seconds):
    if not isinstance(code, str) or not code.strip() or len(code) > 64_000:
        raise PrecisionMemoryError("E_REPRO_INVALID", "repro code must be bounded text")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or not 0 < timeout_seconds <= 3.0
    ):
        raise PrecisionMemoryError(
            "E_TIMEOUT_INVALID", "timeout_seconds must be finite in (0, 3]"
        )


def run_counterexample(code: str, *, timeout_seconds: float = 3.0) -> dict[str, Any]:
    """Run a synthesized repro in an isolated interpreter with sockets disabled.

    Uses ``python -I``, an empty environment, a temp directory, a wall-clock
    timeout with process-tree cleanup, bounded output capture and socket-level
    network denial.  It is a bounded runner, not an OS security sandbox.
    """
    _validate_repro(code, timeout_seconds)
    env = {"PYTHONIOENCODING": "utf-8"}
    if os.name == "nt" and "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    with tempfile.TemporaryDirectory(prefix="factory-repro-") as workdir:
        repro_file = Path(workdir) / "repro.py"
        out_file = Path(workdir) / "stdout.log"
        repro_file.write_text(code, encoding="utf-8", newline="\n")
        kwargs: dict[str, Any] = {}
        if os.name != "nt":
            kwargs["start_new_session"] = True
        with out_file.open("wb") as sink:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-c", _REPRO_WRAPPER, str(repro_file)],
                cwd=workdir,
                env=env,
                stdout=sink,
                stderr=subprocess.DEVNULL,
                **kwargs,
            )
            try:
                returncode = proc.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc)
                return {"execution_verified": False, "status": "TIMEOUT"}
        with out_file.open("rb") as reader:
            output = reader.read(MAX_REPRO_OUTPUT_BYTES).decode("utf-8", "replace")
    confirmed = returncode == 0 and COUNTEREXAMPLE_MARKER in output
    return {
        "execution_verified": confirmed,
        "status": "CONFIRMED" if confirmed else "NOT_CONFIRMED",
        "returncode": returncode,
    }


def _calibration_groups(scores, labels):
    grouped: dict[float, list[float]] = {}
    for score, label in zip(scores, labels):
        if (
            isinstance(score, bool)
            or not isinstance(score, (int, float))
            or not math.isfinite(score)
            or label not in (0, 1)
            or isinstance(label, bool)
        ):
            raise PrecisionMemoryError(
                "E_CALIBRATION_INVALID", "scores must be finite and labels 0 or 1"
            )
        bucket = grouped.setdefault(float(score), [0.0, 0.0])
        bucket[0] += float(label)
        bucket[1] += 1.0
    return grouped


def isotonic_fit(
    scores: Sequence[float], labels: Sequence[int]
) -> list[tuple[float, float]]:
    """Pool-adjacent-violators fit; aggregates ties before merging."""
    if not scores or len(scores) != len(labels):
        raise PrecisionMemoryError(
            "E_CALIBRATION_INVALID", "need paired scores and 0/1 labels"
        )
    grouped = _calibration_groups(scores, labels)
    blocks: list[list[float]] = []
    for score in sorted(grouped):
        total, weight = grouped[score]
        blocks.append([score, total, weight])
        while (
            len(blocks) > 1
            and blocks[-2][1] / blocks[-2][2] > blocks[-1][1] / blocks[-1][2]
        ):
            upper, b_total, b_weight = blocks.pop()
            blocks[-1] = [upper, blocks[-1][1] + b_total, blocks[-1][2] + b_weight]
    return [(upper, total / weight) for upper, total, weight in blocks]


def isotonic_predict(model: Sequence[tuple[float, float]], score: float) -> float:
    """Monotone step prediction from an isotonic model."""
    if (
        not model
        or isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
    ):
        raise PrecisionMemoryError(
            "E_CALIBRATION_INVALID", "model must be non-empty and score finite"
        )
    for upper, probability in model:
        if score <= upper:
            return probability
    return model[-1][1]


def _probability(value):
    return type(value) in (float, int) and 0 <= value <= 1


def _human_cohort(rows, seen):
    """Accept only distinct blind-packet identities, including across splits."""
    if not isinstance(rows, list):
        raise ValueError("missing cohort")
    scores, labels = [], []
    for item in rows:
        if not isinstance(item, dict) or set(item) != {"item_id", "score", "label"}:
            raise ValueError("invalid calibration item")
        key, score, label = item["item_id"], item["score"], item["label"]
        if (
            not isinstance(key, str)
            or not re.fullmatch("[0-9a-f]{24}", key)
            or key in seen
            or not _probability(score)
            or label not in ("TP", "FP")
        ):
            raise ValueError("invalid or repeated calibration item")
        seen.add(key)
        scores.append(score)
        labels.append(int(label == "TP"))
    if set(labels) != {0, 1}:
        raise ValueError("each cohort requires both classes")
    return scores, labels


def _reviewed_calibration():
    """Operator pins exact calibration_v1.json bytes outside the finding report."""
    path = os.environ.get("FACTORY_CALIBRATION_FILE")
    pin = os.environ.get("FACTORY_CALIBRATION_SHA256")
    if not path and not pin:
        return None, {"status": "MISSING"}
    try:
        if not is_sha256_hex(pin) or not path or not Path(path).is_absolute():
            raise ValueError("missing external calibration pin or absolute path")
        data, digest = read_stable_json(Path(path))
        if (
            digest != pin
            or data.get("schema") != "factory.calibration.v1"
            or data.get("label_source") != "human"
            or data.get("reviewed") is not True
            or not all(
                isinstance(data.get(k), str) and data[k].strip()
                for k in ("reviewed_by", "detector_version")
            )
        ):
            raise ValueError("unreviewed or mismatched calibration")
        seen = set()
        fit = _human_cohort(data.get("fit"), seen)
        scores, labels = _human_cohort(data.get("validation"), seen)
        if len(seen) < 60:
            raise ValueError("insufficient human labels")
    except (OSError, ValueError):
        return None, {"status": "INVALID"}
    model = isotonic_fit(*fit)
    # Count all threshold crossings, even before dual agreement or the PR cap.
    hits = Counter(
        label
        for score, label in zip(scores, labels)
        if isotonic_predict(model, score) >= BLOCK_THRESHOLD
    )
    negatives = labels.count(0)
    accepted = negatives >= 20 and hits[1] > 0 and hits[0] * 20 <= negatives
    evidence = {
        "status": "PASS" if accepted else "REJECTED",
        "sha256": digest,
        "detector_version": data["detector_version"],
        "fit_count": len(fit[0]),
        "validation_count": len(labels),
        "validation_negatives": negatives,
        "false_positives": hits[0],
        "true_positives": hits[1],
        "empirical_fpr": hits[0] / negatives,
        "threshold": BLOCK_THRESHOLD,
    }
    return model if accepted else None, evidence


def _independent_manifest(report):
    """Validate the native source manifest without consulting its verdict."""
    from .primitive_observation_binding import _trusted_core_source_binding

    core = report if "findings" in report else report.get("static_security", {})
    if not isinstance(core, Mapping):
        return None
    sources = core.get("sources")
    digest = core.get("source_manifest_sha256")
    if not isinstance(sources, list) or not 1 <= len(sources) <= 1024:
        return None
    if not isinstance(digest, str) or not is_sha256_hex(digest):
        return None
    keys = ("sources", "oracle_context", "database_context")
    if any(key not in core for key in keys):
        return None
    manifest = {key: core[key] for key in keys}
    if core.get("provider_analysis_profile") is not None:
        manifest["provider_analysis_profile"] = core["provider_analysis_profile"]
    if _sha(manifest) != digest:
        return None
    bindings = {}
    for item in sources:
        binding = _trusted_core_source_binding(item)
        if binding is None or binding[0] in bindings:
            return None
        bindings[binding[0]] = item
    return digest, bindings


def _dynamic_call_at(tree, span):
    """Resolve the exact call from fresh syntax, rejecting ambiguous bindings."""
    from . import review_integrity as integrity

    matches = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset) == span
    ]
    if len(matches) != 1:
        return None
    call = matches[0]
    if not isinstance(call.func, ast.Name) or call.func.id not in {"eval", "exec"}:
        return None
    name = call.func.id
    if not call.args or not isinstance(
        call.args[0], (ast.Name, ast.Attribute, ast.Subscript)
    ):
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.arg == name:
            return None
        if (
            isinstance(
                node,
                (
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                    ast.ClassDef,
                    ast.ExceptHandler,
                    ast.MatchAs,
                    ast.MatchStar,
                ),
            )
            and node.name == name
        ):
            return None
        if (
            isinstance(node, ast.alias)
            and (node.asname or node.name.split(".")[0]) == name
        ):
            return None
        if isinstance(node, ast.MatchMapping) and node.rest == name:
            return None
    return name if integrity._fixed_program_builtin_identity(call, tree, name) else None


def _check_dynamic_execution(root, manifest, row, files, cache):
    from .protocol import source_matches

    path = row.get("path")
    if not isinstance(path, str) or _normalize_rel_path(path) != path:
        return {"reason": "invalid_path"}
    if manifest is None or path not in manifest[1]:
        return {"reason": "missing_or_invalid_manifest"}
    digest, bindings = manifest
    binding = bindings[path]
    span = tuple(row.get(k) for k in ("line", "column", "end_line", "end_column"))
    if not all(_is_int(v) for v in span):
        return {"reason": "missing_or_invalid_span"}
    source = _read_source(root, path)
    if source is None:
        return {"reason": "source_unavailable"}
    raw = source.encode("utf-8")
    actual = hashlib.sha256(raw).hexdigest()
    if not source_matches(binding, {"bytes": len(raw), "sha256": actual}):
        return {"reason": "source_mismatch"}
    if files is not None and files.get(path) != source:
        return {"reason": "capture_mismatch"}
    key = (path, digest, actual)
    if key not in cache:
        cache[key] = ast.parse(source, filename=path)
    name = _dynamic_call_at(cache[key], span)
    if name is None:
        return {"reason": "unsupported_or_ambiguous_call"}
    facts = row.get("facts")
    if not isinstance(facts, Mapping) or facts.get("call") != name:
        return {"reason": "call_mismatch"}
    return {
        "status": "CONFIRMED",
        "source_manifest_sha256": digest,
        "source_sha256": actual,
        "path": path,
        "span": list(span),
        "call": name,
    }


def verify_dynamic_execution(root, report, rows, files):
    """Record a bounded second observation. Never promote it into a waiver."""
    cache = {}
    manifest = None
    checked = 0
    for row in rows:
        row.pop("independent_detection", None)
        if row.get("code") != "SECURITY_DYNAMIC_EXECUTION" or not row.get(
            "static_severity_block"
        ):
            continue
        evidence = {
            "schema": "factory.independent-detection.v1",
            "status": "UNVERIFIED",
        }
        if checked >= BLOCK_CAP:
            evidence["reason"] = "verification_budget"
        else:
            try:
                if checked == 0:
                    manifest = _independent_manifest(report)
                evidence.update(
                    _check_dynamic_execution(
                        Path(root).resolve(), manifest, row, files, cache
                    )
                )
            except (
                OSError,
                ValueError,
                TypeError,
                SyntaxError,
                RecursionError,
                OverflowError,
            ):
                evidence["reason"] = "invalid_evidence"
            checked += 1
        evidence["evidence_sha256"] = _sha(evidence)
        row["independent_detection"] = evidence


def _tier(row: dict[str, Any], calibrated: bool) -> tuple[str, str]:
    if row.get("waived") or (row.get("z3") or {}).get("verdict") == "UNSAT":
        return "ABSTAIN", "refuted_or_waived"
    if row.get("independent_detection") and row.get("static_severity_block"):
        return "BLOCK", "static_severity"
    if not row.get("product_consumer") and file_role(row.get("path") or "") in {
        "test",
        "fixture",
    }:
        return "NOTE", "test_harness"
    raw_p = row.get("calibrated_p")
    probability = raw_p if _probability(raw_p) else 0.0
    if row.get("execution_verified") is True:
        return "BLOCK", "execution_verified"
    if row.get("static_severity_block") is True:
        return "BLOCK", "static_severity"
    if (
        calibrated
        and probability >= BLOCK_THRESHOLD
        and row.get("dual_blind_agreement") is True
    ):
        return "BLOCK", "calibrated_dual_agreement"
    if row.get("verifier_wants_dismiss") is True:
        return "NOTE", "E_UNWITNESSED_DISMISSAL"
    if probability >= NOTE_THRESHOLD:
        return "NOTE", "calibrated" if calibrated else "unverified_probability"
    return "ABSTAIN", "below_note_threshold"


def route_findings(rows: Sequence[dict[str, Any]], *, block_cap: int = BLOCK_CAP):
    """Three-tier routing with a hard per-PR BLOCK cap; overflow is kept as NOTE."""
    if not _is_int(block_cap) or not 1 <= block_cap <= BLOCK_CAP:
        raise PrecisionMemoryError("E_CAP_INVALID", "block_cap must be in [1, 3]")
    model, evidence = _reviewed_calibration()
    routed = []
    for source in rows:
        row = dict(source)
        row.pop("calibration", None)
        calibrated = (
            model is not None
            and row.get("detector_version") == evidence["detector_version"]
            and _probability(row.get("score"))
        )
        if calibrated:
            row["calibrated_p"] = isotonic_predict(model, row["score"])
        if row.get("dual_blind_agreement") is True:
            row["calibration"] = {**evidence, "applied": calibrated}
        row["tier"], row["tier_reason"] = _tier(row, calibrated)
        routed.append(row)
    blocks = sorted(
        (r for r in routed if r["tier"] == "BLOCK"),
        key=lambda r: (
            r["tier_reason"] != "execution_verified",
            r["tier_reason"] == "calibrated_dual_agreement",
            -r["calibrated_p"] if _probability(r.get("calibrated_p")) else 0.0,
        ),
    )
    for row in blocks[block_cap:]:
        row["tier"], row["block_cap_overflow"] = "NOTE", True
    counts = Counter(r["tier"] for r in routed)
    return {
        "schema": "factory.precision-routing.v1",
        "calibration": evidence,
        "findings": routed,
        "counts": {t: counts.get(t, 0) for t in ("BLOCK", "NOTE", "ABSTAIN")},
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def add_parser(sub: Any) -> None:
    """Register ``factory precision`` (dismiss, apply, index-sync, index-query)."""
    precision = sub.add_parser(
        "precision", help="AST-bound precision memory and local retrieval"
    )
    commands = precision.add_subparsers(required=True, dest="precision_cmd")
    dismiss = commands.add_parser("dismiss", help="record a draft AST-bound waiver")
    dismiss.add_argument("--rule", required=True)
    dismiss.add_argument("--path", required=True)
    dismiss.add_argument("--line", type=int, required=True)
    dismiss.add_argument("--reason", required=True, choices=sorted(PRECISION_PURPOSES))
    dismiss.add_argument("--ttl-days", type=int, default=90)
    dismiss.add_argument("--evidence", action="append", required=True)
    dismiss.add_argument("--renewal", default="")
    apply = commands.add_parser(
        "apply", help="filter a scan report through promoted waivers"
    )
    apply.add_argument("--report", required=True)
    for parser, role in ((dismiss, "writer"), (apply, "reader")):
        parser.add_argument("--db", required=True)
        parser.add_argument("--tenant", required=True)
        parser.add_argument("--subject", required=True)
        parser.add_argument("--roles", default=role)
        parser.add_argument("--scope", required=True)
    sync = commands.add_parser(
        "index-sync", help="sync the partitioned local hybrid index"
    )
    query = commands.add_parser("index-query", help="query the local hybrid index")
    query.add_argument("text")
    query.add_argument("--k", type=int, default=10)
    for parser in (sync, query):
        parser.add_argument("--tenant", required=True)
        parser.add_argument("--scope", required=True)
    gate = commands.add_parser("gate", help="evaluate drop-in agent stop-hook gate")
    gate.add_argument("--report", required=True)
    gate.add_argument(
        "--platform",
        default="generic",
        choices=("blitzy", "devin", "factory_ai", "generic", "mastra"),
    )
    gate.add_argument("--max-blocks", type=int, default=BLOCK_CAP)
    gate.add_argument(
        "--review-file",
        action="append",
        default=[],
        help="Include a workspace Python file for sibling review and local bundles (repeatable)",
    )
    sarif = commands.add_parser(
        "sarif", help="export scan report findings to SARIF 2.1.0"
    )
    sarif.add_argument("--report", required=True)
    bundle = commands.add_parser(
        "bundle-export", help="export signed redacted org waiver bundle"
    )
    bundle.add_argument("--db", required=True)
    bundle.add_argument("--tenant", required=True)
    bundle.add_argument("--subject", required=True)
    bundle.add_argument("--roles", default="reader")
    bundle.add_argument("--scope", required=True)
    for parser in (dismiss, apply, sync, query, gate, sarif, bundle):
        parser.add_argument("--root", default=".")


def _principal(args, purposes):
    roles = tuple(r.strip() for r in args.roles.split(",") if r.strip())
    return ContinuityPrincipal(args.subject, args.tenant, roles, tuple(purposes))


def _run_dismiss(args):
    store = ContinuityStore(Path(args.db))
    principal = _principal(args, [PRECISION_PURPOSES[args.reason]])
    return dismiss_finding(
        store,
        principal,
        root=args.root,
        scope_ref=args.scope,
        rule_id=args.rule,
        rel_path=args.path,
        line=args.line,
        reason_class=args.reason,
        evidence_refs=args.evidence,
        ttl_days=args.ttl_days,
        renewal=getattr(args, "renewal", ""),
    )


def _run_apply(args):
    from .protocol import _scan_findings

    report = json.loads(Path(args.report).read_bytes())
    principal = _principal(args, sorted(set(PRECISION_PURPOSES.values())))
    return apply_precision_memory(
        args.root,
        _scan_findings(report),
        db_path=args.db,
        principal=principal,
        scope_ref=args.scope,
    )


def _run_index(args):
    _numpy()
    index = HybridIndex(args.root, args.tenant, args.scope)
    if args.precision_cmd == "index-sync":
        return index.sync()
    return {
        "schema": "factory.hybrid-query.v1",
        "hits": index.query(args.text, k=args.k),
    }


def _review_sources(root, paths):
    files = {}
    for raw in paths:
        key = _normalize_rel_path(raw)
        if not key or not key.endswith(".py") or len(files) >= 32:
            raise PrecisionMemoryError(
                "E_REVIEW_PATH", "Expected up to 32 relative Python paths"
            )
        text = _read_source(Path(root).resolve(), key)
        if text is None:
            raise PrecisionMemoryError(
                "E_REVIEW_SOURCE", "Cannot read bounded workspace source"
            )
        files[key] = text
    return files


def run(args: Any, platform_handler=None) -> int:
    """Dispatch ``factory precision`` and print JSON; coded failures exit 2."""
    handlers = {
        "dismiss": _run_dismiss,
        "apply": _run_apply,
    }
    try:
        if args.precision_cmd in ("gate", "sarif", "bundle-export"):
            if platform_handler is None:
                raise PrecisionMemoryError(
                    "E_INPUT", "Use factory precision for platform commands"
                )
            payload = platform_handler(args)
        else:
            payload = handlers.get(args.precision_cmd, _run_index)(args)
    except CodedRuntimeError as exc:
        print(json.dumps({"error": exc.code, "message": exc.message}), file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": "E_INPUT", "message": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))
    return int(payload.get("exit_code", 0)) if args.precision_cmd == "gate" else 0


# --------------------------------------------------------------------------
# Partitioned Continuity SIMD Vector Store + d1_context_assembly Tuning
# --------------------------------------------------------------------------


def _continuity_vec_path(root: Path | str, tenant_id: str, scope_ref: str) -> Path:
    t_sha = hashlib.sha256(f"tenant:{tenant_id}".encode("utf-8")).hexdigest()[:24]
    s_sha = hashlib.sha256(f"scope:{scope_ref}".encode("utf-8")).hexdigest()[:24]
    return (
        Path(root).resolve()
        / ".factory"
        / "index"
        / t_sha
        / s_sha
        / "continuity_vecs.npz"
    )


def index_continuity_vector(
    root: Path | str,
    tenant_id: str,
    scope_ref: str,
    record_id: str,
    text: str,
) -> Path:
    """Store one Continuity record vector in the isolated partition index, never in continuity.sqlite3."""
    if not record_id.strip() or not text.strip():
        raise PrecisionMemoryError("E_VECTOR_INPUT", "record_id and text are required")
    path = _continuity_vec_path(root, tenant_id, scope_ref)
    path.parent.mkdir(parents=True, exist_ok=True)
    np = _numpy()
    vectors = {}
    if path.is_file():
        with np.load(path, allow_pickle=False) as loaded:
            vectors = {k: loaded[k] for k in loaded.files}
    vectors[record_id] = embed_text(text, dim=VECTOR_DIM)
    tmp = path.with_suffix(".tmp.npz")
    np.savez(tmp, **vectors)
    os.replace(tmp, path)
    return path


def search_continuity_vectors(
    root: Path | str,
    db_path: Path | str,
    principal: ContinuityPrincipal,
    *,
    purpose_ref: str,
    scope_ref: str,
    query_text: str,
    k: int = 10,
) -> list[dict[str, Any]]:
    """Exact SIMD dot-product strictly over the SQLite ACL-filtered Continuity allow-set."""
    recalled = recall_continuity_metadata_read_only(
        Path(db_path),
        principal,
        principal.tenant_id,
        purpose_ref=purpose_ref,
        scope_ref=scope_ref,
    )
    allowed = {r["record_id"]: r for r in recalled["records"]}
    vec_path = _continuity_vec_path(root, principal.tenant_id, scope_ref)
    if not allowed or not vec_path.is_file():
        return []
    qvec = embed_text(query_text, dim=VECTOR_DIM)
    hits: list[dict[str, Any]] = []
    np = _numpy()
    with np.load(vec_path, allow_pickle=False) as loaded:
        for rid, rec in allowed.items():
            if rid not in loaded.files:
                continue
            vec = loaded[rid]
            if vec.shape != (VECTOR_DIM,):
                continue
            score = float(np.dot(vec, qvec))
            if score > 0.0:
                hits.append(
                    {
                        "record_id": rid,
                        "memory_ref_sha256": rec["memory_ref_sha256"],
                        "purpose_ref": rec["purpose_ref"],
                        "score": round(score, 8),
                    }
                )
    hits.sort(key=lambda item: (-item["score"], item["record_id"]))
    return hits[: max(1, min(k, 100))]


def two_stage_rerank(
    candidates: Sequence[dict[str, Any]],
    query_text: str,
    *,
    rerank_top_k: int = 20,
    reranker: Callable[[str, Sequence[dict[str, Any]]], Sequence[float]] | None = None,
) -> list[dict[str, Any]]:
    """Stage-2a exact float32 rescore + Stage-2b optional cross-encoder rerank over top-k."""
    if not candidates:
        return []
    qvec = embed_text(query_text, dim=VECTOR_DIM)
    np = _numpy()
    rescored = []
    for item in candidates[:60]:
        text = str(item.get("symbol", "")) + " " + str(item.get("rel_path", ""))
        exact = float(np.dot(embed_text(text, dim=VECTOR_DIM), qvec))
        base = float(item.get("score") or 0.0)
        rescored.append({**item, "exact_score": round(0.5 * base + 0.5 * exact, 8)})
    rescored.sort(key=lambda x: (-x["exact_score"], str(x.get("chunk_id", ""))))
    top = rescored[: max(1, min(rerank_top_k, 60))]
    if reranker is None:
        return top
    scores = list(reranker(query_text, top))
    if len(scores) != len(top):
        raise PrecisionMemoryError("E_RERANK_INVALID", "reranker score count mismatch")
    ranked = [
        {**item, "rerank_score": round(float(s), 8)} for item, s in zip(top, scores)
    ]
    ranked.sort(key=lambda x: (-x["rerank_score"], str(x.get("chunk_id", ""))))
    return ranked


def d1_context_assembly_params(
    *,
    cast_char_budget: int = 4000,
    rrf_weights: tuple[float, float, float] = (0.55, 0.30, 0.15),
    rerank_top_k: int = 20,
    confidence_threshold: float = NOTE_THRESHOLD,
) -> dict[str, Any]:
    """Validated ``d1_context_assembly`` tuning parameters for ``factory learning experiment``."""
    if not _is_int(cast_char_budget) or not 500 <= cast_char_budget <= 16_000:
        raise PrecisionMemoryError(
            "E_D1_INVALID", "cast_char_budget must be 500..16000"
        )
    if (
        len(rrf_weights) != 3
        or any(w < 0 or not math.isfinite(w) for w in rrf_weights)
        or sum(rrf_weights) <= 0
    ):
        raise PrecisionMemoryError(
            "E_D1_INVALID", "rrf_weights must be 3 non-negative numbers"
        )
    if not _is_int(rerank_top_k) or not 1 <= rerank_top_k <= 60:
        raise PrecisionMemoryError("E_D1_INVALID", "rerank_top_k must be 1..60")
    if not (0.0 <= confidence_threshold <= 1.0):
        raise PrecisionMemoryError(
            "E_D1_INVALID", "confidence_threshold must be in [0, 1]"
        )
    return {
        "dimension": "d1_context_assembly",
        "cast_char_budget": cast_char_budget,
        "rrf_weights": list(rrf_weights),
        "rerank_top_k": rerank_top_k,
        "confidence_threshold": confidence_threshold,
    }


def d1_lexicographic_key(
    metrics: dict[str, float],
) -> tuple[float, float, float, float]:
    """Lexicographic objective: confirmed precision/recall first, then latency, then tokens."""
    return (
        float(metrics.get("confirmed_precision", 0.0)),
        float(metrics.get("confirmed_recall", 0.0)),
        -float(metrics.get("latency_ms", 0.0)),
        -float(metrics.get("tokens", 0.0)),
    )
