"""Consumer/provider compatibility evaluation for exercised interactions."""

from __future__ import annotations
import ast
import atexit
import hashlib
import json
import math
import multiprocessing
import os
import sqlite3
import stat
import unicodedata
from collections import namedtuple
from concurrent.futures import ProcessPoolExecutor, as_completed
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from time import monotonic, perf_counter


from typing import Any

from .runtime_audit_common import (
    exact_keys,
    guarded_lane_evaluator,
    lane_result,
    require_bool,
    require_digest,
    require_int,
    require_str,
    require_unique_strings,
)
from .runtime_audit_policy import validate_lane_policy

ENGINES = {"pact_verifier", "approved_schema_validator"}
LANE = "consumer_compatibility"


def _incomplete(finding: str, message: str, details: dict[str, Any] | None = None):
    """Build an incomplete result while keeping validation branches small."""
    options = {"details": details} if details is not None else {}
    return lane_result(LANE, "INCOMPLETE", finding, message, **options)


def _identity_matches(artifact: dict[str, Any], engine: str, version: str) -> bool:
    return (
        artifact["schema"] == "factory.runtime.compatibility.v1"
        and artifact["engine"] == engine
        and artifact["engine_version"] == version
        and engine in ENGINES
    )


def _context_matches(artifact: dict[str, Any], config: dict[str, Any]) -> bool:
    return all(
        artifact[key] == config[key]
        for key in ("provider_version", "provider_branch", "environment")
    )


def _collect_expected(required: Any):
    if not isinstance(required, list) or not 1 <= len(required) <= 256:
        return None, _incomplete(
            "COMPATIBILITY_CONTRACT_MISSING",
            "Signed consumer interactions are missing.",
        )
    expected: dict[str, dict[str, str]] = {}
    for item in required:
        if not isinstance(item, dict):
            return None, _incomplete(
                "COMPATIBILITY_CONTRACT_INVALID", "A signed interaction is malformed."
            )
        exact_keys(item, {"id", "consumer_id", "consumer_version", "expected_sha256"})
        item_id = require_str(item["id"], "config.interaction.id")
        if item_id in expected:
            return None, _incomplete(
                "COMPATIBILITY_DUPLICATE_INTERACTION", "Interaction IDs must be unique."
            )
        expected[item_id] = {
            key: require_str(
                item[key],
                f"config.interaction.{key}",
                minimum=64 if key == "expected_sha256" else 1,
                maximum=64 if key == "expected_sha256" else 256,
            )
            for key in ("consumer_id", "consumer_version", "expected_sha256")
        }
    return expected, None


def _collect_observed(observations: Any):
    if not isinstance(observations, list) or not 1 <= len(observations) <= 256:
        return None, _incomplete(
            "COMPATIBILITY_OBSERVATIONS_MISSING",
            "No exercised consumer interactions were supplied.",
        )
    observed: dict[str, dict[str, Any]] = {}
    for item in observations:
        if not isinstance(item, dict):
            return None, _incomplete(
                "COMPATIBILITY_OBSERVATION_INVALID",
                "An interaction observation is malformed.",
            )
        exact_keys(
            item,
            {
                "id",
                "consumer_id",
                "consumer_version",
                "actual_sha256",
                "provider_state_prepared",
                "request_exercised",
                "mismatch_count",
                "pending",
            },
        )
        item_id = require_str(item["id"], "interaction.id")
        if item_id in observed:
            return None, _incomplete(
                "COMPATIBILITY_DUPLICATE_INTERACTION",
                "Observed interaction IDs must be unique.",
            )
        observed[item_id] = item
    return observed, None


def _interaction_failure(item_id: str, contract: dict[str, str], item: dict[str, Any]):
    actual = require_str(
        item["actual_sha256"], "interaction.actual_sha256", minimum=64, maximum=64
    )
    require_digest(actual, "actual_sha256")
    mismatch_count = require_int(
        item["mismatch_count"], "mismatch_count", minimum=0, maximum=1000000
    )
    require_bool(item["pending"], "pending")
    failed = (
        item["consumer_id"] != contract["consumer_id"]
        or item["consumer_version"] != contract["consumer_version"]
        or actual != contract["expected_sha256"]
        or item["provider_state_prepared"] is not True
        or item["request_exercised"] is not True
        or mismatch_count
        or item["pending"] is not False
    )
    if not failed:
        return None
    return {
        "id": item_id,
        "consumer_id": item.get("consumer_id"),
        "consumer_version": item.get("consumer_version"),
        "response_match": actual == contract["expected_sha256"],
        "provider_state_prepared": item.get("provider_state_prepared"),
        "request_exercised": item.get("request_exercised"),
        "mismatch_count": mismatch_count,
        "pending": item["pending"],
    }


def _compare_interactions(
    expected: dict[str, dict[str, str]], observed: dict[str, Any]
):
    missing = sorted(set(expected) - set(observed))
    if missing or set(observed) - set(expected):
        return None, _incomplete(
            "COMPATIBILITY_INTERACTION_MISSING",
            "A signed consumer expectation was not exercised.",
            {"missing": missing},
        )
    failures = []
    for item_id, contract in expected.items():
        failure = _interaction_failure(item_id, contract, observed[item_id])
        if failure:
            failures.append(failure)
    return failures, None


def _matrix_failure(matrix: Any, config: dict[str, Any]):
    if not isinstance(matrix, dict):
        return None, _incomplete(
            "COMPATIBILITY_MATRIX_MISSING",
            "A deployment compatibility decision was not recorded.",
        )
    exact_keys(matrix, {"checked", "compatible", "missing_pairs"})
    missing_pairs = require_unique_strings(
        matrix["missing_pairs"],
        "deployment_matrix.missing_pairs",
        minimum=0,
        maximum=256,
    )
    if config["deployment_matrix_required"] and matrix["checked"] is not True:
        return None, _incomplete(
            "COMPATIBILITY_MATRIX_MISSING",
            "The signed plan requires a can-I-deploy style matrix check.",
        )
    return matrix if matrix["compatible"] is not True or missing_pairs else None, None


@guarded_lane_evaluator(LANE)
def evaluate_compatibility(
    artifact: dict[str, Any],
    config: dict[str, Any],
    *,
    engine: str,
    engine_version: str,
) -> dict[str, Any]:
    """Evaluate signed consumer interactions and deployment compatibility."""
    validate_lane_policy(LANE, config)
    exact_keys(
        artifact,
        {
            "schema",
            "engine",
            "engine_version",
            "provider_version",
            "provider_branch",
            "environment",
            "interactions",
            "deployment_matrix",
        },
    )
    if not _identity_matches(artifact, engine, engine_version):
        return _incomplete(
            "COMPATIBILITY_IDENTITY_MISMATCH",
            "Compatibility evidence is not from the signed supported verifier.",
        )
    for key in ("provider_version", "provider_branch", "environment"):
        require_str(artifact[key], key)
    if not _context_matches(artifact, config):
        return _incomplete(
            "COMPATIBILITY_VERSION_MISMATCH",
            "Provider version, branch or environment differs from the signed contract.",
        )
    expected, issue = _collect_expected(config.get("interactions"))
    if issue:
        return issue
    observed, issue = _collect_observed(artifact["interactions"])
    if issue:
        return issue
    failures, issue = _compare_interactions(expected, observed)
    if issue:
        return issue
    matrix, issue = _matrix_failure(artifact["deployment_matrix"], config)
    if issue:
        return issue
    if matrix:
        failures.append({"deployment_matrix": matrix})
    if failures:
        return lane_result(
            LANE,
            "FAIL",
            "CONSUMER_CONTRACT_BROKEN",
            "The candidate broke or failed to exercise a signed consumer interaction.",
            details={"failures": failures},
        )
    return lane_result(
        LANE,
        "PASS",
        "CONSUMER_CONTRACTS_HELD",
        "All signed consumer interactions were exercised against the candidate provider.",
        details={
            "interactions": len(expected),
            "provider_version": artifact["provider_version"],
        },
    )


# SQLite preparation summaries are hints. Consumers must bind the source digest.
_PREP_TRIGGERS = {
    "builtins": tuple(b"builtins __builtins__ eval( exec( compile( __import__".split()),
    "sql_sink": (
        b".execute(",
        b".executemany(",
        b"text(",
        b"cursor",
        b"SELECT ",
        b"INSERT ",
        b"UPDATE ",
        b"DELETE ",
    ),
    "subprocess": (b"subprocess", b"os.system", b"os.popen", b"Popen("),
    "credential": (
        *b"secret token password api_key".split(),
        b"PRIVATE KEY",
        b"Bearer ",
    ),
    "dynamic_import": (b"import_module", b"__import__", b"spec_from_file_location"),
    "concurrency": tuple(
        b"asyncio threading ProcessPoolExecutor ThreadPoolExecutor Lock(".split()
    ),
}
_PREP_BIDI = frozenset("LRE RLE PDF LRO RLO LRI RLI FSI PDI".split())


def _prep_unicode_line(line):
    hits = []
    for col, ch in enumerate(line):
        if ch.isascii():
            continue
        category = unicodedata.category(ch)
        bidi = unicodedata.bidirectional(ch)
        if category == "Cf" or bidi in _PREP_BIDI:
            hits.append((col, f"U+{ord(ch):04X}", category, bidi))
    return tuple(hits)


_prep_cached_line = lru_cache(maxsize=8192)(_prep_unicode_line)


def _prep_unicode(raw):
    facts = dict(
        is_ascii=raw.isascii(), has_utf8_bom=False, non_ascii_lines=0, control_hits=[]
    )
    if facts["is_ascii"]:
        return facts
    facts["has_utf8_bom"] = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig", errors="replace")
    for number, line in enumerate(text.split("\n"), 1):
        if line.isascii():
            continue
        facts["non_ascii_lines"] += 1
        scan = _prep_cached_line if len(line) <= 256 else _prep_unicode_line
        facts["control_hits"].extend([number, *hit] for hit in scan(line))
    return facts


def _prep_relative_module(path, node):
    if not node.level:
        return node.module or ""
    parts = path.replace("\\", "/").split("/")[:-1]
    if node.level > len(parts) + 1:
        return ""
    prefix = parts[: len(parts) - node.level + 1]
    return ".".join(prefix + ([node.module] if node.module else []))


def _prep_import_from(path, node, modules, refs, stars):
    module = _prep_relative_module(path, node)
    if module:
        modules.add(module)
    for alias in node.names:
        if alias.name == "*":
            stars.add(module or ".")
        elif module:
            refs.add(f"{module}:{alias.name}")
        else:
            modules.add(alias.name)


def _prep_dynamic_call(call):
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id in ("__import__", "import_module")
    return isinstance(fn, ast.Attribute) and fn.attr in (
        "import_module",
        "spec_from_file_location",
    )


def _prep_imports(path, tree):
    modules, refs, stars = set(), set(), set()
    dynamic = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            _prep_import_from(path, node, modules, refs, stars)
        elif isinstance(node, ast.Call) and _prep_dynamic_call(node):
            dynamic = True
    return dict(
        imports=sorted(modules),
        from_refs=sorted(refs),
        star_imports=sorted(stars),
        has_dynamic_import=dynamic,
    )


def _prep_explicit_exports(value):
    if not isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        return None
    if not all(
        isinstance(item, ast.Constant) and isinstance(item.value, str)
        for item in value.elts
    ):
        return None
    return sorted({item.value for item in value.elts})


def _prep_exports(tree):
    definitions, assigned = set(), set()
    explicit = None
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            definitions.add(stmt.name)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            names = {target.id for target in targets if isinstance(target, ast.Name)}
            assigned.update(names)
            if "__all__" in names:
                explicit = _prep_explicit_exports(stmt.value)
    public = sorted(name for name in definitions | assigned if not name.startswith("_"))
    return dict(
        exports=public if explicit is None else explicit,
        defined_symbols=sorted(definitions),
        has_explicit_all=explicit is not None,
    )


def extract_file_prep_summary(rel_posix, raw_bytes, *, tree=None):
    """Collect non-authoritative syntax facts from bytes or their already parsed AST."""
    triggers = {
        sensor: any(token in raw_bytes for token in tokens)
        for sensor, tokens in _PREP_TRIGGERS.items()
    }
    facts = dict(
        line_count=raw_bytes.count(b"\n") + bool(raw_bytes),
        triggers=triggers,
        unicode=_prep_unicode(raw_bytes),
    )
    if tree is None:
        try:
            tree = ast.parse(raw_bytes, filename=rel_posix)
        except (SyntaxError, ValueError) as exc:
            return dict(
                facts,
                syntax_error=True,
                syntax_error_line=getattr(exc, "lineno", None),
                imports=[],
                from_refs=[],
                star_imports=[],
                has_dynamic_import=triggers["dynamic_import"],
                exports=[],
                defined_symbols=[],
                has_explicit_all=False,
            )
    if not isinstance(tree, ast.Module):
        raise TypeError("Expected an already parsed module")
    return dict(
        facts,
        syntax_error=False,
        syntax_error_line=None,
        **_prep_imports(rel_posix, tree),
        **_prep_exports(tree),
    )


_PREP_SCHEMA_VERSION = "cf.scan_prep.v1"
_PREP_TIMEOUT = 0.25


PreparedRecord = namedtuple(
    "PreparedRecord", "rel_posix mtime_ns size sha256 is_ascii summary"
)
PrepSyncStats = namedtuple(
    "PrepSyncStats", "db_path total_files stat_hits sha_hits rebuilt pruned elapsed_ms"
)


def _prep_relative(raw):
    if not isinstance(raw, str) or not raw or ":" in raw or "\0" in raw:
        raise ValueError("Invalid preparation source path")
    parts = raw.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("Expected a contained repository-relative source")
    return "/".join(parts)


def _prep_safe_path(path):
    path = Path(path).absolute()
    if ".." in path.parts or any(":" in part for part in path.parts[1:]):
        raise ValueError(
            "Preparation path may not traverse parents or alternate streams"
        )
    for part in reversed((path, *path.parents)):
        try:
            info = part.lstat()
        except FileNotFoundError:
            break
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Preparation paths cannot follow links")
    return path


def _prep_db_path(root, db_path):
    path = (
        Path(db_path)
        if db_path is not None
        else Path(".factory/cache/scan_prep.sqlite3")
    )
    path = _prep_safe_path(root / path)
    if not path.is_relative_to(root) or path == root:
        raise ValueError("Preparation database must stay inside the workspace")
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm", "-journal"):
        item = _prep_safe_path(str(path) + suffix)
        if item.exists() and (not item.is_file() or item.stat().st_nlink != 1):
            raise ValueError("Preparation database requires independent regular files")
    return path


def _prep_open(path):
    db = sqlite3.connect(str(path), timeout=_PREP_TIMEOUT, isolation_level=None)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute(
            "CREATE TABLE IF NOT EXISTS prep_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS file_prep("
            "rel_posix TEXT PRIMARY KEY,mtime_ns INTEGER,size INTEGER,sha256 TEXT,"
            "is_ascii INTEGER,summary_json TEXT,checksum TEXT)"
        )
        # All lookups use the unique path key. Reclaim the legacy duplicate index.
        db.execute("DROP INDEX IF EXISTS idx_file_prep_key")
        return db
    except BaseException:
        db.close()
        raise


def _prep_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _prep_checksum(row, engine):
    return hashlib.sha256(_prep_json([engine, *row]).encode()).hexdigest()


def _prep_record(row, engine):
    relative, stamp, size, digest, ascii_flag, body, checksum = row
    if checksum != _prep_checksum(row[:-1], engine):
        raise ValueError("Corrupt preparation row")
    if _prep_relative(relative) != relative or ascii_flag not in (0, 1):
        raise ValueError("Invalid preparation binding")
    summary = json.loads(body)
    if not isinstance(summary, dict) or _prep_json(summary) != body:
        raise ValueError("Invalid preparation summary")
    return PreparedRecord(relative, stamp, size, digest, bool(ascii_flag), summary)


def _prep_meta(db: sqlite3.Connection):
    meta = dict(db.execute("SELECT key,value FROM prep_meta"))
    meta["_data_version"] = db.execute("PRAGMA data_version").fetchone()[0]
    return meta


def _prep_selected_rows(db: sqlite3.Connection, paths):
    if paths is None:
        yield from db.execute(
            "SELECT rel_posix,mtime_ns,size,sha256,is_ascii,summary_json,checksum "
            "FROM file_prep"
        )
        return
    for start in range(0, len(paths), 500):
        batch = paths[start : start + 500]
        marks = ",".join("?" for _ in batch)
        yield from db.execute(
            "SELECT rel_posix,mtime_ns,size,sha256,is_ascii,summary_json,checksum "
            f"FROM file_prep WHERE rel_posix IN ({marks})",
            batch,
        )


def _prep_current(meta, engine):
    return (
        meta.get("schema_version") == _PREP_SCHEMA_VERSION
        and meta.get("engine_fingerprint") == engine
    )


def _prep_snapshot(db: sqlite3.Connection, engine, paths):
    db.execute("BEGIN")
    meta = _prep_meta(db)
    if not _prep_current(meta, engine):
        db.execute("COMMIT")
        return meta, {}
    rows = {}
    for row in _prep_selected_rows(db, paths):
        try:
            _prep_record(row, engine)
        except (TypeError, ValueError, OverflowError, RecursionError):
            rows[row[0]] = None  # Retain the key for pruning, never reuse the data.
            continue
        rows[row[0]] = row
    db.execute("COMMIT")
    return meta, rows


def _prep_stamp(path):
    try:
        info = _prep_safe_path(path).lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Preparation sources must be regular files")
    return info.st_mtime_ns, info.st_size, info.st_ino, info.st_ctime_ns


def _prep_extract(relative, raw, stamp, old, extract, engine):
    digest = hashlib.sha256(raw).hexdigest()
    if old and old[3] == digest:
        if old[1:3] == stamp[:2]:
            return "stat_hits", None
        row = (relative, *stamp[:2], *old[3:6])
        kind = "sha_hits"
    else:
        summary = _prep_json(dict(extract(relative, raw)))
        row = (relative, *stamp[:2], digest, int(raw.isascii()), summary)
        kind = "rebuilt"
    return kind, (*row, _prep_checksum(row, engine))


def _prep_source(path, relative, stamp, old, captured, extract, engine):
    if captured is None and old and old[1:3] == stamp[:2]:
        return "stat_hits", None
    raw = path.read_bytes() if captured is None else captured[relative]
    if type(raw) is not bytes or len(raw) != stamp[1]:
        raise ValueError("Preparation bytes do not match the source size")
    return _prep_extract(relative, raw, stamp, old, extract, engine)


def _prep_changes(root, paths, old, captured, extract, engine):
    counts = dict(stat_hits=0, sha_hits=0, rebuilt=0)
    stamps, updates = {}, []
    for relative in paths:
        path = root / relative
        stamp = _prep_stamp(path)
        stamps[relative] = stamp
        if stamp is None:
            if captured is not None:
                raise ValueError("Captured source is no longer present")
            continue
        kind, row = _prep_source(
            path, relative, stamp, old.get(relative), captured, extract, engine
        )
        counts[kind] += 1
        if row is not None:
            updates.append(row)
    if any(_prep_stamp(root / rel) != stamp for rel, stamp in stamps.items()):
        raise ValueError("Preparation sources changed during extraction")
    return counts, updates, {rel for rel, stamp in stamps.items() if stamp is not None}


def _prep_commit(db: sqlite3.Connection, meta, engine, updates, stale):
    db.execute("BEGIN IMMEDIATE")
    if _prep_meta(db) != meta:
        raise ValueError("Concurrent preparation changed the database")
    if (
        meta.get("schema_version") != _PREP_SCHEMA_VERSION
        or meta.get("engine_fingerprint") != engine
    ):
        db.execute("DELETE FROM file_prep")
    db.executemany("DELETE FROM file_prep WHERE rel_posix=?", [(rel,) for rel in stale])
    db.executemany(
        "INSERT OR REPLACE INTO file_prep("
        "rel_posix,mtime_ns,size,sha256,is_ascii,summary_json,checksum) VALUES(?,?,?,?,?,?,?)",
        updates,
    )
    metadata = [
        ("schema_version", _PREP_SCHEMA_VERSION),
        ("engine_fingerprint", engine),
        ("generation", os.urandom(16).hex()),
    ]
    db.executemany("INSERT OR REPLACE INTO prep_meta(key,value) VALUES(?,?)", metadata)
    db.execute("COMMIT")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def _prep_inputs(root, rel_paths, engine, captured):
    if not root.is_dir() or not isinstance(engine, str) or not engine:
        raise ValueError("Preparation requires a workspace and engine fingerprint")
    paths = list(dict.fromkeys(map(_prep_relative, rel_paths)))
    if captured is not None and not isinstance(captured, dict):
        raise TypeError("Captured sources must be a mapping of paths to bytes")
    return paths


def sync_scan_prep(
    repo_root,
    rel_paths,
    extract_fn,
    *,
    engine_fingerprint,
    db_path=None,
    prune_missing=False,
    captured=None,
):
    """Prepare generic summaries, always hashing supplied captured bytes."""

    started = perf_counter()
    root = _prep_safe_path(repo_root)
    paths = _prep_inputs(root, rel_paths, engine_fingerprint, captured)
    target = _prep_db_path(root, db_path)
    db = _prep_open(target)
    try:
        meta, old = _prep_snapshot(
            db, engine_fingerprint, None if prune_missing else paths
        )
        counts, updates, live = _prep_changes(
            root, paths, old, captured, extract_fn, engine_fingerprint
        )
        stale = old.keys() - live if prune_missing else set()
        if updates or stale or not _prep_current(meta, engine_fingerprint):
            _prep_commit(db, meta, engine_fingerprint, updates, stale)
        elif _prep_meta(db) != meta:
            raise ValueError("Concurrent preparation changed the database")
    finally:
        db.close()
    return PrepSyncStats(
        target,
        len(live),
        **counts,
        pruned=len(stale),
        elapsed_ms=round((perf_counter() - started) * 1000, 2),
    )


class ScanPrepReader:
    """Read current preparation rows without acquiring write authority."""

    def __init__(self, db_path):
        self._db_path = _prep_safe_path(db_path)
        for suffix in ("-wal", "-shm", "-journal"):
            _prep_safe_path(str(self._db_path) + suffix)
        self._conn = sqlite3.connect(
            self._db_path.as_uri() + "?mode=ro", uri=True, timeout=_PREP_TIMEOUT
        )
        self._closed = False
        try:
            self._conn.execute("PRAGMA query_only=ON")
            self._conn.execute("PRAGMA trusted_schema=OFF")
            self._conn.execute("PRAGMA mmap_size=268435456")
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        """Close the read-only preparation database and mark this reader closed."""
        self._conn.close()
        self._closed = True

    def get(self, rel_posix):
        """Fetch a validated preparation record or None if the path is absent."""
        return self.get_many([rel_posix]).get(_prep_relative(rel_posix))

    def get_many(self, rel_paths):
        """Read selected records and verify their engine in one transaction."""
        paths = list(dict.fromkeys(_prep_relative(raw) for raw in rel_paths))
        result = {}
        self._conn.execute("BEGIN")
        try:
            meta = _prep_meta(self._conn)
            self.engine = meta.get("engine_fingerprint")
            if meta.get("schema_version") != _PREP_SCHEMA_VERSION:
                raise ValueError("Unknown preparation schema")
            for row in _prep_selected_rows(self._conn, paths):
                record = _prep_record(row, meta["engine_fingerprint"])
                result[record.rel_posix] = record
        finally:
            self._conn.rollback()
        return result

    def load_all_summaries(self):
        """Load all validated file summaries keyed by repository-relative path."""
        paths = [
            row[0] for row in self._conn.execute("SELECT rel_posix FROM file_prep")
        ]
        return {name: rec.summary for name, rec in self.get_many(paths).items()}


_WORKER_READER = None


def _get_worker_reader(prep_db_path):
    global _WORKER_READER

    path = _prep_safe_path(prep_db_path)
    if (
        _WORKER_READER is None
        or _WORKER_READER._closed
        or _WORKER_READER._db_path != path
    ):
        if _WORKER_READER is not None:
            _WORKER_READER.close()
        _WORKER_READER = ScanPrepReader(path)
    return _WORKER_READER


def run_single_job_from_prep(*, rel_posix, record, reader, repo_root, opts):
    """Report prepared facts only. Full issue detection still requires the verified model."""
    raw = _prep_safe_path(Path(repo_root) / rel_posix).read_bytes()
    if hashlib.sha256(raw).hexdigest() != record.sha256:
        raise ValueError("Prepared source has changed")
    return {"file": rel_posix, "sha256": record.sha256, "summary": record.summary}


# ProcessPoolExecutor serializes these strings, never the source graph or syntax trees.
_WORKER_CALLABLES = {}


def _resolve_worker_callable(entry_spec):
    module, _, name = entry_spec.partition(":")
    if not module.startswith("factoryline.") or not name.isidentifier():
        raise ValueError("Invalid scan worker entry")
    if entry_spec not in _WORKER_CALLABLES:
        fn = getattr(import_module(module), name)
        if not callable(fn):
            raise TypeError("Expected a callable scan worker")
        _WORKER_CALLABLES[entry_spec] = fn
    return _WORKER_CALLABLES[entry_spec]


def _close_worker_reader():
    global _WORKER_READER
    if _WORKER_READER is not None:
        _WORKER_READER.close()
        _WORKER_READER = None


def _worker_warmup(entry_spec):
    _resolve_worker_callable(entry_spec)
    return os.getpid()


def _audit_file_worker(rel, db, root, entry, options):
    reader = _get_worker_reader(db)
    record = reader.get(rel)
    opts, engine, expected = json.loads(options)
    if record is None or record.sha256 != expected or reader.engine != engine:
        raise ValueError("Missing or stale preparation data")
    return _resolve_worker_callable(entry)(
        rel_posix=rel, record=record, reader=reader, repo_root=root, opts=opts
    )


def _dispatch_tasks(root, pending, stats, entry, engine, opts):
    with ScanPrepReader(stats.db_path) as reader:
        records = reader.get_many(pending)
        if records.keys() != set(pending) or reader.engine != engine:
            raise ValueError("Preparation does not cover pending files")
    for rel in sorted(pending, key=lambda p: -records[p].size):
        options = _prep_json([opts, engine, records[rel].sha256])
        yield rel, str(stats.db_path), str(root), entry, options


def _dispatch_ready(pool, workers, tasks, deadline):
    todo = iter(tasks)
    active = {}
    try:
        while monotonic() < deadline:
            while (
                monotonic() < deadline
                and len(active) < workers
                and (task := next(todo, None))
            ):
                active[pool.submit(_audit_file_worker, *task)] = task[0]
            if not active:
                return
            ready = as_completed(active, timeout=max(0, deadline - monotonic()))
            try:
                future = next(ready)
            except TimeoutError:
                return
            yield active.pop(future), future.result()
    finally:
        for pending in active:
            pending.cancel()


def _dispatch_serial(tasks, deadline):
    for task in tasks:
        if monotonic() >= deadline:
            break
        yield task[0], _audit_file_worker(*task)


def _wait_for_imports(futures, deadline):
    for future in futures:
        if monotonic() >= deadline:
            return False
        try:
            future.result(timeout=max(0, deadline - monotonic()))
        except TimeoutError:
            if future.done():
                future.result()
            else:
                return False
    return True


atexit.register(_close_worker_reader)
DispatchResult = namedtuple(
    "DispatchResult",
    "completed remaining timed_out used_pool prep_ms dispatch_wait_ms cleanup_confirmed",
)


def _dispatch_plan(start, paths, seconds, limit):
    if not math.isfinite(seconds) or seconds < 0 or limit < 1:
        raise ValueError("Invalid worker limits")
    pending = dict.fromkeys(map(_prep_relative, paths))
    return start + seconds, pending, min(4, limit, os.cpu_count() or 1, len(pending))


def _warm_imports(pool, entry, count):
    if pool is None:
        return []
    return [pool.submit(_worker_warmup, entry) for _ in range(count)]


def _dispatch_stream(pool, workers, tasks, deadline):
    if pool is None:
        return _dispatch_serial(tasks, deadline)
    return _dispatch_ready(pool, workers, tasks, deadline)


def dispatch_zero_pickle_scan(
    *,
    repo_root,
    pending_paths,
    prep_paths,
    extract_fn,
    engine_fingerprint,
    entry_spec,
    checkpoint_fn,
    time_budget_s=90.0,
    scan_opts=None,
    db_path=None,
    prune_missing=False,
    max_workers=4,
    min_parallel_budget_s=20.0,
    prepared=None,
):
    """Run trusted summary consumers. The deadline stops admission, then drains running tasks."""

    start = monotonic()
    deadline, pending, workers = _dispatch_plan(
        start, pending_paths, time_budget_s, max_workers
    )
    if not pending or not time_budget_s:
        return DispatchResult([], list(pending), bool(pending), False, 0, 0, True)
    root = _prep_safe_path(repo_root)
    parallel = len(pending) >= 4 and time_budget_s >= min_parallel_budget_s
    pool = (
        ProcessPoolExecutor(
            max_workers=workers, mp_context=multiprocessing.get_context("spawn")
        )
        if parallel
        else None
    )
    done = []
    try:
        warm = _warm_imports(pool, entry_spec, workers)
        stats = prepared or sync_scan_prep(
            root,
            prep_paths,
            extract_fn,
            engine_fingerprint=engine_fingerprint,
            db_path=db_path,
            prune_missing=prune_missing,
        )
        wait_start = monotonic()
        ready = _wait_for_imports(warm, deadline)
        waited = round((monotonic() - wait_start) * 1000, 2)
        tasks = _dispatch_tasks(
            root, pending, stats, entry_spec, engine_fingerprint, scan_opts or {}
        )
        if ready:
            stream = _dispatch_stream(pool, workers, tasks, deadline)
            for rel, row in stream:
                checkpoint_fn(row)
                done.append(row)
                del pending[rel]
    finally:
        if pool:
            pool.shutdown(wait=True, cancel_futures=True)
        else:
            _close_worker_reader()
    return DispatchResult(
        done, list(pending), bool(pending), parallel, stats.elapsed_ms, waited, True
    )
