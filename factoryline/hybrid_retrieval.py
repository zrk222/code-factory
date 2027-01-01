"""Offline, tenant-partitioned hybrid code retrieval with tombstone-safe deltas.

Plane 1 is fully local and deterministic:

* line-exact chunking with the stdlib ``ast`` (lines are split on ``"\\n"``
  only, decorators stay attached to their definition, and every chunk set
  round-trips verbatim to the original source);
* SQLite FTS5 with two tables: ``fts_identifiers`` (``unicode61`` over
  pre-split camelCase/snake_case/dotted identifiers, BM25 column weights
  3.0/1.5/1.0) and ``fts_trigram`` (substrings such as error codes);
* exact numpy dot-product over deterministic feature-hashed vectors;
* damped reciprocal-rank fusion with ``k = 60``.

Each ``(tenant, scope)`` pair is a physically separate SQLite file under
``.factory/index/<tenant_sha>/<scope_sha>/meta.sqlite3``.  The index never
reads or writes the governed continuity ledger, and query results expose only
identifiers, spans and hashes, never chunk text.
"""

from __future__ import annotations

import ast
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import math
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import threading
import time
from typing import TYPE_CHECKING, Iterable, Iterator

if TYPE_CHECKING:
    import numpy as np

from . import CodedRuntimeError, fast_ast_nodes

INDEX_SCHEMA = "factory.hybrid-index.v1"
RRF_K = 60
RRF_WEIGHTS = (0.55, 0.30, 0.15)
VECTOR_DIM = 512
MAX_CHUNK_CHARS = 4000
MAX_FILE_BYTES = 1_000_000
MAX_FTS_TERMS = 64
CANDIDATE_DEPTH = 60
_IGNORED_DIRS = frozenset(
    {".git", ".factory", ".venv", "venv", "__pycache__", "node_modules"}
)
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PARTS = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|[A-Z]+|\d+")
_LONE_CR = re.compile(r"\r(?!\n)")
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


class HybridIndexError(CodedRuntimeError):
    """Fail-closed retrieval error with a stable machine-readable code."""


@dataclass(frozen=True)
class Chunk:
    """One verbatim, line-exact source span with content and AST identities."""

    rel_path: str
    symbol: str
    start_line: int
    end_line: int
    text: str
    chunk_hash: str
    ast_subtree_hash: str


def _sha(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def split_source_lines(source: str) -> list[str]:
    """Split on ``\\n`` only, matching the line numbers that ``ast`` reports.

    ``str.splitlines`` also splits on form feeds and Unicode separators, which
    shifts line numbers.  A lone carriage return is a line break for the Python
    tokenizer but not for this splitter, so it is rejected instead of guessed.
    """
    if _LONE_CR.search(source):
        raise HybridIndexError(
            "E_LONE_CARRIAGE_RETURN",
            "source uses a bare carriage-return line break; line numbers are ambiguous",
        )
    return source.split("\n")


def ast_subtree_hash(node: ast.AST) -> str:
    """Hash an AST subtree independent of whitespace, comments and positions."""
    return _sha(ast.dump(node, annotate_fields=True, include_attributes=False))


def _normalized_hash(text: str) -> str:
    lines = (line.rstrip() for line in text.split("\n"))
    return _sha("\n".join(line for line in lines if line))


def _def_start(node: ast.AST) -> int:
    return min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", ()))])


def _non_whitespace(lines: list[str], start: int, end: int) -> int:
    return sum(len("".join(line.split())) for line in lines[start - 1 : end])


def _make_chunk(rel_path, lines, start, end, symbol, node) -> Chunk:
    text = "\n".join(lines[start - 1 : end])
    subtree = (
        ast_subtree_hash(node) if node is not None else "text:" + _normalized_hash(text)
    )
    return Chunk(rel_path, symbol, start, end, text, _normalized_hash(text), subtree)


def _span_chunks(rel_path, lines, body, first, last, owner, max_chars):
    """Cover lines ``first..last`` with definition chunks and gap chunks."""
    chunks, cursor = [], first
    gap_symbol = owner or "<module>"
    for node in body:
        if not isinstance(node, _DEFS):
            continue
        start, end = _def_start(node), node.end_lineno
        if start > cursor:
            chunks.append(
                _make_chunk(rel_path, lines, cursor, start - 1, gap_symbol, None)
            )
        symbol = f"{owner}.{node.name}" if owner else node.name
        chunks.extend(_definition_chunks(rel_path, lines, node, symbol, max_chars))
        cursor = end + 1
    if cursor <= last:
        chunks.append(_make_chunk(rel_path, lines, cursor, last, gap_symbol, None))
    return chunks


def _definition_chunks(rel_path, lines, node, symbol, max_chars):
    start, end = _def_start(node), node.end_lineno
    nested = [item for item in node.body if isinstance(item, _DEFS)]
    if (
        not isinstance(node, ast.ClassDef)
        or not nested
        or _non_whitespace(lines, start, end) <= max_chars
    ):
        return [_make_chunk(rel_path, lines, start, end, symbol, node)]
    return _span_chunks(rel_path, lines, node.body, start, end, symbol, max_chars)


def chunk_python(
    rel_path: str, source: str, *, max_chars: int = MAX_CHUNK_CHARS
) -> list[Chunk]:
    """Chunk Python source into contiguous spans that round-trip verbatim."""
    lines = split_source_lines(source)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        raise HybridIndexError("E_PARSE", f"{rel_path} cannot be parsed") from exc
    chunks = _span_chunks(rel_path, lines, tree.body, 1, len(lines), "", max_chars)
    if "\n".join(chunk.text for chunk in chunks) != source:
        raise HybridIndexError(
            "E_ROUND_TRIP", f"{rel_path} chunks do not reproduce the source verbatim"
        )
    return chunks


def chunk_text(rel_path: str, source: str, *, window: int = 60) -> list[Chunk]:
    """Chunk non-Python text into fixed line windows that round-trip verbatim."""
    lines = split_source_lines(source)
    return [
        _make_chunk(
            rel_path,
            lines,
            start,
            min(start + window - 1, len(lines)),
            "<text>",
            None,
        )
        for start in range(1, len(lines) + 1, window)
    ]


_SAFE_BODY_LIT_RE = re.compile(
    rb"(?i)(?:select|insert|update|delete|create|alter|drop|table|pragma|sqlite|postgres|http://|https://|secret|token|password|api[_-]?key|begin\s+private|\{|\})"
)


def _print_literal(stmt):
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return None
    call = stmt.value
    if not (
        isinstance(call.func, ast.Name)
        and call.func.id == "print"
        and not call.keywords
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Constant)
        and type(call.args[0].value) is str
    ):
        return None
    return call.args[0]


def _safe_print_arg(stmt, lines):
    arg = _print_literal(stmt)
    if arg is None:
        return None
    if arg.lineno != arg.end_lineno:
        return None
    seg = lines[arg.lineno - 1][arg.col_offset : arg.end_col_offset]
    val_bytes = arg.value.encode("utf-8", "replace")
    return (
        None
        if _SAFE_BODY_LIT_RE.search(seg) or _SAFE_BODY_LIT_RE.search(val_bytes)
        else (arg.lineno, arg.col_offset, arg.end_col_offset, b'""')
    )


def _fn_body_stmts(fn):
    stack = list(fn.body)
    skip = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, skip):
            continue
        yield stmt
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list):
                stack.extend(sub)
        for handler in getattr(stmt, "handlers", ()) or ():
            stack.extend(handler.body)


def _body_literal_spans(tree, data):
    """Locate integer returns and screened print literals in undecorated functions."""
    if (
        b"coding:" in data
        or b"coding=" in data
        or b"\r" in data.replace(b"\r\n", b"")
        or data.startswith(b"\xef\xbb\xbf")
    ):
        return []
    lines, spans = data.split(b"\n"), []
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            continue
        for stmt in _fn_body_stmts(fn):
            if isinstance(stmt, ast.Return) and stmt in fn.body:
                vals = (
                    ast.iter_child_nodes(stmt.value)
                    if isinstance(stmt.value, ast.BinOp)
                    else (stmt.value,)
                )
                for node in vals:
                    if isinstance(node, ast.Constant) and type(node.value) is int:
                        spans.append(
                            (node.lineno, node.col_offset, node.end_col_offset, b"?")
                        )
            elif hit := _safe_print_arg(stmt, lines):
                spans.append(hit)
    return spans


def _node_shadows_print(node):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == "print"
    if isinstance(node, ast.arg):
        return node.arg == "print"
    if isinstance(node, ast.Name):
        return (
            node.id == "print" and isinstance(node.ctx, (ast.Store, ast.Del))
        ) or node.id in {"builtins", "__builtins__"}
    if isinstance(node, ast.Attribute):
        return node.attr == "print" and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        if (getattr(node, "module", None) or "").partition(".")[0] == "builtins":
            return True
        return any(
            (a.asname or a.name.partition(".")[0]) in {"print", "builtins", "*"}
            or a.name.partition(".")[0] == "builtins"
            for a in node.names
        )
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name == "print"
    return isinstance(node, ast.MatchMapping) and node.rest == "print"


def _print_is_shadowed(tree):
    return any(_node_shadows_print(node) for node in fast_ast_nodes(tree))


def _repo_mutates_print_builtin(snapshots):
    for tree in snapshots.values():
        if not isinstance(tree, ast.Module):
            continue
        for node in fast_ast_nodes(tree):
            if isinstance(node, ast.Attribute) and node.attr == "print":
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    return True
            elif isinstance(node, ast.Name) and node.id in {"builtins", "__builtins__"}:
                return True
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                if (getattr(node, "module", None) or "").partition(".")[
                    0
                ] == "builtins" or any(
                    a.name.partition(".")[0] == "builtins" for a in node.names
                ):
                    return True
    return False


def _mask_spans(data, spans):
    lines = data.split(b"\n")
    changed = False
    for line, start, end, repl in sorted(spans, reverse=True):
        raw = lines[line - 1]
        if repl == b"?" and not raw[start:end].isdigit():
            continue
        lines[line - 1] = raw[:start] + repl + raw[end:]
        changed = True
    return hashlib.sha256(b"\n".join(lines)).hexdigest() if changed else None


def _tree_has_safe_edit_candidate(tree):
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list:
            continue
        for stmt in _fn_body_stmts(fn):
            if isinstance(stmt, ast.Return) and stmt in fn.body:
                return True
            if _print_literal(stmt) is not None:
                return True
    return False


def identifier_tokens(text: str) -> list[str]:
    """Return lowercase identifiers plus their camelCase/snake_case parts."""
    tokens: list[str] = []
    for ident in _IDENT.findall(text):
        tokens.append(ident.lower())
        parts = [p.lower() for p in _PARTS.findall(ident)]
        if len(parts) > 1:
            tokens.extend(parts)
    return tokens


def _path_tokens(rel_path: str) -> str:
    return " ".join(identifier_tokens(re.sub(r"[/\\.\-]", " ", rel_path)))


def _numpy():
    try:
        import numpy
    except ImportError as exc:
        raise HybridIndexError(
            "E_VECTOR_DEPENDENCY",
            'Install vector support with pip install "factoryline-code-factory[precision]"',
        ) from exc
    return numpy


def embed_text(text: str, dim: int = VECTOR_DIM) -> np.ndarray:
    """Deterministic signed feature-hashing embedding (identifiers + trigrams)."""
    np = _numpy()
    vector = np.zeros(dim, dtype=np.float32)
    for token in identifier_tokens(text):
        _hash_into(vector, token, 1.0)
        for i in range(max(0, len(token) - 2)):
            _hash_into(vector, "#" + token[i : i + 3], 0.5)
    norm = float(np.linalg.norm(vector))
    return vector / norm if norm else vector


def _hash_into(vector: np.ndarray, feature: str, weight: float) -> None:
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    value = int.from_bytes(digest, "little")
    vector[value % vector.shape[0]] += weight if value >> 63 else -weight


def context_header(scope_ref, chunk, imports=(), precision_refs=()) -> str:
    """Deterministic, offline contextual header prepended to each chunk."""
    head = (
        f"[repo:{scope_ref} | path:{chunk.rel_path} | symbol:{chunk.symbol} | "
        f"imports:{','.join(sorted(imports)[:12])}]"
    )
    return f"{head}\n[precision_memory:{','.join(sorted(precision_refs))}]"


def _top_imports(source: str) -> list[str]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    names = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return sorted(names)


def chunk_file(rel_path: str, data: bytes) -> list[Chunk]:
    """Decode and chunk one indexable file, failing closed on bad input."""
    if len(data) > MAX_FILE_BYTES:
        raise HybridIndexError(
            "E_FILE_TOO_LARGE", f"{rel_path} exceeds {MAX_FILE_BYTES} bytes"
        )
    try:
        source = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HybridIndexError("E_NOT_UTF8", f"{rel_path} is not UTF-8") from exc
    if rel_path.endswith(".py"):
        return chunk_python(rel_path, source)
    return chunk_text(rel_path, source)


def _git(root: Path, *args: str, data: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            input=data,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HybridIndexError(
            "E_GIT_UNAVAILABLE", "git could not be executed"
        ) from exc
    if result.returncode != 0:
        raise HybridIndexError("E_GIT_FAILED", f"git {args[0]} failed")
    return result.stdout


def _is_git_repo(root: Path) -> bool:
    try:
        out = _git(root, "rev-parse", "--is-inside-work-tree")
    except HybridIndexError:
        return False
    return out.strip() == b"true"


def parse_porcelain_z(raw: bytes) -> set[str]:
    """Parse ``git status --porcelain=v1 -z`` into dirty, deleted and renamed paths."""
    fields = raw.decode("utf-8", errors="surrogateescape").split("\0")
    paths: set[str] = set()
    index = 0
    while index < len(fields):
        entry = fields[index]
        index += 1
        if len(entry) < 4:
            continue
        status, path = entry[:2], entry[3:]
        paths.add(path)
        if "R" in status or "C" in status:
            if index < len(fields) and fields[index]:
                paths.add(fields[index])
            index += 1
    return paths


def dirty_or_deleted_paths(root: Path) -> set[str]:
    """Paths whose HEAD chunks must be masked: modified, added, renamed or deleted."""
    raw = _git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    return {path for path in parse_porcelain_z(raw) if _indexable(path)}


def _indexable(rel_path: str) -> bool:
    parts = rel_path.split("/")
    return rel_path.endswith(".py") and not _IGNORED_DIRS.intersection(parts[:-1])


def head_files(root: Path) -> dict[str, bytes]:
    """Read committed HEAD blobs for indexable paths through ``git cat-file``."""
    return _listed_blobs(root, _git(root, "ls-tree", "-r", "-z", "HEAD"))


def _listed_blobs(root, listing):
    wanted = []
    for row in filter(None, listing.decode("utf-8", "surrogateescape").split("\0")):
        meta, _, path = row.partition("\t")
        mode, kind, blob = meta.split(" ")
        if kind == "blob" and mode != "120000" and _indexable(path):
            wanted.append((path, blob))
    if not wanted:
        return {}
    batch = _git(
        root,
        "cat-file",
        "--batch",
        data="".join(f"{b}\n" for _, b in wanted).encode(),
    )
    return dict(zip((p for p, _ in wanted), _split_batch(batch, len(wanted))))


def _split_batch(batch: bytes, count: int) -> list[bytes]:
    blobs, offset = [], 0
    for _ in range(count):
        newline = batch.index(b"\n", offset)
        header = batch[offset:newline].split(b" ")
        if len(header) != 3 or header[1] != b"blob":
            raise HybridIndexError("E_GIT_BATCH", "unexpected git cat-file output")
        size = int(header[2])
        blobs.append(batch[newline + 1 : newline + 1 + size])
        offset = newline + 1 + size + 1
    return blobs


def working_files(root: Path, paths: Iterable[str]) -> dict[str, bytes]:
    """Read existing, regular, in-root working-tree files for indexable paths."""
    files = {}
    for rel_path in sorted(set(paths)):
        candidate = (root / rel_path).resolve()
        if not _indexable(rel_path) or not candidate.is_relative_to(root):
            continue
        if candidate.is_file() and not (root / rel_path).is_symlink():
            files[rel_path] = candidate.read_bytes()
    return files


def walk_files(root: Path) -> dict[str, bytes]:
    """Read every indexable working-tree file for a non-git workspace."""
    found = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORED_DIRS)
        base = Path(directory).relative_to(root).as_posix()
        found.extend(name if base == "." else f"{base}/{name}" for name in names)
    return working_files(root, found)


_SCHEMA_STMTS = (
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS merkle_nodes (
        tier TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
        PRIMARY KEY (tier, path))""",
    "CREATE TABLE IF NOT EXISTS tombstones (path TEXT PRIMARY KEY)",
    """CREATE TABLE IF NOT EXISTS index_chunks (
        id INTEGER PRIMARY KEY, chunk_id TEXT NOT NULL UNIQUE, tier TEXT NOT NULL,
        rel_path TEXT NOT NULL, symbol TEXT NOT NULL, start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL, chunk_hash TEXT NOT NULL,
        ast_subtree_hash TEXT NOT NULL, header TEXT NOT NULL, vector BLOB NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS index_chunks_tier_path ON index_chunks(tier, rel_path)",
    "CREATE INDEX IF NOT EXISTS index_chunks_hash ON index_chunks(chunk_hash)",
    """CREATE VIRTUAL TABLE IF NOT EXISTS fts_identifiers USING fts5(
        symbol, path, body, tokenize='unicode61')""",
    "CREATE VIRTUAL TABLE IF NOT EXISTS fts_trigram USING fts5(body, tokenize='trigram')",
)


def _required(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 320:
        raise HybridIndexError("E_PARTITION_INVALID", f"{label} is required")
    return value.strip()


_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.RLock] = {}


def _path_lock(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _PATH_LOCKS_GUARD:
        if key not in _PATH_LOCKS:
            _PATH_LOCKS[key] = threading.RLock()
        return _PATH_LOCKS[key]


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
def _write_tx(db: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run one serialized SQLite write transaction using ``BEGIN IMMEDIATE``."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


class HybridIndex:
    """One physically partitioned ``(tenant, scope)`` local hybrid index."""

    def __init__(self, root: Path | str, tenant_id: str, scope_ref: str):
        self.root = Path(root).resolve()
        self.tenant_id = _required(tenant_id, "tenant_id")
        self.scope_ref = _required(scope_ref, "scope_ref")
        self.tenant_sha = _sha("tenant:" + self.tenant_id)
        self.scope_sha = _sha("scope:" + self.scope_ref)
        base = self.root / ".factory" / "index" / self.tenant_sha[:24]
        self.path = base / self.scope_sha[:24] / "meta.sqlite3"
        self._head_cache = (None, None)

    def _expected_meta(self) -> dict[str, str]:
        return {
            "schema": INDEX_SCHEMA,
            "tenant_sha256": self.tenant_sha,
            "scope_sha256": self.scope_sha,
            "vector_dim": str(VECTOR_DIM),
        }

    def _connect_rw(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            db = sqlite3.connect(self.path, timeout=15.0, isolation_level=None)
        except sqlite3.Error as exc:
            raise HybridIndexError("E_INDEX_OPEN", "index could not be opened") from exc
        try:
            db.execute("PRAGMA busy_timeout=15000")
            _enable_wal(db)
            db.execute("PRAGMA synchronous=NORMAL")
            with _write_tx(db):
                for stmt in _SCHEMA_STMTS:
                    db.execute(stmt)
                self._bind_partition(db)
        except BaseException:
            db.close()
            raise
        return db

    def _connect_ro(self) -> sqlite3.Connection | None:
        if not self.path.is_file():
            return None
        try:
            db = sqlite3.connect(
                f"{self.path.resolve().as_uri()}?mode=ro",
                uri=True,
                timeout=15.0,
            )
        except sqlite3.Error as exc:
            raise HybridIndexError(
                "E_INDEX_UNREADABLE", "index could not be opened read-only"
            ) from exc
        try:
            db.execute("PRAGMA busy_timeout=15000")
            self._verify_partition(db)
        except BaseException:
            db.close()
            raise
        return db

    def _verify_partition(self, db: sqlite3.Connection) -> None:
        try:
            stored = dict(db.execute("SELECT key, value FROM meta").fetchall())
        except sqlite3.Error as exc:
            raise HybridIndexError(
                "E_INDEX_CORRUPT", "index metadata table is unreadable"
            ) from exc
        for key, value in self._expected_meta().items():
            if stored.get(key) != value:
                raise HybridIndexError(
                    "E_PARTITION_MISMATCH",
                    "index partition belongs to another tenant, scope or vector layout",
                )

    def _bind_partition(self, db: sqlite3.Connection) -> None:
        expected = self._expected_meta()
        stored = dict(db.execute("SELECT key, value FROM meta").fetchall())
        for key, value in expected.items():
            if key in stored and stored[key] != value:
                raise HybridIndexError(
                    "E_PARTITION_MISMATCH",
                    "index partition belongs to another tenant, scope or vector layout",
                )
        metadata_rows = expected.items()
        db.executemany(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)", metadata_rows
        )

    def sync(self) -> dict[str, object]:
        """Synchronize HEAD and the dirty delta, masking every changed HEAD path."""
        started = time.perf_counter()
        try:
            listing = _git(self.root, "ls-tree", "-r", "-z", "HEAD")
            dirty = dirty_or_deleted_paths(self.root)
        except HybridIndexError:
            if _is_git_repo(self.root):
                raise
            head, dirty, key, listing = walk_files(self.root), set(), None, None
        else:
            key = _sha(listing)
            head = (
                None
                if self._head_cache[0] == key
                else _listed_blobs(self.root, listing)
            )
        delta = working_files(self.root, dirty)
        with self._update(dirty) as db:
            head_stats = self._sync_tier(db, "head", head, key, listing)
            delta_stats = self._sync_tier(db, "delta", delta)
        return {
            "schema": INDEX_SCHEMA,
            "head": head_stats,
            "delta": delta_stats,
            "tombstones": len(dirty),
            "seconds": round(time.perf_counter() - started, 4),
        }

    def sync_tier(self, tier: str, files: dict[str, bytes], tombstones: Iterable[str]):
        """Synchronize one tier from explicit bytes (used for non-git inputs)."""
        if tier not in {"head", "delta"}:
            raise HybridIndexError("E_TIER_INVALID", "tier must be head or delta")
        with self._update(tombstones) as db:
            return self._sync_tier(db, tier, files)

    @contextmanager
    def _update(self, tombstones):
        with _path_lock(self.path):
            db = self._connect_rw()
            try:
                with _write_tx(db):
                    yield db
                    db.execute("DELETE FROM tombstones")
                    paths = ((p,) for p in sorted(set(tombstones)))
                    db.executemany("INSERT INTO tombstones(path) VALUES (?)", paths)
            except sqlite3.Error as exc:
                raise HybridIndexError("E_INDEX_WRITE", "index sync failed") from exc
            finally:
                db.close()

    def _sync_tier(self, db: sqlite3.Connection, tier, files, key=None, listing=None):
        previous = dict(
            db.execute("SELECT path, sha256 FROM merkle_nodes WHERE tier = ?", (tier,))
        )
        # Reuse hashes only when both Git and the locked partition still agree.
        if files is None and self._head_cache != (key, previous):
            files = _listed_blobs(self.root, listing)
        current = previous if files is None else {p: _sha(b) for p, b in files.items()}
        if key is not None:
            self._head_cache = key, current
        removed = sorted(set(previous) - set(current))
        changed = sorted(
            p for p, digest in current.items() if previous.get(p) != digest
        )
        for path in removed:
            self._drop_path(db, tier, path)
            db.execute(
                "DELETE FROM merkle_nodes WHERE tier = ? AND path = ?", (tier, path)
            )
        reused = 0
        for path in changed:
            reused += self._index_path(db, tier, path, files[path])
            db.execute(
                "INSERT OR REPLACE INTO merkle_nodes(tier, path, sha256) VALUES (?, ?, ?)",
                (tier, path, current[path]),
            )
        root_sha = _sha("\n".join(f"{p}\0{current[p]}" for p in sorted(current)))
        db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            (f"{tier}_root", root_sha),
        )
        return {
            "files": len(current),
            "reindexed_files": len(changed),
            "unchanged_files": len(current) - len(changed),
            "removed_files": len(removed),
            "reused_vectors": reused,
            "root_sha256": root_sha,
        }

    @staticmethod
    def _drop_path(db: sqlite3.Connection, tier, path):
        rows = db.execute(
            "SELECT id FROM index_chunks WHERE tier = ? AND rel_path = ?", (tier, path)
        ).fetchall()
        for (rowid,) in rows:
            db.execute("DELETE FROM fts_identifiers WHERE rowid = ?", (rowid,))
            db.execute("DELETE FROM fts_trigram WHERE rowid = ?", (rowid,))
        db.execute(
            "DELETE FROM index_chunks WHERE tier = ? AND rel_path = ?", (tier, path)
        )

    def _index_path(self, db: sqlite3.Connection, tier, path, data) -> int:
        cached = {
            (row[0], row[1]): row[2]
            for row in db.execute(
                "SELECT chunk_hash, symbol, vector FROM index_chunks WHERE rel_path = ?",
                (path,),
            )
        }
        self._drop_path(db, tier, path)
        chunks = chunk_file(path, data)
        imports = _top_imports(data.decode("utf-8")) if path.endswith(".py") else []
        reused = 0
        for chunk in chunks:
            vector = cached.get((chunk.chunk_hash, chunk.symbol))
            if vector is not None and len(vector) == VECTOR_DIM * 4:
                reused += 1
            else:
                vector = embed_text(f"{chunk.symbol}\n{chunk.text}").tobytes()
            self._insert_chunk(
                db,
                tier,
                chunk,
                context_header(self.scope_ref, chunk, imports),
                vector,
            )
        return reused

    @staticmethod
    def _insert_chunk(db: sqlite3.Connection, tier, chunk, header, vector):
        chunk_id = _sha(
            f"{tier}\0{chunk.rel_path}\0{chunk.start_line}\0{chunk.end_line}\0{chunk.chunk_hash}"
        )[:32]
        cursor = db.execute(
            """INSERT INTO index_chunks(chunk_id, tier, rel_path, symbol, start_line,
               end_line, chunk_hash, ast_subtree_hash, header, vector)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                chunk_id,
                tier,
                chunk.rel_path,
                chunk.symbol,
                chunk.start_line,
                chunk.end_line,
                chunk.chunk_hash,
                chunk.ast_subtree_hash,
                header,
                vector,
            ),
        )
        rowid = cursor.lastrowid
        fields = (
            rowid,
            " ".join(identifier_tokens(chunk.symbol)),
            _path_tokens(chunk.rel_path),
            " ".join(identifier_tokens(chunk.text)),
        )
        db.execute(
            "INSERT INTO fts_identifiers(rowid, symbol, path, body) VALUES (?, ?, ?, ?)",
            fields,
        )
        db.execute(
            "INSERT INTO fts_trigram(rowid, body) VALUES (?, ?)", (rowid, chunk.text)
        )

    def query(self, text: str, *, k: int = 10) -> list[dict[str, object]]:
        """Return fused hits as hashes and spans only; never mutates disk."""
        if not isinstance(text, str) or not text.strip():
            raise HybridIndexError("E_QUERY_EMPTY", "query text is required")
        cleaned = text.replace("\x00", " ").strip()
        if not cleaned:
            raise HybridIndexError("E_QUERY_EMPTY", "query text is required")
        db = self._connect_ro()
        if db is None:
            return []
        try:
            rankings = (
                _semantic_ranking(db, cleaned),
                _fts_ranking(db, _identifier_match(cleaned), identifiers=True),
                _fts_ranking(db, _trigram_match(cleaned), identifiers=False),
            )
            fused = fuse_rankings(rankings)[: max(1, min(k, 100))]
            return [_hit(db, rowid, score) for rowid, score in fused]
        except sqlite3.Error as exc:
            raise HybridIndexError("E_QUERY_FAILED", "hybrid query failed") from exc
        finally:
            db.close()


def fuse_rankings(rankings, weights=RRF_WEIGHTS, k=RRF_K):
    """Damped weighted reciprocal-rank fusion over ranked id lists."""
    scores: dict[int, float] = {}
    for weight, ranking in zip(weights, rankings):
        for rank, rowid in enumerate(ranking, start=1):
            scores[rowid] = scores.get(rowid, 0.0) + weight / (k + rank)
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


def _semantic_ranking(db: sqlite3.Connection, text):
    rows = db.execute(
        """SELECT c.id, c.vector FROM index_chunks c
           LEFT JOIN tombstones t ON t.path = c.rel_path
           WHERE c.tier = 'delta' OR t.path IS NULL"""
    ).fetchall()
    if not rows:
        return []
    expected_bytes = VECTOR_DIM * 4
    if any(
        not isinstance(row[1], bytes) or len(row[1]) != expected_bytes for row in rows
    ):
        raise HybridIndexError(
            "E_VECTOR_CORRUPT", "stored vector has unexpected byte size"
        )
    np = _numpy()
    matrix = np.frombuffer(b"".join(row[1] for row in rows), dtype=np.float32)
    scores = matrix.reshape(len(rows), VECTOR_DIM) @ embed_text(text)
    order = np.argsort(-scores, kind="stable")[:CANDIDATE_DEPTH]
    return [rows[i][0] for i in order if scores[i] > 0]


def _quote(term: str) -> str:
    return '"' + term.replace('"', '""') + '"'


def _identifier_match(text):
    terms = sorted(set(identifier_tokens(text)))[:MAX_FTS_TERMS]
    return " OR ".join(_quote(t) for t in terms)


def _trigram_match(text):
    terms = sorted({t for t in text.split() if len(t) >= 3})[:MAX_FTS_TERMS]
    return " OR ".join(_quote(t) for t in terms)


def _fts_ranking(db: sqlite3.Connection, match, *, identifiers: bool):
    if not match:
        return []
    if identifiers:
        rows = db.execute(
            """SELECT f.rowid FROM fts_identifiers f JOIN index_chunks c ON c.id = f.rowid
               LEFT JOIN tombstones t ON t.path = c.rel_path
               WHERE f.fts_identifiers MATCH ? AND (c.tier = 'delta' OR t.path IS NULL)
               ORDER BY bm25(f.fts_identifiers, 3.0, 1.5, 1.0) LIMIT ?""",
            (match, CANDIDATE_DEPTH),
        ).fetchall()
    else:
        rows = db.execute(
            """SELECT f.rowid FROM fts_trigram f JOIN index_chunks c ON c.id = f.rowid
               LEFT JOIN tombstones t ON t.path = c.rel_path
               WHERE f.fts_trigram MATCH ? AND (c.tier = 'delta' OR t.path IS NULL)
               ORDER BY bm25(f.fts_trigram) LIMIT ?""",
            (match, CANDIDATE_DEPTH),
        ).fetchall()
    return [row[0] for row in rows]


def _hit(db: sqlite3.Connection, rowid, score):
    row = db.execute(
        """SELECT chunk_id, tier, rel_path, symbol, start_line, end_line, chunk_hash,
           ast_subtree_hash FROM index_chunks WHERE id = ?""",
        (rowid,),
    ).fetchone()
    keys = (
        "chunk_id",
        "tier",
        "rel_path",
        "symbol",
        "start_line",
        "end_line",
        "chunk_hash",
        "ast_subtree_hash",
    )
    return {**dict(zip(keys, row)), "score": round(score, 8)}


def evaluate_retrieval_coir(
    index: HybridIndex,
    cases: Iterable[tuple[str, set[str] | frozenset[str]]],
    *,
    k: int = 10,
) -> dict[str, object]:
    """Compute exact nDCG@k and Pass@k over ``(query, relevant_paths)`` cases."""
    case_list = list(cases)
    if not case_list or k < 1:
        raise HybridIndexError("E_EVAL_INVALID", "cases must be non-empty and k >= 1")
    ndcg_total, pass_total = 0.0, 0
    for query_text, relevant in case_list:
        if not relevant:
            raise HybridIndexError("E_EVAL_INVALID", "each case needs relevant paths")
        hits = index.query(query_text, k=k)
        seen: set[str] = set()
        dcg = 0.0
        for rank, hit in enumerate(hits, start=1):
            path = str(hit["rel_path"])
            if path in relevant and path not in seen:
                seen.add(path)
                dcg += 1.0 / math.log2(rank + 1)
        ideal = sum(1.0 / math.log2(r + 1) for r in range(1, min(len(relevant), k) + 1))
        ndcg_total += dcg / ideal if ideal else 0.0
        if seen:
            pass_total += 1
    count = len(case_list)
    return {
        "schema": "factory.coir-eval.v1",
        "k": k,
        "cases": count,
        "ndcg_at_k": round(ndcg_total / count, 6),
        "pass_at_k": round(pass_total / count, 6),
    }
