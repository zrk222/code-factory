"""Join local telemetry by stable IDs, preserving unknowns and conflicts."""

from __future__ import annotations

from collections import Counter, OrderedDict
from contextlib import closing
from functools import lru_cache
from hashlib import sha256
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from threading import RLock
from typing import Any
from itertools import islice
from .worker_budget import _darwin_stats


def live_ram_percent():
    """Estimate physical RAM in use without exposing capacity or process details."""
    try:
        if os.name == "nt":
            import ctypes as c

            state = (c.c_uint64 * 8)()
            state[0] = c.sizeof(state)
            if not c.windll.kernel32.GlobalMemoryStatusEx(state):
                return None
            total, available = state[1], state[2]
        elif sys.platform == "darwin":
            free, active, inactive, wired = _darwin_stats(2)
            total, available = free + active + inactive + wired, free + inactive
        else:
            rows = Path("/proc/meminfo").read_text().splitlines()
            mem = {r.split()[0]: int(r.split()[1]) for r in rows if r.startswith("Mem")}
            total, available = mem["MemTotal:"], mem["MemAvailable:"]
        if total > 0 and 0 <= available <= total:
            return round(100 * (total - available) / total)
    except (OSError, IndexError, KeyError, ValueError, AttributeError):
        return None
    return None


def _completed_scan_counts(row, coverage):
    count = row.get("completed_files")
    if coverage is not None:
        counts = _deadline_counts({}, coverage)
        if not counts or coverage.get("complete") is not True:
            return {}
        count = counts["audited"] if counts["audited"] == counts["total"] else None
    if type(count) is int and 0 < count < 2**31:
        return {"completed_files": count}
    return {}


def live_deadline(row, coverage=None):
    """Only expose bounded progress fields, never worker output or paths."""
    if row.get("verdict") == "PASS":
        return _completed_scan_counts(row, coverage)
    data = row.get("deadline")
    if not isinstance(data, dict) or row.get("verdict") != "INCOMPLETE":
        return {}
    phase, seconds = data.get("phase"), data.get("seconds")
    phases = (
        "reading files",
        "Python context",
        "checking coverage",
        "Python analysis",
        "Python syntax and fingerprints",
        "database context",
        "Python import context",
        "Python fixture context",
        "Python project contracts",
        "Python file analysis",
        "Python spawn analysis",
        "Python fork analysis",
        "Python serial analysis",
        "Polyglot local policy",
        "Polyglot local policy complete",
        "Native worker verification",
        "Native worker execution",
        "fast checks",
    )
    if (
        phase not in phases
        or type(seconds) not in (int, float)
        or not 0 < seconds <= 86400
    ):
        return {}
    progress = dict(phase=phase, seconds=seconds, **_deadline_counts(data, coverage))
    if data.get("cleanup_confirmed") is False:
        progress["cleanup_confirmed"] = False
    return {"deadline": progress}


def _deadline_counts(data, coverage):
    if coverage is None:
        done, total = data.get("audited"), data.get("total")
    elif isinstance(coverage, dict):
        done, total = coverage.get("files_audited"), coverage.get("files_discovered")
    else:
        return {}
    if type(done) is type(total) is int and 0 <= done <= total < 2**31:
        return {"audited": done, "total": total}
    return {}


def _language_summary(view, rows, progress=None):
    from .protocol import worker_coverage_rows

    if coverage := worker_coverage_rows(rows):
        view["worker_coverage"] = coverage
    elif view.get("verdict") == "INCOMPLETE" and isinstance(progress, dict):
        if local := _local_progress(progress, worker_coverage_rows):
            view["polyglot_progress"] = local


def _local_progress(progress, validate):
    """Revalidate at both Live boundaries. Never relay worker claims from a preview."""
    from .protocol import POLYGLOT_SUFFIXES
    from .worker_budget import _provisional_polyglot

    rows = progress.get("languages")
    if progress.get("state") != "INCOMPLETE" or not isinstance(rows, list):
        return None
    if not 0 < len(rows) <= len(POLYGLOT_SUFFIXES):
        return None
    bounded = []
    for row in rows:
        if not isinstance(row, dict):
            return None
        count, total = row.get("local_checked"), row.get("sources")
        if type(count) is not int or type(total) is not int or not 0 <= count <= total:
            return None
        bounded.append(
            dict(
                language=row.get("language"),
                sources=total,
                local_checked=count,
                state="INCOMPLETE",
                covered=0,
            )
        )
    return _provisional_polyglot(
        dict(
            polyglot=bounded,
            policy_digest=progress.get("policy_sha256"),
            policy_leads=progress.get("local_leads"),
        ),
        validate,
    )


def _daily_policy_counts(lanes):
    return Counter(
        r.get("reason_code")
        for lane in lanes
        if isinstance(lane, dict)
        for r in (lane.get("file_policy") or {}).get("files", [])
        if isinstance(r, dict) and isinstance(r.get("reason_code"), str)
    )


def _audit_history(lane):
    """Expose only the observation recorded at check time, never the report body."""
    if not isinstance(lane, dict):
        return None
    pin = lane.get("receipt_sha256")
    if not isinstance(pin, str) or not re.fullmatch("[a-f0-9]{64}", pin):
        return None
    if (lane.get("state"), lane.get("verdict")) not in (
        ("PASS", "passed"),
        ("BLOCK", "failed"),
    ):
        return None
    return {key: lane[key] for key in ("state", "verdict", "receipt_sha256")}


def _scan_judged_everything(result: dict[str, Any], rows: list[dict]) -> bool:
    """A serious finding outranks these two gaps in the audit state.

    Accepting it must not hide that part of the code could not be judged.
    """
    database = (result.get("static_security") or {}).get("database_context") or {}
    return database.get("status", "COMPLETE") in {"COMPLETE", "NOT_APPLICABLE"} and all(
        row.get("code") != "QUALITY_UNKNOWN_TEST_ORACLE" for row in rows
    )


def reviewed_finding_count(result: dict[str, Any], rows: list[dict], today) -> int:
    """Count the findings, or 0 unless a current review accepts every one of them."""
    gate, day = result.get("gate") or {}, today.isoformat()
    expected = {"decision": "PASS", "reasons": [], "new_counts": {}, "expired": 0}
    if not gate.get("baseline") or {k: gate.get(k) for k in expected} != expected:
        return 0
    if not _scan_judged_everything(result, rows):
        return 0
    found = sorted(str(row.get("finding_id")) for row in rows)
    accepted = sorted(
        str(row.get("finding_id"))
        for row in gate.get("accepted_findings", [])
        if str(row.get("expires", "")) >= day
    )
    return len(found) if found == accepted and "None" not in found else 0


def bind_meter_cache(env):
    """Keep an IDE's redirected TEMP from hiding installed offline ranks."""
    if {"TIKTOKEN_CACHE_DIR", "DATA_GYM_CACHE_DIR"} & env.keys():
        return
    if env.get("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return
    try:
        folder = Path.home() / "AppData/Local/Temp/data-gym-cache"
        if (folder / "fb374d419588a4632f3f557e76b4b70aebbca790").is_file():
            env["TIKTOKEN_CACHE_DIR"] = str(folder)
    except (OSError, RuntimeError):
        return


@lru_cache(maxsize=1)
def _cached_tokenizer():
    """Use only a preinstalled tokenizer with verified local ranks."""

    cache = os.getenv("TIKTOKEN_CACHE_DIR", os.getenv("DATA_GYM_CACHE_DIR", ""))
    folder = Path(cache) if cache else Path(tempfile.gettempdir()) / "data-gym-cache"
    ranks = folder / "fb374d419588a4632f3f557e76b4b70aebbca790"
    try:
        if not folder.is_absolute() or ranks.stat().st_size != 3613922:
            return None
        if (
            sha256(ranks.read_bytes()).hexdigest()
            != "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"
        ):
            return None
        import tiktoken

        enc = tiktoken.get_encoding("o200k_base")
        return lambda text: len(enc.encode_ordinary(text))
    except (ImportError, OSError, ValueError, RuntimeError):
        return None


def _private_meter(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / "usage-v1.sqlite3"
    if path.resolve() != path or path.is_symlink():
        raise ValueError("Linked meter")
    if not path.exists():
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            pass
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("Unsafe meter")
    return sqlite3.connect(path, timeout=0.05)


def _meter_schema(db):
    db.execute("PRAGMA trusted_schema=OFF")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, 1):
        raise ValueError("Newer meter schema")
    if not version:
        db.execute(
            "CREATE TABLE IF NOT EXISTS counters (session TEXT PRIMARY KEY, base INTEGER, peak INTEGER)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS briefs (digest TEXT PRIMARY KEY, session TEXT, original INTEGER, brief INTEGER)"
        )
        db.execute("CREATE INDEX IF NOT EXISTS by_session ON briefs(session)")
        db.execute("PRAGMA user_version=1")


def _meter_counter(db, key, amount):
    row = db.execute(
        "SELECT base,peak FROM counters WHERE session=?", (key,)
    ).fetchone()
    if row is None:
        db.execute("INSERT INTO counters VALUES (?,?,?)", (key, amount, amount))
        return "0"
    base, peak = row
    if amount < peak:
        return None
    if amount > peak:
        db.execute("UPDATE counters SET peak=? WHERE session=?", (amount, key))
    return str(amount - base)


def _bind_meter_host(db, key, host):
    # Old sessions have only an opaque digest. Attribute them on a verified
    # observation, never by inferring the editor from the remaining rows.
    db.execute(
        "CREATE TABLE IF NOT EXISTS meter_hosts (session TEXT PRIMARY KEY, host TEXT)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS brief_owners (session TEXT, digest TEXT, PRIMARY KEY(session,digest))"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS brief_latest (session TEXT PRIMARY KEY, digest TEXT,"
        " sequence INTEGER, at_ms INTEGER, repeated INTEGER)"
    )
    if db.execute(
        "INSERT OR IGNORE INTO meter_hosts VALUES (?,?)", (key, host)
    ).rowcount:
        db.execute(
            "INSERT OR IGNORE INTO brief_owners SELECT session,digest FROM briefs WHERE session=?",
            (key,),
        )


def _meter_comparison(db, key, host):
    query = "SELECT COUNT(*),SUM(original),SUM(brief) FROM briefs WHERE digest IN "
    totals = {"unit": "tokens"}
    for period, clause, value in (
        (
            "lifetime",
            "(SELECT digest FROM brief_owners JOIN meter_hosts USING(session) WHERE host=?)",
            host,
        ),
        ("session", "(SELECT digest FROM brief_owners WHERE session=?)", key),
    ):
        n, full, brief = db.execute(query + clause, (value,)).fetchone()
        totals[period] = dict(pairs=n, full=str(full or 0), brief=str(brief or 0))
    latest = db.execute(
        "SELECT sequence, at_ms, repeated, original, brief FROM brief_latest "
        "JOIN briefs USING(digest) WHERE brief_latest.session=?",
        (key,),
    ).fetchone()
    if latest:
        sequence, at_ms, repeated, full, brief = latest
        totals["latest"] = dict(
            sequence=sequence,
            at_ms=at_ms,
            repeated=bool(repeated),
            full=str(full),
            brief=str(brief),
        )
    return totals if totals["lifetime"]["pairs"] else None


def _record_reports(db, key, reports, live_event):
    for digest, full, brief in reports:
        if not (len(digest) == 64 and bytes.fromhex(digest).hex() == digest):
            raise ValueError("Invalid report digest")
        if not all(type(n) is int and 0 < n <= 2**40 for n in (full, brief)):
            raise ValueError("Invalid token counts")
        db.execute(
            "INSERT OR IGNORE INTO briefs VALUES (?,?,?,?)", (digest, key, full, brief)
        )
        added = db.execute(
            "INSERT OR IGNORE INTO brief_owners VALUES (?,?)", (key, digest)
        ).rowcount
        if live_event:
            # One replaceable sample per editor session. Totals stay deduplicated.
            db.execute(
                "INSERT INTO brief_latest VALUES (?,?,1,?,?) ON CONFLICT(session) "
                "DO UPDATE SET digest=excluded.digest, sequence=sequence+1, "
                "at_ms=excluded.at_ms, repeated=excluded.repeated",
                (key, digest, time.time_ns() // 1_000_000, not added),
            )


def _observed_replies(db, key, readings):
    """Repeated chunks of the same reply update its peak only."""
    db.execute(
        "CREATE TABLE IF NOT EXISTS replies (session TEXT, digest TEXT, tokens INTEGER, PRIMARY KEY(session, digest))"
    )
    db.executemany(
        "INSERT INTO replies VALUES (?,?,?) ON CONFLICT(session,digest) "
        "DO UPDATE SET tokens=excluded.tokens WHERE excluded.tokens > replies.tokens",
        ((key, digest, count) for digest, count in readings),
    )
    total = db.execute(
        "SELECT SUM(tokens) FROM replies WHERE session=?", (key,)
    ).fetchone()[0]
    db.execute("INSERT OR IGNORE INTO counters VALUES (?,0,0)", (key,))
    return _meter_counter(db, key, total)


def _measurement(db, key, amount, reply):
    if reply:
        return _observed_replies(db, key, [(reply, amount)])
    if amount is not None:
        return _meter_counter(db, key, amount)
    row = db.execute(
        "SELECT peak-base FROM counters WHERE session=?", (key,)
    ).fetchone()
    return str(row[0]) if row else None


def _shared_checkout(root):
    """Require Git's reciprocal pointers, not just a caller-supplied .git file."""
    from .repo_coordination import _ordinary_review_files, _review_bytes

    marker = root / ".git"
    if marker.is_dir() and not marker.is_symlink():
        return marker.resolve(strict=True)
    pointer = _review_bytes(root, marker, 4096).strip()
    if not pointer.startswith(b"gitdir: "):
        raise ValueError("Not a linked worktree")
    private = Path(os.fsdecode(pointer[8:]))
    shared = private.parent.parent
    if not private.is_absolute() or not _ordinary_review_files(
        root, private / "index", private / "HEAD", shared
    ):
        raise ValueError("Unverified worktree")
    back = _review_bytes(shared, private / "gitdir", 4096).strip()
    if Path(os.fsdecode(back)) != marker:
        raise ValueError("Worktree moved")
    return shared.resolve(strict=True)


def _linked_session_root(root, home, session):
    """Find the pinned host session's checkout without searching transcript files."""
    from .repo_coordination import _review_bytes

    shared = _shared_checkout(root)
    with os.scandir(home / "sessions") as entries:
        for entry in islice(entries, 128):
            path = Path(entry.path)
            if path.suffix != ".json" or not path.stem.isdecimal():
                continue
            try:
                row = json.loads(_review_bytes(home, path, 32768))
                if row["sessionId"] != session or str(row["pid"]) != path.stem:
                    continue
                source = Path(row["cwd"])
                if source.is_absolute() and _shared_checkout(source) == shared:
                    return source
            except (KeyError, OSError, TypeError, ValueError, RecursionError):
                continue
    raise ValueError("No matching Claude workspace")


def _reply_page(stream, offset, decode):
    """Advance only over complete rows. Bound both backlog work and row size."""
    stream.seek(offset)
    if offset:
        stream.seek(offset - 1)
        if stream.read(1) != b"\n":
            stream.readline(2**20)
    start = stream.tell()
    rows = []
    while stream.tell() - start < 2**20:
        before = stream.tell()
        line = stream.readline(2**20)
        if not line.endswith(b"\n"):
            # Retry partial writes. Continue past oversized records in bounded slices.
            return (before if len(line) < 2**20 else stream.tell()), rows
        if b'"usage"' not in line or b'"assistant"' not in line:
            continue
        try:
            row = decode(line)
            if row and 0 <= row[0] < 2**63 and row[1] <= time.time():
                rows.append(row)
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            continue
    return stream.tell(), rows


def _reply_cursor(db, key):
    return db.execute(
        "SELECT file_id, position, tokens, stamp, digest FROM reply_offsets WHERE session=?",
        (key,),
    ).fetchone()


def _sync_replies(db, key, stream, decode):
    db.execute(
        "CREATE TABLE IF NOT EXISTS reply_offsets (session TEXT PRIMARY KEY, "
        "file_id TEXT, position INTEGER, tokens INTEGER, stamp REAL, digest TEXT)"
    )
    info = os.fstat(stream.fileno())
    uid = f"{info.st_dev}:{info.st_ino}"
    prior = _reply_cursor(db, key)
    resume = prior and prior[0] == uid and prior[1] <= info.st_size
    offset = prior[1] if resume else max(0, info.st_size - 262144)
    if resume and offset == info.st_size:
        return prior[2:]
    end, rows = _reply_page(stream, offset, decode)
    latest = next((row for row in reversed(rows) if row[2]), None)
    if latest is None:
        if not resume:
            return rows[-1] if rows else None
        latest = prior[2:]
        if offset == end:
            return latest
    db.execute("BEGIN IMMEDIATE")
    if _reply_cursor(db, key) != prior:
        return _reply_cursor(db, key)[2:]
    readings = [
        (r, n) for n, stamp, r in rows if r and (resume or time.time() - stamp <= 300)
    ]
    if readings:
        _observed_replies(db, key, readings)
    db.execute(
        "INSERT OR REPLACE INTO reply_offsets VALUES (?,?,?,?,?,?)",
        (key, uid, end, *latest),
    )
    return latest


def read_reply_window(path, session, decode):
    """Catch up only the pinned Claude file. Never persist paths or message content."""
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return None
    app = "claude-" + sha256(session.encode()).hexdigest()[:12]
    key = sha256(app.encode()).hexdigest()
    with path.open("rb") as stream:
        try:
            with closing(_private_meter(Path.home() / ".factoryline")) as db, db:
                _meter_schema(db)
                return _sync_replies(db, key, stream, decode)
        except (sqlite3.Error, OSError, OverflowError, ValueError):
            _, rows = _reply_page(stream, max(0, stream.seek(0, 2) - 262144), decode)
            return rows[-1] if rows else None


def _meter_host(app, amount, reply):
    if amount is not None and (type(amount) is not int or not 0 <= amount < 2**63):
        return None
    host = app.partition("-")[0]
    if host in {"codex", "claude"}:
        return host
    valid_id = re.fullmatch(r"antigravity-[a-f0-9]{12}", app)
    return host if valid_id and amount is None and reply is None else None


def install_totals(folder, app, amount, reports=(), *, reply=None, live_event=False):
    """Count growth across sessions of the same editor on this installation."""
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return None
    if (host := _meter_host(app, amount, reply)) is None:
        return None
    key = sha256(app.encode()).hexdigest()
    try:
        with closing(_private_meter(folder)) as db, db:
            _meter_schema(db)
            db.execute("BEGIN IMMEDIATE")
            _bind_meter_host(db, key, host)
            session = _measurement(db, key, amount, reply)
            _record_reports(db, key, reports, live_event)
            total = db.execute(
                "SELECT SUM(peak-base) FROM counters JOIN meter_hosts USING(session) WHERE host=?",
                (host,),
            ).fetchone()[0]
            return dict(
                editor=host,
                session=session,
                install=str(total) if total is not None else None,
                comparison=_meter_comparison(db, key, host),
            )
    except (sqlite3.Error, OSError, TypeError, ValueError, RuntimeError, OverflowError):
        return None


@lru_cache(maxsize=16)
def _observed_meter(folder, app, amount, reply, window):
    return install_totals(folder, app, amount, reply=reply)


def _meter_window(folder):
    # Other CLI processes can add comparisons while the host counter is idle.
    try:
        stamp = (folder / "usage-v1.sqlite3").stat().st_mtime_ns
        return stamp, int(time.monotonic()) // 2
    except OSError:
        return None


def _native_totals(app, native):
    reply = native.pop("reply", None)
    if native["source"] == "claude" and not reply:
        return None
    idle = reply and native["age"] != "current"
    totals = _observed_meter(
        Path.home() / ".factoryline",
        app,
        None if idle else int(native["tokens"]),
        None if idle else reply,
        _meter_window(Path.home() / ".factoryline"),
    )
    if idle and (not totals or totals["session"] is None):
        return None
    return totals


def _session_reports(app):
    host = app.partition("-")[0]
    variables = {"claude": "CLAUDE_CODE_SESSION_ID", "codex": "CODEX_THREAD_ID"}
    variable = variables.get(host)
    session = variable and os.getenv(variable)
    if not session or app != host + "-" + sha256(session.encode()).hexdigest()[:12]:
        return None
    folder = Path.home() / ".factoryline"
    window = _meter_window(folder)
    if not window:
        return None
    return _observed_meter(folder, app, None, None, window)


def project_usage(app, views):
    """Keep cumulative host growth separate from individually observed Claude replies."""
    if os.getenv("FACTORY_AUTO_USAGE", "").lower() in {"off", "0", "false"}:
        return
    native = views.get("native_usage")
    if native and native["source"] in ("codex", "claude"):
        views["native_usage"] = native.copy()
        totals = _native_totals(app, views["native_usage"])
        if totals is None and native["source"] == "claude" and not native.get("reply"):
            totals = _session_reports(app)
    else:
        totals = _session_reports(app)
    if not totals:
        return
    views["meter_totals"] = totals
    views["context_comparison"] = totals["comparison"]
    if native or totals["session"] is not None:
        views["session_tokens"] = totals["session"]


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


RUN_SCHEMA = "factory.assembly-run.v1"
TELEMETRY_SCHEMA = "factory.telemetry-inventory.v1"
_PARSED_JSON_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_PARSED_JSON_CACHE_LOCK = RLock()
_PARSED_JSON_CACHE_SIZE = 256
_PARSED_JSON_CACHE_MAX_BYTES = 65_536
_LEDGER_FILE_LIMIT = 10_000
_LEDGER_SCAN_LIMIT = 100_000
_TELEMETRY_JSON_MAX_BYTES = 1_048_576
_METER_LEDGER_MAX_BYTES = 16_777_216


def _digest(payload: Any) -> str:
    data = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return sha256(data).hexdigest()


def _ledger_scope(ledger: Path) -> tuple[Path | None, Path | None]:
    workspace: Path | None = None
    relative_ledger: Path | None = None
    if ledger.name in {"receipts", "traces"}:
        workspace = ledger.parent
        relative_ledger = Path(ledger.name)
    else:
        for parent in ledger.parents:
            if parent.name == ".factory":
                workspace = parent.parent
                relative_ledger = ledger.relative_to(workspace)
                break
    return workspace, relative_ledger


def _ledger_candidates(
    ledger: Path,
) -> tuple[list[Path], bool]:
    workspace, relative_ledger = _ledger_scope(ledger)
    if workspace is not None and relative_ledger is not None:
        from .receipt_index import indexed_receipt_paths

        candidates = indexed_receipt_paths(
            workspace,
            max_files=_LEDGER_FILE_LIMIT,
            max_scan_files=_LEDGER_SCAN_LIMIT,
            suffixes={".json"},
            under=relative_ledger,
            # Inventory consumes every selected file by bytes+SHA-256 below;
            # it needs a fresh path set, not an mtime-based recency ordering.
            validate_file_metadata=False,
        )
        bounded = len(candidates) >= _LEDGER_FILE_LIMIT
    else:
        all_candidates = sorted(ledger.rglob("*.json"))
        bounded = len(all_candidates) > _LEDGER_FILE_LIMIT
        candidates = all_candidates[:_LEDGER_FILE_LIMIT]
    return candidates, bounded


def _cached_json_file(item: Path) -> dict[str, Any] | None:
    raw = item.read_bytes()
    digest = "json:" + sha256(raw).hexdigest()
    value = None
    if len(raw) <= _PARSED_JSON_CACHE_MAX_BYTES:
        with _PARSED_JSON_CACHE_LOCK:
            value = _PARSED_JSON_CACHE.get(digest)
            if value is not None:
                _PARSED_JSON_CACHE.move_to_end(digest)
    if value is None:
        parsed = json.loads(raw.decode("utf-8-sig"))
        value = parsed if isinstance(parsed, dict) else None
        if value is not None and len(raw) <= _PARSED_JSON_CACHE_MAX_BYTES:
            _cache_json_value(digest, value)
    return value


def _cache_json_value(digest: str, value: dict[str, Any]) -> None:
    with _PARSED_JSON_CACHE_LOCK:
        _PARSED_JSON_CACHE[digest] = value
        _PARSED_JSON_CACHE.move_to_end(digest)
        while len(_PARSED_JSON_CACHE) > _PARSED_JSON_CACHE_SIZE:
            _PARSED_JSON_CACHE.popitem(last=False)


def _read_ledger_row(item: Path) -> dict[str, Any] | None:
    if item.stat().st_size > _TELEMETRY_JSON_MAX_BYTES:
        return None
    return _cached_json_file(item)


def _rows(path: Path) -> tuple[list[tuple[Path, dict[str, Any]]], bool, int]:
    if not path.exists():
        return [], False, 0
    ledger = Path(path).resolve()
    candidates, bounded = _ledger_candidates(ledger)
    output: list[tuple[Path, dict[str, Any]]] = []
    invalid = 0
    for item in candidates:
        try:
            value = _read_ledger_row(item)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            invalid += 1
            continue
        if isinstance(value, dict):
            output.append((item, value))
        else:
            invalid += 1
    return output, bounded, invalid


def _meter_bytes(path: Path) -> tuple[bytes | None, bool, int]:
    try:
        if path.stat().st_size > _METER_LEDGER_MAX_BYTES:
            return None, True, 1
        return path.read_bytes(), False, 0
    except OSError:
        return None, False, 1


def _cached_meter_rows(raw: bytes) -> tuple[list[dict[str, Any]], int]:
    digest = "jsonl:" + sha256(raw).hexdigest()
    cached_rows = None
    if len(raw) <= _PARSED_JSON_CACHE_MAX_BYTES:
        with _PARSED_JSON_CACHE_LOCK:
            cached = _PARSED_JSON_CACHE.get(digest)
            if cached is not None:
                cached_rows = cached.get("rows")
                _PARSED_JSON_CACHE.move_to_end(digest)
    if not isinstance(cached_rows, list):
        parsed_rows, invalid = _parse_meter_lines(raw)
        cached_rows = parsed_rows
        if len(raw) <= _PARSED_JSON_CACHE_MAX_BYTES:
            _cache_meter_value(digest, cached_rows, invalid)
    else:
        invalid = int(cached.get("invalid_count", 0))
    return cached_rows, invalid


def _parse_meter_lines(raw: bytes) -> tuple[list[dict[str, Any]], int]:
    parsed_rows, invalid = [], 0
    for line_no, line in enumerate(
        raw.decode("utf-8", errors="replace").splitlines(), 1
    ):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            invalid += 1
            continue
        if isinstance(value, dict):
            parsed_rows.append({"line": line_no, "value": value})
        else:
            invalid += 1
    return parsed_rows, invalid


def _cache_meter_value(digest: str, rows: list[dict[str, Any]], invalid: int) -> None:
    with _PARSED_JSON_CACHE_LOCK:
        _PARSED_JSON_CACHE[digest] = {"rows": rows, "invalid_count": invalid}
        _PARSED_JSON_CACHE.move_to_end(digest)
        while len(_PARSED_JSON_CACHE) > _PARSED_JSON_CACHE_SIZE:
            _PARSED_JSON_CACHE.popitem(last=False)


def _meter_rows_from_cache(
    rows: list[dict[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    output: list[tuple[str, dict[str, Any]]] = []
    for row in rows:
        if (
            isinstance(row, dict)
            and isinstance(row.get("line"), int)
            and isinstance(row.get("value"), dict)
        ):
            output.append((f"meter:{row['line']}", row["value"]))
    return output


def _meter_rows(root: Path) -> tuple[list[tuple[str, dict[str, Any]]], bool, int]:
    path = root / ".factory" / "meter.jsonl"
    if not path.exists():
        return [], False, 0
    raw, bounded, invalid = _meter_bytes(path)
    if raw is None:
        return [], bounded, invalid
    cached_rows, parsed_invalid = _cached_meter_rows(raw)
    if parsed_invalid:
        invalid = parsed_invalid
    output = _meter_rows_from_cache(cached_rows)
    return output, False, invalid


def _add_observation(
    source: str,
    source_id: str,
    value: dict[str, Any],
    observations: list[dict[str, Any]],
    run_payloads: dict[str, list[str]],
    source_counts: Counter[str],
    status_counts: Counter[str],
) -> None:
    digest = _digest(value)
    run_id = value.get("run_id") if isinstance(value.get("run_id"), str) else None
    status = value.get("status", value.get("terminal", "unknown"))
    observations.append(
        {
            "source": source,
            "source_id": source_id,
            "run_id": run_id,
            "digest": digest,
            "status": status,
        }
    )
    source_counts[source] += 1
    status_counts[str(status)] += 1
    if run_id and source in {"runs", "traces"}:
        run_payloads.setdefault(run_id, []).append(digest)


def _consume_ledger(
    root: Path,
    directory: str,
    source: str,
    invalid_key: str,
    observations: list[dict[str, Any]],
    run_payloads: dict[str, list[str]],
    source_counts: Counter[str],
    status_counts: Counter[str],
    bounded_sources: list[str],
    invalid_records: dict[str, int],
    *,
    schema: str | None = None,
) -> None:
    rows, bounded, invalid = _rows(root / directory)
    if invalid:
        invalid_records[invalid_key] = invalid
    if bounded:
        bounded_sources.append(invalid_key)
    for path, value in rows:
        if schema is None or value.get("schema") == schema:
            _add_observation(
                source,
                path.name,
                value,
                observations,
                run_payloads,
                source_counts,
                status_counts,
            )


def _consume_meter(
    root: Path,
    observations: list[dict[str, Any]],
    run_payloads: dict[str, list[str]],
    source_counts: Counter[str],
    status_counts: Counter[str],
    unknown_fields: Counter[str],
    bounded_sources: list[str],
    invalid_records: dict[str, int],
) -> None:
    rows, bounded, invalid = _meter_rows(root)
    if bounded:
        bounded_sources.append("meter")
    if invalid:
        invalid_records["meter"] = invalid
    for source_id, value in rows:
        _add_observation(
            "meter",
            source_id,
            value,
            observations,
            run_payloads,
            source_counts,
            status_counts,
        )
        for field in ("tokens_in", "tokens_out", "cost_usd", "queue_ms", "cache_hits"):
            if value.get(field) is None:
                unknown_fields[field] += 1


def _collect_telemetry(root: Path) -> dict[str, Any]:
    observations, run_payloads = [], {}
    source_counts, status_counts, unknown_fields = Counter(), Counter(), Counter()
    bounded_sources, invalid_records = [], {}
    ledgers = (
        ("receipts", "receipts", "receipts", None),
        (".factory/runs", "runs", "runs", RUN_SCHEMA),
        (".factory/traces", "traces", "factory_traces", None),
        ("traces", "traces", "root_traces", None),
    )
    for directory, source, invalid_key, schema in ledgers:
        _consume_ledger(
            root,
            directory,
            source,
            invalid_key,
            observations,
            run_payloads,
            source_counts,
            status_counts,
            bounded_sources,
            invalid_records,
            schema=schema,
        )
    _consume_meter(
        root,
        observations,
        run_payloads,
        source_counts,
        status_counts,
        unknown_fields,
        bounded_sources,
        invalid_records,
    )
    return {
        "observations": observations,
        "run_payloads": run_payloads,
        "source_counts": source_counts,
        "status_counts": status_counts,
        "unknown_fields": unknown_fields,
        "bounded_sources": bounded_sources,
        "invalid_records": invalid_records,
    }


def _run_reconciliation(
    run_payloads: dict[str, list[str]],
) -> tuple[list[str], list[str], int]:
    conflicts = sorted(
        run_id for run_id, digests in run_payloads.items() if len(set(digests)) > 1
    )
    run_ids = sorted(run_payloads)
    exact = sum(1 for run_id in run_ids if len(set(run_payloads[run_id])) == 1)
    return conflicts, run_ids, exact


def _inventory_quality(conflicts: list[str], observations: list[dict[str, Any]]) -> str:
    if conflicts:
        return "conflicted"
    return "exact" if observations else "unknown"


def telemetry_inventory(root: Path) -> dict[str, Any]:
    """Read bounded local telemetry ledgers and produce a reconciled inventory."""
    root = Path(root).resolve()
    collected = _collect_telemetry(root)
    conflicts, run_ids, exact_runs = _run_reconciliation(collected["run_payloads"])
    observations = collected["observations"]
    bounded_sources = collected["bounded_sources"]
    invalid_records = collected["invalid_records"]
    return {
        "schema": TELEMETRY_SCHEMA,
        "markers": [
            "TELEMETRY_INVENTORY_RECONCILED",
            "TELEMETRY_PUBLIC_AGGREGATE_SAFE",
        ],
        "root_bound": True,
        "coverage": {
            "status": "partial"
            if bounded_sources or invalid_records
            else "complete_within_scanned_sources",
            "bounded_sources": sorted(bounded_sources),
            "per_source_file_limit": _LEDGER_FILE_LIMIT,
            "claim_boundary": "Complete only within the scanned source set and configured per-source file bound.",
        },
        "invalid_records": dict(sorted(invalid_records.items())),
        "sources": dict(sorted(collected["source_counts"].items())),
        "observations": len(observations),
        "runs": {
            "distinct": len(run_ids),
            "exact": exact_runs,
            "conflicted": len(conflicts),
        },
        "statuses": dict(sorted(collected["status_counts"].items())),
        "unknown_fields": dict(sorted(collected["unknown_fields"].items())),
        "conflicts": conflicts,
        "quality": _inventory_quality(conflicts, observations),
    }


def public_inventory_summary(root: Path) -> dict[str, Any]:
    """Return only aggregate counts suitable for public metrics surfaces."""
    inventory = telemetry_inventory(root)
    return {
        "schema": TELEMETRY_SCHEMA,
        "quality": inventory["quality"],
        "observations": inventory["observations"],
        "runs": inventory["runs"],
        "sources": inventory["sources"],
        "conflicts": len(inventory["conflicts"]),
        "unknown_fields": inventory["unknown_fields"],
        "invalid_records": inventory["invalid_records"],
        "markers": ["TELEMETRY_PUBLIC_AGGREGATE_SAFE"],
        "coverage": inventory["coverage"],
    }
