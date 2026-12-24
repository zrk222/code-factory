"""Store a bounded hash-chain of Claude Code hook envelopes.

The hook intentionally does not copy prompts, tool arguments, output, or
environment values.  Use ``factory wrap`` for the admitted execution,
validator, and Agent License receipts; this trace only makes Claude Code's
PreToolUse and Stop boundaries visible.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from contextlib import contextmanager, suppress


def canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


# Give up when no event has been saved for this long: the writer is stuck.
_STALLED_SECONDS = 3.0
# Never hold up the session for longer than this, however long the queue is.
_LONGEST_WAIT = 12.0


def _try_lock(stream) -> bool:
    """Take the lock now, or say that another event holds it."""
    try:
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EAGAIN}:
            return False
        raise
    return True


def _unlock(stream) -> None:
    """Release at once. Windows may take its time when a file is only closed."""
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream, fcntl.LOCK_UN)


def _wait_for_lock(stream, target: Path) -> None:
    """Keep waiting while the events ahead are still being saved."""
    started = moved = time.monotonic()
    saved = target.stat().st_mtime_ns
    while not _try_lock(stream):
        now = time.monotonic()
        latest = target.stat().st_mtime_ns
        if latest != saved:
            saved, moved = latest, now
        if now - moved >= _STALLED_SECONDS or now - started >= _LONGEST_WAIT:
            raise TimeoutError("another event is still being recorded")
        time.sleep(0.01)


@contextmanager
def session_lock(target: Path):
    """Bound lock contention. Closing the descriptor releases the OS lock."""
    with (target / ".lock").open("a+b") as stream:
        _wait_for_lock(stream, target)
        try:
            yield
        finally:
            # Closing still frees the lock, so never hide the writer's own error.
            with suppress(OSError):
                _unlock(stream)


def _tail(target: Path) -> tuple[int, str | None]:
    """Use the highest sequence even if earlier events were archived."""
    with os.scandir(target) as files:
        index, name = max(
            (
                (int(prefix), item.name)
                for item in files
                if item.name.endswith(".json")
                and (prefix := item.name.partition("-")[0]).isdecimal()
            ),
            default=(0, ""),
        )
    if not name:
        return 0, None
    try:
        prior = json.loads((target / name).read_text(encoding="utf-8"))
        sha = prior["event_sha256"] if isinstance(prior, dict) else None
        if not isinstance(sha, str):
            raise ValueError("missing event_sha256")
        return index, sha
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(
            f"Code Factory session recorder: ignoring corrupt tail {name}: {exc!r}",
            file=sys.stderr,
        )
        return index, None


_LINK_FALLBACK_ERRNOS = {
    code
    for name in ("EXDEV", "EPERM", "EACCES", "ENOTSUP", "EOPNOTSUPP", "EINVAL")
    if (code := getattr(errno, name, None)) is not None
}


def _commit_record(temporary: str, path: Path, data: bytes) -> None:
    try:
        os.link(temporary, path)
        return
    except OSError as exc:
        if exc.errno not in _LINK_FALLBACK_ERRNOS and not getattr(
            exc, "winerror", None
        ):
            raise
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def main() -> int:
    event = sys.argv[1] if len(sys.argv) == 2 else "unknown"
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    try:
        root = Path(os.environ.get("CLAUDE_PROJECT_DIR", os.getcwd())).resolve()
        session_id = str(payload.get("session_id", "unidentified"))
        session_key = hashlib.sha256(
            session_id.encode("utf-8", errors="replace")
        ).hexdigest()[:24]
        target = root / ".factory" / "session-recorder" / "claude-hooks" / session_key
        target.mkdir(parents=True, exist_ok=True)
        with session_lock(target):
            index, previous = _tail(target)
            tool_name = (
                payload.get("tool_name")
                if isinstance(payload.get("tool_name"), str)
                else None
            )
            tool_input = (
                payload.get("tool_input")
                if isinstance(payload.get("tool_input"), dict)
                else {}
            )
            core = {
                "schema": "factory.claude-hook-event.v1",
                "event": event,
                "recorded_at": datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                "session_key": session_key,
                "tool_name": tool_name,
                "tool_input_sha256": digest(tool_input),
                "previous_event_sha256": previous,
                "authority": {
                    "observation": True,
                    "execution": False,
                    "approval": False,
                    "sandboxing": False,
                },
                "scope_limits": [
                    "No prompt, tool input, tool output, credential, or environment value is retained.",
                    "This hook trace is not a governed run receipt; use factory wrap for admission, validation, and licensing.",
                ],
            }
            record = {**core, "event_sha256": digest(core)}
            event_name = re.sub(r"[^a-z0-9-]+", "-", event.lower())
            path = target / f"{index + 1:06d}-{event_name}.json"
            data = canonical(record) + b"\n"
            fd, temporary = tempfile.mkstemp(prefix=".event-", dir=target)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                _commit_record(temporary, path, data)
            finally:
                Path(temporary).unlink(missing_ok=True)
    except Exception as exc:  # noqa: BLE001 - a broken hook must never block Claude Code
        print(
            f"Code Factory session recorder skipped {event}: {exc!r}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
