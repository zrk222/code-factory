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
from contextlib import contextmanager


def canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


@contextmanager
def session_lock(target: Path):
    """Bound lock contention. Closing the descriptor releases the OS lock."""
    deadline = time.monotonic() + 3
    with (target / ".lock").open("a+b") as stream:
        stream.seek(0)
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if (
                    exc.errno not in {errno.EACCES, errno.EAGAIN}
                    or time.monotonic() >= deadline
                ):
                    raise
                time.sleep(0.01)
        yield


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
    prior = json.loads((target / name).read_text(encoding="utf-8"))
    return index, prior["event_sha256"]


def main() -> int:
    event = sys.argv[1] if len(sys.argv) == 2 else "unknown"
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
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
        fd, temporary = tempfile.mkstemp(prefix=".event-", dir=target)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical(record) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
