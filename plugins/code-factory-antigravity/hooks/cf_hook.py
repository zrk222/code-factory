"""Antigravity hook entry point. Always answers, and never blocks on an error.

PreInvocation runs before every model call, so it answers from the saved state
without loading Code Factory when nothing new is waiting. The hook command uses
-S to skip site-packages for the same reason; answer() turns them back on.
"""

import json
import os
import sys

STORE = os.path.join(".factory", "agy-findings.json")
EVENTS = ("post-tool-use", "pre-invocation", "stop")
SUBPROCESS_TIMEOUTS = {
    "post-tool-use": 8,
    "pre-invocation": 8,
    "stop": 16,
}


def nothing_waiting(payload):
    """True when no workspace holds an unreported finding for this conversation."""
    key = str(payload.get("conversationId") or "unknown")[:80]
    for root in payload.get("workspacePaths") or []:
        try:
            with open(os.path.join(root, STORE), encoding="utf-8") as handle:
                conversation = json.load(handle)["conversations"].get(key, {})
        except FileNotFoundError:
            continue
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            return False  # let Code Factory read or repair the file
        if conversation.get("pending"):
            return False
    return True


def answer(event, raw):
    if sys.flags.no_site:
        import site

        site.main()
    try:
        from factoryline.agui import antigravity_hook
    except ImportError:
        # This interpreter has no Code Factory. Use the command on PATH.
        import shutil
        import subprocess

        executable = shutil.which("factory") or "factory"
        done = subprocess.run(
            [executable, "mcp", "hook", event],
            input=raw,
            capture_output=True,
            timeout=SUBPROCESS_TIMEOUTS.get(event, 8),
            check=True,
        )
        return json.loads(done.stdout)
    return antigravity_hook(event, json.loads(raw or b"{}"))


def main(argv):
    event = argv[1] if len(argv) == 2 else ""
    result = {"decision": "allow"} if event == "stop" else {}
    try:
        if event not in EVENTS:
            raise ValueError(f"unknown hook event {event!r}")
        raw = sys.stdin.buffer.read()
        if event != "pre-invocation" or not nothing_waiting(json.loads(raw or b"{}")):
            os.environ["FACTORY_LIVE_APP"] = "antigravity"
            result = answer(event, raw)
    except Exception as exc:  # noqa: BLE001 - a broken hook must never stop the agent
        print(f"Code Factory {event} hook skipped: {exc!r}", file=sys.stderr)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
