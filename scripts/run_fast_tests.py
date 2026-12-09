"""Fast parallel pytest runner for Code Factory with slow third-party plugins disabled."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_DISABLED_PLUGINS = (
    "no:langsmith_plugin",
    "no:pytest_anchorpy",
    "no:faker",
    "no:typeguard",
    "no:xprocess",
)


def _recommended_workers(argv: list[str]) -> int:
    targets = [a for a in argv if not a.startswith("-")]
    if len(targets) == 1 and targets[0].endswith(".py"):
        return min(4, max(1, (os.cpu_count() or 2) // 2))
    return min(8, max(2, os.cpu_count() or 4))


def build_pytest_command(argv: list[str]) -> list[str]:
    has_workers = any(arg == "-n" or arg.startswith("-n") for arg in argv)
    has_collect = "--collect-only" in argv or "--co" in argv
    cmd = [sys.executable, "-m", "pytest"]
    for plugin in _DISABLED_PLUGINS:
        cmd.extend(["-p", plugin])
    if (
        not has_workers
        and not has_collect
        and importlib.util.find_spec("xdist") is not None
    ):
        workers = _recommended_workers(argv)
        if workers > 1:
            cmd.extend(["-n", str(workers), "--dist", "worksteal"])
    if not any(arg.startswith("--durations") for arg in argv) and not has_collect:
        cmd.append("--durations=10")
    cmd.extend(argv or ["tests"])
    return cmd


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = build_pytest_command(args)
    started = time.perf_counter()
    proc = subprocess.run(cmd, cwd=ROOT)
    elapsed = time.perf_counter() - started
    print(
        f"[fast-tests] finished in {elapsed:.2f}s (exit {proc.returncode})",
        file=sys.stderr,
    )
    return int(proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
