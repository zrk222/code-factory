"""Host CPU topology and bounded worker budgets for local workloads."""

from __future__ import annotations

import math
import os
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Any


def _positive_env_int(name: str | None, *, maximum: int = 64) -> int | None:
    if not name:
        return None
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return max(1, min(maximum, value)) if value > 0 else None


def _cgroup_cpu_limit() -> int | None:
    try:
        raw = Path("/sys/fs/cgroup/cpu.max").read_text(encoding="utf-8").split()
    except OSError:
        return None
    if len(raw) < 2 or raw[0] == "max":
        return None
    try:
        quota, period = int(raw[0]), int(raw[1])
    except ValueError:
        return None
    return max(1, math.ceil(quota / period)) if quota > 0 and period > 0 else None


def _effective_cpu_count() -> tuple[int, int, bool]:
    logical = max(1, os.cpu_count() or 1)
    effective = logical
    affinity_constrained = False
    if os.name == "nt":
        import ctypes as c

        process, system = c.c_size_t(), c.c_size_t()
        if c.windll.kernel32.GetProcessAffinityMask(
            c.c_void_p(-1), c.byref(process), c.byref(system)
        ):
            effective = min(logical, process.value.bit_count() or logical)
        return logical, effective, effective < logical
    if hasattr(os, "sched_getaffinity"):
        try:
            affinity = max(1, len(os.sched_getaffinity(0)))
            if affinity < effective:
                effective = affinity
                affinity_constrained = True
        except OSError:
            pass
    cgroup = _cgroup_cpu_limit()
    if cgroup is not None and cgroup < effective:
        effective = cgroup
        affinity_constrained = True
    return logical, max(1, effective), affinity_constrained


_sample_lock = Lock()
_previous: tuple[float, int, int] | None = None
_last_pressure: tuple[int | None, int | None] = (None, None)


def _memory_headroom_mib() -> int | None:
    """Available physical memory, bounded by the remaining cgroup v2 allowance."""
    if os.name == "nt":
        import ctypes as c

        # MEMORYSTATUSEX has two DWORDs followed by seven DWORDLONGs.
        state = (c.c_uint64 * 8)()
        state[0] = c.sizeof(state)
        if not c.windll.kernel32.GlobalMemoryStatusEx(state):
            return None
        return min(state[2], state[4]) >> 20  # Physical and remaining commit.
    limits = []
    try:
        for row in Path("/proc/meminfo").read_text().splitlines():
            if row.startswith("MemAvailable:"):
                limits.append(int(row.split()[1]) // 1024)
                break
    except (OSError, ValueError, IndexError):
        pass
    try:
        root = Path("/sys/fs/cgroup")
        maximum = int((root / "memory.max").read_text())
        limits.append(
            max(0, maximum - int((root / "memory.current").read_text())) >> 20
        )
    except (OSError, ValueError):
        pass
    return min(limits) if limits else None


def _cpu_times() -> tuple[int, int]:
    """Return cumulative total and idle ticks without a polling sleep."""
    if os.name == "nt":
        import ctypes as c

        idle, kernel, user = c.c_uint64(), c.c_uint64(), c.c_uint64()
        if not c.windll.kernel32.GetSystemTimes(
            c.byref(idle), c.byref(kernel), c.byref(user)
        ):
            raise OSError("CPU counters unavailable")
        return kernel.value + user.value, idle.value
    with Path("/proc/stat").open() as source:
        ticks = [int(n) for n in source.readline().split()[1:9]]
    return sum(ticks), ticks[3]


def _pressure() -> tuple[int | None, int | None]:
    global _previous, _last_pressure
    with _sample_lock:
        now = monotonic()
        if _previous and now - _previous[0] < 0.25:
            return _last_pressure
        busy = None
        try:
            total, idle = _cpu_times()
            if _previous and now - _previous[0] <= 30:
                span = total - _previous[1]
                free = idle - _previous[2]
                if 0 <= free <= span and span:
                    busy = round(100 * (span - free) / span)
        except (OSError, ValueError, IndexError):
            total = idle = 0
        _previous = now, total, idle
        _last_pressure = _memory_headroom_mib(), busy
        return _last_pressure


def cpu_kernel_profile() -> dict[str, Any]:
    """Return bounded host CPU topology and worker-pool budgets per workload class."""
    logical, effective, constrained = _effective_cpu_count()
    override = _positive_env_int("FACTORY_WORKERS") or _positive_env_int(
        "FACTORY_CPU_QUOTA"
    )
    memory, busy = _pressure()
    active = min(override or effective, effective)
    if busy is not None and busy >= 85:
        active = max(1, min(active, math.ceil(effective * (100 - busy) / 100)))
    # Plan like an 8 GiB laptop. Leave 2 GiB for the OS and IDE before
    # admitting concurrent children. Unknown headroom permits one heavy job.
    budget = min(8192, memory) if memory is not None else 2048
    heavy = max(1, (budget - 2048) // 768)
    io_limit = max(2, min(16, (budget - 512) // 384))
    sub_workers = active if active <= 4 else max(4, active // 2)
    return {
        "logical_cpus": logical,
        "effective_cpus": effective,
        "affinity_constrained": constrained,
        "override": override,
        "available_mib": memory,
        "busy_percent": busy,
        "worker_budget_mib": budget,
        "cpu_bound": min(heavy, active),
        "subprocess": max(1, min(16, heavy, sub_workers)),
        "io_bound": max(2, min(io_limit, active * 2)),
        "process_pool": max(1, min(16, heavy, active)),
    }


def optimal_worker_count(
    kind: str = "io_bound",
    *,
    items: int | None = None,
    env_var: str | None = None,
    cap: int = 32,
) -> int:
    """Compute bounded worker count from kernel CPU affinity and workload class."""
    if items is not None and items <= 1:
        return max(0, items)
    if cap <= 1:
        return 1
    profile = cpu_kernel_profile()
    base = int(profile.get(kind, profile["io_bound"]))
    workers = max(1, min(cap, base, _positive_env_int(env_var) or cap))
    if items is not None:
        return 0 if items <= 0 else min(workers, items)
    return workers


def ordered_work(fn, items, workers: int, *, batch_size: int = 1):
    """Bound outstanding work and preserve input order, including exceptions."""
    if workers <= 1:
        yield from map(fn, items)
        return
    from collections import deque
    from concurrent.futures import ThreadPoolExecutor
    from itertools import islice

    if batch_size > 1:
        source = iter(items)
        groups = iter(lambda: tuple(islice(source, batch_size)), ())
        for batch in ordered_work(lambda group: list(map(fn, group)), groups, workers):
            yield from batch
        return
    source = iter(items)
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cf-work") as pool:
        available, _ = _pressure()
        window = workers * (2 if available is not None and available >= 4096 else 1)
        pending = deque(pool.submit(fn, item) for item in islice(source, window))
        while pending:
            yield pending.popleft().result()
            for item in islice(source, 1):
                pending.append(pool.submit(fn, item))
