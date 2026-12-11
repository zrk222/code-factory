"""Host CPU topology and bounded worker budgets for local workloads."""

from __future__ import annotations

import math
import os
from pathlib import Path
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


def cpu_kernel_profile() -> dict[str, Any]:
    """Return bounded host CPU topology and worker-pool budgets per workload class."""
    logical, effective, constrained = _effective_cpu_count()
    override = _positive_env_int("FACTORY_WORKERS") or _positive_env_int(
        "FACTORY_CPU_QUOTA"
    )
    active = override if override is not None else effective
    sub_workers = active if active <= 4 else max(4, active // 2)
    return {
        "logical_cpus": logical,
        "effective_cpus": effective,
        "affinity_constrained": constrained,
        "override": override,
        "cpu_bound": max(1, min(16, active)),
        "subprocess": max(1, min(16, sub_workers)),
        "io_bound": max(2, min(32, active * 2)),
        "process_pool": max(1, min(16, active)),
    }


def optimal_worker_count(
    kind: str = "io_bound",
    *,
    items: int | None = None,
    env_var: str | None = None,
    cap: int = 32,
) -> int:
    """Compute bounded worker count from kernel CPU affinity and workload class."""
    profile = cpu_kernel_profile()
    base = int(profile.get(kind, profile["io_bound"]))
    explicit = _positive_env_int(env_var)
    if explicit is not None:
        base = explicit
    workers = max(1, min(cap, base))
    if items is not None:
        return 0 if items <= 0 else min(workers, items)
    return workers
