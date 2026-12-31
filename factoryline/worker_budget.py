"""Host CPU topology and bounded worker budgets for local workloads."""

from __future__ import annotations

import gc
import math
import json
import zlib
from tempfile import TemporaryDirectory
from contextlib import nullcontext
import re
import os
import shutil
import sys
import stat
from collections import deque
from pathlib import Path
from threading import Condition, Lock, local
from time import monotonic
from typing import Any
from functools import partial
from itertools import islice
import hashlib
import importlib
from contextvars import ContextVar

if os.name == "nt" or sys.platform == "darwin":
    import ctypes as c

# Embedded callers (including the daily check worker) own their outer deadlines.
_CONSOLE_BUDGET = ContextVar("console_scan_budget", default=None)
_SCAN_SECONDS = 90
_FULL_SCAN_SECONDS = 150


def _freeze_full_collection_survivors(phase, info):
    """Keep long-lived syntax trees out of later full collections."""
    if phase == "stop" and info.get("generation") == 2:
        gc.freeze()


def run_scan_child(run, *args):
    """Confine GC changes to a single disposable worker and preserve caller state."""
    hook = _freeze_full_collection_survivors
    if gc.get_freeze_count() or hook in gc.callbacks:
        return run(*args)
    gc.callbacks.append(hook)
    try:
        return run(*args)
    finally:
        gc.callbacks.remove(hook)
        gc.unfreeze()


def console_scan(main, argv):
    """Apply the console deadline for one invocation and restore the caller's budget."""
    token = _CONSOLE_BUDGET.set(_SCAN_SECONDS)
    try:
        return main(argv)
    finally:
        _CONSOLE_BUDGET.reset(token)


_SCAN_STATS = ContextVar("python_scan_stats", default=None)
_SCAN_PROGRESS = ContextVar("scan_progress", default=None)


def scan_identity(root):
    """Bind a staged capture to its real workspace, not its throwaway copy."""
    return (_SCAN_STATS.get() or {}).get("workspace") or str(root)


def _valid_retry_budget(raw, check):
    if check:
        return re.fullmatch(r"[0-9]{1,3}", raw) and 0 < int(raw) <= 300
    try:
        return 0 < float(raw) < math.inf
    except ValueError:
        return False


def strip_retry_budget(args, action):
    """Match retries across time changes only, keeping every coverage option."""
    check = action == "check"
    daily = r"--budget(?:=(?:[1-9][0-9]?|[12][0-9]{2}|300))?"
    option = daily if check else r"--time-budget(?:=.*)?"
    for i, value in enumerate(args):
        if value == "--" and not check:
            break
        if not re.fullmatch(option, value, re.DOTALL):
            continue
        _, sep, raw = value.partition("=")
        if not sep:
            raw = next(iter(args[i + 1 :]), "")
        if _valid_retry_budget(raw, check):
            del args[i : i + (1 if sep else 2)]
        return


def scan_progress(**event):
    """Publish provisional rows only from the supervised scan's coordinator."""
    active = _SCAN_PROGRESS.get()
    if active and active[0] == os.getpid():
        active[1](event)


def run_prewarm_child(run, *args):
    """Forward saved counts only. A background attempt never issues a verdict."""

    def emit(event):
        # Only _KeptScanRows._write emits a gain after an authenticated save.
        if "checkpoint_gain" in event:
            print("CF_SCAN", json.dumps(event), file=sys.stderr, flush=True)

    token = _SCAN_PROGRESS.set((os.getpid(), emit))
    try:
        return run_scan_child(run, *args)
    finally:
        _SCAN_PROGRESS.reset(token)


def scan_file_progress(path, row):
    """Keep and relay a completed file without changing its analysis result."""
    if keep := (_SCAN_STATS.get() or {}).get("keep_row"):
        keep(path, row)
    if _SCAN_PROGRESS.get() is not None:
        scan_progress(file=str(path), findings=row[1], audited=row[2] == "audited")
    return row


def _trim_scan_epoch(epoch):
    """Keep the syntax index, but evict oversized rebuildable query tables."""
    epoch._trim_count = getattr(epoch, "_trim_count", 0) + 1
    for name in (
        "provider_walks",
        "provider_parents",
        "provider_inputs",
        "terminal_events",
        "registry_candidates",
    ):
        table = getattr(epoch, name, None)
        if isinstance(table, dict) and len(table) > 64:
            table.clear()
    facts = getattr(epoch, "query_facts", None)
    for name in ("bindings", "bound_names", "valid_roots"):
        table = getattr(facts, name, None)
        if isinstance(table, dict) and len(table) > 8192:
            table.clear()


def _release_scan_chunk(epoch):
    """Trim oversized derived caches without wiping cross-file query_facts."""
    if epoch is not None and epoch.active:
        _trim_scan_epoch(epoch)
    if _freeze_full_collection_survivors in gc.callbacks:
        count = getattr(epoch, "_trim_count", 0) if epoch is not None else 0
        if count % 8 == 0:
            gc.unfreeze()
            gc.collect()
        else:
            gc.collect(0)


def _provisional_polyglot(event, validate_rows):
    """Only bounded local observations survive an interrupted scan."""
    raw = event["polyglot"]
    rows = validate_rows(raw)
    digest, leads = event.get("policy_digest"), event.get("policy_leads")
    if not rows or len(rows) != len(raw):
        return None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return None
    if type(leads) is not int or not 0 <= leads <= 256:
        return None
    fields = ("language", "sources", "local_checked")
    return {
        "state": "INCOMPLETE",
        "policy_sha256": digest,
        "local_leads": leads,
        "languages": [{k: v for k, v in row.items() if k in fields} for row in rows],
    }


class _ScanProgress:
    """Retain only completed observations. No partial batch is proof of clean code."""

    def __init__(self, stats, validate_rows=None):
        self.stats, self.validate_rows = stats, validate_rows
        self.total = self.finished = None
        self.files = {}
        self.pending_bytes = 0
        self.dispatch = {}
        self.polyglot = None

    def observe(self, line):
        if not line.startswith(b"CF_SCAN "):
            return False
        event = json.loads(line[8:])
        if "polyglot" in event and self.validate_rows:
            self.polyglot = _provisional_polyglot(event, self.validate_rows)
        known = ("phase", "kept", "python_files_reused", "checkpoint_gain")
        self.stats.update((k, event[k]) for k in known if k in event)
        for key in (
            "jobs",
            "slots",
            "retained_bytes",
            "replicas",
            "checkpoint",
            "warm_slots",
        ):
            if type(event.get(key)) is int and event[key] >= 0:
                self.dispatch[key] = event[key]
        if self.finished is not None:
            return True
        self.total = event.get("total", self.total)
        if "file" in event:
            self.pending_bytes += len(line)
            if self.pending_bytes > 16 * 1024 * 1024:
                raise ValueError(
                    "Pending file observations exceeded the capture limit."
                )
            self.files[event["file"]] = event
            self.stats["visited"] = len(self.files), self.total
        if "coverage" in event:
            self.finished = event
            self.stats.pop("visited", None)
            self.files.clear()
            self.stats["python_files_reused"] = event.get("reused", 0)
        return True

    def partial(self, budget, cleanup):
        completed = self.finished or {}
        coverage = completed.get("coverage", {})
        total = coverage.get("files_discovered", self.total)
        audited = coverage.get(
            "files_audited", sum(row["audited"] for row in self.files.values())
        )
        rows = completed.get("findings")
        if rows is None:
            rows = [item for row in self.files.values() for item in row["findings"]]
        remaining = None if total is None else max(0, total - audited)
        return {
            "schema": "factory.repo-scan.error.v1",
            "state": "INCOMPLETE",
            "verdict": "INCOMPLETE",
            **({"polyglot_progress": self.polyglot} if self.polyglot else {}),
            "deadline": {
                "seconds": budget,
                "phase": self.stats["phase"],
                "cleanup_confirmed": cleanup,
                **({"dispatch": self.dispatch.copy()} if self.dispatch else {}),
            },
            "static_security": {
                "state": "INCOMPLETE",
                "findings": rows,
                "audit_coverage": {
                    "reason": "DEADLINE",
                    "complete": False,
                    "files_audited": audited,
                    "files_discovered": total,
                    "files_remaining": remaining,
                },
            },
        }

    def worker_exit(self, budget, child):
        """Keep partial evidence and identify the failed worker exit."""
        cleaned = child["cleanup_confirmed"]
        result = self.partial(budget, cleaned)
        cause = "WORKER_EXIT" if cleaned else "CLEANUP_UNCONFIRMED"
        result["static_security"]["audit_coverage"]["reason"] = cause
        result["state"] = "INVALID"
        failure = result.pop("deadline")
        failure.update(exit_code=child["exit_code"], reason=child["reason"] or cause)
        result["worker_failure"] = failure
        return result


def _analysis_options(args):
    fields = (
        "root max_files deep full changed_default staged partition worktree worker_config oracle_evidence "
        "oracle_trust_root oracle_trust_sha256 oracle_environment_sha256 "
        "check_deps sarif no_fast_checks"
    ).split()
    return {key: getattr(args, key, None) for key in fields}


def _scan_limit(args):
    budget = getattr(args, "time_budget", None)
    if budget is None:
        console = _CONSOLE_BUDGET.get()
        if console is not None and getattr(args, "full", False):
            return _FULL_SCAN_SECONDS
        return console
    if not math.isfinite(budget) or budget <= 0:
        raise ValueError("--time-budget must be a positive finite number of seconds")
    return budget


def supervised_scan(args, stats, local, process, validate_rows=None):
    """Budget console work without nesting another deadline inside daily checks."""
    budget = _scan_limit(args)
    if budget is None:
        return local(args, stats)
    options = _analysis_options(args)
    progress = _ScanProgress(stats, validate_rows)
    package = Path(__file__).resolve().parents[1]
    worker = "from factoryline.cli_bootstrap import _scan_worker;_scan_worker()"
    launch = process._SCAN_LAUNCH + worker
    capture = options["staged"] or options["changed_default"]
    scratch = TemporaryDirectory(prefix="factory-scan-") if capture else nullcontext()
    with scratch as options["_scratch"]:
        if os.name == "nt":
            options["_scan_deadline"] = monotonic() + budget
        child = process.run_cli_detailed(
            sys.executable,
            ["-I", "-c", launch, str(package), json.dumps([options, stats["reuse"]])],
            Path.cwd(),
            timeout=budget,
            max_stream_bytes=16 * 1024 * 1024,
            stderr_line=progress.observe,
        )
    if child["reason"] == "stage timed out":
        return progress.partial(budget, child["cleanup_confirmed"])
    if not child["ok"]:
        return progress.worker_exit(budget, child)
    payload = json.loads(child["stdout"])
    if "error" in payload:
        raise ValueError(payload["error"])
    stats.update(payload["stats"])
    return payload["result"]


def seal_deadline(result, stats, digest):
    """A partial result has a separate schema and cannot authorize a baseline or a pass."""
    failure = result.get("worker_failure")
    deadline = failure or result["deadline"]
    coverage = result["static_security"]["audit_coverage"]
    audited, total = coverage["files_audited"], coverage["files_discovered"]
    remainder = (
        "inventory unfinished, remaining count unknown"
        if total is None
        else f"{audited} of {total} Python files audited, {coverage['files_remaining']} remaining"
    )
    if failure:
        stop = f"Scan worker stopped unexpectedly (exit {failure['exit_code']})"
        action = "Free memory and retry with FACTORY_SCAN_WORKERS=1 or scan a smaller folder."
        if failure["exit_code"] in (-9, 137):
            action = "The system may have run out of memory. " + action
    else:
        stop = f"BUDGET · stopped at {deadline['seconds']:g}s"
        again = "on a subfolder"
        if kept := stats.get("kept"):
            again = f"unchanged to continue after {kept} finished file(s),"
        action = f"Rerun {again} or set --time-budget SECONDS."
    if progress := result.get("polyglot_progress"):
        rows = progress["languages"]
        seen = sum(row.get("local_checked", 0) for row in rows)
        count = sum(row["sources"] for row in rows)
        remainder += (
            f". Polyglot local checks {seen}/{count}, worker coverage unverified"
        )
    result["message"] = f"{stop} during {deadline['phase']}. {remainder}. {action}"
    if not deadline["cleanup_confirmed"]:
        result["message"] += " Worker cleanup could not be confirmed."
    result["timing"] = {
        "elapsed_ms": stats["elapsed_ms"],
        "python_files_scanned": audited,
        "python_files_reused": stats["python_files_reused"],
    }
    result.pop("run_receipt_sha256", None)
    result.pop("scan_sha256", None)
    result["run_receipt_sha256"] = digest(result)
    return result


def _which_signature(name: str, path: str, hit: str) -> tuple:
    directories = [os.getcwd(), *path.split(os.pathsep)]
    stop = os.path.normcase(os.path.dirname(os.path.abspath(hit)))
    names = _which_names(name)
    signature = []
    for directory in dict.fromkeys(directories):
        signature.append(_which_candidates(directory or ".", names))
        if os.path.normcase(os.path.abspath(directory or ".")) == stop:
            break
    return tuple(signature)


def _requires_native_lookup(name: str) -> bool:
    """Defer default Windows suffixes, explicit paths and 8.3 aliases to Python."""
    return os.name == "nt" and (
        not os.getenv("PATHEXT") or bool(os.path.dirname(name)) or "~" in name
    )


def cli_command(name: str) -> str:
    """Prefer the launcher's script directory over an ambient PATH lookup."""
    launcher = Path(sys.argv[0])
    python = Path(sys.executable)
    # Keep a venv's own bin/ first even when Python is a symlink.
    script_dirs = [python.parent, python.resolve().parent]
    names = {"factory", "factory.exe", "factory.cmd", "factory-launcher.py"}
    if launcher.is_absolute() and launcher.name.lower() in names:
        script_dirs.insert(0, launcher.resolve().parent)
    for scripts in dict.fromkeys(script_dirs):
        for suffix in (".exe", ".cmd", ""):
            candidate = scripts / f"{name}{suffix}"
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return name


def _which_names(name: str) -> tuple[str, ...]:
    if os.name != "nt":
        return (name,)
    extensions = os.environ.get("PATHEXT", "").split(os.pathsep)
    return (name, *(name + extension for extension in extensions if extension))


def _which_candidates(directory: str, names: tuple[str, ...]) -> tuple[str, ...]:
    # Avoid one failed stat per PATHEXT suffix on small Windows directories.
    if len(names) > 1:
        try:
            with os.scandir(directory) as entries:
                present = set()
                for index, entry in enumerate(entries):
                    if index == 256:
                        break
                    present.add(os.path.normcase(entry.name))
                else:
                    names = tuple(n for n in names if os.path.normcase(n) in present)
        except (FileNotFoundError, NotADirectoryError):
            return ()
        except OSError:
            pass
    return tuple(
        name
        for name in names
        if os.path.isfile(candidate := os.path.join(directory, name))
        and os.access(candidate, os.X_OK)
    )


def _positive_env_int(name: str | None, *, maximum: int = 64) -> int | None:
    try:
        value = int(os.environ.get(name, "0")) if name else 0
    except ValueError:
        return None
    return min(maximum, value) if value > 0 else None


def _cgroup_cpu_limit() -> int | None:
    try:
        quota, period = map(int, Path("/sys/fs/cgroup/cpu.max").read_text().split()[:2])
        return math.ceil(quota / period) if quota > 0 and period > 0 else None
    except (OSError, ValueError):
        return None


def _cgroup_free(name):
    if sys.platform != "linux":
        return None
    try:
        usage = Path("/sys/fs/cgroup") / name
        maximum = int(usage.with_suffix(".max").read_text())
        return max(0, maximum - int(usage.with_suffix(".current").read_text()))
    except (OSError, ValueError):
        return None


def _effective_cpu_count() -> tuple[int, int, bool]:
    logical = effective = max(1, os.cpu_count() or 1)
    if os.name == "nt":
        process, system = c.c_size_t(), c.c_size_t()
        if c.windll.kernel32.GetProcessAffinityMask(
            c.c_void_p(-1), c.byref(process), c.byref(system)
        ):
            effective = min(logical, process.value.bit_count() or logical)
    elif hasattr(os, "sched_getaffinity"):
        try:
            effective = min(logical, max(1, len(os.sched_getaffinity(0))))
        except OSError:
            pass
    if sys.platform == "linux":
        effective = min(effective, _cgroup_cpu_limit() or effective)
    return logical, effective, effective < logical


_sample_lock = Lock()
_previous: tuple[float, tuple[int, int] | None] | None = None
_last_pressure: tuple[int | None, int | None] = (None, None)
_pool_slots = Condition()
_waiting_workers: deque[object] = deque()
_running_workers = 0
_reserved_threads = 0
_pool_worker = local()


def _darwin_stats(flavor: int) -> tuple[int, ...]:
    """Read Mach HOST_VM_INFO (2) or HOST_CPU_LOAD_INFO (3) without a subprocess."""
    try:
        lib = c.CDLL("/usr/lib/libSystem.B.dylib")
        task = c.c_uint.in_dll(lib, "mach_task_self_")
        values = (c.c_uint * 16)()
        count = c.c_uint(len(values))
        host = lib.mach_host_self()
        try:
            status = lib.host_statistics(host, flavor, values, c.byref(count))
        finally:
            lib.mach_port_deallocate(task, host)
    except (AttributeError, ValueError) as exc:
        raise OSError("Mach counters unavailable") from exc
    if status or count.value < 4:
        raise OSError("Invalid Mach counters")
    return tuple(values[:4])


def _memory_headroom_mib() -> int | None:
    """Available physical memory, bounded by the remaining cgroup v2 allowance."""
    if os.name == "nt":
        # MEMORYSTATUSEX has two DWORDs followed by seven DWORDLONGs.
        state = (c.c_uint64 * 8)()
        state[0] = c.sizeof(state)
        if not c.windll.kernel32.GlobalMemoryStatusEx(state):
            return None
        return min(state[2], state[4]) >> 20  # Physical and remaining commit.
    if sys.platform == "darwin":
        try:
            free, _, inactive, _ = _darwin_stats(2)
            return (free + inactive) * os.sysconf("SC_PAGE_SIZE") >> 20
        except (OSError, ValueError):
            return None
    limits = []
    try:
        for row in Path("/proc/meminfo").read_text().splitlines():
            if row.startswith("MemAvailable:"):
                limits.append(int(row.split()[1]) // 1024)
                break
    except (OSError, ValueError, IndexError):
        pass
    if (remaining := _cgroup_free("memory")) is not None:
        limits.append(remaining >> 20)
    return min(limits, default=None)


def _cpu_times() -> tuple[int, int]:
    """Return cumulative total and idle ticks without a polling sleep."""
    if os.name == "nt":
        idle, kernel, user = c.c_uint64(), c.c_uint64(), c.c_uint64()
        times = c.windll.kernel32.GetSystemTimes
        if not times(c.byref(idle), c.byref(kernel), c.byref(user)):
            raise OSError("CPU counters unavailable")
        return kernel.value + user.value, idle.value
    if sys.platform == "darwin":
        counts = _darwin_stats(3)
        return sum(counts), counts[2]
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
            counters = _cpu_times()
        except (OSError, ValueError, IndexError):
            counters = None
        if _previous and _previous[1] and counters and now - _previous[0] <= 30:
            span = counters[0] - _previous[1][0]
            free = counters[1] - _previous[1][1]
            if 0 <= free <= span and span:
                busy = round(100 * (span - free) / span)
        _previous = now, counters
        _last_pressure = _memory_headroom_mib(), busy
        return _last_pressure


_PROCESS_SLOT_MIB = 768


def _scan_warmup_slots(workers, size, wire_limit):
    """Leave room for the parent to expand the same source into a syntax model."""
    if size <= wire_limit:
        return workers
    profile = cpu_kernel_profile()
    free = profile["worker_budget_mib"] - profile["reserved_mib"]
    slots = free // _PROCESS_SLOT_MIB - math.ceil(size / wire_limit)
    return min(workers, max(1, slots))


def cpu_kernel_profile() -> dict[str, Any]:
    """Return bounded host CPU topology and worker-pool budgets per workload class."""
    logical, effective, constrained = _effective_cpu_count()
    limits = map(_positive_env_int, ("FACTORY_WORKERS", "FACTORY_CPU_QUOTA"))
    override = min(filter(None, limits), default=None)
    memory, busy = _pressure()
    active = min(override or effective, effective)
    if busy is not None:
        # Discount our own workers to avoid throttling the pool as it fills.
        own = round(100 * min(_running_workers, effective) / effective)
        outside = max(0, busy - own)
        # Allow light contention, then taper before the high-pressure cutoff.
        idle_share = (100 - outside) / (100 if outside >= 85 else 75)
        active = max(1, min(active, math.ceil(effective * idle_share)))
    # Reserve 2 GiB or a quarter of free headroom, whichever is larger.
    budget = min(16384, memory) if memory is not None else 2048
    reserve = max(2048, budget // 4)
    heavy = max(1, (budget - reserve) // _PROCESS_SLOT_MIB)
    io_limit = max(2, min(16, (budget - 512) // 384))
    task_slots = _cgroup_free("pids")
    # Reserve Linux task slots for pool management or child pipe readers.
    pool = min(16, heavy, active)
    sub = min(pool, active if active <= 4 else max(4, active // 2))
    if task_slots is not None:
        pool, sub = min(pool, max(1, task_slots - 3)), min(sub, max(1, task_slots // 3))
    return {
        "logical_cpus": logical,
        "effective_cpus": effective,
        "affinity_constrained": constrained,
        "override": override,
        "available_mib": memory,
        "busy_percent": busy,
        "worker_budget_mib": budget,
        "reserved_mib": reserve,
        "cpu_bound": min(heavy, active),
        "task_slots": task_slots,
        "subprocess": sub,
        "io_bound": max(2, min(io_limit, active * 2)),
        "process_pool": pool,
    }


def _disk_free_mib(root, issues):
    try:
        free = shutil.disk_usage(root).free >> 20
    except OSError:
        return None
    if free < 512:
        issues["disk"] = "Check free disk space before writing audit evidence."
    return free


def machine_guidance(root="."):
    """Report scan ceilings. Source size and startup cost may reduce actual jobs."""
    p, issues = cpu_kernel_profile().copy(), {}
    cap = _positive_env_int("FACTORY_SCAN_WORKERS") or 64
    for key in ("process_pool", "subprocess", "io_bound", "cpu_bound"):
        p[key] = min(p[key], cap)
    if p["worker_budget_mib"] - p["reserved_mib"] < 2 * _PROCESS_SLOT_MIB:
        issues["memory"] = "Run one scan at a time until more memory is available."
    if (p["busy_percent"] or 0) >= 85:
        issues["cpu"] = "Defer concurrent scans while CPU use is high."
    if p["task_slots"] is not None and p["task_slots"] < 6:
        issues["tasks"] = "Wait for container task slots before launching workers."
    free = _disk_free_mib(root, issues)
    p.update(reasons=list(issues), recommendations=list(issues.values()))
    return dict(p, disk_free_mib=free, state="CONSTRAINED" if issues else "READY")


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
    return workers if items is None else min(workers, items)


def shared_resource_budget(
    active_bricks: int,
    *,
    model_tokens: int | None = None,
    brick_index: int | None = None,
) -> dict[str, int | None]:
    """Advise an equal share, including the remainder for an indexed brick."""
    profile = cpu_kernel_profile()
    bricks, divisor = max(0, active_bricks), max(1, active_bricks)
    if brick_index is not None and not 0 <= brick_index < bricks:
        raise ValueError("brick_index must identify an active brick")

    def share(total: int | None) -> int | None:
        if total is None:
            return None
        base, extra = divmod(max(0, total), divisor)
        return base + int(brick_index is not None and brick_index < extra)

    memory = None
    if profile["available_mib"] is not None:
        memory = profile["worker_budget_mib"] - profile["reserved_mib"]
    return {
        "active_bricks": bricks,
        "cpu_workers_per_brick": share(profile["cpu_bound"]),
        "subprocess_workers_per_brick": share(profile["subprocess"]),
        "memory_mib_per_brick": share(memory),
        "model_tokens_per_brick": share(model_tokens),
    }


_next_sample = 0.0
_capacity: dict[str, Any] = {}


def _pool_profile(*, fresh=False):
    """Called under the pool condition. Queued tasks share a recent host sample."""
    global _capacity, _next_sample
    now = monotonic()
    if fresh or now >= _next_sample:
        _capacity, _next_sample = cpu_kernel_profile(), now + 0.25
    return _capacity


def ordered_work(
    fn, items, workers: int, *, batch_size: int = 1, kind="io_bound", check=None
):
    """Bound ordered work. A supplied deadline check must only read the clock."""

    if getattr(_pool_worker, "active", False):
        for item in items:
            if check:
                check()
            yield fn(item)
        return

    if workers > 1 and batch_size > 1:
        source = iter(items)
        groups = iter(lambda: tuple(islice(source, batch_size)), ())
        for batch in ordered_work(
            lambda group: list(map(fn, group)), groups, workers, kind=kind, check=check
        ):
            yield from batch
        return
    yield from _ordered_pool(
        partial(_run_worker, fn, kind, check), items, workers, kind
    )


def pack_scan_sources(retained, workers):
    """Use level 4 to fit large source sets under the wire cap, preserving order."""

    def pack(item):
        path, data = item
        return path, (len(data), hashlib.sha256(data).digest()), zlib.compress(data, 4)

    bindings, packed = {}, {}
    rows = ordered_work(
        pack, retained.items(), min(4, workers), kind="cpu_bound", batch_size=4
    )
    for path, binding, blob in rows:
        bindings[path], packed[path] = binding, blob
    return bindings, packed


def _run_worker(fn, kind, check, item):
    global _running_workers
    ticket = object()
    with _pool_slots:
        _waiting_workers.append(ticket)
        try:

            def ready():
                if check:
                    check()
                first = _waiting_workers[0] is ticket
                return first and _running_workers < _pool_profile()[kind]

            while not _pool_slots.wait_for(ready, timeout=0.25):
                continue
            _running_workers += 1
        finally:
            _waiting_workers.remove(ticket)
            _pool_slots.notify_all()
    _pool_worker.active = True
    try:
        return fn(item)
    finally:
        _pool_worker.active = False
        with _pool_slots:
            _running_workers -= 1
            _pool_slots.notify_all()


def _ordered_pool(run, items, workers: int, kind):
    """Reserve threads for the iterator lifetime, execution slots only while busy."""
    global _reserved_threads
    requested, source, done = workers, iter(items), object()
    while True:
        with _pool_slots:
            limit = _pool_profile(fresh=True)[kind]
            workers = max(1, min(requested, limit - _reserved_threads))
            if workers > 1:
                _reserved_threads += workers
                break
        # Under pressure, run one item in order, then look at capacity again so
        # a long queue grows back instead of staying serial to the end.
        item = next(source, done)
        if item is done:
            return
        yield run(item)
    try:
        yield from _worker_results(run, source, workers, kind)
    finally:
        with _pool_slots:
            _reserved_threads -= workers


def _worker_results(run, items, workers, kind):
    from concurrent.futures import ThreadPoolExecutor

    source = iter(items)
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cf-work") as pool:
        pending = deque()
        while True:
            with _pool_slots:
                profile = _pool_profile()
            # Drain in order when capacity drops. Never exceed the reservation.
            prefetch = 2 if (profile["available_mib"] or 0) >= 4096 else 1
            window = min(workers, profile[kind]) * prefetch
            for item in islice(source, max(0, window - len(pending))):
                pending.append(pool.submit(run, item))
            if not pending:
                break
            yield pending.popleft().result()


_SPAWN_POOL_LOCK = Lock()
_SPAWN_POOL: Any = None
_SPAWN_POOL_FAILURE: str | None = None
_SCAN_REPLICA_BYTES = 0


def _init_scan_replica(size: int) -> None:
    """Allow reuse of one already budgeted snapshot in this disposable scan worker."""
    global _SCAN_REPLICA_BYTES
    _SCAN_REPLICA_BYTES = size


def spawn_pool_failure() -> str | None:
    """Why a spawn pool failed in this process. Later work then stays serial."""
    return _SPAWN_POOL_FAILURE


def spawn_pool_running() -> bool:
    """A running pool has paid its process start-up already."""
    return _SPAWN_POOL is not None


def persistent_spawn_pool(workers: int, replica_bytes: int | None = None):
    """Reuse one spawn pool. Non-fork pools start processes only as work arrives."""
    import atexit
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor

    global _SPAWN_POOL
    with _SPAWN_POOL_LOCK:
        if _SPAWN_POOL is not None:
            return _SPAWN_POOL
        stats = _SCAN_STATS.get() or {}
        bounded = "_scan_deadline" in stats
        limit = min(workers, 8, os.cpu_count() or 2) if bounded else 8
        prescan = stats.get("_prescan") if bounded else None
        if replica_bytes is None:
            replica_bytes = sum(map(len, prescan[2][0].values())) if prescan else 0
        size = int(replica_bytes)
        context = multiprocessing.get_context("spawn")
        pool = ProcessPoolExecutor(
            limit, mp_context=context, initializer=_init_scan_replica, initargs=(size,)
        )
        _SPAWN_POOL = pool
        atexit.unregister(retire_spawn_pool)
        atexit.register(retire_spawn_pool)
    return pool


def retire_spawn_pool(reason: str | None = None, *, expected=...) -> None:
    """Stop the pool. A reason keeps spawn pools off for the rest of the process."""
    global _SPAWN_POOL, _SPAWN_POOL_FAILURE
    with _SPAWN_POOL_LOCK:
        if expected is not ... and _SPAWN_POOL is not expected:
            return
        current, _SPAWN_POOL = _SPAWN_POOL, None
        if reason is not None:
            _SPAWN_POOL_FAILURE = reason
    if current is not None:
        current.shutdown(wait=False, cancel_futures=True)


_NATIVE_ACCEL_FAILED: str | None = None
_AST_MODULE = object()


def _note_native_failure(exc):
    global _NATIVE_ACCEL_FAILED
    with _SPAWN_POOL_LOCK:
        _NATIVE_ACCEL_FAILED = type(exc).__name__


def _native_mod():
    """Return optional compiled Rust `_cf_fast` extension if installed and healthy."""
    with _SPAWN_POOL_LOCK:
        if _NATIVE_ACCEL_FAILED is not None:
            return None
    try:
        mod = sys.modules.get("_cf_fast") or importlib.import_module("_cf_fast")
        if not all(
            callable(getattr(mod, n, None))
            for n in ("python_file_stats_parallel", "sha256_files_parallel")
        ):
            raise AttributeError("Incomplete native API")
        return mod
    except Exception as exc:
        if not isinstance(exc, ModuleNotFoundError) or exc.name != "_cf_fast":
            _note_native_failure(exc)
    return None


def _ast_accelerator():
    """Probe once per module identity, including when the extension is absent."""
    global _AST_MODULE
    if _NATIVE_ACCEL_FAILED is not None:
        return None
    if sys.modules.get("_cf_fast") is not _AST_MODULE:
        _AST_MODULE = _native_mod()
    return _AST_MODULE


def native_clear_sidecars(tree, enroll):
    """Only a preflight refusal can safely retry cleanup in Python."""
    import ast

    from . import _ORIG_AST_WALK, _ORIG_ITER_CHILD_NODES, _ORIG_ITER_FIELDS

    if (
        ast.walk is not _ORIG_AST_WALK
        or ast.iter_child_nodes is not _ORIG_ITER_CHILD_NODES
        or ast.iter_fields is not _ORIG_ITER_FIELDS
    ):
        return False
    clear = getattr(_ast_accelerator(), "clear_ast_sidecars", None)
    if clear is None:
        return False
    result = clear(tree, enroll)
    if type(result) is not bool:
        raise ValueError("Invalid native sidecar cleanup result")
    return result


def native_ast_result(operation, tree, *args):
    """A missing method, unsupported tree or failed acceleration uses Python."""
    fn = getattr(_ast_accelerator(), operation, None)
    if fn is None:
        return None
    try:
        result = fn(tree, *args)
        if result is None:
            return None
        if operation == "structural_ast_fingerprint":
            return _batch_value(result, False)
        return _checked_walk(operation, tree, result, args)
    except (MemoryError, RecursionError):
        raise
    except ValueError as exc:
        if str(exc).startswith("cyclic"):
            raise
        _note_native_failure(exc)
        return None
    except Exception as exc:
        _note_native_failure(exc)
        return None


def _checked_walk(operation, tree, result, args):
    if operation == "fast_ast_nodes":
        ok, nodes = result
        if ok is False or nodes is None:
            return None
        limit = args[0]
        if (
            ok is True
            and type(nodes) is list
            and (limit is None or len(nodes) <= limit)
        ):
            if nodes and nodes[0] is tree:
                return nodes
    else:
        nodes, parents = result
        if (
            type(nodes) is tuple
            and nodes
            and nodes[0] is tree
            and type(parents) is dict
        ):
            return nodes, parents
    raise ValueError("Invalid native AST result")


def native_accelerator_status() -> dict[str, Any]:
    """Report the actual runtime. Never leak loader diagnostics to a viewer."""
    mod = _native_mod()
    try:
        ver = mod.version() if mod is not None else None
        if mod is not None and (not isinstance(ver, str) or not ver.strip()):
            raise ValueError("Invalid version")
    except Exception as exc:
        _note_native_failure(exc)
        mod = ver = None
    with _SPAWN_POOL_LOCK:
        reason = _NATIVE_ACCEL_FAILED
    return {
        "schema": "factory.native-accelerator.v1",
        "backend": "rust" if mod is not None else "python",
        "available": mod is not None,
        "version": str(ver) if ver else None,
        "fallback_reason": reason,
        "fail_closed_fallback": True,
    }


def _batch_value(value, stats):
    if stats:
        if type(value) is not tuple or len(value) != 2:
            raise ValueError("Invalid native file statistics")
        lines, digest = value
        if type(lines) is not int or lines < 0:
            raise ValueError("Invalid native line count")
    else:
        digest = value
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Invalid native file digest")
    return value


def _file_batch(paths, *, stats):
    """Require one ordered result per input. Recompute the entire batch on failure."""

    names = list(dict.fromkeys(str(Path(p)) for p in paths))
    method = "python_file_stats_parallel" if stats else "sha256_files_parallel"
    fn = getattr(_native_mod(), method, None) if len(names) >= 8 else None
    if callable(fn):
        try:
            result = {}
            for expected, (path, value) in zip(names, fn(names.copy()), strict=True):
                if path != expected or value is None:
                    raise ValueError("Incomplete or out-of-order native batch")
                result[path] = _batch_value(value, stats)
            return result
        except Exception as exc:
            _note_native_failure(exc)
    result = {}
    for name in names:
        try:
            data = Path(name).read_bytes()
        except OSError:
            continue
        digest = hashlib.sha256(data).hexdigest()
        result[name] = (
            (data.count(b"\n") + int(bool(data) and not data.endswith(b"\n")), digest)
            if stats
            else digest
        )
    return result


def fast_sha256_files(paths) -> dict[str, str]:
    """Hash files via optional Rust Rayon `_cf_fast` with fail-closed pure-Python fallback."""
    return _file_batch(paths, stats=False)


def fast_python_file_stats(paths) -> dict[str, tuple[int, str]]:
    """Compute (line_count, sha256) via optional Rust Rayon `_cf_fast` with Python fallback."""
    return _file_batch(paths, stats=True)


def _scan_auth_key(workspace):
    """Never trust a key in the checkout or in the configurable cache directory."""
    home = Path.home().resolve() / ".factoryline"
    if home.resolve() != home or home.is_relative_to(workspace):
        return None
    home.mkdir(mode=0o700, exist_ok=True, parents=True)
    path = home / "python-scan-v1.key"
    try:
        with os.fdopen(
            os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            ),
            "wb",
        ) as f:
            f.write(os.urandom(32))
    except FileExistsError:
        pass
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or path.resolve() != path:
        return None
    if os.name != "nt" and (meta.st_uid != os.getuid() or meta.st_mode & 0o077):
        return None
    key = path.read_bytes() if meta.st_size == 32 else b""
    return key if len(key) == 32 else None


def walk_with_parents(tree, parents):
    """Keep the last parent of each repeated node, matching ast.walk order."""
    import ast

    nodes = [tree]
    append, ast_cls, list_cls = nodes.append, ast.AST, list
    missing = object()
    for parent in nodes:
        ndict = parent.__dict__
        for field in parent._fields:
            val = ndict.get(field, missing)
            if val is missing:
                val = getattr(parent, field, None)
            if isinstance(val, ast_cls):
                append(val)
                parents[id(val)] = parent
            elif isinstance(val, list_cls):
                for child in val:
                    if isinstance(child, ast_cls):
                        append(child)
                        parents[id(child)] = parent
    return nodes
