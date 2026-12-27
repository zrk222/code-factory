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
import sys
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


def strip_retry_budget(args, action):
    """Match retries across time changes only, keeping every coverage option."""
    if action == "check":
        _strip_retry_budget(args)
        return
    for i, value in enumerate(args):
        if value == "--":
            break
        name, sep, raw = value.partition("=")
        if name != "--time-budget":
            continue
        if not sep:
            raw = next(iter(args[i + 1 :]), "")
        try:
            seconds = float(raw)
        except ValueError:
            return
        if math.isfinite(seconds) and seconds > 0:
            del args[i : i + (1 if sep else 2)]
        return


def _strip_retry_budget(args):
    for i, arg in enumerate(args):
        if arg == "--budget" and i + 1 < len(args):
            if (
                re.fullmatch(r"[0-9]{1,3}", args[i + 1])
                and 1 <= int(args[i + 1]) <= 300
            ):
                del args[i : i + 2]
            break
        if re.fullmatch(r"--budget=(?:[1-9][0-9]?|[12][0-9]{2}|300)", arg):
            del args[i]
            break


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


class _ScanProgress:
    """Retain only completed observations. No partial batch is proof of clean code."""

    def __init__(self, stats):
        self.stats = stats
        self.total = self.finished = None
        self.files = {}
        self.pending_bytes = 0
        self.dispatch = {}

    def observe(self, line):
        if not line.startswith(b"CF_SCAN "):
            return False
        event = json.loads(line[8:])
        known = ("phase", "kept", "python_files_reused", "checkpoint_gain")
        self.stats.update((k, event[k]) for k in known if k in event)
        for key in ("jobs", "slots", "retained_bytes"):
            if type(event.get(key)) is int and event[key] >= 0:
                self.dispatch[key] = event[key]
        if self.finished is not None:
            return True
        if "total" in event:
            self.total = event["total"]
        if "file" in event:
            self.pending_bytes += len(line)
            if self.pending_bytes > 16 * 1024 * 1024:
                raise ValueError(
                    "Pending file observations exceeded the capture limit."
                )
            self.files[event["file"]] = event
        if "coverage" in event:
            self.finished = event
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


def supervised_scan(args, stats, local, process):
    """Budget console work without nesting another deadline inside daily checks."""
    budget = _scan_limit(args)
    if budget is None:
        return local(args, stats)
    options = _analysis_options(args)
    progress = _ScanProgress(stats)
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
        stop = f"Scan worker exit {failure['exit_code']} ({failure['reason']})"
        action = "Inspect the worker failure before retrying."
    else:
        stop = f"BUDGET · stopped at {deadline['seconds']:g}s"
        again = "on a subfolder"
        if kept := stats.get("kept"):
            again = f"unchanged to continue after {kept} finished file(s),"
        action = f"Rerun {again} or increase --time-budget SECONDS."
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
    script_dirs = [
        Path(
            sys.executable
        ).parent,  # a venv's bin/, even when its python is a symlink out of the venv
        Path(sys.executable).resolve().parent,
    ]
    if (
        launcher.name.lower()
        in {"factory", "factory.exe", "factory.cmd", "factory-launcher.py"}
        and launcher.is_absolute()
    ):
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
_previous: tuple[float, tuple[int, int] | None] | None = None
_last_pressure: tuple[int | None, int | None] = (None, None)
_pool_slots = Condition()
_waiting_workers: deque[object] = deque()
_running_workers = 0
_reserved_threads = 0
_pool_worker = local()


def _darwin_stats(flavor: int) -> tuple[int, ...]:
    """Read Mach HOST_VM_INFO (2) or HOST_CPU_LOAD_INFO (3) without a subprocess."""
    import ctypes as c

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
        import ctypes as c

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
            previous_total, previous_idle = _previous[1]
            total, idle = counters
            span = total - previous_total
            free = idle - previous_idle
            if 0 <= free <= span and span:
                busy = round(100 * (span - free) / span)
        _previous = now, counters
        _last_pressure = _memory_headroom_mib(), busy
        return _last_pressure


def cpu_kernel_profile() -> dict[str, Any]:
    """Return bounded host CPU topology and worker-pool budgets per workload class."""
    logical, effective, constrained = _effective_cpu_count()
    limits = (
        _positive_env_int("FACTORY_WORKERS"),
        _positive_env_int("FACTORY_CPU_QUOTA"),
    )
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
    heavy = max(1, (budget - reserve) // 768)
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
        "reserved_mib": reserve,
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
    return workers if items is None else min(workers, items)


def shared_resource_budget(
    active_bricks: int,
    *,
    model_tokens: int | None = None,
    brick_index: int | None = None,
) -> dict[str, int | None]:
    """Advise an equal share, including the remainder for an indexed brick."""
    profile = cpu_kernel_profile()
    bricks = max(0, active_bricks)
    divisor = max(1, bricks)
    if brick_index is not None and not 0 <= brick_index < bricks:
        raise ValueError("brick_index must identify an active brick")

    def share(total: int | None) -> int | None:
        if total is None:
            return None
        base, extra = divmod(total, divisor)
        return base + int(brick_index is not None and brick_index < extra)

    return {
        "active_bricks": bricks,
        "cpu_workers_per_brick": share(profile["cpu_bound"]),
        "subprocess_workers_per_brick": share(profile["subprocess"]),
        "memory_mib_per_brick": share(
            max(0, profile["worker_budget_mib"] - profile["reserved_mib"])
            if profile["available_mib"] is not None
            else None
        ),
        "model_tokens_per_brick": share(
            None if model_tokens is None else max(0, model_tokens)
        ),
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
    """Bind and compress large immutable inputs in parallel, keeping wire order."""

    def pack(item):
        path, data = item
        return path, (len(data), hashlib.sha256(data).digest()), zlib.compress(data, 1)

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
                return (
                    _waiting_workers[0] is ticket
                    and _running_workers < _pool_profile()[kind]
                )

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
            limit, available = profile[kind], profile["available_mib"]
            # Drain queued work in order when capacity drops. Never expand
            # beyond this iterator's original reservation on recovery.
            window = min(workers, limit) * (
                2 if available is not None and available >= 4096 else 1
            )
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
        limit = min(workers, 4, os.cpu_count() or 2) if bounded else 8
        prescan = stats.get("_prescan") if bounded else None
        size = (
            int(replica_bytes)
            if replica_bytes is not None
            else (sum(map(len, prescan[2][0].values())) if prescan else 0)
        )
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
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or bytes.fromhex(digest).hex() != digest
    ):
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


# Tracked-file size scans used by the architecture size guard.

SIZE_COVERAGE_MAX_LINES = 6_000
SIZE_COVERAGE_MAX_BYTES = 240_000


def large_module_coverage_gaps(
    root: Path, tracked_paths: list[Path], covered_paths: set[str]
) -> list[dict[str, int | str]]:
    """Find tracked production modules above discovery limits but outside the pin."""
    root = root.resolve()
    gaps: list[dict[str, int | str]] = []
    for path in tracked_paths:
        candidate, relative, error = _coverage_path(root, path)
        if error:
            gaps.append({"path": relative, "error": error})
            continue
        if not _uncovered_module(relative, covered_paths):
            continue
        gap = _module_size_gap(root, candidate, relative)
        if gap:
            gaps.append(gap)
    return gaps


def _coverage_path(root: Path, path: Path) -> tuple[Path | None, str, str | None]:
    try:
        candidate = path if path.is_absolute() else root / path
        return candidate, candidate.relative_to(root).as_posix(), None
    except (OSError, ValueError):
        outside = "factoryline" in path.parts and path.suffix == ".py"
        return None, path.as_posix(), "outside_root" if outside else None


def _uncovered_module(relative: str, covered_paths: set[str]) -> bool:
    return (
        relative.startswith("factoryline/")
        and relative.endswith(".py")
        and relative not in covered_paths
    )


def _module_size_gap(root: Path, candidate: Path, relative: str) -> dict | None:
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        text = resolved.read_bytes().decode("utf-8")
        lines = len(text.splitlines())
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        size_bytes = len(normalized.encode("utf-8"))
    except (OSError, UnicodeDecodeError, RuntimeError, ValueError):
        return {"path": relative, "error": "unreadable"}
    if lines > SIZE_COVERAGE_MAX_LINES or size_bytes > SIZE_COVERAGE_MAX_BYTES:
        return {"path": relative, "lines": lines, "bytes": size_bytes}
    return None


_ALLOWED_LARGE_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".mp4", ".vsix", ".zip", ".whl"}
)


def tracked_file_sizes(paths: list[Path]) -> dict[Path, int]:
    """Stat each path once; paths that cannot be statted are left out."""
    sizes: dict[Path, int] = {}
    for path in paths:
        try:
            sizes[path] = path.stat().st_size
        except OSError:
            continue
    return sizes


def find_oversized_tracked_files(
    root: Path,
    tracked_paths: list[Path] | None = None,
    *,
    max_bytes: int = 5_000_000,
    sizes: dict[Path, int] | None = None,
) -> list[dict[str, Any]]:
    """Flag tracked text/JSON/code blobs above ``max_bytes`` (catches scratch dumps)."""
    resolved = Path(root).resolve()
    candidates = (
        tracked_paths
        if tracked_paths is not None
        else [p for p in resolved.rglob("*") if p.is_file() and ".git" not in p.parts]
    )
    oversized: list[dict[str, Any]] = []
    for path in candidates:
        if path.suffix.lower() in _ALLOWED_LARGE_BINARY_SUFFIXES:
            continue
        if sizes is not None:
            size = sizes.get(path)
        else:
            try:
                size = path.stat().st_size
            except OSError:
                continue
        if size is None:
            continue
        if size > max_bytes:
            oversized.append(
                {
                    "path": path.relative_to(resolved).as_posix()
                    if path.is_relative_to(resolved)
                    else path.as_posix(),
                    "bytes": size,
                    "max_bytes": max_bytes,
                }
            )
    return sorted(oversized, key=lambda row: row["bytes"], reverse=True)
