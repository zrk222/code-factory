"""Bounded CLI output capture with fail-closed process cleanup.

Each invocation is attached to one observable operating-system cleanup unit:
POSIX launches use a fresh process group and Windows launches use a Job Object.
This is process hygiene, not a security sandbox; it cannot prove that a hostile
process which escapes that unit does not exist.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import ctypes
import errno
import os
import math
import signal
import subprocess
import sys
import threading
from .worker_budget import _CONSOLE_BUDGET, _SCAN_SECONDS
import time
from base64 import b64encode
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable

from tempfile import TemporaryDirectory
from contextlib import nullcontext
from .repo_coordination import CheckDeadline, _remaining, _static_scan_cache_dir
from . import sha256_hex
from importlib.machinery import ExtensionFileLoader
from itertools import islice
import io

MAX_STREAM_BYTES = 4_194_304
CLEANUP_TIMEOUT_SECONDS = 10.0
READ_CHUNK_BYTES = 65_536
PROCESS_SNAPSHOT_TIMEOUT_SECONDS = 1.0
PROCESS_SNAPSHOT_INTERVAL_SECONDS = 0.25
_ISSUE_CONTROL_ENV = frozenset(
    {
        "FACTORY_GITHUB_TOKEN",
        "FACTORY_JIRA_EMAIL",
        "FACTORY_JIRA_TOKEN",
        "FACTORY_LINEAR_TOKEN",
    }
)


def _process_creation_identity(pid) -> str | None:
    """Observe creation identity, never signalling or authorizing later PID use."""
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return None
    if os.name == "nt":
        return _windows_process_creation_identity(pid)
    if sys.platform != "linux":
        return None
    try:
        first = _linux_creation_observation(pid)
        return first if first == _linux_creation_observation(pid) else None
    except (OSError, UnicodeError, ValueError):
        return None


def _process_identity_absent(pid, creation) -> bool:
    """Prove a recorded process exited; any ambiguity is False and never signals."""
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return False
    if not isinstance(creation, str) or not 1 <= len(creation) <= 256:
        return False
    try:
        if creation.startswith("linux:") and sys.platform == "linux":
            return _linux_identity_absent(pid, creation.split(":"))
        if creation.startswith("windows:") and os.name == "nt":
            return _windows_identity_absent(pid, creation.split(":"))
    except (AttributeError, OSError, TypeError, UnicodeError, ValueError):
        return False
    return False


def _linux_identity_absent(pid: int, parts: list[str]) -> bool:
    if len(parts) != 4 or parts[2] != str(pid) or not parts[3].isdecimal():
        return False
    boot = _bounded_identity_text(Path("/proc/sys/kernel/random/boot_id"), 64)
    if boot != parts[1]:
        return True  # A different boot proves every recorded process ended.
    try:
        text = _bounded_identity_text(Path(f"/proc/{pid}/stat"), 4096)
    except FileNotFoundError:
        return True
    opening, closing = text.find("("), text.rfind(")")
    fields = text[closing + 1 :].split()
    if opening < 1 or closing <= opening or text[:opening].strip() != str(pid):
        return False
    if len(fields) < 20 or not fields[19].isdecimal():
        return False
    # A later start time proves PID reuse; Z/X proves the recorded process exited.
    return fields[19] != parts[3] or fields[0] in {"Z", "X", "x"}


def _windows_last_error() -> int:
    return ctypes.get_last_error()


def _windows_identity_absent(pid: int, parts: list[str]) -> bool:
    from ctypes import wintypes

    if len(parts) != 3 or parts[1] != str(pid) or len(parts[2]) != 16:
        return False
    kernel32 = _windows_identity_api()
    handle = kernel32.OpenProcess(0x00101000, False, pid)
    if not handle:
        return _windows_last_error() == 87  # ERROR_INVALID_PARAMETER: no such PID.
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not kernel32.GetProcessTimes(
            handle, *(ctypes.byref(item) for item in times)
        ):
            return False
        ticks = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        if f"{ticks:016x}" != parts[2]:
            return True
        return kernel32.WaitForSingleObject(handle, 0) == 0  # Signalled: exited.
    finally:
        if not kernel32.CloseHandle(handle):
            raise OSError("process absence handle closure failed")


def _bounded_identity_text(path: Path, limit: int) -> str:
    with path.open("r", encoding="ascii") as stream:
        text = stream.read(limit + 1)
    if len(text) > limit:
        raise ValueError("oversized identity observation")
    return text.strip()


def _linux_stat_start_ticks(text: str, pid: int) -> str | None:
    opening, closing = text.find("("), text.rfind(")")
    if opening < 1 or closing <= opening or text[:opening].strip() != str(pid):
        return None
    fields = text[closing + 1 :].split()
    if len(fields) < 20 or fields[0] not in set("RSDTtWPI"):
        return None
    ticks = fields[19]
    return ticks if ticks.isascii() and ticks.isdecimal() and int(ticks) > 0 else None


def _linux_creation_observation(pid: int) -> str | None:
    boot = _bounded_identity_text(Path("/proc/sys/kernel/random/boot_id"), 64)
    groups = boot.split("-")
    if [len(group) for group in groups] != [8, 4, 4, 4, 12]:
        return None
    if any(char not in "0123456789abcdef" for char in boot.replace("-", "")):
        return None
    ticks = _linux_stat_start_ticks(
        _bounded_identity_text(Path(f"/proc/{pid}/stat"), 4096), pid
    )
    return f"linux:{boot}:{pid}:{ticks}" if ticks is not None else None


def _windows_identity_api():
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [
        ctypes.POINTER(wintypes.FILETIME)
    ] * 4
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _windows_process_creation_identity(pid) -> str | None:
    """Observe an opened Windows process without granting signal authority."""
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return None
    try:
        kernel32 = _windows_identity_api()
        handle = kernel32.OpenProcess(0x00101000, False, pid)
        if not handle:
            return None
        try:
            return _windows_opened_creation_identity(kernel32, handle, pid)
        finally:
            if not kernel32.CloseHandle(handle):
                raise OSError("process identity handle closure failed")
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def _windows_opened_creation_identity(kernel32, handle, pid: int) -> str | None:
    from ctypes import wintypes

    if kernel32.WaitForSingleObject(handle, 0) != 258:
        return None
    times = [wintypes.FILETIME() for _ in range(4)]
    if not kernel32.GetProcessTimes(handle, *(ctypes.byref(item) for item in times)):
        return None
    if kernel32.WaitForSingleObject(handle, 0) != 258:
        return None
    ticks = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    return f"windows:{pid}:{ticks:016x}" if ticks else None


WINDOWS_CREATE_SUSPENDED = 0x00000004
# The Windows-only subprocess constants are absent on POSIX Python builds.
# Keep their documented values available for deterministic cross-platform
# tests that exercise the Windows branch without importing a Windows runtime.
WINDOWS_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
WINDOWS_CREATE_NEW_PROCESS_GROUP = getattr(
    subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
)


@dataclass(frozen=True)
class _PosixProcess:
    """One PID identity and lineage observation from the native process table."""

    pid: int
    ppid: int
    pgid: int
    identity: str


class _CleanupUnit:
    """The OS-owned unit used to observe and terminate one process tree."""

    def __init__(
        self,
        *,
        pgid: int,
        job_handle: int | None = None,
        setup_error: str | None = None,
    ) -> None:
        self.pgid = pgid
        self.job_handle = job_handle
        self.setup_error = setup_error
        self.observed_descendants: dict[int, str] = {}
        self.last_descendant_observation = 0.0

    def close(self) -> None:
        """Close the native cleanup handle after process exit is observed."""
        if os.name != "nt" or self.job_handle is None:
            return
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle(ctypes.c_void_p(self.job_handle))
        except (AttributeError, OSError):
            # The caller already has a fail-closed cleanup result; handle
            # closure is best effort and must not mask it.
            pass
        finally:
            self.job_handle = None


def _windows_job(child: subprocess.Popen) -> tuple[int | None, str | None]:
    """Create and bind a kill-on-close Windows Job Object to *child*."""
    if os.name != "nt":
        return None, None
    try:
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            wintypes.INT,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

        class BasicLimitInformation(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [
                (name, ctypes.c_ulonglong)
                for name in (
                    "ReadOperationCount",
                    "WriteOperationCount",
                    "OtherOperationCount",
                    "ReadTransferCount",
                    "WriteTransferCount",
                    "OtherTransferCount",
                )
            ]

        class ExtendedLimitInformation(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimitInformation),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            return None, f"CreateJobObjectW failed: {ctypes.get_last_error()}"
        handle_value = getattr(handle, "value", handle)
        if not handle_value:
            kernel32.CloseHandle(handle)
            return None, "CreateJobObjectW returned an invalid handle"
        value = ExtendedLimitInformation()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Closing this handle is a bounded
        # final backstop if the explicit termination path races process exit.
        value.BasicLimitInformation.LimitFlags = 0x00002000
        if not kernel32.SetInformationJobObject(
            handle, 9, ctypes.byref(value), ctypes.sizeof(value)
        ):
            error = ctypes.get_last_error()
            kernel32.CloseHandle(handle)
            return None, f"SetInformationJobObject failed: {error}"
        if not kernel32.AssignProcessToJobObject(handle, child._handle):
            error = ctypes.get_last_error()
            kernel32.CloseHandle(handle)
            return None, f"AssignProcessToJobObject failed: {error}"
        return int(handle_value), None
    except (AttributeError, OSError, TypeError, ValueError) as error:
        return None, f"Windows Job Object setup failed: {error}"


def _resume_windows_process(child: subprocess.Popen) -> tuple[bool, str | None]:
    """Resume a suspended child only after its Job Object has been assigned.

    ``subprocess.Popen`` closes the primary thread handle on Windows, so the
    documented ``ResumeThread`` API cannot be called through Popen directly.
    ``NtResumeProcess`` resumes the process using the retained process handle;
    unlike a post-launch assignment, it preserves the required bind-before-run
    ordering.  A missing API or non-zero NTSTATUS is a fail-closed launch error.
    """
    if os.name != "nt":
        return True, None
    try:
        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        resume = ntdll.NtResumeProcess
        resume.argtypes = [ctypes.c_void_p]
        resume.restype = ctypes.c_long
        status = int(resume(child._handle))
    except (AttributeError, OSError, TypeError, ValueError) as error:
        return False, f"Windows suspended-process resume unavailable: {error}"
    if status != 0:
        return False, f"NtResumeProcess failed: NTSTATUS {status}"
    return True, None


def _proc_group_member(entry: Path, pgid: int) -> tuple[int | None, bool]:
    if not entry.name.isdigit():
        return None, True
    try:
        text = (entry / "stat").read_text(encoding="ascii")
        close = text.rfind(")")
        if close < 0:
            return None, False
        fields = text[close + 2 :].split()
        # After the comm field: state, ppid, pgrp, session, ...
        if len(fields) < 3:
            return None, False
        if int(fields[2]) != pgid or fields[0] == "Z":
            return None, True
        return int(entry.name), True
    except (OSError, UnicodeDecodeError, ValueError, IndexError):
        return None, False


def _posix_group_members(pgid: int) -> set[int] | None:
    """Return live PIDs in *pgid*, or ``None`` when enumeration is unavailable."""
    proc = Path("/proc")
    if not proc.is_dir():
        return None
    try:
        entries = list(proc.iterdir())
    except OSError:
        return None
    members: set[int] = set()
    for entry in entries:
        pid, complete = _proc_group_member(entry, pgid)
        if not complete:
            return None
        if pid is not None:
            members.add(pid)
    return members


def _posix_group_status(pgid: int) -> bool | None:
    """Return true when no process remains in a POSIX group."""
    members = _posix_group_members(pgid)
    if members is not None:
        return not members
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return None
    except OSError as error:
        return True if error.errno == errno.ESRCH else None
    return False


def _parse_posix_processes(output: str) -> dict[int, _PosixProcess] | None:
    observed: dict[int, _PosixProcess] = {}
    try:
        for line in output.splitlines():
            fields = line.split(maxsplit=3)
            if len(fields) != 4:
                return None
            pid, ppid, pgid = (int(value) for value in fields[:3])
            # Linux can report pgid=0 for host-owned processes (for example
            # PID 1 in a container).  Those rows are still valid lineage
            # observations; rejecting the entire snapshot would disable
            # escaped-descendant detection for the invocation we care about.
            if pid <= 0 or ppid < 0 or pgid < 0 or not fields[3]:
                return None
            observed[pid] = _PosixProcess(pid, ppid, pgid, fields[3])
    except ValueError:
        return None
    return observed


def _posix_processes() -> dict[int, _PosixProcess] | None:
    """Read stable-enough native PID lineage for this short-lived invocation."""
    if os.name == "nt":
        return None
    try:
        result = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,pgid=,lstart="],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=PROCESS_SNAPSHOT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return _parse_posix_processes(result.stdout)


def _known_descendants(
    child_pid: int,
    processes: dict[int, _PosixProcess],
    observed_descendants: dict[int, str],
) -> set[int]:
    known = {child_pid}
    for pid, identity in observed_descendants.items():
        item = processes.get(pid)
        if item is not None and item.identity == identity:
            known.add(pid)
    return known


def _observe_process_tree(
    processes: dict[int, _PosixProcess],
    known: set[int],
    observed_descendants: dict[int, str],
) -> None:
    while True:
        additions = [
            item
            for item in processes.values()
            if item.pid not in known and item.ppid in known
        ]
        if not additions:
            return
        for item in additions:
            observed_descendants[item.pid] = item.identity
            known.add(item.pid)


def _observe_descendants(
    child: subprocess.Popen, unit: _CleanupUnit, *, force: bool = False
) -> None:
    """Record descendants while their parentage still proves invocation ownership."""
    now = time.monotonic()
    if (
        not force
        and now - unit.last_descendant_observation < PROCESS_SNAPSHOT_INTERVAL_SECONDS
    ):
        return
    unit.last_descendant_observation = now
    processes = _posix_processes()
    if processes is None:
        return
    known = _known_descendants(child.pid, processes, unit.observed_descendants)
    _observe_process_tree(processes, known, unit.observed_descendants)


def _escaped_descendant_status(unit: _CleanupUnit) -> bool | None:
    """Return false for a still-live observed descendant outside the cleanup group."""
    if os.name == "nt" or not unit.observed_descendants:
        return True
    processes = _posix_processes()
    if processes is None:
        return None
    for pid, identity in unit.observed_descendants.items():
        item = processes.get(pid)
        if item is not None and item.identity == identity and item.pgid != unit.pgid:
            return False
    return True


def _windows_job_active(job_handle: int) -> int | None:
    """Return active process count, or ``None`` if Job Object state is unreadable."""
    if os.name != "nt" or job_handle is None:
        return None
    try:
        from ctypes import wintypes

        class AccountingInformation(ctypes.Structure):
            _fields_ = [
                ("TotalUserTime", ctypes.c_longlong),
                ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", wintypes.DWORD),
                ("TotalProcesses", wintypes.DWORD),
                ("ActiveProcesses", wintypes.DWORD),
                ("TotalTerminatedProcesses", wintypes.DWORD),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE,
            wintypes.INT,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryInformationJobObject.restype = wintypes.BOOL
        value = AccountingInformation()
        size = wintypes.DWORD()
        if not kernel32.QueryInformationJobObject(
            ctypes.c_void_p(job_handle),
            1,
            ctypes.byref(value),
            ctypes.sizeof(value),
            ctypes.byref(size),
        ):
            return None
        return int(value.ActiveProcesses)
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def _drain(
    stream, output: bytearray, failed: threading.Event, limit: int, on_line=None
) -> None:
    """Drain a pipe without retaining output beyond its configured byte budget."""
    try:
        read = stream.read if on_line is None else stream.readline
        while chunk := read(READ_CHUNK_BYTES if on_line is None else limit + 1):
            if (
                on_line
                and len(chunk) <= limit
                and chunk.endswith(b"\n")
                and on_line(chunk)
            ):
                continue
            remaining = limit - len(output)
            output.extend(chunk[:remaining])
            if len(chunk) > remaining:
                failed.set()
                break
    except (OSError, ValueError):
        failed.set()
    finally:
        stream.close()


def _emergency_terminate(child: subprocess.Popen) -> None:
    """Best-effort fallback used when the cleanup unit cannot be created."""
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(child.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=CLEANUP_TIMEOUT_SECONDS,
                creationflags=WINDOWS_CREATE_NO_WINDOW,
                check=False,
            )
        else:
            os.killpg(child.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        child.wait(timeout=CLEANUP_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        try:
            child.kill()
        except OSError:
            pass


def _launch(
    cli: str,
    args: list[str],
    cwd: Path,
    *,
    env: dict[str, str] | None = None,
    stdin: BinaryIO | int = subprocess.DEVNULL,
) -> tuple[subprocess.Popen | None, _CleanupUnit | None, str | None]:
    """Start a command and bind it to a process-group or Job Object."""
    options = (
        {
            "creationflags": WINDOWS_CREATE_NO_WINDOW
            | WINDOWS_CREATE_NEW_PROCESS_GROUP
            | WINDOWS_CREATE_SUSPENDED
        }
        if os.name == "nt"
        else {"start_new_session": True}
    )
    try:
        child = subprocess.Popen(
            [cli, *args],
            cwd=str(cwd),
            env=env,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **options,
        )
    except OSError:
        return None, None, f"{cli} unavailable or could not be started"
    unit = _CleanupUnit(pgid=child.pid)
    if os.name == "nt":
        handle, error = _windows_job(child)
        if handle is None:
            _emergency_terminate(child)
            return None, None, error or "Windows Job Object setup failed"
        unit.job_handle = handle
        resumed, resume_error = _resume_windows_process(child)
        if not resumed:
            _terminate_unit(child, unit)
            unit.close()
            return None, None, resume_error or "Windows suspended-process resume failed"
    return child, unit, None


def _unit_status(child: subprocess.Popen, unit: _CleanupUnit) -> bool | None:
    """Return true only when the root and every observable member have exited."""
    if child.poll() is None:
        return False
    if os.name == "nt":
        active = _windows_job_active(unit.job_handle)
        return None if active is None else active == 0
    return _posix_group_status(unit.pgid)


def _terminate_unit(child: subprocess.Popen, unit: _CleanupUnit) -> bool:
    """Request termination of the bound cleanup unit without unbounded waits."""
    clean = True
    # Take one final lineage snapshot while the root is still alive.  A child
    # can call ``setsid`` immediately after launch; observing it before the
    # group kill preserves the only reliable parentage proof we have before it
    # is reparented.  The snapshot is bounded and failure is handled by the
    # existing fail-closed receipt path.
    _observe_descendants(child, unit, force=True)
    try:
        if os.name == "nt":
            if unit.job_handle is not None:
                from ctypes import wintypes

                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
                kernel32.TerminateJobObject.restype = wintypes.BOOL
                if not kernel32.TerminateJobObject(ctypes.c_void_p(unit.job_handle), 1):
                    clean = False
            else:
                subprocess.run(
                    ["taskkill", "/PID", str(child.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=CLEANUP_TIMEOUT_SECONDS,
                    creationflags=WINDOWS_CREATE_NO_WINDOW,
                    check=False,
                )
                clean = False
        else:
            status = _posix_group_status(unit.pgid)
            if status is not True:
                os.killpg(unit.pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except (OSError, subprocess.TimeoutExpired, TypeError, ValueError):
        clean = False
    try:
        if child.poll() is None:
            child.kill()
    except OSError:
        clean = False
    return clean


def _await_cleanup(
    child: subprocess.Popen, unit: _CleanupUnit, *, terminate: bool
) -> bool:
    """Observe root and cleanup-unit exit within the ten-second hard bound."""
    if terminate:
        _terminate_unit(child, unit)
    deadline = time.monotonic() + CLEANUP_TIMEOUT_SECONDS
    while True:
        status = _unit_status(child, unit)
        escaped = _escaped_descendant_status(unit)
        if escaped is not True:
            return False
        if status is True:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _stop(child: subprocess.Popen, unit: _CleanupUnit | None = None) -> bool:
    """Terminate only the bound unit and require observable exit of all members."""
    cleanup = unit or _CleanupUnit(pgid=child.pid)
    status = _unit_status(child, cleanup)
    return _await_cleanup(child, cleanup, terminate=status is not True)


def _measure_call(name: str, operation: Callable, *args, **kwargs):
    """Measure one existing operation through shared lifecycle telemetry."""
    from .ops_telemetry import _measure_call as measure

    return measure(name, operation, *args, **kwargs)


def _cleanup_after_wait_error(child, unit) -> None:
    _stop(child, unit)
    unit.close()


def _finish_and_close(child, unit, readers, outputs, reason):
    try:
        return _finish_result(child, unit, readers, outputs, reason)
    finally:
        unit.close()


def _wait_briefly(child, readers, quantum: float = 0.01) -> None:
    """Return as soon as the child exits or its output drains, using a tight 10 ms quantum."""
    if child.poll() is None:
        try:
            child.wait(timeout=quantum)
        except subprocess.TimeoutExpired:
            pass
        return
    alive = next((reader for reader in readers if reader.is_alive()), None)
    if alive is not None:
        alive.join(timeout=quantum)


def _monitor(child, unit, readers, failed, heartbeat, deadline: float) -> str:
    """Wait for exit and pipe EOF, checking interruption throughout."""
    while True:
        _observe_descendants(child, unit)
        if failed.is_set():
            return "output limit exceeded or stream read failed"
        if heartbeat is not None and heartbeat() is False:
            return "stop requested through the local Studio"
        if time.monotonic() >= deadline:
            return "stage timed out"
        if child.poll() is not None and not any(
            reader.is_alive() for reader in readers
        ):
            if failed.is_set():
                return "output limit exceeded or stream read failed"
            return "stage timed out" if time.monotonic() >= deadline else ""
        _wait_briefly(child, readers)


def _observe_started_child(observer, child, unit, readers, outputs) -> None:
    """Share observation only; failures clean up the existing owned launch."""
    if observer is None:
        return
    try:
        creation = _process_creation_identity(child.pid)
        observer({"pid": child.pid, "creation": creation})
        if creation is None:
            raise RuntimeError("started process creation identity unavailable")
    except BaseException:
        _measure_call(
            "child_cleanup",
            _finish_and_close,
            child,
            unit,
            readers,
            outputs,
            "started observer failed",
        )
        raise


def _capture(value: bytes | str | None) -> bytes:
    if value is None:
        return b""
    return value.encode("utf-8", errors="replace") if isinstance(value, str) else value


def proof_child_environment() -> dict[str, str]:
    """Keep tracker credentials in the control process."""
    return {
        key: value
        for key, value in os.environ.items()
        if key.upper() not in _ISSUE_CONTROL_ENV
    }


def _run_command_with_output(
    argv: list[str], *, cwd: Path, timeout_seconds: int
) -> tuple[dict[str, Any], bytes, bytes]:
    started = time.perf_counter_ns()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            shell=False,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            env=proof_child_environment(),
        )
        stdout, stderr = _capture(completed.stdout), _capture(completed.stderr)
        status = "completed"
        exit_code: int | None = completed.returncode
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = _capture(exc.stdout), _capture(exc.stderr)
        status, exit_code = "timed_out", None
    except OSError as exc:
        stdout, stderr = (
            b"",
            f"E2E_COMMAND_ERROR: {exc}".encode("utf-8", errors="replace"),
        )
        status, exit_code = "spawn_error", None
    duration_ms = (time.perf_counter_ns() - started) // 1_000_000
    result = {
        "argv": list(argv),
        "status": status,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "stdout_sha256": sha256_hex(stdout),
        "stderr_sha256": sha256_hex(stderr),
    }
    return result, stdout, stderr


def run_captured_command(
    argv: list[str], *, cwd: Path, timeout_seconds: int
) -> tuple[dict[str, Any], dict[str, str]]:
    """Run a no-shell command and return receipt facts plus Base64-encoded streams."""
    result, stdout, stderr = _run_command_with_output(
        argv, cwd=cwd, timeout_seconds=timeout_seconds
    )
    return result, {
        "stdout": b64encode(stdout).decode("ascii"),
        "stderr": b64encode(stderr).decode("ascii"),
    }


def run_supervised_command(
    argv: list[str], *, cwd: Path, timeout_seconds: int
) -> dict[str, Any]:
    """Run one caller-approved no-shell argv and return bounded, log-free facts."""
    result, _, _ = _run_command_with_output(
        argv, cwd=cwd, timeout_seconds=timeout_seconds
    )
    return {
        "exit_code": result["exit_code"],
        "timed_out": result["status"] == "timed_out",
        "launch_error": result["status"] == "spawn_error",
        "stdout_sha256": result["stdout_sha256"],
        "stderr_sha256": result["stderr_sha256"],
    }


def run_cli_detailed(
    cli: str,
    args: list[str],
    cwd: Path,
    *,
    heartbeat: Callable[[], bool] | None = None,
    timeout: float = 300,
    max_stream_bytes: int = MAX_STREAM_BYTES,
    env: dict[str, str] | None = None,
    started_observer: Callable[[dict[str, object]], None] | None = None,
    stderr_line: Callable[[bytes], bool] | None = None,
) -> dict[str, object]:
    """Return a bounded CLI result with an explicit cleanup receipt.

    ``cleanup_confirmed`` is true only after the root process, its captured
    streams and every process observable in the invocation's cleanup unit have
    exited.  The legacy :func:`run_cli` wrapper keeps its two-value API for
    Assembly callers while this structured form lets evidence-producing paths
    distinguish a clean result from an unobservable or escaped descendant.
    An optional observer receives only PID and creation identity before monitoring;
    missing identity or observer failure cleans up the owned launch and propagates.
    """
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("positive finite execution deadline required")
    if type(max_stream_bytes) is not int or max_stream_bytes <= 0:
        raise ValueError("positive execution bounds required")
    deadline = time.monotonic() + timeout
    child, unit, launch_error = _measure_call(
        "child_launch", _launch, cli, args, cwd, env=env
    )
    if child is None or unit is None:
        return {
            "ok": False,
            "output": launch_error or f"{cli} unavailable or could not be started",
            # Same keys as a finished run: several callers decode these first.
            "stdout": b"",
            "stderr": b"",
            "cleanup_confirmed": False,
            "streams_closed": False,
            "reason": "launch failed",
            "exit_code": None,
        }
    outputs = [bytearray(), bytearray()]
    failed = threading.Event()
    readers = [
        threading.Thread(
            target=_drain,
            args=(stream, output, failed, max_stream_bytes, handler),
            daemon=True,
        )
        for stream, output, handler in zip(
            (child.stdout, child.stderr), outputs, (None, stderr_line)
        )
    ]
    for reader in readers:
        reader.start()
    _observe_started_child(started_observer, child, unit, readers, outputs)
    try:
        reason = _measure_call(
            "child_wait",
            _monitor,
            child,
            unit,
            readers,
            failed,
            heartbeat,
            deadline,
        )
    except BaseException:
        _measure_call("child_cleanup", _cleanup_after_wait_error, child, unit)
        raise
    return _measure_call(
        "child_cleanup",
        _finish_and_close,
        child,
        unit,
        readers,
        outputs,
        reason,
    )


def run_cli(
    cli: str,
    args: list[str],
    cwd: Path,
    *,
    heartbeat: Callable[[], bool] | None = None,
    timeout: float = 300,
    max_stream_bytes: int = MAX_STREAM_BYTES,
) -> tuple[bool, str]:
    """Capture a CLI result with finite memory and finite failure cleanup waits."""
    result = run_cli_detailed(
        cli,
        args,
        cwd,
        heartbeat=heartbeat,
        timeout=timeout,
        max_stream_bytes=max_stream_bytes,
    )
    return bool(result["ok"]), str(result["output"])


def _finish_result(
    child, unit: _CleanupUnit, readers, outputs, reason: str
) -> dict[str, object]:
    """Bound cleanup and never return success without observable tree exit."""
    cleanup_confirmed = _stop(child, unit)
    reader_deadline = time.monotonic() + 2
    for reader in readers:
        reader.join(timeout=max(0, reader_deadline - time.monotonic()))
    streams_closed = not any(reader.is_alive() for reader in readers)
    output = b"".join(outputs).decode("utf-8", errors="replace")
    cleanup_confirmed = cleanup_confirmed and streams_closed
    if not cleanup_confirmed:
        output = "factory process cleanup could not be confirmed\n" + output
    if reason:
        output = f"factory {reason}\n" + output
    return {
        "ok": not reason and cleanup_confirmed and child.returncode == 0,
        "output": output,
        "stdout": bytes(outputs[0]),
        "stderr": bytes(outputs[1]),
        "cleanup_confirmed": cleanup_confirmed,
        "streams_closed": streams_closed,
        "reason": reason or None,
        "exit_code": child.returncode,
    }


_WORKER_RSS_LIMIT = 300 * 1024 * 1024
_STAGED_WORKER_SCRIPT = (
    "import argparse,contextlib,io,json,sys\n"
    """
def peak_bytes():
    try:
        if sys.platform == "win32":
            import ctypes as c
            counters = (c.c_uint32 * 20)()
            if c.windll.psapi.GetProcessMemoryInfo(c.c_void_p(-1), c.byref(counters), c.sizeof(counters)):
                return c.c_size_t.from_buffer(counters, 8).value
        else:
            import resource
            return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    except (ImportError, OSError, AttributeError):
        pass
    return None
"""
    # A stale timestamp-based .pyc can survive a same-size source replacement.
    # A file can never contain a bytecode cache directory.
    "sys.dont_write_bytecode=True;sys.pycache_prefix=sys.executable\n"
    "sys.path.insert(0,sys.argv.pop(1))\n"
    "from factoryline.cli_first_lap import add_scan_parser,_run_scan\n"
    "real_out=sys.stdout\n"
    "parser=argparse.ArgumentParser()\n"
    "add_scan_parser(parser.add_subparsers(dest='cmd'))\n"
    "for line in sys.stdin:\n"
    " req=json.loads(line);out=io.StringIO();err=io.StringIO();rc=0\n"
    " try:\n"
    "  with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):\n"
    "   args=parser.parse_args(['scan','--root',req['root'],'--json','--staged'])\n"
    "   rc=int(_run_scan(args) or 0)\n"
    " except SystemExit as exc:\n"
    "  rc=int(exc.code) if isinstance(exc.code,int) else 1\n"
    " except Exception as exc:\n"
    "  rc=1;err.write(f'{type(exc).__name__}: {exc}\\n')\n"
    " real_out.write(json.dumps({'exit_code':rc,'stdout':out.getvalue(),'stderr':err.getvalue(),'peak':peak_bytes()})+'\\n')\n"
    " real_out.flush()\n"
)


_WORKER_REPLY_LIMIT = 16 * 1024 * 1024 + 4096


def _watch_entries(folder, deadline):
    with os.scandir(folder) as entries:
        for item in sorted(entries, key=lambda e: e.name):
            if item.name == "__pycache__":
                continue
            _remaining(deadline)
            info = item.stat(follow_symlinks=False)
            if item.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("Cannot reuse a scan with linked package files.")
            if not (item.is_file() or item.is_dir()):
                raise ValueError("Unsupported entry in scanner package.")
            yield item, info.st_size


def _source_digest(path, deadline):
    with open(path, "rb") as stream:
        file_hash = hashlib.sha256()
        while block := stream.read(131072):
            _remaining(deadline)
            file_hash.update(block)
        return file_hash.digest()


def _watch_package(folder, digest, deadline, batch_hash=None):
    """Use the same ordered byte identity for watch reuse and worker restarts."""

    entries = _watch_entries(folder, deadline)
    while batch := list(islice(entries, 32)):
        # Bound the read-ahead even on large workstations. Stream larger files.
        small = [e.path for e, size in batch if e.is_file() and size <= 262144]
        hashes = batch_hash(small) if batch_hash else {}
        if batch_hash and len(hashes) != len(small):
            raise ValueError("Cannot read every scanner package file.")
        for item, size in batch:
            _remaining(deadline)
            digest.update(
                (b"D" if item.is_dir() else b"F") + os.fsencode(item.name) + b"\0"
            )
            if item.is_dir():
                _watch_package(item.path, digest, deadline, batch_hash)
                digest.update(b"\0")
            elif batch_hash and size <= 262144:
                digest.update(bytes.fromhex(hashes[item.path]))
            else:
                digest.update(_source_digest(item.path, deadline))


def _scanner_stamp(folder, deadline):
    """A changed extension, missing binary or failed batch cannot match Rust credit."""
    from importlib.util import find_spec
    from . import worker_budget as budget

    digest = hashlib.sha256()
    try:
        spec = find_spec("_cf_fast")
    except (ValueError, ImportError):
        spec = None
    use_native = (
        spec
        and isinstance(spec.loader, ExtensionFileLoader)
        and not budget._NATIVE_ACCEL_FAILED
    )
    if use_native:
        digest.update(_source_digest(spec.origin, deadline))
    _watch_package(
        folder, digest, deadline, budget.fast_sha256_files if use_native else None
    )
    if use_native and budget._NATIVE_ACCEL_FAILED:
        raise ValueError("Native hashing failed. Retry the staged check with Python.")
    return digest.hexdigest()


def _drain_quietly(stream) -> None:
    try:
        while stream.read(65536):
            pass
    except (OSError, ValueError):
        pass


def _read_reply(streams, root, deadline):
    """Keep a blocked request write and the reply under one deadline."""
    writer, reader = streams
    box: list[str] = []

    def exchange():
        try:
            writer.write(json.dumps({"root": str(root)}, separators=(",", ":")) + "\n")
            writer.flush()
            box.append(reader.readline(_WORKER_REPLY_LIMIT))
        except (OSError, ValueError):
            return

    io_thread = threading.Thread(target=exchange, daemon=True)
    io_thread.start()
    io_thread.join(timeout=max(0, deadline - time.monotonic()))
    return (not io_thread.is_alive(), box[0] if box else "")


def _worker_result(reason: str, cleanup: bool, reply: dict | None = None) -> dict:
    reply = reply or {}
    return {
        "reason": reason,
        "cleanup_confirmed": cleanup,
        "exit_code": int(reply["exit_code"]) if "exit_code" in reply else None,
        "stdout": str(reply.get("stdout", "")),
        "stderr": str(reply.get("stderr", "")),
    }


class _StagedScanWorker:
    """Persistent isolated -I child for fixed offline `scan --staged` calls.

    The worker runs inside the same Job Object or process group as other checks,
    restarts when scanner code changes, and reports cleanup only when `_stop`
    observes that its whole process tree has exited.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._unit: _CleanupUnit | None = None
        self._streams: tuple[Any, Any] | None = None
        self._key: tuple[str, ...] | None = None

    def close(self) -> None:
        with self._lock:
            self._kill_locked()

    def _kill_locked(self) -> bool:
        proc, unit, streams = self._proc, self._unit, self._streams
        self._proc = self._unit = self._streams = self._key = None
        if proc is None or unit is None:
            return True
        try:
            stopped = _stop(proc, unit)
            if stopped and streams:
                try:
                    streams[0].close()
                except (OSError, ValueError):
                    pass
            return stopped
        finally:
            unit.close()

    def _start_locked(self, package: Path, key: tuple[str, ...]) -> bool:
        child, unit, _error = _launch(
            sys.executable,
            ["-I", "-c", _STAGED_WORKER_SCRIPT, str(package)],
            package,
            stdin=subprocess.PIPE,
        )
        if child is None or unit is None:
            return False
        threading.Thread(
            target=_drain_quietly, args=(child.stderr,), daemon=True
        ).start()
        self._proc, self._unit, self._key = child, unit, key
        self._streams = (
            io.TextIOWrapper(child.stdin, encoding="utf-8", write_through=True),
            io.TextIOWrapper(child.stdout, encoding="utf-8", errors="replace"),
        )
        return True

    def _ensure_locked(self, package: Path, deadline: float) -> bool:
        key = (
            sys.executable,
            str(package),
            os.environ.get("FACTORY_SENSOR_ENGINE", ""),
            os.environ.get("FACTORY_SCAN_CACHE_DIR", ""),
            _scanner_stamp(package / "factoryline", deadline),
        )
        if self._proc is not None and self._proc.poll() is None and self._key == key:
            return True
        if not self._kill_locked():
            raise ValueError("Staged worker cleanup unconfirmed.")
        return self._start_locked(package, key)

    def _result_locked(self, reply):
        if not isinstance(reply, dict):
            if not self._kill_locked():
                return _worker_result("Staged worker cleanup unconfirmed.", False)
            return None
        peak = reply.get("peak")
        if not (type(peak) is int and 0 < peak <= _WORKER_RSS_LIMIT):
            if not self._kill_locked():
                return _worker_result(
                    "Staged worker cleanup unconfirmed.", False, reply
                )
        return _worker_result("", True, {"exit_code": 1, **reply})

    def run_staged(
        self, root: Path, package: Path, deadline: float
    ) -> dict[str, Any] | None:
        if not self._lock.acquire(timeout=max(0, deadline - time.monotonic())):
            raise CheckDeadline("Staged worker is busy. Retry the check.")
        try:
            try:
                if not self._ensure_locked(package, deadline):
                    return None
            except CheckDeadline:
                raise
            except (OSError, ValueError):
                self._kill_locked()
                raise
            finished, line = _read_reply(self._streams, root, deadline)
            if not finished or time.monotonic() >= deadline:
                return _worker_result("stage timed out", self._kill_locked())
            try:
                reply = (
                    json.loads(line) if 0 < len(line) < _WORKER_REPLY_LIMIT else None
                )
            except ValueError:
                reply = None
            return self._result_locked(reply)
        finally:
            self._lock.release()


_STAGED_SCAN_WORKER = _StagedScanWorker()
atexit.register(_STAGED_SCAN_WORKER.close)


_SCAN_GC = (
    "import gc;"
    "sys.implementation.name=='cpython' and sys.version_info<(3,14) "
    "and gc.get_threshold()==(700,10,10) and gc.set_threshold(20000,50,50);"
)


def _spawn_check_child(root, deadline, command, flags, package, run_cli_detailed):
    if (
        command == "scan"
        and flags == ("--staged",)
        and getattr(run_cli_detailed, "__module__", None)
        == "factoryline.assembly_process"
    ):
        child = _STAGED_SCAN_WORKER.run_staged(root, package, deadline)
        if child is not None:
            return child
    launch = "import sys;sys.path.insert(0,sys.argv.pop(1));"
    if command == "scan" and flags == ("--static-only",):
        # Only the disposable CPython scanner retains a workspace of syntax
        # trees. Avoid repeated full-heap collections while they are still live.
        launch += _SCAN_GC
    if command == "scan":
        # Commit pins are private to the isolated check child.
        launch += "from factoryline.cli_first_lap import _offline_scan_child;sys.exit(_offline_scan_child())"
    else:
        launch += "from factoryline.cli_bootstrap import main;sys.exit(main())"
    return run_cli_detailed(
        sys.executable,
        [
            "-I",
            "-c",
            launch,
            str(package),
            command,
            "--root",
            str(root),
            "--json",
            *flags,
        ],
        package,
        timeout=_remaining(deadline),
        max_stream_bytes=16 * 1024 * 1024,
    )


_SCAN_LAUNCH = "import sys;sys.path.insert(0,sys.argv.pop(1));" + _SCAN_GC


def prewarm_python(root, keep_running):
    """Prepare local Python observations only. Never produce an audit verdict."""

    if not keep_running() or not _static_scan_cache_dir():
        return "disabled"
    package = Path(__file__).resolve().parents[1]
    launch = _SCAN_LAUNCH + (
        "from factoryline.repo_scan_lanes import _prewarm_observations;"
        "print(_prewarm_observations(sys.argv[1]))"
    )
    child = run_cli_detailed(
        sys.executable,
        ["-I", "-c", launch, str(package), str(root)],
        package,
        heartbeat=keep_running,
        timeout=_SCAN_SECONDS,
    )
    if not child["ok"]:
        return "interrupted" if not keep_running() else "unavailable"
    state = child["stdout"].decode("ascii", errors="replace").strip()
    return state if state in {"stored", "reused"} else "unavailable"


class _ScanProgress:
    """Retain only completed observations. No partial batch is proof of clean code."""

    def __init__(self, stats):
        self.stats = stats
        self.total = self.finished = None
        self.files = {}
        self.pending_bytes = 0

    def observe(self, line):
        if not line.startswith(b"CF_SCAN "):
            return False
        event = json.loads(line[8:])
        if "phase" in event:
            self.stats["phase"] = event["phase"]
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


def _analysis_options(args):
    fields = (
        "root",
        "max_files",
        "deep",
        "staged",
        "partition",
        "worktree",
        "worker_config",
        "oracle_evidence",
        "oracle_trust_root",
        "oracle_trust_sha256",
        "oracle_environment_sha256",
        "check_deps",
        "sarif",
        "no_fast_checks",
    )
    return {key: getattr(args, key, None) for key in fields}


def _scan_limit(args):
    budget = getattr(args, "time_budget", None)
    if budget is None:
        return _CONSOLE_BUDGET.get()
    if not math.isfinite(budget) or budget <= 0:
        raise ValueError("--time-budget must be a positive finite number of seconds")
    return budget


def supervised_scan(args, stats, local):
    """Budget console work without nesting another deadline inside daily checks."""
    budget = _scan_limit(args)
    if budget is None:
        return local(args, stats)
    options = _analysis_options(args)
    progress = _ScanProgress(stats)
    package = Path(__file__).resolve().parents[1]
    launch = (
        _SCAN_LAUNCH
        + "from factoryline.cli_bootstrap import _scan_worker;_scan_worker()"
    )

    scratch = (
        TemporaryDirectory(prefix="factory-scan-")
        if options["staged"]
        else nullcontext()
    )
    with scratch as options["_scratch"]:
        child = run_cli_detailed(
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
        raise ValueError(
            child["reason"] or "Scan worker failed or cleanup could not be verified."
        )
    payload = json.loads(child["stdout"])
    if "error" in payload:
        raise ValueError(payload["error"])
    stats.update(payload["stats"])
    return payload["result"]


def seal_deadline(result, stats, digest):
    """A partial result has a separate schema and cannot authorize a baseline or a pass."""
    deadline = result["deadline"]
    coverage = result["static_security"]["audit_coverage"]
    audited, total = coverage["files_audited"], coverage["files_discovered"]
    remainder = (
        "inventory unfinished, remaining count unknown"
        if total is None
        else f"{audited} of {total} Python files audited, {coverage['files_remaining']} remaining"
    )
    result["message"] = (
        f"BUDGET · stopped at {deadline['seconds']:g}s during {deadline['phase']}. "
        f"{remainder}. Rerun on a subfolder or increase --time-budget SECONDS."
    )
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
