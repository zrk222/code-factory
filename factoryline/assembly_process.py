"""Bounded CLI output capture with fail-closed process cleanup.

Each invocation is attached to one observable operating-system cleanup unit:
POSIX launches use a fresh process group and Windows launches use a Job Object.
This is process hygiene, not a security sandbox; it cannot prove that a hostile
process which escapes that unit does not exist.
"""

from __future__ import annotations

import atexit
import json
import ctypes
import errno
import os
import math
import signal
import subprocess
import sys
import threading
import time
from base64 import b64encode
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable

from . import sha256_hex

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


def _drain(stream, output: bytearray, failed: threading.Event, limit: int) -> None:
    """Drain a pipe without retaining output beyond its configured byte budget."""
    try:
        while chunk := stream.read(READ_CHUNK_BYTES):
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
            return ""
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
            target=_drain, args=(stream, output, failed, max_stream_bytes), daemon=True
        )
        for stream, output in zip((child.stdout, child.stderr), outputs)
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
            time.monotonic() + timeout,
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
    for reader in readers:
        reader.join(timeout=2)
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


_STAGED_WORKER_SCRIPT = (
    "import argparse,contextlib,io,json,sys\n"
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
    " real_out.write(json.dumps({'exit_code':rc,'stdout':out.getvalue(),'stderr':err.getvalue()})+'\\n')\n"
    " real_out.flush()\n"
)


_WORKER_REPLY_LIMIT = 16 * 1024 * 1024 + 4096


def _scanner_stamp(package: Path) -> str:
    """Size and mtime of every scanner source file, so edits restart the worker."""
    from .ops_telemetry import _python_file_stats

    rows = sorted(
        (path.relative_to(package).as_posix(), info.st_size, info.st_mtime_ns)
        for path, info in _python_file_stats(package / "factoryline")
    )
    return sha256_hex(json.dumps(rows, separators=(",", ":")).encode("utf-8"))


def _drain_quietly(stream) -> None:
    try:
        while stream.read(65536):
            pass
    except (OSError, ValueError):
        pass


def _read_reply(stream, deadline: float) -> tuple[bool, str]:
    """Read one reply line on a daemon thread; never block past the deadline."""
    from .repo_coordination import _remaining

    box: list[str] = []
    reader = threading.Thread(
        target=lambda: box.append(stream.readline(_WORKER_REPLY_LIMIT)), daemon=True
    )
    reader.start()
    reader.join(timeout=_remaining(deadline))
    return (not reader.is_alive(), box[0] if box else "")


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
            if streams:
                streams[0].close()
        except (OSError, ValueError):
            pass
        try:
            return _stop(proc, unit)
        finally:
            unit.close()

    def _start_locked(self, package: Path, key: tuple[str, ...]) -> bool:
        import io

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

    def _ensure_locked(self, package: Path) -> bool:
        key = (
            sys.executable,
            str(package),
            os.environ.get("FACTORY_SENSOR_ENGINE", ""),
            os.environ.get("FACTORY_SCAN_CACHE_DIR", ""),
            _scanner_stamp(package),
        )
        if self._proc is not None and self._proc.poll() is None and self._key == key:
            return True
        self._kill_locked()
        return self._start_locked(package, key)

    def run_staged(
        self, root: Path, package: Path, deadline: float
    ) -> dict[str, Any] | None:
        with self._lock:
            try:
                if not self._ensure_locked(package):
                    return None
                writer, reader = self._streams
                writer.write(
                    json.dumps({"root": str(root)}, separators=(",", ":")) + "\n"
                )
                writer.flush()
            except (OSError, ValueError):
                self._kill_locked()
                return None
            finished, line = _read_reply(reader, deadline)
            if not finished:
                return _worker_result("stage timed out", self._kill_locked())
            try:
                reply = (
                    json.loads(line) if 0 < len(line) < _WORKER_REPLY_LIMIT else None
                )
            except ValueError:
                reply = None
            if not isinstance(reply, dict):
                self._kill_locked()
                return None
            return _worker_result("", True, {"exit_code": 1, **reply})


_STAGED_SCAN_WORKER = _StagedScanWorker()
atexit.register(_STAGED_SCAN_WORKER.close)


def _spawn_check_child(root, deadline, command, flags, package, run_cli_detailed):
    from .repo_coordination import _remaining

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
    if command == "scan" and flags == ("--staged",):
        # The outer check records the operation. Avoid constructing the entire CLI
        # a second time for a fixed, offline request. Keep normal scan admission.
        launch += (
            "import argparse;from factoryline.cli_first_lap import add_scan_parser,_run_scan;"
            "p=argparse.ArgumentParser();add_scan_parser(p.add_subparsers(dest='cmd'));"
            "sys.exit(_run_scan(p.parse_args()))"
        )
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


# TypeScript 5.9.3. SHA-256 over sorted filename:sha256 lines (LF), pinned from
# the npm artifact in editors/vscode/package-lock.json. Never load project plugins.
_TS_LIB_DIGEST = "d4243a638a7c78fc4639b3e137d8188614ac86bff506fe3981fece31e70890c7"
_TS_PROGRAM = """
const ts=require('./typescript.js'), fs=require('node:fs');
const names=JSON.parse(fs.readFileSync('inputs.json','utf8'));
const opts={strict:true, noEmit:true, noResolve:true, types:[], skipLibCheck:true,
    target:ts.ScriptTarget.ES2022, lib:['lib.es2022.d.ts'], module:ts.ModuleKind.ESNext};
const program=ts.createProgram(names,opts);
let checked=0;
for(const name of names){
    const source=program.getSourceFile(name);
    if(!source || !ts.isExternalModule(source)) process.exit(2);
    const refs=ts.preProcessFile(source.text);
    if(refs.importedFiles.length || refs.referencedFiles.length ||
       refs.libReferenceDirectives.length || refs.typeReferenceDirectives.length) process.exit(2);
    checked++;
}
const errors=ts.getPreEmitDiagnostics(program);
if(errors.length) process.exit(1);
process.stdout.write('CHECKED:'+checked);
"""


def _isolated_ts_source(name, data):
    return (
        name.endswith(".ts")
        and not name.endswith(".d.ts")
        and 0 < len(data) <= 262144
        and b"\0" not in data
        and b"@ts-" not in data.lower()
    )


def _copy_ts_lib(lib, target):
    """Execute only an authenticated copy in the private session directory."""
    import re
    from itertools import islice

    sources = [lib / "typescript.js", *islice(lib.glob("lib*.d.ts"), 101)]
    if len(sources) != 101:
        raise ValueError("Expected the complete TypeScript 5.9.3 library.")
    manifest = []
    for path in sorted(sources, key=lambda p: p.name):
        if (
            not re.fullmatch(r"typescript\.js|lib[a-z0-9.]*\.d\.ts", path.name)
            or not path.is_file()
        ):
            raise ValueError("Invalid TypeScript library member.")
        with path.open("rb") as stream:
            data = stream.read(10000000 if path.name == "typescript.js" else 2500000)
            if stream.read(1):
                raise ValueError("TypeScript library file exceeds bounds.")
        manifest.append(f"{path.name}:{sha256_hex(data)}\n")
        (target / path.name).write_bytes(data)
    if sha256_hex("".join(manifest).encode()) != _TS_LIB_DIGEST:
        raise ValueError("TypeScript library digest mismatch. Restore 5.9.3.")


def _compile_staged_typescript(blobs, root, deadline):
    """Run the operator's pinned Node binary, never source or workspace configuration."""
    import tempfile
    from . import file_sha256
    from .repo_coordination import _remaining

    lib = Path(os.environ["FACTORY_STAGED_TS_LIB"])
    node = Path(os.environ.get("FACTORY_STAGED_NODE", ""))
    if any(
        not p.is_absolute() or p.resolve().is_relative_to(root.resolve())
        for p in (lib, node)
    ):
        raise ValueError(
            "Set trusted absolute compiler and Node paths outside the project."
        )
    node = node.resolve(strict=True)
    pin = os.environ.get("FACTORY_STAGED_NODE_SHA256")
    if not node.is_file() or not pin or file_sha256(node) != pin:
        raise ValueError("Check the trusted FACTORY_STAGED_NODE_SHA256 pin.")
    with tempfile.TemporaryDirectory(prefix="cf-ts-") as folder:
        target = Path(folder).resolve()
        _copy_ts_lib(lib, target)
        names = []
        for i, raw in enumerate(blobs.values()):
            names.append(f"unit{i}.ts")
            (target / names[-1]).write_bytes(raw)
        (target / "inputs.json").write_text(json.dumps(names), encoding="utf8")
        child = run_cli_detailed(
            str(node),
            [
                "--permission",
                f"--allow-fs-read={target}",
                "--no-global-search-paths",
                "--no-addons",
                "--max-old-space-size=256",
                "-e",
                _TS_PROGRAM,
            ],
            target,
            env={k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ},
            timeout=min(10, _remaining(deadline)),
            max_stream_bytes=4096,
        )
    if (
        not child["ok"]
        or not child["cleanup_confirmed"]
        or child["stdout"] != f"CHECKED:{len(blobs)}".encode()
        or file_sha256(node) != pin
    ):
        raise ValueError(
            "Staged TypeScript verification failed. Check Node permissions, imports and strict type diagnostics."
        )
    return dict(
        state="PASS",
        checked=len(blobs),
        compiler_sha256=_TS_LIB_DIGEST,
        node_sha256=pin,
        profile="isolated-strict-es2022",
        worker_credit=False,
        inputs={p: sha256_hex(data) for p, data in blobs.items()},
    )


def _staged_ts_blobs(root, deadline, paths, scope):
    from .repo_coordination import _check_git, _index_changes, _INDEX_DIFF

    raw = _check_git(root, deadline, *_INDEX_DIFF)
    if sha256_hex(raw) != scope.get("change_sha256"):
        raise ValueError("Staged TypeScript snapshot changed.")
    _, entries = _index_changes(raw)
    objects = dict(entries)
    expected = {p["path"]: p["sha256"] for p in scope["captured"]}
    blobs = {}
    for name in paths:
        if name not in objects or name not in expected:
            raise ValueError("Staged TypeScript capture changed.")
        data = _check_git(root, deadline, "cat-file", "blob", objects[name])
        if sha256_hex(data) != expected[name]:
            raise ValueError("Staged TypeScript content changed.")
        if not _isolated_ts_source(name, data):
            raise ValueError(
                "Review declaration files, suppressed diagnostics and oversized TypeScript inputs separately."
            )
        data.decode("utf8")
        blobs[name] = data
    return blobs


def staged_language_gaps(other, paths, row, scan, compiler):
    """Discharge only the matching language check. All other gates remain independent."""
    if compiler and ".ts" in other and os.getenv("FACTORY_STAGED_TS_LIB"):
        root, deadline = compiler
        names = [p for p in paths if Path(p).suffix.lower() == ".ts"]
        if (
            0 < len(names) <= 32
            and not row["omitted"]
            and row["pattern_state"] == "OK"
            and row["pattern_files"] >= len(names)
        ):
            blobs = _staged_ts_blobs(root, deadline, names, scan["staged_scope"])
            row["typescript"] = _compile_staged_typescript(blobs, root, deadline)
            other = [ext for ext in other if ext != ".ts"]
    if other:
        return [
            "Python static coverage excludes "
            + ", ".join(other)
            + ". Run the matching language checks."
        ]
    return []
