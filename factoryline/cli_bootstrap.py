"""Lightweight installed FactoryLine command entry point.

The entry point also applies the commercial launch default before dispatch:
from January 2, 2027 the CLI defaults to commercial enforcement unless the
operator set FACTORY_COMMERCIAL_MODE explicitly. Before the launch date this changes
nothing. Quick paths (--help / --version / live) return before dispatch.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from datetime import datetime


_QUICK_HELP = """Code Factory - find the tests that would not notice your code breaking.

Start here:
  Test my tests      factory first-proof --mine
  Re-check one test  factory first-proof --test <file>::<test>
  Check a PR         factory first-proof --since origin/main
  Scan my code       factory scan --root .
  Get guidance       factory guide

Go further:
  Python-only scan   factory scan --static-only --root .
  Open dashboard     factory studio --root .
  Watch live work    factory live --attach --root .
  Check the 5 bricks factory doctor
  Preview the chain  factory init && factory assemble <feature> --dry-run
  All commands       factory --help-all

Tests run in temporary copies; your files are not changed.
Default scan includes applicable checks and authorized configured workers;
--static-only runs Python source checks without workers.
Missing evidence shows as INCOMPLETE; a scan is not release approval.
"""


def _root_from_argv(argv: list[str], fallback: Path) -> Path:
    """Resolve the command workspace before emitting its lifecycle receipt."""
    if argv[:1] == ["scan"]:
        scan_root = _scan_root_from_argv(argv)
        if scan_root is not None:
            return (fallback / scan_root).resolve()
    for index, value in enumerate(argv[:-1]):
        if value == "--root":
            candidate = Path(argv[index + 1])
            return (
                candidate if candidate.is_absolute() else fallback / candidate
            ).resolve()
    return Path(fallback).resolve()


def _scan_root_from_argv(argv: list[str]) -> Path | None:
    import argparse

    from .cli_first_lap import add_scan_parser, scan_workspace_arg

    parser = argparse.ArgumentParser(add_help=False, exit_on_error=False)
    add_scan_parser(parser.add_subparsers(), telemetry=True)
    try:
        args, unknown = parser.parse_known_args(argv)
    except argparse.ArgumentError:
        return None
    return None if unknown else Path(scan_workspace_arg(args))


def _configure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main(argv=None) -> int:
    """Show quick help and version probes without loading the command registry."""
    _configure_utf8_streams()
    values = list(sys.argv[1:] if argv is None else argv)
    if values in (["--help"], ["-h"]):
        print(_QUICK_HELP, end="")
        return 0
    if values == ["--help-all"]:
        values = ["--help"]
    if values and values[0] == "--version":
        if "--json" not in values:
            from . import __version__

            print(f"factory {__version__}")
            return 0
        from .protocol import _emit_version

        return _emit_version("--json" in values)
    if values[:1] == ["live"]:
        from .cli_studio import run_live

        return run_live(values[1:])
    return _run_command(values)


def _run_command(values: list[str]) -> int:
    # Launch default: from 2027-01-02 the CLI enforces the commercial policy
    # unless the operator set FACTORY_COMMERCIAL_MODE explicitly. Before
    # the launch date this is a no-op. Applied here (not in main) so the
    # --help / --version quick paths stay free of commercial imports.
    apply_launch_default_mode()
    if values and values[0] in {"blame", "ir-runbook"}:
        from .cli_ops import janitor_command

        return janitor_command(values)
    started = time.monotonic()
    from .ops_telemetry import _measure_phase, _phase_telemetry

    with _phase_telemetry(started):
        with _measure_phase("entrypoint_startup"):
            from .cli import main as cli_main
        return cli_main(values)


_MODES = frozenset({"off", "shadow", "enforce"})


def effective_commercial_mode(
    *,
    policy: Any | None = None,
    now: datetime | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Resolve the commercial mode for this run.

    An explicitly set ``FACTORY_COMMERCIAL_MODE`` wins (normalized; an
    unknown value falls back to ``off``, matching ``commercial_mode``).
    Otherwise the mode follows the bundled policy: ``enforce`` once the
    policy is active and the launch date has passed, ``off`` before that.
    """
    import os

    selected = os.environ if env is None else env
    raw = selected.get("FACTORY_COMMERCIAL_MODE")
    if raw is not None and raw.strip():
        mode = raw.strip().lower()
        return mode if mode in _MODES else "off"
    if policy is None:
        from .enterprise_enforcement import load_configured_policy

        policy = load_configured_policy()
    from datetime import datetime, timezone

    moment = now if now is not None else datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    if policy.activation and moment.date() >= policy.prelaunch_free_until:
        return "enforce"
    return "off"


def apply_launch_default_mode() -> str:
    """Apply the launch-derived mode as an environment default.

    Only sets ``FACTORY_COMMERCIAL_MODE`` when the operator has not set it
    and the derived mode is not ``off``. Returns the mode in effect after
    this call. Safe to call on every CLI invocation: before the launch date
    it changes nothing.
    """
    import os

    mode = effective_commercial_mode()
    if mode != "off" and not os.environ.get("FACTORY_COMMERCIAL_MODE", "").strip():
        os.environ["FACTORY_COMMERCIAL_MODE"] = mode
    return os.environ.get("FACTORY_COMMERCIAL_MODE", "off")


def _git_user_email() -> str:
    import subprocess

    try:
        proc = subprocess.run(
            ["git", "config", "user.email"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        email = (proc.stdout or "").strip()
        return email if proc.returncode == 0 and email else ""
    except Exception:
        return ""


def resolve_commercial_subject(*, env: dict[str, str] | None = None) -> str:
    """Resolve the human seat subject for local metering.

    Order: ``FACTORY_COMMERCIAL_SUBJECT`` (explicit), the local git user
    email (best effort, usually the checkout email), the operating-system
    login name. Never empty: the login name is the last resort.
    """
    import getpass
    import os

    selected = os.environ if env is None else env
    explicit = (selected.get("FACTORY_COMMERCIAL_SUBJECT") or "").strip()
    if explicit:
        return explicit
    email = _git_user_email()
    if email:
        return email
    return getpass.getuser()


def resolve_commercial_subject_info(
    *,
    env: dict[str, str] | None = None,
    home: str | Path | None = None,
) -> dict[str, Any]:
    """Resolve the seat subject with its provenance and entitlement alignment."""
    import getpass
    import os

    from .enterprise_receipts import load_entitlements, subject_matches

    selected = os.environ if env is None else env
    explicit = (selected.get("FACTORY_COMMERCIAL_SUBJECT") or "").strip()
    git_email = _git_user_email()
    if explicit:
        subject, source = explicit, "env"
    elif git_email:
        subject, source = git_email, "git"
    else:
        subject, source = getpass.getuser(), "os_login"
    entitlement_subjects = list(
        dict.fromkeys(e.subject for e in load_entitlements(home))
    )
    aligned = not entitlement_subjects or any(
        subject_matches(subject, item) for item in entitlement_subjects
    )
    info: dict[str, Any] = {
        "subject": subject,
        "source": source,
        "git_email": git_email or None,
        "entitlement_subjects": entitlement_subjects,
        "aligned": aligned,
        "warning": None,
        "remediation": None,
    }
    if not aligned:
        target = entitlement_subjects[0]
        info["warning"] = (
            f"Resolved seat subject '{subject}' ({source}) does not match "
            f"imported entitlement subject '{target}'."
        )
        info["remediation"] = (
            f'Set FACTORY_COMMERCIAL_SUBJECT="{target}" or configure '
            f'`git config --global user.email "{target}"`.'
        )
    return info


def _positive_env_int(name: str | None, *, maximum: int = 64) -> int | None:
    import os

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
    import math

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
    import os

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


if __name__ == "__main__":
    raise SystemExit(main())
