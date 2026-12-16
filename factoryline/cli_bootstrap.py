"""Lightweight installed FactoryLine command entry point.

The entry point also applies the commercial launch default before dispatch:
from January 15, 2027 UTC the CLI defaults to commercial enforcement unless the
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
  Check staged files factory check
  Test my change     factory first-proof --since HEAD
  Try any one test   factory first-proof --mine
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
    """Keep the original bootstrap import available to callers."""
    from .cli_first_lap import _root_from_argv as resolve

    return resolve(argv, fallback)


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
    import os

    host = os.environ.get("FACTORY_LIVE_HOST")
    if host in {
        "muse",
        "jetbrains",
        "junie",
        "claude",
        "codex",
        "opencode",
        "deepseek",
        "cursor",
    } and not os.environ.get("FACTORY_LIVE_OPERATION"):
        return _local_client(values, host)
    return _run_command(values)


def _local_client(values, host):
    from .cli_studio import _live_action, _static_scan_scope
    from .live_activity import app_scope, client_app, observe_client

    brick = "appforge" if values[:1] == ["appforge"] else "factory"
    with app_scope(client_app(host)):
        return observe_client(
            host,
            brick,
            _live_action(values),
            lambda: _run_command(values),
            arguments=values,
            scan_scope=_static_scan_scope,
        )


def _run_command(values: list[str]) -> int:
    # Launch default: from 2027-01-15 the CLI enforces the commercial policy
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


# Launch date and activation of enterprise_enforcement.DEFAULT_POLICY, kept here
# so the bundled-policy case never imports the enforcement stack (~0.6 s cold).
# tests/test_commercial_packaging.py binds these to the bundled policy.
_BUNDLED_LAUNCH = ("2027-01-15", True)


def _bundled_policy_mode(
    now: datetime | None, env: dict[str, str] | None
) -> str | None:
    """Resolve the bundled-policy mode, or None when the full resolver is needed."""
    import os
    from datetime import date, datetime, timezone

    selected = os.environ if env is None else env
    if (selected.get("FACTORY_COMMERCIAL_MODE") or "").strip():
        return None
    # The full resolver loads the policy override from the process environment.
    if os.environ.get("FACTORY_COMMERCIAL_POLICY"):
        return None
    moment = now if now is not None else datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    launch, active = _BUNDLED_LAUNCH
    if active and moment.astimezone(timezone.utc).date() >= date.fromisoformat(launch):
        return "enforce"
    return "off"


def effective_commercial_mode(
    *,
    policy: Any | None = None,
    now: datetime | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Compatibility entry point for the enterprise policy resolver."""
    if policy is None:
        bundled = _bundled_policy_mode(now, env)
        if bundled is not None:
            return bundled
    from .enterprise_enforcement import effective_commercial_mode as resolve

    return resolve(policy=policy, now=now, env=env)


def apply_launch_default_mode() -> str:
    """Apply the launch-derived mode as an environment default.

    Only sets ``FACTORY_COMMERCIAL_MODE`` when the operator has not set it
    and the derived mode is not ``off``. Returns the mode in effect after
    this call. Safe to call on every CLI invocation: before the launch date
    it changes nothing.
    """
    import os

    if os.environ.get("FACTORY_COMMERCIAL_MODE", "").strip():
        # An explicit operator mode always wins; resolving it changes nothing.
        return os.environ["FACTORY_COMMERCIAL_MODE"]
    mode = effective_commercial_mode()
    if mode != "off" and not os.environ.get("FACTORY_COMMERCIAL_MODE", "").strip():
        os.environ["FACTORY_COMMERCIAL_MODE"] = mode
    return os.environ.get("FACTORY_COMMERCIAL_MODE", "off")


def resolve_commercial_subject(*, env: dict[str, str] | None = None) -> str:
    """Keep the original seat lookup available without loading the CLI."""
    from .enterprise_receipts import resolve_commercial_subject as resolve

    return resolve(env=env)


def resolve_commercial_subject_info(
    *, env: dict[str, str] | None = None, home: str | Path | None = None
) -> dict[str, Any]:
    """Keep the original diagnostic entry point for integrations."""
    from .enterprise_receipts import resolve_commercial_subject_info as resolve

    return resolve(env=env, home=home)


def cpu_kernel_profile() -> dict[str, Any]:
    """Return host CPU topology through the original bootstrap API."""
    from .worker_budget import cpu_kernel_profile as profile

    return profile()


def optimal_worker_count(
    kind: str = "io_bound",
    *,
    items: int | None = None,
    env_var: str | None = None,
    cap: int = 32,
) -> int:
    """Return the worker budget through the original bootstrap API."""
    from .worker_budget import optimal_worker_count as count

    return count(kind, items=items, env_var=env_var, cap=cap)


if __name__ == "__main__":
    raise SystemExit(main())
