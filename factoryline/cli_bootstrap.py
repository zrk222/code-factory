"""Lightweight installed FactoryLine command entry point.

The entry point also applies the commercial launch default before dispatch:
from January 2, 2027 the CLI defaults to commercial enforcement unless the
operator set FACTORY_COMMERCIAL_MODE explicitly (see
factoryline.commercial_launch). Before the launch date this changes
nothing. Quick paths (--help / --version / live) return before dispatch.
"""

import sys
import time
from pathlib import Path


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


def main(argv=None) -> int:
    """Show quick help and version probes without loading the command registry."""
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
    from .commercial_launch import apply_launch_default_mode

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


if __name__ == "__main__":
    raise SystemExit(main())
