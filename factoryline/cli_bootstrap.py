"""Lightweight installed FactoryLine command entry point."""

import sys
import time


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
  Check the 5 bricks factory doctor
  Preview the chain  factory init && factory assemble <feature> --dry-run
  All commands       factory --help-all

Tests run in temporary copies; your files are not changed.
Default scan includes applicable checks and authorized configured workers;
--static-only runs Python source checks without workers.
Missing evidence shows as INCOMPLETE; a scan is not release approval.
"""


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
    return _run_command(values)


def _run_command(values: list[str]) -> int:
    if values and values[0] in {"blame", "ir-runbook"}:
        from .cli_ops import janitor_command

        return janitor_command(values)
    started = time.monotonic()
    from .ops_telemetry import _measure_phase, _phase_telemetry

    with _phase_telemetry(started):
        with _measure_phase("entrypoint_startup"):
            from .cli import main as cli_main
        return cli_main(values)
