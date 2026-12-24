"""Lightweight installed FactoryLine command entry point.

The entry point also applies the commercial launch default before dispatch:
from February 2, 2027 UTC the CLI defaults to commercial enforcement unless the
operator set FACTORY_COMMERCIAL_MODE explicitly. Before the launch date this changes
nothing. Quick paths (--help / --version / live) return before dispatch.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from . import SCAN_LEGEND, _editor_host, _shell_host
import os

if TYPE_CHECKING:
    from datetime import datetime


_QUICK_HELP = """Code Factory - find tests that miss broken code.
Start here:
  Check staged files factory check
  Try any one test   factory first-proof --mine
  Test my change     factory first-proof --since HEAD
  Check a PR         factory first-proof --since origin/main
  Scan my code       factory scan --root .
  Get guidance       factory guide

Go further:
  Python-only scan   factory scan --static-only --root .
  Open Studio        factory studio --root .  or  factory studio --attach
  Watch live work    factory live --attach --root .  or  factory live --popup
  State and bricks   factory status  or  factory doctor
  Tune CPU use       factory doctor --optimize-cpu
  Preview the chain  factory init && factory assemble <feature> --dry-run
  All commands       factory --help-all

Tests run in temporary copies; your files are not changed.
Default scan includes applicable checks and authorized configured workers;
--static-only runs Python source checks without workers.
Missing evidence shows as INCOMPLETE; a scan is not release approval.
"""

_PRE_PARSER_HELP = """
Handled before the command list above (run `factory <command> --help`):
  live        open the live activity pane or wrap a Factory command
  blame       write a signed Git history record for one file
  ir-runbook  run the signed credential incident-response runbook
"""


def _scan_worker():
    """Keep the scanner isolated. Interactive review and baseline writes stay in the parent."""
    from argparse import Namespace
    from .cli_first_lap import _local_analysis
    from .worker_budget import _SCAN_STATS, _SCAN_PROGRESS, run_scan_child

    options, reuse = json.loads(sys.argv[1])
    stats = dict(reuse=reuse, python_ms=0, python_files_reused=0)
    stats_token = _SCAN_STATS.set(stats)

    def emit(event):
        sys.stderr.buffer.write(b"CF_SCAN " + json.dumps(event).encode() + b"\n")
        sys.stderr.buffer.flush()

    progress_token = _SCAN_PROGRESS.set((os.getpid(), emit))
    try:
        result = run_scan_child(_local_analysis, Namespace(**options), stats)
        payload = {"result": result, "stats": stats}
    except (OSError, ValueError) as exc:
        payload = {"error": str(exc)}
    finally:
        _SCAN_PROGRESS.reset(progress_token)
        _SCAN_STATS.reset(stats_token)
    sys.stdout.buffer.write(json.dumps(payload, separators=(",", ":")).encode())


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


def live_main(argv=None) -> int:
    """``factory-live ARGS`` is ``factory live ARGS``, for hosts that call it by that name."""
    return main(["live", *(sys.argv[1:] if argv is None else argv)])


def live_child() -> int:
    """Only the Live wrapper starts here, so a nested command cannot mark its parent."""
    return _report_rejection(main)


# These functions parse a whole command line before any command runs.
_COMMAND_PARSERS = frozenset({"_parse_command", "janitor_command", "attach_studio"})


def _parser_rejected(stopped: SystemExit) -> bool:
    """True only when argparse refused the command line itself, not a later exit 2."""
    calls, trace = [], stopped.__traceback__
    while trace:
        calls.append(trace.tb_frame.f_code.co_name)
        trace = trace.tb_next
    return stopped.code == 2 and any(
        caller in _COMMAND_PARSERS and called in ("parse_args", "parse_known_args")
        for caller, called in zip(calls, calls[1:])
    )


def _report_rejection(run):
    """Leave the recorder a fixed note. It never holds the command or its arguments."""
    try:
        return run()
    except SystemExit as stopped:
        if _parser_rejected(stopped):
            _note_not_run()
        raise


def _note_not_run():
    from . import live_activity as live

    name = os.environ.get("FACTORY_LIVE_OPERATION", "")
    try:
        path = live._DIRECT.get() or live.live_directory(Path.cwd()) / name
        if live._OPERATION_FILE.fullmatch(path.name) and live.live_record(path):
            note = path.with_suffix(".current")
            live.write_live_record(note, {"not_run": "usage"})
    except (OSError, ValueError):
        pass  # Without the note, Live keeps the exit as an open issue.


# --- Runtime gate ----------------------------------------------------------
# Every command passes here, whatever host, shell, wrapper or hook started it.
# No setting turns the open-failure rule off.
_DELIVERS = frozenset("release pr-pack attest passport override launch".split())
_AGENT_ENV = (
    "FACTORY_LIVE_APP",
    "FACTORY_LIVE_HOST",
    "CLAUDE_CODE_SESSION_ID",
    "CODEX_THREAD_ID",
)


# Any other option may read evidence that Git does not track.
_PLAIN_CHECK = frozenset(
    "--root --since --staged --json --trust-tests --python --budget --budget-seconds".split()
)


def _repeatable(values, flags):
    """An agent's own plain check, never one that a test or another check started."""
    return (
        values[:1] == ["check"]
        and {f.partition("=")[0] for f in flags if f[:2] == "--"} <= _PLAIN_CHECK
        and "PYTEST_CURRENT_TEST" not in os.environ
        and any(map(os.environ.get, _AGENT_ENV))
    )


def _gated(values, run):
    """Refuse delivery on an open failure and an agent's repeat of a finished check."""
    flags = set(values)
    if {"-h", "--help"} & flags or values[:2] == ["release", "integrity"]:
        return run()
    repeats = _repeatable(values, flags)
    if not repeats and not _DELIVERS.intersection(values[:1]):
        return run()
    rules = _agent_rules()
    root = _root_from_argv(values, Path.cwd()).resolve()
    own = "" if repeats else values[0]
    found = rules._open_failure(root, "", "terminal", own)
    if not repeats:
        if not found:
            return run()
        print(rules._failure_text(found), file=sys.stderr)
        _note_not_run()
        return 2
    event = {
        "cwd": str(root),
        "session_id": " ".join(["runtime", *(os.getenv(k, "") for k in _AGENT_ENV)]),
        "tool_input": {"command": " ".join(["factory", *values])},
    }
    if not found and rules._repeat_guard(event, "factory check"):
        _say_unchanged("--json" in flags)
        return 0
    code = run()
    if code == 0:
        rules._remember_run(event, "factory check", lambda *_: True)
    return code


def _say_unchanged(as_json):
    """Point at the earlier answer. This is never a new pass."""
    print(_agent_rules()._unchanged_message(as_json))


def _observed_code(values):
    """Return a numeric SystemExit so Live records the result, not an interruption."""
    try:
        return _report_rejection(lambda: _run_command(values))
    except SystemExit as stopped:
        if type(stopped.code) is int:
            return stopped.code
        raise


def main(argv=None) -> int:
    """Show quick help and version probes without loading the command registry."""
    _configure_utf8_streams()
    values = list(sys.argv[1:] if argv is None else argv)
    quick = {
        ("--help",): _QUICK_HELP,
        ("-h",): _QUICK_HELP,
        ("scan", "--explain"): SCAN_LEGEND + "\n",
    }
    if text := quick.get(tuple(values)):
        print(text, end="")
        return 0
    if values == ["--help-all"]:
        try:
            return _run_command(["--help"])
        finally:  # argparse exits after printing the command list
            print(_PRE_PARSER_HELP, end="")
    if values[:1] == ["--version"]:
        return _show_version("--json" in values)
    if tuple(values) in _TOOL_HOOKS:
        return _run_tool_hook(values[1])
    if values[:1] == ["live"] or (values[:1] == ["studio"] and "--attach" in values):
        return _run_live_surface(values)

    if _unobserved(values, os.environ):
        return _run_command(values)
    return _dispatch_local(values, os.environ.get("FACTORY_LIVE_HOST"))


def _show_version(as_json: bool) -> int:
    """Print the version; load the provenance report only for JSON."""
    if not as_json:
        from . import __version__

        print(f"factory {__version__}")
        return 0
    from .protocol import _emit_version

    return _emit_version(as_json)


def _failed_prerequisite(report):
    if (
        report.get("scope") != "pr"
        or report.get("verdict") != "BLOCK"
        or report.get("task")
        or report.get("required_security")
    ):
        return None
    actions = report["actions"]
    if not report["lanes"] and "snapshot" not in report:
        if actions == [
            "Proof needs a clean worktree matching the snapshot and a committed base."
        ]:
            return "snapshot"
    if len(report["lanes"]) == 1 and _assembly_only(report, actions):
        return "assembly"
    return None


def _assembly_only(report, actions):
    lane = report["lanes"][0]
    name = lane.get("feature")
    return (
        name
        and report.get("missions") == [name]
        and lane["lane"] == "assembly"
        and lane["state"] == "BLOCK"
        and actions
        == [f"Refresh {name} evidence. Run factory verify {name} --strict-release."]
    )


def _captured(scope):
    if scope["kind"] != "git_index" or any(
        scope[k]
        for k in ("excluded", "excluded_factory_paths", "deleted_or_nonregular")
    ):
        raise ValueError("Incomplete staged inventory. Run a full check.")
    return scope["captured"]


def _staged_rechecked(result, packets):
    text = result["text_integrity"]
    scope = result["staged_scope"]
    return bool(
        packets
        and result["gate"]["decision"] == "PASS"
        and text["omitted_count"] == 0
        and text["findings"] == []
        and not any(
            scope[k]
            for k in ("excluded", "excluded_factory_paths", "deleted_or_nonregular")
        )
        and scope["captured"] == packets
    )


def _recheck_diagnostic(scan, packets):
    """Show counts only. Neither paths nor messages belong in a shared error."""
    audit = scan.get("static_security") or {}
    coverage = audit.get("audit_coverage") or {}
    policy = scan.get("file_policy") or {}
    capture = "matched" if scan["staged_scope"]["captured"] == packets else "changed"
    database = audit.get("database_context") or {}
    return (
        f"capture={capture}, files={coverage.get('files_audited', 0)}/{coverage.get('files_discovered', 0)}, "
        f"findings={len(audit.get('findings') or [])}, policy gaps={policy.get('gaps', 'unknown')}, "
        f"leads={len(policy.get('leads') or [])}, inventory complete={coverage.get('complete') is True}, "
        f"database gaps={len(database.get('gaps') or [])}, static clean={audit.get('state') == 'CLEAN'}"
    )


def _rescan_paths(root, deadline, head, report):
    from tempfile import TemporaryDirectory
    from . import cli_first_lap as lap, live_activity as live
    from .cli_ops import _janitor_capture

    paths = [r["path"] for r in _captured(report["staged_scope"])]
    raw = lap._check_git(
        root, deadline, "--literal-pathspecs", "ls-tree", "-r", "-z", head, "--", *paths
    )
    rows = []
    for line in raw.split(b"\0")[:-1]:
        entry, name = line.split(b"\t", 1)
        mode, _, oid = entry.split()
        if mode in (b"100644", b"100755"):
            rows.append((name.decode(), oid.decode()))
    if not paths or sorted(paths) != sorted(name for name, _ in rows):
        raise ValueError("Staged files missing at HEAD.")
    with TemporaryDirectory(prefix="cf-recheck-") as stage:
        packets, excluded = _janitor_capture(root, Path(stage), sorted(rows))
        if excluded or len(packets) != len(paths):
            raise ValueError("Incomplete capture at HEAD.")
        scan = lap._check_child(Path(stage), deadline, "scan", "--staged")
    if not _staged_rechecked(scan, packets) or not live._static_scope_clean(scan):
        raise ValueError(
            "Staged source recheck found issues or incomplete coverage. "
            + _recheck_diagnostic(scan, packets)
        )
    return {
        "scan": scan["run_receipt_sha256"],
        "files": len(packets),
        "full_scan": scan["state"],
        "unsupported_text": scan["text_integrity"]["unsupported_extensions"],
    }


def _recheck_prerequisite(root, deadline, base, report, scope):
    from . import cli_first_lap as lap

    snapshot = lap._check_snapshot(root, deadline, base, False)
    evidence = dict(snapshot=snapshot, lanes=[], actions=[])
    if scope == "assembly":
        if snapshot["base"] != report["snapshot"]["base"]:
            raise ValueError("Assembly base has changed.")
        rules = lap._check_policy(root, deadline, snapshot)
        # The original UI or spec may no longer differ from base. Keep its gates.
        paths = sorted(set(snapshot["paths"]).union(report["snapshot"]["paths"]))
        evidence["snapshot"] = dict(snapshot, paths=paths)
        missions = lap._daily_routes(paths, rules, report["missions"][0])
        args = SimpleNamespace(
            since=base,
            physical_matrix=None,
            billing_policy_sha256=None,
            run_bricks=False,
            task=None,
            agent=False,
        )
        if missions != report["missions"] or lap._daily_bricks(
            args, root, deadline, evidence, missions
        ):
            raise ValueError("Assembly prerequisites still blocked or changed.")
    return evidence


def _recheck_operations(directory, host):
    from . import live_activity as live

    for name, _, archived in live._display_inputs(directory):
        path = Path(name)
        row = live.live_record(path)
        if (
            row.get("host") != host
            or row.get("status") != "finished"
            or row.get("brick") != "factory"
        ):
            continue
        if not archived and row.get("action") == "check":
            if day := live._daily_summary(path, row):
                live._bind_display_check(row, day)
        yield row


def _active_recheck(directory, host, targets, pin, current):
    failed, finished = [], []
    for row in _recheck_operations(directory, host):
        if row.get("target_sha256") in targets and row.get("receipt_sha256") == pin:
            failed.append(row)
        if (
            row.get("receipt_sha256") == current
            and row.get("clean_commit")
            and row.get("exit_code") == 0
        ):
            finished.append(row["started_at"])
    if len(failed) != 1 or not finished or max(finished) < failed[0]["heartbeat_at"]:
        raise ValueError(
            "Need the original failure and a newer, complete committed check in this workspace and host."
        )
    return failed[0]


_MOVED_BASE_ERROR = "Use a trusted ancestor of HEAD as --since BASE. Check the Git history and time budget."


def _retry_graph(root, deadline, old, new):
    """Prove the saved base is still the sole fork, with no lost or deleted paths."""
    from .cli_first_lap import _check_git, _commit_diff, _snapshot_data

    base, before, head = old["base"], old["head"], new["head"]
    if not all(
        re.fullmatch("[a-f0-9]{40}|[a-f0-9]{64}", v) for v in (base, before, head)
    ):
        raise ValueError("Need full commit IDs.")

    def git(*args):
        return _check_git(root, deadline, *args)

    remote = (
        git("rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
        .decode()
        .strip()
    )
    fork = git("merge-base", "--all", remote, head).decode().split()
    if fork != [base] or remote == base or new["base"] != base:
        raise ValueError("No unique matching historical fork.")
    git("merge-base", "--is-ancestor", base, before)
    git("merge-base", "--is-ancestor", before, head)
    for snapshot in (old, new):
        raw = git(*_commit_diff(base, snapshot["head"]))
        rows = []
        actual = _snapshot_data(snapshot["head"], base, raw, rows)
        if actual != snapshot or not rows or len(rows) != len(snapshot["paths"]):
            raise ValueError("Missing, deleted or changed scope.")
    if old["paths"] != new["paths"]:
        raise ValueError("Need the original path set.")
    return remote


def _repaired_scan(old, new):
    """A changed commit must cover the entire original scan without a finding."""
    from .live_activity import _supersede_flags

    if (
        old["verdict"] != "BLOCK"
        or old["policy"] != new["policy"]
        or old["snapshot"]["head"] == new["snapshot"]["head"]
        or len(old["lanes"]) != 1
        or len(new["lanes"]) != 1
        or not _supersede_flags(new).get("clean_commit")
    ):
        return False
    before, after = old["lanes"][0], new["lanes"][0]
    return (
        before["lane"] == "scan"
        and before["state"] == "BLOCK"
        and before["complete"] is True
        and before["omitted"] == 0
        and before["static_findings"] > 0
        and before["audited"] == after["audited"]
        and before["scan_scope"] == after["scan_scope"] == "committed_changes"
        and after["state"] in ("PASS", "REVIEW")
    )


def _moved_reports(original, prior, current, *, trusted):
    if any(
        r["scope"] != "pr"
        or r.get("task")
        or r.get("required_security")
        or r.get("missions")
        for r in (original, prior, current)
    ):
        raise ValueError("Need ordinary PR checks.")
    if not trusted:
        if prior != original or not _repaired_scan(original, current):
            raise ValueError("Need a repaired scan over the original committed scope.")
        return
    if (
        original["verdict"] != "INCOMPLETE"
        or original.get("timed_out_lane") != "first-proof"
        or original["policy"] != current["policy"]
        or [lane["lane"] for lane in original["lanes"]] != ["scan"]
        or original["lanes"][0]["state"] not in ("PASS", "REVIEW")
    ):
        raise ValueError("Original must be a First Proof timeout.")
    if prior != original and not (
        prior["verdict"] == "BLOCK"
        and not prior["lanes"]
        and "snapshot" not in prior
        and prior["actions"] == [_MOVED_BASE_ERROR]
    ):
        raise ValueError(
            "Only the timeout and its refused moved-base retry are eligible."
        )
    lanes = current["lanes"]
    if [lane["lane"] for lane in lanes] != ["scan", "first-proof"] or lanes[1][
        "state"
    ] != "TEST_CAUGHT_BREAK":
        raise ValueError("Need a completed scan and caught break.")


def _retry_events(rows, targets, reports):
    from .live_activity import _parse_time

    found = []
    for target, report in zip(targets, reports, strict=True):
        matches = [
            r
            for r in rows
            if r["action"] == "check"
            and r.get("target_sha256") == target
            and r.get("receipt_sha256") == report["receipt_sha256"]
            and r.get("verdict") == report["verdict"]
        ]
        if len(matches) != 1:
            raise ValueError("Need unique, matching Live evidence for every attempt.")
        found.append(matches[0])
    first, failed, success = found
    timeline = [
        _parse_time(r[key]) for r in found for key in ("started_at", "heartbeat_at")
    ]
    if None in timeline or any(timeline[i] > timeline[i + 1] for i in (0, 2, 4)):
        raise ValueError("Invalid attempt times.")
    if (
        [r["exit_code"] for r in found] != [2, 2, 0]
        or success.get("clean_commit") is not True
        or (first != failed and timeline[1] > timeline[2])
        or timeline[3] >= timeline[4]
    ):
        raise ValueError("Need ordered attempts and a newer clean check.")
    return failed


def _moved_retry(root, directory, host, plan, prior, current, deadline):
    """Compare two recorded invocations. The plan is data and is never run."""
    from . import cli_first_lap as lap, live_activity as live

    request = live.live_record(Path(plan))
    argv = request["argv"]
    valid = [
        ["check", "--since", "origin/main"],
        ["check", "--root", ".", "--since", "origin/main"],
    ]
    trusted = argv not in valid
    if trusted and (
        not isinstance(argv, list)
        or argv[:-3] not in valid
        or argv[-3:-1] != ["--trust-tests", "--python"]
        or not isinstance(argv[-1], str)
        or not argv[-1]
        or argv[-1].startswith("-")
    ):
        raise ValueError("Need the original plain trusted PR check arguments.")
    original = live.live_record(Path(request["original"]))
    lap._check_digest(original, "receipt_sha256")
    _moved_reports(original, prior, current, trusted=trusted)
    snapshot = current["snapshot"]
    remote = _retry_graph(root, deadline, original["snapshot"], snapshot)
    pinned = argv.copy()
    pinned[argv.index("--since") + 1] = snapshot["base"]

    def target(args):
        return live.compat_sha(live.retry_target(root, "factory", "check", args))

    row = _retry_events(
        list(_recheck_operations(directory, host)),
        [target(argv), target(argv), target(pinned)],
        [original, prior, current],
    )
    return row, dict(
        remote=remote,
        base=snapshot["base"],
        original=original["receipt_sha256"],
        target=target(pinned),
    )


def _recheck_input(root, directory, options, deadline):
    from . import cli_first_lap as lap, live_activity as live

    old, new, base = options.recheck_receipt
    prior, current = (live.live_record(Path(p)) for p in (old, new))
    lap._check_digest(current, "receipt_sha256")
    if current["scope"] != "pr" or not live._supersede_flags(current).get(
        "clean_commit"
    ):
        raise ValueError("Need a complete, finding-free committed check.")
    snapshot = current["snapshot"]
    if lap._check_snapshot(root, deadline, snapshot["base"], False) != snapshot:
        raise ValueError("Current check does not match clean HEAD.")
    staged = base == "staged"
    field = "run_receipt_sha256" if staged else "receipt_sha256"
    lap._check_digest(prior, field)
    if base.startswith("moved:"):
        row, evidence = _moved_retry(
            root, directory, options.host, base[6:], prior, current, deadline
        )
        return prior, current, row, evidence
    action = "scan" if staged else "check"
    # Preserve the actual receipt and retry key. Only the default root and
    # ordering of the same flags are equivalent here.
    args = ["--staged"] if staged else ["--since", base]
    forms = (args, ["--root", ".", *args], [*args, "--root", "."])
    targets = tuple(
        live.compat_sha(live.retry_target(root, "factory", action, [action, *flags]))
        for flags in forms
    )
    row = _active_recheck(
        directory, options.host, targets, prior[field], current["receipt_sha256"]
    )
    return prior, current, row, None


def _bind_legacy_explain_sidecars(
    root: Path, directory: Path, operation, stdout_text: str
) -> None:
    from . import live_activity as live
    from .proof_delta_telemetry import build_explain_help_recheck

    rerun_row = live.live_record(operation.path)
    rerun_name = operation.path.name
    for pattern in ("operation-*.json", "attention-*.json"):
        for path in sorted(directory.glob(pattern)):
            if path.name == rerun_name:
                continue
            sidecar = build_explain_help_recheck(
                root, live.live_record(path), rerun_name, rerun_row, stdout_text
            )
            if sidecar is not None:
                live.write_live_record(
                    directory / f"recheck-{sidecar['original']}.json", sidecar
                )


def run_live_explain_help(
    root: Path, directory: Path | None, argv: list[str], env: dict[str, str], operation
) -> int:
    """Run literal `factory scan --explain`, verify help output, and bind legacy sidecars."""
    import subprocess

    try:
        proc = subprocess.run(
            argv,
            cwd=root,
            env={**env, "PYTHONUTF8": "1"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        if operation is not None:
            operation.record(status="finished", exit_code=127)
        print(f"Could not start factory: {error}", file=sys.stderr)
        return 127
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    rc = proc.returncode if proc.returncode >= 0 else 128 - proc.returncode
    if operation is not None:
        operation.record(status="finished", exit_code=proc.returncode)
        if rc == 0 and directory is not None:
            _bind_legacy_explain_sidecars(root, directory, operation, proc.stdout)
    return rc


def recheck_receipt(root, directory, options):
    """Revisit only the failed prerequisite or exact staged files. Never grant a full check."""
    from . import cli_first_lap as lap, live_activity as live

    deadline = time.monotonic() + 90
    try:
        prior, current, row, evidence = _recheck_input(
            root, directory, options, deadline
        )
        base = options.recheck_receipt[2]
        snapshot = current["snapshot"]
        if evidence:
            scope = "pinned-pr"
        elif base == "staged":
            scope = "staged-files"
            evidence = _rescan_paths(root, deadline, snapshot["head"], prior)
        elif scope := _failed_prerequisite(prior):
            evidence = _recheck_prerequisite(root, deadline, base, prior, scope)
        else:
            raise ValueError("Not a prerequisite-only block. Rerun the original check.")
        if lap._check_snapshot(root, deadline, snapshot["base"], False) != snapshot:
            raise ValueError("HEAD changed during verification.")
        if scope == "pinned-pr":
            remote = lap._check_git(
                root,
                deadline,
                "rev-parse",
                "--verify",
                "refs/remotes/origin/main^{commit}",
            )
            if remote.decode().strip() != evidence["remote"]:
                raise ValueError("Remote moved during verification.")
        key = live._recheck_key(row)
        result = dict(
            schema="factory.live-recheck.v1",
            original=key,
            scope=scope,
            head=snapshot["head"],
            current_check=current["receipt_sha256"],
            evidence=live.compat_sha(evidence),
            release_approval=False,
        )
        if scope == "pinned-pr":
            result["pins"] = evidence
        result["receipt_sha256"] = live.compat_sha(result)
        if not live._rechecked_scope(row, lambda _: result):
            raise ValueError("Original outcome is ineligible for recheck.")
        live.write_live_record(directory / f"recheck-{key}.json", result)
        print(json.dumps(dict(result, details=evidence)))
        return 0
    except (KeyError, TypeError, AttributeError, TimeoutError) as error:
        raise ValueError("Missing, malformed or timed-out recheck evidence.") from error


def _run_live_surface(values: list[str]) -> int:
    """Open the Live pane or attach Studio without loading the full CLI."""
    from .cli_studio import attach_studio, run_live

    if values[0] == "studio":
        return attach_studio(values[1:], _auto_panel, _terminal_host())
    return run_live(
        values[1:],
        panel_selector=_auto_panel,
        shell_host=_terminal_host(),
        launch_policy=apply_launch_default_mode,
        recheck=recheck_receipt,
    )


_TOOL_HOOKS = {("agent", "claude-pre-tool"), ("agent", "claude-post-tool")}


def _agent_rules():
    from . import cli_agent  # hooks and the runtime gate decide with the same code

    return cli_agent


def _run_tool_hook(name: str) -> int:
    """Answer a hook that runs on every tool call: no full CLI, no receipt per call."""
    apply_launch_default_mode()
    try:
        result = _agent_rules().run(SimpleNamespace(agent_cmd=name))
    except (OSError, ValueError) as exc:
        print(f"factory agent {name}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


def _unobserved(values, env):
    if env.get("FACTORY_LIVE_OPERATION"):
        return True
    return values[:1] == ["pulse"] or (
        values[:1] == ["continue"]
        and bool({"--intent-status", "--stop-hook"}.intersection(values))
    )


def _live_hosts():
    """Import the host list only when a live host is named, keeping plain startup lean."""
    from .live_activity import HOSTS

    return HOSTS


def _dispatch_local(values, host):
    panel = _auto_panel(values, host)
    if host and host in _live_hosts():
        return _local_client(values, host, panel)
    if panel:
        return _local_client(values, _terminal_host() or "terminal", panel)
    if values[:1] in (["scan"], ["check"]) and (client := _terminal_host()):
        if (
            _local_display(os.environ)
            and os.getenv("FACTORY_LIVE_AUTO", "auto").lower() == "auto"
        ):
            return _local_client(values, client, None)
    return _run_command(values)


def _terminal_host():
    return _shell_host(os.environ, _editor_host)


def _auto_panel(values, host):
    env = os.environ
    mode = env.get("FACTORY_LIVE_AUTO", "auto").lower()
    if mode not in ("auto", "popup") or not _local_display(env):
        return None
    if not values or {
        "-h",
        "--help",
        "--help-all",
        "--version",
        "--output-contract",
        "--pre-commit-config",
    }.intersection(values):
        return None
    if values[0] in ("mcp", "live", "completion", "studio", "pulse") or host == "muse":
        return None
    if (
        env.get("TERM") == "dumb"
        and host in (None, "terminal")
        and not _terminal_host()
    ):
        return None
    if mode == "popup":
        return "popup"
    if host in ("vscode", "cursor", "jetbrains", "junie"):
        return host
    # Codex consumes the loopback address in its own browser pane.
    return None if host == "codex" else _editor_host(env)


def _local_display(env):
    if any(
        env.get(k)
        for k in (
            "CI",
            "SSH_CONNECTION",
            "SSH_CLIENT",
            "VSCODE_REMOTE_NAME",
            "GITHUB_ACTIONS",
            "SSH_TTY",
            "CODESPACES",
            "PYTEST_CURRENT_TEST",
            "T3CODE_THREAD_ID",
            "VSCODE_AGENT_FOLDER",
            "FACTORY_LIVE_OPERATION",
        )
    ):
        return False
    if env.get("CLAUDE_CODE_REMOTE") in ("true", "1"):
        return False
    return sys.platform in ("win32", "darwin") or bool(
        env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")
    )


def _local_client(values, host, panel=None):
    from .cli_studio import _live_action, _static_scan_scope, present_live
    from .live_activity import app_scope, client_app, observe_client

    brick = "appforge" if values[:1] == ["appforge"] else "factory"
    with app_scope(client_app(host)):
        return observe_client(
            host,
            brick,
            _live_action(values),
            lambda: _observed_code(values),
            # The wrapper also drops the brick name, so both record one retry scope.
            arguments=values[1:] if brick == "appforge" else values,
            workspace=_root_from_argv
            if panel and values[:1] in (["scan"], ["check"])
            else None,
            scan_scope=_static_scan_scope,
            panel=(
                lambda root, directory: present_live(
                    root, directory, panel, None, values[0]
                )
            )
            if panel
            else None,
        )


def _run_command(values: list[str]) -> int:
    return _gated(values, lambda: _start_command(values))


def _strict_repo_qa(flags):
    """The companion emits JSON natively. Never forward arbitrary subcommands."""
    if sorted(flags) not in (
        ["--repo-wide", "--strict"],
        ["--json", "--repo-wide", "--strict"],
    ):
        print("Usage: factory forge qa --repo-wide --strict [--json]", file=sys.stderr)
        return 2
    try:
        from forgeline.cli import main as qa
    except ImportError:
        print("ForgeLine unavailable. Run factory doctor --strict.", file=sys.stderr)
        return 2
    return qa(["qa", "--repo-wide", "--strict"])


def _start_command(values: list[str]) -> int:
    # Launch default: from 2027-02-02 the CLI enforces the commercial policy
    # unless the operator set FACTORY_COMMERCIAL_MODE explicitly. Before
    # the launch date this is a no-op. Applied here (not in main) so the
    # --help / --version quick paths stay free of commercial imports.
    apply_launch_default_mode()
    if values[:2] == ["forge", "qa"]:
        return _strict_repo_qa(values[2:])
    if values and values[0] in {"blame", "ir-runbook"}:
        from .cli_ops import janitor_command

        return janitor_command(values)
    started = time.monotonic()
    from .ops_telemetry import _measure_phase, _phase_telemetry

    with _phase_telemetry(started):
        with _measure_phase("entrypoint_startup"):
            from .cli import main as cli_main
        if values[:1] == ["scan"]:
            from .worker_budget import console_scan

            return console_scan(cli_main, values)
        return cli_main(values)


# Launch date and activation of enterprise_enforcement.DEFAULT_POLICY, kept here
# so the bundled-policy case never imports the enforcement stack (~0.6 s cold).
# tests/test_commercial_packaging.py binds these to the bundled policy.
_BUNDLED_LAUNCH = ("2027-02-02", True)


def _bundled_policy_mode(
    now: datetime | None, env: dict[str, str] | None
) -> str | None:
    """Resolve the bundled-policy mode, or None when the full resolver is needed."""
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

    if os.environ.get("FACTORY_COMMERCIAL_MODE", "").strip():
        # An explicit operator mode always wins; resolving it changes nothing.
        return os.environ["FACTORY_COMMERCIAL_MODE"]
    mode = effective_commercial_mode()
    if mode != "off" and not os.environ.get("FACTORY_COMMERCIAL_MODE", "").strip():
        os.environ["FACTORY_COMMERCIAL_MODE"] = mode
    return os.environ.get("FACTORY_COMMERCIAL_MODE", "off")


def resolve_commercial_subject(*, env: dict[str, str] | None = None) -> str:
    """Keep the original seat lookup available without loading the CLI."""
    from .enterprise_enforcement import resolve_commercial_subject as resolve

    return resolve(env=env)


def resolve_commercial_subject_info(
    *, env: dict[str, str] | None = None, home: str | Path | None = None
) -> dict[str, Any]:
    """Keep the original diagnostic entry point for integrations."""
    from .enterprise_enforcement import resolve_commercial_subject_info as resolve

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
