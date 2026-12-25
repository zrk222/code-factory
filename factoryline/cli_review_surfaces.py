"""CLI boundary for share cards, adoption, counterexamples, guardrails, and resilience."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from . import cli_coordination as journal
from . import counterexample as ce
from .cli_coordination import (
    _display_value,
    _edit_digest,
    _private_replace,
    _read_current,
    _review_dir,
    _undo_review,
    _verify_accepted,
    _write_batch,
    _write_reviewed,
)
from collections import defaultdict
import ast
import time
from . import canonical_json_compat_bytes as _canonical
from hashlib import sha256
import os
from typing import Mapping
from .workspace_advisor import WorkspaceAdvisorError, inspect_workspace
from . import CodedError


def add_parser(sub: Any) -> None:
    """Register bounded review and evidence-surface command families."""
    explain = sub.add_parser(
        "explain", help="explain one scan finding by rule or unique ID prefix"
    )
    explain.add_argument("finding")
    explain.add_argument(
        "--report", help="read a saved scan JSON report instead of local history"
    )
    undo = sub.add_parser(
        "undo", help="restore the last review edit if its bytes still match"
    )
    config = sub.add_parser(
        "config-init",
        help="create a reviewable factory.toml without overwriting a file",
    )
    pulse = sub.add_parser(
        "pulse", help="print the last local check or seven-day verified recap"
    )
    pulse.add_argument("--week", action="store_true")
    pulse.add_argument("--host", default="terminal")
    pulse.add_argument("--app")
    for parser in (explain, undo, config, pulse):
        parser.add_argument("--root", default=".")
    proof_card = sub.add_parser(
        "proof-card",
        help="create a privacy-safe share card from one verified local E2E receipt",
    )
    proof_card.add_argument(
        "receipt",
        help="workspace-contained E2E receipt, or mission completion with --local-details",
    )
    proof_card.add_argument(
        "--mutation-badge",
        action="store_true",
        help="build a local registry entry from a First Proof activation.json",
    )
    proof_card.add_argument(
        "--include-activation",
        action="append",
        default=[],
        help="include another activation in the same mutation set",
    )
    proof_card.add_argument(
        "--learn-locally",
        action="store_true",
        help="suggest the most useful next test, kept out of the shared files",
    )
    proof_card.add_argument("--root", default=".")
    proof_card.add_argument(
        "--out-dir",
        default=None,
        help="output directory (default: .factory/share; local details: .factory/completion-details)",
    )
    proof_card.add_argument("--json", action="store_true")
    proof_card.add_argument(
        "--local-details",
        action="store_true",
        help="summarize a mission completion receipt locally; includes task and file details",
    )

    adoption = sub.add_parser(
        "adoption",
        help="record and inspect local opt-in activation milestones without central telemetry",
    )
    adoption_sub = adoption.add_subparsers(required=True, dest="adoption_cmd")
    adoption_status = adoption_sub.add_parser(
        "status", help="read local aggregate activation milestones"
    )
    adoption_record = adoption_sub.add_parser(
        "record", help="record one explicit local activation milestone"
    )
    adoption_record.add_argument(
        "milestone", choices=["first_proof_completed", "seven_day_return"]
    )
    adoption_record.add_argument("--evidence-sha256")
    adoption_export = adoption_sub.add_parser(
        "export", help="write an aggregate, identity-free activation status receipt"
    )
    adoption_export.add_argument("--out", required=True)
    for command in (adoption_status, adoption_record, adoption_export):
        command.add_argument("--root", default=".")
        command.add_argument("--json", action="store_true")

    counterexample = sub.add_parser(
        "counterexample",
        help="plan, review, or explicitly reproduce a pinned functional counterexample",
    )
    counterexample_sub = counterexample.add_subparsers(
        required=True, dest="counterexample_cmd"
    )
    counterexample_plan = counterexample_sub.add_parser(
        "plan",
        help="compile one hash-sealed negative-proof plan from bounded requirements",
    )
    counterexample_plan.add_argument(
        "source", help="workspace-contained factory.counterexample-source.v1 JSON path"
    )
    counterexample_plan.add_argument(
        "--out", required=True, help="explicit plan output path"
    )
    counterexample_verify = counterexample_sub.add_parser(
        "verify",
        help="fail closed for tampered, stale, or incomplete negative-proof plans",
    )
    counterexample_verify.add_argument(
        "plan", help="workspace-contained factory.counterexample-plan.v1 JSON path"
    )
    pair = counterexample_sub.add_parser(
        "review", help="locate a reported Python issue or check two local predictions"
    )
    pair.add_argument("issue", help="workspace text file describing the issue")
    pair.add_argument("files", nargs="+", help="relative Python source paths")
    pair.add_argument(
        "--import-context",
        action="store_true",
        help="bind direct local imports as trace evidence only",
    )
    pair.add_argument(
        "--anchor", action="append", default=[], help="candidate path:line"
    )
    pair.add_argument("--reviews", nargs=2, help="two local reviewer JSON files")
    pair.add_argument(
        "--single-witness",
        action="store_true",
        help="advisory v4.1: paired locations, one concrete example",
    )
    pair.add_argument("--second-look", nargs=2, help="fresh pair for unresolved cases")
    probe = ce.add_probe_parser(counterexample_sub)
    for command in (counterexample_plan, counterexample_verify, pair, probe):
        command.add_argument("--root", default=".")
        command.add_argument("--json", action="store_true")

    guardrail = sub.add_parser(
        "guardrail",
        help="evaluate promoted continuity metadata as redacted local guardrails",
    )
    guardrail_sub = guardrail.add_subparsers(required=True, dest="guardrail_cmd")
    guardrail_evaluate = guardrail_sub.add_parser(
        "evaluate",
        help="read promoted exact-scope metadata without retrieving memory content",
    )
    guardrail_evaluate.add_argument(
        "manifest", help="factory.guardrail-manifest.v1 JSON path"
    )
    guardrail_evaluate.add_argument(
        "--db", required=True, help="existing local continuity database"
    )
    guardrail_evaluate.add_argument("--tenant", required=True)
    guardrail_evaluate.add_argument("--subject", required=True)
    guardrail_evaluate.add_argument(
        "--roles",
        default="reader",
        help="comma-separated local roles; values are not authenticated identity",
    )
    guardrail_evaluate.add_argument(
        "--purposes", required=True, help="comma-separated exact purpose references"
    )
    guardrail_evaluate.add_argument(
        "--changed",
        action="append",
        required=True,
        help="workspace-relative changed path; repeat as needed",
    )
    guardrail_evaluate.add_argument("--json", action="store_true")
    guardrail_verify = guardrail_sub.add_parser(
        "verify", help="verify an evaluation hash and no-content redaction boundary"
    )
    guardrail_verify.add_argument(
        "evaluation", help="factory.guardrail-evaluation.v1 JSON path"
    )
    guardrail_verify.add_argument("--json", action="store_true")

    resilience = sub.add_parser(
        "resilience",
        help="derive bounded temporal fault schedules from sealed graph lineage without execution",
    )
    resilience_sub = resilience.add_subparsers(required=True, dest="resilience_cmd")
    resilience_plan = resilience_sub.add_parser(
        "plan", help="compile read-only stale, replay, and concurrency fault schedules"
    )
    resilience_plan.add_argument(
        "lineage", help="workspace-contained factory.graph-lineage.v1 JSON path"
    )
    resilience_plan.add_argument("--root", default=".")
    resilience_plan.add_argument(
        "--out", required=True, help="explicit plan output path"
    )
    resilience_plan.add_argument("--json", action="store_true")
    resilience_verify = resilience_sub.add_parser(
        "verify",
        help="fail closed for tampered, stale, or incomplete temporal schedules",
    )
    resilience_verify.add_argument(
        "plan", help="workspace-contained factory.temporal-resilience-plan.v1 JSON path"
    )
    resilience_verify.add_argument("--root", default=".")
    resilience_verify.add_argument("--json", action="store_true")


def _review_error(args, kind, exc, fallback, title=None):
    code = getattr(exc, "code", fallback)
    error = dict(schema=f"factory.{kind}.error.v1", code=code, message=str(exc))
    message = f"{title or kind} failed: {code}: {exc}"
    print(
        json.dumps(error, indent=2, sort_keys=True) if args.json else message,
        file=sys.stderr,
    )
    return 2


def _handle_proof_card(args):
    from .adoption import (
        AdoptionError,
        completion_card_from_receipt,
        export_first_proof_pairs,
        proof_card_from_receipt,
        record_adoption_event,
    )

    root, source = Path(args.root).resolve(), Path(args.receipt)
    try:
        if args.mutation_badge and not args.local_details:
            result = export_first_proof_pairs(
                root,
                [source, *args.include_activation],
                args.out_dir or ".factory/share",
                learn=args.learn_locally,
            )
            message = (
                f"Selected breaks caught {result['caught']}/{result['total']}\n"
                f"Verify {result['paths']['index.html']}#{result['sha256']}\nBadge {result['paths']['badge.svg']}"
            )
            if args.learn_locally:
                message += "\n" + result["learning"]["recommendedAction"]
        elif args.mutation_badge or args.learn_locally or args.include_activation:
            raise ValueError(
                "Use --mutation-badge without --local-details for selected First Proof pairs"
            )
        elif args.local_details:
            result = completion_card_from_receipt(
                root, source, Path(args.out_dir or ".factory/completion-details")
            )
            message = (
                f"{result['markdown']}\nSaved locally: {result['paths']['markdown']}"
            )
        else:
            result = proof_card_from_receipt(
                root, source, Path(args.out_dir or ".factory/share")
            )
            record_adoption_event(
                root, "proof_card_saved", evidence_sha256=result["card"]["card_sha256"]
            )
            message = (
                f"factory proof-card\n{'=' * 44}\noutcome  : {result['card']['outcome']}\n"
                f"card     : {result['paths']['svg']}\n"
                "privacy  : no commands, paths, repository name, prompts, logs, or user identity"
            )
    except (AdoptionError, OSError, ValueError) as exc:
        title = "local completion summary" if args.local_details else "proof card"
        return _review_error(args, "proof-card", exc, "E_PROOF_CARD_FAILED", title)
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else message)
    return 0


def _handle_adoption(args):
    from .adoption import (
        AdoptionError,
        adoption_status,
        export_adoption_status,
        record_adoption_event,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.adoption_cmd == "record":
            result = record_adoption_event(
                workspace, args.milestone, evidence_sha256=args.evidence_sha256
            )
        elif args.adoption_cmd == "export":
            result = export_adoption_status(workspace, Path(args.out))
        else:
            result = adoption_status(workspace)
    except (AdoptionError, OSError) as exc:
        return _review_error(args, "adoption", exc, "E_ADOPTION_FAILED")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("factory adoption")
        print("=" * 44)
        if args.adoption_cmd == "record":
            print(f"milestone: {result['event']['milestone']}")
            print(f"receipt  : {result['path']}")
        else:
            status = result.get("status", result)
            print(f"events   : {status['events']}")
            print(f"first    : {status['milestones']['first_proof_completed']}")
            print(f"returns  : {status['milestones']['seven_day_return']}")
            print(
                "boundary : local opt-in counts only; not users, conversion, or attribution"
            )
    return 0


def _workspace_path(workspace: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else workspace / path


def _bounded_output(
    workspace: Path, value: str, error_type, code: str, message: str
) -> Path:
    output = _workspace_path(workspace, value)
    try:
        output.resolve().relative_to(workspace)
    except ValueError as exc:
        raise error_type(code, message) from exc
    return output


def _handle_counterexample(args):
    workspace = Path(args.root).resolve()
    try:
        if args.counterexample_cmd == "reproduce":
            item = journal.record_probe(workspace, args)
            print(json.dumps(item, indent=2, sort_keys=True))
            return 0 if item["execution_verified"] else 2
        if args.counterexample_cmd == "review":
            item = ce.review_counterexample(workspace, args)
            print(json.dumps(item, indent=2, sort_keys=True))
            return int(item.get("verdict", "PASS") != "PASS")
        if args.counterexample_cmd == "plan":
            source = _workspace_path(workspace, args.source)
            out = _bounded_output(
                workspace,
                args.out,
                ce.CounterexampleError,
                "COUNTEREXAMPLE_PATH_INVALID",
                "plan output must stay inside the workspace",
            )
            payload = ce.compile_counterexample_plan(workspace, source)
            path = ce.write_counterexample_plan(payload, out)
            payload = {**payload, "path": str(path.resolve())}
        else:
            plan = _workspace_path(workspace, args.plan)
            payload = ce.verify_counterexample_plan(workspace, plan)
    except ce.CounterexampleError as exc:
        return _review_error(args, "counterexample", exc, exc.code)
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory counterexample")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(
            f"cases     : {payload.get('facts', {}).get('case_count', payload.get('case_count', 0))}"
        )
        print(
            "authority : negative-proof planning only; execution, source writes, repair, approval, and publication are locked"
        )
    return 0 if args.counterexample_cmd == "plan" or payload["ok"] else 1


def _handle_guardrail(args):
    from .continuity import (
        ContinuityError,
        principal_from_args as continuity_principal_from_args,
    )
    from .guardrails import (
        GuardrailError,
        evaluate_guardrails,
        verify_guardrail_evaluation,
    )

    try:
        if args.guardrail_cmd == "evaluate":
            principal = continuity_principal_from_args(
                args.subject,
                args.tenant,
                args.roles.split(","),
                args.purposes.split(","),
            )
            payload = evaluate_guardrails(
                Path(args.manifest),
                Path(args.db),
                principal,
                changed_paths=args.changed,
            )
        else:
            payload = verify_guardrail_evaluation(
                json.loads(Path(args.evaluation).read_text(encoding="utf-8"))
            )
    except (GuardrailError, ContinuityError, OSError, json.JSONDecodeError) as exc:
        return _review_error(args, "guardrail", exc, "GUARDRAIL_INPUT_INVALID")
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory guardrail")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(f"active    : {payload.get('facts', {}).get('active_count', 0)}")
        print(f"withheld  : {payload.get('facts', {}).get('withheld_count', 0)}")
        print(
            "boundary  : only redacted promoted metadata is evaluated; memory content, edits, execution, and promotion remain unavailable"
        )
    return 0


def _handle_resilience(args):
    from .resilience import (
        ResilienceError,
        compile_temporal_resilience_plan,
        verify_temporal_resilience_plan,
        write_temporal_resilience_plan,
    )

    workspace = Path(args.root).resolve()
    try:
        if args.resilience_cmd == "plan":
            lineage = _workspace_path(workspace, args.lineage)
            out = _bounded_output(
                workspace,
                args.out,
                ResilienceError,
                "RESILIENCE_PATH_INVALID",
                "plan output must stay inside the workspace",
            )
            payload = compile_temporal_resilience_plan(workspace, lineage)
            path = write_temporal_resilience_plan(payload, out)
            payload = {**payload, "path": str(path.resolve())}
        else:
            plan = _workspace_path(workspace, args.plan)
            payload = verify_temporal_resilience_plan(workspace, plan)
    except ResilienceError as exc:
        return _review_error(args, "temporal-resilience", exc, exc.code, "resilience")
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory temporal resilience")
        print("=" * 44)
        print(f"marker    : {payload['marker']}")
        print(
            f"schedules : {payload.get('facts', {}).get('schedule_count', payload.get('schedule_count', 0))}"
        )
        print(
            "authority : schedule derivation only; graph invocation, replay, checkpoint mutation, repair, and approval are locked"
        )
    return 0 if args.resilience_cmd == "plan" or payload["ok"] else 1


def run(args: Any) -> int:
    """Dispatch one bounded review-surface command."""
    handlers = {
        "proof-card": _handle_proof_card,
        "adoption": _handle_adoption,
        "counterexample": _handle_counterexample,
        "guardrail": _handle_guardrail,
    }
    if args.cmd in ("explain", "undo", "config-init", "pulse"):
        return _review_command(args)
    handler = handlers.get(args.cmd, _handle_resilience)
    return handler(args)


def _describe_row(row, fixes):
    code = row.get("code") or row.get("rule_id") or "review"
    fid = row.get("finding_id", "")
    site = f"{row.get('path', '.')}" + f":{row.get('line', 1)}"
    call = (row.get("facts") or {}).get("call")
    hops = [row.get("enclosing_symbol"), call]
    return dict(
        id=fid,
        rule=code,
        site=site,
        path=" → ".join(str(v)[:100] for v in hops if v) or "No recorded call path",
        why=str(
            row.get("message") or row.get("summary") or "Review the bound evidence."
        )[:300],
        fix=fixes.get(code, "Inspect the reported line and rerun the same scan."),
    )


def _explain_review(args, root):
    if args.report:
        from .protocol import _scan_findings

        report = json.loads(Path(args.report).read_bytes())
        rows = [_describe_row(r, {}) for r in _scan_findings(report)]
    else:
        rows = json.loads((_review_dir(root) / "findings.json").read_bytes())
    token = args.finding
    hits = [
        r
        for r in rows
        if r["rule"] == token or (len(token) >= 8 and r["id"].startswith(token))
    ]
    if len(hits) != 1:
        raise ValueError(
            "use a unique finding ID from scan, or provide --report SCAN.json"
        )
    row = hits[0]
    for label, key in (
        ("Where", "site"),
        ("Rule", "rule"),
        ("Why", "why"),
        ("Trace", "path"),
        ("Fix", "fix"),
    ):
        print(label, _display_value(row[key]))
    print(
        "To accept this finding, run factory scan --triage, press a and supply an owner and reason."
    )


def _remember_findings(root, rows, fixes):
    try:
        path = _review_dir(root) / "findings.json"
        summary = [_describe_row(row, fixes) for row in rows[:1000]]
        _private_replace(path, json.dumps(summary).encode())
    except (OSError, ValueError):
        print(
            "Could not save local explanations. Use factory explain with --report.",
            file=sys.stderr,
        )


def _review_command(args):
    root = Path(args.root).resolve()
    try:
        if args.cmd == "undo":
            _undo_review(root)
        elif args.cmd == "explain":
            _explain_review(args, root)
        elif args.cmd == "pulse":
            _terminal_pulse(args, root)
        else:
            _write_reviewed(
                root,
                "factory.toml",
                None,
                b'[scan]\nfail_on = "high"\nignore_paths = []\n# baseline = ".factory/scan-baseline.json"\n',
            )
            print("Created factory.toml. Use factory undo to reverse this change.")
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        RecursionError,
    ) as exc:
        print(f"{args.cmd} refused: {_display_value(exc)}", file=sys.stderr)
        return 2
    return 0


def architecture_brief_directory(root, action="architecture"):
    """Return only the directory of this viewer’s matching live command."""
    from . import live_activity as live

    try:
        path = live._result_path(root, action)
        return path.parent if path else None
    except (OSError, ValueError):
        return None


def record_cli_check(root, report):
    """A wrapped external check can settle its own attempt, never prove the viewer."""
    from . import compat_sha, live_activity as live

    try:
        viewer = Path.cwd().resolve()
        if root == viewer or sys.argv[1:2] != ["check"]:
            return live.record_daily_check(root, report)
        path = live._result_path(viewer, "check")
        if not path:
            return
        target = live.retry_target(viewer, "factory", "check", sys.argv[1:])
        op = live.live_record(path.with_suffix(".json"))
        if (
            op.get("target_sha256") != compat_sha(target)
            or report.get("schema") != "factory.check.v1"
            or report.get("release_approval") is not False
            or report.get("receipt_sha256")
            != compat_sha({k: v for k, v in report.items() if k != "receipt_sha256"})
        ):
            return
        suffix, summary = live._external_record(report, path.exists())
        live.write_live_record(path.with_suffix(suffix), summary)
    except (OSError, ValueError, KeyError, TypeError):
        return


def _terminal_pulse(args, root):
    from .live_activity import app_scope, client_app, live_pulse, _weekly_view

    with app_scope(args.app or client_app(args.host)):
        if args.week:
            result = _weekly_view(root, int(time.time()) // 5)
            delta = result.get("saved_ms")
            saved = (
                f"{delta / 60000:+.1f} min saved"
                if delta is not None
                else "no paired timings"
            )
            print(
                f"7 days · {result['passes']} verified passes · {result['repairs']} repairs · {result['reused']} reused checks · {saved}"
            )
            return
        latest = live_pulse(root)["latest"]
        if (
            not latest
            or time.time() * 1000 - latest["started_ms"] - latest["elapsed_ms"] > 120000
        ):
            print("○ CF idle")
            return
        state = latest["state"]
        icon = {"red": "🔴", "green": "🟢", "amber": "🟠", "running": "◉"}.get(
            state, "○"
        )
        print(f"{icon} CF {latest['action']} · {state}")


def _mechanical_change(call, lines, imports):
    """Single-line direct calls. Never interpret a command or evaluate user code."""

    if not isinstance(call, ast.Call) or call.lineno != call.end_lineno:
        return
    line = lines[call.lineno - 1]
    if not line.isascii() or len(line) > 180 or not line.expandtabs().isprintable():
        return
    raw = line.encode()[call.col_offset : call.end_col_offset].decode()
    if line.strip() != raw and not re.fullmatch(
        r"(?:return |[a-zA-Z_]\w* *= *)" + re.escape(raw), line.strip()
    ):
        return
    if "requests" in imports and re.fullmatch(r"requests\.get\(url\)", raw):
        return ("REQUEST_TIMEOUT", line, line.replace(raw, raw[:-1] + ", timeout=10)"))


def _local_module_shadow(root, name, module):
    return any(
        (base / entry).exists()
        for base in (root, (root / name).parent)
        for entry in (module, module + ".py")
    )


def _source_edits(root, source, matching):
    from .repair_loop import _module_imported

    name = source.get("path", "")
    if not name.endswith(".py") or source.get("bytes", 0) > 1048576:
        return
    raw = _read_current(root, name)
    if raw is None or _edit_digest(raw) != source.get("sha256"):
        raise ValueError(f"stale scan for {_display_value(name)}")
    if b"requests.get" not in raw:
        return
    text = raw.decode("utf-8-sig")
    tree = ast.parse(text)
    imports = {
        m
        for m in ("requests",)
        if _module_imported(tree, m) and not _local_module_shadow(root, name, m)
    }
    lines = text.splitlines()
    for node in ast.walk(tree):
        patch = _mechanical_change(node, lines, imports)
        if not patch:
            continue
        rule, old, new = patch
        fid = matching.get((name, node.lineno, rule))
        if fid or rule == "REQUEST_TIMEOUT":
            yield dict(
                path=name,
                line=node.lineno,
                rule=rule,
                old=old,
                new=new,
                fid=fid,
                sha=source["sha256"],
            )


def _proposals(root, result):
    static = result.get("static_security") or {}
    hits = {
        (r["path"], r["line"], r.get("code")): r.get("finding_id")
        for r in static.get("findings", [])
        if type(r.get("line")) is int and r.get("path")
    }
    flagged: dict[str, list] = {}
    for row in static.get("findings", []):
        flagged.setdefault(row.get("path"), []).append(row)
    for source in static.get("sources", []):
        try:
            found = list(_source_edits(root, source, hits))
            found += _rewrite_edits(root, source, flagged, found)
        except (SyntaxError, UnicodeError, RecursionError):
            continue
        yield from found


def _rewrite_edits(root, source, flagged, found):
    """yaml.safe_load, except Exception and argument lists, as reviewed line edits."""
    from .repair_loop import _FIXABLE_RULES, _line_fixes

    name = source.get("path", "")
    if (
        name not in flagged
        or not name.endswith(".py")
        or source.get("bytes", 0) > 1048576
    ):
        return []
    blocked = {
        rule
        for rule, module in (
            ("SECURITY_UNSAFE_YAML", "yaml"),
            ("SECURITY_SHELL_COMMAND", "subprocess"),
        )
        if _local_module_shadow(root, name, module)
    }
    rows = [
        r for r in flagged.get(name, []) if r.get("code") in _FIXABLE_RULES - blocked
    ]
    if not rows:
        return []
    raw = _read_current(root, name)
    if raw is None or _edit_digest(raw) != source.get("sha256"):
        raise ValueError(f"stale scan for {_display_value(name)}")
    taken = {change["line"] for change in found}
    return [
        dict(path=name, sha=source["sha256"], **fix)
        for fix in _line_fixes(raw, rows)
        if fix["line"] not in taken
    ]


def review_plan(root, result):
    """Project proposed changes for agents without writing or implying approval."""
    from .repair_loop import launch_repairs

    fixes = [
        {
            "path": change["path"],
            "line": change["line"],
            "rule": change["rule"],
            "finding_id": change["fid"],
            "old": change["old"],
            "new": change["new"],
            "source_sha256": change["sha"],
        }
        for change in _proposals(Path(root).resolve(), result)
    ]

    plan = {**result, "proposed_fixes": fixes}
    if launch := launch_repairs(Path(root).resolve(), result, journal):
        plan["launch_repairs"] = launch
    return plan


def _print_fix_hint(args, result):
    """Say how many safe fixes a plain scan found and how to review them."""
    try:
        count = sum(1 for _ in _proposals(Path(args.root).resolve(), result))
    except (OSError, ValueError):
        return
    if count:
        noun = "fix" if count == 1 else "fixes"
        print(
            f"fixes    : {count} safe {noun} ready; review them with factory scan --fix "
            "(agents: --fix --json lists them without writing)"
        )


def _show_patch(change):
    print(
        f"@@ {_display_value(change['path'])}:{change['line']} · {_display_value(change['rule'])} @@"
    )
    if change["rule"] == "SECURITY_SHELL_COMMAND":
        print(
            "Review executable lookup and behavior without the shell before applying."
        )
    if change["rule"] == "QUALITY_BARE_EXCEPT":
        print("except Exception no longer catches KeyboardInterrupt or SystemExit.")
    if change["rule"] == "SECURITY_UNSAFE_YAML":
        print("Safe loading rejects custom objects. Check the expected input format.")
    print("-", change["old"])
    print("+", change["new"])


def _apply_reviewed(root, changes, baseline=None, launch=()):
    """Group line changes so each file has one validated preimage."""

    plans = defaultdict(list)
    for change in changes:
        plans[change["path"]].append(change)
    writes = list(launch)
    for name, edits in plans.items():
        raw = _read_current(root, name)
        if _edit_digest(raw) != edits[0]["sha"]:
            raise ValueError(f"{_display_value(name)} changed after preview")
        lines = raw.splitlines(keepends=True)
        for edit in edits:
            i = edit["line"] - 1
            if lines[i].rstrip(b"\r\n").decode("utf-8-sig") != edit["old"]:
                raise ValueError("edit no longer matches")
            lines[i] = lines[i].replace(edit["old"].encode(), edit["new"].encode(), 1)
        output = b"".join(lines)
        ast.parse(output.decode("utf-8-sig"))
        writes.append((name, raw, output))
    accepted = None
    if baseline:
        change, accepted = baseline
        writes.append(change)
    if writes:
        _write_batch(root, writes, accepted)
    return bool(writes)


def _review_key():
    if sys.platform == "win32":
        import msvcrt

        key = msvcrt.getwch()
        if key in ("\x00", "\xe0"):
            return {"H": "up", "P": "down"}.get(msvcrt.getwch(), "")
        return key.lower()
    import tty
    import termios
    import select

    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        key = sys.stdin.read(1)
        if key == "\x1b" and select.select([fd], [], [], 0.1)[0]:
            return {"[A": "up", "[B": "down"}.get(sys.stdin.read(2), "")
        return key.lower()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def _accept_selected(root, args, result, selected):
    from .adoption import accept_scan_findings, load_scan_baseline, scan_baseline_expiry

    if args.no_baseline:
        raise ValueError("cannot accept findings with --no-baseline")
    owner = input("Owner: ").strip()
    reason = input("Reason for these acceptances: ").strip()
    if not owner or not reason:
        raise ValueError("owner and reason are required")
    expiry = scan_baseline_expiry(
        input("Expiry (YYYY-MM-DD, Enter for default): ").strip() or None
    )
    current = load_scan_baseline(root, args.baseline)
    doc, _ = accept_scan_findings(
        result, current, owner=owner, reason=reason, expires=expiry
    )
    prior = {r["finding_id"]: r for r in (current or {}).get("entries", [])}
    approved = [r for r in doc["entries"] if r["finding_id"] in selected]
    if len(approved) != len(selected):
        raise ValueError("only uniquely identified static findings can be accepted")
    prior.update({r["finding_id"]: r for r in approved})
    doc["entries"] = list(prior.values())
    doc["rename_sha256"] = {
        **(current or {}).get("rename_sha256", {}),
        **{k: v for k, v in doc.get("rename_sha256", {}).items() if k in selected},
    }
    expected = (result.get("gate", {}).get("baseline") or {}).get("sha256")
    if expected != (current or {}).get("sha256"):
        raise ValueError("baseline changed during triage")
    sources = {
        item["path"]: item["sha256"] for item in result["static_security"]["sources"]
    }
    accepted = {row["path"]: sources[row["path"]] for row in approved}
    _verify_accepted(root, accepted)
    return _prepare_baseline(root, args.baseline, doc, current), accepted


def write_review_baseline(root, relative, document, current):
    """Validate the current baseline preimage and retain a reversible edit."""
    change = _prepare_baseline(root, relative, document, current)
    _write_reviewed(root, *change)
    return root / change[0]


def _prepare_baseline(root, relative, document, current):
    from .first_lap import SCAN_BASELINE_PATH, _baseline_entries, _utc_today

    name = relative or SCAN_BASELINE_PATH
    old = _read_current(root, name)
    if _edit_digest(old.replace(b"\r\n", b"\n") if old is not None else None) != (
        current or {}
    ).get("sha256"):
        raise ValueError("baseline changed, scan again")
    data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    _baseline_entries(data, _utc_today())
    return name, old, data


def _triage_rows(rows, edits):
    approved = set()
    accepted = set()
    cursor = 0
    while cursor < len(rows):
        row = rows[cursor]
        fid = row.get("finding_id")
        print(
            f"{cursor + 1}/{len(rows)} {_display_value(row.get('code'))} {_display_value(row.get('path'))}:{row.get('line')}  ↑↓  f fix  a accept  s skip  q finish"
        )
        if fid in edits:
            _show_patch(edits[fid])
        key = _review_key()
        if key in ("q", ""):
            break
        if key == "up":
            cursor = max(0, cursor - 1)
            continue
        if key == "f" and fid not in edits:
            print("Manual repair required.")
            continue
        if key not in ("down", "s", "f", "a"):
            continue
        if key != "down":
            approved.discard(fid)
            accepted.discard(fid)
            if key == "f":
                approved.add(fid)
            if key == "a":
                accepted.add(fid)
        cursor += 1
    return [edits[k] for k in approved], accepted


def review_scan(args, result):
    """Only run in an explicit human terminal. No staged writes or test execution."""
    root = Path(args.root).resolve()
    from .repair_loop import launch_writes, review_launch

    launch = [] if args.triage else review_launch(root, result, journal)
    changes = list(_proposals(root, result))
    selected = set()
    if args.triage:
        rows = [r for r in result["static_security"]["findings"] if r.get("finding_id")]
        changes, selected = _triage_rows(
            rows, {p["fid"]: p for p in changes if p["fid"]}
        )
    else:
        for change in changes:
            _show_patch(change)
    if not changes and not selected and not launch:
        print("No mechanical changes selected.")
        return False
    print(
        f"{len(changes) + len(launch)} edits · {len(selected)} acceptances. Enter to apply and recheck, any other key cancels."
    )
    if _review_key() not in ("\r", "\n"):
        return False
    baseline = _accept_selected(root, args, result, selected) if selected else None
    _apply_reviewed(root, changes, baseline, launch_writes(root, launch, journal))
    print("Rechecking. Use factory undo to restore the whole edit.")
    return True


# Consolidated from factoryline/index_continuity.py
INDEX_CONTINUITY_SCHEMA = "factory.index_continuity.v1"
INDEX_CONTINUITY_BASELINE_SCHEMA = "factory.index_continuity_baseline.v1"
INDEX_CONTINUITY_MARKER = "INDEX_CONTINUITY_LOCAL_STRUCTURAL_ONLY"
MAX_STRUCTURAL_FILE_BYTES = 8 * 1024 * 1024
_STRUCTURAL_PATTERNS = (
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "requirements*.txt",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "pom.xml",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "*.sln",
    "*.csproj",
    "*.fsproj",
)
_SOURCE_ROOTS = {"src", "lib", "app", "apps", "packages", "modules", "test", "tests"}


class IndexContinuityError(CodedError):
    """Stable refusal from the local continuity guard."""


def _sha_file(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _workspace(root: Path | str) -> Path:
    workspace = Path(root).resolve()
    if not workspace.is_dir():
        raise IndexContinuityError(
            "INDEX_CONTINUITY_ROOT_INVALID",
            "workspace root must be an existing directory",
        )
    return workspace


def _inside(root: Path, path: Path | str) -> Path:
    resolved = Path(path).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise IndexContinuityError(
            "INDEX_CONTINUITY_PATH_OUTSIDE_ROOT",
            "path must stay inside the workspace root",
        ) from exc
    return resolved


def _structural_files(workspace: Path) -> list[dict[str, object]]:
    candidates: dict[str, Path] = {}
    for pattern in _STRUCTURAL_PATTERNS:
        for path in workspace.glob(pattern):
            if path.is_file() and not path.is_symlink():
                candidates[path.relative_to(workspace).as_posix()] = path
    entries: list[dict[str, object]] = []
    for relative, path in sorted(candidates.items()):
        size = path.stat().st_size
        entry: dict[str, object] = {"path": relative, "bytes": size}
        if size <= MAX_STRUCTURAL_FILE_BYTES:
            entry["sha256"] = _sha_file(path)
            entry["state"] = "hashed"
        else:
            entry["state"] = "too_large"
            entry["boundary"] = (
                f"Skipped content hash above {MAX_STRUCTURAL_FILE_BYTES} bytes."
            )
        entries.append(entry)
    return entries


def _source_roots(workspace: Path) -> list[str]:
    return sorted(
        child.name
        for child in workspace.iterdir()
        if child.is_dir()
        and not child.is_symlink()
        and child.name.lower() in _SOURCE_ROOTS
    )


def _managed_topology(advice: Mapping[str, object]) -> list[dict[str, object]]:
    raw = advice.get("managed_directory_summary")
    if not isinstance(raw, list):
        return []
    entries = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        path, category = item.get("path"), item.get("category")
        files, size = item.get("files"), item.get("bytes")
        if (
            isinstance(path, str)
            and isinstance(category, str)
            and isinstance(files, int)
            and isinstance(size, int)
        ):
            entries.append(
                {"path": path, "category": category, "files": files, "bytes": size}
            )
    return sorted(entries, key=lambda item: (str(item["path"]), str(item["category"])))


def _baseline_core(payload: Mapping[str, object]) -> dict[str, object]:
    return {
        "workspace": payload["workspace"],
        "structural_files": payload["structural_files"],
        "source_roots": payload["source_roots"],
        "managed_topology": payload["managed_topology"],
    }


def capture_continuity_baseline(root: Path | str) -> dict[str, object]:
    """Capture bounded local structure without writing anything."""
    workspace = _workspace(root)
    try:
        advice = inspect_workspace(workspace)
    except WorkspaceAdvisorError as exc:
        raise IndexContinuityError(exc.code, str(exc)) from exc
    observed_workspace = advice["workspace"]
    payload: dict[str, object] = {
        "schema": INDEX_CONTINUITY_BASELINE_SCHEMA,
        "marker": INDEX_CONTINUITY_MARKER,
        "markers": [
            INDEX_CONTINUITY_MARKER,
            "INDEX_CONTINUITY_BASELINE_CAPTURED",
            "INDEX_CONTINUITY_NO_IDE_API",
            "INDEX_CONTINUITY_NO_WRITE_DEFAULT",
            "INDEX_CONTINUITY_NO_DURATION_PREDICTION",
        ],
        "workspace": {
            "name": observed_workspace["name"],
            "path_classification": observed_workspace["path_classification"],
            "ecosystems": observed_workspace["ecosystems"],
        },
        "structural_files": _structural_files(workspace),
        "source_roots": _source_roots(workspace),
        "managed_topology": _managed_topology(advice),
        "limitations": [
            "This baseline captures local project structure only; it does not inspect an IDE index, caches, plugins, CPU, heap, or UI responsiveness.",
            "A structural change is a review signal, not proof that an index is corrupt or that reindexing will solve a problem.",
            "File contents are never stored in the baseline; named structural files are represented by size and optional SHA-256 only.",
        ],
        "authority": {
            "ide_settings": False,
            "cache_mutation": False,
            "indexing_mutation": False,
            "network": False,
            "credential": False,
            "publication": False,
            "deployment": False,
        },
    }
    payload["baseline_sha256"] = sha256(_canonical(_baseline_core(payload))).hexdigest()
    return payload


def _atomic_json(path: Path, payload: Mapping[str, object]) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def write_continuity_baseline(
    baseline: Mapping[str, object], root: Path | str, out: Path | str
) -> str:
    """Persist one verified structural baseline at an explicit local JSON path."""
    workspace = _workspace(root)
    if baseline.get("schema") != INDEX_CONTINUITY_BASELINE_SCHEMA:
        raise IndexContinuityError(
            "INDEX_CONTINUITY_BASELINE_INVALID", "baseline has an unexpected schema"
        )
    path = _inside(workspace, out)
    if path.suffix.lower() != ".json":
        raise IndexContinuityError(
            "INDEX_CONTINUITY_BASELINE_PATH_INVALID",
            "baseline output must be a .json file",
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_json(path, baseline)
    return path.relative_to(workspace).as_posix()


def _load_baseline(root: Path, path: Path | str) -> dict[str, object]:
    resolved = _inside(root, path)
    if not resolved.is_file():
        raise IndexContinuityError(
            "INDEX_CONTINUITY_BASELINE_MISSING",
            "baseline must be an existing workspace-contained JSON file",
        )
    try:
        payload = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise IndexContinuityError(
            "INDEX_CONTINUITY_BASELINE_UNREADABLE", "baseline must be valid UTF-8 JSON"
        ) from exc
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != INDEX_CONTINUITY_BASELINE_SCHEMA
    ):
        raise IndexContinuityError(
            "INDEX_CONTINUITY_BASELINE_INVALID", "baseline has an unexpected schema"
        )
    expected = payload.get("baseline_sha256")
    if (
        not isinstance(expected, str)
        or expected != sha256(_canonical(_baseline_core(payload))).hexdigest()
    ):
        raise IndexContinuityError(
            "INDEX_CONTINUITY_BASELINE_TAMPERED",
            "baseline digest does not match its structural content",
        )
    return payload


def _by_path(entries: object) -> dict[str, Mapping[str, object]]:
    if not isinstance(entries, list):
        return {}
    return {
        item["path"]: item
        for item in entries
        if isinstance(item, Mapping) and isinstance(item.get("path"), str)
    }


def _changed_files(before: object, after: object) -> list[dict[str, object]]:
    old, new = _by_path(before), _by_path(after)
    changes: list[dict[str, object]] = []
    for path in sorted(set(old) | set(new)):
        prior, current = old.get(path), new.get(path)
        if prior is None:
            changes.append({"path": path, "change": "added"})
        elif current is None:
            changes.append({"path": path, "change": "removed"})
        elif prior != current:
            changes.append({"path": path, "change": "changed"})
    return changes


def _change(label: str, before: object, after: object) -> dict[str, object] | None:
    if before == after:
        return None
    return {"kind": label, "before": before, "after": after}


def compare_continuity(
    root: Path | str, baseline_path: Path | str
) -> dict[str, object]:
    """Compare a verified local baseline with current local project structure."""
    workspace = _workspace(root)
    before = _load_baseline(workspace, baseline_path)
    current = capture_continuity_baseline(workspace)
    changes: list[dict[str, object]] = []
    files = _changed_files(before["structural_files"], current["structural_files"])
    if files:
        changes.append({"kind": "structural_files", "files": files})
    for label in ("workspace", "source_roots", "managed_topology"):
        value = _change(label, before[label], current[label])
        if value is not None:
            changes.append(value)
    broad = bool(files) or any(
        change["kind"] in {"workspace", "source_roots"} for change in changes
    )
    scope = (
        "broad_reanalysis" if broad else "targeted_reanalysis" if changes else "stable"
    )
    recommendations = {
        "stable": "No observed structural drift. Keep investigating the runtime symptom with IDE Health if it persists.",
        "targeted_reanalysis": "Review the named managed-directory change and project-model visibility before manually changing an IDE setting.",
        "broad_reanalysis": "Review the named structural drift and let the IDE's supported project-model flow complete before considering manual cache recovery.",
    }
    report: dict[str, object] = {
        "schema": INDEX_CONTINUITY_SCHEMA,
        "marker": INDEX_CONTINUITY_MARKER,
        "markers": [
            INDEX_CONTINUITY_MARKER,
            "INDEX_CONTINUITY_BASELINE_VERIFIED",
            f"INDEX_CONTINUITY_SCOPE_{scope.upper()}",
            "INDEX_CONTINUITY_NO_IDE_MUTATION",
            "INDEX_CONTINUITY_NO_DURATION_PREDICTION",
        ],
        "baseline": {
            "path": _inside(workspace, baseline_path).relative_to(workspace).as_posix(),
            "baseline_sha256": before["baseline_sha256"],
        },
        "review_scope": scope,
        "changes": changes,
        "recommendation": recommendations[scope],
        "limitations": [
            "The report compares local project structure only. It neither reads nor repairs the JetBrains index.",
            "No reindexing duration, performance improvement, or root cause is predicted from this result.",
            "FactoryLine does not invalidate caches, change plugins, or alter IDE project settings.",
        ],
        "authority": current["authority"],
    }
    report["comparison_sha256"] = sha256(
        _canonical(
            {key: report[key] for key in ("baseline", "review_scope", "changes")}
        )
    ).hexdigest()
    return report
