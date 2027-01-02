"""CLI surface of the RED-TEAM lane: parser, dispatch and text rendering.

Split from ``redteam_bridge`` so that module keeps room under the module-size
grade while the command surface can grow. Calls bridge functions through the
module (``rb.invoke``), so tests that patch ``redteam_bridge`` keep working.
"""

from __future__ import annotations

import json
import sys
from importlib import import_module
from pathlib import Path
from typing import Any

from . import redteam_bridge as rb
from .redteam_bridge import DEFAULT_URL, INTENT, PURPOSE, contract

_EXIT = {"OK": 0, "TRUNCATED": 1, "TOOL_ERROR": 1, "RATE_LIMITED": 2}

_SUBCOMMANDS = (
    ("wire", "write .factory/mcp.json and the agent recipe for this workspace"),
    ("status", "show the workspace wiring (never prints the key)"),
    ("doctor", "check the live server's tool list against the v2 contract"),
    ("call", "invoke one authorized RED-TEAM MCP tool directly"),
    ("submit", "submit a restricted-agent-safe RED-TEAM worker job"),
    ("jobs", "list recent RED-TEAM worker jobs for this key"),
    ("report", "fetch a finished job_report Assurance Brief (optionally polling)"),
    ("drop-zone", "show the RED-TEAM worker Markdown report drop-zone directory"),
    ("audit-files", "audit files this workspace is handling with the RED-TEAM adapter"),
    ("deep-scan", "run a tight RED-TEAM MCP deep dynamic audit profile for a target"),
    ("engage", "manage engagement scope and lifecycle (create/abort/status)"),
)


def _configure_subparser(p: Any, name: str) -> None:
    p.add_argument("--workspace", default=".")
    p.add_argument("--json", action="store_true")
    if name != "status":
        p.add_argument("--url", default="")
    if name == "wire":
        p.add_argument("--key", default="")
        p.add_argument("--key-file", default="")
    if name in {"doctor", "call", "submit", "jobs", "report", "drop-zone", "deep-scan"}:
        default_t = (
            5.0 if name == "doctor" else (120.0 if name == "deep-scan" else 30.0)
        )
        p.add_argument("--timeout", type=float, default=default_t)
        p.add_argument("--allow-remote", action="store_true")
    if name in {"call", "submit"}:
        p.add_argument("tool", help="RED-TEAM MCP tool name")
        p.add_argument("--args", default="{}", help="JSON object of tool arguments")
    if name == "submit":
        p.add_argument("--key-hint", default="")
    if name == "report":
        p.add_argument("job_id", help="RED-TEAM worker job_id")
        p.add_argument("--wait", action="store_true")
        p.add_argument("--max-wait", type=float, default=60.0)
        p.add_argument(
            "--sarif",
            action="store_true",
            help="return SARIF 2.1.0 instead of the Assurance Brief",
        )
        p.add_argument("--offset", type=int, default=0)
        p.add_argument("--limit", type=int, default=0)
    if name == "audit-files":
        p.add_argument(
            "paths", nargs="*", help="workspace files or directories to audit"
        )
        p.add_argument(
            "--adapter", default="", help="adapter path (omit to auto-locate)"
        )
        p.add_argument("--sarif", action="store_true")
        p.add_argument("--timeout", type=float, default=30.0)
        p.add_argument("--max-files", type=int, default=0)
    if name == "deep-scan":
        p.add_argument(
            "target",
            nargs="?",
            default="",
            help="authorized target URL or host (optional for --profile jwt)",
        )
        p.add_argument(
            "--profile",
            choices=("quick", "standard", "deep", "jwt"),
            default="standard",
        )
        p.add_argument("--engagement-name", default="")
        p.add_argument(
            "--token",
            default="",
            help="JWT to analyze offline (jwt_attack); prefer --token-env or --token-file",
        )
        p.add_argument(
            "--token-env",
            default="",
            help="environment variable containing a JWT for offline jwt_attack",
        )
        p.add_argument(
            "--token-file",
            default="",
            help="local file (or '-' for stdin) containing a JWT for offline jwt_attack",
        )
        p.add_argument("--max-wait", type=float, default=90.0)
        p.add_argument(
            "--save",
            action="store_true",
            help="write JSON + SARIF artifacts under .factory/redteam/",
        )


def add_parser(sub: Any) -> None:
    """Register `factory redteam wire | status | doctor | call | submit | jobs | report | drop-zone`."""
    top = sub.add_parser(
        "redteam",
        help="first-class defensive security verification operator (read-only, scope-safe)",
        description=(
            "Authorized DEFENSIVE security verification operator for code and "
            "sites this workspace owns: what an outsider could reach right now, "
            "plus a ticket-ready fix per finding. Read-only and consent-scoped "
            "-- safe against production. Evidence, not attack output."
        ),
    )
    cmds = top.add_subparsers(required=True, dest="redteam_cmd")
    for name, text in _SUBCOMMANDS:
        if name == "engage":
            ep = cmds.add_parser("engage", help=text)
            esub = ep.add_subparsers(required=True, dest="engage_cmd")
            create = esub.add_parser(
                "create", help="declare an engagement + in-scope hosts"
            )
            create.add_argument("--workspace", default=".")
            create.add_argument("--json", action="store_true")
            create.add_argument("--url", default="")
            create.add_argument("--name", required=True)
            create.add_argument("--host", action="append", required=True)
            create.add_argument(
                "--aggression", choices=("prompt", "active", "loud"), default="active"
            )
            create.add_argument("--notes", default="")
            create.add_argument("--timeout", type=float, default=30.0)
            create.add_argument("--allow-remote", action="store_true")
            for cname, chelp in (
                ("abort", "abort an engagement immediately"),
                ("status", "show engagement state and scope"),
            ):
                cp = esub.add_parser(cname, help=chelp)
                cp.add_argument("--workspace", default=".")
                cp.add_argument("--json", action="store_true")
                cp.add_argument("--url", default="")
                cp.add_argument("engagement_id")
                cp.add_argument("--timeout", type=float, default=30.0)
                cp.add_argument("--allow-remote", action="store_true")
                if cname == "abort":
                    cp.add_argument("--reason", required=True)
            continue
        _configure_subparser(cmds.add_parser(name, help=text), name)


def _parse_args_json(raw: str) -> dict[str, Any]:
    text = (raw or "").strip() or "{}"
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"invalid --args JSON at line {exc.lineno} col {exc.colno}: {exc.msg}."
        ) from None
    if not isinstance(parsed, dict):
        raise ValueError("--args must decode to a JSON object")
    return parsed


_RENDER_SKIP = {"schema", "surface", "intent"}


def _render(result: dict[str, Any]) -> str:
    """Plain-text form: purpose banner first, then the payload without internals."""
    lines = [f"purpose: {result.get('purpose', PURPOSE)}", f"intent: {INTENT}"]
    lines.extend(
        f"{k}: {json.dumps(v) if isinstance(v, (dict, list)) else v}"
        for k, v in result.items()
        if k not in _RENDER_SKIP and k != "purpose"
    )
    surface = result.get("surface") or {}
    for field in ("missing", "unexpected"):
        if surface.get(field):
            lines.append(f"{field}: {', '.join(surface[field])}")
    return "\n".join(lines)


def _cli_engage(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """`redteam engage create|abort|status`: scope and lifecycle of an engagement."""
    common = {
        "url": args.url,
        "timeout": args.timeout,
        "allow_remote": args.allow_remote,
        "operator": True,
    }
    if args.engage_cmd == "create":
        res = rb.invoke(
            workspace,
            "engage_create",
            {
                "name": args.name,
                "in_scope_hosts": args.host,
                "aggression": args.aggression,
                "notes": args.notes,
            },
            **common,
        )
    elif args.engage_cmd == "abort":
        res = rb.invoke(
            workspace,
            "engage_abort",
            {"engagement_id": args.engagement_id, "reason": args.reason},
            **common,
        )
    else:
        res = rb.invoke(
            workspace,
            "engage_run_status",
            {"engagement_id": args.engagement_id},
            **common,
        )
    return res, _EXIT.get(res.get("state"), 2)


def _cli_job_command(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """`redteam call|submit|jobs|drop-zone|report`: the job and report surface."""
    common = {
        "url": args.url,
        "timeout": args.timeout,
        "allow_remote": args.allow_remote,
        "operator": True,  # a person typed this command and its target
    }
    cmd = args.redteam_cmd
    if cmd == "call":
        res = rb.invoke(workspace, args.tool, _parse_args_json(args.args), **common)
    elif cmd == "submit":
        res = rb.submit_job(
            workspace,
            args.tool,
            _parse_args_json(args.args),
            key_hint=args.key_hint,
            **common,
        )
    elif cmd == "jobs":
        res = rb.invoke(workspace, "job_list", {}, **common)
    elif cmd == "drop-zone":
        res = rb.invoke(workspace, "redteam_drop_zone", {}, **common)
    else:
        res = rb.fetch_report(
            workspace,
            args.job_id,
            wait=args.wait,
            max_wait=args.max_wait,
            sarif=args.sarif,
            offset=args.offset,
            limit=args.limit,
            **common,
        )
    return res, _EXIT.get(res["state"], 2)


def _dispatch_cli(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """Route one `factory redteam` command to its handler."""
    cmd = args.redteam_cmd
    if cmd == "wire":
        return (
            rb.wire(
                workspace,
                url=args.url or DEFAULT_URL,
                key=args.key,
                key_file=args.key_file,
            ),
            0,
        )
    if cmd == "status":
        res = rb.status(workspace)
        return res, 0 if res["wired"] else 2
    if cmd == "doctor":
        res = rb.doctor(workspace, args.url, args.timeout, args.allow_remote)
        return res, _EXIT.get(res["state"], 2)
    if cmd == "audit-files":
        file_audit = import_module(".redteam_file_audit", __package__)
        return file_audit.cli_audit_files(args, workspace)
    if cmd == "deep-scan":
        deep = import_module(".redteam_deep_scan", __package__)
        return deep.cli_deep_scan(args, workspace)
    if cmd == "engage":
        return _cli_engage(args, workspace)
    return _cli_job_command(args, workspace)


def _report_exit(result: dict[str, Any]) -> int:
    """Separate report readiness from transport success for the CLI and Live."""
    data = result.get("result")
    if not isinstance(data, dict):
        return 5
    if data.get("version") == "2.1.0" and isinstance(data.get("runs"), list):
        return 0  # SARIF document: findings live in runs[].results
    status = str(data.get("status") or data.get("state") or "DONE").upper()
    if status in {"PENDING", "QUEUED", "RUNNING", "IN_PROGRESS"}:
        return 3
    if status in {"ERROR", "FAILED", "ABORTED", "CANCELLED", "CANCELED"}:
        return 4
    rows = data.get("findings")
    if status != "DONE" or not isinstance(rows, list) or len(rows) > 1_000_000:
        return 5
    return 0 if all(isinstance(row, dict) for row in rows) else 5


def run_cli(args: Any) -> int:
    """Execute one `factory redteam` command; returns the process exit code."""
    workspace = Path(args.workspace)
    try:
        result, code = _dispatch_cli(args, workspace)
    except (ValueError, OSError) as exc:
        print(f"redteam: {exc}", file=sys.stderr)
        return 2
    if args.redteam_cmd == "report" and code == 0:
        code = _report_exit(result)
        if code:
            result["state"] = {3: "PENDING", 4: "FAILED", 5: "INCOMPLETE"}[code]
    if args.redteam_cmd == "report" and code == 0:
        from .live_activity import observe_bridge_report

        try:
            observe_bridge_report(workspace, result)
        except (OSError, ValueError):
            pass  # An absent or read-only Live workspace must not block delivery.
    result = contract(result)
    print(json.dumps(result, indent=2) if args.json else _render(result))
    return code
