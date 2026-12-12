"""redteam_bridge.py - Security-Check MCP integration + tiering (Factory side).

Bridges Code Factory agents to the private Security-Check MCP server (external
security verification lane: posture scans, exposure classification, signed
assurance briefs), with a commercial tier model mirrored on both sides.

  FREE TRIAL : each new agent key gets 2 FULL passes (findings include
               exposure_effect + fix + reproduce vectors).
  FREE       : unlimited scans afterwards, findings degrade to
               severity + title + "NEED ATTENTION" upgrade marker.
  PRO (paid seat) : everything unlocked forever, marked tier=pro.

This module is the CLIENT mirror of the server-side gate (private RED-TEAM
repo tiers.py); both sides must agree. Also patches the workspace
.factory/mcp.json so Factory agents authenticate automatically.

Defensive framing throughout: delegates over localhost HTTP to the MCP,
never probes in-process, respects signed engagement scope.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA = "factory.redteam-bridge.v2"
FREE_FULL_PASSES = 2
DEFAULT_URL = "http://127.0.0.1:8901/api/mcp"
KEY_ENV = "FACTORY_REDTEAM_KEY"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
PAID_DOMAINS = {"pro"}
ACTIONABLE_FIELDS = ("exposure_effect", "fix", "reproduce", "blast_radius")
ACTIONABLE = ACTIONABLE_FIELDS
FULL_PASS_TOOLS = frozenset({"recon_surface", "leaked_secrets_hunt", "dotfile_sweep"})

#: Complete RED-TEAM v2 tool surface this bridge expects on the server.
#: Any removal/rename on either side trips verify_tool_surface -> no silent
#: truncation of service abilities.
EXPECTED_TOOLS_V2 = frozenset(
    {
        # platform
        "platform_health",
        "route_inventory",
        # engagements
        "engage_create",
        "engage_run_status",
        "engage_abort",
        # probes (v1)
        "recon_surface",
        "auth_posture",
        "tls_grade",
        "header_strike",
        "dotfile_sweep",
        # evidence
        "findings_list",
        "evidence_fetch",
        # hygiene
        "hygiene_verify",
        "hygiene_sweep_manifest",
        # worker report pipeline (restricted-agent safe)
        "job_submit",
        "job_status",
        "job_report",
        "job_list",
        "redteam_drop_zone",
        # deep probes (v2)
        "subdomain_probe",
        "tech_fingerprint",
        "cors_abuse",
        "jwt_attack",
        "injection_lint",
        "leaked_secrets_hunt",
    }
)


def verify_tool_surface(live_tools) -> dict:
    """Compare a server tools/list against the v2 contract.

    Returns missing/unexpected names; empty both == full surface present.
    """
    live = {str(name) for name in live_tools}
    return {
        "schema": SCHEMA,
        "missing": sorted(EXPECTED_TOOLS_V2 - live),
        "unexpected": sorted(live - EXPECTED_TOOLS_V2),
        "complete": live >= EXPECTED_TOOLS_V2,
    }


# --------------------------------------------------------------- tiers
def is_paid(entry: Any) -> bool:
    """True when the key entry carries a paid plan marker."""
    if isinstance(entry, dict):
        return str(entry.get("plan", "free")).lower() in PAID_DOMAINS
    return False


def _passes(entry: Any) -> int:
    if isinstance(entry, int):
        return entry
    if isinstance(entry, dict):
        return int(entry.get("passes_used", entry.get("full_passes_used", 0)))
    return 0


def remaining_free(entry: Any) -> int:
    """Trial passes left for this key (0 when paid or exhausted)."""
    if is_paid(entry):
        return 0
    return max(FREE_FULL_PASSES - _passes(entry), 0)


def tier_of(passes_used: int, plan: str = "free") -> str:
    """Display tier for the current pass consumption + plan."""
    if plan.lower() in PAID_DOMAINS:
        return "pro"
    left = remaining_free(passes_used)
    if left > 0:
        return f"free-trial ({left} full passes left)"
    return "free"


def gate(
    findings: list[dict[str, Any]],
    passes_used: int,
    plan: str = "free",
    tool: str = "",
) -> dict[str, Any]:
    """Tier a probe report; mirrors the server-side gate."""
    tier = tier_of(passes_used, plan)
    if tier == "pro" or tool not in FULL_PASS_TOOLS or tier.startswith("free-trial"):
        return {"schema": SCHEMA, "tier": tier, "findings": findings}
    slim = []
    for row in findings:
        keep = {k: v for k, v in row.items() if k not in ACTIONABLE_FIELDS}
        keep["attention"] = (
            "NEED ATTENTION -- upgrade to Pro for fix guidance and remediation vectors."
        )
        slim.append(keep)
    return {
        "schema": SCHEMA,
        "tier": tier,
        "findings": slim,
        "upgrade": (
            "Pro unlocks: remediation vectors, exposure-effect analysis, retests."
        ),
    }


def gate_tool(
    report: dict[str, Any], entry: Any, tool: str, consume: bool = True
) -> dict[str, Any]:
    """Server-compat shim: apply the gate to a whole report dict."""
    return gate(
        report.get("findings", []),
        _passes(entry),
        is_paid(entry) and "pro" or "free",
        tool,
    )


# --------------------------------------------------------------- keys
def resolve_key(key: str = "", key_file: str = "") -> str:
    """Agent key from --key, --key-file, $FACTORY_REDTEAM_KEY, then legacy file."""
    if key:
        return key
    if key_file:
        return Path(key_file).read_text(encoding="utf-8").strip()
    env = os.environ.get(KEY_ENV, "").strip()
    if env:
        return env
    legacy = Path.home() / "RED-TEAM" / ".agent.key"
    if legacy.exists():
        return legacy.read_text(encoding="utf-8").strip()
    raise ValueError(
        f"no agent key: pass --key or --key-file, set ${KEY_ENV}, or run "
        "`python redteam.py issue <agent>` in the RED-TEAM repo"
    )


def _owner_only(path: Path) -> None:
    """The workspace config holds a bearer key; keep it readable by the owner."""
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _is_loopback(url: str) -> bool:
    return (urlparse(url).hostname or "") in LOOPBACK_HOSTS


# --------------------------------------------------------------- wiring
def wire(
    workspace: Path,
    url: str = DEFAULT_URL,
    key: str = "",
    key_file: str = "",
) -> dict[str, Any]:
    """Patch workspace .factory/mcp.json + write the recipe file."""
    ws = Path(workspace).resolve()
    if not ws.is_dir():
        raise ValueError(f"workspace missing: {ws}")
    key = resolve_key(key, key_file)

    cfg_path = ws / ".factory" / "mcp.json"
    cfg = (
        json.loads(cfg_path.read_text(encoding="utf-8"))
        if cfg_path.exists()
        else {"mcpServers": {}}
    )
    servers = cfg.setdefault("mcpServers", {})
    servers["red-team"] = {
        "url": url,
        "headers": {"authorization": f"Bearer {key}"},
        "transport": "http",
    }
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    _owner_only(cfg_path)
    recipe_path = ws / ".factory" / "red-team-recipe.md"
    recipe_path.write_text(RECIPE.replace("{url}", url), encoding="utf-8")
    return {
        "schema": SCHEMA,
        "wired": True,
        "workspace": str(ws),
        "url": url,
        "recipe": str(recipe_path),
        "servers": sorted(servers),
    }


RECIPE = """# RED-TEAM lane -- authorized security verification (Factory agents)

Server: {url} | tools/list open | tools/call keyed.
Tier model: 2 free full passes per agent key, then free = reports with
"NEED ATTENTION" markers (fix vectors paid), Pro = everything.

## Agent rules
1. `engage_create` first -- verify only hosts in its in_scope list.
2. Allowed: recon_surface, subdomain_probe, auth_posture, tls_grade,
   header_strike,
   dotfile_sweep, leaked_secrets_hunt, tech_fingerprint, cors_abuse,
   jwt_attack (simulated), injection_lint (benign markers).
3. Never write to the target, flood, brute-force, or leave scope.
4. Findings ship severity + exposure_effect + fix; escalate CRIT to human.

## Preferred workflow for RESTRICTED agents (safety-gates friendly)
NEVER execute probes in-process. Use the worker pipeline:
  1. job_submit   -> {"tool": "recon_surface", "args": {...}, "key_hint": "<hint>"} -> instant job_id
  2. job_status   -> poll QUEUED/RUNNING/DONE
  3. job_report   -> finished tier-gated Assurance Brief
  4. job_list     -> recent jobs for this key
  5. redteam_drop_zone -> filesystem dir; read Markdown reports as plain files

Heavy execution happens in the RED-TEAM worker process -- agent sandboxes
stay clean.
"""


# ----------------------------------------------------------- status / doctor
def _config_entry(workspace: Path) -> tuple[Path, dict[str, Any] | None]:
    cfg_path = Path(workspace).resolve() / ".factory" / "mcp.json"
    if not cfg_path.exists():
        return cfg_path, None
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return cfg_path, None
    entry = (cfg.get("mcpServers") or {}).get("red-team")
    return cfg_path, entry if isinstance(entry, dict) else None


def _mode_label(path: Path) -> str:
    if os.name == "nt":
        return "unchecked"
    try:
        loose = path.stat().st_mode & 0o077
    except OSError:
        return "unreadable"
    return "loose (run chmod 600)" if loose else "owner-only"


def status(workspace: Path) -> dict[str, Any]:
    """Describe the workspace wiring without ever returning the key."""
    cfg_path, entry = _config_entry(workspace)
    recipe = cfg_path.parent / "red-team-recipe.md"
    auth = str(((entry or {}).get("headers") or {}).get("authorization", ""))
    return {
        "schema": SCHEMA,
        "wired": entry is not None,
        "url": (entry or {}).get("url"),
        "key_present": auth.startswith("Bearer ") and len(auth) > len("Bearer "),
        "config_mode": _mode_label(cfg_path) if entry is not None else None,
        "recipe_present": recipe.exists(),
        "config": str(cfg_path),
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _sse_or_json_payload(raw: str, content_type: str = "") -> dict[str, Any]:
    text = raw
    if "event-stream" in content_type:
        events = [ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:")]
        text = events[-1] if events else ""
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("JSON-RPC reply must be a JSON object")
    return payload


def parse_tools(raw: str, content_type: str = "") -> list[str]:
    """Tool names from a JSON-RPC tools/list reply (plain JSON or one SSE event)."""
    payload = _sse_or_json_payload(raw, content_type)
    tools = (payload.get("result") or {}).get("tools")
    if not isinstance(tools, list):
        raise ValueError("reply has no result.tools list")
    return [str(t.get("name") if isinstance(t, dict) else t) for t in tools]


def parse_call_result(raw: str, content_type: str = "") -> dict[str, Any]:
    """Unpack a JSON-RPC tools/call reply (plain JSON or SSE) into structured data."""
    payload = _sse_or_json_payload(raw, content_type)
    if "error" in payload and payload["error"] is not None:
        err = payload["error"]
        detail = err.get("message", err) if isinstance(err, dict) else err
        raise ValueError(f"MCP error: {detail}")
    result = payload.get("result")
    if not isinstance(result, dict):
        raise ValueError("reply has no result object")
    content = result.get("content")
    text_parts = [
        str(item.get("text", ""))
        for item in (content if isinstance(content, list) else [])
        if isinstance(item, dict) and item.get("type") == "text"
    ]
    parsed_data: Any = None
    if len(text_parts) == 1:
        try:
            parsed_data = json.loads(text_parts[0])
        except ValueError:
            parsed_data = text_parts[0]
    elif text_parts:
        parsed_data = "\n".join(text_parts)
    else:
        parsed_data = result
    return {
        "data": parsed_data,
        "is_error": bool(result.get("isError", False)),
    }


def _mcp_post(
    url: str,
    payload: dict[str, Any],
    *,
    key: str = "",
    timeout: float = 5.0,
) -> tuple[str, str]:
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
    }
    if key:
        headers["authorization"] = f"Bearer {key}"
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as r:
        raw = r.read(2_000_000).decode("utf-8", "replace")
        return raw, r.headers.get("content-type", "")


def fetch_tools(url: str, key: str = "", timeout: float = 5.0) -> list[str]:
    """Ask the MCP server which tools it offers (JSON-RPC tools/list, no calls)."""
    raw, content_type = _mcp_post(
        url,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        key=key,
        timeout=timeout,
    )
    return parse_tools(raw, content_type)


_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
    )
)
_DESTINATIONS = {
    "host",
    "hostname",
    "ip",
    "address",
    "domain",
    "endpoint",
    "target",
    "uri",
    "url",
    "origin",
    "baseurl",
    "targeturl",
    "destination",
    "site",
}


def _local_destination(value: str) -> bool:
    """Accept only explicit local addresses without resolving user-supplied names."""
    if not value or any(c.isspace() or c in "\\%@" or ord(c) < 32 for c in value):
        return False
    try:
        host = _target_host(value)
        if host == "localhost":
            return True
        address = ipaddress.ip_address(host)
        return any(address in network for network in _LOCAL_NETWORKS)
    except ValueError:
        return False


def _target_host(value: str) -> str:
    if value.count(":") > 1 and "/" not in value and "[" not in value:
        return str(ipaddress.IPv6Address(value))
    parsed = urlparse(value if "://" in value else "//" + value)
    if parsed.scheme not in ("", "http", "https") or parsed.port == 0:
        raise ValueError("Invalid destination")
    return parsed.hostname or ""


def _scope_ok(value: Any, destination: bool = False) -> bool:
    """Inspect nested argument values before dispatch, without network access."""
    if isinstance(value, dict):
        return not destination and all(
            _scope_ok(v, _destination_key(k)) for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return (bool(value) or not destination) and all(
            _scope_ok(v, destination) for v in value
        )
    if isinstance(value, str):
        return (
            _local_destination(value)
            if destination or "://" in value or value.startswith("//")
            else True
        )
    return not destination


def _destination_key(key: str) -> bool:
    name = key.lower().replace("-", "_").strip()
    field = name.rsplit("_", 1)[-1]
    return field in _DESTINATIONS or field.removesuffix("s") in _DESTINATIONS


def call_tool(
    url: str,
    tool: str,
    arguments: dict[str, Any] | None = None,
    key: str = "",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Invoke one authorized RED-TEAM MCP tool over JSON-RPC tools/call."""
    if not _scope_ok(arguments):
        raise ValueError("Destination outside local scope")
    raw, content_type = _mcp_post(
        url,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments or {}},
        },
        key=key,
        timeout=timeout,
    )
    return parse_call_result(raw, content_type)


def _transport_error_report(target: str, exc: Exception) -> dict[str, Any]:
    if isinstance(exc, urllib.error.HTTPError) and exc.code in (401, 403):
        return {
            "schema": SCHEMA,
            "url": target or None,
            "state": "UNAUTHORIZED",
            "detail": (
                f"HTTP {exc.code}: invalid or rejected agent key; "
                "re-run: factory redteam wire"
            ),
        }
    return {
        "schema": SCHEMA,
        "url": target or None,
        "state": "UNREACHABLE",
        "detail": str(exc)[:200],
    }


def _doctor_refusal(target: str, allow_remote: bool) -> dict[str, Any] | None:
    report = {"schema": SCHEMA, "url": target or None}
    if not target:
        return {**report, "state": "NOT_WIRED", "detail": "run: factory redteam wire"}
    if not _is_loopback(target) and not allow_remote:
        return {
            **report,
            "state": "REFUSED_REMOTE",
            "detail": "non-loopback URL; pass --allow-remote to send the key there",
        }
    return None


def _doctor_surface_report(report: dict[str, Any], live: list[str]) -> dict[str, Any]:
    surface = verify_tool_surface(live)
    state = "OK" if surface["complete"] else "TRUNCATED"
    return {**report, "state": state, "surface": surface, "tools_live": len(live)}


def _wired_target_and_key(workspace: Path, url: str = "") -> tuple[str, str]:
    _, entry = _config_entry(workspace)
    target = url or (entry or {}).get("url") or ""
    auth = str(((entry or {}).get("headers") or {}).get("authorization", ""))
    key = auth.removeprefix("Bearer ").strip()
    if not key:
        try:
            key = resolve_key()
        except ValueError:
            key = ""
    return target, key


def doctor(
    workspace: Path,
    url: str = "",
    timeout: float = 5.0,
    allow_remote: bool = False,
    fetch: Any = fetch_tools,
) -> dict[str, Any]:
    """Check the live server against the v2 tool contract. Exit-code semantics:
    state OK -> 0, TRUNCATED -> 1, NOT_WIRED / REFUSED_REMOTE / UNAUTHORIZED / UNREACHABLE -> 2."""
    target, key = _wired_target_and_key(workspace, url)
    report = _doctor_refusal(target, allow_remote)
    if report is not None:
        return report
    try:
        live = fetch(target, key, timeout)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return _transport_error_report(target, exc)
    return _doctor_surface_report({"schema": SCHEMA, "url": target}, live)


def invoke(
    workspace: Path,
    tool: str,
    arguments: dict[str, Any] | None = None,
    *,
    url: str = "",
    timeout: float = 30.0,
    allow_remote: bool = False,
    caller: Any = call_tool,
) -> dict[str, Any]:
    """Execute one workspace-wired RED-TEAM MCP tool with loopback and key guards."""
    if not tool or not isinstance(tool, str):
        raise ValueError("tool name must be a non-empty string")
    target, key = _wired_target_and_key(workspace, url)
    refusal = _doctor_refusal(target, allow_remote)
    if refusal is not None:
        return {**refusal, "tool": tool}
    if not _scope_ok(arguments):
        return {
            "schema": SCHEMA,
            "tool": tool,
            "state": "REFUSED_SCOPE",
            "detail": "Use a loopback or private IP destination. Server access does not authorize a target.",
        }
    try:
        reply = caller(target, tool, arguments or {}, key, timeout)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {**_transport_error_report(target, exc), "tool": tool}
    state = "TOOL_ERROR" if reply.get("is_error") else "OK"
    return {
        "schema": SCHEMA,
        "url": target,
        "tool": tool,
        "state": state,
        "result": reply.get("data"),
    }


def submit_job(
    workspace: Path,
    tool: str,
    arguments: dict[str, Any] | None = None,
    *,
    key_hint: str = "",
    url: str = "",
    timeout: float = 30.0,
    allow_remote: bool = False,
    caller: Any = call_tool,
) -> dict[str, Any]:
    """Submit a restricted-agent-safe RED-TEAM worker job via job_submit."""
    payload: dict[str, Any] = {"tool": tool, "args": arguments or {}}
    if key_hint:
        payload["key_hint"] = key_hint
    return invoke(
        workspace,
        "job_submit",
        payload,
        url=url,
        timeout=timeout,
        allow_remote=allow_remote,
        caller=caller,
    )


def fetch_report(
    workspace: Path,
    job_id: str,
    *,
    wait: bool = False,
    poll_interval: float = 1.0,
    max_wait: float = 60.0,
    url: str = "",
    timeout: float = 30.0,
    allow_remote: bool = False,
    caller: Any = call_tool,
) -> dict[str, Any]:
    """Poll job_status if requested, then retrieve the finished job_report Assurance Brief."""
    if wait:
        deadline = time.monotonic() + max_wait
        while True:
            st = invoke(
                workspace,
                "job_status",
                {"job_id": job_id},
                url=url,
                timeout=timeout,
                allow_remote=allow_remote,
                caller=caller,
            )
            if st["state"] != "OK":
                return st
            data = st.get("result")
            jstate = (
                str(data.get("status", "")).upper() if isinstance(data, dict) else ""
            )
            if (
                jstate in {"DONE", "FAILED", "ERROR", "ABORTED"}
                or time.monotonic() >= deadline
            ):
                break
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))
    return invoke(
        workspace,
        "job_report",
        {"job_id": job_id},
        url=url,
        timeout=timeout,
        allow_remote=allow_remote,
        caller=caller,
    )


_EXIT = {"OK": 0, "TRUNCATED": 1, "TOOL_ERROR": 1}

_SUBCOMMANDS = (
    ("wire", "write .factory/mcp.json and the agent recipe for this workspace"),
    ("status", "show the workspace wiring (never prints the key)"),
    ("doctor", "check the live server's tool list against the v2 contract"),
    ("call", "invoke one authorized RED-TEAM MCP tool directly"),
    ("submit", "submit a restricted-agent-safe RED-TEAM worker job"),
    ("jobs", "list recent RED-TEAM worker jobs for this key"),
    ("report", "fetch a finished job_report Assurance Brief (optionally polling)"),
    ("drop-zone", "show the RED-TEAM worker Markdown report drop-zone directory"),
)


def _configure_subparser(p: Any, name: str) -> None:
    p.add_argument("--workspace", default=".")
    p.add_argument("--json", action="store_true")
    if name != "status":
        p.add_argument("--url", default="")
    if name == "wire":
        p.add_argument("--key", default="")
        p.add_argument("--key-file", default="")
    if name in {"doctor", "call", "submit", "jobs", "report", "drop-zone"}:
        default_t = 5.0 if name == "doctor" else 30.0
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


def add_parser(sub: Any) -> None:
    """Register `factory redteam wire | status | doctor | call | submit | jobs | report | drop-zone`."""
    top = sub.add_parser(
        "redteam", help="wire, verify, and invoke the RED-TEAM MCP security lane"
    )
    cmds = top.add_subparsers(required=True, dest="redteam_cmd")
    for name, text in _SUBCOMMANDS:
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


def _render(result: dict[str, Any]) -> str:
    lines = [
        f"{k}: {json.dumps(v) if isinstance(v, (dict, list)) else v}"
        for k, v in result.items()
        if k not in {"schema", "surface"}
    ]
    surface = result.get("surface") or {}
    for field in ("missing", "unexpected"):
        if surface.get(field):
            lines.append(f"{field}: {', '.join(surface[field])}")
    return "\n".join(lines)


def _dispatch_cli(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    cmd = args.redteam_cmd
    if cmd == "wire":
        return wire(
            workspace, url=args.url or DEFAULT_URL, key=args.key, key_file=args.key_file
        ), 0
    if cmd == "status":
        res = status(workspace)
        return res, 0 if res["wired"] else 2
    if cmd == "doctor":
        res = doctor(workspace, args.url, args.timeout, args.allow_remote)
        return res, _EXIT.get(res["state"], 2)
    common = {
        "url": args.url,
        "timeout": args.timeout,
        "allow_remote": args.allow_remote,
    }
    if cmd == "call":
        res = invoke(workspace, args.tool, _parse_args_json(args.args), **common)
    elif cmd == "submit":
        res = submit_job(
            workspace,
            args.tool,
            _parse_args_json(args.args),
            key_hint=args.key_hint,
            **common,
        )
    elif cmd == "jobs":
        res = invoke(workspace, "job_list", {}, **common)
    elif cmd == "drop-zone":
        res = invoke(workspace, "redteam_drop_zone", {}, **common)
    else:
        res = fetch_report(
            workspace, args.job_id, wait=args.wait, max_wait=args.max_wait, **common
        )
    return res, _EXIT.get(res["state"], 2)


def _report_exit(result: dict[str, Any]) -> int:
    """Separate report readiness from transport success for the CLI and Live."""
    data = result.get("result")
    if not isinstance(data, dict):
        return 5
    status = str(data.get("status", "DONE")).upper()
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
    print(json.dumps(result, indent=2) if args.json else _render(result))
    return code
