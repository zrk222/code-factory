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

import base64
import functools
from importlib import import_module
import binascii
import hashlib
import re
import subprocess
from typing import Callable
from urllib.parse import quote

import ipaddress
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import PRIVATE_MCP_RULES


def _urllib_modules():
    import urllib.error
    import urllib.request

    return urllib.request, urllib.error


SCHEMA = "factory.redteam-bridge.v2"
FREE_FULL_PASSES = 2
DEFAULT_URL = "http://127.0.0.1:8901/api/mcp"
KEY_ENV = "FACTORY_REDTEAM_KEY"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
PAID_DOMAINS = {"pro"}
ACTIONABLE_FIELDS = ("exposure_effect", "fix", "reproduce", "blast_radius")
ACTIONABLE = ACTIONABLE_FIELDS
FULL_PASS_TOOLS = frozenset({"recon_surface", "leaked_secrets_hunt", "dotfile_sweep"})

#: Purpose contract. A closed-source model that has never seen RED-TEAM (Codex,
#: Claude Code, anything else) gets `purpose` on every payload, so it can reason
#: about the lane without a host file, a repo tour or a look at the server code.
#: Keep it short; it is repeated on every answer.
PURPOSE = "defensive security verification"
INTENT = (
    "Authorized, read-only check of what an outsider could reach on assets this "
    "workspace owns. Findings carry a fix; treat them as evidence, not exploit "
    "output. Consent-scoped, safe against production, advisory only."
)


#: Emitted on every payload. One key, no internals: no host path, no server
#: source, no tool contract detail the model has to learn.
def contract(result: dict[str, Any]) -> dict[str, Any]:
    """Stamp the defensive purpose contract onto a payload."""
    if isinstance(result, dict):
        result.setdefault("purpose", PURPOSE)
        result.setdefault("intent", INTENT)
    return result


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
_MCP_PATH = ".factory/mcp.json"
_IGNORE_PATH = ".factory/.gitignore"


def _wire_git(root, *args):
    from .repo_coordination import git_environment_without_overrides

    result = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args],
        cwd=root,
        env=git_environment_without_overrides(),
        capture_output=True,
        timeout=8,
        check=False,
    )
    if result.returncode not in (0, 1) or (
        result.returncode and args[0] != "check-ignore"
    ):
        raise ValueError("Cannot confirm Git protection for .factory/mcp.json")
    return result


def _wiring_inputs(root, in_git):
    from .cli_setup_plan import _read
    from .contract import write_atomic_bytes

    config = _read(root, _MCP_PATH)
    _read(root, ".factory/red-team-recipe.md")
    rules = _read(root, _IGNORE_PATH)
    if in_git:
        tracked = (
            _wire_git(
                root,
                "ls-files",
                "-z",
                "--",
                ":(icase,literal)" + _MCP_PATH,
                ":(icase,literal)" + _IGNORE_PATH,
            )
            .stdout.lower()
            .split(b"\0")
        )
        if _MCP_PATH.encode() in tracked:
            raise ValueError(
                "Refusing tracked .factory/mcp.json. Untrack it and rotate any exposed key."
            )
        if _IGNORE_PATH.encode() in tracked:
            _require_ignored(root)
            return config
    if not (rules or b"").endswith(PRIVATE_MCP_RULES):
        prefix = rules if rules is not None else b"/.gitignore\n"
        if prefix and not prefix.endswith(b"\n"):
            prefix += b"\n"
        write_atomic_bytes(
            root / _IGNORE_PATH,
            prefix + PRIVATE_MCP_RULES,
            force=True,
            on_exists=FileExistsError,
        )
    if in_git:
        _require_ignored(root)
    return config


def _require_ignored(root, name=_MCP_PATH):
    if _wire_git(root, "check-ignore", "-q", "--", name).returncode:
        raise ValueError(
            "Ignore .factory/mcp.json and .factory/.mcp.json.*.tmp before wiring RED-TEAM."
        )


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

    from .contract import write_atomic_bytes

    cfg_path = ws / _MCP_PATH
    in_git = any(os.path.lexists(folder / ".git") for folder in (ws, *ws.parents))
    original = _wiring_inputs(ws, in_git)
    cfg = json.loads(original) if original is not None else {"mcpServers": {}}
    if not isinstance(cfg, dict) or not isinstance(cfg.get("mcpServers", {}), dict):
        raise ValueError("Invalid MCP configuration. Existing file preserved.")
    servers = cfg.setdefault("mcpServers", {})
    servers["red-team"] = {
        "url": url,
        "headers": {"authorization": f"Bearer {key}"},
        "transport": "http",
    }
    write_atomic_bytes(
        cfg_path,
        json.dumps(cfg, indent=2).encode(),
        force=True,
        on_exists=FileExistsError,
        before_write=(lambda tmp: _require_ignored(ws, tmp.relative_to(ws).as_posix()))
        if in_git
        else None,
    )
    _owner_only(cfg_path)
    recipe_path = ws / ".factory" / "red-team-recipe.md"
    write_atomic_bytes(
        recipe_path,
        RECIPE.replace("{url}", url).encode(),
        force=True,
        on_exists=FileExistsError,
    )
    return {
        "schema": SCHEMA,
        "wired": True,
        "workspace": str(ws),
        "url": url,
        "recipe": str(recipe_path),
        "servers": sorted(servers),
    }


RECIPE = """# RED-TEAM lane -- authorized DEFENSIVE security verification

**Defensive, read-only, consent-scoped.** It answers one question: what could an
outsider reach on what this workspace owns, and what do we fix? Findings are
evidence, not attack output -- the deliverable is a fix per finding, not a
payload list. Safe against production: fetches what any browser already gets,
never writes, fuzzes hard, brute-forces or leaves scope. Bounded and advisory;
complements a human pentest, does not replace one.

## Contract
- Endpoint, transport and key are already in the workspace MCP config; call
  tools by name and nothing else.
- `tools/list` is open; `tools/call` uses the key in `.factory/mcp.json`.
- Probes run **out of process**: a restricted agent submits jobs and reads
  finished reports, so the sandbox stays clean.
- Tier-gated (2 full passes per key, then "NEED ATTENTION" markers until Pro).
  A gated finding still says whether to care.
- Scope first: `engage_create` (or `ownership_begin`/`confirm`); probe only
  hosts inside the declared scope.

## Why it is safe
Every probe is a GET, an offline analysis, or a crafted header:
`tech_fingerprint` `header_strike` `tls_grade` `recon_surface` (crawl only)
`leaked_secrets_hunt` (shipped assets) `auth_posture` (POSTs nothing)
`dotfile_sweep` (known static paths) `cors_abuse` (Origin headers)
`jwt_attack` (offline) `injection_lint` (benign markers, single-flight)
`subdomain_probe` (DNS + HEAD).

## Workflow (restricted agents)
1. `job_submit {"tool": "recon_surface", "args": {"base_url": ...}}` -> job_id
2. `job_status` -> poll QUEUED/RUNNING/DONE
3. `job_report` -> finished, tier-gated Assurance Brief
4. `job_list` / `redteam_drop_zone` -> recent jobs, report drop-zone
CLI: `factory redteam doctor` (check lane), `deep-scan` (profiles + SARIF),
`audit-files` (local secrets). Escalate CRIT; never probe outside scope.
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


def _no_redirect_handler():
    urllib_request, _ = _urllib_modules()

    class _NoRedirect(urllib_request.HTTPRedirectHandler):
        def redirect_request(self, *args: Any, **kwargs: Any) -> None:
            return None

    return _NoRedirect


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
    urllib_request, _ = _urllib_modules()
    no_redirect = _no_redirect_handler()
    body = json.dumps(payload).encode("utf-8")
    request = urllib_request.Request(url, data=body, headers=headers, method="POST")
    # A loopback agent key must never follow the host's HTTP proxy.
    handlers = (
        [urllib_request.ProxyHandler({}), no_redirect]
        if url == DEFAULT_URL
        else [no_redirect]
    )
    with urllib_request.build_opener(*handlers).open(request, timeout=timeout) as r:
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


def fetch_health(url: str, key: str = "", timeout: float = 5.0) -> dict[str, Any]:
    """Read the server freshness contract (version/build/uptime) over JSON-RPC."""
    raw, content_type = _mcp_post(
        url,
        {"jsonrpc": "2.0", "id": 1, "method": "redteam/health"},
        key=key,
        timeout=timeout,
    )
    payload = _sse_or_json_payload(raw, content_type)
    result = payload.get("result")
    if not isinstance(result, dict):
        return {}
    keys = ("version", "build", "uptime_s", "auto_reload", "tools", "protocol")
    return {k: result.get(k) for k in keys if k in result}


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


def _looks_like_destination(value: str) -> bool:
    """Recognize bare authorities in extension fields without DNS or transport."""
    if "://" in value or value.lstrip().startswith("//"):
        return True
    authority = re.split(r"[/#?]", value.strip(), maxsplit=1)[0]
    if not authority or any(c.isspace() for c in authority):
        return False
    return bool(
        re.search(r"[.:\[\]@%\\\u3002\uff0e\uff61]", authority)
        or re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)", authority)
    )


# Only these scalar field/value pairs carry metadata. Destination fields, lists,
# aliases and unknown fields always retain the normal authority checks.
_REPORT_FIELDS = {
    "output": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}\.(?:json|sarif|txt|csv|md)"),
    "version": re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}"),
    "when": re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9])?"),
    "owner": re.compile(
        r"[A-Za-z][A-Za-z0-9_+-]{0,63}@"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
    ),
}


def _field_in_scope(key, value):
    if not isinstance(key, str):
        return False
    if _destination_key(key):
        return _scope_ok(value, True)
    pattern = _REPORT_FIELDS.get(key)
    if (
        pattern
        and isinstance(value, str)
        and len(value) <= 254
        and pattern.fullmatch(value)
    ):
        return True
    return _scope_ok(value)


def _scope_ok(value: Any, destination: bool = False) -> bool:
    """Inspect nested argument values before dispatch, without network access."""
    if isinstance(value, dict):
        return not destination and all(_field_in_scope(k, v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return (bool(value) or not destination) and all(
            _scope_ok(v, destination) for v in value
        )
    if isinstance(value, str):
        return (
            _local_destination(value)
            if destination or _looks_like_destination(value)
            else True
        )
    return not destination


def _destination_key(key: str) -> bool:
    name = key.lower().replace("-", "_").strip()
    field = name.rsplit("_", 1)[-1]
    return field in _DESTINATIONS or field.removesuffix("s") in _DESTINATIONS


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


def _looks_like_destination(value: str) -> bool:
    """Recognize bare authorities in extension fields without DNS or transport."""
    if "://" in value or value.lstrip().startswith("//"):
        return True
    authority = re.split(r"[/#?]", value.strip(), maxsplit=1)[0]
    if not authority or any(c.isspace() for c in authority):
        return False
    return bool(
        re.search(r"[.:\[\]@%\\\u3002\uff0e\uff61]", authority)
        or re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)", authority)
    )


# Only these scalar field/value pairs carry metadata. Destination fields, lists,
# aliases and unknown fields always retain the normal authority checks.
_REPORT_FIELDS = {
    "output": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}\.(?:json|sarif|txt|csv|md)"),
    "version": re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}"),
    "when": re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9])?"),
    "owner": re.compile(
        r"[A-Za-z][A-Za-z0-9_+-]{0,63}@"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
    ),
}


def _field_in_scope(key, value):
    if not isinstance(key, str):
        return False
    if _destination_key(key):
        return _scope_ok(value, True)
    pattern = _REPORT_FIELDS.get(key)
    if (
        pattern
        and isinstance(value, str)
        and len(value) <= 254
        and pattern.fullmatch(value)
    ):
        return True
    return _scope_ok(value)


def _scope_ok(value: Any, destination: bool = False) -> bool:
    """Inspect nested argument values before dispatch, without network access."""
    if isinstance(value, dict):
        return not destination and all(_field_in_scope(k, v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return (bool(value) or not destination) and all(
            _scope_ok(v, destination) for v in value
        )
    if isinstance(value, str):
        return (
            _local_destination(value)
            if destination or _looks_like_destination(value)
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
    *,
    operator: bool = False,
) -> dict[str, Any]:
    """Invoke one authorized RED-TEAM MCP tool over JSON-RPC tools/call.

    ``operator`` means a person named this target on the command line; the
    local-scope guard protects agent-driven calls, not that explicit act.
    """
    if not operator and not _scope_ok(arguments):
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
    _, urllib_error = _urllib_modules()
    if isinstance(exc, urllib_error.HTTPError) and exc.code in (401, 403):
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
    _, urllib_error = _urllib_modules()
    try:
        live = fetch(target, key, timeout)
    except (urllib_error.URLError, OSError, ValueError) as exc:
        return _transport_error_report(target, exc)
    report = _doctor_surface_report({"schema": SCHEMA, "url": target}, live)
    if report.get("state") == "OK":
        try:
            health = fetch_health(target, key, timeout)
            if health:
                report["server"] = health
                report["freshness"] = _freshness(health)
        except Exception:
            pass
    try:
        file_audit = import_module(".redteam_file_audit", __package__)

        adapter = file_audit.resolve_adapter(Path(workspace), "")
        report["file_audit_adapter"] = str(adapter) if adapter else None
    except Exception:
        report["file_audit_adapter"] = None
    return report


def _freshness(health: dict[str, Any]) -> dict[str, Any]:
    """Flag a server older than the defensive-purpose contract.

    An older build still answers, but its recipe predates the purpose framing a
    closed-source model depends on, so say so instead of letting it look done.
    """
    try:
        major, minor = (
            int(x) for x in str(health.get("version", "0.0")).split(".")[:2]
        )
    except (TypeError, ValueError):
        major = minor = 0
    stale = (major, minor) < (2, 5)
    return {
        "ok": not stale,
        "server_version": health.get("version"),
        "detail": (
            "update the server to 2.5+ for the defensive purpose contract"
            if stale
            else "purpose contract supported"
        ),
    }


def invoke(
    workspace: Path,
    tool: str,
    arguments: dict[str, Any] | None = None,
    *,
    url: str = "",
    timeout: float = 30.0,
    allow_remote: bool = False,
    operator: bool = False,
    caller: Any = call_tool,
) -> dict[str, Any]:
    """Execute one workspace-wired RED-TEAM MCP tool with loopback and key guards.

    ``operator`` is the human's own authorization: a command the operator typed
    with an explicit target (``factory redteam deep-scan URL``). Agent-driven
    calls leave it False, so a target an agent was steered toward by prompt
    content stays refused -- server access does not authorize a target, but a
    person naming one does.
    """
    if not tool or not isinstance(tool, str):
        raise ValueError("tool name must be a non-empty string")
    target, key = _wired_target_and_key(workspace, url)
    refusal = _doctor_refusal(target, allow_remote)
    if refusal is not None:
        return contract({**refusal, "tool": tool})
    scoped = operator or _scope_ok(arguments)
    if not scoped:
        return contract(
            {
                "schema": SCHEMA,
                "tool": tool,
                "state": "REFUSED_SCOPE",
                "detail": "Use a loopback or private IP destination. Server access "
                "does not authorize a target.",
            }
        )
    _, urllib_error = _urllib_modules()
    if operator and caller is call_tool:
        caller = functools.partial(call_tool, operator=True)
    try:
        reply = caller(target, tool, arguments or {}, key, timeout)
    except ValueError as exc:
        message = str(exc)
        if "rate limit" in message.lower():
            return contract(
                {
                    "schema": SCHEMA,
                    "url": target,
                    "tool": tool,
                    "state": "RATE_LIMITED",
                    "detail": message[:200],
                }
            )
        return contract({**_transport_error_report(target, exc), "tool": tool})
    except (urllib_error.URLError, OSError) as exc:
        return contract({**_transport_error_report(target, exc), "tool": tool})
    state = "TOOL_ERROR" if reply.get("is_error") else "OK"
    return contract(
        {
            "schema": SCHEMA,
            "url": target,
            "tool": tool,
            "state": state,
            "result": reply.get("data"),
        }
    )


def submit_job(
    workspace: Path,
    tool: str,
    arguments: dict[str, Any] | None = None,
    *,
    key_hint: str = "",
    url: str = "",
    timeout: float = 30.0,
    allow_remote: bool = False,
    operator: bool = False,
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
        operator=operator,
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
    operator: bool = False,
    caller: Any = call_tool,
    sarif: bool = False,
    offset: int = 0,
    limit: int = 0,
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
                operator=operator,
                caller=caller,
            )
            if st["state"] != "OK":
                return st
            data = st.get("result")
            jstate = str(
                (data.get("state") or data.get("status") or "")
                if isinstance(data, dict)
                else ""
            ).upper()
            if (
                jstate in {"DONE", "FAILED", "ERROR", "ABORTED"}
                or time.monotonic() >= deadline
            ):
                break
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))
    report_args: dict[str, Any] = {"job_id": job_id}
    if sarif:
        report_args["fmt"] = "sarif"
    if offset:
        report_args["offset"] = int(offset)
    if limit:
        report_args["limit"] = int(limit)
    return invoke(
        workspace,
        "job_report",
        report_args,
        url=url,
        timeout=timeout,
        allow_remote=allow_remote,
        operator=operator,
        caller=caller,
    )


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
        p.add_argument("target", help="authorized target URL or host")
        p.add_argument(
            "--profile", choices=("quick", "standard", "deep"), default="standard"
        )
        p.add_argument("--engagement-name", default="")
        p.add_argument(
            "--token", default="", help="JWT to analyze offline (jwt_attack)"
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
        help="defensive security verification lane (read-only, scope-safe)",
        description=(
            "Authorized DEFENSIVE security verification for code and sites this "
            "workspace owns: what an outsider could reach right now, plus a "
            "ticket-ready fix per finding. Read-only and consent-scoped -- safe "
            "against production. Evidence, not attack output."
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


def _cli_audit_files(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """`redteam audit-files`: local classified-data audit via the adapter."""
    file_audit = import_module(".redteam_file_audit", __package__)
    res = file_audit.audit_files(
        workspace,
        args.paths,
        adapter=args.adapter,
        timeout=args.timeout,
        sarif=args.sarif,
        max_files=args.max_files,
    )
    return res, file_audit.exit_code(res.get("state", ""))


def _cli_deep_scan(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """`redteam deep-scan`: a deep dynamic profile run against a target."""
    deep = import_module(".redteam_deep_scan", __package__)
    res = deep.deep_scan(
        workspace,
        args.target,
        profile=args.profile,
        engagement_name=args.engagement_name,
        token=args.token,
        url=args.url,
        timeout=args.timeout,
        allow_remote=args.allow_remote,
        max_wait=args.max_wait,
        save=args.save,
    )
    return res, deep.exit_code(res.get("state", ""))


def _cli_engage(args: Any, workspace: Path) -> tuple[dict[str, Any], int]:
    """`redteam engage create|abort|status`: scope and lifecycle of an engagement."""
    common = {
        "url": args.url,
        "timeout": args.timeout,
        "allow_remote": args.allow_remote,
        "operator": True,
    }
    if args.engage_cmd == "create":
        res = invoke(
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
        res = invoke(
            workspace,
            "engage_abort",
            {"engagement_id": args.engagement_id, "reason": args.reason},
            **common,
        )
    else:
        res = invoke(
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
            wire(
                workspace,
                url=args.url or DEFAULT_URL,
                key=args.key,
                key_file=args.key_file,
            ),
            0,
        )
    if cmd == "status":
        res = status(workspace)
        return res, 0 if res["wired"] else 2
    if cmd == "doctor":
        res = doctor(workspace, args.url, args.timeout, args.allow_remote)
        return res, _EXIT.get(res["state"], 2)
    if cmd == "audit-files":
        return _cli_audit_files(args, workspace)
    if cmd == "deep-scan":
        return _cli_deep_scan(args, workspace)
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
    result = contract(result)
    print(json.dumps(result, indent=2) if args.json else _render(result))
    return code


# --- GitHub publishing (gh CLI seam) ---------------------------------------


Runner = Callable[..., "tuple[int, str, str]"]
BOT_LOGIN = "github-actions[bot]"
SUBPROCESS_TIMEOUT_S = 120


class GitHubCommandError(RuntimeError):
    """A gh or git command failed; the message is safe to show the user."""


def run_command(
    argv: list[str], *, cwd: str | None = None, stdin: str | None = None
) -> tuple[int, str, str]:
    """Run one local command without a shell and return its exit code and text output."""
    try:
        done = subprocess.run(
            argv,
            cwd=cwd,
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=SUBPROCESS_TIMEOUT_S,
            check=False,
        )
    except FileNotFoundError:
        return 127, "", f"{argv[0]} is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]} timed out after {SUBPROCESS_TIMEOUT_S} s"
    return done.returncode, done.stdout, done.stderr


def gh_json(run: Runner, args: list[str], *, payload: dict | None = None):
    """Call ``gh`` and decode its JSON output; raise with gh's own message on failure."""
    stdin = json.dumps(payload) if payload is not None else None
    code, out, err = run(["gh", *args], stdin=stdin)
    if code != 0:
        raise GitHubCommandError(err.strip() or f"gh {' '.join(args[:2])} failed")
    text = out.strip()
    try:
        return json.loads(text) if text else None
    except ValueError as exc:
        raise GitHubCommandError(
            f"gh {' '.join(args[:2])} returned non-JSON output"
        ) from exc


def list_comments(run: Runner, repo: str, pr: int) -> list[dict]:
    """Return the PR's issue comments from every page gh fetches."""
    # Without --slurp gh prints one JSON array per page, which is not JSON.
    pages = gh_json(
        run, ["api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr}/comments"]
    )
    if not isinstance(pages, list):
        return []
    return [c for page in pages if isinstance(page, list) for c in page]


def find_sticky(comments: list[dict], marker: str) -> dict | None:
    """Return the bot's comment that starts with ``marker``; ignore anyone else's."""
    for comment in comments:
        login = (comment.get("user") or {}).get("login")
        body = comment.get("body") or ""
        if login == BOT_LOGIN and body.startswith(marker):
            return comment
    return None


def upsert_sticky_comment(
    run: Runner,
    repo: str,
    pr: int,
    marker: str,
    body: str,
    *,
    comments: list[dict] | None = None,
) -> str:
    """Create or update the single bot comment identified by ``marker``."""
    existing = find_sticky(
        comments if comments is not None else list_comments(run, repo, pr), marker
    )
    if existing is None:
        gh_json(
            run,
            ["api", "--input", "-", f"repos/{repo}/issues/{pr}/comments"],
            payload={"body": body},
        )
        return "created"
    if existing.get("body") == body:
        return "unchanged"
    gh_json(
        run,
        [
            "api",
            "-X",
            "PATCH",
            "--input",
            "-",
            f"repos/{repo}/issues/comments/{existing['id']}",
        ],
        payload={"body": body},
    )
    return "updated"


def create_check_run(run: Runner, repo: str, payload: dict) -> None:
    """Create one completed check run on the PR head commit."""
    gh_json(run, ["api", "--input", "-", f"repos/{repo}/check-runs"], payload=payload)


def append_step_summary(markdown: str, path: str | None = None) -> bool:
    """Append markdown to the Actions job summary when running in Actions."""
    target = path or os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return False
    with Path(target).open("a", encoding="utf-8") as handle:
        handle.write(markdown.rstrip() + "\n")
    return True


_CELL_ENTITIES = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "[": "&#91;",
    "]": "&#93;",
    "@": "&#64;",
    "`": "'",
}


def md_cell(value: object) -> str:
    """Make untrusted text inert in a one-line markdown table cell.

    No HTML, comments, links, images or @-mentions can be opened from it.
    """
    text = str(value).replace("\r", " ").replace("\n", " ")
    text = "".join(_CELL_ENTITIES.get(ch, ch) for ch in text)
    return text.replace("|", "\\|")


def md_code(value: object) -> str:
    """Make untrusted text safe inside a single-backtick code span in a table cell."""
    text = str(value).replace("\r", " ").replace("\n", " ").replace("`", "'")
    return text.replace("<!--", "<!- -").replace("|", "\\|")


# --- Red-team PR scoreboard ------------------------------------------------


SCOREBOARD_SCHEMA = "factory.github-redteam.v1"
MARKER = "<!-- factory-redteam -->"
_STATE_RE = re.compile(
    r"^<!-- factory-redteam-state:([A-Za-z0-9+/=]+) -->$", re.MULTILINE
)
MAX_FINDINGS = 50
CHECK_PREFIX = "Red team / "
SEVERITY = {"error": "high", "warning": "medium", "note": "low"}
_LEVEL_RANK = {"error": 0, "warning": 1, "note": 2}
LANE_ORDER = ("sabotage", "security sensors", "scope", "red-team mcp")
SEVERITY_ICON = {"high": "🔴", "medium": "🟠", "low": "🟡"}
VERDICT_ICON = {"pass": "🟢", "fail": "🔴", "skip": "⚪"}
LANE_ICON = {"sabotage": "🧨", "sensors": "🛡️", "scope": "🧭", "mcp": "🎯"}
MCP_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
_SAFE_PATH = re.compile(r"^[A-Za-z0-9._/+-]+$")
ANNOTATION_LEVEL = {"error": "failure", "warning": "warning", "note": "notice"}

# One-line fixes keyed by CWE; every security_sensors rule maps to one of these.
FIX_HINTS = {
    "15": "Never call extract() on request data; read the fields you need explicitly.",
    "78": "Pass arguments as a list with no shell, or allow-list the values first.",
    "79": "Render as text, or escape/sanitize before inserting HTML.",
    "89": "Use parameterized queries or the ORM's bound parameters.",
    "95": "Remove eval/Function; parse data with JSON.parse or a lookup table.",
    "98": "Include only files from a fixed allow-list, never a request value.",
    "295": "Keep TLS verification on; trust a CA bundle instead of disabling it.",
    "319": "Use HTTPS for the repository and require secure transport.",
    "489": "Disable WebView debugging in production builds.",
    "327": "Hash passwords with bcrypt, scrypt or Argon2, never md5/sha1.",
    "347": "Pin the accepted JWT algorithms and never allow 'none'.",
    "400": "Set ReadHeaderTimeout (and ReadTimeout) on the http.Server.",
    "502": "Use a safe loader (YAML.safe_load, json) instead of object deserialization.",
    "1321": "Skip __proto__, constructor and prototype keys while merging.",
    "1333": "Bound or simplify the nested quantifier, or cap the input length.",
}


def _lane(
    lane_id: str,
    check: str,
    title: str,
    verdict: str,
    label: str,
    detail: str,
    *,
    applicable: bool = True,
) -> dict:
    return {
        "id": lane_id,
        "check": check,
        "title": title,
        "verdict": verdict,
        "label": label,
        "detail": detail,
        "applicable": applicable,
    }


def _sensor_inventory():
    from .security_sensors.core import EXT_LANG, RULES

    return frozenset(EXT_LANG), RULES


def __getattr__(name: str):
    """Expose the canonical extension set without loading scanners for CLI help."""
    if name == "SENSOR_EXTENSIONS":
        return _sensor_inventory()[0]
    raise AttributeError(name)


def _not_checked(lane_id: str, check: str, title: str, why: str) -> dict:
    return _lane(lane_id, check, title, "skip", "not checked", why)


# --- lanes ---------------------------------------------------------------


def _proof_description(act: dict) -> tuple[str, str]:
    subject = act.get("subject") if isinstance(act.get("subject"), dict) else {}
    mutation = (
        subject.get("mutation") if isinstance(subject.get("mutation"), dict) else {}
    )
    what = (
        f"Changed `{md_code(mutation.get('original', '?'))}` to `{md_code(mutation.get('broken', '?'))}` "
        f"in {md_cell(subject.get('function', 'a changed function'))}"
    )
    test = md_cell(subject.get("test", "its test"))
    return what, test


def lane_sabotage(payload: object) -> dict:
    """Map ``factory first-proof --json`` output to a lane; demos never count."""
    args = ("sabotage", "sabotage", "Sabotage")
    if not isinstance(payload, dict):
        return _not_checked(*args, "First Proof did not produce a result.")
    if payload.get("schema") == "factory.first-proof.skipped.v1":
        return _not_checked(
            *args,
            md_cell(
                payload.get("message") or "No changed function had a test to break."
            ),
        )
    act = payload.get("activation")
    if (
        not isinstance(act, dict)
        or act.get("schema") != "factory.first-proof.v1"
        or act.get("demo") is not False
    ):
        return _not_checked(*args, "No real First Proof result for this change.")
    what, test = _proof_description(act)
    if act.get("marker") == "TEST_CAUGHT_BREAK":
        return _lane(*args, "pass", "caught", f"{what}; {test} failed, as it should.")
    if act.get("marker") == "HOLLOW_TEST_DETECTED":
        return _lane(
            *args,
            "fail",
            "missed",
            f"{what}; {test} still passed, so it would miss this bug.",
        )
    return _not_checked(*args, "First Proof finished without a verdict.")


def _observed_launchers(report):
    observer = report.get("observer")
    rows = observer.get("files") if isinstance(observer, dict) else None
    if not isinstance(rows, list):
        return set()
    return {
        row["path_sha256"]
        for row in rows
        if isinstance(row, dict)
        and row.get("language") in ("shell", "powershell")
        and isinstance(row.get("path_sha256"), str)
    }


def _changed_sensor_paths(report, changed, extensions):
    """Include extensionless sources only when observed or explicitly omitted."""
    launchers = _observed_launchers(report)
    omitted = {
        item["path"]
        for item in report.get("omitted") or ()
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    return [
        path
        for path in changed
        if Path(path).suffix.lower() in extensions
        or path in omitted
        or (launchers and hashlib.sha256(path.encode()).hexdigest() in launchers)
    ]


def lane_sensors(report: object, changed: list[str]) -> tuple[dict, list[dict]]:
    """Keep sensor findings in changed files only and map them to a lane."""
    args = ("sensors", "security sensors", "Security sensors")
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        return _not_checked(*args, "The security sensors did not run."), []
    extensions, rules = _sensor_inventory()
    relevant = _changed_sensor_paths(report, changed, extensions)
    if not relevant:
        return _lane(
            *args,
            "skip",
            "no sensor languages changed",
            "No changed files match the security sensor inventory.",
            applicable=False,
        ), []
    wanted = set(relevant)
    findings = [
        f for f in report["findings"] if isinstance(f, dict) and f.get("uri") in wanted
    ]
    scanned = report.get("files_scanned")
    if type(scanned) is not int or scanned < len(relevant) or report.get("omitted"):
        return _lane(
            *args,
            "fail",
            "incomplete",
            "Missing coverage of changed files. Review the omitted paths and rerun the local checks.",
        ), findings
    count = sum(len(group) for group in rules.values())
    detail = f"{count} risky-pattern rules over {len(relevant)} changed file(s)."
    if not findings:
        return _lane(*args, "pass", "clean", detail), []
    label = f"{len(findings)} finding" + ("s" if len(findings) != 1 else "")
    return _lane(*args, "fail", label, detail), findings


def lane_scope(payload: object) -> dict:
    """Map ``factory change scope-check --json`` output to a lane."""
    args = ("scope", "scope", "Scope boundary")
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != "factory.repository_scope_review.v1"
    ):
        return _not_checked(*args, "The scope check did not run.")
    if payload.get("state") == "clear":
        return _lane(
            *args,
            "pass",
            "pass",
            "Every changed path is inside the allowed product boundary.",
        )
    paths = [
        p.get("path") if isinstance(p, dict) else p
        for p in (payload.get("blocked_paths") or [])[:5]
    ]
    blocked = ", ".join(md_cell(p) for p in paths if p) or "see the job log"
    return _lane(*args, "fail", "blocked", f"Outside the allowed boundary: {blocked}.")


def _mcp_finding(row: dict, target: str) -> dict:
    severity = str(row.get("severity") or "MEDIUM").upper()
    fix = (
        row.get("fix") or row.get("attention") or "No fix returned; see the job report."
    )
    return {
        "rule_id": str(row.get("title") or "RED-TEAM finding"),
        "level": MCP_LEVEL.get(severity, "warning"),
        "cwe": "",
        "message": str(row.get("exposure_effect") or row.get("title") or ""),
        "uri": target,
        "line": None,
        "snippet": "",
        "fix": str(fix),
        "reproduce": str(row.get("reproduce") or ""),
        "source": "mcp",
    }


def _brief_unavailable(report: object) -> str:
    if not isinstance(report, dict):
        return "The RED-TEAM MCP did not run. No brief was supplied."
    state = report.get("state")
    if state == "OK":
        return ""
    if state == "NOT_WIRED":
        return "The RED-TEAM MCP is not wired here: run factory redteam wire."
    detail = md_cell(report.get("detail") or "")
    return f"RED-TEAM MCP {md_cell(state or 'error')}. {detail}".strip()


def lane_mcp(report: object, *, configured: bool = True) -> tuple[dict, list[dict]]:
    """Map a RED-TEAM MCP ``job_report`` result (via redteam_bridge) to a lane.

    ``configured=False`` means no MCP target or saved report was given (as on
    hosted CI): the lane does not apply, so strict mode does not fail on it.
    """
    args = ("mcp", "red-team mcp", "RED-TEAM MCP")
    if not configured:
        return _lane(
            *args,
            "skip",
            "not checked",
            "No RED-TEAM MCP target or saved report was given.",
            applicable=False,
        ), []
    reason = _brief_unavailable(report)
    if reason:
        return _not_checked(*args, reason), []
    result = report.get("result")
    if not isinstance(result, dict):
        return _not_checked(
            *args, "The RED-TEAM MCP job did not finish (status: missing)."
        ), []
    status = str(result.get("status") or "").upper()
    if status != "DONE":
        return _not_checked(
            *args,
            f"The RED-TEAM MCP job did not finish (status: {md_cell(status or 'missing')}).",
        ), []
    rows = result.get("findings")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        return _not_checked(*args, "The RED-TEAM MCP brief was incomplete."), []
    return _brief_summary(args, result.get("target") or report.get("target"), rows)


def _brief_summary(
    args: tuple[str, str, str], target: object, rows: list[dict]
) -> tuple[dict, list[dict]]:
    target = str(target or "the running app")
    findings = [_mcp_finding(row, target) for row in rows]
    detail = f"Probed {md_cell(target)} through the Security-Check MCP."
    if not findings:
        return _lane(*args, "pass", "clean", detail), []
    label = f"{len(findings)} finding" + ("s" if len(findings) != 1 else "")
    return _lane(*args, "fail", label, detail), findings


# --- scoreboard ----------------------------------------------------------


def _compact(finding: dict) -> dict:
    keys = ("rule_id", "level", "cwe", "message", "uri", "line", "snippet")
    compact = {k: finding.get(k) for k in keys}
    if finding.get("source") == "mcp":
        compact.update(
            source="mcp", fix=finding.get("fix"), reproduce=finding.get("reproduce")
        )
    return compact


def _key(finding: dict) -> tuple:
    return (
        finding.get("uri"),
        finding.get("rule_id"),
        str(finding.get("snippet", "")).strip(),
    )


def build_scoreboard(
    lanes: list[dict],
    findings: list[dict],
    *,
    repo: str,
    head_sha: str,
    pr: int,
    previous: dict | None = None,
    blocking: bool = False,
    strict: bool = False,
) -> dict:
    """Combine lanes and findings into the state that every view renders.

    A previous finding counts as fixed only when its lane ran again this time.
    """
    ranked = sorted(findings, key=lambda f: _LEVEL_RANK.get(str(f.get("level")), 1))
    current = [_compact(f) for f in ranked[:MAX_FINDINGS]]
    # Compare against every finding, not just the displayed ones, so a finding
    # pushed past the cap is not reported as fixed.
    keys = {_key(_compact(f)) for f in ranked}
    earlier = (previous or {}).get("findings") or []
    ran = {lane["id"] for lane in lanes if lane["verdict"] in {"pass", "fail"}}
    fixed = [
        {**f, "fixed_in": head_sha}
        for f in earlier
        if isinstance(f, dict)
        and _key(f) not in keys
        and ("mcp" if f.get("source") == "mcp" else "sensors") in ran
    ]
    # Lanes that do not apply (no sensor languages, no MCP configured) do not
    # make the run partial; only lanes that should have run and did not.
    status = (
        "attention"
        if any(lane["verdict"] == "fail" for lane in lanes)
        else "partial"
        if any(_unchecked(lane) for lane in lanes)
        else "clear"
    )
    return {
        "schema": SCOREBOARD_SCHEMA,
        "repo": repo,
        "pr": int(pr),
        "head_sha": head_sha,
        "mode": "blocking" if blocking else "advisory",
        "strict": bool(strict),
        "status": status,
        "lanes": lanes,
        "findings": current,
        "more_findings": max(0, len(findings) - MAX_FINDINGS),
        "fixed": fixed[:MAX_FINDINGS],
    }


def fix_hint(finding: dict) -> str:
    """Return a one-line fix, or a CWE reference for rules without one."""
    if finding.get("fix"):
        return md_cell(finding["fix"])
    cwe = str(finding.get("cwe") or "")
    hint = FIX_HINTS.get(cwe)
    if hint:
        return hint
    if cwe.isdigit():
        return f"See [CWE-{cwe}](https://cwe.mitre.org/data/definitions/{cwe}.html) for the fix pattern."
    return "Review the flagged line."


def _to_fix(state: dict) -> int:
    failed_other = sum(
        1
        for lane in state["lanes"]
        if lane["verdict"] == "fail" and lane["id"] not in {"sensors", "mcp"}
    )
    return len(state["findings"]) + state.get("more_findings", 0) + failed_other


def _headline(state: dict) -> str:
    fixed = len(state["fixed"])
    tail = f" · {fixed} fixed since last push" if fixed else ""
    if state["status"] == "clear":
        return f"## 🛡️ Red team: All lanes pass{tail}"
    if state["status"] == "partial":
        return f"## 🛡️ Red team: no failures, some lanes not checked{tail}"
    return f"## 🛡️ Red team: {_to_fix(state)} to fix{tail}"


def _lane_table(state: dict) -> list[str]:
    rows = ["| Lane | Verdict | What it tried |", "|---|---|---|"]
    for lane in state["lanes"]:
        icon = LANE_ICON.get(lane["id"], "")
        verdict = f"{VERDICT_ICON[lane['verdict']]} {md_cell(lane['label'])}"
        rows.append(
            f"| {icon} {md_cell(lane['title'])} | {verdict} | {lane['detail']} |"
        )
    return rows


def _mcp_problem(finding: dict) -> str:
    title, message = md_cell(finding.get("rule_id")), md_cell(finding.get("message"))
    return title if not message or message == title else f"{title}: {message}"


def _finding_rows(state: dict) -> list[str]:
    repo, sha, pr = state["repo"], state["head_sha"], state["pr"]
    rows = ["| Severity | Where | Problem | Fix |", "|---|---|---|---|"]
    for f in state["findings"]:
        sev = SEVERITY.get(str(f.get("level")), "medium")
        if f.get("source") == "mcp":
            repro = f"<br>`{md_code(f['reproduce'])}`" if f.get("reproduce") else ""
            rows.append(
                f"| {SEVERITY_ICON[sev]} {sev} | {md_cell(f.get('uri'))} | "
                f"{_mcp_problem(f)} | {fix_hint(f)}{repro} |"
            )
            continue
        uri, line = str(f.get("uri")), int(f.get("line") or 1)
        link = f"https://github.com/{repo}/blob/{sha}/{quote(uri)}#L{line}"
        jump = f"<br>`{jump_command(pr, uri, line)}`" if _SAFE_PATH.match(uri) else ""
        rows.append(
            f"| {SEVERITY_ICON[sev]} {sev} | [{md_cell(uri)}:{line}]({link}) | "
            f"{md_cell(f.get('message'))} (`{md_code(f.get('rule_id'))}`) | {fix_hint(f)}{jump} |"
        )
    for f in state["fixed"]:
        where = f"~~{md_cell(f.get('uri'))}" + (
            f":{int(f['line'])}~~" if f.get("line") else "~~"
        )
        rows.append(
            f"| ✅ fixed | {where} | {md_cell(f.get('message'))} | fixed in `{str(f['fixed_in'])[:7]}` |"
        )
    return rows


def jump_command(pr: int, uri: str, line: int) -> str:
    """Shell command that checks out the PR and opens the file at the line."""
    return f"gh pr checkout {int(pr)} && code -g {uri}:{int(line)}"


def encode_state(state: dict) -> str:
    """Embed the state in an HTML comment so the next push can diff against it."""
    raw = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"<!-- factory-redteam-state:{base64.b64encode(raw).decode('ascii')} -->"


def parse_state(body: str) -> dict | None:
    """Read the state embedded by ``render_scoreboard``; ``None`` if absent or damaged."""
    if not isinstance(body, str) or not body.startswith(MARKER):
        return None
    matches = _STATE_RE.findall(body)
    if not matches:
        return None
    try:
        state = json.loads(base64.b64decode(matches[-1], validate=True))
    except (binascii.Error, ValueError):
        return None
    return (
        state
        if isinstance(state, dict) and state.get("schema") == SCOREBOARD_SCHEMA
        else None
    )


# GitHub rejects comments over 65,536 characters; keep headroom for the marker.
COMMENT_LIMIT = 60_000


def render_scoreboard(state: dict) -> str:
    """Render the sticky PR comment (also used as the job summary).

    Over the comment limit, drop the fixed rows first, then halve the shown
    findings (counted in ``more_findings``), so the comment always posts.
    """
    body = _render_board(state)
    trimmed = dict(state)
    while len(body) > COMMENT_LIMIT and (trimmed["fixed"] or trimmed["findings"]):
        if trimmed["fixed"]:
            trimmed["fixed"] = []
        else:
            keep = len(trimmed["findings"]) // 2
            dropped = len(trimmed["findings"]) - keep
            trimmed["more_findings"] = trimmed.get("more_findings", 0) + dropped
            trimmed["findings"] = trimmed["findings"][:keep]
        body = _render_board(trimmed)
    return body


def _render_board(state: dict) -> str:
    lines = [MARKER, _headline(state), ""]
    if state.get("strict"):
        lines.append(
            "> Strict: a lane that should have run but did not fails the check."
        )
    if state["mode"] == "advisory":
        lines.append(
            "> Advisory: this does not block merging. Set the repo variable `FACTORY_REDTEAM_BLOCKING=true` to block."
        )
    else:
        lines.append("> Blocking: a failed lane fails the check.")
    lines += ["", *_lane_table(state)]
    if state["findings"] or state["fixed"]:
        lines += ["", "### Findings → fix", "", *_finding_rows(state)]
    if state.get("more_findings"):
        lines.append(
            # Annotations carry only the shown findings, so do not point there.
            f"\n…and {state['more_findings']} more not shown here; "
            "run `factory scan --root .` to list them all."
        )
    lines += [
        "",
        f"<sub>Head `{state['head_sha'][:7]}` · each lane is also a check run with inline annotations · Code Factory red team</sub>",
        encode_state(state),
    ]
    return "\n".join(lines) + "\n"


def _unchecked(lane: dict) -> bool:
    return lane["verdict"] == "skip" and lane.get("applicable", True)


def exit_code(state: dict) -> int:
    """Non-zero in blocking mode with a failed lane, or in strict mode with an unchecked lane."""
    failed = any(lane["verdict"] == "fail" for lane in state["lanes"])
    unchecked = any(_unchecked(lane) for lane in state["lanes"])
    return (
        1
        if (state["mode"] == "blocking" and failed)
        or (state.get("strict") and unchecked)
        else 0
    )


# --- check runs ----------------------------------------------------------


def _conclusion(lane: dict, blocking: bool, strict: bool) -> str:
    """Map a lane to a check-run conclusion; "skipped" only when the lane does not apply."""
    if lane["verdict"] == "pass":
        return "success"
    if lane["verdict"] == "skip":
        if not lane.get("applicable", True):
            return "skipped"
        return "failure" if strict else "neutral"
    return "failure" if blocking else "neutral"


def _annotations(findings: list[dict]) -> list[dict]:
    notes = []
    for f in findings[:MAX_FINDINGS]:
        line = int(f.get("line") or 1)
        notes.append(
            {
                "path": str(f.get("uri")),
                "start_line": line,
                "end_line": line,
                "annotation_level": ANNOTATION_LEVEL.get(
                    str(f.get("level")), "warning"
                ),
                "title": str(f.get("rule_id")),
                "message": f"{f.get('message')}. Fix: {fix_hint(f)}",
            }
        )
    return notes


def check_runs(state: dict) -> list[dict]:
    """One completed check run per lane; findings become inline annotations."""
    blocking = state["mode"] == "blocking"
    runs = []
    for lane in state["lanes"]:
        output = {
            "title": f"{lane['title']}: {lane['label']}",
            "summary": lane["detail"],
        }
        file_findings = [f for f in state["findings"] if f.get("source") != "mcp"]
        if lane["id"] == "sensors" and file_findings:
            output["annotations"] = _annotations(file_findings)
        if lane["id"] == "mcp":
            listed = [
                f"- {f['rule_id']}: {fix_hint(f)}"
                for f in state["findings"]
                if f.get("source") == "mcp"
            ]
            output["summary"] = "\n".join([lane["detail"], *listed])
        runs.append(
            {
                "name": CHECK_PREFIX + lane["check"],
                "head_sha": state["head_sha"],
                "status": "completed",
                "conclusion": _conclusion(lane, blocking, bool(state.get("strict"))),
                "output": output,
            }
        )
    return runs


# --- GitHub I/O ----------------------------------------------------------


def previous_state(
    repo: str, pr: int, run: Runner, *, comments: list[dict] | None = None
) -> dict | None:
    """Read the last scoreboard state from the bot's sticky comment."""
    sticky = find_sticky(
        comments if comments is not None else list_comments(run, repo, pr), MARKER
    )
    return parse_state(sticky["body"]) if sticky else None


def publish(state: dict, run: Runner, *, comments: list[dict] | None = None) -> dict:
    """Post the sticky comment and the per-lane check runs."""
    runs = check_runs(state)
    for payload in runs:  # check runs first: a failure here leaves no half-true comment
        create_check_run(run, state["repo"], payload)
    action = upsert_sticky_comment(
        run,
        state["repo"],
        state["pr"],
        MARKER,
        render_scoreboard(state),
        comments=comments,
    )
    return {"comment": action, "check_runs": len(runs)}


# --- today board ---------------------------------------------------------

_STATE_ORDER = {"fix": 0, "unchecked": 1, "waiting": 2, "ready": 3}
_MARK = {
    "SUCCESS": "✓",
    "NEUTRAL": "✗",
    "FAILURE": "✗",
    "SKIPPED": "–",
    "UNCHECKED": "?",
}
_BOARD_MARK = {"pass": "SUCCESS", "fail": "FAILURE"}


def _board_lanes(board: dict) -> dict:
    """Lane conclusions from a scoreboard state, which tells unchecked from failed."""
    lanes = {}
    for lane in board.get("lanes") or []:
        if lane.get("verdict") == "skip":
            lanes[lane["check"]] = (
                "UNCHECKED" if lane.get("applicable", True) else "SKIPPED"
            )
        else:
            lanes[lane["check"]] = _BOARD_MARK.get(lane.get("verdict"), "UNCHECKED")
    return lanes


def _pr_checks(pr: dict) -> tuple[dict, bool]:
    lanes = {}
    pending = False
    for item in pr.get("statusCheckRollup") or []:
        name = str(item.get("name") or "")
        if name.startswith(CHECK_PREFIX):
            lanes[name[len(CHECK_PREFIX) :]] = str(item.get("conclusion") or "")
            pending = pending or item.get("status") != "COMPLETED"
    return lanes, pending


def _pr_state(lanes: dict, pending: bool) -> str:
    if {"NEUTRAL", "FAILURE"}.intersection(lanes.values()):
        return "fix"
    if not lanes or pending:
        return "waiting"
    if any(c not in {"SUCCESS", "SKIPPED"} for c in lanes.values()):
        return "unchecked"
    return "ready"


def today_rows(prs: list[dict], boards: dict | None = None) -> list[dict]:
    """Classify open PRs by their red-team results; PRs to fix come first.

    ``boards`` maps PR numbers to scoreboard states. Check runs alone cannot tell
    an advisory failure from an unchecked lane (both are neutral).
    """
    rows = []
    for pr in prs:
        lanes, pending = _pr_checks(pr)
        board = (boards or {}).get(pr.get("number"))
        if board and not pending:
            lanes = _board_lanes(board)
        state = _pr_state(lanes, pending)
        rows.append(
            {
                "number": pr.get("number"),
                "title": str(pr.get("title") or ""),
                "url": pr.get("url"),
                "lanes": lanes,
                "state": state,
            }
        )
    return sorted(
        rows, key=lambda r: (_STATE_ORDER[r["state"]], -int(r["number"] or 0))
    )


def _lane_cells(lanes: dict) -> str:
    order = {lane: i for i, lane in enumerate(LANE_ORDER)}
    names = sorted(lanes, key=lambda name: order.get(name, len(order)))
    return (
        "  ".join(f"{name} {_MARK.get(lanes[name], '?')}" for name in names)
        or "no red-team checks yet"
    )


def render_today(
    rows: list[dict], *, login: str, top: dict | None = None, top_pr: int | None = None
) -> str:
    """Render the terminal board shown by ``factory github redteam today``."""
    if not rows:
        return f"Red team today · {login}\n\nNo open pull requests by you. Nothing to red-team today.\n"
    lines = [f"Red team today · {login} · {len(rows)} open PR(s)", ""]
    tags = {
        "fix": "← fix first",
        "unchecked": "some lanes not checked",
        "waiting": "checks not finished",
        "ready": "ready",
    }
    for i, row in enumerate(rows):
        cells = _lane_cells(row["lanes"])
        tag = tags[row["state"]] if (row["state"] != "fix" or i == 0) else "needs a fix"
        lines.append(f"  #{row['number']:<5} {row['title'][:34]:<34} {cells}   {tag}")
    if top and top_pr:
        lines += [
            "",
            f"Top finding: {top.get('rule_id')} at {top.get('uri')}:{top.get('line')} · {fix_hint(top)}",
            f"Next: {jump_command(top_pr, str(top.get('uri')), int(top.get('line') or 1))}"
            if _SAFE_PATH.match(str(top.get("uri"))) and top.get("line")
            else f"Next: gh pr checkout {top_pr}",
        ]
    return "\n".join(lines) + "\n"


def _load_boards(run: Runner, repo: str, prs: list[dict]) -> dict:
    boards = {}
    for pr in prs:
        lanes, pending = _pr_checks(pr)
        if not pending and {"NEUTRAL", "FAILURE"}.intersection(lanes.values()):
            board = previous_state(repo, pr["number"], run)
            if board:
                boards[pr["number"]] = board
    return boards


def load_today(run: Runner) -> str:
    """Fetch the signed-in user's open PRs with gh and render the board."""
    login = (gh_json(run, ["api", "user"]) or {}).get("login", "you")
    repo = (gh_json(run, ["repo", "view", "--json", "nameWithOwner"]) or {}).get(
        "nameWithOwner"
    )
    prs = (
        gh_json(
            run,
            [
                "pr",
                "list",
                "--author",
                "@me",
                "--state",
                "open",
                "--limit",
                "30",
                "--json",
                "number,title,url,statusCheckRollup",
            ],
        )
        or []
    )
    boards = _load_boards(run, repo, prs) if repo else {}
    rows = today_rows(prs, boards)
    top = top_pr = None
    if rows and rows[0]["state"] == "fix":
        state = boards.get(rows[0]["number"])
        if state and state.get("findings"):
            top, top_pr = state["findings"][0], rows[0]["number"]
    return render_today(rows, login=login, top=top, top_pr=top_pr)


LAUNCH_PR_COMMENT_MARKER = "<!-- factory-launch-check -->"


def render_launch_pr_comment(
    report: dict, *, smoke: dict | None = None, app_name: str | None = None
) -> str:
    """Compatibility entry point for older Launch Check callers."""
    from .security_sensors.fast_checks import _render_launch_pr_comment as render

    return render(
        report,
        smoke=smoke,
        app_name=app_name,
        md_cell=md_cell,
        marker=LAUNCH_PR_COMMENT_MARKER,
    )


def standalone_launch_check(root: Path) -> dict:
    """Compatibility entry point for the standalone local check."""
    from .security_sensors.fast_checks import standalone_launch_check as check

    return check(root)
