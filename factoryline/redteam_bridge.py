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

import json
from pathlib import Path
from typing import Any

SCHEMA = "factory.redteam-bridge.v1"
FREE_FULL_PASSES = 2
DEFAULT_URL = "http://127.0.0.1:8901/api/mcp"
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
    if not key:
        kf = Path(key_file) if key_file else Path.home() / "RED-TEAM" / ".agent.key"
        if not kf.exists():
            raise ValueError(
                "no agent key: run `python redteam.py issue <agent>` in the "
                "RED-TEAM repo, or pass --key"
            )
        key = kf.read_text(encoding="utf-8").strip()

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
