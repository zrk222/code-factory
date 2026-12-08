"""redteam_bridge.py — RED-TEAM MCP integration + tiering (Factory side).

Bridges Code Factory agents to the private RED-TEAM MCP server (offensive
surface probes), with a commercial tier model:

  FREE TRIAL : each new agent key gets 2 FULL passes (findings include
               breach_effect + fix + reproduce vectors).
  FREE       : unlimited scans afterwards, findings degrade to
               severity + title + "NEED ATTENTION" upgrade marker.
  PRO (paid seat): everything unlocked, marked tier=pro.

The RED-TEAM server enforces tiers at tool-call time (see its mcp_server.py
`tiers.py` gate); this module mirrors the SAME policy client-side so Factory
agents can predict and display tier state, and gives ops the wiring recipe.

Pure functions + one workspace writer (.factory/mcp.json patch). Defensive.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCHEMA = "factory.redteam-bridge.v1"
FREE_FULL_PASSES = 2
DEFAULT_URL = "http://127.0.0.1:8901/api/mcp"
ACTIONABLE = ("exposure_effect", "fix", "reproduce", "blast_radius")
FULL_PASS_TOOLS = frozenset({"recon_surface", "leaked_secrets_hunt", "dotfile_sweep"})


# ---------------------------------------------------------------- tiers
def remaining_free(passes_used: int) -> int:
    return max(FREE_FULL_PASSES - int(passes_used), 0)


def tier_of(passes_used: int, plan: str = "free") -> str:
    if plan.lower() in ("pro", "paid", "seat"):
        return "pro"
    left = remaining_free(passes_used)
    if left > 0:
        return f"free-trial ({left} full passes left)"
    return "free"


def gate(
    findings: list[dict[str, Any]], passes_used: int, plan: str = "free", tool: str = ""
) -> dict[str, Any]:
    """Apply the tier policy to a probe report's findings client-side.
    Mirrors the server-side gate; both sides must agree."""
    tier = tier_of(passes_used, plan)
    if tier == "pro" or tool not in FULL_PASS_TOOLS or tier.startswith("free-trial"):
        return {"schema": SCHEMA, "tier": tier, "findings": findings}
    slim = []
    for row in findings:
        keep = {k: v for k, v in row.items() if k not in ACTIONABLE}
        keep["attention"] = (
            "NEED ATTENTION — upgrade to Pro for fix guidance and exploit vectors."
        )
        slim.append(keep)
    return {
        "schema": SCHEMA,
        "tier": tier,
        "findings": slim,
        "upgrade": "Pro unlocks: fix vectors, breach-effect analysis, retests.",
    }


# ---------------------------------------------------------------- wiring
def wire(
    workspace: Path, url: str = DEFAULT_URL, key: str = "", key_file: str = ""
) -> dict[str, Any]:
    """Patch <workspace>/.factory/mcp.json with the red-team server entry."""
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


# ---------------------------------------------------------------- recipe
RECIPE = """# RED-TEAM lane — authorized probing (Factory agents)

Server: {url} · tools/list open · tools/call keyed.
Tier model: 2 free full passes per agent key, then free = reports with
"NEED ATTENTION" markers (fix vectors paywalled), Pro = everything.

## Agent rules
1. `engage_create` first — probe only hosts in its in_scope list.
2. Allowed: recon_surface, auth_posture, tls_grade, header_strike,
   dotfile_sweep, leaked_secrets_hunt, tech_fingerprint, cors_abuse,
   jwt_attack (simulated), injection_lint (benign markers).
3. Never write to the target, flood, brute-force, or leave scope.
4. Findings ship severity + breach_effect + fix; escalate CRIT to human.

## Preferred workflow for RESTRICTED agents (safety gates friendly)
NEVER execute probes in-process. Use the worker pipeline:
  1. job_submit   -> {"tool": "recon_surface", "args": {...},
                      "key_hint": "<your key hint>"}
     returns job_id instantly (0.02s).
  2. job_status   -> poll QUEUED/RUNNING/DONE every few seconds.
  3. job_report   -> fetch the finished tier-gated ATTACK BRIEF
                     (severity/breach_effect/fix/reproduce).
  4. job_list     -> your recent jobs.
  5. redteam_drop_zone -> filesystem path where Markdown reports land;
     read them as plain files (zero execution machinery inside).

Heavy execution happens in the RED-TEAM worker process - agent sandboxes
stay clean and safe.

## Preferred workflow for RESTRICTED agents (safety-gates friendly)
NEVER execute probes in-process. Use the worker pipeline:
  1. job_submit   -> {"tool": "recon_surface", "args": {...}, "key_hint": "<hint>"} -> instant job_id
  2. job_status   -> poll QUEUED/RUNNING/DONE
  3. job_report   -> finished tier-gated ATTACK BRIEF
  4. job_list     -> recent jobs for this key
  5. redteam_drop_zone -> filesystem dir; read Markdown reports as plain files

Heavy execution happens in the RED-TEAM worker process -- agent sandboxes stay clean.
"""
