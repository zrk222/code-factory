"""tiers.py — RED-TEAM plan tiers + full-pass ledger.

Plans:
  FREE TRIAL : first 2 tool-calls classified as FULL PASSES are completely
               unlocked (every finding includes breach_effect + fix +
               reproduce). Every user gets exactly 2, tracked per key.
  FREE       : unlimited scans, but actionable columns stripped — findings
               degrade to {severity, title, attention: "NEED ATTENTION —
               upgrade to Pro for fix guidance"}.
  PRO (paid seat) : everything unlocked forever, + evidence chain priority.

Ledger lives in mcp_keys.json next to the keys themselves so the MCP server
enforces without any extra database.
"""

FREE_FULL_PASSES = 2
PAID_DOMAINS = {"pro"}
ACTIONABLE_FIELDS = ("breach_effect", "fix", "reproduce", "blast_radius")


def is_paid(entry: dict) -> bool:
    return str(entry.get("plan", "free")).lower() in PAID_DOMAINS


def full_passes_used(entry: dict) -> int:
    return int(entry.get("full_passes_used", 0))


def remaining_free(entry: dict) -> int:
    if is_paid(entry) or entry.get("trial_consumed"):
        return 0
    return max(FREE_FULL_PASSES - full_passes_used(entry), 0)


def consume_full_pass(entry: dict) -> None:
    entry["full_passes_used"] = full_passes_used(entry) + 1
    if remaining_free_after_consume(entry) == 0:
        entry["trial_consumed"] = True


def remaining_free_after_consume(entry: dict) -> int:
    if is_paid(entry):
        return 999  # paid never exhausts
    return max(FREE_FULL_PASSES - full_passes_used(entry), 0)


def degrade(report: dict, reason: str = "Free tier") -> dict:
    """Strip actionable columns for free output; add NEED ATTENTION markers."""
    stripped = dict(report)
    for findings_key in ("findings", "classified"):
        rows = stripped.get(findings_key)
        if not isinstance(rows, list):
            continue
        new_rows = []
        for row in rows:
            slim = {k: v for k, v in row.items() if k not in ACTIONABLE_FIELDS}
            slim["attention"] = (
                f"NEED ATTENTION — {reason}. Upgrade to Pro for the fix and "
                "exploit vector.")
            slim["has_upgrade"] = True
            new_rows.append(slim)
        stripped[findings_key] = new_rows
    for summary_key in ("critical_summary", "posture_summary"):
        if summary_key in stripped:
            stripped[summary_key] = (
                f"{stripped[summary_key]} [NEED ATTENTION — Pro unlocks the "
                "full remediation brief]")
    stripped["tier"] = "free"
    stripped["upgrade_cta"] = ("Pro unlocks: exploit reproduction vectors, "
                               "per-finding fixes, blast-radius analysis, "
                               "evidence chains, retests.")
    return stripped


def gate_tool(report: dict, entry: dict, full_pass_tools: set[str],
              tool_name: str, consume: bool = True) -> dict:
    """Tier router. Full-pass tools: recon_surface, leaked_secrets_hunt,
    dotfile_sweep (deep scans that cost real analysis)."""
    if tool_name not in full_pass_tools:
        return report                      # light tools always full
    if is_paid(entry):
        report["tier"] = "pro"
        return report
    if remaining_free(entry) > 0:
        if consume:
            consume_full_pass(entry)
        report["tier"] = f"free-trial ({remaining_free_after_consume(entry)} full passes left)"
        return report
    return degrade(report, "Trial used")


FULL_PASS_TOOLS = {"recon_surface", "leaked_secrets_hunt", "dotfile_sweep"}
