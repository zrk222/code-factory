# ADR: RED-TEAM MCP bridge integration

## Decision

Integrate the RED-TEAM MCP bridge as a shipped product surface:
`factoryline/redteam_bridge.py` (tiering + workspace wiring + agent recipe)
with tests appended to `tests/test_redteam_bridge.py`. The integration moves
the Python file ceiling from 474 to 476 and the core module ceiling from
138 to 140. These are the measured counts for this change.

## Rationale

The bridge connects Factory agents to the private RED-TEAM MCP server
(external security verification lane: posture scans, exposure classification,
signed assurance briefs). The tier model (2 free full passes per agent key,
then NEED-ATTENTION degraded output; Pro seats unlock remediation vectors)
ships in-repo so both bridge and server agree on policy. The server-side
enforcement lives in the private RED-TEAM repository; this repo carries the
client mirror and the wiring contract only.

Defensive posture: the bridge never performs network reconnaissance itself.
It delegates to the external MCP over localhost HTTP and forwards operator
-authorized targets only. The recipe embedded in the workspace
(.factory/red-team-recipe.md) documents the scope-bounded rules for agents.

Previous ceilings (474/138) were set by ADR security-sensors-integration-v1;
that change is stable and this ADR increments both ceilings by exactly the
measured footprint of this feature (2 files).

## Consequences

- CI enforces ceilings 476/140 going forward.
- Future RED-TEAM feature work should extend `redteam_bridge.py` rather than
  adding new modules unless a new domain warrants separation.
- Removing the bridge should decrement the ceilings symmetrically.
