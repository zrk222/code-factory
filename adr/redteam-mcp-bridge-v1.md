# ADR: RED-TEAM MCP client integration

## Decision

Ship an in-repository client for the separately operated RED-TEAM MCP service
in `factoryline/redteam_bridge.py`, with tests and a workspace recipe. PR #631
adds `factory redteam wire`, `factory redteam status`, and `factory redteam
doctor`. Wiring stores the operator-provided configuration locally; status
reports configuration without printing the key; doctor compares the live
`tools/list` response with the pinned tool contract and does not invoke a
security tool.

## Amendment: the lane must be opaque and self-explaining

A closed-source model (Codex, Claude Code, and the rest) has never read this
repository, so the lane has to explain what it is for on its own. The purpose is
therefore stated, not implied: `purpose: defensive security verification` and an
`intent` line are stamped on every payload, the CLI description and recipe lead
with read-only/scope-safe behaviour, a `redteam-lane` skill frames the loop, and
the recipe carries no host path. `doctor` reports a `freshness` verdict and
flags a server older than the purpose contract (2.5) rather than passing it.

The contract is a *defensive* label, not extra authority: results stay advisory,
bounded and single-opinion. Nothing here proves the service is safe to point at
production; it only says what the tool is meant to do.

The change raises the Python file ceiling from 474 to 476 and the core module
ceiling from 138 to 140, the measured counts for this addition.

## Boundaries

The RED-TEAM service implementation and its account or usage enforcement are
outside this repository. The client can route explicitly requested MCP calls
to the configured service, but does not implement scanning itself. The client
cannot prove the external service's isolation or security controls. Keep
operator-owned endpoint and key configuration out of source control; the
private key is never rendered by status output.

This ADR records intended defensive use. It does not certify an external
service, its sandbox, or its operational controls.

## Consequences

- CI enforces ceilings of 476 Python files and 142 core modules.
- Future client-side work should extend `redteam_bridge.py` unless a distinct
  domain warrants a separate module.
- Removing this client should decrement the ceilings symmetrically.

## Amendment: core-module budget 142

The lane's helper modules — `redteam_deep_scan.py` (the `deep-scan`
profile orchestration), `redteam_file_audit.py` (the `audit-files` local
adapter) and `redteam_cli.py` (the command surface, split out so the bridge
stays inside its B module-size band) — are part of this client, and main was
at the 140 ceiling. The budget moves to 142 for the same reason the original
bridge raised it from 138 to 140: the RED-TEAM client is a multi-module
capability, not a one-file one.
Per the policy's own governance this records the decision, the budget change
and the test evidence (`test_architecture_health.py`,
`test_assembly_process.py`, the `ci.yml` pin) in one change.
