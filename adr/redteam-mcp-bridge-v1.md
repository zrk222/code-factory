# ADR: RED-TEAM MCP client integration

## Decision

Ship an in-repository client for the separately operated RED-TEAM MCP service
in `factoryline/redteam_bridge.py`, with tests and a workspace recipe. PR #631
adds `factory redteam wire`, `factory redteam status`, and `factory redteam
doctor`. Wiring stores the operator-provided configuration locally; status
reports configuration without printing the key; doctor compares the live
`tools/list` response with the pinned tool contract and does not invoke a
security tool.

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

- CI enforces ceilings of 476 Python files and 140 core modules.
- Future client-side work should extend `redteam_bridge.py` unless a distinct
  domain warrants a separate module.
- Removing this client should decrement the ceilings symmetrically.
