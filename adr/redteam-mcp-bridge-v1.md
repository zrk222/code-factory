# ADR: RED-TEAM MCP bridge integration

## Decision

Include `factoryline/redteam_bridge.py` as a Python library client with
tests in `tests/test_redteam_bridge.py`. The change raises the Python file
ceiling from 474 to 476 and the core module ceiling from 138 to 140.

## Rationale

The client depends on a private service that is outside this repository.
Factory's CLI and MCP server have no entry point for it. The service owns
the two-pass free allowance and the paid tier. The client's `consume`
parameter has no effect on usage accounting.

Workspace configuration can contain a plaintext key and is Git-ignored.
The client also has a machine-specific key-file fallback. The embedded
recipe still describes offensive probing. This ADR documents the client
boundary and conveys no validation of the private service or its controls.

Previous ceilings (474/138) were set by ADR security-sensors-integration-v1;
that change is stable and this ADR increments both ceilings by exactly the
measured footprint of this feature (2 files).

## Consequences

- CI enforces ceilings 476/140 going forward.
- Future RED-TEAM feature work should extend `redteam_bridge.py` rather than
  adding new modules unless a new domain warrants separation.
- Removing the bridge should decrement the ceilings symmetrically.
