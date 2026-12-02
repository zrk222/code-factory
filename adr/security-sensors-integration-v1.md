# ADR: Security sensors integration

## Decision

Integrate the security_sensors pack into the shipped product surface:
`factory scan` gains a fast built-in checks block (pattern leads for
PHP/TS/JS/Ruby/Go plus an opt-in OSV dependency advisory lookup).
The experimental accelerator stays under `examples/security-sensors-rust`.
The integration moves the Python file ceiling from 464 to 474 and the core
module ceiling from 133 to 138. These are the measured counts for this change.

## Rationale

The security_sensors integration adds the fast-checks module and its tests;
the growth over the previous budgets is intentional and reviewed.
`examples/security-sensors-rust` is an experimental, opt-in Rust accelerator: it is not built in
CI, not part of sync, its parity claim has been removed, and the Python
engine remains the default and only shipped path. The repository boundary
reuses the existing examples directory. CI enforces the new ceilings.

The security-sensors pack has its own Ed25519 signing key. Its public trust
root is scoped to that pack. The other packs retain their existing trust roots.
