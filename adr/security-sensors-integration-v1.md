# ADR: Security sensors integration

## Decision

Integrate the security_sensors pack into the shipped product surface:
`factory scan` gains a fast built-in checks block (pattern leads for
PHP/TS/JS/Ruby/Go plus an opt-out OSV dependency advisory lookup), and the
`sensors-rs` top-level directory joins the approved repository boundary.
Architecture budgets move from python_files 464 to 489 and core_modules 133
to 153 (current measured 474 and 138, plus bounded headroom).

## Rationale

The security_sensors integration adds the fast-checks module and its tests;
the growth over the previous budgets is intentional and reviewed.
`sensors-rs` is an experimental, opt-in Rust accelerator: it is not built in
CI, not part of sync, its parity claim has been removed, and the Python
engine remains the default and only shipped path. Allowlisting the directory
keeps the repository-scope guard's boundary explicit rather than carving an
exception. Budget headroom is held to a small margin over the measured
currents so further unrelated growth still requires review.
