# Decisions in force

Run `factory studio --compile-decisions` from the Code Factory checkout with
the `[factory]` extra installed. The three examples cover pricing tiers,
entitlements, and feature flags. Each runs three golden cases. Generated
decisions use zero model calls and zero model tokens. Each declared branch row
must reject its HSF counterfactual before Studio marks the table active.

Open Studio to see each verified table, its compile receipt, and any changes
to its source, goldens, or compiled artifact. CI verifies changed HSF workflows
against their goldens with `--decision-base <base-commit>`. Store the goldens at
`goldens/<workflow-id>/cases.jsonl` beside the workflow's `specs` directory.

The proof records the compiler version and hashes the source, golden cases,
Python artifact, and row challenge. Missing or drifting evidence is visible in
Studio. Keep generated proofs out of Git so CI can reproduce them from the
reviewed table and golden cases.

The runner compiles up to two independent tables at once, subject to the local
worker budget. Studio also compiles the exact Python artifact directly and
through an optimized syntax tree. If the code objects differ (for example, a
decision depends on `__debug__`), verification stops. Studio repeats that
comparison on readback, including for older v2 proofs. Both paths use the same
Python runtime. The comparison checks optimization sensitivity. The golden
cases and row challenges still test the actual decisions.
