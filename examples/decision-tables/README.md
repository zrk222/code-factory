# Decisions in force

Run `factory studio --compile-decisions` from the Code Factory checkout with
the `[factory]` extra installed. The three examples cover pricing tiers,
entitlements, and feature flags. Each runs three golden cases. Generated
decisions use zero model calls and zero model tokens.

Open Studio to see each verified table, its compile receipt, and any changes
to its source, goldens, or compiled artifact. CI verifies changed HSF workflows
against their goldens with `--decision-base <base-commit>`. Store the goldens at
`goldens/<workflow-id>/cases.jsonl` beside the workflow's `specs` directory.
