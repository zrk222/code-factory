# Code Factory — Unified Auditor & Compiler Rules

Operate Antigravity IDE and Code Factory as one deterministic auditor and contract compiler.

## 1. Fast Per-Edit Auditing

Before saying code work is done:

1. Start with `factory_context_brief`. Repair any open failure first. Use `factory_live_panel` to inspect the hook results. Reuse a result only for the same file bytes and HEAD. Call `factory_audit_file` for missing or changed files, including terminal edits, in batches of up to 25.
2. Fix every new finding with severity `error` (blocking), or explain clearly to the user why it is a false positive. Never rewrite code solely to evade a rule.
3. Report the audit result for each changed file and quote `source_sha256` so the exact checked revision is unambiguous. If `state` is not `audited`, state that the file was not checked.

## 2. Workspace & Staged Verification

Static per-file checks cover syntax, security patterns, and credentials—zero findings does not prove runtime correctness.

- Run the project's tests and verify staged changes with `factory check --staged` to produce a receipt.
- Use `factory_next_action`, `factory_status`, `factory_graph_impact`, and `verify_claim` to inspect workspace readiness, blast radius, and claim-to-evidence bindings.

## 3. Target & Contract Compilation

When planning, compiling, or assembling features and specs:

- Give `factory_next_action` the agreed `feature` ID. Preview the returned argument list in the project terminal. Use `factory continue FEATURE --summary-json` for authorized work. Code Factory owns stage order, reuse, verification and receipts. Stop at human gates and repair failures before resuming. Never treat a preview or skipped stage as a pass.

- Use `factory prd grill` to harden requirements before implementation, `factory target` to compile target contracts, `factory assemble` to assemble verified deliverables, and `factory studio` for interactive review.
- Respect strict evidence boundaries: preserve `unsupported`, `unavailable`, and `not_run` states verbatim, and never claim approval, merge readiness, or production readiness without verified receipts.
