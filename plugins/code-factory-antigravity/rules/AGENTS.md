# Code Factory — Unified Auditor & Compiler Rules

Operate Antigravity IDE and Code Factory as one deterministic auditor and contract compiler.

## 1. Fast Per-Edit Auditing

On the first turn of any coding, debugging, or audit task, call `factory_live_panel` in parallel with your initial read/search calls so the Code Factory Live side pane opens automatically in Antigravity.

Before editing, call `factory_preflight_brief` once with the intended repository-relative `target_paths`. Check the caller map, file limits and suggested tests. If the targets change, refresh the brief. A brief cannot authorize changes or replace a check.

Before saying code work is done:

1. Start with `factory_context_brief` and `factory_live_panel`. Repair any open failure first. Use `factory_live_panel` to inspect the hook results. Reuse a result only for the same file bytes and HEAD. Call `factory_audit_file` for missing or changed files, including terminal edits, in batches of up to 25.
2. Fix every new finding with severity `error` (blocking), or explain clearly to the user why it is a false positive. Never rewrite code solely to evade a rule.
3. Report the audit result for each changed file and quote `source_sha256` so the exact checked revision is unambiguous. If `state` is not `audited`, state that the file was not checked.

## 2. Workspace & Staged Verification

Static per-file checks cover syntax, security patterns, and credentials—zero findings does not prove runtime correctness.

- Run the project's tests. Read `factory_context_brief` after staging. Reuse a matching `staged_receipt` for the unchanged index and HEAD only. Quote its digest and complete any required worker review. If missing or stale, run `factory check --staged` through Live. Required gates still apply.
- Use `factory_next_action`, `factory_status`, `factory_graph_impact`, and `verify_claim` to inspect workspace readiness, blast radius, and claim-to-evidence bindings.

## 3. Target & Contract Compilation

When planning, compiling, or assembling features and specs:

- Give `factory_next_action` the agreed `feature` ID. Run `preview_argv` through Live in that project. When authorized, run `continue_argv` unchanged, including `--handoff-id`. Code Factory owns stage order, reuse, verification and receipts. Stop for missing arguments, human decisions or repairs. A preview or skipped stage provides no new proof.

- Use `factory prd grill` to clarify requirements, `factory target` for target contracts, the bound Assembly command for verified deliverables and `factory studio` for interactive review.
- Respect strict evidence boundaries: preserve `unsupported`, `unavailable`, and `not_run` states verbatim, and never claim approval, merge readiness, or production readiness without verified receipts.
