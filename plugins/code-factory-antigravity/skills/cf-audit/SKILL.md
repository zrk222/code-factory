---
name: cf-audit
description: Unified Code Factory auditor and contract compiler workflow for Antigravity IDE. Use after editing code, when Code Factory reports findings, before committing staged changes, or when compiling targets and contracts.
---

# Code Factory — Auditor & Compiler Workflow

## 1. Fast Per-Edit Audit Loop

Read `factory_context_brief` first. Repair open failures before continuing. Antigravity hooks (`PostToolUse`, `PreInvocation`, `Stop`) surface new findings. Check `factory_live_panel` and call `factory_audit_file` in batches of 25 for edits missing current evidence, including terminal edits. Reuse a result only when its source and baseline still match.

For each returned file:

- Quote `source_sha256` so the exact audited revision is clear.
- If `state` is not `audited` (e.g., `missing`, `outside_workspace`, or skipped binary/large file), state explicitly that the file was not checked.
- Inspect every finding:
  - `new: true` + `severity: "error"` — **Blocking**. Fix before finishing.
  - `new: true` + `warning` / `note` — Review and address or explain.
  - `new: false` — Present in the last commit; do not silently introduce regressions.
  - `line`, `lane`, `rule`, and `message` — Exact location and remediation guidance.

### False positives

Tell the user which finding is wrong and why. Never obfuscate or reword code merely to hide a finding. Code Factory asks about each blocking finding once, then lets you finish.

## 2. Workspace & Staged Verification

Per-file static checks cover syntax, security patterns, and credentials, not full runtime behavior. Always run the repository's test suite and use Code Factory's workspace tools:

- Read `factory_context_brief` after staging. If it returns `staged_receipt`, quote its digest and reuse that staged result only while the index and HEAD remain unchanged. Complete any required worker review. After an edit, restage or branch change, refresh the brief.
- Run `factory check --staged` through Live when the receipt is missing or stale, or when a gate requires a fresh check.
- `factory_next_action` — Returns the single highest-priority next step for the workspace.
- `factory_status` — Summarizes workspace gate, receipt, and readiness state.
- `factory_graph_impact` — Maps blast radius and affected symbols/files before or after edits.
- `verify_claim` — Verifies whether a concrete claim is backed by current receipts and evidence.

## 3. Target & Contract Compilation

Use Code Factory's compiler pipeline when turning requirements into verified code:

- `factory prd grill` — Interrogate and seal PRD/specification ambiguities before coding.
- `factory target` — Compile and validate target contracts and scope definitions.
- Pass the agreed `feature` ID to `factory_next_action`. Run `preview_argv` via Live. In the same trusted workspace, use the exact `continue_argv` when authorized. Keep `--handoff-id` in every command, including `resume_argv`. Stop for a missing command, repair or human decision. Let CF run the stages and read its receipt. A preview, skipped check or unchanged result provides no new verification.
- `factory studio` — Launch the local interactive review surface for contracts and receipts.

**Evidence boundaries:** Never invent pass states, never hide `unsupported`/`unavailable`/`not_run` outcomes, and never claim approval, merge, or production readiness without independently verified receipts.

## 4. Live Side Pane

Call `factory_live_panel` to open the Antigravity side pane. It provides:

- Live metric pills (`Files`, `Blocking`, `New`, `Clean`) and last-checked timestamp.
- Instant client-side severity filters (`All`, `Blocking`, `New`, `Known`) and search by path, rule, lane, or message.
- One-click **Fix all blocking**, per-finding **Fix with agent** / **Attach**, and per-file **Open file**.
- Unified **Workflow** quick-actions (**Check staged**, **Next action**, **Compile / Assemble**).
- **Optimize CPU** when Windows CPU power settings need tuning.

## 5. CPU Settings & Stop Gate

- `factory doctor --optimize-cpu` previews Windows CPU optimization steps; `--revert` restores the prior power plan. Change CPU settings only when the user asks.
- Set `FACTORY_AGY_GATE=off` before starting Antigravity to disable the stop gate while keeping live findings visible.
