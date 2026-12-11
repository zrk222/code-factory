# Assembly continuation

Code Factory 0.22 includes one state-aware entry point:

```console
factory continue [feature] --root .
```

If `feature` is omitted, continuation proceeds only when exactly one feature is
discoverable. It executes installed, safe local stages and returns one of:

- `completed` with exit code 0;
- `waiting_for_human` with exit code 3 and exactly one typed next action;
- `halted` with exit code 1 and the exact failed stage.

Use `--json` for the full machine-readable report. Non-dry invocations atomically
update the run's metrics receipt beneath `.factory/runs/`. Exact model usage
can be supplied with
`--usage-json`; otherwise token and cost values remain `null` with quality
`unknown`.

## Compact output for coding agents

```console
factory continue FEATURE --root . --summary-json
```

One call runs the eligible Assembly stages and returns JSON with the status,
stage evidence state, available receipt links and next action. The exit code has the same
meaning as in the full report. A human checkpoint carries resume arguments that
keep the same output format.
Use `--dry-run` to preview. Choose `--json` on the original invocation when you
need the full report.

Start from the existing SpecLine files and ForgeLine state for the feature.
Assembly uses native HSF evidence for decision work and applies Prestige and
AppForge when required. Open native receipts through Graph Ops for gate
evidence. A shell call can batch commands in a trusted worktree.
Gate authority comes from the native verification inputs and receipts.

Executed stages carry their receipt path when a receipt was written. The compact
view also lists stages already verified at resume, with the original receipt and
the status `resumed`. A stage skipped on prior ForgeLine evidence exposes that
path as `prior_receipt`. The top-level receipt describes Assembly run metrics.

Export a publication-safe aggregate:

```console
factory metrics --root . --out assembly-metrics.json
```

The export omits feature names, paths, prompts, logs, and result bodies. It does
not claim time or token savings without a measured counterfactual baseline.

## Token savings in Code Factory Live

Run the same task with and without Code Factory. Capture the provider's input
and output totals for each full run, including retries. An exact usage JSON file
uses `quality: "exact"`, `model_calls`, `tokens_in`, and `tokens_out`. A
Factory run may also supply its existing Assembly receipt with exact usage.

```console
factory savings record example --baseline-elapsed-ms 2000 --factory-elapsed-ms 1500 --baseline-usage-json baseline.json --factory-usage-json factory.json --equivalent-outcome --evidence acceptance.txt
```

Live shows both token totals, the signed difference and how many recorded
pairs have exact totals and equivalent-outcome evidence. **Not measured**
means no pair qualifies. The command retains numeric usage and the source
digest. Provider output and prompts stay outside the receipt.

**Need attention** describes current brick status. When a failed action
finishes successfully on retry, its brick returns to green if its other
checks are clear. Earlier failures stay in recent command history and its
count. Assembly stage failures have their own count for the current run.

Factory Studio exposes the same continuation function on its loopback-only,
session-token-protected Assembly tab. Studio still has no authority to publish,
deploy, sign, send messages, inject credentials, or grant connectors.
