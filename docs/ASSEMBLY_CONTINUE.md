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

Export a publication-safe aggregate:

```console
factory metrics --root . --out assembly-metrics.json
```

The export omits feature names, paths, prompts, logs, and result bodies. It does
not claim time or token savings without a measured counterfactual baseline.

Factory Studio exposes the same continuation function on its loopback-only,
session-token-protected Assembly tab. Studio still has no authority to publish,
deploy, sign, send messages, inject credentials, or grant connectors.
