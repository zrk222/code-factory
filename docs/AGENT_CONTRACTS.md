# Agent contracts and evidence rails

Code Factory keeps agent customization reviewable at the Core 5 seam: model,
prompt, tools, harness, and handoff. A contract is a small JSON manifest,
validated by `factory agent contract`, canonicalized, and bound to a SHA-256
digest. It describes what an agent may use; it does not contain credentials
and it does not grant deployment or provider-spend authority.

```bash
factory agent contract .factory/agent-contract.json --json
```

The contract enforces a 12,000-token context ceiling, a 5,000 ms model-latency
ceiling, and a $0.50 per-run ceiling. Tool allow/deny sets must be disjoint;
isolated context walls cannot include creator scratchpads or hidden reasoning.
When `.factory/agent-contract.json` exists, `factory assemble` validates it
before any module is run and fails closed on drift or an invalid rail.

## Tiered model-route receipts

CFâ€™s agent-access plane uses three deterministic routing tiers:
`lightweight`, `workhorse`, and `frontier`. `route_model` selects a tier from
explicit task, risk, latency, and token inputs; it never contacts a provider or
grants model authority. The returned `factory.model-route.v1` receipt is
SHA-256 bound and can be independently checked with `verify_model_route`.
Orchestrator plans reject unknown tiers before workflow admission. To detect a
validly re-sealed route that no longer matches the current rule, use:

```bash
factory agent route-audit path/to/model-route.json --json
```

The route audit verifies the receipt, recomputes the expected tier, and emits
a hash-bound `MATCH` or `POLICY_DRIFT` result. It does not call a model or pick
a provider. This keeps tiered model allocation observable without turning
model choice into an unmeasured cost, quality, or execution claim.

Creator/verifier missions additionally carry an adapter attestation. The
attestation binds the mission digest, distinct creator/verifier identities,
fresh-session state, an isolated context wall, and an evidence digest:

```bash
factory agent attestation .factory/missions/<id>/adapter-attestation.json --json
```

Mission completion refuses to close without this receipt. The receipt proves
that the adapter supplied the declared wall; it does not claim that the
external model or provider was called.

## Telemetry reconciliation

FactoryLine reconciles `receipts/`, `.factory/runs/`, `.factory/traces/`, and
`.factory/meter.jsonl` without publishing feature names, prompts, paths, or
raw logs:

```bash
factory telemetry inventory --root . --json
factory metrics --root . --json
```

Conflicting run identities are surfaced as conflicts. Missing cost, token, or
queue telemetry remains unknown; it is never turned into zero or a savings
claim. Receipt discovery reuses the local hash-bound receipt index when fresh,
otherwise performs a bounded scan. Parsed JSON is memoized by content digest,
so same-size/same-timestamp changes are not mistaken for a cache hit. The
inventory reports when a source reaches its configured file bound.

## Lifecycle measurements

`factory metrics --root . --json` validates each CLI lifecycle receipt's
content digest before aggregation using bounded parallel reads, and reports
coverage, invalid-receipt counts, and observed p50/p95/max elapsed time overall
and by top-level command family. These are local invocation measurements only;
they are not provider latency or productivity claims.

## Unified native audit operation

Use `factory scan --root PATH --deep --json` for the local audit overview.
For authorized native execution, add `--worker-config PATH` with signed,
SHA-pinned worker configuration. Select workers for the repository languages
and risk: CodeQL Python, JavaScript/TypeScript, or GitHub Actions; Semgrep's
Python and JavaScript/TypeScript rules; dependency, secret, configuration,
runtime and fuzz workers as applicable. MCP status tools read evidence;
they do not launch these workers.

Bind findings and repair instructions to candidate, profile, tool and image
hashes. Retain native SARIF flows and reproductions. Rerun affected checks after
a repair, then obtain separate specialty AI review. Reuse evidence only when
its complete candidate and execution bindings match; an inventory or stale
receipt is never a pass. Missing runtime, mutation or language coverage stays
incomplete. Avoid launching every heavyweight worker for each edit.

## Current audit operations

Keep analysis bound to the exact captured source, execution profile, and reviewed
policy. Preserve original diagnostics and severity. A source pattern, missing
context, and a supported defect are distinct outcomes; retain uncertainty and
missing premises explicitly.

- Preserve the publication hold. Merge authorization does not authorize a
  release, package upload, deployment, or publication workflow.
- Keep test-quality collection and security-source coverage separate. Unsupported
  collection hooks remain unverified; parser, source, and analysis errors remain
  incomplete and must not be hidden by a successful process exit.
- Use content-bound cache identities and share stable analysis results. Changed
  sources, providers, configuration, or execution profiles invalidate reuse.
- Keep within the Python file and core module caps in `architecture-policy.json`. Reuse
  existing modules, remove redundant implementations, and retain adversarial
  controls for every source-proof family.
- Commit reviewable code and operating-contract changes independently of result
  publication. Keep dated study records in their evidence artifacts; operational
  manifests must not announce an unverified score.

Agent taxonomy and generated Junie guidance use this shared reference. Missing
execution evidence remains unknown; no adapter grants merge or release authority.
