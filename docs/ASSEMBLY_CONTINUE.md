# Assembly pipeline

## Build a feature

Start with one behavior your user should be able to rely on. For example, orders
of exactly $50 qualify for free shipping. Write examples on either side of
the threshold. Preview the mission before running it in a trusted checkout.

```sh
uv tool install --python 3.11 'factoryline-code-factory[assembly]'
factory init
factory assemble free-shipping --dry-run
```

Follow the next step in the preview to supply any missing inputs. SpecLine
records the examples, ForgeLine checks implementation against the plan,
and HSF can test a decision table. Include Prestige for a screen change and
AppForge for mobile evidence. Review the requested approvals and run
`factory assemble free-shipping` when ready. The check describes what each
stage covered. Publishing remains a separate decision.

## Resume work

Resume at the next step for a feature with the following command.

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

For provider exports, wrap the usage object as follows.

```json
{
  "schema": "factory.provider-usage.v1",
  "quality": "exact",
  "provider": "openai",
  "model_calls": 1,
  "usage": {
    "input_tokens": 350,
    "input_tokens_details": {"cached_tokens": 200},
    "output_tokens": 150,
    "total_tokens": 500
  }
}
```

The example counts 500 tokens. Cached tokens are already part of the OpenAI
input total. Chat Completions can use `prompt_tokens` and `completion_tokens`.
For `anthropic`, supply `input_tokens` and `output_tokens` plus any
`cache_read_input_tokens` and `cache_creation_input_tokens`. Those cache
counts add to the input. Inconsistent totals are rejected. Keep private
exports out of version control.

For DeepSeek Chat Completions, set `provider` to `deepseek` in the same
wrapper. This example shows the `usage` field for one request.

```json
{"prompt_tokens":350,"prompt_cache_hit_tokens":200,"prompt_cache_miss_tokens":150,"completion_tokens":150,"total_tokens":500}
```

The two [cache counters](https://api-docs.deepseek.com/guides/kv_cache/)
must add up to the prompt total when supplied. The example counts 500 tokens.
The 200 hits describe reuse and count once. Attach only the actual cost in
`cost_usd` when known. Missing costs stay unknown. The local importer makes
no API request.

Live shows both token totals, the signed difference and how many recorded
pairs have exact totals and equivalent-outcome evidence. **Not measured**
means no pair qualifies. The command retains numeric usage and the source
digest. Provider output and prompts stay outside the receipt.
The percentage uses the without-CF count as its denominator and is omitted
when that count is zero. Exact Assembly input and output totals are separate
from comparisons. Live samples up to 128 local run files and shows how many
identified receipts have exact usage. Missing measurements stay unknown.

**Need attention** counts bricks with an open issue. **Resolved** counts
earlier unsuccessful attempts followed by a successful retry of the same
action on that brick, or the same stage in the current Assembly. Three
failed attempts followed by a successful retry show as three resolved.
Unrelated actions and retries still in progress leave the issue open.

Open **Past issues** for command history. Resolved rows turn green while
the original exit codes and failure totals stay in local telemetry. Counts
reflect retained activity, including the latest 12 Assembly stages. A
successful command is a process result, not approval to ship.

Factory Studio exposes the same continuation function on its loopback-only,
session-token-protected Assembly tab. Studio still has no authority to publish,
deploy, sign, send messages, inject credentials, or grant connectors.
