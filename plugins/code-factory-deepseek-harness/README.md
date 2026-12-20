# Code Factory for DeepSeek Harness

For a shorter handoff, start with a local CF brief. In [three measured reports](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session), the briefs kept all three verdicts and used 35,253 fewer input tokens (36,124 to 871).

An opt-in DeepSeek Harness overlay that exposes Code Factory's **local,
read-only proof layer** as native Harness tools. It is built around the official
`@deepseek-ai/dsh-mcp-client` bridge rather than a custom process runner.

## What it adds

Start by calling `factory.status` with `{"readiness": true}` through
the overlay. The compact report includes worker status, recent proof counts,
repeat activity and one next action. Follow the human checkpoint first.
When a repair is running, wait for the result. When a check fails, open the
affected brick in Live, repair the cause and rerun the same target. Compare
the receipt in the same activity scope with
`factory mcp status --readiness --json` from that workspace.
If the installed server does not advertise the readiness argument, update it
before relying on this feature. A missing response means INCOMPLETE.

For a blocked plan, run `factory adopt --verify-workers` locally on a
trusted checkout. The agent cannot open external tool bundles, grant
coverage or approve release. Use Graph Ops to inspect the evidence next.

When the overlay is active, DeepSeek Harness discovers the local Code Factory
MCP server and makes its tools available under a `mcp__code_factory__...`
namespace. The exact final function names are normalized by Harness from the
server's advertised names.

- inspect Graph Ops, proof impact, receipts, intake state, and local
  verifier/Survival Card facts;
- inspect expiry-bound Earned Autonomy evidence and verified Combine
  scoreboards; and
- request the next fact-derived action without invoking a worker, repair,
  release, deployment, signing operation, network connector, or credential.

Code Factory keeps its existing boundary: agent subjects are **declared
identifiers** unless a separately governed harness authenticates them. An
Earned Autonomy tier is a local admission cap—not an execution grant or a
vendor-quality claim.

## Install and run

1. Install Code Factory in the Python environment that will serve MCP:

   ```sh
   pip install "factoryline-code-factory>=0.40.2"
   ```

2. From the repository you want to inspect, start Harness with this opt-in
   patch:

   ```sh
   dsh web --patch /absolute/path/to/code-factory.cordis.yml
   ```

   The overlay uses `factory mcp serve --root .`, so Harness must be launched
   from the intended workspace. It does not install Python packages, create an
   account, select a model, configure credentials, or upload source code.

3. Wait for the MCP client to finish discovery, then ask the agent to inspect
   the current evidence before proposing a next action. For example:

   ```text
   Use the Code Factory Graph Ops facts and explain the smallest next proof.
   Do not execute or authorize anything.
   ```

## Live operations

In the Harness terminal, run `factory live --terminal --host deepseek`.
The seven-brick view refreshes until Ctrl+C. Its loopback link opens the
full activity pane. A pipe receives a single snapshot. Run work through
`factory live --host deepseek -- factory check --staged` in the same project.
The overlay uses that activity scope. Ask Harness to call `factory.status`
with `{"activity":true}` for a fresh snapshot without file names. This read
cannot start a job, change source, clear a failure or approve the next gate.

## Verify the boundary

```sh
factory mcp status --root . --json
factory license status --root . --agent .factory/agent.json --json
factory combine status --root . --json
```

The Harness bridge currently exposes MCP **tools**, not MCP resources or
prompts. Tool discovery and reconnect behavior are provided by DeepSeek
Harness; Code Factory returns only bounded local data and does not supervise a
remote service.

## Keep repeated turns small

Use the same tool definitions and stable instructions at the start of each
request. Put changing test failures and patch details last. DeepSeek's
[context cache](https://api-docs.deepseek.com/guides/kv_cache/) works on
shared prefixes. Hit rates depend on the provider.

For repeated checks, call `factory.list_receipts` with a specific `feature`
and small `limit`. When the server advertises `if_catalog_sha256`, pass the
previous `catalog_sha256` with the same filters in the same workspace.
`MCP_RECEIPTS_UNCHANGED` means the bounded listing matched. It grants no
approval. Fetch an individual receipt only when its evidence is needed.

Use [paired usage records](../../docs/ASSEMBLY_CONTINUE.md) to compare
actual costs including retries. Keep API keys and raw chats out of receipts.

## Compatibility

DeepSeek Harness is in developer preview and explicitly allows
compatibility-breaking changes. This overlay is therefore versioned with Code
Factory and validated as a declarative adapter. If DeepSeek changes the
`@deepseek-ai/dsh-mcp-client` configuration contract, update this overlay before
relying on it in a production workflow.

For public discoverability, the Code Factory GitHub repository should carry the
`dsh-plugin` topic. The official DeepSeek Harness repository documents that
topic as its current plugin-discovery path; it does not document a separate
official marketplace submission API.

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).
