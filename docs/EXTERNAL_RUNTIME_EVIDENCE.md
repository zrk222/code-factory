# External runtime evidence

Code Factory can consume a small, offline export from a runtime-test runner and
put the result beside local proof without becoming that runner's client. This
is useful for TestSprite, a CI browser runner, or an internal harness: the
runner remains responsible for execution, while Code Factory makes the result
hash-bound, comparable, and visible in Graph Ops.

## What is accepted

The input is one workspace-contained JSON object with schema
`factory.external-runtime-bundle.v1`. It contains only normalized facts:

```json
{
  "schema": "factory.external-runtime-bundle.v1",
  "provider": "testsprite",
  "project_id": "approval-tracker",
  "test_id": "checkout-approval",
  "run_id": "run-2026-08-24-001",
  "snapshot_id": "snapshot-42",
  "code_version": "commit-abc123",
  "environment": {"fingerprint": "ci-node-22", "label": "ci"},
  "verdict": "failed",
  "failure_kind": "assertion",
  "first_failed_step": {"index": 2, "label": "submit"},
  "hypothesis": "The approval transition is not persisted.",
  "recommended_fix": "Inspect the transaction boundary.",
  "artifacts": [
    {"path": "artifacts/runtime-log.txt", "sha256": "<64 lowercase hex>", "kind": "runtime-log"}
  ],
  "observed_at": "2026-08-24T12:00:00Z"
}
```

An adapter may map a provider's native export into this envelope. The
`testsprite` value is an identifier only; Code Factory never invokes TestSprite,
contacts its API, fetches credentials, or infers facts from a dashboard.

## Commands

```bash
factory external import exports/testsprite-run.json \
  --root . --provider testsprite \
  --out .factory/external-evidence/testsprite-run-2026-08-24-001.json --json

factory external diff \
  .factory/external-evidence/left.json \
  .factory/external-evidence/right.json \
  --root . --json

factory graph ops --root . --json
```

The import writes an immutable, idempotent
`factory.external-runtime-receipt.v1` receipt below
`.factory/external-evidence/`. It stores the source bundle path and SHA-256,
normalized identifiers, the declared verdict, and artifact hashes; it does not
store source code or raw provider logs. The importer rejects malformed JSON,
provider mismatches, workspace escapes, changed artifact bytes, duplicate
artifact paths, and bundles or artifacts over 1 MiB. A rejected import writes
no receipt.

The diff command verifies both receipts again. For the same provider, project,
and test with different run IDs it emits
`EXTERNAL_DIFF_COMPARABLE` and deterministic verdict, failure-kind, first-step,
code-version, environment, and artifact deltas. Different provider, project, or
test identities emit
`EXTERNAL_DIFF_INCOMPARABLE` and exit non-zero.

### RED-TEAM bridge

**RED-TEAM is a powerful 25-tool MCP security suite for authorized reviews.** To limit misuse, the suite stays private. Code Factory ships the bridge. Review a job, read its brief and verify what changed after a repair.

**Free basic audit and two free deep reports per agent key.** Basic keeps flagging items that need attention. Deep reports include repair guidance. Pro keeps that guidance available after the trial and adds retests.

[Request free access](mailto:rick@sudhi.app?subject=Code%20Factory%20RED-TEAM%20free%20access%20request) · [Request Pro access](mailto:rick@sudhi.app?subject=Code%20Factory%20RED-TEAM%20Pro%20access%20request). Both links open an email draft. If your editor blocks email links, contact the package maintainer at `rick@sudhi.app`. Never send keys, targets or reports.

**In Code Factory Live**, use the switch on brick 7 or **Live reports** in the RED-TEAM panel. Both control the same read-only connection in this tab. Monitoring starts automatically for a workspace key wired to the default local service. Turning it off overrides that default in this tab. Without a key, local checks still work. They show existing jobs across the configured key. Monitoring never starts a scan. Choose **Read summary** for the available report tier and item count. Access requests open email separately.

Animated arrows follow recorded Assembly handoffs, including returns to an earlier brick. When a run pauses or finishes, choose **Replay handoffs** to trace up to five recorded transfers. Transfers that finish between refreshes appear briefly as recent activity. Replay leaves commands, counts, and receipts untouched. A successful retry of the same operation moves the failure to Resolved. The last check shows its local verdict and receipt digest without recording command arguments. An approval pause stays open until the authorized reviewer acts. A successful retry resolves the matching failure and keeps it in history. Unrelated commands are never drawn as transfers. Live opens in light mode. Use the **Dark mode** switch in the header or open `?theme=dark`. The switch stays in this tab and keeps the live session running.

Wrapped commands show service checks, submissions and report retrieval. The latest structured brief shows its receipt time, reported tier and item count when available. A submitted job can still be pending. Live stores no raw brief or job identifier. The offer describes the plan, not a remaining balance.

For a successful transport, the report command exits 0 only for a completed, structured brief. Exit 3 means pending, 4 means the job failed or stopped and 5 means the report is incomplete. These responses leave the previous accepted brief visible with its own timestamp. A command status never grants release approval.

**Did the repair change the result?** Compare a reviewed report from before the change with a second report from the repaired revision. Graph Ops keeps both hashes and the evidence behind each outcome. An imported observation cannot approve a release.

The optional `factory redteam` CLI connects to a separately operated private MCP service. It requires authorized access and a key. The package includes the client only. The service controls usage. Use it only for systems you own or have permission to assess. Local First Proof and offline report comparison work without a service account.

| What you need | What the bridge provides |
| --- | --- |
| Check setup | `wire` stores the workspace configuration in `.factory/mcp.json` and requests mode `0600`. Keep this file private and out of Git. Check permissions on your host, especially Windows ACLs. `status` shows whether a key is configured without displaying it. |
| Check compatibility | `doctor` compares the advertised tools with the 25 required by the v2 contract and lists gaps. A complete list establishes availability only. |
| Follow an authorized review | `submit` returns a job ID. `jobs` lists work, `report --wait` waits for the brief and `drop-zone` identifies the report location. A finished job still needs review. |
| Understand a refusal | Non-loopback requests require explicit `--allow-remote` consent before the client sends a key. Check the destination first. `UNAUTHORIZED` means the service rejected the key. Reconfigure with `wire` and check status again. |
| Verify a repair | Redact and review both exports before the separate offline import below. Compare the same project and check on distinct revisions. |

#### Check the integration offline

First Proof uses mutation testing. It needs no RED-TEAM account. Full Suite
seats and RED-TEAM Pro are separate. Only the private service can verify
engagement scope, pass balances and access to paid reports.

The switch starts off in each tab. **Read summary** returns the first completed job in service order. The service controls access and usage.

If the switch cannot connect, check `factory redteam status` and
`factory redteam doctor` in the same workspace. Live requires the local
`.factory/mcp.json` entry and the default loopback service. It never uses
a fallback key or an alternate server. Job IDs, findings and keys stay out
of browser responses. Switching off stops polling. Work already running
on the private service continues.

| Command under "factory redteam" | Purpose |
| --- | --- |
| wire | Save the service binding locally. Keep the key out of source control and shell history. |
| status | Check the binding without printing the key. |
| doctor | Check availability and tool names. A match says nothing about detection accuracy. |
| call / submit | Synchronous request or queued job. The client refuses out-of-scope target fields before sending. |
| jobs / report | Inspect status or retrieve a completed brief. A pending or failed job provides no final report. |

The client accepts localhost, loopback, private IPv4 and unique-local IPv6
literals in recognized destination fields. The server connection setting
does not widen target scope. This is a mistake guard. The server must still
validate the signed engagement and enforce scope for every operation.

#### Run the offline reference server

From the repository root with the current package and test dependencies installed, run the
following in a terminal. It serves synthetic responses on a random loopback
port. It never runs a probe or forwards a request.

```sh
python -c "import runpy, sys; sys.path.insert(0, 'tests'); runpy.run_path('tests/test_product_missions.py', run_name='__main__')"
```

In a second terminal, create an empty scratch directory and run the commands
from inside it. Replace `PORT` with the printed port. Use only the example
key below. Running `wire` in your usual workspace would replace its binding.

```sh
factory redteam wire --url http://127.0.0.1:PORT/api/mcp --key offline-fixture
factory redteam status
factory redteam doctor
factory redteam call platform_health --json
factory redteam submit platform_health --json
factory redteam jobs --json
factory redteam report offline-demo --wait --json
```

Expect 25 simulated tool names and a job called `offline-demo`. Only the
health and job examples above are implemented. A finished transport job
returns a **synthetic INCOMPLETE report with exit 5** because no audit ran.
Stop the fixture with Ctrl+C. For an authorized private service, use a
protected `--key-file` instead of typing a real key on the command line.
Use the actual job ID returned by `submit` and review the report's coverage.

For offline CI, run the fixture test. It starts and shuts down its own server
and checks the synthetic marker and expected exit code.

    python -m pytest -q tests/test_product_missions.py -k offline_cli

The fixture binds a temporary loopback server and returns synthetic results.
It covers refusal before transport, pending jobs, completion and report
parsing. It measures neither detection quality nor the hosted paywall.
A security effectiveness result would need independently labelled cases,
false-positive counts and explicit coverage. Those measurements are pending.

**Verification scope.** The bridge [transport tests](../tests/test_product_missions.py) exercise real HTTP on loopback with simulated responses. The local stub review covered setup, the tool list, submission, polling, remote refusal and rejected credentials. It did not exercise `jobs` or `drop-zone` against the private service. No live server validation or independent security rating follows from these tests.

### Bind a defensive audit to a PR check

The updated CLI can require an already imported local RED-TEAM observation.
Supply the trusted receipt digest independently. The expected `code_version`
is the exact clean Git HEAD. The expected `snapshot_id` is the PR check’s
`snapshot.change_sha256` for the same base and commit.

```sh
factory check --since origin/main --redteam-receipt .factory/external-evidence/audit.json \
  --redteam-sha256 "$EXPECTED_RECEIPT_SHA256" --redteam-project checkout \
  --redteam-test approval --redteam-environment linux-node-22 --json
```

All five fields are required together. A passing observation needs a hash-bound
artifact, `failure_kind` set to `none`, null failed-step fields, and empty
failure notes. The final PR checkpoint rechecks the imported evidence.
A failed observation, missing evidence
or scope mismatch blocks that request. A matching pass is external evidence
only. It cannot approve a release or replace the required local checks.
Readback sends no network traffic and consumes no report allowance.

To require it on every PR, add `"red_team"` to `required_security.pr` in the
trusted base revision’s `.factory/check.json`. Preserve existing requirements.
A change on the candidate branch cannot drop this control. Run the check
from trusted tooling and supply the five inputs from the review system,
including the independently obtained digest. Omitting them blocks the check
before project tests run. This control is unavailable on staged files.
Live distinguishes three reasons to stop on the last PR check. **Audit
required** means the check stopped before other controls ran. Supply all
five inputs first. **Audit unverified** means CF could not bind the supplied
observation to this revision. Check the pin, scope and artifact bytes.
**Failed at check** records a verified failure. Fix it and provide a new
retest. Recheck the PR in each case. Switching live monitoring on or off
does not change that evidence.

### Import a defensive RED-TEAM report

Export an independently reviewed report from a test of a system you own.
Use `red-team` as the provider and the same `project_id` and `test_id` for
both reports. Give each report its own `run_id` and record the source revision
as `code_version`. Attach a local, hash-bound summary containing the reviewed
check, outcome and evidence ID. Remove credentials, cookies, raw traffic and
reproduction details before importing.

Use `failed` for a confirmed open issue, `blocked` for an incomplete check and
`unknown` for an unresolved review. Use `passed` when the named defensive check
ran to completion and verified the expected result for that revision.

```bash
factory external import exports/red-team-before.json --root . --provider red-team \
  --out .factory/external-evidence/red-team-before.json --json
factory external import exports/red-team-after.json --root . --provider red-team \
  --out .factory/external-evidence/red-team-after.json --json
factory external diff .factory/external-evidence/red-team-before.json \
  .factory/external-evidence/red-team-after.json --root . --json
```

Graph Ops displays the pair as external observations. The handoff runs offline
and only requires the sanitized reports.

## Graph Ops boundary

Valid receipts appear as `external_runtime` nodes with
`observed_external` status. Hypotheses and recommended fixes remain separate
from verified facts. The node carries an all-false authority map and
`execution: false`; external evidence cannot authorize a repair, merge,
release, deployment, signing action, credential use, connector, or message.
Stale or malformed receipts are reported as source errors and never become
trusted graph facts.

When the local Graph Ops page receives these nodes, its **Observed runtime**
lane shows the provider/test identity, verdict, first failed step, environment,
run id, artifact count, hypothesis, and suggested next check. Invalid or stale
receipts are shown as fail-closed observations that must be re-imported. The
lane is explanatory only; it adds no provider request or execution control.

When a verified receipt is `failed`, `blocked`, or `unknown`, Graph Ops adds the
deterministic `review_external_runtime_failure` next action and the
`GRAPH_OPS_EXTERNAL_RUNTIME_TRIAGE_READ_ONLY` marker. This tells the developer
to review the first failed step and hypothesis before admitting a bounded local
proof or repair. It does not run the provider, apply a fix, or change any
authority. Invalid or stale receipts keep the higher-priority
`refresh_external_runtime_evidence` action so untrusted observations are
refreshed before triage.

The Graph Ops page mirrors that state in a **Review before repair** callout. It
names the next action, repeats the first-step/hypothesis review boundary, and
states that no automatic repair or external-effect control is available. The
callout is hidden when invalid or stale evidence has precedence, and it stacks
on narrow screens without adding a second endpoint or provider integration.

Each valid observation card also provides **Inspect node details**. This is a
local evidence locator: it selects the exact `external_runtime` node already
rendered in Graph lanes, focuses its existing detail panel, and scrolls it into
view. If the target is missing, the control is disabled and the UI reports
`REQ_EXT_NAV_MISSING` rather than selecting a substitute. The affordance stays
read-only, keyboard accessible, and full width on narrow screens; it never
calls a provider, mutates workspace state, authorizes execution, or infers a
repair.

## Intent trace in Graph Ops

Graph Ops also reads the newest local Forge `ship` line from each bounded
`.forge/*/receipts.jsonl` file. When the run was driven through Factoryline,
the standard `receipts/forgeline-*-ship-*.json` receipt carries an explicit
`outputs.intent_trace` adapter. The adapter binds the CLI's explicit
`intent_traceable` result to the Forge line hash without rewriting Forge's
append-only store. Graph Ops prefers that adapter for the feature and retains
the upstream line as a fallback only when no adapter exists. The **Forge
receipt · intent trace** panel shows the recorded intent hash, obligation
result, shipped state, adapter provenance status, and content hashes for both
the Factoryline receipt and the observed Forge line. A
`traceable` card means the evidence explicitly recorded `intent_traceable=true`;
it is not a new approval or a cryptographic signature.

For a hash-bound adapter, the panel also shows the normalized local Forge
receipt path and the exact 1-based ship-line number used to calculate the
observed hash. This is reviewer navigation evidence: it makes the offline
source easy to inspect without following links, mutating either receipt, or
granting any authority. Missing or invalid bindings leave the source and line
unset rather than guessing a location.

When the adapter is fully hash-bound, Graph Ops also projects a read-only
`intent_source` node for the exact Forge ship line and a
`bound_to_forge_line` edge from the intent trace to that node. The node carries
the normalized path, 1-based line, observed raw-line hash, and false authority
flags, so a reviewer can traverse the graph to the evidence without copying a
path from prose. Mismatch, missing, and invalid bindings intentionally emit no
source node or lineage edge; the card remains untraceable and the graph stays
fail closed. The edge is navigation evidence only and cannot execute, repair,
approve, publish, deploy, sign, message, access credentials, or grant a
connector.

The intent card may also show an **Inspect source** action when that edge exists.
It reuses the existing local node-focus path to select the `intent_source`
node; it does not refresh, execute, repair, or authorize anything. When the
edge is absent, the card says `No traversable Forge lineage` and withholds the
action.

If no ship receipt exists, the panel says intent traceability is unverified. A
missing, malformed, blocked, or untraceable receipt stays fail closed and emits
`GRAPH_OPS_INTENT_TRACE_FAIL_CLOSED`. A malformed adapter suppresses the legacy
fallback for that feature so an older traceable line cannot mask the newer
receipt-integrity failure. If the adapter's Forge-line hash or shipped,
obligation, or intent values disagree with the current bounded Forge line,
Graph Ops emits `GRAPH_OPS_INTENT_ADAPTER_MISMATCH` and keeps the card
untraceable. The projection is local and read-only: it does not
infer intent, run Forge, call a provider, mutate the workspace, or grant
execution, approval, publication, deployment, signing, messaging, credential,
or connector authority.

This is an observation bridge, not a TestSprite integration claim and not a
production-readiness claim. A human or repository-owned workflow still decides
which runner to use and what local proof is required.
