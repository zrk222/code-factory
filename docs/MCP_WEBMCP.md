# MCP and WebMCP

Code Factory exposes the same local proof state through two complementary, read-only surfaces.

**Try one handoff.** After a local staged check, ask which files the receipt covers
and which check is missing. Compare the answer with the current change. If the
files changed, rerun the local check before reusing the brief. Preview any
shared text and leave out private paths, code and credentials.

## Ten-second value

- **MCP:** an IDE or coding agent can inspect verified local facts through the existing stdio server.
- **WebMCP:** a compatible browser agent can inspect the Graph Ops snapshot already visible to the user.
- **One boundary:** neither surface can execute, approve, publish, deploy, sign, message, read credentials, or grant a connector.

## Local MCP

Run `factory mcp serve --root .` from the workspace and connect the stdio process from the user's chosen MCP client. In addition to the existing proof, graph, intent, verifier, and agent-supervision tools, the server exposes:

- `factory.revenue_status` — hash-verified RevenueForge build and evidence state.
- `factory.revenue_memory` — exact-app, unexpired prior guidance with contradiction quarantine.
- `factory.appforge_status` — hash-verified AppForge design-contract state.
- `factory.oracle_firewall_status` — sealed Oracle Firewall provenance, drift,
  independent challenge, and incident facts.
- `factory.proof_continuity_status` — repository-level audit continuity from
  sealed original intent through later observations; a contradiction reopens the
  chain for human-supervised review and never self-releases work.
- `factory.appforge_oracle_status` — candidate-bound AppForge policy authority
  facts.
- `factory.appforge_device_reality_status` — sealed device-intent and
  supervised-capture receipt facts; never starts a device transport.
- `factory.appforge_release_rehearsal_status` — candidate-bound Fastlane, App
  Store Connect CLI, Cider, Swiftlane, or Zealot rehearsal facts; never invokes a provider, accesses
  credentials, uploads a build, or submits a release.
- `factory.appforge_native_surface_status` — candidate-bound static Swift
  adaptive-surface, accessibility, material-budget, and storyboard state.
- `factory.appforge_surface_matrix_status` — candidate-bound iPhone/iPad and
  accessibility configurations waiting for supervised Device Reality evidence.
- `factory.appforge_storefront_story_status` — candidate-bound screenshot
  story coverage and local claim-reference state.
- `factory.appforge_fastlane_capture_status` — candidate-bound Fastlane
  Snapshot capture contracts. This is local MCP only: Fastlane/Xcode execution
  remains outside the Windows control plane and needs a separately authorized
  macOS/Xcode environment.

Every tool has a strict JSON input schema, a deterministic name, and read-only annotations. Provider credentials and external writes stay outside the server.

## Inspect evidence in Live

[Preview the Live pane](PREVIEW.md#code-factory-live) to see where checks and receipts appear.

Open **Next move → Agent handoff**. Start with `factory.live_status` and use
**Copy brief** when browser tools are unavailable. The brief includes the
current check digest where verified, a structured next step and a SHA-256
over the canonical JSON before the brief digest was added. Commands are
fixed suggestions only. Paused or stale pages cannot return current evidence.

Each detail read needs a new `factory.capabilities` ticket, scoped to this tab
and revision for up to 30 seconds. Example in agent pseudocode:

```js
const {ticket} = await read("factory.capabilities", {});
await read("factory.findings", {ticket, severity:"HIGH", baseline:"new"});
```

| Tool | What the result establishes |
| --- | --- |
| factory.findings | Up to 20 matching records per page from the first 96 observations. Filter by severity, lane or baseline. Check unindexed before drawing conclusions. Unknown baseline or null fix availability means unassessed. Pattern leads stay heuristic. |
| factory.coverage | File numbers within the policy inventory and their recorded reasons. Omitted files outside that inventory are counted separately. |
| factory.timeline | Recent local check receipts and matching retry hashes where present, drawn from the last 24 operations. |
| factory.scan.delta | Workspace verdict change since the previous visible passing check. No claim of identical input or an authenticated history. |
| factory.proof.verify | A pasted card's schema, privacy flags and digest. It cannot authenticate a person or prove that a command ran. |
| factory.prepare | A recheck, baseline or waiver draft. A user may add a note and copy it. No execution, waiver or submission. |

**Browser permissions** toggles individual tools. The local read log reports
the tool, session-level reader type, timing, evidence pins and chained
digests. It never stores card text. The session allows 256 calls and resets
on reload. Read receipts are unsigned. The ticket prevents replay of a
detail request and does not authenticate the caller. Only a top-level
loopback page offers tools. Embedded IDE panes retain the copy fallback.

Reproduce the adapter, scope, privacy, replay and no-dispatch checks offline
with `python -m pytest -q tests/test_mcp.py` and Node installed. These
tests use injected adapters and do not measure any model's behavior.

## Live agent handoff

Open **Agent handoff** under **Next move** in Code Factory Live. Ask your
browser agent to read `factory.live_status`, or choose **Copy brief** for
an editor without WebMCP. You can inspect the same read-only summary before
you share it. The viewer sends no source, captured commands, file names or credentials
through this tool. It never starts a scan or contacts a model.

| You see | What to do |
| --- | --- |
| REVIEW_ISSUES | Open the flagged brick and inspect the failed check or missing coverage. |
| HUMAN_CHECKPOINT | Inspect the waiting stage. Only its authorized reviewer can continue. |
| WAIT | Work is in flight. Keep the last result out of the current verdict. |
| CHECK_SCOPE | Refresh the scope or run a check against the changed files. |
| REVIEW_DEPENDENCIES | Inspect the changed manifests. **Copy dependency check** prepares a command pinned to the original base. Commit staged work first. Run only in a clean checkout if you approve sending package names and versions to OSV. |
| REVIEW_CHECK | Read the warning, block or incomplete evidence before making another change. |
| REVIEW_JEV | Inspect the last workspace trial for outstanding questions. |
| REVIEW_PROOF | Check the bound receipt and decide whether it covers the intended change. |

The first call takes `{}`. Pass the returned opaque revision as
`{"since":"<revision>"}` to get a short `UNCHANGED` answer until the
visible state changes. Reads reuse the page's existing refresh. Starting a
recheck immediately disables **Copy brief** and returns `UNAVAILABLE` until
a fresh poll starts after the request finishes and returns a valid frame.
A paused, hidden, disconnected or stale pane also returns `UNAVAILABLE`. A null verdict
means no current, matched check is available. A revision is only a local
change indicator. It does not authenticate a receipt or approve a release.

**Jev is optional.** The default workspace report lives at
`.factory/jev/actionability-report.json`. For a named app or T3 thread,
the CLI and Live use the same opaque suffix on that filename. Open the
pane in the same session to see its report. Scoped panes never fall back
to another session or the unscoped report. An explicit `--out` elsewhere
stays outside the pane. Live rejects hard links and reads the previous trial's
aggregate advisory counts separately from the active check. A dry run has no
decisions. Invalid, linked or oversized reports (over 1 MiB) are unavailable.
An abstention remains unresolved. These counts do not measure accuracy or
prove the current code. The operator controls any provider call and budget
through the separate CLI. See `factory audit actionability --help`.

### One review, many readers

Use one workspace and one journal directory for a review. Submit the
complete evidence packet once. The live Jev actionability CLI reserves a
journal using the original inputs, rubric, tool, model, budget policy and
configuration hashes. Identical trials in that directory cannot dispatch
twice, even across processes. Duplicate serialized states within the same
live packet fail before dispatch. Different requirements remain separate
decisions. Dry runs consume no live reservation.

If the trial was interrupted, inspect its journal and reconcile any
outstanding provider usage before approving another attempt. A reservation
alone proves no outcome. The CLI keeps existing output files intact.
Changes to inputs or settings create a different trial. This is local
deduplication and does not cover separate archives or machines.

### Where to look next

| When Live shows | Ask a browser agent to inspect | Decision that stays with you |
| --- | --- | --- |
| SpecLine or ForgeLine is waiting | The current scope and Graph Ops next action | Approve the requirement or ask for the missing test |
| HSF needs attention | Which rule changed and which boundary test needs a new receipt | Accept or reject the business rule |
| Prestige needs review | The strict critique alongside the screen capture | Decide whether the change fixes the user task |
| AppForge is ready for review | Device and release rehearsal summaries on Graph Ops | Choose the build and approve submission |
| FactoryLine or RED-TEAM needs review | Coverage gaps and the last Jev counts separately | Check unresolved evidence before retrying |

Live shares state and next steps. Detailed reports stay in their own
views. A browser agent cannot start provider work, apply a patch or approve
a release through these tools.

## Graph Ops WebMCP

Graph Ops and Live support the [draft registration API](https://webmachinelearning.github.io/webmcp/)
on `window.toolManager` and the [Chromium preview](https://developer.chrome.com/docs/ai/webmcp/updates)
on `document.modelContext`. Graph Ops registers the following tools:

1. `factory.graph_summary`
2. `factory.audit_convergence_status`
3. `factory.next_action`
4. `factory.revenue_status`
5. `factory.appforge_status`
6. `factory.oracle_firewall_status`
7. `factory.appforge_oracle_status`
8. `factory.appforge_device_reality_status`
9. `factory.appforge_release_rehearsal_status`
10. `factory.appforge_native_surface_status`
11. `factory.appforge_surface_matrix_status`
12. `factory.appforge_storefront_story_status`
13. `factory.deep_audit_status`
14. `factory.runtime_audit_status`
15. `factory.semantic_authority_status`
16. `factory.saas_status`
17. `factory.jetbrains_handshake_status`
18. `factory.appforge_mobile_evidence_status` (registered separately)

The two audit status tools read only the currently loaded page's deep-audit
and runtime-assurance projections. They expose bounded state, finding, chain
and lane counts, plus available receipt identities. Missing counts remain
unavailable. Absolute receipt paths, source bodies and repair commands are excluded; no scanner, test,
test, or provider operation runs.

## Related local MCP tools

The local MCP catalogue includes capabilities beyond the loaded browser page.
Inspect the tools registered on each surface before calling them.

`factory.first_lap_status` is the recommended first discovery call for a new
agent. It exposes only the local First Lap initialization and generated-file
integrity projection. It never executes journeys,
opens verifier holdouts, changes a mission, or grants approval. The CLI parity
command is `factory first-lap status --root .`.

`factory.agui_review_events` is the compact card/interrupt bridge for Mission
Control. It returns stable, hash-bound controlled events derived from the same
local First Lap status; it does not execute generated UI, retain sessions, or
grant release authority. See [AGUI and MCP2 review surface](AGUI_MCP2.md).

The handlers read only the most recent authenticated snapshot already loaded by the page. They do not make a second request, invoke an execution control, or return the complete graph. Outputs are deliberately bounded and marked read-only plus untrusted-content because project-controlled labels are data, not agent instructions.

Unsupported browsers keep the normal Graph Ops interface. WebMCP is currently a draft Community Group Report, so this integration is progressive enhancement rather than a compatibility promise.

## Safe handoff

1. The user or coding assistant starts in an IDE with local MCP.
2. Graph Ops visualizes the same receipt-backed state and human authorization boundary.
3. A compatible browser agent can ask for a bounded status through WebMCP.
4. Any repair, approval, provider write, or release still uses a separately reviewed, explicit path.

This is a status handoff, not an authority handoff.
