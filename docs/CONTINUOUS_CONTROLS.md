# Continuous Controls

Code Factory now provides the enterprise control-plane layer that sits above
the six audit lanes. A policy pack is a small, versioned JSON contract. Each
control names its provenance, forbidden behaviour, gate, independent test, and
required evidence. A human-confirmed or trusted-source pack can block; an
agent-proposed pack remains visibly advisory until a different person approves
it.

## The safe loop

```text
intent → control → forbidden behavior → gate → test → receipt → decision
```

The evaluator is intentionally boring: it reads sealed receipts and hashes,
never runs a command, never changes policy, and never approves a release. It
works for a working tree and for `merge`, `agent_action`, or `deployment`
events, so a policy change or stale receipt is visible as drift immediately.

## Commands

```text
factory controls manifest --root . --policy controls/policy-pack.json --json
factory controls evaluate --root . --event-kind merge --commit <sha> \
  --evidence .factory/evidence/control-001.json --out .factory/controls/eval.json --json
factory controls dossier .factory/controls/eval.json --root . --json
factory controls exception CTRL-001 --root . --owner security \
  --reason "temporary provider outage" --scope release/123 --ttl-days 7 \
  --evidence incident.md --author alice --approver bob \
  --out controls/exceptions/CTRL-001.json --json
factory controls fleet --root . --manifest controls/fleet.json --json
factory controls projection --root . --json
```

`evaluate` returns exactly one next action for the first blocking control and
writes a content-addressed evaluation. `dossier` emits JSON, Markdown, and
Mermaid files suitable for a PR comment or IDE Mission Control. `fleet` reports
which repositories inherit the baseline and which controls are missing.

## Cross-repository dashboard

Run `factory controls fleet --dashboard --root . --manifest controls/fleet.json`
from a workspace containing the registered repositories. Add `--json` for the
machine-readable view. The dashboard ranks active failures, prior unsuccessful
checks and policy gaps before routine work, then orders by risk. Missing activity
is shown separately. No checks are launched.

Use `--state-key` with the same external key as the resumable queue to show
authenticated **historical** verdicts. A changed manifest hides old verdicts.
For a current result, run `factory controls fleet --check` on the same manifest.
The CLI still records its own local command history.

## Local queue for several agents

Use a trusted fleet manifest and a separate randomly generated 32-byte key file
outside the workspace for each tenant. Set `service_tenants` in the manifest to
a mapping from each tenant ID to the lowercase SHA-256 of its key bytes. Each
digest must be unique. Keep the key on the operator host. Subscribers are labels
within that operator's trust boundary. Anyone with the tenant key can act on its
subscriptions. This is a local service for cooperating agents.

Run these from the fleet root. Substitute a registered repository ID for `app`.

```sh
factory controls fleet --tenant build --state-key "$KEY" --subscriber agent1 --submit app
factory controls fleet --tenant build --state-key "$KEY" --serve-for 300 --live-summary
factory controls fleet --tenant build --state-key "$KEY" --subscriber agent1 --service-status
factory controls fleet --tenant build --state-key "$KEY" --subscriber agent1 --cancel "$JOB"
```

The operator can run the second command in a separate terminal. Use
`--work-once` for a single claim. A worker finishes its last claim after the
admission deadline. The service serializes workers on this host. Each job
uses a 30-second check budget and a 60-second lease. Expired leases can be
reclaimed. Live moves an expired running lease into review even if the worker
never reports an exit. Late completions are discarded. An INCOMPLETE result needs a new
submission. Compare the retained input digest before relying on a prior result.
A successful queue operation can return a blocked check. Inspect each job's
`result.verdict`.

Identical scoped staged inputs share a job. Each subscriber can hold eight
active jobs and each tenant can hold 16, with 64 subscribers per job. Waiting
adds one priority level every 30 seconds. Cancel your subscription after
consuming a result. When the 100-record store fills, only unsubscribed terminal
jobs can be retired. Queue time and execution time are measured separately.
`--live-summary` shares the latest tenant totals with the local workspace
pane for up to 24 hours. The timestamp identifies a snapshot. Switching tenants
overwrites it. The pane receives no tenant key, repository names or stdout.

## Verify changes together

From a checkout containing the full base and head commit objects, use a
trusted local Python test environment and a Git version supporting
`merge-tree --write-tree`. This runs project tests with your account privileges.
For untrusted heads use an isolated disposable runner with no credentials.

```sh
factory assurance integration-window --base "$BASE" --head "$A" --head "$B" \
  --probe tests/test_total.py::test_total=total.py:total --trust-tests
```

The verifier combines two to eight full commit IDs in order in temporary Git
storage, checks exported file bytes, and runs up to 16 named mutation proofs.
Every head must contribute a surviving path touched by a selected test or its
module. CAUGHT applies to these probes only. A combined assertion failure is
reported separately when the same named test passes on every head alone and
fails twice on the combined tree. Missing tests, conflicts, unsupported files,
timeouts or absent evidence cannot pass. The interaction diagnosis does not
identify a minimal subset. Rerun after any base, head, test, tool or policy
change. The default policy requires a signature and therefore routes unsigned
local evidence to human review. This shadow policy grants no merge authority.

Place the inner receipt objects in a JSON object under `receipts` and run
`factory assurance portfolio portfolio.json` to review up to 128 receipts.
Matching path sets are grouped and ordered by sensitive paths and proof gaps.
The originals keep separate verdicts. Supplied records are historical inputs.
Their hashes cannot authenticate the producer or establish currentness.

For a small differential check, save
`{"vectors":[{"b":1,"a":true},null],"trials":5}` and run
`factory assurance differential vectors.json`. The built-in pair compares
JSON serialization with independent container traversal. They share the
scalar codec. Supply optional external output strings in an `external` map
keyed by implementation name. A disagreement exits 1 and identifies the
smallest supplied counterexample. Review any proposed property with an owner
before using it as an oracle. Timings describe these local inputs only.

## Measured Live feedback

A Windows CPython 3.11.9 run in a 2 GiB job with 24 generated staged Python
files used 423.32 MiB peak across the job. Warm session initialization took
4.39 ms, preparation 1.97 s and three unchanged checks took 256–345 ms.
Seven evidence lookups took 3–51 ms. Chromium recorded 15–35 ms from theme
click to two animation frames and 347–1,417 ms from staging to visible scope
feedback. Over 40 idle seconds renderer task time consumed 0.166% of one core
and the Python process consumed 0.391%. These measurements exclude browser
helper CPU and are local fixture observations. A constrained job does not
establish performance on a physical 8 GB laptop.

Track warm initialization under 100 ms, interaction feedback under 100 ms,
changed scope under 2 s, typical staged checks under 10 s, evidence lookup
under 250 ms, feasible targeted verification under 5 s and idle UI CPU under
1% of a core. A new CLI process and a multi-head replay need separate timings.

## Fail-closed guarantees

- Parent packs are workspace-contained and SHA-256 bound. Deleted controls,
  widened thresholds, lowered severities, removed evidence, or changed gates
  and tests are rejected with `E_CONTROL_DELETED` or `E_CONTROL_WEAKENING`.
- Exceptions are named, scoped, evidence-bound, separately approved, and
  expire within 30 days by default. An expired or altered exception blocks.
- The output explicitly sets release, merge, deploy, and credential authority
  to `false`; final release ownership stays with a human.
- Graph Ops projects the latest evaluation read-only, including coverage,
  drift state, digest validity, and the full chain above.

The feature is a local evidence coordinator. It complements CI, Qodana,
CodeRabbit, device clouds, and provider-specific scanners rather than claiming
to replace them.
