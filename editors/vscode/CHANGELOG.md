# Changelog

## 2.1.6 - Candidate

- Pair with Code Factory 0.56.6 to keep previous token totals visible in Live and see report sizes in bytes when the offline tokenizer is unavailable.
- Fix broken documentation links in the packaged extension and update the minimatch dependency used to build the VSIX.

## 2.1.5 - Candidate

- Pair with Code Factory core 0.56.5 to keep Live meters connected across source updates.

## 2.1.1 - 2026-12-27

- Pair with Code Factory core 0.56.3 to keep local governor records out of workspace change checks.

## 2.1.0 - 2026-12-26

- Pair the editor with Code Factory core 0.56.2. Review unresolved checks in Live and rerun the affected check in the same workspace.
- Install the CLI separately. The editor package grants no release approval.

## 2.0.0 - 2026-12-18

- Recover verified scan results after dropped file events. Keep Live handoffs scoped to the workspace and viewer build.

## 1.5.1 - 2026-12-13

- The optional Sponsor link supports Code Factory with a one-time tip. It grants no licence or paid features.
- Update installation and optional reporting guidance for Code Factory 0.52.10.

## 1.5.0 - 2026-12-11

- Pair with Code Factory 0.52.7 and its signed offline six-brick bundle.
- Update setup and evidence guidance for the published core.

## 1.4.0 - Release candidate

- Pair with Code Factory core 0.51.0 for broader TypeScript, Ruby, Go and PHP analysis with configured workers.

- Add `FactoryLine: Scan Current File` and opt-in `factoryline.scanOnSave`: single-file static scan findings as editor diagnostics.

## 1.3.7 - 2026-11-23

- Pair with Code Factory core 0.50.1 for the Stripe credential and MD5 detector fixes.
- Document package licensing and Python 3.11+ for the full toolchain.

## 1.3.6 - 2026-11-21 (candidate; publication gated)

- Include fresh Round 7 per-language precision and recall evidence, distinguishing
  default/review tiers, unclear labels and insufficient samples. No blanket
  twelve-language accuracy or vulnerability-recall claim.
- Pair the editor adapters with Code Factory core 0.50.0. The local runtime can
  route external analysis across twelve language families where the required
  worker and toolchain are configured; the editor does not bundle analyzers.
- Connect review to source-bound claim verification and a bounded Proof Agent,
  with optional SARIF and pre-commit outputs plus read-only mutation-diff
  inspection. Evidence remains review input, not a correctness or release claim.
- Keep Junie optional and human-controlled; harden IDE receipt reads against
  stale, malformed, oversized, escaped, or changing files.

## 1.3.5 - 2026-11-17 (candidate; publication gated)

- Align the VS Code and Open VSX package version with the JetBrains plugin.
  This release pairs with the separately installed Code Factory CLI 0.49.7.

## 1.3.3 - 2026-11-06 (candidate; publication gated)

- Align release metadata with Code Factory core 0.49.6 while preserving local
  evidence, source navigation and human-owned execution and release decisions.
- Track provider availability separately from package version metadata.

## 1.3.2 - 2026-10-31

- Align release metadata with Code Factory core 0.49.5 while preserving local
  evidence, source navigation and human-owned execution and release decisions.
- Track provider availability separately from package version metadata.

## 1.1.3 - 2026-10-09

- Fix Marketplace guidance to pair the VS Code adapter with the published
  Code Factory 0.48.0 core and install the correctly versioned VSIX.
- Change the telemetry screenshot URL to the stable `main` branch.
- Clarify that the extension and Python CLI are separate packages and that
  Marketplace publication is verified independently from local packaging.
- No editor runtime behavior changed in this documentation and metadata update.

## 1.1.2 - 2026-10-08

- Harden bounded evaluator output handling across the six editor audit lanes;
  malformed results remain incomplete.
- Add Graph Ops repair telemetry with candidate-bound evidence requirements,
  stop conditions, and searchable individual test outcomes.
- Preserve the boundary that the host agent performs any repair and the
  extension neither executes nor approves it.

## 1.1.1 - 2026-10-06 (Open VSX candidate; publication gated)

- Refactor evidence refresh and finding navigation into focused helpers while
  preserving the workspace path and real-path boundary checks.
- Add extension-host tests for safe in-workspace findings and rejected
  out-of-workspace paths.
- Update the VS Code package to 1.1.1; the package still makes no claim that a
  local receipt authorizes merge or release.

## 1.1.0 - 2026-10-04 (release candidate; publication gated)

- Fixed release metadata and installation guidance to use the requested 1.1.0
  Marketplace version alongside Code Factory 0.47.0.
- Changed the release preview to document the current local CF + ForgeLine
  audit lanes and their evidence limits without implying test execution,
  candidate binding, or release approval.
- Added version-aligned package metadata and documented the exact limits of
  the five existing editor audit lanes; no new lane or test execution is
  implied by this packaging update.

## 1.0.2 - 2026-09-28 (release candidate; publication gated)

- Fix opaque audit status by showing NOT_RUN, INCOMPLETE, UNAVAILABLE, FAILED,
  and STALE per lane, with explicit scope limits and unbound candidate state.
- Change the workspace audit flow to use cancellable, bounded local processes
  and a native Explorer evidence tree with navigable source findings.
- Add explicit CF change review, architecture, security pattern, and runtime
  readiness lanes beside ForgeLine repository inventory and a copyable summary.

## 1.0.1 - 2026-09-23 (release preview; publication gated)

- Show typed intent-to-proof agent handoffs, route traces, and checkpoint
  provenance in the same local review path.
- Make no-gain repair stops, exact-hash receipt reuse, and audit-rule search
  easier to inspect without adding release authority to the IDE.
- Clarify that optional stateless MCP HTTP is loopback-only and that stdio
  remains the default local connection.

## 0.9.9 - 2026-09-19

- Align the VS Code adapter with the current Marketplace upload target while
  preserving the local, human-owned proof boundary.

## 0.9.7 - 2026-09-13

- Align the VS Code and Open VSX adapter version with the next protected
  publication sequence while retaining the local, read-only proof boundary.
- Keep the proof-coupled Junie handoff and AppForge evidence story visible in
  the release metadata; provider publication still requires its own receipt.

## 0.9.6 - 2026-09-09

- Align the VS Code and Open VSX adapters with Code Factory 0.46.4 and expose
  the proof-coupled Junie handoff story in the release metadata.
- Keep the adapter read-only and local: it displays receipts and next actions
  but never executes agents, approves, merges, publishes, deploys, or stores
  credentials.

## 0.9.5 - 2026-09-06

- Synchronize the adapter metadata and installable artifact name with the
  current VS Code Marketplace release. This is a release-channel alignment;
  the cumulative proof, AppForge, and evidence-boundary behavior remains
  unchanged from 0.9.4.

## 0.9.4 - 2026-09-04

- Make First Proof the clear entry point: challenge whether an AI-generated
  test can actually fail before trusting a green build.
- Connect sealed intent, Oracle Firewall rules, independent challenge evidence,
  deep audit findings, and repair consequences in the reviewable Graph Ops path.
- Bring the cumulative AppForge, SaaS, mobile evidence, provider-neutral agent
  handoff, session trace, and enterprise assurance upgrades into one release.
- Preserve the authority boundary: FactoryLine records and verifies evidence;
  it does not convert agent claims into approval or silently publish work.

## 0.9.2 - 2026-09-02

- Ship the Oracle Firewall hardening behind FactoryLine: same-ID edits to a
  blocking or release rule's meaning, source binding, provenance, criticality,
  effect, or gate semantics now produce a review-blocking drift receipt.
- Keep AppForge Oracle evidence path-bound and hash-verifiable in the local
  submission dossier; this remains local evidence, not Apple authority.

## 0.9.0 - 2026-09-02

- Add provider-neutral Agent Proof Bridge status to the local proof surface:
  hash-bound DAG, Oracle scope, source preconditions, and before/after evidence
  can be inspected without operating an external agent.
- Add review-required local Proof Worklog drafts from sealed evidence. The
  extension never posts externally or grants approval, merge, or release power.

## 0.8.22 - 2026-09-02

- Add read-only Atomic workflow proof to Graph Ops: verify the supplied stage
  graph, scoped handoffs, checkpoint continuity, source bytes, and resume
  lineage before treating the workflow as evidence.
- Keep the authority boundary visible. FactoryLine never starts or resumes the
  external workflow and never turns its declarations into approval, merge, or
  release authority.

## 0.8.21 - 2026-08-31

- Add the AppForge Mission Control story to the local extension surface: bind
  user design input, storyboard, quality evidence, and the App Review dossier
  before the queue rather than discovering missing evidence in it.
- Keep the boundary explicit: FactoryLine can reduce avoidable rework and
  repeated waiting cycles, but it does not access credentials, submit to Apple,
  or guarantee approval.

## 0.8.0 - 2026-08-07

- Surface the 0.25.0 contradiction gate: conflicts detected before the
  build, tier-labelled analysis, and withheld quantification shown as
  withheld rather than estimated.

## 0.8.1

- Surface the local `factory prd grill` workflow for source-bound PRD
  clarification before optimization or product compilation.
- Align the extension bundle with Code Factory 0.24.3.

## 0.7.0

- Add a confirmed read-only paired savings report with exact time, token, and
  cost totals.
- Preserve negative values and explain when productivity gain is withheld.
- Align the extension and release bundle with Code Factory 0.22.0.

## 0.6.0

- Align the extension and release bundle with Code Factory 0.21.0.
- Add a state-aware Continue Assembly command that stops at the next human boundary.
- Document the durable mission graph and secret-free BYOK policy available to
  VS Code workspaces through the local FactoryLine CLI and loopback Studio.

## 0.4.0

- Align the extension listing and release bundle with Code Factory 0.18.0.
- Link operators to the hosted enterprise PR-assurance adapter while keeping
  editor commands explicitly local and bounded.

## 0.3.0

- Add a confirmed Product Missions command that opens the loopback Studio in PRD mode.
- Surface Meter v2 flow observations while preserving unreported values as unknown.

## 0.2.0

- Add the loopback-only Factory Studio command with explicit workspace trust.
- Accept only literal `127.0.0.1` startup URLs and open them through the VS Code API.
- Terminate the local Studio child process when the extension is disposed.

## 0.1.1

- Add a read-only local meter overview with explicit workspace confirmation.

## 0.1.0

- Run FactoryLine assembly and feature verification from VS Code.
- Render local JSON receipts in an adjacent editor panel.
## 0.9.8 - 2026-09-13

- Add First Lap onboarding for `MISSION.md`, `END-TO-END.md`, and verifier-only
  holdout scenarios.
- Require three-point verifier calibration, a complete human-observed lap, and
  fail-closed holdout contamination checks before supervised autonomy.
- Add incident-to-invariant promotion and typed retry classification.
