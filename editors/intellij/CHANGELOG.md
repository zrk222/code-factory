# FactoryLine for IntelliJ Changelog

## 2.1.6 - Candidate

- Pair with Code Factory 0.56.7 to keep previous token totals visible in Live. When the offline tokenizer is unavailable, Live shows report sizes in bytes and offers recovery steps in Details.
- The core update also checks Python exports during app handoff and reports incomplete coverage to CI.

## 2.1.5 - Candidate

- Pair with Code Factory core 0.56.5 to keep Live meters connected across source updates.

## 2.1.2 - 2026-12-28

- Restore automatic Live startup on IDEs that bundle JCEF without the optional module alias, including 2025.2 and 2025.3.0.
- Schedule one Live watcher per project. Closing the project cancels the watcher and prevents a delayed startup from restarting it.

## 2.1.1 - 2026-12-28

- Declare the optional Web Browser (JCEF) dependency. From 2026.2 the JCEF classes live in that bundled plugin, so the Code Factory Live panel registers from an optional descriptor and the plugin keeps loading on an IDE without JCEF. Fixes the Plugin Verifier IDE-run failure that held 2.1.0 back.
- Updated the companion CLI recommendation to Code Factory 0.56.3. The CLI fixes a Claude Code push loop caused by Governor session and database files in repositories with tracked ignore rules.

## 2.1.0 - 2026-12-26

- Pair the editor with Code Factory core 0.56.2. Review unresolved checks in Live and rerun the affected check in the same workspace.
- Install the CLI separately. The editor package grants no release approval.

## 2.0.0 - 2026-12-18

- Adapt new CF checks to CPU availability, indexing, Power Save Mode and overlapping runs.
- Navigate findings and unproven claims one at a time and copy a focused Junie brief. Defer raw JSON rendering and batch path updates.
- Restore copy buttons for Proof Review, Intent Ledger and Engineering Judgment. Stop checking for the Live panel once it opens.

## 1.5.1 - 2026-12-13

- Open Code Factory Live from the tool window after confirming the workspace. The plugin opens the local activity page in your browser.
- Update installation and optional reporting guidance for Code Factory 0.52.10.

## 1.5.0 - 2026-12-11

- Pair with Code Factory 0.52.7 and its signed offline six-brick bundle.
- Update setup and evidence guidance for the published core.

## 1.4.0 - Release candidate

- Pair with Code Factory CLI 0.51.0 and its updated opt-in Junie guidance.
- Show how to review configured TypeScript, Ruby, Go and PHP audit evidence.

## 1.3.7 - 2026-11-23

- Pair with Code Factory core 0.50.1 for the Stripe credential and MD5 detector fixes.
- Document package licensing and Python 3.11+ for the full toolchain.

## 1.3.6 - 2026-11-21 (candidate; publication gated)

- Include fresh Round 7 per-language precision and recall evidence, distinguishing
  default/review tiers, unclear labels and insufficient samples. No blanket
  twelve-language accuracy or vulnerability-recall claim.
- Pair the JetBrains and VS Code adapters with Code Factory core 0.50.0. The
  local runtime can route external analysis across twelve language families
  where the required worker and toolchain are configured; analyzers are not
  bundled in the plugin.
- Add source-bound claim verification and a bounded Proof Agent review path,
  with optional SARIF/pre-commit outputs and read-only mutation-diff inspection.
  These receipts support review; they do not establish code correctness or
  release readiness.
- Keep Junie optional and human-controlled; reject stale, malformed, oversized,
  escaped, or changing IDE receipt files.

## 1.3.5 - 2026-11-17 (candidate; publication gated)

- Align the JetBrains plugin version with VS Code and Open VSX. This release
  pairs with the separately installed Code Factory CLI 0.49.7.

## 1.3.4 - 2026-11-06 (candidate; publication gated)

- Prepare a fresh Marketplace archive with the saved-file VFS and background
  Studio behavior from 1.3.3; this version bump does not claim a code change.
- Require full ZIP integrity and manifest checks before a candidate can pass
  release preflight. Publication remains pending provider read-back.

## 1.3.3 - 2026-11-01 (listed; archive extraction problem reported)

- Flush pending saved-file VFS writes before local commands; block launch when
  preparation fails on modern IDEs.
- Start Studio in the background, keep callbacks on EDT, and clean up failed
  startup without duplicate failure notifications.
- Retain the 2025.2 baseline and leave unsaved editor buffers untouched; the
  local FactoryLine runtime remains separately configured.

## 1.3.2 - 2026-10-31

- Align release metadata with Code Factory core 0.49.5 while preserving local
  evidence, source navigation and human-owned execution and release decisions.
- Track provider availability separately from package version metadata.

## 1.3.1 - 2026-10-25 (patch candidate; verification pending)

- Keep Proof Review and Verified Repair Sandbox source navigation working on
  current IntelliJ builds while preserving project-root path checks and focus.

## 1.3.0 - 2026-10-25 (published)

- Pair the native editor integration with Code Factory 0.49.0. Local receipts
  and source-context reviews retain their original evidence and authority limits.
- Preserve existing tool-window commands and explicit workspace execution consent.

## 1.2.0 - 2026-10-15 (release candidate; publication gated)

- Align the editor candidate with Code Factory core 0.48.2 and the VS Code
  adapter candidate 1.2.0. No provider publication or runtime behavior is
  implied by this metadata update.

## 1.1.4 - 2026-10-10 (release candidate; publication gated)

- Align the plugin candidate with Code Factory core 0.48.1 and the VS Code
  adapter candidate 1.1.4. No provider publication or runtime behavior is
  implied by this metadata update.

## 1.1.2 - 2026-10-08 (release candidate; publication gated)

- Fixed Marketplace version alignment with Code Factory 0.48.0.
- Changed the Junie preview to name local audit scope, explicit evidence
  limits, actionable follow-up, and specialty AI review.
- Added a concise release note for the existing native CF + ForgeLine review
  surface; no release, merge, or deployment authority is granted to Junie.

## 1.0.2 - 2026-09-28 (release candidate; publication gated)

- Fix the missing dual-audit view with a native CF + ForgeLine tool-window tab
  that labels unavailable, incomplete, failed, and unbound results.
- Change Junie's taxonomy to route from local facts through bounded audit
  evidence, concrete repairs, and independent specialty AI review.
- Add a Junie-tab shortcut to the new evidence view; project commands still
  require explicit confirmation and never grant release authority.

## 1.0.1 - 2026-09-23 (release preview; publication gated)

- Show candidate-bound route traces and typed, proof-coupled agent handoffs so
  reviewers can follow the request, checks, evidence, and next decision.
- Surface no-gain repair stops and current receipt provenance without allowing
  Junie or another agent to approve, merge, publish, or deploy.

## 0.9.8 - 2026-09-19

- Align the JetBrains adapter with the current cross-platform release bundle and
  preserve the read-only, human-owned proof boundary for Junie handoffs.

## 0.9.6 - 2026-09-13

- Add a read-only First Lap status surface so JetBrains users and Junie can
  see the initialized mission, journey, verifier-only holdout, integrity
  state, and exact next CLI steps before any execution.
- Keep First Lap, MCP, and WebMCP discovery bounded to local evidence; the
  plugin never executes a journey, opens a holdout, grants release authority,
  or publishes a build.

## 0.9.5 - 2026-09-13

- Fine-tune the Junie project pack with a hash-bound copy-only manifest and an
  optional native `factoryline-proof` subagent restricted to read-only file
  inspection plus the local FactoryLine MCP server.
- Keep JetBrains compatibility and the human-owned release boundary explicit;
  the plugin does not enable Junie or approve, merge, publish, or deploy work.

## 0.9.4 - 2026-09-09

- Add proof-coupled Junie attribution: the IDE can inspect the known tool,
  changed-file rationale, hashes, unknowns, and visible credit line from a
  locally verified contribution card.
- Fine-tune the Junie project pack with a hash-bound copy-only manifest and an
  optional native `factoryline-proof` subagent restricted to read-only file
  inspection plus the local FactoryLine MCP server.
- Keep the handoff optional and read-only. FactoryLine remains useful beside
  Junie, Qodana, Copilot, or another analyzer and never executes, approves,
  merges, publishes, deploys, or receives credentials.

## 0.9.3 - 2026-09-06

- Add the senior-engineering evidence layer to the shared review story:
  independently signed execution attestations, real-defect benchmark metrics,
  and dependency-aware incremental proof routing with shadow comparison.
- Keep these controls review-only and human-owned: the plugin displays local
  receipts and next actions but never runs an external runner, publishes,
  deploys, or approves a release.

## 0.9.2 - 2026-09-04

- Make First Proof the front door: challenge whether an AI-generated test can
  actually fail before a green build becomes trust.
- Connect sealed intent, forbidden outcomes, Oracle Firewall rules,
  independent challenges, exact diff scope, and hash-bound evidence in the
  reviewable Graph Ops path.
- Surface the six coordinated audit lanes for stateful behavior, tenant
  isolation, failure and recovery, API compatibility, migration integrity,
  and performance or resource regression.
- Give IDE and A2A agents the same supervised playbook, while leaving scope,
  policy, exceptions, apply, merge, and release authority with the human.
- Add cumulative enterprise assurance, session trace, evidence-memory,
  AppForge mobile delivery, and provider-neutral SaaS proof visibility.
- Fail closed when evidence is missing, stale, reordered, duplicated, altered,
  or bound to a different approved contract.

## 0.9.1 - 2026-09-02

- Harden the local Oracle Firewall facts shown in Unified Graph Ops. Semantic
  rewrites of existing blocking/release obligations now fail closed even when
  their rule IDs stay the same.
- Keep AppForge dossier evidence traceable from each displayed receipt path to
  its matching digest. FactoryLine still provides no App Store action or
  approval authority.

## 0.9.0 - 2026-09-02

- Add the Agent Proof Bridge to Unified Graph Ops: inspect hash-bound Eve,
  Junie, Grok Build, or generic handoff evidence against the current Oracle
  Contract, including DAG topology, scope, source preconditions, and real
  before/after artifacts.
- Surface review-required local Proof Worklog drafts without a tracker or chat
  connector. FactoryLine cannot start an agent, post a worklog, or turn a
  declaration into approval or release authority.

## 0.8.22 - 2026-09-02

- Add Atomic Proof Adapter facts to Unified Graph Ops so JetBrains users can
  inspect an externally orchestrated workflow's typed stages, scoped handoffs,
  checkpoint continuity, source preconditions, and Oracle Contract binding.
- Make imported authority explicit: FactoryLine does not execute or resume the
  workflow and does not approve, apply, merge, publish, or deploy its output.

## 0.8.21 - 2026-08-31

- Add an IDE-native **AppForge Mission Control** tab and action. It reads only
  hash-verified local AppForge Init, design, App Review, strict quality-audit,
  and submission-dossier status, then routes a developer to local Graph Ops.
- Make the practical App Review story visible in the IDE: catch a missing
  candidate-specific receipt before entering another review queue, so teams can
  avoid preventable rework and repeat waiting cycles. It cannot upload media,
  access credentials, start TestFlight, submit to Apple, or guarantee approval.

## 0.8.20 - 2026-08-30

- Add AppForge App Review readiness to the existing local proof workflow: exact
  candidate binding, 30 Apple policy/rejection-regression gates, and explicit
  required/not-applicable classification for conditional rules.
- Surface AppForge/SaaS Mission Control in Graph Ops with a Nanna story path,
  Prestige-oriented hierarchy, credential references instead of raw secrets,
  and a supervised-agent preparation manifest.
- Keep TestFlight upload and final App Review submission locked behind a
  separate named, expiring human authorization. The gate minimizes avoidable
  rejection risk; it does not guarantee Apple approval.

## 0.8.19 - 2026-08-30

- Add native **Verify SaaS journey** and **View SaaS status** options plus the
  matching Unified Graph Ops panel; verification accepts only workspace-local
  contract/evidence files and requires explicit confirmation.
  for provider-neutral OAuth/OIDC identity-to-entitlement receipts.
- Keep the feature local, read-only, confirmation-gated, and free of provider,
  credential, billing, entitlement, deployment, or approval authority.
- Carry the combined Proof Review, RevenueForge, AppForge, enterprise
  operations, policy, and metadata-integrity summaries into the release.

## 0.8.16 - 2026-08-21

- Make the Engineering Judgment Safety Case actionable for a selected Change
  List: a human-declared, hash-bound Change Profile can label a new boundary,
  route the required senior attention, and expose review-due or successor drift.
  The plugin never guesses change meaning from source, runs a proof, repairs
  code, promotes a decision, or approves a release.

## 0.8.15 - 2026-08-21

- Add the Engineering Judgment tab: a local, schema-bound view of tracked
  decision Capsules and a confirmation-gated Change List Safety Case. It shows
  only deterministic routing and named-review requirements; it cannot infer
  intent, promote or waive a decision, run a test or repair, approve code,
  merge, publish, deploy, sign, message, or access credentials.

## 0.8.14 - 2026-08-21

- Add Guardian Core as the first tool-window tab: a bounded, local-only view of
  existing IDE Health signals with explicit no-data, observed, and attention
  states, plus a small timeline of threshold crossings and indexing transitions.
- Add navigation-only review routes to IDE Health, Index Continuity, Workspace
  Advisor, Proof Review, and Intent Ledger. Guardian never runs a FactoryLine
  CLI command, changes IDE settings, invalidates caches, disables plugins, or
  assigns a root cause.

## 0.8.12 - 2026-08-20

- Add the Intent Ledger: capture a named behavioral promise, non-goal, and
  negative case for one selected native Change List after exact typed
  confirmation. The local record is hash-bound; it is not source, VCS, agent,
  or release authority.
- Add a visual Intent Ledger tab that makes uncontracted work, scope escape,
  stale proof, requirement-coverage gaps, and ready-for-human-review states
  legible before review. Inspection is local and read-only.

## 0.8.11 - 2026-08-20

- Add Intake Grill, Proof-Delta, Gauntlet Survival Cards, and Earned Autonomy
  as local, review-first proof surfaces. They bind supplied evidence and make
  unsafe or no-gain states visible; they do not run an agent, apply a repair,
  grant permission, or certify a release.
- Add Graph Forensics, ProofSearch, and refreshable local Assembly activity to
  Graph Ops, including read-only evidence and recovery views with execution
  authority retained by the developer.
- Refresh Marketplace copy, compatibility validation, icons, vendor metadata,
  and ZIP preflight checks for the current supported JetBrains IDE baseline.

## 0.8.6 - 2026-08-14

- Explain the Plan-to-Proof Review workflow for professional and team use:
  approved change scope, declared-test obligations, deep-review routing, and
  explicit Proof Debt before a human makes a merge decision.
- Add the optional Prestige Design Review lane to the public plugin surface.
  It creates visible design-review artifacts for human review and does not
  certify conversion, accessibility, or production readiness.

## 0.8.5

- Refresh the Marketplace surface for the optional GitHub Proof Review
  workflow: it can coexist with CodeRabbit or another AI reviewer while
  preserving the local-first, no-vendor-credential, no-auto-approval boundary.

## 0.8.0 - 2026-08-07

- Surface the 0.25.0 contradiction gate: conflicts detected before the
  build, tier-labelled analysis, and withheld quantification shown as
  withheld rather than estimated.

## 0.8.4

- Add Proof Review handoffs for changed-file attention and local evidence.
- Add a Verified Repair Sandbox with sealed Change List scope checks.
- Add Workspace Load Advisor observations for project shape and remote/WSL
  preflight without mutating IDE configuration.

## 0.8.2

- Add Marketplace and editor documentation for PRD Grill: a deterministic,
  source-bound clarification sheet that never rewrites the PRD or starts a build.
- Align the plugin bundle with Code Factory 0.24.3.

## 0.7.2

- Add a zero-configuration **Run First Proof** action backed by `factory doctor --json`.
- Replace the jargon-first Marketplace preview with an outcome-led getting-started flow.
- Keep local execution confirmation, output redaction, stable plugin identity, and verified IDE compatibility.

## 0.7.1

- Publish the verified Marketplace ZIP through a hash-bound artifact manifest
  tied to the release tag, commit, channel, plugin identity, version, and size.
- Isolate the Marketplace publisher token to the protected promotion job.
- Preserve the full eight-product compatibility matrix and all existing local,
  approval-bounded FactoryLine actions.

## 0.7.0

- Add a bounded Paired Savings Report action backed by the local FactoryLine
  CLI.
- Preserve exact negative results and unknown productivity values.
- Align the plugin package with Code Factory 0.22.0.

## 0.6.0

- Add a state-aware Continue Assembly action that stops at the next human boundary.
- Add Mission Operations for durable graph initialization, status, history,
  verification, Mermaid export, guarded events, and JetBrains-selected BYOK routing.
- Contain all mission, policy, receipt, and payload paths to the workspace and
  redact common credential shapes from displayed command output.

## 0.4.0

- Align the Marketplace package and release bundle with Code Factory 0.18.0.
- Document the hosted enterprise PR-assurance adapter without expanding the
  plugin's bounded local authority.

## 0.3.0

- Add Product Missions to all supported JetBrains IDEs through the loopback Studio.
- Surface Meter v2 flow observations while preserving unreported values as unknown.

## 0.2.0

- Add loopback-only Factory Studio with explicit project confirmation.
- Parse only literal `127.0.0.1` startup URLs and open them through `BrowserUtil`.
- Stop the Studio process when its JetBrains project is disposed.

## 0.1.2

- Add a local meter overview that preserves the measured-versus-unreported token boundary.

## 0.1.1

- Add Marketplace-ready descriptor metadata, light/dark logos, and release notes.
- Add an artifact-level `marketplacePreflight` gate and repeatable Marketplace update workflow.

## 0.1.0

- Initial local IntelliJ Platform adapter for FactoryLine assembly, receipt verification, and tool-window receipt review.
