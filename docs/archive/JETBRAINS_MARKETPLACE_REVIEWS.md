# Historical JetBrains Marketplace compliance, reviewer and forum notes

Historical record. Each section below was a separate file; its original path is the section heading and its text is unchanged apart from heading levels and relative links. Git history keeps the original files.

The current guide is [JETBRAINS_MARKETPLACE.md](../JETBRAINS_MARKETPLACE.md).

Contents:

- [docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_8_16.md](#docs-jetbrains-marketplace-compliance-0-8-16-md)
- [docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_8_21.md](#docs-jetbrains-marketplace-compliance-0-8-21-md)
- [docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_8_22.md](#docs-jetbrains-marketplace-compliance-0-8-22-md)
- [docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_0.md](#docs-jetbrains-marketplace-compliance-0-9-0-md)
- [docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_3.md](#docs-jetbrains-marketplace-compliance-0-9-3-md)
- [docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_4.md](#docs-jetbrains-marketplace-compliance-0-9-4-md)
- [docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_5.md](#docs-jetbrains-marketplace-compliance-0-9-5-md)
- [docs/JETBRAINS_REVIEWER_SUMMARY_0_9_0.md](#docs-jetbrains-reviewer-summary-0-9-0-md)
- [docs/JETBRAINS_REVIEWER_SUMMARY_0_9_3.md](#docs-jetbrains-reviewer-summary-0-9-3-md)
- [docs/JETBRAINS_REVIEWER_SUMMARY_0_9_4.md](#docs-jetbrains-reviewer-summary-0-9-4-md)
- [docs/JETBRAINS_REVIEWER_SUMMARY_0_9_5.md](#docs-jetbrains-reviewer-summary-0-9-5-md)
- [docs/JETBRAINS_FORUM_0_8_21.md](#docs-jetbrains-forum-0-8-21-md)
- [docs/JETBRAINS_FORUM_0_8_22.md](#docs-jetbrains-forum-0-8-22-md)

<a id="docs-jetbrains-marketplace-compliance-0-8-16-md"></a>

## docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_8_16.md

### FactoryLine 0.8.16 — Marketplace compliance checklist

**Candidate state:** local candidate only. This evidence record reduces
avoidable review risk; it does not claim Marketplace approval, compatibility
across untested products, or JetBrains' review timing.

Official sources: [Approval Guidelines](https://plugins.jetbrains.com/docs/marketplace/jetbrains-marketplace-approval-guidelines.html),
[upload guidance](https://plugins.jetbrains.com/docs/marketplace/uploading-a-new-plugin.html),
[listing guidance](https://plugins.jetbrains.com/docs/marketplace/best-practices-for-listing.html),
and [build-number rules](https://plugins.jetbrains.com/docs/intellij/build-number-ranges.html).

| Applicable requirement / risk | Candidate evidence | Status / release rule |
| --- | --- | --- |
| Original branding, factual English copy, relevant notes, and distinct identity. | Generated ZIP preflight reads `plugin.xml`, both 40×40 SVG icons, vendor contact, URL, version, and current change notes. | **Local pass requires `guardianReleaseGate`.** Marketplace dashboard text, tags, screenshots, and originality assessment remain external. |
| Compatibility is not merely declared. | Packaged descriptor requires `since-build="252"`, platform/VCS modules, and no speculative upper bound. Plugin Verifier checks the generated ZIP; protected CI checks the sealed artifact across the declared product matrix. | **Current-platform local verification; full matrix requires CI.** |
| No covert data handling or privileged background repair. | Guardian retains bounded aggregate observations in memory. Engineering Judgment reads local CLI JSON only after explicit workspace confirmation. Change Profile routing uses only user-supplied canonical JSON; it does not infer source semantics. | **Static and unit-test evidence; JetBrains may independently assess runtime behavior.** |
| Archive has valid structure and no credential-shaped material. | `marketplacePreflight` checks size, path shape, descriptor, icons, and prohibited credential/source-control-shaped entries in the generated ZIP. | **Local pass requires `guardianReleaseGate`.** |
| License, EULA, vendor, trader, and pricing facts are not misrepresented. | The generated plugin JAR contains the repository's `LICENSE-MIT`, `LICENSE-APACHE`, and `NOTICE` under `META-INF/licenses`; the active descriptor is free and does not advertise future pricing. | **Artifact license notice is locally verified. Vendor-console EULA, Developer Agreement, trader declaration, and any Sales Info remain owner-only external gates.** |
| An earlier binary update must not be bypassed. | `scripts/jetbrains_marketplace_status.py --require-upload-slot` fails closed when `hasUnapprovedUpdate` reports an occupied binary queue. Listing-metadata review remains visible separately and is never presented as approved. The protected workflow seals tag, commit, channel, ZIP SHA-256, and size before the privileged publish job. | **External gate. Do not dispatch while the binary upload slot is occupied.** |

#### Approval-guideline evidence map

This is a local evidence map against the March 31, 2026 approval guidance. It
does not substitute for Marketplace review or owner-console declarations.

| Guideline area | What was verified locally | What remains external or non-verifiable locally |
| --- | --- | --- |
| Logo and name | The generated JAR contains two 40×40 SVG icons. The descriptor name is `FactoryLine AI Proof`: Latin characters, 20 characters, and no forbidden `Plugin`, `IntelliJ`, `JetBrains`, or pricing wording. | Marketplace decides distinctiveness and any potential third-party-mark confusion. |
| Vendor and listing copy | Descriptor includes the source URL and vendor email; its English description opens with a factual short summary. Current change notes are feature-specific and have no template placeholders. | Reachability of the email inbox, dashboard tags, screenshots, and final editorial review occur outside this checkout. |
| Archive integrity | `marketplacePreflight` requires the patched descriptor, icons, bundled MIT/Apache/NOTICE texts, safe root layout, no traversal, 400 MiB maximum, and no credential/source-control-shaped entry. | Marketplace automated scanners and manual inspection run after an upload. |
| Compatibility | Descriptor declares `since-build="252"` with no fabricated upper bound. `guardianReleaseGate` runs the IntelliJ test suite and Plugin Verifier on the generated ZIP. | A green local verifier is current-platform evidence only; the protected CI matrix and JetBrains determine broader compatibility. |
| Privacy, telemetry, and performance | A production-source scan finds no `java.net`, `HttpClient`, `Socket`, or `URL` API reference. Guardian and Engineering Judgment are explicit-confirmation, local observation/read-only surfaces; tests cover command construction, schema rejection, and UI/action registration. | Runtime behavior in every IDE and Marketplace's independent security/performance analysis cannot be proven locally. |
| Product interference | The current feature is navigation/inspection only. The descriptor and reviewer summary state its declared boundary: no alteration of IDE licensing, subscriptions, trials, upgrade flows, indexes, caches, settings, source, VCS, or remote state. | JetBrains assesses actual behavior during review. |
| Legal and commerce | The artifact now carries dual-license notices. The active binary states the local proof core is free and contains no checkout or entitlement logic. | Vendor Agreement acceptance, Marketplace EULA selection, trader/non-trader declaration, vendor identity, banking, and any future paid-sales configuration are owner-console responsibilities. |

#### Required release receipt

Before submitting `jetbrains-v0.8.16`, retain:

1. `./gradlew guardianReleaseGate` success on the final commit;
2. sealed ZIP tag/commit/SHA evidence and a green compatibility CI matrix;
3. `python scripts/jetbrains_marketplace_status.py --plugin-id 33009 --require-upload-slot --json`
   returning `upload_slot_clear: true`, while separately recording any pending listing metadata;
4. owner confirmation for Vendor profile, EULA, Agreement, trader, and any
   applicable Sales Info; and
5. authenticated Marketplace read-back after upload and after approval.

Local preflight can minimize avoidable hold-ups. JetBrains retains the approval
decision and manual-review timing.

<a id="docs-jetbrains-marketplace-compliance-0-8-21-md"></a>

## docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_8_21.md

### FactoryLine 0.8.21 — JetBrains Marketplace compliance evidence map

**Candidate state:** local candidate only. This map records repository and
package checks that can reduce avoidable review hold-ups. It is not a claim of
Marketplace approval, compatibility in an untested IDE, or review timing.

Official sources: [Approval Guidelines](https://plugins.jetbrains.com/docs/marketplace/jetbrains-marketplace-approval-guidelines.html),
[upload guidance](https://plugins.jetbrains.com/docs/marketplace/uploading-a-new-plugin.html),
[listing guidance](https://plugins.jetbrains.com/docs/marketplace/best-practices-for-listing.html),
and [build-number rules](https://plugins.jetbrains.com/docs/intellij/build-number-ranges.html).

| Requirement or review risk | 0.8.21 evidence | Status and boundary |
| --- | --- | --- |
| The listing must describe actual plugin behavior. | The generated descriptor advertises **AppForge Mission Control**; the plugin registers `OpenAppForgeAction`, the `AppForge` tool-window tab, and `revenue appforge-status`. The tab accepts only the versioned local status projection. | Local source/package test. App Store state remains outside the plugin. |
| Privacy and user permission (guidelines 2.2 and 3.4). | AppForge status reads local receipts after confirmation. Its UI and descriptor say it does not access credentials, upload media, start TestFlight, submit to Apple, or guarantee approval. | This is the plugin's bounded implementation, not a general prohibition on authenticated plugins. Marketplace performs its own review. |
| Archive must be structurally safe and complete. | `marketplacePreflight` inspects the generated ZIP for size, top-level path shape, descriptor identity, icons, dual-license notices, contact URL/email, change notes, and credential-shaped files. | Locally verifiable. |
| Compatibility cannot be inferred from the build machine. | `guardianReleaseGate` runs IntelliJ tests, packages the ZIP, invokes Plugin Verifier, and requires a compatible verdict; protected CI verifies the sealed artifact against the declared product matrix. | Local current-platform proof plus CI matrix; JetBrains decides final compatibility. |
| Marketplace wording and commerce must not mislead users. | Listing uses bounded claims: AppForge can avoid preventable rework and repeat queue cycles; it cannot guarantee Apple approval. The binary remains free and contains no checkout or entitlement logic. | Local descriptor evidence. Vendor-console EULA, agreement, trader, and sales declarations are owner-side gates. |
| Repository release policy prevents overlapping binary submissions. | `scripts/jetbrains_marketplace_status.py --require-upload-slot` blocks the protected workflow if a binary update is pending. | August 31 API check: 0.8.20 approved/listed, upload slot open; listing metadata pending. Recheck at dispatch. |

Official guidelines version 1.3 (effective March 31, 2026) were checked on
August 31. Name, English description, relevant change notes, 40px SVG icons,
source/vendor links, licenses, local permissions, and compatibility checks are
covered by the descriptor, archive preflight, and native tests. Account-side
agreements and trader declarations cannot be proven by source tests. Existing
0.8.20 approval is evidence of a prior review, not approval of this candidate.

#### Required submission receipt

Before dispatching `jetbrains-v0.8.21`, retain all of the following:

1. `./gradlew.bat check guardianReleaseGate` passes on the tagged commit;
2. the protected workflow seals tag, commit, channel, ZIP SHA-256, and size;
3. `python scripts/jetbrains_marketplace_status.py --plugin-id 33009 --require-upload-slot --json` reports an available slot;
4. the Marketplace owner verifies account-side agreement, EULA, vendor/trader, and any applicable sales information; and
5. the authenticated Marketplace read-back shows the accepted upload.

The local gate can minimize avoidable hold-ups. JetBrains retains manual review
authority and the approval decision.

<a id="docs-jetbrains-marketplace-compliance-0-8-22-md"></a>

## docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_8_22.md

### FactoryLine 0.8.22 — Marketplace compliance evidence map

This is a local preflight map, not a promise of JetBrains approval.

| Review area | Repository or package evidence | Gate |
| --- | --- | --- |
| Identity and version | `plugin.xml` id `app.factoryline`; Gradle version `0.8.22` | `marketplacePreflight` |
| Compatibility | platform dependency and declared IDE baseline in the packaged descriptor | `guardianReleaseGate` plus Plugin Verifier |
| Honest functionality | listing says the Atomic adapter is read-only and does not execute, approve, merge, publish, or deploy | publication metadata tests |
| Privacy and credentials | local evidence paths and hashes only; raw credential access is not added | Graph Ops/MCP authority tests |
| Licensing and contact | dual-license notice, public repository, and vendor contact in `plugin.xml` | package inspection |
| Change notes | 0.8.22 user impact and authority boundary in both plugin and repository changelogs | publication metadata tests |
| Signing and upload | protected Marketplace environment; no credential is stored in the artifact | protected publication workflow |

Before submission, the protected workflow must recheck the live update slot,
build with JDK 21, run the native tests and verifier, bind the ZIP to its exact
commit and tag, and return the provider receipt. A queued or uploaded update is
not public approval.

<a id="docs-jetbrains-marketplace-compliance-0-9-0-md"></a>

## docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_0.md

### FactoryLine 0.9.0 — Marketplace compliance evidence map

| Requirement or review risk | 0.9.0 evidence | Status and boundary |
| --- | --- | --- |
| Identity and version | `plugin.xml` id `app.factoryline`; Gradle version `0.9.0`; matching VS Code package version. | Local metadata check required before submission. |
| User-facing description | `plugin.xml`, README, and changelog describe Agent Proof Bridge and no-authority limits. | Locally reviewable; Marketplace listing review remains external. |
| Data and permissions | Handoff bridge rejects raw prompts, source bodies, URLs, credentials, and provider tokens; plugin provides local views. | No external identity/provider verification claimed. |
| Functionality safety | Read-only Graph Ops, MCP, and worklog projection; independent local tests cover stale contracts and invalid evidence. | A successful test suite does not guarantee Marketplace approval. |
| Release process | Build/package, Plugin Verifier, signing, and live binary-slot checks remain protected workflow gates. | JetBrains moderation timing and outcome are external. |

<a id="docs-jetbrains-marketplace-compliance-0-9-3-md"></a>

## docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_3.md

### FactoryLine 0.9.3 — Marketplace compliance evidence map

| Requirement or review risk | 0.9.3 evidence | Status and boundary |
| --- | --- | --- |
| Identity and version | `editors/intellij/build.gradle.kts` declares `0.9.3`; `plugin.xml` keeps id `app.factoryline`; `editors/intellij/CHANGELOG.md` leads with `0.9.3`. | Local metadata is aligned; a Marketplace listing read-back is still required. |
| User-facing value | `plugin.xml` and the IntelliJ README lead with First Proof, six audit lanes, and the senior evidence controls. | Copy is source-reviewable; moderation and listing presentation remain external. |
| Independent evidence boundary | `factoryline.independent_execution` verifies signed candidate/plan/runner bindings, freshness, cleanup, and resource observations while rejecting supervised-only assurance. | The package verifies supplied attestations; it does not host or prove the runner. |
| Defect quality | `factoryline.benchmark_lab` requires immutable source/bug/fix digests and emits case-level precision/recall; missed known defects block the receipt. | The corpus and replay execution are supplied by the reviewer. |
| Safe incremental review | `factoryline.incremental_scheduler` validates DAGs, dependency closure, side effects, assurance drift, and incremental/full shadow equivalence. | Planning is review-only; no gate or provider action runs. |
| Reproducible remediation | `factoryline.senior_assurance` replays the exact source/dependency/policy/input contract, compares original/fix/negative controls, explains safe reuse, and emits an evidence-linked failure briefing. | Replay is bounded process/workspace isolation; it is not a kernel/container sandbox and cannot approve a Marketplace submission. |
| Release controls | `guardianReleaseGate`, Plugin Verifier, signing, and protected Marketplace workflow remain required. | Upload, processing, manual moderation, and approval are JetBrains-only external states. |

This checklist records local evidence and boundaries. It does not promise
Marketplace acceptance or approval.

<a id="docs-jetbrains-marketplace-compliance-0-9-4-md"></a>

## docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_4.md

### FactoryLine 0.9.4 — Marketplace compliance evidence map

| Requirement or review risk | 0.9.4 evidence | Status and boundary |
| --- | --- | --- |
| Identity and version | `editors/intellij/build.gradle.kts` declares `0.9.4`; `plugin.xml` keeps id `app.factoryline`; `editors/intellij/CHANGELOG.md` leads with `0.9.4`. | Local metadata is aligned; a Marketplace listing read-back is still required. |
| User-facing value | `plugin.xml` and the IntelliJ README lead with First Proof, six audit lanes, senior evidence, and optional proof-coupled Junie attribution. | Copy is source-reviewable; moderation and listing presentation remain external. |
| Junie compatibility | The taxonomy and contribution card bind known tools, changed-file rationale, hashes, unknowns, and a visible credit line to a digest. | Junie is optional; FactoryLine does not require, execute, control, or imply endorsement by Junie. |
| Independent evidence boundary | `factoryline.independent_execution` verifies signed candidate/plan/runner bindings, freshness, cleanup, and resource observations while rejecting supervised-only assurance. | The package verifies supplied attestations; it does not host or prove the runner. |
| Defect quality | `factoryline.benchmark_lab` requires immutable source/bug/fix digests and emits case-level precision/recall; missed known defects block the receipt. | The corpus and replay execution are supplied by the reviewer. |
| Safe incremental review | `factoryline.incremental_scheduler` validates DAGs, dependency closure, side effects, assurance drift, and incremental/full shadow equivalence. | Planning is review-only; no gate or provider action runs. |
| Reproducible remediation | `factoryline.senior_assurance` replays the exact source/dependency/policy/input contract, compares original/fix/negative controls, explains safe reuse, and emits an evidence-linked failure briefing. | Replay is bounded process/workspace isolation; it is not a kernel/container sandbox and cannot approve a Marketplace submission. |
| Release controls | `guardianReleaseGate`, Plugin Verifier, signing, and protected Marketplace workflow remain required. | Upload, processing, manual moderation, and approval are JetBrains-only external states. |

This checklist records local evidence and boundaries. It does not promise
Marketplace acceptance or approval.

<a id="docs-jetbrains-marketplace-compliance-0-9-5-md"></a>

## docs/JETBRAINS_MARKETPLACE_COMPLIANCE_0_9_5.md

### FactoryLine 0.9.5 — Marketplace compliance evidence map

| Requirement or review risk | 0.9.5 evidence | Status and boundary |
| --- | --- | --- |
| Identity and version | `editors/intellij/build.gradle.kts` declares `0.9.5`; the stable plugin id remains `app.factoryline`. | Local metadata is aligned; a Marketplace listing read-back remains required. |
| Junie compatibility | `factory junie manifest` describes `.junie/AGENTS.md`, `.junie/mcp/mcp.json`, and the optional `.junie/agents/factoryline-proof.md` subagent with per-file SHA-256 digests. | The pack is project-scoped and opt-in; Junie remains optional and externally enabled. |
| Read-only subagent boundary | The native Junie frontmatter allowlists only `Read`, `Grep`, `Glob`, and `code-factory`, with `permissionMode: plan` and a 12-turn cap. | The subagent cannot edit files, execute shell commands, browse the web, ask for scope changes, or approve work. Feature availability depends on the installed Junie build. |
| Conflict-safe installation | `factory junie install --confirmation "INSTALL Junie FactoryLine Pack"` checks all targets before writing and refuses differing team-owned files. | Installation is explicit and local; it does not enable Junie, contact JetBrains, or mutate provider state. |
| Independent evidence | The taxonomy and contribution card retain exact tool vocabulary, changed-file rationale, local hashes, unknowns, and a visible credit line. | A declaration is not Junie telemetry, proof of private calls, test execution, or approval. |
| Release controls | Gradle `test verifyPlugin` validates the packaged archive against IU-252.28539.54. | Upload, processing, moderation, and Marketplace approval remain external JetBrains states. |

This checklist records local evidence and boundaries. It does not promise
Marketplace acceptance or approval.

<a id="docs-jetbrains-reviewer-summary-0-9-0-md"></a>

## docs/JETBRAINS_REVIEWER_SUMMARY_0_9_0.md

### FactoryLine 0.9.0 — JetBrains reviewer summary

| Review area | User impact | Evidence and boundary |
| --- | --- | --- |
| Agent handoff inspection | Developers can inspect a provider-neutral handoff against the original sealed intent instead of trusting a completion claim. | `factoryline.agent_proof_bridge`; typed DAG, source-precondition, before/after, checkpoint, and Oracle-binding tests. No provider call or agent execution. |
| Intent integrity | A worker cannot supply or weaken a blocking rule through the handoff envelope. | Current Oracle Contract is mandatory; stale binding rejects receipt verification. |
| Review visibility | Unified Graph Ops shows the contract, provider declaration, workflow, run, and evidence nodes. | Read-only Graph Ops projection tests; no approval, repair, merge, publication, or deployment controls added. |
| Worklog aid | A user can create a local review draft from sealed evidence. | `factory worklog draft`; explicit `review_required`, zero external connector/message authority, and stale-contract rejection tests. |
| IDE safety | The plugin exposes local evidence only. | Plugin remains local and free in this build; no credential access, remote agent action, automatic posting, or Marketplace approval claim. |

This document is evidence for reviewer triage, not a request to bypass normal
Marketplace validation or a statement about JetBrains' external review outcome.

<a id="docs-jetbrains-reviewer-summary-0-9-3-md"></a>

## docs/JETBRAINS_REVIEWER_SUMMARY_0_9_3.md

### FactoryLine 0.9.3 — reviewer summary

FactoryLine is a local, review-only proof layer for AI-assisted development.
The 0.9.3 adapter adds seven concrete senior-engineering controls without
granting the IDE, agent, or plugin release authority:

- **Independent execution:** a DSSE-signed observation binds the candidate and
  plan to a runner identity/executable, nonce, cleanup, memory/latency, and
  target/known-bad artifacts. A supervised local observation cannot be labeled
  independent.
- **Real-defect benchmark:** reviewers can supply a bounded buggy/fixed corpus
  and see case-level findings plus per-category precision and recall. A missed
  known defect or failed fix is `BLOCKED`.
- **Dependency-aware proof routing:** a declared DAG produces exact `RUN`,
  `REUSE`, `SKIP`, or `BLOCK` dispositions. Unknown dependency closure,
  side-effecting work, assurance drift, and blocked prerequisites fail closed.
  A shadow command compares incremental and full obligations/findings before a
  skip is reviewed.
- **Independent replay:** `factory senior replay --execute` binds exact source,
  dependency, policy, input, argv, and contract digests to a fresh temporary
  workspace and child invocation with a secret-free environment. The receipt
  explicitly does not claim kernel/container isolation.
- **Executable repair comparison:** `factory senior repair --execute` keeps the
  original failing leg, repaired leg, and negative controls together. A repair
  is not a pass if the original did not fail or a negative control was weakened;
  changed expectations require a named reviewer and reason.
- **Evidence reuse explanation:** `factory senior reuse` compares policy,
  dependencies, toolchain, environment, receipt, and changed-input fingerprints.
  Unknown facts route to `RUN`; side effects route to `BLOCK`.
- **Failure briefing:** `factory senior brief` turns a failed receipt into
  `what broke`, affected scope, reproduction, next fix, uncertainty, and linked
  evidence so a reviewer can act without reconstructing the run from chat.

Every result is bounded JSON with a digest and `authority: none`; all adapters
remain review-only. Replay and repair execute only after explicit `--execute`
and do not access credentials, upload source, publish, deploy, or approve
releases. The human reviewer retains the final decision.

<a id="docs-jetbrains-reviewer-summary-0-9-4-md"></a>

## docs/JETBRAINS_REVIEWER_SUMMARY_0_9_4.md

### FactoryLine 0.9.4 — reviewer summary

FactoryLine is a local, review-only proof layer for AI-assisted development.
The 0.9.4 adapter keeps the senior-engineering controls from 0.9.3 and adds a
proof-coupled handoff for Junie and other coding agents without granting the
IDE or agent release authority:

- **Accountable handoffs:** the contribution card records the known tool,
  exact changed paths, per-file rationale, workspace-local hashes, explicit
  unknowns, and a visible credit line. The taxonomy digest prevents a card
  from silently changing the recognized tool inventory.
- **Junie-native reviewer path:** the project pack exposes a hash-bound,
  copy-only manifest plus an optional `factoryline-proof` Markdown subagent.
  Its allowlist is limited to `Read`, `Grep`, `Glob`, and the `code-factory`
  MCP server, so Junie can delegate evidence review without granting that
  reviewer edit, shell, web, or release authority.
- **Independent proof:** First Proof, Oracle Firewall, six audit lanes, and
  Graph Ops keep the request, forbidden behavior, test, evidence, and next
  human decision together. A green agent message alone is not promoted.
- **Evidence quality:** signed execution attestations, real-defect benchmark
  metrics, dependency-aware incremental routing, and fresh repair comparisons
  remain bounded, content-addressed, and review-only.
- **Optional Junie relationship:** Junie can plan or implement; FactoryLine
  checks the supplied handoff beside Qodana, Copilot, CodeRabbit, Devin, or a
  generic client. Junie is not required, controlled, or endorsed by the
  plugin.

Every result is bounded JSON with a digest and `authority: none`; adapters do
not access credentials, upload source, publish, deploy, merge, or approve
releases. The human reviewer retains the final decision.

<a id="docs-jetbrains-reviewer-summary-0-9-5-md"></a>

## docs/JETBRAINS_REVIEWER_SUMMARY_0_9_5.md

### FactoryLine 0.9.5 — reviewer summary

FactoryLine is a local, review-only proof layer for AI-assisted development.
Version 0.9.5 fine-tunes the JetBrains/Junie handoff without making Junie a
dependency or granting any release authority:

- **Native Junie pack:** a hash-bound, copy-only manifest covers the project
  guidelines, local MCP entry, and optional `factoryline-proof` subagent.
- **Safe delegation:** the subagent is explicitly read-only (`Read`, `Grep`,
  `Glob` plus the `code-factory` MCP server), uses plan mode, and is capped at
  12 turns. It returns findings and unknowns instead of applying changes.
- **Accountable handoffs:** the contribution card still records the declared
  FactoryLine tools, exact changed paths and rationales, local evidence hashes,
  unknowns, and a visible credit line bound to the taxonomy digest.
- **Independent proof:** First Proof, Oracle Firewall, six audit lanes, and
  Graph Ops remain the authority-free review path. A green Junie response alone
  is never promoted to release evidence.

The plugin does not enable, execute, observe, or control Junie. It does not
upload source, access credentials, approve, merge, publish, deploy, or sign.
Human review and JetBrains' own controls remain the release authority.

<a id="docs-jetbrains-forum-0-8-21-md"></a>

## docs/JETBRAINS_FORUM_0_8_21.md

### FactoryLine 0.8.21 — paste-ready JetBrains forum update

Before an iOS build enters another App Review queue, the question is rarely
“does the app compile?” It is whether the selected build has the evidence that
review will actually need: a real restore path, complete iPad journeys,
authentic screenshots, accessible common tasks, accurate privacy/metadata,
reviewer access, and the user’s design intent still reflected in the result.

FactoryLine 0.8.21 adds an **AppForge Mission Control** tab inside JetBrains.
It reads local, hash-verified AppForge receipts and shows which candidate-bound
lanes exist or are missing: mission and user design input, storyboard, App
Review gate, strict quality audit, SaaS journey, and submission dossier. It is
designed to catch preventable rework before a team spends more days waiting for
the next review cycle.

It does not access credentials, upload a build or screenshots, start
TestFlight, submit to Apple, or promise approval. The developer keeps the
decision and the final authority.

The same release also lets Junie or GitHub Copilot work from a sealed local
FactoryLine mission and binds returned changes to Qodana or SonarQube SARIF and
optional E2E evidence. Use your preferred coding agent and analyzer—FactoryLine
independently decides whether their green result deserves trust.

<a id="docs-jetbrains-forum-0-8-22-md"></a>

## docs/JETBRAINS_FORUM_0_8_22.md

### FactoryLine 0.8.22 — paste-ready JetBrains update

An agent told me the work was done. The missing question was: did its workflow
stay inside the task while it got there?

FactoryLine 0.8.22 adds an Atomic Proof Adapter to Unified Graph Ops. It checks
the supplied stage graph, scoped handoffs, checkpoint continuity, exact source
bytes, resume lineage, and the sealed Oracle Contract—then shows where the
story diverged.

This is useful after Junie, Copilot, Claude Code, Codex, or another orchestrated
agent run. FactoryLine does not replace those tools or run their workflow. It
is the independent, local proof layer before a human approves the result.

The update is free and local-first. Try it on a real agent handoff and share
the first drift it catches:
https://plugins.jetbrains.com/plugin/33009-factoryline-ai-proof
