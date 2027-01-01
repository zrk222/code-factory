# FactoryLine for VS Code

**Review one edit in VS Code or a compatible Open VSX client.**
[Try the browser example](https://zrk222.github.io/code-factory/playground/#first-proof) or open a trusted local project.

1. Open a Python test in a trusted local project. Look for **Prove this test can fail…** above the test.
   You can also run **FactoryLine: Prove a Test Can Fail** from the Command Palette and select the test.
2. Choose **Open proof draft**. A new draft starts unapproved. Opening it runs no tests.
   Add the command that should pass and the one that should catch a deliberate break. Review both before running them.
3. Install the CLI separately. With [uv](https://docs.astral.sh/uv/) installed, run `uv tool install --python 3.11 factoryline-code-factory`.
   Check `factory --version` in the editor terminal. Set `factoryline.command` if the editor cannot find it.

**FactoryLine: Scan Current File** checks one saved Python file. If the editor reports a failed
scan or an invalid report, treat the file as unchecked. An empty Problems panel alone cannot confirm a pass.

**Lower API costs with shorter reports.** On one Codex installation, 1,590 briefs
contained **59,939,119 fewer tokens** than full reports. At $2 per million
input tokens, that could save **$119.88** if every brief replaced a full report.
[See the 30-day projection and pricing assumptions](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#api-cost-estimates).
Subscription quotas vary and fixed fees may stay the same.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

Give your coding assistant the short verdict before sharing a full report. In a three-report CLI sample, CF briefs used [35,253 fewer input tokens](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session) (36,124 to 871) and kept every verdict.

[Compare the same two reports in Codex, Claude Code and Antigravity](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#three-editor-checkpoint). The briefs used 3,116 tokens versus 5,247 for the full reports in a local adapter test.

## VS Code 2.1.6

[Preview the full workflow](https://github.com/zrk222/code-factory/blob/main/docs/PREVIEW.md) ·
[Read the Prestige design review (3-page PDF)](https://github.com/zrk222/code-factory/blob/main/docs/assets/prestige-design-review.pdf)

Start at the highlighted line, inspect the evidence, then recheck the
repair. See how the companion tools connect a requirement to a challenged
test, a compiled rule, a design review and mobile build evidence.

**See the code, the finding, and the evidence together.**
Code Factory core 0.56.8 is available on [PyPI](https://pypi.org/project/factoryline-code-factory/0.56.8/).
For offline setup, use the [release files](https://github.com/zrk222/code-factory/releases/tag/v0.56.8)
and configure the native workers you need.

For a broader review, run `factory scan --root .` from the project or choose
**FactoryLine: Run CF + ForgeLine Audits** with ForgeLine installed. Open
findings at their source and inspect what was checked before deciding what to
repair. [Review coverage and benchmark evidence](https://github.com/zrk222/code-factory/blob/main/docs/RECALL_PRECISION.md).
Check for missing evidence even when there are no findings.

In a trusted local workspace, a verified blocked scan or check can open
**Factory Live Activity** beside your code. If the editor misses a finish
notification, it briefly rechecks the existing local result. This never
starts a scan. Closing the pane keeps it closed for that app. Use
**FactoryLine: Open Live Activity** to reopen it.

Use FactoryLine when you want to turn an outcome into a buildable starting
point or review AI and teammate changes with evidence. Open **Graph Ops** for
the local evidence path, use **PRD Grill** with
`factory prd grill PRD.md --root . --mode quick` to clarify requirements, and
inspect **Proof Debt** in Plan-to-Proof Review. Star Code Factory on GitHub if
the workflow helps.

### The complete factory

- **FactoryLine** coordinates local audits, evidence, and review decisions.
- **ForgeLine** builds scoped changes and challenges their checks.
- **SpecLine** defines the intent, requirements, and acceptance criteria those checks must prove.

### Product walkthrough

[View Graph Ops and Factory Studio](https://raw.githubusercontent.com/zrk222/code-factory/main/docs/assets/marketplace/graph-ops-studio-1280x800.png).

## Graph Ops telemetry sample — October 8, 2026

**Fixed:** bounded evaluator output validation across all six runtime lanes; malformed results stay incomplete. Shared imported assertion helpers and inherited test mixins are resolved by bounded static analysis.
**Changed:** audit findings carry candidate-bound repair packets with reproduction, negative-control and separate specialty AI review requirements.
**Added:** Graph Ops agent repair telemetry, evidence requirements, stop conditions and searchable individual test outcomes. Repair packets are consumed by the host agent; this view does not execute or approve repairs.

![Graph Ops current audit and agent repair telemetry](https://raw.githubusercontent.com/zrk222/code-factory/main/docs/assets/marketplace/graph-ops-audit-telemetry-current.png)


### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).

## Native CF and ForgeLine evidence

**FactoryLine Evidence** is available in Explorer for VS Code and Open VSX compatible
editors. Select **Run CF + ForgeLine Audits**, choose a
workspace, then confirm local execution. The panel shows CF change review,
architecture health, security patterns, runtime readiness, and ForgeLine
repository inventory as separate lanes. Open a lane to inspect the report or
copy the combined build summary. The run is cancellable, works from the
workspace extension host in remote environments, and marks existing results
stale after source changes.

The panel makes coverage limits explicit: pattern and guard-path checks need
`.factory/review-audits.json`; the security check is bounded Python static
analysis; runtime readiness does not execute the tests; ForgeLine's repo-wide
mode is inventory, not a feature gate. Results remain `UNBOUND` observations.
Configure `factoryline.command` and `factoryline.forgeCommand` if the CLI
executables have nonstandard paths.

You used an AI agent to change the app. The tests are green. Before you merge,
you need one answer: **could the test actually fail when the behavior is
wrong?**

FactoryLine starts with that question. Run a bounded local command, inspect the
receipt beside the diff, and decide what needs a person—not another confident
agent message. It never uploads your workspace, code, or receipts.

## The proof path, in three moves

1. **Check local setup.** Run `factory --version` to confirm the CLI is available.
   Use `factory first-proof --discover` to see supported tests and tools without running project tests.
2. **Make the handoff inspectable.** If Junie, Copilot, CodeRabbit, Devin,
   Eve, Grok Build, or another agent supplied work, Agent Proof Bridge records
   the local before/after artifacts, sealed scope, checkpoints, and Oracle
   Contract binding in Graph Ops. It does not start agents, inherit their
   authority, or turn their claims into proof.
3. **Keep app-release work visible.** AppForge Mission Control turns a
   confirmed app story into a storyboard, review queue, and evidence dossier.
   It can surface avoidable App Store policy and prior-rejection gaps before
   TestFlight; final submission stays with the human and Apple remains the
   decision-maker.

Your choice remains explicit throughout: inspect the evidence, approve the
next boundary, or stop and repair. A green check is useful only when you can
see what it actually proves.

**Review source evidence before accepting a change.** Run
`factory scan --root .` for a repository assessment, then inspect the supported
findings and coverage in **FactoryLine Evidence** or **Graph Ops**. Use
`factory first-proof` for the built-in example. It intentionally exits 1 when the sample test misses the break. The
extension never calls a starter production-ready by itself.

**Code Factory CLI:** the Python CLI is released separately from this
editor extension. The extension invokes the local CLI; it does not bundle or
install the scanner. Each lane reports its own scope and evidence limits, and
the editor does not claim that runtime readiness executes tests or establishes
independent detection accuracy.

**New First Lap control:** `factory first-lap init` creates plain-language
`MISSION.md`, `END-TO-END.md`, and verifier-only holdout scenarios. Critical
verifiers must pass approved/defective/wrong-candidate calibration and one
human-observed intake-to-handoff lap before supervised autonomy is considered.
Incidents can be promoted into permanent regression gates, and only typed
transient provider failures are retryable. See [First Lap](https://github.com/zrk222/code-factory/blob/main/docs/FIRST_LAP.md).

**New in 0.9.4:** the Oracle Firewall blocks same-ID rewrites of a blocking or
release obligation's meaning, source binding, provenance, criticality, effect,
or gate semantics. AppForge Oracle dossier receipts now retain a matching,
hash-valid evidence path for review.

**Also in 0.9.1:** the Agent Proof Bridge makes an Eve, Junie, Grok Build, or
generic handoff inspectable in Graph Ops. It verifies the typed DAG, sealed
scope, source preconditions, real before/after artifacts, declared checkpoint
continuity, and current Oracle Contract binding. It never starts or resumes an
agent, posts a worklog, or inherits agent authority.

AppForge Mission Control turns a confirmed app story
into a visible review path and checks 30 exact-build Apple policy and prior
rejection classes before submission. Credential references—not raw secrets—can
be handed to a supervised agent for evidence preparation; final TestFlight/App
Review submission stays human-authorized. The workflow is designed to save
avoidable rework/waiting time and minimize rejection risk, not guarantee Apple
approval.

Unified Graph Ops also shows SaaS Reality receipts: whether
OAuth/OIDC identity, tenant authorization, checkout, verified webhook,
entitlement, feature access, and revocation agree. The core works across
standards-compliant providers, keeps unknowns blocked, rejects raw credentials,
and never contacts or mutates the provider.

The Open VSX extension and local proof core remain free. Every capability
shipped before the transition is free through December 14, 2026. Beginning
December 15, Founding Proof Pro may remain $12.95/month or $139.95/year for early
adopters; standard Proof Pro is planned at $9/month or $90/year, AppForge
Builder at $24/month or $240/year, and Team Assurance at $20 per active
contributor/month annually or $24 monthly. Hosted execution is metered separately; downloading
the extension and using local CLI, MCP, Studio, Graph Ops, receipts, and proof
gates remain free. See the [Open VSX service plan](https://github.com/zrk222/code-factory/blob/main/docs/OPEN_VSX_MONETIZATION_2026.md).

## Commands

- **FactoryLine: Run Spec-to-Ship Assembly** runs `factory assemble <feature> --root <workspace>`.
- **FactoryLine: Continue Assembly to Next Boundary** runs the state-aware
  `factory continue [feature] --root <workspace>` workflow.
- **FactoryLine: Verify Feature Receipts** runs `factory verify <feature> --root <workspace>`.
- **FactoryLine: Open Local Meter** reads `factory meter --root <workspace> --json` after workspace confirmation.
- **FactoryLine: Open Latest Receipt** finds JSON under `.factory/` and `receipts/`, then renders a local receipt panel.
- **FactoryLine: Open Local Factory Studio** opens the confirmed loopback target compiler.
- **FactoryLine: Open Product Missions** opens Studio in deterministic PRD-to-mission mode.
- **FactoryLine: Open Unified Graph Ops** opens the bounded, read-only local evidence map.
- **Verifier Plane (terminal workflow)** runs `factory verifier session|verify|progress`
  to bind independent worker/verifier evidence, deterministic checks, and hard
  budgets. It validates supplied receipts; it does not execute or sandbox a runner.
- **PRD Grill (terminal workflow)** runs `factory prd grill PRD.md --root <workspace>`
  to create a capped, source-bound clarification sheet before PRD optimization
  or compilation. It never rewrites the PRD or starts a build.
- Requirement IDs such as `REQ-*`, `FR-*`, and `NFR-*` receive a read-only
  CodeLens that opens matching local proof in `.factory`, `receipts`,
  `coverage`, `tests`, or `specs`.

Each command requires a trusted VS Code workspace. FactoryLine accepts only a
feature name containing letters, digits, hyphens, and underscores; it does not
pass arbitrary shell fragments to your terminal.

For a GitHub pull request, the optional
[`factory github proof-review`](https://github.com/zrk222/code-factory/blob/main/docs/GITHUB_PROOF_REVIEW.md) workflow
can publish the same deterministic proof facts beside CodeRabbit or another AI
reviewer. It does not require their account, import their comments as proof,
auto-approve, merge, or modify source.

For a team-operated agent change, run the CLI’s
[`factory plan verify`](https://github.com/zrk222/code-factory/blob/main/docs/PLAN_TO_PROOF_REVIEW.md) in the trusted
workspace and attach the optional local JSON/Markdown/Mermaid packet to the
review. It makes approved scope alignment and Proof Debt visible; it does not
add an autonomous extension action, execute tests, approve, merge, or modify
source. See the [Teams and Enterprise Operations Manual](https://github.com/zrk222/code-factory/blob/main/docs/ENTERPRISE_TEAMS_OPERATIONS.md)
for role boundaries and rollout.

For UI-scoped work, add the optional [Prestige Design Review](https://github.com/zrk222/code-factory/blob/main/docs/PRESTIGE_DESIGN.md)
to the same local evidence path. It supplies a purpose-led design brief and
review artifacts for hierarchy, responsive behavior, affordances, consistency,
and design tokens. The extension does not apply a design change or treat a
visual score as production readiness.

## Expected outcomes

Code Factory was built first for the creator's own AI-assisted workflow. A
60-day local Codex metadata slice observed 25 related tasks, 133 completed
turns, 2,710 command runs, 785 MCP or app calls, and 555 file-change events.
A separate, transparent counterfactual model estimates 30–110 gross
manual-equivalent hours over the period after a 50% overlap haircut, or 15–55
hours per month. At an illustrative loaded rate of $75–$150/hour, that is
$2,250–$16,500 of modeled gross capacity value.

This is one user's case—not a benchmark, guaranteed ROI, or verified cash
saving. Net savings must subtract tool cost and human oversight. For vibe
coders, the practical target is less context reconstruction and fewer false
"done" states. For engineers, it is reviewable proof beside the diff. For
teams and enterprises, it is repeatable evidence with explicit human authority.

![Code Factory 60-day personal case study](https://raw.githubusercontent.com/zrk222/code-factory/v0.44.4/docs/assets/marketplace/code-factory-60-day-personal-case-study.png)

## Install

Install the Code Factory CLI first:

```powershell
uv tool install --python 3.11 factoryline-code-factory
factory --version
factory scan --root .
```

Build a local VSIX from this directory, then install it in VS Code:

```powershell
npm ci
npm run package
code --install-extension factoryline-vscode-2.1.6.vsix
```

Set `factoryline.command` if the `factory` executable is not on VS Code's PATH.
`FactoryLine: Scan Current File` and the opt-in `factoryline.scanOnSave` setting run
`factory scan --static-only --json` on a temporary copy of one saved Python file in a
trusted workspace and show its findings as diagnostics. The scan sees that file alone,
so cross-file context is not applied; it grants no write or execute authority.

To challenge a test, select **Prove this test can fail…** above its declaration
or choose **FactoryLine: Prove a Test Can Fail** from the Command Palette.
FactoryLine opens a local draft beside your code. Supply and review the two
test commands before running the proof.

Product Missions create only supervised, approval-required local packets and do
not grant execute, merge, deploy, publish, connector, credential, or messaging authority.
Requirement CodeLens navigation reads bounded local text artifacts only; it does
not run FactoryLine or change approval state.

If this free, local-first workflow helps, use the post-success **Star Code Factory** action or visit [the GitHub repository](https://github.com/zrk222/code-factory).
That action is optional, opens only GitHub when selected, and sends no workspace data.

Code Factory 0.20 also includes an optional hosted GitHub PR-assurance adapter,
durable mission graphs, and secret-free BYOK policies. VS Code workspaces use
those controls through the local `factory` CLI or loopback Studio; the
extension never stores provider keys.
It is deployed separately from this local editor extension; see
[Hosted PR assurance](https://github.com/zrk222/code-factory/blob/main/docs/HOSTED_PR_ASSURANCE.md).

## Scope

This is the VS Code adapter. The separate JetBrains Platform adapter and its
compatibility boundary are documented in [docs/INTELLIJ.md](https://github.com/zrk222/code-factory/blob/main/docs/INTELLIJ.md).

### Verifier Plane

`factory verifier` separates a worker's candidate receipt from a distinct
verifier's evidence. It rejects self-verification, drift, path escape, false
passing checks, and declared budget overrun. Graph Ops renders a bound session
as `runtime-unattested` until independently supplied evidence is verified;
this adapter does not claim to execute or enforce a sandbox.

### Contradiction gate

`factory cdte scan` detects architecturally incompatible NFR pairs before any
code is generated, by deterministic lookup over a decision table. No model is
called. Analysis is tiered `measured` / `modeled` / `structural`, and a modeled
analysis whose inputs are absent is withheld rather than estimated. Critical and
high severity conflicts engage the fail-closed boundary and pause the line at
`nfr_conflict`.

### Habituation gate

`factory habituation status` calibrates the human approval signal against each
reviewer's own baseline and escalates: surface, second approver, fail closed.
Blocking is refused until blind-spot re-review outcomes correct the proxy.
Public exports carry distributions only, never per-reviewer rows.

## Updated video preview

[60-second CF/FL audit and repair walkthrough](https://youtu.be/covWDYhUqbM) — October 8, 2026. Silent captions, current Graph Ops captures, bounded scanner improvements and agent repair evidence requirements. The source render is in `videos/code-factory-proof-of-survival/remotion`.

## Smaller models, stronger quality workflows

CF/FL is designed to guide smaller LLMs toward frontier-like coding performance
through deterministic workflows, independent audits and evidence-driven repair.
Sealed task packets keep requirements, scope and acceptance checks explicit.
This is the design objective; model parity and cost savings require a paired
benchmark and are not established by the current attribution metric.
