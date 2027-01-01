# Historical release notes: v0.24.0 through v0.46.7

Historical record. Each section below was a separate file; its original path is the section heading and its text is unchanged apart from heading levels and relative links. Git history keeps the original files.

v0.46.3 and v0.46.4 stay in their own files because release tooling reads them by path.

Contents:

- [docs/RELEASE_NOTES_0.24.0.md](#docs-release-notes-0-24-0-md)
- [docs/RELEASE_NOTES_0.24.1.md](#docs-release-notes-0-24-1-md)
- [docs/RELEASE_NOTES_0.24.2.md](#docs-release-notes-0-24-2-md)
- [docs/RELEASE_NOTES_0.24.3.md](#docs-release-notes-0-24-3-md)
- [docs/RELEASE_NOTES_0.25.0.md](#docs-release-notes-0-25-0-md)
- [docs/RELEASE_NOTES_0.26.0.md](#docs-release-notes-0-26-0-md)
- [docs/RELEASE_NOTES_0.27.0.md](#docs-release-notes-0-27-0-md)
- [docs/RELEASE_NOTES_0.28.0.md](#docs-release-notes-0-28-0-md)
- [docs/RELEASE_NOTES_0.29.0.md](#docs-release-notes-0-29-0-md)
- [docs/RELEASE_NOTES_0.30.0.md](#docs-release-notes-0-30-0-md)
- [docs/RELEASE_NOTES_0.31.0.md](#docs-release-notes-0-31-0-md)
- [docs/RELEASE_NOTES_0.32.0.md](#docs-release-notes-0-32-0-md)
- [docs/RELEASE_NOTES_0.33.0.md](#docs-release-notes-0-33-0-md)
- [docs/RELEASE_NOTES_0.34.0.md](#docs-release-notes-0-34-0-md)
- [docs/RELEASE_NOTES_0.35.0.md](#docs-release-notes-0-35-0-md)
- [docs/RELEASE_NOTES_0.36.0.md](#docs-release-notes-0-36-0-md)
- [docs/RELEASE_NOTES_0.37.0.md](#docs-release-notes-0-37-0-md)
- [docs/RELEASE_NOTES_0.38.0.md](#docs-release-notes-0-38-0-md)
- [docs/RELEASE_NOTES_0.39.0.md](#docs-release-notes-0-39-0-md)
- [docs/RELEASE_NOTES_0.39.1.md](#docs-release-notes-0-39-1-md)
- [docs/RELEASE_NOTES_0.40.0.md](#docs-release-notes-0-40-0-md)
- [docs/RELEASE_NOTES_0.40.1.md](#docs-release-notes-0-40-1-md)
- [docs/RELEASE_NOTES_0.41.0.md](#docs-release-notes-0-41-0-md)
- [docs/RELEASE_NOTES_0.42.0.md](#docs-release-notes-0-42-0-md)
- [docs/RELEASE_NOTES_0.43.0.md](#docs-release-notes-0-43-0-md)
- [docs/RELEASE_NOTES_0.44.0.md](#docs-release-notes-0-44-0-md)
- [docs/RELEASE_NOTES_0.44.1.md](#docs-release-notes-0-44-1-md)
- [docs/RELEASE_NOTES_0.44.2.md](#docs-release-notes-0-44-2-md)
- [docs/RELEASE_NOTES_0.44.3.md](#docs-release-notes-0-44-3-md)
- [docs/RELEASE_NOTES_0.44.4.md](#docs-release-notes-0-44-4-md)
- [docs/RELEASE_NOTES_0.45.0.md](#docs-release-notes-0-45-0-md)
- [docs/RELEASE_NOTES_0.45.1.md](#docs-release-notes-0-45-1-md)
- [docs/RELEASE_NOTES_0.45.2.md](#docs-release-notes-0-45-2-md)
- [docs/RELEASE_NOTES_0.45.3.md](#docs-release-notes-0-45-3-md)
- [docs/RELEASE_NOTES_0.45.4.md](#docs-release-notes-0-45-4-md)
- [docs/RELEASE_NOTES_0.46.0.md](#docs-release-notes-0-46-0-md)
- [docs/RELEASE_NOTES_0.46.1.md](#docs-release-notes-0-46-1-md)
- [docs/RELEASE_NOTES_0.46.2.md](#docs-release-notes-0-46-2-md)
- [docs/RELEASE_NOTES_0.46.5.md](#docs-release-notes-0-46-5-md)
- [docs/RELEASE_NOTES_0.46.6.md](#docs-release-notes-0-46-6-md)
- [docs/RELEASE_NOTES_0.46.7.md](#docs-release-notes-0-46-7-md)

<a id="docs-release-notes-0-24-0-md"></a>

## docs/RELEASE_NOTES_0.24.0.md

### Code Factory 0.24.0

#### Unified Graph Ops

Code Factory 0.24.0 adds a local, read-only Graph Ops overlay and visual
console. It links existing Product Graph, slice, mission, approval, completion,
content-addressed proof, proof-plan, trace, receipt, and artifact facts into
one deterministic result with a canonical hash and one safe next action.

Use `factory graph ops --root . --json`, open `/graph-ops` from Factory Studio,
or use the new **Unified Graph Ops** entry in VS Code and JetBrains IDEs.

For an outcome-first entrypoint, `factory mvp "..." --root .` creates one
contained local web MVP starter at `./my-mvp` with explicit proof commands. The
Studio default is now **Instant MVP**; its **Professional workflow** exposes
the same Graph Ops, mission, proof, policy, and enterprise capabilities without
changing authority boundaries.

`factory graph impact --changed <path>` adds a professional change-impact view:
it follows only explicit proof input edges and returns a stale-only rerun set,
while keeping verified-current and unmatched paths distinct.

The feature is bounded to 500 nodes, 1,000 edges, and 1 MiB per source. It
preserves partial readable results with compact errors. It neither executes
gates nor adds approval, publish, deploy, signing, messaging, credential, or
connector authority.

No time, token, cost, productivity, or conversion savings are claimed for this
release. Existing paired savings receipts remain the only source for such
measurements.

<a id="docs-release-notes-0-24-1-md"></a>

## docs/RELEASE_NOTES_0.24.1.md

### Code Factory 0.24.1

Code Factory 0.24.1 publishes the Marketplace acquisition assets and public
measurement boundary introduced after 0.24.0's Unified Graph Ops release.

- The Marketplace Acquisition Kit supplies accurate listing copy, a two-minute
  activation path, relevant tags, and a strict IDE-native screenshot brief.
- The README and public landing page now show real local Factory Studio and
  Graph Ops captures. They are product-tour assets, not JetBrains IDE media.
- `python scripts/jetbrains_marketplace_measurement.py --json` reports only the
  public download delta from its checked-in baseline; conversion and causal
  uplift remain unknown without Marketplace analytics.
- The new [Code Factory overview](OVERVIEW.md) explains the novice MVP path,
  Graph Ops, proof reuse, and supervised team boundaries in one page.

The PyPI package, GitHub release, and Hugging Face public surface receive this
same release state. JetBrains Marketplace publication remains independently
blocked while its prior update is pending review.

<a id="docs-release-notes-0-24-2-md"></a>

## docs/RELEASE_NOTES_0.24.2.md

### Code Factory 0.24.2

Code Factory 0.24.2 makes the free, local-first workflow easier to discover
without weakening its authority boundaries.

- The VS Code and JetBrains integrations can offer one optional **Star Code
  Factory** action after a successful local command. The repository opens only
  if the user clicks; no source, receipt, telemetry, or browser action is sent
  automatically.
- Generated output maps include optional copyable attribution. Code Factory
  does not post it, edit other files, or send output data.
- The public GitHub, PyPI, editor, Hugging Face, and community-launch surfaces
  now lead with an outcome-first MVP path, exact proof boundary, and Unified
  Graph Ops visibility.
- JetBrains binary verification is repaired by removing a forbidden internal
  API from the opt-in star prompt.

The Python package and GitHub release publish this source state. The Open VSX
workflow can publish the sealed VSIX only when its protected environment has a
publisher token. JetBrains Marketplace publication remains separately blocked
while its preceding metadata update is under Marketplace review.

<a id="docs-release-notes-0-24-3-md"></a>

## docs/RELEASE_NOTES_0.24.3.md

### Code Factory 0.24.3

Code Factory 0.24.3 adds **PRD Grill**, a small, local clarification stage
before PRD optimization, Product Graph compilation, and app scaffolding.

- `factory prd grill PRD.md --root . --mode quick` writes at most three
  dependency-safe current questions; `--mode deep` writes at most five and
  includes experience-state gaps.
- Each answer sheet is source-bound and carries observed evidence, the target
  PRD section, a recommendation, an answer stub, deferred dependencies, and a
  receipt that `factory prd verify` can check.
- PRD Grill does not modify the source, generate an answer, call a model, or
  grant implementation, release, or external-effect authority. `--confirm`
  records only a human shared-understanding marker when no observed gaps remain.
- GitHub, PyPI, Hugging Face, VS Code, JetBrains, and the ready-to-review
  Marketplace listing copy now explain this path. The JetBrains Marketplace
  update remains blocked by the existing pending Marketplace moderation gate;
  Open VSX remains blocked until its protected publisher token is configured.

<a id="docs-release-notes-0-25-0-md"></a>

## docs/RELEASE_NOTES_0.25.0.md

### Code Factory 0.25.0

Code Factory 0.25.0 adds **CDTE**, the contradiction gate: a deterministic check
that runs after the spec is locked and before any build stage.

SpecLine removes ambiguity from a spec. CDTE removes contradiction. They are
different defects. "p95 under 50ms" and "field-level AES-256 on the checkout
path" are each perfectly unambiguous, so a contradictory spec passes every
clarity gate and reaches the build. CDTE stops it there.

#### What shipped

- `factory cdte scan <run-id> <constraints.json>` detects lethal pairs by lookup
  over a decision table and writes an atomic receipt. It exits non-zero when the
  gate engages, so CI fails closed.
- `factory cdte report` produces aggregate-safe public JSON.
- `factory cdte resolve` records an ADR decision or an expiring, approver-named
  override.
- The assembly line pauses at `nfr_conflict` and offers a continuation command.
- Savings receipts now use exact decimal arithmetic for cash fields.

#### Evidence boundary

CDTE reports contradictions between constraints it was given. It does not
measure systems, does not infer unstated requirements, and does not assert that
a conflict is unresolvable in principle.

Incompatibility analysis carries one of three tiers, declared in the registry
and never chosen at runtime: `measured` is bound to a benchmark file by SHA-256;
`modeled` prints the formula and every assumption it rests on; `structural`
carries no numbers at all. There is no fourth tier. An analysis whose inputs the
spec did not supply is withheld rather than estimated — the conflict is still
reported, the quantification is not.

Detection calls no model. Given the same constraints and registry it returns the
same conflicts, which is what allows the result into a receipt.

Public exports carry counts and pair frequencies only. Constraint text describes
an employer's unreleased system and does not leave the machine.

<a id="docs-release-notes-0-26-0-md"></a>

## docs/RELEASE_NOTES_0.26.0.md

### Code Factory 0.26.0

#### The short version

Code Factory checks a lot of things before it lets code through. Until now it
never checked the most important one: whether the person approving the work is
still really looking at it.

People get used to approving machine-written code. The same reviewer, over the
same few months, starts approving more of it and commenting on it less. Nothing
looks wrong — the approvals keep arriving and the receipts keep saying approved.
That is what makes it dangerous.

0.26 measures that.

#### What you can do now

```bash
# after someone reviews a change, record what happened
factory habituation record pr-4482 --reviewer alice@corp.com \
  --author-kind agent --review-seconds 8 --changed-lines 100 --approved

# ask how the review gate is holding up
factory habituation status
```

It compares how long someone spends on machine-written code against how long
**that same person** spends on human-written code. Not against their colleagues.
If you spend 55 seconds per 100 lines on your teammate's work and 8 seconds on
the agent's, that gap is the thing worth knowing.

Depending on the gap it will do one of three things: show you the comparison,
ask for a second reviewer, or stop the merge.

#### Three promises it keeps

**It won't guess.** Fewer than five reviews on either side and it reports
nothing at all, because a number from three reviews isn't a measurement.

**It won't blame anyone.** There's no per-person leaderboard, and none is
exported. Getting used to something is a normal human response to repetition,
not a character flaw, and a tool that treats it as one deserves to be uninstalled.

**It won't stop your merge on a hunch.** Time spent reading is a rough stand-in
for attention — a quick expert looks exactly like a bored reviewer from the
outside. So before it's allowed to block anything, you have to spot-check some
approvals for real:

```bash
factory habituation sample --rate 10     # picks a few to look at again
factory habituation resample pr-4482 --reviewer bob@corp.com
```

Until those spot-checks exist, asking it to block gets you a refusal and an
explanation. That's deliberate.

#### Also in this release

`factory update-check` tells you when a newer version is out. It only tells you.
It doesn't download anything, doesn't install anything, and doesn't send us
anything about you — it reads one public page and prints a line. Given this
product's whole argument is that nothing important should happen without your
say-so, software that quietly rewrites itself would be a strange thing for us to
ship.

#### Where the numbers come from

Review time, comment counts, and approval rates are real measurements taken from
what you record.

Whether low scrutiny actually *causes* bugs to slip through is a much weaker
claim, so it's switched off by default, needs at least twenty spot-checks before
it will say anything, and always ships with the reasons you shouldn't lean on it
too hard. It will never tell you a specific person would have caught a specific
bug. Nobody can know that.

Reviewer names are stored as scrambled digests. The shareable report contains
counts and nothing else.

<a id="docs-release-notes-0-27-0-md"></a>

## docs/RELEASE_NOTES_0.27.0.md

### Code Factory 0.27.0

#### Independent verification, made inspectable

0.27.0 adds the local **Verifier Plane**. It creates and validates
hash-bound evidence contracts for a mission candidate:

- a mission and candidate-tree digest;
- an immutable verifier bundle outside the candidate tree;
- declared independent worker and verifier identities;
- exact worker, toolchain, and evidence digests;
- deterministic check results; and
- hard ceilings for attempts, wall time, tokens, and cost.

The verifier rejects self-verification, stale inputs, verifier-bundle drift,
candidate-path escape, evidence drift, budget excess, and a passing result with
a failed declared check. `factory verifier progress` detects an exact repeated
failure without measured improvement and sends the decision to the named owner.

Graph Ops now displays verifier sessions as a separate read-only lane. A
session begins `runtime-unattested`: Code Factory will not pretend that a local
receipt proves a container, Kubernetes namespace, host, egress policy, or
credential boundary was actually enforced.

#### Commands

```powershell
factory verifier session .factory\missions\<mission>\mission.json .\candidate `
  --bundle .\verification\checks.json --owner engineering-owner --root .
factory verifier verify .factory\verifier-sessions\<session>.session.json `
  .\worker-result.json .\verifier-result.json --root . --json
factory verifier progress .\attempts.json --json
```

#### Boundary

This version supplies and validates the contract; it does not execute a worker,
call an LLM, inject a secret, run a container, or authorize release actions. An
external supervised runner must enforce runtime isolation and attach its own
attestation as evidence. LLM rubrics may be recorded as supplementary evidence
but cannot override a compiler, schema, policy, or test gate.

#### Channels

- GitHub release: source, Python artifacts, VSIX, and JetBrains ZIP attach only
  after the release workflow validates them.
- PyPI: uses Trusted Publishing from the verified GitHub release workflow.
- Hugging Face: publishes the updated static surface from `main` after its
  workflow validates Space metadata.
- Open VSX and JetBrains Marketplace: remain separately protected by scoped
  publisher tokens and their respective review/pending-update gates.

<a id="docs-release-notes-0-28-0-md"></a>

## docs/RELEASE_NOTES_0.28.0.md

### Code Factory 0.28.0

Code Factory 0.28.0 extends the proof-first workflow into three supervised
developer controls:

- **Proof Review** turns the current diff into an attention-first local review
  with JSON, Markdown, and Mermaid handoff artifacts.
- **Verified Repair Sandbox** seals one native Change List and checks candidate
  patch scope and measured bytes before a developer hands the packet to an
  independent verifier.
- **Workspace Load Advisor** reports bounded project-shape and remote/WSL
  preflight facts before a developer considers a workspace change.

The controls are intentionally conservative. They do not edit code, call an AI
runner, run tests, commit, publish, access credentials, upload source, or claim
runtime sandboxing, IDE performance improvement, or production readiness. The
existing Verifier Plane remains the independent-evidence contract.

#### Install

```powershell
pip install factoryline-code-factory==0.28.0
```

The release also includes the VS Code VSIX and FactoryLine JetBrains plugin
ZIP. Marketplace moderation and publisher-token lanes are reported separately
from the immutable GitHub release.

<a id="docs-release-notes-0-29-0-md"></a>

## docs/RELEASE_NOTES_0.29.0.md

### Code Factory 0.29.0

#### GitHub Proof Review

This release adds `factory github proof-review`: a deterministic, local adapter
that recompiles the current Diff-to-Proof Review and binds it to an exact GitHub
pull-request head SHA. Its optional workflow creates one neutral advisory
**FactoryLine / Proof Review** Check and one stable walkthrough comment.

The walkthrough carries the exact changed paths, deterministic cohorts, source
review SHA-256, findings, unproven claims, existing Mermaid map, and one
fact-derived next action. Altered review facts are rejected before an artifact
is written.

```powershell
pip install factoryline-code-factory==0.29.0
factory github proof-review `
  --root . `
  --base origin/main `
  --head-sha abcdefabcdefabcdefabcdefabcdefabcdefabcd `
  --changed factoryline/change_review.py `
  --json
```

#### Works with CodeRabbit and other AI reviewers

Code Factory does not try to clone or consume CodeRabbit. CodeRabbit can keep
providing AI review findings and suggestions. FactoryLine contributes a
separate deterministic proof surface: declared gaps, coverage, stale evidence,
and the next review action. Both can appear on one pull request without a
CodeRabbit account, API key, credential, or comment becoming FactoryLine proof.

The Check is deliberately `neutral`. FactoryLine does not approve, merge,
close, label, assign, modify source, run a repair, execute a test, publish,
deploy, sign, or claim production readiness.

#### Editor and public surfaces

The bundled VS Code and JetBrains adapters now explain the complementary
review-stack workflow. Their local proof controls remain unchanged; the GitHub
delivery adapter is configured per repository. The JetBrains Marketplace update
remains subject to the existing vendor review gate.

Read [GitHub Proof Review](GITHUB_PROOF_REVIEW.md) for setup and the exact
authority boundary.

<a id="docs-release-notes-0-30-0-md"></a>

## docs/RELEASE_NOTES_0.30.0.md

### Code Factory 0.30.0

#### Plan-to-Proof Review

Code Factory 0.30.0 adds `factory plan verify`: a deterministic review of a
strict, human-approved agent plan against the exact changed paths, declared test
paths, review tiers, and current Diff-to-Proof facts.

It writes a content-addressed **Proof Debt** artifact for:

- changed paths that were not approved in the plan;
- declared test paths that have not changed;
- deep work that needs a named reviewer; and
- source claims that do not have evidence.

The command produces review obligations only. It does not execute tests, read
agent transcripts, call a model or provider, edit source, change branch
protection, approve, merge, publish, deploy, sign, or claim production
readiness.

```powershell
pip install factoryline-code-factory==0.30.0

factory plan verify `
  .factory/agent-plan.json `
  --root . `
  --base origin/main `
  --out artifacts/plan-proof-review.json `
  --proof-debt-out artifacts/proof-debt.json
```

The plan envelope is strict. It rejects unknown fields, duplicate IDs and
paths, absolute or escaping paths, and a deep review tier without a named
review owner. A matching plan does not mean a passing test, a secure runtime,
or a merge approval.

#### GitHub and CodeRabbit interoperability

The optional same-repository GitHub workflow now selects Plan-to-Proof Review
when `.factory/agent-plan.json` exists. It writes one commit-bound,
**neutral** advisory Check and one stable walkthrough comment. If no plan is
present, it retains the existing Diff-to-Proof Review behavior.

Use it with CodeRabbit or another AI reviewer: those tools can contribute
suggestions, while FactoryLine reports deterministic scope and evidence gaps.
Neither a vendor account, provider credential, model comment, nor the neutral
Check becomes FactoryLine proof. The workflow ignores fork pull requests and
does not use `pull_request_target`.

#### Enterprise and design-review lanes

The new [Teams and Enterprise Operations Manual](ENTERPRISE_TEAMS_OPERATIONS.md)
organizes a supervised operating model for solo builders, professional teams,
and enterprise review: **proposal → Proof Debt → independent evidence → human
decision**. It keeps authority for merges, publishing, credentials, and
external messages with people and their existing controls.

[Prestige Design Review](PRESTIGE_DESIGN.md) is an optional UI-review lane. It
adds a purpose-led design brief and visible artifacts for hierarchy, responsive
behavior, affordances, consistency, and declared design tokens. Its findings
inform human review. It is not a conversion guarantee, accessibility
certification, or production-readiness claim.

#### Editors and public surfaces

The VS Code and JetBrains artifacts are updated to **0.8.6** with the same
Plan-to-Proof, Proof Debt, enterprise, and design-review explanation. They stay
local-first and confirmation-bound. Marketplace publication remains a separate
target-specific gate; a GitHub artifact is not a claim of Marketplace approval.

Read the [release channel guide](RELEASE_CHANNELS.md) for exact target evidence
and the [Plan-to-Proof guide](PLAN_TO_PROOF_REVIEW.md) for the input contract.

<a id="docs-release-notes-0-31-0-md"></a>

## docs/RELEASE_NOTES_0.31.0.md

### Code Factory 0.31.0

#### Prove an E2E check can reject the failure it names

`factory e2e verify` is a local, vendor-independent proof-by-sabotage gate for
one approved E2E command pair. Its manifest declares a positive command that
must exit `0`, a negative mutation command that must exit non-zero, explicit
argument vectors, a bounded timeout, and required artifacts.

```powershell
factory e2e verify `
  --root . `
  --manifest proofs/login-e2e.json `
  --out-dir .factory/e2e/login-e2e `
  --json
```

If the negative command exits `0`, the receipt reports `HOLLOW_E2E_TEST` and
the command exits non-zero. A passing result proves only the declared local
command pair and declared artifacts. It does not provision a browser grid,
enforce host network isolation, repair source, approve a merge, publish,
deploy, or claim production readiness.

#### Prepare a bounded Team Pilot without pretending a service exists

`factory team-pilot readiness` compiles a hash-bound packet for an owner to
review after selecting one to three potential design partners. It requires five
local, non-secret decisions: partner selection, deployment/security boundary,
data retention, support/incident ownership, and commercial-terms review.

```powershell
factory team-pilot readiness `
  --root . `
  --manifest .\team-pilot.json `
  --out-dir .\.factory\team-pilot `
  --json
```

Its only success marker is `TEAM_PILOT_READY_FOR_OWNER_REVIEW`. The accepted
governance is `human_controlled`; the accepted delivery mode is
`customer_managed_reference`. The command cannot accept a customer, issue
terms, collect payment, provision access, or activate a managed Team Proof Hub.

The Free Core remains available. Team Proof Hub, Enterprise Assurance, and a
Managed Proof Runner are staged concepts, not purchasable offers. Read
[Commercial packaging](COMMERCIAL_PACKAGING.md) and the [Team Pilot
guide](TEAM_PILOT_LAUNCH.md) for the operating boundary.

#### Release evidence

This release keeps the per-channel publication boundary explicit. GitHub and
PyPI release artifacts are created only by `publish.yml` after Python, VS Code,
and JetBrains candidate validation. The Hugging Face Space is uploaded through
its separate metadata-preflight workflow. Visual Studio Marketplace, Open VSX,
and JetBrains Marketplace publication each require their own credential and/or
moderation gate; a GitHub release asset is not a claim that a moderated listing
is live.

```powershell
pip install factoryline-code-factory==0.31.0
```

<a id="docs-release-notes-0-32-0-md"></a>

## docs/RELEASE_NOTES_0.32.0.md

### Code Factory 0.32.0

#### ProofSearch: verified counterfactual repair

Code Factory can now explain where two graph runs diverged and determine which
of several supplied repairs is the smallest candidate that actually carries
complete evidence.

- `factory proofsearch plan` seals the first semantic divergence, approved
  changed paths, and exact Graph Impact proof slice.
- `factory proofsearch evaluate` verifies 2 through 12 patch and proof hashes,
  required gate outcomes, mutation killed/total results, scope, test weakening,
  error suppression, risk, changed lines, runtime, and available token/cost
  observations.
- `factory proofsearch verify` detects evaluation or evidence tampering.
- Failed proof, surviving mutants, and unsafe scope always lose before an
  efficiency metric is considered.
- The result explains every rejection and Pareto-dominated candidate.

#### Graph Ops becomes the repair control plane

The new Counterfactual Arena shows all repair candidates, the exact winner
rationale, proof runtime, mutation results, risk, changed scope, measured or
unavailable savings, and the sealed evaluation hash. Reviewers can copy the
verification command, export the decision, and validate guardrails in one UI.

Apply, test mutation, checkpoint mutation, approval, merge, publication,
deployment, signing, messaging, credentials, and connectors remain locked.

The Graph Ops surface was refined with the Prestige design skill. The current
receipt is 92/100 PASS, with zero P1/P2 critique findings and 3/3 design
challenge mutants killed. The maintainer's observation is that Prestige
materially improved hierarchy, clarity, and polish; that observation is not a
measured conversion claim.

#### Also included

This release includes Graph Forensics: sealed semantic lineage, first-divergence
and causal-cone analysis, stale-read/write, parallel-write, and duplicate-effect
findings, plus a non-executing recovery preview.

#### Install

```powershell
pip install factoryline-code-factory==0.32.0
factory graph ops --root . --json
```

Savings are reported only from exact paired observations. No percentage or
productivity claim is inferred from candidate counts, commands, or proof reuse.

<a id="docs-release-notes-0-33-0-md"></a>

## docs/RELEASE_NOTES_0.33.0.md

### Code Factory 0.33.0

#### Evidence Frontier: choose the next fact to collect

Evidence Frontier is a deterministic, local Graph Ops planning layer. It does
not execute an experiment or repair a workspace. Instead, it answers one
bounded question:

> Which supplied experiment distinguishes the greatest number of viable repair pairs?

- `factory proofsearch frontier plan` binds a verified current ProofSearch
  evaluation and 1 through 64 supplied experiment hypotheses.
- Each hypothesis declares `pass`, `fail`, or `unknown` predictions for every
  eligible repair candidate. Those predictions are unverified until an
  independent, separately approved runner produces external evidence.
- The selector counts only pairs with different non-unknown predictions. Ties
  use a bound historical elapsed-time observation, then the experiment ID.
- `factory proofsearch frontier verify` detects alteration of the frontier or
  its bound ProofSearch evaluation.
- A zero-separation input returns `EVIDENCE_FRONTIER_NO_DISCRIMINATING_EXPERIMENT`
  rather than inventing another test.

#### Graph Ops control surface

The Unified Graph Ops UI now presents an Evidence Frontier panel, ranked typed
nodes, a decision hash, and copy/export/validate controls. The **Run next
experiment** control is intentionally disabled.

Evidence Frontier cannot execute commands, mutate a workspace or checkpoint,
approve, merge, publish, deploy, sign, send messages, access credentials, or
grant connectors. It makes the next proof question inspectable; it does not
make an autonomous delivery decision.

#### Release media and public surfaces

The release includes a current 1280 × 800 captured Graph Ops Evidence Frontier
surface in the repository visual policy, Product Hunt gallery kit, Hugging Face
preview, and release bundle.

#### Install

```powershell
pip install factoryline-code-factory==0.33.0
factory proofsearch frontier --help
factory graph ops --root . --json
```

Time, token, cost, and productivity results remain unavailable unless Code
Factory is given exact paired observations. A sealed receipt proves only the
declared checks and supplied environment.

<a id="docs-release-notes-0-34-0-md"></a>

## docs/RELEASE_NOTES_0.34.0.md

### Code Factory 0.34.0

#### Merge Evidence Dossier

`factory github assurance-dossier` joins a commit-bound local Proof Review with
schema-validated, **supplied** GitHub policy snapshots. It produces a
hash-bound JSON, Markdown, and Mermaid dossier showing deterministic ruleset
drift, named expiring exceptions, and one next human action.

- A missing baseline is visibly `review_required`, never assumed aligned.
- Weakening an active ruleset, removing signed-commit protection, enabling
  force pushes, removing required checks/workflows, or adding a bypass actor
  is a high-severity finding.
- `--require-aligned` returns exit code 3 after writing the evidence when a
  baseline or high-drift review still needs human action.
- The feature has no network, source-write, test-execution, policy-write,
  approval, merge, signing, publication, deployment, or credential authority.

#### Graph Ops Proof Observatory

The Graph Ops Studio surface now includes a responsive proof-path visual, an
evidence-coverage donut, and deterministic policy-drift/blocked-gate bars.
These are direct bounded-graph facts, not an AI score or a productivity claim.
The existing action controls and authority locks remain explicit.

#### Commercial boundary

The new local dossier is free. At the time of this release, the future GitHub
Assurance Seat was described as free through December 1, 2026. **That schedule
is superseded:** the current future plan starts January 1, 2027 at $5.95 USD per
named seat per month or $60 USD per named seat per year. Checkout, entitlement,
and enforcement are not live. The separate JetBrains Freemium plan remains
subject to its own approval and activation gates.

#### Install

```powershell
pip install factoryline-code-factory==0.34.0
factory github assurance-dossier --help
factory graph ops --root . --json
```

Time, token, cost, and productivity results remain unavailable unless exact
paired observations are supplied. A receipt proves only declared checks and
the supplied environment.

<a id="docs-release-notes-0-35-0-md"></a>

## docs/RELEASE_NOTES_0.35.0.md

### Code Factory 0.35.0

#### Factory Continuity and Graph Ops Decision Replay

Factory Continuity records the minimum governance metadata needed to decide
whether a prior verified result is safe to reconsider: an opaque reference,
exact repository scope, purpose/version, evidence hashes, expiry, and
independent promotion state. It deliberately rejects private content,
embeddings, vectors, prompts, and transcripts.

- `factory continuity init|record|recall|promote|prove|status` provides a
  local-only, SQLite-backed workflow with idempotent writes and a hash-chained
  audit trail.
- Recall fails closed across tenant, purpose, scope, expiry, and promotion
  boundaries. Expired matching records are visibly withheld rather than reused.
- Graph Ops renders a read-only Decision Replay lane using redacted hashes. It
  cannot write continuity data, execute repairs, merge, publish, or deploy.

#### Evidence boundary

This release is a governed local reference ledger, not a hosted memory
service. It does not provide hosted authentication, RLS, encryption/KMS,
external audit anchoring, deletion guarantees, model inference, or autonomous
execution. It makes no time, token, cost, productivity, or production-readiness
claim without separately supplied evidence.

#### Install

```powershell
pip install factoryline-code-factory==0.35.0
factory continuity --help
factory graph ops --root . --json
```

<a id="docs-release-notes-0-36-0-md"></a>

## docs/RELEASE_NOTES_0.36.0.md

### Code Factory 0.36.0

#### Graph Portfolio and Run Admission

Code Factory 0.36.0 adds a governed way to turn the evidence already present
in Graph Ops into a reviewable delivery proposal without creating an autonomous
runner.

- `factory graph portfolio --root . --json` returns a deterministic structural
  critical path, slack, lexical workset, proposal-only safe parallel waves,
  shared-proof candidates, and blocker chains. A blocker propagates visibly to
  downstream work. Duration is reported only for a complete supplied set of
  positive observations; time, token, cost, and productivity savings remain
  unavailable here.
- `factory admission prepare` seals a local Run Admission Packet to the current
  workspace fingerprint, base Graph Ops digest, verified Loop Passport,
  declared actions and paths, bounded budget, required named approvals, and a
  validity deadline of at most 3,600 seconds.
- `factory admission verify` reports ready, stale, or blocked immediately
  before an external harness consumes a packet. A changed workspace or graph
  yields `ADMISSION_STALE`; invalid, tampered, expired, or unauthorized inputs
  yield `ADMISSION_PACKET_BLOCKED`.
- Graph Ops adds a responsive **Portfolio Flight Plan** that exposes these
  facts, packet posture, and visibly disabled external-harness controls.

#### Authority boundary

This release does not execute work, run a selected harness, apply a repair,
authorize an external runner, reuse a proof, merge, publish, deploy, sign,
send a message, access credentials, grant a connector, or infer outcome or
productivity claims. The selected harness still owns its actual identity,
sandbox, network, credential, and tool policies.

#### Install

```powershell
pip install factoryline-code-factory==0.36.0
factory graph portfolio --root . --json
```

See [Graph Portfolio and Run Admission](GRAPH_PORTFOLIO_ADMISSION.md) for the
complete local workflow and contract.

<a id="docs-release-notes-0-37-0-md"></a>

## docs/RELEASE_NOTES_0.37.0.md

### Code Factory 0.37.0

#### Counterexamples, Guardrails, and Temporal Resilience

Code Factory 0.37.0 turns three common sources of AI-assisted delivery risk
into small, deterministic, reviewable evidence layers that appear together in
Unified Graph Ops.

- `factory counterexample plan|verify` compiles negative proof obligations from
  declared requirements. The verifier rejects tampered, stale, or hollow plans
  instead of treating a passing happy path as sufficient evidence.
- `factory guardrail evaluate|verify` reads only independently promoted,
  exact-scope, exact-purpose continuity metadata. It redacts remembered content
  and never creates, updates, migrates, or initializes the continuity store.
- `factory resilience plan|verify` derives bounded stale-read, parallel-write,
  duplicate-effect, retry-replay, and checkpoint-replay schedules from sealed
  Graph Ops lineage.
- Unified Graph Ops projects the evidence state and its next action in one
  local surface. Counterexample plans, guardrail evaluations, and resilience
  plans are all read-only: no source write, repair, execution, approval, merge,
  publication, deployment, credential, connector, or external-message
  authority is added.

#### Install

```powershell
pip install factoryline-code-factory==0.37.0
factory graph ops --root . --json
```

See [Counterexamples, Guardrails, and Temporal Resilience](COUNTEREXAMPLE_GUARDRAIL_RESILIENCE.md)
for the complete contract and CLI examples.

<a id="docs-release-notes-0-38-0-md"></a>

## docs/RELEASE_NOTES_0.38.0.md

### Code Factory 0.38.0

#### Live proof context, without hidden authority

Code Factory 0.38.0 makes the local evidence loop easier to follow while a
Factory Assembly is in progress.

- Factory Studio and Unified Graph Ops now expose refreshable local activity:
  current stage, elapsed local time, completed/failed/skipped stages, and a
  cooperative stop request for the one active local Assembly. Finished meter
  rows remain the source of historical measurement; no missing token, cost, or
  productivity value is turned into zero.
- `factory memory brief` and the read-only `factory.developer_memory` MCP tool
  turn the exact current diff into a capped, explanatory next-proof brief. Each
  action states what changed, why it matters, what to do next, and the evidence
  it is bound to.
- Studio and Graph Ops add refresh controls and a local five-second
  auto-refresh. They show only redacted Continuity facts and observed local Git
  contributor context. Git authorship is never represented as verified seats,
  approvers, ownership, billing, or productivity.
- The JetBrains and VS Code adapters reuse the local Studio/Graph Ops surfaces
  so developers can reach the refreshed evidence view from the IDE without a
  source upload or provider connection.

#### Install

```powershell
pip install factoryline-code-factory==0.38.0
factory studio --root .
factory memory brief --root . --json
```

#### Boundary

This release adds no autonomous proof execution, repair, approval, merge,
publication, deployment, signing, credential, connector, or external-message
authority. Time, token, cost, and productivity savings remain unavailable until
an exact paired measurement supports them.

<a id="docs-release-notes-0-39-0-md"></a>

## docs/RELEASE_NOTES_0.39.0.md

### Code Factory 0.39.0

#### LangGraph resume evidence, without runtime authority

Code Factory 0.39 adds the **LangGraph Assurance Bridge**: a free, local-first
way to compare a normal graph path with a separately recorded resume path
before a reviewer accepts the result.

- A team-owned test harness records only SHA-256 state, decision, and
  side-effect identifiers, then seals each transition lineage.
- `factory langgraph replay-verify` reports deterministic resume parity only
  when supplied sealed lineages match and neither reveals a duplicate completed
  effect, stale read/write, or unsafe parallel write.
- A mismatch produces a shareable `LANGGRAPH_INCIDENT_CAPSULE` with receipt
  hashes, the first divergent node, state-key identifiers, a Mermaid map, and
  a review-only causal recovery cone. It never stores raw state values, prompt
  text, or source secrets.
- The same read-only comparison is available to an MCP-capable coding
  assistant through `factory.langgraph_assurance`, and an opt-in GitHub Action
  writes a pull-request job-summary Proof Card from already-recorded receipts.

#### Use it with a LangGraph agent flow

Run the graph in **your own** test harness once for the intended reference path
and once through a forced resume or interrupted path. Seal both receipts, then:

```powershell
factory langgraph replay-verify `
  --root . `
  --reference .factory/langgraph/reference.json `
  --resumed .factory/langgraph/resumed.json `
  --out .factory/langgraph/assurance.json `
  --json
```

Use the result as a review gate alongside your existing LangGraph tests and
checkpoint configuration. A `VERIFIED` result covers only the supplied sealed
transitions; a divergence exits non-zero after writing its incident capsule.

#### Install

```powershell
pip install factoryline-code-factory==0.39.0
factory langgraph replay-verify --help
```

Read the complete [LangGraph Assurance guide](LANGGRAPH_ASSURANCE.md) for the
small recorder adapter, MCP call, and GitHub Action example.

#### Boundary

This release does not import or invoke LangGraph, mutate a checkpoint, replay a
side effect, repair source, approve a pull request, merge, deploy, publish,
sign, access credentials, or send a message. It does not establish production
resilience or calculate time, token, cost, quality, or productivity savings.

<a id="docs-release-notes-0-39-1-md"></a>

## docs/RELEASE_NOTES_0.39.1.md

### Code Factory 0.39.1

#### Official MCP Registry distribution

Code Factory 0.39.1 makes the existing local, read-only MCP adapter
discoverable as `io.github.zrk222/code-factory` in the Official MCP Registry.
The entry launches the verified public package with:

```text
uvx --from factoryline-code-factory==0.39.1 factory mcp serve
```

It exposes the same bounded facts already available through the CLI: Graph Ops,
path-scoped proof impact, receipts, verifier and CDTE status, redacted
Developer Memory facts, and hash-only LangGraph assurance. It contains no
environment variables or remote endpoint.

The release pipeline validates the descriptor, waits for the matching PyPI
package and ownership marker, then publishes it with GitHub OIDC. It does not
store an MCP Registry token.

#### Boundary

This release does not add a hosted service, automatic client configuration,
source upload, file writes, worker execution, repair execution, approval,
merge, deployment, publication, signing, credential access, connector calls, or
external messaging. Registry publication makes install metadata discoverable;
it does not prove that a specific client installed, approved, or used the
server.

<a id="docs-release-notes-0-40-0-md"></a>

## docs/RELEASE_NOTES_0.40.0.md

### Code Factory 0.40.0

#### Intent before implementation

Code Factory now adds **Intake Grill**, a native pre-mission decision gate. It
turns the exact PRD bytes into a small decision tree, then requires a named
human to bind the delivery framework, exact intent, observable acceptance
evidence, and external-effects posture. A Product Graph can bind that
confirmation, and `factory mission create --require-intake` fails closed when
the binding is absent, stale, or from different PRD bytes.

The framework shortlist is deterministic keyword evidence, not an AI-selected
architecture. Intake Grill does not create a mission, write source, run a
worker, select a framework, or authorize implementation.

#### Evidence-gated repair retries

The **Proof-Delta Loop** now prevents a Mission Graph retry from repeating the
same failed attempt. A retry must bind the latest failed criterion, a changed
candidate diff, and at least one fresh hash-checked evidence reference. A
no-gain packet halts rather than consuming another retry. Graph Ops projects
the admission facts in a read-only lane, and MCP exposes a read-only status
tool for clients that need to inspect it.

#### Earned autonomy, not a permission toggle

**Earned Autonomy** adds a local, expiry-bound Agent License derived only from
admitted, independently verified governed events. Current policy values are
explicit: three clean current events can reach supervised; autonomous requires
20 clean events, 15 independent verifications, and a stable common workspace
scope. A hollow test, hollow validator, or scope escape immediately demotes the
affected declared agent to human controlled. A license caps a Loop Passport at
admission; it does not authenticate the agent, start a model, or grant merge,
repair, release, deployment, signing, or credential authority.

`factory combine` complements that record with a deterministic, offline-
verifiable scoreboard for already-completed governed events on one human-written,
sealed task. It ranks passing result and declared failure classes—not elapsed
time, token usage, cost, unmeasured quality, or vendor capability. Graph Ops and
local MCP show these supervision facts without gaining mutation authority.

#### Proof of survival

The new **Gauntlet** turns explicitly human-written promise sabotages into a
supervised local batch. `factory gauntlet plan` hash-binds a promise source, its
Reality Check manifests, and its existing positive/negative E2E argv pairs
without executing them. A named reviewer must create an expiry-bound, one-run
admission before `factory gauntlet run` can execute that exact current batch.

The resulting **Survival Card** exposes each declared case as survived, hollow,
or blocked and lists unproven promises. The card has deterministic JSON,
Markdown, and SVG views and can be integrity-verified offline. Optional DSSE
sealing binds a caller-supplied key and trust root to the exact card hash.
Graph Ops and `factory.gauntlet_status` MCP access project only read-only local
facts.

Where teams need extra context precision, a Gauntlet source can bind only
already verified, unexpired, exact-scope Continuity metadata. The proposal and
card contain hashes and evidence digests—not memory bodies, prompts, or private
summaries—and go stale if the selected context is no longer eligible.

Gauntlet never writes source, invents an argv command from prose, automatically
repairs code, approves, merges, publishes, deploys, messages, accesses
credentials, or calls a connector. A Survival Card is not a security,
coverage, performance, cost, token-savings, quality, release, or
production-readiness certificate.

#### Local MCP and visual surface

The existing local stdio MCP server now exposes `factory.intake_status`,
`factory.proof_delta_status`, and `factory.gauntlet_status`. The tools are
read-only and cannot write source,
choose a framework, create a mission, run a worker, apply a repair, approve,
merge, publish, deploy, sign, message, access credentials, or call a connector.

Graph Ops projects source-bound intake confirmations and proof-delta receipts
beside the existing Product Graph and Mission Graph facts. These are visual
inspection aids only; execution authority remains outside Graph Ops.

**Graph Forensics** adds a read-only semantic debugger for two hash-sealed graph
lineages. It identifies a first divergence and its causal cone, plus deterministic
stale-read, stale-write, parallel-write-conflict, and duplicate-side-effect
findings. Its recovery preview does not fork a checkpoint or execute a graph;
a human and the target runtime retain that authority.

#### Boundary

Version 0.40.0 does not establish framework correctness, product-market fit,
runtime success, a passing acceptance check, time savings, token savings, cost
savings, productivity improvement, or production readiness. It proves only the
declared local byte bindings and the deterministic retry-admission condition.

<a id="docs-release-notes-0-40-1-md"></a>

## docs/RELEASE_NOTES_0.40.1.md

### Code Factory 0.40.1

#### IDE health without automatic tuning

This release adds **IDE Health Flight Recorder** to the FactoryLine JetBrains
plugin. A developer can explicitly record a short local window of aggregate
heap, process CPU when the runtime exposes it, indexing state, and EDT dispatch
delay. The view retains at most 20 samples in plugin memory and clearly leaves
a missing CPU signal unavailable.

It is an observation surface, not a tuning agent: it does not touch heap
settings, caches, indexes, plugins, inspections, files, credentials, or remote
connections. It also does not attribute a symptom to a plugin or claim a
performance improvement.

#### Structural continuity before recovery

**Index Continuity Guard** adds versioned, hash-checked local baselines:

```text
factory workspace continuity baseline --root . --out .factory/index-continuity/baseline.json --json
factory workspace continuity compare --root . --baseline .factory/index-continuity/baseline.json --json
```

The compare result names changed structural files, source roots, managed
directory topology, and path classification, then asks for a `stable`,
`targeted_reanalysis`, or `broad_reanalysis` review. It neither accesses nor
repairs a JetBrains index, predicts reindex time, or declares a cache corrupt.

#### Evidence boundary

Version 0.40.1 proves only the supplied local structural bindings and the
aggregate runtime observations exposed by the current JVM. It does not prove a
runtime root cause, plugin attribution, performance improvement, productivity
gain, security outcome, or release readiness.

<a id="docs-release-notes-0-41-0-md"></a>

## docs/RELEASE_NOTES_0.41.0.md

### Code Factory 0.41.0

#### Keep engineering decisions reviewable when the next diff arrives

Code Factory 0.41.0 adds **Engineering Judgment**: a local, repository-tracked
decision contract for the design trade-offs a team does not want an agent,
handoff, or later change to rediscover from scratch.

A named human proposes a Capsule with exact project-contained path scope, an
owner, a review date, rationale references, and declared proof obligations. A
different named human promotes it. The new Change Safety Case then evaluates
only explicit changed paths and hash-bound declared proof receipts:

- `BLACK`: the tracked decision store is invalid;
- `RED`: a matching decision lacks valid declared evidence;
- `AMBER`: matching evidence is bound and the named owner must review it;
- `GREEN`: no active tracked decision matched—never an approval or safety
  conclusion.

CLI, MCP, Graph Ops, and the JetBrains **Engineering Judgment** tab expose the
same read-only facts. None execute tests, inspect source semantics, infer an
intent, promote or waive a decision, repair code, modify VCS, merge, publish,
deploy, sign, message, or access credentials.

See [Engineering Judgment Safety Case](ENGINEERING_JUDGMENT.md) for the exact
schema, route meanings, and supervision boundary.

<a id="docs-release-notes-0-42-0-md"></a>

## docs/RELEASE_NOTES_0.42.0.md

### Code Factory 0.42.0

#### Route the hard change to the right attention before review

Code Factory 0.42.0 adds a small but important missing link to Engineering
Judgment: a **human-declared Change Profile**.

For an explicit set of changed paths, a named reviewer can declare the change
kinds they know are present—for example `concurrency`, `public-api`, or
`architecture-boundary`. The profile is canonical JSON with a SHA-256 binding.
The Safety Case compares those declarations with independently promoted
Judgment Capsules and returns one visible attention route:

- `routine` only when no stronger declared fact exists;
- `domain` for a matching capsule's stated floor;
- `specialist` for missing proof, decision drift, an unclassified path, or a
  novel declared change kind; and
- `architecture` for a novel declared architecture boundary.

This is not source-code interpretation. FactoryLine does not inspect syntax,
Git history, tickets, chat, or model output to infer a change kind. Missing or
hash-invalid profiles stay explicit rather than being silently replaced.

#### What a reviewer sees

Every Safety Case now includes:

- route and required named reviewer;
- known versus novel declared change kinds;
- descriptive Capsule drift (`proof_missing`, `review_due`,
  `reconsideration_pending`, or `declared_proof_bound`); and
- the smallest deterministic set of human questions that remains.

The same read-only result is available in the CLI, MCP, Graph Ops, and the
FactoryLine JetBrains tab. In JetBrains, a conventional
`.factory/judgment/change-profile.json` is included automatically when present
for the selected Change List.

```powershell
factory judgment safety-case --root . `
  --changed src/payments/checkout.py `
  --change-profile .factory/judgment/change-profile.json --json
```

No release, test execution, source write, repair, approval, merge, publishing,
deployment, signing, messaging, credential, or connector authority is added.
See [Engineering Judgment Safety Case](ENGINEERING_JUDGMENT.md) for the exact
schema and limits.

<a id="docs-release-notes-0-43-0-md"></a>

## docs/RELEASE_NOTES_0.43.0.md

### Code Factory 0.43.0 — Evidence Supply Line

Agent governance is only useful when normal coding sessions generate reliable
evidence. This release adds a direct path from an admitted local agent run to
the existing Agent License, Combine, and Gauntlet surfaces.

#### What changed

- `factory wrap` works with any argv-based local coding agent. It verifies the
  existing admission boundary before execution, captures the exact file delta,
  runs explicit independent validators, and records immutable governed evidence.
- `factory gauntlet draft` proposes inert promise drafts from real CLI
  entrypoints and inventories routes/tests without inventing HTTP commands.
- A package-level registry supplies DRAFT promise templates for all seven
  built-in target kinds without modifying their signed pack payloads.
- An optional Claude Code plugin hash-chains bounded `PreToolUse` and `Stop`
  metadata without retaining prompts, tool arguments, outputs, or credentials.

#### Why it matters

Vibe coders get a shorter path from “the agent finished” to “here is what
changed and whether the declared checks passed.” Teams get a consistent,
reviewable evidence feed for earned autonomy and agent comparisons without
depending on one agent vendor.

#### Boundary

The recorder observes a process; it does not sandbox it, authenticate an
external identity, enforce network policy, approve code, repair code, merge,
publish, or deploy. DRAFT Gauntlet artifacts cannot execute until a human
promotes them and grants the existing named, expiring admission.

<a id="docs-release-notes-0-44-0-md"></a>

## docs/RELEASE_NOTES_0.44.0.md

### Code Factory 0.44.0 — First Proof

Code Factory's differentiated result is now one command away:

```powershell
factory first-proof --root .
```

#### What changed

- A sealed local sandbox demonstrates a healthy positive control and catches an
  intentionally hollow negative control as `HOLLOW_E2E_TEST`.
- Verified receipts can produce opt-in Proof Cards as JSON, Markdown, and a
  light 1280x720 SVG. Cards exclude commands, paths, repository names, prompts,
  logs, and user identity and reject tampering.
- Local activation milestones can be aggregated without central telemetry.
  Missing provider visits and installs remain `null`, and downloads are never
  reported as people or verified outcomes.
- A 21-day adoption sprint pauses new subsystems while reliability, activation,
  onboarding, compatibility, and provider trust are improved.
- A voluntary Proof Clinic offers ten real repositories one supervised proof
  review, with separate consent required for any public case study or quote.
- Open VSX namespace ownership claim
  [#12688](https://github.com/EclipseFdn/open-vsx.org/issues/12688) is formally
  submitted. Verification remains pending until Eclipse grants the claim.

#### Boundary

The first proof is an explicit demonstration, not an assessment of the user's
project. Proof Cards summarize one verified receipt; they are not production,
security, coverage, identity, or release certificates. No source, identity, or
activation event is centrally transmitted.

<a id="docs-release-notes-0-44-1-md"></a>

## docs/RELEASE_NOTES_0.44.1.md

### Code Factory 0.44.1 — Current visuals and transparent outcomes

This patch makes the public product surfaces match the current Code Factory
experience and adds one bounded, inspectable example of expected outcomes.

#### What changed

- GitHub, Hugging Face, Zenodo metadata, and the VS Code/Open VSX adapter now
  use the current Code Factory product story and visuals.
- The VS Code/Open VSX adapter advances to 0.8.11 and explains expected outcomes
  for vibe coders, engineers, teams, and enterprises.
- A 60-day personal-use case separates observed local Codex activity from a
  counterfactual capacity model: 25 related tasks, 133 completed turns, 2,710
  command runs, 785 MCP or app calls, and 555 file-change events were observed.
- The model estimates 30–110 gross manual-equivalent hours over 60 days after a
  50% overlap haircut, or 15–55 hours per month. At an illustrative loaded rate
  of $75–$150/hour, modeled gross capacity value is $2,250–$16,500.

#### Boundary

This is one user's case, not a benchmark, guaranteed ROI, or verified cash
saving. Net savings must subtract tool cost and human oversight. First Proof
remains a demonstration, not a production, security, coverage, identity, or
release certificate.

<a id="docs-release-notes-0-44-2-md"></a>

## docs/RELEASE_NOTES_0.44.2.md

### Code Factory 0.44.2 — Intent lineage navigation

#### What changed

- Graph Ops now shows a compact **Intent trace → Forge ship line** path when a
  Factoryline adapter is hash-bound to a readable Forge receipt.
- **Inspect source** focuses the existing local `intent_source` node and exact
  ship line; it never refreshes evidence or grants authority.
- Missing, malformed, invalid, and mismatched bindings display
  **No traversable Forge lineage** and withhold navigation.
- Versioned release metadata, MCP registry descriptors, install examples, and
  public release links now point to `0.44.2`.

#### Evidence boundary

This release adds reviewer navigation, not a production-readiness claim. Graph
Ops remains local and read-only; execution, repair, approval, publication,
deployment, signing, messaging, credential, and connector authority remain
false.

#### Verification

- Full Python suite and package build are release gates in `publish.yml`.
- Focused Graph Ops visual and adapter tests cover bound and fail-closed states.
- ForgeLine and SpecLine receipts are recorded for the intent-lineage
  navigation slice.

<a id="docs-release-notes-0-44-3-md"></a>

## docs/RELEASE_NOTES_0.44.3.md

### Code Factory 0.44.3 — Journey Proof and Audited Healing

Code Factory 0.44.3 proves the journey around a result, not only the final
screen or test status.

#### Who it helps

- **Individual developers and vibe coders:** start with one command—
  `factory first-proof --root .`—to see whether a test can actually reject a
  known failure before trusting AI-generated tests.
- **Senior developers and teams:** wrap an admitted agent run, preserve its
  exact file delta, run declared independent validators, and hand reviewers
  bounded facts and hashes instead of retained prompts or model claims.
- **Platform and assurance teams:** evaluate the deeper policy and evidence
  controls in a controlled pilot. This beta does not claim an SLA, compliance
  certification, customer references, or procurement readiness.

#### What changed

- **Journey Reality** compares declared and observed states, transitions,
  requirements, and outcomes. Missing observations remain unknown.
- **Failure Capsules** isolate the failed step with adjacent, bounded evidence
  so a reviewer or repair agent does not need the entire transcript.
- **Stateful Workflow Proof** checks producer/consumer state, cleanup, and
  idempotency for multi-step work.
- **Proof-Gated Healing** supports human-controlled and supervised-auto modes.
  A repair is accepted only when the positive proof passes and its negative
  control fails.
- **Independent agent audit** checks the repair agent's scope and evidence
  before the candidate can be recommended.

#### Control boundary

BYOK/local execution is the default. A future managed execution tier must use
the same verifier. Code Factory does not grant approval, merge, release,
credential, or production authority in either mode.

#### Try it

```bash
pip install factoryline-code-factory==0.44.3
factory journey --help
factory graph ops --root . --json
```

#### Verification

The release is gated by the complete Python suite, package build and metadata
validation, clean-environment import, the VS Code audit/test/package gate, the
JetBrains native release gate, and public-surface metadata tests.

<a id="docs-release-notes-0-44-4-md"></a>

## docs/RELEASE_NOTES_0.44.4.md

### Code Factory 0.44.4 — Intent and Metadata Integrity

Code Factory 0.44.4 closes a class of trust-boundary gaps where an AI coding
assistant could present vague intent, unobservable acceptance criteria, or a
rebound proof record as if it were verified work.

#### What changed

- **Shared intent quality gate:** Intake Grill, Intent Ledger, Reality Check,
  Counterexample, and Gauntlet reject placeholders, vague requests, and claims
  without an observable outcome before they can become proof obligations.
- **Promise binding:** Gauntlet outcomes must bind the original promise,
  proposal, and Reality failure case. Resealing a card with different text no
  longer changes what was actually tested.
- **Codex metadata audit:** `factory ops metadata` hashes complete files,
  parses JSON/JSONL safely, identifies unsupported provider/release claims, and
  reports historical records that require review instead of treating them as
  authority.
- **Enterprise documentation:** The same boundary is documented across all
  intake and proof surfaces so teams can explain exactly what is checked and
  what remains human or independently verified.

#### Existing 0.44.3 capabilities retained

Journey Reality, bounded Failure Capsules, stateful workflow proof,
Proof-Gated Healing, and independent repair-agent audit remain part of the
release. Local/BYOK execution is still the default; no capability grants
approval, merge, release, deploy, publish, credential, or production authority.

#### Verify locally

```powershell
python -m pip install factoryline-code-factory==0.44.4
factory first-proof --root .
factory ops metadata --root . --path context --path skills --path envelopes --json
```

The metadata command is intentionally non-zero when historical records need
review. That is a safety signal, not a failed claim being rewritten as success.

<a id="docs-release-notes-0-45-0-md"></a>

## docs/RELEASE_NOTES_0.45.0.md

### Code Factory 0.45.0 — know what actually happened

AI can produce code, tests, and confident explanations in minutes. The hard
part begins after that: did the test have a real failure mode, did the agent
stay inside the agreed scope, and did the user who paid actually receive—and
later lose—the right access?

Code Factory 0.45.0 turns those questions into reviewable local evidence.

#### If you build alone

Start with one command:

```bash
factory first-proof --root .
```

It demonstrates whether a test can reject a deliberately broken condition.
You get a local receipt and the next review step, not another AI opinion. Your
code stays local, and you decide what happens next.

#### If you build with a team

Wrap an agent run, bind the actual file delta and human-confirmed intent, run
independent validators, and keep the evidence hashes. Proof Review puts the
riskiest item first; Graph Ops shows the evidence path; Agent License and
policy gates make autonomy depend on verified history rather than enthusiasm.

The result is a calmer handoff: the team can see what changed, what was proved,
what remains unknown, and who still owns approval.

#### If you build SaaS

`factory saas verify` follows one promise all the way to permission:

**OAuth/OIDC identity → tenant and role → checkout → verified webhook →
entitlement → feature access → cancellation, refund, expiry, or revocation.**

It works from normalized local evidence, not a Clerk-specific integration.
Clerk, Auth0, Okta, Microsoft Entra ID, Amazon Cognito, Supabase, Firebase, and
other standards-compliant providers use the same contract. Missing evidence,
duplicate or out-of-order events, bad issuer/audience binding, access without
entitlement, stale access after cancellation, and promise drift all block
green. Raw tokens and secrets are rejected.

#### If you operate a platform or enterprise team

The release also brings together tenant-bound evidence operations, immutable
receipts, required-check routing, deterministic policy compilation, metadata
integrity, RevenueForge, AppForge design contracts, evidence memory, MCP,
WebMCP, and IDE surfaces. These support a controlled pilot; they do not activate
a commercial SLA, certify compliance, settle payments, deploy code, or replace
human release authority.

#### Use it where you already work

- CLI and any stdio MCP-capable coding assistant
- Unified Graph Ops and progressive WebMCP
- VS Code / Open VSX 0.8.12
- FactoryLine AI Proof for JetBrains 0.8.19

**Try one honest proof:** install Code Factory, run `factory first-proof`, and
inspect the receipt before you trust the next green check.

<a id="docs-release-notes-0-45-1-md"></a>

## docs/RELEASE_NOTES_0.45.1.md

### Code Factory 0.45.1 — catch the App Review gap before Apple does

You can have a polished interface, a passing test suite, and a configured
subscription—and still lose days because the selected build was never proven on
the reviewer path. Code Factory 0.45.1 adds a standalone and integrated AppForge
App Review gate that turns those hidden assumptions into visible stop-ship facts.

#### What changed

- Thirty rules cover completeness, safety, performance, business/IAP, design,
  metadata, privacy, legal, accessibility, reviewer access, and export readiness.
- Every observation is bound to one bundle, version, build, and source commit.
- Conditional rules must be required or explicitly not applicable with a named
  reviewer and rationale; omission and non-boolean “truth” fail closed.
- Sanitized regression classes derived from prior real App Review findings cover
  purchase/restore Sandbox failures and reviewer-iPad navigation/screenshot gaps.
- AppForge + SaaS Mission Control presents the path as mission, tension,
  guidance, agency, transformation, and a calm evidence-backed handoff.
- Credential references can be prepared for a supervised agent without storing
  raw secrets. Final TestFlight/App Review submission remains a separate named,
  expiring human authorization.

#### Value boundary

The workflow is designed to save days of avoidable review/rework waiting and to
minimize preventable rejection risk. A greater-than-90% rejection-reduction claim
is a target, not a measured result, and is withheld until representative evidence
supports it. Apple alone decides approval.

<a id="docs-release-notes-0-45-2-md"></a>

## docs/RELEASE_NOTES_0.45.2.md

### Code Factory 0.45.2 — start the AppForge evidence path without the ceremony

AppForge now begins with one small, honest step: state the user’s app mission
and the exact build you want reviewed. `factory revenue appforge-init` writes a
local workspace with the candidate, user design input, a starter storyboard
brief, and the next safe action.

Then `factory revenue evidence-kit` prepares the candidate-bound worklist and
templates for the four evidence lanes. It asks for ten real iPhone journeys and
three real 13-inch iPad journeys so teams do not discover missing media and
journey coverage at the end.

Templates are intentionally non-passing. They cannot become an Apple-ready
claim until the real App Review, Store media, SaaS, and strict quality-audit
receipts are collected for that exact candidate. No command in this release
accesses credentials, runs a device, uploads, submits to Apple, or claims App
Review approval.

See [AppForge Evidence Kit](APPFORGE_EVIDENCE_KIT.md) and
[Submission Assurance](APPFORGE_SUBMISSION_ASSURANCE.md).

<a id="docs-release-notes-0-45-3-md"></a>

## docs/RELEASE_NOTES_0.45.3.md

### Code Factory 0.45.3 — independent proof for agents, analyzers, and App Review

Use your preferred coding agent and analyzer—FactoryLine independently decides
whether their green result deserves trust.

For a JetBrains Change List, the Proof Handshake now binds a sealed local scope,
human-confirmed intent, a supplied Qodana or SonarQube SARIF 2.1.0 report, and
optional non-hollow E2E evidence. A scope escape, a new analyzer finding beyond
the declared threshold, a hollow E2E receipt, an unrecognized report source,
or missing evidence remains visible. FactoryLine does not start an agent or
analyzer, read a chat, upload source, or approve a change.

Junie receives a project-scoped MCP entry only after typed confirmation.
GitHub Copilot receives a generated workspace proof-agent profile with the
same sealed mission and no-overwrite rule. Both integrations stay local and
supervised.

AppForge is now an IDE-native Mission Control tab. Before a team commits its
selected iOS build to another review queue, it can inspect the local evidence
story: user design input, storyboard, real iPhone/iPad media, App Review gate,
strict quality audit, SaaS journey, and submission dossier. That can prevent
avoidable rework and days-long repeat waiting cycles; AppForge cannot upload,
submit, or guarantee Apple approval.

<a id="docs-release-notes-0-45-4-md"></a>

## docs/RELEASE_NOTES_0.45.4.md

### Code Factory 0.45.4 — verify the agent workflow, not just its final claim

An agent can hand over a green result while hiding the path that produced it.
This update makes that path inspectable without letting the workflow grade
itself.

#### What changed

- `factory atomic import` accepts a compact, secret-free workflow envelope and
  verifies its typed acyclic stage graph, capabilities, scoped handoffs,
  checkpoints, source-byte preconditions, and resume lineage.
- Every accepted run is bound to the current sealed Oracle Contract. Changed
  intent, source bytes, topology, tools, checkpoints, or handoff facts fail
  closed rather than becoming a new normal.
- Graph Ops shows the contract-to-stage-to-handoff proof chain and offers a
  copy-only control for the exact local receipt verification command.
- Local MCP and WebMCP expose the same bounded status to compatible AI coding
  assistants without adding execution authority.

#### Why it matters

Solo developers can see whether a multi-step agent run stayed inside the
agreed task. Teams get a durable handoff and resume record instead of a prompt
transcript. Senior reviewers can inspect where scope, source, or checkpoint
drift first appeared before deciding whether the result may proceed.

#### Authority boundary

Code Factory does not start Atomic, execute a stage, send an intercom message,
resume a checkpoint, prove a declared sandbox, approve a change, apply a
repair, merge, publish, or deploy. The imported workflow is evidence. Human
approval and independently enforced runtime controls remain separate.

#### Start

```powershell
pip install factoryline-code-factory==0.45.4
factory atomic import --root . --envelope .factory/atomic/run-envelope.json --json
factory atomic status --root . --json
factory graph ops --root .
```

See [Atomic Proof Adapter](ATOMIC_PROOF_ADAPTER.md) for the exact envelope,
failure markers, and verification commands.

<a id="docs-release-notes-0-46-0-md"></a>

## docs/RELEASE_NOTES_0.46.0.md

### Code Factory 0.46.0 — independent proof for agent handoffs

AI coding agents can report a completed task and a green test suite. This
release gives teams a separate way to inspect whether the handoff stayed bound
to the intent that was approved before coding began.

#### What changed

- **Agent Proof Bridge** imports a compact, hash-only handoff from Eve, Junie,
  Grok Build, CodeRabbit, Devin, or a generic client. It checks a typed acyclic
  workflow DAG, source preconditions, contract-scoped paths, real before/after
  artifacts, provider-declared tool manifest and checkpoint hashes, and resume
  continuity. CodeRabbit and Devin profiles bind only supplied local handoff
  facts; the bridge never contacts a provider or proves provider identity.
- **Oracle Firewall binding** is mandatory. If the sealed intent contract is
  changed or stale, the bridge receipt and any derived worklog draft fail closed.
  The importer never accepts raw prompts, source bodies, URLs, credentials, or
  provider tokens.
- **Atomic handoff template** gives an Atomic workflow or another connected
  agent the exact, secret-free envelope shape to fill after the Oracle Contract
  is sealed. `factory atomic template --json` is an onboarding aid only: it
  does not create a workflow, contact Atomic, start or resume a run, or grant
  any authority.
- **Proof Worklog** makes a concise, immutable local draft from valid receipt
  summaries. It is always review-required and has no Jira, GitHub, Linear,
  Slack, messaging, deployment, or approval capability.
- **Clearer grilling ladder** makes the decision path explicit: intent,
  forbidden behavior, negative case, PRD, Oracle Contract, diff review, and
  independent challenge. A passing worker-authored test suite alone is not a
  release decision.
- **Operations Control** binds local Git isolation, a failed reproduction and
  bounded retry budget, a reviewable change envelope, appropriate proof tier,
  declared architecture zones, and pinned local repository heads. A mismatch
  fails closed; the receipt never creates a worktree or starts work.
- **Session Trace** adds explicit hash-linked harness continuity: each local
  event names its declared session and stage, input/output hashes, sealed
  Oracle Contract, evidence hashes, and predecessor receipt. It is not a claim
  of provider identity or actual execution.
- **Proof-gated Repair Loop** makes a failure reviewable as an exact `E_` issue,
  affected obligation, human-authored potential consequence, observed
  reproduction, candidate hash, positive and negative independent re-check,
  and named human review. It never guesses a repair or self-approves it.
- **Multi-repo Coordination + Domain Ontology** add a deterministic pinned-head
  dependency order and a small human-approved vocabulary for concepts,
  invariants, relationships, and owners. Both are local planning checks—never
  hidden orchestrators.
- **Shared protocol enums** centralize the existing wire values for provenance,
  rule effect, autonomy, provider state, declared isolation, workflow roles,
  evidence tiers, lifecycle stages, repair consequences, and Mission Control.
  Existing JSON manifests and receipts retain their exact string values.

#### For individual developers

Start with `factory first-proof`: ask whether the test can actually fail.
When an agent is involved, import only a reviewed local handoff after the
intent is sealed. The bridge is evidence for your review—not automation you
need to trust.

#### For teams

Graph Ops now shows the path from the sealed contract through the declared
agent workflow and before/after evidence to a review-required worklog draft.
It does not identify an external provider, prove sandboxing, run an agent,
resume a checkpoint, post an update, or approve a change.

```bash
pip install factoryline-code-factory==0.46.0
factory agent-bridge template --provider eve --json
factory agent-bridge template --provider coderabbit --json
factory agent-bridge template --provider devin --json
factory agent-bridge import --root . --envelope .factory/agent-envelope.json --json
factory worklog draft --root . --contract .factory/oracles/contracts/example.json --json
factory operations-control template --json
factory lifecycle template --json
factory repair-loop template --json
```

All commands are local. Importing evidence never grants approval, merge,
publication, deployment, signing, messaging, credential, or connector authority.

<a id="docs-release-notes-0-46-1-md"></a>

## docs/RELEASE_NOTES_0.46.1.md

### Code Factory 0.46.1 — oracle meaning and evidence binding hardening

This patch closes three review findings in the local proof path.

- **Oracle meaning firewall:** a blocking or release rule cannot keep its ID
  while silently changing its statement, source binding, provenance,
  criticality, effect, or gate semantics. Such drift emits
  `E_ORACLE_WEAKENING` and requires review.
- **Faithful proof worklogs:** local review drafts now carry approved
  obligations and forbidden behaviors from the sealed contract's rules.
- **AppForge receipt integrity:** a submission dossier now points to the
  immutable, hash-valid derived Oracle authority receipt that it records. The
  original authority input stays separately traceable by path and byte digest.

All behavior remains local and evidence-only: this version does not operate an
agent, change a candidate, access credentials, submit to Apple, or guarantee a
review result.

#### Install

```bash
pip install --upgrade factoryline-code-factory==0.46.1
```

<a id="docs-release-notes-0-46-2-md"></a>

## docs/RELEASE_NOTES_0.46.2.md

### Code Factory 0.46.2 — Proof That Stays With the Work

#### Public update summary

##### 6 mandatory audit lanes. 136 coded rejection conditions. One human-owned release decision.

The current senior runtime-assurance source contains 81 lane-specific and 55 cross-cutting
rejection conditions. This is a reproducible source inventory,
not a claim that every project executes 136 tests; observations scale with the
approved scope, tools and evidence.

##### Build with AI. Know what you can trust.

You describe what you want. Your developer—or AI agent—builds it. Then comes
the difficult question: **Did it build the right thing, and what might break?**

Code Factory brings the brief, the work, the checks, and the evidence into one
review process. It helps clarify your request, spot changes that drift from it,
and prevent an agent from quietly weakening the approved rules used to judge
its own work.

Beyond checking whether tests are meaningful, CF coordinates deeper audits for
broken workflows, unauthorized access, failed retries, incompatible updates,
damaged data, and performance or memory problems. When something fails, you get
**what went wrong, why it matters, the supporting evidence, and what to check
after the repair.**

FactoryLine brings that oversight into your coding workspace. Connected agents
can follow the same controlled process. Design tools support your approved
visual direction; SaaS checks examine customer journeys; optional AppForge
checks organize mobile-release evidence and surface gaps before store submission.

For individuals, that means a clearer second check. For teams, a more consistent
handoff. For organizations, a traceable basis for review.

**The result: less guesswork and a clearer decision about what is ready, what
needs fixing, and what remains unknown.** CF does not promise perfect software
or automatic approval. It makes the evidence inspectable—and keeps the final
decision yours. Audits require configured tools and actual evidence; missing
evidence is not a pass.

#### The story

**Mission.** You asked an AI coding agent to change a real system. You need to move quickly without accepting a green test, a polished diff, or an agent summary as proof.

**Tension.** The agent can misunderstand intent, quietly weaken its own test gate, reuse an old receipt, or hand off work without making the risk visible to the next reviewer.

**Guidance.** Code Factory 0.46.2 adds a connected review path: clarify intent, prove the behavior, independently challenge it, trace the evidence, and hand off only what a human can inspect.

The matching editor releases are FactoryLine for VS Code **0.9.4** and the
JetBrains plugin **0.9.2**. They expose the same cumulative proof path without
granting an editor or an agent authority to approve its own work.

**Agency.** You choose the scope, the policy pack, the autonomy level, and the next action. Agents may propose; they cannot silently widen scope, weaken a blocking rule, or release work.

**Transformation.** The review result becomes a short, evidence-linked briefing rather than a wall of tool output. IDE, MCP, and A2A agents receive the same supervised playbook.

**Continuity.** When a receipt is stale, a diff drifts, a capture is weak, or a gate is missing, FactoryLine blocks with the smallest deterministic repair. It does not pretend an unknown is a pass.

#### What changed

- **Deep Defect Mesh:** Signed analyzer/rule contracts, strict SARIF intake, required canaries, trace and suppression checks, prioritized repair guidance, and content-addressed receipts.
- **Connected deep review:** CLI evaluation, read-only MCP/Mission Control status, bounded Graph Ops lineage, and repair comparisons that stop on policy changes, regression or stagnation. Receipt self-hashes are not signer authentication or release approval.

- **IDE and A2A Agent Playbook:** Plain-language operating cards for intent, proof, challenge, trace, and handoff. External agents require scoped, expiring identity and capability envelopes; supervised is the default.
- **Mission Control briefing contract:** Every action explains what will happen, why, inputs, uncertainty, authority, evidence, and one next safe action. Advanced modules remain contextual; blockers stay visible.
- **Earned Proof Moments:** After a user-visible verified outcome, the UI can show a redacted receipt and offer a one-time optional invitation for an honest review. It never requests stars, positive feedback, or trades rewards for reviews.
- **Intent-to-Diff Review:** Blocks scope drift and declared forbidden behavior in a supplied diff manifest even when a test is green.
- **Evidence Freshness and Replay Defense:** Rejects receipts bound to another commit or environment, expired evidence, duplicate receipt IDs, and missing nonces.
- **Team Policy Packs:** Keeps policy ownership human/trusted-source controlled, versioned, and mapped to explicit gates. Agent-owned policy cannot become the baseline.
- **SpecLine to ForgeLine promotion:** Execution promotion is sealed to the approved intent digest and only the capability gates selected for that work. AppForge stays optional and activates only for explicit mobile delivery.
- **AppForge delivery integrity:** For explicit iOS/App Store work, requirements and capture evidence must be candidate-bound, explicit, native-build classified, and hash-reconciled. This is a capability pack, not the default Code Factory path.
- **Six-lane runtime assurance:** One signed plan now coordinates stateful invariants, tenant isolation, concurrency/recovery, consumer contracts, migration integrity, and performance/resource retention. Known-bad controls must fail, agent-proposed thresholds stay advisory, and every visible result includes a consequence and next repair.
- **Actionable Mission Control:** FactoryLine, CLI, and MCP show the same six lane states and evidence digests. Missing engines, missing observations, stale contracts, profiler gaps, and tampered receipts remain incomplete or blocked rather than becoming green.
- **Oracle reconstruction hardening:** Challenge plans, challenge results, and incident capsules are checked against the current sealed contract and exact expected case set. Missing, extra, reordered, duplicated, altered, stale, or self-hashed fabricated evidence is rejected.
- **Bounded Codex metadata intake:** Explicit empty inventories no longer trigger implicit discovery, and the byte ceiling is enforced both before and after reading to close file-growth races.
- **Reliable local Studio requests:** Rejected POST requests close the HTTP connection before an unread body can poison the next request on the same connection, including the Windows socket path.

#### Verified release gate

- 1,325 tests passed; 3 were skipped by their declared environment guards.
- The focused Oracle and metadata suite passed all 40 tests.
- The Studio HTTP suite passed all 13 tests, including the rejected-body framing regression.
- Oracle six-module QA passed with grade A, 91.6 composite, security 100, and maximum complexity 10.
- The focused Oracle hardening review passed with grade A, 95.5 composite, security 100, and maximum complexity 10.

The remaining Studio coordinator complexity and cross-platform process-cleanup work are sealed as a separate post-publication hardening plan. They are not represented as completed in this release.

#### Truth boundary

These controls validate supplied local contracts, metadata, paths, hashes, and declared gates. They do not independently understand code semantics, operate an IDE/agent/device, guarantee a defect was found, execute a provider action, or grant release approval.

<a id="docs-release-notes-0-46-5-md"></a>

## docs/RELEASE_NOTES_0.46.5.md

### Code Factory 0.46.5 — First Lap, one bounded starting line

#### The moment this release addresses

An agent can be fast and still begin from an ambiguous mission, a stale
verifier, or a contaminated holdout. Code Factory 0.46.5 gives every operator
one small, inspectable starting line before autonomy is considered: a mission,
observable journeys, verifier-only negative cases, and a status projection that
never pretends those files are proof of correctness.

#### What changed

- Added `factory first-lap init` to create `MISSION.md`, `END-TO-END.md`, and
  `.factory/holdouts/HOLDOUT.md` with an immutable, hash-bound initialization
  receipt.
- Added `factory first-lap status` for a read-only integrity check and one
  fact-derived next action. It distinguishes `NOT_INITIALIZED`, `INITIALIZED`,
  and `BLOCKED` without running code or opening holdouts.
- Added three-point verifier calibration: the approved candidate must pass, a
  deliberate defect must fail, and the wrong candidate must be inconclusive or
  blocked. A failed calibration emits `E_CALIBRATION_FAILED`.
- Added verifier-only holdout boundary checks with stale, unavailable, scope,
  and builder-access contamination outcomes.
- Added human-observed First Lap sequencing (`intake` → `candidate_binding` →
  `validation` → `failure_handling` → `cleanup` → `handoff`).
- Added typed failure classification. Only `transient_provider_failure` is
  retryable; product, identity, stale-evidence, and setup failures remain
  review events.
- Added incident promotion from
  `incident → failure code → invariant → reproducer → mutation → permanent
  gate → owner`, retaining human approval as a required gate property.
- Added the read-only `factory.first_lap_status` tool to the stdio MCP
  inventory and the progressive WebMCP manifest. CLI, MCP, and WebMCP return
  the same bounded status contract.
- Added `factory.agui_review_events` and `factory agui review-events` as a
  controlled/declarative presentation bridge. Mission Control and IDEs can
  render stable `RUN_STARTED → STATE_SNAPSHOT → REVIEW_CARD → RUN_FINISHED`
  events, while MCP2 `input_required` decisions remain human-owned interrupts.
  Event IDs and payloads are hash-bound, bounded, and reject credentials, raw
  prompts, and transcripts.
- Aligned the release surfaces to core `0.46.5`, VS Code/Open VSX `0.9.8`, and
  JetBrains `0.9.6`.

#### The operator path

```powershell
factory first-lap init --root . --mission "Ship the approved outcome" --journey "Happy path completes" --holdout "Revoked access is rejected"
factory first-lap status --root . --json
factory first-lap calibrate cases.json --root . --json
factory first-lap holdout boundary.json --root . --json
factory first-lap observe events.json --json
factory first-lap verify --calibration calibration.json --holdout holdout.json --observed observed.json --root . --json
```

For an IDE or coding agent, connect the local server with
`factory mcp serve --root .`, call `factory.first_lap_status`, and use the
reported next action. A compatible browser can discover the same projection
through WebMCP. These are read-only facts; they do not start an agent, run a
test, alter a gate, approve a merge, publish a package, deploy, sign, or access
credentials.

#### Why this is useful

The release makes the first handoff legible: people can see the intended
outcome, the observable path, the forbidden cases, and whether the generated
contract is intact before a worker is trusted with a repair. A changed file is
not automatically a calibrated verifier, and a green result is not a release
approval. The gain is a shorter route to honest review, not a claim of perfect
software or guaranteed provider approval.

#### Truth ledger

**Locally verified:** First Lap schemas, CLI dispatch, stdio MCP and AGUI tools,
WebMCP manifest entries, artifact-integrity checks, calibration/holdout/
observation gates, typed retry classification, incident-promotion receipts,
and AGUI sequence/hash/sensitivity checks.

**Requires the project’s own evidence:** code correctness, test quality,
workflow coverage, performance, provider health, store approval, and production
readiness.

**Not performed by this release:** provider uploads, credential access, merges,
deployments, signing, device execution, or automatic human decisions.

#### Verification

The release gate is the repository’s normal test and package path:

```powershell
python -m pytest -q
python -m compileall -q factoryline
python -m build
python -m twine check dist\factoryline_code_factory-0.46.5-py3-none-any.whl dist\factoryline_code_factory-0.46.5.tar.gz
```

<a id="docs-release-notes-0-46-6-md"></a>

## docs/RELEASE_NOTES_0.46.6.md

### Code Factory 0.46.6 — Control-plane drift you can inspect

#### The problem this release closes

An agent can preserve the shape of a workflow while quietly changing the
control plane around it: a capability disappears, a schema moves, an assurance
lane is disabled, or an authority bit is widened. A green build does not make
that change safe. Code Factory 0.46.6 compares the approved projection with the
current one before the next handoff and makes the difference reviewable.

#### What changed

- Added `factory agent drift` to compare a baseline projection with the current
  control-plane projection. It emits `CLEAR`, `REVIEW_REQUIRED`, or `BLOCKED`
  and can write a local JSON receipt.
- Added `factory agent drift --verify` to re-check the receipt digest, verdict,
  marker, and all-false authority boundary without contacting an agent or
  provider.
- Added fail-closed classifications for authority escalation, schema changes,
  removed features, disabled assurance, weakened blocking policy, and removed
  assurance lanes. Non-sensitive additions remain visible as review work.
- Renewed the architecture-health acceptance with exact measured values,
  named human ownership, and an expiry. The known CLI/core-surface debt stays
  visible rather than being mistaken for a healthy architecture.
- Added the OpenCodeReview pattern assessment to the release decision: CF
  already has resumable hash-bound sessions, rule search, line-aware audits,
  and signed supply-chain receipts; this release adds the missing deterministic
  control-plane drift gate instead of duplicating those mechanisms.

#### Operator path

```powershell
python -c "from pathlib import Path; import json; from factoryline.agentic_control import agentic_control_projection; Path('baseline.json').write_text(json.dumps(agentic_control_projection(Path('.')), indent=2), encoding='utf-8')"
python -m factoryline.cli agent drift baseline.json --root . --out drift.json --json
python -m factoryline.cli agent drift --verify drift.json --json
```

The receipt is local, deterministic, and hash-bound. It does not run a model,
execute source, mutate a branch, approve a merge, publish an artifact, or
prove runtime behavior.

#### Verification

```powershell
python -m pytest -q
python -m ruff check factoryline/agentic_control.py factoryline/cli.py tests/test_agentic_control.py
python -m factoryline.cli audit security --root . --json
python -m factoryline.cli audit evals --root . --json
python -m factoryline.cli architecture health --root . --json
python -m build
python -m twine check dist\factoryline_code_factory-0.46.6-py3-none-any.whl dist\factoryline_code_factory-0.46.6.tar.gz
```

<a id="docs-release-notes-0-46-7-md"></a>

## docs/RELEASE_NOTES_0.46.7.md

### Code Factory 0.46.7 — Cross-platform audit coverage restored

#### Why this patch matters

The security audit must be equally strict on Windows and Linux. A workspace
under `/tmp` was previously mistaken for an ignored temporary subtree, which
could make a scan inspect no Python files and incorrectly report `CLEAN`.

#### What changed

- Security source discovery now applies ignore rules to workspace-relative
  paths, never absolute parent directories.
- Linux CI now exercises the same dynamic-execution, syntax-error, and
  concurrent-mutation fail-closed checks as local Windows runs.
- The release carries the already verified deterministic drift detector and
  the VS Code 0.9.9 adapter metadata.

#### Evidence boundary

This release reports deterministic local/static findings and receipts. It does
not claim a general security certification or grant merge, publication, or
deployment authority.
