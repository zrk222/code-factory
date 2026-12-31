# Release Channels

Release workflows must bind artifacts to one source commit and pass the
candidate preflight. The preflight now requires strict architecture health and
release-cadence admission. A blocked preflight stops automated publication; it
does not change the state of an already published GitHub release or a manually
uploaded artifact.

Keep stable tags within the rolling cadence budget. Between releases, check a
reviewed, green main commit in an isolated environment. Pin the full commit
SHA in place of FULL_SHA and use Python 3.11 or later.

```sh
uvx --python 3.11 --from 'factoryline-code-factory @ git+https://github.com/zrk222/code-factory.git@FULL_SHA' factory check --staged
```

This builds from source. Record the SHA with the result and use the published,
attested wheel for release verification. A source snapshot has no release tag.

Required publication checks are the currently configured protected-main CI and
channel-specific release gates. A scoped AI source review can inform the owner,
but it is not a required status check, independent human approval, or proof of
runtime safety. PyPI and Hugging Face environments do not require a second
human. Keep the release draft until applicable review, quality and publication
checks are satisfied.

Core publication runs the registered 161-case regression on the approved
commit, including core-only builds and reused release artifacts. A failed or
skipped replay blocks publication. Ordinary PRs replay when a registered
input changes. To recheck a published core tag separately, run
`gh workflow run registered-recall.yml --ref main -f release_tag=v0.56.1`.
Download `registered-recall-retention` from that run. Compare the commit
in `binding.json` to the tag and the SHA-256 to `receipt.json`. These cases
are exposed regression tests. They do not measure held-out recall.

The PR architecture job also runs `factory audit governance --base <base SHA>`.
It blocks edits to dated self-audit JSON and the explicit conflicting
second-human review rules that previously escaped review. Muse receipt
freshness, policy binding, tamper resistance and on-demand lifecycle are
checked by the adversarial plugin tests in CI. These checks are bounded and do
not turn a source merge into release approval.

| Channel | Artifact or surface | Release path | Success evidence |
| --- | --- | --- | --- |
| GitHub | Source tag, wheel, sdist, media and any editor packages included in the selected release mode | Dispatch `publish.yml` with an existing draft tag; its protected publisher attaches the verified bundle and publishes the release after PyPI | Public release URL and green workflow |
| PyPI | `factoryline-code-factory==0.56.8` | Trusted Publishing from `publish.yml` | PyPI project version and attestation |
| Official MCP Registry | `io.github.zrk222/code-factory` local stdio descriptor | Protected registry workflow after core publication | Public registry entry and green registry job |
| Hugging Face | Static Code Factory Space | Manually dispatch the `huggingface` environment workflow | Green Space workflow and public Space |
| Zenodo | Versioned source archive under concept DOI | GitHub release integration | Public version record; concept DOI remains stable |
| VS Code / Open VSX | `factoryline-vscode-2.1.6.vsix` candidate | Use the protected publisher workflows for both marketplaces | Installable VSIX and public marketplace version |
| JetBrains | `factoryline-intellij-2.1.6.zip` candidate | Use the protected publisher or an authorized direct upload after the required checks and live Marketplace validation | Verify the uploaded ZIP, approval and public listing separately |
| Devin | `code-factory-evidence` plugin 2.1.6 | Source-pinned contribution to `CognitionAI/devin-marketplace`, after live plugin tool acceptance | Accepted marketplace contribution and indexed entry; a submitted PR is pending review, not public availability |
| OpenCode | Native `code-factory-opencode` plugin 2.1.6 | Build a self-contained module and install under `.opencode/plugins/`; publish a registry package only after registry authentication and independent receipt | Project plugin loads and CF/ForgeLine lanes run or report exact limits |
| Muse | 2.1.6 candidate. Published [Code Factory Build Audit 2.0.2](https://github.com/zrk222/code-factory/releases/download/v0.55.0/code-factory-build-audit-2.0.2.zip) | The plugin ZIP stays on its original release when core updates | Verify the plugin version locally and record Meta moderation independently |
| Codex and Claude Code | Code Factory for LangGraph 2.1.6 | Local MCP plugin for core 0.56.7 | A local install does not establish directory approval |
| Product Hunt | Product page, gallery, and YouTube link | Signed-in maker editor | Public page visibly reflects the new copy/media |

### Verify the release handoff

The approved tag bridge dispatches `publish.yml` on protected `main`.
The build and preflight run without publishing permissions. A separate
runner in `release.yml` checks the exact wheel and sdist against the sealed
`SHA256SUMS.txt`, installs the wheel outside the checkout and exercises the CLI.
Signing binds the same files, checksum list and release preflight. PyPI
receives only the wheel and sdist from the verified artifact ID.

Keep the PyPI Trusted Publisher bound to `zrk222/code-factory`, workflow
`publish.yml`, environment `pypi`. Restrict that GitHub environment to
`main`. A successful PyPI upload with attestations unlocks publication of
the existing draft. The MCP Registry job follows successful core publication. For a downloaded wheel,
run `gh attestation verify path/to/file.whl --repo zrk222/code-factory`.

### Review context sample for approved publications

Use the [beginner](https://github.com/zrk222/code-factory#10-reasons-for-beginners) and [senior engineer](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers) lists for GitHub, PyPI and linked previews. When a channel has room for one example, use this excerpt.

> Leave more room for code in your AI conversation. In one session, two architecture reports and one PR check took 36,124 input tokens. The three CF briefs took 871. That’s [35,253 fewer input tokens](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session) (97.6%). All three verdicts stayed visible, including the blocked check.

[Compare the same two reports in Codex, Claude Code and Antigravity](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#three-editor-checkpoint). The briefs used 3,116 tokens versus 5,247 for the full reports in a local adapter test.

Before publication, refresh the final PR and the linked checkpoint together. Verify the meter timestamps, keep each editor separate, exclude test sessions and label missing host data. Use the same link for GitHub, PyPI, the MCP Registry, WebMCP, Muse, Hugging Face, Zenodo, editor stores and previews.

This measures report size only. Whole-session savings and provider charges are unknown. Use the evidence link for short listings. For Muse, attribute the comparison to the local Code Factory CLI. The hosted connector reads existing summaries.

At the next approved publication, verify the rendered links on GitHub, PyPI, the MCP Registry, Muse, Hugging Face, Zenodo, VS Code, Open VSX, JetBrains, Devin, OpenCode, Codex, Claude Code, DeepSeek Harness, T3 Code and Product Hunt. Keep each channel’s permissions and approval process intact.

<span id="install-all-six-bricks-offline"></span>

### Install the six local bricks offline

Once published, download `code-factory-app-v0.56.1.zip` and its Sigstore bundle from the
[GitHub release](https://github.com/zrk222/code-factory/releases/tag/v0.56.1).
Verify the archive before unpacking it.

```text
python -m sigstore verify identity --bundle code-factory-app-v0.56.1.zip.sigstore.json --cert-identity https://github.com/zrk222/code-factory/.github/workflows/publish.yml@refs/heads/main --cert-oidc-issuer https://token.actions.githubusercontent.com code-factory-app-v0.56.1.zip
```

Unpack the archive and use CPython 3.11 to run
`python factory-app/install.py .factory-app`. The installer verifies the wheel
inventory and installs the core (FactoryLine and AppForge) and four companion
packages into a new environment without a package index. These are six of the
seven product bricks. RED-TEAM is an optional hosted service. The wheels target
Windows x64, Linux x64 with glibc 2.28 or later, and macOS 11 or
later on Intel and Apple silicon. Run `factory doctor --strict` with the new
environment on your PATH. Signed native workers retain their workspace trust
and authorization requirements.

### Editor and plugin candidates 2.1.6

VS Code Marketplace and Open VSX use the same VSIX. JetBrains uses a
separately verified ZIP. Check the OpenCode tarball against its package
manifest and the Muse MCP handshake against its plugin version. Devin,
the session recorder and both LangGraph clients carry the same candidate
version. Public downloads stay on their released versions until accepted.

Use `vscode-v2.1.6+build.1` for both VSIX channels and `jetbrains-v2.1.6` for the ZIP. Both ship as 2.1.6 and link to core 0.56.7. The original VSIX tag points to the withheld 0.56.6 installer. Only the corrected VSIX build is eligible for the one-time 2.1.6 cadence exception. Each channel still requires its protected checks.

### Previous editor exceptions

The owner approved one-time cadence exceptions for core `v0.56.3` on PyPI
and `vscode-v2.1.1` on Marketplace and Open VSX. JetBrains already lists
2.1.1. A separate exception covers only `jetbrains-v2.1.2` for the Live
watcher and legacy startup changes. Preserve both earlier JetBrains uploads.
Each channel still requires its exact tag, approved commit, review and verification.

### Editors 2.0.0

VS Code and Open VSX recover scan results after missed file events.
JetBrains adapts checks to indexing and Power Save Mode and prepares a focused Junie brief. Paid editor features remain off.
The owner-approved cooldown exception applies only to `vscode-v2.0.0` on VS Code
Marketplace and Open VSX and `jetbrains-v2.0.0` on JetBrains Marketplace.
All other release checks and the monthly cap remain in effect.

### Core 0.56.8 candidate

The owner approved a one-time cadence exception for core `v0.56.8` on PyPI.
After the required checks and release authorization, dispatch with `core_only=true`
and `cadence_exception_tag=v0.56.8`.

Verify the package hashes for `factoryline-code-factory==0.56.8` on PyPI before updating the MCP Registry and Hugging Face. Record each channel result separately.

### Core 0.56.7 candidate

The original `v0.56.6` tag stays on the unreleased draft. The owner approved
a separate one-time cadence exception for the corrected core release. Dispatch
with `core_only=true` and `cadence_exception_tag=v0.56.7` after the required checks.

Verify the package hashes for `factoryline-code-factory==0.56.7` on PyPI before updating the MCP Registry and Hugging Face. Record each channel result separately.

### Core 0.56.4 candidate

The candidate package is `factoryline-code-factory==0.56.4`. Dispatch the
protected core publisher with `core_only=true` and `cadence_exception_tag=v0.56.4`
only after the release checks pass. Confirm the PyPI hashes before updating
the MCP Registry and Hugging Face.

The owner approved a separate one-time cadence exception for core `v0.56.4` only.
The `v0.56.3` tag stays intact. Its cadence exception cannot authorize this build.
CI, release review, signatures and the protected PyPI publisher still apply.

### Core 0.56.2

[PyPI](https://pypi.org/project/factoryline-code-factory/0.56.2/) and
[GitHub](https://github.com/zrk222/code-factory/releases/tag/v0.56.2)
carry the released core. See the [Claude Code workaround](OVERVIEW.md) for this version.

### Core 0.56.1

The owner approved a one-time cadence exception for core v0.56.1 only, after all open PRs merge.
Tests, signing and protected publication checks still apply.
Dispatch `publish.yml` from main for the draft with `release_tag=v0.56.1`,
`approved_source_sha` set to its full commit, `core_only=true` and
`cadence_exception_tag=v0.56.1`. Use a fresh build. The automatic tag bridge
does not pass the exception input. Verify GitHub and PyPI before mirroring
the exact wheel to Hugging Face. Verify Meta Muse separately. Verify the registry response against the published wheel. Other platforms keep their normal cadence.
The wheel retains the v4 review files `confirm.md` and `falsify.md` shipped in 0.52.11.

The core wheel and enterprise extra require cryptography 51.0.1 or later in the 51.x series.
After publication, upgrade existing installations with `python -m pip install --upgrade factoryline-code-factory==0.56.1`.
The editor builds keep their independent version numbers.

### Core 0.52.10

The standard wheel and offline app include the [AppForge starters](APPFORGE_EVIDENCE_KIT.md),
[Muse output gate](../specs/meta-connector-rest-v1.md) and Live reporting tile.

### Core 0.52.7 and editor 1.5.0

Core 0.52.7 includes the Q9 static reproduction, sealed PRD intent, tracker
handoffs, mobile and LangGraph evidence, and CI scope reporting. The core-only
publication leaves editor packages on their independent release track.

Core 0.52.6 upgrades the held-out lead hunter to `hunter.v5` (hybrid static
anchors, monolith chunking, expanded Q9 source scope, 1-hop caller context,
deterministic family normalization, and high-precision confirmation), completes
the RED-TEAM MCP CLI (`call`, `submit`, `jobs`, `report`, `drop-zone`, plus
`UNAUTHORIZED` diagnostics), hardens 5-language polyglot First Proof, updates
the `[factory]` extra pins (SpecLine 0.6.1, ForgeLine 0.10.10, HSF 0.6.1,
Prestige 0.9.1), applies Sigstore OIDC release attestations, and updates
`nesbot/carbon` in the Blade test runtime.

Core 0.52.5 includes verified HSF decision receipts, live brick handoffs,
source-role classification for Janitor history leads, and more efficient signed
local OpenGrep execution.

Core 0.52.2 packages the lead hunter source fetcher and the T3 Code mission
projection. The factory extra pins SpecLine 0.6.0, ForgeLine 0.10.9,
HSF 0.6.0 and Prestige 0.9.0. AppForge ships in the core package.

Core 0.52.1 adds The Janitor, sink-coverage review leads, and the Q8 report.
It bundles the local recall observer and Jev evidence review and builds on
the verified assembly handoffs and compiled HSF acceptance in 0.52.0.
The [Cohort B report](evidence/checkpoint-20261130/cohortB-prereg.md)
records both precision passes and the failed second-pass recall gate.
Publish the core wheel and source archive independently of the editor
packages. Check each provider listing for the version currently available.

### Scheduled HSF decisions

A trusted GitHub Actions caller can invoke
`.github/workflows/hsf-scheduled-decision.yml` from a schedule or manual
dispatch on its protected main branch. Pin the reusable workflow to a reviewed
commit when calling it across repositories. The run verifies that the main
checkout matches the triggering commit before loading inputs. Keep the compiled
`.py` artifact and its `.py.sig` sidecar together there, along with the approved Ed25519 public key and the non-secret
JSON object of structured fields. Provide repository-relative paths as
`artifact`, `public_key` and `extracted_input`, and pin each file with the
matching lowercase `*_sha256` input in the reviewed caller. The JSON file
limit is 16 KiB.

HSF 0.6.0 verifies the signature and artifact digest before running the
decision. Read the structured status and reason in the job log. The caller
owns the schedule and branch protection. The reusable workflow requests
read-only repository access and uses zero model credentials.

### Coverage and benchmark notes

Code Factory 0.51.0 includes [signed and sealed static fixture evidence](https://github.com/zrk222/code-factory/actions/runs/46794672701)
for TypeScript, Ruby, Go and PHP, plus a separate Blade runtime control. The
qualification receipt binds its fixture artifacts by SHA-256. See the
[recall and precision evidence](RECALL_PRECISION.md) for the exposed
development cohort, Claude's adjudicated precision, and the previous frozen
recall run. A fresh candidate-wide held-out recall measurement remains open.

### Launch measurement procedure

Capture raw distribution signals before interpreting them. The helper saves
PyPI and, when authenticated through `gh`, GitHub traffic responses in one JSON
receipt. It does not calculate users, conversion, or savings.

```powershell
.\scripts\capture_launch_metrics.ps1 `
  -Campaign "linkedin-launch" `
  -PostUrl "https://www.linkedin.com/posts/..."
```

The output goes to `.factory/launch-metrics/` and records the observation time,
raw sources, and any unavailable source errors. Run it before posting, on the
next day, and after material discussions or posts. Compare dated observations;
do not describe PyPI downloads as unique humans or attribute them to a campaign
without a separate source.

### Release evidence

Release-grade test evidence must come from the protected-main
`signed-receipts.yml` runner. It records the source commit, environment,
dependency versions, exact commands, logs and JUnit digest; any tracked source
change during checks aborts receipt creation.
Each check runs on a separate fresh Actions runner, preventing a test process
from modifying the source inspected by another lane. The aggregation runner
validates each check's GitHub job/step result, source identity and artifact
digests before combining its results. Test/scanner runners have no signing
permissions; only the separate attestor signs, and it never executes repository
code or installs the candidate package.
Publishers verify GitHub artifact
attestation against that exact commit, workflow and main ref, rejecting
self-hosted runners. Local checks are development evidence and cannot replace
this receipt. Attestation establishes provenance, not software correctness.

The [seeded Python AST benchmark](../.github/workflows/audit-benchmark.yml)
reports synthetic development controls and keeps mutation evidence separate.

The release pipeline never treats a queued review, draft listing, uploaded
artifact, or workflow dispatch as a completed publication. Each channel is
reported as published, pending review, blocked, or not configured. Direct
marketplace uploads require their own provider acceptance and approval evidence.

Core and editor artifacts need exact source bindings and channel read-back.
Release preflight requires strict architecture health, prospective cadence,
source review, and protected provider gates. Architecture health reports
remaining lines and bytes for each guarded file. A healthy result means
the candidate meets those limits. Use the measured headroom to prioritize
shrinking the largest modules and keep their limits fixed during that work.

The release-train cap took effect at `2026-09-21T15:01:54Z`, the recorded
commit time when the policy was added. Core admission reads `v*` tags and
published GitHub timestamps. Adapter preflight reads its own immutable
`vscode-v*` or `jetbrains-v*` tags and checks the corresponding editor version;
a core release cannot be counted as an editor release. Each channel retains
the 4-per-30-day limit and 7-day interval. The publish
workflow dispatches only from protected `main`, accepts only an existing draft
release, validates the immutable tag, waits at the protected `pypi` environment,
and marks the GitHub release public only after the approved PyPI publication
succeeds. Set `core_only=true` when uploading the editors independently. The
workflow builds and checks fresh Python distributions and excludes editor
validation and editor assets. Microsoft and JetBrains website uploads keep
their own package and provider checks.

Core releases from v0.52.8 onward require a fresh core-only build and
`approved_source_sha` equal to the draft tag's commit on protected main.
The workflow builds and smokes `code-factory-app-<tag>.zip` with the same
wheel it sends to PyPI and the validated Intel Mac dependency. It signs,
attests and uploads the ZIP to GitHub alongside the distributions.

Use `cadence_exception_tag` only for an existing one-time approval that
matches `release_tag`. The publisher checks the owner and any required
core-only mode, then retains the source- and run-bound preflight receipt.
Leave the input blank for ordinary releases.

The owner approved an expedited, core-only exception for v0.50.1. It is bound
to the candidate tag, owner dispatch, protected PyPI environment, source SHA,
workflow run attempt and expiring receipt. VS Code and JetBrains 1.3.7 use
their separately authorized website uploads and package verification.

The owner approved a one-time cadence exception for v0.51.0 on Dec 2.
Its opt-in applies to the core publication run, bound to the owner dispatch,
source tag, protected PyPI environment and expiring run receipt. Signing,
quality checks and provider publication checks still apply.

Cadence exceptions are disabled after the completed publication of the
previously approved candidates. No automatic or routine exception path is
available for a later release; the 4-per-30-day cap and 7-day minimum remain in
force. Historical exception receipts and already published tags/artifacts are
retained as immutable records; this policy does not change their status.

The owner approved a one-time exception for v0.52.5 on Dec 7, 2026 for GitHub
and PyPI. It requires core-only owner dispatch, the exact source tag, the
protected PyPI environment and an expiring run receipt. The normal build, test
and signing gates still apply.

The owner explicitly approved one additional version-bound exception on
2026-11-21: core 0.50.0 and VS Code/Open VSX/JetBrains 1.3.6 only. It requires
owner dispatch, an explicit version opt-in, exact source/tag/environment/run
bindings and an expiring receipt. The general exception switch stays disabled;
tests, provenance, architecture and publication gates remain mandatory.

### 0.46.0 core agent handoff evidence under Code Factory authority

This release imports explicit agent handoff structure as evidence: typed acyclic
stages, scoped source preconditions, real before/after artifacts, provider-
declared tool and checkpoint hashes, and resume lineage. Code Factory binds
those facts to the current Oracle Contract and rejects drift. The adapter and
its local Proof Worklog are deliberately read-only: they do not run a provider,
execute commands, post to a tracker, inherit agent authority, or make approval,
merge, publication, or deployment decisions.

### 0.45.0 SaaS Reality and unified proof operations

This release adds provider-neutral OAuth/OIDC identity-to-entitlement proof and
unifies Proof Review, RevenueForge, AppForge design contracts, Evidence Memory,
enterprise operations, deterministic policy compilation, Codex metadata
integrity, Graph Ops, MCP, WebMCP, and IDE adapters. Unknown evidence remains
blocked; private provider implementations are not included.

### 0.44.3 Journey proof and audited healing

This release adds Journey Reality, bounded failure capsules, and stateful
workflow proof. Proof-gated healing can remain human-controlled or run in a
supervised automatic mode, but a candidate is accepted only when its positive
proof passes, its negative control fails, and the repairing agent's work passes
an independent audit. Unknown evidence stays unknown. BYOK/local remains the
default, and neither mode grants approval, merge, release, or credential
authority.

### 0.44.2 Intent lineage navigation

This patch makes a verified Forge intent trace easier to inspect in Graph Ops.
Bound adapters now show a compact trace-to-source path and a local **Inspect
source** navigation action that focuses the exact hash-bound Forge ship line.
Missing, malformed, and mismatched bindings keep the source action withheld.
The change remains read-only: it does not run, repair, approve, publish,
deploy, sign, message, or access credentials.

### 0.44.1 Current visuals and transparent outcome model

This patch aligns the public Code Factory surfaces with the current product,
adds role-specific expected outcomes, and publishes one clearly bounded 60-day
personal-use case. Observed activity and modeled capacity remain visually and
textually separated; the case is not a benchmark, guaranteed ROI, or verified
cash saving.

### 0.44.0 First Proof

This adoption release adds a sealed, one-command hollow-test demonstration,
privacy-safe and tamper-evident Proof Cards, and local opt-in activation
milestones with no central telemetry. A 21-day feature pause concentrates work
on reliability and activation; a voluntary Proof Clinic invites ten real
repositories without pre-claiming participants or outcomes.

### 0.43.0 Evidence Supply Line

This release adds an admitted wrapper for any local agent CLI, explicit
independent-validator execution, exact workspace-delta receipts, and immutable
Agent License ingestion. It also adds inert Gauntlet drafts derived from real
repository structure and bounded Claude Code hook traces. The wrapper observes
but does not sandbox the process; drafts cannot execute before human-reviewed
promotion and a separate named admission.

### 0.40.2 MCP Registry metadata hotfix

This hotfix shortens the public MCP descriptor to the registry's declared
description limit. It does not change the local MCP tool surface, runtime
authority, IDE Health observations, or Index Continuity classifications.

### 0.40.1 IDE Health and Index Continuity

The current release adds bounded local JetBrains IDE Health observations and an
explicit Index Continuity baseline/compare path. Runtime samples remain in
memory, while the optional structural baseline stays inside the workspace.
Neither control changes configuration, repairs an index, assigns a root cause,
or predicts a performance result.

### 0.40.0 Intake Grill, Proof-Delta Loop, and Gauntlet

The current release adds source-bound framework, intent, acceptance-evidence,
and external-effects decisions before an optionally intake-required Product
Mission can start. It also blocks a mission retry unless the packet binds a
changed candidate diff and new hash-checked evidence to the latest failed
criterion. Finally, Gauntlet turns a human-written, named set of local E2E
sabotage cases into an expiry-bound, one-run supervised batch and an
offline-verifiable Survival Card. The local MCP and Graph Ops surfaces inspect
these receipts; neither can make decisions or execute work. A Survival Card is
not a production-readiness, security, coverage, performance, cost, token,
quality, or release claim.

### 0.39.1 Official MCP Registry

The Official MCP Registry descriptor makes the existing local, read-only
MCP server discoverable using the public PyPI/`uvx` package entry. It publishes
only after the exact package version and ownership marker are visible from
PyPI. It neither hosts the server nor grants write authority.

### 0.39.0 LangGraph Assurance Bridge

`factory langgraph replay-verify` compares a supplied sealed reference lineage
with a separately recorded resumed lineage. It returns resume parity only when
the supplied transitions match and neither lineage exposes deterministic stale
state, duplicate completed effects, or unsafe parallel writes. A divergence
produces a hash-only incident capsule with Mermaid and a review-only recovery
cone. The open-source bridge also exposes a read-only MCP tool and an opt-in
GitHub Action that writes the same Proof Card from pre-recorded receipts. It
does not invoke LangGraph, mutate checkpoints, replay effects, establish
production resilience, or estimate savings.

On August 31, 2026, the public Marketplace API reported 0.8.20 approved and
listed, no unapproved binary update, and an open upload slot. Listing metadata
was still pending review. The prepared 0.9.0 successor must pass the live
binary-slot gate again in the protected publication workflow.

### 0.42.0 Declared Change Profile and Senior Attention

This release adds a hash-bound, human-declared Change Profile to the existing
independently human-promoted Judgment Capsules and deterministic, read-only Change
Safety Case. It can route novel declared boundaries to Senior Attention without
inspecting source semantics; it cannot infer intent, promote/waive a decision,
run evidence, repair code, approve, merge, publish, deploy, sign, message, or
access credentials.

### 0.8.19 Guardian Core + Engineering Judgment candidate

The JetBrains-only candidate adds bounded local Guardian Core observations plus
the conventional Change Profile handoff for selected Change Lists. It shows
declared attention and decision drift without changing IDE configuration,
running a CLI command outside confirmed actions, or applying a repair.

### 0.41.0 Engineering Judgment Safety Case

The prior release added repository-tracked, independently human-promoted Judgment
Capsules plus a deterministic, read-only Change Safety Case for explicit changed
paths and hash-bound proof receipts. The route is review context only; it cannot
infer intent, promote/waive a decision, run evidence, repair code, approve,
merge, publish, deploy, sign, message, or access credentials.

### Visual Studio Marketplace publisher setup

The package is already bound to publisher `zrk222` and extension name
`factoryline-vscode`. To enable the separately protected marketplace lane:

1. Sign in to the Visual Studio Marketplace publisher portal with the account
   that owns `zrk222`.
2. Create a publisher credential with only **Marketplace (Manage)** scope and
   a bounded expiry. Store it as the `VSCE_PAT` secret in the GitHub Actions
   environment named `vscode-marketplace`; never put it in source, a release
   asset, or a repository-level secret.
3. Create or protect the `vscode-marketplace` environment with the repository's
   normal release reviewers.
4. Dispatch **Publish VS Code Marketplace extension** for the immutable
   release tag, first with `publish=false`. After the green candidate receipt
   is reviewed, dispatch it again with `publish=true` and keep `web_upload=false` for automatic submission.

The workflow verifies the tag-to-commit binding, restores from the lockfile,
runs the OSV audit and tests, seals the VSIX SHA-256, and verifies the sealed
artifact before publication. For automatic submission the protected authorization
job checks that `VSCE_PAT` is present. The protected publication job passes it
to `vsce`. Confirm acceptance with the Marketplace before recording publication.

### 0.36.0 Graph Portfolio and Run Admission

`factory graph portfolio` derives a deterministic structural critical path,
safe proposal-only parallel waves, shared-proof candidates, and explicit
blocker chains from local Graph Ops evidence. `factory admission prepare|verify`
seals and rechecks a short-lived external-run proposal against a Loop Passport,
workspace, graph, budget, paths, approvals, and validity deadline. Graph Ops
renders the status while execution and external-harness authorization remain
disabled. This is not an autonomous runner and does not create a savings claim.

### 0.34.0 Merge Evidence Dossier and Proof Observatory

`factory proofsearch frontier plan|verify` creates and validates a sealed,
non-executing next-evidence plan. It ranks only user-supplied hypotheses by
declared repair-pair separation. Graph Ops renders the decision and keeps
experimentation, workspace changes, approval, merging, publishing, and
deployment locked. No saving or productivity value is inferred.

### 0.32.0 Graph Forensics and ProofSearch

`factory graph forensics` identifies the first semantic divergence and its
causal path from sealed lineage. `factory proofsearch` binds the resulting
proof slice to 2 through 12 supplied candidates, rejects hollow or unsafe
repairs, and selects one deterministic verified winner. Graph Ops displays the
complete Counterfactual Arena while apply, merge, publication, and deployment
remain locked. Paired observations are required for any savings value.

### 0.31.0 E2E proof and Team Pilot readiness

`factory e2e verify` proves an approved positive/negative command pair can
reject the declared failure instead of merely turning green. `factory team-pilot
readiness` hash-binds the five non-secret operating decisions required for a
human-selected, customer-managed reference review. Neither command accepts a
customer, provisions access, collects payment, or claims a managed service.

### 0.30.0 plan-to-proof and design review

`factory plan verify` turns a human-approved agent plan into a strict local
review contract. It compares exact plan paths and declared tests with a changed
diff, routes deep work to a named reviewer, and writes explicit Proof Debt for
human triage. The optional GitHub workflow publishes one neutral, commit-bound
advisory Check; it does not approve, merge, execute tests, invoke a provider,
or turn a plan into authorization.

The optional Prestige Design Review lane adds a purpose-led design brief and
visible review artifacts for hierarchy, responsive behavior, affordances,
consistency, and declared design tokens. It is evidence for a reviewer, not a
conversion claim, an accessibility certification, or a production-readiness
claim.

### 0.29.0 review-stack compatibility

The bundled VS Code and JetBrains adapter copy now explains the optional GitHub
Proof Review workflow. The workflow can coexist with CodeRabbit or another AI
reviewer without a vendor credential or comment becoming proof. The local
extensions remain local-first and do not gain approval, merge, source-write, or
model authority.

### 0.28.0 product surfaces

Proof Review, Verified Repair Sandbox, and Workspace Load Advisor are available
in the JetBrains adapter. They produce bounded local review packets and never
edit code, invoke a model, access credentials, or certify runtime isolation.

### Verifier Plane (0.27.0)

The Verifier Plane is release-visible but not a release authority. Its receipts
prove supplied local byte bindings, declared independent identities, and
deterministic checks. Runtime isolation, egress policy, and credential handling
remain separately evidenced by an external supervised runner.

### Contradiction gate (0.26.0)

`factory cdte scan` detects architecturally incompatible NFR pairs before any
code is generated, by deterministic lookup over a decision table. No model is
called. Analysis is tiered `measured` / `modeled` / `structural`, and a modeled
analysis whose inputs are absent is withheld rather than estimated. Critical and
high severity conflicts engage the fail-closed boundary and pause the line at
`nfr_conflict`.

### Habituation gate (0.26.0)

`factory habituation status` calibrates the human approval signal against each
reviewer's own baseline and escalates: surface, second approver, fail closed.
Blocking is refused until blind-spot re-review outcomes correct the proxy.
Public exports carry distributions only, never per-reviewer rows.
