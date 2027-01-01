# Code Factory preview

Follow a feature from idea to working app, or skip to the [test challenge](#would-your-test-catch-the-break) to audit a change you already have.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

**Two people try to book the last spot. Can both succeed?**
What would tell you the bug is fixed? Follow the reservation from the
product brief to a test that can catch the failure, then see the working app.

**[Watch Sidecourt in 88 seconds, with captions](https://zrk222.github.io/code-factory/sidecourt/)** ·
[Try a checkout bug in your browser](https://zrk222.github.io/code-factory/playground/#first-proof) ·
[Open the Prestige design review (PDF, 3 pages)](assets/prestige-design-review.pdf)

## Code Factory Live

Watch the **Check** station light up as Codex hands a quality check to ForgeLine. In your own project, select **Prepare**, **Check**, **Prove** or **Receipt** to learn what each step does. Follow the arrow to the active tool, then open the result to see what it found.

<p align="center">
  <a href="assets/code-factory-live.png">
    <picture>
      <source media="(prefers-reduced-motion: no-preference)" srcset="assets/code-factory-in-action.png">
      <img src="assets/code-factory-live.png" width="560" alt="Code Factory Live shows Codex handing QA to ForgeLine with Check lit on the factory line">
    </picture>
  </a>
  <br><em>Live capture · Codex to ForgeLine · Time-lapse</em>
  <br><a href="assets/code-factory-in-action.png">Watch the line (animated PNG)</a> · <a href="assets/code-factory-live.png">See the full dashboard (still PNG)</a>
</p>

[Open Live in your editor](AI_CLIENTS.md#live-brick-activity) ·
[See measured results](SAVINGS_TRACKER.md#codex-and-claude-code)

## Would your test catch the break?

[![A Boolean check passes even when checkout charges for shipping. A free-shipping assertion catches the broken checkout.](assets/first-proof-live-demo.gif)](OVERVIEW.md#run-the-demo-yourself)

First Proof runs a passing test against a deliberately broken implementation.
If the test stays green, the proof card shows the missed behavior. Strengthen
the assertion, run it again and compare the two cards.
[Inspect a real card](assets/first-proof-demo-proof-card.json) or
[verify it offline](OVERVIEW.md#verify-a-proof-card-offline).

## Can someone actually use the screen?

The example scored **93/100** in a source audit. On a phone, the first capture
showed almost none of the page. After the animation settled, the content
appeared. A strict critique also flagged three issues. Each check answered
a different question.

[Read the illustrated review](assets/prestige-design-review.pdf) to see both
frames and a slider that changed the score by 12 points without changing a
pixel in the sample. Page three proposes checks for a future version.
The PDF combines tool output and reviewer analysis of one HTML page.

## What each brick hands to the next reviewer

| Your question | Tool and output |
| --- | --- |
| What counts as done? | **SpecLine** records constraints, acceptance checks and the evidence each requirement needs. |
| Did the patch stay in scope? | **ForgeLine** checks the diff and tests against the approved plan and records the challenge result. |
| What happens exactly at the limit? | **HSF** compiles decision tables, tests their boundary rows and ties the artifact to the source table. |
| Could this test miss the bug? | **FactoryLine** challenges tests, scans changes and records findings, coverage limits and proof cards. |
| Can people see and operate the controls? | **Prestige** checks design tokens, layout and interaction cues. Compare the critique with browser captures. |
| Which build ran on the device? | **AppForge** links a starter project, build identity, device evidence and a submission checklist. |
| What changed after a security repair? | The optional **RED-TEAM** bridge retrieves authorized reports from a private service for before-and-after review. |

## What does Muse give the reviewer?

[Open the Code Factory for Muse preview](https://cf.wizeme.app/meta-connector/) ·
[Install the native plugin](MCP_REGISTRY.md#code-factory-in-muse)

Ask **“Can I rely on this check for the change I’m reviewing?”** In Muse Code,
run `/verify-work`. One brief brings together the Git revision, receipt digest,
expiry, findings, missing checks and next action. Reuse a matching result.
After a change, verify the updated files before relying on the old result.

In the linked Meta connector, ask for the latest submitted audit and compare
its commit with your branch. You can inspect findings, coverage and repair
steps without giving the connector access to your checkout.

## Follow the work in your editor

**Lower API costs with shorter reports.** On one Codex installation, 1,590 briefs
contained **59,939,119 fewer tokens** than full reports. At $2 per million
input tokens, that could save **$119.88** if every brief replaced a full report.
[See the 30-day projection and pricing assumptions](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#api-cost-estimates).
Subscription quotas vary and fixed fees may stay the same.

<!-- cf-live-sample -->
**Run the audit locally. Send your agent the brief.** Code Factory’s deterministic local checks use **zero model tokens**. The receipt records what ran, the inputs, the verdict and any gaps. Open the full report when you need the details.

Across 85 distinct reports from Codex and Claude Code, CF briefs took **26,219 tokens** versus **2,172,470** for full JSON. That’s [2,146,251 fewer report tokens (98.8%)](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#codex-and-claude-code). Agents and optional model reviews still use tokens.

[Compare the same two reports in Codex, Claude Code and Antigravity](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#three-editor-checkpoint). The briefs used 3,116 tokens versus 5,247 for the full reports in a local adapter test.

**35,253 fewer input tokens across three reports.**
In a [tracked Code Factory session](SAVINGS_TRACKER.md#tracked-session),
the briefs used 871 tokens instead of 36,124. The shortest route to a
decision still showed the blocked check. This measures the reports alone.

Open **Code Factory Live** to follow active files, handoffs and outstanding
checks. Use **Graph Ops** to trace a result to its inputs and see what
needs another run. Missing evidence stays visible. You decide what ships.

[Use the walkthrough](OVERVIEW.md) · [Set up your editor](AI_CLIENTS.md) ·
[Inspect coverage limits](RECALL_PRECISION.md) · [Browse product captures](PRODUCT_VISUALS.md)

<details>
<summary>Capture notes for publishers</summary>

Paths below are relative to [docs/assets](assets/).

Public product surfaces use only the assets listed in
[the visual guide](PRODUCT_VISUALS.md). The guide covers the FactoryLine identity
asset and exact product captures. They document observed behavior. Evaluate
performance, savings and release readiness separately.

`first-proof-live-demo.gif` is the GitHub lead visual. It shows the two test
outcomes from the bundled First Proof run. `first-proof-demo-proof-card.json`
is the CLI's shareable card, and `github-social-preview-1280x640.png` is the
matching share image.

`marketplace/graph-ops-forensics.png` shows lineage, a forensic finding,
first divergence, recovery preview, guarded actions, and the next action.
`marketplace/graph-ops-proofsearch.png` shows candidate comparison.
`marketplace/factoryline-0.44-live-dashboard.jpg` shows Graph Ops
telemetry and evidence-backed next actions for a real local Assembly.
`marketplace/graph-ops-audit-results-0.46.9.png` shows the updated audit
results panel with labeled evidence states and individual JUnit test cases.
`marketplace/graph-ops-live-annotated.png` adds explanatory callouts to that
capture as a supplement; the original remains available for exact UI review.
`marketplace/factoryline-jetbrains-0.44-all-controls.jpg` shows the current
JetBrains control surface for proof, assemblies, receipts, Change Lists,
workspace analysis, and the local meter.
`marketplace/factoryline-jetbrains-0.44-in-action.jpg` shows the current
JetBrains plugin completing a local First Proof.
`marketplace/factoryline-60-day-personal-case-study.png` visualizes one
observed 60-day local Codex case and a separately labeled capacity model.
`marketplace/code-factory-60-day-personal-case-study.png` is the same bounded
case-study evidence with the public Code Factory brand for GitHub, Hugging Face,
Product Hunt, Zenodo, Open VSX, and social distribution.
The remaining captures retain
current feature-specific walkthroughs. `marketplace/factory-studio-mvp-1280x800.png` shows the outcome-first local MVP
path and explicit local-only boundary. `marketplace/graph-ops-studio-1280x800.png`
shows the Graph Ops evidence path, including an incomplete proof state rather
than a simulated success. `factoryline-logo-480.png` is the current identity
asset used beside these product captures.

`verify-policy.gif` remains a command demonstration for technical
documentation. The SVG workflow diagrams are technical documentation assets;
do not present them as product screenshots or Marketplace media.

</details>
