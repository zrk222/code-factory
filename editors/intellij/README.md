# FactoryLine for JetBrains IDEs

**Review a change in Android Studio, IntelliJ IDEA or PyCharm.**
[Try the checkout example in your browser](https://zrk222.github.io/code-factory/playground/#first-proof) or [install the CLI and plugin](#install).
FactoryLine AI Proof 2.1.6 lists Android Studio Otter 2025.2.1 and later.

1. Open a trusted local Git project with an edit. **Tools → FactoryLine → Run First Proof** checks setup.
2. Choose **Review Current Diff** from the same menu. Pick a changed file and check what evidence applies.
3. For a Kotlin button that should enable at three items, test two, three and four with your project runner. Recheck the diff after the fix. A local review alone cannot establish device behavior.

**Lower API costs with shorter reports.** On one Codex installation, 1,590 briefs
contained **59,939,119 fewer tokens** than full reports. At $2 per million
input tokens, that could save **$119.88** if every brief replaced a full report.
[See the 30-day projection and pricing assumptions](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#api-cost-estimates).
Subscription quotas vary and fixed fees may stay the same.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

Share the verdict with Junie and open the full report for details. In a three-report CLI sample, CF briefs used [35,253 fewer input tokens](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session) (36,124 to 871) and kept every verdict.

Your change is ready for a closer look. Open the current diff or active file,
follow the local findings and evidence, and choose your next repair. Keep an
agent handoff inside one selected Change List, then bring it back for review
before deciding what to apply. FactoryLine keeps that decision with you.

Catch AI-generated tests that could never fail — before review. FactoryLine keeps local review evidence beside your code: see what changed, which evidence is available, what remains unproven, and the next review step.

**[Explore the Code Factory preview](https://github.com/zrk222/code-factory/blob/main/docs/PREVIEW.md)** ·
[Read the Prestige design review (3-page PDF)](https://github.com/zrk222/code-factory/blob/main/docs/assets/prestige-design-review.pdf)

Use the tool window to follow a change from its diff to a local receipt.
The preview shows what the companion tools add, from acceptance checks
and compiled rules to mobile build evidence. The PDF pairs a strict
critique with phone captures of the same page.

## Review the change in front of you

1. Open **Tools > FactoryLine > Run First Proof** and confirm the workspace. This is a local setup demonstration, not a repository assessment.
2. To assess the repository, run `factory scan --root .` from the project.
3. In **Proof Review**, choose **Review Current Diff** or **Review This File**. Inspect structured findings, changed paths, unproven claims, and the suggested next action. Open a changed file, copy a handoff brief, or save a local JSON, Markdown, and Mermaid review packet.

A readable receipt is not automatically trusted: it remains unassessed until a verification path checks it. Missing, stale, unavailable, or unbound evidence stays incomplete. Proof Review analyzes local evidence; it does not run tests or decide whether a release is ready.

## Keep the editor responsive

New CLI checks reserve one logical CPU where possible. Indexing halves
the remaining budget. Power Save Mode limits a new check to one worker.
Overlapping checks receive a smaller share when they start. The core can
lower this again for available memory, CPU load or configured worker limits.
These are cooperative CF worker limits, not OS reservations. They never change
IDE indexing settings, the JVM or an existing process.

## Review one item at a time

In **Proof Review → Focus**, use Previous and Next to move through the
highest-priority findings, then unproven claims. The bar shows your reading
position. Only the matching verified retry in Live earns repair credit.
**Copy for Junie** copies one bounded item and its review digest. Inspect
it before sharing. Junie does not receive the full report, run tests or make
edits through this button. **Details** loads the original JSON on demand.

## Keep an AI repair inside scope

In **Repair Sandbox**, select one native Change List to create a hash-bound Scope Passport. Copy its sealed **AI Agent Proof Mission** into Junie or another coding agent yourself, then bring the returned Change List back for review. Candidate patch paths can be checked against the sealed scope. Independent verification and the human decision to apply remain separate steps.

Junie is supported, not required. FactoryLine provides a local guide and an optional project pack; it does not start or message Junie, read its chat, or treat an agent's completion claim as approval. Installing the pack is an explicit, conflict-safe project-file action.

Use FactoryLine when you want to turn an outcome into a buildable starting point or review AI and teammate changes with evidence. Open **Graph Ops** for the local evidence path, use **PRD Grill** with `factory prd grill PRD.md --root . --mode quick` to clarify requirements, and inspect **Proof Debt** in Plan-to-Proof Review. Star Code Factory on GitHub if the workflow helps.

## Local evidence, human release decisions

The adapter invokes the configured local `factory` executable after workspace confirmation. It does not upload project source or receipts, sign artifacts, or approve, publish, or deploy a release. Use your coding agent and analyzer as usual; FactoryLine displays the local evidence returned by its supported review commands.

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).

## Saved workspace contents

Local commands and Studio read files from disk. Before starting them, FactoryLine
waits for pending VFS writes on IDEs that support asynchronous persistence (2026.2+),
on a background thread outside read/write actions. Preparation failures block the
launch and appear in the existing result or failure message. The 2025.2 baseline
remains supported. Unsaved editor buffers are not saved or modified; save edits
before a command if they should be included. This preparation does not freeze the
workspace against subsequent edits. See the [JetBrains VFS persistence guidance](https://plugins.jetbrains.com/docs/intellij/virtual-file.html).

## Install

Install the local CLI from PyPI or the
[Code Factory 0.56.8 release](https://github.com/zrk222/code-factory/releases/tag/v0.56.8),
then configure the workers your project needs.

In the Junie panel, preview the updated project manifest before installing it.
The opt-in pack provides project guidance, local MCP registration and a read-only
proof reviewer. Use `factory junie manifest --root . --json` to inspect its
paths and hashes.

1. Install the Code Factory CLI in the Python environment your JetBrains IDE uses.
2. Install **FactoryLine AI Proof** from the [JetBrains Marketplace](https://plugins.jetbrains.com/plugin/33009-factoryline-ai-proof) and restart the IDE.
3. Open the **FactoryLine** tool window or **Tools > FactoryLine**. If `factory` is not discoverable, set its absolute executable path under **Settings > Tools > FactoryLine**.
4. Use **Run First Proof** to check local setup; run `factory scan --root .` when you want a repository assessment.

For an offline installation, use a verified plugin ZIP from a matching FactoryLine release and choose **Install Plugin from Disk...**.

## Local development

Run the plugin's scoped release gate:

```powershell
.\gradlew.bat guardianReleaseGate
```

The ZIP is written to `build/distributions/`. `runIde` opens a sandboxed IDE for manual inspection.

## Platform and guides

The plugin targets the IntelliJ Platform 2025.2 baseline and is verified for IntelliJ IDEA, PyCharm, WebStorm, Rider, CLion, GoLand, RustRover, and DataGrip.

- [Junie workflow](../../docs/JUNIE_FACTORYLINE.md)
- [Verified Repair Sandbox](../../docs/REPAIR_SANDBOX.md)
- [GitHub Proof Review](../../docs/GITHUB_PROOF_REVIEW.md)
- [Marketplace release process](../../docs/JETBRAINS_MARKETPLACE.md)
