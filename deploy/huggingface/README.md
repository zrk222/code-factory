---
title: Code Factory
emoji: 🏭
colorFrom: yellow
colorTo: gray
sdk: static
app_file: index.html
thumbnail: https://raw.githubusercontent.com/zrk222/code-factory/main/docs/assets/github-social-preview-1280x640.png
tags:
  - developer-tools
  - ai-agents
  - devops
  - software-quality
  - design-review
  - ui-quality
  - mcp
  - model-context-protocol
  - cursor
  - opencode
  - local-first
pinned: false
license: apache-2.0
short_description: Polyglot code evidence for AI-assisted teams.
---

# Code Factory

**Would your test catch a shipping charge on a qualifying $60 order?**
Try the checkout example in this Space, then compare the original and broken versions.
[Run a first check in your editor](https://github.com/zrk222/code-factory/blob/main/docs/START_HERE.md#start-in-your-editor) when you are ready to try your own code.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

**Lower API costs with shorter reports.** On one Codex installation, 1,590 briefs
contained **59,939,119 fewer tokens** than full reports. At $2 per million
input tokens, that could save **$119.88** if every brief replaced a full report.
[See the 30-day projection and pricing assumptions](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#api-cost-estimates).
Subscription quotas vary and fixed fees may stay the same.

<!-- cf-live-sample -->
**Run the audit locally. Send your agent the brief.** Code Factory’s deterministic local checks use **zero model tokens**. The receipt records what ran, the inputs, the verdict and any gaps. Open the full report when you need the details.

Across 85 distinct reports from Codex and Claude Code, CF briefs took **26,219 tokens** versus **2,172,470** for full JSON. That’s [2,146,251 fewer report tokens (98.8%)](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#codex-and-claude-code). Agents and optional model reviews still use tokens.

A short brief can leave more room for code in your next prompt. In a three-report CLI sample, CF briefs used [35,253 fewer input tokens](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session) (36,124 to 871) and kept every verdict.

[Compare the same two reports in Codex, Claude Code and Antigravity](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#three-editor-checkpoint). The briefs used 3,116 tokens versus 5,247 for the full reports in a local adapter test.

**Would your tests catch a broken feature?**

Break a checkout rule in the browser and see which assertion catches it.
Then follow a real booking app from its brief to a working build.

[Preview the complete workflow](https://github.com/zrk222/code-factory/blob/main/docs/PREVIEW.md) ·
[Read the Prestige design review (PDF, 3 pages)](https://github.com/zrk222/code-factory/blob/main/docs/assets/prestige-design-review.pdf) ·
[Read the verification results](https://github.com/zrk222/code-factory/blob/main/docs/RECALL_PRECISION.md#recall-harness-verification).

**[Open the preview](https://huggingface.co/spaces/zrk222/code-factory)** ·
[Source](https://github.com/zrk222/code-factory) ·
[Release availability](https://github.com/zrk222/code-factory/releases)

[Historical per-language results and limits](https://github.com/zrk222/code-factory/blob/main/docs/evidence/polyglot-readiness-round7.json).

## Watch the workflow

- **[Sidecourt, 88 seconds](https://zrk222.github.io/code-factory/sidecourt/)**. Follow a booking rule from the product brief through a repaired test to a working app in two browsers. English captions included.
- **WMM build story, 57 seconds.** How Code Factory helped assemble a real product. Screens use example data; this is not a customer case or certification.
- **Proof-layer how-to, 1:45.** Approved inputs, proof-plan execution and receipt inspection using PR 354 source. Command templates and reformatted local fixture results, not a screen recording or live Devin session.

All three videos are embedded in the preview.

## From requirement to review

| Step | What it provides |
| --- | --- |
| SpecLine | A testable requirement and its acceptance checks |
| ForgeLine | A patch checked against the approved scope and challenged tests |
| HSF | Compiled decision tables with boundary cases and drift checks |
| FactoryLine | A scan, a test challenged with a deliberate break and a reviewable proof card |
| Prestige | A design critique to compare with rendered screens and interaction checks |
| AppForge | Mobile starters, build identity, device evidence and submission checks |
| RED-TEAM | Optional authorized reports from a private service for comparison after a repair |

Follow active checks and handoffs in Code Factory Live. Use Graph Ops to
inspect receipt history and see which evidence still needs to be collected.

CodeRabbit can consume completed neutral GitHub Check output when configured. PR 354 adds a bounded, read-only Devin evidence profile. Other tools can hand off repository work for local CLI review; native Blitzy or Mastra integration is not claimed.

## Try a local check

```sh
python -m pip install factoryline-code-factory==0.56.8
factory first-proof --root .
```

First Proof uses a generated sandbox to check the demonstration, not your repository. Define your own scope, policy and checks before relying on a repository audit.

### RED-TEAM · 25-tool MCP security suite

The optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) checks whether the private service lists all 25 tools. Track a job in Code Factory Live, retrieve its brief and compare redacted reports in Graph Ops. Local proof works without a service key.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [Request free access](mailto:rick@sudhi.app?subject=Code%20Factory%20RED-TEAM%20free%20access%20request).

## Versions and limits

[Code Factory 0.56.8](https://github.com/zrk222/code-factory/releases/tag/v0.56.8)
is the core used in the install example. Editor packages ship separately.
[Release channels](https://github.com/zrk222/code-factory/blob/main/docs/RELEASE_CHANNELS.md).

The Proof Agent runs a human-approved signed plan and records evidence. It does not approve its result. Signed-observation checks verify a recorded binding, not code correctness or release readiness. Local tests do not establish live provider support or marketplace availability.

The default static scan analyzes Python. Other native analysis requires
configured workers. Check the result status and audited file count, even when
the command exits 0. This static preview does not scan or upload your repository.

## Package licensing

The core and all four companion wheels declare MIT OR Apache-2.0.
The full toolchain requires Python 3.11+. See the
[package license matrix](https://github.com/zrk222/code-factory/blob/main/docs/commercial-model.md).

## Go deeper

- [PR 354 source and review](https://github.com/zrk222/code-factory/pull/354)
- [Client setup and boundaries](https://github.com/zrk222/code-factory/blob/main/docs/AI_CLIENTS.md)
- [CodeRabbit handoff](https://github.com/zrk222/code-factory/blob/main/docs/CODERABBIT_INTEROP.md)
- [Teams operations manual](https://github.com/zrk222/code-factory/blob/main/docs/ENTERPRISE_TEAMS_OPERATIONS.md)
- [PyPI package](https://pypi.org/project/factoryline-code-factory/)
- [GitHub release](https://github.com/zrk222/code-factory/releases/latest)
- [Zenodo collection](https://doi.org/10.5281/zenodo.21381405)
