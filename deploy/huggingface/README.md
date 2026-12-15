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

**Code Factory 0.51.0 · Broader code coverage. Findings you can verify.**

Explore the local review workflow and its reproducible TypeScript, Ruby, Go and
PHP qualification. The preview shows how to trace findings to source and use
Code Factory's evidence in your editor. A local run passed 123 tests
covering recall scoring, paired CodeQL evidence and retention.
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
| SpecLine | Requirements and acceptance checks |
| ForgeLine | Scoped changes and challenged checks |
| FactoryLine | Recorded evidence, visible gaps and human review |

CodeRabbit can consume completed neutral GitHub Check output when configured. PR 354 adds a bounded, read-only Devin evidence profile. Other tools can hand off repository work for local CLI review; native Blitzy or Mastra integration is not claimed.

## Try a local check

```sh
python -m pip install factoryline-code-factory==0.50.1
factory first-proof --root .
```

First Proof uses a generated sandbox to check the demonstration, not your repository. Define your own scope, policy and checks before relying on a repository audit.

### RED-TEAM · 25-tool MCP security suite

The optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) checks whether the private service lists all 25 tools. Track a job in Code Factory Live, retrieve its brief and compare redacted reports in Graph Ops. Local proof works without a service key.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [Request free access](mailto:rick@sudhi.app?subject=Code%20Factory%20RED-TEAM%20free%20access%20request).

## Versions and limits

Core 0.50.1 addresses Stripe credential and MD5 detection. Core 0.50.0 has a versioned Zenodo archive.
VS Marketplace lists the 1.3.6 VSIX. JetBrains accepted the 1.3.6 submission
for review. [Release channels](https://github.com/zrk222/code-factory/blob/main/docs/RELEASE_CHANNELS.md).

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
- [Client setup and boundaries](https://github.com/zrk222/code-factory/blob/codex/coordinator-crash-controls-20261120/docs/AI_CLIENTS.md)
- [CodeRabbit handoff](https://github.com/zrk222/code-factory/blob/codex/coordinator-crash-controls-20261120/docs/CODERABBIT_INTEROP.md)
- [Teams operations manual](https://github.com/zrk222/code-factory/blob/main/docs/ENTERPRISE_TEAMS_OPERATIONS.md)
- [PyPI package](https://pypi.org/project/factoryline-code-factory/)
- [GitHub release](https://github.com/zrk222/code-factory/releases/latest)
- [Zenodo collection](https://doi.org/10.5281/zenodo.21381405)
