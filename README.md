# Code Factory

**Ship AI code with confidence.** See what your tests actually prove. Code
Factory keeps your source and release decisions local.

```text
uvx --from factoryline-code-factory factory first-proof
```

A sample free-shipping feature breaks. Its test still passes. The proof
shows both outcomes and gives you a shareable card.

[Try it without installing](https://zrk222.github.io/code-factory/playground/#first-proof) ·
[**Code Factory 0.51.0**](https://github.com/zrk222/code-factory/releases/tag/v0.51.0) ·
[Start here](docs/START_HERE.md) · [Package licensing](docs/commercial-model.md) ·
[Release channels](docs/RELEASE_CHANNELS.md)

## What changed in 0.51.0

**Broader code coverage. Findings you can verify.** This major quality-engineering
update adds cross-file TypeScript controls, improves Ruby, Go and PHP source
intake, and follows up on `.phtml` with configured OpenGrep workers. Native
verification matched 541 annotated fixture findings and checked all 65
reviewed detector-removal controls.

Blade runtime fixtures track inputs across dynamic and nested includes.
The [recall and precision evidence](docs/RECALL_PRECISION.md) gives the
development results and a local run of **123 passing recall-verification
tests** covering scoring, paired CodeQL evidence and retention.

| I want to… | Start here |
| --- | --- |
| Check my AI-generated PR | [Review the change and its proof](docs/GITHUB_PROOF_REVIEW.md) |
| Scan my Django app | `uvx --from factoryline-code-factory factory scan --static-only` |
| Prove my tests can fail | [Challenge a test locally](docs/FIRST_USE.md) or select **Prove this test can fail…** in VS Code |
| See inline findings | [Scan the current file in VS Code](editors/vscode/README.md) |

Review the findings, repair the code, and rerun your tests and affected checks.
Quick scan reads Python source without running your project. Deep scan adds
applicable evidence lanes and shows what was unmeasured. Native analysis for
JavaScript, shell, and other languages needs configured workers. A clean static
scan does not establish runtime coverage. Missing evidence stays **INCOMPLETE**.

`factory --help` shows the common paths; `factory --help-all` lists the full CLI.
`factory guide` helps you choose the next step.
The [quick guide](docs/START_HERE.md) explains scan results and CI options.
Code Factory does not certify software.

## The five bricks

Code Factory is five installable bricks. The core works on Python 3.10+.
The full `[factory]` install requires Python 3.11+.

| Brick | Answers | First command |
| --- | --- | --- |
| **FactoryLine** (this core) | What was actually checked, and what next? | `factory scan --root .` |
| **[SpecLine](https://github.com/zrk222/code-factory-1-spec)** | What needs to be true? | `specline strict <feature>` |
| **[ForgeLine](https://github.com/zrk222/code-factory-2-forge)** | Is the code built and tested to that spec? | `forge architect <feature> <ssat>` |
| **HSF** (Harness Software Factory) | Do the selected rules run the same way every time? | `hsf compile specs/<feature>.yaml` |
| **Prestige** | Which design findings should reviewers inspect? | `prestige score smoke/<feature>.ui` |

AppForge (app and mobile delivery) runs inside the core, not as a separate brick.

[Install the full toolchain](docs/START_HERE.md#install-the-full-toolchain) or see
the [proof workflow](docs/PROOF_REVIEW_WORKFLOW.md).

![The Code Factory operational proof loop](docs/assets/operational-proof-loop.svg)

## Product walkthrough

![Graph Ops and Factory Studio](docs/assets/marketplace/graph-ops-studio-1280x800.png)

## Reference

[Runtime assurance](docs/RUNTIME_ASSURANCE.md) ·
[GitHub review](docs/GITHUB_PROOF_REVIEW.md) ·
[Release channels and publication evidence](docs/RELEASE_CHANNELS.md) ·
[Changelog](CHANGELOG.md) ·
[Audit condition inventory](docs/AUDIT_CONDITION_INVENTORY.md) ·
Historical [repository self-audit receipt](evidence/self-audit/quality-reassessment-2026-10-04.json) ·
[Commercial availability](docs/COMMERCIAL_PACKAGING.md) ·
[Documentation index](docs/DOCUMENTATION_INDEX.json)

If Code Factory helps you, a GitHub star helps others find it.

<!-- mcp-name: io.github.zrk222/code-factory -->
