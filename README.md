# Code Factory

[![PyPI](https://img.shields.io/pypi/v/factoryline-code-factory?color=2563eb&label=PyPI)](https://pypi.org/project/factoryline-code-factory/)
[![Python](https://img.shields.io/pypi/pyversions/factoryline-code-factory?color=0f766e)](https://pypi.org/project/factoryline-code-factory/)
[![CI](https://github.com/zrk222/code-factory/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zrk222/code-factory/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-b45309)](LICENSE)

**Your tests pass. Would they catch a broken feature?**
Code Factory is a local proof layer for teams shipping AI-assisted code.
See what your tests actually catch, then carry the evidence from requirements
through build, design and release review.

[![First Proof demo. A broken checkout still passes a Boolean check. The free-shipping assertion catches the same break.](docs/assets/first-proof-live-demo.gif)](docs/OVERVIEW.md#run-the-demo-yourself)

[Try it in your browser](https://zrk222.github.io/code-factory/playground/#first-proof) ·
[Run the demo and inspect its proof](docs/OVERVIEW.md#run-the-demo-yourself) ·
[Download Code Factory](https://github.com/zrk222/code-factory/releases/latest)

With [uv](https://docs.astral.sh/uv/) installed, run the same built-in demo:

```sh
uvx --from factoryline-code-factory factory first-proof
```

For an existing Python project with pytest, use First Proof on your own tests:

```sh
uvx --from factoryline-code-factory factory first-proof --mine
```

First Proof runs the change in a temporary copy and saves a shareable proof
card. If it helped you catch a gap, [star Code Factory on GitHub](https://github.com/zrk222/code-factory).

**Try the same idea on a decision rule.** In the five-brick example, changing
`>= 75` to `> 75` flips an approval at exactly 75. The decision test catches
it, and FactoryLine verifies the evidence. [Run the five-brick example](docs/OVERVIEW.md#run-the-five-brick-workflow).

By default, Code Factory keeps your source and release decisions local.
Opt-in model review sends selected code context to the configured provider.

Run a reviewed JavaScript or TypeScript proof with the [JavaScript example](examples/first-proof-js)
or the [TypeScript example](examples/first-proof-ts). Node 22 and the factory extra
run the test against one declared change in a temporary copy.

```sh
uvx --python 3.11 --from 'factoryline-code-factory[factory]' factory first-proof --root examples/first-proof-ts --typescript-manifest mutant.json
```

In [T3 Code](docs/T3_CODE.md), run First Proof and follow live brick activity beside the thread.

## Who benefits

| If you | Start with | What you can inspect |
| --- | --- | --- |
| **Review AI-assisted PRs** | `factory first-proof --since origin/main` | A deliberate break test for changed code and a [GitHub job summary](docs/GITHUB_PROOF_REVIEW.md#check-your-tests-on-every-pull-request) your reviewer can read. |
| **Own engineering quality or release evidence** | `factory scan . --strict` and [Proof Review](docs/PROOF_REVIEW_WORKFLOW.md) | What was checked, where evidence is missing, and which receipts support the result. |
| **Build a product with a small team** | [Product Missions](docs/PRODUCT_MISSIONS.md) and the five bricks below | Acceptance criteria, tested behavior, compiled decisions and design evidence tied to one mission. |
| **Build in multiple languages or inside T3 Code** | [Runtime examples](docs/OVERVIEW.md#who-benefits) and [T3 setup](docs/T3_CODE.md) | Proof for supported runtimes and a result bound to the worktree's checkpoint. |

`factory --help` shows the common paths, and `factory guide` helps you choose
the next step. The [quick guide](docs/START_HERE.md) explains scan results and
CI options.

## The five bricks

Start with First Proof. For a full mission, SpecLine records intent, ForgeLine
checks the build against it, HSF compiles recurring decisions, Prestige checks
design, and FactoryLine ties the evidence together. AppForge packages the
delivery evidence for app and mobile releases.
The core works on Python 3.10+. The full `[factory]` install requires Python 3.11+.

| Brick | What it gives you | First command |
| --- | --- | --- |
| **FactoryLine** (this core) | Proof that your tests can fail, a security scan, and a plain list of what was and was not checked | `factory` |
| **[SpecLine](https://github.com/zrk222/code-factory-1-spec)** | A strict, reviewable spec of what must be true before code is written | `specline strict <feature>` |
| **[ForgeLine](https://github.com/zrk222/code-factory-2-forge)** | Code built and tested against that spec, with the diff checked against the approved plan | `forge architect <feature> <ssat>` |
| **HSF** (Harness Software Factory) | Business rules compiled into decision tables that give the same answer every run | `hsf compile specs/<feature>.yaml` |
| **Prestige** | Design findings ranked for reviewers, from readiness to visual proof | `prestige score smoke/<feature>.ui` |

AppForge (app and mobile delivery) runs inside the core.
[Install the full toolchain](docs/START_HERE.md#install-the-full-toolchain) or see
the [proof workflow](docs/PROOF_REVIEW_WORKFLOW.md).

![The Code Factory operational proof loop](docs/assets/operational-proof-loop.svg)

## What the evidence covers

First Proof tests a deliberate break in a defined scope. Scans report their
coverage and mark missing evidence `INCOMPLETE`. Review leads need human
review, and release decisions stay with your team. Software certification
requires a separate assessment.

Q8 combined review leads reached 81 of 120 registered cases and missed the
preregistered 80% target. Confirmation reached the fixed lines in [30 of 120 registered cases](docs/evidence/q8-lead-hunter/hunter-confirmed.json).
Reviewers judged 277 of 310 model-confirmed lines
correct within that subset. See the [Q8 receipt](docs/evidence/heldout-recall-results-20261206-q8.json)
and [recall and precision methods](docs/RECALL_PRECISION.md) for the individual
lanes, denominators and limits.

## Built-in quick checks

`factory scan . --strict` returns a nonzero exit code when the scan cannot
establish complete coverage. The default command can return 0 with
`INCOMPLETE` when it found no blockers.

`factory scan` also prints two advisory lines that never change the exit code:

- **`fast`**: 24 single-line pattern rules for PHP, JS/TS, Ruby and Go, such as
  `eval` on request input. They do not follow data between lines; treat them
  as leads to read.
- **`deps`**: with `--check-deps`, pinned packages are checked against OSV.dev.
  That sends package names and versions to `api.osv.dev`.

[Sensor details](factoryline/security_sensors/README.md)

## What changed

**Code Factory 0.52.6**

- **Held-out recall & precision optimization (`hunter.v5`, #639):** hybrid
  static-anchor seeding, overlapping monolith chunking (>180 lines), expanded
  Q9 source scope (C/C++, Go, Java, Kotlin, C#, Swift, Rust, Perl, Elixir,
  Scala, Lua, Shell), 1-hop cross-file caller packets, deterministic family
  normalization, and high-precision confirmation (`confirm.md`).
- **Full RED-TEAM MCP CLI & auth diagnostics (#640, #631):** `factory redteam`
  now supports `wire`, `status`, `doctor`, `call`, `submit`, `jobs`, `report`,
  and `drop-zone`, with explicit `UNAUTHORIZED` HTTP 401/403 remediation and
  Graph Ops proof-link bindings (#629).
- **RED-TEAM lane is first-class and opaque to the model:** a `redteam-lane`
  skill states the defensive, read-only, scope-safe purpose up front, and every
  payload repeats `purpose`/`intent`. The emitted recipe carries no host path,
  the CLI description names the purpose, and `doctor` flags a server older than
  the purpose contract. Closed-source models get the framing without a repo tour.
- **Polyglot First Proof, updated `[factory]` pins & Sigstore attestations
  (#637, #632, #638):** hardened 5-language First Proof performance & accuracy,
  updated brick pins (`0.6.1`/`0.10.10`/`0.6.1`/`0.9.1`), Sigstore OIDC
  `.sigstore.json` bundles and GitHub Build Provenance on release artifacts,
  plus `nesbot/carbon` 3.15.2 security patch in the Blade test runtime.
- **Faster scanning, doctor probes, testing, live Studio UX & hardening
  (#636, #615, #627, #628):** content-keyed protocol catalog caching, parallel
  `factory doctor` probes, live brick-to-brick Studio handoffs and KPI cards,
  clearer blocked/incomplete scan explanations, entitlement hardening, and
  complete fail-closed offline audit-surface coverage.
- [Changelog](CHANGELOG.md) · [Release notes](https://github.com/zrk222/code-factory/releases/tag/v0.52.6)

## Reference

[Product walkthrough](docs/OVERVIEW.md) ·
[Quick start](docs/START_HERE.md) ·
[Runtime assurance](docs/RUNTIME_ASSURANCE.md) ·
[GitHub review](docs/GITHUB_PROOF_REVIEW.md) ·
[Release channels and publication evidence](docs/RELEASE_CHANNELS.md) ·
[Package licensing](docs/commercial-model.md) ·
[Audit condition inventory](docs/AUDIT_CONDITION_INVENTORY.md) ·
Historical [repository self-audit receipt](evidence/self-audit/quality-reassessment-2026-10-04.json) ·
[Commercial availability](docs/COMMERCIAL_PACKAGING.md) ·
[Documentation index](docs/DOCUMENTATION_INDEX.json)

If Code Factory helps you, a GitHub star helps others find it.

<!-- mcp-name: io.github.zrk222/code-factory -->
