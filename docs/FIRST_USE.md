# First Use On An Existing Repository

For your first audit, stage one change. For a feature build, [choose Assembly](START_HERE.md#choose-a-workflow) and agree on the acceptance test before implementation.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

Code Factory is most useful when it meets code you already own. Start with one
small feature or risky workflow, not a whole migration.

## Review a change in a trusted workspace

These commands require the updated CLI from this checkout. Start with `factory
check --staged`. A pass covers the measured scope. Add `--explain` for the lanes.
A limited scan still says so. JSON, SARIF and strict exit rules stay intact.

| Action | Command |
| --- | --- |
| Review the exact changes before writing | `factory scan --fix` |
| List the same changes for an agent without writing | `factory scan --fix --json` |
| Work through individual findings | `factory scan --triage` |
| Read the latest recorded reason, location and available call context | `factory explain ID_PREFIX` |
| Restore the last group of reviewed changes | `factory undo` |
| Read recent local status or measured weekly outcomes | `factory pulse` or `factory pulse --week` |

The fixer handles narrow Python forms such as `requests.get(url)` and a direct
single-executable `subprocess.run` with a literal argument list. Check the
timeout and executable lookup before accepting. Switching off shell processing
can change behavior. Enter applies the preview and reruns the scan. Other keys
cancel. No staging, test execution or merge is implied.

In triage, use ↑/↓ to move, **f** to select a proposed fix, **a** to select a
baseline acceptance, **s** to skip and **q** to finish selecting. Enter confirms
the batch. Acceptances need an owner, a reason and an expiry. Unsupported
findings still need manual review. Commit the baseline separately for review.

`factory config-init` creates `factory.toml` only if absent. Under `[scan]`,
set `fail_on = "high"`, `baseline = ".factory/scan-baseline.json"` for an
existing baseline, or `ignore_paths = ["generated/**"]`. Project policy may
keep the default HIGH threshold or tighten it to MEDIUM or LOW. Use
`--fail-on critical` explicitly to fail on CRITICAL findings only. Explicit
flags take precedence over project policy.
Ignore patterns only fold low-priority human output on passing gates.
`--explain` restores the full list. Machine evidence includes every row.

Local explanations and undo records live under `~/.factoryline/review` by
workspace hash. Undo refuses changed content. It covers approved repairs,
baseline edits and config creation. Keep this directory private. For a specific
saved scan use `factory explain ID_PREFIX --report scan.json`.

## Check one of your own tests first

```powershell
cd path\to\your-repository
factory first-proof --mine
```

This finds a pytest test that calls a function defined in your repository, then
runs that test twice in temporary copies of the repository: once on your code
and once with that function deliberately broken (one comparison flipped, an
`and`/`or` swapped, or a return replaced with `None`). If the test still passes
on the broken copy, it does not check that behaviour. It only breaks a line the
test actually runs, tries up to five tests, and reports each outcome. Your files
are not changed, and the copies are deleted afterwards.

Tests with no assertion come first: a test that runs a function but cannot fail
is the clearest hollow test, and the run proves it on your own code. When a test
misses a break, add an assertion on what the function returns and re-check that
one test with `factory first-proof --test tests/test_pricing.py::test_total`.
After several tests run, it reports a score such as "Your tests caught 3 of 5
deliberate breaks", and bare `factory` later shows the last score and its trend.
If no test qualifies, it lists the tests it saw, why each was skipped, and how
many JavaScript, Go or other test files it cannot check yet.

To check only what a branch changed, run `factory first-proof --since origin/main`.
It picks tests that call a function the branch touched and breaks a changed
line. [GitHub Proof Review](GITHUB_PROOF_REVIEW.md#check-your-tests-on-every-pull-request)
has a workflow that runs it on every pull request.

In this checkout, missed breaks exit 1 by default. Add `--strict` to fail on
uncovered changed functions too, or to enforce misses with older releases.
The built-in `factory first-proof` sample deliberately misses a break and exits 1.

The tests run with your project's `.venv` (or `venv`) interpreter, or `python3`
on your `PATH`; pass `--python` to choose another. They run in your normal
environment, so network access is not blocked. If no suitable test runs, the
command says why and shows the built-in sample instead. Projects whose tests
import an installed copy of the package (for example an editable install)
cannot be checked this way, because the broken copy would not be the code under
test.

## Adopt one feature

This is an optional, feature-scoped adoption route. To explore the tool without
changing repository setup, start with `factory scan --root .` instead. You only
need [the full toolchain](START_HERE.md#install-the-full-toolchain) if you
want an SSAT-backed workflow. Install it with Python 3.11+ before these steps.

```powershell
cd path\to\your-repository
factory doctor --json
factory init .
forge adopt <feature> --root .
```

These steps are separate on purpose: `factory doctor` checks local installation
readiness, `factory init .` creates the shared `.factory` workspace layout,
and `forge adopt <feature>` records the starting contract for one feature.
None is required just to run the repository inventory.

`forge adopt` records a reviewable baseline rather than pretending the factory
generated the repository. Review that SSAT, then move its existing targets into
the state machine without replacing their source:

```powershell
forge expand <feature> --root .
forge gate architected <feature> --root .
forge architect <feature> <feature>.adoption.ssat.yaml --adopt-existing --root .
```

The adoption path records the SSAT digest and unchanged target hashes, creates
only missing SSAT targets, and fails closed if the working code drifts from the
reviewed contract. `forge architect --adopt-existing` is the safe path for
existing targets. `forge architect --force` is a separate overwrite path: it
replaces existing targets after creating backups. Inspect the contract and use
`--dry-run` before any scaffold operation whose effects are unclear. Then
choose the proof that matches your change:

```powershell
forge verify-tests <feature> --root .
factory trace <feature> --root .
factory verify-trace .factory/traces/<feature>.trace.json
```

For a policy that already controls release behavior, add a reviewed evaluator
manifest and prove its rules matter:

```powershell
factory verify-policy --root . --challenge policy.challenge.json
```

The command only certifies an evaluator after its baseline passes and every
deleted or inverted policy rule fails. See [Verify Policy](VERIFY_POLICY.md) for
the manifest format.

To create a new bounded target beside existing work, review the use cases and
deployment routes first:

```powershell
factory targets
factory create "Build a supervised operations console" --target agent-ui `
  --deployment-profile local-operator --out .\operations-console
```

The selected route is written into the starter but grants no deployment
authority. See the [Deployment Guide](DEPLOYMENT_GUIDE.md) before choosing an
external route.

## Tell Us What Happened

The most useful contribution is a real first-run report: what command you ran,
where it helped, and where it made you stop. Open the [first external run
template](https://github.com/zrk222/code-factory/issues/new?template=first-external-run.yml).
Remove secrets, customer data, and private paths before posting.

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

## First Proof on GitHub

**In two minutes:** First Proof breaks the code your pull request changed, on purpose,
and re-runs the test that covers it. If the test still passes, it was never really
checking that behaviour. The result appears as one friendly comment on the PR.

![First Proof catching a hollow test](assets/first-proof-live-demo.gif)

### Who it is for

| You are… | What First Proof gives you |
|---|---|
| **New to testing** | A plain answer to "do my tests actually work?", with the exact line to fix. No mutation-testing theory needed. |
| **Shipping with AI agents** (Claude Code, Codex, Cursor, Copilot) | Proof that the tests your agent wrote really guard the code it changed, before you merge. Agents often write tests that pass no matter what. |
| **A professional team** | First Proof introduces a deliberate change and reports whether the tests caught it on the pull request. Advisory by default, a gate when you want one. |
| **Maintainers and reviewers** | One comment instead of reading every test by hand. Hollow tests are named, with a suggested fix. |

### Why it matters

Passing tests feel safe, but a test that passes even when the code is wrong is
worse than no test: it gives confidence it has not earned. Coverage tells you a
line *ran*; First Proof tells you whether a test would *notice* if that line broke.

### What you get

- **Mutation-tested changes.** First Proof changes eligible functions on a copy
  and checks whether the tests fail. It runs independently of the optional RED-TEAM service.
- **Less time reviewing.** The comment points at the one test to strengthen and
  the line it missed, with a suggested fix, so nobody hunts through test files.
- **Fewer agent round-trips and tokens.** It checks only what changed and hands
  your coding agent one precise instruction ("assert the value of
  `discount(150)`"), instead of a vague "add more tests" loop.
- **Higher-quality software you can show.** Receipts for every check, and a
  result you can share in one click.
- **Zero setup friction.** One workflow step, no account, no token, no labels.
  Your files are never modified.

### What is inside Code Factory

First Proof is the front door to Code Factory, a set of bricks that each prove one
part of shipping software and hand evidence to the next.

| Brick | What it proves | Why it matters |
|---|---|---|
| **FactoryLine** (core, includes First Proof) | Your tests can fail when the code breaks; a security scan; a plain list of what was and was not checked | Turns "tests pass" into "tests guard behaviour" |
| **SpecLine** | A strict, reviewable spec of what must be true before code is written | The agent builds the right thing, not just something |
| **ForgeLine** | Code built and tested against that spec, with the diff checked against the approved plan | Catches scope drift and unapproved changes |
| **HSF** (Harness Software Factory) | Business rules compiled into decision tables that give the same answer every run | Removes model guesswork from rules that must not vary |
| **Prestige** | Design findings ranked for reviewers, from readiness to visual proof | UI quality is checked, not eyeballed |
| **AppForge** (inside the core) | App and mobile delivery evidence: design contracts, store media, device proof | Mobile releases carry the same proof as code |

**The combination is the point.** Most tools check one thing: coverage tools see
which lines ran, linters see style, AI reviewers give opinions. Code Factory links
intent (SpecLine) → build (ForgeLine) → rules (HSF) → design (Prestige) → delivery
(AppForge), and FactoryLine binds every step to hash-checked receipts. First Proof
checks whether tests catch a deliberately introduced fault. A change that is invalidated
upstream (a spec edit, say) invalidates the evidence downstream, so a stale "pass"
cannot sneak through.

**Why that combination:** AI agents write code fast, but speed without proof just
moves the bugs to review and production. Each brick removes one kind of unearned
confidence, so newcomers get guard rails and professionals get evidence they can
audit.

### Add it to a repository

Create `.github/workflows/first-proof.yml`:

```yaml
name: First Proof
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  first-proof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      # Install your project test dependencies here if needed.
      - uses: zrk222/code-factory/plugins/github-first-proof@main
```

Run project tests only on runners you trust. Forks get a job summary only. Keep the workflow on the pull_request event. Pin `@main` to a release tag
or commit SHA once you have tried it.

| Input | Default | What it does |
|---|---|---|
| `base` | PR base commit | What to compare the PR with. |
| `working-directory` | `.` | Where your tests run. |
| `comment` | `true` | Post one sticky comment, updated on every push. |
| `share` | `true` | Show one-click share buttons in the comment. |
| `fail-on-miss` | `false` | Fail the job when a break slips through. |

Outputs: `verdict` (`CAUGHT`, `MISSED` or `SKIPPED`), `caught`, `total` and
`comment-file`.

### Reading the comment

- **🛡️ your tests caught every deliberate break**: each test that covers your
  change failed when its code was broken. That is what you want.
- **🧪 N of M deliberate breaks slipped past your tests**: the table shows which
  function, which line, what was changed (for example `>=` became `<`) and which
  test still passed. Below it is the smallest fix First Proof can suggest.
- **nothing to check in this PR**: no pytest test calls a Python function this PR
  changed, so there was nothing to break.

Receipts and scope limits sit in the collapsed **How this works** section.

### Share your result

The comment ends with **Share on X, LinkedIn, Bluesky and Reddit** buttons. One
click opens the network's own compose window, so nothing is posted until you
press Post there. The prepared text holds only the counts, for example
"my tests caught 2 of 3", and a link to Code Factory. It never includes your
repository name, file names, code or identity. Turn the buttons off with
`share: "false"`.

### Try it without your own code

```sh
examples/first-proof-demo/setup.sh /tmp/fp-demo
factory first-proof --root /tmp/fp-demo --since HEAD~1 --comment-out comment.md
```

The demo changes two pricing rules. One test checks its boundary and catches the
break; the other only checks the result's type and misses it. The
**First Proof demo** workflow in this repository runs the same thing and shows the
comment in its job summary.

### What it does not claim

- It checks one deterministic change per changed function, against one test.
  It is not a full mutation-testing score or a coverage figure.
- Tests run in temporary copies; your files are not modified.
- Network access is not blocked; tests use your runner's environment.
- On pull requests from forks GitHub gives a read-only token, so the result goes
  to the job summary instead of a comment.
- Python and pytest only today.
