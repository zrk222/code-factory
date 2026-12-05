# First Use On An Existing Repository

Code Factory is most useful when it meets code you already own. Start with one
small feature or risky workflow, not a whole migration.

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
