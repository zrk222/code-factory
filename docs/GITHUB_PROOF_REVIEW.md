# GitHub Proof Review

## Check your tests on every pull request

`factory first-proof --since <base>` runs the [first proof](FIRST_USE.md) on
each pull request, but only on the functions the pull request changed. It finds
a pytest test that calls a changed function, breaks a line of the change that
the test actually runs (in a temporary copy), and reports whether the test
noticed. Add this workflow as `.github/workflows/test-check.yml`:

```yaml
name: Test check
on: pull_request
permissions:
  contents: read
jobs:
  test-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
        with:
          python-version: "3.12"
      # Install your project and its test dependencies the way your CI already does.
      - run: python -m pip install -e . pytest
      - run: >-
          pipx run --spec factoryline-code-factory factory first-proof
          --since "origin/${{ github.base_ref }}" --python "$(command -v python)"
```

The result appears in the job summary. It is advisory: the step passes whether
the test caught the break or not, so a hollow test never blocks a merge on its
own. When no test calls a changed function, it says so and passes. It fails only
when the check cannot run, for example when the base branch was not fetched or
the tests fail on the unchanged code. It needs read access only and no secrets.
Run the same check locally with `factory first-proof --since origin/main`.

### Add an advisory PR comment

Code Factory ships separate [evaluation](../.github/workflows/first-proof-pr.yml)
and [comment](../.github/workflows/first-proof-pr-comment.yml) workflows. Set the
repository Actions variable `FACTORY_FIRST_PROOF_PR` to `true`, create the
`factory-first-proof` label, and apply it to a trusted same-repository PR.
The evaluation runs with read-only credentials. A separate workflow posts
or updates one comment after a caught or missed result for the current head.
Forks and drafts are excluded.


## Watch a pull request through required checks

Run `factory github babysit <number> --repository owner/repo --head-sha <sha>
--until green` from the chat that owns the PR. It runs the installed
`babysit-pr` skill's `pr-wait` under Python and uses your existing GitHub CLI
sign-in. By default (`--until ready`) it also waits for Greptile or Macroscope
completion. Use `--until green` for repositories without those review bots.

By default the watcher displays its events in the terminal. Use `--json` for an
actionable status and SHA-256-bound snapshot of the reported head and base.
`CHECKS_GREEN` and `GITHUB_CLEAN` require current reported checks and a clean
merge state from GitHub. `GITHUB_CLEAN` also means the review watcher reached its
stop condition. `MERGED` reports a merge commit already observed on GitHub.
The result includes names of pending, failing, or cancelled required checks
when GitHub returns them. Recheck GitHub protection and the latest head and
base immediately before merging.

The watch times out after 60 minutes. Set `--timeout <seconds>` for a shorter
run. Exit 0 covers `GITHUB_CLEAN`, `CHECKS_GREEN`, `MERGED` or `T3_HANDOFF`. Exit 2
reports invalid input, exit 3 reports an action required or an unavailable
result, and exit 130 records interruption.

From a T3 chat, append `--t3` to get a handoff for the owning thread's native
`watch_pull_request` tool. Use that tool as the single watcher, then recheck
GitHub after a wakeup. The handoff itself starts no process.

In Code Factory's own CI, ordinary text edits limited to `README.md`,
`docs/OVERVIEW.md` and `docs/START_HERE.md` can omit secondary platform tests.
Substantive pull requests run the full matrix.

## Diff-to-Proof Review

`factory github proof-review` turns the existing local Diff-to-Proof Review
into a compact, evidence-bound GitHub pull-request surface. It answers a
narrow question: **what changed, what declared evidence is missing or stale,
and what fact-derived action should a reviewer take next?**

```powershell
factory github proof-review `
  --root . `
  --base origin/main `
  --head-sha abcdefabcdefabcdefabcdefabcdefabcdefabcd `
  --changed factoryline/change_review.py `
  --json
```

The command is local and has no GitHub credential or network dependency. It
first recompiles the current Diff-to-Proof Review, recomputes its canonical
SHA-256, and rejects altered source facts. A valid output contains:

- the exact pull-request head SHA and source review SHA;
- every changed path in exactly one documented cohort;
- the existing findings, unproven claims, Mermaid map, and fact-derived next
  action without an AI summary replacing them;
- one completed **`FactoryLine / Proof Review`** Check request with a neutral
  conclusion; and
- one stable Markdown walkthrough marked `<!-- factoryline-proof-review -->`.

With `--out-dir`, it writes only a JSON payload and Markdown walkthrough below
that explicitly selected directory. Without it, the command writes nothing.

In Code Factory's own repository, the workflow runs the
[focused proof request](../evidence/native-proof-review-request.json) when any
of its declared inputs changes. Passing checks record a receipt before the
review is compiled. Graph Ops uses that receipt to connect the tested paths to
the evidence and report paths it still cannot match. The
[structural policy](../evidence/native-proof-review-audits.json) runs from the
job's scratch directory and checks digest validation and audit-state ordering
in the review renderer.

The [Core proof request](../evidence/core-proof-review-request.json) runs
focused Assembly, scan routing, and auditability tests for the paths each
gate covers. Each receipt binds the inputs and JUnit report. A gate fails
if a selected test is skipped or an input changes while running.
`absent_inputs` declares exact files that must be absent. Restoring one
invalidates the receipt and marks its proof stale in Graph Ops.

### Path-cohort table

The cohort label comes from this fixed table; every changed path appears once,
or falls into `other`:

| Path prefix | Cohort |
| --- | --- |
| `specs/`, `requirements/` | `contracts` |
| `tests/`, `test/` | `tests` |
| `.github/`, `deploy/`, `infra/` | `delivery` |
| `docs/` | `docs` |
| `factoryline/`, `src/`, `lib/`, `app/`, `services/`, `editors/`, `packages/`, `scripts/` | `implementation` |
| any other workspace-relative path | `other` |

## Run it with CodeRabbit

CodeRabbit and Code Factory are complementary, not interchangeable:

| Review need | CodeRabbit | Code Factory |
| --- | --- | --- |
| AI-suggested code concerns and fixes | Its review surface | Does not imitate or ingest them |
| Deterministic local proof gaps | Can be discussed in review | Diff-to-Proof Review and receipts are the source of truth |
| PR walkthrough | AI-authored review walkthrough | Hash-bound changed scope, cohorts, findings, and next action |
| Merge decision | Team policy and reviewer judgment | Never approves, merges, or claims readiness |

When both are enabled, developers see CodeRabbit feedback and a FactoryLine
Proof Review Check on the same pull request. The latter does **not** call a
CodeRabbit API, need a CodeRabbit account, copy AI comments into receipts, or
treat AI output as verification evidence. A team can use the FactoryLine
workflow on its own, with CodeRabbit, or with another review tool.

CodeRabbit documents its own [IDE and CLI review surface](https://docs.coderabbit.ai/overview/ide-cli-review),
[pull-request walkthroughs](https://docs.coderabbit.ai/pr-reviews/walkthroughs),
and [pre-merge checks](https://docs.coderabbit.ai/pr-reviews/pre-merge-checks).
Those are external product capabilities; this integration only relies on both
systems being able to comment or check the same GitHub pull request.

## Enable the supervised delivery adapter

Copy [`.github/workflows/factory-pr-proof-review.yml`](../.github/workflows/factory-pr-proof-review.yml)
into the repository where your team wants this review surface. On a same-repository
pull request it:

1. checks out the exact head SHA with persisted credentials disabled;
2. compiles the local payload from the exact base-to-head path list;
3. creates or updates one marker comment; and
4. creates one neutral GitHub Check tied to the same head SHA.

The workflow uses only `contents: read`, `pull-requests: write`, and
`checks: write`. It ignores fork pull requests rather than exposing a
write-capable token to untrusted fork code. It does not use `pull_request_target`,
write source, run a repair, approve, merge, close, label, assign, publish,
deploy, access a provider credential, or invoke a model.

The Check is deliberately `neutral`: its facts help a human and the repository's
existing policy decide what happens next. It is not an assertion that the diff
is correct, production-ready, or safe to merge.

## LangGraph resume Proof Card

For a repository that records a normal and a separately resumed LangGraph test
run, add the free [`Code Factory LangGraph Proof Gate`](../action.yml) to a
workflow. It writes a `VERIFIED` or `REVIEW_REQUIRED` proof card and Mermaid
map to the job summary without invoking the graph itself. A divergence exits
non-zero after creating the requested receipt; a team, not this action, decides
whether that check is required for a merge. See [LangGraph Assurance](LANGGRAPH_ASSURANCE.md)
for the recorder contract and safe incident capsule.

## Free, shareable review artifact

The Markdown walkthrough is designed to be useful in a PR even when a reviewer
does not have FactoryLine installed. It provides an inspectable scope, an exact
review digest, and explicit unknowns without a dashboard login. If it helps a
team see a hollow test or stale proof, they may link the generated packet in
their own review discussion. Code Factory does not post, solicit reviews, or
contact anyone on a user's behalf.

For the local source facts, see [Diff-to-Proof Review](DIFF_TO_PROOF_REVIEW.md).
For larger independent evidence checks, see [Verifier Plane](VERIFIER_PLANE.md).
