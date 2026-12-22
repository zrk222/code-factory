# GitHub Proof Review

Start with one test that should catch a break. When reviewing many changes, match the proof to the proposed commit and inspect missing coverage before merging.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

## Inline suggestions

To enable review suggestions, set the repository Actions variable
`FACTORY_INLINE_SUGGESTIONS` to `true` after the updated publisher reaches
the default branch. The publisher checks the current commit, added lines and
unshadowed Python import. It offers at most three timeout suggestions in a
non-approving review. It never runs pull request code with the write token.
Review timeout semantics before committing a suggestion.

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


## Triage the queue before another push

Run `factory github queue --repository OWNER/REPO --json` from the CLI or
an IDE terminal with GitHub CLI connected. One read-only query covers up
to 50 open PRs. It returns the default branch tip, PR numbers, exact heads,
actions and a digest. No watcher starts. The command never pushes, approves
or merges. Exit 0 means the queue was observed. Invalid input exits 2.
An unavailable, inconsistent or truncated response exits 3 with no selection.

| Action | Next step |
| --- | --- |
| `VERIFY` | Confirm the required checks, reviews, current head and base on GitHub. |
| `WATCH` | Keep one watcher for this head. A second push restarts work. |
| `FIX_CHECKS` | Inspect failed jobs. For a confirmed infrastructure interruption on the unchanged head, retry only the failed jobs once with `gh run rerun RUN_ID --failed`. Fix reproducible test failures first. |
| `UPDATE_ONE` | Verify the PR is open, the remote branch exists, and both commit IDs still match. Merge the current base into this one branch with authorization, then refresh the queue. |
| `WAIT_BASE` | If `batch` lists this PR, use the batch. Otherwise wait for the selected branch to settle before refreshing another behind branch. |
| `CARRIED` | Leave it alone. The bundle in `carried_by` contains this exact head. A new push here is not in the bundle and needs its own run. |
| `STACK`, `FORK`, `DRAFT`, `MANUAL`, `CONFLICT`, `REVIEW` | Resolve the prerequisite, permission, conflict or review separately. |
| `UNVERIFIED` | Refresh missing or stale GitHub data. No readiness claim applies. |

`next` prioritizes an auto-merge PR to verify, then one to watch, then
one behind branch to update. When `batch` is present, no single branch is
picked for an update, so `next` can be empty. Ties favor the PR that carries the most others,
then the lowest number. A different
target branch is treated as a separate stack. The aggregate check signal is
advisory. Only GitHub knows current branch protection and required reviews.

A bundle holds its PRs only while it can land by itself: automatic merge on,
no conflict, no failed check and no missing review. Otherwise each PR shows its own action again.
`BUNDLE_NEEDS_MERGE_COMMIT` means the bundle would squash or rebase, so GitHub
would not close its PRs as merged. Choose a merge commit for a bundle.
A PR with requested changes is never shown as `CARRIED`. Every open PR that
contains its head shows `BUNDLE_HAS_REQUESTED_CHANGES` and names it in
`requested_changes`. Resolve that review before the bundle merges. Until then
the bundle is not offered for an update or a batch.

`batch` lists two or more green, behind PRs with automatic merge that share no
changed file with each other or with an automatic-merge PR that may land first.
A waiting PR with a renamed file or an incomplete file list is left out. If a PR
that may land first has either, or is unverified, there is no batch. PRs without
automatic merge are not considered, so check for one that a person is about to
merge. Merge those heads into
one branch cut from the default branch and open one PR for them. They then need
one CI run, not one each. Separate files can still conflict in behavior, so the
combined checks decide.

Before a push, compare local HEAD to the open PR's remote head. If they
differ, fetch and merge any new remote work, verify the combined change,
then push normally. If they match, reuse the existing run. Never recreate
a closed PR's branch. After a merge, verify the commit on the intended
branch before refreshing the next candidate.

For a speed claim, compare the same scope and runner and separate cold,
warm and one-edit timings. For a recall claim, attach the protocol and
prediction digests, exact hits, control flags and abstentions. Show the
full denominators. A development replay cannot establish held-out accuracy.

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

### What blocks a merge

Require both GitHub Actions checks, `advisory-proof-review` and `Proof receipt freshness`.
The first produces a review. The second independently recomputes the exact binary
diff from the unique merge base, checks the current PR head and base, and verifies
the recorded paths and receipt hashes. Editing bytes in the same file invalidates
old evidence. After a rebase or new commit, run the full proof workflow on the
new revision. A missing or skipped producer fails the freshness check. A maintainer
must review fork changes and put them on a trusted repository branch first.
Freshness establishes which change was reviewed. It does not certify correctness.

### Publish from a trusted workflow

The proof review and scoreboard run PR code with read-only permissions.
Each keeps its detailed walkthrough in the job summary and hands a JSON
artifact to [the publisher](../.github/workflows/advisory-publish.yml).
Only this default-branch workflow has comment and check write access. It
never checks out PR files or runs artifact code. It limits comments to
counts, fixed lane names, verdicts, and a link to the full run. The scoreboard
keeps encoded comparison data for the next push. Treat these as PR-produced
advisories. A matching revision proves which code ran, not that its claims
are correct.

The publisher checks the originating workflow, repository, run attempt,
artifact and current PR head. Stale, foreign and mismatched inputs cannot
select another destination. A missing comment is not a passing check.
If publication fails, inspect the original summary and rerun the evaluation.
Disable the publisher to stop writes without disabling read-only evaluation.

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

## GitHub first run and red-team scoreboard

Two GitHub-native views. Both use only the GitHub CLI (`gh`), the built-in
Actions token, PR comments, check runs, job summaries and artifacts. They need
no other service and no extra secret.

### New to building apps: `factory launch`

```text
factory launch "a booking app for my yoga studio"         # dry run: shows every step
factory launch "a booking app for my yoga studio" --yes   # does it
```

`--yes` does the following, stopping at the first failed step with a plain fix:

1. Builds the app (`factory app from-prompt`, React + FastAPI + SQLite by default).
2. Adds `.github/workflows/factory-first-run.yml`, one direct unit test
   (`tests/test_first_run.py`) and a `.gitignore`.
3. Creates a **private** GitHub repo (`--public` to opt in) with a README-only
   `main`, so the whole app shows up in the first PR.
4. Pushes the app to `first-app` and opens a PR labelled `factory-first-run`.

On that PR the workflow runs the tests, runs a break test (First Proof changes
one line of a handler and checks that a test fails) and runs the security
sensors. It then posts one report card as a sticky comment and as the job
summary. The card shows what was built, a diagram of the app, and each check
in plain words. A check that did not run says "not checked". The card says
"checks pass" only when the tests passed.

Run `gh pr checks --watch` to follow it and `gh pr view --web` to open it.

### High-output developers: the red-team scoreboard

`.github/workflows/factory-redteam.yml` runs four adversarial lanes on every
same-repository PR:

| Lane | What it tries |
|---|---|
| Sabotage | `factory first-proof --since <fork point>` breaks one changed line; a test must fail |
| Security sensors | 24 risky-pattern rules (PHP, TS/JS, Ruby, Go) over changed files only |
| Scope boundary | `factory change scope-check` repository boundaries |
| RED-TEAM MCP | Security-Check MCP jobs (`job_submit` → `job_report` over MCP `tools/call`) against your running app |

The RED-TEAM MCP lane calls the private Security-Check MCP server through
`factory redteam` wiring (`factory redteam wire`). It only probes loopback or
private addresses, so it runs where your app and the server run:

```text
factory github redteam run --base origin/main --head HEAD --repo OWNER/REPO --pr N \
  --mcp-target http://127.0.0.1:8000 --mcp-tool header_strike --mcp-tool injection_lint --publish
```

`--mcp-save report.json` keeps the combined brief, and `--mcp-report report.json`
reuses it. Hosted runners have no RED-TEAM server or key, so in CI this lane
shows "not checked" unless a saved report is passed in. With no target and no
report the lane does not apply: its check run is `skipped` and strict mode
does not fail on it.

Results appear three ways:

- **One sticky comment** with a pass/fail headline, a lane table and a
  *Findings → fix* table. Each finding links to the exact line at the PR head
  and gives a one-line fix and a jump command (`gh pr checkout N && code -g file:line`).
  On the next push, findings that disappeared are shown struck through as
  fixed in that commit.
- **One check run per lane** (`Red team / sabotage`, `Red team / security sensors`,
  `Red team / scope`, `Red team / red-team mcp`). Sensor findings are inline annotations on the Files
  changed tab.
- **The job summary** and a `redteam-scoreboard` artifact with the raw evidence.

The scoreboard is advisory: lanes with problems conclude `neutral`. To block
merges instead, set the repository variable `FACTORY_REDTEAM_BLOCKING=true`.
Failed lanes then conclude `failure`.

A lane that should have run but did not (for example First Proof found no test
to break) concludes `neutral` and reads "not checked"; it never shows as passed.
To fail those too, set `FACTORY_REDTEAM_STRICT=true`. Lanes that do not apply,
such as sensors on a change with no PHP, TS/JS, Ruby or Go files, stay `skipped`.
Findings count as fixed only when the lane that found them ran again.

Every morning, run:

```text
factory github redteam today
```

It lists your open PRs, puts the ones that need a fix first, and prints the
top finding with the command that opens it.

### Limits

- The sensors are single-line patterns with unmeasured precision. Treat
  findings as leads, not verdicts.
- The break test checks one changed line against one test. It shows
  "not checked" when no test calls a changed function directly.
- The generated first-run workflow installs the Code Factory version that
  created it from PyPI. Until a release includes `factory github report-card`,
  pin a newer version in that workflow.
