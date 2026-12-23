# First Proof on every pull request (reusable workflow)

One line in a workflow file gives a repository the First Proof check: it breaks
one line of each changed Python function in a temporary copy, re-runs the test
that covers it, and posts the proof card as a pull request comment.

```yaml
# .github/workflows/first-proof.yml
name: First Proof
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  first-proof:
    uses: zrk222/code-factory/.github/workflows/first-proof-action.yml@v0.55.0
```

That is the whole setup. No secrets, no account, nothing to configure. Pin the
tag, not `main`, so a later change cannot alter what runs in your repository.

## What it does

1. Installs `factoryline-code-factory` at the pinned version.
2. Runs the install command you give it for your own project, so your tests can
   import your code.
3. Runs `factory first-proof --since <base commit of the pull request>`.
4. Posts the proof card as one comment on the pull request, updating that same
   comment on later pushes instead of adding more.
5. Writes the verdict and the reason into the job summary.

The card names the function that broke, the exact line, the test that covered
it, and what slipped through. The whole job usually finishes in under a minute.

## What it will not do

- It will not fail your check because a test missed a break. A missed break is
  a review note. The check fails only when First Proof itself could not run,
  for example when your tests do not pass on the unchanged code or no
  interpreter can import them.
- It will not claim a pass it did not earn. When there is nothing to check, the
  card says so and the verdict is `NOTHING_TO_CHECK`.
- It will not comment on a pull request from a fork. The workflow token is
  read-only there, so the result goes to the job summary and the card stays on
  the runner.
- It does not run your test suite in full, and it does not upload your code.
  Tests run in temporary copies on the runner.

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `factory-version` | `0.55.0` | Exact `factoryline-code-factory` version to install. |
| `python-version` | `3.12` | Python for Code Factory and your tests. |
| `install-command` | `python -m pip install --upgrade pytest` | How your project and its test dependencies get installed. Empty skips it. |
| `comment` | `true` | Post or update the proof card comment. |

A repository whose tests need more than pytest passes its own command:

```yaml
jobs:
  first-proof:
    uses: zrk222/code-factory/.github/workflows/first-proof-action.yml@v0.55.0
    with:
      install-command: python -m pip install -e ".[test]"
```

## Outputs

`verdict` is one of `CAUGHT`, `MISSED`, `NOTHING_TO_CHECK` or `CHECK_FAILED`.
Use it in a later job when you want a gate of your own:

```yaml
    outputs:
      verdict: ${{ jobs.first-proof.outputs.verdict }}
```

## What the verdicts mean

| Verdict | Meaning | Job result |
| --- | --- | --- |
| `CAUGHT` | Every deliberate break was noticed by the test that covers it. | pass |
| `MISSED` | At least one break slipped past its test. The card names it. | pass |
| `NOTHING_TO_CHECK` | No test covers a function this pull request changed. | pass |
| `CHECK_FAILED` | First Proof could not run. Nothing was proven either way. | fail |

## Run the same check locally

```sh
python -m pip install factoryline-code-factory
factory first-proof --since origin/main
```

Add `--comment-out card.md` to write the same card the workflow posts.

## Related

- [FIRST_USE.md](FIRST_USE.md): what First Proof is, in two minutes.
- [GITHUB_PROOF_REVIEW.md](GITHUB_PROOF_REVIEW.md): the inline-suggestion
  publisher and the opt-in label workflows this repository runs on itself.
- [PRE_COMMIT_HOOK.md](PRE_COMMIT_HOOK.md): the same idea at commit time.
