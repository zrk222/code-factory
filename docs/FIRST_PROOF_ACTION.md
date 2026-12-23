# First Proof on every pull request (reusable workflow)

First Proof samples one eligible pytest test and one change in a temporary
copy. Replace REVIEWED_COMMIT_SHA with the full SHA of a reviewed commit
containing this workflow. The v0.55.0 tag lacks the workflow file.

```yaml
# .github/workflows/first-proof.yml
name: First Proof
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  first-proof:
    uses: zrk222/code-factory/.github/workflows/first-proof-action.yml@REVIEWED_COMMIT_SHA
```

The proof job runs pull request code with read-only permissions. A separate
job without checkout posts a bounded card for same-repository pull requests.
Only supply trusted installation commands. Set comment to false to skip posting.

## What it does

1. Installs `factoryline-code-factory` at the pinned version.
2. Runs the install command you give it for your own project, so your tests can
   import your code.
3. Runs `factory first-proof --since <base commit of the pull request>`.
4. Posts the proof card as one comment on the pull request, updating that same
   comment on later pushes instead of adding more.
5. Writes the verdict and the reason into the job summary.

The card names the function that broke, the exact line, the test that covered
it, and what slipped through.

## What it will not do

- It will not fail your check because a test missed a break. A missed break is
  a review note. Failures include installation, comment delivery and proof errors,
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
| `install-command` | `python -m pip install --upgrade pytest` | Select a fixed pip install below. Empty skips this step. |
| `comment` | `true` | Post or update the proof card comment. |

A repository whose tests need more than pytest passes its own command:

```yaml
jobs:
  first-proof:
    uses: zrk222/code-factory/.github/workflows/first-proof-action.yml@REVIEWED_COMMIT_SHA
    with:
      install-command: python -m pip install -e ".[test]"
```

The workflow accepts `python -m pip install` followed by exactly one of
`--upgrade pytest`, `pytest`, `-e .`, `-e ".[test]"`, `-e .[test]`,
`-r requirements.txt` or `-r requirements-dev.txt`. Other commands fail before
installation. If you need several dependencies, list them in a requirements
file. Keep custom setup in your own CI job and run the CLI there. Only use
project installation and tests on code you trust to run on that runner.

## Outputs

`verdict` is one of `CAUGHT`, `MISSED`, `NOTHING_TO_CHECK` or `CHECK_FAILED`.
The optional card output contains a JSON-encoded Markdown string. Treat it as
untrusted data and never interpolate it directly into a shell script.

## What the verdicts mean

| Verdict | Meaning | Job result |
| --- | --- | --- |
| `CAUGHT` | The sampled test caught the deliberate change. | pass |
| `MISSED` | The sampled test missed the change. The card names it. | pass |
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
