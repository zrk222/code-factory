# Pre-commit hook: one line per commit

The staged check earns a place in your day only if it costs you nothing to
ignore. This hook runs it on every commit and prints one line: what was
checked and what it found, or that it could not check. It blocks a commit only
when the staged check found a blocking problem.

## Install

From the repository you commit in:

```sh
curl -fsSL https://raw.githubusercontent.com/zrk222/code-factory/main/scripts/install-pre-commit-hook.sh | sh
```

That is the whole setup. It writes `.git/hooks/pre-commit`, makes it
executable, and touches nothing else. No account, no network call at commit
time, no telemetry. It works with the published package: no upgrade needed.

Check it, and remove it:

```sh
curl -fsSL https://raw.githubusercontent.com/zrk222/code-factory/main/scripts/install-pre-commit-hook.sh | sh -s -- --status
curl -fsSL https://raw.githubusercontent.com/zrk222/code-factory/main/scripts/install-pre-commit-hook.sh | sh -s -- --uninstall
```

From a clone, the same three commands are `sh scripts/install-pre-commit-hook.sh`,
with `--status` or `--uninstall`.

## What you see

A clean commit:

```
code-factory: checked 4 staged file(s), no findings (1625 ms)
[main 74e8ca6] add sub
```

A blocking finding:

```
code-factory: 1 finding(s) in 3 staged file(s) (SECURITY_HARDCODED_SECRET) - commit blocked, run factory check --staged
```

Something the tool could not finish:

```
code-factory: could not check staged files (Check the Git root, base revision and remaining time budget.) - commit allowed
```

## What it will and will not do

- It checks staged files only, offline, in the repository you are committing to.
- It blocks only on a blocking verdict from `factory check --staged`. An
  advisory finding is printed and allowed through.
- A check that cannot run allows the commit and says so. A broken tool never
  stops your work.
- `factory` missing from `PATH` allows the commit and says so.
- Nothing is uploaded and nothing is metered; the staged check is local.
- Runtime depends on the staged files and local tools. The installer requires
  a POSIX shell, Git with absolute path formatting, and mktemp. The hook uses
  python3 to read JSON. Git can share a hooks directory across worktrees and
  repositories. Check the location with `git rev-parse --git-path hooks`.
- Installation refuses symlinked hook files and existing backup collisions.
  A failed replacement leaves the original hook in place. Inspect any backup
  before retrying.

## If you already have a pre-commit hook

The installer refuses to overwrite it. Re-run with `--force` and your hook is
kept as `pre-commit.pre-code-factory` and run first; if it fails, the commit
stops before the staged check runs. `--uninstall` puts it back.

## If you use the pre-commit framework

`pre-commit` users do not need this installer. The repository already ships
`.pre-commit-hooks.yaml`; add the hook you want to your
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/zrk222/code-factory
    rev: v0.55.0
    hooks:
      - id: code-factory-check
```

## Related

- `factory check --staged` runs the same check by hand.
- `factory check --install-hooks` is a different thing: it adds Lefthook jobs
  for the diff lanes and needs Lefthook installed.
- [FIRST_PROOF_ACTION.md](FIRST_PROOF_ACTION.md): the same idea on every pull
  request, as a reusable workflow.
