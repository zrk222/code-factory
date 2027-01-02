# Start here

Check an edit with one command. To build from a brief, choose Assembly. In Live, choose Guided for one next step or Professional to inspect evidence and timings.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

## Start in your editor

[Try the checkout example in your browser](https://zrk222.github.io/code-factory/playground/#first-proof) before installing anything.
Free shipping starts at $50. Both versions return a Boolean, so both pass
the first test. See what happens when the test requires free shipping on a $60 order.

For your own code, install the CLI separately in the environment that holds
your trusted Git project. With [uv](https://docs.astral.sh/uv/) installed, run
`uv tool install --python 3.11 factoryline-code-factory` and confirm
`factory --version` in the editor terminal. If the command is missing,
check the executable path there before changing the project.

| Where you work | First action | What to look for |
| --- | --- | --- |
| [Android Studio or JetBrains](https://plugins.jetbrains.com/plugin/33009-factoryline-ai-proof) | In **Tools → FactoryLine**, run **Run First Proof** for setup, then **Review Current Diff** with a local change. | Find the changed path and the check that still needs evidence. [Installation](../editors/intellij/README.md#install) |
| [VS Code](https://marketplace.visualstudio.com/items?itemName=zrk222.factoryline-vscode) or [Open VSX](https://open-vsx.org/extension/zrk222/factoryline-vscode) | Open a Python test. Choose **Prove this test can fail…** above the test or **FactoryLine: Prove a Test Can Fail** from the Command Palette. | Look for missing proof. Opening a new draft runs no tests. Fill in and review both commands. [Setup](../editors/vscode/README.md#install) |
| Terminal | Stage one edit and run `factory check --staged`. | Check the file list, verdict and missing evidence. Run `factory first-proof --discover` to see supported test options. |
| [T3 Code](T3_CODE.md) | Open Live beside the thread that produced the edit. | Match the workspace and the latest check to the current change. |

### Ask your coding assistant

In Codex, Claude Code or Antigravity, start with the [local MCP guide](MCP_REGISTRY.md).
After a staged check, ask **“Which check applies to this edit, what is still
unverified, and what should I run next?”** Share a short verdict first.
Reuse a brief only while its receipt matches the current staged files.
[WebMCP](MCP_WEBMCP.md) lets a compatible browser agent inspect local evidence.
Preview the handoff before choosing what to share.

- [Muse](https://cf.wizeme.app/meta-connector/) — compare the two sample assertions, then use the setup guide for a local review.
- [OpenCode](../plugins/code-factory-opencode/README.md) — install the project plugin from source and start with `/cf-ready`.
- [LangGraph](../plugins/code-factory-langgraph/README.md) — compare a reference run with a resumed run.
- [DeepSeek Harness](../plugins/code-factory-deepseek-harness/README.md) — request readiness before a repair.
- For a Devin handoff, request the changed paths, commands and evidence for the same revision. [Check the integration status](RELEASE_CHANNELS.md) before assuming a directory install.

### Hand a result to a teammate

Start with one example. If a Kotlin checkout button should enable at three
items, run your project tests at two, three and four. Share the reviewed
revision, the three results and any missing device checks. Run your normal
build and device tests before shipping.

For a larger feature, connect the acceptance condition in SpecLine to a
ForgeLine check, use HSF for a repeated decision and review the first
screen with Prestige. [Install the full toolchain](#install-the-full-toolchain)
when you need those steps. [Team operations](ENTERPRISE_TEAMS_OPERATIONS.md)
covers the review handoff.

## Choose a workflow

For an approved feature with existing ForgeLine targets, set
`FACTORY_FORGE_ADOPT_EXISTING` to the exact feature name for that Assembly
invocation. ForgeLine validates the existing files and scaffolds missing
ones. Review the dry run first. Approval and verification gates still apply.

| Goal | Run from the Git root | What happens |
| --- | --- | --- |
| Check changes while you edit | `factoryd --panel` | Open the printed local link. Save feedback is advisory. Stage a change to check the actual index. Pause, resume or recheck from this tab. |
| Build a named feature | `factory assemble checkout` | Run the selected mission and stop for any missing inputs or approvals. |
| Do both | `factoryd --panel --assemble checkout` | A passing, nonempty staged audit can start the named mission once if the working tree matches. Watching continues during Assembly. |

Replace `checkout` with your feature. Guided shows the current step, review choices
and how to resume. Pro shows timings and evidence. Review requests never grant approval.

An idle local audit closes after 15 minutes. Run `factoryd --panel` to restart it.

For repeated workspace scans, try `factoryd --panel --prewarm`. After five
quiet seconds it starts preparing local Python observations. Live and the daemon
share one prewarmer in a session. Foreground checks take priority. Each attempt has
a 150-second limit. If it saves new results before timing out and
the child process is confirmed stopped, the watcher can resume after another five
idle seconds, at most twice. Saves, staged checks, pausing and quitting take
priority. Preparation never counts as a check. A later `factory scan`
verifies the cache against the workspace, scanner, settings and file contents,
then applies the current gate. See `timing.python_files_reused` in JSON.
Strict, partitioned and configured worker runs skip this reuse. A staged check
reuses it only when every captured byte, setting and the scanner match.
Set `FACTORY_SCAN_CACHE_DIR=off` to disable the cache.
Queued checks and active builds keep it awake. A warm worker that reaches 300 MiB
peak memory retires after replying. If a language shows incomplete native coverage,
use `factory adopt --verify-workers` to check its setup.

For a mutation that cannot change observable behavior, use an inline
`# factory: ignore-mutant` on the affected Python line. Skipping all candidates
leaves no mutation proof. Check the surviving behavior before using this exception.

Choose **Senior** to pin the project, Git revision, branch, audit scope, file and
finding counts, First Proof result, duration and open issues above your work.
Select the action on the right to inspect the highest-priority result or resume
updates. A dash means no measurement. A save checks only the saved files, so
a passing save leaves a staged warning or block visible.
For an architecture decision, inspect the exact contract before using the ForgeLine gate.
After a checkpoint, run `factory continue checkout` in the project. Check skipped stages
and changes made by Assembly separately before release.

In Live, open **Choose your workflow**. Choose **Check my code** to recheck
staged changes in an assisted session. In a read-only tab, **Set up automatic
checks** prepares the command for you. Paste it into your project terminal
and press Enter once. Keep that terminal open. **Build a feature** and **Both**
ask for a feature name and keep the approval steps in your terminal.

Local automatic checks have no monthly allowance. Stop with Ctrl+C. Use
`factoryd --once` for a single staged audit, or `factoryd --status` for a read-only
summary. The optional `auto-audit` package extra installs a native event watcher.
Without it, the daemon polls Git for dirty files. Save feedback covers up to
64 files of 512 KiB each. An unsupported or unreadable batch reports incomplete.

Trusted projects can add `--trust-tests` to run First Proof on staged changes.
Project tests can access your environment and network. The default runs static
checks only. Test and Assembly sessions use a read-only panel. Live never
starts a paid scan or grants release authority. Keep `factory check` and CI
as independent gates for required checks, including dependency and mobile evidence.

### Workspace layout

The repository keeps its acceptance contracts in `specs/ssat/`. Assembly and
`factory continue` look first in `specs/`, then `specs/ssat/`, then the two
legacy root locations. Existing projects can leave their files in place.

Run `factoryd --panel` from the main distribution for local checks.
For Assembly on 0.56.1, run `uv tool install 'factoryline-code-factory[assembly]'`.
The older `[factory]` extra uses the same pins and also works on 0.54.1.
Only an explicit feature request can start Assembly.

For contributors, `uv build --all-packages --wheel` builds the main CLI and
four standalone workspace wheels. The main CLI bundles the same read-only
`factory_core.contracts` code as `factoryline-core` to keep existing installs
self-contained. From the monitored project, `factory-audit-ui` prints the
daemon's local status. `factory-audit-mcp` exposes it over stdio as
`factory.audit_status`. The `factory.plugins` Assembly entry point can suggest
a command that rechecks staged changes. These clients cannot approve a stage.
The standalone wheels are local builds. They do not install a scan engine.

## Daily checks

Choose a scope for each run. Both profiles keep repository policy in force.

In the Live header, choose **Solo** or **Team**, then **Copy check**.
Paste the command into a terminal at the repository root to run it.
Switching profiles only changes the command you copy.

If the buttons are missing, run `factory --version` in your editor's terminal.
The header requires 0.56.8 or newer. If the editor finds an older installation,
point it to the updated CLI and reopen the terminal. From the repository root,
run `factory-live --root . --attach` and open the URL it prints. An older tab
can still show the previous build.

| When | Command | What it checks |
| --- | --- | --- |
| Before a commit | `factory check --solo` | Checks only the files you staged, offline. Add `--explain` for detail. |
| Before a pull request | `factory check --team` | Compares a clean branch with `origin/main` and requests strict workspace checks with a 270-second ceiling. |

Stage the changes you want reviewed with `git add <file>`. An empty index gives
you a next step. For Team, fetch the base branch first. For a different base, use
`factory check --since BASE --strict`. Add `--trust-tests` only after reviewing the
project tests. A staged receipt covers the index alone. A workspace scan can
exhaust its budget, and missing required evidence blocks the Team check.

For the current source build, install with Python 3.11 or newer. Run `factory check --staged`
for offline feedback, then `factory first-proof --mine` to try one trusted test in a temporary copy.
Use `factory first-proof --since HEAD` for a focused edit. Discovery checks changed tests
and matching module names first within its bounded search. Review any omitted count.
Use `--test path/to/test_file.py::test_name` to target a test that calls a local function.

- **Hook** — `factory scan --pre-commit-config` prints the staged check and Janitor hooks.
  Use `code-factory-check` in place of the old Python-only scan hook. An empty stage is
  a no-op. WARN allows a commit with limitations. BLOCK and INCOMPLETE return 2.
- **Full evidence** — `factory check --require-complete` also blocks an incomplete full
  scan. The existing `--strict` requires the requested lanes. Staged analysis alone
  rarely supplies full evidence. Use a clean revision for the PR gate.
- **Database note** — A PASS can list database details the scan could not trace, such as a
  table created outside the changed files. They are unverified. Read the note before relying on them.
- **Setup** — `factory doctor` returns 1 for a missing or incompatible companion or
  failed workflow or provenance check. `--strict` also requires Live readiness.
  Run `factory adopt --verify-workers` to inspect the signed plan. A local policy
  check cannot substitute for a native worker.
- **While editing** — `factory scan --worktree --json` runs the local deep scan and
  binds the file policy digest to a receipt marked UNCOMMITTED, even in a clean
  checkout. Review gaps and exclusions. This never grants release approval.
- **Automation** — `factory scan --explain` prints scope and codes without scanning.
  `factory scan . --explain` runs the scan. Add `--detailed-exit-codes` to distinguish
  0 pass, 1 findings, 2 blocked or invalid, 3 entitlement, 4 incomplete and 5 budget.
  A completed baseline pass returns 0 even when the receipt retains accepted HIGH
  findings. Use `--no-baseline` to assess every finding. `--require-complete`
  still requires a raw pass. A file budget stop still blocks the gate.
  `--partition` splits only Python static analysis.
- **Test harnesses** — the human report shows TSJS-EVAL-001 as INFO for JS/TS
  `.test` and `.spec` modules. Set `FACTORY_TEST_EVAL_LEVEL=original` for the
  original label. JSON, raw findings and gates are unchanged.

To try the optional security bridge without a private account, follow the
[RED-TEAM quick start](#red-team-quick-start).

### Try one test

**Before a commit**, stage the files you want checked and run this from the project root.

```text
uvx --from factoryline-code-factory factory check --staged
```

After installation, use `factory check`. It reads the Git index offline.
No model key, private service or companion installation is required for this
step. A pass covers the checks that ran. Follow the next action on a warning
or block. Use `--explain` for coverage and `--strict` to block on warnings.

**To exercise a test**, use a trusted checkout. First Proof runs project
code. On a Python branch with pytest installed, start with
`factory first-proof --since origin/main`. For other languages, run
`factory first-proof --discover` to see the available routes without executing tests.
Review the source change and test command before using a suggested manifest.
JavaScript and TypeScript execution requires Node 22 and the factory extra.
[See a native example](T3_CODE.md#reviewed-project-tests) or the [TypeScript fixture](../examples/first-proof-ts).

**To compare recent revisions**, use the source checkout. First inventory Git
history without running project tests. Replace `demo` with a directory directly
under your workspace. Each report needs a fresh output directory.

```sh
python scripts/dogfood_batch_scan.py --workspace ~/cf-dogfood --repo demo --commits 10 --out-dir review-plan
```

Only run trusted revisions in a disposable test environment without credentials.
The checkout copies protect local edits but cannot restrict network access or
isolate a malicious test. Select a test and its installed interpreter explicitly.

```sh
python scripts/dogfood_batch_scan.py --workspace ~/cf-dogfood --repo demo --commits 10 --out-dir review-run --trust-tests --python /path/to/python --test test_pricing.py::test_qualifies
```

For JS or TypeScript substitute `--typescript-manifest mutant.json` for the Python
arguments. A manifest must be reviewed and tracked in the selected revision.
Only a unique, literal changed-line match can rank. The report keeps unavailable
repositories, timeouts and inventory-only results separate. A historical miss
is a lead for one test. Reproduce it on current HEAD and run the entire suite
before proposing a change upstream.

**For a first Python walkthrough**, run this from an interactive terminal.

```text
uvx --from factoryline-code-factory factory
```

It finds a pytest test that calls your own code, breaks one line the test runs
in a temporary copy, and shows whether the test notices. Tests with no assertion
go first. They can still fail if the code raises an exception. Your files are not changed.

| Next | Run |
| --- | --- |
| Re-check one test after adding an assertion | `factory first-proof --test <file>::<test>` |
| Check only what a branch changed | `factory first-proof --since origin/main` ([PR workflow](GITHUB_PROOF_REVIEW.md#check-your-tests-on-every-pull-request)) |
| Use a specific interpreter for your tests | `factory first-proof --mine --python <path>` |
| See the built-in example | `uvx --from factoryline-code-factory factory first-proof` |

Run `factory` again later to see your last score and its trend. In scripts,
pipes and CI it prints the machine-readable status instead.

Scan a Python project in one command with
`uvx --from factoryline-code-factory factory scan --static-only`.

For a repository over the Python source limit, run
`factory scan --static-only --partition 1/3` and the remaining numbered
partitions against the same revision. Files are distributed in sorted path
order. Each receipt covers its selected subset and leaves cross-partition
analysis incomplete.
Use your current tests and CI alongside the scan.

First Proof and the static scan run locally without Docker or a model API key.

### Work with a smaller model

Start with one observable requirement. For example, delivery is free on orders
of $50 or more. Ask your model to add tests for $49.99 and $50, then propose
the smallest patch. A local open-source model can do this without sending
your project to a hosted provider.

1. In a trusted checkout, run the tests and then `factory first-proof --test <file>::<test>`.
   If the test still passes after a deliberate break, give the model the
   missed behavior and the relevant assertion. Leave unrelated files out.
2. Re-run the same check. A caught mutation shows that the test noticed that
   particular break. Review the boundary values and run the rest of your suite.
   Investigate incomplete checks before you rely on the result.
3. Compare two runs from the same starting commit with the same acceptance
   tests. Include retries and review time. [Record actual usage](ASSEMBLY_CONTINUE.md)
   for both runs. Escalate unresolved work to a reviewer or a stronger model.

### Automatically strengthen one missed assertion

Run this only in a clean Git checkout whose tests you trust. The approved
Oracle contract must include a `human_confirmed` source named `expected-results`.
Its JSON maps the exact pytest node to a function and a Boolean, integer or string
expectation, for example `{"tests/test_fee.py::test_fee":{"function":"fees.py:fee","expected":3}}`.

```sh
factory first-proof --test tests/test_fee.py::test_fee --trust-tests --auto-accept --repair-oracle .factory/oracles/fees.json --intent-sha256 "$APPROVED_DIGEST" --json
```

First Proof reproduces the miss and rehearses a single assertion in a disposable
copy. It only applies the matching test bytes after the original code passes
and the same mutation fails by assertion. A fresh proof on the edited checkout
must match. Failure restores the original unless another writer changed the
file. Review `git diff` or run `factory undo`. Nothing is staged or committed.
The receipt covers one test and mutation. Run the rest of your checks before shipping.

These checks work independently of the author. Model choice can still change
the cost, number of attempts and quality of the patch.

### Replay a failed check

Open **Issue history** in Code Factory Live and expand **Error replay**.
Copy a repair brief or save the local observation as a JSON file. It includes
the available original and retry receipt hashes. The SHA-256 covers the
UTF-8 bytes of `JSON.stringify(facts)`. It checks integrity only. Neither
command arguments nor terminal output are included.

In a trusted checkout, `factory live --assist` automatically checks staged changes offline.
`factoryd --panel` also watches saves. Under **Change settings**, switch off
**Check changes automatically** for manual checks. The workspace remembers
that choice and pauses across restarts. For a matching staged failure, use
**Recheck staged files**. The button requests a fresh
check of the current index. Other commands must be rerun in the terminal.
The card celebrates when the last visible issue has a matching successful
retry. Lost connections and stale activity earn no credit.
If a newer check covers different work, **Earlier issue** opens the unresolved
history. Press **Escape** to return. The current brick and proof trail follow
the newer result. An unrelated pass never marks the earlier issue resolved.

### Read the current change in Live

[See the Live pane](PREVIEW.md#code-factory-live) to locate the bricks, open issues and token meter.

Start `factory live --attach` and open the local URL. In a second terminal,
stage the files to review and run `factory live -- factory check --staged`.
**Refresh** reads the scope again without running tests. An unstaged edit
doesn't change the index. Staging different bytes, moving HEAD or switching
workspaces invalidates a match. PR checks also require a clean tree. Live
shows a short workspace ID and masks custom branch names. The time beside
the snapshot tells you when Git was checked. Live watches the index, HEAD
and branch metadata between checks. A change requests a fresh Git comparison.
For an idle staged view, Live rechecks the index bytes, HEAD, branch tip and
receipt about every 12 seconds. A match keeps the original timestamp.
On a quiet connection the server confirms the current frame by its digest.
Only a fresh frame or a matching confirmation renews the five-second agent
read window. A busy server or a disconnected stream cannot renew it. Live asks Git
again after one minute or on **Refresh**. PR reviews and unsupported layouts
always use Git. This shortcut applies only to the display.
For a changed PR, **Copy PR check** keeps the original base commit. Paste
the command into a clean worktree. It does not run project tests or contact
an advisory service. Review any additional evidence the policy requires.

- **Focused** shows the next action. A dependency change without an advisory
  check stays visible. Review the disclosure before opting into OSV.
- **Professional** keeps the command history and replay details close. Compare the
  original and retry receipt IDs before handing a repair back to an agent.
- **Mission control** shows the worker budget, recent verified outcomes,
  recurring review priorities and the package evidence check. Only a human
  can approve a checkpoint. A passing retry clears the matching issue while
  preserving the failed attempt in its history.

In **Mission control → Last 7 days**, expand **Last verified retry** to
compare the last unsuccessful check with its verified repair. Select either
SHA-256 digest to copy it. The earlier guidance shows what CF recommended
at the time. Attempts must be sequential and in the same workspace and
session scope. Changing the command or snapshot starts a new comparison
unless `--recheck-repair` verifies the exact original receipt, approved
intent, patch and rehearsal. A historical repair never approves today's work.

Select a brick to see its work. Expand a recorded stage to compare the
receipt and execution-intent digests from Assembly. Choose **Verify record**
to check that stage’s saved intent, outcome and native receipt against each
other. The check is local and read-only. A matching record can document a
failed stage. It does not establish whole-run coverage or current source
freshness. A resolved attempt links to the matching retry digest when
available. Token counts are
per stage. A measured zero is different from **Tokens unknown**. A
command with only a scope ID has no attached receipt. RED-TEAM shows
the imported audit and its PR check separately from live reports.
These are historical observations. Recheck after changing inputs.

The token meter separates host usage from Assembly. Cache reads, cache
writes and reasoning tokens are subsets. A subtotal or USD figure is shown
only when every included session supplied it. Costs cannot be attributed to
a particular repair from workspace totals. **Current session** measures the
change from the Live viewer's first reading. Reloading the tab keeps the
same baseline. **Lifetime** covers the indicated source, such as the current
Codex thread or the workspace's recorded sessions. A single Claude reply
stays labelled as one reply. A green increase is the last change in the host
counter. With CF and Without CF compare matched runs in that workspace.
When there are no matched runs, **CF brief** and **Full** compare the Live
summary with compact JSON for the same check, scan or architecture report.
The meter counts each distinct report once. It displays bytes by default
and uses tokens when measured by a tokenizer. The percentage covers the
displayed report history. It measures input size, not provider charges.
Full reports retain the details omitted from the brief. Set
`FACTORY_AUTO_USAGE=off` to disable automatic context measurement.
A dash means no measurement,
zero is a reading, and negative savings mean CF used more. Select **Details**
for the counts on narrow screens. Cache hits alone earn no savings credit.

### Measure scan time

On **0.56.1**, an edit can reuse clean results for unchanged, self-contained Python
modules. Changes to shared inputs can still invalidate reuse. To measure your
edit loop, run `factory scan --root . --json` twice, edit one file, then run it
again. Compare the three `timing` records and the number of files audited.
A fast repeat with no edits measures a different workload.

For a local performance check, time a fresh staged change, then repeat it
in the same assisted session. Check the reuse marker and receipt.
For mixed changes, the first check runs on demand. If the only warning
is that Python analysis excludes other file types, a repeat check can
reuse the offline scan after verifying the staged bytes, Git state and
scanner. The warning stays visible. Run the matching language checks
before relying on those files. Documentation in a `docs` folder and standard
files such as `README.md` don't cause this warning once they pass the text and
structure checks. Other Markdown, including agent instructions such as
`CLAUDE.md`, still does, and `--strict` still blocks. Changed inputs require a new scan. The
engineering targets are under 100 ms for UI feedback and warm session setup,
2 s from staging to display, 10 s per typical staged check, 250 ms for
evidence lookup and 5 s for a cached recheck. Track idle CPU below 1% and
test separately on an 8 GiB machine. These are targets, not guarantees.

To measure cold static scans from a source checkout, use a new corpus directory
and run the bundled benchmark with Node and Python 3.11 on PATH.

```sh
node scripts/scan_benchmark.mjs .factory/bench-30 .factory/bench-30.json --generate 30 --runs 5 --workers 1 --python python
```

To estimate fixed and marginal costs, generate a matching one-file reference
and compare it to the larger corpus using the same interpreter and worker count.

```sh
python -m factoryline.runtime_audit_performance --generate .factory/bench-one 1
node scripts/scan_benchmark.mjs .factory/bench-large .factory/bench-large.json --generate 1000 --reference .factory/bench-one --runs 3 --workers 1 --python python
```

The optional `costs` record includes the reference measurements, estimated
fixed seconds and incremental milliseconds per file. This two-point fit is
sensitive to startup noise and file complexity. It does not measure warm reuse.

Create the parent `.factory` directory first if missing. Omit `--generate 30`
to repeat on the same files. Compare the corpus hash, audited count and
output hashes before interpreting timing. Each sample starts a new process
on synthetic Python files. The OS cache may be warm. Five samples describe
local variation only. An `INCOMPLETE` overall verdict still means other
lanes are missing, even when all static inputs were audited.

### Check file coverage

**Offline file coverage.** `factory scan --static-only`, `factory scan --staged`
and the default scan include a built-in file policy pass. Use `factory check`
to see the same policy on the staged snapshot. No project code runs in this
pass. It reads local configuration and flags explicit settings that deserve a
review, such as disabled transport checks or a release debug flag.

| Input | What runs locally |
| --- | --- |
| Python | The Python analyzer reports its own source bindings and parse failures. |
| CSV, TSV and JSON records | Populated sensitive fields, transaction duplicates and reconciliation checks on recognized columns. |
| JSON, YAML, TOML, XML and Apple property lists | Structured settings checks, including nested objects, attributes and lists. |
| JS/TS, Java, Kotlin, Go, Rust, Swift, C/C++, C#, PHP, Ruby, shell and other recognized source | Literal policy checks and simple same-scope constants. These checks do not resolve dynamic values or trace data flows across files. |
| Markdown and HTML | Unclosed Markdown fences, duplicate HTML IDs and attributes, and frames without titles. This checks source markup only. |
| Other text, including extensionless files | Encoding and Unicode direction checks. The receipt identifies text-only coverage. |
| Binary files, archives and unsupported encodings | Record the content digest when captured and explain the limit. Archives stay packed. |

Staged source files get UTF-8, NUL and merge-marker checks even when their
syntax requires a separate language tool. Local PHP, TS/JS and Ruby patterns
also cover PHTML, CTS, MTS and gemspec files. An unreadable pattern input
reduces the checked count. Inspect `fast_checks.patterns.omitted` in the JSON
report for paths and reasons, repair the inputs, then rerun the same command.
A clean offline check does not certify a signed worker run.

### Review financial exports and sensitive data

```sh
factory audit data --file ledger.csv
factory audit data --root exports --file payments.json --file journals.tsv --json
```

Only the named local files are read for this audit. Supply up to 256 paths
relative to the root. The reader does not execute formulas, contact a bank
or submit records to a model. Receipts include paths, file hashes, counts,
review codes and available line numbers. Keep filenames free of personal data.
Check the original file locally to see the values.

Use a header row in CSV or TSV. For JSON, put related records in one array.
Each file and JSON array is checked independently. Spaces, hyphens, underscores
and letter case in column names are ignored.

| Fields | What to review |
| --- | --- |
| `transaction_id`, optional `account_id`, `account`, `account_number`, `currency` | Missing or repeated IDs in the same account and currency. Journal entries can repeat transaction IDs. |
| `amount`, or `gross`, `fee`, `net` | Plain decimals with up to 18 whole and six fractional digits. The reconciliation rule is gross minus fee equals net. |
| `journal_id`, `debit`, `credit`, optional `currency` | One positive side per entry. The other side may be blank or zero. Debits and credits must balance per journal and currency. |
| Sensitive headers such as `tax_id`, `ssn`, `iban`, `card_number`, `cvv`, `password` and `api_key` | Populated fields to remove or mask. This checks named fields only. Free text, disguised values and additional identifiers need separate review. |

Keep single-currency exports separate if currency is absent. A partial journal
or a different fee convention can explain a lead. `OBSERVED` means these checks
raised no leads. `REVIEW` means check the reported rows. Both exit 0. Missing
coverage, invalid rows and truncated results return `INCOMPLETE` and exit 2.
Output is capped at 32 leads per file and 256 per run. Use smaller exports
for review and keep each journal together. These checks provide no assurance
of accounting accuracy, compliance or release readiness.

### Check coverage

A clean, explicitly static-only retry in Live resolves the same static task
when its receipt and inventory match. Deep verification stays pending.
A full scan or `--require-complete` still requires its own evidence.

Inspect `file_policy.files` in scan JSON or `runs[0].properties.filePolicy`
in SARIF. Each omission has a path, a reason code and a next action. The
terminal groups repeated reasons. Live shows counts without exposing paths.
Each policy pass reads at most 1 MiB per file and 32 MiB total. It respects
`--max-files` within the workspace inventory. Excluded directories are
reported at their boundary. A Python-only partition does not run this pass.

Leads require review. They grant no native worker credit or approval.
A full scan uses a signed workspace plan and reports incomplete coverage
when a required worker is unavailable. The verified host-native OpenGrep
worker covers the static pattern lane. The full six-family plan also
requires its other signed workers and their configured runtimes. To run the
host-native worker on its own, use `factory scan --deep --worker-config PATH`
with `"scope": "local-static"` in the worker configuration and
`"schema": "factory.deep-execution.local-static.v1"` in the signed manifest.
That scope accepts only signed host-native static lanes, requires the same
operator trust pin and candidate-bound authorization, and leaves the full
audit incomplete.

### Polyglot coverage

Run `factory adopt --verify-workers` to see which languages the signed static
plan declares and which profiles have limited scope. This checks the plan
without launching it. Compare its trust pin with the operator's copy.
On a clean revision, run `factory check --since origin/main --deep`.
The staged check stays offline.

For isolated TypeScript modules, opt into a strict ES2022 compiler check by
setting three variables in a trusted terminal outside project configuration.
Set `FACTORY_STAGED_NODE` to an absolute Node executable supporting
`--permission`, `FACTORY_STAGED_NODE_SHA256` to its independently verified
SHA-256, and `FACTORY_STAGED_TS_LIB` to the absolute TypeScript 5.9.3 `lib`
directory. Keep both tools outside the project. Run
`factory check --staged --strict --json` and inspect `lanes[0].typescript`
on the scan lane.

The compiler checks Git index bytes without running project code, reading
project settings or emitting files. The profile accepts up to 32 standalone
`.ts` modules of at most 256 KiB each. Imports, declarations, diagnostic
suppressions, unsupported runtimes and mismatched pins leave the check
unverified. Existing Python, pattern and security requirements still apply.
The compiler result grants no native-worker or release credit.

Read the Polyglot panel in Live or `worker_coverage` in the scan receipt.
**Local policy** (`local_checked`) counts source files that completed bounded
literal and integrity checks. The scanner checks polyglot source before other
files within the same file and byte limits. The receipt lists each omission.
**Native workers** (`covered`) counts independently tracked worker observations.
With `--static-only` or a staged check the workers stay off. An older receipt
without a local count leaves it unknown. Neither count is detection accuracy.

For example, **Rust 1/2** means the worker observed one of two inventoried
files. A signature alone covers zero files. A missing worker stays unmeasured,
and a partial run stays incomplete. Full file counts still require independent
review. A pattern-only profile cannot establish whole-program coverage.
Live shows counts and statuses without source paths.

Optional model-assisted review can use an agent you already have authorized
by [exchanging review packets](../deploy/deep-adapters/hunter/README.md).
The [managed keyless reviewer](../.github/workflows/deep-audit-keyless-reviewer.yml)
runs pinned local inference within its approved GitHub Actions workflow.

| Choose this when you want to… | Run |
| --- | --- |
| Quickly review Python source without running the project | `factory scan --root . --static-only` |
| See all applicable local evidence lanes and what is missing | `factory scan --root .` |
| Review findings visually | `factory studio --root .` |
| Get command guidance | `factory --help` or `factory scan --help` |

When source results block a scan, the terminal names the reason and lists the
locations. For a file-count limit, use the suggested `--max-files` value or
pass a smaller folder as the scan root. `factory scan --staged` checks changed
files from the Git index. A clean static scan stays `INCOMPLETE` until the
required evidence is available. Follow the printed next command for that scan
scope. Exit 0 means checks did not block. Use `--strict` to require complete
evidence.

Use `factory scan --full` for a 270-second workspace deadline on slower machines.
Other standalone scans default to 90 seconds. To set a different
limit, use `factory scan --time-budget 30 --json`. A timeout exits 5 even
without `--detailed-exit-codes`. Review the phase, completed findings and
`static_security.audit_coverage` for the Python counts. If inventory was
interrupted, the remaining count is unknown. Retry a narrower folder or
choose a budget for the full workspace. Partial coverage cannot pass the
gate or update a baseline.

### Fast built-in checks

Text and JSON scans also run two quick advisory checks, shown as `fast` and
`deps` lines (JSON key `fast_checks`):

- **Pattern leads** for PHP, JS/TS, Ruby, Go, Kotlin, Rust, shell and PowerShell.
  These include explicit TLS bypasses in clients and scripts, insecure Gradle
  repositories and Android WebView debugging. They read one line at a time,
  do not follow data between lines, and their precision has not been measured.
- **Dependency advisories**: exactly pinned versions in `requirements*.txt`,
  `package-lock.json` and `Pipfile.lock` can be looked up on OSV.dev with `--check-deps`. This sends
  package ecosystem, name and version to `api.osv.dev`, and only when one of
  those files exists. Unpinned requirements are listed, not judged.

They never change the scan state, verdict or exit code and are not part of the
run receipt. Dependency lookup is off by default. `--no-fast-checks`
skips both. `--sarif` skips both. The daily hook runs offline patterns without OSV. For PRs, `factory check --since BASE --check-deps` requires coverage for each
recognized changed dependency file. It compares the file bytes with the input
used for the lookup. Empty, removed, unsupported or changed manifests need
review even if packages elsewhere came back clean. An external review alone
cannot turn an unsupported manifest into a verified result.

The scan JSON contains a review-only packet in `fast_checks.patterns.observer`.
It records path and content digests, language, rule ID, line and CWE without
copying source text. The daily scan lane binds the packet digest and ruleset.
Janitor signs a separate pattern summary for staged or committed inputs.
Its credential gate still requires supported credential evidence.

For the exposed development review, run
`python -m factoryline.security_sensors OLD_ROOT --observer OBSERVER_JSON SHA256`
with the independently pinned output of `recall_observer.mjs --pattern-context`.
Use the old-side source tree, preserving relative paths. Only exact matches to
old pattern captures count. Missing inputs return exit 2. The aggregate measures
input coverage and lead volume. It cannot qualify precision or change recall.

For a release gate that fails on advisories, run
`python -m factoryline.security_sensors.library_breaches . --fail-closed`.

`--deep` explicitly selects the default mode. Deep scan includes available
architecture, security, test-oracle, workflow, requirements, runtime, and
dependency evidence. It inventories other languages, but native analysis
requires configured workers. Missing checks stay **INCOMPLETE**. Static results
do not prove that behavior was tested at runtime.

The default Python budget is 2,000 files. Use `--max-files 1000` to set a
smaller limit; an over-budget scan stops and reports the gap. Fix findings, run
your existing tests, then rerun the affected checks. Reports show file locations
and audited/discovered counts.

### Diff lanes

Plain `factory check` stays the fast daily verdict. Three opt-in lanes check
only the files changed since the merge base with `--since` (default
`origin/main`). `--diff` runs all three in order; `--lanes hollow,security` picks
some. The run stops after the first failing lane and prints one plain-English
verdict per lane:

1. **lint** (target under 5 s): `ruff check`, `ruff format --check` (when the
   project configures ruff format) and pyright (mypy when the project
   configures it); `biome check` (eslint without Biome) and `tsc --noEmit` for
   TS/JS.
2. **hollow** (target 5 to 20 s): diff coverage, mutation and the hollow-test
   audit. Coverage runs `diff-cover` when a coverage report exists. Otherwise it
   traces the related tests and counts the changed lines they ran. Mutation runs
   mutmut or StrykerJS on the changed functions. Without one, it uses CF's
   sabotage lane, which breaks one changed function and expects a red test.
3. **security** (target under 60 s): `semgrep scan --baseline-commit` and CF's
   fast checks on the changed files.

A missing tool is reported as skipped, with the package to install. It never
fails the run unless you pass `--strict`. `--json` prints the result, and
`--receipt PATH` also writes a hash-bound result file. With `--install-hooks`,
Lefthook gets a `pre-commit` job for the lint lane and a `pre-push` job for the
hollow lane. They are added to any existing `lefthook.yml`, and the rest of the
file is left unchanged. Timings depend on the project. The hollow lane runs the
related tests, and the sabotage fallback runs them twice, so it often exceeds
the 20 s target.

## Other ways to install

- With pipx, run `pipx run --spec factoryline-code-factory factory first-proof`.
- For a permanent install, use Python 3.11+ and run `python -m pip install -U "factoryline-code-factory>=0.56.1"`. An unpinned install on Python 3.10 can silently select 0.54.0. Confirm with `factory --version`.
- On long scans, progress goes to stderr every five seconds. In JSON, `timing` records elapsed time, Python analysis time, other work and the number of audited and reused Python files. Other work includes inventory and checks outside Python. CLI startup and output rendering are outside this interval.
- Repeat workspace scans can reuse the Python analysis after checking its local authentication tag, scanner, options, configuration and every source digest. Gate decisions and baselines are evaluated again. The cache holds local diagnostics under `~/.cache/factoryline/scan-v2` with a separate key in `~/.factoryline`. Set `FACTORY_SCAN_CACHE_DIR=off` to disable reuse. Staged checks reuse the analysis of identical index bytes from an earlier capture of the same workspace. Strict, partitioned, custom worker and external oracle scans bypass this cache. The cache keeps the 64 most recently created workspace folders.
- **After an edit on the development branch**, the scanner rebuilds project context. It can reuse clean results for unchanged, self-contained Python files. Files with imports, calls, attributes, classes or decorators are checked again. Changes to test inputs, configuration or the file list can invalidate all reuse. If the workspace moves during partial reuse, finish the edit and rerun the scan.

## Use in CI

```powershell
factory scan --root . --json --require-complete > factory-scan.json
```

Retain the JSON output. With `--require-complete`, exit **0** requires both
`state` and `verdict` to be `PASS`. Exit **2** flags incomplete, blocked or
invalid analysis. Without the flag, incomplete evidence can exit **0**.

To gate pull requests on new findings only:

```powershell
factory scan --root . --static-only --fail-on medium
```

| Exit | Meaning |
| --- | --- |
| 0 | No new finding at or above the threshold |
| 1 | `--fail-on` met by findings the baseline does not accept |
| 2 | Blocked, invalid or unjudged analysis (never cleared by a baseline) |

After fixing a reviewed finding, repeat the original static scan with
`--recheck-review --json`. Keep the original `--update-baseline` or `--dispute`
and reviewer details. This mode checks the review against the saved record,
ignores suppressions and leaves the baseline unchanged. Live resolves the
matching review only after a clean receipt with zero findings. A different
owner, ticket or disputed ID fails validation.

Accept existing findings once, then commit `.factory/scan-baseline.json` so the
acceptance is reviewed like code:

```powershell
factory scan --root . --static-only --update-baseline --owner platform-team --reason "legacy module, SEC-12"
```

Each entry records the finding, owner, reason and an expiry (90 days by
default, at most 366). Expired entries count as new again. Accepted findings
stay listed in JSON and are marked `accepted` in SARIF. `factory scan --staged`
uses the same baseline. Pass `--no-baseline` to see every finding.

The terminal separates raw observations from the decision about new findings.
A reviewed baseline can keep an acceptance across a simple Python variable
rename on a hardcoded credential declaration. The declaration must stand
alone at module level or in a top-level function with at most a direct
return of that variable. The path, role, literal, context and severity must
still match uniquely. A changed value, higher severity or ambiguous match
needs review. Older baselines match exact IDs until explicitly refreshed.
Review the diff before refreshing, since the update accepts current findings.

Use the maintained [GitHub Proof Review](GITHUB_PROOF_REVIEW.md) integration for
review comments and [signed receipts](SIGNED_RECEIPTS.md) for verified CI
evidence. Other CI providers can invoke the CLI and retain the JSON as an artifact.

### RED-TEAM quick start

Check the connection and follow a job from submission to report without a
private account. This local fixture returns synthetic data. It does not scan
your app or measure detection accuracy.

1. In a Code Factory source checkout with the test dependencies installed,
   start the offline server. Leave this terminal open.

   ```sh
   python -c "import runpy, sys; sys.path.insert(0, 'tests'); runpy.run_path('tests/test_product_missions.py', run_name='__main__')"
   ```

2. In a second terminal, use an **empty scratch directory**. The first command
   writes `.factory/mcp.json` and can replace an existing connection. Replace
   `PORT` with the printed port. Use only the dummy key shown here.

   ```sh
   factory redteam wire --url http://127.0.0.1:PORT/api/mcp --key offline-fixture
   factory redteam doctor
   factory redteam call platform_health --json
   factory redteam submit platform_health --json
   factory redteam report offline-demo --wait --json
   ```

3. Look for 25 simulated tools, a synthetic health reply and job `offline-demo`.
   The report should say **INCOMPLETE** with **exit 5** because no audit ran.
   Stop the server with Ctrl+C. For a connection error, check the port and
   run `factory redteam status` in the scratch directory.

See the [bridge reference](EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge)
for authorized service setup, key handling, scope restrictions and exit codes.

## Optional workflows

- **See the evidence flow in a sandbox:** `factory first-proof --root .` runs a
  positive and negative control and writes a local receipt. See the
  [first-use guide](FIRST_USE.md) for that flow and for adopting an existing repo.
- **Start a new product:** [Build a starter or clarify a PRD](APP_BUILDER.md).
- **Review a change:** [Use the proof workflow](PROOF_REVIEW_WORKFLOW.md).
- **Run configured native checks:** pass `--worker-config .factory/worker-config.json`.
  See [worker setup](../deploy/deep-adapters/README.md) and
  [runtime assurance](RUNTIME_ASSURANCE.md). Runtime plans require their own
  reviewed inputs and evidence.
- **Manage approvals and signed evidence:** see
  [enterprise operations](ENTERPRISE_OPERATIONS.md).

### Install the full toolchain

Use Python 3.11+ for both core and the full toolchain on this branch.
The package extra selects the published versions of SpecLine, ForgeLine, HSF,
and Prestige that match the installed core.

```powershell
uv tool install --python 3.11 "factoryline-code-factory[factory]"
```

For ForgeLine JavaScript checks, install Node.js. For exact JavaScript and
TypeScript QA with current ForgeLine source builds and for TSX with the
published ForgeLine, make the TypeScript module resolvable from the project
root. Code Factory CI uses Node 22 and TypeScript 5.9.3:

```text
npm install --no-save --no-package-lock typescript@5.9.3
factory doctor --strict --json
```

When reusing a shared compiler, set `NODE_PATH` to the directory that contains
its `typescript` package before running doctor. A missing compiler can leave
the function inventory advisory-only and cause strict doctor to report
`mjs feature canary failed`. The core Python static scan can run without Node.

The distribution names differ from their commands: `specline`, `forge`, `hsf`,
and `prestige`. The core scan does not require those packages. For a source
build of this repository, `python -m pip install ".[factory]"` selects the same
companion versions.

Then preview the five-brick chain without running anything:

```powershell
factory doctor
factory init
factory assemble <feature> --dry-run
```

`factory doctor` lists each brick and the install line for any that are missing.
The dry run shows which brick runs each stage, and its `first_run` block names
the missing bricks, the missing input files (for example
`specs/<feature>.ssat.yaml` for ForgeLine), and the one next step.

`factory doctor --strict --json` checks setup. Its `live` section checks the
viewer imports and both packaged HTML templates without starting a server.
If it reports `IMPORT_FAILED` or `INVALID_ASSETS`, follow `live.remediation`
in the environment that runs Factory. Then run `factory live --attach` to
verify that a loopback port is reachable. If the pane cannot start, a wrapped
command still runs once and keeps its own exit code.

`factory --help-all` lists advanced
commands. In interactive terminals an optional version notice uses a daily PyPI
check; set `FACTORY_DISABLE_UPDATE_CHECK=1` to disable it.

<details>
<summary>Experimental Jev evidence review and feedback</summary>

## Experimental Jev evidence review

The optional Node.js trial runner compares a frozen labelled corpus with
`typesafe-ai/jev` through Vercel AI Gateway. It evaluates defect support and
evidence sufficiency separately. It can review a CF finding or compare a report
with raw source and execution observations. Expected labels are not sent to the
model; missing evidence, uncertain answers and transport failures stay unresolved.

From a source checkout, prepare cases as a JSON array of
`{id, category, expected, state}` records. `state` can contain `requirement`,
`candidate`, `evidence` and `cf_output`. The packaged judging framework defines
the evidence and evaluation protocol:

```powershell
node scripts/evaluate_jev.mjs --cases cases.json --rubric factoryline/data/judge_framework.json --out trial-dry-run.json
```

This defaults to no network and reports `NOT_RUN`. Add `--live` only when you
intend to transmit the supplied evidence and have configured
`AI_GATEWAY_API_KEY`. Live calls request zero data retention and restrict the
provider to TypeSafe AI. The runner records costs only when the provider reports
them; it cannot independently verify provider retention or immutable model weights.

Freeze development and holdout cases separately, retain disagreements, and
compare precision, recall, abstentions and coverage by audit category. Confidence
is not correctness. The trial cannot override scanner findings, approve a release
or establish production accuracy. The wheel includes the runner under
`share/code-factory/evaluation` and the framework in `factoryline/data`.

For advisory criterion grading, use `--grade`. Each case must ask whether one
explicit violation exists: an admitted false answer passes that criterion and
an admitted true answer fails it. The summary uses equal weights and ignores
expected evaluation labels. Any unresolved criterion keeps the final score
`null`; its possible score interval is not an achieved grade. This does not
replace CF's deterministic quality grade, security blockers or release policy.
The same report includes an **Experimental Jev score**: the equal-weight mean
of `100 * (1 - finding probability)` for the supplied criteria. It can display
even when evidence admission abstains. This is an uncalibrated model assessment,
not detection accuracy or an evidence-validated grade. Missing model responses
leave the complete score `null`; any observed mean and response coverage remain
explicitly partial. Evidence probabilities and admitted decisions stay separate.
Every CLI trial also writes a local journal under `.factory/jev/evaluations`.
It reserves storage before contacting the provider, flushes each normalized
answer or error before the next request, and stores the final report with hashes.
Run IDs link scores, evidence probabilities, abstentions, latency and cost for
later validation. Raw state and API keys are not copied into the journal.
Interrupted runs retain partial results; storage failures stop further requests.
The hash chain detects changed records relative to a retained original; a local
writer can still replace the entire journal. Journals remain until you remove
them. The `evaluateCases` library API returns reports to its host; hosts must
persist them or provide its awaited `onResult` callback for checkpointing.
Journal directories must stay under the selected workspace and cannot traverse
linked directory components. Unix archive permissions are restricted to the
owner; Windows archives inherit the workspace's account ACL. A process with
write access to the workspace can still tamper with local records.
Validate a recorded run offline with
`node scripts/evaluate_jev.mjs --verify-journal .factory/jev/evaluations/<run-id>.jsonl`.
The verifier checks chained hashes, result order/uniqueness and final report
bindings; incomplete histories exit with an incomplete result. Integrity does
not establish judgment accuracy. Integrators can supply an independently
retained SHA-256 through `verifyJournal(path, { expectedJournalSha256 })` to
detect replacement of the complete local chain.

### Operator feedback for Jev validation

Record corrections offline with `--record-feedback <journal.jsonl> <feedback.json>`.
Each new record under `.factory/jev/feedback` binds the complete verified run,
case and result hashes. Earlier judgments and annotations remain intact.
Feedback must contain exactly these fields:

```json
{
  "case_id": "case-1",
  "operator_sha256": "<64-character lowercase pseudonymous operator digest>",
  "disposition": "corrected",
  "corrected_finding": false,
  "reason": "false_positive",
  "evidence_sha256": "<64-character lowercase supporting-evidence digest>"
}
```

Dispositions are `confirmed`, `corrected` or `unresolved`; unresolved verdicts
use `null`. Reasons are `correct_finding`, `false_positive`, `false_negative`,
`missing_evidence`, `scope_mismatch`, `transport_failure` or `uncertain`.
False-positive and false-negative reasons must oppose an original admitted
prediction; an abstention cannot be labelled as either. Corrections to unresolved
results use an evidence or uncertainty reason. A confirmed annotation must match
the original admitted prediction, and a correction must change it.
Use digests rather than names, emails, source excerpts or credentials. Evidence
digests identify retained evidence; the recorder does not verify its meaning or
authenticate the operator. Independently adjudicate annotations before using
them as calibration labels. Feedback never automatically changes a scanner
verdict, tunes thresholds, or proves detection accuracy.
See the framework's `grading_protocol` for evidence scope, host provenance
checks, calibration and bias controls. Loading the framework is not proof that
its entire calibration protocol has been executed.

### PRD and PR review profiles

Use the packaged framework with `--profile prd` for document requirements or
`--profile pr` for a changed-code review. Both remain experimental and offline
by default:

```powershell
node scripts/evaluate_jev.mjs --cases prd-cases.json --rubric factoryline/data/judge_framework.json --profile prd --grade --out prd-review.json
node scripts/evaluate_jev.mjs --cases pr-cases.json --rubric factoryline/data/judge_framework.json --profile pr --grade --out pr-review.json
```

Supply one observable criterion per case. PRD evidence includes the document
revision, excerpt and location; PR evidence includes the requirement, bound diff,
affected contracts and relevant execution observations. Expected labels are
development evaluation annotations, withheld from the provider, and never used
to award grades. These profiles select rubrics; they do not automatically fetch
private documents or repositories, run tests, comment on a PR or grant approval.

Repeated scans in the same Python process reuse source-bound oracle context.
This local cache expires after five minutes and is limited to 16 entries and
4 MiB. Every scan still reads and verifies current sources and recomputes
findings; it does not reuse verdicts. Separate CLI processes do not share it.
Python callers can pass `cache_enabled=False` to `security_scan` for comparison.

The factory optimizes for a small, fact-derived next action, reuse of verified
read-only proof, and less reconstruction of context. It does not claim time,
token, cost, productivity, conversion, security certification, or production
readiness without a corresponding measured or hash-bound receipt.

</details>


## Credential hygiene with The Janitor

Run `factory ops janitor keygen` once to create a local Ed25519 key in your
user directory. Pass the printed private key path to `--signing-key` or set
`FACTORY_JANITOR_SIGNING_KEY` to that path. Use `--out-dir` for a new private
directory outside the repository. Running keygen again keeps existing keys intact.

Janitor shows the status and next action in a terminal. Use `--json` for the
full signed receipt. Redirected output is JSON. Saved receipts are under
`.factory/janitor/receipts` unless you provide `--receipt-out`.

- **Trace a file** with `factory blame <path>`. The signed record shows the
  file's introduction and removal events, current branch, tags, and observed
  remote-tracking refs. Local Git cannot confirm historical pushes or copies
  in other clones.
- **Review staged changes** with `factory ops janitor guard --staged`. Use the
  Janitor hook in `factory scan --pre-commit-config`. CI records advisory leads
  and separately classified findings, and a supported credential finding can
  block its gate. `factory scan` labels raw credential matches as leads in
  text output. Its scan verdict can still stop on a raw match, while Janitor
  CI uses source-role evidence to decide whether the credential gate blocks.
- **Review Git history** with `factory ops janitor guard --history`. The
  receipt reports matches in locally reachable Git blobs, including matches
  removed from HEAD, and records scan limits. The receipt distinguishes exact
  blob evidence from the history of the file. Python leads get an advisory
  source-role review when the scanner can reproduce the exact introducing
  commit within its snapshot limits. Each review records the blob, source
  digest, commit and coverage status. Review the receipt before taking action
  with the credential provider.
- **Allowlist a reviewed advisory lead** with `factory ops janitor bind-allowlist`
  using its fingerprint, the reviewer, the reason, and an expiry. Pass the
  receipt and `--allowlist-public-key` to guard. An allowlisted lead is still
  recorded in the receipt, and the supported-finding gate still applies.
  The v2 fingerprint covers the entire captured file and the classifier evidence
  at that line. After either changes, inspect the lead again and bind a new
  exception if justified. Earlier fingerprints cannot suppress a v2 review.
- **Preview cleanup** with `factory ops janitor sweep <workspace-subdirectory>`.
  Add `--janitor-sweep-scope <subdirectory>` to `factory ops checks` to attach the
  signed manifest before readiness is evaluated. Execution requires --execute,
  the signed dry-run receipt as --plan, and confirmation at a terminal.
  Sweep protects files with credential leads and quarantines eligible files
  under `.janitor/quarantine/`. Use the signed result to locate or recover a
  quarantined file. `--purge <receipt>` asks for separate terminal confirmation
  before permanently removing those reviewed bytes.
- **Check key age** with `factory ops janitor rotation-check --ledger`
  mcp_full_keys.json --ledger-receipt <receipt> --ledger-public-key <key>. The
  ledger custodian can bind reviewed bytes with `factory ops janitor bind-ledger`.
  HSF warns at 60 days and recommends rotation at 90 days without model calls.
- **Run incident response** with `factory ir-runbook --run-id <id>`
  --human-public-key <key> --sweep-scope <subdirectory>. Record completed
  revocation through --record-revocation <evidence> and --human-signing-key
  at an interactive terminal. Resume with --resume and the signed ledger
  inputs. After rotation, use `--record-replacement` with provider evidence,
  the updated signed ledger, and the independent human signer. Provide
  `--provider`, `--revoked-id`, `--replacement-id`, `--updated-ledger`, and
  `--ledger-public-key`. Use `--verify` with the signed replacement receipt
  and updated ledger to recheck current tracked source and close the incident.
  `--record-lessons` takes reviewed JSON with `root_cause`, `prevention`, and
  `forgeline_gate` fields and signs them for ForgeLine review.

Use `factory ops janitor verify <receipt> --public-key <key>` to check a receipt's
signature. Set FACTORY_JANITOR_PUBLIC_KEY to the workspace signer's public key,
then open **The Janitor** in Studio for verified status and next actions.
