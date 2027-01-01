# Changelog

## Unreleased

- **RED-TEAM lane is first-class and opaque to the model:** a redteam-lane skill states the defensive, read-only, scope-safe purpose up front, and every payload repeats purpose/intent. The emitted recipe carries no host path, the CLI description names the purpose, and doctor flags a server older than the purpose contract.

## 0.56.8 (2026-12-31)

**Core release candidate.** This patch focuses on repeat checks, scan scheduling and the Live panel. The latest published package at the start of this release cycle was 0.56.7.

### Checks and recovery

- **Solo and Team.** Solo checks staged files offline. Team compares a clean branch with `origin/main` in strict mode. Copy the command from Live and run it in your terminal.
- **Repository metadata.** Team checks the committed contents of `.gitignore` and `LICENSE`. When these are the only changes, a successful metadata check can pass without running project tests. Changes to code still require proof.
- **Recovery.** Hooks recognize equivalent commands from Live. A changed base or worktree requires fresh evidence. A staged or non-strict result cannot resolve a strict Team failure.
- **First result.** Live can show a successful Doctor run or scan before your first code check. The receipt indicator still requires a current code check.

### Scanner and Live

- **Changed files.** Scans batch Git queries and recheck the checkout for drift. Workers account for memory pressure. The optional native accelerator validates the syntax tree before reuse.
- **Worker scheduling.** Local file checks get the available worker slots first. Cache preparation can reuse an idle slot once Python analysis starts. The CLI releases its idle model workers before the final checks.
- **Background preparation.** Live and `factoryd` share one prewarmer per session. It yields to foreground checks, keeps one Python model in memory and ignores routine status updates after a successful warmup.
- **Time limits.** Full scans and Team checks default to 270 seconds. Ordinary scans still default to 90 seconds. Each background warmup gets at most 150 seconds.
- **Live meters.** Narrow panels abbreviate large numbers. Hover or open Details for exact counts. CPU and RAM indicators highlight elevated use at 80% and high use at 92%.
- **Weekly proof card.** Copy seven days of retained check and repair counts from Details. Project token comparisons use matched runs and appear separately from the weekly totals.

### IDE handoffs and tooling

- **WebMCP.** Preview example handoffs in Live. Samples stay local until you choose to share them with the agent. Close the preview to stop sharing.
- **MCP and Antigravity.** Reuse a verified brief when the staged files still match the receipt. A brief cannot approve a merge or replace a required check.
- **Demo tooling.** The Remotion video project now uses js-yaml 4.3.3. The Python package gains no new dependency.

### Upgrading from 0.56.5

Version 0.56.6 was withheld from PyPI. This candidate carries forward the Python checks during app handoff, restored Go check, core-only Doctor hooks and updated scan exit codes from 0.56.7. Recheck older exports and inspect coverage by language. A default scan exits with code `4` when incomplete coverage is the only blocker.

**Coverage limits.** A fast changed-file check does not establish a full cold-scan time. Reports of missed Python web output and Rust, TypeScript and PHP command variants, and a false alarm involving `secure_filename`, remain outside the fixes claimed here.

## 0.56.7 (2026-12-30)

This patch restores a Go check missed in the 0.56.6 candidate and expands the checks that run before an app handoff. It includes the changes since the last public release, 0.56.5.

### Upgrade guidance

Recheck exports assessed with 0.56.5. Run `factory app handoff` for the export summary and `factory scan --root .` for workspace coverage. If your CI uses the default scan, handle exit code `4` as an incomplete result.

### Security and coverage

- **Go command checks.** Restored detection of shell commands built with an inline string prefix and a variable. Checks also cover multiline calls and `exec.CommandContext`.
- **App handoff.** `factory app handoff` now checks Python exports for SQL injection and embedded credentials alongside frontend findings. It reports file counts by language and flags unresolved SQL checks without running the app.
- **Language checks.** Expanded command and TLS checks across 14 language groups. Python also flags direct request input in redirects, raw HTML markers and HTML returned by web routes.
- **Coverage.** Local checks now include C and C++ headers. App handoff and the GitHub scoreboard recognize shell scripts without file extensions. Worker verification remains separate.
- **Scan exit codes.** A completed default scan exits with code `4` when incomplete coverage is the only blocker. With `--require-complete`, the same result exits with code `2`. Findings and execution failures can produce other exit codes. `--static-only` and `--staged` report on their selected scope.

**SQL coverage.** SQLite checks retain the connection alias tracking and column validation against available schema evidence introduced in 0.56.5. If the scanner cannot identify the database connection or cursor receiving a query, SQL coverage remains incomplete even when every file was read.

### IDEs and agent hooks

- **Doctor.** Managed hooks work on core-only installations. Doctor still verifies installed companions and refreshes IDE checks when database settings or executable paths change.
- **Claude Code.** Project setup and the Live plugin now register the same five hook events. Strict mode persists after installation. Ambiguous transcripts and mislabeled evidence block completion.
- **JavaScript and TypeScript.** A strict stop check can accept a current staged receipt when the compiler is trusted and every changed file matches.
- **Live meters.** If the offline tokenizer is unavailable, Live keeps earlier totals visible, shows new report sizes in bytes and offers recovery steps in Details. Duplicate reports count once.

### Storage and build reliability

- **Local storage.** Scan preparation removes a redundant SQLite index and prunes stale entries after a full inventory. Live retains up to 256 temporary samples while preserving verified totals.
- **SQLite checks.** An index on a guarded table no longer crashes analysis when only column names are available. Unknown columns still count as coverage gaps.
- **Build isolation.** CI builds workspace wheels in a separate checkout of the same commit so generated copies cannot inflate the architecture count.

### Report size and cost estimates

At the [December 30 checkpoint](docs/SAVINGS_TRACKER.md#api-cost-estimates), one Codex installation recorded 1,590 distinct reports. Briefs used 457,871 tokens compared with 60,396,990 for the full reports, a difference of **59,939,119 tokens**.

The difference grew by 40,892,816 tokens over 85 hours, 20 minutes and 38 seconds. At that pace, the 30-day projection is about 345 million fewer report tokens. Actual API charges depend on the reports sent, cache use and pricing. A fixed subscription fee may stay the same.

## 0.56.6 (2026-12-30)

**Withheld from PyPI.** The tagged candidate missed inline Go shell commands that 0.56.5 detected. Version 0.56.7 includes the fix.

## 0.56.5 (2026-12-29)

- **First Proof exit codes.** `factory first-proof` now exits with code 1 when a test misses a deliberate break, including in the built-in demo. Use `--strict` to also fail on uncovered changed functions.
- **Doctor recovery.** Before supported checks, Doctor can repair eligible local state and recheck it. Recovery is on by default. Set `FACTORY_DOCTOR_AUTO_REPAIR=0` to turn it off. A failed Assembly run stays in history when a retry starts.
- **Governor hooks.** The Governor now enforces its decisions by default. Set `CF_GOVERNOR_MODE=shadow` for advisory checks. A hook decision does not authorize a merge.
- **App handoff.** Run `factory app handoff` in a Lovable, Replit or Base44 export to see local findings, skipped files and what still needs testing. Add `--open codex` or `--open claude` to start a local session. The handoff does not run the app or verify its hosted services.
- **AppForge onboarding.** Add an [onboarding policy](docs/APPFORGE_SUBMISSION_ASSURANCE.md#check-the-first-useful-action) to `factory appforge quality-audit` to check the first successful action, time and interaction limits, and trial or offer milestones against a local test journey.
- **Live.** CPU, RAM and token-rate graphs retain recent samples when a tab resumes. Open AppForge designs inside Live to review readiness and copy the next command.
- **Scans.** Worker scheduling accounts for memory pressure and the remaining time budget. Staged checks compare the selected files with the Git index and reject changes to supporting database inputs during capture.
- **SQL coverage.** The SQLite checks now follow more connection aliases and validate column references against schema evidence. An unproven database receiver still counts as a coverage gap even when every file was read.
- **Report size and API costs.** At the [December 29 Codex checkpoint](docs/SAVINGS_TRACKER.md#api-cost-estimates), 1,499 distinct reports totaled 53,662,317 tokens in full and 427,170 as briefs. The 53,235,147-token difference measures report length. The 30-day projection uses a 68-hour, 32-minute, 52-second interval on one machine. API charges depend on what reaches the model and the applicable rate. Subscription quotas vary.

## 0.56.4 (2026-12-28)

- **Live rechecks.** You can rerun a check without its new receipt blocking your next push. Tracked edits and unrelated files still count.
- **Linux scans.** Code Factory checks for native threads before it forks. When it cannot safely fork, larger scans can still run in parallel using fresh worker processes.
- **Wheel builds.** You can build from source when your temporary folder contains braces or dollar signs. The build keeps your existing caches and leaves stale files out of the wheel.

The [0.56.4 wheel and source archive](https://pypi.org/project/factoryline-code-factory/0.56.4/#files)
were published on December 28, 2026. They include the Claude Code, JavaScript
and Python scan fixes from the 0.56.3 source tag. There was no 0.56.3 release
on PyPI. Restart editor sessions after upgrading and run `factory doctor --strict --json`.

## 0.56.3 (2026-12-28)

- **Claude Code.** A push no longer leaves Governor files that block the next `factory check --since`. You can keep your own ignore rules. Tracked edits and unrelated files still count.
- **JavaScript.** A staged JavaScript check must account for every reported input. A zero count or a failed JavaScript result cannot earn a verified stop. A successful First Proof still counts.
- **Python scans.** After one plain trailing comment, Code Factory checks the changed file and can reuse unchanged observations. It verifies the original bytes, syntax, source locations and project inputs before rebuilding the report. Changes to executable code still require analysis.
- **JetBrains.** The Live panel uses the optional Web Browser plugin where available. IntelliJ 2025.2 keeps its built-in browser startup path.
- **Other integrations.** VS Code, Open VSX, Muse, OpenCode, Devin, the session recorder and the LangGraph plugins target 2.1.1. Antigravity and the MCP descriptor follow core 0.56.3.

The 0.56.3 tag is retained for source history. The corrected package targets 0.56.4.
For 0.56.2, see the [local Claude Code workaround](docs/OVERVIEW.md#release-and-source-status).

## 0.56.2 (2026-12-27)

Published on [PyPI](https://pypi.org/project/factoryline-code-factory/0.56.2/) and [GitHub](https://github.com/zrk222/code-factory/releases/tag/v0.56.2). Live paid redemption and production tenant isolation remain unverified.

- **Setup.** Run setup again to check generated files. Code Factory preserves your own configuration.
- **Scans.** Review the Git changes first or request a full scan. After an interruption, Code Factory can reuse completed Python analysis when the inputs still match.
- **Findings.** Compare stable finding IDs across checks. Reports separate test fixtures from product findings and show which languages still need native worker evidence.
- **IDE recovery.** IDE hooks surface failed checks and validate repair commands against the current worktree (#975 and #976). Approved plans can pass to local Assembly after a workspace and spec check.
- **Live.** Watch CPU, memory and output tokens per second when the editor supplies recent readings. Antigravity tracks report briefs separately from Claude Code and Codex.
- **Precision.** Use `factory precision` to review evidence behind a finding.
- **Commercial seats.** Signed seat activation enables metered scans with usage and reset information. Hosted checkout still needs provider verification.

### How much context did the briefs save?

On one installation, from December 23 at 15:16 UTC to December 27 at 12:44 UTC, the difference between full reports and briefs grew by **27,806,577 tokens in Codex** and **2,878 in Claude Code**. At that same pace over 30 days, the differences would be about 214.2 million and 22,170 tokens respectively. This short period included heavy testing. These are report-length estimates. Actual usage and cost depend on what reaches the model.

| Editor | Distinct reports since installation | Full tokens | Brief tokens | Difference |
|---|---:|---:|---:|---:|
| Codex | 1,304 | 32,658,579 | 365,383 | 32,293,196 |
| Claude Code | 691 | 2,910,955 | 259,769 | 2,651,186 |

Reports can overlap across editors. In a [separate comparison](docs/SAVINGS_TRACKER.md#three-editor-checkpoint), the Codex, Claude Code and Antigravity adapters each returned the same two reports in 3,116 tokens instead of 5,247. Antigravity has no verified native session total.

**What can you do with the extra tokens saved?**

## 0.56.1 (2026-12-24)

- **IDE checks** — The terminal and MCP server now follow the selected Live host. Generate settings for Claude Code, JetBrains, VS Code, OpenCode, Junie, DeepSeek or Muse with `factory mcp config`. Existing installations keep their settings. [Match your editor and server](docs/AI_CLIENTS.md).
- **Antigravity and Live** — Review a local audit summary before sharing it. The preview hides the project label by default. Antigravity identifies saved results as snapshots. Live rechecks the scope before exporting a clean result and asks you to review the preview again if the evidence changed.
- **CLI and MCP reports** — `factory share --json` and `factory.share_report` use the same evidence checks. A clean verdict requires current file contents and a matching, receipt-bound daily check. An optional public label appears in exports. No report grants permission to release.
- **Scanner reliability** — Warm scans keep validating Python compilation under the current warning settings. The scanner ignores malformed fingerprint caches, keeps the worker pool available across changes in concurrency and retains eligible completed work after an interruption. Checks can reuse authenticated Python analysis across temporary Git snapshots when the checkout, inputs and configuration match. Large scans can still exceed the 90-second budget.
- **Troubleshooting** — A failed staged recheck shows file counts, findings and database coverage gaps without printing file paths or finding text.
- **Local file checks** — Code Factory parses citation YAML and validates PNG container structure and chunk checksums. Corrupt, truncated and trailing data remain visible as gaps. Image contents and animation playback need separate review.
- **Enterprise checks** — The Python API can scan native code boundaries, flag hidden Unicode controls and export a dependency inventory in CycloneDX or SPDX format. A skipped symlink leaves the enterprise tree scan incomplete.
- **SQLite checks** — The scanner follows table definitions from imported modules. Conflicting definitions and SQL found only in comments or docstrings cannot establish a table's schema.
- **Faster checks for open failures** — Code Factory checks the current worktree first. It reuses unchanged Git directory pointers and reads failure records again before delivery. Unreadable Live records block delivery. The release check looks beyond the visible history for unresolved failures. A repeated check on unchanged code still cannot earn a new pass.
- **T3 Code Inbox** — Send a recorded First Proof result to your local T3 workflow. A missed break opens one question for review. Sending the same receipt again keeps the same run. [Set up Inbox](docs/T3_CODE.md).
- **Learn by watching** — Follow the Live animation from preparation to receipt, or choose reduced motion for the still preview. The [beginner guide](docs/OVERVIEW.md) follows a small project from a first change to a repeatable test.
- **Check your running version** — Live WebMCP now reports the core version in `factory.capabilities`. The [Muse setup guide](docs/MCP_REGISTRY.md#muse-code-plugin-catalog) shows how to match the local CLI to the registry.
- **Regression coverage** — The test suite now checks nested worktree discovery and strengthens eight suites covering proof, continuity, integrations and audit behavior. The standalone Muse installer uses one file list for validation and copying.

## 0.56.0 (2026-12-23)

- **Start with a project status check** — Run `factory status` for a quick overview. Use `factory doctor --optimize-cpu` to review CPU configuration.
- **Verification stamps** — A passing check in another repository cannot verify this one. An empty check cannot turn an earlier failure into a successful verification.
- **Factory home** — Select the Code Factory icon to close open panels, switch to Factory mode and return to the top. A clean rerun of the same command on the same snapshot moves a previous timeout into history. Other findings stay visible.
- **First Proof in GitHub Actions** — The reusable workflow accepts [fixed pip install commands](docs/FIRST_PROOF_ACTION.md). Move custom shell setup into your own CI job before running the CLI.
- **Live handoffs** — An empty staged check keeps the last measured result visible. Reviewed findings have their own status. A hidden IDE tab can reconnect without losing the original issue history.
- **Antigravity** — The core includes the local panel and hooks for the Antigravity integration. Editor publication is separate.
- **First Proof** — Different tests of the same function remain eligible within the search budget. The regression tests cover stopping at the limit and selecting changed files.
- **Review evidence** — The [conditional review protocol](docs/RECALL_PRECISION.md#qualify-conditional-review-on-fresh-responses) separates fresh qualification from historical replay. No new independent held-out score is available.
- **Report size** — At 04:36 UTC on December 23, the [editor checkpoints](https://github.com/zrk222/code-factory/pull/956) showed 342 Codex reports reduced from 3,880,256 to 99,464 tokens as briefs and 458 Claude Code reports from 2,185,785 to 163,245. The counts measure report size since installation. Editors can overlap. Whole-session savings and billing were not measured.
- **Open failures come first** — When a Code Factory command fails, is blocked or times out, the agent hooks now hold the session to fixing it. Claude Code cannot push, publish, or create or merge a pull request until the same command stops failing, or a complete check of committed work finds nothing. Claude Code, Codex, Cursor, Copilot and Junie are also refused when they try to end the turn. The CLI, `factory-live`, MCP and WebMCP apply the same rule in the runtime, so delivery commands and decision tools answer BLOCK too. No setting turns this off. After three refusals the turn ends and tells you what is still open. [Hook settings](docs/AI_CLIENTS.md).
- **An empty range is not a lasting failure** — `factory check --since` with nothing to check still ends in BLOCK. After a later complete check of committed work, Live moves it to history. Strict, required and task checks stay open.
- **No repeated checks** — Claude Code no longer reruns a check that already finished on the same code within the last hour, or the single test First Proof already ran in `factory check`. The check now names that test. The runtime answers `UNCHANGED` to an agent that repeats `factory check` on the same code.
- **YAML check speed** — Repeated reads in a file share checks for replaced builtins and matching import aliases. Each loader still gets its own decision. A changed source invalidates the shared evidence. Large cold scans can still reach their time limit.
- **YAML readers** — Product code that reads YAML now shares one safe reader instead of nine separate spellings, which the security audit reported as unproven loaders. The parsed data, errors and duplicate-key checks are unchanged.
- **Untraced database details** — `factory audit security` lists database details it could not trace as not verified and no longer fails for them alone. The report stays INCOMPLETE. Unread files, parse errors, limits, and a query on a missing table when the audit has read a schema still fail.
- **Database check on large repositories** — The security audit now examines every Python file's database code when the repository exceeds the source retention limit. It reads one file at a time and keeps only the parsed result. The limit is unchanged, and a file it cannot read or parse is still reported as a gap.
- **Security audit** — `factory audit security` still lists every finding, but findings inside a `tests` directory no longer fail it when the evidence is complete. Findings anywhere else fail as before. The audit now also reads projects that disable external pytest plugins or keep a collection hook that is off by default. A pass in Live clears only a failure of the same audit. Failed audits recorded by older versions do not say which audit they ran, so a later pass no longer clears them.
- **Database details** — `factory check` lists database details it could not trace as a note and no longer returns WARN for them alone. Findings, unread files, parse errors, invalid configuration, unknown columns and tables missing from a scanned schema still warn. `--strict` and `--require-complete` still block.
- **Markdown** — `factory check` no longer returns WARN for a Python change only because it also edits documentation that passed the text and structure checks. This covers `docs` folders and standard files such as `README.md`. Agent instructions, other Markdown, unread or malformed documents and `--strict` are unchanged. Private keys and AWS access keys in Markdown are now reported.
- **Live session savings** — The Live pane no longer drops a token pair recorded in the same clock tick the session began, which could happen on Windows.
- **Claude Code hooks** — Claude now hears about an open Live row for any brick at session start and once per change. When a check does not pass, the Stop hook names the verdict and next step. Commands that only read no longer count as edits, `sed -E -i` does, and `2>&1` no longer breaks a check. A check behind `cd` is refused with the command that counts. Reinstalling the Stop hook keeps `--strict`.
- **Codex Plan Mode** — Use [Intake Grill](docs/INTAKE_GRILL.md#codex-plan-mode) to turn one planning conversation into a local product confirmation and a plan for reviewing the diff. Rerun the Codex hook installer after upgrading to add the bundled skill. Previewing a plan grants no approval.
- **Python scans** — After a source edit, workspace scans can reuse clean results for unchanged, self-contained modules. The scanner rebuilds shared context and rejects partial reuse if the workspace changes during verification. [Measure reuse after an edit](docs/START_HERE.md#measure-scan-time).
- **Staged checks** — Rechecking unchanged staged files now reuses the authenticated Python analysis, instead of scanning a fresh copy each time. Any change to the captured bytes, settings or scanner forces a new scan. The scan cache also stops adding a folder for every temporary capture, and keeps the 64 newest workspace folders. [Measure reuse after an edit](docs/START_HERE.md#measure-scan-time).
- **Claude Code** — A denied first edit now explains how to pause the tool hooks alongside the install and repair steps. The strict Stop hook remains active. [Hook settings and viewer lifetime](docs/AI_CLIENTS.md).
- **Live** — A Factory command the installed version does not accept now shows as “Not run” instead of an open issue. A failed command without its own Live label stays open until the same command passes. Live stores a digest of that command, never its text.
- **Live history** — A check that timed out, or was interrupted by a Git change, before recording any finding now moves to history as “superseded, not passed” once a later, complete check of committed work finds no problems. Failed proofs, strict or required checks and anything with findings stay open. Older records without a stored cause also stay open, except a recognized staged scan timeout.
- **Live clearing** — A blocked check now clears when the same command later finishes on committed work, reads every selected file and finds no problems. File types the scan does not cover keep that later check at WARN. A check that selected no changes shows as “Not run” and still exits with code 2. It never clears an earlier failure.
- **RED-TEAM** — The [offline quick start](docs/START_HERE.md#red-team-quick-start) walks through a synthetic job, including why its report exits with code 5.
- **Python compatibility** — Janitor preserves the existing UTC receipt format without using a deprecated clock. Tests build complete Python syntax trees and keep Git operations inside disposable repositories.

## 0.55.0 (2026-12-21)

- **Free allowance** — Starting February 2, 2027 UTC, Basic includes 15 Proof Agent workflows and 15 metered scans per person each month, up from 5 and 2. Local CLI audits remain unlimited. Solo and Full Suite are unchanged (#901).
- **First Proof** — When a Python wrapper only returns a value, First Proof can challenge an executed comparison in a same-file helper it calls. A `return None` crash alone no longer earns CAUGHT in `--mine`. The scan explanation also distinguishes Python analysis from pattern coverage and names limits on SQL injection checks.

- **Measured review context** — [85 reports across Codex and Claude Code](docs/SAVINGS_TRACKER.md#codex-and-claude-code) took 26,219 tokens as briefs and 2,172,470 as full JSON. That leaves 2,146,251 fewer tokens (98.8%) to send if you choose the briefs. Deterministic local checks use zero model tokens. Receipts record the checks, inputs, verdict and coverage gaps. Agent work and optional model reviews are separate.
- **Claude verification** — Foreground checks need a positive result before the plugin displays CF VERIFIED. Failed exits, startup text and no-op results cannot earn a stamp. The settings installer retries short Windows locks and preserves concurrent edits (#894, #896).
- **Workspace scans** — `factory scan` stops after 90 seconds by default. Use `--time-budget SECONDS` to choose the limit. Expiry returns exit 5, partial findings and remaining Python coverage. `factoryd --prewarm` can prepare matching Python observations once while idle. The next scan still evaluates policy.
- **Credential reviews** — Recognized test signing values and example defaults are MEDIUM. Receipts show the original severity and source role. Other credential findings remain ineligible for risk acceptance. Baseline updates explain each refusal and whether a dispute is available.
- **IDE setup** — Doctor distinguishes an unreachable companion command from a missing package. Assembly and Doctor can use launchers next to the active Python interpreter when the IDE shortens PATH.

- **Live comparisons** — Codex and Claude Code update the report comparison after a wrapped doctor or architecture check, including JSON output. Each distinct full report and its compact summary count once. Live marks an older brief as stale separately from the editor’s usage counter. The comparison measures report size. Billing depends on the provider (#888, #892).

- **Claude Code Live** — The optional `code-factory-live` plugin sets up the local workflow at session start. The Stop hook names the successful check in a green CF stamp. It withholds the stamp for timeouts, incomplete results, background jobs and edits made after the last check (#886).

### Upgrade notes

- **Editor pricing plans** — The JetBrains and Open VSX planning documents now match the Full Suite price. The editor offers remain inactive. No checkout or subscription changed.
- **Python proof results** — First Proof can change an integer, float or boolean return value and remove a simple addition or subtraction. A type-only check can now expose a hollow test. A crash or an assertion inside application code alone cannot earn CAUGHT.

- **Live token meter** — Current session follows the active IDE session across restarts. Since install and brief comparisons stay separate for each editor. Codex counts increases after the first reading. Claude counts distinct observed replies including cached input, catches up after refresh gaps and keeps totals visible while idle. Earlier or unavailable usage stays unknown. Set `FACTORY_AUTO_USAGE=off` to disable automatic collection (#885).

- **CI scope** — `factory check --since BASE` reads changed Git blobs and records the base, head and diff. Use `--strict` for workspace context. Blocking policy and required security checks retain workspace scope. The default daily deadline is 90 seconds. Explicit budgets still apply (#872).
- **Automation** — `factoryd` closes after 15 idle minutes. Queued checks and running builds keep it awake. Restart with `factoryd --panel`. Warm workers retire after replying if peak memory reaches 300 MiB or cannot be measured.
- **Python support** — Use Python 3.11 or newer for the current package. On Python 3.10, an unpinned install can select 0.54.0. Check `factory --version` after upgrading (#883).
- **Hosted Muse access** — The connector specification exposes authorized reads. Upload and deletion remain separate operator operations. Hosted audit reads and uploads require an account entitlement from 2027-01-01 00:00 UTC. No automatic enrollment. Local audits remain unlimited (#882).

### Daily checks and proof

- **Claude Code** — The hook names the next repair for an invalid check. Help text stays out of the hook response and quoted command examples no longer interrupt work (#897).
- **Live** — When a scan exits with code 2 and records no verdict, its history says “Not run”. It cannot clear a previous finding. Check the terminal for the original error (#900).
- **Paired functional review** — `factory counterexample review` locates candidate lines in supplied Python files and checks two local reviews against the current source. An optional `--second-look` accepts a fresh pair for unresolved cases. The command reports predictions without running project code, calling a model or changing release gates (#899).
- **First Proof on a diff** — Repeat checks reuse test calls and function boundaries when file contents match. Each run checks the current diff before picking a function. An unchanged helper called first can no longer hide a later call to a changed function (#894, #898).

- **Live efficiency** — Codex and Claude show the last report's token reduction and time separately from host usage. Repeat reports refresh that reading without increasing saved totals. Automatic editor views hide the manual comparison form.
- **Editor recovery** — The JetBrains integration checks the active workspace and viewer build before reopening Live. A closed listener no longer keeps the panel on a dead connection. This change ships with the next editor update.
- **CLI startup** — Windows tool discovery reuses executable lookups while the search path stays current. The core also loads fewer dependencies repeatedly inside functions.
- **Cold Python scans** — The scanner spends less time fingerprinting syntax trees and shares repeated import lookups during one analysis. It rechecks cached paths before accepting the import graph. If those paths change, rerun the check on a stable workspace.
- **Database checks** — A scan shares syntax and import data only while building one database analysis. Subsequent checks recompute bindings, including changes to an imported database driver. Missing evidence still appears in the result.

- **Repeat scans** — Cache lookups now hash test files and `conftest.py` without parsing them a second time. Changes to those files or the selected pytest configuration still invalidate the cached scan (#887).

- A completed baseline pass now exits 0 with `scan --detailed-exit-codes`. Receipts retain the findings. Strict completeness and budget checks still apply. Ruff diagnostics retain the rule, path and line (#872).
- Workspace scans reuse authenticated Python results only when the inputs match. Engine or rule changes invalidate stale observations. Long scans report progress on stderr and include timing and reuse counts in JSON (#877, #883).
- Recognized local pytest fixture placeholders are reported at INFO. Global credentials, importable settings and other credential-like values keep their original severity (#883).
- Missing native checks are reported separately for each language. Run `factory adopt --verify-workers` to check the setup. Partial checks retain only matching evidence. Live and the CLI report incomplete Launch Check coverage (#877).
- First Proof skips discarded logging calls and typing-only branches. Mark an equivalent mutation with an inline `# factory: ignore-mutant`. Suppressing every candidate produces no proof.
- The [batch review script](scripts/dogfood_batch_scan.py) inventories local Git history and can run an explicitly trusted probe in a verified copy of each revision. A test-only repair must catch the same mutation. Missing repositories and incomplete checks remain visible.
- First Proof handles quoted Git paths, custom prefixes and spaces. Export a selected test pair as an offline badge and receipt. Python, JavaScript and Go verifiers check the same bytes and optional Ed25519 witness (#882).

### Live, IDEs and agents

- Muse Code Factory Build Audit 2.0.2 shows attempted, caught and unresolved checks from a validated local readiness receipt and suggests the next review step (#882).
- Live prefers the IDE pane, remembers local-check preferences, retires stale viewers and retries brief Windows file locks. The guided view puts settings below the bricks. Professional views condense status and preserve scan scope (#872, #882).
- The token meter separates current and lifetime totals, observed increases and matched comparisons. Codex, Claude Code and OpenCode report different scopes. Report size measures input reduction only (#877, #882).
- T3 can display an existing checkpoint without rerunning it. OpenCode shares readiness reads and avoids invalidating audits on meter updates. JetBrains reuses its loaded panel. Muse and local MCP can display scoped proof counts (#882).
- The Claude Code stop gate checks a completion claim against a successful check after the last edit. It skips transcript processing when there is no claim to verify (#882).
- MCP loads tool backends on demand, recovers after malformed UTF-8 messages and includes tool-selection guidance. The package installs `factory-live`. Windows tool discovery detects a new executable earlier on PATH (#878, #881, #882).

### Assembly, access and evidence

- Assembly requires correctly typed evidence and nonempty mobile captures. Set `FACTORY_FORGE_ADOPT_EXISTING` to the exact feature name to validate existing files without replacing them. Approval gates still apply (#880, #882).
- Trace verification confines evidence to the workspace. SpecLine verifies manual approvals separately. Deep-audit proof and CLI checks now validate their inputs more consistently (#862, #867, #872).
- The direct US$29 Launch Readiness Report uses a submitted scan summary. Report access and full refund requests last seven days. Its signed receipt binds the supplied hashes. Muse grants no checkout authority (#876).
- Stripe seat delivery checks the full invoice amount, currency and subscription identity. Partial and bundled subscriptions are rejected. A same-second initial payment can still activate the intended seat (#874).
- The [offline RED-TEAM fixture](docs/EXTERNAL_RUNTIME_EVIDENCE.md#run-the-offline-reference-server) covers submission and report retrieval without a private service. Existing bridge imports remain available (#872).

### Verification and release engineering

- Architecture checks count dynamic and wrapped import edges. Tool lookups and YAML reads reuse work. Compare cold and warm timings on the same checkout. The 5× figure in commit `10aaa8e2` is not a general speed guarantee (#863, #873).
- Consolidated test files and retired duplicate documentation. Use the [start guide](docs/START_HERE.md) for current commands (#864).
- Benchmark rankings require verified registered replays. Incomplete scans or inconsistent counts cannot qualify. [Local SWE-bench review](docs/RECALL_PRECISION.md#local-swe-bench-functional-review) reports lint, functional judgments and exact locations separately. Independent recall remains unscored (#880, #882).
- The publisher checks the distribution list and checksums, then smoke-tests the built wheel in an isolated job before signing, PyPI trusted publishing and GitHub release. The protected tag and approval checks still apply (#884).
- The one-time cadence exception covers core v0.55.0. The MCP Registry update waits for the separate Friday release. Editor versions stay unchanged.

## 0.54.2 (2026-12-19)

- **T3 Code** groups activity for a single changed app, separates reported thread usage from workspace totals and adds an opt-in repair action for a missed Python assertion. The action can use a paid agent turn. It rechecks the same challenge on a test-only successor and leaves release decisions with the reviewer (#859).
- **Unlimited local audits** cover workspace, static and deep CLI scans without a paid seat or Assembly setup. Proof Agent allowances and external service terms are unchanged (#850).
- **Daily checks** let you choose audit units. The MCP hollow-test loop and stop gate tie repairs to verification (#849).
- **Live status** follows the selected app and T3 thread. Guided mode offers a direct staged check in assisted sessions and setup instructions elsewhere. Unchanged saves reuse results without temporary copies. The reader rejects conflicting pass records. Use `factoryd --status` to see the current result (#853).
- **Assembly** finds acceptance contracts in `specs/ssat/` and still accepts existing project paths. The new `[assembly]` extra uses the same pins as `[factory]` (#851, #853).
- **Release packaging** includes the full Apache-2.0 terms and updated notices. CI checks archive contents against an allowlist. Release tooling recognizes candidate tags and checks dated changelog entries and PR references at the selected commit (#852, #854, #855).
- **Benchmark reporting** identifies model reviewers and labels illustrative data. The human audit is still 0/60 and Q16 remains unscored (#856).
- **Release scope** includes the owner-approved cadence exception for core v0.54.2 only. Editor releases remain separate. Live paid redemption and production tenant isolation remain unverified.

## 0.54.1 (2026-12-19)

- **Assembly** generates a single final output map for web and agent UI starters and avoids creating disposable Forge state. A missing plan or sequence position now identifies what to restore. Product-specific proof and approvals remain required.
- **Daily checks** add selectable lint, hollow-test and security lanes for diffs. Senior mode pins project and revision details, scoped findings, First Proof, duration and next action. Missing measurements display a dash.
- **Analysis** isolates cached syntax trees from mutation and checks helper identity before reuse. Command startup avoids constructing unrelated parsers on the bare path.
- **Release scope** includes the owner-approved cadence exception for core v0.54.1. Editor releases remain separate. Q16 is unscored. Live paid redemption and production tenant isolation remain unverified.

- **Local workflows** — choose local Auto-audit, a named Assembly, or both in [Guided or Pro](docs/START_HERE.md#choose-a-workflow). `factoryd --panel` watches saves and staged changes. First Proof requires trusted tests. Agents can read the same status with `factory.audit_status`.
- **Upgrade requirement** — core and companion installs require Python 3.11+. The 0.54.0 wheel still allows 3.10 for core alone. Doctor now exits nonzero for a failed companion check.
- Daily workflow — the generated hook checks staged files across languages. Use `check --require-complete` for a full-scan gate. First Proof prioritizes changed tests and matching modules in large suites.
- Scan reporting — `scan --explain` gives immediate help. Use `scan . --explain` to scan, `--detailed-exit-codes` for distinct CI outcomes and `--worktree` for explicitly uncommitted evidence. Budget stops remain blocking without a HIGH alert. Missing native plans appear up front. JS test-harness eval leads use INFO in text only.
- Scan performance — index ancestor test fixtures once per snapshot, retaining fixture precedence and evidence ordering.
- `factory check --watch --json --turbo` and assisted Live can prepare mixed staged changes while preserving coverage warnings. Live discards stale readiness on index changes. Scanner updates invalidate reuse even if size and timestamps match.
- `factory first-proof --discover` suggests matching root `mutant.json` and `review.json` paths for review without running project commands.

- Launch Check flags server keys in browser code, unprotected Supabase tables and private environment files. A tracked `.env` now stays flagged even after an ignore rule is added. A failed index lookup makes coverage incomplete. Use `factory scan --fix` to preview supported edits and review them individually. Removing a file from Git and rotating exposed keys remain manual.
- Claude Code can check completion claims against test results after the last edit. Run `factory agent stop-gate --install` again to consolidate duplicate hooks, including Python fallback commands on machines without `factory` on PATH. Custom commands are preserved.
- TypeScript added opt-in verification of staged, isolated modules against a pinned compiler. See the [setup and limits](docs/START_HERE.md#check-file-coverage).
- Live offers Factory, Balanced and Senior views. Senior shows timings, evidence and resource controls without game effects. Launch Check reports partial coverage when a workspace or batch could not be read in full.
- Performance changed worker scheduling to balance larger files, reused syntax trees within one analysis and cached import summaries by source digest and package. [Measure cold scans separately from cached rechecks](docs/START_HERE.md#measure-scan-time).
- Architecture health now follows imports into subpackages and reports package initializers. The cycle limit remains 40 modules. Earlier reports counted top-level modules only.
- Evidence preserves completed benchmark results for verified replay and validates calibration inputs. Q16 remains unscored.
- Installed 0.54.0 still enforces the January 15, 2027 UTC default. The February change below applies to builds containing this update. Existing installations need an updated package.
- Live now recovers from stale viewer ports and interrupted streams. The connection indicator shows persistent authorization failures. A tab can renew its session only for the same workspace, viewer build and access mode. Reattach with `factory-live --root . --attach` after changing any of them.

- Basic remains free. Core metering starts February 2, 2027 UTC. Added a separate Solo entitlement for one named user with 25 workflows and 25 scans per month. Solo checkout remains in testing. RED-TEAM Pro stays separate.

- Fixed `scan --dispute` and `--update-baseline` copying a new approver or ticket onto unrelated findings in the baseline and SARIF. If you used 0.54.0, compare those fields with your last reviewed baseline before relying on older approvals. Existing records are not rewritten.

## 0.54.0 (2026-12-18)

- **See which check comes next.** Choose Guided, Professional or Mission Control in Live. Follow the seven bricks from the current change to its evidence.
- **Prove a repair.** Rehearse a First Proof assertion in isolation. Recheck the same change before accepting the repair.
- **Catch conflicts before merge.** Review interactions between queued changes and inspect local fleet results.
- **Check account isolation.** Signed test users exercise REST and MCP access in both directions on isolated databases. Public readiness passed. Production account isolation and paid redemption remain unverified.
- **Keep high-risk findings visible.** Critical and credential findings cannot receive new risk acceptances. Reviewed false-positive disputes require a different approver and expire within 30 days. Existing legacy acceptances lapse on January 20, 2027.
- **Q16 remains unscored.** This release makes no new held-out recall or precision claim.

- Bind model-role evidence and fleet checkpoints to the reviewed inputs. Require a fresh 161-case regression for the release commit. Keep Live viewer metadata out of staging.

## 0.53.1 (2026-12-17)

- **Fix a finding in place.** Run `factory scan --fix` to review supported Python changes before applying them. Undo a change if needed.
- **Know what was checked.** Offline configuration checks flag leads in Kotlin, Rust, shell and PowerShell. Signed worker coverage is reported separately.
- **Verify recovery.** Queue a staged recheck in Live and compare the two receipts. Reused results retain warnings. WebMCP and Jev share review context without a second scan.
- **Q16 remains unscored.** This release makes no new held-out recall or precision claim.

- Support T3 v0.1.16 alongside v0.1.14. Reuse the opening watcher snapshot and reject conversation-only checkpoints as code evidence.
- Query findings, coverage and repair history through read-only Live WebMCP tools. Verify shared card integrity offline and prepare review drafts. T3 handoffs withhold stale checkpoint evidence. Fix Jev report reads on Windows Python 3.12.
- Queue one staged recheck in Live, compare both receipts and count only a matching repair toward recovery (#773, #778).
- Share the current review with WebMCP and Jev. Muse Code 0.53.1 shows the evidence and next check in one brief (#775, #779).
- Reuse verified mixed-file scans without dropping warnings and build syntax inventories and parent maps in one pass (#776, #777).

- Require current evidence for each changed dependency manifest in `factory check` (#754).
- Show recent session token and cost warnings separately from measured savings in Live (#759).
- Bind IDE handoffs to the workspace and viewer build. Detect broken installations and stop waiting when a viewer exits (#757, #758).
- Recover verified scan verdicts in VS Code when the editor drops a file event (#756).
- Keep fleet deadlines within budget, recheck Git references and tie PR recovery to its comparison base (#752, #753).
- Stream staged Git objects in bounded batches and avoid launching Git on every idle Live refresh (#751, #755).
- Give Claude Code one scoped RED-TEAM review checkpoint before packaging when a PR check requires it (#760).
- Recognize report filenames, versions, times and owner emails in their named metadata fields while retaining local destination checks.

- `factory scan` lists findings right after the result line, with a severity breakdown that matches it. The coverage scope, exit-code legend and evidence notes move behind `--explain`. Bare `factory` in a script or agent prints plain next-step, state, brick and proof lines instead of internal names, paths and a star request.
- Review Python repairs with `factory scan --fix`, triage individual findings, explain a finding ID, and undo a reviewed edit. Set shared scan defaults in `factory.toml`.
- `factory scan --fix` also offers `yaml.safe_load`, `except Exception` and argument lists for literal shell commands. A plain scan says how many safe fixes are ready. Agents can list the edits with `factory scan --fix --json`, which writes nothing.
- See the last check in a terminal or the VS Code status bar. Track a persisted feature in VS Code and OpenCode, and use a bounded Claude Code stop check with current Polymath guidance.
- Verify an imported RED-TEAM audit against a pinned receipt, environment and exact Git diff. Optional GitHub suggestions offer a timeout on narrowly matched added lines.
- Offline pattern checks now cover Kotlin, Rust, shell and PowerShell. The optional Rust accelerator uses the same file selection, rules and evidence as Python. These checks generate review leads and leave signed worker coverage separate.

- Open **Error replay** in Live to copy a repair brief, save an observation receipt, or request a staged recheck in assisted mode. Live links the original and retry evidence and celebrates a verified return to zero open issues.
- Open AppForge designs from the raised gallery button beside connection status in Live.
- See stage progress, elapsed time and a measured ETA inside the token meter. A burst marks the last matched recovery, with a motion-free alternative.
- Serialize overlapping Claude Code recorder hooks and publish complete event files without replacing earlier records.
- Build just the requested daily CLI parser and suggest likely flags without echoing unknown option values.
- Read T3 worktree and checkpoint identities together. Let MCP clients check a receipt listing for changes without repeating the full response.
- Accept DeepSeek Chat Completions usage exports and reconcile cache hits and misses before comparing costs.
- Separate accepted findings from new blockers in human scan output. Keep narrow, unambiguous Python declaration renames linked to a reviewed acceptance.
- Enforce tenant approval policy and report check delivery times, exhausted retries and missing support evidence through the hosted API.
- Separate scan output, baseline matching, decision readback and database analysis from their former CLI and provider modules.
- Split the slowest cold benchmark across two runners while retaining ten independent samples.

## 0.53.0 (2026-12-16)

- **See what still needs work.** Live tracks seven bricks beside your editor, shows where a check stopped and clears a warning after the matching repair passes.
- **Focus on new findings.** Compare scans with a reviewed baseline, read a fix hint in the terminal and see which languages and files had limited coverage.
- **Check a teammate's proof.** Verify a [shared proof card](docs/PROOF_CONTINUITY_LEDGER.md) offline with Python. The import cycle limit is now 40 modules.

- Explain command typos, scan results and First Proof next steps in the terminal (#739).
- Let worker queues regain capacity after pressure eases. Allow up to two minutes of clock skew for issue times while enforcing strict expiry (#741).
- Avoid false ledger changes on Windows by checking timestamps on the open handle and file identity on the path (#742).
- [Recount the original Q15 decisions](https://github.com/zrk222/code-factory/pull/715#issuecomment-7766618277). Both initial model labellers agreed on a matching line in 30 of 60 v4 cases. The final labels counted 31. This historical comparison uses the original changed files and labels.

- Verify a shared First Proof card with Python alone. Reviewers can also check a pinned CI receipt or export and verify an ordered history of one contract's observations offline.
- Reject duplicate or contradictory HSF gates, inflated test totals and false zero-cost claims. Calibration now requires a pinned reviewer trust root and distinct reviewer identities and keys.

- Open Live beside trusted local editor work or in a compact terminal companion with `factory live --popup`. Track measured stage progress, inspect receipt limits and earn milestone XP automatically. Use `FACTORY_LIVE_AUTO=off` to opt out.
- Keep excluded sources in the worker inventory, recheck shared proof bytes at plan completion, and preserve usage uncertainty when stage totals disagree.

- Show Polyglot coverage by language in scans, daily checks and Live. Verify signed static declarations separately from observed file counts and independent review.
- Cap the largest Python import cycle at 40 modules, down from 111. Architecture checks count imports inside functions and block a 41st module in the cycle.
- Scale worker pools to available CPU and memory. Long queues reduce prefetch under pressure and recover in order. macOS now reads native CPU and memory counters. When both CPU limits are set, the lower one wins.

- Review local CSV, TSV and JSON exports with `factory audit data --file ledger.csv`. Scans and staged checks share the same value-free leads for sensitive fields, duplicate transactions, amount differences and journal imbalances.
- Return unclear requirements and unassigned scenarios to Intake Grill. Studio can plan independent work while affected requirements wait for answers. Loop Passports recheck manifest claims, and missions reject stale PRDs or changed inputs.
- Live resolves a repaired static-only scan for its exact scope while keeping deep verification pending.

- Add offline file-policy receipts to scans and daily checks. Mixed-language projects get local configuration checks and explicit reasons for limited, unreadable and skipped inputs. Live groups coverage limits without exposing private paths.
- Live now distinguishes prior warnings from open failures. In Studio, tracker results stay beside the action that produced them.

- Studio now lets users choose a Linear team and completed state by name or sign in to Jira Cloud through Atlassian CLI for read-only imports. Changing connections clears the previous ticket and preview.
- Staged checks now report JSON, TOML, HTML and Markdown integrity alongside separate security coverage. Malformed staged input blocks the check and appears in SARIF.

- Reconcile the public Q15 review counts with `study funnel`. Blinded overlap reports now show case gains and losses against the reference and use whole-line precision targets.

- Live now distinguishes an empty index from an unavailable scan and keeps earlier failures with unknown scope open for review. Package retries reuse only a strictly verified run with matching stage receipts, and paused missions name the human checkpoint.

- Use `factory live --assist` in a trusted workspace to prepare the next staged scan and recheck it on demand. Standard Live remains read-only. Guided, Pro and Mission control views share the same receipts and preserve unresolved issues.
- Watch a local seven-day proof history with streaks for distinct changes, verified repairs, repeated blockers and matched time savings. Limit competing worker pools and run nested jobs inline.
- Use `factory check --autopilot NAME --since BASE --trust-tests` for a named feature. Use `factory continue NAME --persist-intent` to resume delivery from a pinned release contract, including after a human checkpoint or an interrupted local package copy. Release authority stays with the owner.

- Install Cursor’s read-only MCP entry with explicit confirmation, preserve other servers and follow scoped proof activity through the terminal and Live.

- Follow seven bricks, handoffs and recovery in `factory live --terminal`. Use `/cf-live` in OpenCode or ask DeepSeek Harness for the read-only activity view. A matched repair clears the alert while preserving recent failure history.

- Check worker readiness and recent proof activity from DeepSeek Harness, Meta Muse and OpenCode. Evidence stays local. OpenCode now picks up idle sessions waiting behind another audit.
- Live keeps the failed command visible beyond the recent activity window and reuses unchanged token counters across refreshes.

- Check a signed worker plan with `factory adopt --verify-workers` before execution. A valid signature leaves coverage and independent review open.
- See repeat proofs, active days and the gap between two recent proofs in `factory adopt`. The measurements stay local.
- Isolate sandbox checkout and activation tests from the hosted database. Live Full Suite redemption remains unverified.

## 0.52.12 (2026-12-15)

- **Keep empty commits moving.** A plain staged check returns `NO_CHANGES` without claiming proof. Strict checks and committed block rules still require changes. Generated lifecycle receipts stay out of Git without hiding your own files.
- **Find gaps in changed Python code.** First Proof names uncovered functions when no eligible candidate is found and no pytest file mentions the function or its module. The strict hook exits 1 on a missed mutation or an uncovered change.
- **Know when the clock ran out.** An ordinary staged check reports `INCOMPLETE` when its scan times out. Required checks still block. First Proof prefers a Python environment with pytest, and upgrade guidance points to the running interpreter.

- The daily check rechecks Git state before accepting a no-op. Existing ignore files and linked targets are preserved. Only exact generated ignore policies are excluded from deep audit inventory.
- The strict First Proof hook uses `factory first-proof --since HEAD --strict`. `--mine` reports a missing test environment instead of substituting the sample.
- A timeout on an advisory check leaves a local receipt without release authority. See [#720](https://github.com/zrk222/code-factory/pull/720).

## 0.52.11 (2026-12-14)

- Run the offline daily check through the `code-factory-check` hook or GitHub Action `mode: check`. Empty hooks report NO_CHANGES. New Git workspaces keep local receipts out of staging.
- See recent project proofs and measured token pairs with `factory adopt`. Request signed non-Python worker evidence by language with `factory check --since BASE --deep`. Independent review is still required.

- Scale CPU and scan workers to available memory with an 8 GiB planning ceiling. Stream sensor results and skip cache construction when caching is off. Explicit worker counts remain subject to memory and affinity limits.
- Run staged and branch checks in T3. The current mission shows the next action, a receipt fingerprint and measured usage. Changed inputs require a recheck.
- Recheck fleet inputs and deadlines before returning results. Order same-tick retries in Live and preserve Windows First Proof diffs containing non-UTF-8 text.

- **Check a change in one command.** Run `factory check --staged` for an offline verdict. Route maintenance work through reviewed missions and require sealed evidence for agent runs.
- **See work as it happens.** Live shows real handoffs, fast command results and resolved retries. Configured local RED-TEAM reporting follows existing jobs without spending a free report.
- **Use the paired v4 review prompts.** On 60 held-out Q15 cases, confirmed fix-hunk hits rose from 24 to 33. Model-judged precision fell from 124/124 to 172/180. These results cover review of changed files only.

- Include one advisory next action in daily check receipts and Live, with five review dimensions and explicit limits on measured scope.
- Archive two spent study inputs under their original Git hashes. The exclusion sets and the 9 MB evidence budget are unchanged.
- Keep Live, FactoryLine and AppForge on the same build when different CLI versions are installed. Standalone bricks keep their existing entry points.

- Follow existing RED-TEAM jobs from brick 7 or the Live reports switch. Live opens in light mode. Replay recent handoffs, see which approval is pending, and follow cross-brick returns after repairs. Monitoring starts no scan.
- Require the current Assembly sequence and its approvals. Recheck watcher inputs and fleet manifests before returning results. Run incident and test repair proofs separately.

- Run approved Assembly stages with `factory check --task … --run-bricks`. Agent PR checks require a named or mapped mission. Detect nested mobile projects and explain missing evidence.
- Require assertion-only rehearsal and matching module bytes for test repairs. Regenerate old proposals before rechecking them.
- Validate frozen paired study runners, including role isolation, model cutoffs, decoding and token limits. This metadata check cannot authorize sampling.

- Discover local test routes with `factory adopt`. Reuse identical staged scans in `factory check --watch --json` and verify named maintenance missions against their trusted base.
- Rebuild C and C++ First Proof trials with Clang. Require a named assertion failure between two passing builds.
- Require explicit execution and an approved validator digest for `factory wrap`. See [the migration example](docs/EVIDENCE_SUPPLY_LINE.md).
- Recheck applied test repairs, replay sanitized production regressions, require physical mobile evidence and resume authenticated fleet runs. Live displays measured proof outcomes.
- Score file selection separately from downstream recall using frozen opaque inputs. Missing and failed cases stay in the denominator.

- Try one sealed, test-only assertion repair in a disposable copy and recheck the same break. Review the resulting patch before applying it.
- Schedule staged fleet checks under one budget. Verify the exact Git diff and receipt before publishing a PR review.
- Require matching model-role pins for v2 study registrations and signed, complete human calibration before scoring a 60-item review.

- Add `factory check` for staged changes and trusted, clean CI checkouts.
- Publish and verify the Official MCP Registry descriptor through a dedicated workflow that can recover missing listings (#700).
- Update FactoryLine editor packages to 1.5.1. VS Code and Open VSX add the one-time Sponsor link, and JetBrains adds Code Factory Live to the tool window (#703, #705).
- Update the optional review adapter with more repository context and a second-review option for disputed evidence (#708, #714, #715).

## 0.52.10 (2026-12-13)

- **Build a mobile starter.** Use `factory appforge build` to create an Android debug APK or an Expo project for iOS and Android.
- **Check what Muse returned.** Run `factory muse prove` to compare signed responses with independently pinned expectations. Missing or conflicting evidence stops the gate.
- **Follow RED-TEAM reports.** Press **7** in Code Factory Live to see the reporting operation, elapsed time and result alongside the six assembly bricks.

These features ship in the wheel and offline bundle. No separate patch is required. Windows signing fixtures use a shorter search path with the same timeout.

## 0.52.9 (2026-12-13)

- **See the file under test.** Live lifts the working brick, shows its current filename and keeps separate app tabs in one workspace.
- **Compare token usage.** Preview the difference between two runs, then record a comparison with evidence of the same outcome.
- **Trace a release.** The offline bundle follows the approved tag. Pull request evaluations use read-only permissions and a separate workflow publishes advisory summaries.

- Code Factory core remains free through January 14, 2027. Basic and Full Suite limits start January 15 UTC. RED-TEAM Pro is a separate paid service available now.

- Live shows raised bricks only while they are working. Idle, completed and disconnected bricks return to a flat view.
- Run PR evaluations with read-only access. Publish advisory summaries from a separate default-branch workflow.
- Derive the offline bundle name from the approved release tag and use one exact-tag field for existing cadence exceptions.

- Live adds per-client views, an opt-in JetBrains launcher, a connection indicator and a local token comparison with a receipt command. Counts without outcome evidence remain previews.

- Use `factory live --app NAME --attach` for separate app tabs in one workspace. T3 thread IDs select distinct views automatically when provided.

- Code Factory Live shows the current filename inside its working brick during local Python scans, repository First Proof attempts and supported single-file companion commands. Only the basename appears. It clears when work ends.

- Separate native observation storage from optional Jev review. Python callers using the internal `context_efficiency.build_informed_actionability_case` helper should use the existing `factoryline.jev_classifier.build_informed_actionability_case` entry point.

- Calibration and recall receipts share one implementation for precision, recall and Wilson intervals. Reading these metrics no longer loads the benchmark runner. Benchmark receipts now include the metrics source hash.
- Intake and strict intent compilation share a single PRD parse. Fenced examples no longer supply requirements, actors, goals or framework recommendations. Mark fenced acceptance scenarios as `gherkin` or `feature`. Receipts still bind the original bytes and line numbers.
- Keep non-goals separate from delivery requirements. Acceptance needs a connected Given, When and Then sequence with nonempty steps.
- Compute trace metrics once per cohort and category. Use accurate cost summation at policy limits and mark unrepresentable measurements incomplete.
- First Proof reuses the parsed file for mutation selection and application. Entitlement refresh now runs independently of the command-line interface.
- Bind imported, cached and directly presented seats to the commercial issuer in the installed wheel. Reject missing pins and environment overrides. Release CI checks the installed pin against the delivery page.
- Return exit code 2 when `first-proof --mine` falls back to the built-in sample. Label sample results in terminal, Markdown and SVG output and attribute the sample to its bundled policy.

## 0.52.8 (2026-12-12)

- Restored Intel Mac support in the offline application bundle (#685).
- Added a GitHub first-run walkthrough and RED-TEAM scoreboard (#687).
- The RED-TEAM bridge refuses nonlocal target arguments before dispatch. First Proof comments now identify mutation testing by name.
- Full Suite supports annual seats at US$139.95. The US$12.95 monthly promotion runs through April 30, 2027. Each billing interval has its own checkout binding and the same monthly allowance.
- Code Factory Live now shows job progress for the private RED-TEAM 25-tool MCP security suite and the latest report count and tier. Studio shares the summary. Access requests open email without attaching private project data.
- First Proof now discovers test files across languages in one walk. Use `factory first-proof --discover` to see prerequisites. Automatic pytest selection checks the requested scope before ranking, reports truncated searches and directs other projects to reviewed manifests.

- Provider routing now checks remaining mission budgets, preserves the strongest tier for high-risk work and retries, and uses one verified mission snapshot per decision.
- Proof verification streams artifact hashes. Assembly and verification now share stage contracts, and the Janitor release check runs independently of CLI setup.
- Decoupled receipt, intent and runtime checks from their callers. The largest circular dependency group fell from 99 modules to 47, counting function-local imports.
- **Upgrade the signing dependency.** The core package and enterprise extra now require cryptography 51.0.1 or newer within 51.x.
- **See which test missed a break.** First Proof can show the missed change, the test to strengthen and a suggested assertion in a pull request.
- **Follow a fix across scans.** Finding IDs survive unrelated comments and blank lines. Incomplete scans explain the missing evidence.
- **Track recovery in Live.** A successful retry marks a failure resolved while preserving the original count.

- GitHub First Proof updates a single bot comment for same-repository changes and leaves fork results in the job summary (#678).
- The hosted Full Suite path binds paid checkout to one named seat and a single-use licence claim (#671). Live fulfilment remains unverified.
- The worker and entitlement builds use the 51.0.1 cryptography floor (#676).
- Static scan IDs now survive unrelated comments and blank lines. Older location-based IDs can differ. Map `legacy_finding_id` to `finding_id` on the same revision before migrating suppressions. [Compatibility and SARIF fields](docs/OVERVIEW.md#matching-findings-across-scans) (#614).
- Incomplete scans explain which evidence is missing and what each check would establish. Review guidance preserves the scan scope (#613).
- Architecture health grades individual modules on size, dependency count and cycles, including function-local imports. The largest allowed import cycle is 111.

- T3 can open the current mission directly from a linked thread. Readback includes recovery counts and measured savings. Idle watchers poll less often.

- Worker pools now account for CPU pressure, affinity and available memory. The scheduler queues at most two tasks per worker and runs serial work inline.
- Context verification rejects altered token budgets and checks for file changes across the read batch. Cache telemetry closes its database handles promptly.
- The [Q9 model follow-up](docs/RECALL_PRECISION.md) reports lead recall, consensus recall and review volume separately. Precision is model-adjudicated and remains uncalibrated.
- Cold-scan benchmarks now measure parent peak memory and check complete Python coverage and repeatability.
- Release and retrospective attestation share one pinned Sigstore client and signed production Rekor v2 configuration. A preflight checks signing support before the release build.
- Live separates measured Assembly usage from paired token savings. Savings imports accept OpenAI and Anthropic usage records and reject contradictory totals.
- `factory efficiency pack` and `select` now support `--brief` for compact agent input. `--out` still saves the full verifiable packet.
- Code Factory Live now shows resolved failures in green when the same action or Assembly stage succeeds on retry. Historical failure counts stay visible.
- Hunter now verifies the static reports produced by the recall harness, separates baseline and sink evidence, and recomputes credit when a line loses one matching family. Q9 stays pinned to its recorded commit.
- Hunter confirmation v2 binds each review stage to its own packets and answers. Missing answers stop confirmation. Every registered case stays in the denominator.
- Janitor checks the classification ledger once per captured tree. Advisory exceptions now expire on changes to the file or classifier evidence. Review and rebind older exceptions before using them again.

- Local secondary review now preserves exact sink references when the same text appears elsewhere. The reviewer checks source spans, dependency hashes and evidence roles before accepting new packets.
- Most CLI commands now build only their own argument parser. Global help and unknown options still use the full registry.
- Context packets now use the same size limit for saving and verifying. The CLI shows how to verify the cached original, and context shards use the exact packet they verified.
- `factory efficiency select` reuses required files for matching roles and prioritizes directly imported calls from changed Python files. A verifiable fingerprint links both files and the import, call and definition lines.
- Janitor `guard` now finds the default key created by `factory ops janitor keygen`. The staged pre-commit hook can use it without `--signing-key` (#660).
- Rust First Proof explains when the Git snapshot lacks a root `Cargo.lock` and how to add it (#660).
- Moved the entitlement HTTP server out of the enterprise CLI, escaped line breaks in Stripe event logs, and passed configured MSVC library paths to SwiftPM on Windows (#660).
- Signed-receipt CI downloads artifacts by run attempt. The full macOS suite runs in two parallel shards (#660, #661).
- AppForge's `android-instrumentation` runner checks the installed build, run ID and named test result against device evidence. Added the `appforge-device-proof` workflow (#663).
- Assembly now directs users to `factory appforge next --root .` for a missing mobile stage and shows that step before shipping (#663).
- Muse can count successful authenticated REST audit reads when enabled and return signed `factory.muse.read.v1` receipts. Check them with `factory muse status` or declare `muse:scope` for Assembly verification (#662, #663).
- Prepared FactoryLine 1.5.0 for VS Code and JetBrains (#659).
- Isolated database evidence from package startup. Architecture checks reuse unchanged module summaries within a process and recheck import cycles after every edit (#664).
- Improved the local update check. The terminal shows both versions and a recovery hint for missing manifests. CLI and MCP validate the same manifest once per request.

## 0.52.7 (2026-12-11)

- **Run all six bricks offline.** The signed CPython 3.11 bundle includes FactoryLine, SpecLine, ForgeLine, HSF, Prestige and AppForge (#655).
- **Prove mobile changes.** Run First Proof on Kotlin, Rust and Swift, check Android surfaces and verify signed HSF decisions on the CI return path (#642, #644, #645, #647).
- **Track a fix from intent to recheck.** Seal testable requirements and link proof receipts to Linear, GitHub Issues or Jira. Changed intent invalidates downstream evidence (#648, #651).
- **Check the evidence.** The Q9 workflow pins scanner inputs and publishes static results separately from the local model follow-up (#650, #654).
- Added LangGraph checkpoint and resume assurance and mobile design, device and submission evidence.
- Improved CPU worker scaling, import boundaries, and CLI startup. Consolidated macOS CI, ran quality work alongside recall replay, and added a single-watcher PR babysitting command from #653, shipped through #649.
- Added GitHub review ownership for release, commercial, and intent gates.

## 0.52.6 (2026-12-09)
- Held-out recall & precision optimization (`hunter.v5`): hybrid static-anchor seeding, overlapping monolith chunking, expanded Q9 source scope, 1-hop caller extraction (`caller-packets`), deterministic family normalization, and high-precision confirmation prompt (#639)
- Full RED-TEAM MCP CLI (`factory redteam call/submit/jobs/report/drop-zone`) and explicit `UNAUTHORIZED` HTTP 401/403 remediation diagnostics (#640)
- RED-TEAM lane made first-class and opaque to the model: `redteam-lane` skill, `purpose`/`intent` on every payload, purpose-led CLI and path-free recipe, `doctor` freshness verdict against the 2.5 purpose contract
- Polyglot First Proof 5-language performance & accuracy hardening, updated `[factory]` companion brick pins (`specline==0.6.1`, `forgeline==0.10.10`, `hsf==0.6.1`, `prestige==0.9.1`), and Sigstore OIDC release attestation + GitHub Build Provenance (#637)
- Bump `nesbot/carbon` from 3.15.1 to 3.15.2 in `/deploy/deep-adapters/tests/blade-runtime` fixing CVE-2026-140253 / CVE-2026-141398 (#638)

## 0.52.5 (2026-12-09)
- Optimize scanning, `factory doctor`, test execution, and Studio Live/Activity UX with brick-to-brick handoffs and KPI cards (#636)
- RED-TEAM MCP CLI wiring: `factory redteam wire/status/doctor` (#631)
- Entitlement hardening: deletion-wins ordering, `sub`-scoped revocation, pinned trust root, renewal/subject alignment, commercial settlement hardening (#627)
- Polyglot First Proof across five project languages (#632)
- Explain blocked and incomplete first-run scans (#615)
- 0.52.5 one-time cadence exception (report-only lane removed) (#622)
- 0.52.4 monthly-cap override completion (#623)
- Reduce to 135 core modules and verify brick gates in Assembly (#626)
- Offline enterprise security testing: complete audit-surface contract (fail-closed coverage) (#628)
- Bind Graph Ops proof links to Assembly, scan, and auditability tests (#629)
- Remove PR-611 scratch files and adopt manifest-derived cadence exceptions (#630)

## 0.52.4 (2026-12-08)

### Added
- PR #611 adds a Python client for the separately operated RED-TEAM MCP
  service. Service-side usage enforcement remains external.
- Architecture ceilings 474->476 (Python files) and 138->140 (core modules),
  per ADR `adr/redteam-mcp-bridge-v1.md`.

### Changed
- **One command to advance Assembly (PR #612).** Compact JSON keeps stage
  outcomes, native receipt links, and the next action. Resume reports include
  the original receipts for completed stages.
- **Measured token savings in Code Factory Live.** The activity panel shows
  net change and comparable-pair counts from the local savings ledger.
- **Less repeated work.** Assembly reads each intent manifest once before
  dispatch, validates usage before running stages, and shares one metrics
  snapshot between terminal and file output.
- **Leaner startup and CI.** Linear sign-in loads browser and HTTP dependencies
  on demand. Ubuntu Python 3.11 uses rebalanced test shards, and identity
  consumers import the protocol directly.

## 0.52.3 — 2026-12-07

- Compile changed HSF decisions in CI, verify the golden rows and planted counterfactual, and show each decision's proof and drift in Studio.
- Show live brick handoffs in Studio and report host and browser-capture diagnostics when a run cannot complete.
- Classify Janitor history leads by source role and explain the CI guard decision.
- Reduce redundant signed local OpenGrep launches and retain the exact profile digest in coverage and challenge evidence.
- Record focused native audit and documentation proofs before GitHub Proof Review compiles Graph Ops input edges.
- Document the offline handoff for reviewed RED-TEAM reports, with hash-bound before-and-after comparisons in Graph Ops.

## 0.52.2 — 2026-12-07

- T3 Code can read the current mission and proof through a structured advisory bound to the thread, worktree, HEAD and file contents. See [T3 Code integration](docs/T3_CODE.md).
- The wheel includes the lead hunter source fetcher and uses literal path matching when listing changed files.
- The factory extra pins SpecLine 0.6.0, ForgeLine 0.10.9, HSF 0.6.0 and Prestige 0.9.0. AppForge comes with the core package.
- Lead hunter v4 and a source scope for Q9. `scripts/hunt_sources.mjs fetch` materializes each case's fix diff and old-side files over every source and template type (Go, PHP and Java templates among them, which Q8's ecosystem scope missed for 15 advisories), and `lead_hunter_cli.mjs --hunt-index` hunts and scores them, reporting the ecosystem scope beside the source scope from the same answers. The v4 prompt adds template guidance and lets `also` name up to two more families. A/B on spent cohorts: on Q7, out of sample, v4 matched v3 (hunter 83 vs 84, union 87 vs 87 of 119), so its Q8 gain (union 81 → 88 of 120) is in-sample and not claimed ([A/B record](docs/evidence/hunter-v4-ab-20261206.json)).

## 0.52.1 — 2026-12-06

- Add The Janitor for signed credential review, Git history tracing, workspace quarantine, rotation checks, and a human-owned incident runbook. Start with `factory ops janitor keygen` and read the CI decision, reason, and next action in one terminal line.
- Add a high-recall sink-coverage lane (`deploy/deep-adapters/rules/semgrep-sink-coverage.yml`, 73 LOW-confidence rules in ten languages) whose alerts are review leads, not findings. On a fresh held-out set of 132 advisories published October–December 2025, frozen before any scan and scored once, the current detector and the new lane together put a CWE-family alert on the vulnerable lines for **58 (43.9%, Wilson 95% 35.8–52.5%)**, against 19 (14.4%, 9.4–21.4%) for the current detector alone. The cost is about 34 times as many alerts in changed files (38 per scored case against 1.1). See the [Q6 receipt](docs/evidence/heldout-recall-results-20261206-q6.json).
- `node scripts/sink_coverage_cli.mjs triage` ranks those leads by rule type, rule agreement, per-rule yield, file busyness and diff scope, gives each line its reasons, and says why a bug family produced nothing. With the advisory's bug family as focus, reading the top 5 lines per case reached 50 of the 132 advisories (37.9%). Signed deep-audit plans can run the lane through the `sink-coverage` worker mode; its leads come back separately from findings.
- Measure the precision of those leads: of 200 top-5 triaged lines sampled from the Q6 cases by a registered rule, blind reviewers judged 28 real weaknesses (14.0%, Wilson 95% 9.9–19.5%); AST-sink lines 17.6%, text leads 7.2%. Triage output now labels every line a review lead. See the [precision result](docs/evidence/lead-precision-results-q6.json).
- Add the Elephant-Goldfish lead router (`scripts/lead_router.mjs`, `scripts/lead_router_cli.mjs`): a fast blind model judges each top-ranked lead from a snippet, a stronger model with about 80 lines around the lead, per-rule track records and labelled examples re-judges what survives, and a deterministic gate reads confirmed lines first without dropping any. Packets never name the repository or advisory; verdict files are validated strictly and merged from deterministic batches; an evaluation refuses lost verdicts, records the digest of every input, keeps unreadable cases in its denominator and writes each case's routed lines, from which `sample` draws the registered precision sample. Lead ordering no longer depends on the machine's locale. Sink coverage v2 retires five noisy rules and adds five XSS lead rules. On development data (Q5 and Q6, both spent) every human-labelled line the router confirmed was real. Both are pinned in the Q7 plan before its one scan ([development record](docs/evidence/lead-router-development-20261206.json)).
- Freeze the next untouched cohort, Q7: 119 advisories published July–September 2025, chosen from metadata only and not scanned ([plan](docs/evidence/fresh-test-plan-q7.json)).
- Run Q7 once: union recall 50/119 (42.0%, Wilson 33.5–51.0%) against 17 for the detector alone; the Elephant-Goldfish router raised top-5 lead precision to 25.0% (50/200, 19.5–31.4%) and confirmed 70 lines, 65 of them real (92.9%, 84.3–96.9%), as judged by blind Claude reviewers with Fable adjudication ([receipt](docs/evidence/heldout-recall-results-20261206-q7.json)).
- Signed sink-coverage reviews return `review_leads` ranked by the triage scorer, and the repair queue lists leads separately from repair items.
- Add the lead hunter (`scripts/lead_hunter.mjs`, `scripts/lead_hunter_cli.mjs`, `deploy/deep-adapters/hunter/`): a model reads each changed file blind and names up to 8 lines per file where a fix would go; a second model confirms each line before it is reported. On the spent Q6 and Q7 misses (no strict hit from either static arm) it put a family-matching line on the fix for 36 of 61 and 38 of 55, against about 14 expected from random lines in the same files ([development record](docs/evidence/lead-hunter-development-20261206.json)). Evaluations now report a chance control beside the fix-hunk rule: on Q7, random placement of the sink lane's alerts would have scored about 35 of its 47 hits, so the deleted-line rule and above-chance counts are reported too.
- Record the Q8 result: union fix-hunk recall 81 of 120 (67.5%, 58.7–75.2%; target 80% missed), with the lead hunter at 78 alone, and 277 of 310 confirmed lines real (89.4%, 85.4–92.3%; target 80% met). Every arm is reported against its chance expectation and under the deleted-line rule ([receipt](docs/evidence/heldout-recall-results-20261206-q8.json)).
- Register the Q8 run before any scan: baseline, sink coverage, the router and the lead hunter on 120 advisories published April–June 2025, with two targets set beforehand, union fix-hunk recall of at least 80% and confirmed-line precision of at least 80%, plus the deleted-line rule and the chance control ([plan](docs/evidence/fresh-test-plan-q8.json)).

## 0.52.0 — 2026-12-04

- Measure detector recall once on a fresh held-out set of 329 advisories published January–March 2026, frozen before any scan: 31 had a CWE-family alert on the vulnerable lines (9.4%, Wilson 95% 6.7–13.1%). See the [Q5 receipt](docs/evidence/heldout-recall-results-20261205-q5.json).
- First Proof puts a test with no assertion first and proves on your own code that it cannot fail, the same test `factory scan` lists as `QUALITY_UNKNOWN_TEST_ORACLE`. It tries up to five tests, prefers functions that handle money or access, reports "caught N of M" and its trend, and `--test` re-checks one test after a fix. A mistyped `--root` now stops with one line and creates nothing (for every command), and a fallback to the sample says which tests it saw and why none qualified.
- Start with `factory` in your repository. At a terminal it offers to run one of your own pytest tests against a deliberately broken copy of the function it checks, and reports whether the test noticed. It breaks only a line the test runs, and never changes your files. `factory first-proof --mine` runs the same check directly; `factory first-proof --since origin/main` checks only the functions a branch changed, with a [pull request workflow](docs/GITHUB_PROOF_REVIEW.md#check-your-tests-on-every-pull-request) for any repository. Run `factory` again later to see the last result in plain words.
- Draft and validate intent in Studio, preserve assembly order across pauses, and recheck current brick evidence before a release decision.
- Verify the exact compiled HSF artifact against five acceptance cases in ProofLab. A planted threshold change must fail the approval boundary case.
- Advance independent AppForge targets concurrently and parallelize compatible Ubuntu CI jobs while retaining full coverage reporting.
- Attach paired detector counts and scan fingerprints to unresolved recall cases. The review queue records the distinct case roster and binds the detector evidence used for follow-up.
- Publish the [40-case Cohort B model-review results](docs/evidence/checkpoint-20261130/cohortB-prereg.md). The second pass raised fix-line coverage from 14 to 15 cases, below the 17-case recall gate. Both precision gates passed.

| Cohort B (40 cases) | Findings | Strict precision | Fix-line cases or true fix findings retained |
| --- | ---: | ---: | --- |
| First pass | 162 | 67.3% | 14 cases |
| Second pass, new findings | 95 | 63.2% | — |
| Both passes | 257 | 65.8% | 15 cases |
| Both passes, main tier | 214 | 73.4% | 15 of 16 true fix findings |
| Both passes, confirmed tier | 148 | 81.8% | 12 of 16 true fix findings |

Strict precision credits only findings both blinded model reviewers labeled true. The main tier keeps Haiku true and unclear findings. The confirmed tier keeps Haiku true findings. Cohort B tests the model review lane on cases it had not seen. The rule lane had previously used this pool.

## 0.51.0 — 2026-12-02

- Enable cross-file TypeScript in the Linux CodeQL worker, refine Ruby, Go and PHP source intake, and include `.phtml` in supplemental OpenGrep scoring.
- Match 541 fixture annotations and pass 65 detector-removal controls in the [signed four-language static qualification](https://github.com/zrk222/code-factory/actions/runs/46794672701). The [previous frozen ruleset](https://github.com/zrk222/code-factory/blob/61b078c4fac057a160f904439fd9d616f7f955f7/docs/evidence/heldout-recall-results-20261125-sepoct-candidate-07ebe50.json) strictly matched 14 of 124 held-out cases (11.3%), with 14 unknown outcomes. Fresh held-out recall for this release remains open.
- Trace literal Blade includes and layouts to the original template bytes and report missing or dynamic view references.
- Record a [Blade runtime control](docs/evidence/blade-runtime-include-control.json) for dynamic and nested includes, argument replacement, escaping and cold/warm trace equality.
- Bundle the local recall observer and its hash-bound observational memory in the Python distribution. It retains unresolved cases and revalidates prior observations against the same evidence.
- Expand paired detection evidence and add opt-in PHP interfile coverage for archive paths and shell commands. See the [development results and Claude precision review](docs/RECALL_PRECISION.md). The [previous frozen run](https://github.com/zrk222/code-factory/blob/61b078c4fac057a160f904439fd9d616f7f955f7/docs/evidence/heldout-recall-results-20261125-sepoct-candidate-07ebe50.json) used an earlier ruleset. Fresh held-out recall and unified signed production qualification remain open.
- Reject missing cohort exclusion directories and fingerprint the combined exclusion set. The local [recall verification run](docs/RECALL_PRECISION.md#recall-harness-verification) passed 123 tests.
- Carry original alert and file-operation spans into optional Jev review. The local path-guard check preserves the original scanner finding and records the evidence for the operation it assessed.

## 0.50.1 — 2026-11-23

- Detect Stripe-shaped live credentials in the default Python scan without emitting the value.
- Report canonical MD5 calls and preserve explicit compatibility-checksum exemptions.
- Keep license and Python requirements visible for every package. Restore the approved commercial decision record and include its policy JSON in the source archive.
- Pair the separately installed core with the 1.3.7 VS Code and JetBrains adapters. Native worker setup, signed six-family qualification and cold/warm comparisons are separate from this detector fix.

## 0.50.0 — 2026-11-22

Your AI can propose a repair. Your team needs evidence before trusting it.
This release makes Code Factory a broader, tool-friendly evidence layer for
polyglot developers—not another agent that approves its own work.

[GitHub release](https://github.com/zrk222/code-factory/releases/tag/v0.50.0) ·
[PyPI distributions](https://pypi.org/project/factoryline-code-factory/0.50.0/) ·
[Release channels](docs/RELEASE_CHANNELS.md).

The core install supports quick static review of Python. Configure native
workers for other languages and install the optional [companion toolchain](docs/START_HERE.md#install-the-full-toolchain)
to use its commands. A scan can exit 0 with an `INCOMPLETE` result; check
coverage and status before relying on it. Use `--require-complete` to make
incomplete coverage fail a CI job.

Unified six-family signed qualification and the cold/warm comparisons are
still outstanding. A clean PyPI install reproduced two default Python scanner
misses with synthetic input: a Stripe-shaped credential with a neutral variable
name and MD5 used to hash a password.

- **Latest advisory evidence:** the retained 161-case study records CodeQL
  detections in 15/91 analyzed cases, with 70 not executed. Pattern replay
  detected 6/161 on exposed cases. These lane-separated observations do not
  establish blind recall for the entire release; the historical figures below
  remain tied to their earlier ruleset.
- **Final integration fixes:** register the opt-in foreground coordinator with
  real signed-child, replay, restart-owner and cleanup controls; fix the native
  Gitleaks SARIF build version, pin the browser acceptance OS, reduce verifier
  complexity without relaxing limits, and correct the JetBrains archive path.

- **Expanded:** 30 native security rules across 12 declared languages, with
  default and review tiers, native source-to-sink traces where observed, SARIF
  normalization and 30 rule-removal challenges. Native workers require setup;
  the local static quick scan remains Python-only.
- **Coverage:** framework sources/sinks for Go, Java, C# and Ruby, plus wider
  Ruby/Swift trust checks. New request rules are review-tier after the fresh
  Round 8 measured variant returned 37 TP / 28 FP / 5 unclear (56.9% decided).
  The shipped variant was adjusted afterward; it has no fresh precision score.
- **Historical measurement:** Round 7 supported 38/40 decided default-tier alerts
  on the earlier ruleset, not the changed shipped variant
  (95.0%; Wilson 95% 83.5–98.6%), with 12 additional unclear; review tier
  supported 23/40 (57.5%), with 3 unclear. Advisory recall was 0/161; six
  languages have insufficient precision samples. AI labels, tier and language
  limits remain explicit. The earlier Round 6 54 TP / 6 FP / 0 unclear (90%)
  panel is a separate study, not a comparable all-language accuracy claim.
- **Optimized:** exhausted alias-memo entry/pair budgets reject before redundant
  copying/UTF-8 accounting. Capacity and findings remain unchanged; 2,867 focused
  controls passed. Helper timing is not an overall scan-speed claim.
- **Recall:** share BM25/BM25F corpus preparation across explicit topics while
  preserving exact scores, receipts and fresh trust checks. In 11 paired
  1,000-record synthetic runs, four/eight-topic selection medians fell from
  46.43/95.09 to 20.97/34.50 ms; no reliable full-API speedup or detector-recall
  improvement is claimed. No new dependency, memory store or persistent cache.
- **Visual evidence:** optional fixture-only browser execution links reviewed
  screenshots, accessible controls, terminal state and a request-correlated API
  response, with explicit deadlines and process cleanup. Prestige token reports
  and token-removal challenges are rechecked on replay; stale, missing or failed
  visual evidence blocks its requested quality-harness inclusion. Legacy use
  stays compatible, and human release authority is unchanged.
- **Added:** frozen versioned scan JSON, SARIF 2.1.0 and opt-in pre-commit;
  byte-exact historical mutation diffs preserve CRLF, non-UTF-8 bytes and missing
  final newlines. Existing CI and editors can consume evidence without a new
  review ritual.
- **Connected:** read-only signed-observation `verify_claim`, the eight-tool
  Devin evidence profile/plugin and an owner-admitted bounded Proof Agent link
  approved scope, actual checks and persisted receipts. A valid binding is not
  code correctness, live provider acceptance or automatic merge authority.
- **Hardened:** coordinator crash/stop controls, executable-bound proof reuse,
  bounded generated-report capture, path/link-safe IDE receipt reads and
  tenant-scoped hosted evidence replay/recovery controls.
- **Fixed:** the combined SDK worker's eager import regression, strict
  complexity failures and duplicate commercial implementation files. Existing
  architecture caps remain unchanged; no measured scan-speed gain is claimed.
- **Aligned:** core 0.50.0 and editor/Devin plugin 1.3.6. Marketplace upload,
  moderation and publication are reported separately for each channel.

## 0.49.7 — 2026-11-17

- Bind approved SpecLine intent, registered ForgeLine actions, and FactoryLine proof to one resumable local mission.
- Reconcile a recorded action before retry. The mission history links approvals, recovery, proof, and the next action.
- Run declared independent proof checks in resource-admitted waves and recheck checkpoint authority before dispatch.
- Align VS Code, Open VSX, and JetBrains at 1.3.5.

## 0.49.6 — 2026-11-06

- Add guarded pre-PR evaluation, source-bound incident-to-regression packets,
  and repair continuation integrity checks.
- Bind collection receipts before native scan sealing. Collection drift
  produces incomplete evidence and requires a fresh seal.
- Align core 0.49.6, VS Code/Open VSX 1.3.3 and JetBrains 1.3.4 metadata.

## 0.49.5 — 2026-10-31

- Guard namespace resolution against non-import bindings and trace credential
  defaults to their framework consumers. Retain original raw diagnostics,
  source hashes and unresolved context.
- Align core 0.49.5 and VS Code/JetBrains 1.3.2 release metadata. Provider
  availability is tracked separately in [Release Channels](docs/RELEASE_CHANNELS.md).
- The exposed Study432 baseline retained 12/18 known TPs (66.67%). This is
  baseline known-TP retention on an exposed panel, not held-out precision or a
  final result for this repair. No new fresh-score result is claimed.

## 0.49.0 — Published 2026-10-25

- Publish `factoryline-code-factory` 0.49.0 to PyPI and GitHub from tag
  `v0.49.0` at commit `818c1068bcc5b0773739179d44b60b87d1f598d5`. The GitHub
  release contains the Python wheel and source archive, the VS Code 1.3.0 VSIX,
  and JetBrains 1.3.0 and 1.3.1 ZIP artifacts. Asset attachment does not prove
  acceptance or approval by either editor marketplace.
- The public Hugging Face Space was updated from descendant commit
  `9e53634937eda834f55e74ea7ba73020a32ffc03`, at Space revision
  `3f4fa1983cf9873e45df39a7cd778c0ba558675e`; it is not the exact tagged source
  revision. See the [publication reconciliation](docs/evidence/owner-publication-supersession-20261027.json)
  for channel hashes, the retained historical precision HOLD, and cadence facts.
- Add an explicit source-role review policy for captured pickle test and worker
  contexts. Preserve original diagnostics and severity, unresolved authority and
  the default scan policy. A context review does not establish safe deserialization.
- Bind runtime-oracle credit to current test source and collection configuration;
  reject altered helpers, providers and executable metadata callbacks.
- Ship the secondary JEV evidence validator with the installed evaluator and
  retain offline abstention when contextual evidence or provider access is absent.

- Bind endpoint-declaration review to exact independently reviewed historical
  protocol publications, constructor transfers and selected client identities.
  Keep original credential severity for auth uses, unresolved value reads or
  incomplete source coverage. Retain cleared declaration heuristics as primitive
  observations at their original severity. These bounded source facts do not
  establish runtime safety.
- Memoize class ancestry within a single role-analysis derivation, discarding
  derived evidence when fresh source or resolver checks fail. No cross-run
  authority or unchecked source-cache reuse is introduced.

- Add source-bound PostgreSQL/SQLite schema and SQLAlchemy context to static scan
  receipts and existing context packets. Record tables, columns, constraints,
  indexes, migration operations and supported query dependencies without executing
  project code or reading database rows. Bind explicit migration order and parser
  identity; preserve declaration conflicts, omitted inputs and unsupported forms
  as gaps. Incomplete source coverage cannot produce a clean scan verdict.

- Measure selected static source reads, hashing, parsing and import indexing in
  lifecycle telemetry. Aggregate short calls before rounding and report failed,
  missing or dropped measurements explicitly. Timing remains separate from scan
  identity; these spans do not establish complete workflow coverage or speedup.

- Treat the exact test fixture secret value `config` as test data, while keeping
  the same production value and credentials merely containing `test` detectable.
- Honor the nearest explicit project ty configuration instead of rejecting it
  because a parent configuration exists. Unsupported root/user overrides remain
  unverified, and declared type intent never claims the checker ran.
- Compare current requested outputs with proof receipt outputs before reuse.
  Valid outputs not yet generated route to execution; absent or changed artifacts
  cannot establish reuse. Existing proof keys and receipt schemas remain stable.

- Extend proven request-to-SQL flows to SQLite connections and cursors, psycopg,
  Django cursors and SQLAlchemy engine connections with textual queries. Preserve
  parameterized-query, lookalike and rebound-binding controls. These bounded AST
  patterns do not establish universal framework coverage or runtime exploitability.
- Detect nonempty short hardcoded credential assignments, including `hunter2`,
  while retaining placeholder and test-data controls and redacting secret values.
- Follow credential reads through Flask request-collection aliases and optional
  `get` defaults. Preserve case-insensitive password fields, hashed comparisons
  and ordinary dictionary controls; discard aliases after lexical rebinding.
- Separate stable assessment identity (`scan_sha256`) from the complete run receipt
  (`run_receipt_sha256`). Exclude known telemetry envelopes from assessment identity
  while preserving semantic evidence and recording the full run separately.

- Recognize registered Click group containers, documented default no-op hooks,
  locally evidenced base interfaces and inert IO implementations without treating
  every empty body as unfinished code. Keep ordinary stubs and ambiguous controls
  visible; these source contracts do not prove runtime behavior.
- Resolve direct imported base-method contracts from the scanner's existing
  source snapshots. Bind contract edges and cached dispositions to all source
  inputs; reject rebound imports, direct base use and incompatible overrides.
  Report retained real-repository counts separately from accuracy measurements.

- Require current shared SpecLine acceptance evidence before a ForgeLine result
  can produce a traceable CF receipt. Revalidate declared checks, task receipts
  and source/verifier identities; copied, stale or resealed mismatched evidence
  cannot establish traceability. This is recorded-evidence integrity, not semantic
  correctness or release authority. Add pinned three-tool compatibility CI.

- Do not classify implementation declarations in a proven imported
  `typing.TYPE_CHECKING` true branch as runtime empty implementations. Preserve
  findings in runtime `else` branches and when guard names are shadowed,
  rebound or explicitly overwritten. All files and other detectors still run.

## 0.48.2 (2026-10-15)

- Coordinate core 0.48.2, VS Code 1.2.1 and JetBrains 1.2.0 under their existing distribution IDs
  so supported package and editor update checks can discover the new versions.
- Extend request-to-sink analysis through resolved local helper returns and
  argument bindings for HTTP, file and SQL calls. Check upload destination
  components independently of filename sanitization; retain shadowing and
  rebinding boundaries. Synthetic regressions do not establish held-out accuracy.
- Refresh the checksum-bound offline OSV PyPI snapshot after its previous upstream
  object generation expired; retain matching worker/profile/verifier identities.
- Simplify Studio refresh ownership and share overlapping dashboard reads. Remove
  overwritten wrappers and global fetch interception; keep failed reads visible.
- Parse meter stages once per Studio dashboard request and reuse that snapshot
  across projections. New requests reload the ledger; no cross-request cache.
- Add the shared ForgeLine JEV packet adapter for advisory evidence review,
  retaining deterministic gate outcomes and rejecting duplicate context records.

- Detect local async helpers used as truthy assertions, including an immediately
  assigned coroutine result. Report unused proven mock assertion attributes even
  beside a meaningful assertion; retain awaited, rebound and non-mock controls.

- Show current audit findings in Studio and prepare sealed proposals from an
  explicit selection. Preserve selected controls during unchanged polling, reject
  stale or active-run proposals, and distinguish a pause request from a stopped
  run. Proposal preparation grants no repair execution or approval authority.

- Report discarded calls to proven local or module coroutine helpers and test
  definitions shadowed by later direct siblings. Preserve deferred lambda bodies,
  evaluated default bindings, separate test scopes and synchronous-helper checks.

- Detect asserted but uncalled mock assertion-method attributes using proven
  unittest.mock bindings; preserve real calls, custom properties and rebinding
  controls. Consolidate existing weak-oracle predicates without new modules.

- Keep ForgeLine doctor capability canaries compatible with explicitly static
  coverage reports, reject contradictory metadata, and preserve the separate
  release requirement for measured behavioral evidence.

- Report explicit empty pytest parameter sets as an incomplete execution gap,
  including imported aliases and keyword values. Preserve unittest collection
  and consolidate its existing TestCase/mixin enumeration.

- Detect dynamic nonempty-tuple assertions, assertions in constant-empty loops,
  universal builtin object checks and vacuous unittest boolean/equality checks.
  Share assertion classification across hollow, weak and delegated-helper paths;
  preserve tuple comparisons, loop-else checks and shadowed builtin controls.

- Scan Flask form inputs and password-key lookups through existing source/sink
  checks, including credential comparisons returned, assigned or asserted.
- Preserve the blocked, zero-audited-files report when the security CLI exceeds
  its source limit, rather than losing it to a generic receipt error.
- Exclude raster documentation previews from Python source packages while
  preserving installed runtime files and repository previews.

- Prepare the existing sealed repair scope from explicitly selected native audit
  finding IDs, retaining current origin and exact path bindings through approval.
  Relative repair artifact directories now resolve under the selected workspace.

- Capture Assembly CLI attempts in existing receipts with pre-launch enrollment,
  exit/output/cleanup facts and unique attempt identities. Replace receipts
  atomically so an ordinary failed final write preserves previous evidence.

- Reconcile native scanner actions against the exact manifest lane set in the
  existing event chain. Missing, duplicate, out-of-order or mismatched actions
  leave execution coverage incomplete; local readback grants no review authority.

- Connect each user's own Linear workspace through the public Code Factory PKCE
  app and secure OS vault. Pin user/workspace identity, rotate refresh tokens,
  retain validating native HTTPS and close failed loopback callbacks promptly.
  Import Linear/Jira tickets into the existing workflow audit and require exact
  reviewed, freshness-checked comment publication; Jira token mode stays explicit.

- Detect source-bound HTML autoescape, legacy client TLS certificate defaults,
  and explicit XML/XSLT external-access configuration risks. Keep unknown
  input trust and exploitability distinct; dynamic settings remain unassessed.
  Reuse existing lexical binding analysis and preserve the 460 Python-file cap.

- Match signed callback evidence against the active pytest configuration and
  source-bound ancestor conftests. Keep exact configuration hashes and complete
  parameter-case requirements without changing existing source receipt digests.

- Accept compiler-generated Python frame names in v3 runtime origins while
  retaining strict callback assertion identities, so captured comprehension
  frames can pass the unsigned production-mutation projection.

- Reuse imported assertion-helper summaries within each scan instead of
  recomputing them across aliases and import edges; preserve detector output,
  source/configuration invalidation and the existing file limits.
- Seal lifecycle ledger outputs to the canonical run/sequence path so duplicate
  same-sequence writes cannot publish alternate receipt names.
- Bind context-cache hits to recomputed packet digests and reject reparse-point
  workspace ancestry. Report recorded hit telemetry as a lower bound with
  completeness unknown; no latency or savings claim is implied.
- Share bounded process launch and cleanup lifecycle with runtime audit while
  preserving direct-to-file stream capture, incremental hashes, minimized
  environment and timeout budget. Cleanup confirmation requires the observed
  process group or assigned Windows Job Object to exit; this is not a security
  sandbox or universal hidden-process guarantee.
- Gate parallel runtime-audit execution on bounded policy and matching signed
  plan, source and environment identities; default execution remains serial.
  These checks do not independently authenticate signatures at the low-level
  runner boundary or establish a speedup.
- Move hosted PostgreSQL, PDF and LangGraph dependencies to explicit extras;
  make AppForge PDF imports lazy with an actionable install error while
  retaining CLI and non-PDF import use without those optional packages.
- Add hash-bound behavioral intervention summaries to fix-workflow receipts:
  original failure, repaired outcome and raw negative-control counts, with
  explicit unexecuted/incomplete states. These are not scanner accuracy scores.
- Revalidate host requester and workflow approval during repair execution and
  before container launch. Preserve container cleanup failures in the aggregate
  cleanup result; cooperative revocation does not undo completed effects.
- Document practical research integration and remaining durable-driver and
  self-hosted model-intervention acceptance requirements.
- Extend Junie guidance with enterprise proof capture limits, completeness and
  host-versus-container cleanup fields. Distinguish rejected probe inputs
  (`INVALID`, exit 2) from supported executions with incomplete evidence.
- Bound enterprise proof-runner capture to 8 MiB per stream with bounded
  readback and explicit timeout, overflow and cleanup facts. Validate capture
  directory ancestors before creation. Aborted Docker commands cannot claim
  verified container cleanup; host process cleanup is reported separately.
- Add an explicit native missing-export probe (#191). It runs one selected
  pytest case before and after removing a real module export in memory, and
  requires a matching natural `AttributeError`. Bound source/report reads and
  return sanitized validation errors. This does not automatically clear findings.
- Show saved static scanner receipts in Mission Control (#190), including
  source coverage, freshness, implementation findings and manual probe guidance.
  Missing, stale or contradictory evidence cannot become a clean result; the
  panel does not execute scans or approve releases.
- Add bounded Python review signals for empty production implementations,
  placeholder outputs, omission markers and production mocks (#189). These
  are advisory quality findings with unknown intent, not proven vulnerabilities.
- Preserve source-bound assigned mock call provenance and reject truncated
  proof output as passing evidence (#188).
- Fix assertion-probe worker imports so a workspace or inherited `PYTHONPATH`
  package named `factoryline` cannot shadow the selected CF harness. Project
  imports remain available; this is trusted-project execution, not a sandbox.
- Recognize direct import-only `test_import_*` tests as import-success checks
  (#184). Swallowed, conditional, deferred, wildcard and mixed-body imports
  remain findings. Import success does not prove API identity or behavior.
- Credit assertions reached through a proven local registry registration and
  synchronous dispatch (#183). Replaced callbacks, mutated registries, swallowed
  failures and uninvoked callbacks remain findings; arbitrary cross-file
  framework dispatch is not covered by this proof.
- Preserve identity checks on repeated attribute and subscript reads (#182):
  descriptors and indexing can return different values, so these expressions
  are not assumed to be tautologies.
- Resolve supported mock provenance, configured type-check oracles and bounded
  framework callback paths from source (#181). Add an explicit assertion
  propagation probe that reports reachability and failure escape separately
  from semantic strength; it does not automatically clear findings.
- Strengthen guarded assertion flows and source-bound audit evidence (#177),
  and enforce architecture admission limits for the deep-audit modules.

- Recognize the decorator form of the pytest-benchmark and pytest-codspeed
  fixture (`@benchmark` on a nested function) in tests that already carry a
  typed fixture or `pytest.mark.benchmark`. Untyped, unmarked, lookalike and
  parameterless cases remain findings. Rebinding the fixture before use cannot
  grant an exemption; a later rebinding preserves an earlier genuine use.
  Regression cases are sabotage-checked.

## 0.48.1 / editor plugins 1.1.4 (release candidate; publication gated)

- Recognize mock argument/await assertions and `pytest.fail` exception-expectation
  checks. Keep direct mock self-checks, swallowed failures and unreachable checks
  visible; unrelated calls do not clear a self-check.
- Recognize assertions in directly invoked local helpers, including awaited
  asynchronous helpers and bounded helper chains. Preserve findings for uncalled,
  decorated, rebound, unawaited and exception-swallowing helper paths.
- Add upstream-source regressions from requests and Rich alongside Click controls;
  retain the seeded benchmark separately from real-repository evidence.
- Classify direct pickle/dill round-trips in test sources as informational,
  retaining their local-input provenance and custom-reducer warning. External,
  transformed, cross-library, replaced-serializer and production inputs remain
  high-severity findings.

## 0.48.0 / editor plugins 1.1.2 (release candidate; publication gated)

- Make `factory scan` audit eligible Python source by default; `--deep` adds
  the remaining local audit lanes. Analyzer failures and security blockers remain blocking.
- Resolve false hollow-test findings on nested helpers, declared static type
  checks, proven non-catching Click callbacks, and executed warnings-as-errors
  class construction. Preserve uninvoked, swallowed, rebound, and weak oracles.
- Keep quality-only review findings distinct from security failures in repository
  orchestration, with explicit incomplete runtime evidence and actionable findings.
- Cache source-bound oracle context within a process, with bounded storage,
  expiry and source/config invalidation; recompute findings on every scan.
- Bundle an experimental Jev evaluation runner and evidence judging framework.
  Offline preparation is the default; live evaluation requires explicit opt-in.
  Judge confidence cannot override findings or certify detection accuracy.
- Add native CodeQL JavaScript/TypeScript cross-file analysis and GitHub Actions
  security-extended profiles. All four vulnerable/safe native controls passed;
  JavaScript emitted an ordered cross-file flow, while the single-location
  Actions finding is recorded without inventing absent flow arrays.
- Bundle all ten native worker profiles and their operating guide in the wheel
  under `share/code-factory/deep-adapters`. Workers still require explicit signed
  configuration and pinned images; installing the wheel does not launch Docker.
- Avoid redundant compilation of bundled CodeQL queries and fix query-pack
  read permissions for non-root workers. Filter receipt names before file checks.
- Update Junie profile 4, agent guidance and source previews for unified,
  selective deep auditing. Package metadata uses Production/Stable status;
  native controls do not establish universal detection accuracy.

- Harden hollow-test attribution for swallowed assertions, promoted warnings,
  unreachable checks, delegated helpers, and inherited tests; expand regressions.
- Publish the quality grading formula and enforce 99.85% static test-intent
  attribution in CI; independent detection precision and recall remain separate.
- Upgrade Junie manifest guidance with optional honest marketplace feedback on
  verified successful runs 1, 13, 25, and subsequent twelve-run intervals.
- Rebuild Python 3.11 workers on a digest-pinned Debian snapshot with patched
  OpenSSL, SQLite, util-linux, ACL, ncurses, pip, and Pygments packages.
  Validate original CVEs against Debian source-package advisories because
  Trivy does not reliably cover Forky/Sid OS packages.
- Harden bounded security-source reads against links and source replacement; sanitize syntax diagnostics.

- Add Loop runtime budget admission, durable per-run SQLite reservations,
  measured settlement, replay-safe status and a local advisory HSF classifier.
  Malformed ledger rows, receipt contradictions, digest mismatches and
  inconsistent overrun markers fail closed. Only adapters enrolled in the
  runtime API are covered; provider billing and hostile local writers remain
  outside its guarantees.
- Refactor the VS Code evidence registration path to keep the public function
  within the complexity limit, with a command-registration and unsafe-finding-
  path regression check.
- Add direct behavior tests for architecture guard and audit taxonomy accessors;
  enforce at least 98% test-intent attribution in the clean-runner quality gate.
- Keep the 460 tracked Python-file ceiling and 7-day release cooldown unchanged.

## 0.47.0 - 2026-09-28 (GitHub release published 2026-10-04)

- Add native CF and ForgeLine evidence views to the VS Code/Open VSX and
  JetBrains 1.1.0 adapters, with explicit execution, missing-lane states,
  per-lane limits, source locations where supplied, and unbound-candidate labels.
- Add a self-contained OpenCode plugin with native tools, command, session
  hooks, bounded local audit runs, and review summaries.
- Extend Junie's progressive taxonomy with a JetBrains evidence route,
  actionable repair handoff, scanner limits, and independent specialty AI
  review instructions.
- Fix the editor preview gap: show which checks ran, which could not run, and
  what still requires candidate-bound verification instead of implying that
  a repository inventory is a full audit.
- Fix editor release admission to use the VS Code or JetBrains tag history
  and version, so a recent core release does not masquerade as an editor release.

## 0.46.9 - 2026-09-25 (release candidate; publication gated)

- Add an explicit isolated deep-audit coordinator, signed execution contracts,
  source accounting, durable progress, actionable repair queues and separately
  attested specialty review. Native adapter provisioning and full-depth real
  scanner validation remain incomplete; this is not security certification.

- Add native Muse Code packages for automatic Code Factory/ForgeLine build
  review and three evidence-bounded Expertise business workflows. Provide a
  standalone Muse installation path for host builds without plugin commands.
- Add project-scope review routing for changed PRD/spec documents and MCP, with
  bounded AppForge and provider-neutral SaaS proof status projections.
- Fix nested pytest-asyncio plugin registration and retry transient Windows
  staging-directory access denials during target promotion.
- Notify interactive CLI users about newer PyPI releases at most once per day;
  CI, JSON, server, and non-interactive runs stay quiet, with an opt-out.
- Keep the package and MCP descriptor at 0.46.9 for candidate validation; no
  package, Marketplace listing, or external service is published by this entry.

## 0.46.8 - 2026-09-23 (release preview; publication gated)

- Add typed, evidence-bound agent workflows that connect approved intent,
  candidate changes, verification routes, checkpoints, and reviewer handoffs.
- Improve repair-loop efficiency with proof-delta/no-gain detection, exact-hash
  receipt reuse, bounded receipt indexing/retention, and route telemetry.
- Add compact audit-rule search and optional loopback-only stateless MCP HTTP;
  stdio remains the default, and neither transport gains release authority.
- Continue splitting CLI command families into lazy-loaded modules, with
  architecture-health measurements and evidence refreshed alongside the code.
- Preserve all six mandatory audit lanes and the human-owned release decision.

## 0.46.7 - 2026-09-19

- Fix the security scanner's workspace-relative ignore handling on Linux. A
  checkout rooted under `/tmp` is now scanned instead of being mistaken for a
  generated temporary tree, preserving fail-closed detection of dynamic code,
  parse errors, and concurrent source mutation.
- Publish the measured 0.46.6 control-plane release with the corrected
  cross-platform audit behavior and the VS Code adapter 0.9.9 metadata.

## 0.46.6 - 2026-09-19

- Add a deterministic agentic-control drift detector that compares a sealed
  control projection with the current projection, classifies every change, and
  fails closed on authority escalation, schema changes, feature removal,
  disabled assurance, and weakened blocking policy.
- Add a hash-bound drift receipt and verifier with explicit `CLEAR`,
  `REVIEW_REQUIRED`, and `BLOCKED` outcomes plus a bounded CLI path for
  baseline/current projections and offline verification.
- Renew the architecture-health acceptance with exact measured metrics and an
  expiry-bound human owner instead of hiding the known monolith and surface
  debt.
- Pattern review against Alibaba OpenCodeReview confirmed that CF should reuse
  its existing resumable evidence and signed supply-chain paths rather than
  duplicate them; the new detector closes the remaining control-plane drift
  gap.

## 0.46.4 - 2026-09-09

- Make the public Code Factory performance story concrete: explain how
  content-addressed receipts, incremental DAG routing, and RUN/REUSE/SKIP/BLOCK
  decisions reduce repeated discovery and review archaeology without claiming
  application runtime speed or unmeasured productivity gains.
- Add proof-coupled Junie attribution across the MCP taxonomy, contribution
  card, CLI, and JetBrains surface. A contribution records the exact known
  tool, changed-file rationale, workspace-local hashes, explicit unknowns, and
  a visible credit line; mismatched taxonomy or unsupported claims fail closed.
- Keep provider integrations local and review-only. Junie, IDEs, and agents do
  not gain execution, approval, merge, publication, deployment, telemetry, or
  credential authority through this release.

## 0.45.0 - 2026-08-29

- Add SaaS Reality, a provider-neutral OAuth/OIDC promise-to-permission proof
  joining identity, tenant/role authorization, checkout, verified webhook,
  entitlement, feature access, and revocation. Unknown or contradictory
  observations block the receipt; raw credentials are rejected.
- Expose SaaS proof status through CLI, Unified Graph Ops, local stdio MCP,
  progressive WebMCP, and FactoryLine for JetBrains without provider write,
  billing, deployment, approval, or credential authority.
- Merge Proof Review, RevenueForge, AppForge design contracts, Evidence Memory,
  enterprise operations, policy compilation, Codex metadata integrity, and the
  prior 0.44.4 intent-quality safeguards into one release line.
- Advance the VS Code/Open VSX adapter to 0.8.12 and the JetBrains adapter to
  0.8.19 with matching public summaries.

## 0.46.3 - 2026-09-05

- Add the senior assurance loop: fresh contract-bound replay, executable repair
  comparison with negative controls, policy/dependency/toolchain/environment
  reuse explanations, and evidence-linked failure briefings. Unknown inputs
  force a rerun; side effects block reuse; changed expectations require human
  review; all four adapters remain zero-authority and bounded.
- Add the senior-engineering evidence layer: independently signed execution
  attestations, a manifest-bound real-defect benchmark lab, and a
  dependency-aware incremental scheduler with shadow comparison. These are
  review-only adapters; they do not execute supplied commands or grant release
  authority.
- Expose `factory senior attest|benchmark|schedule|shadow` with bounded,
  content-addressed JSON receipts. Unknown dependency closure, side effects,
  stale assurance, replayed attestations, missed defects, and non-equivalent
  incremental plans fail closed.
- Project those receipts into Graph Ops as read-only evidence nodes with
  self-hash, authority, blocked-plan, and shadow-mismatch markers; Graph Ops
  never executes the supplied runner or changes release authority.
- Align the core package, MCP Registry descriptor, release-channel guidance,
  citation, and archival metadata on the `0.46.3` candidate. This source
  alignment is not a PyPI, Registry, Zenodo, Space, marketplace, or GitHub
  release receipt.
- Require the declared Hugging Face `HF_TOKEN` before checkout, setup,
  metadata tooling, or upload work in the Space workflow, and make static
  release integrity reject a missing or late admission boundary.
- Keep Space-card metadata validation before client installation and remote
  upload; local checks remain read-only and do not inspect a secret or contact
  Hugging Face.
- Make Windows bounded verifier shutdown less flaky by isolating its process
  group and accepting a raced `taskkill` status only after the supervisor and
  both captured streams have closed. It remains bounded supervision, not a
  sandbox or proof that hidden descendants cannot exist.

## 0.46.2 - 2026-09-03

- Add intent-to-diff scope and forbidden-behavior checks, receipt freshness and
  replay defense, and human-owned, versioned team policy packs.
- Add a plain-language IDE, MCP, and A2A agent playbook with supervised ingress,
  mission-control action cards, evidence-led human briefings, and optional
  AppForge routing only for explicit mobile delivery work.
- Bind ForgeLine promotion to a SpecLine intent digest and selected capability
  gates; add optional AppForge requirement and capture-evidence integrity when
  that capability pack is selected.
- Add a one-time, non-coercive proof moment for an honest review only after a
  verified user-visible result.
- Add six coordinated runtime-assurance lanes and a contract-bound deep-defect
  mesh with actionable repair receipts, evidence memory, and revalidated
  module handoffs.
- Reconstruct Oracle challenge plans, results, and incident drift from the
  current sealed contract so self-consistent fabricated or stale evidence
  cannot pass validation.
- Bound Codex metadata reads before and after file access, and close rejected
  Studio POST connections so unread request bodies cannot corrupt a reused
  HTTP connection.

## 0.46.1 - 2026-09-02

- Harden the Oracle Firewall against same-ID semantic rewrites: blocking and
  release rules now fail closed when their statement, source binding,
  criticality, origin, effect, or gate semantics change.
- Keep Proof Worklog drafts faithful to sealed contracts by reading approved
  obligations and forbidden behaviors from the sealed `rules` object.
- Bind each AppForge submission-dossier Oracle audit entry to an immutable,
  hash-valid derived authority receipt, while retaining the input source path
  and byte digest separately for traceability.

## 0.46.0 - 2026-09-02

- Add an evidence-only Agent Proof Bridge for Eve, Junie, Grok Build, and
  generic clients. It verifies a typed acyclic workflow DAG, sealed scope,
  source-byte preconditions, real before/after artifacts, declared checkpoints,
  and current Oracle Contract binding without contacting or operating an agent.
- Add review-required Proof Worklogs: concise local drafts made from sealed
  obligations and valid receipt summaries. They never post to a tracker, chat,
  repository, or external service.
- Project both the portable handoff and review draft boundaries into Graph Ops,
  the CLI, and local stdio MCP. A changed contract invalidates the derived
  evidence; neither feature can alter gates, exceptions, approval, or release.

## 0.45.4 - 2026-09-02

- Add the Atomic Proof Adapter: import an explicit external workflow as
  evidence, verify its typed acyclic graph, stage capabilities, scoped
  handoffs, checkpoints, source preconditions, and resume lineage, then bind
  the result to the current Oracle Contract.
- Reject workflow cycles, undeclared handoffs, scope escape, changed source
  bytes, hidden checkpoint drift, and autonomous runs whose isolation is not
  independently verified. Imported declarations never become release or
  execution authority.
- Surface the verified workflow and its authority boundary in Graph Ops, the
  CLI, local MCP, and progressive WebMCP. The adapter remains read-only and
  does not execute Atomic, run shell commands, approve, repair, merge, publish,
  or deploy.

## 0.45.3 - 2026-08-31

- Add the AppForge Mission Control bridge to FactoryLine for JetBrains. It reads
  a hash-verified local AppForge design and submission story, including user
  design input, storyboard, quality/audit state, and dossier state; it never
  reads credentials, uploads media, starts TestFlight, or submits to Apple.
- Explain the practical AppForge story consistently across public surfaces:
  enter the review queue with the required evidence connected first, to avoid
  preventable rework and repeat waiting cycles. Apple approval remains an
  external decision and is never guaranteed.
- Align the LangGraph marketplace manifests and public-release metadata with
  the 0.45.3 runtime.

## 0.45.2 - 2026-08-31

- Add `factory revenue appforge-init`: a plain-language, user-supplied mission
  and exact-candidate starting point for AppForge. It writes only local
  candidate, user-design-input, design-brief, and next-action files.
- Add `factory revenue evidence-kit`: candidate-bound, deliberately incomplete
  App Review, Store media, UX/full-stack, and assurance templates plus a
  worklist for ten iPhone and three 13-inch iPad journeys.
- Surface AppForge Init status in Graph Ops and WebMCP. The UI offers a
  copyable local Init command but never represents it as a device run, a
  credential flow, TestFlight activity, App Review submission, or approval.

## 0.44.4 - 2026-08-27

- Add one shared intent-quality boundary across Intake Grill, Intent Ledger,
  Reality Check, Counterexample, and Gauntlet. Placeholder, vague, and
  non-observable intent is rejected before proof work begins; Gauntlet outcomes
  must also remain bound to the original promise and Reality evidence.
- Add deterministic Codex metadata integrity auditing with complete-file hashes,
  structured claim checks, and explicit review-required findings for historical
  records. It never upgrades local metadata into provider or release authority.
- Retain the 0.44.3 Journey Reality, Failure Capsules, Proof-Gated Healing, and
  independent agent-audit behavior in this patch release.

## 0.44.3 - 2026-08-25

- Add Journey Reality, a deterministic comparison between declared and observed
  journey states, transitions, requirements, and outcomes. Missing evidence is
  reported as unknown; it is never silently converted into success.
- Add bounded failure capsules and stateful workflow proof for the failed step,
  adjacent evidence, producer/consumer state, cleanup, and idempotency.
- Add proof-gated healing with explicit human or supervised-auto modes. A repair
  is accepted only when the positive proof passes, the negative control fails,
  and the repairing agent's work passes an independent audit. BYOK/local remains
  the default; no mode grants approval, merge, release, or credential authority.

## 0.43.0 - 2026-08-21

- Add the Evidence Supply Line: `factory wrap` verifies a current run-admission
  packet before launching any local agent CLI, observes the exact workspace
  delta, runs explicit independent validators, classifies failures using the
  frozen attribution taxonomy, and records an immutable Agent License event.
  Receipts retain hashes and bounded execution facts, not prompts or raw output.
- Add `factory gauntlet draft`, a deterministic, non-executing repository scan
  that proposes DRAFT CLI promises from real `pyproject.toml` entrypoints,
  inventories literal Python HTTP routes and existing tests, and withholds HTTP
  execution when an exact command pair cannot be derived. DRAFT artifacts are
  inert until human-reviewed promotion and a separate named admission.
- Add day-one DRAFT promise templates to every built-in target pack and an
  optional Claude Code plugin that hash-chains bounded `PreToolUse` and `Stop`
  envelopes. Hook traces are observational only; they are not sandboxes or
  governed run receipts.

## 0.42.0 - 2026-08-21

- Add a hash-bound, human-declared Change Profile to the Engineering Judgment
  Safety Case. It labels declared change kinds without source inspection,
  reports novel kinds against active Capsules, and routes `routine`, `domain`,
  `specialist`, or `architecture` attention deterministically.
- Add descriptive decision drift and minimum human questions for missing proof,
  review-due Capsules, pending successors, and novel architecture boundaries.
  Drift is not compliance, approval, or production readiness.
- Surface the same declared routing facts in the local CLI, MCP, Graph Ops, and
  JetBrains Engineering Judgment tab. All remain read-only and retain human
  authority for decisions, tests, repairs, approval, merge, and release.

## 0.41.0 - 2026-08-21

- Add Engineering Judgment: a repository-tracked, independently human-promoted
  Capsule with explicit path scope, named owner, review date, rationale
  references, and declared proof obligations. Reconsideration records a
  successor proposal without weakening an active decision.
- Add the deterministic, read-only Change Safety Case. Explicit changed paths
  route `BLACK` for an invalid Capsule store, `RED` for missing or invalid
  hash-bound declared evidence, `AMBER` for named-owner review, and `GREEN`
  only when no active Capsule matches. Green is explicitly not approval or a
  safety claim.
- Surface bounded Judgment facts through CLI, MCP, Graph Ops, Factory Studio,
  the Teams and Enterprise manual, and the JetBrains Engineering Judgment tab.
  No surface infers a decision, promotes a Capsule, executes a test or repair,
  changes VCS, approves code, merges, publishes, deploys, signs, sends
  messages, or accesses credentials.

## 0.40.1 - 2026-08-20

- Add IDE Health Flight Recorder to the JetBrains adapter: bounded, in-memory
  local aggregate heap, process-CPU-when-available, indexing, and EDT dispatch
  observations. It does not alter configuration, reach a network, attribute a
  symptom to a plugin, or claim a root cause.
- Add Index Continuity Guard: explicit workspace-contained structural baseline
  capture and hash-checked comparison for manifest, source-root,
  managed-directory, and path-classification drift. It returns a human review
  scope, never a cache/index repair, duration prediction, or performance claim.

## 0.40.0 - 2026-08-19

- Add Intake Grill: source-bound framework shortlist, decision tree, named
  confirmation of exact intent and acceptance evidence, external-effects
  posture, explicit re-evaluation condition, Product Graph binding, and an
  optional fail-closed `--require-intake` Mission gate. It never selects a
  framework, creates a mission, writes source, or authorizes implementation.
- Add the deterministic Proof-Delta retry gate. A Mission Graph correction retry
  now requires the latest failed criterion, a changed candidate diff, and new
  hash-checked evidence; no-evidence-gain receipts halt rather than spend a
  retry. Graph Ops and local MCP project the facts read-only.
- Add local read-only MCP `factory.intake_status` and `factory.proof_delta_status`
  tools and Graph Ops intake/proof-delta lanes. No new execution, repair,
  approval, merge, publication, deployment, signing, messaging, credential, or
  connector authority is introduced.
- Add Gauntlet: human-written promise sabotage sources compile into an exact,
  non-executing E2E proposal; a named reviewer creates an expiry-bound,
  single-use admission; the admitted local run emits an integrity-verifiable
  Survival Card. Cards make every declared case survived, hollow, or blocked
  and list unproven promises. Graph Ops and local MCP expose existing cards
  read-only. Gauntlet never invents a command from prose, applies a repair, or
  turns a card into a production, security, coverage, performance, cost, token,
  quality, or release claim.

## 0.39.1 - 2026-08-19

- Add an Official MCP Registry descriptor for Code Factory's existing local,
  read-only MCP proof surface. It declares a pinned PyPI/`uvx` launch for
  Graph Ops, receipts, bounded Developer Memory, and hash-only LangGraph
  assurance facts; it adds no hosted endpoint or execution authority.
- Publish that descriptor only after the release's verified PyPI job completes,
  the exact PyPI version exposes the official ownership marker, and a pinned,
  checksum-verified Registry publisher authenticates through GitHub OIDC.
- Add a source-distribution copy of the registry descriptor and documented
  local-only installation and authority boundary.

## 0.39.0 - 2026-08-18

- Add the free, local LangGraph Assurance Bridge. A team-owned harness can
  record hash-only transitions, seal a reference and resumed lineage, and run
  `factory langgraph replay-verify` for deterministic resume parity.
- Add a privacy-safe incident capsule for a replay divergence, duplicate
  completed effect, stale read/write, or unsafe parallel write. It contains
  hashes, node/state-key identifiers, Mermaid, and a review-only causal cone;
  it contains no raw state, prompts, or source secrets.
- Add the read-only `factory.langgraph_assurance` MCP tool and the opt-in
  `zrk222/code-factory` GitHub Action that renders a LangGraph Proof Card from
  pre-recorded receipts. Neither surface invokes a graph, replays effects,
  writes a pull-request comment, or gains merge/release authority.

## 0.38.0 - 2026-08-18

- Add local live-activity state for Factory Assembly, including current stage,
  local elapsed time, finished-stage status, and an explicit cooperative stop
  request. It is an ephemeral local projection, not a receipt or a source of
  inferred token, cost, or productivity values.
- Add the read-only Developer Memory Brief through CLI, MCP, Factory Studio,
  and Unified Graph Ops. It turns exact change-review facts into explanatory
  next-proof actions, redacted Continuity metadata, and observed local Git
  contributor context without granting execution or memory authority.
- Add manual and five-second auto-refresh controls to the Studio and Graph Ops
  evidence surfaces. Observed Git authors remain explicitly distinct from
  verified project seats, ownership, approvals, or billing.

## 0.37.0 - 2026-08-18

- Release the Counterexample, Guardrail, and Temporal Resilience evidence
  layers across the CLI, Graph Ops, documentation, and test suite. These
  layers are deterministic planning and verification surfaces; they do not
  write source, execute repairs, approve, merge, publish, deploy, access
  credentials, or expose continuity content.

- Add the read-only Graph Portfolio Planner: deterministic structural critical
  path and slack, lexical worksets, safe proposal-only parallel waves,
  high-fan-out shared-proof candidates, visible blocker chains, and duration
  reporting only when a complete supplied observation set supports it. It does
  not execute work, authorize proof reuse, or claim time, token, cost, or
  productivity savings.
- Add sealed Run Admission Packets. A packet binds a verified Loop Passport,
  complete base Graph Ops result, workspace fingerprint, declared actions and
  paths, bounded budget, required named approvals, and a validity deadline of
  at most one hour. Revalidation yields ready, stale, or blocked; the packet
  does not provide sandboxing, credentials, identity, network policy, or
  execution authority.
- Add the responsive Graph Ops Portfolio Flight Plan, which renders these
  facts and visibly disabled external-harness controls without granting any new
  execution, repair, merge, publication, deployment, signing, messaging,
  credential, or connector authority.

## 0.35.0 - 2026-08-16

- Add Factory Continuity, a local SQLite metadata ledger for governed Decision
  Replay. Records bind purpose, repository scope, expiry, and evidence hashes;
  private content, embeddings, vectors, and agent transcripts are rejected.
  Recall is exact-scope and exact-purpose only, while promotion requires an
  independent principal and valid evidence. This release does not add a hosted
  memory service, authentication, RLS, KMS, external anchoring, or autonomous
  action authority.
- Extend Graph Ops with a read-only Decision Replay lane. It shows only
  redacted hashes and governance metadata, withholds expired records, and
  makes promotion review-only. The graph surface cannot mutate the ledger,
  execute a repair, merge, publish, or deploy.

## 0.34.0 - 2026-08-15

- Add the local-only GitHub Merge Evidence Dossier: schema-validated supplied
  policy snapshots, deterministic ruleset-drift detection, exact commit and
  policy hash bindings, named 31-day-or-less exceptions, `--require-aligned`,
  and Graph Ops dossier/drift projection. It does not fetch or alter GitHub
  policy, approve, merge, sign, or write source.
- Upgrade Graph Ops with a responsive Proof Observatory: deterministic evidence
  coverage donut, drift and blocked-gate bars, and a local fact-derived proof
  path visual alongside existing execution locks.

- Add a separate, human-controlled GitHub per-seat pricing plan: free through
  December 1, 2026 and $5.95 USD per named seat per month scheduled from
  December 2, 2026. The planned Assurance Seat defines commit-bound proof
  review, visible Proof Debt, governed exceptions, and exportable evidence. It
  does not create checkout, entitlement, automatic enforcement, a
  repository-access restriction, or an unverified enterprise promise; the
  existing JetBrains January 1, 2027 plan remains separate.

- Add Factory Reality Check, a supervised local behavior-proof card that binds
  one explicit promise, happy path, and failure case to separately approved E2E
  argv checks. A zero-exit negative case is `REALITY_CHECK_HOLLOW`; Graph Ops
  reads saved cards without rerunning them. Add Intent Contract Inspector for
  required positive and negative assertions, plus Graph Ops human authorization:
  named, expiring, source-byte-bound, one-time Reality Check re-runs and
  review-only ProofSearch repair handoffs. Repair, merge, release, and provider
  authority remain outside the feature.

## 0.33.0 - 2026-08-15

- Add Evidence Frontier, a deterministic Graph Ops loop-planning receipt that
  ranks supplied next-evidence hypotheses by the repair-candidate pairs they
  separate. It binds a current ProofSearch evaluation, labels predictions as
  unverified, halts when no proposed experiment discriminates, and keeps command,
  workspace, checkpoint, approval, merge, publication, deployment, signing,
  messaging, credential, and connector authority locked.
- Add `factory proofsearch frontier plan|verify` and a Graph Ops Evidence
  Frontier lane with ranked experiment cards plus copy/export/guardrail controls.
  The Run control is visibly disabled; this release does not execute tests or
  claim time, token, cost, or productivity savings.

- Add ProofSearch, a deterministic counterfactual repair selector. It seals the
  first Graph Forensics divergence and exact Graph Impact proof slice, verifies
  2 through 12 hash-bound candidates, rejects failed proofs, surviving mutants,
  scope escapes, test weakening, and error suppression, then selects one
  minimum-risk/scope/runtime winner without applying it.
- Add the Graph Ops Counterfactual Arena with every candidate, exact rejection
  reasons, proof and mutation facts, winner rationale, evidence-bounded savings,
  decision export, guardrail validation, and visibly locked apply/merge/release
  controls.

- Add Graph Forensics: hash-sealed semantic lineage receipts, deterministic
  first-divergence and causal-cone analysis, stale-read/parallel-write/
  duplicate-side-effect findings, and a non-executing recovery-fork preview.
- Add `factory graph lineage-seal|lineage-mission|lineage-verify|forensics`
  plus Graph Ops and Factory Studio lineage/forensics lanes. The real forensic
  cockpit compares sealed runs, displays anomalies and causal impact, and adds
  a guarded Action Dock for dry-run preparation and policy validation.
  Checkpoint mutation, graph execution, side-effect replay, release authority,
  and unmeasured savings remain outside the feature boundary.

## 0.31.0 - 2026-08-14

- Add `factory e2e verify`, a local proof-by-sabotage gate that requires an
  approved positive command, negative mutation command, explicit argv, and
  declared artifacts. A negative command that exits zero produces
  `HOLLOW_E2E_TEST`; neither path is called proof by a green result alone.
- Add `factory team-pilot readiness|verify`, a hash-bound owner-review packet
  for at most three human-selected, customer-managed reference partners. It
  requires five non-secret operating decisions and rejects sellable, managed,
  anonymous, or widened pilot claims.
- Document staged Team Proof Hub packaging without calling it purchasable or
  activating a price, checkout, entitlement, onboarding, or managed service.
- Align release, citation, Hugging Face, and installation surfaces to the new
  version while preserving target-specific Marketplace moderation and
  credential gates.

## 0.30.0 - 2026-08-14

- Add `factory plan verify`, a deterministic Plan-to-Proof Review that compares
  a strict, human-approved agent plan with the exact changed paths, declared
  test paths, review tiers, and existing Diff-to-Proof facts.
- Add a content-addressed Proof Debt artifact for scope drift, missing declared
  test-path changes, deep-review routing, and source claims without evidence.
  It reports review obligations; it does not execute tests, read agent
  transcripts, call a provider, change source, approve, merge, publish, deploy,
  sign, or claim readiness.
- Extend the optional GitHub advisory Check so it selects Plan-to-Proof Review
  when `.factory/agent-plan.json` is present. It remains commit-bound, neutral,
  same-repository only, and compatible with CodeRabbit or other AI reviewers.
- Add the Enterprise and Teams Operations Manual and the optional Prestige
  Design Review lane: a purpose-led brief plus visible UI-review artifacts that
  inform human review without claiming conversion, accessibility certification,
  or production readiness.
- Refresh GitHub, PyPI, Hugging Face, VS Code, JetBrains, Zenodo, and release
  surfaces with the same solo-builder and team-operating model.

## 0.29.0 - 2026-08-13

- Add `factory github proof-review`, a local, deterministic adapter that
  validates a current Diff-to-Proof Review, binds it to an exact pull-request
  head SHA, and renders a neutral GitHub Check request plus stable Markdown
  walkthrough.
- Add the opt-in same-repository pull-request workflow. It can create or update
  one bounded comment and one neutral Check using only `contents: read`,
  `pull-requests: write`, and `checks: write`; it ignores fork PRs and never
  uses `pull_request_target`, writes source, approves, merges, or invokes a
  model.
- Document CodeRabbit as a complementary AI-review surface rather than a
  dependency or a copied feature. Code Factory neither requires CodeRabbit nor
  imports vendor credentials or AI comments into verification receipts.
- Update GitHub, PyPI, Hugging Face, VS Code, JetBrains, release, and
  community-draft surfaces with the evidence-versus-suggestions boundary.

## 0.28.2 - 2026-08-11

- Correct the FactoryLine VS Code Marketplace classification to the supported
  `Testing` category. This patch does not change FactoryLine runtime behavior,
  permissions, local-first data boundary, or the v0.28 review controls.

## 0.28.0 - 2026-08-08

- Add the Proof Review handoff for attention-first, structured review of the
  current diff and its local evidence.
- Add the Verified Repair Sandbox, which seals a native Change List scope and
  produces a local handoff without editing code, running tests, or invoking an
  AI runner.
- Add the Workspace Load Advisor for bounded project-shape and remote/WSL
  preflight observations without changing IDE settings or claiming a
  performance diagnosis.
- Ship release and editor documentation with the same explicit authority
  boundaries: local evidence is not a deployment, sandbox, or readiness claim.

## 0.27.0 - 2026-08-08

- Add the Verifier Plane: a hash-bound evidence contract that separates a
  worker from an independently declared verifier without giving either merge,
  publish, deploy, or credential authority.
- Bind the mission receipt, candidate-tree digest, immutable verifier bundle,
  exact worker receipt, verifier evidence, deterministic checks, and declared
  ceilings for attempts, wall time, tokens, and cost.
- Reject self-verification, non-fresh verifier contexts, candidate and verifier
  bundle drift, path escape, evidence drift, budget overrun, and a passing
  verdict that contains a failed deterministic check.
- Add `factory verifier session|verify|progress`. The progress command halts
  repeated exact deterministic failures for owner review instead of using an
  LLM judgment to keep retrying.
- Add a Graph Ops verifier-session lane. A session is labelled
  `runtime-unattested` until supplied independent evidence is verified; the UI
  does not misrepresent a local contract as host or container isolation.
- Document the boundary for LLM rubrics: they may add evidence but cannot
  override deterministic gates or authorize external effects.

## 0.26.0 - 2026-08-07

- Add the habituation gate: calibrate the human approval signal rather than
  trusting it. Every other gate receipts an outcome; none receipted the
  reliability of the signal that produced it, and the most important such signal
  is a human clicking approve.
- Measure scrutiny as review seconds per 100 changed lines and compare it only
  against the same reviewer's own human-authored baseline. There is no
  cross-reviewer comparison and no population norm.
- Withhold drift below five agent-authored reviews or five baseline reviews. A
  drift figure from a smaller sample is noise wearing the costume of a
  measurement.
- Escalate deterministically: surface the comparison, then require a second
  independent approver, then fail closed at `scrutiny_floor`.
- Refuse to block on an uncorrected proxy. Fail-closed requires blind-spot
  re-review outcomes to exist, because scrutiny time is a proxy for attention
  and a self-confirming proxy is not a gate.
- Select blind-spot re-reviews deterministically from the low-scrutiny half so
  an auditor can reproduce the sample without trusting this process. Re-review
  identity must differ from the original approver.
- Keep escaped-defect linkage `modeled` and withheld by default, with its
  assumptions printed and a stated minimum sample. It reports rates across a
  sample and never attributes a defect to an individual.
- Store reviewer identities as digests. Public exports carry distributions only,
  with no per-reviewer rows even pseudonymously.
- Add `factory habituation record|status|sample|resample|report`. `status` exits
  non-zero only when the gate actually blocks.

## 0.25.0 - 2026-08-07

- Add CDTE, the contradiction gate: a deterministic pre-build check that detects
  architecturally incompatible non-functional requirements before any code is
  generated. SpecLine removes ambiguity from a spec; CDTE removes contradiction.
- Detect conflicts by lookup over `factoryline/data/lethal_pairs.json`, a
  decision table. Detection calls no model, so the gate is reproducible, free to
  run on every assembly, and extended by a data change plus a table test rather
  than a prompt rewrite.
- Constrain incompatibility analysis to three declared tiers: `measured`
  (hash-bound benchmark), `modeled` (formula with printed assumptions), and
  `structural` (no numbers). A modeled analysis whose inputs the spec did not
  supply is withheld, never estimated. The conflict is still reported.
- Engage the existing fail-closed boundary on critical and high severity
  conflicts, pausing the assembly line at `nfr_conflict` with a continuation
  command instead of generating code against contradictory requirements.
- Require every override to name an approver and carry an expiry. Permanent or
  anonymous overrides are not recordable.
- Add `factory cdte scan|report|resolve`. `scan` exits non-zero when the gate
  engages so CI fails closed. `report` exports aggregate counts only, with no
  constraint text, run identifiers, or paths.
- Draft an ADR per conflict, tier-labelled, with the Decision section left for
  the author.
- Compute savings deltas in exact decimal arithmetic. Cash fields previously
  carried binary float artifacts such as `0.060000000000000005` into published
  receipts; they now carry `0.06`. Sub-cent costs are preserved.
- Update the GitHub, PyPI, Hugging Face, VS Code, JetBrains, and Marketplace
  listing surfaces with the contradiction gate and its evidence boundary.

## 0.24.3 - 2026-08-06

- Add PRD Grill: a deterministic, local clarification pass that writes a
  capped current question frontier, answer stubs, source evidence, deferred
  dependencies, and a verifiable source-bound receipt before PRD optimization,
  Product Graph compilation, or scaffolding.
- Preserve author control: PRD Grill never rewrites the source PRD, invents
  answers, calls a model, starts a build, or authorizes external effects.
- Update the GitHub, PyPI, Hugging Face, VS Code, JetBrains, and Marketplace
  listing surfaces with the PRD Grill workflow and its proof boundary.

## 0.24.2 - 2026-08-05

- Add optional, local-only post-success GitHub Star actions in the VS Code and
  JetBrains adapters; neither editor opens a browser or sends data without the
  user's explicit click.
- Add optional output-map attribution so a team can choose to credit the
  proof-first workflow in a public artifact without Code Factory posting or
  editing any file beyond the generated output map.
- Refresh the GitHub, PyPI, editor, Hugging Face, and community-launch copy
  around the outcome-first MVP path, source-bound receipts, and Graph Ops.
- Remove the internal JetBrains plugin-manager API from the star action, so
  the package verifies across the supported IDE matrix.

## 0.24.1 - 2026-08-04

- Publish the Marketplace Acquisition Kit: outcome-led listing copy, the
  two-minute first-use path, accurate tag guidance, and an IDE-native media
  capture gate.
- Add verified Factory Studio and Unified Graph Ops product-tour captures to
  the README, public landing page, and source distribution. They are explicitly
  not represented as JetBrains IDE screenshots.
- Add an observed-only Marketplace download-delta command and baseline. It
  leaves conversion and causal uplift unavailable without vendor analytics.
- Add a concise public product overview of the MVP path, proof boundaries,
  Graph Ops, proof reuse, team controls, and authority limits.
- Refresh the public Hugging Face surface and retain the pending JetBrains
  review, free-through-2026, and planned-2027 pricing boundaries.

## 0.24.0 - 2026-08-03

- Add bounded, read-only Unified Graph Ops across the CLI, Factory Studio,
  VS Code, and JetBrains integrations.
- Add `factory mvp` and an outcome-first Studio default so a novice can build a
  contained local web MVP before learning the full factory vocabulary.
- Add `factory graph impact` for exact changed-input-to-proof mapping and a
  stale-only rerun set; it never treats an unmatched path as safe.
- Link existing Product Graph, slice, mission, approval, completion, proof,
  gate-plan, trace, receipt, and artifact facts without replacing their source
  verification or authority boundaries.
- Add accessible lane-based visual inspection and one exact fact-derived next
  action; no time, token, cost, or productivity savings are claimed.

## 0.23.2 - 2026-08-03

- Add strict Core-5 agent contracts with canonical digests and execution rails.
- Require fresh-context creator/verifier attestations for mission completion.
- Reconcile run telemetry across receipts, traces, and meter observations without
  exposing feature names, prompts, paths, or raw logs in public summaries.
- Add provider capability, privacy, latency, context, cost, and output-contract
  constraints plus conditional Prestige UI validation.

## 0.23.1 - 2026-08-01

- Patch the two high-severity npm advisories in the VS Code build toolchain by
  resolving `brace-expansion` to 5.0.9 and `fast-uri` to 3.1.5.
- Fail pull-request and release packaging when npm reports a high or critical
  vulnerability.
- Preserve the extension's dependency-free VSIX and runtime authority; the
  affected packages are development-only packaging dependencies.

## 0.23.0 - 2026-07-31

- Add content-addressed read-only proof receipts and exact verification of
  inputs, outputs, command digest, toolchain, and environment.
- Add `factory proofs record|plan|verify|challenge` with fail-closed RUN,
  REUSE, SKIP, and BLOCK dispositions.
- Add automatic paired savings receipts for verified reuse observations while
  preserving unavailable token measurements as null.
- Add compact proof-plan receipts that omit source, commands, logs, prompts,
  credentials, and absolute workspace paths.
- Key IntelliJ workflow concurrency by commit SHA to collapse identical proof
  across eligible GitHub triggers.
- Add strict SpecLine and ForgeLine contracts, a proof mutation challenge, and
  grade-A feature QA evidence.

## 0.22.0 - 2026-07-25

- Add exact baseline-versus-Factory savings receipts for elapsed time, tokens,
  and cost, preserving unknown and negative results.
- Add aggregate-safe public savings exports that omit pair identifiers,
  evidence paths, and per-pair observations.
- Withhold productivity gain unless an equivalent outcome is explicitly
  asserted and bound to a SHA-256 evidence digest.
- Surface the same savings report in Factory Studio, VS Code 0.7.0, and the
  JetBrains plugin 0.7.0.

## 0.21.0 - 2026-07-24

### Added

- Added `factory continue [feature]` to resume the assembly line through safe
  local stages and stop at one explicit human boundary.
- Added Assembly mode to Factory Studio and continuation commands to the VS Code
  and JetBrains integrations.
- Added atomic per-run Assembly receipts and `factory metrics` privacy-safe
  aggregates. Missing token and cost observations remain explicitly unknown,
  and savings require a measured counterfactual baseline.

### Changed

- SSAT contracts are resolved consistently from `specs/`, the repository root,
  or the explicit adoption filename.
- Human-facing continuation output is compact; full stage detail is available
  with `--json`.

## 0.20.0 - 2026-07-20

### Added

- Added a transactional, hash-linked Product Mission graph with guarded roles,
  independent validation, human pause/revise/resume, hard budget exhaustion,
  release separation, Mermaid export, and optional LangGraph checkpoints.
- Added secret-free multi-provider BYOK policies and deterministic routing across
  CLI, Studio, VS Code, and JetBrains using environment-variable references,
  quality/cost rails, IDE allowlists, and cache-continuity hints.
- Added JetBrains Mission Operations for graph status, history, verification,
  export, guarded events, and provider routing with workspace containment and
  output redaction.
- Added `factory learning init|packet|propose|validate|promote` for task-specific
  AKU refinement with fresh worker contexts, exact milestone gates, independent
  validation, hash-bound evidence, and recorded human promotion.
- Added optional Harbor and Terminal-Bench result binding as local validation
  evidence without granting the external harness execution or promotion authority.
- Added bounded ASHA, Hyperband, and BOHB experiment contracts over the six
  harness control dimensions with correctness-first lexicographic ranking.

### Security

- Worker scratchpads and prior outputs are excluded from new worker packets;
  worker, validator, and promoter identities must be distinct.
- Unvalidated instruction candidates are inactive and cannot edit the
  owner-controlled Architecture Opinion Dock.

## 0.19.0 - 2026-07-19

### Added

- Added a supervised hosted tenant lifecycle with bootstrap platform authority,
  per-tenant OIDC/JWKS configuration, atomic group-to-role replacement,
  secret-manager references, and one-time GitHub installation state.
- Added immutable installation binding, forced PostgreSQL RLS for tenant
  control tables, serialized hash-linked administrative audit events, and a
  redacted tenant operational overview.
- Added a responsive read-only operator console with in-memory-only Bearer use,
  no mutation controls, `no-store` responses, and a restrictive content
  security policy.

### Security

- Tenant claims are used only as identity-configuration lookup hints; authority
  is granted only after RS256 signature, issuer, audience, expiry, tenant, and
  group verification.
- Bootstrap fallback is restricted to a verified `platform_admin` principal
  whose tenant claim is exactly `*`.
- Webhook secrets resolve from allowlisted `env://` references at request time;
  resolved values, references, installation state, and tokens are excluded
  from overview responses and structured operation events.

### Evidence boundary

- The hosted control plane is supervised and deployable, but it does not claim
  SCIM, SAML enrollment, managed KMS, HA, disaster recovery, SOC 2, or an SLA.

## 0.18.0 - 2026-07-19

### Added

- Added authenticated GitHub pull-request assurance with raw-body HMAC
  verification, immutable installation-to-tenant routing, durable delivery
  replay protection, and deterministic GitHub Check request contracts.
- Added offline RS256 OIDC verification against pinned JWKS, issuer, audience,
  expiry, not-before, tenant, groups, JTI replay, duplicate JSON member, and
  minimum RSA key-strength checks.
- Added the optional hosted adapter with PostgreSQL forced row-level security,
  transactional approval and Check outbox writes, freshness-bounded HTTPS JWKS
  rotation, short-lived GitHub App publication credentials, health/readiness
  routes, secret-free operation events, and a reference container.
- Added a PostgreSQL 17 integration workflow plus hostile hosted-adapter smoke
  and reverse-stub challenge receipts.

### Security

- Tenant identity is derived from immutable GitHub App installation mappings;
  caller-supplied tenant headers have no authority.
- Human decisions remain committed independently of GitHub availability, while
  failed publication remains classified in a bounded transactional outbox.
- Hosted network destinations require HTTPS, use five-second timeouts, and do
  not follow redirects.

### Evidence

- Enterprise PR assurance and the hosted adapter both reached ForgeLine grade A
  with strict SpecLine contracts, validator mutation gates, architecture gates,
  hostile tests, and non-hollow smoke checks.

## 0.17.3 - 2026-07-18

### Added

- Added `factory verify-receipts`, an offline Receipt v2 mutation gate that
  proves digest, signature, identity, and back-dated revocation failures with
  exact error codes and a canonical challenge receipt.
- Added property-based canonical JSON tests for stable round trips, dictionary
  ordering, Unicode, non-finite floats, lone surrogates, and unsupported values.
- Added an enforceable documentation contract and meaningful docstrings for
  every distributed public Python function and callable member.

### Security

- Added adversarial Studio mission-decision HTTP tests for wrong tokens,
  repository escapes, and replayed decisions without receipt replacement.
- Hardened migration receipt verification so malformed evidence rows and
  digests return structured invalid verdicts instead of unclassified errors.
- Added the receipt-chain mutation gate to the identity-pinned Sigstore CI path.

### CI

- Added Hypothesis to the standard development and release test dependency set.
- Updated Gradle Actions to `v6.2.0`, removing the deprecated Node 20 action
  runtime and the post-build Gradle cache-cleanup invocation.
- Updated the Marketplace workflow's immutable release default to `v0.17.3`;
  publication still requires the separately scoped JetBrains publisher token.

## 0.17.2 - 2026-07-18

### Added

- Added nine owner-supplied concept illustrations, an ordered SHA-256 asset
  manifest, and an accessible walkthrough for GitHub, PyPI, Product Hunt
  preparation, GitHub release assets, and the Zenodo source archive.
- Added deterministic publication tests for image identity, dimensions, order,
  alt text, absolute PyPI image URLs, and visual evidence boundaries.

### Fixed

- Aligned all public install instructions, IDE download links, and narrated
  quick-start asset names with the verified `0.17.1` release.
- Corrected Product Hunt instructions: gallery video entries require a full
  YouTube URL; a local MP4 is not a valid video entry.

### Evidence boundary

- The new artwork is labeled as concept illustration, not shipped UI or
  measured outcome evidence. The metric-bearing draft infographic is excluded.

## 0.17.1 - 2026-07-17

### Security

- Replaced the stored PyPI API-token publish path with GitHub OIDC Trusted
  Publishing and enabled distribution attestations.
- Added a release-workflow regression test that rejects stored PyPI
  credentials or removal of the protected environment and OIDC permission.
- Split validation from deployment so OIDC and release-write permissions exist
  only in the protected publish job.
- Added a pull-request package contract that builds, checks, installs, and
  exercises the wheel before release.

## 0.17.0 - 2026-07-17

### Added

- Runnable signed target packs for deterministic CLI, FastAPI, and local stdio
  MCP starters, alongside the existing worker, web, Expo, and agent UI targets.
- A 29-pack built-in catalog spanning targets, React/Next.js/Expo/browser
  extension surfaces, eight language families, seven common capabilities,
  data pipelines, evaluation harnesses, and admin operations.
- `factory pack compose` for compatible, hash-bound composition plans with no
  implicit generation, execution, deployment, or publication authority.
- Pack compatibility declarations for target support, required pack kinds,
  conflicts, and provided capabilities.

### Changed

- Capability Pack validation now rejects ten meaningful contract mutations,
  including generator drift, hollow validators/goldens, relaxed migration
  policy, and empty provided-capability declarations.
- Public architecture, Product Mission, pack, install, citation, and Zenodo
  metadata now describe the same 0.17.0 product surface.

### Compatibility

- Existing `local-split`, `split-hosting`, `expo-preview`, `eas-store`,
  `local-operator`, and `private-container-host` deployment profile IDs remain
  unchanged.
- Pack composition creates a review artifact only. Product-specific code still
  requires a Product Graph value slice, independent verification, and explicit
  release approval.

## 0.16.0 - 2026-07-17

- Added Product Graphs, value slices, bounded Missions, no-finish verification,
  evidence-linked PR drafts, classified outcomes, Meter v2, Studio product
  controls, IDE requirement proof links, and the first four signed target packs.
## 0.46.5 - 2026-09-13

- Add the First Lap activation control: one command creates plain-language
  `MISSION.md`, `END-TO-END.md`, and verifier-only holdout scenarios without
  overwriting existing user-authored files.
- Require three-point verifier calibration (approved pass, deliberate defect
  fail, wrong candidate inconclusive or blocked) and one human-observed,
  intake-to-handoff lifecycle before supervised autonomy is considered.
- Add an append-only incident ledger and promotion chain that turns
  `incident → failure code → invariant → reproducer → mutation` into a
  permanent, human-owned regression gate.
- Add holdout contamination detection and typed failure classification; only
  transient provider failures are retryable. Stale evidence, product failures,
  identity mismatches, and environment/setup failures remain blocked.
- Expose the same bounded, local, authority-free workflow in the CLI, VS Code,
  JetBrains, Graph Ops, and agent handoff documentation.

## Consolidated historical release notes

# Code Factory 0.23.2

Code Factory 0.23.2 adds governed agent contracts and release-grade execution
rails across the factory. The release binds the Core-5 agent configuration to a
canonical digest, keeps creator and verifier context isolated, reconciles
telemetry without leaking public-sensitive details, and enforces provider
capability, privacy, cost, latency, context, and output contracts before route
selection. Mission completion now requires an independent verifier attestation,
and UI-scoped assemblies receive a strict Prestige gate.

Validation for this release includes the full Python test suite, strict doctor
and SpecLine gates, package build, and Twine distribution checks.

# Code Factory 0.28.2

This patch release corrects the FactoryLine VS Code adapter's Marketplace
classification. The extension is now published under the supported `Testing`
category instead of the rejected `Developer Tools` category.

There is no change to FactoryLine runtime behavior, permissions, local-first
data boundary, or the v0.28 Proof Review, Verified Repair Sandbox, and
Workspace Load Advisor controls.

## Install

```powershell
pip install factoryline-code-factory==0.28.2
```

The companion VS Code extension artifact is
`factoryline-vscode-v0.28.2.vsix` with extension version `0.8.4`.

# Code Factory 0.40.2

## Official MCP Registry metadata hotfix

The Official MCP Registry enforces a maximum 100-character server description.
Version 0.40.2 shortens the public descriptor to 87 characters and republishes
the same local, read-only MCP entry through the verified release workflow.

This does not change the MCP tool set, runtime authority, or the 0.40.1 IDE
Health Flight Recorder and Index Continuity Guard behavior. The server remains
local stdio only and does not edit code, invoke agents, use credentials, upload
source, or perform external actions.
