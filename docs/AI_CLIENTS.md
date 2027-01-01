# AI client connections

Code Factory's local MCP server supplies bounded, receipt-backed proof
context to coding assistants. Stdio is the default and most broadly supported
connection; a separately configured, loopback-only Streamable HTTP adapter is
available for clients that require HTTP. Both surfaces are read-only. Cursor,
OpenCode, and Codex have copy-only stdio renderers below.

## Let Code Factory run Assembly

For an approved feature, give the project to CF once. It runs the deterministic
stages in order, checks prior receipts against current inputs and stops for a
failure or a human decision. An agent can use the summary to investigate a gap
without spending model tokens repeating the checks.

1. In the full MCP profile call `factory.next_action` with the agreed feature ID,
   for example `{"feature":"checkout"}`. Antigravity uses `factory_next_action`.
2. Resolve any open failure first. In the same project terminal, preview with
   the returned `preview_argv`. Keep the arguments separate, including
   `--handoff-id`. A changed spec or different working directory invalidates it.
3. When authorized, run `continue_argv` through the host's Live wrapper.
   Check the returned stage statuses and receipt. A preview creates no proof.
   Exit 3 requires a human decision. Exit 1 means a stage halted. Exit 2
   means the command could not run as requested.

MCP provides the plan and evidence. Only an authorized local terminal can run
the stages. With an evidence-only client, use `factory continue checkout
--summary-json --dry-run` in the intended project. After reviewing the plan,
use its exact `continue_argv` when authorized. Stop if the command is missing.
At a human gate, wait for the decision before using `resume_argv`. Both commands
retain the workspace and spec binding. A changed spec requires a fresh preview.
Signing, publication and paid reviews require their own authorization.

If a stage fails, fix its cause and request the same feature again in that
checkout. CF binds the new preview to the current spec. A failed preview must
pass before execution can resume. A successful preview never clears a failed
execution. Other open failures still block the handoff.

## Prerequisites

Install the published package in the same environment that the client can
launch, then verify the workspace boundary:

```powershell
python -m pip install factoryline-code-factory==0.56.1
factory mcp status --root C:\work\my-mvp --json
factory mcp config --client generic --root C:\work\my-mvp --json
```

Replace `C:\work\my-mvp` with the repository the client is allowed to inspect.
The directory must already exist. Keep the path explicit when the client may
open more than one workspace; this prevents an agent from silently inspecting
the wrong checkout.

## Persist an approved feature

Use the updated CLI in a trusted workspace. An IDE needs no built-in goal
feature. Choose a reviewed release contract and its exact local package once.

```sh
factory continue checkout --persist-intent --release-contract contracts/checkout.json --package dist/checkout.zip --json
factory continue checkout --intent-status --json
factory continue checkout --persist-intent --json
```

The first command binds an intent and may run local stages. The second reads
the current evidence. The third resumes the same intent after a repair or
approval. A stale binding needs review. Completed stages are reused only
while their evidence matches. No command here publishes the package.

**Claude Code** can invoke `factory continue checkout --stop-hook` as a
project-specific [Stop hook](https://code.claude.com/docs/en/hooks#stop) from
the trusted project root. Use an absolute trusted Factory executable and a
fixed feature ID. The hook accepts the host event on standard input. An open
problem requests one further turn. A matching Polymath review selects the
first repair from security, correctness, reliability, performance and UX.
The hook permits an explicit human checkpoint, an already active stop hook,
or a finished or unselected intent. It never creates approvals or restarts
a stopped host.

When a current PR check blocks on [RED-TEAM evidence](EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge),
the hook names the PR check by its SHA-256 and gives one next step.
Missing evidence calls for the existing receipt
and an independent digest. Unverified evidence needs a scope and digest check. A
recorded failure calls for local repair and an authorized retest. The hook never
starts a paid audit or tells the agent to resume packaging from a blocked audit.
It uses the local check summary and current Git snapshot, without copying the
private report into the agent prompt. A new check must verify the actual artifacts.

**Claude Code daily workflow.** Check that `factory agent claude-start --help`
works in your installed CLI. With the Code Factory marketplace configured,
run `/plugin install code-factory-live@code-factory` in Claude Code. The next
session gets the local workflow by default. The startup hook binds the Claude
session ID through Claude's shell environment file when available. Before each
prompt, `claude-prompt` starts or reuses the folder's Live viewer. It tells the
agent the URL when the pane is new to the session or comes back on a different
port, and says plainly when it could not start; otherwise it stays silent. Before a
tool runs, a `factory`, `specline`, `forgeline`, `hsf`, `prestige` or
`appforge` command is refused with the exact `factory-live --root . --host
claude -- …` command to run instead, so the live pane records it. The first
code edit in a Git repository runs `factory doctor --strict --managed-hook --json`
through factory-live. Managed checks allow absent optional companions. They
still block incompatible installations and unsafe workspace state. Standalone
`factory doctor --strict` checks every companion. The IDE can reuse a toolchain
check for up to five minutes. Changing the project or database configuration
invalidates it. Workspace safety is checked on every admission.
A failed check blocks the edit and shows available fixes and the exact command
to rerun. A fresh pass includes the Live URL when available. After a
foreground `factory check`, `factory scan` or `forge qa` passes, a scoped
**✅ [CF VERIFIED]** message appears in the chat. The Stop hook runs with
`--strict`: a turn that edited code ends only after a CF check passed after the
last edit, and any completion claim is still checked against the transcript.
A repeated stop goes through with a visible warning. None of this confers
release approval. Keep unavailable checks explicit. This plugin starts no paid
service.

**Audit results in chat.** Claude Code and Codex post ✅ [CF VERIFIED]
with the command name after a successful foreground audit. For example,
run `factory-live --root . --host codex -- factory audit evals --json`
(use `--host claude` in Claude Code). Use JSON for the most reliable
recognition of patterns, guard paths, all, fingerprint, security, governance,
evals, workflows and data audits. A partial result, a background job or a
pipeline gets no stamp. The mark records what that command reported.
It grants no release approval and cannot satisfy the code-change stop gate.

**Codex Plan Mode.** Plan once, then carry the same decisions into CF.
The Codex installer below includes [Intake Grill for Plan Mode](INTAKE_GRILL.md#codex-plan-mode).
Existing installations can run the installer again after upgrading. In a new
Codex thread, enter Plan Mode and ask `$cf-plan-intake Plan the feature in PRD.md
and prepare the CF handoff`. Codex asks for missing decisions and prepares
the packet. You review the scope and decide whether to record it.

**Codex, Cursor, Copilot and Junie.** The same rules apply in these agents
through their own hook files. Run `factory agent host-hook --host codex
--install --user` (or `cursor`, `copilot`, `junie`). Without `--user`, Codex,
Cursor and Copilot get project hooks in `.codex/hooks.json`,
`.cursor/hooks.json` or `.github/hooks/code-factory.json`. Junie reads hooks
only from `~/.junie/config.json`, so it needs `--user`. The command adds a
pre-tool hook, a post-tool hook and a stop hook, keeps your other hooks and replaces earlier
Code Factory entries. Codex also asks you to trust new hooks in `/hooks`.
The first code edit of a session runs `factory doctor --strict --managed-hook --json`. The pass is
cached as it is for Claude. That edit also names the Live pane. A foreground
`factory check` that passes shows **✅ [CF VERIFIED]**. A turn that edited code
ends only after a CF check passed after the last edit. A second stop goes
through with a warning. Codex, Copilot and Junie show these messages directly.
Cursor has no hook field that shows a message, so the hooks ask the agent to
repeat the CF line in its reply, and the stop gate submits a follow-up message.
`FACTORY_AGENT_HOOKS=off` pauses these hooks.

**Choose one Claude Code integration per project.** The Live plugin and
`factory setup --editor claude` both install session, prompt, pre-tool,
shell-result and strict Stop hooks. Using both can duplicate work. Setup
preserves existing settings and refuses to overwrite a custom file. To
refresh unchanged settings previously installed by setup, preview
`factory setup --remove --dry-run` and reinstall with the same editor options.
Only the optional `factory first-proof --print-hooks` template also triggers
First Proof after each edit. The pre-tool guard requests blocking if the
hook fails. Check that `factory` is on Claude Code's PATH before enabling it.

For just the completion gate, run `factory agent stop-gate --install --strict`.
It keeps strict mode on subsequent installs. A missing or invalid transcript
cannot substantiate a verified result.

To pause Code Factory's PreToolUse and PostToolUse hooks, set
`FACTORY_CLAUDE_HOOKS=off` in the environment that starts Claude Code. SessionStart
and the strict Stop hook stay active. Unset the variable and restart Claude Code
to resume the tool hooks. Disable the plugin to remove all of its hooks.

**Open failures come first.** This rule has no off switch. The variables on this
page do not pause it. A Code Factory command that fails, is blocked or times out
stays open until the same command stops failing, or until a complete check of
committed work finds nothing. While one of the session's failures is open, in any
worktree of the repository:

- With current hooks enabled, Claude Code, Codex, Cursor, Copilot, Junie and
  the OpenCode plugin stop unrelated writes and shipping before the tool runs.
  The agent can still read files, diagnose the issue and run checks.
- To repair code, the agent runs `factory agent repair REF path/to/file.py`
  in the failed checkout, using the P0 reference from the hook. It can list
  multiple files. The declaration expires after 15 minutes and applies only
  to that failure. It grants no release permission. Run the failing check
  again after the edit. The original result stays in history.
- If an older client crashed while declaring a single protected file, use
  `factory agent repair REF path/to/source.py --correct-protected OLD_REF OLD_PATH`.
  Live matches the exact rejected declaration in this checkout and editor.
  The new declaration grants access only to the listed source files. It does
  not verify code or resolve the check that prompted the repair.
- Claude Code, Codex, Cursor, Copilot and Junie refuse to end the turn. After three
  refusals for one failure the turn ends and names what is still open, so a fix
  that needs your decision can reach you.

Code Factory's own runtime applies the same rule, so it does not depend on a hook:

- **CLI and `factory-live`:** `release`, `pr-pack`, `attest`, `passport`, `override`
  and `launch` stop with exit code 2. Commands that find or fix the cause still run.
- **MCP:** `verify_claim`, `factory.next_action`, `factory.release_readiness` and
  `factory.release_decision` answer BLOCK. Every other tool result names the failure.
- **WebMCP in the Live pane:** each result carries `required_next: FIX_OPEN_FAILURE`.
  Baseline and waiver drafts are refused. A recheck draft is allowed.

Reinstall older hooks to add pre-tool checks. They cover tools the host sends
to the hook. T3 uses the selected provider's hooks. Editors without a pre-tool
event retain the CF runtime checks described above. An external process or a
connector outside the hook can still perform actions. Cursor, Copilot and Junie give a command no session
id, so for them a failure from any of that host's sessions in the repository
counts. For Copilot that includes checks run in a terminal without a host.

**No repeated checks.** Claude Code refuses a check that already finished on the
same code within the last hour. It also refuses a plain pytest command that names
only the test First Proof ran in `factory check` on that code. A failed check, a code
change or a run in the background can always be run again.
`FACTORY_CLAUDE_HOOKS=off` pauses this hook. The runtime applies the rule to
`factory check` for every agent session: it prints `UNCHANGED`, runs nothing and
exits 0. `UNCHANGED` points to the earlier result and is not a new pass. Checks a
person runs in a terminal are never skipped.

**Standalone Claude Code stop gate.** If you do not use the Live plugin,
run `factory agent stop-gate --install` once in the
project. It adds a [Stop hook](https://code.claude.com/docs/en/hooks#stop) to
`.claude/settings.json` and keeps your other settings. When Claude's final
message says the work is fixed, done, verified or ready to merge, or that tests
or checks pass, the hook reads the session transcript. A test run, `factory
check` or `factory scan` must have succeeded after Claude's last code edit.
Otherwise Claude gets one more turn with the reason. Negated claims, claims in
code blocks, documentation edits and files outside the project are ignored. A
repeated stop goes through with a visible warning, so the hook never loops. It
reads only the transcript and runs no commands. Set `FACTORY_STOP_GATE=off` to
pause it. Rerun the install after upgrading Factory to refresh the executable
path.

**OpenCode** can read progress via `cf_progress`. In the trusted host
environment set `CODE_FACTORY_OPENCODE_PROGRESS_ROOT` to the exact workspace,
`CODE_FACTORY_OPENCODE_PROGRESS_FEATURE` to the chosen feature and
`CODE_FACTORY_OPENCODE_PROGRESS_FACTORY` to an absolute Factory executable
outside that workspace. A permitted manual read enables deduplicated idle
updates for the session. Compaction carries the last observation.

## Follow work while you code

`factory-live --root . --attach` starts or reuses a local, read-only background
viewer. The viewer can keep running after a wrapped command finishes or the
browser tab closes. If its page was never opened, it exits after about 10
minutes without a local GET request. Once the page has been opened, it stays
available for 12 hours after the last request, so a hidden tab can reconnect.
A visible pane or a health check resets the timer. It still exits after an
update. If the viewer exits, run the attach command again and open the returned
URL.

**Factory Studio opens in the activity pane.** Expand **Factory Studio** in a compact pane to review the current scope and check the newest native or TypeScript First Proof receipt. The check reads local evidence on request. Use `factory studio` separately for actions that can change the project.

For a hosted IDE, run `factory studio --attach --root . --no-browser --json` in the project. Open the returned loopback `url` through the IDE’s private preview on that same host. A presentation request does not prove that a window opened. Keep the viewer private. The existing `factory studio --check` command only describes the server configuration.

After an update, run the attach command from the same environment as the CLI you use for checks. If it returns a different URL, reopen the pane there. Live remembers up to four viewer builds per workspace and app. A read-only pane must return `factory.live-view.v1` from `/api/live/health`, with matching `workspace_sha256` and `viewer_sha256`. These identify the project context and viewer files. They do not authenticate the host or prove the code passed. An assisted session stays separate.

Run a local `factory check` in a trusted worktree. With the matching FactoryLine extension installed, VS Code, Cursor and JetBrains can open Live beside your editor. Trust the project first. The extension checks the local address, workspace identity and freshness of the activity signal before displaying it. A closed panel stays closed until you open **FactoryLine: Open Live Activity** or use the JetBrains Live action.

Use the browser inside your IDE by default. In Codex or Claude Code, open the local address from `factory live --attach` in the project’s browser pane. Reuse that pane for the current workspace. Supported editor extensions open their own panels. A terminal without a browser can print the local address without opening another window.

After upgrading, run `factory agent host-hook --host codex --install --user` to
register session startup alongside the edit and stop hooks. Substitute `cursor`
or `copilot` for those clients. Review the hooks in your editor and start a new
session. A local session requests a Live viewer before the first edit. The host
controls whether a browser opens. Set `FACTORY_LIVE_AUTO=off` to opt out.

If the editor opens a non-Git parent folder containing several checkouts, select
one for Live in `~/.factory/live-roots.json`. For example,
`{"/home/me/projects": "storefront"}` selects the direct child
`/home/me/projects/storefront`. Use the absolute folder path as the key.
This selection only affects the Live viewer. Checks still use the actual repo.

**Use the same results in your IDE, MCP server and terminal.** Open Live with
`factory-live --root . --host opencode --attach`. Replace `opencode` with
`claude`, `codex`, `jetbrains`, `junie`, `vscode`, `cursor`, `muse` or
`deepseek` as appropriate. Set `FACTORY_LIVE_HOST` to that same value in
the terminal and server environment. For Copilot in VS Code, use `vscode`.
Keep the same app or thread for T3 and custom integrations. If a different
IDE uses generic stdio, set the same `FACTORY_LIVE_APP` label on both sides.
Keep session IDs private. If a host cannot supply the same session to its
server, use an explicit shared app label for the pane and server.

Preview the client configuration with `factory mcp config --client opencode --root . --json`.
For existing installs, compare the generated environment with the current
entry before updating it. Restart the local server after a change. Config
generation leaves your editor settings intact.

All Live panes require a current receipt before sharing a result. An open
failure in the active session, including one from another worktree, blocks
Code Factory delivery commands and MCP release decisions. Rerun the failed
command on the repaired scope. An unchanged check never earns a new pass.
Only hosts with the appropriate local hooks can also intercept shell commands.

For a separate companion window, choose `factory live --popup`. To follow one app, use `factory live --app NAME --popup`. A graphical desktop is required.

- Set `FACTORY_LIVE_AUTO=popup` to prefer the companion in a terminal IDE without the extension. Set `FACTORY_LIVE_AUTO=off` to stop automatic opening. `factory live --attach` still returns the local address.
- OpenCode and DeepSeek can set `FACTORY_LIVE_HOST=opencode` or `deepseek`. Wrap a standalone brick with `factory live --host terminal -- <brick command>`. T3 and Codex keep their dedicated viewers. Hosted MCP requests, remote terminals and CI do not automatically open local windows.
- Progress counts passed stages against the declared plan. An ETA needs two measured stages. A command without stage counts shows elapsed time. Select **Evidence** to inspect a receipt, scope and limits. XP comes from retained milestones, including successful gate retries. A later failure remains visible even after a goal is earned. XP has no approval authority.

## One-shot stateless requests

For CI jobs or HTTP bridges that cannot keep a local MCP session, evaluate one
self-contained request without starting a server loop:

```powershell
factory mcp request requests\status.json --root C:\work\my-mvp --json
```

The input is one workspace-relative UTF-8 JSON-RPC object. Stateless mode
accepts only `jsonrpc`, `id`, `method`, and `params`, rejects session IDs,
cursors, state extensions, parent traversal, absolute paths, and payloads over
65,536 bytes, then returns `factory.mcp.stateless-response.v1` with a
`request_sha256` digest. Each call is dispatched once and retains no request
history or server state. It remains local, read-only, and authority-free: no
execution, approval, publication, deployment, signing, credentials,
connectors, or provider calls are performed. Use `factory mcp serve` when a
long-lived stdio connection is wanted.

## Any MCP-capable coding assistant

### Hollow-test loop profile

`factory mcp serve --profile hollow --root <project>` serves three tools and
nothing else. They read the latest `factory check --lanes hollow` run, which CF
caches per workspace in its user cache folder, never in the repository.

| Tool | Does | Changes |
|---|---|---|
| `factory.hollow_status` | Surviving mutants, whether the run is still current, the next step | nothing |
| `factory.mutant_diff` | One survivor's unified diff, line and covering tests | nothing |
| `factory.verify_fix` | Reruns the hollow lane and reports which mutants are now killed | runs tests |

Each survivor has a `mutant_id` bound to a `snapshot_sha` of the changed and
covering files. A stale snapshot returns `isError` with the call to retry.
`factory.verify_fix` refuses when a changed production file differs from the
run, so a fix must be test-only. After three failed attempts a mutant is
marked `circuit_open`. While survivors remain, the Claude Code stop gate blocks
a "done" claim. Register it with
`claude mcp add cf-hollow -- factory mcp serve --profile hollow --root .`, then
add this block to `CLAUDE.md` or `AGENTS.md`:

```markdown
## Hollow-test verification (Code Factory)
- After changing source code, run `factory check --lanes hollow --json`.
- If mutants survive, call `factory.hollow_status`, then `factory.mutant_diff`
  for each `mutant_id` with the returned `snapshot_sha`.
- Fix tests only: make the covering test fail on that mutant. Never edit the
  production file to make a mutant disappear.
- Call `factory.verify_fix` with the same `snapshot_sha`, and repeat with the
  new one until no mutant survives.
- If a mutant is `circuit_open` (three failed attempts), stop and ask a human.
- Do not say the work is done while any mutant survives.
```

### Devin evidence profile

Since 0.50.0, `factory mcp config --client devin --root <project> --json`
and `factory mcp serve --profile devin --root <project>` select a bounded
profile for Devin. The eight-tool profile prioritizes
claim verification, rule discovery, sealed mission context and proof gaps.
Calls to omitted tools and resource endpoints are rejected, not merely hidden.
Other clients retain the full read-only inventory.

The native plugin candidate lives at `plugins/code-factory-devin`; its single
manifest follows the [Devin plugin format](https://docs.devin.ai/cli/extensibility/plugins/overview).
Install CF in Devin's own execution environment and set `FACTORY_WORKSPACE_ROOT`
to the project there before enabling it. An unresolved variable fails closed;
it must not fall back to the plugin directory or this PC's loopback server.
The copy-only renderer supplies a concrete path when manual configuration is
preferred. Local protocol checks are not a live Devin installation, marketplace
listing or provider acceptance. No auto-install, credentials or hooks are added.

`verify_claim` supports two claim types. For `execution_observation`, supply
exact `attestation_path`, `attestation_sha256`, `trust_root_path`,
`trust_root_sha256`, `candidate_sha256` and `plan_sha256`, plus `claim_type`. It
verifies the captured DSSE snapshot against caller-pinned local trust and the
declared bindings. `PASS` applies only to that predicate; code correctness, test
sensitivity, workspace currentness, revocation checks and replay admission are
not inferred. For `test_sensitivity`, supply the same attestation and trust-root
paths and digests plus `source_manifest_sha256`, `environment_sha256`,
`test_path`, `test_symbol` and `case_id`. It verifies a signed v3 test-oracle
attestation and that the selected test's captured inputs are current at read
time. `PASS` covers only that test case's attested assertion observation, not
independent replay, overall test quality, full workspace freshness or code
correctness.
Unsupported claim types return `INCOMPLETE`; invalid evidence returns `BLOCKED`.
The tool never starts tests, writes receipts, approves, merges or releases.

Use the generic renderer whenever the assistant accepts a local stdio MCP
command but is not listed below:

```powershell
factory mcp config --client generic --root C:\work\my-mvp --json
```

Copy its `connection` object into the assistant's documented MCP configuration.
The setup command only prints configuration; it never modifies the assistant,
starts a server, or writes into the workspace. If an assistant has no MCP
client, keep the same workspace boundary and ask it to propose explicit
`factory` CLI commands for a human to run and review.

The same local entry is discoverable as
[`io.github.zrk222/code-factory`](MCP_REGISTRY.md) in the Official MCP Registry.
Registry discovery resolves the public PyPI package and local stdio command; it
does not create a hosted endpoint, configure a client, or expand authority.

## JetBrains AI Assistant

JetBrains documents custom MCP-server integration for AI Assistant in supported
versions, alongside team Project Rules and `.aiignore` controls. FactoryLine
can supply the MCP portion as a **local stdio, read-only** proof-context server:

```powershell
factory mcp config --client generic --root C:\work\my-mvp --json
```

Copy the rendered `connection` object into the AI Assistant MCP setting that
your installed JetBrains version exposes, then approve it under JetBrains'
own controls. The available tools project receipts, Graph Ops, proof impact,
and next-action facts; they cannot run a worker, apply a repair, approve,
merge, publish, deploy, sign, message, access credentials, or upload source.

FactoryLine does **not** detect, configure, or enable JetBrains AI Assistant;
create Project Rules; edit `.aiignore`; select a model; consume AI credits; or
claim that a client has actually invoked a tool. Use Project Rules and
`.aiignore` for their intended JetBrains-side policy role, then use the local
FactoryLine receipts as grounded review context.

See JetBrains' [AI Assistant update details](https://plugins.jetbrains.com/plugin/22282-jetbrains-ai-assistant/versions/stable/977950)
and [MCP documentation](https://www.jetbrains.com/help/ai-assistant/mcp.html)
for availability in your IDE and subscription; those controls remain
JetBrains-managed.

## DeepSeek Harness

DeepSeek Harness can load the included opt-in Cordis overlay through its
official MCP client bridge:

```sh
dsh web --patch /absolute/path/to/plugins/code-factory-deepseek-harness/code-factory.cordis.yml
```

Launch Harness from the workspace to inspect. The adapter starts
`factory mcp serve --root .` locally and exposes the same read-only evidence
tools after Harness completes discovery. It does not configure a model,
credential, remote endpoint, automatic execution, or an identity provider.
Read [the adapter guide](DEEPSEEK_HARNESS.md) before enabling it; Harness is in
developer preview and may change this configuration contract.

## Cursor

### Start a local review

From the trusted worktree, run `factory mcp install --root . --client cursor --confirmation "INSTALL Cursor MCP"`.
It preserves other MCP servers, rejects conflicting entries and binds the local
server to this checkout. Approve it in Cursor. Keep machine-specific paths local.
Copy the optional [Cursor rule](../plugins/code-factory-cursor/rules/cf-live.mdc)
to `.cursor/rules/cf-live.mdc` for scoped guidance from edit to verified repair.

Run `factory live --host cursor --terminal` for the operations panel. Follow the
printed link for brick details. In another terminal, use
`factory live --host cursor -- factory check --staged`. The Cursor MCP server
reads the same workflow through `factory.status` with `{"activity":true}`.
A checkpoint requires a person. A failed operation stays open until a matching
retry succeeds. An old receipt cannot approve changed files.

### Manual setup

Cursor reads project MCP configuration from `.cursor/mcp.json`. Create that
file at the root of the project you want Cursor to inspect:

```json
{
  "mcpServers": {
    "code-factory": {
      "command": "factory",
      "args": ["mcp", "serve", "--root", "C:\\work\\my-mvp"]
    }
  }
}
```

Open the project in Cursor and approve the local server when prompted. Cursor
uses MCP approval controls by default; do not enable automatic tool execution
for a workspace that should remain human-controlled. Cursor's CLI can use the
same project MCP configuration for headless runs, but the `--force` option is
outside this read-only Code Factory boundary and must be governed separately.

## Antigravity

From the workspace, run:

```sh
factory mcp install --root . --client antigravity --confirmation "INSTALL Antigravity MCP"
```

Then refresh **MCP Servers** in Antigravity and open **Code Factory** from the
side pane's **+** menu.

The plugin goes in `.agents/plugins/code-factory`. Git ignores it, because its
files hold paths from this PC. Add `--global` to install it in
`~/.gemini/config/plugins` for every workspace. The hooks then follow the open
workspace. For global installs the MCP server uses its launch directory
(`--root .`). Project installs pin the selected directory. The installer never
edits Antigravity's `config.json` and never replaces a file you changed.

- **After each edit:** Code Factory checks that file for syntax errors, known
  security patterns and credentials. The agent sees each new finding once.
- **When the agent finishes:** a new blocking finding holds it once, so it can
  fix the problem or explain it. Findings already in the last commit never hold
  it. Set `FACTORY_AGY_GATE=off` before starting Antigravity to turn this off.
- **In the pane:** see findings for each edited file, send one to the agent,
  open the file, or apply the Windows CPU steps. To restore the earlier power
  plan, run `factory doctor --optimize-cpu --revert`.

When the local tokenizer is available, the plugin compares each complete
finding summary sent before a model call with its full findings. It stores
counts and a digest separately from Codex and Claude Code. Set
`FACTORY_AUTO_USAGE=off` to disable this meter. The [three editor checkpoint](SAVINGS_TRACKER.md#three-editor-checkpoint)
separates adapter measurements from native editor history.

Findings stay in `.factory/agy-findings.json`. No findings does not prove a
change is correct. Files changed by terminal commands are not checked, so run
`factory check` before you commit.

## OpenCode

OpenCode uses an `mcp` object in `opencode.json` (or
`.opencode/opencode.json`). Put this file in the project root:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "code-factory": {
      "type": "local",
      "command": [
        "factory",
        "mcp",
        "serve",
        "--root",
        "C:\\work\\my-mvp"
      ],
      "environment": {"FACTORY_LIVE_HOST": "opencode"},
      "enabled": true,
      "timeout": 5000
    }
  }
}
```

OpenCode will make the local MCP tools available to the session. Keep
`enabled` explicit and use the same root path you verified with
`factory mcp status`.

## Codex

Render the locally installed Codex command, inspect it, then run it yourself if
you want the connection added to Codex's global MCP configuration:

```powershell
factory mcp config --client codex --root C:\work\my-mvp
```

The rendered command is equivalent to:

```powershell
codex mcp add code-factory -- factory mcp serve --root C:\work\my-mvp
```

This configured command uses the local stdio server. It does not add a remote
endpoint, share source with a provider, or give Codex write, approval, release,
credential, or connector authority through MCP. The optional HTTP adapter is
not installed by this renderer.

## What the connection provides

Every configured MCP client can inspect the same bounded surfaces:

- `factory.status` and `factory.graph_ops` for current delivery facts;
- `factory.graph_impact` and `factory.next_action` for path-scoped guidance;
- `factory.developer_memory` for a capped, exact-diff next-proof brief with
  redacted Continuity facts and observed local Git contribution context;
- `factory.gauntlet_status` for read-only Survival Card facts, including
  whether a card bound only redacted verified Continuity metadata; and
- `factory.search_audit_rules` for context-bounded discovery of relevant
  six-lane rejection conditions and required evidence before a human-run audit;
  it never executes the selected lane; and
- `factory.graph_ops` with `format=json` for commit-local Proof-Delta halt telemetry: a
  `NO_GAIN_HALT` node explains the exact candidate/evidence digests, proof debt,
  and next fact-derived action without granting retry or execution authority;
- `factory.release_decision` for a stateless MCP2-style `input_required`
  handoff with a hash-bound proof-card context and reviewer schema, or a
  validated `completed` local receipt when a human decision is supplied. The
  second leg is deterministic and does not retain a session or write a receipt
  file; it never approves, publishes, deploys, signs, or dispatches a provider
  action; and
- one-shot stateless responses include a client-only replay key, response
  digest, and bounded cache hint so retries can be deduplicated locally and
  revalidated without implying a server-side replay ledger; and
- `factory.langgraph_assurance` for a hash-only comparison of two already
  recorded LangGraph transition receipts; it never invokes the graph;
- `factory.agent_license_status` and `factory.combine_status` for current local
  Earned Autonomy evidence and verified scoreboards; they do not authenticate
  an agent, issue a license, start a candidate, or rank a vendor; and
- `factory.judgment_status` and `factory.judgment_safety_case` for human-tracked
  decision Capsules and optional declared Change Profile routing; no tool infers
  source meaning, promotes a decision, executes proof, or grants approval; and
- receipt inventory and exact receipt lookup;
- verifier, proof-reuse, Proof-Delta, Gauntlet Survival Card, CDTE, PRD Grill,
  Intake Grill, and workspace-advisor status; and
- `factory://status` and `factory://graph` resources.

The tools are read-only and idempotent; all but `factory.github_overview`,
which reads GitHub through the connected CLI, are closed-world. They do not start
workers, modify files, execute shell commands, access provider keys, call
connectors, approve missions, publish releases, deploy services, sign
artifacts, or send messages. A client can propose or explain the next step,
but the existing human-controlled CLI and release gates remain authoritative.

`factory.gauntlet_status` reads existing local Survival Cards only. An MCP
client cannot use it to compile a command from prose, admit or rerun a batch,
apply a repair, or turn a card into a release decision. See
[Gauntlet](GAUNTLET.md) for the separate human-controlled CLI path.

## CodeRabbit and Devin handoffs

Code Factory does not log in to CodeRabbit or Devin, retain their credentials,
start a session, request a review, create a PR, or accept either provider's
verdict as a release decision. It can instead bind a **human-exported,
hash-only** handoff to the sealed Oracle Contract through the Agent Proof
Bridge:

```powershell
factory agent-bridge template --provider coderabbit --json
factory agent-bridge template --provider devin --json
```

For CodeRabbit, the reviewed local envelope records the structured-agent
review-output digest, base/head commits, review mode, and declared finding
count. For Devin, it records the task/result and permission-profile digests
plus base/head commits. In both cases, source preconditions, before/after
evidence, a sealed scope, and an independent Code Factory challenge lane still
apply. A provider finding becomes a reviewable input—not an approved repair,
waiver, merge, or release.

Use `factory mission-control status --json` or
`factory.mission_control_status` over MCP to compare the same local facts the
human sees in Graph Ops. This preserves an explicit human/agent handoff rather
than a hidden autonomous path.

## Support boundary

**Proven now:** Code Factory's local stdio MCP server and read-only tool
contract are implemented and tested. A separate authenticated loopback HTTP
request/response adapter validates current protocol metadata and is covered by
focused tests; it does not provide SSE subscriptions or OAuth. The generic,
Cursor, OpenCode, and Codex renderers produce deterministic local stdio setup
packets; the renderers remain stdio-only. Each client must still approve and
operate that packet under its own controls.

**Not claimed:** universal support by clients that do not implement local
stdio MCP, automatic client configuration, a Cursor-specific extension listing,
or a Cursor Marketplace publication. A separate hosted, OAuth-protected MCP
endpoint at `https://cf.wizeme.app/api/mcp` exposes five read-only queries over
submitted audit summaries; it does not run the local audit tools or access a
client's repository. Zapier connection and tool-call success require live
OAuth verification and are not established by local tests alone.
The HTTP adapter is a local request/response slice, not complete feature parity
with subscriptions or event streams. Use the portable CLI handoff when a
client lacks MCP support. A Cursor-specific extension smoke test is not part
of the current CI matrix.

Do not replace the local command above with the hosted evidence reader when
repository execution or full local tool coverage is required.

See the underlying [local MCP contract](MCP.md) for the complete tool list,
input validation, and failure behavior.


## Live brick activity

[Preview the compact Live pane](PREVIEW.md#code-factory-live) before connecting your editor.

Run `factory live --root . --attach` to get the read-only activity pane's
loopback URL, then open it in your client's browser. To show work from a local
client, run the brick through
`factory live --root . --host codex -- <command>`. Click a brick to inspect its
activity. Green marks complete work, a green pulse marks running work, amber
marks idle bricks, and red marks errors. Arrows show observed Assembly handoffs.
The pane keeps command arguments and output in the terminal.

### One app per tab

Open `factory live --root . --host codex --app storefront --attach` and use the
printed loopback address. Run `factory live --root . --host codex --app storefront -- factory first-proof --mine --root apps/storefront`.
Repeat with another app name in another tab. The app label groups activity.
The command's own root determines the code it processes.

- Codex and Claude Code can use `--host codex` and `--host claude`. Without an
  app name, Live uses a short hash when the host supplies `CODEX_THREAD_ID` or
  `CLAUDE_CODE_SESSION_ID`. Otherwise specify a distinct app name per workflow.
- JetBrains users can open **Code Factory Live** from the Receipts panel.
  The plugin uses the project's configured executable. For local Muse Code
  hooks, attach with `factory live --root . --host muse --attach`. Existing
  local viewers can observe Factory commands. Hosted Muse reads stay separate.
- Set `FACTORY_LIVE_APP` consistently in the viewer and client environment if
  several apps share a project. The selected brick shows a sampled basename
  for supported commands. No command arguments or full file paths are shown.

### Automatic token counts in Live

Live uses the current host automatically. A fresh cumulative report takes
priority. Otherwise the meter labels the scope of the available local counter.

- **Codex** shows the thread total when the local read-only thread index
  contains a matching ID and working directory. This can include other tasks
  in the same thread.
- **Claude Code** shows the last assistant reply, including cache reads and
  writes once. When Claude supplies its session ID, Live reads at most the
  last 256 KiB of that project's session file locally. It checks the session
  and working directory. It retains only the count, source and freshness.
- **OpenCode** shows the latest idle session's observed assistant input and
  output. The plugin replaces repeated message updates by ID and publishes a
  local counter snapshot. It does not reconstruct earlier messages.

These counters never add to one another or establish savings. Missing data
stays unknown. Set `FACTORY_AUTO_USAGE=off` to disable automatic lookup.

Live shows reported Assembly usage before any comparison. It also reads the
latest 128 completed stage rows within the last 256 KiB of the local meter.
Only an explicit exact report can show zero. A missing report stays unknown.

For a custom adapter, route **only cumulative counters for the selected
workspace** to one of these commands, one UTF-8 JSON object per line (64 KiB
maximum). Keep the pipe open for updates. A host name alone supplies no counts.

```sh
factory live --root . --host codex --usage-stdin
factory live --root . --host claude --usage-stdin
```

- For [Codex App Server](https://learn.chatgpt.com/docs/app-server#turn-events),
  forward `thread/tokenUsage/updated` with `method`, `params.threadId` and
  `params.tokenUsage.total` containing `inputTokens`, `outputTokens` and
  `totalTokens`. Cached inputs and reasoning are already included.
- For the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/cost-tracking),
  project each `type: result` into `type`, `session_id` and `modelUsage` with
  only `inputTokens`, `cacheReadInputTokens`, `cacheCreationInputTokens` and
  `outputTokens` per model. Per-turn usage and context-window snapshots cannot
  supply session totals. Optionally include the session's cumulative
  `total_cost_usd` when the host reports it and local policy permits it.
  Never forward prompts, credentials, transcripts or the full event stream.

The local store under `.factory/live-usage/` keeps a hashed session key,
totals, reported subsets, optional USD and the time they advanced.
Live groups Claude counters under Sonnet, Opus or Haiku when it recognizes
the model family. It discards raw model identifiers. The breakdown uses
**cumulative** totals for sessions updated in the last five minutes. If some
tokens cannot be attributed, including Codex totals without a model, they
appear as **Unattributed**. If no family is known, Live says so.
These counts are already included in host usage.
Each host session contributes once
across workspace tabs. Repeated snapshots do not refresh the clock. Reports
older than five minutes show as stale. Invalid counters or more than 4,096
local session records withhold the aggregate. A session may include other
work. Never add host totals to Assembly or stage usage, or infer savings from
a single run.

Open **Token meter → Session alerts** to set a token limit, a US dollar
limit or both. The limits stay in this tab until cleared or reloaded.
Live warns at 80% and 100% per session across this workspace. It checks
only sessions updated in the last five minutes. The highest token count
and highest reported cost may come from different sessions. A partial cost
report can trigger an alert, but cannot establish a total for the workspace.
Alerts are advisory. They neither stop requests nor enforce a billing cap.

### Compare token usage

Open **Compare token usage**. Enter exact totals to preview the difference,
including increased usage. For a reproducible comparison, use two exact
Assembly or provider usage receipts named `baseline.json` and `factory.json`,
leave both token counts empty, enter the two elapsed times in milliseconds
and provide outcome evidence in `comparison.txt`. Review and copy the generated
command into the workspace terminal. The read-only page never submits it.
The totals refresh from local receipts and remain workspace-wide. Missing
usage does not count as zero.

## Blitzy and Mastra coding agents

Code Factory exposes first-class, secret-free stdio MCP setup snippets and
proof-bridge provider identities for autonomous coding agents such as **Devin**,
**Blitzy**, and **Mastra**:

```bash
factory mcp config --root . --client devin --json
factory mcp config --root . --client blitzy --json
factory mcp config --root . --client mastra --json
```

- **Devin**: uses `--profile devin` (eight bounded read-only evidence tools) and
  `factory agent-bridge template --provider devin --json`.
- **Blitzy**: connects via `mcpServers.code-factory` (`FACTORY_LIVE_APP=blitzy`)
  and binds candidate handoffs with
  `factory agent-bridge template --provider blitzy --json`, calling
  `factory.agent_proof_mission`, `factory.graph_impact`, `factory.next_action`,
  and `verify_claim`.
- **Mastra (`@mastra/mcp`)**: `factory mcp config --client mastra --json`
  renders a ready-to-paste TypeScript `MCPClient` configuration (`mastra_ts`)
  and supports `factory agent-bridge template --provider mastra --json`.

## Check an edit and share the result

Start in your project folder. Run `factory doctor --root .` to check the setup.
Stage the files you want reviewed, then run `factory check --staged`. Read the
verdict and any coverage gaps. In a project you trust, `factory first-proof --mine`
tries a change in a temporary copy to see whether a test catches it.

In Antigravity, call `factory_audit_file` to check a saved file. The pane marks
saved results as snapshots. For a wider review, use `factory.graph_impact` and
`factory.next_action` in the full MCP profile. Use `factory live --root .`
to follow the checks and open the receipt.

Run `factory share --json` to preview an anonymous summary locally. For a
public project, `factory share --project "Demo" --json` includes the label you
supply. Inspect the preview before sharing. A clean verdict requires a matching
current check. A report does not approve a release.

When a feature needs a design or release plan, open
[the assembly workflow](START_HERE.md) to choose which steps to run.
