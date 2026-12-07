# Run Code Factory in T3 Code

Install Code Factory and its bricks on the T3 Code environment that owns the
project. Run `factory doctor --strict` there to check the active installation.

1. Open the project in T3 Code v0.1.14. Import this repository’s actions from
   `t3.json` in **Settings → Projects → Actions**.
2. Choose one of the worktree actions and press its Run button. **First Proof on
   this branch** runs tests of Python functions changed since `origin/main`, including uncommitted edits. **Scan staged
   changes** checks captured Git index blobs offline. **Janitor guard** reports
   credential leads and signed hygiene evidence for that same index. Before the
   first Janitor run, use `factory ops janitor keygen` and set
   `FACTORY_JANITOR_SIGNING_KEY` on your T3 host to the local private key path.
3. Run **Open Code Factory activity** in the same thread. Open its running
   server in the thread Browser pane. Use the exact loopback URL printed by the
   terminal if port discovery has yet to list it.
4. Run `factory assemble FEATURE` or `factory continue FEATURE` in that
   worktree. Each brick shows its observed stage. **Open evidence** opens Graph
   Ops for receipts and gate state.

## Shared MCP tools

Preview the entry with `factory mcp config --client t3 --root . --json`.
Install it from the intended worktree:

```sh
factory mcp install --client t3 --root . --confirmation "INSTALL T3 MCP"
```

This updates T3's central Tools list with one read-only server. Restart the agent
session to pick it up. For isolated or concurrent worktrees, use
`--t3-project-id <id>` and point each entry to the exact project worktree.
Set `--t3-home <path>` when running a custom T3 environment. T3 v0.1.14
injects configured servers into Codex, Claude Code, Grok Build, OpenCode and
supported ACP agents. Muse Code and Pi need their own configuration.
[Provider support](https://github.com/pingdotgg/t3code/blob/v0.1.14/docs/user/tools.md)

SpecLine and Prestige skills ship under `share/code-factory/skills` and live in
`skills` in the source checkout. Copy
the skill folders to your provider's configured skill directory if needed,
then restart the session to find them through T3's skill picker.

## Use the packaged lead hunter

For an authorized review with existing capture and score artifacts, ask your
T3 agent to read `share/code-factory/deploy/deep-adapters/hunter/hunter.md` in
the installed environment. Run Node from the environment's
`share/code-factory` directory so the bundled rule and profile paths resolve:

```sh
node recall/lead_hunter_cli.mjs packets --score <absolute-score-json> --workdir <absolute-captures> --out-dir <absolute-output>
```

Use the user's own provider to review the resulting packets. The hunter
produces advisory leads from existing captures.

## Review each completed turn

Start the checkpoint watcher on the same machine as T3 Code v0.1.14 and the
linked worktree. Use a local T3 browser session file stored outside the project.
Keep that file private. First Proof runs the project's tests, so register only
worktrees where you trust the test code.

```sh
node scripts/t3_checkpoint_projection.mjs \
  --url http://127.0.0.1:PORT --session-file /private/t3-session.json \
  --environment-id ENVIRONMENT --project-id PROJECT --thread-id THREAD \
  --worktree /absolute/path/to/worktree --watch 300
```

The wheel installs this script in `share/code-factory/t3`. Use `--proof` for
one check or `--status` for a readback. The watcher compares the previous and
current ready Git checkpoints, runs First Proof on a copy, and reports
`CAUGHT`, `MISSED`, or `SKIPPED`. If the thread rewinds, the watcher clears
the current result and pauses proof on that thread. Previously issued receipts
remain available as history.
Only the live watcher can establish whether a checkpoint is current in T3.

Add `--notify-home /absolute/path/to/t3-home` to send the result back to the
thread once per receipt. This starts a T3 agent turn and can incur provider cost.
Each result includes the run, checkpoint, and receipt digest. Receipts default
to `~/.factoryline/t3-checkpoints` and can be relocated with `--checkpoint-store`.
Run the watcher only while you need it. The handoff is advisory.
On Windows, use the native executables with `--factory C:\\path\\to\\factory.exe`
and `--t3 C:\\path\\to\\t3.exe` when they are outside PATH. A proof already
started when the watch window ends is allowed to finish.

## Open the current mission

For a local thread with a ready checkpoint, use the same explicit watcher
registration shown above. Replace `--watch 300` with `--bind-mission FEATURE`
once, then use `--mission` to read the structured result. These commands do
not run tests or contact the agent provider. The binding lives next to the
checkpoint receipts and is scoped to the environment, project, thread and Git
worktree. Use the project’s existing lowercase feature slug.

The result includes the SpecLine spec reference if present, the latest
recorded stage receipts for that feature, a Graph Ops command and one next
human action. A current First Proof result carries the receipt and captured
blob digests. A changed HEAD, changed source, or new checkpoint clears that
result. Recorded stages are historical references. Open the receipts and
use the normal gates to verify their applicability before continuing.

`--mission` requires the live loopback watcher. A detached snapshot cannot
establish that a mission is current in T3. The packet has advisory authority
and supplies no permission to apply a patch, start a provider turn, sign,
revoke or release.

## Reviewed acceptance cases

On a SpecLine build containing [the acceptance export](https://github.com/zrk222/code-factory-1-spec/pull/10),
review and gate the specification, then run:

```sh
specline handoff FEATURE --goldens
forge handoff FEATURE specs/FEATURE.md --compile
```

Assembly uses ForgeLine for a declared decision stage. The export preserves an
existing independent golden file.

[Project Actions](https://github.com/pingdotgg/t3code/blob/v0.1.14/docs/user/t3-json.md)
· [Preview browser](https://github.com/pingdotgg/t3code/blob/v0.1.14/docs/user/browser.md)
· [MCP configuration](https://github.com/pingdotgg/t3code/blob/v0.1.14/docs/user/tools.md)
