# Run Code Factory in T3 Code

Install Code Factory and its bricks on the T3 Code environment that owns the
project. Run `factory doctor --strict` there to check the active installation.

1. Open the project in T3 Code v0.1.14. Import this repository’s actions from
   `t3.json` in **Settings → Projects → Actions**. The installed wheel ships
   that action file beside the watcher under `share/code-factory/t3`.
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

For a T3 or Claude Code turn, use `factory continue FEATURE --root . --summary-json`.
Read `status` and `next_action` before continuing. At `waiting_for_human`, surface
the requested decision and pause. Inspect native receipts in Graph Ops for detail.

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

In a T3 terminal that sets `T3CODE_THREAD_ID`, replace `--project-id` and
`--thread-id` with `--current-thread`. Keep the explicit environment ID,
absolute linked worktree path, loopback URL and session file. The watcher
looks up that thread with the authenticated T3 session and pins its project
ID for subsequent reads. The selected worktree must match the root checkpoint
scope and any worktree path recorded on the thread. Use explicit IDs outside
the T3 terminal or when inspecting a detached snapshot.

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
thread once per receipt. The first completed checkpoint the watcher sees is
display-only, so restarting or updating the watcher cannot send it again.
This starts a T3 agent turn and can incur provider cost.
Each result includes the run, checkpoint, and receipt digest. Receipts default
to `~/.factoryline/t3-checkpoints` and can be relocated with `--checkpoint-store`.
Run the watcher only while you need it. The handoff is advisory.
On Windows, use the native executables with `--factory C:\\path\\to\\factory.exe`
and `--t3 C:\\path\\to\\t3.exe` when they are outside PATH. A proof already
started when the watch window ends is allowed to finish.

For a trusted project with the `[factory]` extra, add `--typescript-manifest PATH`
to a proof or watch. Use a Git-tracked, reviewed ForgeLine manifest with one
JavaScript or TypeScript mutant. First Proof runs it only when the selected
source changed in that checkpoint, then binds both files to the receipt.

## Open the current mission

For a local thread with a ready checkpoint, use the same live watcher
registration shown above. Replace `--watch 300` with `--bind-mission FEATURE`
once, then use `--mission` to read the structured result. These commands do
not run tests or contact the agent provider. The binding lives next to the
checkpoint receipts and is scoped to the environment, project, thread and Git
worktree. Use the project’s existing lowercase feature slug. Add
`--strict-spec` to `--bind-mission FEATURE` to require a current SpecLine gate
before binding. Verify the gate again before continuing assembly.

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

## Native host integration

The native integration design gives each T3 thread one current Code Factory
mission. T3 supplies the authenticated thread, worktree and checkpoint. Code
For a feature with `specs/<feature>.yaml`, compile the table with
`factory studio --compile-decisions --decision-source specs/<feature>.yaml`.
The T3 mission includes the same decision proof path and digest shown in Studio.
The proof is active when its current table and golden bytes match the mission's
checkpoint. A stale proof exposes the affected inputs and the focused recheck command.

Factory runs the gates and owns the receipts. T3 displays the proof status,
the next action and an evidence link on the completed turn.

1. **Share one checkpoint identity.** Version the generation inputs across the
   native T3 worker and the wheel watcher. Include the thread, worktree, run,
   attempt, checkpoint pair, commit pair and rewind state. The watcher now
   uses the native worker's pre-rewind identity. Earlier watcher receipts stay
   available as history and can require one fresh proof. The watcher pauses
   on rewind. Test the identity inputs in both repositories.
2. **Bring the existing gates into the thread.** Offer project setup from the
   owning worktree. Keep one proof producer per thread. Open SpecLine,
   ForgeLine, HSF, Prestige, AppForge and Janitor evidence from their current
   receipts. Validate the SpecLine gate before assembly, and keep proof
   visible if optional mission details are unavailable.
3. **Verify both distribution paths.** Use a pinned T3 source build and an
   installed wheel for an authenticated Replay on Windows and Linux. Measure
   duplicate delivery, rewind, changed source and wrong-worktree rejection.
   Validate the released T3 artifact separately, including its advertised
   protocol and version. Remote runs execute in the worktree's own
   environment. PR comments and paid provider wake-ups are separate opt-ins.

The authenticated localhost Replay exercised native notice delivery and
matched the receipt digest. It used a source build of T3 with a synthetic
provider. Stock releases use the action import, MCP setup and watcher above.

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

### Reviewed project tests

Use `factory first-proof --native-manifest review.json --json` at the root of a trusted Git project to check one Ruby Minitest, Go test, PHPUnit method, Maven Surefire method, Cargo integration test, or SwiftPM XCTest method. TypeScript projects use the existing `--typescript-manifest` format. Stage the project files the test needs. The runner copies their current working-tree contents into temporary trial directories.

A Go project that tests the boundary for free shipping can use this manifest.

```json
{
  "schema": "factory.native-mutant.v1",
  "language": "go",
  "source_path": "shipping.go",
  "test_path": "shipping_test.go",
  "test_name": "TestFree",
  "original": "total >= 50",
  "replacement": "total > 50"
}
```

The selected test must pass before and after the mutant trial. A named assertion failure on the mutant earns `CAUGHT`. A passing mutant earns `MISSED`. Missing tools, build failures and insufficient evidence yield `INCOMPLETE`. Provision the framework executable on PATH and resolve Maven test dependencies before offline execution. For Rust, stage Cargo.toml, Cargo.lock, and a named integration test in tests/. Cargo uses a fresh build directory and offline locked resolution. For Swift, stage Package.swift and an XCTest file under Tests/ named after its test class. Use an installed SwiftPM toolchain in a trusted workspace. On Windows, SwiftPM also needs the Visual Studio C++ developer environment and the Swift Windows SDK with XCTest. Each receipt identifies the reviewed inputs. Studio shows the latest receipt, and the T3 checkpoint watcher accepts the same native manifest option.

For Kotlin/JVM, use `language: "kotlin"` and a named JUnit method in a Kotlin class file. Stage the Maven project, production file, and test file. Resolve the Kotlin Maven plugin and JUnit dependencies before execution. First Proof uses an isolated offline Maven cache and disables the Kotlin compiler daemon. Use [Device First Proof](APPFORGE_DEVICE_REALITY.md) for imported mobile interaction results.
