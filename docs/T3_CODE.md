# Run Code Factory in T3 Code

Check a change beside the thread that produced it. For parallel feature work, keep each app’s audit and Assembly progress tied to its own context.

[10 reasons for beginners](https://github.com/zrk222/code-factory#10-reasons-for-beginners) · [10 reasons for senior engineers](https://github.com/zrk222/code-factory#10-reasons-for-senior-engineers)

Keep the thread focused by sharing the verdict first. In a three-report CLI sample, CF briefs used [35,253 fewer input tokens](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session) (36,124 to 871) and kept every verdict.

[Compare the same two reports in Codex, Claude Code and Antigravity](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#three-editor-checkpoint). The briefs used 3,116 tokens versus 5,247 for the full reports in a local adapter test.

Install Code Factory and its bricks on the T3 Code environment that owns the
project. Run `factory doctor --strict` there to check the active installation.

1. Open the project in T3 Code v0.1.17, v0.1.16 or v0.1.14. Import this repository’s actions from
   `t3.json` in **Settings → Projects → Actions**. The installed wheel ships
   that action file beside the watcher under `share/code-factory/t3`.
2. Choose one of the worktree actions and press its Run button. **First Proof on
   this branch** runs tests of Python functions changed since `origin/main`, including uncommitted edits. **Scan staged
   changes** checks captured Git index blobs offline. **Janitor guard** reports
   credential leads and signed hygiene evidence for that same index. Before the
   first Janitor run, use `factory ops janitor keygen` on your T3 host. The guard discovers the default key.
3. Run **Open Code Factory activity** in the same thread. Open its running
   server in the thread Browser pane. Use the exact loopback URL printed by the
   terminal if port discovery has yet to list it.
4. Give `factory.next_action` the agreed `feature` ID. In that thread’s
   worktree, use Live to run `preview_argv`, then the authorized
   `continue_argv` unchanged. Keep `--handoff-id` so another thread’s checkout
   cannot accept the preview. **Open evidence** shows receipts and gate state.

## Follow a thread in T3 Inbox

Use the [T3 Workflows feature](https://github.com/pingdotgg/t3code/blob/v0.1.17/docs/user/workflows.md) to keep proof results beside the conversation that produced them. A test that misses a deliberate break creates a question in **Needs you**. A test that catches it creates a run in **All runs** without interrupting you. Select the linked thread to check the latest result before changing a test.

Code Factory 0.56.1 bundles the checkpoint reader and Inbox workflow. The original 0.56.0 wheel predates the Inbox workflow. Use [the current reader](../scripts/t3_checkpoint_projection.mjs) and [the matching workflow](../scripts/cf-proof.ts) from the same trusted checkout for this setup.

1. On the local T3 server enable **Settings → Labs → Workflows**. Put `cf-proof.ts` in the server’s workflows folder (normally `~/.t3/workflows/`). Confirm **cf-proof** appears in Definitions. The workflow is optional. Keep both files outside untrusted worktrees.
2. Set the following variables in your private terminal environment. Keep session files and credentials out of the project. Use the T3 CLI and Node on that same host.

   | Variable | Value |
   | --- | --- |
   | `CF_T3_URL` | Local origin, for example `http://127.0.0.1:3773` |
   | `CF_T3_ENVIRONMENT_ID` | The server ID from `userdata/environment-id` inside T3’s base directory |
   | `CF_T3_SESSION_FILE` | Absolute path to private browser storage state with that origin and a single matching T3 session cookie |
   | `CF_T3_HOME` | Absolute T3 base directory containing that same `userdata` folder |

   If your PATH only has a Windows command shim, set `CF_T3_CLI` to the absolute path of the trusted native `t3.exe`.

3. From a trusted Code Factory checkout, generate the actions file below. Import it in **Settings → Projects → Actions**. Regenerate it if you move the reader. Omit `--inbox` for the four local actions alone.

   ```sh
   node scripts/t3_checkpoint_projection.mjs --project-actions --inbox > cf-actions.json
   ```

4. Open the root of a linked Git worktree in a T3 thread terminal. T3 supplies `T3CODE_THREAD_ID`. Use **CF · Current mission** to orient yourself. **CF · Run First Proof** executes project tests, so use it only on code you trust. **CF · Send recorded result to Inbox** shares an existing result without rerunning tests. **CF · Follow results in Inbox** follows the thread for up to one hour. Stop the terminal to end it earlier.

Only a recorded `MISSED` or `CAUGHT` can start a workflow. It receives the thread ID, checkpoint generation, receipt hash and outcome. Retries reuse the same T3 key. Acknowledging a miss records your choice. It cannot run a repair, approve a release or turn a miss into a pass. After editing, run First Proof on the new checkpoint. Old questions remain attached to the original evidence.

Check **Workflows → All runs** or use `t3 workflow list --tag code-factory` on the same server. If delivery is uncertain, check that the server, CLI and installed workflow match, then resend the same receipt. No chat message or model turn is needed. The watcher checks Git and T3 on each poll and skips repeated proof reads for up to 15 seconds while the completed checkpoint and snapshot sequence stay unchanged. A gap, rewind or changed identity invalidates that shortcut.

### From the next change to the next decision

Choose **Daily check · staged** for an offline check of the index or
**Daily check · branch** for a clean branch against a trusted local
`origin/main`. Neither action runs your tests, calls a model, or sends an
agent message. For mutation evidence, run First Proof in a trusted worktree.

**Open current mission** shows the verdict, elapsed time, receipt fingerprint
and a suggested repair. The machine-readable `workspace_activity.daily_check`
includes the five review dimensions. A paused Assembly asks for a human
decision. A verified repair stays subject to review. Treat the result as
advisory even when the Git snapshot matches. It cannot replace First Proof.

The mission reader compares the thread, workspace, checkpoint commit and
current Git inputs. If those inputs have moved, rerun the check. No previous
verdict is carried over. The token meter shows workspace totals alongside a
separate T3 thread row when a host reports usage in that thread. Sessions
shared across threads or first seen without an ID stay in workspace totals.
Cost appears only when each counted session reports it.
Savings appear only for paired runs with equivalent outcomes.

### Different apps in the same checkout

Live uses a separate local viewer for each T3 thread when the host supplies
`T3CODE_THREAD_ID`. The title shows a short hash. Reimport the updated project
actions to wrap the commands. At launch, Live groups a single changed app
under `apps/<name>/` or a top-level folder with a recognized project manifest.
Mixed, empty, ambiguous or large changes (over 256 paths) stay at workspace scope. To keep the same
view after staging or switching apps, use an explicit public label.

```sh
factory live --root . --app storefront --attach
factory live --root . --app billing --attach
factory live --root . --app storefront -- factory scan --root apps/storefront
factory live --root . --app billing -- factory first-proof --mine --root apps/billing
```

Open each printed loopback URL in its own tab. For multiple commands in one
terminal, set `FACTORY_LIVE_APP` there instead of passing `--app`. This groups
telemetry only. Keep using the command's own root to select the code to check.
The active brick shows a sampled basename for supported file operations. Very
short operations may finish between refreshes. Usage is per thread, not per app.
These views share local user permissions and do not isolate credentials.

Without the full MCP profile, preview in the T3 or Claude Code terminal with
`factory continue FEATURE --root . --summary-json --dry-run`. Run only the
returned `continue_argv` when authorized. Stop if it is missing. Read `status`
and `next_action`. At `waiting_for_human`, surface the decision and pause. Use
the returned `resume_argv` after approval. A changed spec needs a new preview.

## See AppForge mobile designs in T3

Run **Open AppForge designs**. It starts or reuses the read-only Live viewer
and prints its `/appforge` URL; open it in the thread Browser pane. The page
shows the latest hash-verified AppForge design contract as a storyboard of
phone frames. Switch each frame between ready, loading, empty, error, success
and offline states. Verified store screenshots replace the mock-up for the
screen whose route or journey matches.

Each screen is checked against the Prestige pattern catalogue: the Five Laws,
mobile rules and AppForge's banned patterns. **Pass** means the contract
satisfies the rule, **Declared** means the contract requires it but nothing
here measures it, **Guarded** means the contract prohibits the pattern, and
**Review** needs a person. The page cannot render the app, prove device
behaviour, certify accessibility or approve App Review.

Compile a design first with
`factory appforge design --brief brief.json --out-dir .factory/appforge/design`.

## Work across T3 windows

[T3 v0.1.16](https://github.com/pingdotgg/t3code/releases/tag/v0.1.16)
adds thread groups and separate thread windows. Open a mission per linked
worktree and thread. Group membership never shares credentials or evidence.
A read-only mission checks the projection before and after reading the local
receipt. Code execution retains the additional preflight. The watcher uses
the already validated opening snapshot on its first tick. A conversation-only
checkpoint cannot establish a code change. The adapter targets protocol 2
on the three pinned versions. Loopback contract tests use local fixtures.

## Use Live evidence with the current T3 thread

[See the Live pane](PREVIEW.md#code-factory-live) to locate the handoff and proof trail.

Open the current mission from the linked worktree, then run a wrapped
daily check. The Live **Agent handoff** brief includes an opaque checkpoint
digest when both the current Git scope and the latest observed T3 generation
match. The digest changes with the app, thread, worktree or generation.
Reopening a rewound mission withdraws the previous verdict. A missing
checkpoint requires a fresh mission read and recheck. No subscription turn
is started. This tracks locally observed checkpoints only.

[Query Live evidence](MCP_WEBMCP.md#inspect-evidence-in-live) in a supported
top-level browser or copy the same brief from an embedded pane. A brief is
advisory and cannot approve a change.

## Open the current mission in T3

### Repair one missed assertion

For a trusted Python project, configure the host variables below and set
`CF_T3_REPAIR_HOME` to the absolute T3 home for that environment. Import the
updated project actions. First record a checkpoint proof with the watcher
below. When it reports **MISSED**, choose **Repair missed assertion · send to
T3 and recheck**. This explicitly starts one agent turn, which may consume
your subscription or API budget, and runs project tests with your environment.

CF sends the test ID and receipt digest to the current thread. The agent is
asked to change only that test. CF checks the returned diff before running
the named test in a temporary snapshot. It compares the same function and
mutation and stores the scoped result separately from a full checkpoint proof.
Review the diff before merging. A different file, rewind, ambiguous delivery,
or no successor within two minutes stops the action. Inspect the thread before
retrying. The ordinary mission reader sends no message.

### Configure the host

Set these host environment variables once for the installed wheel and Node.
Keep the private session file outside the project.

- CF_T3_ENVIRONMENT_ID holds your T3 environment ID.
- CF_T3_URL holds its loopback origin, for example http://127.0.0.1:3773.
- CF_T3_SESSION_FILE holds the absolute path to local session storage.

Run **Open current mission** in the linked worktree. T3 supplies T3CODE_THREAD_ID.
The action reads the checkpoint, proof status and next step. The workspace lines
show recent command activity across threads, resolved retries, a local worker
budget and token savings only for measured pairs. Activity cannot prove a checkpoint.
Use factory first-proof --current-mission --json for structured readback.
No test, agent turn or notification is launched by this read.

The optional watcher polls at 1.5 seconds after changes. Identical checkpoint
and proof summaries slow polling to 3 and then 6 seconds. Each poll revalidates
the checkpoint. A running proof may finish after the requested watch duration.

Each validation reads the linked worktree and both Git commit objects in a
single Git invocation. The watcher repeats this check after the proof and
before any opted-in feedback. A changed checkpoint invalidates that result.

## Shared MCP tools

Preview the entry with `factory mcp config --client t3 --root . --json`.
Install it from the intended worktree:

```sh
factory mcp install --client t3 --root . --confirmation "INSTALL T3 MCP"
```

The installer writes a native stdio transport and pins the installed Factory
executable when available. It upgrades a matching older Code Factory entry.
A disabled or customized entry requires manual review. Restart the agent
session and check its tools. A saved entry alone does not establish a connection. For isolated or concurrent worktrees, use
`--t3-project-id <id>` and point each entry to the exact project worktree.
Set `--t3-home <path>` when running a custom T3 environment. T3 v0.1.14
injects configured servers into Codex, Claude Code, Grok Build, OpenCode and
supported ACP agents. Muse Code and Pi need their own configuration.
[Provider support](https://github.com/pingdotgg/t3code/blob/v0.1.14/docs/user/tools.md)

SpecLine and Prestige skills ship under `share/code-factory/skills` and live in
`skills` in the source checkout. Copy
the skill folders to your provider's configured skill directory if needed,
then restart the session to find them through T3's skill picker.

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).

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

Start the checkpoint watcher on the same machine as T3 Code v0.1.17, v0.1.16 or v0.1.14 and the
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
Use the same `T3CODE_THREAD_ID`, `FACTORY_LIVE_APP` and Git root in T3, Live and
the local MCP client. Start one `factoryd --panel` for that scope. Read with
`factoryd --status` or `factory.audit_status` without starting another watcher.
Repeated saves recheck file bytes before reusing a result. Changing the app,
thread or staged revision invalidates reuse. Status cannot authorize Assembly.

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
`--python PATH` uses the project's interpreter for Python proofs when
the Factory installation's interpreter does not have pytest.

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
### Review decisions and mobile delivery from a mission

Use **Check AppForge delivery** in the project actions for the next AppForge
command. The current mission also returns a `delivery_proof` with receipt
identity and the current provider binding state. Missing exports show as
awaiting evidence or blocked. A rewind to a different candidate shows drift.
See the [mobile CI return path](APPFORGE_EVIDENCE_KIT.md#returning-evidence-from-mobile-ci).

Add `--summary` to the live checkpoint watcher's `--mission` command to show
First Proof, decision replay and release evidence in the T3 terminal. The
summary includes the receipt path for verified delivery and the next command.
For integrations consuming the structured mission response, use `--mission`
on its own.

The same checkpoint mission shows the HSF decision proof and the
`oracle_replay` state when the decision uses pinned facts. Compile changed
tables with the existing **Decisions in force** gate. The mission verifies
the manifest against the checkpoint before showing a verified result.
See [HSF oracle replay](#replay-an-hsf-decision-with-pinned-external-facts).

## Replay an HSF decision with pinned external facts

Use your existing model, classifier, or API to produce a small JSON object of
non-sensitive facts. HSF uses those values as inputs to a verified decision
table. You can reproduce the decision later with the same inputs, even after
the external provider changes its response.

For a table at `specs/entitlement.yaml` with `workflow_spec: entitlement`,
put the following files under `oracle-evidence/entitlement/` in the same
project.

| File | Contents |
| --- | --- |
| `facts.json` | A flat JSON object of strings, integers and booleans, up to 16 KiB. |
| `decision.py` | The template output from compiling the same table and goldens with `hsf compile --engine template --signing-key <key>`. |
| `decision.py.sig` | The companion Ed25519 signature from that compile. |
| `issuer.ed25519` | The operator-approved raw 32-byte public key corresponding to the signing key. |

Keep the private key with the signer. Review the public key fingerprint through
your normal trust process. Review the fact values and expected decision before
pinning them. Configure signed code and its evidence paths to preserve exact
bytes across Git checkouts, including line endings.

Add a sibling `specs/entitlement.yaml.oracle.json` manifest. Every digest
below is a lowercase SHA-256.

| Field | Value |
| --- | --- |
| `schema` | `factory.hsf-oracle-pins.v1` |
| `source_sha256` | Hash of the table YAML bytes. |
| `facts`, `artifact`, `signature`, `public_key` | Hashes of the four files above. |
| `expected_output_sha256` | Hash of the reviewed decision object encoded as UTF-8 JSON with sorted keys and no whitespace. The object has `reason` and `status` keys. |

Run the existing gate:

```sh
factory studio --compile-decisions --decision-source specs/entitlement.yaml
```

It compiles with the pinned goldens, runs the mutation challenge and checks
that the signed artifact exactly matches the compiled bytes. Two native
structured-only replays must match the reviewed output. Missing files, altered
bytes, an invalid signature or a different result block the gate. The changed
decision gate in CI also selects tables when their oracle evidence changes.
Deleting an existing oracle pin blocks the changed decision gate.

Studio shows the replay status in **Decisions in force**. A T3 mission at the
matching checkpoint shows the same receipt and verifies that the pin manifest
belongs to its commit. Both surfaces show the digest for a verified replay.
When the check fails, they guide the user to review the pinned evidence and run
the table gate again. Repair and promotion remain human-approved.

The receipt verifies the compiled artifact signature and reproduces the
reviewed output from pinned facts. The origin and factual accuracy of the
external values depend on the review of the evidence bundle.

### Review a proposed decision change

Keep the active decision table and its proof in place. Put your proposed
table, goldens and any signed oracle inputs under
`.factory/decision-proposals/<name>/`, using the same relative paths as the
active table. Create a `factory.hsf-decision-proposal.v1` manifest with:

- `active_receipt`, a relative `path` and `sha256` for the current table proof.
- `candidate`, the proposal `root` and exact `source_sha256`,
  `goldens_sha256`, and `oracle_sha256` pins. Use `null` when there is no oracle.
- `expected_changes`, the expected behavior changes keyed by golden case ID.
  Each entry carries `from_sha256` and `to_sha256` of the canonical output.
  Use `@oracle` for a changed signed replay outcome. Use `{}` for parity.
- An optional `repair_scope` reference to the existing sealed repair scope.

```sh
factory studio --shadow-decision .factory/decision-proposals/entitlement/proposal.json
```

The command verifies the current proof, compiles and challenges both versions in
temporary workspaces, and writes the comparison receipt. Studio and the T3
mission show the recorded review while its inputs remain current. A change
needs an owner decision through the existing repair or review workflow.
