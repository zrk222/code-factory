# Code Factory Session Recorder for Claude Code

For a shorter handoff, start with a local CF brief. In [three measured reports](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session), the briefs kept all three verdicts and used 35,253 fewer input tokens (36,124 to 871).

This plugin records bounded, hash-chained `PreToolUse` and `Stop` envelopes for
Claude Code sessions. It stores only a session-key hash, tool name, tool-input
hash, time, and previous-event hash under `.factory/session-recorder/claude-hooks/`.

It never stores prompts, tool arguments, tool output, credentials, or environment
values. The hook trace is observational and is **not a sandbox or a governed run
receipt**. To feed an admitted session into Agent License and Combine, start
with `factory wrap --help`. Supplying the run arguments without `--execute`
and the approved SHA-256 returns `INCOMPLETE` before launching a process.
Review the agent argv, validator manifest, and validator executables in the
trusted host before recording the digest of the manifest you approved.

```bash
run_id=reviewed-task-01
approved_sha256=$(shasum -a 256 .factory/session-validators.json | awk '{print $1}')
factory wrap --root . --admission ".factory/admissions/$run_id.admission.json" \
  --validators .factory/session-validators.json --run-id "$run_id" \
  --execute --validators-sha256 "$approved_sha256" -- \
  claude -p "your task"
```

`factory wrap` verifies admission and the approved manifest before launch,
observes the workspace delta, runs the declared independent validators, and
checks the resulting receipt bindings. The host or selected harness enforces
filesystem, process, network, and credential isolation.

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).
