# Code Factory Session Recorder for Claude Code

This plugin records bounded, hash-chained `PreToolUse` and `Stop` envelopes for
Claude Code sessions. It stores only a session-key hash, tool name, tool-input
hash, time, and previous-event hash under `.factory/session-recorder/claude-hooks/`.

It never stores prompts, tool arguments, tool output, credentials, or environment
values. The hook trace is observational and is **not a sandbox or a governed run
receipt**. To feed an admitted session into Agent License and Combine, use:

```text
factory wrap --root . --admission .factory/admissions/<id>.admission.json \
  --validators .factory/session-validators.json --run-id <unique-id> -- \
  claude -p "your task"
```

`factory wrap` verifies admission before launch, observes the exact workspace
delta, runs the declared independent validators, and emits immutable receipts.

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).
