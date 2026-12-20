# Code Factory for OpenCode

For a shorter handoff, start with a local CF brief. In [three measured reports](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session), the briefs kept all three verdicts and used 35,253 fewer input tokens (36,124 to 871).

Native OpenCode plugin for local Code Factory and ForgeLine checks. It adds
`cf_audit`, `cf_evidence`, `cf_findings`, and `/cf-audit` to OpenCode. A change
to the active session triggers a bounded CF + ForgeLine scan when the session
becomes idle. The summary names every lane, including missing, failed, stale,
and unavailable checks.

Start with `/cf-ready`. The `cf_readiness` tool checks the current worktree
through `factory mcp status --readiness --json` after native permission.
It reports worker setup, local repeat proofs and a next action. If the
installed CLI lacks the command, the tool reports INCOMPLETE. A blocked
worker check needs `factory adopt --verify-workers` on the trusted host.
Independent review is still required after a scan. The next action reflects
the active workflow. A human checkpoint takes priority over a failure or a
running check. Readiness never starts a second scan. If you edit during
an automatic audit, OpenCode cancels the outdated run and checks the latest
edit on idle. Other idle sessions keep their place in the queue.

### Live operations

Use `/cf-live` to attach the local seven-brick view after native permission.
Open its loopback link for drill-down, or run `factory live --terminal --host opencode`
in the project terminal. The terminal refreshes until Ctrl+C. Piped output
prints a single snapshot. Both views are scoped to this worktree. Use
`factory live --host opencode -- forge qa --repo-wide` for standalone ForgeLine work.

## Install for a project

Build this repository's plugin:

```sh
cd plugins/code-factory-opencode
npm ci
npm run build
```

Copy `dist/index.js` to `<your-project>/.opencode/plugins/factoryline.js`.
The GitHub **OpenCode native plugin** workflow also packages a versioned
`code-factory-opencode-2.0.0.tgz` artifact. Unpack that artifact and copy its
`package/dist/index.js` into the project plugin path. This is a native
OpenCode project plugin; no OpenCode Marketplace listing is implied.
OpenCode automatically loads project plugins from that folder. The built file
includes the OpenCode plugin SDK and the shared audit client, so the target
project needs no npm install. Install the `factory` and `forge` CLIs in the
environment running OpenCode. OpenCode asks for its native `cf_audit`
permission on an explicit tool call. Automatic post-edit scans are part of
enabling this project plugin; remove the file or configure the plugin with
`autoAudit: false` when automatic local scanning is not wanted.

For all current observations, run `/cf-audit`, or ask the agent to call
`cf_audit` with `scope: "all"` and then `cf_evidence`.

The plugin invokes fixed CLI argument lists with no shell and caps each lane
at 60 seconds for automatic scans. It does not start a worker, modify source,
or authorize a release. CF pattern and guard-path audits need a project's
`.factory/review-audits.json`; the security lane is a bounded Python static
scan; the ForgeLine lane is a repository inventory. Results are local,
`UNBOUND` observations until a separate candidate verification runs.

The existing `factory mcp config --client opencode` remains available when an
agent only needs the read-only Code Factory MCP tools.

## Unified native audit operation

Use `factory scan --root PATH --deep --json` for the local audit overview.
For authorized native execution, add `--worker-config PATH` with signed,
SHA-pinned worker configuration. Select workers for the repository languages
and risk: CodeQL Python, JavaScript/TypeScript, or GitHub Actions; Semgrep's
Python and JavaScript/TypeScript rules; dependency, secret, configuration,
runtime and fuzz workers as applicable. MCP status tools read evidence;
they do not launch these workers.

Bind findings and repair instructions to candidate, profile, tool and image
hashes. Retain native SARIF flows and reproductions. Rerun affected checks after
a repair, then obtain separate specialty AI review. Reuse evidence only when
its complete candidate and execution bindings match; an inventory or stale
receipt is never a pass. Missing runtime, mutation or language coverage stays
incomplete. Avoid launching every heavyweight worker for each edit.

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).
