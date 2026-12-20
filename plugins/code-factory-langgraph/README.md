# Code Factory LangGraph Proof Plugin

For a shorter handoff, start with a local CF brief. In [three measured reports](https://github.com/zrk222/code-factory/blob/main/docs/SAVINGS_TRACKER.md#tracked-session), the briefs kept all three verdicts and used 35,253 fewer input tokens (36,124 to 871).

This cross-tool plugin gives Codex, Claude Code, and Deep Agents guidance for
using Code Factory as a local proof layer around a LangGraph test harness.

It ships two deliberately bounded surfaces:

- `langgraph-proof`, a skill for recording and comparing team-owned reference
  and resumed runs without overclaiming what the evidence proves.
- `code-factory-langgraph`, a local stdio MCP configuration exposing existing
  Code Factory facts, including read-only `factory.langgraph_assurance`.

The plugin does not install Python packages, invoke LangGraph, mutate a
checkpoint, replay an effect, repair code, or authorize a release. Install
`factoryline-code-factory>=0.54.2` in the environment that runs the local MCP
server before enabling it.

See [the installation and workflow guide](../../docs/LANGCHAIN_MARKETPLACE.md).

### RED-TEAM · 25-tool MCP security suite

Use the optional [RED-TEAM bridge](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge) in the separate CLI to retrieve a brief and compare redacted reports in Graph Ops. Keep the service key out of prompts.

**Free basic audit and two free deep reports per agent key.** This powerful suite stays private to limit misuse. Authorized reviews only. [See access options](https://github.com/zrk222/code-factory/blob/main/docs/EXTERNAL_RUNTIME_EVIDENCE.md#red-team-bridge).
