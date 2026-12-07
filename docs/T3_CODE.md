# Run Code Factory in T3 Code

Install Code Factory and its bricks on the T3 Code environment that owns the
project. Run `factory doctor --strict` there to check the active installation.

1. Open the project in T3 Code v0.1.14. Import this repository’s actions from
   `t3.json` in **Settings → Projects → Actions**.
2. Run **See your first proof** from a thread. The terminal shows a test and
   whether it caught a planted mutation.
3. Run **Open Code Factory activity** in the same thread. Open its running
   server in the thread Browser pane. Use the exact loopback URL printed by the
   terminal if port discovery has yet to list it.
4. Run `factory assemble FEATURE` or `factory continue FEATURE` in that
   worktree. Each brick shows its observed stage. **Open evidence** opens Graph
   Ops for receipts and gate state.

For a Codex or Claude Code thread, use
`factory mcp config --client generic --root <absolute-worktree> --json` to
configure the project-scoped server in T3 Settings → Tools. Start a fresh
agent session. Use the intended worktree root when configuring each server.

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
