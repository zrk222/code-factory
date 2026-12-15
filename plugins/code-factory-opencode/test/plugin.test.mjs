import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import FactoryLinePlugin from "../dist/index.js";

const root = path.resolve("../..");
const client = { tui: { showToast: async () => ({}) } };

test("native OpenCode hooks expose an audit command and explicit evidence tools", async () => {
  const hooks = await FactoryLinePlugin({ client, directory: root, worktree: root }, { autoAudit: false, notifications: false, factoryCommand: path.join(root, "missing-factory"), forgeCommand: path.join(root, "missing-forge") });
  const config = {};
  await hooks.config(config);
  assert.match(config.command["cf-audit"].template, /CF and ForgeLine/);
  assert.match(config.command["cf-ready"].template, /cf_readiness/);
  const system = { system: [] };
  await hooks["experimental.chat.system.transform"]({}, system);
  assert.match(system.system[0], /NOT_RUN/);
  const context = { sessionID: "session-1", directory: root, worktree: root, abort: new AbortController().signal, ask: async () => {}, metadata: () => {} };
  assert.match(config.command["cf-live"].template, /cf_live/);
  assert.match(await hooks.tool.cf_live.execute({}, context), /INCOMPLETE/);
  await assert.rejects(hooks.tool.cf_live.execute({}, {...context, ask: async () => { throw new Error("denied"); }}), /denied/);
  const readiness = hooks.tool.cf_readiness;
  assert.equal(JSON.parse(await readiness.execute({}, context)).status, "INCOMPLETE");
  await assert.rejects(readiness.execute({}, { ...context, worktree: path.dirname(root) }), /differs/);
  await assert.rejects(readiness.execute({}, { ...context, ask: async () => { throw new Error("denied"); } }), /denied/);
  assert.match(await hooks.tool.cf_evidence.execute({}, context), /ForgeLine repository inventory: NOT_RUN/);
  const audit = await hooks.tool.cf_audit.execute({ scope: "all" }, context);
  assert.match(audit, /CF security patterns: UNAVAILABLE/);
  assert.match(audit, /ForgeLine repository inventory: UNAVAILABLE/);
  await hooks["tool.execute.before"]({ tool: "edit", sessionID: "session-1", callID: "change" }, { args: {} });
  assert.match(await hooks.tool.cf_evidence.execute({}, context), /CF security patterns: STALE/);
  const compact = { context: [] };
  await hooks["experimental.session.compacting"]({ sessionID: "session-1" }, compact);
  assert.match(compact.context[0], /STALE/);
});

test("idle requests drain after a manual audit, without repeating the same revision", async () => {
  const options = { factoryCommand: path.join(root, "missing-factory"), forgeCommand: path.join(root, "missing-forge") };
  let release, began, notified;
  const busy = new Promise(resolve => { began = resolve; });
  const wait = new Promise(resolve => { release = resolve; });
  const toast = new Promise(resolve => { notified = resolve; });
  let messages = 0;
  const local = { tui: { showToast: async () => { messages++; notified(); } } };
  const hooks = await FactoryLinePlugin({ client: local, directory: root, worktree: root }, options);
  const context = { sessionID: "a", directory: root, abort: new AbortController().signal,
    ask: async () => { began(); await wait; }, metadata: () => {} };
  const idle = sessionID => hooks.event({ event: {type: "session.idle", properties: {sessionID}} });
  for (const sessionID of ["a","b","gone"]) {
    await hooks.event({event:{type:"session.diff",properties:{sessionID,diff:[{file:"x.ts"}]}}});
  }
  const audit = hooks.tool.cf_audit.execute({scope:"all"}, context);
  await busy;
  for (const id of ["a","b","b","gone"]) await idle(id);
  await hooks.event({event:{type:"session.deleted",properties:{info:{id:"gone"}}}});
  release();
  await audit;
  await toast;
  assert.equal(messages, 1);
  const evidence = sessionID => hooks.tool.cf_evidence.execute({}, {...context, sessionID});
  assert.match(await evidence("b"), /ForgeLine repository inventory: UNAVAILABLE/);
  assert.match(await evidence("gone"), /NOT_RUN/);
  await hooks.event({event:{type:"file.edited",properties:{file:".factory/review-audits.json"}}});
  assert.match(await evidence("b"), /STALE/);
});

test("a superseded background run leaves later lanes unstarted", async () => {
  const hooks = await FactoryLinePlugin({ client, directory: root, worktree: root },
    {factoryCommand: process.execPath, forgeCommand: process.execPath, notifications:false});
  const sessionID = "edit-in-flight";
  await hooks.event({event:{type:"session.diff",properties:{sessionID,diff:[{file:"x.ts"}]}}});
  await hooks.event({event:{type:"session.idle",properties:{sessionID}}});
  await hooks["tool.execute.before"]({tool:"write",sessionID}, {args:{}});
  let state;
  for (let n = 0; n < 150; n++) {
    state = await hooks.tool.cf_evidence.execute({}, {sessionID});
    if (state.includes("STALE")) break;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.match(state, /CF change review: STALE/);
  assert.match(state, /CF architecture health: NOT_RUN/);
});
