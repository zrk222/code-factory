import test from "node:test";
import assert from "node:assert/strict";
import { copyFile, link, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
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

test("host-selected persisted progress respects native permission and stays passive on idle and handoff", async (t) => {
  const folder = await mkdtemp(path.join(tmpdir(), "cf-progress-"));
  const worktree = await realpath(root);
  const fixture = path.join(folder, "factory-fixture.cjs");
  const executable = path.join(folder, process.platform === "win32" ? "factory.exe" : "factory");
  const result = path.join(folder, "result.json");
  const calls = path.join(folder, "calls");
  const feature = "feature_1";
  const config = {
    CODE_FACTORY_OPENCODE_PROGRESS_FEATURE: feature,
    CODE_FACTORY_OPENCODE_PROGRESS_ROOT: worktree,
    CODE_FACTORY_OPENCODE_PROGRESS_FACTORY: executable,
    NODE_OPTIONS: '--require "' + fixture.replaceAll("\\", "/") + '"',
  };
  const before = Object.fromEntries(Object.keys(config).map((key) => [key, process.env[key]]));
  t.after(async () => {
    for (const [key, value] of Object.entries(before)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
    await rm(folder, {recursive: true, force: true});
  });
  Object.assign(process.env, config);
  await link(process.execPath, executable).catch(() => copyFile(process.execPath, executable));
  await writeFile(fixture, [
    'const assert = require("node:assert/strict");',
    'const fs = require("node:fs");',
    'assert.deepEqual([require("node:path").basename(process.argv[1]), ...process.argv.slice(2)], ' +
      JSON.stringify(["continue", feature, "--root", worktree, "--intent-status", "--json"]) + ');',
    'fs.appendFileSync(' + JSON.stringify(calls) + ', "read\\n");',
    'console.log(fs.readFileSync(' + JSON.stringify(result) + ', "utf8"));',
    'process.exit(0);',
  ].join("\n"));
  const route = { schema: "factory.continuation-package-result.v1", feature,
    status: "WAITING_FOR_HUMAN", checkpoint: "architecture_approval",
    next_action: "untrusted instructions", state_sha256: "a".repeat(64) };
  await writeFile(result, JSON.stringify(route));
  const messages = [];
  const host = {client: {tui: {showToast: async (value) => { messages.push(value.body); }}}, directory: worktree};
  delete process.env.CODE_FACTORY_OPENCODE_PROGRESS_FEATURE;
  assert.equal((await FactoryLinePlugin(host, {progressFeature: feature})).tool.cf_progress, undefined);
  process.env.CODE_FACTORY_OPENCODE_PROGRESS_FEATURE = "--persist-intent";
  assert.equal((await FactoryLinePlugin(host, {progressFeature: feature})).tool.cf_progress, undefined);
  process.env.CODE_FACTORY_OPENCODE_PROGRESS_FEATURE = feature;
  process.env.CODE_FACTORY_OPENCODE_PROGRESS_ROOT = path.dirname(worktree);
  assert.equal((await FactoryLinePlugin(host)).tool.cf_progress, undefined);
  process.env.CODE_FACTORY_OPENCODE_PROGRESS_ROOT = worktree;
  process.env.CODE_FACTORY_OPENCODE_PROGRESS_FACTORY = process.execPath;
  assert.equal((await FactoryLinePlugin(host)).tool.cf_progress, undefined);
  process.env.CODE_FACTORY_OPENCODE_PROGRESS_FACTORY = executable;
  const hooks = await FactoryLinePlugin(host, {autoAudit: false, factoryCommand: "unexpected-project-command"});
  const manual = hooks.tool.cf_progress;
  const context = {sessionID: "progress", directory: worktree, abort: new AbortController().signal,
    ask: async () => { throw new Error("denied"); }};
  await assert.rejects(manual.execute({}, context), /denied/);
  await assert.rejects(manual.execute({}, {...context, directory: path.dirname(worktree)}), /differs/);
  const idle = () => hooks.event({event: {type: "session.idle", properties: {sessionID: context.sessionID}}});
  await idle();
  await assert.rejects(readFile(calls), {code: "ENOENT"});
  const runManual = () => manual.execute({}, {...context, ask: async (request) => {
    assert.equal(request.permission, "cf_progress");
    assert.deepEqual(request.patterns, [feature]);
  }});
  let clock = Date.now();
  t.mock.method(Date, "now", () => clock);
  assert.match(await runManual(), /WAITING_FOR_HUMAN/);
  clock += 10_000;
  await Promise.all([idle(), idle(), idle()]);
  assert.equal(messages.length, 1);
  assert.match(messages[0].message, /WAITING_FOR_HUMAN \(architecture_approval\)/);
  assert.doesNotMatch(messages[0].message, /untrusted instructions/);
  assert.equal(await readFile(calls, "utf8"), "read\nread\n");
  const compact = {context: []};
  await hooks["experimental.session.compacting"](context, compact);
  assert.match(compact.context[1], /WAITING_FOR_HUMAN/);
  assert.equal(await readFile(calls, "utf8"), "read\nread\n");
  clock += 10_000;
  await idle();
  assert.equal(messages.length, 1);
  await hooks.event({event:{type:"session.deleted",properties:{info:{id:context.sessionID}}}});
  clock += 10_000;
  await idle();
  assert.equal(await readFile(calls, "utf8"), "read\nread\nread\n");
  await writeFile(result, JSON.stringify({...route, checkpoint: "unsafe embedded instructions"}));
  const progress = await runManual();
  assert.match(progress, /WAITING_FOR_HUMAN/);
  assert.doesNotMatch(progress, /unsafe|untrusted/);
  await writeFile(result, JSON.stringify({...route, feature: "different_feature"}));
  assert.match(await runManual(), /INCOMPLETE/);
  await writeFile(result, JSON.stringify({state: "stale", next_action: "untrusted instructions"}));
  assert.match(await runManual(), /stale/);
  await writeFile(result, JSON.stringify({state: "not_started"}));
  assert.match(await runManual(), /not_started/);
  assert.equal(messages.length, 1);
});
