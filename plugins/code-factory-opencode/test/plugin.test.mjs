import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFile, link, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import FactoryLinePlugin from "../dist/index.js";

const root = path.resolve("../..");
const client = { tui: { showToast: async () => ({}) } };

async function installGuardFixture(t, slowAudit = false) {
  const folder = await mkdtemp(path.join(tmpdir(), "cf-opencode-guard-"));
  const executable = path.join(folder, process.platform === "win32" ? "factory.exe" : "factory");
  const preload = path.join(folder, "guard.cjs");
  await link(process.execPath, executable).catch(() => copyFile(process.execPath, executable));
  await writeFile(preload, `
    if (${slowAudit} && require("node:path").basename(process.argv[1] ?? "") === "change")
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10000);
    if (require("node:path").basename(process.execPath).startsWith("factory") &&
        require("node:path").basename(process.argv[1] ?? "") === "agent") {
      const assert = require("node:assert/strict");
      assert.deepEqual(process.argv.slice(2), ["host-hook", "--event", "pre-tool", "--host", "opencode"]);
      const event = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
      assert.equal(event.cwd, process.cwd());
      assert.equal(process.env.FACTORY_LIVE_APP, "opencode");
      assert.ok(event.session_id && event.tool_name);
      if (event.session_id === "p0" && event.tool_input.command !== "factory check --staged") {
        assert.equal(event.tool_input.content, "private tool data");
        const reason = event.tool_input.content + " factory agent repair 1234567890abcdef12345678 private/path";
        console.log(JSON.stringify({decision:"deny", reason}));
      } else console.log("{}");
      process.exit(0);
    }
  `);
  const previousPath = process.env.PATH, previousOptions = process.env.NODE_OPTIONS;
  process.env.PATH = folder + path.delimiter + previousPath;
  process.env.NODE_OPTIONS = '--require "' + preload.replaceAll("\\", "/") + '"';
  t.after(async () => {
    process.env.PATH = previousPath;
    if (previousOptions === undefined) delete process.env.NODE_OPTIONS;
    else process.env.NODE_OPTIONS = previousOptions;
    await rm(folder, { recursive: true, force: true });
  });
}

test("before-tool denies unrelated work privately and allows the recovery command", async (t) => {
  await installGuardFixture(t);
  const hooks = await FactoryLinePlugin({client, directory: root, worktree: root});
  const before = hooks["tool.execute.before"];
  let executed = false;
  await assert.rejects(async () => {
    await before({ tool:"write", sessionID:"p0" }, { args:{ content:"private tool data" } });
    executed = true;
  }, error => /blocked this tool/.test(error.message) &&
    error.message.includes("factory agent repair 1234567890abcdef12345678 <files>") &&
    !error.message.includes("private tool data") && !error.message.includes("private/path"));
  assert.equal(executed, false);
  await before({ tool:"bash", sessionID:"p0" }, { args:{ command:"factory check --staged" } });
});

test("idle records only observed native assistant counters, replacing repeated message updates", async (t) => {
  const folder = await mkdtemp(path.join(tmpdir(), "cf-opencode-usage-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const hooks = await FactoryLinePlugin({ client, directory: folder, worktree: folder },
    { autoAudit: false, notifications: false });
  const event = (type, properties) => hooks.event({ event: { type, properties } });
  const update = (sessionID, id, input, output, role = "assistant") => event("message.updated", {
    info: { sessionID, id, role, tokens: { input, output, reasoning: 100, cache: { read: 100, write: 100 } },
      modelID: "private-model", text: "private-message" },
  });
  const snapshot = path.join(folder, ".factory", "opencode-usage.json");
  await update("private-session", "m1", 200, 10);
  await update("private-session", "m1", 200, 20);
  await update("private-session", "m2", 100, 5);
  await update("private-session", "m2", 100, 5);
  await update("private-session", "bad", -1, 8);
  await update("private-session", "bad2", Number.MAX_SAFE_INTEGER + 1, 8);
  await update("private-session", "user", 1000, 1000, "user");
  await update("other", "m1", 1, 2);
  await assert.rejects(readFile(snapshot), { code: "ENOENT" });
  await event("session.idle", { sessionID: "private-session" });
  const first = await readFile(snapshot, "utf8");
  const { updated_at, ...counts } = JSON.parse(first);
  assert.equal(new Date(updated_at).toISOString(), updated_at);
  assert.deepEqual(counts, { schema: "factory.live.opencode-usage.v1", input_tokens: 300, output_tokens: 25, messages: 2 });
  assert.doesNotMatch(first, /private-/);
  await event("session.idle", { sessionID: "private-session" });
  assert.equal(await readFile(snapshot, "utf8"), first);
  await event("session.idle", { sessionID: "other" });
  assert.deepEqual(JSON.parse(await readFile(snapshot, "utf8")).input_tokens, 1);
  await event("session.deleted", { info: { id: "private-session" } });
  await event("session.idle", { sessionID: "private-session" });
  assert.deepEqual(JSON.parse(await readFile(snapshot, "utf8")).input_tokens, 1);
});

test("usage observer refuses a linked Factory directory and stays operational", async (t) => {
  const folder = await mkdtemp(path.join(tmpdir(), "cf-opencode-usage-link-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const external = path.join(folder, "external");
  const worktree = path.join(folder, "workspace");
  await mkdir(external);
  await mkdir(worktree);
  await symlink(external, path.join(worktree, ".factory"), process.platform === "win32" ? "junction" : "dir");
  const hooks = await FactoryLinePlugin({ client, directory: worktree, worktree },
    { autoAudit: false, notifications: false });
  await hooks.event({ event: { type: "message.updated", properties: { info: {
    sessionID: "a", id: "m1", role: "assistant", tokens: { input: 3, output: 4 } } } } });
  await hooks.event({ event: { type: "session.idle", properties: { sessionID: "a" } } });
  await assert.rejects(readFile(path.join(external, "opencode-usage.json")), { code: "ENOENT" });
});

test("native OpenCode hooks expose an audit command and explicit evidence tools", async (t) => {
  await installGuardFixture(t);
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
  for (const file of [".factory/opencode-usage.json", path.join(root, ".factory", "opencode-usage.json"),
    ".factory\\opencode-usage.json"]) {
    await hooks.event({ event: { type: "file.watcher.updated", properties: { file } } });
    assert.doesNotMatch(await evidence("b"), /STALE/);
  }
  await hooks.event({event:{type:"file.edited",properties:{file:".factory/review-audits.json"}}});
  assert.match(await evidence("b"), /STALE/);
});

test("a superseded background run leaves later lanes unstarted", async (t) => {
  await installGuardFixture(t, true);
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

test("authorized readiness is reused in the evidence handoff without another command", async (t) => {
  await installGuardFixture(t);
  const folder = await mkdtemp(path.join(tmpdir(), "cf-opencode-readiness-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const worktree = await realpath(folder);
  const data = {
    schema: "factory.project-readiness.v1", attempted: 3, caught: 2, active_days: 1,
    time_to_second_seconds: 4, repeat_proof: true, coverage_verified: false,
    release_approval: false, independent_review_required: true,
    focus_brick: "factory", situation: "GAPS", next_action: "INSPECT_LAST_CHECK",
    worker_state: "MISSING", worker_scope: null, worker_stage: null, operator_check: false,
  };
  const receipt_sha256 = createHash("sha256").update(JSON.stringify(data, Object.keys(data).sort())).digest("hex");
  const calls = path.join(folder, "calls");
  await writeFile(path.join(folder, "mcp"), [
    "const fs = require('node:fs');",
    "fs.appendFileSync(" + JSON.stringify(calls) + ", 'read\\n');",
    "setTimeout(() => console.log(" + JSON.stringify(JSON.stringify({ ...data, receipt_sha256 })) + "), 100);",
  ].join("\n"));
  const hooks = await FactoryLinePlugin({ client, directory: worktree, worktree },
    { autoAudit: false, notifications: false, factoryCommand: process.execPath });
  const context = { sessionID: "ready", directory: worktree, worktree,
    abort: new AbortController().signal, ask: async () => {}, metadata: () => {} };
  assert.doesNotMatch(await hooks.tool.cf_evidence.execute({}, context), /INSPECT_LAST_CHECK/);
  const outcomes = await Promise.all([hooks.tool.cf_readiness.execute({}, context), hooks.tool.cf_readiness.execute({}, context)]);
  assert.deepEqual(outcomes.map(value => JSON.parse(value).caught), [2, 2]);
  assert.equal(await readFile(calls, "utf8"), "read\n");
  const text = await hooks.tool.cf_evidence.execute({}, context);
  assert.match(text, /recent local proof history: 2\/3 caught/i);
  assert.match(text, /INSPECT_LAST_CHECK/);
  assert(text.includes(receipt_sha256));
  assert.match(text, /current changes.*release approval/i);
  const compact = { context: [] };
  await hooks["experimental.session.compacting"](context, compact);
  assert.match(compact.context[0], /INSPECT_LAST_CHECK/);
  assert.equal(await readFile(calls, "utf8"), "read\n");
  assert.doesNotMatch(await hooks.tool.cf_evidence.execute({}, { ...context, sessionID: "other" }), /INSPECT_LAST_CHECK/);
  await hooks["tool.execute.before"]({ tool: "edit", sessionID: context.sessionID }, {});
  assert.match(await hooks.tool.cf_evidence.execute({}, context), /Recent local proof history: STALE/i);
  assert.equal(await readFile(calls, "utf8"), "read\n");
  await hooks.tool.cf_readiness.execute({}, context);
  assert.match(await hooks.tool.cf_evidence.execute({}, context), /INSPECT_LAST_CHECK/);
  assert.equal(await readFile(calls, "utf8"), "read\nread\n");
});
