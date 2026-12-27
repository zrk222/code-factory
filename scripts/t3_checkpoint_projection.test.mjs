import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import vm from "node:vm";
import { inboxStart, pollDelay, publishInbox, resolveCheckpoint, repairOnce } from "./t3_checkpoint_projection.mjs";

test("a repair requires one current miss and a direct successor with the same challenge", async () => {
  const prior = { generation: "a", candidate_commit: "1", run_id: "one" };
  const next = { generation: "b", base_commit: "1", candidate_commit: "2", run_id: "two" };
  const target = { test: "tests/test_a.py::test_a", challenge_sha256: "c".repeat(64) };
  const miss = { status: "MISSED", receiptSha: "d".repeat(64), target };
  const calls = [];
  const run = (before, after, successor = next) => repairOnce(prior, before, {
    send: async () => calls.push("send"),
    next: async () => successor,
    recheck: async () => { calls.push("check"); return after; },
  });
  for (const status of ["STALE", "CAUGHT", "SKIPPED", "INCOMPLETE"]) {
    await assert.rejects(run({ ...miss, status }), /current MISSED/);
  }
  await assert.rejects(run({ ...miss, target: { ...target, test: "../a.py::test_a" } }), /current MISSED/);
  assert.deepEqual(calls, []);
  await assert.rejects(run(miss, {}, { ...next, base_commit: "wrong" }), /successor/);
  assert.deepEqual(calls, ["send"]);
  const caught = { status: "CAUGHT", target, receiptSha: "f".repeat(64) };
  await assert.rejects(run(miss, { ...caught, target: { ...target, challenge_sha256: "0".repeat(64) } }), /different challenge/);
  assert.equal((await run(miss, caught)).status, "CAUGHT");
  assert.equal((await run(miss, { ...caught, status: "MISSED" })).status, "MISSED");
});

test("unchanged checkpoints back off, reset on changes and respect the watch deadline", () => {
  assert.equal(pollDelay(1500, true, 9000), 3000);
  assert.equal(pollDelay(6000, true, 9000), 6000);
  assert.equal(pollDelay(6000, false, 9000), 1500);
  assert.equal(pollDelay(6000, true, 200), 200);
  assert.equal(pollDelay(6000, false, -1), 0);
});

test("watcher help requires no session or worktree", () => {
  const watcher = fileURLToPath(new URL("./t3_checkpoint_projection.mjs", import.meta.url));
  const help = execFileSync(process.execPath, [watcher, "--help"], { encoding: "utf8" });
  assert.match(help, /^Usage:/);
  assert.match(help, /--session-file PATH/);
  assert.match(help, /--current-thread/);
  assert.match(help, /--bind-mission FEATURE/);
  assert.match(help, /--native-manifest PATH/);
  assert.match(help, /--python PATH/);
  assert.match(help, /--summary/);
  assert.match(help, /--status \[--json\]/);
});

test("T3 full projection resolves exact linked-worktree checkpoint pair", async (t) => {
  const folder = await mkdtemp(join(tmpdir(), "cf-t3-projection-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const main = join(folder, "main");
  const worktree = join(folder, "thread");
  const sibling = join(folder, "other");
  const git = (root, ...args) => execFileSync("git", ["-C", root, ...args], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  }).trim();
  git(folder, "init", main);
  for (const message of ["baseline", "candidate"]) {
    git(main, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
      "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", message);
  }
  git(main, "worktree", "add", "--detach", worktree, "HEAD");
  git(main, "worktree", "add", "--detach", sibling, "HEAD");
  const base = git(main, "rev-parse", "HEAD^");
  const candidate = git(main, "rev-parse", "HEAD");
  const threadId = "thread:registered";
  const projectId = "project:registered";
  const registration = { environmentId: "environment", projectId, threadId, worktree };
  const scope = { id: "checkpoint-scope:root", threadId, kind: "root_run", cwd: worktree };
  const key = Buffer.from(createHash("sha256").update(scope.id).digest("hex").slice(0, 32))
    .toString("base64url");
  const record = (ordinal, commit, runId) => {
    const ref = `refs/t3/orchestration-v2/checkpoints/${key}/ordinal/${ordinal}`;
    git(worktree, "update-ref", ref, commit);
    return {
      ref, threadId, runId, scopeId: scope.id, id: `checkpoint:${ordinal}`, status: "ready",
      ordinalWithinScope: ordinal, appRunOrdinal: runId === null ? null : ordinal,
    };
  };
  const run = {
    threadId, id: "run:one", checkpointId: "checkpoint:1", ordinal: 1, status: "completed",
    activeAttemptId: "run-attempt:1", completedAt: "2026-12-06T21:00:00.000Z",
  };
  const snapshot = {
    snapshotSequence: 10,
    projection: {
      thread: { id: threadId, projectId, worktreePath: worktree, deletedAt: null },
      runs: [run], checkpointScopes: [scope],
      checkpoints: [record(0, base, null), record(1, candidate, run.id)],
    },
  };

  const receipt = await resolveCheckpoint(snapshot, registration);
  assert.equal(receipt.worktree, await realpath(worktree));
  assert.equal(receipt.base_commit, base);
  assert.equal(receipt.candidate_commit, candidate);
  assert.equal(receipt.run_id, run.id);
  const [start, end] = snapshot.projection.checkpoints;
  const nativeIdentity = [
    registration.environmentId, projectId, threadId, receipt.worktree,
    await realpath(git(worktree, "--no-replace-objects", "rev-parse", "--absolute-git-dir")),
    await realpath(git(worktree, "rev-parse", "--path-format=absolute", "--git-common-dir")),
    run.id, run.activeAttemptId, null, start.id, end.id, start.ref, end.ref, base, candidate,
  ];
  assert.equal(receipt.generation, createHash("sha256").update(JSON.stringify(nativeIdentity)).digest("hex"));
  const timestampOnly = structuredClone(snapshot);
  timestampOnly.projection.runs[0].completedAt = "2026-12-06T21:01:00.000Z";
  assert.deepEqual(await resolveCheckpoint(timestampOnly, registration), receipt);
  const differentAttempt = structuredClone(snapshot);
  differentAttempt.projection.runs[0].activeAttemptId = "run-attempt:2";
  assert.notEqual((await resolveCheckpoint(differentAttempt, registration)).generation, receipt.generation);
  assert.deepEqual(await resolveCheckpoint({ ...snapshot, snapshotSequence: 11 }, registration), receipt);
  const registeredProject = structuredClone(snapshot);
  registeredProject.projection.thread.worktreePath = null;
  assert.deepEqual(await resolveCheckpoint(registeredProject, registration), receipt);
  await assert.rejects(
    resolveCheckpoint({ ...snapshot, hasMoreHistory: true }, registration), /full snapshot/,
  );

  for (const partial of [{ historyGapCursor: "older" }, { historyCursor: "more" },
    { turnItemsOmitLocalVisible: true }, { hasMoreHistory: "false" }]) {
    await assert.rejects(resolveCheckpoint({ ...snapshot, ...partial }, registration), /full snapshot/);
  }
  const reject = async (mutate, match) => {
    const changed = structuredClone(snapshot);
    mutate(changed.projection);
    await assert.rejects(resolveCheckpoint(changed, registration), match);
  };
  await reject((p) => { p.thread.worktreePath = sibling; }, /does not target/);
  await reject((p) => { p.checkpointScopes[0].cwd = sibling; }, /does not target/);
  git(worktree, "update-ref", end.ref, base);
  const moved = await resolveCheckpoint(snapshot, registration);
  assert.notEqual(moved.generation, receipt.generation);
  assert.equal(moved.candidate_commit, base);
  git(worktree, "update-ref", end.ref, git(worktree, "rev-parse", "HEAD^{tree}"));
  await assert.rejects(resolveCheckpoint(snapshot, registration));
  git(worktree, "update-ref", end.ref, candidate);
  assert.deepEqual(await resolveCheckpoint(snapshot, registration), receipt);
  await reject((p) => { p.thread.rollbackRequestId = "rewind:1"; }, /rewind requires/);
  await reject((p) => { p.thread.rollbackCompletedRequestId = "rewind:1"; }, /rewind requires/);
  await reject((p) => { p.thread.rollbackUnrestored = ["old"]; }, /rewind requires/);
  await reject((p) => { p.thread.rollbackFailure = "failed"; }, /rewind requires/);
  await reject((p) => { p.runs[0].status = "rolled_back"; }, /rewound/);
  await reject((p) => { p.checkpoints[1].status = "stale"; }, /rewound/);
  await reject((p) => { p.checkpoints.pop(); }, /missing, stale, or ambiguous/);
  await reject((p) => { p.checkpoints.shift(); }, /missing, stale, or ambiguous/);
  await reject((p) => { p.checkpoints[1].ref = p.checkpoints[0].ref; }, /missing, stale, or ambiguous/);
  await reject((p) => { p.checkpoints[1].runId = "run:other"; }, /does not belong/);
  await reject((p) => { p.runs.push({ ...run, ordinal: 2, status: "running" }); }, /latest run/);
  await reject((p) => { p.checkpoints[0].conversationOnly = true; }, /missing, stale, or ambiguous/);
  let snapshotReads = 0;
  let projectAfterFirstRead = projectId;
  const preview = createServer((request, response) => {
    response.setHeader("Content-Type", "application/json");
    if (request.url === "/.well-known/t3/environment") {
      response.end(JSON.stringify({ serverVersion: "0.1.17", orchestrationProtocolVersion: 2,
        environmentId: "environment" }));
      return;
    }
    if (request.url !== `/api/orchestration/threads/${encodeURIComponent(threadId)}`
      || request.headers.cookie !== `t3_session_${preview.address().port}_ab01=fixture-only`
      || request.headers["x-t3-orchestration-protocol"] !== "2") {
      response.writeHead(403).end();
      return;
    }
    const current = structuredClone(snapshot);
    if (++snapshotReads > 1) current.projection.thread.projectId = projectAfterFirstRead;
    response.end(JSON.stringify(current));
  });
  await new Promise((resolve) => preview.listen(0, "127.0.0.1", resolve));
  t.after(() => preview.close());
  const port = preview.address().port;
  const origin = `http://127.0.0.1:${port}`;
  const session = join(folder, "session.json");
  await writeFile(session, JSON.stringify({
    origins: [{ origin }],
    cookies: [{
      name: `t3_session_${port}_ab01`, value: "fixture-only",
      domain: "127.0.0.1", path: "/", secure: false,
    }],
  }));
  await writeFile(join(folder, "first-proof"), `
    const { readFileSync } = require("node:fs");
    const flag = process.argv.indexOf("--t3-checkpoint");
    const cp = JSON.parse(readFileSync(process.argv[flag + 1]));
    if (process.env.T3CODE_THREAD_ID !== cp.thread_id) throw new Error("mismatched Live tab");
    if (!process.argv.includes("--current-mission")) {
      const native = process.argv.indexOf("--native-manifest");
      let status = native >= 0 && process.argv[native + 1] === "native.json" ? "MISSED" : "CAUGHT";
      if (native >= 0 && process.argv[native + 1] === "array.json") status = ["CAUGHT"];
      const repair_target = { test: "tests/test_a.py::test_a", challenge_sha256: "b".repeat(64) };
      if (native >= 0 && process.argv[native + 1] === "bad.json") cp.candidate_commit = "0".repeat(40);
      console.log(JSON.stringify({ checkpoint: cp, status, receipt_sha256: "f".repeat(64), repair_target }));
      process.exit(0);
    }
    console.log(JSON.stringify({
      schema: "factory.t3-mission.v1", generation: cp.generation,
      thread_id: cp.thread_id, candidate_commit: cp.candidate_commit,
      identity: "local-checkpoint", authority: "advisory",
      feedback: { status: "NO_CURRENT_PROOF" },
      operator_summary: "First Proof · NO_CURRENT_PROOF",
    }));
  `);
  const runReader = (args) => promisify(execFile)(process.execPath, [
    fileURLToPath(new URL("./t3_checkpoint_projection.mjs", import.meta.url)),
    "--environment-id", registration.environmentId, "--project-id", projectId,
    "--thread-id", threadId, "--worktree", worktree, "--factory", process.execPath,
    "--mission", ...args,
  ], { cwd: folder, timeout: 15000 });
  const { stdout } = await runReader(["--url", origin, "--session-file", session]);
  const mission = JSON.parse(stdout);
  assert.equal(snapshotReads, 2, "one initial snapshot and one after the read");
  assert.equal(mission.generation, receipt.generation);
  assert.equal(mission.thread_id, threadId);
  assert.equal(mission.feedback.status, "NO_CURRENT_PROOF");
  const summary = await runReader(["--url", origin, "--session-file", session, "--summary"]);
  assert.equal(summary.stdout.trim(), mission.operator_summary);
  await assert.rejects(
    runReader(["--snapshot", join(folder, "detached.json")]),
    (error) => error.code === 2 && /requires a live/.test(error.stderr),
  );

  const runCurrent = (root, args = [], thread = threadId) => promisify(execFile)(process.execPath, [
    fileURLToPath(new URL("./t3_checkpoint_projection.mjs", import.meta.url)),
    "--current-thread", "--environment-id", registration.environmentId, "--worktree", root,
    "--url", origin, "--session-file", session, ...args,
  ], { cwd: folder, env: { ...process.env, T3CODE_THREAD_ID: thread }, timeout: 15000 });
  assert.deepEqual(JSON.parse((await runCurrent(worktree)).stdout), receipt);
  const envReader = await promisify(execFile)(process.execPath, [
    fileURLToPath(new URL("./t3_checkpoint_projection.mjs", import.meta.url)), "--current-thread",
  ], { cwd: worktree, env: { ...process.env, T3CODE_THREAD_ID: threadId,
    CF_T3_ENVIRONMENT_ID: registration.environmentId, CF_T3_URL: origin, CF_T3_SESSION_FILE: session } });
  assert.deepEqual(JSON.parse(envReader.stdout), receipt);
  const currentMission = await runCurrent(worktree, ["--mission", "--factory", process.execPath]);
  assert.deepEqual(JSON.parse(currentMission.stdout), mission);
  snapshotReads = 0;
  const native = await runCurrent(worktree, ["--proof", "--factory", process.execPath, "--native-manifest", "native.json"]);
  assert.match(native.stdout, /MISSED/);
  assert.equal(snapshotReads, 3, "executing tests retains the extra admission check");
  snapshotReads = 0;
  const status = JSON.parse((await runCurrent(worktree, ["--status", "--json", "--factory", process.execPath,
    "--native-manifest", "native.json"])).stdout);
  assert.deepEqual(status, {
    schema: "factory.t3-checkpoint-status.v1", scope: "checkpoint", generation: receipt.generation,
    candidate_commit: candidate, status: "MISSED", receipt_sha256: "f".repeat(64),
    repair_target: { test: "tests/test_a.py::test_a", challenge_sha256: "b".repeat(64) },
    next_action: "REVIEW_RECORDED_MISS", release_approval: false,
  });
  assert.equal(snapshotReads, 2, "status only reads the current proof and confirms unchanged checkpoint");
  await assert.rejects(runCurrent(worktree, ["--status", "--json", "--factory", process.execPath,
    "--native-manifest", "bad.json"]), /receipt does not match/);
  await assert.rejects(runCurrent(worktree, ["--status", "--json", "--factory", process.execPath,
    "--native-manifest", "array.json"]), /receipt does not match/);
  const watch = await runCurrent(worktree, [
    "--watch", "1", "--factory", process.execPath, "--notify-home", join(folder, "forbidden-notify"),
  ]);
  assert.match(watch.stdout, /^First Proof CAUGHT/);
  assert.doesNotMatch(watch.stdout, /NO_CURRENT_PROOF/);
  const refused = (reason) => (error) => error.code === 2 && reason.test(error.stderr);
  await assert.rejects(runCurrent(worktree, ["--repair", "--factory", process.execPath]), refused(/dedicated live/));
  await assert.rejects(runCurrent(worktree, [
    "--repair", "--factory", process.execPath, "--notify-home", join(folder, "forbidden-notify"),
  ]), refused(/current MISSED/));
  await assert.rejects(runCurrent(sibling), refused(/does not target/));
  await assert.rejects(runCurrent(main), refused(/linked Git worktree/));
  await assert.rejects(runCurrent(worktree, [], "other-thread"), refused(/HTTP 403/));
  await assert.rejects(runCurrent(worktree, [], ""), refused(/T3CODE_THREAD_ID/));
  await assert.rejects(runCurrent(worktree, [], ".."), refused(/supply registration/));
  await assert.rejects(runCurrent(worktree, ["--project-id", projectId]), refused(/explicit project or thread IDs/));
  await assert.rejects(runCurrent(worktree, ["--thread-id", threadId]), refused(/explicit project or thread IDs/));
  await assert.rejects(runCurrent(worktree, ["--snapshot", "detached.json"]), refused(/requires live intake/));
  snapshotReads = 0;
  projectAfterFirstRead = "project:changed";
  await assert.rejects(runCurrent(worktree), refused(/full snapshot for the registered thread/));
  snapshotReads = 0;
  await assert.rejects(runCurrent(worktree, ["--mission", "--factory", process.execPath]),
    refused(/full snapshot for the registered thread/));

  git(worktree, "update-ref", "-d", snapshot.projection.checkpoints[1].ref);
  await assert.rejects(resolveCheckpoint(snapshot, registration));
});

test("live intake sends only the registered loopback session and rejects redirects", async (t) => {
  const folder = await mkdtemp(join(tmpdir(), "cf-t3-transport-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const worktree = join(folder, "worktree");
  const session = join(folder, "session.json");
  await mkdir(worktree);
  const requests = [];
  let serverVersion = "0.1.13";
  const server = createServer((request, response) => {
    requests.push({ route: request.url, cookie: request.headers.cookie });
    if (request.url === "/.well-known/t3/environment") {
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify({
        serverVersion, orchestrationProtocolVersion: 2, environmentId: "environment",
      }));
    } else {
      response.writeHead(302, { Location: "/redirected" }).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const port = server.address().port;
  const origin = `http://127.0.0.1:${port}`;
  const name = `t3_session_${port}_123abc`;
  const cookie = { name, value: "fixture-only", domain: "127.0.0.1", path: "/", secure: false };
  const run = (url) => promisify(execFile)(process.execPath, [
    fileURLToPath(new URL("./t3_checkpoint_projection.mjs", import.meta.url)),
    "--environment-id", "environment", "--project-id", "project",
    "--thread-id", "thread", "--worktree", worktree, "--url", url, "--session-file", session,
  ], { timeout: 10000 });
  const refused = (reason) => (error) => error.code === 2 && reason.test(error.stderr);

  await writeFile(session, JSON.stringify({ origins: [{ origin }], cookies: [cookie] }));
  await assert.rejects(run(`http://localhost:${port}`), refused(/loopback/));
  assert.deepEqual(requests, []);
  await assert.rejects(run(origin), refused(/environment or version mismatch/));
  assert.deepEqual(requests.splice(0), [{ route: "/.well-known/t3/environment", cookie: undefined }]);

  serverVersion = "0.1.17";
  await writeFile(session, JSON.stringify({ origins: [{ origin }], cookies: [{ ...cookie, expires: 1 }] }));
  await assert.rejects(run(origin), refused(/session cookie/));
  assert.deepEqual(requests.splice(0), [{ route: "/.well-known/t3/environment", cookie: undefined }]);
  await writeFile(session, JSON.stringify({ origins: [{ origin }], cookies: [cookie] }));
  for (serverVersion of ["0.1.16", "0.1.17"]) {
    await assert.rejects(run(origin), refused(/projection read or checkpoint resolution failed/));
    assert.equal(requests.splice(0).length, 2);
  }
  serverVersion = "0.1.14";
  await writeFile(session, JSON.stringify({ origins: [{ origin: "http://127.0.0.1:1" }], cookies: [cookie] }));
  await assert.rejects(run(origin), refused(/not bound to this origin/));
  assert.deepEqual(requests.splice(0), [{ route: "/.well-known/t3/environment", cookie: undefined }]);

  const nativeCookie = { ...cookie, name: `t3_session_${port}` };
  for (const invalid of [{ ...cookie, name: [cookie.name] }, { ...cookie, value: "a".repeat(4097) }]) {
    await writeFile(session, JSON.stringify({ origins: [{ origin }], cookies: [invalid] }));
    await assert.rejects(run(origin), refused(/session cookie/));
    assert.deepEqual(requests.splice(0), [{ route: "/.well-known/t3/environment", cookie: undefined }]);
  }
  await writeFile(session, JSON.stringify({ origins: [{ origin }], cookies: [cookie, nativeCookie] }));
  await assert.rejects(run(origin), refused(/expected one T3 session cookie/));
  assert.deepEqual(requests.splice(0), [{ route: "/.well-known/t3/environment", cookie: undefined }]);
  for (const registered of [nativeCookie, cookie]) {
    await writeFile(session, JSON.stringify({ origins: [{ origin }], cookies: [registered] }));
    await assert.rejects(run(origin), refused(/projection read or checkpoint resolution failed/));
    assert.deepEqual(requests.splice(0), [
      { route: "/.well-known/t3/environment", cookie: undefined },
      { route: "/api/orchestration/threads/thread", cookie: `${registered.name}=fixture-only` },
    ]);
  }
});

test("project actions bind to the installed reader without serializing secrets or turning on repairs", () => {
  const script = fileURLToPath(new URL("./t3_checkpoint_projection.mjs", import.meta.url));
  const raw = execFileSync(process.execPath, [script, "--project-actions"], {
    encoding: "utf8", env: { ...process.env, CF_T3_SESSION_FILE: "private-sentinel" },
  });
  const { scripts } = JSON.parse(raw);
  assert.doesNotMatch(raw, /private-sentinel|--repair|--notify-home/);
  assert.equal(scripts.length, 4);
  const enabled = JSON.parse(execFileSync(process.execPath, [script, "--project-actions", "--inbox"]));
  const prefix = `node "${script}" --current-thread `;
  assert.deepEqual(enabled.scripts.map(item => item.command), [
    "--mission --summary", "--status --json", "--status --watch 3600", "--proof",
    "--status --inbox", "--status --inbox --watch 3600",
  ].map(flags => prefix + flags));
  const actions = enabled.scripts.filter(item => item.command.includes("--inbox"));
  assert.equal(actions.length, 2);
  assert.ok(actions.every(item => item.command.includes("--status") && !item.command.includes("--proof")));
  assert.ok(scripts.every(s => s.command.includes("--current-thread") && !s.runOnWorktreeCreate));
  assert.ok(scripts.find(s => s.command.includes("--watch"))?.stopOnSettle);
  assert.ok(scripts.some(s => s.command.endsWith("--status --json")));
  assert.ok(scripts.some(s => s.command.endsWith("--mission --summary")));
  assert.equal(scripts.filter(s => s.command.endsWith("--proof")).length, 1);
});

test("idle watch coalesces terminal results only inside a verified generation and sequence", async () => {
  const { quietCheckpoint } = await import("./t3_checkpoint_projection.mjs");
  const stamp = { generation: "a", sequence: 1, at: 1000 };
  assert.equal(quietCheckpoint(stamp, "a", 1, 15999), true);
  for (const args of [[stamp, "a", 1, 16000], [stamp, "b", 1, 1500], [stamp, "a", 2, 1500],
    [null, "a", 1, 1100], [stamp, "a", 1, 999]]) assert.equal(quietCheckpoint(...args), false);
});

test("native Inbox submits one minimal thread-bound result with stable keys and no code or credentials", async () => {
  const record = { thread_id: "thread:1", generation: "a".repeat(64), environment_id: "e", worktree: "/private" };
  const miss = { status: "MISSED", receiptSha: "b".repeat(64), target: { test: "private.py" } };
  const args = inboxStart(record, miss);
  const payload = JSON.parse(args[args.indexOf("--input") + 1]);
  assert.deepEqual(payload, { threadId: record.thread_id, generation: record.generation,
    receipt: miss.receiptSha, status: "MISSED" });
  assert.deepEqual(args, inboxStart(record, miss));
  assert.doesNotMatch(JSON.stringify(args), /private|signal|thread","send/);
  const key = (argv) => argv[argv.indexOf("--key") + 1];
  assert.notEqual(key(args), key(inboxStart({ ...record, generation: "c".repeat(64) }, miss)));
  assert.notEqual(key(args), key(inboxStart(record, { ...miss, status: "CAUGHT" })));
  for (const value of [{ ...miss, status: "STALE" }, { ...miss, receiptSha: null }])
    assert.throws(() => inboxStart(record, value), /recorded/);
  let calls = 0;
  const deps = { home: "/t3", envId: "e", execute: async (argv) => {
    calls++;
    assert.deepEqual(argv, ["workflow", "start", "--base-dir", "/t3", ...args]);
    return JSON.stringify({ run: { workflow: "cf-proof", runId: "r1", status: "waiting" }, steps: [] });
  } };
  await assert.rejects(publishInbox(record, miss, { ...deps, envId: "other" }), /environment/);
  assert.equal(calls, 0);
  assert.equal(await publishInbox(record, miss, deps), "r1");
  assert.equal(calls, 1);
  for (const run of [{}, { workflow: "other", runId: "r1", status: "completed" },
    { workflow: "cf-proof", runId: "r1", status: "cancelled" }])
    await assert.rejects(publishInbox(record, miss, { ...deps, execute: async () => JSON.stringify({ run, steps: [] }) }), /Inbox/);
});

test("Inbox workflow links the original thread, asks only on misses, never runs repairs", async () => {
  const source = await readFile(new URL("./cf-proof.ts", import.meta.url), "utf8");
  const events = [];
  const capture = name => function* (value, details) { events.push([name, value, details]); return { value: { choice: "Reviewed" } }; };
  const { name, options, body } = vm.runInNewContext(source.replace("export default", ""), {
    T3: { workflow: (name, options, body) => ({ name, options, body }),
      subject: capture("subject"), title: capture("title"), tags: capture("tags"), ask: capture("ask") },
    Effect: { fn: fn => fn }, Schema: { Struct: s => s, String: "string", Literals: xs => xs },
    Option: { isNone: () => false },
  });
  assert.equal(name, "cf-proof");
  assert.equal(options.version, 1);
  for (const status of ["CAUGHT", "MISSED"]) {
    events.length = 0;
    const outcome = body({ threadId: "th", status, generation: "a".repeat(64), receipt: "b".repeat(64) }).next();
    assert.equal(outcome.done, true);
    assert.equal(events.find(([n]) => n === "subject")[1].threadId, "th");
    const questions = events.filter(([n]) => n === "ask");
    assert.equal(questions.length, status === "MISSED" ? 1 : 0);
    assert.equal(outcome.value.releaseApproval, false);
    if (questions.length) assert.ok(options.asks[questions[0][2].kind]);
  }
});

test("CLI rejects unsafe --watch duration and missing snapshot flags cleanly", () => {
  const script = fileURLToPath(new URL("./t3_checkpoint_projection.mjs", import.meta.url));
  for (const args of [
    ["--status", "--watch", "0", "--url", "http://127.0.0.1:1"],
    ["--status", "--watch", "3601", "--url", "http://127.0.0.1:1"],
  ]) {
    let failed = false;
    try {
      execFileSync(process.execPath, [script, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (error) {
      failed = error.status !== 0;
    }
    assert.equal(failed, true);
  }
  assert.throws(
    () => inboxStart({ thread_id: "", generation: "a".repeat(64) }, { status: "CAUGHT", receiptSha: "b".repeat(64) }),
    /recorded/,
  );
  assert.throws(
    () => inboxStart({ thread_id: "thread:1", generation: "short" }, { status: "CAUGHT", receiptSha: "b".repeat(64) }),
    /recorded/,
  );
});
