import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, rmdir, unlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs, promisify } from "node:util";

const executeFile = promisify(execFile);
const environmentAt = async home => (await readFile(join(home, "userdata", "environment-id"), "utf8")).trim();

const hash = (value) => createHash("sha256").update(value).digest("hex");
const identifier = (value) => typeof value === "string" && /^[A-Za-z0-9._:%-]{1,1024}$/.test(value);
const commitId = (value) => /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(value);
class Blocked extends Error {}
const blocked = (reason) => { throw new Blocked(reason); };
const proofActions = {
  CAUGHT: "REVIEW_RECEIPT_AND_CONTINUE", MISSED: "REVIEW_RECORDED_MISS",
  SKIPPED: "SELECT_PROOF_FOR_CHECKPOINT", INCOMPLETE: "INSPECT_MISSING_EVIDENCE",
  STALE: "RESOLVE_CURRENT_CHECKPOINT", NO_CURRENT_PROOF: "RUN_EXPLICIT_FIRST_PROOF",
};

async function git(root, ...args) {
  // Ignore repository and index overrides inherited from the caller.
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^GIT_/i.test(key)));
  const { stdout } = await executeFile("git", ["-C", root, ...args], {
    env: { ...env, GIT_NO_REPLACE_OBJECTS: "1" }, encoding: "utf8", windowsHide: true, timeout: 5000,
  });
  return stdout.endsWith("\0") ? stdout : stdout.trim();
}

async function canonicalPath(path) {
  if (typeof path !== "string" || !isAbsolute(path)) blocked("absolute worktree path required");
  return realpath(path);
}

function checkpointRef(scopeId, ordinal) {
  const key = Buffer.from(hash(scopeId).slice(0, 32)).toString("base64url");
  return `refs/t3/orchestration-v2/checkpoints/${key}/ordinal/${ordinal}`;
}

function registeredProjection(snapshot, { environmentId, projectId, threadId }) {
  if (![environmentId, projectId, threadId].every(identifier)) blocked("invalid registration");
  const p = snapshot?.projection, thread = p?.thread;
  if (!Number.isSafeInteger(snapshot?.snapshotSequence) || snapshot.snapshotSequence < 0
    || ![undefined, false].includes(snapshot.hasMoreHistory) || snapshot.historyGapCursor != null
    || snapshot.historyCursor != null || ![undefined, false].includes(snapshot.turnItemsOmitLocalVisible)
    || thread?.id !== threadId || thread.projectId !== projectId || thread.deletedAt !== null
    || ![p.runs, p.checkpoints, p.checkpointScopes].every(Array.isArray))
    blocked("expected a full snapshot for the registered thread");
  // The pinned public release has no request-correlated rewind completion marker.
  if (thread.rollbackRequestId !== undefined || thread.rollbackCompletedRequestId !== undefined
    || thread.rollbackUnrestored != null || thread.rollbackFailure != null)
    blocked("rewind requires event-stream reconciliation");
  return p;
}

function requireCurrentHistory({ checkpoints, runs }) {
  if (checkpoints.some((cp) => cp.status === "stale") || runs.some((run) => run.status === "rolled_back"))
    blocked("snapshot contains rewound checkpoint history");
}

async function linkedWorktree(worktree, thread = {}, refs = []) {
  const root = await canonicalPath(worktree);
  // A linked project can omit worktreePath. Its root scope is checked separately.
  if (thread.worktreePath != null && await canonicalPath(thread.worktreePath) !== root)
    blocked("snapshot does not target the registered worktree");
  // Re-read both validated refs and the worktree identity even after proof.
  const fields = (await git(root, "rev-parse", "--path-format=absolute", "--show-toplevel",
    "--absolute-git-dir", "--git-common-dir", ...refs.map(ref => `${ref}^{commit}`))).split(/\r?\n/);
  const commits = fields.slice(3);
  if (fields.length !== 3 + refs.length || !commits.every(commitId)) blocked("invalid checkpoint identity");
  const [top, gitDir, common] = await Promise.all(fields.slice(0, 3).map(canonicalPath));
  if (top !== root || gitDir === common) blocked("registered path must be a linked Git worktree");
  return { root, gitDir, common, commits };
}

function latestCompletedRun(runs, threadId) {
  const ordinal = Math.max(0, ...runs.map((run) => run.ordinal));
  const latest = runs.filter((run) => run.ordinal === ordinal);
  const run = latest[0];
  if (!Number.isSafeInteger(ordinal) || ordinal < 1 || latest.length !== 1 || run.threadId !== threadId
    || run.status !== "completed" || ![run.id, run.checkpointId, run.activeAttemptId].every(identifier)
    || !Number.isFinite(Date.parse(run.completedAt)))
    blocked("latest run is missing, active, or does not have a checkpoint");
  return run;
}

function rootCheckpointScope(checkpointScopes, threadId) {
  const scopes = checkpointScopes.filter((scope) => scope.kind === "root_run");
  const scope = scopes[0];
  if (scopes.length !== 1 || scope.threadId !== threadId || !identifier(scope.id)
    || checkpointScopes.some((item) => item.repositoryPath !== undefined))
    blocked("expected one root checkpoint scope in the registered worktree");
  return scope;
}

function exactCheckpoint(checkpoints, scope, ordinal) {
  const matches = checkpoints.filter((cp) => cp.scopeId === scope.id && cp.ordinalWithinScope === ordinal);
  const cp = matches[0];
  if (matches.length !== 1 || cp.threadId !== scope.threadId || cp.status !== "ready"
    || cp.conversationOnly !== undefined || !identifier(cp.id) || cp.ref !== checkpointRef(scope.id, ordinal))
    blocked("required checkpoint missing, stale, or ambiguous");
  return cp;
}

export async function resolveCheckpoint(snapshot, registration) {
  const { environmentId, projectId, threadId, worktree } = registration;
  const p = registeredProjection(snapshot, registration);
  requireCurrentHistory(p);
  const run = latestCompletedRun(p.runs, threadId);
  const scope = rootCheckpointScope(p.checkpointScopes, threadId);
  const end = exactCheckpoint(p.checkpoints, scope, run.ordinal);
  const base = exactCheckpoint(p.checkpoints, scope, run.ordinal - 1);
  if (end.id !== run.checkpointId || end.runId !== run.id || end.appRunOrdinal !== run.ordinal)
    blocked("endpoint checkpoint does not belong to the latest run");
  const { root, gitDir, common, commits: [baseCommit, candidateCommit] } =
    await linkedWorktree(worktree, p.thread, [base.ref, end.ref]);
  if (await canonicalPath(scope.cwd) !== root) blocked("checkpoint scope does not target this worktree");
  // Match the native T3 First Proof worker before any rewind.
  const generation = hash(JSON.stringify([
    environmentId, projectId, threadId, root, gitDir, common, run.id, run.activeAttemptId,
    null, base.id, end.id, base.ref, end.ref, baseCommit, candidateCommit,
  ]));
  return {
    schema: "factory.t3-checkpoint.v1", environment_id: environmentId, project_id: projectId,
    thread_id: threadId, worktree: root, run_id: run.id, checkpoint_id: end.id, generation,
    base_commit: baseCommit, candidate_commit: candidateCommit,
  };
}

const current = async (args, reg) => resolveCheckpoint(await readLocalSnapshot(args.url, args["session-file"], reg), reg);

function sessionHeaders(storage, url) {
  if (!storage.origins?.some((origin) => origin.origin === url.origin))
    blocked("session file is not bound to this origin");
  const pattern = new RegExp(`^t3_session_${url.port}(?:_[a-f0-9]{1,128})?$`);
  const cookies = storage.cookies?.filter((entry) =>
    entry.domain === "127.0.0.1" && entry.path === "/" && !entry.secure
    && typeof entry.name === "string" && pattern.test(entry.name)
    && (entry.expires === undefined || entry.expires === -1
      || (Number.isFinite(entry.expires) && entry.expires * 1000 > Date.now()))
    && typeof entry.value === "string" && /^[A-Za-z0-9._~%+-]{1,4096}$/.test(entry.value)
  ) ?? [];
  if (cookies.length !== 1) blocked("expected one T3 session cookie for this loopback port");
  return new Headers({ "x-t3-orchestration-protocol": "2", Cookie: `${cookies[0].name}=${cookies[0].value}` });
}

async function readLocalSnapshot(address, sessionFile, registration) {
  const url = new URL(address);
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || !url.port || url.username
    || url.password || url.pathname !== "/" || url.search || url.hash)
    blocked("live intake requires a loopback HTTP origin with explicit port");
  const read = async (route, headers) => {
    const endpoint = new URL(route, `http://127.0.0.1:${url.port}`);
    if (endpoint.origin !== url.origin) blocked("T3 request left the registered loopback origin");
    const response = await fetch(endpoint, { headers, redirect: "error", signal: AbortSignal.timeout(8000) });
    if (!response.ok) blocked(`T3 snapshot request returned HTTP ${response.status}`);
    return response.json();
  };
  // Pin the first-party v2 contract before loading or sending any session credential.
  const descriptor = await read("/.well-known/t3/environment");
  if (!["0.1.14", "0.1.16", "0.1.17"].includes(descriptor.serverVersion) || descriptor.orchestrationProtocolVersion !== 2
    || descriptor.environmentId !== registration.environmentId) blocked("T3 environment or version mismatch");
  const session = await canonicalPath(sessionFile);
  const path = relative(await canonicalPath(registration.worktree), session);
  if (!isAbsolute(path) && path !== ".." && !path.startsWith(`..${sep}`))
    blocked("session file must be outside the project worktree");
  const headers = sessionHeaders(JSON.parse(await readFile(session, "utf8")), url);
  return read(`/api/orchestration/threads/${encodeURIComponent(registration.threadId)}`, headers);
}

async function proofResult(args, registration, record) {
  const scratch = await mkdtemp(join(tmpdir(), "cf-t3-checkpoint-"));
  const input = join(scratch, "checkpoint.json");
  try {
    await writeFile(input, JSON.stringify(record), { flag: "wx", mode: 0o600 });
    const command = ["first-proof", "--root", registration.worktree, "--t3-checkpoint", input, "--json"];
    for (const [flag, enabled] of Object.entries({
      "--checkpoint-status": args.status, "--current-mission": args.mission, "--require-strict-spec": args["strict-spec"],
    })) if (enabled) command.push(flag);
    for (const [flag, value] of Object.entries({
      "--checkpoint-store": args["checkpoint-store"] || undefined, "--recheck-node": args.recheckNode || undefined,
      "--checkpoint-mission": args["bind-mission"], "--python": args.python,
      "--typescript-manifest": args["typescript-manifest"], "--native-manifest": args["native-manifest"],
    })) if (value !== undefined) command.push(flag, value);
    if (!args.factory) command.unshift("live", "--root", registration.worktree, "--", "factory");
    const output = execFileSync(args.factory ?? "factory", command, {
      env: { ...process.env, T3CODE_THREAD_ID: registration.threadId },
      encoding: "utf8", timeout: 180000, maxBuffer: 8 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"],
    });
    const receipt = JSON.parse(output);
    if (args.url && (await current(args, registration)).generation !== record.generation)
      blocked("checkpoint changed during proof");
    if (args.mission || args["bind-mission"] !== undefined) {
      if (receipt.schema !== "factory.t3-mission.v1" || receipt.generation !== record.generation
        || receipt.thread_id !== registration.threadId || receipt.identity !== "local-checkpoint"
        || receipt.candidate_commit !== record.candidate_commit || receipt.authority !== "advisory")
        blocked("Mission does not match the current checkpoint");
      return receipt;
    }
    if (!Object.entries(record).every(([key, value]) => receipt.checkpoint?.[key] === value)
      || typeof receipt.status !== "string" || !Object.hasOwn(proofActions, receipt.status)
      || (["CAUGHT", "MISSED", "SKIPPED"].includes(receipt.status) && !digest(receipt.receipt_sha256)))
      blocked("First Proof receipt does not match the checkpoint");
    return { status: receipt.status, receiptSha: receipt.receipt_sha256, target: receipt.repair_target };
  } finally {
    await unlink(input).catch((error) => { if (error?.code !== "ENOENT") throw error; });
    await rmdir(scratch);
  }
}

function feedbackLine(record, result) {
  const receipt = digest(result.receiptSha) ? result.receiptSha : "none";
  const note = result.status === "MISSED" ? " · the test passed with its function deliberately broken" : "";
  return `First Proof ${result.status}${note} · run ${record.run_id} · checkpoint ${record.checkpoint_id} · receipt ${receipt}`;
}

function checkpointStatus(record, result) {
  return {
    schema: "factory.t3-checkpoint-status.v1", scope: "checkpoint", generation: record.generation,
    candidate_commit: record.candidate_commit, status: result.status,
    receipt_sha256: digest(result.receiptSha) ? result.receiptSha : null,
    ...(result.status === "MISSED" && validTarget(result.target) ? { repair_target: {
      test: result.target.test, challenge_sha256: result.target.challenge_sha256,
    } } : {}), next_action: proofActions[result.status], release_approval: false,
  };
}

async function notifyOnce(args, registration, record, result, line) {
  if (!args["notify-home"] || !recorded(result)) return;
  const home = await canonicalPath(args["notify-home"]);
  if (await environmentAt(home) !== registration.environmentId) blocked("notification environment mismatch");
  const directory = resolve(args["checkpoint-store"] ?? join(homedir(), ".factoryline", "t3-checkpoints"));
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const claim = join(directory, result.receiptSha + (args.repair ? ".repair" : ".feedback"));
  try {
    await writeFile(claim, `pending ${record.generation}\n`, { flag: "wx", mode: 0o600 });
  } catch (error) {
    if (error?.code !== "EEXIST") throw error;
    if (!args.repair && (await readFile(claim, "utf8")).startsWith("sent ")) return;
    blocked("feedback delivery is pending reconciliation");
  }
  try {
    if ((await current(args, registration)).generation !== record.generation) blocked("checkpoint changed before feedback");
  } catch (error) {
    await unlink(claim);
    throw error;
  }
  const message = args.repair
    ? `First Proof missed a regression in ${result.target.test}. Strengthen only this existing test with an assertion on the expected behavior. Do not modify product code, commit, publish, or grant approval. Leave one test-only checkpoint for recheck. Receipt ${result.receiptSha}.`
    : `${line}. Record this evidence in the thread without editing or dispatching work.`;
  execFileSync(args.t3 ?? "t3", ["thread", "send", "--base-dir", home, registration.threadId, message],
  { stdio: "ignore", timeout: 15000 });
  await writeFile(claim, `sent ${record.generation}\n`, { mode: 0o600 });
}
const recorded = r => ["CAUGHT", "MISSED"].includes(r.status) && digest(r.receiptSha);
const digest = (value) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

const validTarget = t => digest(t?.challenge_sha256) && typeof t.test === "string"
  && t.test.length <= 320 && /^(?:[\w-]+\/)*[\w-]+\.py(?:::[a-zA-Z_]\w*){1,2}$/.test(t.test);
const matches = (miss, result) => recorded(result) && result.receiptSha !== miss.receiptSha
  && result.target?.test === miss.target.test && result.target.challenge_sha256 === miss.target.challenge_sha256;
export async function repairOnce(prior, miss, ops) {
  if (miss.status !== "MISSED" || !digest(miss.receiptSha) || !validTarget(miss.target))
    blocked("repair needs a current MISSED Python proof with a named test");
  await ops.send();
  const next = await ops.next();
  if (next.generation === prior.generation || next.run_id === prior.run_id
    || next.base_commit !== prior.candidate_commit || next.candidate_commit === prior.candidate_commit)
    blocked("expected the direct successor checkpoint");
  const result = await ops.recheck(next, miss.target.test);
  if (!matches(miss, result)) blocked("incomplete recheck or different challenge");
  return result;
}
async function successor(args, reg, record) {
  console.log("Sent one test repair request. Waiting for a new checkpoint.");
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    await delay(2500);
    try {
      const next = await current(args, reg);
      if (next.generation !== record.generation) return next;
    } catch (error) {
      if (!(error instanceof Blocked && error.message.startsWith("latest run is missing"))) throw error;
    }
  }
  blocked("repair pending after 120s. Inspect the T3 thread before retrying");
}
async function repairThread(args, reg, record) {
  const miss = await proofResult({ ...args, status: true }, reg, record);
  const result = await repairOnce(record, miss, {
    send: () => notifyOnce(args, reg, record, miss), next: () => successor(args, reg, record),
    recheck: async (next, node) => {
      const paths = await git(reg.worktree, "diff", "--no-ext-diff", "--no-textconv",
        "--no-renames", "--name-only", "-z", next.base_commit, next.candidate_commit, "--");
      if (paths !== node.split("::")[0] + "\0" || (await current(args, reg)).generation !== next.generation)
        blocked("repair changed scope. Review the patch before testing");
      return proofResult({ ...args, recheckNode: node }, reg, next);
    },
  });
  console.log(`Repair ${result.status} · original ${miss.receiptSha} · recheck ${result.receiptSha}`);
  if (result.status !== "CAUGHT") process.exitCode = 1;
}
export function inboxStart(record, result) {
  if (!recorded(result) || !identifier(record.thread_id) || !digest(record.generation))
    blocked("Inbox requires a recorded CAUGHT or MISSED result");
  const input = JSON.stringify({ threadId: record.thread_id, generation: record.generation,
    receipt: result.receiptSha, status: result.status });
  return ["cf-proof", "--input", input, "--key", "cf-proof-" + hash(input), "--json"];
}

export async function publishInbox(record, result, { home, envId, execute }) {
  if (envId !== record.environment_id) blocked("T3 Inbox environment mismatch");
  const output = await execute(["workflow", "start", "--base-dir", home, ...inboxStart(record, result)]);
  const { run, steps } = JSON.parse(output);
  if (run?.workflow !== "cf-proof" || !identifier(run.runId) || !Array.isArray(steps)
    || !["running", "waiting", "completed"].includes(run.status))
    blocked("check T3 Inbox for a paused, stopped or unrecognized run");
  return run.runId;
}

async function sendInbox(args, record, result) {
  const home = await canonicalPath(args["inbox-home"] ?? process.env.CF_T3_HOME)
    .catch(() => blocked("T3 Inbox requires the absolute path to the local server directory"));
  const offset = relative(record.worktree, home);
  if (!isAbsolute(offset) && offset !== ".." && !offset.startsWith(`..${sep}`))
    blocked("keep the Inbox server directory outside the project");
  try {
    const envId = await environmentAt(home);
    return await publishInbox(record, result, {
      home, envId, execute: async argv => (await executeFile(args.t3 ?? process.env.CF_T3_CLI ?? "t3", argv, {
        cwd: home, windowsHide: true, encoding: "utf8", timeout: 15000, maxBuffer: 1024 * 1024,
      })).stdout,
    });
  } catch (error) {
    if (error instanceof Blocked) throw error;
    blocked("Inbox delivery unconfirmed. Check T3 Workflows, cf-proof and the CLI, then retry with the same receipt");
  }
}

function projectActions(inbox) {
  const script = fileURLToPath(import.meta.url);
  if (!/^[A-Za-z0-9 _.:/\\-]+$/.test(script)) blocked("install the bridge at a shell-safe path");
  const action = (name, flags, icon = "play") => ({ name,
    command: `node "${script}" --current-thread ${flags}`, icon,
    ...(flags.includes("--watch") ? { stopOnSettle: true } : {}),
  });
  return { scripts: [
    action("CF · Current mission", "--mission --summary"), action("CF · Checkpoint status", "--status --json"),
    action("CF · Follow proof", "--status --watch 3600"), action("CF · Run First Proof", "--proof", "test"),
    ...(inbox ? [
      action("CF · Send recorded result to Inbox", "--status --inbox"),
      action("CF · Follow results in Inbox", "--status --inbox --watch 3600"),
    ] : []),
  ] };
}

export const quietCheckpoint = (stamp, generation, sequence, now) =>
  !!stamp && stamp.generation === generation && stamp.sequence === sequence
    && now >= stamp.at && now - stamp.at < 15000;

export const pollDelay = (prior, unchanged, remaining) =>
  Math.max(0, Math.min(remaining, unchanged ? Math.min(6000, prior * 2) : 1500));
async function followCheckpoint(args, registration, firstSnapshot) {
  const seconds = Number(args.watch);
  if (!args.url || !Number.isSafeInteger(seconds) || seconds < 1 || seconds > 3600)
    blocked("watch requires live loopback intake and an integer duration of 1 to 3600 seconds");
  const deadline = Date.now() + seconds * 1000;
  let previous = "", completedGeneration = "";
  let initialGeneration, lastGeneration, stamp, inboxKey, interval = 1500;
  do {
    let line, generation;
    try {
      const value = firstSnapshot ?? await readLocalSnapshot(args.url, args["session-file"], registration);
      firstSnapshot = undefined;
      const record = await resolveCheckpoint(value, registration);
      initialGeneration ??= record.generation;
      generation = record.generation;
      if (quietCheckpoint(stamp, generation, value.snapshotSequence, performance.now())) line = previous;
      else {
        stamp = undefined;
        const status = args.status || completedGeneration === generation;
        const result = await proofResult({ ...args, status }, registration, record);
        line = feedbackLine(record, result);
        if (["CAUGHT", "MISSED", "SKIPPED"].includes(result.status)) {
          completedGeneration = generation;
          if (args.inbox && result.status !== "SKIPPED") {
            const key = generation + result.status + result.receiptSha;
            if (key !== inboxKey) await sendInbox(args, record, result);
            inboxKey = key;
          }
          stamp = { generation, sequence: value.snapshotSequence, at: performance.now() };
        }
        if (!args.status && generation !== initialGeneration)
          await notifyOnce(args, registration, record, result, line);
      }
    } catch (error) {
      stamp = undefined;
      if (args.inbox && error instanceof Blocked && error.message.includes("Inbox")) throw error;
      const reason = error instanceof Blocked ? error.message : "proof or checkpoint is temporarily unavailable";
      line = `First Proof NO_CURRENT_PROOF · ${reason}`;
    }
    if (line !== previous) process.stdout.write(`${line}\n`);
    interval = pollDelay(interval, generation && generation === lastGeneration && line === previous, deadline - Date.now());
    lastGeneration = generation;
    previous = line;
    if (interval) await delay(interval);
  } while (Date.now() < deadline);
}
async function main() {
  const strings = ["environment-id", "project-id", "thread-id", "worktree", "snapshot", "url", "session-file",
    "checkpoint-store", "factory", "watch", "inbox-home", "notify-home", "t3", "bind-mission", "python", "typescript-manifest", "native-manifest"];
  const flags = ["project-actions", "inbox", "strict-spec", "current-thread", "repair", "proof", "status", "mission", "summary", "json"];
  const options = (keys, type) => Object.fromEntries(keys.map(key => [key, { type }]));
  const { values: args } = parseArgs({ options: { ...options(strings, "string"), ...options(flags, "boolean"), help: { type: "boolean", short: "h" } } });
  if (args.help) return console.log(`Usage: node t3_checkpoint_projection.mjs --environment-id ID --worktree PATH
  --project-actions [--inbox] prints importable T3 actions
  --status --inbox [--inbox-home PATH] [--watch SECONDS] sends only recorded proof results
  --project-id ID --thread-id ID | --current-thread (live T3 terminal)
  --snapshot PATH | --url http://127.0.0.1:PORT --session-file PATH
  --proof | --status [--json] | --watch SECONDS | --mission [--summary] | --bind-mission FEATURE
  --python PATH | --native-manifest PATH | --typescript-manifest PATH
  --notify-home PATH with --watch for feedback or --repair for one test repair`);
  if (args["project-actions"]) {
    if (Object.keys(args).some(k => !["project-actions", "inbox"].includes(k)))
      blocked("project-actions is a standalone export");
    return console.log(JSON.stringify(projectActions(args.inbox), null, 2));
  }
  const currentThread = args["current-thread"];
  if (currentThread) {
    args.worktree ??= process.cwd();
    args.url ??= process.env.CF_T3_URL;
    args["environment-id"] ??= process.env.CF_T3_ENVIRONMENT_ID;
    args["session-file"] ??= process.env.CF_T3_SESSION_FILE;
  }
  if (args.inbox && (!currentThread || !args.status || args.proof || args.json || args.repair
    || args["notify-home"] || !(args["inbox-home"] ?? process.env.CF_T3_HOME)))
    blocked("Inbox requires --current-thread --status and CF_T3_HOME or --inbox-home");
  const registration = {
    environmentId: args["environment-id"], projectId: args["project-id"],
    threadId: currentThread ? process.env.T3CODE_THREAD_ID : args["thread-id"], worktree: args.worktree,
  };
  if (currentThread && (args.snapshot !== undefined || args["thread-id"] !== undefined
    || args["project-id"] !== undefined || !identifier(registration.threadId)))
    blocked("current-thread requires live intake and T3CODE_THREAD_ID without explicit project or thread IDs");
  if (![registration.environmentId, registration.threadId].every(identifier)
    || [".", ".."].includes(registration.threadId) || (!currentThread && !identifier(registration.projectId))
    || !registration.worktree
    || (args.snapshot ? args.url || args["session-file"] : !args.url || !args["session-file"]))
    blocked("supply registration plus --snapshot or --url with --session-file");
  if (args.repair && (!currentThread || !args["notify-home"] || args.watch !== undefined
    || args.proof || args.status || args.mission || args["bind-mission"] !== undefined
    || args.python || args["native-manifest"] || args["typescript-manifest"]
    || registration.threadId.startsWith("-"))) blocked("repair requires a dedicated live T3 action");
  if (!args.repair && args["notify-home"] && (args.watch === undefined || args.status))
    blocked("feedback delivery requires an explicitly enabled live watch");
  const wantsMission = args.mission || args["bind-mission"] !== undefined;
  if (args.summary && !wantsMission) blocked("summary requires a mission read or bind");
  if (args.json && (!args.status || args.proof || args.watch !== undefined))
    blocked("JSON status requires a one-shot read-only checkpoint status");
  if ((args["strict-spec"] && args["bind-mission"] === undefined)
    || (wantsMission && (!args.url || args.watch !== undefined || args.proof || args.status
    || (args.mission && args["bind-mission"] !== undefined))))
    blocked("mission requires a live, one-shot checkpoint read or bind");
  let initialSnapshot;
  if (currentThread) {
    registration.worktree = (await linkedWorktree(registration.worktree)).root;
    initialSnapshot = await readLocalSnapshot(args.url, args["session-file"], registration);
    registration.projectId = initialSnapshot?.projection?.thread?.projectId;
    registeredProjection(initialSnapshot, registration);
  }
  if (args.watch !== undefined) return followCheckpoint(args, registration, initialSnapshot);
  const snapshot = args.snapshot
    ? JSON.parse(await readFile(args.snapshot, "utf8"))
    : initialSnapshot ?? await readLocalSnapshot(args.url, args["session-file"], registration);
  const record = await resolveCheckpoint(snapshot, registration);
  if (args.repair) return repairThread(args, registration, record);
  // proofResult revalidates after reading. Preflight writes and standalone exports too.
  const readOnly = (args.mission || args.status) && !args.proof && args["bind-mission"] === undefined;
  if (args.url && !readOnly && (await current(args, registration)).generation !== record.generation)
    blocked("checkpoint changed during resolution");
  const result = wantsMission || args.proof || args.status ? await proofResult(args, registration, record) : record;
  if (args.inbox) return console.log(feedbackLine(record, result), "· T3 Inbox run", await sendInbox(args, record, result));
  if (args.summary && typeof result.operator_summary !== "string") blocked("mission summary requires a compatible FactoryLine");
  const output = args.json ? JSON.stringify(checkpointStatus(record, result))
    : args.proof || args.status ? feedbackLine(record, result)
    : args.summary ? result.operator_summary : JSON.stringify(result);
  process.stdout.write(output + "\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => {
    // Transport, credential, parser and Git errors can contain raw input or subprocess output.
    const message = error instanceof Blocked ? error.message : "projection read or checkpoint resolution failed";
    process.stderr.write(`T3 checkpoint blocked: ${message}\n`);
    process.exitCode = 2;
  });
}
