import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, realpath, rmdir, unlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const hash = (value) => createHash("sha256").update(value).digest("hex");
const identifier = (value) => typeof value === "string" && /^[A-Za-z0-9._:%-]{1,1024}$/.test(value);
const commitId = (value) => /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(value);
class Blocked extends Error {}
const blocked = (reason) => { throw new Blocked(reason); };

function git(root, ...args) {
  // Ignore repository and index overrides inherited from the caller.
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^GIT_/i.test(key)));
  return execFileSync("git", ["-C", root, ...args], {
    env: { ...env, GIT_NO_REPLACE_OBJECTS: "1" },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 5000,
  }).trim();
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
  const p = snapshot?.projection;
  const thread = p?.thread;
  if (!Number.isSafeInteger(snapshot?.snapshotSequence) || snapshot.snapshotSequence < 0
    || snapshot.hasMoreHistory === true || thread?.id !== threadId
    || thread.projectId !== projectId || thread.deletedAt !== null) {
    blocked("expected a full snapshot for the registered thread");
  }
  if (![p.runs, p.checkpoints, p.checkpointScopes].every(Array.isArray)) {
    blocked("expected a full snapshot for the registered thread");
  }
  // The pinned public release has no request-correlated rewind completion marker.
  if (thread.rollbackRequestId !== undefined || thread.rollbackCompletedRequestId !== undefined) {
    blocked("rewind requires event-stream reconciliation");
  }
  return p;
}

function requireCurrentHistory({ checkpoints, runs }) {
  if (checkpoints.some((cp) => cp.status === "stale") || runs.some((run) => run.status === "rolled_back")) {
    blocked("snapshot contains rewound checkpoint history");
  }
}

async function linkedWorktree(worktree, thread = {}) {
  const root = await canonicalPath(worktree);
  // A T3 project opened directly on a linked Git worktree has no T3-managed
  // worktreePath. Its canonical root checkpoint scope is still authoritative.
  if (thread.worktreePath != null && await canonicalPath(thread.worktreePath) !== root) {
    blocked("snapshot does not target the registered worktree");
  }
  const top = await canonicalPath(git(root, "rev-parse", "--show-toplevel"));
  const gitDir = await canonicalPath(git(root, "rev-parse", "--absolute-git-dir"));
  const common = await canonicalPath(git(root, "rev-parse", "--path-format=absolute", "--git-common-dir"));
  if (top !== root || gitDir === common) blocked("registered path must be a linked Git worktree");
  return { root, gitDir, common };
}

function latestCompletedRun(runs, threadId) {
  const ordinal = Math.max(0, ...runs.map((run) => run.ordinal));
  const latest = runs.filter((run) => run.ordinal === ordinal);
  const run = latest[0];
  if (!Number.isSafeInteger(ordinal) || ordinal < 1 || latest.length !== 1 || run.threadId !== threadId
    || run.status !== "completed" || ![run.id, run.checkpointId, run.activeAttemptId].every(identifier)
    || !Number.isFinite(Date.parse(run.completedAt))) {
    blocked("latest run is missing, active, or does not have a checkpoint");
  }
  return run;
}

async function rootCheckpointScope(checkpointScopes, threadId, root) {
  const scopes = checkpointScopes.filter((scope) => scope.kind === "root_run");
  const scope = scopes[0];
  if (scopes.length !== 1 || scope.threadId !== threadId || !identifier(scope.id)
    || checkpointScopes.some((item) => item.repositoryPath !== undefined)
    || await canonicalPath(scope.cwd) !== root) {
    blocked("expected one root checkpoint scope in the registered worktree");
  }
  return scope;
}

function exactCheckpoint(checkpoints, scope, ordinal) {
  const matches = checkpoints.filter((cp) => cp.scopeId === scope.id && cp.ordinalWithinScope === ordinal);
  const cp = matches[0];
  if (matches.length !== 1 || cp.threadId !== scope.threadId || cp.status !== "ready"
    || !identifier(cp.id) || cp.ref !== checkpointRef(scope.id, ordinal)) {
    blocked("required checkpoint missing, stale, or ambiguous");
  }
  return cp;
}

export async function resolveCheckpoint(snapshot, registration) {
  const { environmentId, projectId, threadId, worktree } = registration;
  const p = registeredProjection(snapshot, registration);
  requireCurrentHistory(p);
  const { root, gitDir, common } = await linkedWorktree(worktree, p.thread);
  const run = latestCompletedRun(p.runs, threadId);
  const scope = await rootCheckpointScope(p.checkpointScopes, threadId, root);
  const end = exactCheckpoint(p.checkpoints, scope, run.ordinal);
  const base = exactCheckpoint(p.checkpoints, scope, run.ordinal - 1);
  if (end.id !== run.checkpointId || end.runId !== run.id || end.appRunOrdinal !== run.ordinal) {
    blocked("endpoint checkpoint does not belong to the latest run");
  }
  const baseCommit = git(root, "rev-parse", "--verify", `${base.ref}^{commit}`);
  const candidateCommit = git(root, "rev-parse", "--verify", `${end.ref}^{commit}`);
  if (!commitId(baseCommit) || !commitId(candidateCommit)) blocked("invalid checkpoint commit");
  // Match the native T3 First Proof worker before any rewind.
  const generation = hash(JSON.stringify([
    environmentId, projectId, threadId, root, gitDir, common, run.id, run.activeAttemptId,
    null, base.id, end.id, base.ref, end.ref, baseCommit, candidateCommit,
  ]));
  return {
    schema: "factory.t3-checkpoint.v1",
    environment_id: environmentId,
    project_id: projectId,
    thread_id: threadId,
    worktree: root,
    run_id: run.id,
    checkpoint_id: end.id,
    generation,
    base_commit: baseCommit,
    candidate_commit: candidateCommit,
  };
}

async function readLocalSnapshot(address, sessionFile, registration) {
  const url = new URL(address);
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || !url.port || url.username
    || url.password || url.pathname !== "/" || url.search || url.hash) {
    blocked("live intake requires a loopback HTTP origin with explicit port");
  }
  const read = async (route, headers) => {
    const response = await fetch(new URL(route, url), {
      headers, redirect: "error", signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) blocked(`T3 snapshot request returned HTTP ${response.status}`);
    return response.json();
  };
  // Pin the first-party v2 contract before loading or sending any session credential.
  const descriptor = await read("/.well-known/t3/environment");
  if (descriptor.serverVersion !== "0.1.14" || descriptor.orchestrationProtocolVersion !== 2
    || descriptor.environmentId !== registration.environmentId) blocked("T3 environment or version mismatch");

  const session = await canonicalPath(sessionFile);
  const path = relative(await canonicalPath(registration.worktree), session);
  if (!isAbsolute(path) && path !== ".." && !path.startsWith(`..${sep}`)) {
    blocked("session file must be outside the project worktree");
  }
  const storage = JSON.parse(await readFile(session, "utf8"));
  if (!storage.origins?.some((origin) => origin.origin === url.origin)) {
    blocked("session file is not bound to this origin");
  }
  const cookies = storage.cookies?.filter((entry) =>
    entry.domain === url.hostname && entry.path === "/" && !entry.secure
    && new RegExp(`^t3_session_${url.port}(?:_[a-f0-9]+)?$`).test(entry.name)
    && typeof entry.value === "string" && /^[A-Za-z0-9._~%+-]+$/.test(entry.value)
  ) ?? [];
  if (cookies.length !== 1) blocked("expected one T3 session cookie for this loopback port");
  const { name, value } = cookies[0];
  return read(`/api/orchestration/threads/${encodeURIComponent(registration.threadId)}`, {
    "x-t3-orchestration-protocol": "2",
    Cookie: `${name}=${value}`,
  });
}

async function proofResult(args, registration, record) {
  const scratch = await mkdtemp(join(tmpdir(), "cf-t3-checkpoint-"));
  const input = join(scratch, "checkpoint.json");
  try {
    await writeFile(input, JSON.stringify(record), { flag: "wx", mode: 0o600 });
    const command = ["first-proof", "--root", registration.worktree, "--t3-checkpoint", input, "--json"];
    if (args["checkpoint-store"]) command.push("--checkpoint-store", args["checkpoint-store"]);
    if (args.status) command.push("--checkpoint-status");
    if (args.mission) command.push("--current-mission");
    if (args["bind-mission"] !== undefined) command.push("--checkpoint-mission", args["bind-mission"]);
    if (args["strict-spec"]) command.push("--require-strict-spec");
    for (const key of ["python", "typescript-manifest", "native-manifest"]) {
      if (args[key] !== undefined) command.push(`--${key}`, args[key]);
    }
    const output = execFileSync(args.factory ?? "factory", command, {
      encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 180000,
      maxBuffer: 8 * 1024 * 1024,
    });
    const receipt = JSON.parse(output);
    if (args.url) {
      const fresh = await resolveCheckpoint(
        await readLocalSnapshot(args.url, args["session-file"], registration), registration,
      );
      if (fresh.generation !== record.generation) blocked("checkpoint changed during proof");
    }
    if (args.mission || args["bind-mission"] !== undefined) {
      if (receipt.schema !== "factory.t3-mission.v1" || receipt.generation !== record.generation
        || receipt.thread_id !== registration.threadId || receipt.identity !== "local-checkpoint"
        || receipt.candidate_commit !== record.candidate_commit || receipt.authority !== "advisory") {
        blocked("Mission does not match the current checkpoint");
      }
      return receipt;
    }
    if (receipt.checkpoint?.generation !== record.generation
      || !["CAUGHT", "MISSED", "SKIPPED", "INCOMPLETE", "STALE", "NO_CURRENT_PROOF"].includes(receipt.status)) {
      blocked("First Proof receipt does not match the checkpoint");
    }
    return { status: receipt.status, receiptSha: receipt.receipt_sha256 };
  } finally {
    await unlink(input).catch((error) => { if (error?.code !== "ENOENT") throw error; });
    await rmdir(scratch);
  }
}

function feedbackLine(record, result) {
  const receipt = /^[a-f0-9]{64}$/.test(result.receiptSha ?? "") ? result.receiptSha : "none";
  const note = result.status === "MISSED" ? " · the test passed with its function deliberately broken" : "";
  return `First Proof ${result.status}${note} · run ${record.run_id} · checkpoint ${record.checkpoint_id} · receipt ${receipt}`;
}

function safeLine(value) {
  return typeof value === "string" ? value.replace(/[\p{Cc}\p{Cf}]/gu, " ").trim().slice(0, 250) : "";
}

function missionDecisionLines(decision) {
  if (!decision) return [];
  const oracle = decision.oracle_replay;
  const signed = decision.state === "active" && oracle?.state === "verified";
  const lines = [`Decisions · ${safeLine(decision.state)}${signed ? " · signed replay verified" : ""}`];
  const next = safeLine(oracle?.next_action);
  if (next) lines.push(`  ${next}`);
  const review = decision.shadow_review;
  if (decision.state === "active" && review?.state === "recorded") {
    lines.push(`  Shadow review recorded · owner review required · ${safeLine(review.receipt_path)}`);
  }
  return lines;
}

function missionDeliveryLines(delivery) {
  if (!delivery) return [];
  const labels = {
    verified: "mobile evidence verified",
    awaiting_evidence: "waiting for exports and checks",
    drifted: "candidate changed",
    blocked: "evidence needs review",
  };
  const label = Object.hasOwn(labels, delivery.state) ? labels[delivery.state] : "status unavailable";
  const lines = [`Release evidence · ${label}`];
  const receipt = delivery.state === "verified" ? safeLine(delivery.receipt_path) : "";
  if (receipt) lines.push(`  Receipt ${receipt}`);
  lines.push("  Next: factory appforge next --root .");
  return lines;
}

export function formatMissionSummary(mission) {
  return [
    `Mission ${safeLine(mission.feature) || "unbound"} · checkpoint ${safeLine(mission.candidate_commit).slice(0, 8)}`,
    `First Proof · ${safeLine(mission.feedback?.status) || "pending"}`,
    ...missionDecisionLines(mission.decision_proof),
    ...missionDeliveryLines(mission.delivery_proof),
  ].join("\n");
}

async function notifyOnce(args, registration, record, result, line) {
  if (!args["notify-home"] || !["CAUGHT", "MISSED"].includes(result.status)
    || !/^[a-f0-9]{64}$/.test(result.receiptSha ?? "")) return;
  const home = await canonicalPath(args["notify-home"]);
  const environment = (await readFile(join(home, "userdata", "environment-id"), "utf8")).trim();
  if (environment !== registration.environmentId) blocked("notification environment mismatch");
  const directory = resolve(args["checkpoint-store"] ?? join(homedir(), ".factoryline", "t3-checkpoints"));
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const claim = join(directory, `${result.receiptSha}.feedback`);
  try {
    await writeFile(claim, `pending ${record.generation}\n`, { flag: "wx", mode: 0o600 });
  } catch (error) {
    if (error?.code !== "EEXIST") throw error;
    if ((await readFile(claim, "utf8")).startsWith("sent ")) return;
    blocked("feedback delivery is pending reconciliation");
  }
  try {
    const fresh = await resolveCheckpoint(
      await readLocalSnapshot(args.url, args["session-file"], registration), registration,
    );
    if (fresh.generation !== record.generation) blocked("checkpoint changed before feedback");
  } catch (error) {
    await unlink(claim);
    throw error;
  }
  execFileSync(args.t3 ?? "t3", ["thread", "send", "--base-dir", home, registration.threadId,
    `${line}. Record this evidence in the thread without editing or dispatching work.`],
  { stdio: "ignore", timeout: 15000 });
  await writeFile(claim, `sent ${record.generation}\n`, { mode: 0o600 });
}
async function followCheckpoint(args, registration) {
  const seconds = Number(args.watch);
  if (!args.url || !Number.isSafeInteger(seconds) || seconds < 1 || seconds > 3600) {
    blocked("watch requires live loopback intake and an integer duration of 1 to 3600 seconds");
  }
  const deadline = Date.now() + seconds * 1000;
  let previous = "";
  let completedGeneration = "";
  let initialGeneration;
  do {
    let line;
    try {
      const value = await readLocalSnapshot(args.url, args["session-file"], registration);
      const record = await resolveCheckpoint(value, registration);
      initialGeneration ??= record.generation;
      const result = await proofResult(
        { ...args, status: args.status || completedGeneration === record.generation },
        registration, record,
      );
      if (["CAUGHT", "MISSED", "SKIPPED"].includes(result.status)) {
        completedGeneration = record.generation;
      }
      line = feedbackLine(record, result);
      if (!args.status && record.generation !== initialGeneration) {
        await notifyOnce(args, registration, record, result, line);
      }
    } catch (error) {
      const reason = error instanceof Blocked ? error.message : "proof or checkpoint is temporarily unavailable";
      line = `First Proof NO_CURRENT_PROOF · ${reason}`;
    }
    if (line !== previous) process.stdout.write(`${line}\n`);
    previous = line;
    if (Date.now() < deadline) await delay(1500);
  } while (Date.now() < deadline);
}
async function main() {
  const { values: args } = parseArgs({
    options: {
      ...Object.fromEntries(
        ["environment-id", "project-id", "thread-id", "worktree", "snapshot", "url", "session-file",
          "checkpoint-store", "factory", "watch", "notify-home", "t3", "bind-mission", "python", "typescript-manifest", "native-manifest"].map((key) => [key, { type: "string" }]),
      ),
      help: { type: "boolean", short: "h" },
      "strict-spec": { type: "boolean" },
      "current-thread": { type: "boolean" },
      proof: { type: "boolean" },
      status: { type: "boolean" },
      mission: { type: "boolean" },
      summary: { type: "boolean" },
    },
  });
  if (args.help) {
    process.stdout.write([
      "Usage: node t3_checkpoint_projection.mjs --environment-id ID --project-id ID --thread-id ID --worktree PATH",
      "  --snapshot PATH | --url http://127.0.0.1:PORT --session-file PATH",
      "  With live intake, --current-thread replaces --project-id and --thread-id in a T3 terminal.",
      "  --proof | --status | --watch SECONDS | --mission | --bind-mission FEATURE",
      "  Add --summary to read mission evidence in the T3 terminal.",
      "  Proof selection: --python PATH | --native-manifest PATH | --typescript-manifest PATH",
      "  Live watch can send advisory feedback with --notify-home PATH.",
      "",
    ].join("\n"));
    return;
  }
  const currentThread = args["current-thread"];
  const registration = {
    environmentId: args["environment-id"], projectId: args["project-id"],
    threadId: currentThread ? process.env.T3CODE_THREAD_ID : args["thread-id"], worktree: args.worktree,
  };
  if (currentThread && (args.snapshot !== undefined || args["thread-id"] !== undefined
    || args["project-id"] !== undefined || !identifier(registration.threadId))) {
    blocked("current-thread requires live intake and T3CODE_THREAD_ID without explicit project or thread IDs");
  }
  if (![registration.environmentId, registration.threadId].every(identifier)
    || [".", ".."].includes(registration.threadId)
    || (!currentThread && !identifier(registration.projectId))
    || !registration.worktree
    || (args.snapshot ? args.url || args["session-file"] : !args.url || !args["session-file"])) {
    blocked("supply registration plus --snapshot or --url with --session-file");
  }
  if (args["notify-home"] && (args.watch === undefined || args.status)) {
    blocked("feedback delivery requires an explicitly enabled live watch");
  }
  const wantsMission = args.mission || args["bind-mission"] !== undefined;
  if (args.summary && !wantsMission) blocked("summary requires a mission read or bind");
  if ((args["strict-spec"] && args["bind-mission"] === undefined)
    || (wantsMission && (!args.url || args.watch !== undefined || args.proof || args.status
    || (args.mission && args["bind-mission"] !== undefined)))) {
    blocked("mission requires a live, one-shot checkpoint read or bind");
  }
  let initialSnapshot;
  if (currentThread) {
    const { root } = await linkedWorktree(registration.worktree);
    registration.worktree = root;
    initialSnapshot = await readLocalSnapshot(args.url, args["session-file"], registration);
    registration.projectId = initialSnapshot?.projection?.thread?.projectId;
    registeredProjection(initialSnapshot, registration);
  }
  if (args.watch !== undefined) return followCheckpoint(args, registration);
  const snapshot = args.snapshot
    ? JSON.parse(await readFile(args.snapshot, "utf8"))
    : initialSnapshot ?? await readLocalSnapshot(args.url, args["session-file"], registration);
  const record = await resolveCheckpoint(snapshot, registration);
  if (args.url) {
    const current = await resolveCheckpoint(
      await readLocalSnapshot(args.url, args["session-file"], registration), registration,
    );
    if (current.generation !== record.generation) blocked("checkpoint changed during resolution");
  }
  if (wantsMission) {
    const mission = await proofResult(args, registration, record);
    process.stdout.write(`${args.summary ? formatMissionSummary(mission) : JSON.stringify(mission)}\n`);
  } else if (args.proof || args.status) {
    const result = await proofResult(args, registration, record);
    process.stdout.write(`${feedbackLine(record, result)}\n`);
  } else {
    process.stdout.write(`${JSON.stringify(record)}\n`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => {
    // Transport, credential, parser and Git errors can contain raw input or subprocess output.
    const message = error instanceof Blocked ? error.message : "projection read or checkpoint resolution failed";
    process.stderr.write(`T3 checkpoint blocked: ${message}\n`);
    process.exitCode = 2;
  });
}
