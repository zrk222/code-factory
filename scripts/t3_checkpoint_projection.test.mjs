import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { resolveCheckpoint } from "./t3_checkpoint_projection.mjs";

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
  assert.deepEqual(await resolveCheckpoint({ ...snapshot, snapshotSequence: 11 }, registration), receipt);
  const registeredProject = structuredClone(snapshot);
  registeredProject.projection.thread.worktreePath = null;
  assert.deepEqual(await resolveCheckpoint(registeredProject, registration), receipt);
  await assert.rejects(
    resolveCheckpoint({ ...snapshot, hasMoreHistory: true }, registration), /full snapshot/,
  );

  const reject = async (mutate, match) => {
    const changed = structuredClone(snapshot);
    mutate(changed.projection);
    await assert.rejects(resolveCheckpoint(changed, registration), match);
  };
  await reject((p) => { p.thread.worktreePath = sibling; }, /does not target/);
  await reject((p) => { p.thread.rollbackRequestId = "rewind:1"; }, /rewind requires/);
  await reject((p) => { p.runs[0].status = "rolled_back"; }, /rewound/);
  await reject((p) => { p.checkpoints[1].status = "stale"; }, /rewound/);
  await reject((p) => { p.checkpoints.pop(); }, /missing, stale, or ambiguous/);
  await reject((p) => { p.checkpoints.shift(); }, /missing, stale, or ambiguous/);
  await reject((p) => { p.checkpoints[1].ref = p.checkpoints[0].ref; }, /missing, stale, or ambiguous/);
  await reject((p) => { p.checkpoints[1].runId = "run:other"; }, /does not belong/);
  await reject((p) => { p.runs.push({ ...run, ordinal: 2, status: "running" }); }, /latest run/);
  git(worktree, "update-ref", "-d", snapshot.projection.checkpoints[1].ref);
  await assert.rejects(resolveCheckpoint(snapshot, registration));
});
