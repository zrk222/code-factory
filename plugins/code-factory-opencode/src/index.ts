import { type Plugin, tool } from "@opencode-ai/plugin";
import { createHash, randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { lstat, mkdir, open, realpath, rename, unlink } from "node:fs/promises";
import { basename, delimiter, isAbsolute, join, relative, resolve, sep } from "node:path";
import { readinessArgs, readinessReport } from "../../muse-code-factory-audit/mcp/readiness.mjs";
import {
  LANES,
  type Lane,
  type Result,
  audit,
  findings,
  runCommand,
  summary,
} from "@factoryline/proof-client";

type Observation = { results: Result[]; revision: number };
type MessageUsage = { input: number; output: number };
type SessionUsage = Map<string, MessageUsage>;

function validTokenCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function samePath(left: string, right: string): boolean {
  return process.platform === "win32"
    ? left.toLowerCase() === right.toLowerCase()
    : left === right;
}

function normalizePathForCompare(value: string): string {
  return process.platform === "win32" ? value.toLowerCase() : value;
}

async function writeUsage(root: string, snapshot: string): Promise<boolean> {
  const directory = join(root, ".factory");
  const destination = join(directory, "opencode-usage.json");
  const temporary = join(directory, `opencode-usage-${randomUUID()}.tmp`);
  let created = false;
  try {
    await mkdir(directory, { recursive: true });
    if (!(await lstat(directory)).isDirectory() || !samePath(await realpath(directory), directory)) return false;
    const existing = await lstat(destination).catch((error) => {
      if (error.code !== "ENOENT") throw error;
      return undefined;
    });
    if (existing && (!existing.isFile() || existing.isSymbolicLink())) return false;
    const file = await open(temporary, "wx", 0o600);
    created = true;
    try {
      await file.writeFile(snapshot);
    } finally {
      await file.close();
    }
    await rename(temporary, destination);
    return true;
  } catch {
    return false;
  } finally {
    if (created) await unlink(temporary).catch(() => undefined);
  }
}

function usageObserver(root: string) {
  const sessions = new Map<string, SessionUsage>();
  let lastRecorded = "";
  let writes = Promise.resolve();
  return async (event: any): Promise<void> => {
    const info = event.properties?.info;
    if (event.type === "message.updated" && info?.role === "assistant") {
      const { sessionID, id, tokens } = info;
      if (typeof sessionID !== "string" || typeof id !== "string" || !sessionID || !id ||
          !validTokenCount(tokens?.input) || !validTokenCount(tokens?.output)) return;
      if (!sessions.has(sessionID)) {
        if (sessions.size >= 100) return;
        sessions.set(sessionID, new Map());
      }
      const messages = sessions.get(sessionID)!;
      if (messages.size < 10_000 || messages.has(id)) {
        messages.set(id, { input: tokens.input, output: tokens.output });
      }
    }
    if (event.type === "session.deleted") sessions.delete(info?.id);
    if (event.type !== "session.idle") return;
    const sessionID = event.properties?.sessionID;
    const messages = sessions.get(sessionID);
    if (!messages?.size) return;
    let input = 0;
    let output = 0;
    for (const usage of messages.values()) {
      input += usage.input;
      output += usage.output;
    }
    if (!validTokenCount(input) || !validTokenCount(output)) return;
    const counts = { schema: "factory.live.opencode-usage.v1", input_tokens: input,
      output_tokens: output, messages: messages.size };
    const key = JSON.stringify([sessionID, counts]);
    writes = writes.then(async () => {
      if (key === lastRecorded) return;
      if (await writeUsage(root, JSON.stringify({ ...counts, updated_at: new Date().toISOString() }))) {
        lastRecorded = key;
      }
    });
    await writes;
  };
}
type ReadinessPending = {
  revision: number;
  controller: AbortController;
  waiters: Set<AbortSignal>;
  promise: Promise<ReturnType<typeof readinessReport>>;
};
type ReadinessObservation = {
  revision: number;
  pending?: ReadinessPending;
  report?: ReturnType<typeof readinessReport>;
};
type State = {
  root: string;
  observations: Map<string, Observation>;
  readiness: Map<string, ReadinessObservation>;
  running: Set<string>;
  pending: Set<string>;
  idle: Set<string>;
  automatic?: { sessionID: string; controller: AbortController };
  fingerprints: Map<string, string>;
  notifications: Map<string, string>;
  revision: number;
  busy: boolean;
};
type Options = Record<string, unknown>;
const PROGRESS_GUIDANCE = {
  LOCAL_PACKAGE_READY: "Hand the local package receipt to the release owner.",
  WAITING_FOR_HUMAN: "Ask the authorized human to resolve the checkpoint before continuing.",
  BLOCKED: "Inspect the persisted release gate and report what is blocking progress.",
  stale: "Inspect the current inputs before relying on earlier progress.",
  not_started: "No persisted intent has been started for this feature.",
  INCOMPLETE: "Current persisted intent could not be verified.",
};
const PROGRESS_CHECKPOINTS = tool.schema.enum([
  "author_spec", "architecture_contract", "architecture_approval", "implementation_fill",
  "decision_goldens", "scrutiny_floor", "nfr_conflict",
]);
type ProgressView = {
  state: keyof typeof PROGRESS_GUIDANCE;
  checkpoint?: string;
};
type Progress = {
  feature: string;
  command: string;
  latest?: ProgressView;
  inFlight?: Promise<ProgressView>;
  nextIdleRead: number;
  lastNotice?: string;
  sessions: Set<string>;
};
type AuditContext = {
  sessionID: string;
  directory: string;
  worktree?: string;
  abort: AbortSignal;
  ask: (request: any) => Promise<void>;
  metadata: (value: { title: string }) => void;
};

function makeState(root: string): State {
  return {
    root,
    observations: new Map(),
    readiness: new Map(),
    running: new Set(),
    pending: new Set(),
    idle: new Set(),
    fingerprints: new Map(),
    notifications: new Map(),
    revision: 0,
    busy: false,
  };
}

function makeText(state: State) {
  return (sessionID: string): string => {
    const observation = state.observations.get(sessionID);
    const auditSummary = summary(
      observation?.results || [],
      observation ? observation.revision !== state.revision : false,
    );
    const readiness = state.readiness.get(sessionID);
    if (!readiness || !readiness.report) return auditSummary;
    if (readiness.revision !== state.revision) return auditSummary + "\nRecent local proof history: STALE.";
    const report = readiness.report;
    if (report?.schema !== "factory.project-readiness.v1") return auditSummary + "\nRecent local proof history: INCOMPLETE.";
    return `${auditSummary}\nRecent local proof history: ${report.caught}/${report.attempted} caught; next: ${report.next_action}; readiness receipt: ${report.receipt_sha256}. ` +
      "Historical observations do not establish verification of current changes or release approval.";
  };
}

function commandFor(options: Options, name: string, fallback: string): string {
  const value = options[name];
  return typeof value === "string" ? value : fallback;
}

function invalidate(state: State): void {
  state.revision += 1;
  state.automatic?.controller.abort();
}

function isSourceFile(root: string, file: string): boolean {
  let resolvedRoot = root;
  try {
    resolvedRoot = realpathSync(root);
  } catch {
    // Keep provided root if unavailable.
  }
  const candidate = isAbsolute(file) ? file : resolve(resolvedRoot, file);
  let resolvedFile = candidate;
  try {
    resolvedFile = realpathSync(candidate);
  } catch {
    // Deleted or not-yet-created files fall back to the lexically resolved path.
  }
  const rel = relative(normalizePathForCompare(resolvedRoot), normalizePathForCompare(resolvedFile));
  if (!rel || rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) return false;
  const normalized = rel.replace(/\\/g, "/");
  // A counter flush must not invalidate the audit it measured.
  if (normalized === ".factory/opencode-usage.json" || normalized === "./.factory/opencode-usage.json") return false;
  if (/(?:^|\/)\.(?:factory|forge)\/(?:[^/]+\.(?:json|toml|yaml|yml)|operator\/.*)$/.test(normalized)) return true;
  return !/(?:^|\/)(?:\.factory|\.forge|\.git|node_modules|dist|build|\.opencode)(?:\/|$)/.test(
    normalized,
  );
}

function trimObservations(state: State): void {
  if (state.observations.size < 100) return;

  const oldestIdle = [...state.observations.keys()].find(
    (sessionID) => !state.running.has(sessionID),
  );
  if (!oldestIdle) return;

  state.observations.delete(oldestIdle);
  state.notifications.delete(oldestIdle);
}

async function runLane(
  state: State,
  lane: Lane,
  options: Options,
  signal?: AbortSignal,
  timeoutMs?: number,
): Promise<Result> {
  return audit(state.root, lane, {
    liveHost: "opencode",
    factory: commandFor(options, "factoryCommand", "factory"),
    forge: commandFor(options, "forgeCommand", "forge"),
    ...(signal ? { signal } : {}),
    ...(timeoutMs ? { timeoutMs } : {}),
  });
}

async function runAutomaticAudit(
  state: State,
  sessionID: string,
  options: Options,
): Promise<boolean> {
  const controller = new AbortController();
  state.automatic = { sessionID, controller };
  state.busy = true;
  trimObservations(state);
  state.running.add(sessionID);
  const observation: Observation = {
    results: [],
    revision: state.revision,
  };
  state.observations.set(sessionID, observation);

  try {
    for (const lane of Object.keys(LANES) as Lane[]) {
      if (controller.signal.aborted) break;
      observation.results.push(
        await runLane(state, lane, options, controller.signal, 60_000),
      );
    }
    return !controller.signal.aborted && observation.revision === state.revision;
  } catch {
    // Missing lanes stay visible as missing evidence in the summary.
    return false;
  } finally {
    delete state.automatic;
    state.busy = false;
    state.running.delete(sessionID);
  }
}

function evidenceTool(textFor: ReturnType<typeof makeText>) {
  return tool({
    description:
      "Read this session's CF and ForgeLine observations and last authorized readiness without running commands. Reports missing or stale evidence. Call before the final build summary.",
    args: {},
    async execute(_args, context) {
      return textFor(context.sessionID);
    },
  });
}

function findingTool(state: State) {
  return tool({
    description:
      "Read up to 20 existing audit findings for an actionable repair handoff; no source editing or execution.",
    args: {
      lane: tool.schema.enum([
        "review",
        "architecture",
        "security",
        "runtime",
        "forgeline",
      ]),
    },
    async execute({ lane }, context) {
      return findingForSession(state, lane, context.sessionID);
    },
  });
}

function findingForSession(
  state: State,
  lane: Lane,
  sessionID: string,
): string {
  const observation = state.observations.get(sessionID);
  const result = observation?.results.find((item) => item.lane === lane);
  if (!result || !observation) {
    return `${LANES[lane].label}: NOT_RUN. Run cf_audit for this lane.`;
  }

  return JSON.stringify({
    state: observation.revision !== state.revision ? "STALE" : result.state,
    candidateBinding: result.candidateBinding,
    limit: result.limit,
    findings: findings(result).slice(0, 20),
    nextAction:
      "Inspect the reported finding, repair within the agreed scope, then rerun verification. An empty list is not approval.",
  });
}

function setupConfig(config: any): void {
  config.command ??= {};
  config.command["cf-live"] ??= {
    description: "Show the live seven-brick operations panel in this worktree",
    template: "Call cf_live and show the local activity link. Report the next action. Do not start another audit.",
  };
  config.command["cf-ready"] ??= {
    description: "Check worker setup and recent proofs before starting work",
    template: "Call cf_readiness. State the worker status, repeated proof activity, and one next action. Never infer coverage or approval.",
  };
  config.command["cf-audit"] ??= {
    description:
      "Run CF and ForgeLine, inspect gaps, and include both results in your summary",
    template:
      "Use cf_audit with scope all, then cf_evidence. Report CF and ForgeLine results, missing checks, and concrete next actions. Do not equate runtime readiness, static inventory, or UNBOUND observations with passed runtime verification. $ARGUMENTS",
  };
}

function liveTool(state: State, options: Options) {
  return tool({
    description: "Attach Code Factory Live to this workspace. No checks, repairs or external services.",
    args: {},
    async execute(_args, context) {
      const root = await realpath(context.worktree || context.directory);
      if (root !== state.root) throw new Error("Session workspace differs from this plugin's workspace.");
      await context.ask({ permission: "cf_live", patterns: ["attach"], always: ["attach"],
        metadata: { workspace: root } });
      const run = await runCommand(commandFor(options, "factoryCommand", "factory"),
        ["live", "--host", "opencode", "--root", root, "--attach"],
        { root, signal: context.abort, liveHost: "opencode", timeoutMs: 12000, maxBytes: 4096 });
      const url = run.stdout.trim();
      const match = url.match(/^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})\/activity$/);
      if (run.state !== "OBSERVED" || !match || Number(match[1]) > 65535)
        return "INCOMPLETE. Check that factory live is installed and reachable.";
      return `Code Factory Live · ${url}\nTerminal: factory live --terminal --host opencode`;
    },
  });
}

function readinessTool(state: State, options: Options) {
  return tool({
    description: "Read current worker readiness, repeat proof activity and next action without starting scans.",
    args: {},
    async execute(_args, context) {
      const root = await realpath(context.worktree || context.directory);
      if (root !== state.root) throw new Error("Session workspace differs from this plugin's workspace.");
      await context.ask({
        permission: "cf_audit", patterns: ["readiness"], always: ["readiness"],
        metadata: { workspace: root, scope: "readiness" },
      });
      const revision = state.revision;
      const sessionID = context.sessionID;
      let observation = state.readiness.get(sessionID);
      if (!observation) {
        if (state.readiness.size >= 100) state.readiness.delete(state.readiness.keys().next().value!);
        observation = { revision };
        state.readiness.set(sessionID, observation);
      }
      let pending = observation.pending;
      if (!pending || pending.revision !== revision) {
        const controller = new AbortController();
        const waiters = new Set<AbortSignal>();
        const promise = runCommand(commandFor(options, "factoryCommand", "factory"),
          [...readinessArgs, root], { root, liveHost: "opencode", signal: controller.signal, timeoutMs: 10000, maxBytes: 16384 }).then(run =>
          readinessReport(run.state === "OBSERVED" ? run.exitCode : null, run.stdout));
        pending = { revision, controller, waiters, promise };
        observation.pending = pending;
        void promise.finally(() => {
          if (observation?.pending === pending) delete observation.pending;
        });
      }
      const activePending = pending;
      const onCallerAbort = () => {
        activePending.waiters.delete(context.abort);
        if (activePending.waiters.size === 0) activePending.controller.abort();
      };
      if (!context.abort.aborted) {
        activePending.waiters.add(context.abort);
        context.abort.addEventListener("abort", onCallerAbort, { once: true });
      } else if (activePending.waiters.size === 0) {
        activePending.controller.abort();
      }
      try {
        const report = await new Promise<ReturnType<typeof readinessReport> | null>((resolvePromise, rejectPromise) => {
          if (context.abort.aborted) { resolvePromise(null); return; }
          const onAbort = () => resolvePromise(null);
          context.abort.addEventListener("abort", onAbort, { once: true });
          activePending.promise.then(
            value => { context.abort.removeEventListener("abort", onAbort); resolvePromise(value); },
            error => { context.abort.removeEventListener("abort", onAbort); rejectPromise(error); },
          );
        });
        if (report === null || context.abort.aborted) {
          return JSON.stringify({ status: "INCOMPLETE", release_approval: false });
        }
        if (revision !== state.revision) return JSON.stringify({ status: "STALE", release_approval: false });
        observation.revision = revision;
        observation.report = report;
        return JSON.stringify(report);
      } finally {
        context.abort.removeEventListener("abort", onCallerAbort);
        activePending.waiters.delete(context.abort);
      }
    },
  });
}

async function configuredProgress(root: string): Promise<Progress | undefined> {
  const feature = process.env.CODE_FACTORY_OPENCODE_PROGRESS_FEATURE ?? "";
  const directory = process.env.CODE_FACTORY_OPENCODE_PROGRESS_ROOT ?? "";
  const executable = process.env.CODE_FACTORY_OPENCODE_PROGRESS_FACTORY ?? "";
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/.test(feature) ||
      !isAbsolute(directory) || !isAbsolute(executable)) return;
  try {
    if (await realpath(directory) !== root) return;
    const command = await realpath(executable);
    if (basename(command).toLowerCase() !== (process.platform === "win32" ? "factory.exe" : "factory")) return;
    const fromRoot = relative(root, command);
    if (!isAbsolute(fromRoot) && fromRoot !== ".." && !fromRoot.startsWith(".." + sep)) return;
    return { feature, command, nextIdleRead: 0, sessions: new Set() };
  } catch {
    return undefined;
  }
}

function parseProgress(stdout: string, feature: string): ProgressView {
  const value = JSON.parse(stdout);
  if (value?.state === "not_started" || value?.state === "stale") return { state: value.state };
  if (value?.schema !== "factory.continuation-package-result.v1" || value.feature !== feature ||
      typeof value.state_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.state_sha256)) return { state: "INCOMPLETE" };
  switch (value.status) {
    case "LOCAL_PACKAGE_READY":
    case "BLOCKED":
      return { state: value.status };
    case "WAITING_FOR_HUMAN": {
      const checkpoint = PROGRESS_CHECKPOINTS.safeParse(value.checkpoint);
      return checkpoint.success
        ? { state: value.status, checkpoint: checkpoint.data }
        : { state: value.status };
    }
    default:
      return { state: "INCOMPLETE" };
  }
}

function readProgress(state: State, progress: Progress, signal?: AbortSignal): Promise<ProgressView> {
  if (progress.inFlight) return progress.inFlight;
  const revision = state.revision;
  progress.nextIdleRead = Date.now() + 10_000;
  progress.inFlight = runCommand(progress.command,
    ["continue", progress.feature, "--root", state.root, "--intent-status", "--json"],
    { root: state.root, signal, liveHost: "opencode", timeoutMs: 5000, maxBytes: 8192 },
  ).then((run): ProgressView =>
    run.state === "OBSERVED" && revision === state.revision
      ? parseProgress(run.stdout, progress.feature)
      : { state: "INCOMPLETE" },
  ).catch((): ProgressView => ({ state: "INCOMPLETE" }))
    .then((view) => {
      progress.latest = view;
      return view;
    }).finally(() => { delete progress.inFlight; });
  return progress.inFlight;
}

function progressSummary(progress: Progress, view: ProgressView): string {
  const checkpoint = view.checkpoint ? " (" + view.checkpoint + ")" : "";
  return progress.feature + ": " + view.state + checkpoint + ". " + PROGRESS_GUIDANCE[view.state];
}

function progressTool(state: State, progress: Progress) {
  return tool({
    description: "Read the host-selected feature's persisted progress and human checkpoint. Does not continue work.",
    args: {},
    async execute(_args, context) {
      if (await realpath(context.worktree || context.directory) !== state.root)
        throw new Error("Session workspace differs from this plugin's workspace.");
      await context.ask({ permission: "cf_progress", patterns: [progress.feature],
        always: [progress.feature], metadata: { workspace: state.root } });
      const view = await readProgress(state, progress, context.abort);
      if (context.abort.aborted) return "Persisted progress read cancelled.";
      if (view.state !== "INCOMPLETE") {
        if (progress.sessions.size >= 100) {
          const oldest = progress.sessions.values().next().value;
          if (oldest) progress.sessions.delete(oldest);
        }
        progress.sessions.add(context.sessionID);
      }
      return progressSummary(progress, view);
    },
  });
}

async function progressOnIdle(state: State, progress: Progress, client: any): Promise<void> {
  if (Date.now() < progress.nextIdleRead || progress.inFlight) return;
  const view = await readProgress(state, progress);
  if (view.state === "not_started" || view.state === "LOCAL_PACKAGE_READY") delete progress.lastNotice;
  if (view.state !== "WAITING_FOR_HUMAN" && view.state !== "BLOCKED" && view.state !== "stale") return;
  const message = progressSummary(progress, view);
  if (message === progress.lastNotice) return;
  progress.lastNotice = message;
  try {
    await client.tui.showToast({ body: { title: "FactoryLine persisted progress", message, variant: "info" } });
  } catch {
    delete progress.lastNotice;
  }
}

function auditTool(
  state: State,
  options: Options,
  textFor: ReturnType<typeof makeText>,
  drain: () => void,
) {
  return tool({
    description:
      "Run fixed local CF audit lanes and/or ForgeLine inventory. Results include failures and portability limits. Requires native audit permission. Include CF and ForgeLine results in the final build summary.",
    args: {
      scope: tool.schema
        .enum(["all", "review", "architecture", "security", "runtime", "forgeline"])
        .default("all"),
    },
    async execute({ scope }, context) {
      return executeAudit(state, options, textFor, scope, context).finally(drain);
    },
  });
}

async function executeAudit(
  state: State,
  options: Options,
  textFor: ReturnType<typeof makeText>,
  scope: Lane | "all",
  context: AuditContext,
): Promise<string> {
  const contextRoot = await realpath(context.worktree || context.directory);
  if (contextRoot !== state.root) {
    throw new Error("Session workspace differs from this plugin's workspace.");
  }
  if (state.busy) {
    return "An audit is already running in this workspace. Wait for it or cancel the active tool.";
  }

  state.busy = true;
  state.running.add(context.sessionID);
  try {
    await context.ask({
      permission: "cf_audit",
      patterns: [scope],
      always: ["*"],
      metadata: { workspace: state.root, scope },
    });
    trimObservations(state);

    const observation: Observation = {
      results: [],
      revision: state.revision,
    };
    state.observations.set(context.sessionID, observation);
    const lanes = scope === "all" ? (Object.keys(LANES) as Lane[]) : [scope];
    for (const lane of lanes) {
      if (context.abort.aborted) break;
      context.metadata({ title: LANES[lane].label });
      observation.results.push(
        await runLane(state, lane, options, context.abort),
      );
    }
    if (scope === "all" && !context.abort.aborted && observation.revision === state.revision) {
      state.pending.delete(context.sessionID);
      state.idle.delete(context.sessionID);
    }
    return textFor(context.sessionID);
  } finally {
    state.busy = false;
    state.running.delete(context.sessionID);
  }
}

function showToast(client: any, message: string) {
  return client.tui.showToast({
    body: {
      title: "FactoryLine audit evidence",
      message,
      variant: "info",
    },
  });
}

function deleteSession(state: State, sessionID: string): void {
  if (state.automatic?.sessionID === sessionID) state.automatic.controller.abort();
  state.idle.delete(sessionID);
  state.observations.delete(sessionID);
  state.readiness.delete(sessionID);
  state.notifications.delete(sessionID);
  state.pending.delete(sessionID);
  state.fingerprints.delete(sessionID);
}

async function onIdle(
  state: State,
  sessionID: string,
  autoAudit: boolean,
  options: Options,
  client: any,
  textFor: ReturnType<typeof makeText>,
): Promise<void> {
  if (autoAudit && state.pending.has(sessionID)) {
    state.idle.add(sessionID);
    drainIdle(state, options, client);
    return;
  }
  await notifyEvidence(state, sessionID, options, client, textFor);
}

function drainIdle(state: State, options: Options, client: any): void {
  if (state.busy) return;
  const sessionID = state.idle.values().next().value;
  if (!sessionID) return;
  state.idle.delete(sessionID);
  void runAutomaticAudit(state, sessionID, options).then((completed) => {
    if (completed) {
      state.pending.delete(sessionID);
      state.idle.delete(sessionID);
    }
    drainIdle(state, options, client);
    if (options.notifications === false || !state.observations.has(sessionID)) return;
    return notifyEvidence(state, sessionID, options, client, makeText(state));
  });
}

async function notifyEvidence(
  state: State,
  sessionID: string,
  options: Options,
  client: any,
  textFor: ReturnType<typeof makeText>,
): Promise<void> {
  if (options.notifications === false) return;
  const observation = state.observations.get(sessionID);
  if (!observation) return;

  const body = textFor(sessionID);
  if (state.notifications.get(sessionID) === body) return;
  state.notifications.set(sessionID, body);
  const message =
    observation.revision !== state.revision
      ? "Evidence is stale. Rerun CF + ForgeLine for the updated work."
      : "Audit observations available. Use cf_evidence for results and limits.";
  await showToast(client, message).catch(() => undefined);
}

function diffEvent(state: State, properties: any): void {
  const sessionID = properties.sessionID;
  const digest = createHash("sha256")
    .update(JSON.stringify(properties.diff))
    .digest("hex");
  if (state.fingerprints.get(sessionID) === digest) return;

  state.fingerprints.set(sessionID, digest);
  state.idle.delete(sessionID);
  invalidate(state);
  state.pending.add(sessionID);
}

async function onEvent(
  state: State,
  autoAudit: boolean,
  options: Options,
  client: any,
  textFor: ReturnType<typeof makeText>,
  { event }: any,
): Promise<void> {
  invalidateForFileEvent(state, event);
  recordDiffEvent(state, event);
  await handleSessionEvent(state, autoAudit, options, client, textFor, event);
}

function invalidateForFileEvent(state: State, event: any): void {
  if (!isSourceEditEvent(state.root, event)) return;
  invalidate(state);
}

function isSourceEditEvent(root: string, event: any): boolean {
  const sourceEvent = event.type === "file.edited" || event.type === "file.watcher.updated";
  return sourceEvent && typeof event.properties?.file === "string" && isSourceFile(root, event.properties.file);
}

function recordDiffEvent(state: State, event: any): void {
  if (!hasChangedDiff(event)) return;
  diffEvent(state, event.properties);
}

function hasChangedDiff(event: any): boolean {
  return event.type === "session.diff" && Array.isArray(event.properties?.diff) && event.properties.diff.length > 0;
}

async function handleSessionEvent(
  state: State,
  autoAudit: boolean,
  options: Options,
  client: any,
  textFor: ReturnType<typeof makeText>,
  event: any,
): Promise<void> {
  if (event.type === "session.deleted") deleteSession(state, event.properties?.info?.id);
  if (event.type !== "session.idle") return;
  await onIdle(state, event.properties?.sessionID, autoAudit, options, client, textFor);
}

// Automatic hooks use the host PATH, never a project-configured factoryCommand.
function hostGuardCommand(root: string): string | undefined {
  const name = process.platform === "win32" ? "factory.exe" : "factory";
  for (const directory of (process.env.PATH ?? "").split(delimiter)) {
    if (!isAbsolute(directory)) continue;
    try {
      const file = realpathSync(join(directory, name));
      const fromRoot = relative(root, file);
      if (isAbsolute(fromRoot) || fromRoot === ".." || fromRoot.startsWith(".." + sep)) return file;
    } catch { /* Keep searching host PATH. */ }
  }
}

async function guardTool(command: string | undefined, root: string, input: any, args: unknown) {
  const unavailable = "Code Factory could not verify the pre-tool recovery guard. Inspect Code Factory Live.";
  if (!command) throw new Error(unavailable);
  let decision;
  try {
    const result = await runCommand(command, ["agent", "host-hook", "--event", "pre-tool", "--host", "opencode"], {
      root, timeoutMs: 10000, maxBytes: 16384, liveHost: "opencode",
      stdin: JSON.stringify({ cwd: root, session_id: input.sessionID, tool_name: input.tool, tool_input: args }),
    });
    if (result.state !== "OBSERVED") throw new Error(unavailable);
    decision = JSON.parse(result.stdout);
  } catch {
    throw new Error(unavailable);
  }
  if (decision?.decision === "deny") {
    const ref = String(decision.reason ?? "").match(/factory agent repair ([a-f0-9]{24}) /);
    const hint = ref ? " Name repair files with factory agent repair " + ref[1] + " <files>." : "";
    throw new Error("Code Factory blocked this tool. Inspect the open failure in Live and run the indicated repair." + hint);
  }
  if (!decision || typeof decision !== "object" || Array.isArray(decision) || Object.keys(decision).length)
    throw new Error(unavailable);
}

function markPendingEdit(state: State, input: any): void {
  if (!["edit", "write", "apply_patch", "multiedit"].includes(input.tool)) {
    return;
  }
  invalidate(state);
  state.idle.delete(input.sessionID);
}

function makeHooks(
  state: State,
  options: Options,
  client: any,
  textFor: ReturnType<typeof makeText>,
  progress?: Progress,
) {
  const observeUsage = usageObserver(state.root);
  const guard = hostGuardCommand(state.root);
  return {
    config: async (config: any) => setupConfig(config),
    tool: {
      cf_live: liveTool(state, options),
      cf_readiness: readinessTool(state, options),
      cf_audit: auditTool(state, options, textFor, () => drainIdle(state, options, client)),
      cf_evidence: evidenceTool(textFor),
      cf_findings: findingTool(state),
      ...(progress ? { cf_progress: progressTool(state, progress) } : {}),
    },
    "tool.execute.before": async (input: any, output: { args?: unknown }) => {
      await guardTool(guard, state.root, input, output.args ?? {});
      markPendingEdit(state, input);
    },
    "tool.execute.after": async (input: any) => {
      if (["edit", "write", "apply_patch", "multiedit"].includes(input.tool)) {
        state.pending.add(input.sessionID);
      }
    },
    event: async (arg: any) => {
      await observeUsage(arg.event);
      await onEvent(
        state,
        options.autoAudit !== false,
        options,
        client,
        textFor,
        arg,
      );
      if (arg.event.type === "session.deleted") progress?.sessions.delete(arg.event.properties?.info?.id);
      if (progress && options.notifications !== false && arg.event.type === "session.idle" &&
          progress.sessions.has(arg.event.properties?.sessionID))
        await progressOnIdle(state, progress, client);
    },
    "experimental.chat.system.transform": async (_input: any, output: any) => {
      output.system.push(
        "FactoryLine tools are available. After implementation, use cf_audit then cf_evidence and include both CF and ForgeLine states and scope limits in the final build summary. Ask through native permissions before execution. If an audit was not run, report NOT_RUN. Static inventory, runtime readiness and UNBOUND observations do not establish runtime correctness or release approval.",
      );
      if (progress)
        output.system.push("Use cf_progress for persisted status before the final handoff. Report an unresolved checkpoint and wait for authorized human action.");
    },
    "experimental.session.compacting": async (input: any, output: any) => {
      output.context.push(
        `FactoryLine evidence handoff (observations only):\n${textFor(input.sessionID)}`,
      );
      if (progress)
        output.context.push("FactoryLine last observed persisted progress: " +
          progressSummary(progress, progress.latest ?? { state: "INCOMPLETE" }));
    },
  };
}

const FactoryLinePlugin: Plugin = async (
  { client, directory, worktree },
  options = {},
) => {
  const root = await realpath(worktree || directory);
  const state = makeState(root);
  return makeHooks(state, options, client, makeText(state), await configuredProgress(root));
};

export default FactoryLinePlugin;
