import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as http from "node:http";
import * as path from "node:path";
import * as vscode from "vscode";
import { runCommand } from "@factoryline/proof-client";
import { factoryExecutable } from "./runner";

const markerPattern = ".factory/{live,live-*}/panel.json";
const operationPattern = ".factory/{live,live-*}/operation-*.json";
const markerPath = /^\.factory[/\\]live(?:-[a-f0-9]{24})?[/\\]panel\.json$/;
const operationId = /^operation-[0-9]{20}-(?:[a-f0-9]{16}-)?[a-f0-9]{32}$/;
const markerLimit = 65536;
const responseLimit = 2048;
const longCheckMs = 15_000;
const runningExpiryMs = 10_000;
const verdictExpiryMs = 120_000;
const dismissalKey = "factoryline.live.dismissed";

type LiveMarker = {
  schema: string;
  host: string;
  port: number;
  workspace_sha256: string;
  viewer_sha256?: string;
  started_ms: number;
  trigger?: "check" | "scan";
};

type PulseState = "green" | "amber" | "red" | "running" | "unknown";
type LivePulse = {
  id: string;
  action: "check" | "scan";
  state: PulseState;
  started_ms: number;
  elapsed_ms: number;
};

function editorLiveHost(): "vscode" | "cursor" {
  return /cursor/i.test(vscode.env?.appName ?? "") || vscode.env?.uriScheme === "cursor" ? "cursor" : "vscode";
}

function liveMode(): string {
  return (process.env.FACTORY_LIVE_AUTO ?? "auto").toLowerCase();
}

export function nativeLiveHost(): "vscode" | "cursor" | undefined {
  if (!vscode.workspace.isTrusted || vscode.env?.remoteName) return;
  if (liveMode() === "auto" || liveMode() === "popup") return editorLiveHost();
}

async function readMarker(root: string, file: string, host: string, known?: LiveMarker): Promise<LiveMarker | undefined> {
  const relative = path.relative(root, file);
  if (!markerPath.test(relative)) return;
  const workspace = await fs.lstat(root);
  if (workspace.isSymbolicLink() || !workspace.isDirectory()) return;
  let current = root;
  const parts = relative.split(path.sep);
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    const entry = await fs.lstat(current);
    if (entry.isSymbolicLink() || (i === parts.length - 1 ? !entry.isFile() : !entry.isDirectory())) return;
  }
  const resolvedRoot = await fs.realpath(root);
  if (path.relative(path.join(resolvedRoot, relative), await fs.realpath(file))) return;
  const stream = await fs.open(file, "r");
  try {
    const entry = await stream.stat();
    if (!entry.isFile() || entry.size > markerLimit) return;
    const content = Buffer.alloc(entry.size + 1);
    const { bytesRead } = await stream.read(content, 0, content.length, 0);
    const after = await fs.lstat(file);
    if (bytesRead !== entry.size || after.isSymbolicLink() ||
      after.dev !== entry.dev || after.ino !== entry.ino || after.size !== entry.size ||
      after.mtimeMs !== entry.mtimeMs || after.ctimeMs !== entry.ctimeMs) return;
    const marker = JSON.parse(content.toString("utf8", 0, bytesRead)) as LiveMarker;
    if (!marker || marker.schema !== "factory.live-panel.v1" || marker.host !== host ||
      !Number.isInteger(marker.port) || marker.port < 1 || marker.port > 65535 ||
      typeof marker.workspace_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(marker.workspace_sha256) ||
      (marker.viewer_sha256 !== undefined && (typeof marker.viewer_sha256 !== "string" ||
        !/^[a-f0-9]{64}$/.test(marker.viewer_sha256))) ||
      !Number.isSafeInteger(marker.started_ms) || marker.started_ms <= 0) return;
    const suffix = path.basename(path.dirname(relative)).slice("live".length);
    const expected = createHash("sha256").update(resolvedRoot + suffix).digest("hex");
    if (marker.workspace_sha256 !== expected) return;
    const age = Date.now() - marker.started_ms;
    const continuing = known?.started_ms === marker.started_ms && known.port === marker.port &&
      known.workspace_sha256 === marker.workspace_sha256 && known.viewer_sha256 === marker.viewer_sha256;
    if (age < 0 || (age > 30_000 && !continuing) ||
      (marker.trigger !== undefined && marker.trigger !== "check" && marker.trigger !== "scan")) return;
    return marker;
  } finally {
    await stream.close();
  }
}

function readViewer(marker: LiveMarker, endpoint: "health" | "pulse", timeout: number): Promise<Record<string, unknown> | undefined> {
  return new Promise(resolve => {
    const request = http.get("http://127.0.0.1:" + marker.port + "/api/live/" + endpoint, response => {
      if (response.statusCode !== 200) {
        response.destroy();
        resolve(undefined);
        return;
      }
      let body = "";
      response.setEncoding("utf8");
      response.on("data", chunk => {
        body += chunk;
        if (Buffer.byteLength(body) > responseLimit) {
          resolve(undefined);
          request.destroy();
        }
      });
      response.on("end", () => {
        try {
          const view = JSON.parse(body);
          resolve(view?.workspace_sha256 === marker.workspace_sha256 &&
            view.viewer_sha256 === marker.viewer_sha256 ? view : undefined);
        } catch {
          resolve(undefined);
        }
      });
      response.on("error", () => resolve(undefined));
    });
    const deadline = setTimeout(() => { request.destroy(); resolve(undefined); }, timeout);
    request.on("close", () => clearTimeout(deadline));
    request.on("error", () => resolve(undefined));
  });
}

function parsePulse(latest: unknown): LivePulse | undefined {
  if (!latest || typeof latest !== "object") return;
  const pulse = latest as LivePulse;
  if (typeof pulse.id !== "string" || !operationId.test(pulse.id) ||
    (pulse.action !== "check" && pulse.action !== "scan") ||
    !["green", "amber", "red", "running", "unknown"].includes(pulse.state) ||
    !Number.isSafeInteger(pulse.started_ms) || pulse.started_ms <= 0 || pulse.started_ms > Date.now() ||
    !Number.isSafeInteger(pulse.elapsed_ms) || pulse.elapsed_ms < 0 ||
    pulse.started_ms + pulse.elapsed_ms > Date.now() + 1_000) return;
  return pulse;
}

function reconnectingHtml(): string {
  return '<!doctype html><html><head><meta charset="utf-8">' +
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">' +
    '<style>html,body{margin:0;height:100%;display:grid;place-items:center;font:14px/1.5 system-ui,sans-serif;background:#0f1419;color:#e6edf3}' +
    '.box{max-width:340px;padding:18px 20px;border:1px solid rgba(255,203,107,.4);border-radius:12px;background:#161d24;text-align:center}' +
    'h1{margin:0 0 6px;font-size:15px;color:#ffcb6b}p{margin:0;color:#9fb0c0;font-size:13px}</style></head>' +
    '<body><div class="box" role="status" aria-live="polite"><h1>Reconnecting to Code Factory Live…</h1>' +
    '<p>Sustaining local workspace connection automatically. The Foundry view resumes as soon as the local server responds.</p></div></body></html>';
}

function panelHtml(port: number): string {
  const origin = "http://127.0.0.1:" + port;
  return '<!doctype html><html><head><meta charset="utf-8">' +
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; frame-src ' + origin +
    '; style-src \'unsafe-inline\'"><style>html,body,iframe{border:0;margin:0;padding:0;width:100%;height:100%;display:block}</style></head>' +
    '<body><iframe title="Factory Live Activity" referrerpolicy="no-referrer" allow="clipboard-write" sandbox="allow-scripts allow-same-origin allow-downloads allow-popups" src="' +
    origin + '/activity?view=guided&amp;panel=1"></iframe></body></html>';
}

async function startLocalPane(root: string, host: string): Promise<boolean> {
  const command = vscode.workspace.getConfiguration("factoryline", vscode.Uri.file(root)).get<string>("command", "factory");
  const result = await runCommand(factoryExecutable(command),
    ["live", "--root", root, "--host", host, "--present", host],
    { root, timeoutMs: 12000, maxBytes: 4096 });
  return result.exitCode === 0;
}

export function registerLivePanel(context: vscode.ExtensionContext, start = startLocalPane): void {
  const host = editorLiveHost();
  const available = () => !disposed && vscode.workspace.isTrusted && !vscode.env?.remoteName;
  const panels = new Map<string, { panel: vscode.WebviewPanel; marker: LiveMarker; root: string; offline?: boolean; failures?: number }>();
  const systemDisposing = new Set<string>();
  const prior = new Map<string, LiveMarker>();
  const pending = new Set<string>();
  const settling = new Map<string, ReturnType<typeof setTimeout>>();
  const refresh = new Map<string, "marker" | "operation">();
  const pulses = new Map<string, { pulse: LivePulse; expires: number; root: string }>();
  const notified = new Map<string, string>();
  const prompted = new Map<string, string>();
  let expiration: ReturnType<typeof setTimeout> | undefined;
  const saved = context.workspaceState?.get<boolean | string[]>(dismissalKey);
  let legacyDismissal = saved === true;
  const dismissed = new Set(Array.isArray(saved) ? saved : []);
  function persistDismissals(): void {
    void Promise.resolve(context.workspaceState?.update(dismissalKey, [...dismissed])).catch(() => {});
  }
  let disposed = false;
  const autoAllowed = () => !legacyDismissal && liveMode() === "auto";

  function activeRoot(): vscode.WorkspaceFolder | undefined {
    const active = vscode.window.activeTextEditor?.document.uri;
    const roots = vscode.workspace.workspaceFolders;
    return (active && vscode.workspace.getWorkspaceFolder(active)) ??
      (roots?.length === 1 ? roots[0] : undefined);
  }

  function isActiveWorkspace(rootPath: string): boolean {
    return Boolean(vscode.workspace.workspaceFolders?.some(
      folder => folder.uri.scheme === "file" && folder.uri.fsPath === rootPath,
    ));
  }

  function panelTitle(folder: vscode.WorkspaceFolder): string {
    const roots = vscode.workspace.workspaceFolders;
    if (roots && roots.length > 1) {
      const label = folder.name || path.basename(folder.uri.fsPath);
      return label ? `Factory Live · ${label}` : "Factory Live Activity";
    }
    return "Factory Live Activity";
  }

  function paintStatus(): void {
    clearTimeout(expiration);
    if (!status) return;
    const root = activeRoot()?.uri.fsPath;
    const now = Date.now();
    // Never attribute a neighbour's result to an unselected workspace.
    let latest: { pulse: LivePulse; expires: number; root: string } | undefined;
    for (const [key, sample] of pulses) {
      if (sample.expires <= now) pulses.delete(key);
      else if (sample.root === root && (!latest || sample.pulse.started_ms > latest.pulse.started_ms)) latest = sample;
    }
    const state = latest?.pulse.state ?? "unknown";
    const label = { green: "Clean", amber: "Limited coverage", red: "Blocked", running: "Running", unknown: "Unknown" }[state];
    const hue = { green: "charts.green", amber: "charts.yellow", red: "charts.red", running: "charts.yellow", unknown: "descriptionForeground" }[state];
    status.text = "$(circle-filled) CF Studio · " + label;
    status.color = new vscode.ThemeColor(hue);
    status.tooltip = latest
      ? `Factory Live ${latest.pulse.action}: ${label}. Open Code Factory Live beside the editor.`
      : "No current check or scan verdict. Open Code Factory Live beside the editor.";
    if (latest) expiration = setTimeout(paintStatus, latest.expires - now);
  }

  async function updatePulse(key: string, marker: LiveMarker, root: string): Promise<boolean> {
    const view = await readViewer(marker, "pulse", 1_000);
    if (!available() || !autoAllowed() || !isActiveWorkspace(root)) return false;
    const verified = view?.schema === "factory.live-pulse.v1";
    const latest = verified ? parsePulse(view.latest) : undefined;
    const previousResult = latest && marker.trigger === latest.action && latest.state !== "running" &&
      latest.started_ms + latest.elapsed_ms < marker.started_ms;
    const pulse = previousResult ? undefined : latest;
    const previous = pulses.get(key)?.pulse;
    const now = Date.now();
    const expires = pulse && (pulse.state === "running"
      ? now + runningExpiryMs : pulse.started_ms + pulse.elapsed_ms + verdictExpiryMs);
    if (pulse && expires && expires > now) pulses.set(key, { pulse, expires, root });
    else pulses.delete(key);
    paintStatus();
    if (pulse && expires && expires > now && previous?.id === pulse.id &&
      previous.state === "running" && pulse.state !== "running" && pulse.state !== "unknown" &&
      pulse.elapsed_ms >= longCheckMs && notified.get(key) !== pulse.id && !dismissed.has(marker.workspace_sha256)) {
      notified.set(key, pulse.id);
      const result = { green: "clean", amber: "limited coverage", red: "blocked" }[pulse.state];
      void vscode.window.showInformationMessage(`Factory Live ${pulse.action} finished: ${result}.`);
    }
    return verified;
  }

  // Atomic renames can coalesce on Windows. Wait only for an observed local
  // operation, with one timer per pane and a fixed deadline per real event.
  function settle(uri: vscode.Uri, until: number): void {
    const key = uri.fsPath;
    if (!available() || !autoAllowed() || Date.now() + 750 > until || settling.size >= 128) return;
    settling.set(key, setTimeout(() => {
      settling.delete(key);
      if (!pending.has(key)) void show(uri, true, "operation", until);
    }, 750));
  }

  async function show(uri: vscode.Uri, automatic: boolean, reason: "marker" | "operation" = "marker",
    until = Date.now() + runningExpiryMs): Promise<boolean> {
    if (!available() || uri.scheme !== "file" || (automatic && !autoAllowed())) return false;
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    const root = folder?.uri;
    if (!folder || !root || root.scheme !== "file") return false;
    if (automatic && !isActiveWorkspace(root.fsPath)) return false;
    // Each app in the same worktree owns a distinct, validated marker.
    const key = uri.fsPath;
    if (automatic && pending.has(key)) {
      if (reason === "marker" || !refresh.has(key)) refresh.set(key, reason);
      return false;
    }
    clearTimeout(settling.get(key));
    settling.delete(key);
    if (automatic) pending.add(key);
    try {
      const previousMarker = prior.get(key);
      const marker = await readMarker(root.fsPath, uri.fsPath, host, previousMarker);
      if (!marker || (reason === "operation" && !marker.trigger && !pulses.has(key))) return false;
      const muted = () => automatic && (!autoAllowed() || dismissed.has(marker.workspace_sha256));
      const selected = isActiveWorkspace(root.fsPath);
      const isQuietOperation = automatic && (marker.trigger !== undefined || reason === "operation");
      if (previousMarker && automatic && previousMarker.started_ms > marker.started_ms) return false;
      if (automatic && selected && (isQuietOperation || !muted())) {
        const verified = await updatePulse(key, marker, root.fsPath);
        if (verified) prior.set(key, marker);
        if (isQuietOperation) {
          const sample = pulses.get(key);
          const pulse = sample?.pulse;
          if (verified && marker.trigger && (!pulse || pulse.state === "running" || pulse.action !== marker.trigger)) {
            const nextUntil = pulse?.state === "running" ? Math.max(until, Date.now() + runningExpiryMs) : until;
            settle(uri, nextUntil);
          }
          if (!verified || !sample || sample.expires <= Date.now() || pulse?.state !== "red" ||
            (marker.trigger && (pulse.action !== marker.trigger || pulse.started_ms + pulse.elapsed_ms < marker.started_ms)) ||
            prompted.get(key) === pulse.id || muted()) return false;
          prompted.set(key, pulse.id);
        }
      } else if (isQuietOperation) {
        return false;
      }
      if (muted() || !available()) return false;
      if (!isQuietOperation &&
        (await readViewer(marker, "health", 250))?.schema !== "factory.live-view.v1") return false;
      if (!available() || muted()) return false;
      if (!automatic && (dismissed.delete(marker.workspace_sha256) || legacyDismissal)) {
        legacyDismissal = false;
        persistDismissals();
      }
      prior.set(key, marker);
      const existing = panels.get(key);
      if (existing) {
        if (existing.offline || existing.marker.port !== marker.port || existing.marker.workspace_sha256 !== marker.workspace_sha256 ||
          existing.marker.viewer_sha256 !== marker.viewer_sha256) {
          existing.marker = marker;
          existing.offline = false;
          existing.failures = 0;
          existing.panel.webview.html = panelHtml(marker.port);
        }
        if (!automatic && !existing.panel.active) existing.panel.reveal(existing.panel.viewColumn);
        return true;
      }
      const panel = vscode.window.createWebviewPanel(
        "factorylineLive", panelTitle(folder),
        { viewColumn: vscode.ViewColumn.Beside, preserveFocus: automatic },
        { enableScripts: true, localResourceRoots: [], retainContextWhenHidden: true },
      );
      panels.set(key, { panel, marker, root: root.fsPath });
      panel.webview.html = panelHtml(marker.port);
      panel.onDidDispose(() => {
        panels.delete(key);
        if (systemDisposing.delete(key)) return;
        if (!disposed) {
          dismissed.add(marker.workspace_sha256);
          persistDismissals();
        }
      });
      return true;
    } catch {
      return false;
    } finally {
      if (automatic) {
        pending.delete(key);
        const queued = refresh.get(key);
        if (queued) {
          refresh.delete(key);
          void show(uri, true, queued);
        }
      }
    }
  }

  async function discover(automatic: boolean, launch = false, selected?: vscode.WorkspaceFolder): Promise<void> {
    if (!available() || (automatic && !autoAllowed()) || !vscode.workspace.workspaceFolders?.length) return;
    const folder = selected ?? activeRoot() ?? (automatic ? undefined : await vscode.window.showWorkspaceFolderPick());
    if (!automatic && folder?.uri.scheme !== "file") return;
    const files = (await vscode.workspace.findFiles(markerPattern, null, 128)).filter(file =>
      automatic || vscode.workspace.getWorkspaceFolder(file)?.uri.fsPath === folder?.uri.fsPath);
    if (!automatic && files.length > 1 && !selected) {
      const choices = files.filter(file => prior.has(file.fsPath)).map(file => ({
        label: path.basename(path.dirname(file.fsPath)) === "live" ? "Workspace" : "App " + prior.get(file.fsPath)!.workspace_sha256.slice(0, 10),
        description: dismissed.has(prior.get(file.fsPath)!.workspace_sha256) ? "Closed" : "Live",
        file,
      }));
      if (choices.length > 1) {
        const choice = await vscode.window.showQuickPick(choices, { placeHolder: "Open a Factory Studio pane" });
        if (!choice || await show(choice.file, false)) return;
        void vscode.window.showInformationMessage("That viewer has stopped. Run FactoryLine in the same app to reconnect.");
        return;
      }
    }
    if (automatic) {
      // Bound concurrent loopback reads so a dead marker cannot stall every workspace.
      const queue = files.values();
      const discoverNext = async () => {
        for (const file of queue) {
          if (!available() || !autoAllowed()) return;
          await show(file, true);
        }
      };
      await Promise.all(Array.from({ length: Math.min(3, files.length) }, discoverNext));
      return;
    }
    for (const file of files) {
      if (await show(file, false)) return;
    }
    if (!available()) return;
    // Only a user command can start a process. Never trust a URL from stdout.
    if (launch && folder && await start(folder.uri.fsPath, host).catch(() => false)) {
      return discover(false, false, folder);
    }
    void vscode.window.showInformationMessage("Studio unavailable. Check FactoryLine: Command and run factory doctor.");
  }

  const status = vscode.window.createStatusBarItem?.(vscode.StatusBarAlignment.Left, 25);
  if (status) {
    status.command = "factoryline.openLiveActivity";
    context.subscriptions.push(status);
  }
  paintStatus();

  function bindTerminal(): void {
    if (available() && vscode.workspace.workspaceFolders?.some(folder => folder.uri.scheme === "file")) status?.show();
    if (!available() || !nativeLiveHost() || process.env.FACTORY_LIVE_HOST) return;
    const env = context.environmentVariableCollection;
    if (!env) return;
    env.persistent = false;
    env.replace("FACTORY_LIVE_HOST", host);
  }

  bindTerminal();
  const watcher = vscode.workspace.createFileSystemWatcher("**/" + markerPattern, false, false, true);
  const operations = vscode.workspace.createFileSystemWatcher("**/" + operationPattern);
  function onOperation(uri: vscode.Uri): void {
    const folder = uri.scheme === "file" ? vscode.workspace.getWorkspaceFolder(uri) : undefined;
    if (!folder || !isActiveWorkspace(folder.uri.fsPath) || !autoAllowed()) return;
    // The operation event may be the first notification for this app.
    if (!operationId.test(path.basename(uri.fsPath, ".json"))) return;
    const key = path.join(path.dirname(uri.fsPath), "panel.json");
    void show(vscode.Uri.file(key), true, "operation");
  }
  const activeEditor = vscode.window.onDidChangeActiveTextEditor?.(() => {
    paintStatus();
    void discover(true).catch(() => {});
  });
  const folderChanges = vscode.workspace.onDidChangeWorkspaceFolders?.(event => {
    for (const removed of event.removed) {
      for (const [key, entry] of [...panels.entries()]) {
        if (entry.root === removed.uri.fsPath) {
          systemDisposing.add(key);
          entry.panel.dispose();
        }
      }
      for (const [key, sample] of [...pulses.entries()]) {
        if (sample.root === removed.uri.fsPath) pulses.delete(key);
      }
    }
    bindTerminal();
    paintStatus();
    if (event.added.length) void discover(true).catch(() => {});
  });
  if (activeEditor) context.subscriptions.push(activeEditor);
  if (folderChanges) context.subscriptions.push(folderChanges);
  const healthWatchdog = setInterval(() => {
    if (!available() || !panels.size) return;
    for (const [key, entry] of [...panels.entries()]) {
      const checkedMarker = entry.marker;
      void readViewer(checkedMarker, "health", 500).then(view => {
        if (disposed || panels.get(key)?.marker !== checkedMarker) return;
        const ok = view?.schema === "factory.live-view.v1";
        if (ok) {
          entry.failures = 0;
          if (entry.offline) {
            entry.offline = false;
            entry.panel.webview.html = panelHtml(entry.marker.port);
          }
        } else {
          entry.failures = (entry.failures ?? 0) + 1;
          if (entry.failures >= 2 && !entry.offline) {
            entry.offline = true;
            entry.panel.webview.html = reconnectingHtml();
          }
          void show(vscode.Uri.file(key), true);
        }
      }).catch(() => {});
    }
  }, 4_000);
  healthWatchdog.unref?.();
  context.subscriptions.push(
    watcher,
    operations,
    operations.onDidCreate(onOperation),
    operations.onDidChange(onOperation),
    operations.onDidDelete(onOperation),
    watcher.onDidCreate(uri => { void show(uri, true); }),
    watcher.onDidChange(uri => { void show(uri, true); }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => { bindTerminal(); void discover(true).catch(() => {}); }),
    vscode.commands.registerCommand("factoryline.openLiveActivity", async () => {
      if (!available()) return;
      await discover(false, true);
    }),
    { dispose() {
      disposed = true;
      clearInterval(healthWatchdog);
      clearTimeout(expiration);
      for (const timer of settling.values()) clearTimeout(timer);
      settling.clear();
      for (const { panel } of panels.values()) panel.dispose();
      panels.clear();
    } },
  );
  void discover(true).catch(() => {});
}
