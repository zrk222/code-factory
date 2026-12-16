import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as http from "node:http";
import * as path from "node:path";
import * as vscode from "vscode";
import { runCommand } from "@factoryline/proof-client";
import { factoryExecutable } from "./runner";

const markerPattern = ".factory/{live,live-*}/panel.json";
const markerPath = /^\.factory[/\\]live(?:-[a-f0-9]{24})?[/\\]panel\.json$/;
const markerLimit = 65536;
const healthLimit = 2048;
const dismissalKey = "factoryline.live.dismissed";

type LiveMarker = {
  schema: string;
  host: string;
  port: number;
  workspace_sha256: string;
  started_ms: number;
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

async function readMarker(root: string, file: string, host: string): Promise<LiveMarker | undefined> {
  const relative = path.relative(root, file);
  if (!markerPath.test(relative)) return;
  const workspace = await fs.lstat(root);
  if (workspace.isSymbolicLink() || !workspace.isDirectory()) return;
  let current = root;
  for (const part of relative.split(path.sep)) {
    current = path.join(current, part);
    const entry = await fs.lstat(current);
    if (entry.isSymbolicLink() || (current === file ? !entry.isFile() : !entry.isDirectory())) return;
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
      !Number.isSafeInteger(marker.started_ms) || marker.started_ms <= 0) return;
    const suffix = path.basename(path.dirname(relative)).slice("live".length);
    const expected = createHash("sha256").update(resolvedRoot + suffix).digest("hex");
    if (marker.workspace_sha256 !== expected) return;
    const age = Date.now() - marker.started_ms;
    if (age < 0 || age > 30_000) return;
    return marker;
  } finally {
    await stream.close();
  }
}

function verifyHealth(marker: LiveMarker): Promise<boolean> {
  return new Promise(resolve => {
    const request = http.get("http://127.0.0.1:" + marker.port + "/api/live/health", response => {
      if (response.statusCode !== 200) {
        response.destroy();
        resolve(false);
        return;
      }
      let body = "";
      response.setEncoding("utf8");
      response.on("data", chunk => {
        body += chunk;
        if (Buffer.byteLength(body) > healthLimit) {
          resolve(false);
          request.destroy();
        }
      });
      response.on("end", () => {
        try {
          const health = JSON.parse(body);
          resolve(health.schema === "factory.live-view.v1" && health.workspace_sha256 === marker.workspace_sha256);
        } catch {
          resolve(false);
        }
      });
      response.on("error", () => resolve(false));
    });
    const deadline = setTimeout(() => { request.destroy(); resolve(false); }, 250);
    request.on("close", () => clearTimeout(deadline));
    request.on("error", () => resolve(false));
  });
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
  const panels = new Map<string, { panel: vscode.WebviewPanel; marker: LiveMarker }>();
  const prior = new Map<string, LiveMarker>();
  const pending = new Set<string>();
  const refresh = new Set<string>();
  const saved = context.workspaceState?.get<boolean | string[]>(dismissalKey);
  let legacyDismissal = saved === true;
  const dismissed = new Set(Array.isArray(saved) ? saved : []);
  function persistDismissals(): void {
    void Promise.resolve(context.workspaceState?.update(dismissalKey, [...dismissed])).catch(() => {});
  }
  let disposed = false;
  const autoAllowed = () => !legacyDismissal && liveMode() === "auto";

  async function show(uri: vscode.Uri, automatic: boolean): Promise<boolean> {
    if (!available() || uri.scheme !== "file" || (automatic && !autoAllowed())) return false;
    const root = vscode.workspace.getWorkspaceFolder(uri)?.uri;
    if (!root || root.scheme !== "file") return false;
    // Each app in the same worktree owns a distinct, validated marker.
    const key = uri.fsPath;
    if (automatic && pending.has(key)) {
      refresh.add(key);
      return false;
    }
    if (automatic) pending.add(key);
    try {
      const marker = await readMarker(root.fsPath, uri.fsPath, host) ?? (!automatic ? prior.get(key) : undefined);
      if (!marker) return false;
      const muted = () => automatic && (!autoAllowed() || dismissed.has(marker.workspace_sha256));
      if (muted() || !await verifyHealth(marker) || !available() || muted()) return false;
      if (!automatic && (dismissed.delete(marker.workspace_sha256) || legacyDismissal)) {
        legacyDismissal = false;
        persistDismissals();
      }
      if (automatic && (prior.get(key)?.started_ms ?? 0) > marker.started_ms) return false;
      prior.set(key, marker);
      const existing = panels.get(key);
      if (existing) {
        if (existing.marker.port !== marker.port || existing.marker.workspace_sha256 !== marker.workspace_sha256) {
          existing.marker = marker;
          existing.panel.webview.html = panelHtml(marker.port);
        }
        if (!automatic && !existing.panel.active) existing.panel.reveal(existing.panel.viewColumn);
        return true;
      }
      const panel = vscode.window.createWebviewPanel(
        "factorylineLive", "Factory Live Activity",
        { viewColumn: vscode.ViewColumn.Beside, preserveFocus: automatic },
        { enableScripts: true, localResourceRoots: [], retainContextWhenHidden: true },
      );
      panels.set(key, { panel, marker });
      panel.webview.html = panelHtml(marker.port);
      panel.onDidDispose(() => {
        panels.delete(key);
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
        if (refresh.delete(key)) void show(uri, true);
      }
    }
  }

  async function discover(automatic: boolean, launch = false, selected?: vscode.WorkspaceFolder): Promise<void> {
    if (!available() || (automatic && !autoAllowed()) || !vscode.workspace.workspaceFolders?.length) return;
    const active = vscode.window.activeTextEditor?.document.uri;
    const roots = vscode.workspace.workspaceFolders;
    const folder = selected ?? (active && vscode.workspace.getWorkspaceFolder(active)) ??
      (roots.length === 1 ? roots[0] : automatic ? undefined : await vscode.window.showWorkspaceFolderPick());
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
    for (const file of files) {
      if (await show(file, automatic) && !automatic) return;
    }
    if (automatic || !available()) return;
    // Only a user command can start a process. Never trust a URL from stdout.
    if (launch && folder && await start(folder.uri.fsPath, host).catch(() => false)) {
      return discover(false, false, folder);
    }
    void vscode.window.showInformationMessage("Studio unavailable. Check FactoryLine: Command and run factory doctor.");
  }

  const status = vscode.window.createStatusBarItem?.(vscode.StatusBarAlignment.Left, 25);
  if (status) {
    status.text = "$(dashboard) CF Studio";
    status.tooltip = "Open Code Factory Live beside the editor";
    status.command = "factoryline.openLiveActivity";
    context.subscriptions.push(status);
  }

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
  context.subscriptions.push(
    watcher,
    watcher.onDidCreate(uri => { void show(uri, true); }),
    watcher.onDidChange(uri => { void show(uri, true); }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => { bindTerminal(); void discover(true).catch(() => {}); }),
    vscode.commands.registerCommand("factoryline.openLiveActivity", async () => {
      if (!available()) return;
      await discover(false, true);
    }),
    { dispose() { disposed = true; for (const { panel } of panels.values()) panel.dispose(); panels.clear(); } },
  );
  void discover(true).catch(() => {});
}
