import * as childProcess from "node:child_process";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import * as vscode from "vscode";
import { factoryExecutable } from "./runner";
import { nativeLiveHost } from "./live";
import { scanCompleted, scanDiagnosticSpecs, singleFileScanArgs } from "./scan";

const LEVEL = { error: vscode.DiagnosticSeverity.Error, warning: vscode.DiagnosticSeverity.Warning, information: vscode.DiagnosticSeverity.Information };
const SCAN_TIMEOUT_MS = 20_000;
const MAX_CONCURRENT_SCANS = 2;
const inFlight = new Set<string>();
const rescan = new Map<string, { document: vscode.TextDocument; manual: boolean }>();
let running = 0;

function runScan(root: string, workspace?: vscode.Uri): Promise<string> {
  const command = vscode.workspace.getConfiguration("factoryline", workspace).get<string>("command", "factory");
  const executable = factoryExecutable(command);
  const host = workspace?.scheme === "file" ? nativeLiveHost() : undefined;
  const live = workspace && host ? { root: workspace.fsPath, host } : undefined;
  return new Promise((resolve, reject) => {
    childProcess.execFile(
      executable,
      singleFileScanArgs(root, live, executable),
      { cwd: workspace?.fsPath, timeout: SCAN_TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024, windowsHide: true },
      (error, out) => (scanCompleted(error as never) ? resolve(out) : reject(error ?? new Error("FactoryLine scan failed"))),
    );
  });
}

async function scanDocument(diagnostics: vscode.DiagnosticCollection, document: vscode.TextDocument, manual: boolean): Promise<void> {
  if (!vscode.workspace.isTrusted || document.uri.scheme !== "file" || document.languageId !== "python") {
    if (manual) void vscode.window.showWarningMessage("FactoryLine scans saved Python files in a trusted workspace.");
    return;
  }
  const key = document.uri.toString();
  if (inFlight.has(key) || running >= MAX_CONCURRENT_SCANS) {
    const queued = rescan.get(key);
    rescan.set(key, { document, manual: manual || Boolean(queued?.manual) });
    return;
  }
  inFlight.add(key);
  running += 1;
  const version = document.version;
  let dir: string | undefined;
  try {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "factoryline-scan-"));
    await fs.writeFile(path.join(dir, path.basename(document.fileName)), document.getText(), "utf8");
    const workspace = vscode.workspace.getWorkspaceFolder(document.uri)?.uri;
    const specs = scanDiagnosticSpecs(await runScan(dir, workspace), document.fileName);
    if (specs === null) throw new Error("the scan output was not a FactoryLine report");
    if (document.isClosed || document.version !== version) return;
    diagnostics.set(document.uri, specs.map(spec => {
      const item = new vscode.Diagnostic(new vscode.Range(spec.startLine, spec.startColumn, spec.endLine, spec.endColumn), spec.message, LEVEL[spec.level]);
      item.source = "FactoryLine scan";
      item.code = spec.code;
      return item;
    }));
  } catch (error) {
    // A failed scan keeps the previous diagnostics rather than reporting the file clean.
    if (manual) void vscode.window.showErrorMessage(`FactoryLine scan failed: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    inFlight.delete(key);
    running -= 1;
    if (dir) {
      const cleanupDir = dir;
      await fs.rm(cleanupDir, { recursive: true, force: true }).catch(() => {
        setTimeout(() => { void fs.rm(cleanupDir, { recursive: true, force: true }).catch(() => {}); }, 2_000).unref?.();
      });
    }
    const next = rescan.entries().next().value as [string, { document: vscode.TextDocument; manual: boolean }] | undefined;
    if (next) { rescan.delete(next[0]); if (!next[1].document.isClosed) void scanDocument(diagnostics, next[1].document, next[1].manual); }
  }
}

/** Opt-in scan-on-save: one saved file, static checks only, results as editor diagnostics. */
export function registerScanOnSave(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("factoryline-scan");
  const enabled = () => vscode.workspace.getConfiguration("factoryline").get<boolean>("scanOnSave", false);
  if (enabled() && vscode.workspace.isTrusted) {
    // Pay the CLI's cold start once, before the first save.
    void fs.mkdtemp(path.join(os.tmpdir(), "factoryline-warm-")).then(dir =>
      runScan(dir).catch(() => "").finally(() => fs.rm(dir, { recursive: true, force: true }).catch(() => {})),
    ).catch(() => {});
  }
  context.subscriptions.push(
    diagnostics,
    vscode.workspace.onDidSaveTextDocument(document => { if (enabled()) void scanDocument(diagnostics, document, false); }),
    vscode.workspace.onDidCloseTextDocument(document => { rescan.delete(document.uri.toString()); diagnostics.delete(document.uri); }),
    vscode.commands.registerCommand("factoryline.scanCurrentFile", async () => {
      const document = vscode.window.activeTextEditor?.document;
      if (!document) return;
      if (document.isDirty) await document.save();
      await scanDocument(diagnostics, document, true);
    }),
  );
}
