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
const saving = new Set<vscode.TextDocument>();
type Pending = { document: vscode.TextDocument; manual: boolean; done: Promise<void>; finish: () => void };
const rescan = new Map<string, Pending>();
let running = 0;

function runScan(root: string, workspace?: vscode.Uri): Promise<{ output: string; exitCode: number }> {
  const command = vscode.workspace.getConfiguration("factoryline", workspace).get<string>("command", "factory");
  const executable = factoryExecutable(command);
  const host = workspace?.scheme === "file" ? nativeLiveHost() : undefined;
  // Live rejects a project root paired with an unrelated temporary scan root.
  // Keep this copy isolated and never open a viewer for a disposable directory.
  const env = { ...process.env, FACTORY_LIVE_AUTO: "off", ...(host && { FACTORY_LIVE_HOST: host }) };
  return new Promise((resolve, reject) => {
    childProcess.execFile(
      executable,
      singleFileScanArgs(root),
      { cwd: root, env, timeout: SCAN_TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024, windowsHide: true },
      (error, output) => {
        if (scanCompleted(error)) resolve({ output, exitCode: error ? 2 : 0 });
        else reject(new Error(error?.killed ? "timed out" : "could not run the CLI"));
      },
    );
  });
}

function eligible(document: vscode.TextDocument): boolean {
  return vscode.workspace.isTrusted && !document.isClosed && document.uri.scheme === "file" && document.languageId === "python";
}

async function scanDocument(diagnostics: vscode.DiagnosticCollection, document: vscode.TextDocument, manual: boolean): Promise<void> {
  if (!eligible(document) || document.isDirty) {
    if (manual) void vscode.window.showWarningMessage("FactoryLine scans saved Python files in a trusted workspace.");
    return;
  }
  const key = document.uri.toString();
  if (inFlight.has(key) || running >= MAX_CONCURRENT_SCANS) {
    const queued = rescan.get(key);
    if (queued) {
      queued.manual ||= manual;
      return queued.done;
    }
    let finish!: () => void;
    const done = new Promise<void>(resolve => { finish = resolve; });
    rescan.set(key, { document, manual, done, finish });
    return done;
  }
  inFlight.add(key);
  running += 1;
  const version = document.version;
  const current = () => eligible(document) && !document.isDirty && document.version === version;
  let dir: string | undefined;
  try {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "factoryline-scan-"));
    if (!current()) return;
    await fs.writeFile(path.join(dir, path.basename(document.fileName)), document.getText(), { encoding: "utf8", mode: 0o600, flag: "wx" });
    if (!current()) return;
    const workspace = vscode.workspace.getWorkspaceFolder(document.uri)?.uri;
    const { output, exitCode } = await runScan(dir, workspace);
    if (!current()) return;
    const specs = scanDiagnosticSpecs(output, document.fileName, exitCode);
    if (specs === null) throw new Error("missing or incomplete report");
    diagnostics.set(document.uri, specs.map(spec => {
      const item = new vscode.Diagnostic(new vscode.Range(spec.startLine, spec.startColumn, spec.endLine, spec.endColumn), spec.message, LEVEL[spec.level]);
      item.source = "FactoryLine scan";
      item.code = spec.code;
      return item;
    }));
    if (manual) vscode.window.setStatusBarMessage(`FactoryLine · This file only · ${specs.length} diagnostics · Workspace unverified`, 5000);
  } catch (error) {
    // A failed scan keeps the previous diagnostics rather than reporting the file clean.
    if (manual && current()) {
      const detail = error instanceof Error && error.message === "timed out" ? "timed out" : "failed or returned an incomplete report";
      void vscode.window.showErrorMessage(`FactoryLine scan ${detail}. File unchecked. Check factoryline.command and the CLI installation.`);
    }
  } finally {
    if (dir) {
      const cleanupDir = dir;
      await fs.rm(cleanupDir, { recursive: true, force: true }).catch(() => {
        setTimeout(() => { void fs.rm(cleanupDir, { recursive: true, force: true }).catch(() => {}); }, 2_000).unref?.();
      });
    }
    // Keep saves coalesced through cleanup, then release and drain without yielding.
    inFlight.delete(key);
    running -= 1;
    for (const [id, pending] of rescan) {
      if (running >= MAX_CONCURRENT_SCANS) break;
      if (inFlight.has(id)) continue;
      rescan.delete(id);
      void scanDocument(diagnostics, pending.document, pending.manual).finally(pending.finish);
    }
  }
}

/** Opt-in scan-on-save: one saved file, static checks only, results as editor diagnostics. */
export function registerScanOnSave(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("factoryline-scan");
  const enabled = () => vscode.workspace.getConfiguration("factoryline").get<boolean>("scanOnSave", false);
  context.subscriptions.push(
    diagnostics,
    vscode.workspace.onDidSaveTextDocument(document => {
      if (!saving.has(document) && enabled()) void scanDocument(diagnostics, document, false);
    }),
    vscode.workspace.onDidCloseTextDocument(document => {
      const key = document.uri.toString();
      rescan.get(key)?.finish();
      rescan.delete(key);
      diagnostics.delete(document.uri);
    }),
    vscode.commands.registerCommand("factoryline.scanCurrentFile", async () => {
      const document = vscode.window.activeTextEditor?.document;
      if (!document) return;
      if (!eligible(document)) return scanDocument(diagnostics, document, true);
      if (document.isDirty) {
        if (saving.has(document)) return;
        saving.add(document);
        try {
          if (!await document.save()) {
            void vscode.window.showWarningMessage("FactoryLine did not scan because the file was not saved.");
            return;
          }
        } catch {
          void vscode.window.showErrorMessage("FactoryLine could not save the file. File unchecked.");
          return;
        } finally {
          saving.delete(document);
        }
      }
      await scanDocument(diagnostics, document, true);
    }),
  );
}
