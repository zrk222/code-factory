import * as assert from "node:assert/strict";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { escapeHtml, receiptHtml, summarizeReceipt } from "../receipt";
import { factoryExecutable, factoryStudioUrl, isFeatureName, persistedIntentStatus, validIntentPath } from "../runner";
import { meterHtml, savingsHtml } from "../meter";
import { createUnapprovedRequirementProofDraft, findRequirementEvidence, isRequirementId, MAX_TEST_DECLARATIONS_PER_DOCUMENT, MAX_TEST_PROOF_MANIFEST_BYTES, readTestProofManifest, requirementIds, requirementProofManifestPath, testDeclarations, testProofId } from "../requirement";
import { scanCompleted, scanDiagnosticSpecs, singleFileScanArgs } from "../scan";
import { GITHUB_REPOSITORY_URL, shouldOfferGitHubStar, starPromptKey } from "../star_prompt";

const receipt = {
  schema: "factory.trace.v1",
  feature: "editor-layer",
  rollup: { verdict: "SHIPPABLE" },
  stage: "evidence",
};

assert.deepEqual(summarizeReceipt(receipt), {
  schema: "factory.trace.v1",
  feature: "editor-layer",
  verdict: "SHIPPABLE",
  stage: "evidence",
});
assert.equal(escapeHtml(`<receipt & "proof">`), "&lt;receipt &amp; &quot;proof&quot;&gt;");
assert.match(receiptHtml(receipt, "receipt <panel>"), /receipt &lt;panel&gt;/);
assert.match(receiptHtml(receipt, "receipt"), /SHIPPABLE/);
assert.equal(factoryExecutable("factory", "win32"), "factory.exe");
assert.equal(factoryExecutable("C:\\tools\\factory.exe", "win32"), "C:\\tools\\factory.exe");
assert.equal(factoryExecutable("factory", "linux"), "factory");
assert.match(meterHtml({ summary: { stages_measured: 2, build_wall_ms: 10, tokens_reported_by_modules: false }, activity: { stages_successful: 2, latest_stage: { module: "hsf", stage: "compile", ok: true } } }), /not reported by modules/);
assert.match(meterHtml({ summary: { flow: { agent_ms: { value: 12, known: 1, unknown: 0 }, first_pass_gate_rate: { value: 1, known: 1, unknown: 0 }, token_quality: { exact: 1, estimated: 0, unknown: 0 } } }, activity: {} }), /Agent time/);
assert.match(meterHtml({ summary: { flow: { agent_ms: { value: 12, known: 1, unknown: 0 }, first_pass_gate_rate: { value: 1, known: 1, unknown: 0 }, token_quality: { exact: 1, estimated: 0, unknown: 0 } } }, activity: {} }), /100.0%/);
assert.match(savingsHtml({ pairs: 2, time: { saved_total: 100, weighted_savings_rate: 0.25 }, tokens: { saved_total: -4, weighted_savings_rate: -0.1 }, cost_usd: { saved_total: null }, productivity: { gain_rate: null, coverage_rate: 0 } }), /100 ms/);
assert.match(savingsHtml({ pairs: 2, time: { saved_total: 100, weighted_savings_rate: 0.25 }, tokens: { saved_total: -4, weighted_savings_rate: -0.1 }, cost_usd: { saved_total: null }, productivity: { gain_rate: null, coverage_rate: 0 } }), /-4/);
assert.match(savingsHtml({ pairs: 2, time: {}, tokens: {}, cost_usd: {}, productivity: { gain_rate: null } }), /withheld until equivalent-outcome proof/);
assert.equal(isFeatureName("editor-layer_1"), true);
assert.equal(isFeatureName("editor layer; rm"), false);
assert.equal(factoryStudioUrl("marker: STUDIO_STARTED\nFactory Studio: http://127.0.0.1:43117/\n"), "http://127.0.0.1:43117/");
assert.equal(factoryStudioUrl("Factory Studio: http://0.0.0.0:43117/"), undefined);
test("persisted intent status binds the requested feature and fails closed on stale or invalid readback", () => {
  const result = { schema: "factory.continuation-package-result.v1", feature: "editor-layer",
    status: "LOCAL_PACKAGE_READY", state_sha256: "a".repeat(64), intent_sha256: "b".repeat(64) };
  assert.equal(persistedIntentStatus(JSON.stringify(result), "editor-layer").label, "Local package ready");
  assert.equal(persistedIntentStatus(JSON.stringify(result), "elsewhere").label, "Status unavailable");
  assert.equal(persistedIntentStatus('{"state":"stale"}', "editor-layer").label, "Stale");
  assert.equal(persistedIntentStatus('{"state":"not_started"}', "editor-layer").label, "Not started");
  const waiting = { ...result, status: "WAITING_FOR_HUMAN", checkpoint: "architecture_approval" };
  assert.match(persistedIntentStatus(JSON.stringify(waiting), "editor-layer").detail ?? "", /architecture approval/);
  assert.equal(validIntentPath("contracts/local release.json"), true);
  for (const invalid of ["", "C:\\release.json", "../manifest.json", "out/../package.zip", "/tmp/package", "out:file"]) {
    assert.equal(validIntentPath(invalid), false);
  }
});
assert.deepEqual(requirementIds("FR-101 maps to NFR-A11Y and FR-101."), ["FR-101", "NFR-A11Y"]);
assert.deepEqual(testDeclarations("def test_one():\nasync def test_two():\n", "python"), [
  { line: 0, name: "test_one" }, { line: 1, name: "test_two" },
]);
assert.deepEqual(testDeclarations("test('works', fn);\nit(\"also works\", fn);\ntest(name, fn);", "typescript"), [
  { line: 0, name: "works" }, { line: 1, name: "also works" },
]);
assert.deepEqual(testDeclarations("describe('suite', fn);", "ruby"), []);
assert.match(testProofId("tests/a.py", "test good"), /^test-test-good-line-0-[a-f0-9]{16}$/);
assert.notEqual(testProofId("tests/a.py", "test good", 1), testProofId("tests/a.py", "test good", 2));
test("isRequirementId accepts safe IDs", function isRequirementIdTest() {
  assert.equal(isRequirementId("REQ-TRACE_7"), true);
  assert.equal(isRequirementId("../outside"), false);
  assert.equal(isRequirementId(""), false);
});
test("requirementProofManifestPath rejects path syntax", function requirementProofManifestPathTest() {
  assert.equal(requirementProofManifestPath("/workspace", "REQ-TRACE_7"), path.join("/workspace", ".factory", "requirement-proofs", "REQ-TRACE_7", "e2e-manifest.json"));
  assert.throws(() => requirementProofManifestPath("/workspace", "../outside"), /Invalid requirement identifier/);
});
test("readTestProofManifest reads a bounded regular manifest", async function readTestProofManifestTest() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "cf-proof-read-"));
  try {
    const manifest = requirementProofManifestPath(root, "REQ-READ-1");
    await fs.mkdir(path.dirname(manifest), { recursive: true });
    await fs.writeFile(manifest, JSON.stringify({ id: "REQ-READ-1" }), { mode: 0o600 });
    assert.deepEqual(await readTestProofManifest(root, "REQ-READ-1"), { id: "REQ-READ-1" });
    await assert.rejects(readTestProofManifest(root, "../outside"), /Invalid proof identifier/);
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});
test("readTestProofManifest checks pre-abort before starting filesystem work", async function preAbortedProofReadTest() {
  const api = require("node:fs/promises") as { realpath: typeof fs.realpath };
  const original = api.realpath;
  let calls = 0;
  api.realpath = (async () => { calls += 1; throw new Error("unexpected filesystem access"); }) as typeof api.realpath;
  const controller = new AbortController(); controller.abort();
  try {
    await assert.rejects(readTestProofManifest(path.join(os.tmpdir(), "missing-proof-workspace"), "REQ-ABORT-1", controller.signal), /cancelled/);
    assert.equal(calls, 0);
  } finally { api.realpath = original; }
});
assert.equal(testDeclarations(Array.from({ length: MAX_TEST_DECLARATIONS_PER_DOCUMENT + 1 }, (_, i) => `def test_${i}():`).join("\n"), "python").length, MAX_TEST_DECLARATIONS_PER_DOCUMENT);
assert.deepEqual(testDeclarations("def test_oversized():\n" + "x".repeat(MAX_TEST_PROOF_MANIFEST_BYTES * 33), "python"), []);
assert.deepEqual(testDeclarations("def test_multibyte():\n" + "漢".repeat(800_000), "python"), []);
const requirementChecks = (async () => {
const requirementRoot = await fs.mkdtemp(path.join(os.tmpdir(), "cf-requirement-"));
try {
  await fs.mkdir(path.join(requirementRoot, ".factory", "nested"), { recursive: true });
  await fs.mkdir(path.join(requirementRoot, "tests"), { recursive: true });
  await fs.mkdir(path.join(requirementRoot, "node_modules", "tests"), { recursive: true });
  await fs.writeFile(path.join(requirementRoot, ".factory", "nested", "contract.json"), '{"requirement":"REQ-TRACE-7"}\n');
  await fs.writeFile(path.join(requirementRoot, "tests", "case.md"), "first line\nREQ-TRACE-7 is asserted here\n");
  await fs.writeFile(path.join(requirementRoot, "tests", "large.txt"), `REQ-TRACE-7 ${"x".repeat(2_000_001)}`);
  await fs.writeFile(path.join(requirementRoot, "node_modules", "tests", "ignored.md"), "REQ-TRACE-7");
  const matches = await findRequirementEvidence(requirementRoot, "REQ-TRACE-7");
  assert.deepEqual(matches.map(({ file, line }) => [path.relative(requirementRoot, file), line]), [
    [path.join(".factory", "nested", "contract.json"), 0],
    [path.join("tests", "case.md"), 1],
  ]);
  assert.match(matches[1].preview, /is asserted here/);
  // A file that is swapped or grows after the size check must not add unchecked text.
  const raceApi = require("node:fs/promises") as { open: typeof fs.open; stat: typeof fs.stat };
  const plain = { open: raceApi.open, stat: raceApi.stat };
  const target = path.join(requirementRoot, "tests", "case.md");
  const checkedText = "first line\nREQ-TRACE-7 is asserted here\n";
  const changes = {
    swap: async () => { await fs.rename(target, `${target}.old`); await fs.writeFile(target, `REQ-TRACE-7 ${"x".repeat(2_000_001)}`); },
    grow: async () => { await fs.appendFile(target, "REQ-TRACE-7 late\n"); },
  };
  for (const [name, change] of Object.entries(changes)) {
    let changed = 0;
    const once = async () => { if (!changed++) await change(); };
    raceApi.stat = (async (file: string) => {
      const info = await plain.stat(file);
      if (file === target) await once();
      return info;
    }) as typeof fs.stat;
    raceApi.open = (async (file: string, ...rest: []) => {
      const handle = await plain.open(file, ...rest);
      if (file !== target) return handle;
      const stat = handle.stat.bind(handle);
      handle.stat = (async () => { const info = await stat(); await once(); return info; }) as typeof handle.stat;
      return handle;
    }) as typeof fs.open;
    try {
      const held = await findRequirementEvidence(requirementRoot, "REQ-TRACE-7");
      assert.equal(changed, 1, name);
      const previews = held.filter(({ file }) => file === target).map(({ preview }) => preview);
      assert.deepEqual(previews, name === "swap" ? [matches[1].preview] : [], name);
    } finally {
      Object.assign(raceApi, plain);
      await fs.rm(`${target}.old`, { force: true });
      await fs.writeFile(target, checkedText);
    }
  }
  const draftId = testProofId("tests/case.md", "test sensitive behavior");
  const draftPath = await createUnapprovedRequirementProofDraft(requirementRoot, draftId, "tests/case.md");
  assert.equal((await readTestProofManifest(requirementRoot, draftId)).id, draftId);
  const fileApi = require("node:fs/promises") as { open: typeof fs.open };
  const open = fileApi.open;
  const cancelled = new AbortController();
  const captured: { handle?: Awaited<ReturnType<typeof fs.open>> } = {};
  fileApi.open = async (...args) => {
    const handle = await open(...args);
    captured.handle = handle;
    cancelled.abort();
    return handle;
  };
  try {
    await assert.rejects(readTestProofManifest(requirementRoot, draftId, cancelled.signal), /cancelled/);
    assert.ok(captured.handle);
    await assert.rejects(captured.handle.stat(), { code: "EBADF" });
  } finally {
    fileApi.open = open;
  }
  const draft = JSON.parse(await fs.readFile(draftPath, "utf8"));
  assert.deepEqual(draft, {
    schema: "factory.e2e_proof_manifest.v1",
    id: draftId,
    approval: { state: "unapproved", approved_by: "" },
    working_directory: ".",
    timeout_seconds: 120,
    network_egress: "not_granted",
    positive: { argv: [] },
    negative: { argv: [] },
    artifact_paths: ["tests/case.md"],
  });
  await assert.rejects(createUnapprovedRequirementProofDraft(requirementRoot, draftId, "tests/case.md"), { code: "EEXIST" });
  await assert.rejects(createUnapprovedRequirementProofDraft(requirementRoot, testProofId("tests/case.md", "linked"), "../outside.py"), /inside the workspace/);
  await fs.writeFile(draftPath, "not-json");
  await assert.rejects(readTestProofManifest(requirementRoot, draftId), SyntaxError);
  const oversizedId = testProofId("tests/case.md", "oversized");
  const oversizedDir = path.join(requirementRoot, ".factory", "requirement-proofs", oversizedId);
  await fs.mkdir(oversizedDir, { recursive: true });
  await fs.writeFile(path.join(oversizedDir, "e2e-manifest.json"), " ".repeat(MAX_TEST_PROOF_MANIFEST_BYTES + 1));
  await assert.rejects(readTestProofManifest(requirementRoot, oversizedId), /bounded regular single-link/);
  const linkedRoot = await fs.mkdtemp(path.join(os.tmpdir(), "cf-requirement-linked-"));
  const outsideProofs = await fs.mkdtemp(path.join(os.tmpdir(), "cf-requirement-outside-"));
  try {
    await fs.mkdir(path.join(linkedRoot, ".factory"));
    await fs.symlink(outsideProofs, path.join(linkedRoot, ".factory", "requirement-proofs"), "junction");
    await assert.rejects(readTestProofManifest(linkedRoot, draftId), /linked or non-directory/);
  } catch (error) {
    if (!(["EPERM", "EACCES", "ENOTSUP"].includes((error as NodeJS.ErrnoException).code ?? ""))) throw error;
  } finally {
    await fs.rm(linkedRoot, { recursive: true, force: true });
    await fs.rm(outsideProofs, { recursive: true, force: true });
  }
} finally {
  await fs.rm(requirementRoot, { recursive: true, force: true });
}
assert.equal(starPromptKey(), "factoryline.githubStarPromptedVersion");
assert.equal(shouldOfferGitHubStar(undefined, "0.8.1"), true);
assert.equal(shouldOfferGitHubStar("0.8.1", "0.8.1"), false);
assert.equal(shouldOfferGitHubStar("0.8.0", "0.8.1"), true);
assert.equal(GITHUB_REPOSITORY_URL, "https://github.com/zrk222/code-factory");
})();

const moduleLoader = require("node:module") as {
  _load: (request: string, parent: unknown, isMain: boolean) => unknown;
};
const fsPromises = require("node:fs/promises") as {
  realpath: (target: string) => Promise<string>;
};
const originalLoad = moduleLoader._load;
const originalRealpath = fsPromises.realpath;
const registeredCommands = new Map<string, (...args: unknown[]) => unknown>();
const warningMessages: string[] = [];
const registeredProviders: string[] = [];
const workspaceEvents = new Map<string, (value?: any) => void>();
const diagnosticEntries = new Map<string, unknown[]>();
let workspaceTrusted = true;
let activeDocument: any;
let workspaceRoot = path.resolve(os.tmpdir(), "cf-evidence");
let acceptDraft = false;
let openedDocuments = 0;
let disposedResources = 0;
let intentFixture = false;
let intentChoice = "status";
let intentConfirm = false;
let remoteIntentHost: string | undefined;
let intentConfigReads = 0;
let verifyFixture = false;
const notifications: string[][] = [];
const openedLinks: string[] = [];
let acceptBoard = false;
const intentAnswers: string[] = [];
const disposable = { dispose() { disposedResources += 1; } };
async function waitForDiagnostics(uri: string): Promise<void> {
  const deadline = Date.now() + 2000;
  while (!diagnosticEntries.has(uri) && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}
const outputChannel = { clear() {}, append() {}, appendLine() {}, show() {}, dispose() { disposedResources += 1; } };
class FakeEventEmitter {
  event = () => disposable;
  fire() {}
  dispose() {}
}
const fakeWatcher = {
  onDidChange: () => disposable,
  onDidCreate: () => disposable,
  onDidDelete: () => disposable,
};
const fakeVscode = {
  EventEmitter: FakeEventEmitter,
  env: { get remoteName() { return remoteIntentHost; }, openExternal: async (url: string) => openedLinks.push(url) },
  ViewColumn: { Beside: -2 },
  StatusBarAlignment: { Left: 1 },
  ProgressLocation: { Notification: 15 },
  workspace: {
    createFileSystemWatcher: () => fakeWatcher,
    onDidChangeTextDocument: (handler: (event: any) => void) => { workspaceEvents.set("change", handler); return disposable; },
    onDidChangeWorkspaceFolders: () => disposable,
    onDidOpenTextDocument: (handler: (document: any) => void) => { workspaceEvents.set("open", handler); return disposable; },
    onDidCloseTextDocument: (handler: (document: any) => void) => { workspaceEvents.set("close", handler); return disposable; },
    onDidSaveTextDocument: (handler: (document: any) => void) => { workspaceEvents.set("save", handler); return disposable; },
    getConfiguration: () => ({
      get: (key: string, fallback: unknown) => {
        if (verifyFixture && key === "command") return process.execPath;
        return intentFixture && key === "command" ? "untrusted-project-command.exe" : fallback;
      },
      inspect: () => {
        intentConfigReads += 1;
        return { globalValue: process.execPath, workspaceValue: "untrusted-project-command.exe" };
      },
    }),
    onDidGrantWorkspaceTrust: (handler: () => void) => { workspaceEvents.set("trust", handler); return disposable; },
    textDocuments: [],
    openTextDocument: async (uri: unknown) => uri === activeDocument?.uri ? activeDocument : { uri },
    get isTrusted() { return workspaceTrusted; },
    getWorkspaceFolder: (uri: any) => uri.scheme === "file" ? { uri: { scheme: "file", fsPath: workspaceRoot } } : undefined,
  },
  window: {
    createOutputChannel: () => outputChannel,
    registerTreeDataProvider: (id: string) => { registeredProviders.push(id); return disposable; },
    showWarningMessage: async (message: string) => {
      warningMessages.push(message);
      return intentFixture ? (intentConfirm ? "Continue locally" : undefined) : acceptDraft ? "Open proof draft" : undefined;
    },
    showQuickPick: async (items: { value?: string }[]) => intentFixture ? items.find(item => item.value === intentChoice) : items[0],
    showInputBox: async () => intentAnswers.shift(),
    createWebviewPanel: () => ({ webview: { html: "" } }),
    showInformationMessage: async (...args: string[]) => { notifications.push(args); },
    showErrorMessage: async (...args: string[]) => { notifications.push(args); return acceptBoard ? "Open SUDHI" : undefined; },
    withProgress: async (_options: unknown, task: (...args: unknown[]) => unknown) =>
      task(undefined, { onCancellationRequested: () => disposable }),
    showTextDocument: async () => { openedDocuments += 1; },
    get activeTextEditor() { return activeDocument ? { document: activeDocument } : undefined; },
  },
  commands: {
    registerCommand: (name: string, callback: (...args: unknown[]) => unknown) => {
      registeredCommands.set(name, callback);
      return disposable;
    },
  },
  languages: {
    registerCodeLensProvider: () => disposable,
    createDiagnosticCollection: () => ({
      set: (uri: any, diagnostics: unknown[]) => diagnosticEntries.set(uri.toString(), diagnostics),
      delete: (uri: any) => diagnosticEntries.delete(uri.toString()),
      dispose() { disposedResources += 1; },
    }),
  },
  Diagnostic: class { constructor(..._args: unknown[]) {} },
  DiagnosticSeverity: { Warning: 2, Information: 3 },
  Uri: { parse: (value: string) => value, file: (fsPath: string) => ({ scheme: "file", fsPath, toString: () => `file://${fsPath}` }) },
  CodeLens: class { constructor(..._args: unknown[]) {} },
  Range: class { constructor(..._args: unknown[]) {} },
};
void (async () => {
  await requirementChecks;
  moduleLoader._load = function (request, parent, isMain) {
    return request === "vscode" ? fakeVscode : originalLoad.call(this, request, parent, isMain);
  };
  const root = path.resolve(os.tmpdir(), "cf-evidence");
  const inRootFinding = path.join(root, "src", "finding.ts");
  const outsideFinding = path.resolve(os.tmpdir(), "cf-outside", "secret.ts");
  fsPromises.realpath = async target => {
    const resolved = path.resolve(target);
    if (resolved === root) return root;
    if (resolved === inRootFinding) return outsideFinding;
    return originalRealpath(target);
  };
  try {
    const { registerEvidence } = require("../evidence") as {
      registerEvidence: (context: { subscriptions: unknown[] }) => void;
    };
    const subscriptions: unknown[] = [];
    registerEvidence({ subscriptions });
    assert.ok(subscriptions.length >= 7);
    assert.deepEqual([...registeredCommands.keys()], [
      "factoryline.auditWorkspace",
      "factoryline.copyAuditSummary",
      "factoryline.inspectAudit",
      "factoryline.openAuditFinding",
    ]);
    const openAuditFinding = registeredCommands.get("factoryline.openAuditFinding") as
      | ((location: { root: string; path: string }) => Promise<unknown>)
      | undefined;
    assert.ok(openAuditFinding);

    await openAuditFinding({ root, path: path.join("..", "secret.txt") });
    assert.match(warningMessages.at(-1) || "", /outside the audited workspace/);
    await openAuditFinding({ root, path: path.join("src", "finding.ts") });
    assert.match(warningMessages.at(-1) || "", /resolves outside the audited workspace/);
    assert.equal(openedDocuments, 0);

    const { activate, deactivate } = require("../extension") as {
      activate: (context: { subscriptions: unknown[] }) => void;
      deactivate: () => void;
    };
    const docPath = path.join(root, "tests", "event-lifecycle.test.py");
    const docUri = { scheme: "file", fsPath: docPath, toString: () => `file://${docPath}` };
    const doc = { uri: docUri, languageId: "python", version: 1, getText: () => "def test_lifecycle():\n    pass\n", lineAt: () => ({ text: "def test_lifecycle():" }) };
    (fakeVscode.workspace.textDocuments as unknown[]).push(doc);
    activeDocument = doc;
    const workspaceState = new Map();
    const prompts = new Map<string, string>();
    const context = {
      subscriptions: [] as unknown[], workspaceState, extension: { packageJSON: { version: "2.1.7" } },
      globalState: { get: (key: string) => prompts.get(key), update: async (key: string, version: string) => prompts.set(key, version) },
    };
    activate(context);
    assert.ok(registeredProviders.includes("factorylineEvidence"));
    assert.ok(registeredCommands.has("factoryline.assemble"));
    assert.ok(registeredCommands.has("factoryline.continuePersisted"));
    assert.ok(registeredCommands.has("factoryline.openRequirementEvidence"));
    assert.ok(registeredCommands.has("factoryline.draftTestProof"));
    assert.ok(registeredCommands.has("factoryline.scanCurrentFile"));
    assert.ok(workspaceEvents.get("save"), "registerScanOnSave must subscribe to document saves");
    assert.ok(context.subscriptions.length >= 18);
    const openEvent = workspaceEvents.get("open");
    const changeEvent = workspaceEvents.get("change");
    const trustEvent = workspaceEvents.get("trust");
    const closeEvent = workspaceEvents.get("close");
    assert.ok(openEvent && changeEvent && trustEvent && closeEvent);
    openEvent(doc);
    await waitForDiagnostics(docUri.toString());
    assert.equal(diagnosticEntries.get(docUri.toString())?.length, 1, "opening a test document should produce its missing-draft diagnostic");
    workspaceTrusted = false;
    changeEvent({ document: doc });
    assert.equal(diagnosticEntries.has(docUri.toString()), false, "untrusted workspaces must clear test-proof diagnostics");
    const draftCommand = registeredCommands.get("factoryline.draftTestProof");
    assert.ok(draftCommand);
    await draftCommand(docUri, 0, "test_lifecycle");
    assert.match(warningMessages.at(-1) || "", /trusted workspace/);
    workspaceTrusted = true;
    await draftCommand();
    assert.match(warningMessages.at(-1) || "", /test_lifecycle.*line 1/);
    assert.equal(openedDocuments, 0, "the unconfirmed editor action must stay read-only");
    trustEvent();
    await waitForDiagnostics(docUri.toString());
    assert.equal(diagnosticEntries.get(docUri.toString())?.length, 1, "trust grant should refresh open-document diagnostics");
    closeEvent(doc);
    assert.equal(diagnosticEntries.has(docUri.toString()), false, "closing a document should remove its diagnostics");
    const proofRoot = await fs.mkdtemp(path.join(os.tmpdir(), "cf-editor-first-proof-"));
    try {
      workspaceRoot = proofRoot;
      const source = path.join(proofRoot, "test_lifecycle.py");
      await fs.writeFile(source, doc.getText());
      activeDocument = { ...doc, uri: fakeVscode.Uri.file(source) };
      acceptDraft = true;
      await draftCommand();
      const manifest = requirementProofManifestPath(proofRoot, testProofId("test_lifecycle.py", "test_lifecycle", 0));
      const original = await fs.readFile(manifest, "utf8");
      assert.equal(JSON.parse(original).approval.state, "unapproved");
      await draftCommand(activeDocument.uri, 0, "test_lifecycle");
      assert.equal(await fs.readFile(manifest, "utf8"), original);
      assert.equal(openedDocuments, 2, "each click opens the same local proof beside the test");
      const verify = registeredCommands.get("factoryline.verify");
      assert.ok(verify);
      verifyFixture = true;
      await fs.mkdir(path.join(proofRoot, "receipts"), { recursive: true });
      await fs.writeFile(path.join(proofRoot, "receipts", "stale.json"), '{"blocking_findings":99}');
      await fs.writeFile(path.join(proofRoot, "verify"), [
        'if (!process.argv.includes("--json")) process.exit(2);',
        'const feature = process.argv[2], shippable = feature === "clean";',
        'console.log(JSON.stringify({schema:"factory.verify.v2", feature, shippable, blockers: shippable ? [] : [{code:"STOP"}]}));',
        'process.exitCode = shippable ? 0 : 1;',
      ].join("\n"));
      notifications.length = 0;
      intentAnswers.push("clean", "blocked", "blocked", "blocked");
      await verify();
      assert.ok(notifications.some(row => row.includes("Star Code Factory")));
      assert.ok(!notifications.some(row => row.includes("Open SUDHI")));
      notifications.length = 0;
      await verify();
      await verify();
      assert.equal(notifications.length, 2);
      assert.match(notifications[0][0], /1 blocker\./);
      assert.deepEqual(notifications[0].slice(1), ["Open SUDHI", "Not now"]);
      assert.match(notifications[1][0], /blocked this run/);
      assert.deepEqual(openedLinks, []);
      context.extension.packageJSON.version = "2.1.8";
      acceptBoard = true;
      await verify();
      assert.deepEqual(openedLinks, ["https://sudhi.app/?ref=cf-vscode"]);
      acceptBoard = verifyFixture = false;
      const manageIntent = registeredCommands.get("factoryline.continuePersisted");
      assert.ok(manageIntent);
      const transcript = path.join(proofRoot, "intent-calls.jsonl");
      await fs.writeFile(path.join(proofRoot, "continue"), [
        'const fs = require("node:fs");',
        'const args = process.argv.slice(2);',
        'fs.appendFileSync("intent-calls.jsonl", JSON.stringify(args) + "\\n");',
        'process.stdout.write(JSON.stringify({state: "not_started"}));',
      ].join("\n"));
      Object.assign(workspaceState, { update: async (key: string, value: unknown) => workspaceState.set(key, value) });
      intentFixture = true;
      intentChoice = "setup";
      intentAnswers.push("editor-layer", "contract.json", "dist/local.zip");
      await manageIntent();
      const calls = async () => (await fs.readFile(transcript, "utf8")).trim().split("\n").map(line => JSON.parse(line) as string[]);
      assert.equal((await calls()).some(args => args.includes("--persist-intent")), false);
      assert.deepEqual(workspaceState.get(`factoryline.continuation:${proofRoot}`), {
        feature: "editor-layer", snapshot: { label: "Not started" },
      });
      intentConfirm = true;
      intentAnswers.push("editor-layer", "contract.json", "dist/local.zip");
      await manageIntent();
      assert.ok((await calls()).some(args => args.includes("--release-contract=contract.json") && args.includes("--package=dist/local.zip")));
      intentChoice = "resume";
      intentAnswers.push("editor-layer");
      await manageIntent();
      assert.ok((await calls()).some(args => args.includes("--persist-intent") && !args.some(arg => arg.startsWith("--package"))));
      const loader = 'fs.appendFileSync("intent-calls.jsonl", JSON.stringify(process.argv.slice(2)) + "\\n");';
      const waiting = { schema: "factory.continuation-package-result.v1", feature: "editor-layer", status: "WAITING_FOR_HUMAN",
        state_sha256: "a".repeat(64), intent_sha256: "b".repeat(64), checkpoint: "architecture_approval" };
      await fs.writeFile(path.join(proofRoot, "continue"),
        `const fs = require("node:fs"); ${loader} process.stdout.write(${JSON.stringify(JSON.stringify(waiting))});`);
      intentChoice = "status";
      intentAnswers.push("editor-layer");
      await manageIntent();
      const beforeReload = (await calls()).length;
      const configBeforeReload = intentConfigReads;
      const intentStatus = { text: "", tooltip: "", visible: false,
        show() { this.visible = true; }, hide() { this.visible = false; }, dispose() {} };
      Object.assign(fakeVscode.window, { createStatusBarItem: (_alignment: unknown, priority: number) =>
        priority === 24 ? intentStatus : undefined });
      activate({ ...context, subscriptions: [] });
      assert.match(intentStatus.text, /editor-layer.*Last checked: Review required/);
      assert.match(intentStatus.tooltip, /architecture approval/);
      assert.equal(intentConfigReads, configBeforeReload);
      assert.equal((await calls()).length, beforeReload);
      await fs.writeFile(path.join(proofRoot, "continue"),
        `const fs = require("node:fs"); ${loader} process.stdout.write('{"state":"stale"}');`);
      intentAnswers.push("editor-layer");
      await registeredCommands.get("factoryline.continuePersisted")!();
      assert.match(intentStatus.text, /Last checked: Stale$/);
      assert.doesNotMatch(intentStatus.text, /ready/i);
      remoteIntentHost = "ssh-remote";
      activate({ ...context, subscriptions: [] });
      assert.equal(intentStatus.visible, false);
      const beforeRemote = (await calls()).length;
      await registeredCommands.get("factoryline.continuePersisted")!();
      assert.equal((await calls()).length, beforeRemote);
      assert.match(warningMessages.at(-1) ?? "", /local editor window/);
    } finally {
      intentFixture = false;
      remoteIntentHost = undefined;
      await fs.rm(proofRoot, { recursive: true, force: true });
    }
    const beforeDeactivate = disposedResources;
    deactivate();
    assert.equal(disposedResources, beforeDeactivate + 1);
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  } finally {
    moduleLoader._load = originalLoad;
    fsPromises.realpath = originalRealpath;
  }
})();

test("single-file scan findings map to editor ranges as the scanner reports them", () => {
  // Measured: `    return yaml.load(open(p))` reports line 4, column 11, end_column 29.
  const report = JSON.stringify({ static_security: { findings: [
    { code: "SECURITY_UNSAFE_YAML", message: "YAML is loaded without an explicit reviewed Loader.", severity: "HIGH", path: "loader.py", line: 4, column: 11, end_line: 4, end_column: 29 },
    { code: "OTHER", message: "elsewhere", severity: "HIGH", path: "other.py", line: 3 },
    { code: "BAD", message: "no line", severity: "LOW", path: "loader.py" },
  ] } });
  const specs = scanDiagnosticSpecs(report, "/work/pkg/loader.py");
  assert.deepEqual(specs, [{ startLine: 3, startColumn: 11, endLine: 3, endColumn: 29,
    message: "YAML is loaded without an explicit reviewed Loader. (single-file scan; cross-file context not applied)", code: "SECURITY_UNSAFE_YAML", level: "warning" }]);
  assert.equal(scanDiagnosticSpecs("not json", "loader.py"), null);
  assert.equal(scanDiagnosticSpecs("{\"partial\": true}", "loader.py"), null);
  assert.equal(scanDiagnosticSpecs(JSON.stringify({ static_security: { findings: [] } }), "loader.py"), null);
  const clean = { findings: [], audit_coverage: { complete: true, files_audited: 1 } };
  assert.deepEqual(scanDiagnosticSpecs(JSON.stringify({ static_security: clean }), "loader.py"), []);
  assert.equal(scanDiagnosticSpecs(JSON.stringify({ state: "INCOMPLETE", static_security: clean }), "loader.py"), null);
  assert.equal(scanDiagnosticSpecs(JSON.stringify({ static_security: clean }), "loader.py", 2), null);
  const scoped = { schema: "factory.repo-scan.v1", state: "INCOMPLETE", verdict: "INCOMPLETE",
    gate: { decision: "PASS", semantic_coverage: { status: "complete" } }, static_security: { ...clean, state: "CLEAN" } };
  assert.deepEqual(scanDiagnosticSpecs(JSON.stringify(scoped), "loader.py"), []);
  for (const change of [{ verdict: "BLOCK" }, { schema: "other" }, { static_security: { ...clean, state: "UNKNOWN" } },
    { static_security: { ...clean, audit_coverage: { complete: true, files_audited: 2 } } }]) {
    assert.equal(scanDiagnosticSpecs(JSON.stringify({ ...scoped, ...change }), "loader.py"), null);
  }
  scoped.gate.semantic_coverage.status = "partial";
  assert.equal(scanDiagnosticSpecs(JSON.stringify(scoped), "loader.py"), null);
  assert.equal(scanDiagnosticSpecs(JSON.stringify({ ...scoped, state: "PASS", verdict: "PASS" }), "loader.py"), null);
  scoped.gate.semantic_coverage.status = "complete";
  scoped.gate.decision = "BLOCK";
  assert.equal(scanDiagnosticSpecs(JSON.stringify({ ...scoped, state: "PASS", verdict: "PASS" }), "loader.py"), null);
  assert.deepEqual(singleFileScanArgs("/tmp/x"), ["scan", "--root", "/tmp/x", "--static-only", "--json"]);
  assert.deepEqual(singleFileScanArgs("/tmp/saved file"), ["scan", "--root", "/tmp/saved file", "--static-only", "--json"]);
  assert.equal(scanCompleted(null), true);
  assert.equal(scanCompleted({ code: 2 }), true);
  assert.equal(scanCompleted({ code: 2, killed: true, signal: "SIGTERM" }), false);
  assert.equal(scanCompleted({ code: 1 }), false);
  assert.equal(scanCompleted({ code: "ERR_CHILD_PROCESS_STDIO_MAXBUFFER" }), false);
});
