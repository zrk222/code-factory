import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";

type LocalUri = { scheme: string; fsPath: string };

test("Scan Current File isolates one saved version and preserves diagnostics on runner failures", async () => {
  const loader = require("node:module");
  const originalLoad = loader._load;
  const project = await fs.mkdtemp(path.join(os.tmpdir(), "cf project "));
  const fileName = path.join(project, "my file.py");
  const uri = { scheme: "file", fsPath: fileName, toString: () => fileName };
  const messages: string[] = [];
  const statuses: string[] = [];
  let duringCleanup: (() => void) | undefined;
  const scanFs = {
    ...fs,
    async rm(...args: Parameters<typeof fs.rm>) {
      const fire = duringCleanup;
      duringCleanup = undefined;
      fire?.();
      return fs.rm(...args);
    },
  };
  let trusted = true, auto = false, saved = true, calls = 0, updates = 0;
  let scan!: () => Promise<void>;
  let saveEvent!: (doc: unknown) => void;
  const doc = {
    fileName, uri, languageId: "python", isDirty: true, isClosed: false, version: 1,
    getText: () => "total = 42\n",
    save: async () => {
      if (!saved) return false;
      doc.isDirty = false;
      saveEvent(doc);
      return true;
    },
  };
  const fake = {
    env: { appName: "Visual Studio Code" },
    workspace: {
      get isTrusted() { return trusted; },
      getWorkspaceFolder: () => ({ uri: { scheme: "file", fsPath: project } }),
      getConfiguration: () => ({ get: (key: string) => key === "command" ? path.join(project, "custom factory") : auto }),
      onDidSaveTextDocument: (fn: typeof saveEvent) => { saveEvent = fn; },
      onDidCloseTextDocument() {},
    },
    window: {
      activeTextEditor: { document: doc },
      showErrorMessage: (m: string) => messages.push(m),
      showWarningMessage: (m: string) => messages.push(m),
      setStatusBarMessage: (message: string) => statuses.push(message),
    },
    commands: { registerCommand: (_name: string, fn: typeof scan) => { scan = fn; } },
    languages: { createDiagnosticCollection: () => ({ set: () => updates++, delete() {} }) },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
    Diagnostic: class {}, Range: class {},
  };
  let stdout = JSON.stringify({ static_security: { findings: [], audit_coverage: { complete: true, files_audited: 1 } } });
  let failure: object | null = null;
  let beforeResult = () => {};
  let launch: { command: string; args: string[]; cwd: string; mode: string; content: string } | undefined;
  const child = {
    execFile(command: string, args: string[], options: any, callback: (error: object | null, text: string) => void) {
      calls++;
      const cwd = options.cwd;
      const dir = args[args.indexOf("scan") + 2];
      launch = { command, args, cwd, mode: options.env?.FACTORY_LIVE_AUTO, content: require("node:fs").readFileSync(path.join(dir, "my file.py"), "utf8") };
      beforeResult();
      callback(failure, stdout);
    },
  };
  const modulePath = require.resolve("../scan_on_save");
  const livePath = require.resolve("../live");
  const previousModules = [modulePath, livePath].map(key => [key, require.cache[key]] as const);
  const oldMode = process.env.FACTORY_LIVE_AUTO;
  try {
    process.env.FACTORY_LIVE_AUTO = "auto";
    loader._load = function (request: string, ...rest: unknown[]) {
      if (request === "vscode") return fake;
      if (request === "node:child_process") return child;
      if (request === "node:fs/promises") return scanFs;
      return originalLoad.call(this, request, ...rest);
    };
    for (const [key] of previousModules) delete require.cache[key];
    require("../scan_on_save").registerScanOnSave({ subscriptions: [] });
    await scan();
    assert.ok(launch);
    assert.deepEqual(launch.args, ["scan", "--root", launch.cwd, "--static-only", "--json"]);
    assert.notEqual(launch.cwd, project);
    assert.equal(launch.mode, "off");
    assert.equal(launch.command, path.join(project, "custom factory"));
    assert.equal(launch.content, doc.getText());
    await assert.rejects(fs.stat(launch.cwd), { code: "ENOENT" });
    assert.equal(calls, 1);
    assert.equal(updates, 1);
    assert.match(statuses[0], /This file only .* Workspace unverified/);

    auto = true;
    doc.isDirty = true;
    await scan();
    assert.equal(calls, 2, "manual save must wait for exactly one scan");
    assert.equal(updates, 2);
    saved = false;
    doc.isDirty = true;
    await scan();
    assert.equal(calls, 2, "cancelled save must not launch");
    trusted = false;
    saved = true;
    await scan();
    assert.equal(doc.isDirty, true, "untrusted workspace must not save");
    trusted = true;
    doc.isDirty = false;
    failure = { code: 2 };
    await scan();
    assert.equal(updates, 2, "an error exit with no findings cannot erase diagnostics");
    stdout = JSON.stringify({ static_security: { findings: [{ path: "my file.py", line: 1, message: "sample" }] } });
    await scan();
    assert.equal(updates, 3);
    failure = { code: 2, killed: true };
    await scan();
    failure = null;
    stdout = JSON.stringify({ state: "INCOMPLETE", static_security: { findings: [] } });
    await scan();
    stdout = "not json";
    await scan();
    assert.equal(updates, 3);
    assert.equal(messages.length, 6);
    assert.ok(messages.some(message => message.includes("timed out. File unchecked.")));
    stdout = JSON.stringify({ static_security: { findings: [], audit_coverage: { complete: true, files_audited: 1 } } });
    beforeResult = () => { doc.version++; };
    await scan();
    assert.equal(updates, 3, "stale responses must not overwrite diagnostics");
    beforeResult = () => { trusted = false; };
    await scan();
    assert.equal(updates, 3, "trust lost during a scan must invalidate results");
    trusted = true;
    let queued: Promise<void> | undefined;
    beforeResult = () => {
      beforeResult = () => {};
      doc.version++;
      queued = scan();
    };
    const priorCalls = calls;
    let third: Promise<void> | undefined;
    duringCleanup = () => { doc.version++; third = scan(); };
    await scan();
    assert.ok(queued && third);
    await Promise.all([queued, third]);
    assert.equal(calls, priorCalls + 2, "a save during cleanup must join the queued scan");
    assert.equal(updates, 4, "the queued command waits for the newest version");
  } finally {
    loader._load = originalLoad;
    for (const [key, previous] of previousModules) {
      if (previous) require.cache[key] = previous;
      else delete require.cache[key];
    }
    if (oldMode === undefined) delete process.env.FACTORY_LIVE_AUTO;
    else process.env.FACTORY_LIVE_AUTO = oldMode;
    await fs.rm(project, { recursive: true, force: true });
  }
});

test("trusted local Live markers open, reuse and explicitly reopen the editor panel", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "factoryline-editor-live-"));
  const directory = path.join(root, ".factory", "live-" + "a".repeat(24));
  await fs.mkdir(directory, { recursive: true });
  const rootUri = { scheme: "file", fsPath: root };
  const markerUri = { scheme: "file", fsPath: path.join(directory, "panel.json") };
  const resolvedRoot = await fs.realpath(root);
  const scopedHash = (letter: string) => createHash("sha256").update(resolvedRoot + "-" + letter.repeat(24)).digest("hex");
  const workspaceId = scopedHash("a");
  const build = "7".repeat(64);
  let observedBuild: string | undefined;
  let requests = 0;
  let pulseRequests = 0;
  let latest: Record<string, unknown> | null = null;
  let observedHash = workspaceId;
  const server = http.createServer((request, response) => {
    if (request.url === "/api/live/pulse") {
      pulseRequests += 1;
      response.end(JSON.stringify({ schema: "factory.live-pulse.v1", workspace_sha256: observedHash, viewer_sha256: observedBuild, latest }));
      return;
    }
    requests += 1;
    assert.equal(request.url, "/api/live/health");
    response.end(JSON.stringify({ schema: "factory.live-view.v1", workspace_sha256: observedHash, viewer_sha256: observedBuild }));
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address && typeof address === "object");
  const port = address.port;
  const record = { schema: "factory.live-panel.v1", host: "cursor", port, workspace_sha256: workspaceId };
  const write = (fields: Record<string, unknown> = {}) =>
    fs.writeFile(markerUri.fsPath, JSON.stringify({ ...record, started_ms: Date.now(), ...fields }));

  let onMarker!: (uri: LocalUri) => void;
  let onOperation!: (uri: LocalUri) => void;
  let openLive!: () => Promise<void>;
  let trusted = false;
  let remote: string | undefined;
  let dismissed: string[] = [];
  let statusVisible = false;
  let picked = false;
  let paints = 0, statusText = "";
  const status = { command: "", get text() { return statusText; }, set text(text: string) { statusText = text; paints++; }, color: { id: "" }, show() { statusVisible = true; }, dispose() {} };
  const messages: string[] = [];
  let grant = () => {};
  let visibleFiles = [markerUri];
  const terminal: string[] = [];
  const launches: string[] = [];
  const disposable = { dispose() {} };
  const panels: { webview: { html: string }; dispose: () => void }[] = [];
  const focus: boolean[] = [];
  const reveals: number[] = [];
  const fake = {
    env: { appName: "Cursor", get remoteName() { return remote; } },
    Uri: { file: (fsPath: string) => ({ fsPath, scheme: "file" }) },
    ThemeColor: class { constructor(readonly id: string) {} },
    ViewColumn: { Beside: -2 },
    StatusBarAlignment: { Left: 1 },
    workspace: {
      get isTrusted() { return trusted; },
      workspaceFolders: [{ uri: rootUri }],
      getWorkspaceFolder: () => ({ uri: rootUri }),
      findFiles: async () => visibleFiles,
      createFileSystemWatcher: (pattern: string) => ({
        ...disposable,
        onDidCreate: (handler: typeof onMarker) => {
          if (pattern.endsWith("panel.json")) onMarker = handler;
          else onOperation = handler;
          return disposable;
        },
        onDidChange: () => disposable,
        onDidDelete: () => disposable,
      }),
      onDidGrantWorkspaceTrust: (handler: () => void) => { grant = handler; return disposable; },
    },
    window: {
      createStatusBarItem: () => status,
      onDidChangeActiveTextEditor: () => disposable,
      showInformationMessage: async (message: string) => { messages.push(message); },
      showQuickPick: async (options: {file: LocalUri}[]) => {
        picked = true;
        return options.find(item => item.file.fsPath === markerUri.fsPath);
      },
      createWebviewPanel: (_id: string, _title: string, options: { preserveFocus: boolean }) => {
        focus.push(options.preserveFocus);
        let onDispose = () => {};
        const panel = {
          webview: { html: "" },
          onDidDispose: (handler: () => void) => { onDispose = handler; },
          viewColumn: 3,
          reveal(column: number) { reveals.push(column); },
          dispose() { onDispose(); },
        };
        panels.push(panel);
        return panel;
      },
    },
    commands: {
      registerCommand: (name: string, handler: typeof openLive) => {
        assert.equal(name, "factoryline.openLiveActivity");
        openLive = handler;
        return disposable;
      },
    },
  };
  const loader = require("node:module") as { _load: (...args: unknown[]) => unknown };
  const load = loader._load;
  const context = {
    subscriptions: [] as { dispose(): void }[],
    environmentVariableCollection: {
      persistent: true,
      replace(name: string, value: string) { terminal.push(name + "=" + value); },
    },
    workspaceState: {
      get: () => dismissed,
      async update(_key: string, value: string[]) { dismissed = value; },
    },
  };
  const previousMode = process.env.FACTORY_LIVE_AUTO;
  const previousHost = process.env.FACTORY_LIVE_HOST;
  delete process.env.FACTORY_LIVE_HOST;
  try {
    process.env.FACTORY_LIVE_AUTO = "auto";
    loader._load = (id, ...args) => id === "vscode" ? fake : load.apply(loader, [id, ...args]);
    const live = require("../live") as typeof import("../live");
    loader._load = load;
    live.registerLivePanel(context as unknown as import("vscode").ExtensionContext, async (cwd, host) => {
      assert.equal(cwd, root);
      launches.push(host);
      visibleFiles = [markerUri];
      await write();
      return true;
    });
    assert.deepEqual(terminal, []);
    assert.equal(statusVisible, false);
    assert.equal(status.command, "factoryline.openLiveActivity");
    assert.match(status.text, /Unknown$/);
    for (const name of ["Visual Studio Code", "VSCodium", "Windsurf", "Trae", "Kiro", "Antigravity"]) {
      fake.env.appName = name;
      trusted = true;
      assert.equal(live.nativeLiveHost(), "vscode");
    }
    trusted = false;
    fake.env.appName = "Cursor";
    assert.equal(live.nativeLiveHost(), undefined);
    await write();
    onMarker(markerUri);
    await delay(20);
    assert.equal(requests, 0);

    trusted = true;
    remote = "ssh-remote";
    assert.equal(live.nativeLiveHost(), undefined);
    onMarker(markerUri);
    await delay(20);
    assert.equal(requests, 0);
    await openLive();
    assert.deepEqual(launches, []);
    remote = undefined;
    assert.equal(live.nativeLiveHost(), "cursor");

    process.env.FACTORY_LIVE_AUTO = "off";
    assert.equal(live.nativeLiveHost(), undefined);
    onMarker(markerUri);
    await delay(20);
    assert.equal(requests, 0);
    process.env.FACTORY_LIVE_AUTO = "popup";
    assert.equal(live.nativeLiveHost(), "cursor");
    onMarker(markerUri);
    await delay(20);
    assert.equal(requests, 0);
    process.env.FACTORY_LIVE_AUTO = "auto";

    const linkedDirectory = path.join(root, ".factory", "live");
    await fs.symlink(directory, linkedDirectory, "junction");
    onMarker({ scheme: "file", fsPath: path.join(linkedDirectory, "panel.json") });
    await delay(30);
    assert.equal(requests, 0);

    for (const fields of [{ host: "vscode" }, { started_ms: Date.now() - 31_000 }, { workspace_sha256: scopedHash("b") },
      { viewer_sha256: null }, { viewer_sha256: "invalid" }]) {
      await write(fields);
      onMarker(markerUri);
      await delay(60);
      assert.equal(requests, 0);
    }
    observedHash = "c".repeat(64);
    await write();
    onMarker(markerUri);
    await until(() => requests === 1);
    await delay(20);
    assert.equal(panels.length, 0);

    observedHash = workspaceId;
    await write({ viewer_sha256: build });
    for (const wrong of [undefined, "d".repeat(64)]) {
      observedBuild = wrong;
      const before = requests;
      onMarker(markerUri);
      await until(() => requests > before);
      await delay(20);
      assert.equal(panels.length, 0, "a new marker must not attach to an older viewer");
    }
    observedBuild = build;
    onMarker(markerUri);
    await until(() => panels.length === 1);
    const html = panels[0].webview.html;
    assert.match(html, /127\.0\.0\.1:\d+\/activity\?view=guided&amp;panel=1/);
    assert.deepEqual(focus, [true]);
    onMarker(markerUri);
    await until(() => requests === 5);
    assert.equal(panels.length, 1);
    observedBuild = undefined;
    await write();

    panels[0].dispose();
    assert.deepEqual(dismissed, [workspaceId]);
    onMarker(markerUri);
    await delay(30);
    assert.equal(requests, 5);
    const second = { scheme: "file", fsPath: path.join(root, ".factory", "live-" + "b".repeat(24), "panel.json") };
    await fs.mkdir(path.dirname(second.fsPath));
    observedHash = scopedHash("b");
    await fs.writeFile(second.fsPath, JSON.stringify({ ...record, workspace_sha256: observedHash, started_ms: Date.now() }));
    onMarker(second);
    await until(() => panels.length === 2);
    observedHash = workspaceId;
    visibleFiles = [second, markerUri];
    process.env.FACTORY_LIVE_AUTO = "off";
    await write({ viewer_sha256: "broken" });
    observedBuild = build;
    await openLive();
    assert.equal(panels.length, 2, "manual reopen must not fall back to a cached marker after drift");
    assert.match(messages.pop()!, /reconnect/);
    observedBuild = undefined;
    await write();
    await openLive();
    assert(picked);
    assert.equal(panels.length, 3);
    assert.deepEqual(focus, [true, true, false]);
    assert.deepEqual(dismissed, []);
    assert.deepEqual(launches, []);
    visibleFiles = [];
    process.env.FACTORY_LIVE_AUTO = "auto";
    grant();
    assert.deepEqual(terminal, ["FACTORY_LIVE_HOST=cursor"]);
    assert.equal(context.environmentVariableCollection.persistent, false);
    await openLive();
    assert.deepEqual(launches, ["cursor"]);
    assert.equal(panels.length, 3);
    assert(statusVisible);
    assert.deepEqual(reveals, [3]);

    // The mock reuses one port for different workspaces. Close both old panes
    // before changing its identity so their health checks cannot add pulses.
    panels[1].dispose();
    panels[2].dispose();

    const third = { scheme: "file", fsPath: path.join(root, ".factory", "live-" + "c".repeat(24), "panel.json") };
    await fs.mkdir(path.dirname(third.fsPath));
    observedHash = scopedHash("c");
    const issued = Date.now();
    await fs.writeFile(third.fsPath, JSON.stringify({
      ...record, workspace_sha256: observedHash, started_ms: issued, trigger: "check",
    }));
    latest = {
      id: "operation-" + "0".repeat(20) + "-" + "a".repeat(32),
      action: "check", state: "red", started_ms: issued, elapsed_ms: 1,
    };
    const before = pulseRequests;
    observedBuild = build;
    onMarker(third);
    await until(() => pulseRequests > before);
    await delay(30);
    assert.match(status.text, /Unknown$/);
    assert.equal(panels.length, 3, "a different build cannot open the pane with a blocked verdict");
    observedBuild = undefined;
    latest = { ...latest, started_ms: issued - 2_000, elapsed_ms: 1_000 };
    onMarker(third);
    await until(() => pulseRequests > before + 1);
    assert.equal(panels.length, 3);
    assert.match(status.text, /Unknown$/);

    const operationId = "operation-" + "1".repeat(20) + "-" + "a".repeat(32);
    const operation = { scheme: "file", fsPath: path.join(path.dirname(third.fsPath), operationId + ".json") };
    const started = Date.now() - 20_000;
    latest = { id: operationId, action: "check", state: "running", started_ms: started, elapsed_ms: 20_000 };
    onOperation(operation);
    await until(() => /Running$/.test(status.text));
    assert.equal(status.color.id, "charts.yellow");
    assert.equal(panels.length, 3);

    latest = { ...latest, state: "green", elapsed_ms: Date.now() - started };
    onOperation(operation);
    await until(() => /Clean$/.test(status.text) && messages.length === 1);
    assert.equal(status.color.id, "charts.green");
    assert.equal(panels.length, 3);
    // Wait for the duplicate green response before changing the server fixture.
    const greenPaints = paints;
    const greenRequests = pulseRequests;
    onOperation(operation);
    await until(() => pulseRequests > greenRequests && paints > greenPaints);
    assert.match(status.text, /Clean$/);
    assert.equal(messages.length, 1);

    latest = { ...latest, state: "amber" };
    onOperation(operation);
    await until(() => /Limited coverage$/.test(status.text));
    assert.equal(status.color.id, "charts.yellow");
    assert.equal(panels.length, 3);

    const red = "operation-" + "2".repeat(20) + "-" + "a".repeat(32);
    latest = { id: red, action: "check", state: "red", started_ms: Date.now(), elapsed_ms: 0 };
    onOperation({ ...operation, fsPath: path.join(path.dirname(third.fsPath), red + ".json") });
    await until(() => panels.length === 4);
    assert.match(status.text, /Blocked$/);
    assert.equal(status.color.id, "charts.red");
    assert.equal(messages.length, 1);
    panels[3].dispose();
    observedHash = scopedHash("f");
    onOperation(operation);
    await until(() => /Unknown$/.test(status.text));
    assert.equal(panels.length, 4);
    const after = pulseRequests;
    await delay(200);
    assert.equal(pulseRequests, after);

    // Coalesced watcher events can leave only the operation create event.
    const fourth = { scheme: "file", fsPath: path.join(root, ".factory", "live-" + "d".repeat(24), "panel.json") };
    await fs.mkdir(path.dirname(fourth.fsPath));
    observedHash = scopedHash("d");
    const stamp = Date.now();
    const runningId = "operation-" + "3".repeat(20) + "-" + "a".repeat(32);
    const fourthOp = { ...operation, fsPath: path.join(path.dirname(fourth.fsPath), runningId + ".json") };
    await fs.writeFile(fourth.fsPath, JSON.stringify({
      ...record, workspace_sha256: observedHash, started_ms: stamp, trigger: "scan",
    }));
    latest = { id: runningId, action: "scan", state: "running", started_ms: stamp, elapsed_ms: 0 };
    onOperation(fourthOp);
    await until(() => /Running$/.test(status.text));
    assert.equal(panels.length, 4);
    // The final atomic rename has no notification. No user gesture or launch.
    latest = { ...latest, state: "red", elapsed_ms: Date.now() - stamp };
    await until(() => panels.length === 5);
    assert.match(status.text, /Blocked$/);
    assert.deepEqual(launches, ["cursor"]);
    panels[4].dispose();
    onOperation(fourthOp);
    const repair = "operation-" + "4".repeat(20) + "-" + "a".repeat(32);
    latest = { id: repair, action: "scan", state: "running", started_ms: Date.now(), elapsed_ms: 0 };
    onOperation({ ...fourthOp, fsPath: path.join(path.dirname(fourth.fsPath), repair + ".json") });
    await until(() => /Running$/.test(status.text));
    latest = { ...latest, state: "green" };
    await until(() => /Clean$/.test(status.text));
    assert.equal(panels.length, 5);
    const settled = pulseRequests;
    await delay(900);
    assert.equal(pulseRequests, settled, "finished checks must stop polling");

    // A malformed replacement must never fall back to the previous endpoint.
    await fs.writeFile(fourth.fsPath, JSON.stringify({ ...record, host: "vscode", started_ms: Date.now() }));
    onOperation(fourthOp);
    await delay(150);
    assert.equal(pulseRequests, settled);
    assert.equal(panels.length, 5);
  } finally {
    if (previousHost === undefined) delete process.env.FACTORY_LIVE_HOST;
    else process.env.FACTORY_LIVE_HOST = previousHost;
    if (previousMode === undefined) delete process.env.FACTORY_LIVE_AUTO;
    else process.env.FACTORY_LIVE_AUTO = previousMode;
    loader._load = load;
    for (const item of context.subscriptions) item.dispose();
    await new Promise<void>(resolve => server.close(() => resolve()));
    await fs.rm(root, { recursive: true, force: true });
  }
});

async function until(condition: () => boolean): Promise<void> {
  const timeout = Date.now() + 2000;
  while (!condition() && Date.now() < timeout) await delay(10);
  assert(condition());
}

test("multi-workspace sessions open and keep one Live UI panel per active workspace unless dismissed by the user", async () => {
  const rootA = await fs.mkdtemp(path.join(os.tmpdir(), "factoryline-ws-alpha-"));
  const rootB = await fs.mkdtemp(path.join(os.tmpdir(), "factoryline-ws-beta-"));
  const rootC = await fs.mkdtemp(path.join(os.tmpdir(), "factoryline-ws-gamma-"));
  const dirA = path.join(rootA, ".factory", "live");
  const dirB = path.join(rootB, ".factory", "live");
  const dirC = path.join(rootC, ".factory", "live");
  await Promise.all([
    fs.mkdir(dirA, { recursive: true }),
    fs.mkdir(dirB, { recursive: true }),
    fs.mkdir(dirC, { recursive: true }),
  ]);
  const [realA, realB, realC] = await Promise.all([fs.realpath(rootA), fs.realpath(rootB), fs.realpath(rootC)]);
  const hashA = createHash("sha256").update(realA).digest("hex");
  const hashB = createHash("sha256").update(realB).digest("hex");
  const hashC = createHash("sha256").update(realC).digest("hex");

  const startHealth = async (hash: string) => {
    const srv = http.createServer((_req, res) => {
      res.end(JSON.stringify({ schema: "factory.live-view.v1", workspace_sha256: hash }));
    });
    await new Promise<void>(resolve => srv.listen(0, "127.0.0.1", resolve));
    const addr = srv.address();
    assert(addr && typeof addr === "object");
    return { srv, port: addr.port };
  };
  const [srvA, srvB, srvC] = await Promise.all([startHealth(hashA), startHealth(hashB), startHealth(hashC)]);
  const markerA = { scheme: "file", fsPath: path.join(dirA, "panel.json") };
  const markerB = { scheme: "file", fsPath: path.join(dirB, "panel.json") };
  const markerC = { scheme: "file", fsPath: path.join(dirC, "panel.json") };
  const now = Date.now();
  await Promise.all([
    fs.writeFile(markerA.fsPath, JSON.stringify({ schema: "factory.live-panel.v1", host: "vscode", port: srvA.port, workspace_sha256: hashA, started_ms: now })),
    fs.writeFile(markerB.fsPath, JSON.stringify({ schema: "factory.live-panel.v1", host: "vscode", port: srvB.port, workspace_sha256: hashB, started_ms: now })),
    fs.writeFile(markerC.fsPath, JSON.stringify({ schema: "factory.live-panel.v1", host: "vscode", port: srvC.port, workspace_sha256: hashC, started_ms: now })),
  ]);

  const folders: { name: string; uri: LocalUri }[] = [
    { name: "alpha", uri: { scheme: "file", fsPath: rootA } },
    { name: "beta", uri: { scheme: "file", fsPath: rootB } },
  ];
  let visibleMarkers: LocalUri[] = [markerA, markerB];
  let onFolderChange!: (event: { added: typeof folders; removed: typeof folders }) => void;
  let onMarker!: (uri: LocalUri) => void;
  let dismissed: string[] = [];
  const disposable = { dispose() {} };
  const created: { title: string; webview: { html: string }; dispose: () => void }[] = [];
  const fake = {
    env: { appName: "Antigravity" },
    Uri: { file: (fsPath: string) => ({ fsPath, scheme: "file" }) },
    ThemeColor: class { constructor(readonly id: string) {} },
    ViewColumn: { Beside: -2 },
    StatusBarAlignment: { Left: 1 },
    workspace: {
      isTrusted: true,
      get workspaceFolders() { return folders; },
      getWorkspaceFolder: (uri: LocalUri) => folders.find(f => uri.fsPath.startsWith(f.uri.fsPath)),
      findFiles: async () => visibleMarkers,
      createFileSystemWatcher: (pattern: string) => ({
        ...disposable,
        onDidCreate: (h: typeof onMarker) => { if (pattern.endsWith("panel.json")) onMarker = h; return disposable; },
        onDidChange: () => disposable,
        onDidDelete: () => disposable,
      }),
      onDidGrantWorkspaceTrust: () => disposable,
      onDidChangeWorkspaceFolders: (h: typeof onFolderChange) => { onFolderChange = h; return disposable; },
    },
    window: {
      activeTextEditor: undefined,
      createStatusBarItem: () => ({ command: "", text: "", color: { id: "" }, show() {}, dispose() {} }),
      onDidChangeActiveTextEditor: () => disposable,
      showInformationMessage: async () => {},
      createWebviewPanel: (_id: string, title: string) => {
        let onDispose = () => {};
        const panel = {
          title,
          webview: { html: "" },
          onDidDispose: (h: () => void) => { onDispose = h; },
          viewColumn: 2,
          reveal() {},
          dispose() { onDispose(); },
        };
        created.push(panel);
        return panel;
      },
    },
    commands: { registerCommand: () => disposable },
  };
  const loader = require("node:module") as { _load: (...args: unknown[]) => unknown };
  const origLoad = loader._load;
  const context = {
    subscriptions: [] as { dispose(): void }[],
    workspaceState: {
      get: () => dismissed,
      async update(_key: string, value: string[]) { dismissed = value; },
    },
  };
  const prevAuto = process.env.FACTORY_LIVE_AUTO;
  try {
    process.env.FACTORY_LIVE_AUTO = "auto";
    loader._load = (id, ...args) => id === "vscode" ? fake : origLoad.apply(loader, [id, ...args]);
    delete require.cache[require.resolve("../live")];
    const live = require("../live") as typeof import("../live");
    loader._load = origLoad;
    live.registerLivePanel(context as unknown as import("vscode").ExtensionContext);
    await until(() => created.length === 2);
    assert.deepEqual(created.map(p => p.title).sort(), ["Factory Live · alpha", "Factory Live · beta"]);

    // Closing alpha dismisses ONLY alpha; beta stays open, and gamma added later still opens automatically.
    created.find(p => p.title === "Factory Live · alpha")!.dispose();
    assert.deepEqual(dismissed, [hashA]);
    onMarker(markerA);
    await delay(40);
    assert.equal(created.length, 2, "explicitly closed workspace UI must stay closed");

    const gamma = { name: "gamma", uri: { scheme: "file", fsPath: rootC } };
    folders.push(gamma);
    visibleMarkers = [markerA, markerB, markerC];
    onFolderChange({ added: [gamma], removed: [] });
    await until(() => created.length === 3);
    assert.equal(created[2].title, "Factory Live · gamma");

    // Removing gamma from workspace folders disposes its panel WITHOUT marking it user-dismissed.
    folders.pop();
    onFolderChange({ added: [], removed: [gamma] });
    assert.deepEqual(dismissed, [hashA]);
  } finally {
    if (prevAuto === undefined) delete process.env.FACTORY_LIVE_AUTO;
    else process.env.FACTORY_LIVE_AUTO = prevAuto;
    loader._load = origLoad;
    for (const item of context.subscriptions) item.dispose();
    await Promise.all([
      new Promise<void>(r => srvA.srv.close(() => r())),
      new Promise<void>(r => srvB.srv.close(() => r())),
      new Promise<void>(r => srvC.srv.close(() => r())),
    ]);
    await Promise.all([
      fs.rm(rootA, { recursive: true, force: true }),
      fs.rm(rootB, { recursive: true, force: true }),
      fs.rm(rootC, { recursive: true, force: true }),
    ]);
  }
});
