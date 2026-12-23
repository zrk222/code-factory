import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps";
import { z } from "zod";

// The local server replaces this when it serves the page.
const PANEL_TOKEN = "__CF_PANEL_TOKEN__";
const byId = (id) => document.getElementById(id);
const plural = (count, noun) => `${count} ${noun}${count === 1 ? "" : "s"}`;
const app = new App({ name: "Code Factory", version: "1.0.0" }, {});
let can = {};

function say(text) {
  byId("status").textContent = text;
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function button(label, action) {
  const node = element("button", label);
  node.type = "button";
  node.addEventListener("click", async () => {
    node.disabled = true;
    try {
      await action();
    } catch {
      say(`Could not finish: ${label}. Try again.`);
    } finally {
      node.disabled = false;
    }
  });
  return node;
}

function describe(path, finding) {
  return `${path}:${finding.line} [${finding.lane}/${finding.rule}] ${finding.message}`;
}

function accepted(result) {
  if (result?.isError) throw new Error("The host refused the request.");
}

async function askToFix(path, finding) {
  const text = `Fix this Code Factory finding, or explain why it is a false positive:\n${describe(path, finding)}`;
  accepted(await app.sendMessage({ role: "user", content: [{ type: "text", text }] }));
  say("Sent to the agent.");
}

async function attach(path, finding) {
  accepted(
    await app.updateModelContext({
      content: [
        {
          type: "text",
          text: `Code Factory finding: ${describe(path, finding)}`,
          _meta: {
            "com.google.antigravity/ui": { label: `${path}:${finding.line}` },
          },
        },
      ],
    }),
  );
  say("Attached to your next message.");
}

async function openFile(file) {
  const result = await app.request(
    {
      method: "com.google.antigravity/toggle-aux-pane",
      params: { tabType: "fileView", uri: file.uri },
    },
    z.object({ isError: z.boolean().optional() }).passthrough(),
  );
  if (result.isError) say("This view cannot open files.");
}

function findingRow(file, finding) {
  const row = element("li");
  const blocking = finding.new && finding.severity === "error";
  row.dataset.level = blocking ? "blocking" : finding.new ? "new" : "known";
  const label = blocking ? "Blocking" : finding.new ? "New" : "Already in last commit";
  row.append(element("p", `${label} · line ${finding.line} · ${finding.rule}`, "muted"));
  row.append(element("p", finding.message));
  const actions = element("div", "", "actions");
  if (can.message) {
    actions.append(button("Fix with agent", () => askToFix(file.path, finding)));
  }
  if (can.updateModelContext) {
    actions.append(button("Attach to next message", () => attach(file.path, finding)));
  }
  if (actions.childElementCount) row.append(actions);
  return row;
}

function fileState(file) {
  if (file.state === "missing") return "File removed.";
  if (file.state !== "audited") return "Not checked: the file is binary or too large.";
  if (file.omitted) return `Showing ${file.findings.length} findings. ${file.omitted} more not shown.`;
  return file.findings.length ? "" : "No findings.";
}

function fileSection(file) {
  const section = element("section", "", "file");
  const heading = element("div");
  heading.append(element("h2", file.path), button("Open file", () => openFile(file)));
  section.append(heading);
  const note = fileState(file);
  if (note) section.append(element("p", note, "muted"));
  if (file.findings.length) {
    const list = element("ul");
    list.append(...file.findings.map((finding) => findingRow(file, finding)));
    section.append(list);
  }
  return section;
}

function renderCpu(cpu) {
  byId("cpu").hidden = !cpu?.needs_optimization;
  byId("cpu").title = cpu?.summary || "";
}

function render(state) {
  if (!state?.totals) return;
  const { files, new: fresh, blocking } = state.totals;
  byId("summary").textContent = files
    ? `${plural(files, "edited file")} · ${plural(fresh, "new finding")} · ${blocking} blocking`
    : "No agent edits checked yet. Files appear here after the agent edits them.";
  byId("files").replaceChildren(...state.files.map(fileSection));
  renderCpu(state.cpu);
}

async function callPanelTool(name) {
  const result = await app.callServerTool({
    name,
    arguments: { panel_token: PANEL_TOKEN },
  });
  if (result.isError) throw new Error(name);
  return result.structuredContent;
}

async function guarded(id, busy, work) {
  const node = byId(id);
  node.disabled = true;
  say(busy);
  try {
    await work();
  } catch {
    say("Code Factory did not answer. Close this pane and open it again.");
  } finally {
    node.disabled = false;
  }
}

byId("refresh").addEventListener("click", () =>
  guarded("refresh", "Checking…", async () => {
    render(await callPanelTool("factory.app_refresh"));
    say("Up to date.");
  }),
);

byId("cpu").addEventListener("click", () =>
  guarded("cpu", "Optimizing…", async () => {
    const { cpu } = await callPanelTool("factory.app_optimize_cpu");
    byId("cpu").hidden = Boolean(cpu.completed);
    say(cpu.completed ? `Optimized: ${cpu.summary}` : "Some CPU changes failed.");
  }),
);

function applyHost(context) {
  if (context?.theme) applyDocumentTheme(context.theme);
  if (context?.styles?.variables) applyHostStyleVariables(context.styles.variables);
}

let latest = null;
app.ontoolresult = (result) => {
  latest = result.structuredContent;
  render(latest);
};
app.onhostcontextchanged = applyHost;

try {
  await app.connect();
  can = app.getHostCapabilities() || {};
  applyHost(app.getHostContext());
  byId("refresh").disabled = !can.serverTools;
  if (latest) render(latest);
} catch {
  byId("summary").textContent = "Code Factory could not connect to this app.";
}
