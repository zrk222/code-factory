import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps";
import { z } from "zod";

const byId = (id) => document.getElementById(id);
const plural = (count, noun) => `${count} ${noun}${count === 1 ? "" : "s"}`;
const app = new App({ name: "Code Factory", version: "1.0.0" }, {});

let can = {};
let latest = null;
let activeLevel = "all";
let searchQuery = "";
let viewMode = "pro";
let prevBlocking = null;
let momentum = { resolved: 0, streak: 0 };
const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
const RING_CIRCUMFERENCE = 2 * Math.PI * 16;
try {
  const saved = window.localStorage?.getItem("cf.agy.viewMode");
  if (saved === "guided" || saved === "pro") viewMode = saved;
  const rawM = window.localStorage?.getItem("cf.agy.momentum");
  if (rawM) {
    const parsed = JSON.parse(rawM);
    if (Number.isInteger(parsed?.resolved) && parsed.resolved >= 0) momentum.resolved = parsed.resolved;
    if (Number.isInteger(parsed?.streak) && parsed.streak >= 0) momentum.streak = parsed.streak;
  }
} catch {
  // sandboxed iframe without storage access
}

function saveMomentum() {
  try {
    window.localStorage?.setItem("cf.agy.momentum", JSON.stringify(momentum));
  } catch {
    // ignore storage errors
  }
}

function fireClearBurst() {
  if (reducedMotion?.matches) return;
  const layer = byId("burst-layer");
  if (!layer) return;
  layer.replaceChildren();
  const colors = ["#16a34a", "#22c55e", "#2563eb", "#0ea5e9", "#f59e0b"];
  for (let i = 0; i < 14; i++) {
    const dot = element("span", "", "burst-dot");
    const angle = (Math.PI * 2 * i) / 14 + (i % 2) * 0.14;
    const dist = 24 + (i % 3) * 11;
    dot.style.setProperty("--dx", `${Math.round(Math.cos(angle) * dist)}px`);
    dot.style.setProperty("--dy", `${Math.round(Math.sin(angle) * dist)}px`);
    dot.style.setProperty("--dot-color", colors[i % colors.length]);
    layer.append(dot);
  }
  window.setTimeout(() => layer.replaceChildren(), 680);
}

function say(text) {
  byId("status").textContent = text;
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function wireAction(node, label, action) {
  node.addEventListener("click", async () => {
    const original = node.textContent;
    node.disabled = true;
    try {
      if ((await action()) === false) return;
      node.classList.add("sent");
      node.textContent = "Sent ✓";
      window.setTimeout(() => {
        node.classList.remove("sent");
        if (node.textContent === "Sent ✓") node.textContent = original;
      }, 1100);
    } catch {
      say(`Could not finish: ${label}. Try again.`);
    } finally {
      node.disabled = false;
    }
  });
  return node;
}

function button(label, action) {
  const node = element("button", label);
  node.type = "button";
  return wireAction(node, label, action);
}

function levelOf(finding) {
  if (finding.new && finding.severity === "error") return "blocking";
  return finding.new ? "new" : "known";
}

function describe(path, finding) {
  return `${path}:${finding.line} [${finding.lane}/${finding.rule}] ${finding.message}`;
}

function accepted(result) {
  if (result?.isError) throw new Error("The host refused the request.");
}

async function sendPrompt(text, confirmation) {
  accepted(
    await app.sendMessage({ role: "user", content: [{ type: "text", text }] }),
  );
  say(confirmation);
}

async function askToFix(path, finding) {
  const text = `Fix this Code Factory finding, or explain why it is a false positive:\n${describe(path, finding)}`;
  await sendPrompt(text, "Sent to the agent.");
}

function collectBlocking(state) {
  const items = [];
  for (const file of state?.files ?? []) {
    for (const finding of file.findings ?? []) {
      if (levelOf(finding) === "blocking") {
        items.push({ path: file.path, finding });
      }
    }
  }
  return items;
}

async function askToFixAllBlocking() {
  const items = collectBlocking(latest);
  if (!items.length) {
    say("No blocking findings to fix.");
    return;
  }
  const lines = items.map(({ path, finding }) => `- ${describe(path, finding)}`);
  const text = [
    `Fix all ${plural(items.length, "blocking Code Factory finding")} below (or explain any false positive), then re-run factory_audit_file on the edited files:`,
    ...lines,
  ].join("\n");
  await sendPrompt(text, `Sent ${plural(items.length, "blocking finding")} to the agent.`);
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

function matchesSearch(path, finding, query) {
  if (!query) return true;
  const hay = `${path} ${finding.lane ?? ""} ${finding.rule ?? ""} ${finding.message ?? ""} ${finding.line ?? ""}`.toLowerCase();
  return hay.includes(query);
}

function findingRow(file, finding) {
  const row = element("li");
  const level = levelOf(finding);
  row.dataset.level = level;
  const label =
    level === "blocking"
      ? "Blocking"
      : level === "new"
        ? "New"
        : "Already in last commit";
  const lane = finding.lane ? `${finding.lane}/` : "";
  row.append(
    element("p", `${label} · line ${finding.line} · ${lane}${finding.rule}`, "muted meta"),
  );
  row.append(element("p", finding.message));
  const actions = element("div", "", "actions");
  if (can.message) {
    actions.append(button("Fix with agent", () => askToFix(file.path, finding)));
  }
  if (can.updateModelContext) {
    actions.append(button("Attach", () => attach(file.path, finding)));
  }
  if (actions.childElementCount) row.append(actions);
  return row;
}

function fileState(file, shownCount) {
  const total = (file.findings ?? []).length;
  if (file.state === "missing") return "File removed.";
  if (file.state !== "audited") return "Not checked: the file is binary or too large.";
  if (file.omitted) {
    return `Showing ${shownCount} of ${total} findings (${file.omitted} more not shown).`;
  }
  return total ? "" : "No findings.";
}

function fileSection(file, findings) {
  const section = element("section", "", "file");
  const heading = element("div", "", "file-head");
  heading.append(element("h2", file.path));
  const blockingCount = (file.findings ?? []).filter(
    (item) => levelOf(item) === "blocking",
  ).length;
  if (blockingCount > 0) {
    const badge = element("span", `${blockingCount} blocking`, "badge");
    badge.dataset.tone = "danger";
    heading.append(badge);
  }
  if (viewMode === "pro" && typeof file.source_sha256 === "string" && file.source_sha256.length >= 8) {
    heading.append(element("span", file.source_sha256.slice(0, 8), "badge sha-badge muted"));
  }
  if (file.state !== "missing" && file.uri) {
    heading.append(button("Open file", () => openFile(file)));
  }
  section.append(heading);
  const note = fileState(file, findings.length);
  if (note) section.append(element("p", note, "muted"));
  if (findings.length) {
    const list = element("ul");
    list.append(...findings.map((finding) => findingRow(file, finding)));
    section.append(list);
  }
  return section;
}

function setMetric(id, value, tone) {
  const node = byId(id);
  const valNode = node.querySelector(".value");
  const next = String(value);
  const changed = valNode.textContent !== next;
  valNode.textContent = next;
  if (tone) {
    node.dataset.tone = tone;
  } else {
    delete node.dataset.tone;
  }
  if (changed && !reducedMotion?.matches) {
    node.classList.remove("pop");
    void node.offsetWidth;
    node.classList.add("pop");
  }
}

function renderHero(files, fresh, blocking, clean, isRealUpdate) {
  const hero = byId("hero");
  const arc = byId("ring-arc");
  const label = byId("ring-label");
  const title = byId("hero-title");
  let state = "ready";
  let ratio = 0;
  if (files > 0) {
    ratio = Math.max(0, Math.min(1, clean / files));
    if (blocking > 0) {
      state = "blocking";
      title.textContent = `${plural(blocking, "blocker")} to clear`;
      label.textContent = `${Math.round(ratio * 100)}%`;
    } else if (fresh > 0 || clean !== files || latest.totals.findings) {
      state = "review";
      title.textContent = fresh ? `Review ${plural(fresh, "new note")}` : "Review findings and coverage";
      label.textContent = `${Math.round(ratio * 100)}%`;
    } else {
      state = "clean";
      ratio = 1;
      title.textContent = "No findings at the last check";
      label.textContent = "✓";
    }
  } else {
    title.textContent = "Ready to guard";
    label.textContent = "·";
  }
  hero.dataset.state = state;
  arc.style.strokeDashoffset = String(RING_CIRCUMFERENCE * (1 - ratio));

  if (isRealUpdate) {
    if (prevBlocking !== null && prevBlocking > 0 && blocking < prevBlocking) {
      const delta = prevBlocking - blocking;
      momentum.resolved += delta;
      if (state === "clean") {
        momentum.streak += 1;
        fireClearBurst();
        say(`All blockers cleared (+${delta}) at last check`);
      } else {
        say(`Cleared +${delta} blocking · ${blocking} left`);
      }
      saveMomentum();
    } else if (prevBlocking !== null && blocking === 0 && files > 0 && fresh === 0 && prevBlocking === 0) {
      // keep existing streak steady without double counting
    } else if (blocking > 0) {
      momentum.streak = 0;
      saveMomentum();
    }
    prevBlocking = blocking;
  }

  const bar = byId("momentum");
  const chips = [];
  if (momentum.resolved > 0) chips.push(element("span", `✓ ${momentum.resolved} cleared`, "chip good"));
  if (momentum.streak > 0) chips.push(element("span", `${momentum.streak} clean streak`, "chip good"));
  bar.hidden = chips.length === 0;
  bar.replaceChildren(...chips);
}

function renderCpu(cpu) {
  byId("cpu").hidden = !cpu?.needs_optimization;
  byId("cpu").title = cpu?.summary || "";
}

function stampUpdated() {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, "0");
  const mm = String(now.getMinutes()).padStart(2, "0");
  const ss = String(now.getSeconds()).padStart(2, "0");
  byId("updated").textContent = `Checked ${hh}:${mm}:${ss}`;
}

function renderList(state) {
  const list = state.files ?? [];
  const query = searchQuery.trim().toLowerCase();
  const filtering = activeLevel !== "all" || Boolean(query);
  const sections = [];

  for (const file of list) {
    const all = file.findings ?? [];
    const matched = all.filter((finding) => {
      if (activeLevel !== "all" && levelOf(finding) !== activeLevel) return false;
      return matchesSearch(file.path, finding, query);
    });
    const pathMatch = Boolean(query) && file.path.toLowerCase().includes(query);
    if (!filtering || matched.length > 0 || (activeLevel === "all" && pathMatch)) {
      sections.push(fileSection(file, filtering ? matched : all));
    }
  }

  if (filtering && list.length > 0 && sections.length === 0) {
    byId("files").replaceChildren(
      element("p", "No findings match the current filter.", "muted empty"),
    );
  } else {
    byId("files").replaceChildren(...sections);
  }
}

function render(state, { stamp = true } = {}) {
  if (!["files", "new", "blocking", "findings"].every(key =>
        Number.isSafeInteger(state?.totals?.[key]) && state.totals[key] >= 0) ||
      !Array.isArray(state.files) || state.files.length > state.totals.files ||
      !state.files.every(file => typeof file?.path === "string" && Array.isArray(file.findings))) {
    latest = prevBlocking = null;
    for (const id of ["m-files", "m-clean", "m-new", "m-blocking"]) setMetric(id, "—");
    for (const id of ["fix-all", "cpu", "momentum", "share-export"]) byId(id).hidden = true;
    byId("files").replaceChildren();
    byId("updated").textContent = "";
    byId("hero").dataset.state = "ready";
    byId("ring-arc").style.strokeDashoffset = String(RING_CIRCUMFERENCE);
    byId("ring-label").textContent = "—";
    byId("hero-title").textContent = "Check unavailable";
    byId("summary").textContent = "Refresh to get the latest results.";
    renderShareDrawer();
    return false;
  }
  const { files, new: fresh, blocking } = state.totals;
  const list = state.files ?? [];
  const clean = list.filter(
    (file) => file.state === "audited" && !file.omitted && !file.findings.length,
  ).length;

  setMetric("m-files", files);
  setMetric("m-blocking", blocking, blocking > 0 ? "danger" : "");
  setMetric("m-new", fresh, fresh > 0 ? "warning" : "");
  setMetric("m-clean", clean);
  renderHero(files, fresh, blocking, clean, stamp);

  const fixAll = byId("fix-all");
  fixAll.hidden = !(blocking > 0 && can.message);
  if (blocking > 0) {
    fixAll.textContent = `Fix all blocking (${blocking})`;
  }

  byId("quick-actions").hidden = !can.message;
  byId("share-export").hidden = !can.message || !latest?.files?.some(f => f.state === "audited");
  if (!byId("share-drawer").hidden) renderShareDrawer();

  byId("summary").textContent = files
    ? `${plural(files, "edited file")} · ${plural(fresh, "new finding")} · ${blocking} blocking`
    : "No agent edits checked yet. Files appear here after the agent edits them.";

  renderList(state);
  renderCpu(state.cpu);
  if (stamp) stampUpdated();
  return true;
}

let sharePlatform = "x";
const SHARE_REPO = "https://github.com/zrk222/code-factory";
const xmlEsc = (s) =>
  String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

function trimPost(text, max) {
  return text.length <= max ? text : `${text.slice(0, max - 1).trimEnd()}…`;
}

function buildShareData() {
  const anon = Boolean(byId("share-anon")?.checked);
  const rawName = String(latest?.workspace || "");
  const project = !anon && /^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$/.test(rawName) ? rawName : "Private Project";
  const blocking = latest?.totals?.blocking ?? 0;
  const fresh = latest?.totals?.new ?? 0;
  const list = latest?.files ?? [];
  const audited = list.filter((f) => f.state === "audited");
  const files = audited.length;
  const complete = files === list.length && files === (latest?.totals?.files ?? 0);
  const clean = audited.filter((f) => !f.findings?.length && !f.omitted).length;
  const rate = complete && files > 0 ? Math.round((clean / files) * 100) : null;
  const verdict =
    blocking > 0
      ? "BLOCKED"
      : fresh > 0 || latest?.totals?.findings > 0 || !complete || clean !== files
        ? "NEEDS REVIEW"
        : files > 0
          ? "SNAPSHOT"
          : "NO AUDIT";
  const rateStr = rate === null ? "Partial coverage" : rate + "% of audited files had no findings";
  const accent =
    verdict === "SNAPSHOT"
      ? "#10b981"
      : verdict === "BLOCKED"
        ? "#ef4444"
        : verdict === "NEEDS REVIEW"
          ? "#f59e0b"
          : "#38bdf8";
  const ratio = rate !== null ? rate / 100 : verdict === "SNAPSHOT" ? 1 : 0;
  const circ = 2 * Math.PI * 44;
  const offset = (circ * (1 - ratio)).toFixed(2);
  const svg = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="420" viewBox="0 0 800 420">`,
    `<rect width="800" height="420" rx="20" fill="#0b1120"/>`,
    `<rect x="16" y="16" width="768" height="388" rx="14" fill="#111827" stroke="#1e293b" stroke-width="2"/>`,
    `<text x="42" y="58" font-family="Segoe UI,Arial,sans-serif" font-size="14" font-weight="700" letter-spacing="1.5" fill="#94a3b8">CODE FACTORY · LOCAL SNAPSHOT</text>`,
    `<rect x="572" y="34" width="186" height="34" rx="17" fill="#0f172a" stroke="${accent}" stroke-width="2"/>`,
    `<text x="665" y="56" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="13" font-weight="800" fill="${accent}">${xmlEsc(verdict)}</text>`,
    `<text x="42" y="114" font-family="Segoe UI,Arial,sans-serif" font-size="34" font-weight="800" fill="#f8fafc">${xmlEsc(project.length > 16 ? project.slice(0, 15) + "…" : project)}</text>`,
    `<circle cx="668" cy="176" r="44" fill="none" stroke="#1e293b" stroke-width="9"/>`,
    `<circle cx="668" cy="176" r="44" fill="none" stroke="${accent}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${circ.toFixed(2)}" stroke-dashoffset="${offset}" transform="rotate(-90 668 176)"/>`,
    `<text x="668" y="185" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="22" font-weight="800" fill="#f8fafc">${rate !== null ? `${rate}%` : "·"}</text>`,
    `<rect x="42" y="148" width="166" height="88" rx="12" fill="#0f172a" stroke="#1e293b"/>`,
    `<text x="58" y="176" font-family="Segoe UI,Arial,sans-serif" font-size="12" font-weight="700" fill="#94a3b8">FILES AUDITED</text>`,
    `<text x="58" y="216" font-family="Segoe UI,Arial,sans-serif" font-size="30" font-weight="800" fill="#f8fafc">${files}</text>`,
    `<rect x="222" y="148" width="166" height="88" rx="12" fill="#0f172a" stroke="#1e293b"/>`,
    `<text x="238" y="176" font-family="Segoe UI,Arial,sans-serif" font-size="12" font-weight="700" fill="#94a3b8">BLOCKERS</text>`,
    `<text x="238" y="216" font-family="Segoe UI,Arial,sans-serif" font-size="30" font-weight="800" fill="${blocking ? "#ef4444" : "#10b981"}">${blocking}</text>`,
    `<rect x="402" y="148" width="166" height="88" rx="12" fill="#0f172a" stroke="#1e293b"/>`,
    `<text x="418" y="176" font-family="Segoe UI,Arial,sans-serif" font-size="12" font-weight="700" fill="#94a3b8">NEW FINDINGS</text>`,
    `<text x="418" y="216" font-family="Segoe UI,Arial,sans-serif" font-size="30" font-weight="800" fill="${fresh ? "#f59e0b" : "#f8fafc"}">${fresh}</text>`,
    `<text x="42" y="300" font-family="Segoe UI,Arial,sans-serif" font-size="14" fill="#cbd5e1">Session momentum: ${momentum.resolved} blockers cleared · ${momentum.streak} clean streak</text>`,
    `<line x1="42" y1="336" x2="758" y2="336" stroke="#1e293b"/>`,
    `<text x="42" y="370" font-family="Segoe UI,Arial,sans-serif" font-size="13" fill="#94a3b8">Local summary · Review any public label</text>`,
    `<text x="758" y="370" text-anchor="end" font-family="Segoe UI,Arial,sans-serif" font-size="13" font-weight="700" fill="#38bdf8">github.com/zrk222/code-factory</text>`,
    `</svg>`,
  ].join("");
  const title = "Code Factory · " + project + " · " + verdict;
  const detail = files
    ? [files + " files audited", blocking + " blockers", fresh + " new findings", rateStr].join(" · ")
    : "No audited files. Run a local check to get a result.";
  const x = trimPost([title, detail, SHARE_REPO].join("\n"), 280);
  const bluesky = x;
  const linkedin = [title, detail, SHARE_REPO].join("\n\n");
  const redditTitle = title;
  const reddit = [detail, SHARE_REPO].join("\n\n");
  const markdown = "# " + linkedin;
  const posts = { x, linkedin, bluesky, reddit, markdown };
  const urls = {
    x: `https://x.com/intent/tweet?text=${encodeURIComponent(x)}`,
    linkedin: `https://www.linkedin.com/feed/?shareActive=true&text=${encodeURIComponent(linkedin)}`,
    bluesky: `https://bsky.app/intent/compose?text=${encodeURIComponent(bluesky)}`,
    reddit: `https://www.reddit.com/submit?title=${encodeURIComponent(redditTitle)}&text=${encodeURIComponent(reddit)}`,
  };
  return { svg, posts, urls: files ? urls : {} };
}

function renderShareDrawer() {
  const { svg, posts, urls } = buildShareData();
  byId("share-card-img").src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
  const text = posts[sharePlatform] || posts.x;
  byId("share-text").value = text;
  const limit = sharePlatform === "x" ? 280 : sharePlatform === "bluesky" ? 300 : null;
  byId("share-chars").textContent = limit
    ? `${text.length} / ${limit} chars`
    : `${text.length} chars`;
  const labels = {
    x: "Open X",
    linkedin: "Open LinkedIn",
    bluesky: "Open Bluesky",
    reddit: "Open Reddit",
  };
  const openBtn = byId("share-open");
  openBtn.hidden = !urls[sharePlatform];
  if (labels[sharePlatform]) openBtn.textContent = can.openLinks ? labels[sharePlatform] : "Copy share link";
}

byId("share-toggle").addEventListener("click", () => {
  const drawer = byId("share-drawer");
  const open = drawer.hidden;
  drawer.hidden = !open;
  byId("share-toggle").setAttribute("aria-expanded", String(open));
  if (open) byId("share-anon").checked = true;
  if (open) renderShareDrawer();
});

byId("share-anon").addEventListener("change", renderShareDrawer);

for (const btn of document.querySelectorAll(".share-plat")) {
  btn.addEventListener("click", () => {
    sharePlatform = btn.dataset.plat || "x";
    for (const other of document.querySelectorAll(".share-plat")) {
      other.setAttribute("aria-pressed", String(other === btn));
    }
    renderShareDrawer();
  });
}

wireAction(byId("share-copy"), "Copy Post", async () => {
  renderShareDrawer();
  await navigator.clipboard.writeText(byId("share-text").value);
  say("Formatted audit post copied to clipboard.");
});

wireAction(byId("share-copy-svg"), "Copy SVG", async () => {
  const { svg } = buildShareData();
  await navigator.clipboard.writeText(svg);
  say("Privacy-safe SVG audit card copied.");
});

wireAction(byId("share-open"), "Open social share", async () => {
  const { urls } = buildShareData();
  const url = urls[sharePlatform];
  if (!url) return false;
  if (can.openLinks) {
    await app.openLink({ url });
    say("Composer requested. If it stays closed, use Copy Post.");
  } else {
    await navigator.clipboard.writeText(url);
    say("Share URL copied to clipboard.");
  }
});

wireAction(byId("share-export"), "Export Pack", () => {
  if (!can.message || !latest?.files?.some(f => f.state === "audited")) return false;
  return sendPrompt(
    "Run `factory share --root . --anonymous --out-dir .factory/share --json` (or call `factory_share_report` with include_project_name=false) to export the 1200x630 OpenGraph SVG card, Markdown audit report, and social media posts for this project.",
    "Sent share-pack export request to the agent.",
  );
});

async function callPanelTool(name) {
  const result = await app.callServerTool({
    name,
    // The local server replaces this placeholder when it serves the page.
    arguments: { panel_token: "__CF_PANEL_TOKEN__" },
  });
  if (result.isError) throw new Error(name);
  return result.structuredContent;
}

let busy = false;
async function guarded(busyText, work) {
  if (busy) return;
  busy = true;
  byId("refresh").disabled = true;
  byId("refresh").classList.add("checking");
  byId("cpu").disabled = true;
  say(busyText);
  try {
    await work();
  } catch {
    say("Code Factory did not answer. Close this pane and open it again.");
  } finally {
    busy = false;
    byId("refresh").disabled = !can.serverTools;
    byId("refresh").classList.remove("checking");
    byId("cpu").disabled = false;
  }
}

byId("refresh").addEventListener("click", () =>
  guarded("Checking…", async () => {
    const next = await callPanelTool("factory_app_refresh").catch(error => {
      render(null);
      throw error;
    });
    latest = next;
    if (render(next)) {
      say("Up to date.");
    } else {
      say("Code Factory returned an incomplete response.");
    }
  }),
);

byId("cpu").addEventListener("click", () =>
  guarded("Optimizing…", async () => {
    const { cpu } = (await callPanelTool("factory_app_optimize_cpu")) || {};
    byId("cpu").hidden = Boolean(cpu?.completed);
    say(cpu?.completed ? `Optimized: ${cpu.summary}` : "Some CPU changes failed.");
  }),
);

wireAction(byId("fix-all"), "Fix all blocking", askToFixAllBlocking);
wireAction(byId("act-staged"), "Check staged", () =>
  sendPrompt(
    "Run Code Factory staged verification (`factory check --staged` and `factory_audit_file` on changed files), summarize any blocking findings or missing receipts, and report exact evidence.",
    "Sent staged check request to the agent.",
  ),
);
wireAction(byId("act-next"), "Next action", () =>
  sendPrompt(
    "Call `factory_next_action` with the agreed Assembly feature ID as `feature` when available, otherwise with no arguments. Report the first repair, decision or preview. Do not start stages from this read-only request.",
    "Sent next-action request to the agent.",
  ),
);
wireAction(byId("act-impact"), "Graph impact", () =>
  sendPrompt(
    "Call `factory_graph_impact` and `factory_developer_memory` for the changed files to map downstream blast radius and past lessons before editing further.",
    "Sent graph impact request to the agent.",
  ),
);
wireAction(byId("act-proof"), "Mutation proof", () =>
  sendPrompt(
    "Run `factory first-proof --root .` (or ForgeLine QA) to prove tests actually catch a real defect in the modified code, and report exact evidence.",
    "Sent mutation proof request to the agent.",
  ),
);
wireAction(byId("act-compile"), "Compile / Assemble", () =>
  sendPrompt(
    "For an approved feature call `factory_next_action` with its exact `feature` ID. In the same trusted workspace, run preview_argv via Live, then run continue_argv unchanged only if authorized. Keep --handoff-id. Let CF execute every deterministic stage and read its receipt. Stop on a missing command, failure or human decision. If no feature was agreed, start with `factory prd grill` instead.",
    "Sent compiler workflow request to the agent.",
  ),
);

for (const pill of document.querySelectorAll(".pill[data-filter]")) {
  pill.addEventListener("click", () => {
    activeLevel = pill.dataset.filter || "all";
    for (const other of document.querySelectorAll(".pill[data-filter]")) {
      other.setAttribute("aria-pressed", String(other === pill));
    }
    if (latest) render(latest, { stamp: false });
  });
}

function applyViewMode(mode) {
  viewMode = mode === "guided" ? "guided" : "pro";
  try {
    window.localStorage?.setItem("cf.agy.viewMode", viewMode);
  } catch {
    // ignore storage errors in restricted webviews
  }
  byId("guide-card").hidden = viewMode !== "guided";
  for (const btn of document.querySelectorAll(".mode-toggle [data-mode]")) {
    btn.setAttribute("aria-pressed", String(btn.dataset.mode === viewMode));
  }
  for (const node of document.querySelectorAll("[data-pro-only='true']")) {
    node.hidden = viewMode !== "pro";
  }
  if (latest) render(latest, { stamp: false });
}

for (const btn of document.querySelectorAll(".mode-toggle [data-mode]")) {
  btn.addEventListener("click", () => applyViewMode(btn.dataset.mode));
}
applyViewMode(viewMode);

byId("filter").addEventListener("input", (event) => {
  searchQuery = event.target.value || "";
  if (latest) render(latest, { stamp: false });
});

function applyHost(context) {
  if (context?.theme) applyDocumentTheme(context.theme);
  if (context?.styles?.variables) applyHostStyleVariables(context.styles.variables);
}

app.ontoolresult = (result) => {
  if (result?.isError) {
    render(null);
    say("Code Factory could not load findings.");
    return;
  }
  latest = result?.structuredContent;
  render(latest);
};
app.onhostcontextchanged = applyHost;

try {
  await app.connect();
  can = app.getHostCapabilities() || {};
  applyHost(app.getHostContext());
  byId("refresh").disabled = !can.serverTools;
  byId("quick-actions").hidden = !can.message;
  if (latest) render(latest);
} catch {
  render(null);
  byId("summary").textContent = "Code Factory could not connect to this app.";
}
