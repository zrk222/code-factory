"use strict";

const byId = (id) => document.getElementById(id);
const sampleSource = byId("snippet").value;
const result = byId("proof-result");
const share = byId("share-actions");
const playgroundUrl = "https://zrk222.github.io/code-factory/playground/";
const sampleButtons = [...document.querySelectorAll("[data-example]")];
const suppliedExamples = new Map([
  ["sql-binding", {
    title: "SQL parameter binding",
    originalTitle: "Original · Binding kept",
    changedTitle: "Changed · Binding lost",
    original: "User values travel as bound parameters.",
    changed: "User values no longer travel as bound parameters.",
    check: "Require a query template with separately bound values.",
    detail: "Precomputed example. A test that checks only for returned rows can miss the loss of parameter binding.",
    summary: "The row check still passed. The binding check caught the change.",
  }],
  ["path-containment", {
    title: "Path containment",
    originalTitle: "Original · Boundary checked",
    changedTitle: "Changed · Boundary skipped",
    original: "Only resolved paths inside the allowed folder are accepted.",
    changed: "The decision omits the resolved-path boundary check.",
    check: "Require the resolved candidate to be contained by the allowed folder.",
    detail: "Precomputed example. A test that uses only a file inside the allowed folder can miss the missing boundary check.",
    summary: "The allowed-file check still passed. The containment check caught the change.",
  }],
]);
let activeExample;
const sampleDigest = "42fd0d0e887c259978471c150dbaea7c0c0594551c683620b569e02013239b0b";
const repository = "zrk222/code-factory";
const fileLimit = 4096;
const keywords = new Set("False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield".split(" "));
const compare = {
  ">=": (a, b) => a >= b, ">": (a, b) => a > b, "<=": (a, b) => a <= b,
  "<": (a, b) => a < b, "==": (a, b) => a === b,
};

function readExample(source) {
  if (source.length > fileLimit) throw new Error("Use a snippet of at most 4,096 characters.");
  const lines = source.trim().split(/\r?\n/);
  const header = lines.shift().match(/^def ([a-zA-Z_]\w{0,30})\(([a-zA-Z_]\w{0,30})\):$/);
  if (!header) throw new Error("Start with one Python function that takes one input.");
  const [, name, input] = header;
  if (keywords.has(name) || keywords.has(input)) throw new Error("Use a name that is not a Python keyword.");
  const expression = lines.length === 1
    ? lines[0].match(/^[ \t]+return ([\w]+)\s*(>=|<=|==|>|<)\s*(0|[1-9]\d{0,3})$/)
    : readIfReturn(lines);
  if (!expression || expression[1] !== input) throw new Error(explainUnsupported(lines));
  const [, , operator, number] = expression;
  return { name, input, operator, threshold: Number(number) };
}

function readIfReturn(lines) {
  if (lines.length !== 2 || !/^[ \t]+return False$/.test(lines[1])) return null;
  const match = lines[0].match(/^([ \t]+)if ([\w]+)\s*(>=|<=|==|>|<)\s*(0|[1-9]\d{0,3}):[ \t]*return True$/);
  return match && lines[1] === match[1] + "return False" ? [match[0], ...match.slice(2)] : null;
}

function explainUnsupported(lines) {
  const returns = lines.filter((line) => /\breturn\s/.test(line)).length;
  if (lines.some((line) => /^\s*if\b/.test(line))) return "This if block is outside the example. Use if x >= 50: return True, followed by return False.";
  if (returns > 1) return `Found ${returns} return statements. Use one return with a comparison to a number.`;
  return "Use a comparison to a whole number, such as return x >= 50, with the function's input name.";
}

function runExample(source, sample = false) {
  const { name, input, threshold, operator } = readExample(source);
  const argument = sample || operator === ">" ? threshold + 10 : operator === "<" ? threshold - 1 : threshold;
  const original = (value) => compare[operator](value, threshold);
  const broken = () => false;
  const weakTest = (feature) => typeof feature(argument) === "boolean";
  const strongTest = (feature) => feature(argument) === true;
  if (!weakTest(original) || !weakTest(broken) || !strongTest(original) || strongTest(broken)) {
    throw new Error("The example did not produce the expected result.");
  }
  showProof({
    id: sample ? "free-shipping" : null,
    title: sample ? "Free shipping" : "Custom comparison",
    originalTitle: sample ? "Original · Free shipping at 50 USD" : "Original function",
    changedTitle: sample ? "Changed · Never free" : "Changed · Always false",
    original: `return ${input} ${operator} ${threshold}`,
    changed: "return False",
    check: `assert ${name}(${argument}) is True`,
    detail: `For input ${argument}, the original returns true and the changed version returns false. The weak test only checks that the answer is a Boolean.`,
    summary: "The feature broke. The test still passed on both versions.",
    provenance: "Browser demo · Unsigned",
  });
}

function exampleLink(id) {
  const url = new URL(playgroundUrl);
  if (id) url.searchParams.set("example", id);
  url.hash = "first-proof";
  return url.href;
}

function showProof(proof) {
  activeExample = proof;
  for (const button of sampleButtons) {
    button.setAttribute("aria-pressed", String(button.dataset.example === proof.id));
  }
  const text = {
    "original-title": proof.originalTitle,
    "broken-title": proof.changedTitle,
    "original-code": proof.original,
    "broken-code": proof.changed,
    "strong-proof-detail": proof.detail,
    "strong-proof": proof.check,
    "share-status": "",
  };
  for (const [id, value] of Object.entries(text)) byId(id).textContent = value;
  const link = exampleLink(proof.id);
  const x = new URL("https://twitter.com/intent/tweet");
  x.searchParams.set("url", link);
  x.searchParams.set("text", proof.id === "free-shipping"
    ? "I proved my tests can fail. Can yours? Try the Code Factory free-shipping demo."
    : "Try a Code Factory first-proof example.");
  const linkedin = new URL("https://www.linkedin.com/sharing/share-offsite/");
  linkedin.searchParams.set("url", link);
  byId("share-x").href = x.href;
  byId("share-linkedin").href = linkedin.href;
  byId("proof-comparison").hidden = false;
  byId("strong-check").hidden = false;
  share.hidden = false;
  result.textContent = proof.summary;
}

function selectExample(id) {
  if (id === "free-shipping") {
    runExample(sampleSource, true);
  } else if (suppliedExamples.has(id)) {
    showProof({ ...suppliedExamples.get(id), id, provenance: "Precomputed illustration · Unsigned" });
  }
}

function publicFileUrl(input) {
  const url = new URL(input);
  const path = url.pathname.match(/^\/([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)\/blob\/([a-f0-9]{40})\/([a-zA-Z0-9_./-]+\.py)$/);
  if (url.origin !== "https://github.com" || url.username || url.password ||
      url.search || url.hash || !path || path[4].split("/").some((part) => !part || part === "." || part === "..")) {
    throw new Error("Paste a permanent link to a public GitHub .py file. Press Y on the file page to get one.");
  }
  return `https://raw.githubusercontent.com/${path[1]}/${path[2]}/${path[3]}/${path[4]}`;
}

async function boundedResponse(url, maximum, signal) {
  const response = await fetch(url, { credentials: "omit", referrerPolicy: "no-referrer", signal, redirect: "error", cache: "no-store" });
  if (response.status === 404) return null;
  if (!response.ok || !response.body) throw new Error("The provider is unavailable. Try again in a moment.");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let body = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return body + decoder.decode();
      bytes += value.byteLength;
      if (bytes > maximum) throw new Error("This file is too large for the playground.");
      body += decoder.decode(value, { stream: true });
    }
  } catch (error) {
    if (error instanceof TypeError && !signal.aborted) throw new Error("The provider returned an unreadable text file.", { cause: error });
    throw error;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

function onSubmit(id, statusId, action) {
  const form = byId(id);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (form.getAttribute("aria-busy") === "true") return;
    const status = byId(statusId);
    const buttons = form.querySelectorAll("button");
    buttons.forEach((button) => { button.disabled = true; });
    form.setAttribute("aria-busy", "true");
    status.textContent = "Working…";
    try {
      status.textContent = await action();
    } catch (error) {
      status.textContent = error.name === "TimeoutError" || error instanceof TypeError
        ? "Couldn't reach the provider. Try again in a moment."
        : error.message;
    } finally {
      form.removeAttribute("aria-busy");
      buttons.forEach((button) => { button.disabled = false; });
    }
  });
}

function showSnippet(source) {
  runExample(source);
  result.scrollIntoView({ block: "nearest" });
  return "Both versions passed. Check the comparison above.";
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${canonical(key)}:${canonical(value[key])}`).join(",")}}`;
}

async function viewCard() {
  const file = byId("card-file").files[0];
  if (!file || file.size > 65536) throw new Error("Choose a Code Factory proof card smaller than 64 KB.");
  const input = JSON.parse(await file.text());
  if (input?.schema !== "factory.proof-card.v1") throw new Error("This is not a Code Factory proof card.");
  const { card_sha256, ...facts } = input;
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(facts)));
  const actual = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  if (actual !== card_sha256) throw new Error("The card fingerprint does not match its contents.");
  const outcomes = new Map([
    ["HOLLOW_TEST_DETECTED", "The test passed on the failure case."],
    ["FAILURE_CASE_REJECTED", "The test rejected the failure case."],
    ["PROOF_BLOCKED", "The check could not finish."],
  ]);
  const outcome = outcomes.get(facts.outcome);
  if (!outcome) throw new Error("The card outcome is unsupported.");
  return `${outcome} The fingerprint matches the card content. A signed receipt can independently show who issued the evidence.`;
}

async function findAttestation() {
  const digest = byId("receipt-digest").value.toLowerCase();
  const link = byId("attestation-record");
  link.hidden = true;
  if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error("Enter the 64-character SHA-256 of the receipt file.");
  const endpoint = `https://api.github.com/repos/${repository}/attestations/sha256:${digest}`;
  const body = await boundedResponse(endpoint, 524288, AbortSignal.timeout(5000));
  if (!body || !JSON.parse(body).attestations?.some((entry) => entry.bundle?.dsseEnvelope)) {
    return "No public Code Factory attestation was found for this fingerprint.";
  }
  link.href = endpoint;
  link.hidden = false;
  return "Found a public signed record. Verify the signature and signer with your local receipt file.";
}

function downloadCard() {
  const proof = activeExample;
  const linkBack = exampleLink(proof.id).replaceAll("&", "&amp;");
  const card = `<svg xmlns="http://www.w3.org/2000/svg" width="900" height="380" viewBox="0 0 900 380" role="img" aria-labelledby="title">
  <title id="title">Code Factory first proof: ${proof.title}</title>
  <rect width="900" height="380" rx="28" fill="#171610"/>
  <g font-family="system-ui, sans-serif" fill="#fffaf0">
    <text x="48" y="67" font-size="24" fill="#ffd47c">Code Factory / First proof</text>
    <text x="48" y="126" font-size="44" font-weight="700">${proof.title}</text>
    <text x="48" y="189" font-size="25">Original · Weak check passed · Stronger check passed</text>
    <text x="48" y="231" font-size="25">Changed · Weak check passed · Stronger check failed</text>
    <text x="48" y="292" font-size="22" fill="#ffd47c">${proof.provenance}</text>
    <a href="${linkBack}"><text x="48" y="337" font-size="22" text-decoration="underline">zrk222.github.io/code-factory/playground/</text></a>
  </g></svg>`;
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([card], { type: "image/svg+xml" }));
  link.download = `code-factory-first-proof-${proof.id ?? "custom"}.svg`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

for (const id of ["proof-examples", "custom-proof", "receipt-witness", "proof-receipt-link", "play-proof-preview"]) {
  byId(id).hidden = false;
}
for (const button of sampleButtons) {
  button.addEventListener("click", () => selectExample(button.dataset.example));
}
selectExample(new URL(location.href).searchParams.get("example"));
byId("share-proof").addEventListener("click", downloadCard);
async function copyText(text, message) {
  const status = byId("share-status");
  const proof = activeExample;
  try {
    await navigator.clipboard.writeText(text);
    if (proof === activeExample) status.textContent = message;
  } catch {
    if (proof === activeExample) status.textContent = text;
  }
}
byId("copy-proof").addEventListener("click", () => {
  copyText(exampleLink(activeExample.id), "Playground link copied.");
});
byId("copy-install").addEventListener("click", () => {
  copyText(byId("install-command").textContent, "Command copied. Run it in your project folder.");
});
const preview = byId("proof-preview");
const playButton = byId("play-proof-preview");
const motionPreference = matchMedia("(prefers-reduced-motion: reduce)");
const poster = preview.getAttribute("src");
const animation = "first-proof-demo.gif";
function stopPreview() {
  preview.src = poster;
  playButton.textContent = "Play demo";
}
function playPreview() {
  if (motionPreference.matches) return;
  preview.src = animation;
  playButton.textContent = "Pause demo";
}
playButton.addEventListener("click", () => {
  if (preview.getAttribute("src") === animation) stopPreview();
  else playPreview();
});
preview.addEventListener("error", () => {
  if (preview.getAttribute("src") === animation) stopPreview();
});
motionPreference.addEventListener("change", stopPreview);
playPreview();
onSubmit("snippet-form", "source-status", () => showSnippet(byId("snippet").value));
onSubmit("public-file-form", "source-status", async () => {
  const url = publicFileUrl(byId("public-file").value);
  const body = await boundedResponse(url, fileLimit, AbortSignal.timeout(5000));
  if (!body) throw new Error("GitHub could not find that public file.");
  return showSnippet(body);
});
onSubmit("card-viewer", "card-status", viewCard);
onSubmit("receipt-lookup", "receipt-status", findAttestation);
byId("example-digest").addEventListener("click", () => {
  byId("receipt-digest").value = sampleDigest;
  byId("receipt-lookup").requestSubmit(byId("receipt-lookup").querySelector("[type=submit]"));
});
