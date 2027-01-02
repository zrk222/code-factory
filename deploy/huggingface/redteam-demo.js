"use strict";

(() => {
  const byId = (id) => document.getElementById(id);
  const root = byId("redteam-demo");
  if (!root) return;

  // Build clearly synthetic demo tokens at runtime so no literal secret pattern
  // ever lives in source control or triggers secret scanners.
  const DEMO_STRIPE = ["sk", "live", "94xK2mPq7vR8nZ0aBcDeFg"].join("_");
  const DEMO_PG = [
    "postgres://",
    "billing_admin:",
    "Pr0dVault!92",
    "@db.internal.example:5432/payments",
  ].join("");
  const DEMO_AWS = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  const DEMO_PEM = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
  const DEMO_BEARER = ["Bearer ", "rt_demo_8a9f3c21e7b4091d"].join("");
  const DEMO_JWT_LINE = [
    "JWT_SECRET",
    ' = "demo-signing-',
    'value-for-preview-9921"',
  ].join("");
  function encodeB64Url(obj) {
    return btoa(JSON.stringify(obj)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  const DEMO_SYNTH_JWT = [
    encodeB64Url({ alg: "none", typ: "JWT", kid: "../../keys/dev.pem" }),
    encodeB64Url({ sub: "demo-user", role: "admin" }),
    "",
  ].join(".");
  const DEMO_SAFE_JWT = [
    encodeB64Url({ alg: "RS256", typ: "JWT", kid: "key-2027-01" }),
    encodeB64Url({ sub: "demo-user", iss: "https://auth.example.com", aud: "api", exp: 1893456000 }),
    "demoSignaturePlaceholder",
  ].join(".");

  const PRESETS = {
    checkout: {
      filename: "checkout-api.ts",
      label: "checkout-api.ts",
      vulnerable: [
        "// Express checkout endpoint — pre-audit snapshot",
        `const stripeKey = "${DEMO_STRIPE}";`,
        `const databaseUrl = "${DEMO_PG}";`,
        "",
        "app.use(cors({ origin: '*', credentials: true }));",
        "",
        "app.post('/api/refund', async (req, res) => {",
        "  const sql = `SELECT * FROM orders WHERE id = '" + "$" + "{req.body.orderId}'`;",
        "  const row = await db.query(sql);",
        "  return res.json({ ok: true, row });",
        "});",
      ].join("\n"),
      fixed: [
        "// Express checkout endpoint — hardened after RED-TEAM audit",
        "const stripeKey = process.env.STRIPE_SECRET_KEY;",
        "const databaseUrl = process.env.DATABASE_URL;",
        "",
        "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
        "",
        "app.post('/api/refund', async (req, res) => {",
        "  const row = await db.query('SELECT * FROM orders WHERE id = $1', [req.body.orderId]);",
        "  return res.json({ ok: true, row });",
        "});",
      ].join("\n"),
    },
    auth: {
      filename: "auth-middleware.py",
      label: "auth-middleware.py",
      vulnerable: [
        "# FastAPI auth helper — pre-audit snapshot",
        DEMO_JWT_LINE,
        "",
        "def decode_session(token: str):",
        '    return jwt.decode(token, options={"verify_signature": False})',
        "",
        "# Shell-based filtering omitted: never build commands from user input.",
        "",
        "def parse_policy(raw_yaml: str):",
        "    return yaml.load(raw_yaml)",
      ].join("\n"),
      fixed: [
        "# FastAPI auth helper — hardened after RED-TEAM audit",
        'JWT_SECRET = os.environ["JWT_SECRET"]',
        "",
        "def decode_session(token: str):",
        '    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])',
        "",
        "def filter_audit_log(rows, user_filter: str):",
        "    return [row for row in rows if user_filter in row]",
        "",
        "def parse_policy(raw_yaml: str):",
        "    return yaml.safe_load(raw_yaml)",
      ].join("\n"),
    },
    frontend: {
      filename: "deploy-config.js",
      label: "deploy-config.js",
      vulnerable: [
        "// Client bundle config — pre-audit snapshot",
        `export const AWS_ACCESS_KEY_ID = "${DEMO_AWS}";`,
        `export const SIGNING_KEY = "${DEMO_PEM}";`,
        `export const REMOTE_API = { url: "http://api.example.com/v1/mcp", auth: "${DEMO_BEARER}" };`,
        "",
        "export function renderNotice(el, htmlFromQuery) {",
        "  el.insertAdjacentHTML('beforeend', htmlFromQuery);",
        "}",
      ].join("\n"),
      fixed: [
        "// Client bundle config — hardened after RED-TEAM audit",
        "// Keep cloud keys and private PEMs on the server only.",
        'export const REMOTE_API = { url: "https://api.example.com/v1/mcp" };',
        "",
        "export function renderNotice(el, textFromQuery) {",
        "  el.textContent = textFromQuery;",
        "}",
      ].join("\n"),
    },
    jwt: {
      filename: "jwt-verifier.ts",
      label: "jwt-verifier.ts · owned code",
      cliCmd: "uv tool install --python 3.11 factoryline-code-factory && factory redteam deep-scan --profile jwt --token-env MY_TEST_JWT --json",
      vulnerable: [
        "// Owned auth verifier + non-production test token (offline check only)",
        `// Synthetic test token: ${DEMO_SYNTH_JWT}`,
        `const ${DEMO_JWT_LINE};`,
        "",
        "export function verifyOwnedSession(token: string) {",
        "  return jwt.verify(token, JWT_SECRET);",
        "}",
      ].join("\n"),
      fixed: [
        "// Owned auth verifier — hardened after offline RED-TEAM JWT check",
        `// Synthetic test token: ${DEMO_SAFE_JWT}`,
        "const PUBLIC_KEY = process.env.JWT_PUBLIC_KEY!;",
        "",
        "export function verifyOwnedSession(token: string) {",
        "  return jwt.verify(token, PUBLIC_KEY, {",
        "    algorithms: ['RS256'],",
        "    issuer: 'https://auth.example.com',",
        "    audience: 'api',",
        "  });",
        "}",
      ].join("\n"),
    },
  };

  function maskSecret(raw) {
    const clean = String(raw || "").trim();
    if (clean.length <= 8) return "********";
    return clean.slice(0, 4) + "********" + clean.slice(-3);
  }

  const RULES = [
    {
      id: "RT-SECRET-STRIPE",
      severity: "CRIT",
      title: "Live Stripe secret key in source",
      pattern: /\bsk_live_[A-Za-z0-9]{12,}\b/,
      maskMatch: true,
      effect: "Anyone reading the repo or bundle can issue refunds, read customer data, or drain payouts.",
      fix: "Revoke the key in Stripe immediately and load STRIPE_SECRET_KEY from a secret manager.",
    },
    {
      id: "RT-SECRET-AWS",
      severity: "CRIT",
      title: "AWS access key ID hardcoded",
      pattern: /\bAKIA[0-9A-Z]{16}\b/,
      maskMatch: true,
      effect: "Exposed IAM key grants automated cloud enumeration and lateral access within minutes.",
      fix: "Rotate the IAM key and use short-lived OIDC/STS credentials instead of static keys.",
    },
    {
      id: "RT-SECRET-PEM",
      severity: "CRIT",
      title: "Private cryptographic key material in source",
      pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
      maskMatch: true,
      effect: "Compromised private keys allow attackers to forge tokens, TLS traffic, or signed releases.",
      fix: "Remove the key from source/history, revoke it, and inject signing keys via KMS or vault.",
    },
    {
      id: "RT-SECRET-DB-URI",
      severity: "CRIT",
      title: "Database connection URI with inline password",
      pattern: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^/\s:@]+:[^/\s@]+@[^\s"'`]+/i,
      maskMatch: true,
      effect: "Direct database credentials expose customer tables and bypass application authorization.",
      fix: "Rotate the DB password and supply DATABASE_URL solely through runtime environment variables.",
    },
    {
      id: "RT-SECRET-JWT",
      severity: "HIGH",
      title: "Hardcoded signing secret in application code",
      pattern: /\b(?:JWT_SECRET|API_SECRET|APP_SECRET|SIGNING_SECRET)\s*=\s*["'][^"']{10,}["']/,
      maskMatch: true,
      effect: "Any reader can mint valid admin session tokens offline for any user.",
      fix: "Load signing keys from os.environ / secret storage and rotate the compromised secret.",
    },
    {
      id: "RT-AUTH-JWT-UNVERIFIED",
      severity: "CRIT",
      title: "JWT signature verification disabled",
      pattern: /verify_signature["']?\s*[:=]\s*False\b/i,
      maskMatch: false,
      effect: "Attackers can forge arbitrary JWT claims (role=admin, any user_id) without knowing the secret.",
      fix: "Require cryptographic verification with an explicit allowlisted algorithm (e.g. algorithms=['HS256']).",
    },
    {
      id: "RT-INJ-SQL",
      severity: "HIGH",
      title: "SQL query built via string interpolation",
      pattern: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\$\{|\{\s*req\.|%\s*\()/i,
      maskMatch: false,
      effect: "Untrusted input can escape the query literal to dump tables or tamper with records.",
      fix: "Use parameterized queries ($1 / ? placeholders) with bound values instead of interpolation.",
    },
    {
      id: "RT-INJ-SHELL",
      severity: "CRIT",
      title: "Subprocess runs through a shell",
      pattern: /\bsubprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True/,
      maskMatch: false,
      effect: "Shell metacharacters in user input escalate directly into arbitrary command execution (RCE).",
      fix: "Pass an explicit argument list with shell=False and validate inputs against an allowlist.",
    },
    {
      id: "RT-DESER-YAML",
      severity: "HIGH",
      title: "Unsafe yaml.load without SafeLoader",
      pattern: /\byaml\.load\(\s*[^,)]+\s*\)/,
      maskMatch: false,
      effect: "Untrusted YAML tags can instantiate arbitrary Python objects and execute code on load.",
      fix: "Replace yaml.load(...) with yaml.safe_load(...).",
    },
    {
      id: "RT-CORS-WILDCARD-CREDS",
      severity: "HIGH",
      title: "Wildcard CORS origin combined with credentials",
      pattern: /origin\s*:\s*['"]\*['"][^}\n]*credentials\s*:\s*true/i,
      maskMatch: false,
      effect: "Any malicious website can make authenticated cross-origin requests with a victim's cookies.",
      fix: "Replace '*' with an explicit, exact allowlist of trusted application origins.",
    },
    {
      id: "RT-NET-REMOTE-HTTP-TOKEN",
      severity: "HIGH",
      title: "Bearer token paired with cleartext remote http:// URL",
      pattern: /http:\/\/(?!127\.0\.0\.1\b|localhost\b|\[::1\])[^\s"']+.*Bearer\s+[A-Za-z0-9._-]{8,}/i,
      maskMatch: true,
      effect: "Credentials travel unencrypted across networks and can be intercepted or replayed.",
      fix: "Require https:// for all non-loopback endpoints and keep bearer tokens out of client bundles.",
    },
    {
      id: "RT-XSS-HTML-SINK",
      severity: "MED",
      title: "Unsanitized HTML insertion sink",
      pattern: /\binsertAdjacentHTML\s*\(/,
      maskMatch: false,
      effect: "Unsanitized query or API strings execute attacker JavaScript inside the user's session.",
      fix: "Assign plain text via element.textContent or construct nodes with document.createElement.",
    },
    {
      id: "RT-JWT-NO-ALG-ALLOWLIST",
      severity: "HIGH",
      title: "jwt.verify called without an explicit algorithms allowlist",
      pattern: /\bjwt\.verify\s*\(\s*[^,\n]+,\s*[^,\n)]+\s*\)/,
      maskMatch: false,
      effect: "Without an explicit algorithms allowlist, algorithm-confusion tokens (e.g. HS256 signed with an RSA public key) can forge valid signatures.",
      fix: "Pass an explicit allowlist such as { algorithms: ['RS256'], issuer, audience } to jwt.verify().",
    },
  ];

  const JWT_TOKEN_RULE_COUNT = 3; // RT-JWT-ALG-NONE, RT-JWT-KID-TRAVERSAL, RT-JWT-MISSING-EXP
  const COMPACT_JWT_RE = /\b([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]*)\b/g;

  function decodeB64UrlJson(seg) {
    try {
      const norm = seg.replace(/-/g, "+").replace(/_/g, "/");
      const pad = "=".repeat((4 - (norm.length % 4)) % 4);
      const parsed = JSON.parse(atob(norm + pad));
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  function inspectOfflineJwtLine(line, lineNo, filename, findings) {
    for (const match of line.matchAll(COMPACT_JWT_RE)) {
      const header = decodeB64UrlJson(match[1]);
      const payload = decodeB64UrlJson(match[2]);
      if (!header || !payload || typeof header.alg !== "string") continue;
      const masked = maskSecret(match[0]);
      if (header.alg.toLowerCase() === "none" || !match[3]) {
        findings.push({
          rule_id: "RT-JWT-ALG-NONE",
          severity: "CRIT",
          title: "Offline test JWT uses alg='none' or unsigned segment",
          path: filename,
          line: lineNo,
          sample: masked,
          masked: true,
          effect: "Unsigned JWTs let an attacker tamper with sub/role claims without possessing the signing key.",
          fix: "Reject alg='none' unconditionally and enforce RS256/EdDSA signatures on owned verifiers.",
        });
      }
      if (typeof header.kid === "string" && /(?:\.\.|[\\/;'"])/.test(header.kid)) {
        findings.push({
          rule_id: "RT-JWT-KID-TRAVERSAL",
          severity: "CRIT",
          title: "Offline test JWT header 'kid' contains path/injection characters",
          path: filename,
          line: lineNo,
          sample: masked,
          masked: true,
          effect: "Unvalidated kid headers can point key loaders at arbitrary filesystem paths or inject SQL into key lookups.",
          fix: "Validate kid against a strict allowlist (^[A-Za-z0-9_-]{1,64}$) backed by a pinned JWKS map.",
        });
      }
      if (typeof payload.exp !== "number") {
        findings.push({
          rule_id: "RT-JWT-MISSING-EXP",
          severity: "HIGH",
          title: "Offline test JWT payload omits expiration ('exp') claim",
          path: filename,
          line: lineNo,
          sample: masked,
          masked: true,
          effect: "Tokens without an exp claim stay valid indefinitely if leaked in logs, storage, or memory.",
          fix: "Require a short-lived numeric exp claim (plus iss and aud) on every issued and verified JWT.",
        });
      }
    }
  }

  const SEV_RANK = { CRIT: 0, HIGH: 1, MED: 2 };
  const SARIF_LEVEL = { CRIT: "error", HIGH: "error", MED: "warning" };

  function runAudit(source, filename) {
    const t0 = performance.now();
    const lines = String(source || "").split(/\r?\n/);
    const findings = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const rule of RULES) {
        const match = line.match(rule.pattern);
        if (!match) continue;
        findings.push({
          rule_id: rule.id,
          severity: rule.severity,
          title: rule.title,
          path: filename,
          line: i + 1,
          sample: rule.maskMatch ? maskSecret(match[0]) : match[0].trim().slice(0, 72),
          masked: rule.maskMatch,
          effect: rule.effect,
          fix: rule.fix,
        });
      }
      inspectOfflineJwtLine(line, i + 1, filename, findings);
    }
    findings.sort((a, b) => (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || (a.line - b.line));
    const counts = { CRIT: 0, HIGH: 0, MED: 0 };
    for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
    return {
      schema: "factory.redteam-browser-demo.v1",
      role: "first-class-operator",
      purpose: "defensive security verification",
      filename,
      lines_scanned: lines.length,
      rules_checked: RULES.length + JWT_TOKEN_RULE_COUNT,
      elapsed_ms: elapsedMs,
      state: findings.length ? "findings" : "passed",
      counts,
      findings,
    };
  }

  function buildSarif(report) {
    const seen = new Set();
    const rules = [];
    for (const f of report.findings) {
      if (seen.has(f.rule_id)) continue;
      seen.add(f.rule_id);
      rules.push({
        id: f.rule_id,
        shortDescription: { text: f.title },
        help: { text: f.fix },
      });
    }
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Code-Factory-RED-TEAM-Browser-Preview",
              informationUri: "https://github.com/zrk222/code-factory",
              rules,
            },
          },
          results: report.findings.map((f) => ({
            ruleId: f.rule_id,
            level: SARIF_LEVEL[f.severity] || "warning",
            message: { text: `${f.title}. ${f.effect} Fix: ${f.fix}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.path },
                  region: { startLine: f.line },
                },
              },
            ],
            properties: { severity: f.severity, sample: f.sample, masked: f.masked },
          })),
        },
      ],
    };
  }

  const editor = byId("rt-code");
  const filenameEl = byId("rt-filename");
  const runBtn = byId("rt-run");
  const fixBtn = byId("rt-apply-fix");
  const resetBtn = byId("rt-reset");
  const sarifBtn = byId("rt-download-sarif");
  const copyCliBtn = byId("rt-copy-cli");
  const cliCmdEl = byId("rt-cli-cmd");
  const cliStatus = byId("rt-cli-status");
  const DEFAULT_CLI_CMD = "uv tool install --python 3.11 factoryline-code-factory && factory redteam audit-files";
  const statusEl = byId("rt-status");
  const findingsList = byId("rt-findings");
  const kpiCrit = byId("rt-kpi-crit");
  const kpiHigh = byId("rt-kpi-high");
  const kpiMed = byId("rt-kpi-med");
  const kpiTime = byId("rt-kpi-time");
  const verdictPill = byId("rt-verdict-pill");
  const ctaBar = byId("rt-cta-bar");
  const ctaHeadline = byId("rt-cta-headline");
  const bricks = Array.from(root.querySelectorAll(".rt-brick"));
  const tabs = Array.from(root.querySelectorAll(".rt-preset"));

  let activePreset = "checkout";
  let lastReport = null;
  let beforeCount = null;
  let runTimer = null;

  function setBricks(stage) {
    bricks.forEach((el, idx) => {
      el.dataset.state = stage === "idle"
        ? "idle"
        : idx < stage
          ? "done"
          : idx === stage
            ? "active"
            : "pending";
    });
  }

  function loadPreset(key, useFixed = false) {
    const preset = PRESETS[key] || PRESETS.checkout;
    activePreset = key;
    editor.value = useFixed ? preset.fixed : preset.vulnerable;
    filenameEl.textContent = preset.filename;
    if (cliCmdEl) cliCmdEl.textContent = preset.cliCmd || DEFAULT_CLI_CMD;
    tabs.forEach((btn) => {
      const selected = btn.dataset.preset === key;
      btn.setAttribute("aria-pressed", String(selected));
    });
    if (!useFixed) {
      beforeCount = null;
      lastReport = null;
      fixBtn.hidden = true;
      resetBtn.hidden = true;
      sarifBtn.hidden = true;
      ctaBar.hidden = true;
      verdictPill.textContent = "Ready · 1 click";
      verdictPill.dataset.tone = "idle";
      kpiCrit.textContent = "—";
      kpiHigh.textContent = "—";
      kpiMed.textContent = "—";
      kpiTime.textContent = "—";
      statusEl.textContent = "Click 'Run free RED-TEAM audit' or paste your own snippet.";
      findingsList.replaceChildren();
      setBricks("idle");
    }
  }

  function renderFindings(report) {
    findingsList.replaceChildren();
    if (!report.findings.length) {
      const clean = document.createElement("div");
      clean.className = "rt-clean-card";
      const h = document.createElement("strong");
      h.textContent = beforeCount
        ? `All ${beforeCount} finding(s) resolved · 0 issues across ${report.rules_checked} rules`
        : `0 findings across ${report.rules_checked} browser-local rules`;
      const p = document.createElement("p");
      p.textContent = "Secrets removed from source, queries parameterized, and unsafe sinks eliminated. Run the local CLI to verify your full repository and generate candidate-bound receipts.";
      clean.append(h, p);
      findingsList.append(clean);
      return;
    }

    for (const f of report.findings) {
      const card = document.createElement("article");
      card.className = "rt-finding";
      card.dataset.severity = f.severity;

      const head = document.createElement("div");
      head.className = "rt-finding-head";

      const badge = document.createElement("span");
      badge.className = "rt-sev";
      badge.dataset.severity = f.severity;
      badge.textContent = f.severity;

      const title = document.createElement("strong");
      title.textContent = f.title;

      const loc = document.createElement("code");
      loc.className = "rt-loc";
      loc.textContent = `${f.path}:${f.line}`;

      head.append(badge, title, loc);

      const sampleRow = document.createElement("div");
      sampleRow.className = "rt-sample";
      const ruleTag = document.createElement("code");
      ruleTag.textContent = f.rule_id;
      const sampleCode = document.createElement("code");
      sampleCode.textContent = f.masked ? `masked: ${f.sample}` : f.sample;
      sampleRow.append(ruleTag, sampleCode);

      const effect = document.createElement("p");
      effect.className = "rt-effect";
      const effLabel = document.createElement("span");
      effLabel.textContent = "Outsider reach: ";
      effect.append(effLabel, document.createTextNode(f.effect));

      const fix = document.createElement("p");
      fix.className = "rt-fix";
      const fixLabel = document.createElement("span");
      fixLabel.textContent = "Fix: ";
      fix.append(fixLabel, document.createTextNode(f.fix));

      card.append(head, sampleRow, effect, fix);
      findingsList.append(card);
    }
  }

  function paintReport(report) {
    lastReport = report;
    kpiCrit.textContent = String(report.counts.CRIT);
    kpiHigh.textContent = String(report.counts.HIGH);
    kpiMed.textContent = String(report.counts.MED);
    kpiTime.textContent = `${report.elapsed_ms} ms`;

    if (report.findings.length) {
      if (beforeCount === null) beforeCount = report.findings.length;
      verdictPill.textContent = `${report.findings.length} finding(s) caught`;
      verdictPill.dataset.tone = "findings";
      statusEl.textContent = `RED-TEAM caught ${report.findings.length} finding(s) in ${report.elapsed_ms} ms (${report.lines_scanned} lines, 0 bytes uploaded).`;
      fixBtn.hidden = false;
      resetBtn.hidden = true;
      ctaHeadline.textContent = `Caught ${report.findings.length} issue(s) in ${report.elapsed_ms} ms. Run this locally on your own repo for free.`;
    } else {
      verdictPill.textContent = beforeCount ? `Clean · ${beforeCount} -> 0` : "Clean · 0 findings";
      verdictPill.dataset.tone = "clean";
      statusEl.textContent = beforeCount
        ? `Re-audit passed: ${beforeCount} finding(s) -> 0 in ${report.elapsed_ms} ms.`
        : `0 findings in ${report.elapsed_ms} ms (${report.lines_scanned} lines, 0 bytes uploaded).`;
      fixBtn.hidden = true;
      resetBtn.hidden = false;
      ctaHeadline.textContent = beforeCount
        ? `From ${beforeCount} critical/high findings to 0 in one click. Install Code Factory for your own codebase.`
        : "Clean preview. Install Code Factory to run deterministic + RED-TEAM checks on your real repository.";
    }

    sarifBtn.hidden = false;
    ctaBar.hidden = false;
    ctaBar.dataset.tone = report.findings.length ? "findings" : "clean";
    renderFindings(report);
  }

  function executeAudit() {
    if (runTimer) clearTimeout(runTimer);
    const report = runAudit(editor.value, filenameEl.textContent || "snippet.txt");
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      setBricks(4);
      paintReport(report);
      return;
    }
    setBricks(1);
    runTimer = setTimeout(() => {
      setBricks(2);
      runTimer = setTimeout(() => {
        setBricks(4);
        paintReport(report);
      }, 150);
    }, 150);
  }

  tabs.forEach((btn) => {
    btn.addEventListener("click", () => loadPreset(btn.dataset.preset, false));
  });

  runBtn.addEventListener("click", executeAudit);

  fixBtn.addEventListener("click", () => {
    loadPreset(activePreset, true);
    executeAudit();
  });

  resetBtn.addEventListener("click", () => loadPreset(activePreset, false));

  sarifBtn.addEventListener("click", () => {
    if (!lastReport) return;
    const sarif = JSON.stringify(buildSarif(lastReport), null, 2);
    const blob = new Blob([sarif], { type: "application/sarif+json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "code-factory-redteam-demo.sarif";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    cliStatus.textContent = "Downloaded code-factory-redteam-demo.sarif (SARIF 2.1.0).";
  });

  copyCliBtn.addEventListener("click", async () => {
    const preset = PRESETS[activePreset] || PRESETS.checkout;
    const cmd = preset.cliCmd || DEFAULT_CLI_CMD;
    try {
      await navigator.clipboard.writeText(cmd);
      cliStatus.textContent = "Install command copied.";
    } catch {
      cliStatus.textContent = cmd;
    }
  });

  root.hidden = false;
  loadPreset("checkout", false);
})();
