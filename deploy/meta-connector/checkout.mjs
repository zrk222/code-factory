// Authenticated first-party browser surface only. Never return Stripe secrets to MCP.
const base = "/api/commerce/v1/";
const identifier = /^[a-f0-9]{32}$/;
const dollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });

export function mountCommerce(root, { getToken, stripe, auditId }) {
  let embedded, busy = false, closed = false;
  const frame = document.createElement("section");
  frame.className = "cf-orders";
  frame.setAttribute("aria-label", "Code Factory sandbox checkout");
  const style = document.createElement("style");
  style.textContent = `
    .cf-orders{--ink:#112d40;--green:#005b4b;--muted:#405c6d;
      font:16px/1.65 system-ui;color:var(--ink);background:linear-gradient(150deg,#f0f9f7,white 53%);max-width:38rem;margin:3vh auto;
      box-shadow:0 12px 44px #112d4010;
      border:1px solid #ccd9e5;border-radius:20px;padding:48px;overflow-wrap:anywhere}
    .cf-orders>div{display:grid;grid-template-columns:minmax(0,1fr);gap:6px}
    .cf-orders header{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;font-weight:700}
    .cf-orders header span{font-size:16px;background:#d8f2e8;padding:4px 10px;border-radius:20px;color:#005b4b}
    .cf-orders footer{font-size:16px;margin-top:16px;color:var(--muted)}
    @media (max-width:600px){.cf-orders{margin:8px auto;padding:20px}}
    @media (prefers-reduced-motion:no-preference){.cf-orders button{transition:background-color .16s ease,border-color .16s ease}}
    .cf-orders h1{margin:14px 0 8px;font-size:clamp(24px,5vw,32px);line-height:1.5;letter-spacing:-.025em}
    .cf-orders p{line-height:1.65;max-width:58ch;margin:4px 0 12px;color:var(--muted)}.cf-orders p:empty{display:none}
    .cf-orders button{font:inherit;cursor:pointer;font-weight:650;min-height:46px;width:100%;text-align:left;
      margin:5px 0;border:1px solid #b7cada;border-radius:10px;color:inherit;background:white;padding:10px 14px}
    .cf-orders button:hover{border-color:#006350;background:#e5f8f4}
    .cf-orders button.primary{background:var(--green);color:white}.cf-orders button.primary:hover{background:#004636}
    .cf-orders button:focus-visible{outline:3px solid #175acc;outline-offset:2px}
    .cf-orders button:disabled{opacity:.6;cursor:wait}.cf-orders [role=status]{color:#84410d}
    .cf-orders pre{white-space:pre-wrap;max-height:15rem;overflow:auto;background:white;padding:12px}
  `;
  const content = document.createElement("div");
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  frame.append(style, content, status);
  root.replaceChildren(frame);

  const text = (tag, value) => {
    const node = document.createElement(tag);
    node.textContent = value;
    content.append(node);
    return node;
  };
  function screen(title) {
    embedded?.destroy();
    embedded = null;
    content.replaceChildren();
    status.textContent = "";
    const header = text("header", "Code Factory");
    const badge = document.createElement("span");
    badge.textContent = "Sandbox · No charge";
    header.append(badge);
    const heading = text("h1", title);
    heading.tabIndex = -1;
    return heading;
  }
  async function run(action) {
    if (busy || closed) return;
    busy = true;
    status.textContent = "Checking your order…";
    for (const b of content.querySelectorAll("button")) b.disabled = true;
    try {
      await action();
      content.querySelector("h1")?.focus({preventScroll:true});
    } catch {
      if (closed) return;
      screen("We couldn’t confirm the result");
      text("p", "Check your orders before trying again. If the status stays unclear, contact rick@sudhi.app.");
      button("Check my orders", history, true);
      button("Back to offers", offers);
    } finally {
      busy = false;
      for (const b of content.querySelectorAll("button")) b.disabled = false;
    }
  }
  function button(label, action, primary = false) {
    const b = text("button", label);
    b.type = "button";
    if (primary) b.className = "primary";
    b.onclick = () => run(action);
  }
  async function request(path, body) {
    const token = await getToken();
    if (!token || closed) throw Error("Login required");
    const response = await fetch(base + path, {
      method: body ? "POST" : "GET", credentials: "omit", redirect: "error", cache: "no-store",
      headers: {Authorization: "Bearer " + token, "Content-Type": "application/json"},
      body: body && JSON.stringify(body), signal: AbortSignal.timeout(20000)
    });
    if (!response.ok || closed) throw Error("Check order status");
    return response.json();
  }
  function offers() {
    screen("What do you need to verify?");
    text("p", "Local audits stay free. A report prioritizes gaps in one submitted audit. No new scans will run.");
    if (auditId) button("Launch readiness report · US$29 once", () => quote("report"), true);
    else text("p", "Select an audit to preview its report price.");
    text("p", "RED-TEAM Pro is a separate subscription. This sandbox only tests billing and grants no access to private tools.");
    button("RED-TEAM Pro · US$12.95 monthly", () => quote("month"));
    button("RED-TEAM Pro · US$139.95 annually", () => quote("year"));
    button("My orders and receipts", history);
    text("footer", "Secure checkout by Stripe. All prices are test totals in USD. No taxes or fees apply in this sandbox.");
  }
  async function history() {
    const { orders } = await request("orders");
    screen("My orders");
    if (!orders.length) text("p", "No orders on this account.");
    for (const item of orders) {
      if (!identifier.test(item.order)) continue;
      button(item.sku + " · " + item.last_observed.replaceAll("_", " ") + " · " + item.order.slice(-8), () => refresh(item.order));
    }
    button("Back to offers", offers);
  }
  async function quote(sku) {
    const q = await request("quote", {sku, audit_id:sku === "report" ? auditId : ""});
    if (!identifier.test(q.order) || q.environment !== "sandbox" || q.sku !== sku || q.currency !== "usd") throw Error();
    screen(q.product);
    const price = "US" + dollars.format(q.amount_cents / 100) + (q.interval ? " per " + q.interval : " once");
    text("strong", price + " · " + q.seller);
    if (q.commit_sha) text("p", "Commit " + q.commit_sha + " · Download by " + new Date(q.available_until * 1000).toLocaleString());
    text("p", q.terms + " " + q.timing);
    text("p", "Secure Stripe checkout · " + q.support);
    button("Review payment · " + price, async () => {
      const client = await stripe.createEmbeddedCheckoutPage({
        fetchClientSecret: async () => (await request(q.order+"/checkout",{approve:q.quote_sha256})).client_secret,
        onComplete: () => run(() => refresh(q.order))
      });
      if (closed) return client.destroy();
      screen("Confirm with Stripe");
      embedded = client;
      client.mount(text("div", ""));
      button("Check order status", () => refresh(q.order));
      button("Back to offers", offers);
    }, true);
    button("Back to offers", offers);
  }
  async function refresh(id) {
    const receipt = await request(id);
    if (receipt.order !== id || receipt.environment !== "sandbox") throw Error();
    const {state, report} = receipt;
    screen(receipt.delivery === "evidence_unavailable" ? "Evidence unavailable" : state.replaceAll("_", " "));
    text("p", receipt.product + " · " + id);
    if (report) {
      text("strong", report.next_action);
      text("p", report.limits);
      text("pre", JSON.stringify(report, null, 2));
    }
    if (receipt.valid_until) text("p", (receipt.cancel_at_period_end ? "Ends " : "Renews ") + new Date(receipt.valid_until * 1000).toLocaleString());
    if (state === "pending" || state === "processing") text("p", "No delivery confirmed. Check status before paying again.");
    if (receipt.receipt_sha256) button("Download receipt" + (report ? " and report" : ""), () => {
      const a = document.createElement("a");
      a.download = "cf-" + id + ".json";
      a.href = URL.createObjectURL(new Blob([JSON.stringify(receipt,null,2)],{type:"application/json"}));
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      status.textContent = "Download requested.";
    });
    const cancel = state === "subscription_active" && !receipt.cancel_at_period_end;
    if (cancel || state === "report_ready") button(cancel ? "Cancel renewal" : "Request full refund", () => {
      screen(cancel ? "Stop renewal at period end?" : "Refund the report and end access?");
      text("p", receipt.product + " · US" + dollars.format(receipt.amount_cents/100) + " · " + id);
      button(cancel ? "Confirm cancellation" : "Confirm refund", async () => {
        await request(id + (cancel ? "/cancel" : "/refund"),{approve:receipt.receipt_sha256});
        await refresh(id);
      },true);
      button("Keep my order", () => refresh(id));
    });
    button("Refresh status", () => refresh(id));
    button("Back to offers", offers);
  }
  offers();
  return () => { closed = true; embedded?.destroy(); frame.remove(); };
}
