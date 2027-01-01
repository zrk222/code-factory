import test from "node:test";
import assert from "node:assert/strict";
import { mountCommerce } from "./checkout.mjs";

class Element {
  children = [];
  textContent = "";
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  remove() { this.removed = true; }
  setAttribute() {}
  focus() {}
  querySelectorAll(tag) {
    const nested = this.children.flatMap(c => c.querySelectorAll(tag));
    return this.tag === tag ? [this, ...nested] : nested;
  }
  querySelector(tag) { return this.querySelectorAll(tag)[0]; }
}

function setup(t, changes = {}) {
  const root = new Element();
  const calls = [];
  const order = "a".repeat(32);
  const quote = { order, sku:"report", currency:"usd", amount_cents:2900, environment:"sandbox",
    product:"Launch Readiness Report", quote_sha256:"a".repeat(64), ...changes };
  const originals = { document:globalThis.document, fetch:globalThis.fetch };
  t.after(() => Object.assign(globalThis, originals));
  globalThis.document = { createElement:tag => Object.assign(new Element(), { tag }) };
  globalThis.fetch = async (url, init) => {
    assert.equal(init.headers.Authorization, "Bearer fixture");
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
    calls.push([url, JSON.parse(init.body)]);
    return { ok:true, json:async () => url.endsWith("/quote") ? quote : {client_secret:"browser-only"} };
  };
  const stripe = { async createEmbeddedCheckoutPage({fetchClientSecret}) {
    assert.equal(await fetchClientSecret(), "browser-only");
    return {mount() {}, destroy() {}};
  }};
  const close = mountCommerce(root, { stripe, getToken:async () => "fixture", auditId:"audit" });
  const button = prefix => root.querySelectorAll("button").find(b => b.textContent.startsWith(prefix));
  return { root, calls, quote, button, close };
}

test("mountCommerce requires separate consent and coalesces double clicks", async t => {
  const { root, calls, quote, button, close } = setup(t);
  assert.equal(calls.length, 0);
  await button("Launch readiness").onclick();
  assert.deepEqual(calls, [["/api/commerce/v1/quote", {sku:"report", audit_id:"audit"}]]);
  const approve = button("Review payment");
  await Promise.all([approve.onclick(), approve.onclick()]);
  assert.deepEqual(calls[1], ["/api/commerce/v1/"+quote.order+"/checkout", {approve: quote.quote_sha256}]);
  assert.equal(calls.length, 2);
  assert.equal(root.querySelector("h1").textContent, "Confirm with Stripe");
  assert.ok(!JSON.stringify(root).includes("browser-only"));
  close();
  assert.ok(root.children[0].removed);
});

test("mountCommerce refuses a mismatched or live quote before sending payment details", async t => {
  const { calls, button } = setup(t, {environment:"live"});
  await button("Launch readiness").onclick();
  assert.equal(button("Review payment"), undefined);
  assert.ok(button("Check my orders"));
  assert.equal(calls.length, 1);
});
