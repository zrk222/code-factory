import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

const script = await readFile(new URL("../deploy/entitlements/public/delivery.js", import.meta.url), "utf8");

async function submit(statuses) {
  const nodes = {};
  const calls = [];
  const key = "k".repeat(43);
  const session = "cs_live_" + "a".repeat(40);
  const document = { getElementById: id => nodes[id] ??= { focus() {} } };
  vm.runInNewContext(script, {
    document, URLSearchParams, location: { hash: "#session=" + session, pathname: "/delivery.html" },
    history: { replaceState() {} }, window: { addEventListener() {} },
    setTimeout: fn => fn(),
    fetch: async (path, options) => {
      calls.push({ path, ...JSON.parse(options.body) });
      const status = statuses.shift();
      if (!status) throw new Error("connection interrupted");
      return { status, ok: status === 200, json: async () => ({ license_key: key }) };
    },
  });
  document.getElementById("email").value = "buyer@example.invalid";
  await nodes.claim.onsubmit({ preventDefault() {} });
  for (const call of calls) assert.deepEqual(call, { path: "/claim", email: "buyer@example.invalid", session });
  assert.equal(nodes.get.disabled, false);
  return { nodes, count: calls.length, key };
}

test("a delayed invoice can finish delivery without a second manual claim", async () => {
  const { nodes, count, key } = await submit([409, 409, 200]);
  assert.equal(count, 3);
  assert.equal(nodes.key.value, key);
  assert.equal(nodes.claim.hidden, true);
});

test("waiting is bounded and ambiguous failures never replay a one-time claim", async () => {
  const waiting = await submit([409, 409, 409, 409, 200]);
  assert.equal(waiting.count, 4);
  assert.match(waiting.nodes.message.textContent, /30 minutes/);
  for (const status of [429, 503, 500, null]) {
    const failure = await submit([status, 200]);
    assert.equal(failure.count, 1);
    assert.match(failure.nodes.message.textContent, /pay again/i);
  }
});
