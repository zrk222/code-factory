"use strict";
const el = id => document.getElementById(id);
const session = new URLSearchParams(location.hash.slice(1)).get("session");
history.replaceState(null, "", location.pathname);
const message = text => { el("message").textContent = text; };
const pin = "82f5cf77ec608b343efe24d1b60fa816516eaae7682b3422cb2a069018312c78";
const url = "https://code-factory-entitlements.vercel.app";
if (!/^cs_live_[A-Za-z0-9]{24,248}$/.test(session)) {
  el("claim").hidden = true;
  el("title").textContent = "Open this page from checkout";
  message("If you already paid, contact Code Factory support with your receipt. Don’t pay again.");
}
el("claim").onsubmit = async event => {
  event.preventDefault();
  if (el("get").disabled) return;
  el("get").disabled = true;
  message("Checking your payment…");
  try {
    // Stripe can redirect before the subscription and invoice webhooks arrive.
    // Retry only an explicit rejection, never an ambiguous network failure.
    const email = el("email").value.trim();
    const claim = () => fetch("/claim", {
      method: "POST", cache: "no-store", credentials: "omit", redirect: "error",
      headers: {"Content-Type":"application/json"},
      body: JSON.stringify({session, email})
    });
    let response = await claim();
    for (const delay of [1500, 3000, 6000]) {
      if (response.status !== 409) break;
      message("Waiting for payment confirmation. Keep this page open.");
      await new Promise(resolve => setTimeout(resolve, delay));
      response = await claim();
    }
    if (response.status === 409) {
      message("Check your email address and retry in a moment. Keys can be collected once, within 30 minutes of payment. If you’re still stuck, contact support with your receipt. Don’t pay again.");
      return;
    }
    if (response.status === 429) {
      message("Too many attempts right now. Wait 30 seconds and retry — your payment is safe, don’t pay again.");
      return;
    }
    if (response.status === 503) {
      message("Our key service is warming up. Wait a moment and click again — don’t pay again.");
      return;
    }
    if (!response.ok) throw new Error();
    const {license_key: key} = await response.json();
    if (!/^[A-Za-z0-9_-]{43}$/.test(key)) throw new Error();
    el("key").value = key;
    el("claim").hidden = true;
    el("result").hidden = false;
    el("title").textContent = "Your key is ready";
    el("title").focus();
    message("");
    el("win").textContent = "$env:FACTORY_COMMERCIAL_TRUST_PIN = '" + pin + "'\ntry {\n  $env:FACTORY_LICENSE_KEY = [Net.NetworkCredential]::new('', (Read-Host 'License key' -AsSecureString)).Password\n  factory commercial refresh --service-url " + url + "\n} finally { Remove-Item Env:FACTORY_LICENSE_KEY -ErrorAction SilentlyContinue }";
    el("unix").textContent = "export FACTORY_COMMERCIAL_TRUST_PIN=" + pin + "\n(printf 'License key: '; read -rs FACTORY_LICENSE_KEY && export FACTORY_LICENSE_KEY && factory commercial refresh --service-url " + url + ")";
  } catch {
    message("We couldn’t verify your payment. Retry or contact support with your receipt. Don’t pay again.");
  } finally {
    el("get").disabled = false;
  }
};
el("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(el("key").value);
    message("Copied. Save it before closing this page.");
  } catch {
    el("key").select();
    message("Copy the selected key and save it securely.");
  }
};
window.addEventListener("pagehide", () => { el("key").value = ""; el("email").value = ""; });
