"use strict";

{
  const panel = document.getElementById("checkout-challenge");
  const select = (selector) => panel.querySelector(selector);
  const carts = [...panel.querySelectorAll("[data-cart]")];
  const receipts = [...panel.querySelectorAll("[data-checkout]")];
  const assertion = select("#checkout-assertion");
  const win = select("#checkout-win");
  const status = select("#checkout-status");
  const currency = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });
  const dollars = (cents) => currency.format(cents / 100);
  const shipping = [
    (cents) => cents >= 5000 ? 0 : 600,
    (cents) => cents > 5000 ? 0 : 600,
  ];
  const existing = (checkout) => checkout(4999) === 600 && checkout(5001) === 0;
  let subtotal;
  let expected;

  function clearResult() {
    win.hidden = true;
    select("#checkout-copy-status").textContent = "";
    for (const receipt of receipts) {
      delete receipt.dataset.result;
      receipt.querySelector("[data-test]").hidden = true;
    }
  }

  function showCart(button) {
    subtotal = Number(button.dataset.cart);
    const differs = shipping[0](subtotal) !== shipping[1](subtotal);
    for (const cart of carts) cart.setAttribute("aria-pressed", String(cart === button));
    receipts.forEach((receipt, index) => {
      const fee = shipping[index](subtotal);
      receipt.querySelector("[data-shipping]").textContent = dollars(fee);
      receipt.querySelector("[data-total]").textContent = dollars(subtotal + fee);
      receipt.querySelector("[data-existing]").textContent =
        existing(shipping[index]) ? "Existing tests pass" : "Existing tests fail";
      const choose = receipt.querySelector("[data-choose]");
      choose.disabled = !differs;
      choose.setAttribute("aria-pressed", "false");
    });
    assertion.hidden = true;
    clearResult();
    status.textContent = differs
      ? "The receipts differ. Which one follows the free-shipping rule?"
      : "The receipts agree. Try another cart total.";
  }

  function chooseReceipt(index) {
    expected = shipping[index](subtotal);
    receipts.forEach((receipt, candidate) => {
      receipt.querySelector("[data-choose]").setAttribute("aria-pressed", String(candidate === index));
    });
    select("#checkout-test-code").textContent = `assert shipping_cents(${subtotal}) == ${expected}`;
    clearResult();
    assertion.hidden = false;
    status.textContent = "Your assertion is ready. Run it against both checkouts.";
  }

  function runTest() {
    receipts.forEach((receipt, index) => {
      const passed = shipping[index](subtotal) === expected;
      const test = receipt.querySelector("[data-test]");
      receipt.dataset.result = passed ? "passed" : "failed";
      test.textContent = passed ? "Your test passes" : "Your test fails";
      test.hidden = false;
    });
    win.hidden = expected !== 0;
    status.textContent = win.hidden
      ? "Your test accepts the $6 charge. Try honoring the receipt with free shipping."
      : "Checkout A passed. Checkout B failed. You caught the $50 order.";
  }

  async function copy(value, success) {
    const feedback = select("#checkout-copy-status");
    try {
      await navigator.clipboard.writeText(value);
      if (!win.hidden) feedback.textContent = success;
    } catch {
      if (!win.hidden) feedback.textContent = value;
    }
  }

  for (const cart of carts) cart.addEventListener("click", () => showCart(cart));
  receipts.forEach((receipt, index) => {
    receipt.querySelector("[data-choose]").addEventListener("click", () => chooseReceipt(index));
  });
  select("#checkout-run").addEventListener("click", runTest);
  select("#checkout-copy-command").addEventListener("click", () => {
    copy(select("#checkout-command").textContent, "First Proof command copied.");
  });
  select("#checkout-share").addEventListener("click", () => {
    const link = new URL(location.pathname, location.origin);
    link.hash = panel.id;
    copy(link.href, "Unsolved challenge link copied.");
  });
  showCart(carts[0]);
  panel.hidden = false;
}
