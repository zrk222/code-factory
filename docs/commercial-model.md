# Code Factory commercial model: decision record

Basic remains free for everyone. Core use is unmetered through February 1, 2027
(`PRELAUNCH_FREE`). Allowances begin February 2 at 00:00 UTC. Both
Full Suite Stripe links are active and the licence service is deployed.
A live purchase and redemption remain unverified. RED-TEAM Pro is
available now as a separate paid service.

## Solo deployment

Leave both Solo links inactive in production until the sandbox flow passes
and the free period ends. Use distinct Stripe link and recurring price IDs
in each environment. Pair `SOLO_LINK_ID` with `SOLO_PRICE_ID` for monthly
and `SOLO_ANNUAL_LINK_ID` with `SOLO_ANNUAL_PRICE_ID` for yearly billing.
A missing half or a duplicate ID fails configuration. A paid invoice must
match the configured subscription, currency, amount and checkout.
Only a client that understands the signed `code-factory-solo` product can
use its allowances. Older clients must upgrade before purchasing Solo.

## Full Suite checkout

[Subscribe monthly · US$12.95](https://buy.stripe.com/6oUaERfadgAldjG54p5Ne01) · [Subscribe annually · US$139.95](https://buy.stripe.com/5kQ5kxgeh3Nzbby0O95Ne02)

Subscriptions bill immediately and renew automatically. You can wait until February 2 to subscribe. Live licence redemption has not yet been verified. If delivery fails, [contact support](mailto:rick@sudhi.app) with your receipt before paying again.

## Published Python package licenses

The five current wheels declare `MIT OR Apache-2.0` in the SPDX
`License-Expression` field and include `LICENSE-MIT`, `LICENSE-APACHE` and
`NOTICE`. PyPI's JSON can return `null` in the legacy `license` field
when the SPDX field supplies the declaration. [Metadata standard](https://peps.python.org/pep-0639/#deprecate-license-field)

| Distribution | Version | SPDX expression | Python |
| --- | --- | --- | --- |
| [Code Factory](https://pypi.org/project/factoryline-code-factory/0.50.1/) | 0.50.1 | MIT OR Apache-2.0 | 3.10+ |
| [SpecLine](https://pypi.org/project/code-factory-1-spec/0.5.4/) | 0.5.4 | MIT OR Apache-2.0 | 3.11+ |
| [ForgeLine](https://pypi.org/project/code-factory-2-forge/0.10.8/) | 0.10.8 | MIT OR Apache-2.0 | 3.11+ |
| [HSF](https://pypi.org/project/code-factory-3-compile/0.5.5/) | 0.5.5 | MIT OR Apache-2.0 | 3.11+ |
| [Prestige](https://pypi.org/project/code-factory-4-design/0.8.0/) | 0.8.0 | MIT OR Apache-2.0 | 3.11+ |

(The table is the November 21, 2026 snapshot.) The full
`factoryline-code-factory[factory]` installation requires Python 3.11
or newer. The core-only installation supports Python 3.10 or newer.
The [November 21 commercial policy](../commercial-policy.v1.json) is now
superseded by the launch policy. Its revision binds the exact terms.

## Approved model

The owner moved the start of core metering to February 2, 2027.

- **Basic (free):** 5 complete proof workflows **plus 2 full security
  scans** per person per calendar month (UTC).
- **Solo (optional)** gives one named user 25 workflows and 25 scans per
  UTC calendar month for US$6.95/month or US$49.95/year. Annual seats
  reset monthly too. Checkout stays private until sandbox verification.
  Billing starts no earlier than February 2, 2027 UTC. Basic never converts
  automatically. RED-TEAM Pro is a separate premium add-on.
- **Full suite (paid):** 100 proof workflows **and 100 full security
  scans** per named seat each month from **February 2, 2027**.
  The **US$12.95 monthly** promotion runs through April 30, 2027. The rate
  may change afterward. **US$139.95 annually** locks in 12 months at payment,
  US$15.45 less than twelve payments at the promotional rate. Applicable
  taxes are extra. Annual billing keeps the monthly allowance and reset.
  [Manage your subscription](https://billing.stripe.com/p/login/4gM00d8LP0Bn2F20O95Ne00).
- **Counting units, precisely.** A `workflow` is one Proof Agent run
  (`execute_proof_agent`) that reaches a terminal result. A `scan` is one
  `factory scan` invocation that executes analysis (deep or `--static-only`,
  workspace only, any output format). A scan that completes — even
  with blocking findings or an incomplete verdict — counts once. A scan
  that fails with a tool error, and a rejected start, never counts.
  Interface-only invocations (`--output-contract`, `--pre-commit-config`)
  run no analysis and are never counted. `first-proof` is unmetered: it is
  the free check that shows whether a test catches a deliberate break.
  `factory scan --staged` and `factory ops janitor guard` stay unmetered.
- Each workflow includes its checks and **2 repair reruns for the same change
  within 7 days**. Scans have no reruns: each scan run counts.
- One seat covers that person's **agents and devices**. The seat subject is the
  human owner; an AI agent's declared identity is never proof of subscription.
  The subject resolves from `FACTORY_COMMERCIAL_SUBJECT`, then the local git
  user email (best effort, so it usually matches the checkout email), then
  the operating-system login name.
- **Reading and exporting results stays free.** Rejected starts and internal
  tool errors never consume allowance. **No overage charges**: over allowance
  is a hard stop with an upgrade path, never a bill.
- Personal users keep the recurring free allowance and can upgrade
  for heavier use; the paid seat is available to individuals and businesses.
- **Payment is Stripe.** The two billing intervals share one Stripe product.
  The Polar founding seats
  ($99 one-time, live since November 28, 2026) are a separate offer and are
  unaffected by this launch.

The allowance counts are approved starting policy, not usage-tested economics.
A future monthly increase requires a separate pricing decision. No increase is scheduled.

## What was built

The bundled policy and commercial-policy.v1.json carry the same revision.
It is the SHA-256 of canonical UTF-8 JSON with only the top-level revision
removed. The identifier includes the sha256 prefix and a colon. After reviewing
a change, use factoryline.enterprise_enforcement.commercial_policy_revision
to compute the replacement. A stale digest fails validation. Older labels
still load and the plan reports the computed digest. Existing receipts keep
their original labels. A digest identifies the terms without granting approval.

- `commercial-policy.v1.json` — the versioned launch policy document.
- `factoryline/enterprise_enforcement.py` — policy parsing and pure admission
  decisions: `PRELAUNCH_FREE`, `ALLOW`, `ALLOW_INCLUDED_RERUN`,
  `UPGRADE_REQUIRED`, `ENTITLEMENT_INVALID`.
- `factoryline/enterprise_ops.py` — atomic local reservation ledger in a
  user-level data directory (`~/.factoryline/commercial`, not any project's
  resettable `.factory` folder), with POSIX `flock` or a Windows byte-range
  lock plus per-home thread serialization around reserve/finalize/release.
  Unsupported or failed locking aborts the operation. It also provides
  idempotency keys, crash-expiry of stale reservations, period rollover,
  clock-rollback protection, read-only export and an explicit, visible reset.
- `factoryline/enterprise_receipts.py` — offline verification of
  issuer-signed DSSE Ed25519 entitlements against a separately configured
  commercial trust root. No embedded issuer private key, no credential
  collection, no network call. `covered_versions.max` is required: open-ended
  future-version grants are deliberately not issuable.
- `factoryline/enterprise_enforcement.py` — one admission boundary (`off` / `shadow`
  / `enforce`) combining policy, ledger and entitlements.
- `factoryline/cli_enterprise.py` — `factory commercial plan | usage | export |
  reset | import-entitlement | entitlements | doctor`, plus the launch
  additions `activate` (redeem a license key and save renewal binding),
  `refresh` (re-fetch renewed period entitlements on demand or via
  best-effort auto-refresh), and `serve` (run the entitlement service). `plan`
  reports scans, the payment provider (`stripe`), the checkout URL (null unless
  explicitly configured), and the effective mode. `usage`
  shows per-unit usage (workflows and scans). `doctor` inspects resolved seat
  subject alignment (`FACTORY_COMMERCIAL_SUBJECT` vs git email vs checkout),
  trust-root pinning, and renewal readiness.
- `factoryline/runtime_audit.py` — the Proof Agent execution route passes
  through the gate after safety preflight and before dispatch, settling once
  at the terminal result.
- `factoryline/cli_first_lap.py` — `factory scan` passes through the scan
  gate after the interface-only branches and before any analysis runs.
  Over allowance, the scan is refused before dispatch with a clear upgrade
  message and exit code 3.
- `factoryline/cli_bootstrap.py` — the launch-default mode: an explicit
  `FACTORY_COMMERCIAL_MODE` always wins; otherwise the CLI defaults to
  `enforce` once the policy is active and the launch date has passed, and
  to `off` before that. Also resolves the human seat subject.
- `factoryline/enterprise_enforcement.py` — scan metering: the scan policy
  (bundled policy with the scan allowances in place), the separate scan
  ledger (`~/.factoryline/commercial/scans`), one reservation per workspace invocation, and
  scan-worded refusal messages.
- `factoryline/cli_enterprise.py` — the hosted Stripe webhook ->
  entitlement service (stdlib HTTP server; no `stripe` package needed).
  Verifies the Stripe webhook signature, binds the named buyer on paid
  subscription checkout and issues a license key and a one-period signed
  entitlement for the matching active subscription and allowed price,
  revokes the stored entitlement on `customer.subscription.deleted`, and
  serves `POST /activate` for license-key redemption. No Stripe API calls
  server-side and no Stripe secret key on the service. **The local CLI server is self-hosted** — deployment is an owner step (see below).

## Honest boundaries

- **Soft local enforcement only.** The ledger is a transparent local file. A
  determined user can reset it (`factory commercial reset --yes` is explicit
  and visible, and clears both the workflow and scan ledgers), and it cannot
  see other devices. The paid seat itself is not forgeable — it is a signed
  entitlement whose issuer key never leaves the entitlement service — but
  usage counts stay local until a hosted metering service exists. Reliable
  cross-device limits require that hosted service with its own privacy,
  retention, outage and billing design; the webhook/issuance half is built
  (`cli_enterprise.py`), the hosted metering half is not.
- **Coverage is two routes.** The gate is wired into the Proof Agent
  execution route (`cli_agent.run` -> `execute_proof_agent`) and the
  `factory scan` route (`cli_first_lap._run_scan`). Other execution routes
  (direct runtime-audit commands, assembly/repair paths, IDE subprocesses,
  CI) are **not** wrapped; no global quota is claimed. Read-only MCP gains
  no execution authority. The repo's own CI runs `factory first-proof`
  only, which is unmetered, so metering does not break the repo's CI.
- **Pre-commit and CI.** Use `factory scan --staged` or the Janitor guard for
  unmetered checks. A full workspace scan uses quota regardless of output
  format. An entitlement or quota refusal exits 3 before analysis starts.
- **Proof integrity is untouched.** Quota status never changes a finding,
  never skips a check or negative control, never interrupts an admitted run,
  and never hides existing receipts. Payment status never replaces signed-plan
  verification or human approval. `agent_license.py` remains about agent
  autonomy evidence, unrelated to paid access. `meter.py` remains a
  measurement log, not a billing meter.
- **Repair-rerun semantics, defined explicitly:** a rerun is the same change
  when scope and plan digests match the original finalized workflow. A new
  candidate digest alone never disqualifies a repair; expanded scope or a
  different plan is a new workflow. The Proof Agent route currently always
  admits as a new workflow; included reruns are supported by the gate API for
  callers that supply the original workflow reference.
- **The RED-TEAM MCP Pro paywall is separate.** PR #611 tiers a different
  product (RED-TEAM MCP, 2 free full passes, Pro paywall) with its own
  billing arrangement. Neither Full Suite payment link grants Pro access.

## Isolated PostgreSQL service

For a Vercel deployment, stage only `deploy/entitlements/{requirements.txt,vercel.json}`
at the project root, the contents of `deploy/entitlements/public/` in `public/`, and the three package
files `factoryline/{__init__,enterprise_receipts,entitlement_http_server}.py`.
The WSGI entry `api/index.py` contains `from factoryline.entitlement_http_server import app as app`.
Set production-only `DATABASE_URL`, `FULL_SUITE_LINK_ID`, `FULL_SUITE_PRICE_ID`,
`STRIPE_WEBHOOK_SECRET` and `ISSUER_PEM_B64` (base64 of a private Ed25519 PKCS8 PEM).
For annual billing also set `FULL_SUITE_ANNUAL_LINK_ID` and
`FULL_SUITE_ANNUAL_PRICE_ID` together. Each link must match its own price.
Use the same delivery redirect for both. The annual price must recur each
year at USD 13,995 cents. Automatic tax is off on both links.
Keep signing material out of version control. Pin the public issuer key separately.
The adapter targets one named seat, issuer `https://code-factory-entitlements.vercel.app`
and versions 0.52.7 through 0.53.0. Review these before deploying under a different host.

Initialize the dedicated Neon database with `DATABASE_URL` set only for this process.
Run the following command from the repository root with the deployment and test
dependencies installed. It creates the persistent table if absent and tests with
temporary rows and a disposable signer. Never run with assertions disabled.

```sh
python -c "import runpy; runpy.run_path('tests/test_commercial_packaging.py')['verify_postgres_billing']()"
```

`GET /health` reports process availability only. Incomplete configuration returns
503 on all POST routes. Verify signed event delivery and licence redemption before
distributing the checkout link. Protect database access. It holds buyer addresses, signed entitlements and
licence key hashes. A new claim for the same customer replaces the previous key. Cancellation stops future redemption. An offline
envelope already delivered remains valid until its signed expiry.

### Rehearsing one subscription in a Stripe sandbox

Use a dedicated Stripe sandbox and disposable loopback PostgreSQL server.
The rehearsal creates a temporary table and a fresh signing key. It accepts
only signed sandbox events on the loopback webhook. The hosted endpoint
continues to reject test events. Keep secrets out of shell history and logs.

1. Authenticate the Stripe CLI to the sandbox. Check its identity. Start
   `stripe listen --events checkout.session.completed,invoice.paid,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted --forward-to http://127.0.0.1:18765/stripe-webhook`.
2. In a separate process, supply the signing secret from that listener as
   `CF_TEST_WEBHOOK_SECRET`. Supply `CF_TEST_PGPORT`, `CF_TEST_PGUSER`,
   `CF_TEST_PGPASSWORD` and the sandbox identifiers `CF_TEST_MONTHLY_LINK`,
   `CF_TEST_MONTHLY_PRICE`, `CF_TEST_ANNUAL_LINK`, `CF_TEST_ANNUAL_PRICE`.
3. Run `python -c "import runpy; runpy.run_path('tests/test_commercial_packaging.py')['verify_stripe_sandbox']()"`.
   Complete one test checkout. The receiver checks single-use delivery and
   verifies a signed seat locally. Cancel that test subscription at the prompt
   and confirm reactivation fails. Repeat for the other period.
4. Stop the listener, remove test credentials and dispose of the database.
   Keep pending any step without a matching observation. This check does
   not cover hosted redirects, real charges, renewal or live redemption.

### Collecting a hosted license

Set the subscription Payment Link's after-payment redirect to
`https://code-factory-entitlements.vercel.app/delivery.html#session={CHECKOUT_SESSION_ID}`.
Keep the placeholder literal. The fragment stays out of HTTP access logs. Never
share the return link. Leave the one-time tip on its own Stripe confirmation page.

The buyer enters the checkout email within 30 minutes. The delivery page removes
the session identifier from the address bar and submits it over HTTPS. The
service stores a digest of the session and email for lookup. Possession of this
checkout reference and the email enables collection and does not verify mailbox
ownership. Signed checkout, paid invoice, current entitlement and exact seat
binding are required. A successful claim consumes the digest in the customer
transaction. Save the key immediately. A lost response, closed tab or expired
link requires operator assistance. Never ask the buyer to pay twice or send
a key in an issue. Verify the buyer independently before recovery.

The terminal instructions use `factory commercial refresh` with a hidden key
prompt. The delivery page supplies an explicit issuer pin for older clients
such as 0.52.8. Updated clients bind the public issuer digest in the wheel.
Environment variables cannot replace the digest or disable verification.
Import, cached seats and directly presented seats all require that digest.

Before rotating keys, independently verify the SHA-256 of the canonical public
trust root, then update the delivery page and wheel together. The release
smoke test checks their agreement. It cannot verify live fulfilment.
A different root requires a matching client update before activation.

## Deployment and launch checks

1. Verify the dedicated Code Factory Stripe account.
2. Confirm the existing Full Suite product has both recurring USD prices.
3. Check each fixed-quantity payment link against its price and redirect.
   The checkout email names the seat. Tips and free-form metadata cannot authorize it.
4. **Deploy the entitlement service** with `factory commercial serve`
   on a host with a public HTTPS URL. Generate the issuer key material
   (Ed25519) and set: `FACTORY_ENTITLEMENT_SIGNING_KEY_PATH`,
   `FACTORY_ENTITLEMENT_KEYID`, `FACTORY_ENTITLEMENT_IDENTITY`,
   `FACTORY_ENTITLEMENT_ISSUER`, `FACTORY_ENTITLEMENT_COVERED_MIN`,
   `FACTORY_ENTITLEMENT_COVERED_MAX` (must cover the launch release
   version), `FACTORY_ENTITLEMENT_STRIPE_PRICE_IDS` (comma-separated IDs of
   the exact Code Factory recurring prices), `FACTORY_ENTITLEMENT_STRIPE_PAYMENT_LINK`
   (the exact subscription link ID), `STRIPE_WEBHOOK_SECRET`, and the
   state path. The service rejects subscriptions whose items do not match this
   allowlist. Buyers should activate against the deployed HTTPS service URL,
   not the local-only default: pass `--service-url <production HTTPS URL>` or
   set `FACTORY_ENTITLEMENT_SERVICE_URL`.
   Keep the signing private key off every client machine.
5. **Add the Stripe webhook endpoint** `POST <service>/stripe-webhook`,
   subscribed to `checkout.session.completed`, `checkout.session.async_payment_succeeded`,
   `customer.subscription.created`, `customer.subscription.updated`,
   and `customer.subscription.deleted`. The hosted PostgreSQL adapter also
   requires `invoice.paid` for the subscription’s latest invoice. Copy the
   endpoint's signing secret into `STRIPE_WEBHOOK_SECRET`.
6. Verify the charge, issuance, renewal and cancellation in test mode for
   **each** interval. With separate owner approval, confirm live delivery
   through activation and admission beyond Basic allowances.
7. The owner authorized public Full Suite links ahead of live redemption verification. Do not represent them as verified delivery. Set `FACTORY_CHECKOUT_URL`
   to the verified checkout or plan selector for `factory commercial plan`.
8. **Deliver license keys & align subjects** for buyers (the service stores keys in
   its encrypted state file for the CLI server. The hosted adapter uses the checkout return page).
   Existing local JSON state migrates on first load. Restrict the state directory to
   the service account, including on Windows. Back up the adjacent `.key` file
   separately and restore it with the state. Losing the key prevents recovery.
   `activate` saves a local `activation.json` binding so expired entitlements
   auto-refresh best-effort (`FACTORY_COMMERCIAL_OFFLINE=1` or
   `FACTORY_COMMERCIAL_AUTO_REFRESH=0` disables network refresh) and buyers can
   run `factory commercial refresh` manually. Display-name formats like
   `"Alice <alice@co.com>"` normalize to `alice@co.com` automatically; run
   `factory commercial doctor` to verify seat-subject alignment across Stripe
   checkout, `git config user.email`, and `FACTORY_COMMERCIAL_SUBJECT`.
9. **Decide the launch release version** (0.53.0 expected) and confirm the
   entitlement `covered_versions` range includes it; a buyer whose
   entitlement does not cover their installed version gets
   `ENTITLEMENT_INVALID`.
10. **Keep Polar founding seats live** ($99 one-time, manual activation,
    50-seat cap enforced manually) — they are a separate offer; do not
    point them at the Stripe flow.

## License route

Existing `LICENSE-MIT`, `LICENSE-APACHE`, `LICENSE`, `NOTICE` and packaging
metadata are **unchanged**. Prior releases remain usable under their granted
terms; no retroactive restriction is made or implied, and no contributor
rights (human or AI-authored) are adjudicated here. GitHub's contributor list
is an investigation input, not evidence of ownership, assignment or consent.

Unresolved before any future commercial license switch, kept explicit rather
than invented:

1. Exact future version/component scope after rights review (recommended: no
   retroactive restrictions, no automatic SpecLine/ForgeLine/CompileLine/
   Prestige changes; no license switch was approved for core 0.50.0 or plugins 1.3.6).
2. Promotion duration and renewal treatment.
3. Counsel review of final terms; refunds, taxes, cancellation, seat
   reassignment and shared CI use before any payment launch. Stripe tax
   handling and the terms of service / refund policy for the $12.95 seat
   are still open.

## Verification

Deterministic tests cover policy decisions, ledger concurrency and idempotent
retry, crash recovery, period rollover, clock rollback, rerun window/scope
rules, entitlement signature/window/version validation, gate modes, and the
Proof Agent wiring (refusal before dispatch, settlement on completion and on
internal error, and the invariant that quota state never alters a proof
result). See `tests/test_commercial_*.py`. The launch tests
(`tests/test_commercial_packaging.py`) additionally cover the scan gate
(2 scans allowed, 3rd refused, tool errors release, separate ledgers),
the launch-default mode derivation, seat-subject resolution, Stripe
webhook signature verification, event-to-entitlement mapping, and the
license-key activation round-trip against a local test server. Tests are
not executable in the sandbox used to author this branch; CI on the pull
request must run them.
