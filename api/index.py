"""Vercel's Python WSGI entrypoint for the isolated Meta connector project."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from datetime import datetime
from hmac import compare_digest
from typing import Any, Callable, Mapping
from uuid import uuid4

from factoryline import canonical_sha
from factoryline.meta_connector_api import (
    RETENTION_SECONDS,
    ConnectorError,
    StorageUnavailable,
    audit_read_target,
    checked_connection,
    get_meta_connector_app,
)
from factoryline.meta_connector_api import app as connector_app


def _adoption_response(
    environ: Mapping[str, Any], path: str, start_response: Callable
) -> Callable:
    if (
        os.environ.get("FACTORY_META_MUSE_ADOPTION") != "1"
        or environ.get("REQUEST_METHOD") != "GET"
        or (target := audit_read_target(path)) is None
    ):
        return start_response

    def record(status: str, *args: Any) -> Any:
        write = start_response(status, *args)
        if status == "200 OK":
            try:
                print(
                    json.dumps(
                        {
                            "event": "factory.meta.audit_read.v1",
                            "operation": target[0],
                        }
                    ),
                    flush=True,
                )
            except OSError:
                # A logging outage must not interrupt an authorized read.
                pass
        return write

    return record


def app(environ: Mapping[str, Any], start_response: Callable) -> list[bytes]:
    """Remove only Vercel's /api mount prefix before core route dispatch."""
    path = str(environ.get("PATH_INFO", "/"))
    if path.startswith(_PREFIX):
        return _commerce(environ, start_response, path)
    if path == "/api/internal/retention":
        return _retention(environ, start_response)
    if path == "/api":
        path = "/"
    elif path.startswith("/api/"):
        path = path[4:]
    mounted = dict(environ)
    mounted["PATH_INFO"] = path
    return connector_app(mounted, _adoption_response(mounted, path, start_response))


# Kept outside the audit API and its published MCP tools. No live keys accepted.
OFFERS = {"report": (2900, None), "month": (1295, "month"), "year": (13995, "year")}
_PREFIX = "/api/commerce/v1/"
_ORDER = re.compile(r"[0-9a-f]{32}")
_SUPPORT = "rick@sudhi.app"
_STRIPE_TIMEOUT_SECONDS = 6


class ProviderUnavailable(Exception):
    """Do not echo Stripe objects, credentials or transport diagnostics."""


def _reject(code="INVALID_ORDER", status="409 Conflict"):
    raise ConnectorError(
        status, code, "Check the order status and terms before retrying."
    )


class _Stripe:
    def __init__(self, key):
        import stripe

        self.error = stripe.StripeError
        self.api = stripe.StripeClient(
            key,
            max_network_retries=0,
            http_client=stripe.RequestsClient(timeout=_STRIPE_TIMEOUT_SECONDS),
        ).v1

    def _call(self, operation, *args, **kwargs):
        try:
            return operation(*args, **kwargs).to_dict()
        except self.error:
            raise ProviderUnavailable from None

    def create(self, params, key):
        return self._call(
            self.api.checkout.sessions.create, params, options={"idempotency_key": key}
        )

    def retrieve(self, session):
        return self._call(
            self.api.checkout.sessions.retrieve,
            session,
            params={"expand": ["line_items"]},
        )

    def subscription(self, sub):
        return self._call(
            self.api.subscriptions.retrieve,
            sub,
            params={"expand": ["latest_invoice.payments"]},
        )

    def payment(self, payment):
        return self._call(
            self.api.payment_intents.retrieve,
            payment,
            params={"expand": ["latest_charge"]},
        )

    def cancel(self, sub, key):
        return self._call(
            self.api.subscriptions.update,
            sub,
            params={"cancel_at_period_end": True},
            options={"idempotency_key": key},
        )

    def refund(self, payment, key):
        return self._call(
            self.api.refunds.create,
            {"payment_intent": payment},
            options={"idempotency_key": key},
        )


def _provider():
    key = os.getenv("CF_MUSE_STRIPE_KEY", "")
    signing = os.getenv("CF_MUSE_WEBHOOK_SECRET", "")
    if (
        not key.startswith(("rk_test_", "sk_test_"))
        or not signing.startswith("whsec_")
        or len(signing) < 32
    ):
        raise ProviderUnavailable
    return _Stripe(key)


def _init_orders(core):
    with core._db() as db:
        if db.postgres:
            checked_connection(db).execute("SELECT pg_advisory_xact_lock(56392703)")
        checked_connection(db).execute("""CREATE TABLE IF NOT EXISTS muse_orders (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, slot TEXT UNIQUE, terms TEXT NOT NULL,
            session TEXT UNIQUE, subscription TEXT UNIQUE, payment TEXT UNIQUE,
            refund_pending INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'quoted',
            lease_until BIGINT NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 0,created BIGINT NOT NULL, opened INTEGER NOT NULL DEFAULT 0, delivered INTEGER NOT NULL DEFAULT 0, cancelled INTEGER NOT NULL DEFAULT 0)""")
        checked_connection(db).execute(
            "CREATE INDEX IF NOT EXISTS muse_order_history ON muse_orders(owner,created)"
        )


def _offer(sku):
    if not isinstance(sku, str) or sku not in OFFERS:
        _reject("UNKNOWN_OFFER", "400 Bad Request")
    price = os.getenv("CF_MUSE_PRICE_" + sku.upper(), "")
    if (
        not re.fullmatch(r"price_[a-zA-Z0-9]+", price)
        or len({os.getenv("CF_MUSE_PRICE_" + k.upper(), "") for k in OFFERS}) != 3
    ):
        raise ProviderUnavailable
    amount, interval = OFFERS[sku]
    return dict(
        sku=sku,
        price=price,
        amount_cents=amount,
        currency="usd",
        interval=interval,
        seller="Code Factory Support",
        support=_SUPPORT,
        environment="sandbox",
        product="Launch Readiness Report" if not interval else "RED-TEAM Pro",
        terms=(
            "One report from this submitted summary. Download before audit expiry. Full refund on request during access."
            if not interval
            else "Renews automatically. Cancel before renewal to end at period close. Contact support for refunds. No scan is started."
        ),
        timing="Simulated payment at checkout. No real charges, taxes or fees.",
    )


def _quote(core, owner, body):
    if (
        not isinstance(body, dict)
        or set(body) != {"sku", "audit_id"}
        or not isinstance(body["audit_id"], str)
    ):
        _reject("INVALID_QUOTE", "400 Bad Request")
    terms = _offer(body["sku"])
    audit = body["audit_id"]
    if terms["interval"] is None:
        data = core._owned(audit, *owner)
        expiry = (
            int(
                datetime.fromisoformat(
                    data["created_at"].replace("Z", "+00:00")
                ).timestamp()
            )
            + RETENTION_SECONDS
        )
        if expiry <= time.time() + 7200:
            _reject("REFRESH_AUDIT")
        terms.update(
            audit_id=audit,
            commit_sha=data["commit_sha"],
            snapshot=canonical_sha(data),
            available_until=expiry,
        )
    elif audit:
        _reject("UNEXPECTED_AUDIT")
    return _reserve(core, owner, terms)


def _reserve(core, owner, terms):
    slot = canonical_sha([*owner, terms.get("audit_id", "subscription")])
    now = int(time.time())
    with core._db() as db:
        checked_connection(db).execute("BEGIN IMMEDIATE")
        account = core._account_row(db, *owner)
        if not account or account[0] is not None:
            _reject("ACCOUNT_REVOKED", "401 Unauthorized")
        checked_connection(db).execute(
            "INSERT INTO muse_orders (id,owner,slot,terms,created) VALUES (?,?,?,?,?) ON CONFLICT(slot) DO NOTHING",
            (
                uuid4().hex,
                canonical_sha(owner),
                slot,
                json.dumps(dict(terms, expires=now + 900)),
                now,
            ),
        )
        order, raw, session = (
            checked_connection(db)
            .execute(
                "SELECT id,terms,session FROM muse_orders WHERE slot=? AND owner=?",
                (slot, canonical_sha(owner)),
            )
            .fetchone()
        )
        prior = json.loads(raw)
        expires = prior.pop("expires")
        if not session and (expires <= now or prior != terms):
            order, expires = uuid4().hex, now + 900
            checked_connection(db).execute(
                "UPDATE muse_orders SET id=?,terms=? WHERE slot=?",
                (order, json.dumps(dict(terms, expires=expires)), slot),
            )
        elif prior != terms:
            _reject("CHECK_EXISTING_ORDER")
    result = dict(terms, order=order, expires=expires)
    return dict(result, quote_sha256=canonical_sha(result))


def _read_order(core, order, owner=None):
    with core._db() as db:
        row = (
            checked_connection(db)
            .execute(
                "SELECT owner,terms,session,refund_pending,revision,state FROM muse_orders WHERE id=?",
                (order,),
            )
            .fetchone()
        )
    if not row or (owner is not None and row[0] != canonical_sha(owner)):
        _reject("NOT_FOUND", "404 Not Found")
    return dict(json.loads(row[1]), order=order), row[2:]


def _one(items):
    if items["has_more"] is not False or len(items["data"]) != 1:
        _reject("AMBIGUOUS_ITEMS")
    return items["data"][0]


def _validate_item(items, terms):
    item = _one(items)
    price = item["price"]
    recurring = price.get("recurring") or {}
    if (
        item["quantity"] != 1
        or price["id"] != terms["price"]
        or price["currency"] != "usd"
        or price["unit_amount"] != terms["amount_cents"]
        or recurring.get("interval") != terms["interval"]
        or recurring.get("interval_count", 1) != 1
    ):
        _reject("PRICE_MISMATCH")
    return item


def _validate_session(data, terms):
    expected = "subscription" if terms["interval"] else "payment"
    if (
        data["livemode"] is not False
        or data["mode"] != expected
        or data["client_reference_id"] != terms["order"]
        or data["metadata"]["cf_order"] != terms["order"]
        or data["currency"] != "usd"
        or data["amount_subtotal"] != terms["amount_cents"]
        or data["amount_total"] != terms["amount_cents"]
    ):
        _reject("CHECKOUT_MISMATCH")
    _validate_item(data["line_items"], terms)


def _confirm(body, digest):
    if body != {"approve": digest}:
        _reject("APPROVAL_REQUIRED")


def _checkout(core, provider, terms, session, body):
    _confirm(body, canonical_sha(terms))
    if (
        (not session and terms["expires"] <= time.time())
        or (
            session
            and session.startswith("opening_")
            and time.time() >= terms["expires"] + 500
        )
        or _offer(terms["sku"])["price"] != terms["price"]
    ):
        _reject("REFRESH_QUOTE")
    order = terms["order"]
    if not session or session == "opening_" + order:
        session = _start_checkout(core, provider, terms)
    data = provider.retrieve(session)
    _validate_session(data, terms)
    if data["id"] != session or data["status"] != "open":
        _reject("CHECK_ORDER_STATUS")
    return {"order": order, "client_secret": data["client_secret"], "state": "pending"}


def _start_checkout(core, provider, terms):
    order = terms["order"]
    mode = "subscription" if terms["interval"] else "payment"
    metadata = {"cf_order": order}
    params = dict(
        mode=mode,
        ui_mode="embedded_page",
        redirect_on_completion="never",
        line_items=[{"price": terms["price"], "quantity": 1}],
        client_reference_id=order,
        metadata=metadata,
        integration_identifier="cf_muse_vjwpurkp",
        adaptive_pricing={"enabled": False},
        expires_at=terms["expires"] + 2400,
    )
    params["subscription_data" if mode == "subscription" else "payment_intent_data"] = {
        "metadata": metadata
    }
    # Reserve before outbound I/O. A timeout cannot free this slot or change price.
    now = int(time.time())
    with core._db() as db:
        acquired = (
            checked_connection(db)
            .execute(
                """UPDATE muse_orders SET session=?,lease_until=?
            WHERE id=? AND (session IS NULL OR session=?) AND lease_until<=?""",
                ("opening_" + order, now + 20, order, "opening_" + order, now),
            )
            .rowcount
        )
    if acquired != 1:
        return _await_checkout(core, order)
    try:
        return _finish_checkout(core, provider, params, order)
    except ProviderUnavailable:
        with core._db() as db:
            checked_connection(db).execute(
                "UPDATE muse_orders SET lease_until=0 WHERE id=? AND session=? AND lease_until=?",
                (order, "opening_" + order, now + 20),
            )
        raise


def _await_checkout(core, order):
    # Never hold a transaction open during Stripe I/O or while waiting on another buyer request.
    # Allow the bounded provider request to finish, plus time to persist its result.
    deadline = time.monotonic() + _STRIPE_TIMEOUT_SECONDS + 1
    delay = 0.025
    while True:
        with core._db() as db:
            row = (
                checked_connection(db)
                .execute(
                    "SELECT session,lease_until FROM muse_orders WHERE id=?", (order,)
                )
                .fetchone()
            )
        if row is None:
            _reject("NOT_FOUND", "404 Not Found")
        session, lease_until = row
        if session and session.startswith("cs_test_"):
            return session
        remaining = deadline - time.monotonic()
        if lease_until <= time.time() or remaining <= 0:
            raise ProviderUnavailable
        time.sleep(min(delay, remaining))
        delay = min(delay * 2, 0.4)


def _finish_checkout(core, provider, params, order):
    session = provider.create(params, "muse_" + order)["id"]
    if not session.startswith("cs_test_"):
        _reject("WRONG_MODE")
    with core._db() as db:
        checked_connection(db).execute(
            "UPDATE muse_orders SET session=?,state='pending',opened=1 WHERE id=? AND session=?",
            (session, order, "opening_" + order),
        )
    return session


def _subscription(provider, terms, data):
    sub = provider.subscription(data["subscription"])
    if (
        sub["id"] != data["subscription"]
        or sub["customer"] != data["customer"]
        or sub["metadata"]["cf_order"] != terms["order"]
    ):
        _reject("SUBSCRIPTION_MISMATCH")
    item = _validate_item(sub["items"], terms)
    invoice = sub["latest_invoice"]
    if sub["status"] != "active" or item["current_period_end"] <= time.time():
        return None, {
            "state": "inactive",
            "ended": sub["status"] in {"canceled", "incomplete_expired"},
        }
    if (
        invoice["status"] != "paid"
        or invoice["currency"] != "usd"
        or invoice["amount_paid"] != terms["amount_cents"]
    ):
        return None, {"state": "inactive"}
    entry = _one(invoice["payments"])
    if entry["status"] != "paid" or entry["payment"]["type"] != "payment_intent":
        return None, {"state": "inactive"}
    return entry["payment"]["payment_intent"], dict(
        state="subscription_active",
        cancel_at_period_end=sub["cancel_at_period_end"],
        valid_until=item["current_period_end"],
    )


def _settled(provider, terms, data, pending):
    if data["status"] == "expired":
        return None, {"state": "expired"}
    if data["status"] != "complete" or data["payment_status"] != "paid":
        return None, {"state": "pending"}
    if terms["interval"]:
        payment, result = _subscription(provider, terms, data)
        if not payment:
            return None, result
    else:
        payment, result = data["payment_intent"], {"state": "report_ready"}
    intent = provider.payment(payment)
    charge = intent["latest_charge"]
    if (
        intent["id"] != payment
        or intent["status"] != "succeeded"
        or intent["currency"] != "usd"
        or intent["amount_received"] != terms["amount_cents"]
        or charge["paid"] is not True
        or charge["captured"] is not True
    ):
        return payment, {"state": "unverified"}
    if charge["amount_refunded"] or charge["disputed"]:
        return payment, {"state": "reversed"}
    if pending:
        return payment, {"state": "refund_pending"}
    return payment, result


def _report(core, owner, terms):
    audit = core._owned(terms["audit_id"], *owner)
    if (
        canonical_sha(audit) != terms["snapshot"]
        or terms["available_until"] <= time.time()
    ):
        _reject("STALE_EVIDENCE")
    severity = ["critical", "high", "medium", "low", "info"]
    ranked = sorted(
        audit["findings"],
        key=lambda r: (severity.index(r["severity"]), r["path"], r["line"]),
    )
    gaps = {k: v for k, v in audit["outcomes"].items() if v != "PASS"}
    return dict(
        schema="factory.muse.launch-report.v1",
        commit_sha=audit["commit_sha"],
        snapshot_sha256=terms["snapshot"],
        policy_sha256=audit["policy_sha256"],
        decision="review"
        if gaps or ranked or audit["coverage"]
        else "no_recorded_blockers",
        priorities=ranked,
        gaps=gaps,
        coverage=audit["coverage"],
        outcomes=audit["outcomes"],
        next_action=ranked[0]["resolution"]
        if ranked
        else "Review missing evidence and rerun checks before release.",
        limits="Submitted summary only. No independent scan or release approval.",
    )


def _persist(core, terms, row, data, payment, result):
    state = result["state"]
    release = state == "expired" or result.get("ended") is True
    with core._db() as db:
        changed = checked_connection(db).execute(
            """UPDATE muse_orders SET state=?,payment=?,subscription=?,
            slot=CASE WHEN ?=1 THEN NULL ELSE slot END,revision=revision+1,
            cancelled=CASE WHEN ?=1 THEN 1 ELSE cancelled END
            WHERE id=? AND revision=? AND session=?""",
            (
                state,
                payment,
                data.get("subscription"),
                int(release),
                int(bool(result.get("cancel_at_period_end") or result.get("ended"))),
                terms["order"],
                row[2],
                row[0],
            ),
        )
        if changed.rowcount != 1:
            raise ProviderUnavailable


def _status(core, provider, terms, row):
    session, pending, _, prior = row
    if not session or session.startswith("opening_"):
        return {"state": "processing" if session else "quoted"}, None, None
    data = provider.retrieve(session)
    if data["id"] != session:
        _reject("ORDER_MISMATCH")
    _validate_session(data, terms)
    payment, result = _settled(provider, terms, data, pending)
    if prior in {"reversed", "expired"} and not result.get("ended"):
        result = {"state": prior}
    _persist(core, terms, row, data, payment, result)
    return result, payment, data.get("subscription")


def _receipt(terms, result):
    receipt = dict(terms, **result)
    return dict(receipt, receipt_sha256=canonical_sha(receipt))


def _delivered(core, order, owner):
    with core._db() as db:
        checked_connection(db).execute("BEGIN IMMEDIATE")
        account = core._account_row(db, *owner)
        if not account or account[0] is not None:
            _reject("ACCOUNT_REVOKED", "401 Unauthorized")
        row = checked_connection(db).execute(
            "UPDATE muse_orders SET delivered=1 WHERE id=? AND owner=? AND state IN ('report_ready','subscription_active') AND refund_pending=0",
            (order, canonical_sha(owner)),
        )
        if row.rowcount != 1:
            raise ProviderUnavailable


def _manage(core, provider, owner, order, op, body):
    terms, row = _read_order(core, order, owner)
    if op == "checkout":
        if terms["sku"] == "report":
            _report(core, owner, terms)
        return _checkout(core, provider, terms, row[0], body)
    result, payment, sub = _status(core, provider, terms, row)
    receipt = _receipt(terms, result)
    if not op:
        if result["state"] == "report_ready":
            try:
                receipt["report"] = _report(core, owner, terms)
            except ConnectorError:
                receipt["delivery"] = "evidence_unavailable"
            else:
                receipt["report_sha256"] = canonical_sha(receipt["report"])
                receipt["delivery"] = "available"
        if "report" in receipt or result["state"] == "subscription_active":
            _delivered(core, order, owner)
        return receipt
    _confirm(body, receipt["receipt_sha256"])
    if (
        op == "cancel"
        and result["state"] == "subscription_active"
        and not result["cancel_at_period_end"]
    ):
        provider.cancel(sub, "cancel_" + order)
        return _receipt(
            terms, _status(core, provider, terms, _read_order(core, order, owner)[1])[0]
        )
    if (
        op == "refund"
        and result["state"] == "report_ready"
        and terms["available_until"] > time.time()
    ):
        return _refund(core, provider, order, payment)
    _reject("INVALID_ACTION")


def _refund(core, provider, order, payment):
    with core._db() as db:
        accepted = checked_connection(db).execute(
            "UPDATE muse_orders SET refund_pending=1, revision=revision+1 WHERE id=? AND state='report_ready' AND refund_pending=0",
            (order,),
        )
        if accepted.rowcount != 1:
            _reject("CHECK_ORDER_STATUS")
    provider.refund(payment, "refund_" + order)
    return dict(order=order, state="refund_pending", support=_SUPPORT)


def _webhook_body(env):
    from factoryline.entitlement_http_server import verify_stripe_signature

    length = int(env.get("CONTENT_LENGTH", 0))
    if not 0 < length <= 524288:
        _reject("BAD_EVENT", "400 Bad Request")
    raw = env["wsgi.input"].read(length)
    if len(raw) != length or not verify_stripe_signature(
        payload=raw,
        signature_header=env.get("HTTP_STRIPE_SIGNATURE", ""),
        secret=os.getenv("CF_MUSE_WEBHOOK_SECRET", ""),
    ):
        _reject("INVALID_SIGNATURE", "400 Bad Request")
    event = json.loads(raw)
    if event["livemode"] is not False or event.get("account"):
        _reject("INVALID_EVENT", "400 Bad Request")
    return event["type"], event["data"]["object"]


def _webhook(core, env):
    kind, obj = _webhook_body(env)
    _init_orders(core)
    if kind.startswith("checkout.session."):
        column, ref = "session", obj["id"]
    elif kind.startswith("customer.subscription."):
        column, ref = "subscription", obj["id"]
    elif kind.startswith("invoice."):
        column, ref = (
            "subscription",
            ((obj.get("parent") or {}).get("subscription_details") or {}).get(
                "subscription"
            ),
        )
    elif kind.startswith("charge."):
        column, ref = "payment", obj.get("payment_intent")
    else:
        return {"received": True}
    with core._db() as db:
        hit = (
            checked_connection(db)
            .execute(
                {
                    "session": "SELECT id FROM muse_orders WHERE session=?",
                    "payment": "SELECT id FROM muse_orders WHERE payment=?",
                    "subscription": "SELECT id FROM muse_orders WHERE subscription=?",
                }[column],
                (ref,),
            )
            .fetchone()
        )
    if hit:
        _status(core, _provider(), *_read_order(core, hit[0]))
    elif kind.startswith("checkout.session.") and (obj.get("metadata") or {}).get(
        "cf_order"
    ):
        raise ProviderUnavailable
    return {"received": True}


def _audit_scope(core, env, owner):
    if core._verified_identity(env, "cf.audit.read")[:2] != owner:
        _reject("IDENTITY_MISMATCH", "403 Forbidden")


def _history(core, owner):
    with core._db() as db:
        rows = (
            checked_connection(db)
            .execute(
                "SELECT id,terms,state FROM muse_orders WHERE owner=? ORDER BY created DESC,id LIMIT 50",
                (canonical_sha(owner),),
            )
            .fetchall()
        )
    return {
        "orders": [
            dict(order=i, sku=json.loads(t)["sku"], last_observed=s) for i, t, s in rows
        ]
    }


def _route_order(core, env, route):
    method = env["REQUEST_METHOD"]
    if route == "webhook" and method == "POST":
        return _webhook(core, env)
    order, _, op = route.partition("/")
    if method == "GET" and (route == "orders" or _ORDER.fullmatch(route)):
        scope = "cf.commerce.read"
    elif method == "POST" and (
        route == "quote"
        or (_ORDER.fullmatch(order) and op in {"checkout", "refund", "cancel"})
    ):
        scope = "cf.commerce.write"
    else:
        _reject("NOT_FOUND", "404 Not Found")
    owner = core._identity(env, scope)
    _init_orders(core)
    if route == "orders":
        return _history(core, owner)
    body = core._body(env) if method == "POST" else None
    if route == "quote":
        if isinstance(body, dict) and body.get("sku") == "report":
            _audit_scope(core, env, owner)
        return _quote(core, owner, body)
    if _read_order(core, order, owner)[0]["sku"] == "report":
        _audit_scope(core, env, owner)
    return _manage(core, _provider(), owner, order, op, body)


def _metrics(core, env):
    key = os.getenv("CF_MUSE_ANALYTICS_KEY", "")
    if len(key) < 32 or not compare_digest(
        env.get("HTTP_AUTHORIZATION", "").encode(), ("Bearer " + key).encode()
    ):
        _reject("UNAUTHORIZED", "401 Unauthorized")
    _init_orders(core)
    with core._db() as db:
        rows = (
            checked_connection(db)
            .execute("""SELECT state,COUNT(*),SUM(opened),SUM(delivered),SUM(cancelled)
            FROM muse_orders GROUP BY state ORDER BY state""")
            .fetchall()
        )
    return {
        "environment": "sandbox",
        "orders": sum(r[1] for r in rows),
        "checkout": sum(r[2] for r in rows),
        "delivered": sum(r[3] for r in rows),
        "cancelled": sum(r[4] for r in rows),
        "last_observed": {r[0]: r[1] for r in rows},
    }


def _commerce(env, respond, path):
    try:
        if (
            os.getenv("CF_MUSE_COMMERCE") != "sandbox"
            or "HTTP_X_FACTORY_MUSE_SCOPE" in env
        ):
            _reject("NOT_FOUND", "404 Not Found")
        core = get_meta_connector_app()
        route = path[len(_PREFIX) :]
        result = (
            _metrics(core, env)
            if route == "metrics" and env.get("REQUEST_METHOD") == "GET"
            else _route_order(core, env, route)
        )
        status = "200 OK"
    except ConnectorError as exc:
        status, result = exc.status, {"error": exc.code}
    except (
        AttributeError,
        ImportError,
        StorageUnavailable,
        ProviderUnavailable,
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
    ):
        status, result = (
            "503 Service Unavailable",
            {"error": "UNVERIFIED", "support": _SUPPORT},
        )
    respond(
        status,
        [
            ("Content-Type", "application/json"),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ],
    )
    return [json.dumps(result).encode()]


def _retention(environ, start_response):
    secret = os.environ.get("CRON_SECRET", "")
    token = str(environ.get("HTTP_AUTHORIZATION", ""))
    if not secret or len(secret) < 32 or not compare_digest(token, f"Bearer {secret}"):
        body, status = b'{"error":"unauthorized"}', "401 Unauthorized"
    elif environ.get("REQUEST_METHOD") != "GET":
        body, status = b'{"error":"not found"}', "404 Not Found"
    else:
        deleted = get_meta_connector_app().purge_expired()
        body = json.dumps(
            {"schema": "factory.meta.retention.v1", "deleted": deleted}
        ).encode()
        status = "200 OK"
    start_response(
        status,
        [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
    )
    return [body]
