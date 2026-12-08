"""Stripe webhook -> entitlement issuance service for Code Factory.

This is the hosted half of the January 2, 2027 monetization launch. It is
deployed separately from the CLI (see ``docs/commercial-model.md`` launch
checklist) and it is the ONLY component that knows the entitlement-signing
private key. The CLI never holds that key: it only verifies signed
entitlements against a public trust root.

Trust model
-----------
- The webhook payload is the trust anchor. No Stripe API calls are made
  server-side and no Stripe secret key lives on this service; the Stripe
  webhook signature (``Stripe-Signature`` header, HMAC-SHA256, 5-minute
  tolerance) is verified on every request.
- An issued entitlement is a DSSE Ed25519 envelope signed with
  ``factoryline.enterprise_receipts.sign_entitlement``. Its validity window
  is exactly one Stripe billing period (``current_period_start`` to
  ``current_period_end``), so a lapsed subscription stops working at most
  one month after the last paid period.
- The seat subject comes from the checkout session (``metadata.seat_subject``
  or the customer email) and is stored keyed by Stripe customer id. The
  subscription event alone does not carry the customer email, so a
  subscription whose customer never completed checkout issues nothing.
- A license key is minted on ``checkout.session.completed``. It is the
  bearer secret a customer presents to ``POST /activate`` (and to
  ``factory commercial activate``) to fetch their envelope and trust root.
  The operator delivers the key to the customer (email / success page);
  the service only stores it.

Event mapping
-------------
- ``checkout.session.completed`` -> mint a license key for the customer
  (subject from ``metadata.seat_subject`` or ``customer_details.email``).
- ``customer.subscription.created`` / ``updated`` with status ``active`` or
  ``trialing`` -> issue (or renew) a one-period entitlement.
- ``customer.subscription.deleted`` -> delete the stored entitlement
  (issued envelopes remain valid until their ``not_after``; the monthly
  window bounds the exposure).
- ``invoice.payment_failed`` and every unknown event -> ignored (200).
- Any event without a resolvable subject -> ignored with a log line (a
  200, so Stripe does not retry a payload this service cannot act on).

State is a single JSON file (license keys + entitlements by customer id),
written atomically under a lock. It is small, human-inspectable, and
deliberately boring.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .enterprise_receipts import PRODUCT, sign_entitlement

logger = logging.getLogger("factoryline.entitlement_service")

SIGNATURE_TOLERANCE_SECONDS = 300
MAX_BODY_BYTES = 1_048_576
ISSUABLE_SUBSCRIPTION_STATUSES = frozenset({"active", "trialing"})


# ---------------------------------------------------------------------------
# Stripe webhook signature verification (stdlib only, no `stripe` package)
# ---------------------------------------------------------------------------


def verify_stripe_signature(
    *,
    payload: bytes,
    signature_header: str,
    secret: str,
    tolerance_seconds: int = SIGNATURE_TOLERANCE_SECONDS,
    now: float | None = None,
) -> bool:
    """Verify a Stripe webhook signature header.

    Stripe sends ``t=<timestamp>,v1=<hex hmac>`` (possibly several ``v1``
    values). The signed payload is ``<timestamp>.<raw body>`` and the key
    is the webhook endpoint secret. Rejects stale timestamps outside the
    tolerance and any header without a matching signature. Constant-time
    comparison throughout.
    """
    if not signature_header or not secret:
        return False
    timestamp: str | None = None
    signatures: list[str] = []
    for part in signature_header.split(","):
        part = part.strip()
        if part.startswith("t="):
            timestamp = part[2:]
        elif part.startswith("v1="):
            signatures.append(part[3:])
    if timestamp is None or not signatures:
        return False
    try:
        timestamp_value = int(timestamp)
    except ValueError:
        return False
    moment = time.time() if now is None else now
    if abs(moment - timestamp_value) > tolerance_seconds:
        return False
    signed = f"{timestamp}.".encode("ascii") + payload
    expected = hmac.new(
        secret.encode("utf-8"), signed, hashlib.sha256
    ).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


# ---------------------------------------------------------------------------
# Service state (license keys + issued entitlements, one JSON file)
# ---------------------------------------------------------------------------


@dataclass
class ServiceConfig:
    """Everything the service needs, from environment or explicit args."""

    signing_key_path: Path
    keyid: str
    identity: str
    issuer: str
    covered_min: str
    covered_max: str
    state_path: Path
    webhook_secret: str
    trust_root: dict[str, Any] | None = None
    host: str = "127.0.0.1"
    port: int = 8765

    @classmethod
    def from_env(cls) -> "ServiceConfig":
        """Build from the environment; fail closed on every missing value."""
        missing = []
        values: dict[str, str] = {}
        for name in (
            "FACTORY_ENTITLEMENT_SIGNING_KEY_PATH",
            "FACTORY_ENTITLEMENT_KEYID",
            "FACTORY_ENTITLEMENT_IDENTITY",
            "FACTORY_ENTITLEMENT_ISSUER",
            "FACTORY_ENTITLEMENT_COVERED_MIN",
            "FACTORY_ENTITLEMENT_COVERED_MAX",
            "STRIPE_WEBHOOK_SECRET",
        ):
            value = os.environ.get(name, "").strip()
            if not value:
                missing.append(name)
            values[name] = value
        if missing:
            raise ValueError(
                "entitlement service is not configured; set: "
                + ", ".join(missing)
            )
        trust_root: dict[str, Any] | None = None
        trust_root_path = os.environ.get("FACTORY_ENTITLEMENT_TRUST_ROOT_PATH", "").strip()
        if trust_root_path:
            trust_root = json.loads(Path(trust_root_path).read_text(encoding="utf-8"))
        state_path = Path(
            os.environ.get(
                "FACTORY_ENTITLEMENT_STATE_PATH",
                os.path.expanduser("~/.factoryline/entitlement-service-state.json"),
            )
        )
        return cls(
            signing_key_path=Path(values["FACTORY_ENTITLEMENT_SIGNING_KEY_PATH"]),
            keyid=values["FACTORY_ENTITLEMENT_KEYID"],
            identity=values["FACTORY_ENTITLEMENT_IDENTITY"],
            issuer=values["FACTORY_ENTITLEMENT_ISSUER"],
            covered_min=values["FACTORY_ENTITLEMENT_COVERED_MIN"],
            covered_max=values["FACTORY_ENTITLEMENT_COVERED_MAX"],
            state_path=state_path,
            webhook_secret=values["STRIPE_WEBHOOK_SECRET"],
            trust_root=trust_root,
            host=os.environ.get("FACTORY_ENTITLEMENT_HOST", "127.0.0.1"),
            port=int(os.environ.get("FACTORY_ENTITLEMENT_PORT", "8765")),
        )

    def effective_trust_root(self) -> dict[str, Any]:
        """The trust root clients install, from config or derived from the key."""
        if self.trust_root is not None:
            return self.trust_root
        from .enterprise_receipts import TRUST_ROOT_SCHEMA

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        private_bytes = self.signing_key_path.read_bytes()
        private_key = serialization.load_pem_private_key(private_bytes, password=None)
        assert isinstance(private_key, Ed25519PrivateKey)
        import base64

        public_b64 = base64.urlsafe_b64encode(
            private_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        ).decode("ascii").rstrip("=")
        return {
            "schema": TRUST_ROOT_SCHEMA,
            "version": 1,
            "keys": [
                {
                    "keyid": self.keyid,
                    "algorithm": "ed25519",
                    "public_key": public_b64,
                    "identity": self.identity,
                    "issuer": self.issuer,
                }
            ],
        }


class ServiceState:
    """Atomic JSON store: license keys and entitlements by Stripe customer."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {"license_keys": {}, "entitlements": {}, "subjects": {}}

    def load(self) -> None:
        with self._lock:
            if self.path.exists():
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            self._data.setdefault("license_keys", {})
            self._data.setdefault("entitlements", {})
            self._data.setdefault("subjects", {})

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def mint_license_key(self, *, customer_id: str, subject: str) -> str:
        """Mint (or return the existing) license key for a customer."""
        with self._lock:
            for key, record in self._data["license_keys"].items():
                if record.get("customer_id") == customer_id:
                    return key
            key = secrets.token_urlsafe(32)
            self._data["license_keys"][key] = {
                "customer_id": customer_id,
                "subject": subject,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self._data["subjects"][customer_id] = subject
            self._save_locked()
            return key

    def record_subject(self, *, customer_id: str, subject: str) -> None:
        with self._lock:
            self._data["subjects"][customer_id] = subject
            self._save_locked()

    def subject_for(self, customer_id: str) -> str | None:
        with self._lock:
            return self._data["subjects"].get(customer_id)

    def store_entitlement(self, *, customer_id: str, envelope: dict[str, Any]) -> None:
        with self._lock:
            self._data["entitlements"][customer_id] = envelope
            self._save_locked()

    def entitlement_for(self, customer_id: str) -> dict[str, Any] | None:
        with self._lock:
            value = self._data["entitlements"].get(customer_id)
            return dict(value) if isinstance(value, dict) else None

    def revoke_entitlement(self, *, customer_id: str) -> bool:
        with self._lock:
            if customer_id in self._data["entitlements"]:
                del self._data["entitlements"][customer_id]
                self._save_locked()
                return True
            return False

    def customer_for_license_key(self, license_key: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._data["license_keys"].get(license_key)
            return dict(record) if isinstance(record, dict) else None


# ---------------------------------------------------------------------------
# Event handling (pure over the parsed event; the HTTP layer only verifies)
# ---------------------------------------------------------------------------


def _iso(epoch_seconds: int | float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _customer_id(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, dict):
        candidate = value.get("id")
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _subscription_seats(subscription: dict[str, Any]) -> int:
    metadata = subscription.get("metadata") or {}
    raw = metadata.get("seats")
    try:
        seats = int(raw)
        if seats >= 1:
            return seats
    except (TypeError, ValueError):
        pass
    items = (subscription.get("items") or {}).get("data") or []
    if items:
        quantity = items[0].get("quantity")
        try:
            seats = int(quantity)
            if seats >= 1:
                return seats
        except (TypeError, ValueError):
            pass
    return 1


def handle_stripe_event(
    event: dict[str, Any], *, config: ServiceConfig, state: ServiceState
) -> dict[str, Any]:
    """Apply one verified Stripe event. Returns a small outcome dict.

    Never raises for a well-formed event: unknown types and unresolvable
    subjects are logged and ignored, so Stripe does not retry them.
    """
    event_type = event.get("type") or ""
    payload = event.get("data") or {}
    obj = payload.get("object") or {}
    if event_type == "checkout.session.completed":
        customer_id = _customer_id(obj.get("customer"))
        metadata = obj.get("metadata") or {}
        details = obj.get("customer_details") or {}
        subject = (metadata.get("seat_subject") or details.get("email") or "").strip()
        if not customer_id or not subject:
            logger.warning("checkout.session.completed without customer/subject; ignored")
            return {"handled": False, "reason": "missing_customer_or_subject"}
        key = state.mint_license_key(customer_id=customer_id, subject=subject)
        logger.info("license key minted for customer %s (subject %s)", customer_id, subject)
        # The key is NOT returned in the webhook response (Stripe logs
        # responses): the operator reads it from the state file and
        # delivers it to the customer.
        return {"handled": True, "license_key_issued": True}
    if event_type in {"customer.subscription.created", "customer.subscription.updated"}:
        status = (obj.get("status") or "").lower()
        if status not in ISSUABLE_SUBSCRIPTION_STATUSES:
            logger.info("subscription %s is %s; no entitlement issued", obj.get("id"), status)
            return {"handled": False, "reason": f"status_{status}"}
        customer_id = _customer_id(obj.get("customer"))
        subject = state.subject_for(customer_id) if customer_id else None
        if not customer_id or not subject:
            logger.warning("subscription %s has no known subject; ignored", obj.get("id"))
            return {"handled": False, "reason": "missing_subject"}
        try:
            period_start = int(obj["current_period_start"])
            period_end = int(obj["current_period_end"])
        except (KeyError, TypeError, ValueError):
            logger.warning("subscription %s lacks a billing period; ignored", obj.get("id"))
            return {"handled": False, "reason": "missing_period"}
        entitlement = {
            "schema": "factory.commercial.entitlement.v1",
            "entitlement_id": f"ent-{obj.get('id')}-{period_start}",
            "subject": subject,
            "product": PRODUCT,
            "covered_versions": {"min": config.covered_min, "max": config.covered_max},
            "seats": _subscription_seats(obj),
            "not_before": _iso(period_start),
            "not_after": _iso(period_end),
            "issued_at": datetime.now(timezone.utc).isoformat(),
        }
        envelope = sign_entitlement(
            entitlement,
            private_key_path=str(config.signing_key_path),
            keyid=config.keyid,
            identity=config.identity,
            issuer=config.issuer,
        )
        state.store_entitlement(customer_id=customer_id, envelope=envelope)
        logger.info(
            "entitlement issued for %s (%s, %d seat(s), %s..%s)",
            subject, customer_id, entitlement["seats"],
            entitlement["not_before"], entitlement["not_after"],
        )
        return {"handled": True, "entitlement_id": entitlement["entitlement_id"]}
    if event_type == "customer.subscription.deleted":
        customer_id = _customer_id(obj.get("customer"))
        if customer_id:
            revoked = state.revoke_entitlement(customer_id=customer_id)
            logger.info("subscription deleted for %s; entitlement revoked=%s", customer_id, revoked)
            return {"handled": True, "revoked": revoked}
        return {"handled": False, "reason": "missing_customer"}
    logger.debug("ignoring Stripe event %s", event_type)
    return {"handled": False, "reason": "ignored"}


def activate_with_license_key(
    *, service_url: str, license_key: str, timeout: float = 10.0
) -> dict[str, Any]:
    """Fetch an envelope + trust root from the service (client side)."""
    import httpx

    url = service_url.rstrip("/") + "/activate"
    response = httpx.post(url, json={"license_key": license_key}, timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or "envelope" not in payload or "trust_root" not in payload:
        raise ValueError("entitlement service returned an unexpected activation payload")
    return payload


# ---------------------------------------------------------------------------
# HTTP server (stdlib only)
# ---------------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    server: "EntitlementHTTPServer"

    def log_message(self, fmt: str, *args: Any) -> None:  # keep stdout quiet
        logger.debug(fmt, *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> tuple[dict[str, Any] | None, bytes]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            return None, b""
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8")), raw
        except (ValueError, UnicodeDecodeError):
            return None, raw

    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/") == "/health":
            self._send_json(200, {"status": "ok", "product": PRODUCT})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.rstrip("/") == "/stripe-webhook":
            self._handle_webhook()
        elif self.path.rstrip("/") == "/activate":
            self._handle_activate()
        else:
            self._send_json(404, {"error": "not_found"})

    def _handle_webhook(self) -> None:
        event, raw = self._read_json()
        if event is None:
            self._send_json(400, {"error": "invalid_json"})
            return
        signature = self.headers.get("Stripe-Signature") or ""
        if not verify_stripe_signature(
            payload=raw, signature_header=signature, secret=self.server.config.webhook_secret
        ):
            logger.warning("rejected Stripe webhook with a bad signature")
            self._send_json(400, {"error": "bad_signature"})
            return
        outcome = handle_stripe_event(event, config=self.server.config, state=self.server.state)
        self._send_json(200, {"received": True, **outcome})

    def _handle_activate(self) -> None:
        payload, _raw = self._read_json()
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "invalid_json"})
            return
        license_key = (payload.get("license_key") or "").strip()
        if not license_key:
            self._send_json(400, {"error": "license_key_required"})
            return
        record = self.server.state.customer_for_license_key(license_key)
        if record is None:
            self._send_json(404, {"error": "unknown_license_key"})
            return
        envelope = self.server.state.entitlement_for(record["customer_id"])
        if envelope is None:
            self._send_json(
                409,
                {"error": "no_active_entitlement", "detail": "no active subscription entitlement yet"},
            )
            return
        self._send_json(
            200,
            {"envelope": envelope, "trust_root": self.server.config.effective_trust_root()},
        )


class EntitlementHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, config: ServiceConfig) -> None:
        self.config = config
        self.state = ServiceState(config.state_path)
        self.state.load()
        super().__init__((config.host, config.port), _Handler)


def run_service(config: ServiceConfig) -> None:
    """Serve the webhook + activation endpoints until interrupted."""
    server = EntitlementHTTPServer(config)
    logger.info(
        "entitlement service listening on %s:%d (product %s)",
        config.host, config.port, PRODUCT,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: ``python -m factoryline.entitlement_service serve``."""
    import argparse

    parser = argparse.ArgumentParser(prog="factoryline.entitlement_service")
    parser.add_argument("command", choices=["serve"])
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--state-path", default=None)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        config = ServiceConfig.from_env()
    except ValueError as exc:
        parser.error(str(exc))
    if args.host:
        config.host = args.host
    if args.port is not None:
        config.port = args.port
    if args.state_path:
        config.state_path = Path(args.state_path)
    run_service(config)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
