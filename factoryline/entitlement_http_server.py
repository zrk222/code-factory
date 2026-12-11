"""Entitlement HTTP service, lazily imported so CLI help stays clean and the
entrypoint import-closure budget stays small."""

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

logger = logging.getLogger("factoryline.entitlement-http")


service_logger = logging.getLogger("factoryline.commercial.entitlements")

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
    parts = [part.strip().partition("=") for part in signature_header.split(",")]
    timestamp = next(
        (
            value
            for key, separator, value in reversed(parts)
            if key == "t" and separator
        ),
        None,
    )
    signatures = [value for key, separator, value in parts if key == "v1" and separator]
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
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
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
    stripe_price_ids: frozenset[str] = frozenset()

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
            "FACTORY_ENTITLEMENT_STRIPE_PRICE_IDS",
            "STRIPE_WEBHOOK_SECRET",
        ):
            value = os.environ.get(name, "").strip()
            if not value:
                missing.append(name)
            values[name] = value
        if missing:
            raise ValueError(
                "entitlement service is not configured; set: " + ", ".join(missing)
            )
        trust_root: dict[str, Any] | None = None
        trust_root_path = os.environ.get(
            "FACTORY_ENTITLEMENT_TRUST_ROOT_PATH", ""
        ).strip()
        if trust_root_path:
            trust_root = json.loads(Path(trust_root_path).read_text(encoding="utf-8"))
        stripe_price_ids = frozenset(
            price_id.strip()
            for price_id in values["FACTORY_ENTITLEMENT_STRIPE_PRICE_IDS"].split(",")
            if price_id.strip()
        )
        if not stripe_price_ids:
            raise ValueError(
                "FACTORY_ENTITLEMENT_STRIPE_PRICE_IDS must contain at least one price ID"
            )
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
            stripe_price_ids=stripe_price_ids,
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

        public_b64 = (
            base64.urlsafe_b64encode(
                private_key.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
            )
            .decode("ascii")
            .rstrip("=")
        )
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
        self._data: dict[str, Any] = {
            "license_keys": {},
            "entitlements": {},
            "subjects": {},
        }

    def load(self) -> None:
        """Load stored records and initialize the tables used by the service."""
        with self._lock:
            if self.path.exists():
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            self._data.setdefault("license_keys", {})
            self._data.setdefault("entitlements", {})
            self._data.setdefault("subjects", {})
            self._data.setdefault("subscription_state", {})

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(self._data, indent=2, sort_keys=True), encoding="utf-8"
        )
        os.replace(tmp, self.path)

    def mint_license_key(self, *, customer_id: str, subject: str) -> str:
        """Mint (or update and return the existing) license key for a customer."""
        from .enterprise_receipts import normalize_commercial_subject

        clean_subject = normalize_commercial_subject(subject)
        with self._lock:
            for key, record in self._data["license_keys"].items():
                if record.get("customer_id") == customer_id:
                    if clean_subject and record.get("subject") != clean_subject:
                        previous = self._data
                        candidate = dict(previous)
                        candidate["license_keys"] = dict(previous["license_keys"])
                        candidate["subjects"] = dict(previous["subjects"])
                        updated = dict(record)
                        updated["subject"] = clean_subject
                        candidate["license_keys"][key] = updated
                        candidate["subjects"][customer_id] = clean_subject
                        self._data = candidate
                        try:
                            self._save_locked()
                        except BaseException:
                            self._data = previous
                            raise
                    return key
            key = secrets.token_urlsafe(32)
            previous = self._data
            candidate = dict(previous)
            candidate["license_keys"] = dict(previous["license_keys"])
            candidate["subjects"] = dict(previous["subjects"])
            candidate["license_keys"][key] = {
                "customer_id": customer_id,
                "subject": clean_subject,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            candidate["subjects"][customer_id] = clean_subject
            self._data = candidate
            try:
                self._save_locked()
            except BaseException:
                self._data = previous
                raise
            return key

    def record_subject(self, *, customer_id: str, subject: str) -> None:
        """Persist the named seat subject associated with a Stripe customer."""
        with self._lock:
            self._data["subjects"][customer_id] = subject
            self._save_locked()

    def subject_for(self, customer_id: str) -> str | None:
        """Look up the seat subject recorded for a Stripe customer."""
        with self._lock:
            return self._data["subjects"].get(customer_id)

    def store_entitlement(
        self,
        *,
        customer_id: str,
        envelope: dict[str, Any],
        subscription_id: str | None = None,
    ) -> None:
        """Persist the issued entitlement envelope (v2: keyed by subscription)."""
        with self._lock:
            key = subscription_id or customer_id
            self._data["entitlements"][key] = {
                "customer_id": customer_id,
                "envelope": envelope,
            }
            self._save_locked()

    def entitlement_for(self, customer_id: str) -> dict[str, Any] | None:
        """Read the active entitlement envelope for a customer.

        Scans subscription-keyed records first (v2 model); falls back to the
        legacy customer-keyed map for previously stored state.
        """
        active = self.active_entitlements_for(customer_id)
        if active is not None:
            return active
        with self._lock:
            value = self._data["entitlements"].get(customer_id)
            if isinstance(value, dict) and "envelope" not in value:
                return dict(value)
            return None

    def revoke_entitlement(self, *, customer_id: str) -> bool:
        """Remove the stored entitlement and report whether a record existed."""
        with self._lock:
            if customer_id in self._data["entitlements"]:
                del self._data["entitlements"][customer_id]
                self._save_locked()
                return True
            return False

    def customer_for_license_key(self, license_key: str) -> dict[str, Any] | None:
        """Resolve an activation key to a copy of its stored customer record."""
        with self._lock:
            record = self._data["license_keys"].get(license_key)
            return dict(record) if isinstance(record, dict) else None

    # -- subscription state machine: ordering + tombstones (deletion wins) --
    def subscription_state(self, subscription_id: str) -> dict[str, Any]:
        """Return a copy of the ordering state for one subscription id."""
        with self._lock:
            rows = self._data.setdefault("subscription_state", {})
            row = rows.get(subscription_id)
            return dict(row) if isinstance(row, dict) else {}

    def is_stale_subscription_event(
        self, subscription_id: str, created: int | None
    ) -> bool:
        """True when this event must not change entitlements (replay/out-of-order).

        Rules (deletion wins):
          - any event older or equal to the recorded watermark is stale;
          - once a subscription is deleted, no later *older* active event may
            restore it (tombstone check is inside the atomic apply).
        """
        if created is None:
            return False
        with self._lock:
            row = self._data.setdefault("subscription_state", {}).get(subscription_id)
            if not isinstance(row, dict):
                return False
            watermark = row.get("last_event_created")
            if isinstance(watermark, int) and created <= watermark:
                return True
            return False

    def _subscription_event_row_locked(
        self, subscription_id: str, customer_id: str
    ) -> tuple[dict[str, Any], int]:
        rows = self._data.setdefault("subscription_state", {})
        row = rows.setdefault(
            subscription_id,
            {
                "last_event_created": -1,
                "deleted": False,
                "customer_id": customer_id,
            },
        )
        return row, int(row.get("last_event_created") or -1)

    @staticmethod
    def _subscription_event_rejection(
        row: dict[str, Any],
        *,
        created: int | None,
        watermark: int,
        kind: str,
        envelope: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        active = kind == "active"
        if active and row.get("deleted"):
            if created is None or created <= int(row.get("deleted_created") or 0):
                return {"applied": False, "reason": "deletion_wins"}
        if created is not None and created <= watermark:
            return {"applied": False, "reason": "stale_event"}
        if active and envelope is None:
            return {"applied": False, "reason": "missing_envelope"}
        return None

    def _store_subscription_event_locked(
        self,
        row: dict[str, Any],
        *,
        subscription_id: str,
        customer_id: str,
        created: int | None,
        watermark: int,
        envelope: dict[str, Any],
    ) -> dict[str, Any]:
        row["last_event_created"] = created if created is not None else watermark
        row["deleted"] = False
        row["customer_id"] = customer_id
        self._data["entitlements"][subscription_id] = {
            "customer_id": customer_id,
            "envelope": envelope,
        }
        self._save_locked()
        return {"applied": True, "reason": "entitlement_stored"}

    def _delete_subscription_event_locked(
        self,
        row: dict[str, Any],
        *,
        subscription_id: str,
        created: int | None,
        watermark: int,
    ) -> dict[str, Any]:
        row["last_event_created"] = created if created is not None else watermark
        row["deleted"] = True
        row["deleted_created"] = created if created is not None else watermark
        removed = self._data["entitlements"].pop(subscription_id, None) is not None
        self._save_locked()
        return {
            "applied": True,
            "reason": "revoked_by_subscription",
            "revoked": removed,
        }

    def apply_subscription_event(
        self,
        *,
        subscription_id: str,
        created: int | None,
        customer_id: str,
        kind: str,
        envelope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Atomically apply one subscription event.

        kind in {"active", "deleted"}. Returns {"applied": bool, "reason": ...}.
        Serializes all webhook state changes under one lock: a late, older
        "active" update after a deletion can never restore the entitlement.
        """
        with self._lock:
            row, watermark = self._subscription_event_row_locked(
                subscription_id, customer_id
            )
            rejection = self._subscription_event_rejection(
                row,
                created=created,
                watermark=watermark,
                kind=kind,
                envelope=envelope,
            )
            if rejection is not None:
                return rejection
            if kind == "active":
                return self._store_subscription_event_locked(
                    row,
                    subscription_id=subscription_id,
                    customer_id=customer_id,
                    created=created,
                    watermark=watermark,
                    envelope=envelope,
                )
            return self._delete_subscription_event_locked(
                row,
                subscription_id=subscription_id,
                created=created,
                watermark=watermark,
            )

    def active_entitlements_for(self, customer_id: str) -> dict[str, Any] | None:
        """Active envelope for a customer (any non-deleted subscription)."""
        with self._lock:
            rows = self._data.setdefault("subscription_state", {})
            for sub_id, record in self._data.get("entitlements", {}).items():
                if record.get("customer_id") == customer_id:
                    state = rows.get(sub_id) or {}
                    if not state.get("deleted"):
                        return dict(record.get("envelope") or {})
            return None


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


def _log_value(value: Any) -> str:
    """Escape line breaks before untrusted event values reach text logs."""
    return str(value).replace("\r", "\\r").replace("\n", "\\n")


def _stripe_price_id(item: dict[str, Any]) -> str | None:
    """Return the price identifier from a current or legacy Stripe item."""
    for key in ("price", "plan"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, dict):
            item_id = value.get("id")
            if isinstance(item_id, str) and item_id.strip():
                return item_id.strip()
    return None


def _matched_subscription_item(
    subscription: dict[str, Any], allowed_price_ids: frozenset[str]
) -> tuple[dict[str, Any] | None, str | None]:
    """Select exactly one allowlisted paid item; reject ambiguous bundles."""
    if not allowed_price_ids:
        return None, "price_allowlist_unconfigured"
    items = (subscription.get("items") or {}).get("data") or []
    matches = [
        item
        for item in items
        if isinstance(item, dict) and _stripe_price_id(item) in allowed_price_ids
    ]
    if not matches:
        return None, "unrecognized_price"
    if len(matches) != 1:
        return None, "ambiguous_price_items"
    return matches[0], None


def _subscription_period(
    subscription: dict[str, Any], item: dict[str, Any]
) -> tuple[int, int] | None:
    """Read Basil item periods, retaining compatibility with legacy payloads."""
    try:
        start = int(item["current_period_start"])
        end = int(item["current_period_end"])
    except (KeyError, TypeError, ValueError):
        start = end = 0
    if start <= 0 or end <= start:
        try:
            start = int(subscription["current_period_start"])
            end = int(subscription["current_period_end"])
        except (KeyError, TypeError, ValueError):
            return None
    return (start, end) if start > 0 and end > start else None


def _subscription_seats(item: dict[str, Any]) -> int | None:
    """Derive seat count from the allowlisted recurring item quantity."""
    quantity = item.get("quantity")
    if isinstance(quantity, bool):
        return None
    try:
        seats = int(quantity)
    except (TypeError, ValueError):
        return None
    return seats if seats >= 1 else None


def _subscription_issue_context(
    obj: dict[str, Any], config: ServiceConfig, state: ServiceState
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate an issuable subscription before signing any entitlement."""
    status = (obj.get("status") or "").lower()
    if status not in ISSUABLE_SUBSCRIPTION_STATUSES:
        service_logger.info(
            "subscription %s is not issuable; no entitlement issued",
            _log_value(obj.get("id")),
        )
        return None, {"handled": False, "reason": "status_not_issuable"}
    item, item_error = _matched_subscription_item(obj, config.stripe_price_ids)
    if item_error:
        service_logger.info(
            "subscription %s was not issued an entitlement (%s)",
            _log_value(obj.get("id")),
            item_error,
        )
        return None, {"handled": False, "reason": item_error}
    from .enterprise_receipts import normalize_commercial_subject

    customer_id = _customer_id(obj.get("customer"))
    subject = state.subject_for(customer_id) if customer_id else None
    if customer_id and not subject:
        sub_meta = obj.get("metadata") or {}
        sub_subject = normalize_commercial_subject(
            str(sub_meta.get("seat_subject") or "")
        )
        if sub_subject:
            state.record_subject(customer_id=customer_id, subject=sub_subject)
            subject = sub_subject
    if not customer_id or not subject:
        service_logger.warning(
            "subscription %s has no known subject; retrying",
            _log_value(obj.get("id")),
        )
        return None, {"handled": False, "reason": "missing_subject", "retryable": True}
    period = _subscription_period(obj, item)
    seats = _subscription_seats(item)
    if period is None:
        service_logger.warning(
            "subscription %s lacks a billing period; ignored", _log_value(obj.get("id"))
        )
        return None, {"handled": False, "reason": "missing_period"}
    if seats is None:
        service_logger.warning(
            "subscription %s has no valid quantity on its allowlisted item",
            _log_value(obj.get("id")),
        )
        return None, {"handled": False, "reason": "invalid_quantity"}
    return {
        "customer_id": customer_id,
        "subject": subject,
        "subscription_id": str(obj.get("id") or ""),
        "period_start": period[0],
        "period_end": period[1],
        "seats": seats,
    }, None


def _handle_checkout_completed(
    obj: dict[str, Any], state: ServiceState
) -> dict[str, Any]:
    from .enterprise_receipts import normalize_commercial_subject

    customer_id = _customer_id(obj.get("customer"))
    metadata = obj.get("metadata") or {}
    details = obj.get("customer_details") or {}
    subject = normalize_commercial_subject(
        str(
            metadata.get("seat_subject")
            or details.get("email")
            or obj.get("customer_email")
            or ""
        )
    )
    if not customer_id or not subject:
        service_logger.warning(
            "checkout.session.completed without customer/subject; ignored"
        )
        return {"handled": False, "reason": "missing_customer_or_subject"}
    state.mint_license_key(customer_id=customer_id, subject=subject)
    service_logger.info("license key minted for customer %s", _log_value(customer_id))
    return {"handled": True, "license_key_issued": True}


def _handle_subscription_changed(
    event: dict[str, Any],
    event_type: str,
    obj: dict[str, Any],
    config: ServiceConfig,
    state: ServiceState,
) -> dict[str, Any]:
    context, rejection = _subscription_issue_context(obj, config, state)
    if rejection is not None:
        return rejection
    assert context is not None
    from .enterprise_receipts import PRODUCT, sign_entitlement

    period_start, period_end = context["period_start"], context["period_end"]
    subscription_id, customer_id = context["subscription_id"], context["customer_id"]
    entitlement = {
        "schema": "factory.commercial.entitlement.v1",
        "entitlement_id": f"ent-{subscription_id}-{period_start}",
        "subject": context["subject"],
        "product": PRODUCT,
        "covered_versions": {"min": config.covered_min, "max": config.covered_max},
        "seats": context["seats"],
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
    created = event.get("created")
    created_int = int(created) if isinstance(created, (int, float)) else None
    applied = state.apply_subscription_event(
        subscription_id=subscription_id or customer_id,
        created=created_int,
        customer_id=customer_id,
        kind="active",
        envelope=envelope,
    )
    if not applied.get("applied"):
        service_logger.info(
            "subscription %s %s event not applied (%s)",
            _log_value(subscription_id),
            _log_value(event_type),
            applied.get("reason"),
        )
        return {"handled": False, "reason": applied.get("reason")}
    service_logger.info(
        "entitlement issued for customer %s (%d seat(s), %s..%s)",
        _log_value(customer_id),
        entitlement["seats"],
        entitlement["not_before"],
        entitlement["not_after"],
    )
    return {"handled": True, "entitlement_id": entitlement["entitlement_id"]}


def _handle_subscription_deleted(
    event: dict[str, Any], obj: dict[str, Any], state: ServiceState
) -> dict[str, Any]:
    customer_id = _customer_id(obj.get("customer"))
    if not customer_id:
        return {"handled": False, "reason": "missing_customer"}
    subscription_id = str(obj.get("id") or customer_id)
    created = event.get("created")
    created_int = int(created) if isinstance(created, (int, float)) else None
    outcome = state.apply_subscription_event(
        subscription_id=subscription_id,
        created=created_int,
        customer_id=customer_id,
        kind="deleted",
    )
    service_logger.info(
        "subscription %s deleted for %s; outcome=%s",
        _log_value(subscription_id),
        _log_value(customer_id),
        outcome,
    )
    return {"handled": True, **outcome}


def handle_stripe_event(
    event: dict[str, Any], *, config: ServiceConfig, state: ServiceState
) -> dict[str, Any]:
    """Apply one verified Stripe event; unknown and unresolvable events are ignored."""
    event_type = event.get("type") or ""
    payload = event.get("data") or {}
    obj = payload.get("object") or {}
    if event_type == "checkout.session.completed":
        return _handle_checkout_completed(obj, state)
    if event_type in {"customer.subscription.created", "customer.subscription.updated"}:
        return _handle_subscription_changed(event, event_type, obj, config, state)
    if event_type == "customer.subscription.deleted":
        return _handle_subscription_deleted(event, obj, state)
    service_logger.debug("ignoring Stripe event %s", event_type)
    return {"handled": False, "reason": "ignored"}


class _Handler(BaseHTTPRequestHandler):
    server: "EntitlementHTTPServer"

    def log_message(self, *args) -> None:  # noqa: D401 - quiet by default
        logger.debug("entitlement http: %s", args)

    def _read_json(self) -> tuple[dict | None, bytes]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            return None, b""
        if length <= 0 or length > 2_000_000:
            return None, b""
        raw = self.rfile.read(length)
        try:
            return json.loads(raw), raw
        except (ValueError, UnicodeDecodeError):
            return None, raw

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/") == "/health":
            from .enterprise_receipts import PRODUCT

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
            payload=raw,
            signature_header=signature,
            secret=self.server.config.webhook_secret,
        ):
            logger.warning("rejected Stripe webhook with a bad signature")
            self._send_json(400, {"error": "bad_signature"})
            return
        outcome = handle_stripe_event(
            event, config=self.server.config, state=self.server.state
        )
        if outcome.get("retryable"):
            self._send_json(503, {"received": False, **outcome})
            return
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
                {
                    "error": "no_active_entitlement",
                    "detail": "no active subscription entitlement yet",
                },
            )
            return
        self._send_json(
            200,
            {
                "envelope": envelope,
                "trust_root": self.server.config.effective_trust_root(),
                "subject": record.get("subject"),
            },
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
    from .enterprise_receipts import PRODUCT

    server = EntitlementHTTPServer(config)
    logger.info(
        "entitlement service listening on %s:%d (product %s)",
        config.host,
        config.port,
        PRODUCT,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
