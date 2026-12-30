"""Entitlement HTTP service, lazily imported so CLI help stays clean and the
entrypoint import-closure budget stays small."""

from __future__ import annotations

import base64
import tempfile
from urllib.parse import parse_qs
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from http import HTTPStatus

from . import enterprise_receipts as receipts

logger = logging.getLogger("factoryline.entitlement-http")


service_logger = logging.getLogger("factoryline.commercial.entitlements")

SIGNATURE_TOLERANCE_SECONDS = 300
MAX_BODY_BYTES = 1_048_576
ISSUABLE_SUBSCRIPTION_STATUSES = frozenset({"active"})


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
    stripe_payment_link: str = ""
    hosted_prices: dict[str, str] = field(default_factory=dict)
    # Only an isolated test harness can opt in. Hosted configuration is always live.
    sandbox: bool = False
    solo_terms: dict[str, str] = field(default_factory=dict)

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
            "FACTORY_ENTITLEMENT_STRIPE_PAYMENT_LINK",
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
            stripe_payment_link=values["FACTORY_ENTITLEMENT_STRIPE_PAYMENT_LINK"],
        )

    def effective_trust_root(self) -> dict[str, Any]:
        """The trust root clients install, from config or derived from the key."""
        if self.trust_root is not None:
            return self.trust_root
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        private_bytes = self.signing_key_path.read_bytes()
        private_key = serialization.load_pem_private_key(private_bytes, password=None)
        assert isinstance(private_key, Ed25519PrivateKey)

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
            "schema": receipts.TRUST_ROOT_SCHEMA,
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
    """Encrypted local store for license keys and entitlements by customer."""

    _persist_to_disk = True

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
                raw = self.path.read_bytes()
                if raw.lstrip().startswith(b"{") and not self._key_path.exists():
                    self._data = json.loads(raw)  # Existing CLI installation.
                    self._save_locked()
                else:
                    self._data = json.loads(self._cipher().decrypt(raw))
            self._data.setdefault("license_keys", {})
            self._data.setdefault("entitlements", {})
            self._data.setdefault("subjects", {})
            self._data.setdefault("subscription_state", {})

    @property
    def _key_path(self) -> Path:
        return self.path.with_name(self.path.name + ".key")

    def _cipher(self, *, create=False):
        from cryptography.fernet import Fernet

        if create and not self._key_path.exists():
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with os.fdopen(os.open(self._key_path, flags, 0o600), "wb") as handle:
                handle.write(Fernet.generate_key())
        return Fernet(self._key_path.read_bytes())

    def _save_locked(self) -> None:
        if not self._persist_to_disk:
            return  # Hosted state flushes once at the transaction boundary.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        ciphertext = self._cipher(create=True).encrypt(json.dumps(self._data).encode())
        with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as tmp:
            tmp.write(ciphertext)
        try:
            os.replace(tmp.name, self.path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)

    def mint_license_key(self, *, customer_id: str, subject: str) -> str:
        """Mint (or update and return the existing) license key for a customer."""
        clean_subject = receipts.normalize_commercial_subject(subject)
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

    def bind_checkout(self, customer: str, subscription: str, subject: str) -> bool:
        """Bind a named seat once. A duplicate must agree with its original checkout."""
        with self._lock:
            bindings = self._data.setdefault("checkout_bindings", {})
            prior = bindings.get(subscription)
            if prior:
                return prior == [customer, subject]
            if self._data["subjects"].get(customer, subject) != subject:
                return False
            if any(
                c == customer and email != subject for c, email in bindings.values()
            ):
                return False
            self._data["checkout_bindings"] = {
                **bindings,
                subscription: [customer, subject],
            }
            try:
                self._save_locked()
            except BaseException:
                self._data["checkout_bindings"] = bindings
                raise
            return True

    def checkout_subject(self, customer: str, subscription: str) -> str | None:
        """Only match the customer and subscription from the same paid checkout."""
        with self._lock:
            row = self._data.get("checkout_bindings", {}).get(subscription)
            return row[1] if row and row[0] == customer else None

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
        if created is not None and (
            created < watermark
            or (created == watermark and (active or row.get("deleted")))
        ):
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
        binding = self._data.get("checkout_bindings", {}).get(subscription_id)
        if binding and customer_id not in self._data["subjects"]:
            self._data["subjects"][customer_id] = binding[1]
            self._data["license_keys"][secrets.token_urlsafe(32)] = {
                "customer_id": customer_id,
                "subject": binding[1],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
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
            if row.get("customer_id") != customer_id:
                return {"applied": False, "reason": "customer_mismatch"}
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
        service_logger.info("Subscription status does not permit issuance")
        return None, {"handled": False, "reason": "status_not_issuable"}
    item, item_error = _matched_subscription_item(obj, config.stripe_price_ids)
    if item_error:
        service_logger.info("Subscription price check failed")
        return None, {"handled": False, "reason": item_error}
    customer_id = _customer_id(obj.get("customer"))
    subscription = _customer_id(obj.get("id"))
    if not subscription:
        return None, {"handled": False, "reason": "missing_subscription"}
    subject = state.checkout_subject(customer_id, subscription) if customer_id else None
    if not customer_id or not subject:
        service_logger.warning("No checkout for this subscription. Retry delivery")
        return None, {"handled": False, "reason": "missing_subject", "retryable": True}
    period = _subscription_period(obj, item)
    seats = _subscription_seats(item)
    if period is None:
        service_logger.warning("Missing billing period")
        return None, {"handled": False, "reason": "missing_period"}
    if seats is None:
        service_logger.warning("Invalid subscription quantity")
        return None, {"handled": False, "reason": "invalid_quantity"}
    return {
        "customer_id": customer_id,
        "subject": subject,
        "subscription_id": str(obj.get("id") or ""),
        "period_start": period[0],
        "period_end": period[1],
        "seats": seats,
        "solo": _stripe_price_id(item) in config.solo_terms,
    }, None


def _handle_checkout_completed(
    obj: dict[str, Any], config: ServiceConfig, state: ServiceState
) -> dict[str, Any]:
    if obj.get("mode") != "subscription" or obj.get("payment_status") != "paid":
        return {"handled": False, "reason": "not_paid_subscription"}
    if (
        not config.stripe_payment_link
        or _customer_id(obj.get("payment_link")) != config.stripe_payment_link
    ):
        return {"handled": False, "reason": "unrecognized_payment_link"}
    subscription = _customer_id(obj.get("subscription"))
    if not subscription:
        return {"handled": False, "reason": "missing_subscription"}
    customer_id = _customer_id(obj.get("customer"))
    details = obj.get("customer_details") or {}
    subject = receipts.normalize_commercial_subject(
        str(details.get("email") or obj.get("customer_email") or "")
    )
    if not customer_id or not subject:
        service_logger.warning(
            "checkout.session.completed without customer/subject; ignored"
        )
        return {"handled": False, "reason": "missing_customer_or_subject"}
    if not state.bind_checkout(customer_id, subscription, subject):
        return {"handled": False, "reason": "conflicting_checkout"}
    return {"handled": True, "checkout_bound": True}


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
    period_start, period_end = context["period_start"], context["period_end"]
    subscription_id, customer_id = context["subscription_id"], context["customer_id"]
    entitlement = {
        "schema": "factory.commercial.entitlement.v1",
        "entitlement_id": f"ent-{subscription_id}-{period_start}",
        "subject": context["subject"],
        "product": receipts.SOLO_PRODUCT if context["solo"] else receipts.PRODUCT,
        "covered_versions": {"min": config.covered_min, "max": config.covered_max},
        "seats": context["seats"],
        "not_before": _iso(period_start),
        "not_after": _iso(period_end),
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    envelope = receipts.sign_entitlement(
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
        service_logger.info("Subscription event not applied")
        return {"handled": False, "reason": applied.get("reason")}
    service_logger.info("Entitlement issued")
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
    service_logger.info("Subscription deletion processed")
    return {"handled": True, **outcome}


def handle_stripe_event(
    event: dict[str, Any], *, config: ServiceConfig, state: ServiceState
) -> dict[str, Any]:
    """Apply one verified Stripe event; unknown and unresolvable events are ignored."""
    event_type = event.get("type") or ""
    payload = event.get("data") or {}
    obj = payload.get("object") or {}
    if event_type in {
        "checkout.session.completed",
        "checkout.session.async_payment_succeeded",
    }:
        return _handle_checkout_completed(obj, config, state)
    if event_type in {"customer.subscription.created", "customer.subscription.updated"}:
        return _handle_subscription_changed(event, event_type, obj, config, state)
    if event_type == "customer.subscription.deleted":
        return _handle_subscription_deleted(event, obj, state)
    service_logger.debug("ignoring unrecognized Stripe event")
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
        if length <= 0 or length > MAX_BODY_BYTES:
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
            self._send_json(200, {"status": "ok", "product": receipts.PRODUCT})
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
        if not isinstance(event, dict):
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
    server = EntitlementHTTPServer(config)
    logger.info(
        "entitlement service listening on %s:%d (product %s)",
        config.host,
        config.port,
        receipts.PRODUCT,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


# Hosted WSGI adapter. Optional database dependencies load only on POST.
BILLING_TABLE = """CREATE TABLE IF NOT EXISTS cf_billing_v1 (
    customer text PRIMARY KEY, key_hash text UNIQUE, payload jsonb NOT NULL
)"""
_billing_owner = ContextVar("billing_owner", default=None)


def _billing_driver():
    return _verify_billing_driver()


def _verify_billing_driver(driver=...):
    import psycopg

    if driver is ...:
        driver = psycopg
    Connection, Cursor = psycopg.connection.Connection, psycopg.cursor.Cursor

    if (
        driver is not psycopg
        or driver.Connection is not Connection
        or driver.Cursor is not Cursor
        or driver.connect != Connection.connect
    ):
        raise RuntimeError("Invalid billing driver")
    return driver


@contextmanager
def _billing_session(dsn="", **options):
    """Bind only the native connection opened for this request."""
    if (
        type(dsn) is not str
        or {"cursor_factory", "row_factory", "context"} & options.keys()
    ):
        raise TypeError("Invalid billing connection options")
    driver = _billing_driver()
    db = driver.connect(dsn, **options)
    if type(db) is not driver.Connection:
        raise TypeError("Invalid billing connection")
    with db:
        handle = _BillingConnection(db)
        token = _billing_owner.set(handle)
        try:
            yield handle
        finally:
            _billing_owner.reset(token)


@dataclass(frozen=True, slots=True)
class _BillingConnection:
    native: Any

    def execute(self, sql, params=None):
        driver = _billing_driver()
        Connection, Jsonb = driver.connection.Connection, driver.types.json.Jsonb

        if type(sql) is not str or not sql.strip() or "\0" in sql:
            raise ValueError("Invalid billing statement")
        values = () if params is None else params
        if (
            type(values) is not tuple
            or sql.count("%s") != len(values)
            or "%" in sql.replace("%s", "")
            or any(v is not None and type(v) not in (str, Jsonb) for v in values)
        ):
            raise TypeError("Invalid billing parameters")
        return Connection.execute(checked_connection(self).native, sql, params)


def checked_connection(handle):
    """Reject borrowed handles and unsafe transaction states before dispatch."""
    if type(handle) is not _BillingConnection or handle is not _billing_owner.get():
        raise TypeError("Inactive billing connection")
    driver = _billing_driver()
    db = handle.native
    if (
        type(db) is not driver.Connection
        or db.closed
        or db.cursor_factory is not driver.Cursor
        or db.row_factory is not driver.rows.tuple_row
        or db.cursor != driver.Connection.cursor.__get__(db)
    ):
        raise TypeError("Invalid billing connection")
    _require_billing_transaction(driver, db)
    return handle


def _require_billing_transaction(driver, db):
    status = driver.pq.TransactionStatus
    current = db.info.transaction_status
    if current != status.INTRANS and (db.autocommit or current != status.IDLE):
        raise RuntimeError("Unsafe billing transaction")


class _PostgresState(ServiceState):
    """Only a database transaction may persist changes to this request's state."""

    _persist_to_disk = False

    def persist(self, db, customer):
        from psycopg.types.json import Jsonb

        # Hosted seats mint the bearer token at redemption. Keep only its hash.
        keys = self._data["license_keys"]
        if keys:
            old_key, record = next(iter(keys.items()))
            if "hosted_seat" not in self._data:
                self._data["hosted_seat"] = record
                # Preserve previously delivered keys when upgrading legacy rows.
                if self._data.pop("legacy_key", False):
                    self._data["token_hash"] = hashlib.sha256(
                        old_key.encode()
                    ).hexdigest()
            keys.clear()
        digest = self._data.get("token_hash")
        checked_connection(db).execute(
            "INSERT INTO cf_billing_v1 (key_hash,payload,customer) VALUES (%s,%s,%s) "
            "ON CONFLICT (customer) DO UPDATE SET key_hash=EXCLUDED.key_hash,payload=EXCLUDED.payload",
            (digest, Jsonb(self._data), customer),
        )


_SOLO_CENTS = {"month": 695, "year": 4995}
_FULL_CENTS = {"month": 1295, "year": 13995}


def _solo_prices(prices):
    terms = {}
    for prefix, term in (("SOLO", "month"), ("SOLO_ANNUAL", "year")):
        link = os.getenv(prefix + "_LINK_ID")
        price = os.getenv(prefix + "_PRICE_ID")
        if link is None and price is None:
            continue
        if not link or not price or link in prices or price in prices.values():
            raise RuntimeError("Invalid Solo billing configuration")
        prices[link] = price
        terms[price] = term
    return terms


def _billing_config_for(folder):
    """Install the deployment's signing key only for this request."""
    monthly = os.environ["FULL_SUITE_LINK_ID"]
    prices = {monthly: os.environ["FULL_SUITE_PRICE_ID"]}
    annual = os.getenv("FULL_SUITE_ANNUAL_LINK_ID")
    price = os.getenv("FULL_SUITE_ANNUAL_PRICE_ID")
    if annual is not None or price is not None:
        if not annual or not price or annual in prices or price in prices.values():
            raise RuntimeError("Invalid annual billing configuration")
        prices[annual] = price
    solo_terms = _solo_prices(prices)
    if any(
        not re.fullmatch(r"plink_[a-zA-Z0-9]+", link)
        or not re.fullmatch(r"price_[a-zA-Z0-9]+", price_id)
        for link, price_id in prices.items()
    ):
        raise RuntimeError("Invalid billing identifiers")
    path = Path(folder) / "issuer.pem"
    path.write_bytes(base64.b64decode(os.environ["ISSUER_PEM_B64"], validate=True))
    return ServiceConfig(
        signing_key_path=path,
        keyid="cf-billing-v1",
        identity="code-factory-entitlements",
        issuer="https://code-factory-entitlements.vercel.app",
        covered_min="0.52.7",
        covered_max="0.56.7",
        state_path=Path(folder) / "unused",
        webhook_secret=os.environ["STRIPE_WEBHOOK_SECRET"],
        stripe_payment_link=monthly,
        stripe_price_ids=frozenset(prices.values()),
        hosted_prices=prices,
        solo_terms=solo_terms,
    )


def _billing_reconcile(state, config, event):
    """Join three independently delivered Stripe events inside the customer lock."""
    kind = event["type"]
    obj = event["data"]["object"]
    if kind == "invoice.paid":
        details = (obj.get("parent") or {}).get("subscription_details") or {}
        sub = _customer_id(details.get("subscription") or obj.get("subscription"))
        invoice = _customer_id(obj.get("id"))
        if not (
            sub
            and invoice
            and obj.get("status") == "paid"
            and type(obj.get("amount_paid")) is int
            and obj["amount_paid"] > 0
        ):
            return False
        invoices = state._data.setdefault("paid_invoices", {})
        invoices[invoice] = {
            "subscription": sub,
            "amount": obj["amount_paid"],
            "currency": obj.get("currency"),
            "customer": _customer_id(obj.get("customer")),
        }
    elif kind in {
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
    }:
        sub = _customer_id(obj.get("id"))
        if not sub or type(event.get("created")) is not int:
            return False
        if kind == "customer.subscription.deleted" or obj.get("status") in {
            "canceled",
            "unpaid",
            "paused",
            "incomplete_expired",
        }:
            pending = state._data.get("pending", {})
            if event["created"] < pending.get(sub, {}).get("created", -1):
                return False
            if not _handle_subscription_deleted(event, obj, state).get("applied"):
                return False
            pending.pop(sub, None)
            return True
        if not _billing_stage_subscription(state, config, event, sub):
            return False
    else:
        sub = _billing_bind_checkout(state, config, event)
        if not sub:
            return False
    _billing_issue_if_ready(state, config, sub)
    return True


def _billing_bind_checkout(state, config, event):
    obj = event["data"]["object"]
    link = _customer_id(obj.get("payment_link"))
    sub = _customer_id(obj.get("subscription"))
    if not sub or link not in config.hosted_prices:
        return None
    # Checkouts recorded before annual billing were exclusively monthly.
    links = state._data.setdefault("checkout_links", {})
    if sub in state._data.get("checkout_bindings", {}) and link != links.get(
        sub, config.stripe_payment_link
    ):
        return None
    result = handle_stripe_event(
        event, config=replace(config, stripe_payment_link=link), state=state
    )
    if not result["handled"]:
        return None
    links[sub] = link
    _prepare_delivery(state, obj, event, sub, sandbox=config.sandbox)
    return sub


def _can_stage_subscription(event, watermark, prior, invoice):
    created = event["created"]
    if watermark.get("deleted") or created <= watermark.get("last_event_created", -1):
        return False
    if created != prior.get("created"):
        return created > prior.get("created", -1)
    # Stripe timestamps have second precision. Only the initial unpaid snapshot
    # may advance on a tie, for its own invoice. A cancellation always wins.
    return (
        event["type"] == "customer.subscription.updated"
        and event["data"]["object"].get("status") == "active"
        and bool(invoice)
        and prior.get("initial_invoice") == invoice
    )


def _billing_stage_subscription(state, config, event, sub):
    obj = event["data"]["object"]
    pending = state._data.setdefault("pending", {})
    watermark = state._data.get("subscription_state", {}).get(sub, {})
    invoice = _customer_id(obj.get("latest_invoice"))
    if not _can_stage_subscription(event, watermark, pending.get(sub, {}), invoice):
        return False
    item, error = _matched_subscription_item(obj, config.stripe_price_ids)
    price = _stripe_price_id(item) if item else None
    period = _subscription_period(obj, item) if item else None
    if not (period and invoice and _eligible_seat_item(obj, item, config, price)):
        # A later ineligible update supersedes any unpaid snapshot.
        if (
            error == "unrecognized_price"
            and sub not in pending
            and not watermark
            and sub not in state._data.get("checkout_bindings", {})
        ):
            return False
        pending[sub] = {"created": event["created"]}
        if (
            event["type"] == "customer.subscription.created"
            and obj.get("status") == "incomplete"
        ):
            pending[sub]["initial_invoice"] = invoice
        return True
    pending[sub] = {
        "created": event["created"],
        "invoice": invoice,
        "customer": _customer_id(obj["customer"]),
        "period": period,
        "price": price,
    }
    return True


def _seat_terms(config, price):
    if term := config.solo_terms.get(price):
        return term, _SOLO_CENTS[term]
    term = (
        "month" if price == config.hosted_prices[config.stripe_payment_link] else "year"
    )
    return term, _FULL_CENTS[term]


def _eligible_seat_item(obj, item, config, price):
    items = obj.get("items") or {}
    return (
        item is not None
        and obj.get("status") in ISSUABLE_SUBSCRIPTION_STATUSES
        and items.get("has_more", False) is False
        and len(items["data"]) == 1
        and type(item.get("quantity")) is int
        and item["quantity"] == 1
        and _seat_price_matches(item.get("price"), *_seat_terms(config, price))
    )


def _seat_price_matches(price, term, cents):
    if not isinstance(price, dict):
        return False
    recurring = price.get("recurring") or {}
    return (
        isinstance(recurring, dict)
        and price.get("currency") == "usd"
        and type(price.get("unit_amount")) is int
        and price.get("unit_amount") == cents
        and recurring.get("interval") == term
        and type(recurring.get("interval_count")) is int
        and recurring.get("interval_count") == 1
    )


def _paid_for_seat(invoice, sub, entry, cents):
    return (
        isinstance(invoice, dict)
        and invoice.get("subscription") == sub
        and invoice.get("customer") == entry["customer"]
        and invoice.get("currency") == "usd"
        and type(invoice.get("amount")) is int
        and invoice["amount"] >= cents
    )


def _billing_issue_if_ready(state, config, sub):
    entry = state._data.get("pending", {}).get(sub)
    link = state._data.get("checkout_links", {}).get(sub, config.stripe_payment_link)
    if (
        not entry
        or not entry.get("price")
        or entry["price"] != config.hosted_prices.get(link)
    ):
        return
    if not state.checkout_subject(entry["customer"], sub):
        return
    invoice = state._data.get("paid_invoices", {}).get(entry["invoice"])
    if not _paid_for_seat(invoice, sub, entry, _seat_terms(config, entry["price"])[1]):
        return
    start, end = entry["period"]
    item = {
        "quantity": 1,
        "price": entry["price"],
        "current_period_start": start,
        "current_period_end": end,
    }
    obj = {
        "customer": entry["customer"],
        "id": sub,
        "status": "active",
        "items": {"data": [item]},
    }
    event = {
        "type": "customer.subscription.updated",
        "created": entry["created"],
        "data": {"object": obj},
    }
    result = handle_stripe_event(event, config=config, state=state)
    if not result["handled"]:
        raise RuntimeError("Entitlement reconciliation failed")
    del state._data["pending"][sub]


def _checkout_digest(session, email, *, sandbox=False):
    """Bind the unlogged Stripe checkout reference to the seat address."""
    if not isinstance(session, str) or not isinstance(email, str):
        return None
    if not (
        session.startswith("cs_test_" if sandbox else "cs_live_")
        and 32 <= len(session) <= 256
        and 3 <= len(email) <= 320
        and "@" in email
    ):
        return None
    return hashlib.sha256(f"{session}\0{email.strip().casefold()}".encode()).hexdigest()


def _prepare_delivery(state, obj, event, sub, *, sandbox=False):
    """A repeated delivery can never extend the window or reset a claim."""
    customer = _customer_id(obj.get("customer"))
    digest = _checkout_digest(
        obj.get("id"), state.checkout_subject(customer, sub), sandbox=sandbox
    )
    created = event.get("created")
    if not digest or not isinstance(created, int):
        return
    delivery = state._data.get("delivery", {})
    if delivery.get("created", 0) >= created or delivery.get("subscription") == sub:
        return
    state._data["delivery"] = dict(digest=digest, created=created, subscription=sub)


def _billing_claim(db, config, payload):
    """Serialize redemption with both replays and concurrent cancellations."""
    digest = _checkout_digest(
        payload.get("session"), payload.get("email"), sandbox=config.sandbox
    )
    if not digest:
        return 400, {"error": "invalid_request"}
    row = (
        checked_connection(db)
        .execute(
            "SELECT customer FROM cf_billing_v1 WHERE payload->'delivery'->>'digest'=%s",
            (digest,),
        )
        .fetchone()
    )
    unavailable = (409, {"error": "unavailable"})
    if not row:
        return unavailable
    customer = row[0]
    state = _locked_customer(db, config, customer)
    delivery = state._data.get("delivery", {})
    if (
        delivery.get("digest") != digest
        or not 0 <= time.time() - delivery["created"] < 1800
    ):
        return unavailable
    sub = delivery["subscription"]
    record = state._data["entitlements"].get(sub)
    if not record or record.get("customer_id") != customer:
        return unavailable
    seat = receipts.verify_entitlement_envelope(
        record["envelope"], trust_root=config.effective_trust_root()
    )
    if not seat.not_before <= datetime.now(timezone.utc) < seat.not_after:
        return unavailable
    if seat.subject != state.checkout_subject(customer, sub):
        return unavailable
    del delivery["digest"]
    state._data["hosted_seat"] = {
        "customer_id": customer,
        "subject": seat.subject,
        "subscription": sub,
    }
    key = secrets.token_urlsafe(32)
    state._data["token_hash"] = hashlib.sha256(key.encode()).hexdigest()
    state._data.pop("legacy_key", None)
    state.persist(db, customer)
    return 200, {"license_key": key}


def _locked_customer(db, config, customer):
    state = _PostgresState(config.state_path)
    checked_connection(db).execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (customer,)
    )
    row = (
        checked_connection(db)
        .execute("SELECT payload FROM cf_billing_v1 WHERE customer=%s", (customer,))
        .fetchone()
    )
    if row:
        state._data = row[0]
        if state._data["license_keys"]:
            state._data["legacy_key"] = True
    return state


def _report_key(session, email, config):
    digest = _checkout_digest(session, email, sandbox=config.sandbox)
    return "report:" + digest if digest else None


def _paid_report(obj, event):
    link = os.getenv("CF_REPORT_LINK_ID", "").strip()
    return (
        re.fullmatch(r"plink_[a-zA-Z0-9]+", link)
        and obj.get("payment_link") == link
        and event.get("type")
        in {"checkout.session.completed", "checkout.session.async_payment_succeeded"}
        and obj.get("mode") == "payment"
        and obj.get("payment_status") == "paid"
        and obj.get("currency") == "usd"
        and obj.get("amount_total") == 2900
        and type(event.get("created")) is int
    )


def _report_store(db, order, key, payload):
    # A null key is the permanent tombstone for a reversed payment.
    if key is None:
        checked_connection(db).execute(
            "INSERT INTO cf_billing_v1(customer,key_hash,payload) VALUES (%s,%s,%s::jsonb) "
            "ON CONFLICT(customer) DO UPDATE SET key_hash=NULL, payload=excluded.payload",
            (order, None, payload),
        )
    else:
        checked_connection(db).execute(
            "INSERT INTO cf_billing_v1(customer,key_hash,payload) VALUES (%s,%s,%s::jsonb) "
            "ON CONFLICT(customer) DO NOTHING",
            (order, key, payload),
        )


def _report_load(db, key):
    return (
        checked_connection(db)
        .execute(
            "SELECT payload FROM cf_billing_v1 WHERE key_hash=%s FOR UPDATE", (key,)
        )
        .fetchone()
    )


def _report_bind(db, payload, key):
    checked_connection(db).execute(
        "UPDATE cf_billing_v1 SET payload=%s::jsonb WHERE key_hash=%s",
        (payload, key),
    )


def _report_event(db, config, event, obj):
    """A reversal is terminal, even if it arrives before the paid checkout."""
    intent = obj.get("payment_intent")
    if not isinstance(intent, str) or not re.fullmatch(r"pi_[a-zA-Z0-9]+", intent):
        return False
    order = "report:" + hashlib.sha256(intent.encode()).hexdigest()
    if event.get("type") in {"charge.refunded", "charge.dispute.created"}:
        _report_store(db, order, None, '{"revoked":true}')
        return True
    if not _paid_report(obj, event):
        return False
    key = _report_key(
        obj.get("id"), (obj.get("customer_details") or {}).get("email"), config
    )
    if not key:
        return False
    _report_store(db, order, key, json.dumps({"created": event["created"]}))
    return True


def _report_receipt(config, binding, created):
    expires = created + 7 * 86400
    receipt = receipts.sign_payload(
        dict(
            schema="factory.launch-report.v1",
            **binding,
            expires=expires,
            amount_cents=2900,
            currency="usd",
            scope="Buyer-supplied digests only. No audit or release approval.",
        ),
        payload_type="application/vnd.factory.launch-report.v1+json",
        private_key_path=config.signing_key_path,
        keyid=config.keyid,
        identity=config.identity,
        issuer=config.issuer,
    )
    return 200, {"receipt": receipt, "expires": expires}


def _report_claim(db, config, data):
    key = _report_key(data.get("session"), data.get("email"), config)
    binding = {name: data.get(name) for name in ("summary_sha256", "report_sha256")}
    if not key or not all(
        isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v) for v in binding.values()
    ):
        return 400, {"error": "invalid_request"}
    row = _report_load(db, key)
    unavailable = (409, {"error": "unavailable"})
    if not row:
        return unavailable
    payload = row[0] if isinstance(row[0], dict) else json.loads(row[0])
    created = payload["created"]
    if (
        not 0 <= time.time() - created < 7 * 86400
        or payload.get("binding", binding) != binding
    ):
        return unavailable
    if "binding" not in payload:
        payload["binding"] = binding
        _report_bind(db, json.dumps(payload), key)
    return _report_receipt(config, binding, created)


def _report_offer():
    url = os.getenv("CF_REPORT_LINK_URL", "").strip()
    link = os.getenv("CF_REPORT_LINK_ID", "").strip()
    if not (
        re.fullmatch(r"https://buy\.stripe\.com/[a-zA-Z0-9]+", url)
        and re.fullmatch(r"plink_[a-zA-Z0-9]+", link)
    ):
        return 503, {"error": "checkout_unavailable"}
    return 200, {"checkout": url, "amount_cents": 2900, "currency": "usd"}


def _billing_apply_event(db, config, event):
    obj = event.get("data", {}).get("object", {})
    if obj.get("mode") == "payment" or event.get("type") in {
        "charge.refunded",
        "charge.dispute.created",
    }:
        return 200, {"received": True, "handled": _report_event(db, config, event, obj)}
    customer = _customer_id(obj.get("customer"))
    if not customer:
        return 200, {"received": True, "handled": False}
    state = _locked_customer(db, config, customer)
    handled = _billing_reconcile(state, config, event)
    if handled:
        state.persist(db, customer)
    return 200, {"received": True, "handled": handled}


def _claimed_envelope(state, record, config):
    customer = record["customer_id"]
    sub = record.get("subscription")
    records = state._data["entitlements"]
    # Pre-binding keys may be upgraded only when there is one unambiguous binding.
    if not sub and len(state._data.get("checkout_bindings", {})) == 1:
        sub = next(iter(state._data["checkout_bindings"]))
    entry = records.get(sub)
    if (
        not entry
        or entry.get("customer_id") != customer
        or state.subscription_state(sub).get("deleted")
    ):
        return None
    seat = receipts.verify_entitlement_envelope(
        entry["envelope"], trust_root=config.effective_trust_root()
    )
    if (
        seat.subject == record.get("subject") == state.checkout_subject(customer, sub)
        and seat.not_before <= datetime.now(timezone.utc) < seat.not_after
    ):
        return entry["envelope"]
    return None


def _activation_row(db, key):
    return (
        checked_connection(db)
        .execute(
            "SELECT payload FROM cf_billing_v1 WHERE key_hash=%s",
            (hashlib.sha256(key.encode()).hexdigest(),),
        )
        .fetchone()
    )


def _billing_activate(db, config, payload):
    key = payload.get("license_key")
    if not isinstance(key, str) or not 20 <= len(key) <= 128:
        return 400, {"error": "license_key_required"}
    row = _activation_row(db, key)
    if not row:
        return 404, {"error": "unknown_license_key"}
    state = _PostgresState(config.state_path)
    state._data = row[0]
    record = state._data.get("hosted_seat") or state.customer_for_license_key(key)
    if not record:
        return 404, {"error": "unknown_license_key"}
    envelope = _claimed_envelope(state, record, config)
    if not envelope:
        return 409, {"error": "no_active_entitlement"}
    return 200, {
        "envelope": envelope,
        "subject": record["subject"],
        "trust_root": config.effective_trust_root(),
    }


def _billing_payload(env, path, config):
    length = int(env.get("CONTENT_LENGTH") or 0)
    if not 0 < length <= MAX_BODY_BYTES:
        return 400, {"error": "invalid_length"}
    raw = env["wsgi.input"].read(length)
    if path == "/stripe-webhook" and not verify_stripe_signature(
        payload=raw,
        signature_header=env.get("HTTP_STRIPE_SIGNATURE", ""),
        secret=config.webhook_secret,
    ):
        return 400, {"error": "invalid_signature"}
    data = json.loads(raw)
    if not isinstance(data, dict):
        return 400, {"error": "invalid_payload"}
    if path in ("/claim", "/report") and env.get("HTTP_ORIGIN") != config.issuer:
        return 403, {"error": "invalid_origin"}
    expected_live = not config.sandbox
    if path == "/stripe-webhook" and data.get("livemode") is not expected_live:
        return 400, {"error": "wrong_mode"}
    return 200, data


def _billing_transaction(db, path, config, data):
    if path == "/report":
        return _report_claim(db, config, data)
    if path == "/activate":
        return _billing_activate(db, config, data)
    if path == "/claim":
        return _billing_claim(db, config, data)
    if path != "/stripe-webhook":
        return 404, {"error": "not_found"}
    return _billing_apply_event(db, config, data)


def _billing_handle_request(env, path, config):
    if config.sandbox:
        # Rehearsals must supply their own disposable transaction, never DATABASE_URL.
        return 403, {"error": "sandbox_requires_isolation"}
    status, data = _billing_payload(env, path, config)
    if status != 200:
        return status, data
    import certifi

    with _billing_session(
        os.environ["DATABASE_URL"],
        connect_timeout=5,
        sslmode="verify-full",
        sslrootcert=certifi.where(),
        prepare_threshold=None,
    ) as db:
        return _billing_transaction(db, path, config, data)


def _billing_dispatch(env):
    path = env.get("PATH_INFO", "").rstrip("/")
    if path in ("/api/index", "/api", ""):
        route = parse_qs(env.get("QUERY_STRING", "")).get("route", [])
        path = "/" + route[0] if len(route) == 1 else ""
    if path == "/health" and env["REQUEST_METHOD"] == "GET":
        return 200, {"status": "running", "product": "code-factory"}
    if path not in ("/stripe-webhook", "/activate", "/claim", "/report") or (
        env["REQUEST_METHOD"] != "POST"
        and (path, env["REQUEST_METHOD"]) != ("/report", "GET")
    ):
        return 404, {"error": "not_found"}
    if not all(
        os.getenv(k)
        for k in (
            "DATABASE_URL",
            "ISSUER_PEM_B64",
            "STRIPE_WEBHOOK_SECRET",
            "FULL_SUITE_LINK_ID",
            "FULL_SUITE_PRICE_ID",
        )
    ):
        return 503, {"error": "not_ready"}
    if env["REQUEST_METHOD"] == "GET":
        return _report_offer()
    with tempfile.TemporaryDirectory() as folder:
        return _billing_handle_request(env, path, _billing_config_for(folder))


def app(environ, start_response):
    """WSGI entry point. Never log request bodies, tokens, exceptions or secrets."""

    try:
        status, payload = _billing_dispatch(environ)
    except (ValueError, UnicodeError, TypeError, AttributeError):
        status, payload = 400, {"error": "invalid_request"}
    except Exception:
        status, payload = 503, {"error": "service_unavailable"}
    body = json.dumps(payload).encode()
    start_response(
        f"{status} {HTTPStatus(status).phrase}",
        [
            ("Cache-Control", "no-store"),
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
        ],
    )
    return [body]


COMMERCE_HARNESS_SCHEMA = "factory.commerce-redemption-check.v1"
POST_LAUNCH_WATCH_SCHEMA = "factory.post-launch-watch.v1"


def _stripe_sig_header(body: bytes, secret: str, ts: int) -> str:
    mac = hmac.new(
        secret.encode(), f"{ts}.".encode() + body, hashlib.sha256
    ).hexdigest()
    return f"t={ts},v1={mac}"


def _loopback_post(
    port: int, path: str, body: bytes, headers: dict[str, str]
) -> tuple[int, dict[str, Any]]:
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=body,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _make_harness_config(folder: Path) -> ServiceConfig:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    key_path = folder / "issuer.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ServiceConfig(
        signing_key_path=key_path,
        keyid="harness-k1",
        identity="code-factory-harness",
        issuer="https://entitlements.local.test",
        covered_min="0.50.0",
        covered_max="0.99.9",
        state_path=folder / "state.json",
        webhook_secret=secrets.token_hex(16),
        port=0,
        stripe_price_ids=frozenset({"price_launch_safe_monthly"}),
        stripe_payment_link="plink_launch_safe",
        sandbox=True,
    )


def _run_harness_roundtrip(
    port: int, server: EntitlementHTTPServer, config: ServiceConfig
) -> dict[str, bool]:
    now = int(time.time())
    checkout = json.dumps(
        {
            "id": "evt_harness_checkout",
            "created": now,
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_test_" + "a" * 28,
                    "mode": "subscription",
                    "subscription": "sub_harness_1",
                    "customer": "cus_harness_1",
                    "payment_link": config.stripe_payment_link,
                    "payment_status": "paid",
                    "customer_details": {"email": "buyer@example.test"},
                }
            },
        }
    ).encode()
    bad_status, _ = _loopback_post(
        port, "/stripe-webhook", checkout, {"Stripe-Signature": "t=1,v1=bad"}
    )
    ok_checkout, _ = _loopback_post(
        port,
        "/stripe-webhook",
        checkout,
        {"Stripe-Signature": _stripe_sig_header(checkout, config.webhook_secret, now)},
    )
    sub_obj = {
        "id": "sub_harness_1",
        "customer": "cus_harness_1",
        "status": "active",
        "current_period_start": now - 60,
        "current_period_end": now + 86400 * 30,
        "items": {
            "data": [{"price": {"id": "price_launch_safe_monthly"}, "quantity": 1}]
        },
    }
    sub_evt = json.dumps(
        {
            "id": "evt_harness_sub",
            "created": now + 1,
            "type": "customer.subscription.created",
            "data": {"object": sub_obj},
        }
    ).encode()
    ok_sub, _ = _loopback_post(
        port,
        "/stripe-webhook",
        sub_evt,
        {"Stripe-Signature": _stripe_sig_header(sub_evt, config.webhook_secret, now)},
    )
    keys = list(server.state._data.get("license_keys", {}))
    license_key = keys[0] if keys else ""
    act_status, act_body = _loopback_post(
        port, "/activate", json.dumps({"license_key": license_key}).encode(), {}
    )
    seat = (
        receipts.verify_entitlement_envelope(
            act_body["envelope"], trust_root=config.effective_trust_root()
        )
        if act_status == 200
        else None
    )
    del_evt = json.dumps(
        {
            "id": "evt_harness_del",
            "created": now + 2,
            "type": "customer.subscription.deleted",
            "data": {"object": sub_obj},
        }
    ).encode()
    ok_del, _ = _loopback_post(
        port,
        "/stripe-webhook",
        del_evt,
        {"Stripe-Signature": _stripe_sig_header(del_evt, config.webhook_secret, now)},
    )
    revoked_status, _ = _loopback_post(
        port, "/activate", json.dumps({"license_key": license_key}).encode(), {}
    )
    return {
        "bad_webhook_signature_rejected": bad_status in {400, 401},
        "checkout_webhook_accepted": ok_checkout == 200,
        "subscription_mint_accepted": ok_sub == 200,
        "license_activation_verified": act_status == 200
        and seat is not None
        and seat.subject == "buyer@example.test",
        "revocation_fails_closed": ok_del == 200 and revoked_status == 409,
    }


def verify_commerce_redemption_harness() -> dict[str, Any]:
    """Run an isolated loopback Stripe-webhook -> activate -> Ed25519 verify -> revoke proof."""

    with tempfile.TemporaryDirectory() as td:
        config = _make_harness_config(Path(td))
        server = EntitlementHTTPServer(config)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            checks = _run_harness_roundtrip(server.server_port, server, config)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
    return {
        "schema": COMMERCE_HARNESS_SCHEMA,
        "passed": all(checks.values()),
        "checks": checks,
        "live_stripe_charge_verified": False,
        "live_operator_steps": [
            "Complete one live $1 Stripe checkout against the deployed production webhook.",
            "Collect the one-time key on /delivery.html and verify replay returns HTTP 409.",
            "Run `factory commercial refresh` with the collected key and confirm active seat status.",
        ],
    }


def _watch_verdict(
    status: int | None, error: str | None, commit: str | None
) -> tuple[str, str]:
    suffix = f" after commit {commit}" if commit else ""
    if error or status is None:
        return (
            "down",
            f"Your app could not be reached{suffix}: {error or 'connection failed'}",
        )
    if status >= 500:
        return "down", f"Your app returned a server error (HTTP {status}){suffix}"
    if status >= 400:
        return "degraded", f"Your app returned HTTP {status}{suffix}"
    return "healthy", f"Your app is up and responding (HTTP {status})"


def post_launch_watch_snapshot(
    url: str,
    *,
    last_commit: str | None = None,
    timeout_s: float = 4.0,
    opener: Any = None,
) -> dict[str, Any]:
    """Read-only post-launch HTTP availability check with plain-English change attribution."""
    import urllib.error
    import urllib.parse
    import urllib.request

    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Watch URL must be an explicit http:// or https:// address.")
    fetch = opener or urllib.request.urlopen
    t0 = time.monotonic()
    status: int | None = None
    error: str | None = None
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "CodeFactory-PostLaunchWatch/1.0"}, method="GET"
        )
        with fetch(req, timeout=max(0.5, min(float(timeout_s), 15.0))) as resp:
            status = int(getattr(resp, "status", 200))
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
    except Exception as exc:
        error = type(exc).__name__
    latency_ms = round((time.monotonic() - t0) * 1000, 1)
    verdict, headline = _watch_verdict(status, error, last_commit)
    return {
        "schema": POST_LAUNCH_WATCH_SCHEMA,
        "url": url,
        "last_commit": last_commit,
        "verdict": verdict,
        "headline": headline,
        "http_status": status,
        "latency_ms": latency_ms,
        "what_we_checked": [
            f"Sent one read-only HTTP GET request to {parsed.netloc}{parsed.path or '/'}."
        ],
        "what_we_could_not_check": [
            "Single HTTP check does not click authenticated flows or capture client-side JS runtime exceptions."
        ],
        "authority": {"read_only": True, "auto_rollback": False, "deploy": False},
    }
