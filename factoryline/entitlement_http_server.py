"""Entitlement HTTP service, lazily imported so CLI help stays clean and the
entrypoint import-closure budget stays small."""

from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .cli_enterprise import (
    ServiceConfig,
    ServiceState,
    handle_stripe_event,
    verify_stripe_signature,
)

logger = logging.getLogger("factoryline.entitlement-http")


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
