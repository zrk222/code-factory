"""Local account reads during concurrent checkout reservations."""

import sqlite3
from contextlib import closing

from test_meta_connector_api import _app, _call


def test_existing_identity_does_not_compete_with_checkout_writer(tmp_path):
    app = _app(tmp_path)
    env = {"HTTP_AUTHORIZATION": "Bearer test-token"}
    owner = app._identity(env, "cf.audit.read")
    with closing(sqlite3.connect(app.database)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        assert app._identity(env, "cf.audit.read") == owner
    assert _call(app, "DELETE", "/v1/account")[0] == "200 OK"
    assert _call(app, "GET", "/v1/account")[1]["error"]["code"] == "ACCOUNT_REVOKED"
