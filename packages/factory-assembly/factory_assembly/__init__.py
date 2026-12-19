"""Offer a rechecking handoff. A status view is never execution evidence."""

import re
from factory_core.contracts import auto_audit_status


def next_step(root, feature):
    row = auto_audit_status(root)
    ready = (
        row["state"] == "PASS"
        and row.get("scope") == "staged"
        and row.get("files", 0) > 0
        and row.get("security_findings") == 0
        and not row.get("surviving_mutants")
        and row.get("assembly") is None
        and row.get("receipt_sha256")
        and isinstance(feature, str)
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", feature)
    )
    return {
        "command": ["factoryd", "--once", "--assemble", feature] if ready else None,
        "approval": False,
        "status": row,
    }
