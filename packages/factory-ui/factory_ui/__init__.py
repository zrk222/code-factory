"""A terminal view of the daemon status with staged failures kept visible."""

from pathlib import Path
from factory_core.contracts import auto_audit_status


def summary(root):
    status = auto_audit_status(root)
    rows = [status]
    if "staged" in status:
        rows.insert(0, status["staged"])
    return " | ".join(
        f"{row.get('scope', 'audit')} {row['state']} · "
        f"files {row.get('files', '—')} · findings {row.get('security_findings', '—')}"
        for row in rows
    )


def main():
    print(summary(Path.cwd()))
