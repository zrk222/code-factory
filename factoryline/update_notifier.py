"""Read-only local update notifications for Code Factory clients."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import re
import sys
from pathlib import Path
from typing import Any


UPDATE_MANIFEST_SCHEMA = "factory.update-manifest.v1"
UPDATE_NOTICE_SCHEMA = "factory.update-notice.v1"
_VERSION = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:[-+][0-9A-Za-z.-]+)?$"
)


class UpdateNotifierError(ValueError):
    """Invalid or unverifiable local update metadata."""


def _version(value: object, field: str) -> tuple[int, int, int]:
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise UpdateNotifierError(f"{field} must be a semantic version like 0.46.7")
    parts = value.split("-", 1)[0].split("+", 1)[0].split(".")
    return tuple(int(part) for part in parts)  # type: ignore[return-value]


def _text(value: object, field: str, maximum: int = 300) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
        raise UpdateNotifierError(f"{field} must be bounded text")
    return value.strip()


def _digest(value: object) -> str:
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def validate_manifest(manifest: object) -> dict[str, Any]:
    """Validate a local release manifest without contacting a provider."""
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema") != UPDATE_MANIFEST_SCHEMA
    ):
        raise UpdateNotifierError(f"manifest must use {UPDATE_MANIFEST_SCHEMA}")
    channel = _text(manifest.get("channel", "stable"), "channel", 40)
    releases = manifest.get("releases")
    if not isinstance(releases, list) or not releases:
        raise UpdateNotifierError("manifest releases must be a non-empty list")
    normalized: list[dict[str, Any]] = []
    versions: dict[str, tuple[int, int, int]] = {}
    for release in releases:
        if not isinstance(release, dict):
            raise UpdateNotifierError("each release must be an object")
        version = _text(release.get("version"), "release.version", 40)
        if version in versions:
            raise UpdateNotifierError("release versions must be unique")
        versions[version] = _version(version, "release.version")
        normalized.append(
            {
                "version": version,
                "released_at": _text(
                    release.get("released_at"), "release.released_at", 80
                ),
                "summary": _text(release.get("summary"), "release.summary", 512),
            }
        )
    normalized.sort(key=lambda item: versions[item["version"]], reverse=True)
    return {
        "schema": UPDATE_MANIFEST_SCHEMA,
        "channel": channel,
        "releases": normalized,
    }


def check_for_update(
    installed_version: str, manifest: object, *, channel: str = "stable"
) -> dict[str, Any]:
    """Return a deterministic notice for the newest local release, if any."""
    installed = _text(installed_version, "installed_version", 40)
    installed_tuple = _version(installed, "installed_version")
    normalized = validate_manifest(manifest)
    if normalized["channel"] != channel:
        raise UpdateNotifierError("requested channel does not match manifest channel")
    latest = normalized["releases"][0]
    if _version(latest["version"], "release.version") <= installed_tuple:
        latest = None
    status = "UPDATE_AVAILABLE" if latest else "UP_TO_DATE"
    core = {
        "schema": UPDATE_NOTICE_SCHEMA,
        "marker": status,
        "channel": channel,
        "installed_version": installed,
        "latest_version": latest["version"] if latest else installed,
        "release": latest,
        "manifest_sha256": _digest(normalized),
        "authority": {
            "download": False,
            "install": False,
            "restart": False,
            "publish": False,
        },
        "claim_boundary": "Local manifest comparison only; no provider request, download, installation, restart, or release action ran.",
    }
    return {**core, "notice_sha256": _digest(core)}


def read_manifest(path: Path) -> dict[str, Any]:
    """Read and validate a JSON release manifest from a local path."""
    return validate_manifest(_read_json(path))


def check_manifest_file(
    installed_version: str, path: Path, *, channel: str = "stable"
) -> dict[str, Any]:
    """Load local metadata and perform a single validation for CLI and MCP."""
    return check_for_update(installed_version, _read_json(path), channel=channel)


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateNotifierError(f"unable to read update manifest: {exc}") from exc


def add_parser(sub: argparse._SubParsersAction) -> None:
    """Register the read-only local-manifest update command."""
    parser = sub.add_parser(
        "update",
        help="check a local release manifest for an update (update-check asks PyPI)",
    )
    parser.add_argument(
        "--manifest",
        default=".factory/update-manifest.json",
        help="local release JSON file (default: %(default)s)",
    )
    parser.add_argument("--installed-version")
    parser.add_argument("--channel", default="stable")
    parser.add_argument("--json", action="store_true")


def run(args: argparse.Namespace) -> int:
    """Compare the installed version with local release metadata."""
    from . import __version__

    interactive = not args.json and sys.stdout.isatty()
    try:
        notice = check_manifest_file(
            args.installed_version or __version__,
            Path(args.manifest),
            channel=args.channel,
        )
    except (UpdateNotifierError, OSError, ValueError) as exc:
        if interactive:
            print(f"UPDATE_CHECK_REFUSED  {exc}")
            print(
                "Use --manifest to select a local release JSON file. See factory update --help."
            )
            return 1
        print(
            json.dumps(
                {
                    "schema": "factory.update-notice-error.v1",
                    "marker": "UPDATE_CHECK_REFUSED",
                    "message": str(exc),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1
    if interactive:
        print(
            f"{notice['marker']}  Installed {notice['installed_version']}  "
            f"Latest applicable {notice['latest_version']}  (local check only)"
        )
    else:
        print(
            json.dumps(notice, indent=2, sort_keys=True)
            if args.json
            else notice["marker"]
        )
    return 0
