"""Check built wheel and sdist contents against the release allowlist.

Usage: python scripts/check_package_contents.py DIST_DIR

Standard library only, so the package-contract job can run it on freshly
built archives before anything is installed. Adding a new top-level entry to
the sdist, or a new package to the wheel, must be a deliberate change here.
"""

from __future__ import annotations

import re
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

PROJECT = "factoryline_code_factory"
SDIST_ROOTS = frozenset(
    {
        ".zenodo.json",
        "AKU_STANDARD.md",
        "CITATION.cff",
        "LAUNCH_KIT.md",
        "LICENSE",
        "LICENSE-APACHE",
        "LICENSE-MIT",
        "MANIFEST.in",
        "NOTICE",
        "PKG-INFO",
        "PUBLICATION_GUIDE.md",
        "README.md",
        "appforge",
        "commercial-policy.v1.json",
        "deploy",
        "docs",
        "editors",
        "factory.topology.json",
        "factoryline",
        f"{PROJECT}.egg-info",
        "mcp",
        "plugins",
        "pyproject.toml",
        "scripts",
        "setup.cfg",
        "setup.py",
        "skills",
        "t3.json",
        "tests",
    }
)
WHEEL_PACKAGES = frozenset({"appforge", "factoryline"})
LICENSE_FILES = ("LICENSE", "LICENSE-APACHE", "LICENSE-MIT", "NOTICE")
FORBIDDEN_PARTS = frozenset(
    {
        "__pycache__",
        "node_modules",
        ".git",
        ".venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)
FORBIDDEN_NAME = re.compile(
    r"(?i)^(\.env(\.(?!example$)[^/]+)?|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?"
    r"|.+\.(pem|key|p12|pfx|pyc|pyo))$"
)
MAX_SDIST_BYTES = 9 * 1024 * 1024
MAX_WHEEL_BYTES = 5 * 1024 * 1024


def _hygiene(names: list[str]) -> list[str]:
    """Report cache folders, vendored dependencies and key-like files."""
    problems = []
    seen = set()
    for name in names:
        parts = name.split("/")
        if (
            "\x00" in name
            or "\\" in name
            or ":" in name
            or {"", ".", ".."}.intersection(parts)
        ):
            problems.append(f"unsafe path {name}")
        elif name.casefold() in seen:
            problems.append(f"duplicate member {name}")
        elif FORBIDDEN_PARTS.intersection(part.casefold() for part in parts):
            problems.append(f"forbidden folder in {name}")
        elif FORBIDDEN_NAME.match(parts[-1]):
            problems.append(f"forbidden file {name}")
        seen.add(name.casefold())
    return problems


def _size(path: Path, limit: int) -> list[str]:
    size = path.stat().st_size
    return [] if size <= limit else [f"{path.name} is {size} bytes, over {limit}"]


def _check_sdist(path: Path) -> list[str]:
    """Return the problems found in one source distribution."""
    prefix = path.name.removesuffix(".tar.gz") + "/"
    members, problems, files = [], [], set()
    with tarfile.open(path) as archive:
        for member in archive:
            if member.isdir() and member.name == prefix[:-1]:
                continue
            if not (member.isfile() or member.isdir()):
                problems.append(f"unsupported member {member.name}")
            if member.isfile() and member.size > 0:
                files.add(member.name)
            members.append(member.name)
    problems += [f"outside {prefix}: {n}" for n in members if not n.startswith(prefix)]
    names = [n.removeprefix(prefix) for n in members]
    roots = {name.split("/", 1)[0] for name in names}
    problems += [
        f"unexpected sdist entry {root}" for root in sorted(roots - SDIST_ROOTS)
    ]
    problems += [
        f"missing {name}" for name in LICENSE_FILES if prefix + name not in files
    ]
    return problems + _hygiene(names) + _size(path, MAX_SDIST_BYTES)


def _check_wheel(path: Path) -> list[str]:
    """Return the problems found in one wheel."""
    names, problems, files = [], [], set()
    with zipfile.ZipFile(path) as archive:
        for member in archive.infolist():
            name = member.orig_filename.removesuffix("/")
            expected = stat.S_IFDIR if member.is_dir() else stat.S_IFREG
            if stat.S_IFMT(member.external_attr >> 16) not in (0, expected):
                problems.append(f"unsupported member {name}")
            elif not member.is_dir() and member.file_size > 0:
                files.add(name)
            names.append(name)
    stem = "-".join(path.name.split("-")[:2])
    allowed = WHEEL_PACKAGES | {f"{stem}.dist-info", f"{stem}.data"}
    roots = {name.split("/", 1)[0] for name in names}
    problems += [f"unexpected wheel entry {root}" for root in sorted(roots - allowed)]
    licenses = f"{stem}.dist-info/licenses/"
    problems += [
        f"missing {licenses}{name}"
        for name in LICENSE_FILES
        if f"{licenses}{name}" not in files
    ]
    return problems + _hygiene(names) + _size(path, MAX_WHEEL_BYTES)


def check_dist(dist: Path) -> list[str]:
    """Check the single wheel and single sdist that a build left in dist."""
    wheels = sorted(dist.glob(f"{PROJECT}-*.whl"))
    sdists = sorted(dist.glob(f"{PROJECT}-*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        return [
            f"expected one wheel and one sdist, found {len(wheels)} and {len(sdists)}"
        ]
    return _check_wheel(wheels[0]) + _check_sdist(sdists[0])


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: check_package_contents.py DIST_DIR", file=sys.stderr)
        return 2
    problems = check_dist(Path(args[0]))
    for problem in problems:
        print(f"PACKAGE_CONTENTS_REJECTED: {problem}", file=sys.stderr)
    if not problems:
        print("PACKAGE_CONTENTS_OK")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
