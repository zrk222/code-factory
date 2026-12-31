from __future__ import annotations

import gzip
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory, gettempdir

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py
from setuptools.command.egg_info import egg_info as _egg_info, write_file
from setuptools.command.sdist import sdist as _sdist
from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel

PACKAGE = "factoryline"


def source_commit() -> str | None:
    root = Path(__file__).resolve().parent
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except OSError:
        return None
    commit = result.stdout.strip()
    return commit if result.returncode == 0 and len(commit) == 40 else None


def write_provenance(path: Path, commit: str | None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        '"""Generated build provenance. Do not edit.\n\n'
        "This file is rewritten while creating source distributions from a Git checkout.\n"
        '"""\n\n'
        f"SOURCE_COMMIT = {commit!r}\n",
        encoding="utf-8",
    )


def _source_member(name: str) -> bool:
    path = Path(name)
    if "__pycache__" in path.parts or path.suffix.lower() in {".pyc", ".pyo", ".pyd"}:
        return False
    # Retain public summaries and receipts, but omit these archived raw inputs.
    if path.parent == Path("docs/evidence") and path.name in {
        "label-packet-exposed-20261125.json",
        "recall-exposed-replay-index-20261126.json",
    }:
        return False
    return not (
        path.parts[:2] == ("docs", "evidence")
        and path.name.startswith("recall-evaluation-")
        and path.suffix == ".json"
    )


class egg_info(_egg_info):
    def find_sources(self):
        """Keep optional local caches and raw evaluations out of both build passes."""
        super().find_sources()
        files = self.filelist.files
        selected = [name for name in files if _source_member(name)]
        if len(selected) != len(files):
            files[:] = selected
            write_file(
                Path(self.egg_info) / "SOURCES.txt",
                [Path(name).as_posix() for name in selected],
            )


class build_py(_build_py):
    def run(self) -> None:
        super().run()
        commit = source_commit()
        if commit:
            write_provenance(
                Path(self.build_lib) / PACKAGE / "_build_provenance.py", commit
            )


def _source_header(member: tarfile.TarInfo) -> tarfile.TarInfo:
    """Keep file modes and content, without per-file PAX timestamps or host IDs."""
    member.mtime = member.uid = member.gid = 0
    member.uname = member.gname = ""
    return member


class sdist(_sdist):
    def make_archive(
        self, base_name, format, root_dir=None, base_dir=None, owner=None, group=None
    ):
        """Build the default source archive with stable tar and gzip headers."""
        if (
            format != "gztar"
            or root_dir
            or not base_dir
            or owner
            or group
            or self.dry_run
        ):
            return super().make_archive(
                base_name, format, root_dir, base_dir, owner, group
            )
        output = Path(f"{base_name}.tar.gz")
        output.parent.mkdir(parents=True, exist_ok=True)
        with gzip.GzipFile(output, "wb", compresslevel=9, mtime=0) as stream:
            with tarfile.open(fileobj=stream, mode="w") as archive:
                archive.add(base_dir, filter=_source_header)
        return str(output)

    def make_release_tree(self, base_dir: str, files: list[str]) -> None:
        super().make_release_tree(base_dir, files)
        write_provenance(
            Path(base_dir) / PACKAGE / "_build_provenance.py", source_commit()
        )


class bdist_wheel(_bdist_wheel):
    def run(self) -> None:
        """Never resurrect deleted source or data from previous build outputs."""
        # setuptools expands {variables} and $names in install.root. Keep a
        # literal, private relative path if TEMP contains that syntax.
        local = any(char in gettempdir() for char in "{}$")
        with TemporaryDirectory(
            prefix="factoryline-wheel-", dir="." if local else None
        ) as scratch:
            stage = Path(scratch).name if local else scratch
            command = self.reinitialize_command("build", reinit_subcommands=True)
            command.build_base = str(Path(stage) / "build")
            for option in (
                "build_lib",
                "build_purelib",
                "build_platlib",
                "build_temp",
                "build_scripts",
            ):
                setattr(command, option, None)
            self.bdist_dir = str(Path(stage) / "wheel")
            self.skip_build = False
            super().run()


setup(
    cmdclass={
        "egg_info": egg_info,
        "build_py": build_py,
        "sdist": sdist,
        "bdist_wheel": bdist_wheel,
    }
)
