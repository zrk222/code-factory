"""Build provenance, legacy CLI entry point, and source evidence compatibility."""

from __future__ import annotations

import subprocess as subprocess

from . import __version__ as __version__
from ._build_provenance import SOURCE_COMMIT as SOURCE_COMMIT
from .protocol import _build_hash as _build_hash
from .protocol import _emit_version as _emit_version
from .protocol import _source_commit as _source_commit
from .protocol import provenance as provenance


def main(argv=None) -> int:
    """Keep the previous launcher callable for existing integrations."""
    from .cli_bootstrap import main as bootstrap_main

    return bootstrap_main(argv)


def __getattr__(name: str):
    from . import source_provenance

    if name == "__all__":
        return [key for key in __dir__() if not key.startswith("_")]
    return getattr(source_provenance, name)


def __dir__():
    from . import source_provenance

    return sorted(set(globals()).union(vars(source_provenance)))
