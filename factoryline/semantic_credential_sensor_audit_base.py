"""Lower-layer helpers re-exported by :mod:`factoryline.semantic_credential_sensor`."""

from __future__ import annotations

import ast


def _security_source_path(index, module):
    """Resolve an already captured module by identity, caching only its path map."""
    snapshots = getattr(index, "snapshots", None)
    if not isinstance(snapshots, dict) or not isinstance(module, ast.Module):
        return None
    cache = getattr(index, "_finite_capture_module_paths", None)
    if cache is None:
        cache = {id(tree): path for path, tree in snapshots.items()}
        index._finite_capture_module_paths = cache
    path = cache.get(id(module))
    return path if path is not None and snapshots.get(path) is module else None


def _security_helper_source_context(call, function):
    from . import security_effect_audit as flow

    module = flow._security_module_scope(getattr(call, "_security_lexical_scope", None))
    index = getattr(module, "_security_source_model", None)
    return module, index, _security_source_path(index, module)
