"""Lower-layer helpers re-exported by :mod:`factoryline.captured_security_audit`."""

from .runtime_integrity_audit_base import _late_module
import ast


def _native_span(node):
    span = [
        getattr(node, key, None)
        for key in ("lineno", "col_offset", "end_lineno", "end_col_offset")
    ]
    if (
        any(type(value) is not int for value in span)
        or span[0] < 1
        or min(span[1], span[3]) < 0
        or tuple(span[:2]) > tuple(span[2:])
    ):
        return None
    return span


def _captured_named_provider_unchanged(
    index, owner, name, providers=(), *, readonly_argument=None, readonly_nodes=()
):
    audit = _late_module("review_audits")
    from .credential_role_constructor_provider_audit_base import (
        _captured_terminal_provider_mutation,
    )
    from .runtime_integrity_audit_base import _conditional_module_name

    paths = index.module_paths()
    if paths is None:
        return False
    bindings = [
        (_conditional_module_name(module) + "." + name, (owner, name))
        for module, path in paths.items()
        if path == owner
    ]
    if not bindings:
        return False
    canonical, local = bindings[0]
    return not _captured_terminal_provider_mutation(
        index,
        audit,
        canonical,
        local_binding=local,
        additional_bindings=(
            *bindings[1:],
            *((provider, None) for provider in providers),
        ),
        readonly_argument=readonly_argument,
        readonly_nodes=readonly_nodes,
    )


def _captured_call_provider(call, aliases, source, path):
    """Resolve one imported callable only when its lexical root stays unshadowed."""
    audit = _late_module("review_audits")
    from .credential_role_constructor_provider_audit_base import (
        _presentation_provider_shadow,
    )
    from .pytest_collection_audit_base import _root_name
    from .review_integrity_audit_base import _canonical

    root = _root_name(call.func)
    if not root or _presentation_provider_shadow(call.func, root, source, path, audit):
        return None
    return _canonical(call, aliases)


def _text_binding_reads(source, symbols, selected, name):
    from .credential_role_identity_effects_audit_base import _enclosing_function
    from .pytest_collection_audit_base import _app_source_symbol

    reads = set()
    for path, tree in source.snapshots.items():
        if not source.validate(path):
            return None
        parents = source.parents[path]
        for ref in ast.walk(tree):
            candidate = (
                ref.id if isinstance(ref, ast.Name) else getattr(ref, "attr", "")
            )
            if (name is not None and candidate != name) or not isinstance(
                getattr(ref, "ctx", None), ast.Load
            ):
                continue
            if (
                _app_source_symbol(
                    symbols, path, ref, _enclosing_function(ref, parents)
                )
                == selected
            ):
                reads.add(ref if name is not None else (ref, path))
    return reads
