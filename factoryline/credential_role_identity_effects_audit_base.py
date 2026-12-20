"""Lower-layer helpers re-exported by :mod:`factoryline.credential_role_identity_effects`."""

from .runtime_integrity_audit_base import _late_module
import ast
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from .import_context_audit_base import bind_fingerprint_epoch


@dataclass(frozen=True)
class ResolvedIdentityCall:
    """Captured callee with an exact formal-to-call-expression mapping."""

    function: ast.FunctionDef | ast.AsyncFunctionDef
    path: object
    arguments: Mapping[str, ast.expr]
    negative_binding_closed: bool = False
    negative_binding_check: Callable[[], bool] | None = None


def source_symbol_index(index):
    """Reuse the captured symbol/import wrapper across source-owned consumers."""
    wrapper = getattr(index, "_identity_symbol_index", None)
    if wrapper is None:
        module_paths = index.module_paths()
        if module_paths is None:
            return None
        wrapper = {
            "source": index,
            "modules": index.snapshots,
            "module_paths": module_paths,
            "imports": {},
            "profiles": {},
        }
        index._identity_symbol_index = wrapper
    return wrapper


def resolve_source_identity_call(
    call, path, index, *, lexical_scope=None, defer_negative_binding=False
):
    """Resolve one exact captured import/re-export and bind its source signature."""
    wrapper = _source_identity_call_context(call, path, index)
    if wrapper is None:
        return None
    from .pytest_collection_audit_base import _app_source_symbol
    from .credential_role_constructor_provider_audit_base import _scope_scope_bindings

    audit = _late_module("review_audits")

    lexical_scope = lexical_scope or _scope_scope_bindings(
        call, index.parents[path], None
    )
    if isinstance(lexical_scope, ast.Lambda) or _source_call_head_shadowed(
        call, index, path, audit
    ):
        return None
    provider_chain = []
    selected = _app_source_symbol(
        wrapper, path, call.func, lexical_scope, provider_chain=provider_chain
    )
    if selected is None:
        return None
    callee_path, function = selected
    if not _source_identity_function_supported(function):
        return None
    arguments = _bind_source_identity_call(call, index, callee_path, function)
    if arguments is None:
        return None
    from .pytest_collection_audit_base import _app_expression_name, _django_name

    providers = _source_identity_provider_bindings(
        wrapper,
        path,
        call.func,
        lexical_scope,
        callee_path,
        function,
        provider_chain,
        _app_expression_name,
        _django_name,
    )
    check_binding = _source_identity_binding_check(
        index,
        call,
        path,
        callee_path,
        function,
        providers,
        audit,
        defer_negative_binding,
    )

    if defer_negative_binding:
        return ResolvedIdentityCall(
            function, callee_path, arguments, negative_binding_check=check_binding
        )
    return ResolvedIdentityCall(
        function, callee_path, arguments, negative_binding_closed=check_binding()
    )


def _source_identity_binding_check(
    index, call, path, callee_path, function, providers, audit, deferred
):
    provider = _late_module("credential_role_constructor_provider")

    terminal_provider_mutation = provider._captured_terminal_provider_mutation

    def generation():
        return (
            index.root,
            frozenset(index.source_bytes),
            frozenset(index.inventory),
            tuple(
                (
                    p,
                    tree,
                    index.source_bytes.get(p),
                    index.inventory.get(p),
                    getattr(tree, "_oracle_source_sha256", None),
                )
                for p, tree in index.snapshots.items()
            ),
        )

    captured_generation = generation() if deferred else None
    captured_trees = {
        p: audit._oracle_tree_fingerprint(index.snapshots[p])
        for p in {path, callee_path}
    }

    def check_binding():
        if captured_generation is not None and _source_identity_generation_changed(
            index,
            path,
            callee_path,
            call,
            function,
            audit,
            generation,
            captured_generation,
            captured_trees,
        ):
            return False
        if not all(provider is not None for provider, _, _ in providers):
            return False
        if (
            provider._captured_terminal_provider_mutation
            is not terminal_provider_mutation
        ):
            return False
        bindings = tuple(
            (provider, (owner_path, name))
            for provider, owner_path, name in sorted(providers)
        )
        return not terminal_provider_mutation(
            index,
            audit,
            bindings[0][0],
            local_binding=bindings[0][1],
            additional_bindings=bindings[1:],
        )

    return bind_fingerprint_epoch(check_binding)


def _source_identity_generation_changed(
    index,
    path,
    callee_path,
    call,
    function,
    audit,
    generation,
    captured_generation,
    captured_trees,
):
    return (
        generation() != captured_generation
        or any(
            audit._oracle_tree_fingerprint(index.snapshots[p]) != digest
            for p, digest in captured_trees.items()
        )
        or not index.validate(path)
        or not index.validate(callee_path)
        or id(function) not in index.parents[callee_path]
        or id(call) not in index.parents[path]
    )


def _source_identity_call_context(call, path, index):
    if not isinstance(call, ast.Call) or not index.validate(path):
        return None
    return source_symbol_index(index)


def _bind_source_identity_call(call, index, callee_path, function):
    if (
        not index.validate(callee_path)
        or id(function) not in index.parents[callee_path]
    ):
        return None
    from .review_integrity_audit_base import bind_source_call

    try:
        return bind_source_call(call, function, apply_defaults=True)
    except (TypeError, ValueError):
        return None


def _source_call_head_shadowed(call, index, path, audit):
    from .credential_role_constructor_provider_audit_base import (
        _presentation_provider_shadow,
    )

    head = call.func
    while isinstance(head, ast.Attribute):
        head = head.value
    return isinstance(head, ast.Name) and _presentation_provider_shadow(
        call, head.id, index, path, audit
    )


def _source_identity_function_supported(function):
    return (
        isinstance(function, ast.FunctionDef)
        and not function.decorator_list
        and function.args.vararg is None
        and function.args.kwarg is None
    )


def _source_identity_provider_bindings(
    wrapper,
    path,
    func,
    scope,
    callee_path,
    function,
    chain,
    expression_name,
    django_name,
):
    canonical = expression_name(wrapper, path, func, scope)
    if canonical is None and chain and isinstance(func, ast.Name):
        # The symbol resolver also admits exact local declarations, which have
        # no import alias. Its first verified edge names that local binding.
        canonical = chain[0][0]
    return {
        (canonical, callee_path, function.name),
        *chain,
        *(
            (django_name(wrapper, owner_path) + "." + name, owner_path, name)
            for _, owner_path, name in chain
        ),
    }


def _immutable_default(node, depth=0):
    if depth >= 8:
        return False
    if isinstance(node, ast.Constant):
        return type(node.value) in (
            type(None),
            bool,
            int,
            float,
            complex,
            str,
            bytes,
            type(Ellipsis),
        )
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Mult)
        and isinstance(node.left, ast.Constant)
        and type(node.left.value) is bytes
        and isinstance(node.right, ast.Constant)
        and type(node.right.value) is int
        and 0 <= node.right.value <= 4096
        and len(node.left.value) * node.right.value <= 65536
    ):
        return True
    return (
        isinstance(node, ast.Tuple)
        and len(node.elts) <= 64
        and all(_immutable_default(item, depth + 1) for item in node.elts)
    )


def _definition_effects_unknown(node, *, allowed_decorators=()):
    if isinstance(node, ast.ClassDef):
        return True
    if isinstance(node, ast.GeneratorExp):
        if not node.generators or node.generators[0].is_async:
            return True
        value = node.generators[0].iter
        return not _immutable_default(value) or (
            isinstance(value, ast.Constant) and type(value.value) not in (str, bytes)
        )
    args = node.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    params.extend(arg for arg in (args.vararg, args.kwarg) if arg)
    decorators = getattr(node, "decorator_list", [])
    return bool(
        any(item not in allowed_decorators for item in decorators)
        or any(not _immutable_default(value) for value in args.defaults)
        or any(
            value is not None and not _immutable_default(value)
            for value in args.kw_defaults
        )
        or getattr(node, "returns", None)
        or getattr(node, "type_params", ())
        or any(arg.annotation for arg in params)
    )


def _enclosing_function(node, parents):
    current = node
    while current is not None:
        current = parents.get(id(current))
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current
        if isinstance(current, ast.ClassDef):
            return None
    return None


def _argument_names(function):
    args = function.args
    result = {arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    if args.vararg:
        result.add(args.vararg.arg)
    if args.kwarg:
        result.add(args.kwarg.arg)
    return result
