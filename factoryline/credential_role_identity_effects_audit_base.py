"""Lower-layer helpers re-exported by :mod:`factoryline.credential_role_identity_effects`."""

from .late_binding_audit_base import _late_module
import ast
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from .import_context_audit_base import bind_fingerprint_epoch
from itertools import islice
from dataclasses import field as _dataclass_field
from .credential_role_constructor_provider_audit_base import binding_occurrences
from . import credential_role_constructor_provider_audit_base as _scope_bindings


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


@dataclass(frozen=True)
class SourceFieldLiteral:
    """Captured literal; caller proves current contents, ownership and no escape."""

    path: object
    value: ast.expr


@dataclass(frozen=True)
class IdentityEffectSummary:
    """May-effects; field writes do not change class identity."""

    status: str
    class_writes: tuple[str, ...] = ()
    escapes: tuple[str, ...] = ()
    unknowns: tuple[str, ...] = ()
    field_writes: tuple[str, ...] = ()
    field_transfers: tuple["IdentityFieldTransfer", ...] = ()
    role_events: tuple["IdentityEffectEvent", ...] = ()
    return_values: tuple["IdentityReturnProjection", ...] = ()
    return_status: str = "UNKNOWN"

    @property
    def preserves_class_identity(self):
        """Report preserved class identity only for the no-class-effect summary status."""
        return self.status == "NO_CLASS_EFFECT"


@dataclass(frozen=True)
class _Value:
    roots: frozenset[str] = frozenset()
    items: tuple[tuple[object, "_Value"], ...] = ()
    class_roots: frozenset[str] = frozenset()
    unknown: bool = False
    content_unknown: bool = False
    inert_kind: str | None = None
    scalar_kind: str | None = None
    trace: tuple[tuple[object, ...], ...] = ()
    container_id: str | None = None
    _exact_scalar: tuple = _dataclass_field(default=(), repr=False)


@dataclass(frozen=True)
class IdentityReturnProjection:
    """One source-bound possible return value; it does not replace return effects."""

    path: object
    source_span: tuple[object, ...]
    value: _Value


@dataclass(frozen=True)
class IdentityFieldTransfer:
    """Captured assignment from tracked source roots into one receiver field."""

    path: object
    target_root: str
    target_field: str
    source_roots: tuple[str, ...]
    statement: ast.AST
    value: ast.expr
    unconditional: bool


@dataclass(frozen=True)
class IdentityEffectEvent:
    """Root-attributed source event; descriptive evidence, not benign-use proof."""

    kind: str
    roots: tuple[str, ...]
    source_span: tuple[object, ...]
    relevant: str | None = None
    receiver_roots: tuple[str, ...] = ()
    uncertain: bool = False


@dataclass
class _Effects:
    class_writes: set[str] = _dataclass_field(default_factory=set)
    escapes: set[str] = _dataclass_field(default_factory=set)
    unknowns: set[str] = _dataclass_field(default_factory=set)
    field_writes: set[str] = _dataclass_field(default_factory=set)
    field_transfers: list[IdentityFieldTransfer] = _dataclass_field(
        default_factory=list
    )
    role_events: list[IdentityEffectEvent] = _dataclass_field(default_factory=list)
    record_role_events: bool = False
    return_values: list[IdentityReturnProjection] = _dataclass_field(
        default_factory=list
    )
    return_status: str = "UNKNOWN"

    def merge(self, other, *, include_returns=False):
        """Merge class writes, escapes, unknowns, and field writes from another effect accumulator."""
        for name in ("class_writes", "escapes", "unknowns", "field_writes"):
            getattr(self, name).update(getattr(other, name))
        self.field_transfers.extend(other.field_transfers)
        if include_returns:
            self.return_values.extend(other.return_values)
            self.return_status = other.return_status
        if self.record_role_events:
            self.role_events.extend(other.role_events)

    def freeze(self):
        """Freeze effect sets into a deterministically sorted summary, prioritizing unknowns, then writes, then escapes."""
        status = (
            "UNKNOWN"
            if self.unknowns
            else "CLASS_WRITE"
            if self.class_writes
            else "ESCAPE"
            if self.escapes
            else "NO_CLASS_EFFECT"
        )
        fields = ("class_writes", "escapes", "unknowns", "field_writes")
        return IdentityEffectSummary(
            status,
            *(tuple(sorted(getattr(self, name))) for name in fields),
            tuple(self.field_transfers),
            tuple(
                sorted(
                    set(self.role_events),
                    key=lambda event: (
                        repr(event.source_span),
                        event.kind,
                        event.relevant or "",
                        event.roots,
                        event.receiver_roots,
                        event.uncertain,
                    ),
                )
            )
            if self.record_role_events
            else (),
            tuple(self.return_values),
            self.return_status,
        )


def _event_span(path, node):
    return (
        str(path) if path is not None else None,
        getattr(node, "lineno", None),
        getattr(node, "col_offset", None),
        getattr(node, "end_lineno", None),
        getattr(node, "end_col_offset", None),
    )


def _add_role_event(
    effects,
    kind,
    roots,
    path,
    node,
    relevant=None,
    *,
    receiver_roots=(),
    uncertain=False,
):
    if effects is None or not effects.record_role_events:
        return
    roots = tuple(sorted(set(roots)))
    receivers = tuple(sorted(set(receiver_roots)))
    if roots or receivers or uncertain:
        effects.role_events.append(
            IdentityEffectEvent(
                kind, roots, _event_span(path, node), relevant, receivers, uncertain
            )
        )


CallResolver = Callable[[ast.Call, object], ResolvedIdentityCall | None]


def contains_tracked(value):
    """Report whether an identity value contains any tracked roots, uncertainty, or nested items."""
    return bool(
        value.roots
        or value.class_roots
        or value.unknown
        or value.content_unknown
        or value.items
    )


def tracked_roots(value):
    """Collect direct and recursively nested tracked roots from an identity value."""
    roots = set(value.roots | value.class_roots)
    for _, item in value.items:
        roots.update(tracked_roots(item))
    return roots


def _has_unknown_content(value):
    return bool(
        value.unknown
        or value.content_unknown
        or any(_has_unknown_content(item) for _, item in value.items)
    )


def maps_each_actual_once(actuals, arguments):
    """Confirm each resolved formal maps to one distinct actual expression by AST identity."""
    expressions = tuple(arguments.values())
    return all(isinstance(expr, ast.expr) for expr in expressions) and sorted(
        map(id, expressions)
    ) == sorted(map(id, actuals))


_UNKNOWN_KEY = object()


_SCALAR_KINDS = {str: "text", bytes: "bytes", bool: "boolean", int: "integer"}


_GUARD_SCALAR_TYPES = frozenset({str, bytes, bool, int, float, type(None)})


def _bounded_guard_scalar(value):
    kind = type(value)
    if kind not in _GUARD_SCALAR_TYPES:
        return False
    if kind is str or kind is bytes:
        return len(value) <= 4096
    if kind is int:
        return value.bit_length() <= 4096
    if kind is float:
        return value == value and value != float("inf") and value != float("-inf")
    return True


def _validated_exact_scalar(value, *, as_truth=False):
    if as_truth and value.inert_kind in {"dict", "list", "tuple"}:
        if not value.container_id or value.class_roots or _has_unknown_content(value):
            return ()
        return (bool(value.items),)
    scalar = value._exact_scalar
    if type(scalar) is tuple and len(scalar) == 1 and _bounded_guard_scalar(scalar[0]):
        return scalar
    return ()


def _unknown_value(value, reason):
    items = tuple((key, _unknown_value(item, reason)) for key, item in value.items)
    trace = (*value.trace, (reason, (), ""))
    return _Value(
        roots=value.roots,
        items=items,
        class_roots=value.class_roots,
        unknown=True,
        content_unknown=True,
        inert_kind=value.inert_kind,
        scalar_kind=value.scalar_kind,
        trace=trace[-64:],
        container_id=value.container_id,
    )


def _value_container_ids(value):
    result = {value.container_id} if value.container_id else set()
    for _, item in value.items:
        result.update(_value_container_ids(item))
    return result


def _container_value_shape(value):
    return (
        value.container_id,
        tuple((key, _container_value_shape(item)) for key, item in value.items),
    )


def join_identity_values(values, *, max_states=512, max_depth=32):
    """Join bounded may-values recursively without dropping nested origins."""
    values = tuple(values)
    if not values:
        return _Value(unknown=True, content_unknown=True)
    if len(values) > max_states or any(
        not isinstance(value, _Value) for value in values
    ):
        possible = [value for value in values if isinstance(value, _Value)]
        return _Value(
            roots=frozenset().union(*(tracked_roots(value) for value in possible)),
            class_roots=frozenset().union(*(value.class_roots for value in possible)),
            unknown=True,
            content_unknown=True,
        )
    return _join_identity_values(values, [0], max_states, max_depth, 0)


def _join_identity_values(selected, states, max_states, max_depth, depth):
    states[0] += 1
    roots = frozenset().union(*(value.roots for value in selected))
    classes = frozenset().union(*(value.class_roots for value in selected))
    if states[0] > max_states or depth > max_depth:
        return _Value(
            roots=frozenset(set().union(*(tracked_roots(value) for value in selected))),
            class_roots=classes,
            unknown=True,
            content_unknown=True,
        )
    if all(value == selected[0] for value in selected[1:]):
        value = selected[0]
        if len(value.trace) > 64:
            return _unknown_value(value, "VALUE_TRACE_BUDGET")
        if value.unknown or value.content_unknown:
            from dataclasses import replace

            return replace(value, _exact_scalar=())
        return value
    maps = [dict(value.items) for value in selected]
    keys = list(dict.fromkeys(key for mapping in maps for key in mapping))
    if len(keys) > 128:
        roots = frozenset(
            set(roots).union(*(tracked_roots(value) for value in selected))
        )
    items = [
        (
            key,
            _join_identity_values(
                [mapping[key] for mapping in maps if key in mapping],
                states,
                max_states,
                max_depth,
                depth + 1,
            ),
        )
        for key in keys[:128]
    ]
    return _joined_identity_value(selected, roots, classes, items)


def _joined_identity_value(selected, roots, classes, items):
    traces = tuple(dict.fromkeys(step for value in selected for step in value.trace))
    container_ids = {value.container_id for value in selected}
    return _Value(
        roots=roots,
        items=tuple(items),
        class_roots=classes,
        unknown=True,
        content_unknown=True,
        inert_kind=selected[0].inert_kind
        if all(value.inert_kind == selected[0].inert_kind for value in selected)
        else None,
        scalar_kind=selected[0].scalar_kind
        if all(value.scalar_kind == selected[0].scalar_kind for value in selected)
        else None,
        trace=traces[:64],
        container_id=next(iter(container_ids)) if len(container_ids) == 1 else None,
    )


def _structural_value_affected(
    name, value, mutated_ids, mutated_shapes, receiver_roots
):
    if _value_container_ids(value) & mutated_ids:
        return True
    if (
        mutated_shapes
        and value.items
        and _container_value_shape(value) in mutated_shapes
    ):
        return True
    return isinstance(name, tuple) and len(name) == 2 and name[0] in receiver_roots


def assignment_target(node):
    """Return the sole assignment target for a simple assignment or annotated assignment; reject multi-target assignments."""
    if isinstance(node, ast.Assign):
        return node.targets[0] if len(node.targets) == 1 else None
    return getattr(node, "target", None)


def nested_capture_roots(
    function, path, aliases, index, *, strict_calls=False, effects=None
):
    """Collect tracked roots captured by nested scopes and mark unresolved captures as unknown in strict mode."""
    captured, tracked = set(), set(aliases)
    for node in ast.walk(function):
        _capture_nested_scope(
            node,
            function,
            path,
            tracked,
            aliases,
            index,
            strict_calls,
            effects,
            captured,
        )
    return captured


def _capture_nested_scope(
    node, function, path, tracked, aliases, index, strict_calls, effects, captured
):
    scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    scopes += (ast.Lambda, ast.GeneratorExp)
    if node is function or not isinstance(node, scopes):
        return
    parent = index.parents[path].get(id(node))
    while parent is not None and parent is not function:
        parent = index.parents[path].get(id(parent))
    if parent is not function:
        return
    if strict_calls and _definition_effects_unknown(node):
        effects.unknowns.add("unmodeled nested definition-time effects")
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in tracked:
            roots = tracked_roots(aliases[child.id])
            captured.update(roots)
            _add_role_event(
                effects,
                "nested_capture",
                roots,
                path,
                child,
                child.id,
                uncertain=_has_unknown_content(aliases[child.id]),
            )
            if strict_calls and _has_unknown_content(aliases[child.id]):
                effects.unknowns.add("nested scope captures unresolved tracked value")


def _inert_container(node, items):
    if isinstance(node, ast.Dict) and not all(
        isinstance(key, ast.Constant) for key in node.keys
    ):
        return None
    return (
        type(node).__name__.lower()
        if all(value.inert_kind is not None for _, value in items)
        else None
    )


def _field_transfer_unconditional(source_node, function, parents):
    if parents is None:
        return False
    control = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.Try,
        ast.With,
        ast.AsyncWith,
        ast.Match,
        ast.ExceptHandler,
    )
    node = source_node
    while node is not function:
        node = parents.get(id(node))
        if node is None or isinstance(node, control):
            return False
    return True


def _ordinary_field_dispatch(function, field_name, parents):
    owner = parents.get(id(function)) if parents else None
    if not isinstance(owner, ast.ClassDef) or owner.bases:
        return False
    if any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name
        in {"__getattribute__", "__getattr__", "__setattr__", "__delattr__"}
        for node in owner.body
    ):
        return False
    for node in owner.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name == field_name and node.decorator_list:
                return False
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            target = assignment_target(node)
            if isinstance(target, ast.Name) and target.id in {field_name, "__slots__"}:
                return False
    return True


def _join_field_values(values, *, uncertain=False):
    values = tuple(values)
    if not values:
        return _Value(unknown=True)
    if not uncertain and all(value == values[0] for value in values[1:]):
        return values[0]
    roots = set().union(*(tracked_roots(value) for value in values))
    classes = set().union(*(value.class_roots for value in values))
    return _Value(
        roots=frozenset(roots),
        class_roots=frozenset(classes),
        unknown=True,
        content_unknown=any(_has_unknown_content(value) for value in values),
    )


def _field_projection_value(receiver_root, value):
    """Keep self-backreferences attributable and unresolved when read back."""
    if receiver_root not in tracked_roots(value):
        return value
    return _Value(
        roots=value.roots,
        items=value.items,
        class_roots=value.class_roots,
        unknown=True,
        content_unknown=value.content_unknown,
        inert_kind=value.inert_kind,
        scalar_kind=value.scalar_kind,
        trace=value.trace,
    )


def _passive_content_use(node, parents):
    parent = parents.get(id(node))
    if isinstance(parent, ast.Call) and parent.func is node:
        return True
    if isinstance(parent, (ast.List, ast.Tuple)) and node in parent.elts:
        return True
    if isinstance(parent, ast.Dict) and node in parent.values:
        return all(isinstance(key, ast.Constant) for key in parent.keys)
    if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
        return getattr(parent, "value", None) is node
    if isinstance(parent, ast.Expr) and parent.value is node:
        return True
    compare = node if isinstance(node, ast.Compare) else parent
    return isinstance(compare, ast.Compare) and all(
        isinstance(op, (ast.Is, ast.IsNot)) for op in compare.ops
    )


def _protocol_operands(node):
    if isinstance(node, ast.AugAssign):
        return [node.target, node.value]
    if isinstance(node, ast.BinOp):
        return [node.left, node.right]
    if isinstance(node, ast.UnaryOp):
        return [node.operand]
    if isinstance(node, ast.Compare):
        if all(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops):
            return []
        return [node.left, *node.comparators]
    if isinstance(node, ast.BoolOp):
        return node.values
    if isinstance(node, (ast.If, ast.While, ast.IfExp, ast.Assert)):
        if isinstance(node.test, ast.Compare) and all(
            isinstance(op, (ast.Is, ast.IsNot)) for op in node.test.ops
        ):
            return []
        return [node.test]
    if isinstance(node, ast.FormattedValue):
        return [node.value]
    return []


def super_reference(node):
    """Recognize a loaded AST name spelled super, without inferring its runtime binding."""
    return (
        isinstance(node, ast.Name)
        and node.id == "super"
        and isinstance(node.ctx, ast.Load)
    )


def tracks_receiver(function, aliases):
    """Check whether the function's first positional receiver is present in the tracked alias map."""
    params = [*function.args.posonlyargs, *function.args.args]
    return bool(params and params[0].arg in aliases)


def _identity_field_key_valid(key, root, literal):
    return (
        isinstance(key, tuple)
        and len(key) == 2
        and all(isinstance(item, str) and item for item in key)
        and (literal is not None or isinstance(root, str) and root)
        and key[1].isidentifier()
        and not key[1].startswith("__")
    )


def _authoritative_call_mapping(call, resolved, out, actuals):
    from .review_integrity_audit_base import bind_source_call

    receiver = (
        call.func.value
        if isinstance(call.func, ast.Attribute)
        and any(
            expression is call.func.value for expression in resolved.arguments.values()
        )
        else None
    )
    try:
        authoritative = bind_source_call(
            call, resolved.function, receiver=receiver, apply_defaults=False
        )
    except (TypeError, ValueError):
        out.unknowns.add("call does not match the captured source signature")
        return None
    if receiver is not None:
        actuals.append(receiver)
    return authoritative, actuals


def _exact_provided_mapping(arguments, function, actuals, authoritative, out):
    defaults = _declared_call_defaults(function)
    provided = {}
    for formal, expression in arguments.items():
        if any(expression is actual for actual in actuals):
            provided[formal] = expression
        elif (
            not isinstance(expression, ast.expr)
            or formal not in defaults
            or defaults[formal] is not expression
        ):
            out.unknowns.add("call mapping includes an unbound non-default expression")
            return None
    if set(provided) != set(authoritative) or any(
        provided[name] is not expression for name, expression in authoritative.items()
    ):
        return None
    return provided


def _call_has_expansion(call):
    return any(isinstance(arg, ast.Starred) for arg in call.args) or any(
        keyword.arg is None for keyword in call.keywords
    )


def _resolved_parameter_names(function):
    return {
        arg.arg
        for arg in [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
    }


def _call_actual_expressions(call):
    actuals = [*call.args, *(kw.value for kw in call.keywords)]
    if isinstance(call.func, ast.Attribute):
        actuals.append(call.func.value)
    return actuals


def _declared_call_defaults(function):
    args = function.args
    positional = [*args.posonlyargs, *args.args]
    defaults = dict(
        zip((arg.arg for arg in positional[-len(args.defaults) :]), args.defaults)
    )
    defaults.update(
        (arg.arg, value) for arg, value in zip(args.kwonlyargs, args.kw_defaults)
    )
    return defaults


def _captured_identity_call_valid(call, path, index):
    return (
        isinstance(call, ast.Call)
        and index.validate(path)
        and id(call) in index.parents[path]
    )


def _captured_argument_calls(call, path, index, out):
    selected = []
    for argument in _call_actual_expressions(call):
        if id(argument) not in index.parents[path]:
            out.unknowns.add("call actual is outside the validated source tree")
            continue
        selected.extend(
            node for node in ast.walk(argument) if isinstance(node, ast.Call)
        )
    return selected


def _source_call_summary_complete(summary):
    return not (summary.unknowns or summary.class_writes or summary.field_writes) and (
        summary.return_status == "COMPLETE" and len(summary.return_values) == 1
    )


def _source_call_effects_clear(summary, roots):
    allowed = {"return_escape", "local_alias", "local_container"}
    root_names = set().union(*(tracked_roots(value) for value in roots.values()))
    return not any(
        event.uncertain
        or (root_names.intersection(event.roots) and event.kind not in allowed)
        for event in summary.role_events
    )


def captured_function_valid(function, path, index):
    """Confirm a function node belongs to a validated captured source snapshot."""
    return bool(
        isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
        and index.validate(path)
        and any(node is function for node in ast.walk(index.snapshots[path]))
    )


def _initial_scalar_guards(function, roots):
    nodes = tuple(islice(ast.walk(function), 513))
    if len(nodes) > 512:
        return {}
    parameters = {
        arg.arg
        for arg in [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
    }
    rebound = {
        name
        for name in parameters
        if any(
            node is not function and _scope_bindings._binds(node, name)
            for node in nodes
        )
    }
    return {
        name: _validated_exact_scalar(value)[0]
        for name, value in roots.items()
        if name in parameters
        and name not in rebound
        and isinstance(value, _Value)
        and _validated_exact_scalar(value)
        and not value.unknown
        and not value.content_unknown
        and not value.roots
        and not value.class_roots
        and not value.items
    }


def exported_names(nodes):
    """Names stored outside the owning function's already-separated scope."""
    return {
        name
        for node in nodes
        if isinstance(node, (ast.Global, ast.Nonlocal))
        for name in node.names
    }


def _local_constructor(receiver, function, parents):
    if _has_nested_scope(receiver, function, parents):
        return None
    if receiver.id in _argument_names(function):
        return None
    bindings = binding_occurrences(function.body, receiver.id)
    if len(bindings) != 1 or not isinstance(bindings[0], ast.Name):
        return None
    target = bindings[0]
    statement = parents.get(id(target))
    if (
        not isinstance(statement, ast.Assign)
        or parents.get(id(statement)) is not function
    ):
        return None
    if len(statement.targets) != 1 or statement.targets[0] is not target:
        return None
    constructor = statement.value
    if not isinstance(constructor, ast.Call):
        return None
    class_name = _root_name(constructor.func)
    if class_name is None or class_name in _argument_names(function):
        return None
    if binding_occurrences(function.body, class_name):
        return None
    return constructor


def _class_binding_is_exact(
    class_ref, expression, path, index, imports, classes, function, parents
):
    return bool(
        not _outer_scope_shadows(function, expression, parents)
        and _module_binding_is_exact(
            class_ref, expression, path, index, imports, classes
        )
    )


def _module_binding_is_exact(class_ref, expression, path, index, imports, classes):
    root_name = _root_name(expression)
    if root_name is None:
        return False
    tree = index.snapshots[path]
    rows = binding_occurrences(tree.body, root_name)
    if len(rows) != 1:
        return False
    binding = rows[0]
    resolved = imports.get(path, {}).get(root_name)
    if resolved:
        expected = (
            (resolved[0], expression.attr)
            if isinstance(expression, ast.Attribute)
            else resolved
        )
        return (
            isinstance(binding, (ast.Import, ast.ImportFrom)) and expected == class_ref
        )
    return class_ref == (path, root_name) and classes.get(class_ref) is binding


def _custom_new(owner):
    return bool(binding_occurrences(owner.body, "__new__"))


def _has_nested_scope(node, function, parents, *, allow_eager=False):
    scopes = (ast.Lambda, ast.GeneratorExp)
    if not allow_eager:
        scopes += (ast.ListComp, ast.SetComp, ast.DictComp)
    current = node
    while current is not function:
        current = parents.get(id(current))
        if current is None or isinstance(current, scopes):
            return True
    return False


def _outer_scope_shadows(function, expression, parents):
    root_name = _root_name(expression)
    current = parents.get(id(function))
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if root_name in _argument_names(current):
                return True
            if binding_occurrences(current.body, root_name):
                return True
        current = parents.get(id(current))
    return False


def _root_name(expression):
    if isinstance(expression, ast.Name):
        return expression.id
    if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
        return expression.value.id
    return None


_HOOKS = (
    "__new__",
    "__getattr__",
    "__getattribute__",
    "__setattr__",
    "__delattr__",
    "__bool__",
    "__len__",
    "__class__",
)


def _function(node, parents):
    while node is not None:
        node = parents.get(id(node))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return node
        if isinstance(node, ast.ClassDef):
            return None
    return None


def _fixture_symbol(index, path, expression, function=None):
    from . import pytest_collection_audit_base as fixture

    return fixture._app_source_symbol(index, path, expression, function)


def _fixture_constant(index, path, expression, function=None):
    selected = _fixture_symbol(index, path, expression, function)
    if selected is None:
        return None
    owner_path, statement = selected
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return None
    if not isinstance(statement.value, ast.Constant):
        return None
    return owner_path, statement


def _fixture_scope(index, path, node, kind):
    current = node
    parents = index["source"].parents[path]
    while current is not None and not isinstance(current, kind):
        current = parents.get(id(current))
    return current


def _fixture_class_maps(index):
    classes, imports = {}, {}
    for path, tree in index["modules"].items():
        if not index["source"].validate(path):
            return None
        imports[path] = {}
        for owner in tree.body:
            if not isinstance(owner, ast.ClassDef):
                continue
            classes[path, owner.name] = owner
            for base in owner.bases:
                if not isinstance(base, ast.Name):
                    continue
                selected = _fixture_symbol(index, path, base)
                if selected is not None and isinstance(selected[1], ast.ClassDef):
                    if selected[0] != path:
                        imports[path][base.id] = selected[0], selected[1].name
    return classes, imports


def _django_test_consumer_record(index, path, function, call, model):
    return {
        "profile": "django_transactional_test_database",
        "source": {
            "path": index["source"].relative(path),
            "sha256": index["source"].inventory[path],
        },
        "function_span": [
            function.lineno,
            function.col_offset,
            function.end_lineno,
            function.end_col_offset,
        ],
        "effect_span": [
            call.lineno,
            call.col_offset,
            call.end_lineno,
            call.end_col_offset,
        ],
        "model_source": {
            "path": index["source"].relative(model),
            "sha256": index["source"].inventory[model],
        },
    }


def _fixture_database_is_local(databases):
    if not isinstance(databases, dict) or set(databases) != {"default"}:
        return False
    default = databases["default"]
    if (
        not isinstance(default, dict)
        or default.get("ENGINE") != "django.db.backends.sqlite3"
    ):
        return False
    if (
        set(default) - {"ENGINE", "NAME"}
        or default.get("NAME", ":memory:") != ":memory:"
    ):
        return False
    return True


def _fixture_class_binding(owner, name):
    return bool(binding_occurrences(owner.body, name))


def _fixture_testcase_owner_closed(index, path, owner):
    from . import pytest_collection_audit_base as fixture

    origin = fixture._django_name(index, path)
    if not origin:
        return False
    class_origin = f"{origin}.{owner.name}"
    for other_path, tree in index["modules"].items():
        if not index["source"].validate(other_path):
            return False
        if other_path == path and any(
            isinstance(node, ast.Name)
            and node.id == owner.name
            and isinstance(node.ctx, ast.Load)
            for node in ast.walk(tree)
        ):
            return False
        package = fixture._django_name(index, other_path).rpartition(".")[0]
        for statement in ast.walk(tree):
            if not isinstance(statement, (ast.Import, ast.ImportFrom)):
                continue
            rows = fixture._django_import_rows(statement, package)
            if rows is None or any(
                target in {origin, class_origin, f"{origin}.*"} for _, target in rows
            ):
                return False
    return True


def _fixture_create_user_provider(call):
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "create_user":
        return None
    manager = call.func.value
    if not isinstance(manager, ast.Attribute) or manager.attr != "objects":
        return None
    return manager.value


def _fixture_resolve_user_model_provider(index, path, function, provider, fixture):
    if isinstance(provider, ast.Name):
        rows = binding_occurrences(function.body, provider.id)
        if len(rows) != 1 or not isinstance(rows[0], ast.Name):
            return None
        assignment = index["source"].parents[path].get(id(rows[0]))
        if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
            return None
        if not _fixture_model_alias_closed(index, path, function, provider, assignment):
            return None
        provider = assignment.value
    if not isinstance(provider, ast.Call) or provider.args or provider.keywords:
        return None
    if (
        fixture._app_expression_name(index, path, provider.func, function)
        != "django.contrib.auth.get_user_model"
    ):
        return None
    if not _fixture_user_model_getter_use_closed(
        index, path, function, provider, fixture
    ):
        return None
    return True


def _fixture_user_model_getter_use_closed(index, path, function, selected, fixture):
    canonical = "django.contrib.auth.get_user_model"
    if (
        not isinstance(selected, ast.Call)
        or selected.args
        or selected.keywords
        or fixture._app_expression_name(index, path, selected.func, function)
        != canonical
    ):
        return False
    parents = index["source"].parents[path]
    references = []
    for node in ast.walk(function):
        if not isinstance(node, (ast.Name, ast.Attribute)):
            continue
        if not isinstance(node.ctx, ast.Load):
            continue
        if fixture._app_expression_name(index, path, node, function) != canonical:
            continue
        if (
            _fixture_scope(index, path, node, (ast.FunctionDef, ast.AsyncFunctionDef))
            is not function
        ):
            return False
        call = parents.get(id(node))
        if (
            not isinstance(call, ast.Call)
            or call.func is not node
            or call is not selected
        ):
            return False
        references.append(node)
    return len(references) == 1 and references[0] is selected.func


def _fixture_model_alias_closed(index, path, function, selected, assignment):
    """Keep a fresh model provider alias within its exact local manager-call role."""
    if (assignment.end_lineno, assignment.end_col_offset) >= (
        selected.lineno,
        selected.col_offset,
    ):
        return False
    for node in ast.walk(function):
        if (
            not isinstance(node, ast.Name)
            or node.id != selected.id
            or node is assignment.targets[0]
        ):
            continue
        if not _fixture_model_alias_use(index, path, function, node):
            return False
    return True


def _fixture_model_alias_use(index, path, function, node):
    """Reject provider writes, escapes and aliases before granting enrollment identity."""
    if (
        not isinstance(node.ctx, ast.Load)
        or _fixture_scope(index, path, node, (ast.FunctionDef, ast.AsyncFunctionDef))
        is not function
    ):
        return False
    parents = index["source"].parents[path]
    manager = parents.get(id(node))
    if not isinstance(manager, ast.Attribute) or manager.attr != "objects":
        return False
    method = parents.get(id(manager))
    if not isinstance(manager.ctx, ast.Load) or not isinstance(method, ast.Attribute):
        return False
    call = parents.get(id(method))
    return bool(
        method.attr == "create_user"
        and isinstance(method.ctx, ast.Load)
        and isinstance(call, ast.Call)
        and call.func is method
    )


def _fixture_create_user_username(call):
    args = {item.arg: item.value for item in call.keywords}
    if None in args or len(args) != len(call.keywords):
        return None
    return args.get("username") if not call.args else call.args[0]


def _fixture_imports_secret(index, path, tree, origin_path, statement, secret):
    from . import pytest_collection_audit_base as fixture

    origin_module = fixture._django_name(index, origin_path)
    for node in tree.body:
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, ast.ImportFrom) and any(
            alias.name == "*" for alias in node.names
        ):
            return True
        rows = fixture._django_import_rows(
            node, fixture._django_name(index, path).rpartition(".")[0]
        )
        for name, target in rows or ():
            if _fixture_symbol(index, path, ast.Name(id=name, ctx=ast.Load())) == (
                origin_path,
                statement,
            ) or target in {origin_module, f"{origin_module}.{secret}"}:
                return True
    return False


def _fixture_module_aliases(index, origin_path):
    from . import pytest_collection_audit_base as fixture

    origin = fixture._django_name(index, origin_path)
    aliases = {}
    for path, tree in index["modules"].items():
        package = fixture._django_name(index, path).rpartition(".")[0]
        selected = {
            name
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for name, target in (fixture._django_import_rows(node, package) or ())
            if target == origin
        }
        if any(
            isinstance(node, ast.ImportFrom)
            and any(alias.name == "*" for alias in node.names)
            for node in tree.body
        ):
            selected.add("*")
        aliases[path] = selected
    return aliases


def _fixture_module_alias_use_supported(index, path, node, aliases, secret):
    if (
        isinstance(node, ast.Name)
        and isinstance(node.ctx, ast.Load)
        and node.id == secret
        and "*" in aliases[path]
    ):
        return False
    if not (
        isinstance(node, ast.Name)
        and isinstance(node.ctx, ast.Load)
        and node.id in aliases[path]
    ):
        return True
    parent = index["source"].parents[path].get(id(node))
    return bool(
        isinstance(parent, ast.Attribute)
        and parent.value is node
        and parent.attr == secret
        and isinstance(parent.ctx, ast.Load)
    )


def _fixture_declaration_target(path, use_path, statement, node):
    if use_path != path:
        return False
    targets = (
        statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    )
    return any(node is item for target in targets for item in ast.walk(target))


def _fixture_candidate_use(use, imported_aliases, secret):
    return (
        isinstance(use, ast.Name)
        and use.id in imported_aliases | {secret}
        or isinstance(use, ast.Attribute)
        and use.attr == secret
    )


def _fixture_helper_credential_witness(index, path, helper, literal, secret, fixture):
    creation = _fixture_helper_account_creation(index, path, helper, secret, fixture)
    client = _fixture_helper_client_creation(index, path, helper, fixture)
    if creation is None or client is None:
        return None
    login = _fixture_helper_client_login(
        index, path, helper, creation, client, secret, fixture
    )
    if login is None:
        return None
    password = fixture._app_closed_consumer_uses(
        index,
        path,
        helper,
        secret,
        literal.value,
        {"credential_creation": creation, "local_client_login": login},
    )
    return (creation, client, login, password) if password is not None else None


def _fixture_helper_owner_valid(helper, owner, assignment, literal, secret):
    return (
        isinstance(helper, ast.FunctionDef)
        and isinstance(owner, ast.ClassDef)
        and not helper.decorator_list
        and _fixture_literal_binding(helper, assignment, literal, secret)
    )


def _fixture_helper_evidence_record(
    index,
    path,
    assignment,
    secret,
    owner,
    helper,
    lifecycle,
    creation,
    client,
    login,
    identifier_contract,
    account_field,
    client_field,
    password,
    fixture,
):
    source = index["source"]
    relative, digest = source.relative(path), source.inventory.get(path)
    if not isinstance(relative, str) or not isinstance(digest, str):
        return None
    return {
        "eligible": True,
        "classification": "APPLICATION_TEST_CREDENTIAL_ROLE",
        "source": relative,
        "source_sha256": digest,
        "declaration_span": fixture._evidence_node_span(assignment),
        "profile": "SOURCE_BOUND_FACTORY_TEST_AUTHORITY",
        "witness_spans": {
            "testcase": fixture._evidence_node_span(owner),
            "setup": fixture._evidence_node_span(lifecycle["setup"]),
            "helper": fixture._evidence_node_span(helper),
            "creation": fixture._evidence_node_span(creation),
            "client": fixture._evidence_node_span(client),
            "login": fixture._evidence_node_span(login),
        },
        "runtime_assurance": "INCOMPLETE",
        "transport_role": "UNASSESSED",
        "target_execution": "not_performed",
        "isolation_assurance": "UNASSESSED",
        "witness_sources": {
            "source": {
                "path": relative,
                "sha256": digest,
                "span": fixture._evidence_node_span(owner),
            },
        },
        "consumer_use_closure": {
            "schema": "factory.test-authority-consumer-closure.v1",
            "complete": True,
            "source": relative,
            "source_sha256": digest,
            "registration": lifecycle["registration"],
            "credential": password,
            "account_field": account_field,
            "client_field": client_field,
        },
    }


def _fixture_literal_binding(function, assignment, literal, secret):
    return bool(
        isinstance(assignment, ast.Assign)
        and len(assignment.targets) == 1
        and isinstance(assignment.targets[0], ast.Name)
        and assignment.targets[0].id == secret
        and assignment.value is literal
        and isinstance(literal.value, str)
        and binding_occurrences(function.body, secret) == [assignment.targets[0]]
    )


def _fixture_setup_registrations(index, path, setup, methods, fixture):
    selected, assertions = [], []
    for call in (node for node in ast.walk(setup) if isinstance(node, ast.Call)):
        member = fixture._app_member_chain(call.func)
        if member and member[0] == "self" and len(member) == 2 and member[1] in methods:
            method = methods[member[1]]
            if method is setup or call.args or call.keywords:
                return None, None
            selected.append((method, call))
        elif (
            member == ["self", "assertTrue"]
            and len(call.args) == 1
            and not call.keywords
        ):
            if not fixture._app_provider_unchanged(
                index, path, setup, "django.test.TestCase"
            ):
                return None, None
            assertions.append(call)
        else:
            return None, None
    return selected, assertions


def _fixture_helper_calls_unique(owner, selected):
    for method, call in selected:
        refs = [
            node
            for node in ast.walk(owner)
            if isinstance(node, ast.Attribute) and node.attr == method.name
        ]
        if refs != [call.func]:
            return False
    return True


def _fixture_helper_providers_clear(index, path, methods, fixture):
    providers = (
        "django.test.TestCase",
        "django.test.Client",
        "django.contrib.auth.models.User",
    )
    return all(
        fixture._app_provider_unchanged(index, path, index["modules"][path], provider)
        and all(
            fixture._app_provider_unchanged(index, path, method, provider)
            for method in methods
        )
        for provider in providers
    )


def _fixture_helper_account_creation(index, path, helper, secret, fixture):
    calls = [
        node
        for node in ast.walk(helper)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "create_superuser"
    ]
    if len(calls) != 1:
        return None
    call = calls[0]
    provider = (
        call.func.value.value if isinstance(call.func.value, ast.Attribute) else None
    )
    if (
        not isinstance(call.func.value, ast.Attribute)
        or call.func.value.attr != "objects"
        or fixture._app_expression_name(index, path, provider, helper)
        != "django.contrib.auth.models.User"
        or not fixture._app_provider_unchanged(
            index, path, helper, "django.contrib.auth.models.User"
        )
        or not fixture._app_active_call(index, path, helper, call)
    ):
        return None
    args = _fixture_user_manager_arguments(call)
    if (
        args is None
        or not _fixture_expression_is_local_literal(helper, args["password"], secret)
        or not _fixture_string_literal(index, path, helper, args["username"])
        or not _fixture_string_literal(index, path, helper, args["email"])
    ):
        return None
    assignment = index["source"].parents[path].get(id(call))
    target = (
        assignment.targets[0]
        if isinstance(assignment, ast.Assign) and len(assignment.targets) == 1
        else None
    )
    return (
        call
        if isinstance(target, ast.Attribute)
        and fixture._app_member_chain(target)[:1] == ["self"]
        else None
    )


def _fixture_user_manager_arguments(call):
    names = ("username", "email", "password")
    if _call_has_expansion(call) or len(call.args) > len(names):
        return None
    values = dict(zip(names, call.args))
    for item in call.keywords:
        if item.arg not in names or item.arg in values:
            return None
        values[item.arg] = item.value
    return values if set(values) == set(names) else None


def _fixture_expression_is_local_literal(function, expression, secret):
    if isinstance(expression, ast.Name):
        rows = binding_occurrences(function.body, expression.id)
        return (
            expression.id == secret and len(rows) == 1 and isinstance(rows[0], ast.Name)
        )
    return False


def _fixture_helper_client_creation(index, path, helper, fixture):
    calls = [
        node
        for node in ast.walk(helper)
        if isinstance(node, ast.Call)
        and fixture._app_expression_name(index, path, node.func, helper)
        == "django.test.Client"
    ]
    if len(calls) != 1 or calls[0].args or calls[0].keywords:
        return None
    assignment = index["source"].parents[path].get(id(calls[0]))
    target = (
        assignment.targets[0]
        if isinstance(assignment, ast.Assign) and len(assignment.targets) == 1
        else None
    )
    return (
        calls[0]
        if isinstance(target, ast.Attribute)
        and fixture._app_member_chain(target)[:1] == ["self"]
        else None
    )


def _fixture_helper_client_login(
    index, path, helper, creation, client, secret, fixture
):
    client_field = _fixture_assignment_field(index, path, client, fixture)
    if client_field is None:
        return None
    calls = [
        node
        for node in ast.walk(helper)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "login"
        and fixture._app_member_chain(node.func.value) == ["self", client_field]
    ]
    if len(calls) != 1:
        return None
    call, values = calls[0], _fixture_keywords(calls[0])
    created = _fixture_user_manager_arguments(creation)
    if (
        call.args
        or values is None
        or set(values) != {"username", "password"}
        or created is None
        or not _fixture_expression_is_local_literal(helper, values["password"], secret)
        or _fixture_string_literal(index, path, helper, values["username"])
        != _fixture_string_literal(index, path, helper, created["username"])
        or not fixture._app_active_call(index, path, helper, call)
    ):
        return None
    return call


def _fixture_assignment_field(index, path, call, fixture):
    assignment = index["source"].parents[path].get(id(call))
    target = (
        assignment.targets[0]
        if isinstance(assignment, ast.Assign) and len(assignment.targets) == 1
        else None
    )
    chain = fixture._app_member_chain(target) if target is not None else None
    return chain[1] if chain and chain[0] == "self" and len(chain) == 2 else None


def _fixture_same_origin(function, left, right):
    return (
        isinstance(left, ast.Name)
        and isinstance(right, ast.Name)
        and left.id == right.id
        and len(binding_occurrences(function.body, left.id)) == 1
    )


def _fixture_string_literal(index, path, function, expression):
    if isinstance(expression, ast.Name):
        rows = binding_occurrences(function.body, expression.id)
        if len(rows) != 1:
            return None
        statement = index["source"].parents[path].get(id(rows[0]))
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and statement.targets[0] is rows[0]
            and isinstance(statement.value, ast.Constant)
            and isinstance(statement.value.value, str)
        ):
            return statement.value.value
        return None
    selected = _fixture_constant(index, path, expression, function)
    if selected is None or not isinstance(selected[1].value, ast.Constant):
        return None
    value = selected[1].value.value
    return value if isinstance(value, str) else None


def _fixture_keywords(call):
    if _call_has_expansion(call):
        return None
    values = {}
    for item in call.keywords:
        if item.arg is None or item.arg in values:
            return None
        values[item.arg] = item.value
    return values


def _fixture_owned_field_reads(index, path, owner, field, target, methods, fixture):
    reads = [
        node
        for node in ast.walk(owner)
        if isinstance(node, ast.Attribute)
        and fixture._app_member_chain(node) == ["self", field]
        and isinstance(node.ctx, ast.Load)
    ]
    writes = [
        node
        for node in ast.walk(owner)
        if isinstance(node, ast.Attribute)
        and fixture._app_member_chain(node) == ["self", field]
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    if not reads or writes != [target]:
        return None
    if any(
        _fixture_scope(index, path, node, ast.FunctionDef) not in methods
        for node in (*reads, *writes)
    ):
        return None
    return reads


def _fixture_owned_field_successors(
    creation, assignment, field, reads, function, value, parents, fixture, scope_of
):
    parent = parents.get(id(value))
    if parent is assignment and value is creation:
        return tuple((scope_of(node), node) for node in reads)
    if isinstance(value, ast.Attribute) and fixture._app_member_chain(value) == [
        "self",
        field,
    ]:
        if isinstance(parent, ast.Attribute) and parent.value is value:
            return [(function, parent)]
        if isinstance(parent, ast.Call) and (
            value in parent.args or any(item.value is value for item in parent.keywords)
        ):
            return [(function, parent)]
    if isinstance(value, ast.Attribute) and fixture._app_member_chain(value)[:2] == [
        "self",
        field,
    ]:
        if isinstance(parent, ast.Call) and parent.func is value:
            return [(function, parent)]
    if (
        isinstance(value, ast.Name)
        and isinstance(parent, ast.Call)
        and (
            value in parent.args or any(item.value is value for item in parent.keywords)
        )
    ):
        return [(function, parent)]
    return None


def _fixture_account_field_consumer(index, path, creation, fixture, contract):
    field = _fixture_assignment_field(index, path, creation, fixture)
    if field is None or contract is None:
        return lambda _function, _value: None

    def consume(function, value):
        if not isinstance(value, ast.Attribute):
            return None
        chain = fixture._app_member_chain(value)
        projection = chain[-1] if chain else None
        if projection in contract["projections"] and _fixture_field_origin(
            index, path, function, value, field, fixture, projection=projection
        ):
            return value
        return None

    return consume


def _fixture_client_field_consumer(index, path, owner, helper, client, login, fixture):
    field = _fixture_assignment_field(index, path, client, fixture)

    def consume(function, value):
        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
            return None
        method = value.func.attr
        if method not in {"login", "get", "post"}:
            return None
        receiver = value.func.value
        if (
            _fixture_field_origin(index, path, function, receiver, field, fixture)
            is False
        ):
            return None
        if method == "login":
            return value if function is helper and value is login else None
        return (
            value
            if function.name.startswith("test_")
            and fixture._app_active_call(index, path, function, value)
            else None
        )

    return consume


def _fixture_field_origin(
    index, path, function, expression, field, fixture, projection=None
):
    chain = (
        fixture._app_member_chain(expression)
        if isinstance(expression, ast.Attribute)
        else None
    )
    if chain == ["self", field] and projection is None:
        return True
    if chain == ["self", field, projection] and projection is not None:
        return True
    if isinstance(expression, ast.Attribute) and isinstance(expression.value, ast.Name):
        rows = binding_occurrences(function.body, expression.value.id)
        statement = (
            index["source"].parents[path].get(id(rows[0])) if len(rows) == 1 else None
        )
        if isinstance(statement, ast.Assign):
            selected = statement.value
            if projection is not None and isinstance(selected, ast.Attribute):
                selected_chain = fixture._app_member_chain(selected)
                if selected_chain in (["self", field], ["self", field, projection]):
                    return True
            if projection is None and fixture._app_member_chain(selected) == [
                "self",
                field,
            ]:
                return True
    if isinstance(expression, ast.Name):
        rows = binding_occurrences(function.body, expression.id)
        if len(rows) != 1:
            return False
        statement = index["source"].parents[path].get(id(rows[0]))
        return isinstance(statement, ast.Assign) and _fixture_field_origin(
            index,
            path,
            function,
            statement.value,
            field,
            fixture,
            projection=projection,
        )
    return False


def _fixture_declaration_target_node(statement):
    if isinstance(statement, ast.Assign) and statement.targets:
        return statement.targets[0]
    if isinstance(statement, ast.AnnAssign):
        return statement.target
    return None


def _fixture_order_consumer_rows(index, rows):
    """Keep complete consumer rows deterministic across captured inventory order."""
    return sorted(
        rows,
        key=lambda row: (
            index["source"].relative(row[0]),
            row[1].lineno,
            row[1].col_offset,
            row[1].end_lineno,
            row[1].end_col_offset,
            row[3].lineno,
            row[3].col_offset,
            row[3].end_lineno,
            row[3].end_col_offset,
        ),
    )


def _fixture_prefix_receiver_use(parents, node):
    """Reject prefix receiver escapes, reflective access and client capability changes."""
    member = parents.get(id(node))
    if not isinstance(member, ast.Attribute) or member.value is not node:
        return False
    if member.attr.startswith("__") or not isinstance(member.ctx, ast.Load):
        return False
    selected = member
    while isinstance(parents.get(id(selected)), (ast.Attribute, ast.Subscript)):
        selected = parents[id(selected)]
        if not isinstance(selected.ctx, ast.Load):
            return False
    call = parents.get(id(selected))
    if member.attr == "client":
        return _fixture_prefix_client_call(member, selected, call)
    return not isinstance(call, ast.Call) or call.func is not selected


def _fixture_prefix_client_call(member, selected, call):
    """Recognize the modeled local Client API, without admitting stored method aliases."""
    methods = {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "login",
        "logout",
    }
    return bool(
        isinstance(selected, ast.Attribute)
        and selected.value is member
        and selected.attr in methods
        and isinstance(call, ast.Call)
        and call.func is selected
    )


def structural_value_join(values):
    """Join bounded may-values, preserving known origins/items under UNKNOWN."""
    return join_identity_values(values)


def _structural_consumer_assignments(function, name, reached, parents):
    assignments = {}
    for node in reached:
        if node.id == name:
            continue
        bindings = binding_occurrences(function.body, node.id)
        if len(bindings) != 1 or not isinstance(bindings[0], ast.Name):
            return None
        assignment = parents.get(id(bindings[0]))
        if not isinstance(assignment, (ast.Assign, ast.AnnAssign)):
            return None
        assignments[node.id] = assignment
    return assignments


def _structural_consumer_transfer(scope, node, current_parents, transform):
    parent = current_parents.get(id(node))
    if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is node:
        return None
    if isinstance(parent, ast.Attribute):
        call = current_parents.get(id(parent))
        if isinstance(call, ast.Call) and call.func is parent and transform(call):
            return [(scope, call)]
    if isinstance(parent, ast.expr) and transform(parent):
        return [(scope, parent)]
    return ()


def _structural_consumer_writes_closed(function, name, origin, assignments):
    """Nested write-only captures and namespace exports cannot disappear from a use graph."""
    targets = {name: origin}
    for key, statement in assignments.items():
        target = (
            statement.target
            if isinstance(statement, ast.AnnAssign)
            else statement.targets[0]
        )
        targets[key] = target
    for node in ast.walk(function):
        if (
            isinstance(node, (ast.Global, ast.Nonlocal))
            and set(node.names) & targets.keys()
        ):
            return False
        if (
            isinstance(node, ast.Name)
            and node.id in targets
            and isinstance(node.ctx, (ast.Store, ast.Del))
            and node is not targets[node.id]
        ):
            return False
    return True


def _module_function_binding_epoch(module):
    """Capture module bindings and code for functions and owned class methods."""
    from types import FunctionType

    from .runtime_integrity_audit_base import _owned_names

    namespace = vars(module)
    bindings = []
    for name in sorted(namespace):
        value = namespace[name]
        if isinstance(value, FunctionType):
            bindings.append(value)
        if not isinstance(value, type) or value.__module__ not in _owned_names(module):
            continue
        for method_name in sorted(vars(value)):
            descriptor = vars(value)[method_name]
            if isinstance(descriptor, (classmethod, staticmethod)):
                function = descriptor.__func__
            elif isinstance(descriptor, FunctionType):
                function = descriptor
            else:
                continue
            bindings.append(function)
    return tuple(bindings)


def _security_structural_exact_resolver(
    call,
    function,
    callee_path,
    actuals,
    source_resolved,
    negative_binding_closed,
    negative_binding_check,
    resolve_call,
):
    def exact_resolver(candidate, candidate_path):
        if candidate is call:
            return ResolvedIdentityCall(
                function,
                callee_path,
                actuals,
                negative_binding_closed=not source_resolved or negative_binding_closed,
                negative_binding_check=negative_binding_check,
            )
        return (
            resolve_call(candidate, candidate_path) if callable(resolve_call) else None
        )

    return exact_resolver


def _source_request_parent_statement(expression, function, parents):
    current = expression
    while current is not function:
        parent = parents.get(id(current))
        if (
            parent is None
            or isinstance(
                parent,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
            )
            and parent is not function
        ):
            return None
        if isinstance(parent, ast.stmt):
            return parent
        current = parent
    return None
