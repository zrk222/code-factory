"""Lower-layer helpers re-exported by :mod:`factoryline.import_context`."""

from .runtime_integrity_audit_base import _late_module
from types import MappingProxyType, SimpleNamespace
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import ast
from .security_effect_audit import (
    _provider_path_conflicts,
    _binding_name as _binding_name,
    _collect_import_bound_names as _collect_import_bound_names,
    _direct_ast_children as _direct_ast_children,
    _iter_ast_nodes as _iter_ast_nodes,
    _subtree_ast_sizes as _subtree_ast_sizes,
)
import hashlib
from collections import OrderedDict, defaultdict


_FINGERPRINT_EPOCH = ContextVar("factory_structural_fingerprint_epoch", default=None)


_AST_DUMP_OPTIONS = dict.fromkeys(
    {"show_empty"} & (ast.dump.__kwdefaults__ or {}).keys(), True
)


def structural_ast_fingerprint(tree):
    """Reuse whole-module digests only inside their owned, validated batch."""
    epoch = _FINGERPRINT_EPOCH.get()
    if epoch is None or not epoch.active or type(tree) is not ast.Module:
        return _uncached_structural_ast_fingerprint(tree)
    paths = epoch.owned.get(tree)
    if paths is None:
        return _uncached_structural_ast_fingerprint(tree)
    if tree not in epoch.fingerprints:
        if not all(epoch.index.validate(path) for path in paths):
            return _uncached_structural_ast_fingerprint(tree)
        epoch.fingerprints[tree] = _uncached_structural_ast_fingerprint(tree)
    return epoch.fingerprints[tree]


def bind_fingerprint_epoch(check_binding):
    """Keep a deferred guard from borrowing another batch's cached digests."""
    epoch = _FINGERPRINT_EPOCH.get()

    def check():
        if epoch is not None:
            if not epoch.active and not epoch.state.accepted:
                return False
            if epoch.active and _FINGERPRINT_EPOCH.get() is epoch:
                return check_binding()
        token = _FINGERPRINT_EPOCH.set(None)
        try:
            return check_binding()
        finally:
            _FINGERPRINT_EPOCH.reset(token)

    if epoch is not None and epoch.active:
        from .credential_role_constructor_provider_audit_base import _helper_snapshot

        def helpers():
            return check, check_binding

        epoch.state.helper_epoch[check] = (helpers, _helper_snapshot(helpers))
    return check


def _provider_source_digest(module, data):
    """Share hashes only for exact immutable source bytes in the current owned batch."""
    epoch = _FINGERPRINT_EPOCH.get()
    if (
        epoch is not None
        and epoch.active
        and type(module) is ast.Module
        and module in epoch.owned
        and type(data) is bytes
    ):
        stored = epoch.provider_digests.get(data)
        if stored is not None:
            return stored
    return hashlib.sha256(data).hexdigest()


def provider_walk(index, tree, excluded, callback):
    """Share a module traversal only inside its validated, read-only batch."""
    epoch = _FINGERPRINT_EPOCH.get()
    if (
        epoch is None
        or not epoch.active
        or epoch.index is not index
        or tree not in epoch.owned
        or excluded
        or callback is not None
    ):
        return [node for node in ast.walk(tree) if node not in excluded]
    if tree not in epoch.provider_walks:
        epoch.provider_walks[tree] = tuple(ast.walk(tree))
    return epoch.provider_walks[tree]


def provider_imports(nodes):
    """Project only ordered import syntax. Never cache aliases or policy decisions."""
    if type(nodes) is not tuple or not nodes or type(nodes[0]) is not ast.Module:
        return nodes
    epoch = _FINGERPRINT_EPOCH.get()
    tree = nodes[0]
    if (
        not getattr(epoch, "active", False)
        or epoch.provider_walks.get(tree) is not nodes
    ):
        return nodes
    if tree not in epoch.provider_imports:
        epoch.provider_imports[tree] = tuple(
            n for n in nodes if isinstance(n, (ast.Import, ast.ImportFrom))
        )
    return epoch.provider_imports[tree]


def provider_inputs(nodes):
    """Reuse syntax indexes for exact owned walks. Re-evaluate all policy decisions."""
    from .finite_capture_audit_base import _provider_alias_bindings

    epoch = _FINGERPRINT_EPOCH.get()
    tree = nodes[0] if type(nodes) is tuple and nodes else None
    owned = (
        epoch is not None and epoch.active and epoch.provider_walks.get(tree) is nodes
    )
    if owned and tree in epoch.provider_inputs:
        return epoch.provider_inputs[tree]
    parents = {
        id(child): node for node in nodes for child in ast.iter_child_nodes(node)
    }
    bindings = _provider_alias_bindings(nodes)
    if not owned:
        return parents, bindings
    frozen = MappingProxyType(
        {name: tuple(values) for name, values in bindings.items()}
    )
    epoch.provider_inputs[tree] = MappingProxyType(parents), frozen
    return epoch.provider_inputs[tree]


def provider_registry_possible(nodes, aliases, audit, path_helpers):
    """Exclude registry paths only when a complete owned walk has no matching syntax."""
    values = tuple(value for value in aliases.values() if isinstance(value, str))
    if any(value.startswith("sys.modules") for value in values):
        return True
    if "sys" not in values:
        return False
    epoch = _FINGERPRINT_EPOCH.get()
    if not getattr(epoch, "active", False) or type(nodes) is not tuple or not nodes:
        return True
    if epoch.provider_walks.get(nodes[0]) is not nodes:
        return True
    from . import (
        credential_role_constructor_provider_audit_base as provider,
        finite_capture_audit_base as finite_capture,
    )

    resolver = getattr(audit, "_resolved_ast_name", None)
    helpers = (
        getattr(resolver, "__globals__", {}).get("_name"),
        resolver,
        finite_capture._provider_paths,
        finite_capture._provider_alias_bindings,
    )
    if not provider._same_helper_epoch(
        path_helpers, tuple(map(provider._helper_identity, helpers))
    ):
        return True
    return any(
        isinstance(node, ast.Attribute) and node.attr == "modules" for node in nodes
    )


def _owned_ast_query_nodes(epoch):
    """Build strong node membership once, enrolling every owning module path."""
    nodes = {}
    for module, paths in epoch.owned.items():
        if not all(epoch.index.validate(path) for path in paths):
            continue
        pending = [module]
        while pending:
            node = pending.pop()
            row = nodes.get(id(node))
            owners = row[1:] if row is not None else ()
            if module in owners:
                continue
            nodes[id(node)] = (node, *owners, module)
            pending.extend(ast.iter_child_nodes(node))
    return nodes


def _owned_ast_query_facts(epoch, roots, *, source=None):
    """Accept exact owned root identities, never foreign source-index authority."""
    if (
        epoch is None
        or not epoch.active
        or source is not None
        and source is not epoch.index
    ):
        return None
    if epoch.query_facts is None:
        epoch.query_facts = SimpleNamespace(
            nodes=_owned_ast_query_nodes(epoch), bindings={}, imports={}, bound_names={}
        )
    from .runtime_integrity_audit_base import _valid_owned_roots

    return epoch.query_facts if _valid_owned_roots(epoch.query_facts, roots) else None


def binding_walker_epoch():
    """Retain the existing explicit per-pass walker's dependency key semantics."""
    provider = _late_module("credential_role_constructor_provider")

    return tuple(
        (
            helper,
            getattr(helper, "__code__", None),
            id(getattr(helper, "__defaults__", None)),
        )
        for helper in (
            provider.binding_occurrences,
            provider._binding_occurrence_events,
            provider._binds,
            provider.ast.walk,
            provider.ast.iter_child_nodes,
            provider.ast.iter_fields,
        )
    ) + (provider.ast.NamedExpr, provider._SCOPES, provider._COMPREHENSIONS)


def epoch_binding_occurrences(statements, name, per_pass_facts):
    """Share ordered owned roots and immutable name results only for default None."""
    epoch = _FINGERPRINT_EPOCH.get()
    if epoch is None:
        from .runtime_integrity_audit_base import _verifier_binding_query

        return _verifier_binding_query(statements, name, per_pass_facts)
    if per_pass_facts is not None or type(name) is not str or not epoch.active:
        return statements, None
    roots = tuple(statements)
    facts = _owned_ast_query_facts(epoch, roots)
    if facts is None:
        return roots, None
    from .credential_role_constructor_provider_audit_base import (
        _binding_occurrence_events,
    )

    canonical, events, names = facts.bindings.setdefault(roots, (roots, {}, {}))
    if name not in names:
        names[name] = tuple(
            _binding_occurrence_events(canonical, name, per_pass_facts=events)
        )
    return roots, names[name]


def _bounded_dump_digest(value):
    dump = ast.dump(value, include_attributes=True, **_AST_DUMP_OPTIONS)
    return hashlib.sha256(
        b"BOUNDED_DUMP\0" + dump.encode("utf-8", "surrogatepass")
    ).digest()


def _uncached_structural_ast_fingerprint(tree):
    """Hash declared syntax with bounded per-call reuse, excluding sidecars."""
    memo, active = OrderedDict(), set()
    sizes = _subtree_ast_sizes(tree)
    frames = [
        (iter((tree,)), hashlib.sha256(b"factory.structural-ast-digest.v3\0"), None)
    ]
    ast_cls, list_cls = ast.AST, list
    while frames:
        children, digest, identity = frames[-1]
        value = next(children, StopIteration)
        if value is StopIteration:
            result = digest.digest()
            frames.pop()
            active.discard(identity)
            memo[identity] = result
            if len(memo) > 512:
                memo.popitem(last=False)
            if frames:
                frames[-1][1].update(result)
            continue
        is_ast = isinstance(value, ast_cls)
        if is_ast or isinstance(value, list_cls):
            identity = id(value)
            if identity in memo:
                digest.update(memo[identity])
                continue
            if identity in active:
                raise ValueError("cyclic AST structural fields")
            if is_ast and sizes.get(identity, 129) <= 128:
                # Reuse only within this traversal. AST objects may change between calls.
                leaf = _bounded_dump_digest(value)
                memo[identity] = leaf
                if len(memo) > 512:
                    memo.popitem(last=False)
                digest.update(leaf)
                continue
            active.add(identity)
            children = _structural_ast_fields(value) if is_ast else iter(value)
            frames.append(
                (
                    children,
                    hashlib.sha256(
                        (type(value).__name__.encode() if is_ast else b"list") + b"\0"
                    ),
                    identity,
                )
            )
        else:
            encoded = repr(value).encode("utf-8", "surrogatepass")
            digest.update(
                type(value).__name__.encode()
                + b":"
                + str(len(encoded)).encode()
                + b":"
                + encoded
            )
    return result.hex()


def _structural_ast_fields(node):
    """Enumerate canonical syntax fields, excluding mutable scanner sidecars."""
    ndict = node.__dict__
    for name in (*node._fields, *node._attributes):
        if name in ndict:
            yield name
            yield ndict[name]


def _shell_import_aliases(nodes, audit, provider, *, package=None):
    """Retain import ambiguity and canonicalize source-owned relative providers."""
    from .pytest_collection_audit_base import _django_import_rows

    origins, relative = defaultdict(set), {}
    for node in provider_imports(nodes):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                origins[alias.asname or root].add(alias.name if alias.asname else root)
        elif isinstance(node, ast.ImportFrom):
            rows = [
                (
                    alias.asname or alias.name,
                    "." * node.level + (node.module or "") + "." + alias.name,
                )
                for alias in node.names
            ]
            if node.level and package is not None:
                selected = _django_import_rows(node, package)
                if selected is not None:
                    rows = selected
                    relative.update(rows)
            for name, canonical in rows:
                origins[name].add(canonical)

    def protected(value):
        return (
            value.split(".")[0] in {"builtins", "importlib", "sys"}
            or value == provider
            or value.startswith(provider + ".")
            or provider.startswith(value + ".")
        )

    if any(
        len(values) > 1 and any(protected(value) for value in values)
        for values in origins.values()
    ):
        return None
    return {**audit._security_aliases(nodes), **relative}


@dataclass(frozen=True)
class CapturedImportInventory:
    """Own immutable lexical paths; source bytes and no-link capture are separate."""

    root: Path
    paths: object

    def __post_init__(self):
        """Copy a bounded canonical inventory without filesystem probes."""
        if (
            not isinstance(self.root, Path)
            or ".." in self.root.parts
            or not isinstance(self.paths, (list, tuple, set, frozenset))
            or len(self.paths) > 2000
        ):
            raise ValueError("invalid captured import inventory")
        owned = {}
        for path in self.paths:
            if not captured_import_path(self.root, path) or path in owned:
                raise ValueError("noncanonical captured import path")
            owned[path] = path
        object.__setattr__(self, "paths", MappingProxyType(owned))

    def __deepcopy__(self, memo):
        """Reuse this immutable path inventory when annotated syntax is copied."""
        memo[id(self)] = self
        return self


def captured_import_path(root, path):
    """Check lexical containment; no CWD resolution or source authority is added."""
    return (
        isinstance(path, Path)
        and path.is_relative_to(root)
        and path != root
        and ".." not in path.parts
        and ":" not in path.relative_to(root).as_posix()
    )


def import_source_choices(
    root, path, node, module, imported, *, captured_inventory=None
):
    """Generate the existing bounded live/captured candidates in one place."""
    parts = module.split(".") if module else []
    if any(not part.isidentifier() for part in parts):
        return []
    choices = []
    for base in import_source_bases(
        root, path, node, captured_inventory=captured_inventory
    ):
        target = base.joinpath(*parts)
        children = import_child_source_choices(target, node, imported)
        if children is None:
            return []
        choices.extend(children)
        values = (
            (target.with_suffix(".py"), target / "__init__.py")
            if parts
            else (target / "__init__.py",)
        )
        choices.extend((value, "package") for value in values)
    return choices


def import_source_bases(root, path, node, *, captured_inventory=None):
    """Share legacy bases and, for captured sources, their exact package root."""
    if isinstance(node, ast.ImportFrom) and node.level:
        base = path.parent
        for _ in range(node.level - 1):
            base = base.parent
        return [base]
    bases = [path.parent, root, root / "src"]
    if captured_inventory is None:
        return bases
    package_root = _captured_regular_package_root(root, path, captured_inventory)
    if package_root is not None:
        bases.append(package_root)
        # A captured application may be launched from an inner regular package
        # directory. Keep every lexical package root as a candidate; the existing
        # unique-source resolver still rejects competing modules or shadows.
        paths = _captured_path_set(root, captured_inventory)
        directory = path.parent
        while directory != root and directory / "__init__.py" in paths:
            bases.append(directory)
            directory = directory.parent
    return list(
        dict.fromkeys(base for base in bases if _captured_import_base(root, base))
    )


def _captured_import_base(root, path):
    return path == root or captured_import_path(root, path)


def _captured_regular_package_root(root, path, inventory):
    """Return the outer root of the caller's contiguous captured regular package."""
    paths = _captured_path_set(root, inventory)
    if paths is None or path not in paths:
        return None
    directory = path.parent
    package_root = None
    while directory != root and directory / "__init__.py" in paths:
        package_root = directory.parent
        directory = directory.parent
    return package_root


def _captured_path_set(root, inventory):
    if type(inventory) is CapturedImportInventory:
        return inventory.paths if inventory.root == root else None
    elif type(inventory) in (set, frozenset, tuple, list):
        paths = inventory
    else:
        return None
    try:
        if any(not captured_import_path(root, path) for path in paths):
            return None
        return frozenset(paths)
    except (TypeError, ValueError):
        return None


def import_child_source_choices(target, node, imported):
    """Generate an optional from-import child without accepting invalid names."""
    if not isinstance(node, ast.ImportFrom) or not imported or imported == "*":
        return []
    if not imported.isidentifier():
        return None
    child = target / imported
    return [(child.with_suffix(".py"), "child"), (child / "__init__.py", "child")]


def import_source_symbol(
    root, path, node, module, imported, source, *, captured, captured_inventory=None
):
    """Distinguish a captured child module from a symbol exported by a module."""
    if imported is None:
        return None
    if not captured:
        return imported
    children = {
        choice
        for choice, kind in import_source_choices(
            root,
            path,
            node,
            module,
            imported,
            captured_inventory=captured_inventory if captured else None,
        )
        if kind == "child"
    }
    return None if source in children else imported


def _captured_import_statement(node, name):
    if isinstance(node, ast.ImportFrom):
        return not node.level and node.module == name
    return isinstance(node, ast.Import) and any(
        alias.name == name for alias in node.names
    )


def captured_import_module(source, path, name):
    """Resolve an imported module through the same strict caller-relative search."""
    tree = source.snapshots.get(path)
    if not isinstance(tree, ast.Module) or not source.validate(path):
        return False, None
    statements = _captured_import_candidates(source, path, tree, name)
    if not statements:
        return False, None
    inventory = captured_import_inventory(source)
    targets = {
        resolve_import_source(
            source.root,
            path,
            node,
            name,
            inventory,
            captured=True,
            source_index=source,
        )
        for node in statements
    }
    if len(targets) != 1 or None in targets:
        return True, None
    target = next(iter(targets))
    return True, target if source.validate(target) else None


def _raw_import_candidates(source, path, tree, name):
    """Keep the original parent-map or AST-walk candidate selection semantics."""
    parents = getattr(source, "parents", {}).get(path)
    nodes = (
        ast.walk(tree)
        if parents is None
        else {
            parent
            for parent in parents.values()
            if isinstance(parent, (ast.Import, ast.ImportFrom))
        }
    )
    return tuple(node for node in nodes if _captured_import_statement(node, name))


def _bind_import_parent_mapping(epoch, source, path):
    """Reject cached candidate publication after parent-map sidecar drift."""
    from .credential_role_constructor_provider_audit_base import _helper_snapshot

    key = (_bind_import_parent_mapping, source, path)
    if key not in epoch.state.helper_epoch:

        def parents():
            mapping = source.parents.get(path)
            return source.parents, mapping, *mapping, *mapping.values()

        epoch.state.helper_epoch[key] = (parents, _helper_snapshot(parents))


def _captured_import_candidates(source, path, tree, name):
    """Cache exact matcher candidates while resolving and validating targets fresh."""
    parents = getattr(source, "parents", None)
    if (
        type(name) is not str
        or type(parents) is not dict
        or type(parents.get(path)) is not dict
    ):
        return _raw_import_candidates(source, path, tree, name)
    epoch = _FINGERPRINT_EPOCH.get()
    facts = _owned_ast_query_facts(epoch, (tree,), source=source)
    if facts is None:
        return _raw_import_candidates(source, path, tree, name)
    key = tree, path, name
    if key not in facts.imports:
        _bind_import_parent_mapping(epoch, source, path)
        facts.imports[key] = _raw_import_candidates(source, path, tree, name)
    return facts.imports[key]


def captured_import_inventory(source):
    """Reuse immutable path validation while checking the exact current keyset."""
    paths = frozenset(source.snapshots)
    key = source.root, paths
    cached = getattr(source, "_captured_symbol_import_inventory", None)
    if cached is None or cached[0] != key:
        cached = key, CapturedImportInventory(source.root, paths)
        source._captured_symbol_import_inventory = cached
    return cached[1]


def resolve_import_source(
    root,
    path,
    node,
    module,
    eligible,
    imported=None,
    *,
    captured=False,
    source_index=None,
    package_binding_exclude=None,
):
    """Honor captured sibling-package priority and preserve cross-root ambiguity."""
    if captured:
        if not captured_import_inventory_matches(root, path, node, module, eligible):
            return None
        root_abs, sources = root, eligible.paths
    else:
        root_abs, sources = root.resolve(), eligible
        if not isinstance(eligible, dict):
            sources = {p.resolve(): p for p in eligible}
    choices = import_source_choices(
        root,
        path,
        node,
        module,
        imported,
        captured_inventory=eligible if captured else None,
    )
    matches = _matching_import_sources(choices, root_abs, sources, captured=captured)
    return _select_resolved_import(
        matches, captured, imported, source_index, eligible, package_binding_exclude
    )


def _matching_import_sources(choices, root_abs, sources, *, captured):
    """Group in-root candidates after captured sibling packages shadow modules."""
    matches = {"child": set(), "package": set()}
    for choice, kind in choices:
        selected = choice if captured else live_import_path(choice, root_abs)
        if captured and choice.name != "__init__.py":
            if choice.with_suffix("") / "__init__.py" in sources:
                continue
        if selected in sources and captured_import_path(root_abs, selected):
            matches[kind].add(sources[selected])
    return matches


def _select_resolved_import(
    matches, captured, imported, source_index, inventory, exclude
):
    """Keep legacy selection separate from captured package-attribute checks."""
    if not captured:
        return unique_import_source(matches, strict=False)
    if not imported or source_index is None:
        return unique_import_source(matches, strict=True)
    return _captured_import_choice(matches, imported, source_index, inventory, exclude)


def _captured_import_choice(matches, imported, source_index, inventory, exclude):
    """Resolve one captured package binding without weakening ambiguity checks."""
    package = next(iter(matches["package"])) if len(matches["package"]) == 1 else None
    if package is None or package.name != "__init__.py":
        return unique_import_source(matches, strict=True)
    if len(matches["child"]) == 1:
        child = next(iter(matches["child"]))
        if _captured_child_module_matches(
            source_index, package, child, imported, inventory=inventory, exclude=exclude
        ):
            return child
    if matches["child"] or not source_index:
        return unique_import_source(matches, strict=True)
    binding = _captured_package_binding(
        source_index, package, imported, inventory, exclude=exclude
    )
    if not isinstance(binding, ast.stmt):
        return None
    return None if isinstance(binding, (ast.Import, ast.ImportFrom)) else package


def _captured_child_module_matches(
    source_index, package, child, imported, *, inventory, exclude=None
):
    """Select a child only when its package initializer has no conflicting export."""
    binding = _captured_package_binding(
        source_index, package, imported, inventory, exclude=exclude
    )
    if not source_index.validate(child) or not _captured_child_module_identity_stable(
        source_index, child
    ):
        return False
    if binding is False:
        return True
    if not isinstance(binding, ast.stmt):
        return False
    statement = binding
    if isinstance(statement, ast.Import):
        aliases = [
            alias
            for alias in statement.names
            if (alias.asname or alias.name.split(".")[0]) == imported
        ]
        if len(aliases) != 1:
            return False
        target = resolve_import_source(
            source_index.root,
            package,
            statement,
            aliases[0].name,
            inventory,
            captured=True,
            source_index=source_index,
            package_binding_exclude=statement,
        )
        return target == child
    if not isinstance(statement, ast.ImportFrom):
        return False
    aliases = [
        alias
        for alias in statement.names
        if alias.name != "*" and (alias.asname or alias.name) == imported
    ]
    if len(aliases) != 1:
        return False
    alias = aliases[0]
    target = resolve_import_source(
        source_index.root,
        package,
        statement,
        statement.module or "",
        inventory,
        alias.name,
        captured=True,
        source_index=source_index,
        package_binding_exclude=statement,
    )
    return (
        target == child
        and import_source_symbol(
            source_index.root,
            package,
            statement,
            statement.module or "",
            alias.name,
            target,
            captured=True,
            captured_inventory=inventory,
        )
        is None
    )


def _captured_package_binding(source_index, package, imported, inventory, *, exclude):
    """Return one finite initializer binding, False for none, or None if uncertain."""
    from .credential_role_constructor_provider_audit_base import (
        SourceSnapshotIndex,
        binding_statements,
    )
    from .credential_role_identity_effects_audit_base import source_symbol_index

    if not isinstance(source_index, SourceSnapshotIndex):
        return None
    snapshots = source_index.snapshots
    paths = set(snapshots)
    if (
        source_index.root != inventory.root
        or paths != set(source_index.source_bytes)
        or paths != set(source_index.inventory)
        or set(inventory.paths) != paths
        or package not in paths
        or not source_index.bounded
    ):
        return None
    symbols = source_symbol_index(source_index)
    if (
        not isinstance(symbols, dict)
        or symbols.get("source") is not source_index
        or symbols.get("modules") is not snapshots
        or symbols.get("module_paths") != source_index.module_paths()
        or not source_index.validate(package)
    ):
        return None
    tree = snapshots[package]
    if not isinstance(tree, ast.Module) or package.name != "__init__.py":
        return None
    bindings = [
        statement
        for statement in binding_statements(tree.body, imported)
        if statement is not exclude
    ]
    if len(bindings) > 1:
        return None
    statement = bindings[0] if bindings else None
    all_bindings = binding_statements(tree.body, imported)
    allowed_import = None
    if (
        isinstance(exclude, (ast.Import, ast.ImportFrom))
        and exclude in tree.body
        and all_bindings == [exclude]
    ):
        allowed_import = exclude
    elif isinstance(statement, (ast.Import, ast.ImportFrom)):
        allowed_import = statement
    if _captured_package_namespace_dynamic(tree, allowed_import=allowed_import):
        return None
    if not bindings:
        return False
    return statement


def _captured_package_namespace_dynamic(tree, *, allowed_import=None):
    """Reject initializer effects outside literal declarations and one checked re-export."""
    from .credential_role_identity_effects_audit_base import (
        _definition_effects_unknown,
        _immutable_default,
    )

    return not isinstance(tree, ast.Module) or any(
        not _captured_package_statement_safe(
            statement,
            allowed_import,
            _definition_effects_unknown,
            _immutable_default,
        )
        for statement in tree.body
    )


def _captured_package_statement_safe(
    statement, allowed_import, definition_unknown, immutable_default
):
    protected = frozenset(
        (
            "__build_class__",
            "__builtins__",
            "__dir__",
            "__file__",
            "__getattr__",
            "__getattribute__",
            "__loader__",
            "__name__",
            "__package__",
            "__path__",
            "__spec__",
        )
    )
    protected_set = set(protected)
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return statement.name not in protected and not definition_unknown(statement)
    if isinstance(statement, (ast.Import, ast.ImportFrom)):
        if statement is allowed_import:
            if len(statement.names) != 1:
                return False
            names = (
                [item.asname or item.name.split(".")[0] for item in statement.names]
                if isinstance(statement, ast.Import)
                else [item.asname or item.name for item in statement.names]
            )
            return "*" not in names and not (set(names) & protected_set)
        return (
            isinstance(statement, ast.ImportFrom)
            and statement.level == 0
            and statement.module == "__future__"
            and all(item.name != "*" for item in statement.names)
            and not (
                {item.asname or item.name for item in statement.names} & protected_set
            )
        )
    if isinstance(statement, ast.Pass):
        return True
    if isinstance(statement, ast.Expr):
        return (
            isinstance(statement.value, ast.Constant)
            and type(statement.value.value) is str
        )
    if isinstance(statement, ast.Assign):
        return (
            bool(statement.targets)
            and all(
                isinstance(target, ast.Name) and target.id not in protected
                for target in statement.targets
            )
            and _captured_package_literal(statement.value, immutable_default)
        )
    return False


def _captured_package_literal(node, immutable_default):
    pending = [node]
    while pending:
        current = pending.pop()
        if immutable_default(current) or _captured_package_unary_literal(current):
            continue
        if isinstance(current, ast.Constant):
            if type(current.value) not in {
                type(None),
                bool,
                int,
                float,
                complex,
                str,
                bytes,
                type(Ellipsis),
            }:
                return False
        elif isinstance(current, (ast.List, ast.Tuple, ast.Set)):
            if isinstance(current, ast.Set) and any(
                not _captured_package_hashable(item, immutable_default)
                for item in current.elts
            ):
                return False
            pending.extend(current.elts)
        elif isinstance(current, ast.Dict):
            if any(
                key is None or not _captured_package_hashable(key, immutable_default)
                for key in current.keys
            ):
                return False
            pending.extend(current.values)
        else:
            return False
    return True


def _captured_package_hashable(node, immutable_default):
    pending = [node]
    while pending:
        current = pending.pop()
        if immutable_default(current) or _captured_package_unary_literal(current):
            continue
        if isinstance(current, ast.Constant) and type(current.value) in {
            type(None),
            bool,
            int,
            float,
            complex,
            str,
            bytes,
            type(Ellipsis),
        }:
            continue
        if isinstance(current, ast.Tuple):
            pending.extend(current.elts)
            continue
        return False
    return True


def _captured_package_unary_literal(node):
    if not isinstance(node, ast.UnaryOp) or not isinstance(node.operand, ast.Constant):
        return False
    value = node.operand.value
    return (
        isinstance(node.op, ast.Not)
        and type(value)
        in {type(None), bool, int, float, complex, str, bytes, type(Ellipsis)}
        or isinstance(node.op, (ast.UAdd, ast.USub))
        and type(value) in {int, float, complex}
        or isinstance(node.op, ast.Invert)
        and type(value) in {bool, int}
    )


def _captured_child_module_identity_stable(source_index, child):
    """Reject captured child modules that replace their own import identity."""
    from . import finite_capture_audit_base as finite_capture

    review_audits = _late_module("review_audits")

    tree = source_index.snapshots[child]
    nodes = tuple(ast.walk(tree))
    parents = {
        id(node): parent for parent in nodes for node in ast.iter_child_nodes(parent)
    }
    try:
        mutations = finite_capture.finite_provider_mutation_index(
            nodes,
            review_audits._security_aliases(nodes),
            review_audits,
            parents,
        )
    except (RecursionError, TypeError, ValueError):
        return False
    return not any(
        _provider_path_conflicts(path, attribute, "sys.modules")
        for path, attribute in mutations
    )


def captured_import_inventory_matches(root, path, node, module, inventory):
    """Require the captured caller and reject relative package-root underflow."""
    return (
        type(inventory) is CapturedImportInventory
        and inventory.root == root
        and path in inventory.paths
        and captured_relative_import(root, path, node)
        and captured_import_parent_modules(root, path, node, module, inventory)
    )


def captured_import_parent_modules(root, path, node, module, inventory):
    """Reject dotted imports whose ancestor resolves to a non-package module."""
    parts = module.split(".") if module else []
    for base in import_source_bases(root, path, node, captured_inventory=inventory):
        for length in range(1, len(parts)):
            if base.joinpath(*parts[:length]).with_suffix(".py") in inventory.paths:
                return False
    return True


def captured_relative_import(root, path, node):
    """Reject a relative import that leaves its lexical source/package root."""
    if not captured_import_path(root, path):
        return False
    if not isinstance(node, ast.ImportFrom) or not node.level:
        return True
    boundary = root / "src" if path.is_relative_to(root / "src") else root
    base = path.parent
    for _ in range(node.level - 1):
        base = base.parent
        if not base.is_relative_to(boundary) or base == boundary:
            return False
    return base != boundary


def live_import_path(choice, root):
    """Retain the existing bounded regular-file checks for live resolution."""
    if not choice.is_file():
        return None
    resolved = choice.resolve()
    return (
        resolved
        if resolved.is_relative_to(root)
        and choice.is_file()
        and not choice.is_symlink()
        else None
    )


def unique_import_source(matches, *, strict):
    """Reject ambiguity and cross-root child/package contradictions."""
    children, packages = matches["child"], matches["package"]
    if strict and children and packages:
        return None
    candidates = children or packages
    return next(iter(candidates)) if len(candidates) == 1 else None


_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _security_scope_local_and_nonlocal_names(scope):
    """Collect local and nonlocal bindings in a single walk of the lexical scope."""
    body = getattr(scope, "body", [])
    statements = body if isinstance(body, list) else [body]
    bound = set()
    globals_declared = set()
    nonlocals_declared = set()
    nested = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    pending = [s for s in statements if isinstance(s, ast.AST)]
    for statement in pending:
        bound.update(_bound_names(statement))
    stack = list(pending)
    while stack:
        node = stack.pop()
        if isinstance(node, nested):
            continue
        if isinstance(node, ast.Global):
            globals_declared.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocals_declared.update(node.names)
        else:
            stack.extend(ast.iter_child_nodes(node))
    return bound - globals_declared - nonlocals_declared, nonlocals_declared


def _security_scope_local_names(scope):
    return _security_scope_local_and_nonlocal_names(scope)[0]


def _security_apply_import_bindings(body, resolved, stop, audit):
    for statement in body:
        if statement is stop:
            break
        imported = audit._security_aliases([statement])
        for name in audit._bound_names(statement):
            resolved.pop(name, None)
            if name in imported:
                resolved[name] = imported[name]
    return resolved


def _bound_names(statement: ast.AST) -> set[str]:
    epoch = _FINGERPRINT_EPOCH.get()
    if epoch is not None and epoch.active and epoch.query_facts is not None:
        cached = epoch.query_facts.bound_names.get(id(statement))
        if cached is not None and cached[0] is statement:
            return set(cached[1])
    facts = _owned_ast_query_facts(epoch, (statement,))
    if facts is None:
        return _bound_names_uncached(statement)
    names = _bound_names_uncached(statement)
    facts.bound_names[id(statement)] = (statement, frozenset(names))
    return names


def _collect_comp_targets(node: ast.AST, targets: set[int]) -> None:
    for generator in node.generators:
        for target in _iter_ast_nodes(generator.target):
            if isinstance(target, ast.Name):
                targets.add(id(target))


def _bound_names_uncached(statement: ast.AST) -> set[str]:
    if isinstance(statement, (*_FUNCTION_NODES, ast.ClassDef, ast.Lambda)):
        return {statement.name} if hasattr(statement, "name") else set()
    sidecars = _FINGERPRINT_EPOCH.get() is None
    if (
        sidecars
        and (cached := getattr(statement, "_scan_bound_names", None)) is not None
    ):
        return set(cached)
    comprehension_targets: set[int] = set()
    names: set[str] = set()
    pending = [statement]
    comp_types = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    while pending:
        child = pending.pop()
        if isinstance(child, (*_FUNCTION_NODES, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(child, comp_types):
            _collect_comp_targets(child, comprehension_targets)
        pending.extend(_direct_ast_children(child))
        if isinstance(child, (ast.Import, ast.ImportFrom)):
            _collect_import_bound_names(child, names)
            continue
        if id(child) not in comprehension_targets and (name := _binding_name(child)):
            names.add(name)
    if sidecars and hasattr(statement, "_scan_bound_names"):
        statement._scan_bound_names = frozenset(names)
    return names
