"""Native source evidence and credential provenance."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections import defaultdict, deque
from functools import lru_cache
from pathlib import Path

from .update_notifier import detect_author_provenance as detect_author_provenance
from .update_notifier import parse_author_provenance as parse_author_provenance
from .update_notifier import requires_strict_ai_posture as requires_strict_ai_posture
from .finite_capture import (
    _FiniteInputCapture,
    _fixed_program_span,
    finite_blocked_provider_prefixes,
    finite_provider_attribute_write_index,
    finite_scope_binding_candidate,
    finite_template_capture_shape,
)
from . import captured_security_audit as capture
from .captured_security_audit import _captured_call_provider, _native_span
from .captured_security_audit import (
    _captured_named_provider_unchanged,
    _text_binding_reads,
)
from .credential_endpoint_admission import _memo, public_json_assertion
from .credential_endpoint_admission import annotate_endpoint_findings
from .security_configuration import _canonical, _relative_binding
from .semantic_credential_sensor import _auth_literal_nodes, _signing_source_span


def exception_capture_call(statement: ast.stmt) -> ast.Call | None:
    """Return the call from a plain local assignment, optionally indexing its tuple."""
    match statement:
        case ast.Assign(
            targets=[ast.Name()],
            value=ast.Subscript(value=call, slice=ast.Constant(value=slot)),
        ):
            if type(slot) is not int or slot not in (0, 1, 2):
                return None
        case ast.Assign(targets=[ast.Name()], value=call):
            pass
        case _:
            return None
    if isinstance(call, ast.Call) and not (call.args or call.keywords):
        return call
    return None


# Keep small fixture peers warm without retaining a second workspace of large ASTs.
@lru_cache(maxsize=64)
def _small_reference_ast(raw: bytes):
    return ast.parse(raw)


@lru_cache(maxsize=2)
def _reference_ast_for_bytes(raw: bytes):
    """Read-only reference AST parse cached strictly by immutable source bytes."""
    return ast.parse(raw)


def _ast_scalar_or_list_match(parsed, captured, pending) -> bool:
    kind = type(parsed)
    if kind is list:
        if len(parsed) != len(captured):
            return False
        pending.extend(zip(parsed, captured))
        return True
    if kind is float or kind is complex:
        return repr(parsed) == repr(captured)
    return parsed == captured


def _ast_values_match(pv, cv, pending, ast_cls, list_cls) -> bool:
    if pv is cv:
        return True
    pk = type(pv)
    if pk is not type(cv):
        return False
    if pk is list_cls:
        if len(pv) != len(cv):
            return False
        pending.extend(zip(pv, cv))
        return True
    if isinstance(pv, ast_cls):
        pending.append((pv, cv))
        return True
    if pk is float or pk is complex:
        return repr(pv) == repr(cv)
    return pv == cv


def _ast_node_fields_match(
    parsed, captured, pending, missing, ast_cls, list_cls
) -> bool:
    fields, attrs = parsed._fields, parsed._attributes
    if fields != captured._fields or attrs != captured._attributes:
        return False
    p_dict, c_dict = parsed.__dict__, captured.__dict__
    for name in fields:
        pv, cv = p_dict.get(name, missing), c_dict.get(name, missing)
        if pv is not cv and not _ast_values_match(pv, cv, pending, ast_cls, list_cls):
            return False
    for name in attrs:
        pv, cv = p_dict.get(name, missing), c_dict.get(name, missing)
        if pv != cv or type(pv) is not type(cv):
            return False
    return True


def _fast_parent_map(nodes):
    """Build {id(child): parent} without generator overhead on stock AST nodes."""
    ast_cls, list_cls = ast.AST, list
    parents = {}
    for node in nodes:
        ndict = node.__dict__
        if "_fields" in ndict:
            for child in ast.iter_child_nodes(node):
                parents[id(child)] = node
            continue
        for field in node._fields:
            val = ndict.get(field)
            vt = type(val)
            if vt is list_cls:
                for item in val:
                    if isinstance(item, ast_cls):
                        parents[id(item)] = node
            elif isinstance(val, ast_cls):
                parents[id(val)] = node
    return parents


def _ast_matches_source(raw, tree):
    """Compare the parsed snapshot without serializing either AST."""
    try:
        reference = (
            _small_reference_ast if len(raw) <= 8192 else _reference_ast_for_bytes
        )
        parsed_root = (
            reference(raw)
            if isinstance(raw, bytes) and len(raw) <= 1_000_000
            else ast.parse(raw)
        )
        pending = [(parsed_root, tree)]
        pop = pending.pop
        missing = object()
        ast_cls, list_cls = ast.AST, list
        while pending:
            parsed, captured = pop()
            if parsed is captured:
                continue
            if type(parsed) is not type(captured):
                return False
            if isinstance(parsed, ast_cls):
                if not _ast_node_fields_match(
                    parsed, captured, pending, missing, ast_cls, list_cls
                ):
                    return False
            elif not _ast_scalar_or_list_match(parsed, captured, pending):
                return False
        return True
    except (SyntaxError, ValueError, TypeError, RecursionError, MemoryError):
        return False


class _LiteralConsumers(_FiniteInputCapture):
    def __init__(
        self, root, snapshots, imports, audit, integrity, *, source_bytes, inventory
    ):
        self.root, self.trees, self.imports = root, snapshots, imports
        self.audit, self.integrity = audit, integrity
        self.parents, self.objects, self.refs = {}, {}, defaultdict(list)
        self.functions, self.methods, self.node_paths = {}, {}, {}
        self.fixture_cache, self.provider_cache = {}, {}
        self.app_fixture_cache = {}
        self.assignment_cache = {}
        self.aliases, self.blocked, self.members = {}, set(), {}
        self.unmodeled_imports = []
        self.provider_closure = {}
        self.provider_attribute_writes = set()
        self.provider_blocked_prefixes = set()
        self.source_profiles = {}
        self.pending_fixture_parameters = []
        self.file_indexes = {}
        self.complete = True
        self.snapshot_complete = True
        self.source_bytes = source_bytes
        self.inventory = inventory
        self.remaining_work = 1_000_000
        self.enum_demand_only = False
        self.enum_demand_complete = False
        self.enum_demand_witnesses = {}
        self.enum_demand_rejected_keys = set()
        self.enum_demand_rejection_details = {}
        self.demand_unresolved_imports = set()
        self.enum_demand_stats = {}
        if (
            set(snapshots) != set(imports)
            or set(snapshots) != set(source_bytes)
            or not isinstance(inventory, dict)
            or set(snapshots) != set(inventory)
        ):
            self._snapshot_incomplete()
            return
        if (
            len(snapshots) > 2000
            or any(not isinstance(raw, bytes) for raw in source_bytes.values())
            or any(
                not isinstance(tree, ast.Module)
                or not isinstance(getattr(tree, "body", None), list)
                for tree in snapshots.values()
            )
            or sum(map(len, source_bytes.values())) > 32 * 1024 * 1024
        ):
            self._snapshot_incomplete()
            return
        self.eligible = {path.resolve(): path for path in snapshots}
        self.aliases = {
            path: self.audit._module_security_aliases(tree)
            for path, tree in snapshots.items()
        }
        if len(snapshots) > 200:
            self.enum_demand_only = True
            self._build_enum_demand_index()
            self.complete = False
            return
        total = 0
        pending_files = []
        for path, tree in snapshots.items():
            raw = source_bytes[path]
            if not self._snapshot_header_valid(path, tree, raw):
                self._snapshot_incomplete()
                return
            indexed = self._index_source_nodes(path, tree, total)
            if indexed is None:
                return
            total, nodes, scope_nodes, load_names, provider_imports = indexed
            pending_files.append(
                (path, tree, raw, nodes, scope_nodes, load_names, provider_imports)
            )
        for (
            path,
            tree,
            raw,
            nodes,
            scope_nodes,
            load_names,
            provider_imports,
        ) in pending_files:
            if not self._snapshot_valid(path, tree, raw):
                self._snapshot_incomplete()
                return
            self.parents.update(_fast_parent_map(nodes))
            self.provider_attribute_writes.update(
                finite_provider_attribute_write_index(
                    nodes, self.aliases[path], self.audit, self.parents
                )
            )
            self.integrity.bind_security_call_scopes(tree)
            self._objects(path, tree)
            origins = (
                set(self.imports[path])
                | {name for p, name in self.objects if p == path}
                | {name for p, name in self.functions if p == path}
            )
            scope_nodes = [
                n for n in scope_nodes if finite_scope_binding_candidate(n, origins)
            ]
            self.file_indexes[path] = (
                nodes,
                scope_nodes,
                origins,
                load_names,
                provider_imports,
            )
        for path, (nodes, scope_nodes, origins, _, _) in self.file_indexes.items():
            self._bindings(path, nodes, scope_nodes, origins)
        self._bind_guarded_script_imports()
        self._finalize_fixture_parameters()
        self._references()
        self._reject_unmodeled_origins()
        self._provider_uses()

    def _build_enum_demand_index(self):
        """Index candidate enum bindings and references without retaining irrelevant AST nodes."""
        try:
            if not self._demand_index_sources():
                return
            enum_classes = {(path, cls) for path, cls, _member in self.members}
            if not enum_classes:
                self.enum_demand_complete = True
                return
            relevant_paths = self._demand_relevant_paths(enum_classes)
            if (
                relevant_paths is None
                or not self.complete
                or self._demand_has_star_import()
            ):
                return
            members_by_class = self._demand_members_by_class()
            unsupported = self._demand_scan_relevant_paths(
                relevant_paths, enum_classes, members_by_class
            )
            if unsupported is None or not self.complete or self.remaining_work < 0:
                return
            self._demand_reject_unsupported(unsupported, members_by_class)
            self._demand_reject_unresolved_imports(relevant_paths, members_by_class)
            consumer_symbols = self._demand_consumer_symbols()
            effect_paths = self._demand_consumer_effect_paths(
                relevant_paths, consumer_symbols
            )
            if effect_paths is None:
                return
            self.enum_effect_paths = effect_paths
            self.enum_demand_witnesses = self._collect_enum_witnesses()
            self.enum_demand_complete = self.complete
            self.enum_demand_stats = self._enum_demand_statistics(
                enum_classes, relevant_paths, effect_paths
            )
        except (
            AttributeError,
            KeyError,
            TypeError,
            ValueError,
            RecursionError,
            MemoryError,
        ):
            self.enum_demand_complete = False

    def _demand_index_sources(self):
        for path, tree in self.trees.items():
            if not self._snapshot_valid(path, tree, self.source_bytes[path]):
                self._snapshot_incomplete()
                return False
            nodes = list(self._walk(tree))
            if not self.snapshot_complete:
                return False
            parents = _fast_parent_map(nodes)
            self.provider_attribute_writes.update(
                finite_provider_attribute_write_index(
                    nodes, self.aliases[path], self.audit, parents
                )
            )
        self.snapshot_complete = True
        for path, tree in self.trees.items():
            tree._security_scope_kind = "module"
            binding_counts = defaultdict(int)
            for statement in tree.body:
                self._demand_index_module_statement(
                    path, tree, statement, binding_counts
                )
            for name, count in binding_counts.items():
                if count != 1:
                    self.blocked.add((path, name))
        return True

    def _demand_index_module_statement(self, path, tree, statement, binding_counts):
        if isinstance(statement, ast.ClassDef):
            statement._security_parent_scope = tree
            statement._security_scope_kind = "class"
            for item in statement.body:
                if isinstance(item, (ast.Assign, ast.AnnAssign)):
                    item._security_lexical_scope = statement
            self.objects[path, statement.name] = statement
            bases = [
                self.audit._resolved_ast_name(base, self.aliases[path])
                for base in statement.bases
            ]
            if bases == ["str", "enum.Enum"]:
                self._class_members(path, statement)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.functions[path, statement.name] = statement
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
            )
            value = statement.value
            if (
                len(targets) != 1
                or not isinstance(targets[0], ast.Name)
                or not isinstance(value, (ast.Name, ast.Attribute, ast.Call))
            ):
                return
            self.objects[path, targets[0].id] = value
            if isinstance(value, (ast.Name, ast.Attribute)):
                binding_counts[targets[0].id] += 1
                self.demand_static_aliases = getattr(
                    self, "demand_static_aliases", set()
                )
                self.demand_static_aliases.add((path, id(targets[0])))

    def _demand_relevant_paths(self, enum_classes):
        module_relevance = {}
        relevant_roots = {path: set() for path in self.trees}
        relevant_paths = {path for path, _cls in enum_classes}
        for path in self.trees:
            names = (
                set(self.imports[path])
                | {name for owner, name in self.objects if owner == path}
                | {name for owner, name in self.functions if owner == path}
            )
            for name in names:
                resolved = self.resolve(path, (name,))
                if (
                    resolved is not None
                    and resolved[0] == "class"
                    and resolved[1:3] in enum_classes
                ):
                    relevant_roots[path].add(name)
                    relevant_paths.add(path)
                elif resolved is not None and resolved[0] == "module":
                    source = resolved[1]
                    if source not in module_relevance:
                        module_relevance[source] = self._relevant_origin(source, None)
                    if module_relevance[source]:
                        relevant_roots[path].add(name)
                        relevant_paths.add(path)
        if not self.complete:
            return None
        self.demand_relevant_roots = relevant_roots
        return relevant_paths

    def _demand_has_star_import(self):
        return any(
            isinstance(statement, ast.ImportFrom)
            and any(alias.name == "*" for alias in statement.names)
            for tree in self.trees.values()
            for statement in tree.body
        )

    def _demand_members_by_class(self):
        members_by_class = defaultdict(set)
        for member_path, member_class, member_name in self.members:
            members_by_class[member_path, member_class].add(member_name)
        self.demand_reference_scopes = {}
        self.demand_unsupported_scopes = []
        return members_by_class

    def _demand_scan_relevant_paths(
        self, relevant_paths, enum_classes, members_by_class
    ):
        unsupported_nodes = []
        for path, tree in self.trees.items():
            if path not in relevant_paths:
                continue
            if not self._demand_scan_reference_path(
                path, tree, enum_classes, members_by_class, unsupported_nodes
            ):
                return None
        return unsupported_nodes

    def _demand_scan_reference_path(
        self, path, tree, enum_classes, members_by_class, unsupported_nodes
    ):
        ancestors = []
        stack = [(tree, False)]
        while stack:
            node, exiting = stack.pop()
            if exiting:
                ancestors.pop()
                continue
            if not self._tick():
                return False
            if self._demand_unsupported_node(path, node):
                unsupported_nodes.append((path, node, tuple(ancestors)))
            self._demand_process_binding(path, node, enum_classes, members_by_class)
            self._demand_record_reference(path, node, ancestors, tree, enum_classes)
            ancestors.append(node)
            stack.append((node, True))
            for child in reversed(list(ast.iter_child_nodes(node))):
                stack.append((child, False))
        return True

    def _demand_unsupported_node(self, path, node):
        if isinstance(node, ast.ImportFrom) and any(
            alias.name == "*" for alias in node.names
        ):
            return True
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return True
        if not isinstance(node, ast.Call):
            return False
        call_name = self.audit._resolved_ast_name(node.func, self.aliases[path])
        return call_name in {
            "builtins.__import__",
            "__import__",
            "importlib.import_module",
            "builtins.eval",
            "eval",
            "builtins.exec",
            "exec",
            "globals",
            "locals",
            "vars",
            "getattr",
            "setattr",
            "delattr",
        }

    def _demand_process_binding(self, path, node, enum_classes, members_by_class):
        if isinstance(node, (ast.Name, ast.arg)):
            self._demand_reject_rebound_name(path, node, enum_classes, members_by_class)
        elif isinstance(node, ast.Attribute) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            self._demand_reject_member_write(path, node, enum_classes, members_by_class)

    def _demand_reject_rebound_name(self, path, node, enum_classes, members_by_class):
        name = node.id if isinstance(node, ast.Name) else node.arg
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if (path, id(node)) in getattr(self, "demand_static_aliases", set()) and (
                path,
                name,
            ) not in self.blocked:
                return
        if not isinstance(node, ast.arg) and not isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            return
        if name not in self.demand_relevant_roots[path]:
            return
        resolved = self.resolve(path, (name,))
        if (
            resolved is None
            or resolved[0] != "class"
            or resolved[1:3] not in enum_classes
        ):
            return
        for member_name in members_by_class[resolved[1:3]]:
            key = (*resolved[1:3], member_name)
            self.enum_demand_rejected_keys.add(key)
            self.enum_demand_rejection_details.setdefault(
                key, (path, node.lineno, "rebinding")
            )

    def _demand_reject_member_write(self, path, node, enum_classes, members_by_class):
        root_name = self.audit._name(node).split(".", 1)[0]
        resolved = (
            self.resolve(path, tuple(self.audit._name(node).split(".")))
            if root_name in self.demand_relevant_roots[path]
            else None
        )
        if (
            resolved is None
            or resolved[0] != "class"
            or resolved[1:3] not in enum_classes
            or not resolved[3]
        ):
            return
        names = members_by_class[resolved[1:3]]
        written = resolved[3][0]
        affected = {written} if written in names else names
        for member_name in affected:
            key = (*resolved[1:3], member_name)
            self.enum_demand_rejected_keys.add(key)
            self.enum_demand_rejection_details.setdefault(
                key, (path, node.lineno, "member mutation")
            )

    def _demand_record_reference(self, path, node, ancestors, tree, enum_classes):
        if (
            not isinstance(node, ast.Name)
            or not isinstance(node.ctx, ast.Load)
            or node.id not in self.demand_relevant_roots[path]
        ):
            return
        end = node
        for parent in reversed(ancestors):
            if isinstance(parent, ast.Attribute) and parent.value is end:
                end = parent
            else:
                break
        resolved = self.resolve(path, tuple(self.audit._name(end).split(".")))
        if (
            resolved is None
            or resolved[0] != "class"
            or resolved[1:3] not in enum_classes
        ):
            return
        chain = (*ancestors, node)
        for index in range(1, len(chain)):
            self.parents[id(chain[index])] = chain[index - 1]
        self.refs[resolved[:3]].append((path, end, resolved[3]))
        self.demand_reference_scopes[path, id(end)] = (
            self._demand_lexical_scope(ancestors, tree),
            tuple(ancestors),
        )

    def _demand_reject_unsupported(self, unsupported_nodes, members_by_class):
        for path, unsupported, ancestors in unsupported_nodes:
            self._demand_reject_unsupported_node(
                path, unsupported, ancestors, members_by_class
            )

    def _demand_reject_unsupported_node(
        self, path, unsupported, ancestors, members_by_class
    ):
        unsupported_scope = self._demand_lexical_scope(ancestors, self.trees[path])
        reflection_call = isinstance(
            unsupported, ast.Call
        ) and self.audit._resolved_ast_name(unsupported.func, self.aliases[path]) in {
            "getattr",
            "setattr",
            "delattr",
        }
        reflection_receiver = self._demand_reflection_receiver(
            path, unsupported, ancestors, reflection_call
        )
        reflection_attr = self._demand_reflection_attribute(
            unsupported, reflection_call
        )
        for (kind, enum_path, enum_class), refs in self.refs.items():
            if kind != "class":
                continue
            for reference_path, reference, tail in refs:
                if (
                    reference_path != path
                    or not self._demand_unsupported_affects_reference(
                        path,
                        unsupported,
                        ancestors,
                        unsupported_scope,
                        reflection_call,
                        reflection_receiver,
                        reflection_attr,
                        enum_path,
                        enum_class,
                        reference,
                        tail,
                    )
                ):
                    continue
                self._demand_reject_enum_reference(
                    enum_path,
                    enum_class,
                    tail,
                    path,
                    unsupported.lineno,
                    type(unsupported).__name__,
                    members_by_class,
                )

    def _demand_reflection_receiver(
        self, path, unsupported, ancestors, reflection_call
    ):
        if (
            not reflection_call
            or not unsupported.args
            or not isinstance(unsupported.args[0], (ast.Name, ast.Attribute))
        ):
            return None
        return self._demand_receiver_class(path, unsupported.args[0], ancestors)

    @staticmethod
    def _demand_reflection_attribute(unsupported, reflection_call):
        if not reflection_call or len(unsupported.args) <= 1:
            return None
        value = unsupported.args[1]
        return (
            value.value
            if isinstance(value, ast.Constant) and type(value.value) is str
            else None
        )

    def _demand_unsupported_affects_reference(
        self,
        path,
        unsupported,
        ancestors,
        unsupported_scope,
        reflection_call,
        reflection_receiver,
        reflection_attr,
        enum_path,
        enum_class,
        reference,
        tail,
    ):
        reference_scope, reference_ancestors = self.demand_reference_scopes[
            path, id(reference)
        ]
        same_scope = reference_scope is unsupported_scope
        if reflection_call:
            direct_reflection = (
                unsupported in reference_ancestors or reference in ancestors
            )
            if not self._demand_reflection_affects(
                reflection_receiver,
                reflection_attr,
                ("class", enum_path, enum_class),
                tail,
                direct_reflection,
            ):
                return False
            same_scope = True
        direct_dependency = any(
            item is unsupported for item in reference_ancestors
        ) or any(item is reference for item in ancestors)
        return same_scope or direct_dependency

    def _demand_reject_enum_reference(
        self, enum_path, enum_class, tail, path, line, reason, members_by_class
    ):
        names = members_by_class[enum_path, enum_class]
        member_name = tail[0] if tail else None
        affected = {member_name} if member_name in names else names
        for name in affected:
            key = enum_path, enum_class, name
            self.enum_demand_rejected_keys.add(key)
            self.enum_demand_rejection_details.setdefault(key, (path, line, reason))

    def _demand_reject_unresolved_imports(self, relevant_paths, members_by_class):
        for path in relevant_paths:
            uncertain_names = {
                name for name, origin in self.imports[path].items() if origin is None
            }
            has_star_import = any(
                isinstance(statement, ast.ImportFrom)
                and any(alias.name == "*" for alias in statement.names)
                for statement in self.trees[path].body
            )
            if not uncertain_names and not has_star_import:
                continue
            for (kind, enum_path, enum_class), refs in self.refs.items():
                if kind != "class":
                    continue
                for reference_path, reference, tail in refs:
                    if reference_path != path:
                        continue
                    source_name = self.audit._name(reference).split(".", 1)[0]
                    if has_star_import or source_name in uncertain_names:
                        self._demand_reject_enum_reference(
                            enum_path,
                            enum_class,
                            tail,
                            path,
                            reference.lineno,
                            "unresolved/star import",
                            members_by_class,
                        )

    def _demand_consumer_effect_paths(self, relevant_paths, consumer_symbols):
        effect_paths = set(relevant_paths)
        for path in self.trees:
            names = (
                set(self.imports[path])
                | {name for owner, name in self.objects if owner == path}
                | {name for owner, name in self.functions if owner == path}
            )
            for name in names:
                resolved = self.resolve(path, (name,))
                if resolved is not None and resolved[:3] in consumer_symbols:
                    effect_paths.add(path)
        return effect_paths if self.complete else None

    def _enum_demand_statistics(self, enum_classes, relevant_paths, effect_paths):
        return {
            "sources_examined": len(self.trees),
            "source_bytes_hashed_and_parsed": sum(map(len, self.source_bytes.values())),
            "candidate_classes": len(enum_classes),
            "candidate_members": len(self.members),
            "candidate_references": sum(map(len, self.refs.values())),
            "relevant_paths": len(relevant_paths),
            "effect_paths": len(effect_paths),
            "unresolved_imports": len(self.demand_unresolved_imports),
            "rejected_member_obligations": len(self.enum_demand_rejected_keys),
            "retained_reference_nodes": len(self.demand_reference_scopes),
        }

    def _demand_consumer_symbols(self):
        """Find class/helper definitions on candidate enum reference paths."""
        result = set()
        for enum_path, enum_class, member in self.members:
            for path, node, tail in self.refs.get(("class", enum_path, enum_class), []):
                if tail != (member,) or not isinstance(node.ctx, ast.Load):
                    continue
                result.update(self._demand_consumer_symbols_for_reference(path, node))
        return result

    def _demand_consumer_symbols_for_reference(self, path, node):
        """Resolve the constructor/helper enclosing one keyword-bound enum use."""
        value = node
        parent = self.parents.get(id(value))
        while isinstance(parent, ast.Tuple) and parent.elts and self._tick():
            value, parent = parent, self.parents.get(id(parent))
        if not isinstance(parent, ast.keyword):
            return set()
        call = self.parents.get(id(parent))
        if not isinstance(call, ast.Call) or not isinstance(
            call.func, (ast.Name, ast.Attribute)
        ):
            return set()
        consumer = self.resolve(path, tuple(self.audit._name(call.func).split(".")))
        if consumer is None or consumer[0] not in {"class", "function"}:
            return set()
        result = {consumer[:3]}
        if consumer[0] != "function":
            return result
        helper = self.functions.get(consumer[1:3])
        if not isinstance(helper, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return result
        returns = [item for item in helper.body if isinstance(item, ast.Return)]
        if (
            len(returns) != 1
            or not isinstance(returns[0].value, ast.Call)
            or not isinstance(returns[0].value.func, (ast.Name, ast.Attribute))
        ):
            return result
        result_class = self.resolve(
            consumer[1], tuple(self.audit._name(returns[0].value.func).split("."))
        )
        if result_class is not None and result_class[0] == "class":
            result.add(result_class[:3])
        return result

    @staticmethod
    def _demand_lexical_scope(ancestors, module):
        for item in reversed(ancestors):
            if isinstance(
                item,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
            ):
                return item
        return module

    def _demand_reflection_affects(
        self, receiver_class, literal_attr, enum_key, tail, direct_dependency
    ):
        """Tie reflective attribute operations to the enum class or typed field they can reach."""
        if direct_dependency:
            return True
        if receiver_class is None:
            return False
        candidate_class = enum_key[1:3]
        if receiver_class == candidate_class:
            return literal_attr is None or literal_attr == (tail[0] if tail else None)
        definition = self.objects.get(receiver_class)
        if not isinstance(definition, ast.ClassDef):
            return False
        for item in definition.body:
            if not (
                isinstance(item, ast.AnnAssign)
                and isinstance(item.target, ast.Name)
                and (literal_attr is None or item.target.id == literal_attr)
            ):
                continue
            if self._enum_annotation_contains(
                receiver_class[0], item.annotation, enum_key
            ):
                return True
        return False

    def _demand_receiver_class(self, path, expression, ancestors):
        parts = tuple(self.audit._name(expression).split("."))
        if not parts:
            return None
        resolved = self.resolve(path, parts)
        if resolved is not None and resolved[0] == "class" and not resolved[3]:
            return resolved[1:3]
        if len(parts) != 1:
            return None
        name = parts[0]
        scope = self._demand_lexical_scope(ancestors, self.trees[path])
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotation_class = self._demand_receiver_from_annotation(path, scope, name)
            if annotation_class is not None:
                return annotation_class
            assignment_class = self._demand_receiver_from_assignment(path, scope, name)
            if assignment_class is not None:
                return assignment_class
        for owner in reversed(ancestors):
            if isinstance(owner, ast.ClassDef) and name == "self":
                return path, owner.name
        return None

    def _demand_receiver_from_annotation(self, path, scope, name):
        for argument in (
            *scope.args.posonlyargs,
            *scope.args.args,
            *scope.args.kwonlyargs,
        ):
            if argument.arg != name or argument.annotation is None:
                continue
            annotation = argument.annotation
            if isinstance(annotation, ast.Constant) and type(annotation.value) is str:
                if len(annotation.value) > 256:
                    return None
                try:
                    annotation = ast.parse(annotation.value, mode="eval").body
                except (SyntaxError, ValueError):
                    return None
            for node in self._walk(annotation):
                if isinstance(node, (ast.Name, ast.Attribute)):
                    origin = self.resolve(
                        path, tuple(self.audit._name(node).split("."))
                    )
                    if origin is not None and origin[0] == "class":
                        return origin[1:3]
        return None

    def _demand_receiver_from_assignment(self, path, scope, name):
        assignments = [
            node
            for node in self._walk(scope)
            if isinstance(node, (ast.Assign, ast.AnnAssign))
            and any(
                isinstance(target, ast.Name) and target.id == name
                for target in (
                    node.targets if isinstance(node, ast.Assign) else [node.target]
                )
            )
        ]
        if len(assignments) != 1:
            return None
        value = assignments[0].value
        if isinstance(value, ast.Call) and isinstance(
            value.func, (ast.Name, ast.Attribute)
        ):
            value = value.func
        elif not isinstance(value, (ast.Name, ast.Attribute)):
            return None
        origin = self.resolve(path, tuple(self.audit._name(value).split(".")))
        return (
            origin[1:3]
            if origin is not None and origin[0] == "class" and not origin[3]
            else None
        )

    def _collect_enum_witnesses(self):
        """Apply the same all-reference consumer effects to the demanded enum index."""
        result = {}
        for (path, cls, member), declaration in self.members.items():
            witness = self._collect_enum_member_witness(path, cls, member, declaration)
            if witness is None:
                continue
            result[path, declaration.lineno, member] = witness
        return result

    def _collect_enum_member_witness(self, path, cls, member, declaration):
        if (path, cls, member) in self.enum_demand_rejected_keys:
            return None
        enum_key = ("class", path, cls)
        refs = self.refs.get(enum_key, [])
        if not refs:
            return None
        if not self._tick(len(refs)):
            return None
        relevant = [
            (consumer_path, node, tail)
            for consumer_path, node, tail in refs
            if not tail or tail[0] == member
        ]
        if not any(tail == (member,) for _, _, tail in relevant):
            return None
        effects = [
            self._enum_reference_effect(consumer_path, node, tail, member, enum_key)
            for consumer_path, node, tail in relevant
        ]
        if not effects or any(effect is None for effect in effects):
            return None
        return [
            {
                "path": consumer_path.relative_to(self.root).as_posix(),
                "line": node.lineno,
                "span": [
                    node.lineno,
                    node.col_offset,
                    node.end_lineno,
                    node.end_col_offset,
                ],
                "effect": effect,
                "source_sha256": getattr(
                    self.trees[consumer_path], "_oracle_source_sha256", None
                ),
            }
            for (consumer_path, node, _tail), effect in zip(relevant, effects)
        ]

    def _enum_reference_effect(self, path, node, tail, member, enum_key):
        if not tail:
            return (
                "ENUM_TYPE_ANNOTATION"
                if self._enum_type_consumer(path, node, enum_key)
                else None
            )
        if tail == (member,) and isinstance(node.ctx, ast.Load):
            if self.public(path, node):
                return "PUBLIC_ASSERTION_OR_RESPONSE"
            if self._enum_metadata_consumer(path, node, enum_key):
                return "TYPED_METADATA_CONSTRUCTOR"
        return None

    def _index_source_nodes(self, path, tree, total):
        nodes = []
        scope_nodes = []
        load_names = []
        provider_imports = []
        for node in self._walk(tree):
            total += 1
            if total > 200_000 or not self._tick(4):
                self._snapshot_incomplete()
                return None
            nodes.append(node)
            self.node_paths[id(node)] = path
            if isinstance(node, (ast.arg, ast.Global, ast.Nonlocal)) or (
                isinstance(node, ast.Name)
                and isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del))
            ):
                scope_nodes.append(node)
            if isinstance(node, ast.Name) and isinstance(
                getattr(node, "ctx", None), ast.Load
            ):
                load_names.append(node)
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                provider_imports.append(node)
        if not self.snapshot_complete:
            return None
        return total, nodes, scope_nodes, load_names, provider_imports

    def _snapshot_header_valid(self, path, tree, raw):
        if not isinstance(raw, bytes) or not isinstance(tree, ast.Module):
            return False
        if len(raw) > 1_000_000:
            return False
        digest = hashlib.sha256(raw).hexdigest()
        return self.inventory[path] == digest and digest == getattr(
            tree, "_oracle_source_sha256", None
        )

    def _snapshot_valid(self, path, tree, raw):
        if not self._snapshot_header_valid(path, tree, raw):
            return False
        return _ast_matches_source(raw, tree)

    def _finalize_fixture_parameters(self):
        self.provider_blocked_prefixes = finite_blocked_provider_prefixes(
            self.blocked, self.aliases
        )
        for path, node in self.pending_fixture_parameters:
            name = node.arg
            if name in self.imports[path] or not self._fixture_parameter_value(
                path, name, node
            ):
                self.blocked.add((path, name))
        self.provider_blocked_prefixes = finite_blocked_provider_prefixes(
            self.blocked, self.aliases
        )

    def _finite_pytest_provider_closed(self, candidate_path):
        if any(name.startswith("pytest_") for _, name in self.functions):
            return False
        if not all(
            self._finite_pytest_tree_closed(path, tree)
            for path, tree in self.trees.items()
        ):
            return False
        return self._provider_is_unmodified(
            "pytest", {"mark", "parametrize", "fixture"}
        )

    def _finite_pytest_tree_closed(self, path, tree):
        return all(
            self._finite_pytest_name_closed(path, node)
            for node in self._walk(tree)
            if isinstance(node, ast.Name)
        )

    def _finite_pytest_name_closed(self, path, node):
        canonical = self.audit._resolved_ast_name(node, self.aliases[path])
        if canonical != "pytest" and not canonical.startswith("pytest."):
            return True
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            return False
        if node.id in getattr(node, "_security_shadowed_names", set()):
            return False
        parent = self.parents.get(id(node))
        if (
            isinstance(parent, ast.Call)
            and parent.func is node
            and canonical.startswith("pytest.")
        ):
            return True
        if not isinstance(parent, ast.Attribute) or parent.value is not node:
            return False
        end = parent
        while isinstance(self.parents.get(id(end)), ast.Attribute):
            end = self.parents[id(end)]
        consumer = self.parents.get(id(end))
        if isinstance(consumer, ast.Call) and consumer.func is end:
            return True
        if (
            isinstance(consumer, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and end in consumer.decorator_list
            and (
                self.audit._resolved_ast_name(end, self.aliases[path])
                == "pytest.fixture"
                or self.audit._resolved_ast_name(end, self.aliases[path]).startswith(
                    "pytest.mark."
                )
            )
        ):
            return True
        if isinstance(consumer, ast.arg) and consumer.annotation is end:
            return True
        return (
            isinstance(consumer, (ast.FunctionDef, ast.AsyncFunctionDef))
            and consumer.returns is end
        )

    @staticmethod
    def _finite_module_initializer_safe(tree):
        pending = list(tree.body)
        local_functions = {
            n.name
            for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        while pending:
            node = pending.pop()
            if (
                isinstance(node, ast.ImportFrom)
                and node.module == "builtins"
                and any(
                    alias.name
                    in {
                        "globals",
                        "locals",
                        "vars",
                        "getattr",
                        "setattr",
                        "delattr",
                        "__import__",
                        "*",
                    }
                    for alias in node.names
                )
            ):
                return False
            if isinstance(node, ast.Name) and node.id in local_functions:
                return False
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pending.extend(node.decorator_list)
                pending.extend(node.args.defaults)
                pending.extend(value for value in node.args.kw_defaults if value)
                pending.extend(
                    arg.annotation
                    for arg in node.args.posonlyargs
                    + node.args.args
                    + node.args.kwonlyargs
                    if arg.annotation is not None
                )
                if node.returns is not None:
                    pending.append(node.returns)
                continue
            if isinstance(node, ast.Name) and node.id in {
                "globals",
                "locals",
                "vars",
                "getattr",
                "setattr",
                "delattr",
                "__import__",
                "__builtins__",
                "builtins",
            }:
                return False
            if isinstance(node, ast.Attribute) and node.attr in {
                "__dict__",
                "__globals__",
                "__builtins__",
            }:
                return False
            pending.extend(ast.iter_child_nodes(node))
        return True

    def _objects(self, path, tree):
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                self.objects[path, node.name] = node
                self._class_members(path, node)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[path, node.name] = node
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = (
                    node.targets if isinstance(node, ast.Assign) else [node.target]
                )
                if len(targets) == 1 and isinstance(targets[0], ast.Name):
                    self.objects[path, targets[0].id] = node.value

    def _class_members(self, path, owner):
        for item in owner.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.methods[path, owner.name, item.name] = item
                continue
            if not isinstance(item, (ast.Assign, ast.AnnAssign)):
                continue
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            for target in targets:
                if (
                    isinstance(target, ast.Name)
                    and self.audit._SECRET_ASSIGNMENT.search(target.id)
                    and self.audit._credential_role_witness(
                        item, target, self.aliases[path]
                    )
                ):
                    self.members[path, owner.name, target.id] = item

    def _provider_uses(self):
        providers = {"enum.Enum", "fastapi.HTTPException", "fastapi.APIRouter"}
        for path, (_, _, _, load_names, provider_imports) in self.file_indexes.items():
            if not self._tick(len(provider_imports)):
                return
            aliases = self.audit._module_security_aliases(
                ast.Module(
                    body=provider_imports,
                    type_ignores=[],
                )
            )
            for node in load_names:
                if not self._tick():
                    return
                api = aliases.get(node.id, "")
                if api not in providers | {"enum", "fastapi"}:
                    continue
                end = node
                while (
                    isinstance(self.parents.get(id(end)), ast.Attribute)
                    and self._tick()
                ):
                    end = self.parents[id(end)]
                tail = self.audit._name(end).split(".")[1:]
                resolved = ".".join([api, *tail])
                parent = self.parents.get(id(end))
                valid = (
                    resolved == "enum.Enum"
                    and isinstance(parent, ast.ClassDef)
                    and end in parent.bases
                    or resolved in providers - {"enum.Enum"}
                    and isinstance(parent, ast.Call)
                    and parent.func is end
                    or resolved == "fastapi.APIRouter"
                    and isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and parent.returns is end
                )
                if not valid:
                    self.complete = False

        if any(
            p.name in {"enum.py", "fastapi.py"}
            or {"enum", "fastapi"} & set(p.relative_to(self.root).parts[:-1])
            for p in self.trees
        ):
            self.complete = False

    def _guarded_script_profile(self, path, tree):
        if len(tree.body) != 2:
            return None
        imported, guard = tree.body
        if (
            not isinstance(imported, ast.Import)
            or len(imported.names) != 1
            or imported.names[0].name != "uvicorn"
            or imported.names[0].asname is not None
            or self.aliases[path].get("uvicorn") != "uvicorn"
            or (path, "uvicorn") in self.blocked
            or not isinstance(guard, ast.If)
            or guard.orelse
            or not isinstance(guard.test, ast.Compare)
            or len(guard.test.ops) != 1
            or not isinstance(guard.test.ops[0], ast.Eq)
            or not isinstance(guard.test.left, ast.Name)
            or guard.test.left.id != "__name__"
            or len(guard.test.comparators) != 1
            or not isinstance(guard.test.comparators[0], ast.Constant)
            or guard.test.comparators[0].value != "__main__"
            or len(guard.body) != 1
            or not isinstance(guard.body[0], ast.Expr)
            or not isinstance(guard.body[0].value, ast.Call)
        ):
            return None
        call = guard.body[0].value
        if (
            not isinstance(call.func, ast.Attribute)
            or not isinstance(call.func.value, ast.Name)
            or call.func.value.id != "uvicorn"
            or call.func.attr != "run"
            or len(call.args) != 1
            or not isinstance(call.args[0], ast.Constant)
            or call.args[0].value != "app.app:app"
            or {item.arg for item in call.keywords} != {"host", "log_level"}
            or len(call.keywords) != 2
            or any(
                not isinstance(item.value, ast.Constant)
                or type(item.value.value) is not str
                for item in call.keywords
            )
        ):
            return None
        entry_imports = self.audit._oracle_imports(self.root, path, tree, self.eligible)
        if "uvicorn" in entry_imports:
            return None
        module = path.parent / "app" / "app.py"
        if module not in self.trees:
            return None
        return module, path.parent

    def _bind_guarded_script_imports(self):
        candidates = defaultdict(list)
        for path, tree in self.trees.items():
            profile = self._guarded_script_profile(path, tree)
            if profile is not None:
                candidates[profile[0]].append((path, profile[1]))
        for module, profiles in candidates.items():
            if len(profiles) == 1:
                entry, root = profiles[0]
                staged = self._guarded_import_stage(module, root)
                if staged is not None:
                    imports, top = staged
                    self._commit_guarded_imports(module, entry, root, imports, top)

    def _guarded_import_stage(self, module, root):
        resolved = self.audit._oracle_imports(
            root, module, self.trees[module], self.eligible
        )
        top = defaultdict(list)
        for statement in self.trees[module].body:
            for name in self.audit._bound_names(statement):
                top[name].append(statement)
        staged = {}
        for name, origin in resolved.items():
            if not origin[0].is_relative_to(root):
                continue
            current = self.imports[module].get(name)
            if name in self.imports[module]:
                if current != origin:
                    return None
                continue
            if len(top[name]) != 1 or not isinstance(
                top[name][0], (ast.Import, ast.ImportFrom)
            ):
                return None
            staged[name] = origin
        return (staged, top) if staged else None

    def _commit_guarded_imports(self, module, entry, root, staged, top):
        blocked_before = set(self.blocked)
        pending = self._scope_bindings(
            module,
            list(self._walk(self.trees[module])),
            set(staged),
            top,
            defer_fixture_checks=True,
        )
        self.blocked.update((module, node.arg) for node in pending)
        if any((module, name) in self.blocked for name in staged):
            self.blocked.difference_update(self.blocked - blocked_before)
            return False
        self.imports[module] = {**self.imports[module], **staged}
        self.source_profiles[module] = {
            "schema": "factory.guarded-uvicorn-import-root.v1",
            "entrypoint": entry.relative_to(self.root).as_posix(),
            "entrypoint_path": entry.relative_to(self.root).as_posix(),
            "entrypoint_sha256": getattr(
                self.trees[entry], "_oracle_source_sha256", None
            ),
            "module": "app.app",
            "source_path": module.relative_to(self.root).as_posix(),
            "module_sha256": getattr(self.trees[module], "_oracle_source_sha256", None),
            "import_root": root.relative_to(self.root).as_posix(),
            "invocation": "direct-script",
            "other_invocations": "UNKNOWN",
            "runtime_assurance": "INCOMPLETE",
        }
        return True

    def _bindings(self, path, nodes, scope_nodes, origins):
        tree = self.trees[path]
        top = defaultdict(list)
        for statement in tree.body:
            if not self._tick():
                return
            for name in self.audit._bound_names(statement):
                top[name].append(statement)
        self.blocked.update((path, name) for name in origins if len(top[name]) != 1)
        self.pending_fixture_parameters.extend(
            (path, node)
            for node in self._scope_bindings(
                path,
                scope_nodes,
                origins,
                top,
                defer_fixture_checks=True,
            )
        )
        if any(
            isinstance(n, ast.Name)
            and n.id in {"globals", "locals", "eval", "exec", "__import__", "vars"}
            or isinstance(n, ast.Attribute)
            and n.attr in {"__dict__", "import_module", "modules"}
            for n in nodes
        ):
            self.complete = False
        self._nested_imports(path, nodes)
        if any(
            isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
            for n in nodes
        ):
            self.complete = False

    def _scope_bindings(self, path, nodes, origins, top, *, defer_fixture_checks=False):
        pending = []
        for node in nodes:
            if not self._tick():
                return pending
            if isinstance(node, ast.arg) and node.arg in origins:
                if defer_fixture_checks and node.arg not in self.imports[path]:
                    pending.append(node)
                elif defer_fixture_checks or not self._fixture_parameter_value(
                    path, node.arg, node
                ):
                    self.blocked.add((path, node.arg))
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                self.blocked.update((path, name) for name in origins & set(node.names))
            if (
                isinstance(node, ast.Name)
                and node.id in origins
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                if self.parents.get(id(node)) not in top[node.id]:
                    self.blocked.add((path, node.id))
        return pending

    def _fixture_parameter_value(self, path, name, node):
        function = self._containing_function(node)
        fixture = self.functions.get((path, name))
        return bool(
            function
            and fixture
            and any(arg.arg == name for arg in function.args.args)
            and self._is_pytest_fixture(path, fixture)
            and self._nearest_fixture(path, name, function) == (path, fixture)
        )

    def _nested_imports(self, path, nodes):
        tree = self.trees[path]
        for node in nodes:
            if isinstance(node, (ast.Import, ast.ImportFrom)) and node not in tree.body:
                view = self.audit._oracle_imports(
                    self.root,
                    path,
                    ast.Module(body=[node], type_ignores=[]),
                    self.eligible,
                )
                self.unmodeled_imports.extend(view.values())

    def _relevant_origin(self, source, symbol):
        if not self._tick(len(self.members)):
            return False
        if (
            symbol is None
            and source.name == "__init__.py"
            and any(p.is_relative_to(source.parent) for p, _, _ in self.members)
        ):
            return True
        names = (
            [symbol]
            if symbol
            else [name for p, name in self.objects if p == source]
            + list(self.imports[source])
        )
        candidate_classes = {(p, cls) for p, cls, _ in self.members}
        for name in names:
            ref = self.resolve(source, (name,))
            if ref and ref[0] == "class" and ref[1:3] in candidate_classes:
                return True
            if ref and ref[0] == "value":
                value = self.objects.get(ref[1:3])
                for node in self._walk(value):
                    if isinstance(node, (ast.Name, ast.Attribute)):
                        use = self.resolve(
                            ref[1], tuple(self.audit._name(node).split("."))
                        )
                        if use and use[0] == "class" and use[1:3] in candidate_classes:
                            return True
        return False

    def _reject_unmodeled_origins(self):
        self.ignore_blocked = True
        for path, name in self.blocked:
            imported = self.imports[path].get(name)
            if imported and self._relevant_origin(*imported):
                self.complete = False
            if self._relevant_origin(path, name):
                self.complete = False
        if any(self._relevant_origin(*origin) for origin in self.unmodeled_imports):
            self.complete = False
        self.ignore_blocked = False

    def resolve(self, path, parts, seen=()):
        """Resolve a bounded source name through captured classes, functions, values, and imports; return None on cycles, blocked names, or budget exhaustion."""
        if not self._tick():
            return None
        if not parts or (path, parts) in seen or len(seen) > 16:
            return None
        name, *tail = parts
        if (path, name) in self.blocked and not getattr(self, "ignore_blocked", False):
            return None
        seen = (*seen, (path, parts))
        obj = self.objects.get((path, name))
        if isinstance(obj, ast.ClassDef):
            return "class", path, name, tuple(tail)
        if (path, name) in self.functions:
            return "function", path, name, tuple(tail)
        if obj is not None:
            if isinstance(obj, (ast.Name, ast.Attribute)):
                return self.resolve(
                    path, (*self.audit._name(obj).split("."), *tail), seen
                )
            return "value", path, name, tuple(tail)
        return self._resolve_import(path, name, tail, seen)

    def _resolve_import(self, path, name, tail, seen):
        imported = self.imports[path].get(name)
        if name in self.imports[path] and imported is None:
            if self.enum_demand_only:
                self.demand_unresolved_imports.add((path, name))
            else:
                self.complete = False
        if imported is None:
            return None
        source, symbol = imported
        if (
            symbol is None
            or symbol == source.stem
            and (source, symbol) not in self.objects
        ):
            return (
                self.resolve(source, tuple(tail), seen)
                if tail
                else ("module", source, "", ())
            )
        return self.resolve(source, (symbol, *tail), seen)

    def _references(self):
        for path, (_, _, _, load_names, _) in self.file_indexes.items():
            for node in load_names:
                if not self._tick():
                    return
                if self._fixture_parameter_value(path, node.id, node):
                    continue
                end = node
                while (
                    isinstance(self.parents.get(id(end)), ast.Attribute)
                    and self._tick()
                ):
                    end = self.parents[id(end)]
                ref = self.resolve(path, tuple(self.audit._name(end).split(".")))
                if ref is not None:
                    if ref[0] == "module" and self._relevant_origin(ref[1], None):
                        self.complete = False
                    self.refs[ref[:3]].append((path, end, ref[3]))

    def _router(self, path, call):
        if not isinstance(call.func, ast.Attribute) or call.func.attr not in {
            "get",
            "post",
            "put",
            "patch",
            "delete",
            "options",
            "head",
            "api_route",
        }:
            return False
        receiver = call.func.value
        if not isinstance(receiver, ast.Name):
            return False
        scope = getattr(call, "_security_lexical_scope", None)
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        stores = [
            n
            for n in self._walk(scope)
            if isinstance(n, ast.Name)
            and n.id == receiver.id
            and isinstance(n.ctx, (ast.Store, ast.Del))
        ]
        if len(stores) != 1:
            return False
        assignment = self.parents.get(id(stores[0]))
        if (
            not isinstance(assignment, ast.Assign)
            or len(assignment.targets) != 1
            or not isinstance(assignment.value, ast.Call)
        ):
            return False
        if (
            self.integrity.security_call_name(assignment.value, self.aliases[path])
            != "fastapi.APIRouter"
        ):
            return False
        return self._router_closed(scope, receiver)

    def _router_closed(self, scope, receiver):
        for node in self._walk(scope):
            if (
                isinstance(node, ast.Attribute)
                and self.audit._name(node.value) == receiver.id
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                return False
            if (
                isinstance(node, ast.Name)
                and node.id == receiver.id
                and isinstance(node.ctx, ast.Load)
            ):
                parent = self.parents.get(id(node))
                if isinstance(parent, ast.Return) and parent.value is node:
                    if not self._router_return_consumers(scope):
                        return False
                    continue
                if isinstance(parent, ast.Attribute):
                    invocation = self.parents.get(id(parent))
                    if (
                        parent.attr
                        not in {
                            "get",
                            "post",
                            "put",
                            "patch",
                            "delete",
                            "options",
                            "head",
                            "api_route",
                        }
                        or not isinstance(invocation, ast.Call)
                        or invocation.func is not parent
                    ):
                        return False
                else:
                    return False
        return True

    def _router_return_consumers(self, factory):
        path = self.node_paths.get(id(factory))
        if path is None:
            return False
        key = ("function", path, factory.name)
        uses = self.refs.get(key, [])
        if not uses or not self._tick(len(uses)):
            return False
        wrapped = []
        for use_path, end, tail in uses:
            if tail:
                return False
            call = self.parents.get(id(end))
            if not isinstance(call, ast.Call) or call.func is not end:
                return False
            parent = self.parents.get(id(call))
            if isinstance(parent, ast.Return) and parent.value is call:
                wrapper = getattr(call, "_security_lexical_scope", None)
                wrapper_path = self.node_paths.get(id(wrapper), use_path)
                owner = self.parents.get(id(wrapper)) if wrapper is not None else None
                if not isinstance(owner, ast.ClassDef) or not self._router_wrapper_safe(
                    wrapper_path, owner, wrapper, call
                ):
                    return False
                wrapped.append((wrapper_path, owner, wrapper))
            elif not self._router_call_published(use_path, call):
                from .credential_endpoint_admission import router_factory_call_published

                if not router_factory_call_published(self, use_path, call):
                    return False
        return bool(uses) and all(
            self._router_wrapper_consumers(*item) for item in wrapped
        )

    def _router_wrapper_safe(self, path, owner, method, returned_call):
        body = [
            node
            for node in method.body
            if not isinstance(node, ast.Expr)
            or not isinstance(node.value, ast.Constant)
            or not isinstance(node.value.value, str)
        ]
        return (
            not owner.decorator_list
            and self._router_wrapper_class_safe(path, owner)
            and not method.decorator_list
            and len(body) == 1
            and isinstance(body[0], ast.Return)
            and body[0].value is returned_call
            and (path, owner.name, method.name) in self.methods
        )

    def _router_wrapper_class_safe(self, path, owner):
        hooks = {
            "__class_getitem__",
            "__delattr__",
            "__getattr__",
            "__getattribute__",
            "__init_subclass__",
            "__mro_entries__",
            "__new__",
            "__setattr__",
        }
        return (
            not owner.keywords
            and all(self._router_wrapper_base_safe(path, base) for base in owner.bases)
            and not any(
                self.audit._bound_names(member) & hooks for member in owner.body
            )
        )

    def _router_wrapper_base_safe(self, path, base):
        target = base.value if isinstance(base, ast.Subscript) else base
        if not isinstance(target, (ast.Name, ast.Attribute)):
            return False
        parts = self.audit._name(target).split(".")
        canonical = self.aliases[path].get(parts[0], parts[0])
        canonical = ".".join((canonical, *parts[1:]))
        if canonical != "typing.Generic" or not isinstance(base, ast.Subscript):
            return False
        arguments = (
            base.slice.elts if isinstance(base.slice, ast.Tuple) else [base.slice]
        )
        return bool(arguments) and all(
            isinstance(argument, ast.Attribute) and isinstance(argument.value, ast.Name)
            for argument in arguments
        )

    def _router_wrapper_consumers(self, path, owner, method):
        return _memo(
            self,
            "router_wrapper_cache",
            (path, id(owner), id(method)),
            lambda: self._router_wrapper_consumers_uncached(path, owner, method),
        )

    def _router_wrapper_consumers_uncached(self, path, owner, method):
        found = 0
        for source, tree in self.trees.items():
            for node in self._walk(tree):
                if not isinstance(node, ast.Attribute) or node.attr != method.name:
                    continue
                parent = self.parents.get(id(node))
                if not isinstance(parent, ast.Call) or parent.func is not node:
                    return False
                if self._class_of_expression(
                    source,
                    node.value,
                    getattr(parent, "_security_lexical_scope", None),
                ) != (path, owner.name):
                    return False
                if not self._router_call_published(source, parent):
                    return False
                found += 1
        return found > 0

    def _class_of_expression(self, path, value, scope, seen=()):
        if not self._tick() or id(value) in seen or len(seen) > 8:
            return None
        seen = (*seen, id(value))
        if isinstance(value, ast.Name) and isinstance(
            scope, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            value = self._class_scope_value(path, value, scope)
            if value is None:
                return None
        if isinstance(value, ast.Call):
            value = value.func
        if isinstance(value, ast.Subscript):
            value = value.value
        if not isinstance(value, (ast.Name, ast.Attribute)):
            return None
        resolved = self.resolve(path, tuple(self.audit._name(value).split(".")))
        if resolved and resolved[0] == "class" and not resolved[3]:
            return resolved[1], resolved[2]
        if resolved and resolved[0] == "value" and not resolved[3]:
            origin = self.objects.get(resolved[1:3])
            if isinstance(origin, ast.AST):
                return self._class_of_expression(resolved[1], origin, None, seen)
        return None

    def _class_scope_value(self, path, value, scope):
        binding = self._unique_name_assignment(scope, value.id)
        local_bindings = [
            statement
            for statement in scope.body
            if value.id in self.audit._bound_names(statement)
        ]
        if binding is not None:
            return (
                binding.value
                if len(local_bindings) == 1 and local_bindings[0] is binding
                else None
            )
        if local_bindings:
            return None
        arguments = (
            *scope.args.posonlyargs,
            *scope.args.args,
            *scope.args.kwonlyargs,
            scope.args.vararg,
            scope.args.kwarg,
        )
        if not any(arg is not None and arg.arg == value.id for arg in arguments):
            return value
        fixture = self._nearest_fixture(path, value.id)
        if fixture is None or not self._is_pytest_fixture(*fixture):
            return None
        returns = [node for node in fixture[1].body if isinstance(node, ast.Return)]
        return (
            returns[0].value
            if len(returns) == 1 and isinstance(returns[0].value, ast.Call)
            else None
        )

    def _unique_name_assignment(self, scope, name):
        key = id(scope)
        if key not in self.assignment_cache:
            index = defaultdict(list)
            for node in self._walk(scope):
                if isinstance(node, ast.Name) and isinstance(
                    node.ctx, (ast.Store, ast.Del)
                ):
                    index[node.id].append(node)
            if not self.snapshot_complete:
                return None
            self.assignment_cache[key] = index
        writes = self.assignment_cache[key].get(name, [])
        if len(writes) != 1 or isinstance(writes[0].ctx, ast.Del):
            return None
        binding = self.parents.get(id(writes[0]))
        if isinstance(binding, ast.AnnAssign) and binding.target is writes[0]:
            return binding
        if isinstance(binding, ast.Assign) and writes[0] in binding.targets:
            return binding
        if isinstance(binding, ast.NamedExpr) and binding.target is writes[0]:
            return binding
        return None

    def _router_call_published(self, path, call):
        parent = self.parents.get(id(call))
        if isinstance(parent, ast.Call) and call in parent.args:
            return bool(
                parent.args and parent.args[0] is call
            ) and self._fastapi_include(path, parent)
        if isinstance(parent, ast.keyword) and parent.arg == "router":
            outer = self.parents.get(id(parent))
            return isinstance(outer, ast.Call) and self._fastapi_include(path, outer)
        return self._router_assignment_published(path, call, parent)

    def _router_assignment_published(self, path, call, parent):
        if not isinstance(parent, (ast.Assign, ast.AnnAssign)):
            return False
        targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            return False
        scope = getattr(parent, "_security_lexical_scope", None)
        if scope is None:
            scope = self.trees[path]
        alias = targets[0].id
        found = 0
        for node in self._walk(scope):
            if not isinstance(node, ast.Name) or node.id != alias:
                continue
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                if node is not targets[0]:
                    return False
                continue
            parent_node = self.parents.get(id(node))
            if not isinstance(parent_node, ast.Call):
                return False
            if (
                not parent_node.args
                or parent_node.args[0] is not node
                or not self._fastapi_include(path, parent_node)
            ):
                return False
            found += 1
        return found > 0

    def _fastapi_include(self, path, call):
        if (
            not isinstance(call.func, ast.Attribute)
            or call.func.attr != "include_router"
            or not call.args
            or not isinstance(call.func.value, ast.Name)
        ):
            return False
        app_name = call.func.value.id
        scope = getattr(call, "_security_lexical_scope", None)
        value = None
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            assignments = [
                statement
                for statement in scope.body
                if isinstance(statement, (ast.Assign, ast.AnnAssign))
                and any(
                    isinstance(target, ast.Name) and target.id == app_name
                    for target in (
                        statement.targets
                        if isinstance(statement, ast.Assign)
                        else [statement.target]
                    )
                )
            ]
            if len(assignments) != 1:
                return False
            value = assignments[0].value
            binding = self._unique_name_assignment(scope, app_name)
        else:
            value = self.objects.get((path, app_name))
            if isinstance(value, (ast.Assign, ast.AnnAssign)):
                value = value.value
            binding = self._unique_name_assignment(self.trees[path], app_name)
        if (
            not isinstance(value, ast.Call)
            or self.integrity.security_call_name(value, self.aliases[path])
            != "fastapi.FastAPI"
            or binding is None
            or binding.value is not value
        ):
            return False
        for node in self._walk(scope or self.trees[path]):
            if (
                isinstance(node, ast.Attribute)
                and self.audit._name(node.value) == app_name
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                return False
        return self._fastapi_app_uses_closed(path, scope, app_name, binding)

    def _fastapi_app_uses_closed(self, path, scope, app_name, binding):
        for node in self._walk(scope or self.trees[path]):
            if isinstance(node, ast.Name) and node.id == app_name:
                if not self._fastapi_app_use_closed(
                    path, scope, app_name, binding, node
                ):
                    return False
        return True

    def _fastapi_app_use_closed(self, path, scope, app_name, binding, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            targets = (
                binding.targets if isinstance(binding, ast.Assign) else [binding.target]
            )
            return node in targets
        parent = self.parents.get(id(node))
        if isinstance(parent, ast.Return) and parent.value is node:
            return self._returned_app_fixture_closed(path, scope, app_name)
        if isinstance(parent, ast.Call) and node in parent.args:
            loop = self.parents.get(id(parent))
            return (
                isinstance(loop, ast.AsyncFor)
                and loop.iter is parent
                and isinstance(loop.target, ast.Name)
                and self._test_client_fixture(path, scope, app_name, loop.target.id)
            )
        if not isinstance(parent, ast.Attribute) or parent.value is not node:
            return False
        invocation = self.parents.get(id(parent))
        if not isinstance(invocation, ast.Call) or invocation.func is not parent:
            return False
        if parent.attr in {
            "get",
            "post",
            "put",
            "patch",
            "delete",
            "options",
            "head",
            "api_route",
            "include_router",
        }:
            return True
        return (
            parent.attr == "url_path_for"
            and not invocation.keywords
            and all(
                isinstance(arg, ast.Constant)
                and type(arg.value) in {str, int, bool, type(None)}
                for arg in invocation.args
            )
        )

    def _fixture_export_closed(self, path, fixture):
        if (
            (path, fixture.name) in self.blocked
            or not self._is_pytest_fixture(path, fixture)
            or self.refs.get(("function", path, fixture.name))
            or any(
                origin == (path, fixture.name) or origin == (path, None)
                for view in self.imports.values()
                for origin in view.values()
            )
        ):
            return False
        return not any(
            isinstance(node, ast.Attribute) and node.attr == "getfixturevalue"
            for node in self._walk(self.trees[path])
        )

    def _returned_app_fixture_closed(self, path, fixture, app_name):
        key = path, getattr(fixture, "name", None), app_name
        if key in self.app_fixture_cache:
            return self.app_fixture_cache[key]
        self.app_fixture_cache[key] = False
        if not isinstance(fixture, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        returns = [node for node in self._walk(fixture) if isinstance(node, ast.Return)]
        if (
            not self._fixture_export_closed(path, fixture)
            or len(returns) != 1
            or not isinstance(returns[0].value, ast.Name)
            or returns[0].value.id != app_name
        ):
            return False
        self.app_fixture_cache[key] = self._app_fixture_consumers_closed(path, fixture)
        return self.app_fixture_cache[key]

    def _app_fixture_consumers_closed(self, path, fixture):
        consumers = 0
        for source, tree in self.trees.items():
            for caller in self._walk(tree):
                if not isinstance(caller, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                parameters = [
                    arg.arg
                    for arg in (
                        *caller.args.posonlyargs,
                        *caller.args.args,
                        *caller.args.kwonlyargs,
                    )
                    if arg.arg == fixture.name
                ]
                if not parameters:
                    continue
                origin = self._nearest_fixture(source, fixture.name, caller)
                if origin is None:
                    if source == path:
                        return False
                    continue
                if origin != (path, fixture) or len(parameters) != 1:
                    continue
                if self._app_client_consumer(source, caller, parameters[0]):
                    consumers += 1
                elif self._app_openapi_consumer(source, caller, parameters[0]):
                    consumers += 1
                else:
                    return False
        return consumers > 0

    def _parameter_used_once(self, scope, name, allowed):
        uses = [
            node
            for node in self._walk(scope)
            if isinstance(node, ast.Name) and node.id == name
        ]
        return (
            len(uses) == 1
            and uses[0] is allowed
            and not any(name in self.audit._bound_names(stmt) for stmt in scope.body)
        )

    def _app_client_consumer(self, path, function, parameter):
        if not self._is_pytest_fixture(path, function):
            return False
        loops = [
            node
            for node in self._walk(function)
            if isinstance(node, ast.AsyncFor)
            and isinstance(node.target, ast.Name)
            and isinstance(node.iter, ast.Call)
            and len(node.iter.args) == 1
            and isinstance(node.iter.args[0], ast.Name)
            and node.iter.args[0].id == parameter
            and not node.iter.keywords
        ]
        return (
            len(loops) == 1
            and self._parameter_used_once(function, parameter, loops[0].iter.args[0])
            and self._test_client_fixture(path, function, parameter, loops[0].target.id)
        )

    def _app_openapi_consumer(self, path, function, parameter):
        if not self._is_pytest_fixture(path, function):
            return False
        returns = [node for node in function.body if isinstance(node, ast.Return)]
        if len(returns) != 1 or not isinstance(returns[0].value, ast.Call):
            return False
        call = returns[0].value
        if (
            not isinstance(call.func, ast.Attribute)
            or call.func.attr != "openapi"
            or not isinstance(call.func.value, ast.Name)
            or call.args
            or call.keywords
        ):
            return False
        return (
            self._parameter_used_once(function, parameter, call.func.value)
            and call.func.value.id == parameter
            and self._openapi_fixture_consumers_closed(path, function)
        )

    def _openapi_fixture_consumers_closed(self, path, fixture):
        if not self._fixture_export_closed(path, fixture):
            return False
        found = 0
        for source, tree in self.trees.items():
            for consumer in self._walk(tree):
                if not isinstance(consumer, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                parameters = [
                    arg.arg
                    for arg in (
                        *consumer.args.posonlyargs,
                        *consumer.args.args,
                        *consumer.args.kwonlyargs,
                    )
                    if arg.arg == fixture.name
                ]
                if not parameters:
                    continue
                origin = self._nearest_fixture(source, fixture.name, consumer)
                if origin is None:
                    if source == path:
                        return False
                    continue
                if origin != (path, fixture) or len(parameters) != 1:
                    continue
                if not self._openapi_projection_only(source, consumer, parameters[0]):
                    return False
                found += 1
        return found > 0

    def _openapi_projection_only(self, path, function, parameter):
        uses = [
            node
            for node in self._walk(function)
            if isinstance(node, ast.Name) and node.id == parameter
        ]
        if len(uses) != 1 or not isinstance(uses[0].ctx, ast.Load):
            return False
        outer = uses[0]
        while True:
            parent = self.parents.get(id(outer))
            if not isinstance(parent, ast.Subscript) or parent.value is not outer:
                break
            if (
                not isinstance(parent.slice, ast.Constant)
                or type(parent.slice.value) is not str
            ):
                return False
            outer = parent
        assignment = self.parents.get(id(outer))
        if (
            not isinstance(assignment, ast.Assign)
            or assignment.value is not outer
            or assignment not in function.body
            or len(assignment.targets) != 1
            or not isinstance(assignment.targets[0], ast.Name)
        ):
            return False
        route_name = assignment.targets[0].id
        if self._unique_name_assignment(function, route_name) is not assignment:
            return False
        route_uses = [
            node
            for node in self._walk(function)
            if isinstance(node, ast.Name)
            and node.id == route_name
            and isinstance(node.ctx, ast.Load)
        ]
        if len(route_uses) != 1:
            return False
        return self._openapi_response_keys_asserted(path, function, route_uses[0])

    def _openapi_response_keys_asserted(self, path, function, route_use):
        response = self.parents.get(id(route_use))
        if (
            not isinstance(response, ast.Subscript)
            or response.value is not route_use
            or not isinstance(response.slice, ast.Constant)
            or response.slice.value != "responses"
        ):
            return False
        keys = self.parents.get(id(response))
        keys_call = self.parents.get(id(keys))
        listed = self.parents.get(id(keys_call))
        comparison = self.parents.get(id(listed))
        assertion = self.parents.get(id(comparison))
        if (
            not isinstance(keys, ast.Attribute)
            or keys.value is not response
            or keys.attr != "keys"
            or not isinstance(keys_call, ast.Call)
            or keys_call.func is not keys
            or keys_call.args
            or keys_call.keywords
            or not isinstance(listed, ast.Call)
            or not isinstance(listed.func, ast.Name)
            or listed.func.id != "list"
            or listed.args != [keys_call]
            or listed.keywords
            or not isinstance(comparison, ast.Compare)
            or len(comparison.ops) != 1
            or not isinstance(comparison.ops[0], ast.Eq)
            or len(comparison.comparators) != 1
            or not isinstance(assertion, ast.Assert)
            or assertion.msg is not None
        ):
            return False
        expected = (
            comparison.comparators[0] if comparison.left is listed else comparison.left
        )
        if (
            (comparison.left is not listed and comparison.comparators[0] is not listed)
            or not isinstance(expected, ast.List)
            or any(
                not isinstance(item, ast.Constant) or type(item.value) is not str
                for item in expected.elts
            )
        ):
            return False
        if self.aliases[path].get("list") is not None:
            return False
        return not any(
            isinstance(node, ast.Name)
            and node.id == "list"
            and isinstance(node.ctx, (ast.Store, ast.Del))
            or isinstance(node, ast.arg)
            and node.arg == "list"
            for node in self._walk(self.trees[path])
        )

    def public(self, path, node, seen=()):
        """Determine whether a value appears in a public assertion, response, detail field, or top-level assignment according to the captured AST."""
        if not self._tick():
            return False
        if id(node) in seen or len(seen) > 16:
            return False
        seen = (*seen, id(node))
        while (
            isinstance(self.parents.get(id(node)), (ast.Dict, ast.List, ast.Tuple))
            and self._tick()
        ):
            node = self.parents[id(node)]
        parent = self.parents.get(id(node))
        if isinstance(parent, ast.keyword):
            call = self.parents.get(id(parent))
            if not isinstance(call, ast.Call):
                return False
            if parent.arg == "detail":
                return self._public_detail(path, call)
            return parent.arg == "responses" and self._router(path, call)
        if (
            isinstance(parent, (ast.Assign, ast.AnnAssign))
            and parent.value is node
            and parent in self.trees[path].body
        ):
            return self._public_assignment(path, parent, seen)
        return self._primitive_assertion(path, node, parent) or self._public_assertion(
            path, node, parent
        )

    def _enum_metadata_consumer(self, path, node, enum_key):
        """Prove a member read is a typed, immutable metadata constructor input."""
        value = node
        parent = self.parents.get(id(value))
        while isinstance(parent, ast.Tuple) and parent.elts and self._tick():
            value, parent = parent, self.parents.get(id(parent))
        call = (
            self.parents.get(id(parent))
            if isinstance(parent, ast.keyword)
            else parent
            if isinstance(parent, ast.Call)
            else None
        )
        if not isinstance(call, ast.Call) or not isinstance(
            call.func, (ast.Name, ast.Attribute)
        ):
            return False
        consumer = self.resolve(path, tuple(self.audit._name(call.func).split(".")))
        if consumer is None:
            return False
        field_name = self._enum_metadata_argument_field(
            path, value, parent, call, consumer
        )
        if field_name is None:
            return False
        if consumer[0] == "class":
            return self._enum_metadata_class_field(consumer, field_name, enum_key)
        if consumer[0] != "function":
            return False
        return self._enum_metadata_function_field(consumer, field_name, enum_key)

    def _enum_metadata_argument_field(self, path, value, parent, call, consumer):
        if isinstance(parent, ast.Call):
            return self._enum_metadata_positional_field(value, call, consumer)
        if isinstance(parent, ast.keyword) and parent.value is value:
            return parent.arg
        return None

    def _enum_metadata_positional_field(self, value, call, consumer):
        if (
            value not in call.args
            or any(isinstance(item, ast.Starred) for item in call.args)
            or any(item.arg is None for item in call.keywords)
        ):
            return None
        position = call.args.index(value)
        if consumer[0] == "function":
            helper = self.functions.get(consumer[1:3])
            if not isinstance(helper, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return None
            positional = (*helper.args.posonlyargs, *helper.args.args)
            field_name = (
                positional[position].arg if position < len(positional) else None
            )
        elif consumer[0] == "class":
            definition = self.objects.get(consumer[1:3])
            if not isinstance(
                definition, ast.ClassDef
            ) or not self._frozen_metadata_class(consumer[1], definition):
                return None
            fields = [
                item.target.id
                for item in definition.body
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
            ]
            field_name = fields[position] if position < len(fields) else None
        else:
            return None
        if field_name is None or any(item.arg == field_name for item in call.keywords):
            return None
        return field_name

    def _enum_metadata_class_field(self, consumer, field_name, enum_key):
        definition_path = consumer[1]
        definition = self.objects.get(consumer[1:3])
        if not isinstance(definition, ast.ClassDef) or not self._frozen_metadata_class(
            definition_path, definition
        ):
            return False
        field = next(
            (
                item
                for item in definition.body
                if isinstance(item, ast.AnnAssign)
                and isinstance(item.target, ast.Name)
                and item.target.id == field_name
            ),
            None,
        )
        return bool(
            field is not None
            and self._enum_annotation_contains(
                definition_path, field.annotation, enum_key
            )
            and self._metadata_field_escapes(definition_path, definition, field_name)
            == "closed-benign"
        )

    def _enum_metadata_function_field(self, consumer, field_name, enum_key):
        helper = self.functions.get(consumer[1:3])
        if not self._enum_metadata_helper_header_closed(helper):
            return False
        argument = next(
            (
                arg
                for arg in (
                    *helper.args.posonlyargs,
                    *helper.args.args,
                    *helper.args.kwonlyargs,
                )
                if arg.arg == field_name
            ),
            None,
        )
        if (
            argument is None
            or argument.annotation is None
            or not self._enum_annotation_contains(
                consumer[1], argument.annotation, enum_key
            )
        ):
            return False
        return self._enum_metadata_helper_result(consumer, helper, field_name, enum_key)

    def _enum_metadata_helper_header_closed(self, helper):
        if not isinstance(helper, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        if (
            helper.decorator_list
            or helper.args.defaults
            or any(value is not None for value in helper.args.kw_defaults)
            or helper.args.vararg is not None
            or helper.args.kwarg is not None
        ):
            return False
        annotations = [
            *(
                arg.annotation
                for arg in (
                    *helper.args.posonlyargs,
                    *helper.args.args,
                    *helper.args.kwonlyargs,
                )
            ),
            helper.returns,
        ]
        return not any(
            isinstance(node, ast.Call)
            for annotation in annotations
            if annotation is not None
            for node in self._walk(annotation)
        )

    def _enum_metadata_helper_result(self, consumer, helper, field_name, enum_key):
        returns = [item for item in helper.body if isinstance(item, ast.Return)]
        if (
            len(returns) != 1
            or len(helper.body) != 1
            or not isinstance(returns[0].value, ast.Call)
            or not isinstance(returns[0].value.func, (ast.Name, ast.Attribute))
        ):
            return False
        result = self.resolve(
            consumer[1], tuple(self.audit._name(returns[0].value.func).split("."))
        )
        if result is None or result[0] != "class":
            return False
        result_class = self.objects.get(result[1:3])
        result_path = result[1]
        if not isinstance(
            result_class, ast.ClassDef
        ) or not self._frozen_metadata_class(result_path, result_class):
            return False
        result_field = next(
            (
                item
                for item in result_class.body
                if isinstance(item, ast.AnnAssign)
                and isinstance(item.target, ast.Name)
                and item.target.id == field_name
            ),
            None,
        )
        forwarded = [
            item.value for item in returns[0].value.keywords if item.arg == field_name
        ]
        return bool(
            result_field is not None
            and self._enum_annotation_contains(
                result_path, result_field.annotation, enum_key
            )
            and self._metadata_field_escapes(result_path, result_class, field_name)
            == "closed-benign"
            and len(forwarded) == 1
            and isinstance(forwarded[0], ast.Name)
            and forwarded[0].id == field_name
            and sum(
                isinstance(use, ast.Name)
                and use.id == field_name
                and isinstance(use.ctx, ast.Load)
                for use in self._walk(helper)
            )
            == 1
        )

    def _metadata_field_escapes(self, definition_path, definition, field_name):
        key = definition_path, definition.name, field_name
        if not getattr(self, "metadata_field_escape_index_ready", False):
            self._build_metadata_field_escape_index()
        if not getattr(self, "metadata_field_escape_index_complete", False):
            return "unknown"
        return (
            "dangerous"
            if self.metadata_field_escape_cache.get(key, False)
            else "closed-benign"
        )

    def _build_metadata_field_escape_index(self):
        self.metadata_field_escape_cache = {}
        classes = {
            key
            for key, value in self.objects.items()
            if isinstance(value, ast.ClassDef)
            and self._frozen_metadata_class(key[0], value)
        }
        collected = self._metadata_field_instances(classes)
        if collected is None:
            return
        instances, instance_names, parents = collected
        escaped = set()
        for path, tree in self.trees.items():
            for node in self._walk(tree):
                if self._metadata_field_dynamic_call_blocks(path, node, instances):
                    self._metadata_field_escape_incomplete()
                    return
                escaped.update(
                    self._metadata_field_node_escapes(
                        path, node, classes, parents, instances, instance_names
                    )
                )
        for class_key in escaped:
            definition = self.objects.get(class_key)
            if isinstance(definition, ast.ClassDef):
                for item in definition.body:
                    if isinstance(item, ast.AnnAssign) and isinstance(
                        item.target, ast.Name
                    ):
                        self.metadata_field_escape_cache[
                            (*class_key, item.target.id)
                        ] = True
        self.metadata_field_escape_index_ready = True
        self.metadata_field_escape_index_complete = self.complete and not getattr(
            self, "demand_unresolved_imports", ()
        )

    def _metadata_field_instances(self, classes):
        instances = defaultdict(set)
        instance_names = defaultdict(set)
        parents = {}
        for path, tree in self.trees.items():
            stack = [(tree, None)]
            while stack:
                node, parent = stack.pop()
                if not self._tick():
                    self._metadata_field_escape_incomplete()
                    return None
                if parent is not None:
                    parents[id(node)] = parent
                stack.extend((child, node) for child in ast.iter_child_nodes(node))
                if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                    continue
                value = node.value
                targets = (
                    node.targets if isinstance(node, ast.Assign) else [node.target]
                )
                if (
                    len(targets) != 1
                    or not isinstance(targets[0], ast.Name)
                    or not isinstance(value, ast.Call)
                ):
                    continue
                instance = self._metadata_field_constructed_class(path, value, classes)
                if instance is not None:
                    instances[path, targets[0].id].add(instance)
                    instance_names[targets[0].id].add(instance)
        return instances, instance_names, parents

    def _metadata_field_constructed_class(self, path, value, classes):
        if not isinstance(value.func, (ast.Name, ast.Attribute)):
            return None
        resolved = self.resolve(path, tuple(self.audit._name(value.func).split(".")))
        result = resolved
        if resolved is not None and resolved[0] == "function":
            helper = self.functions.get(resolved[1:3])
            returns = (
                [item for item in helper.body if isinstance(item, ast.Return)]
                if isinstance(helper, (ast.FunctionDef, ast.AsyncFunctionDef))
                else []
            )
            if (
                len(returns) == 1
                and len(helper.body) == 1
                and not helper.decorator_list
                and isinstance(returns[0].value, ast.Call)
                and isinstance(returns[0].value.func, (ast.Name, ast.Attribute))
            ):
                result = self.resolve(
                    resolved[1],
                    tuple(self.audit._name(returns[0].value.func).split(".")),
                )
        if result is not None and result[0] == "class" and result[1:3] in classes:
            return result[1:3]
        return None

    def _metadata_field_node_escapes(
        self, path, node, classes, parents, instances, instance_names
    ):
        escaped = self._metadata_field_constructor_escape(path, node, classes, parents)
        escaped.update(self._metadata_field_export_escape(path, node, instances))
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            escaped.update(
                self._metadata_field_name_escape(path, node, instances, instance_names)
            )
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            escaped.update(self._metadata_field_attribute_escape(path, node, instances))
        return escaped

    def _metadata_field_constructor_escape(self, path, node, classes, parents):
        if not isinstance(node, ast.Call) or not isinstance(
            node.func, (ast.Name, ast.Attribute)
        ):
            return set()
        result = self.resolve(path, tuple(self.audit._name(node.func).split(".")))
        if result is None or result[0] != "class" or result[1:3] not in classes:
            return set()
        parent = parents.get(id(node))
        assigned = self._metadata_field_constructor_assignment(parent, node)
        returned = self._metadata_field_constructor_return(parent, parents)
        return set() if assigned or returned else {result[1:3]}

    @staticmethod
    def _metadata_field_constructor_assignment(parent, node):
        targets = (
            parent.targets
            if isinstance(parent, ast.Assign)
            else [parent.target]
            if isinstance(parent, ast.AnnAssign)
            else []
        )
        return (
            parent is not None
            and getattr(parent, "value", None) is node
            and len(targets) == 1
            and isinstance(targets[0], ast.Name)
        )

    @staticmethod
    def _metadata_field_constructor_return(parent, parents):
        owner = parents.get(id(parent)) if isinstance(parent, ast.Return) else None
        return (
            isinstance(parent, ast.Return)
            and isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef))
            and len(owner.body) == 1
            and not owner.decorator_list
        )

    def _metadata_field_dynamic_call_blocks(self, path, node, instances):
        if not isinstance(node, ast.Call):
            return False
        name = self.audit._resolved_ast_name(node.func, self.aliases[path])
        if name not in {
            "builtins.__import__",
            "__import__",
            "importlib.import_module",
            "builtins.eval",
            "eval",
            "builtins.exec",
            "exec",
            "globals",
            "locals",
            "vars",
            "getattr",
            "setattr",
            "delattr",
        }:
            return False
        imported = any(
            (resolved := self.resolve(path, (import_name,))) is not None
            and (
                resolved[0] == "value"
                and resolved[1:3] in instances
                or resolved[0] == "module"
                and any(owner == resolved[1] for owner, _ in instances)
            )
            for import_name in self.imports[path]
        )
        return (
            path in {owner for owner, _ in instances}
            or imported
            or path in getattr(self, "enum_effect_paths", ())
        )

    def _metadata_field_export_escape(self, path, node, instances):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            return set()
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not any(
            isinstance(target, ast.Name) and target.id == "__all__"
            for target in targets
        ):
            return set()
        names = self._metadata_field_exported_names(node.value)
        escaped = set()
        if not names:
            escaped.update(
                class_key
                for (owner, _), keys in instances.items()
                if owner == path
                for class_key in keys
            )
        for name in names:
            result = self.resolve(path, (name,))
            if result is not None and result[0] == "value" and result[1:3] in instances:
                escaped.add(result[1:3])
            origin = self.imports[path].get(name)
            if origin in instances:
                escaped.update(instances[origin])
        return escaped

    @staticmethod
    def _metadata_field_exported_names(value):
        if not isinstance(value, (ast.List, ast.Tuple)):
            return set()
        return {
            item.value
            for item in value.elts
            if isinstance(item, ast.Constant) and type(item.value) is str
        }

    def _metadata_field_name_escape(self, path, node, instances, instance_names):
        escaped = set(instance_names.get(node.id, ()))
        result = self.resolve(path, (node.id,))
        if (path, node.id) not in instances and not (
            result is not None and result[0] == "value" and result[1:3] in instances
        ):
            return escaped
        escaped.update(
            instances.get((path, node.id), {result[1:3]} if result else set())
        )
        return escaped

    def _metadata_field_attribute_escape(self, path, node, instances):
        result = self.resolve(path, tuple(self.audit._name(node).split(".")))
        if result is not None and result[0] == "value" and result[1:3] in instances:
            return {result[1:3]}
        return set()

    def _metadata_field_escape_incomplete(self):
        self.metadata_field_escape_index_ready = True
        self.metadata_field_escape_index_complete = False

    def _frozen_metadata_class(self, path, definition):
        if (
            definition.bases
            or definition.keywords
            or any(
                not isinstance(item, ast.Pass)
                and not isinstance(item, ast.AnnAssign)
                or isinstance(item, ast.AnnAssign)
                and (not isinstance(item.target, ast.Name) or item.value is not None)
                or isinstance(item, ast.AnnAssign)
                and any(
                    isinstance(node, ast.Call) for node in self._walk(item.annotation)
                )
                for item in definition.body
            )
            or not self._provider_is_unmodified("dataclasses", {"dataclass"})
        ):
            return False
        if len(definition.decorator_list) != 1:
            return False
        decorator = definition.decorator_list[0]
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if (
            self.audit._resolved_ast_name(target, self.aliases[path])
            != "dataclasses.dataclass"
        ):
            return False
        options = (
            {keyword.arg: keyword.value for keyword in decorator.keywords}
            if isinstance(decorator, ast.Call)
            else {}
        )
        return (
            isinstance(decorator, ast.Call)
            and not decorator.args
            and all(keyword.arg in {"frozen", "eq"} for keyword in decorator.keywords)
            and isinstance(options.get("frozen"), ast.Constant)
            and options["frozen"].value is True
            and isinstance(options.get("eq"), ast.Constant)
            and options["eq"].value is False
        )

    def _enum_annotation_contains(self, path, annotation, enum_key):
        if not self._provider_is_unmodified("enum", {"Enum"}):
            return False
        for node in self._walk(annotation):
            if not isinstance(node, (ast.Name, ast.Attribute)):
                continue
            resolved = self.resolve(path, tuple(self.audit._name(node).split(".")))
            if resolved is not None and resolved[:3] == enum_key:
                return True
        return False

    def _enum_type_consumer(self, path, node, enum_key):
        current = node
        while True:
            parent = self.parents.get(id(current))
            if isinstance(parent, ast.arg) and parent.annotation is not None:
                return self._enum_annotation_contains(path, parent.annotation, enum_key)
            if isinstance(parent, ast.AnnAssign) and parent.annotation is not None:
                return self._enum_annotation_contains(path, parent.annotation, enum_key)
            if not isinstance(parent, (ast.Subscript, ast.Tuple, ast.BinOp)):
                break
            current = parent
        parent = self.parents.get(id(node))
        if (
            isinstance(parent, ast.Call)
            and self.audit._resolved_ast_name(parent.func, self.aliases[path])
            == "isinstance"
            and len(parent.args) == 2
            and parent.args[1] is node
            and not parent.keywords
            and not self.integrity._builtin_repr_names_shadowed(parent, {"isinstance"})
        ):
            return True
        return False

    def _public_detail(self, path, call):
        from .context_efficiency import _module_import_aliases_are_closed

        if (
            self.integrity.security_call_name(call, self.aliases[path])
            != "fastapi.HTTPException"
        ):
            return False
        if path not in self.provider_closure:
            count = sum(1 for _ in self._walk(self.trees[path]))
            if not self._tick(count * 4):
                return False
            self.provider_closure[path] = _module_import_aliases_are_closed(
                self.trees[path], "fastapi", self.audit, api="fastapi.HTTPException"
            )
        return self.provider_closure[path]

    def _provider_is_unmodified(self, module, attributes):
        key = module, tuple(sorted(attributes))
        if key in self.provider_cache:
            return self.provider_cache[key]
        if module in self.provider_blocked_prefixes:
            self.provider_cache[key] = False
            return False
        provider_roots = {module, *(module + "." + item for item in attributes)}
        if any(
            (receiver == module and (attribute in attributes or attribute == "*"))
            or any(
                receiver == root or receiver.startswith(root + ".")
                for root in provider_roots - {module}
            )
            for receiver, attribute in self.provider_attribute_writes
        ):
            self.provider_cache[key] = False
            return False
        self.provider_cache[key] = True
        return True

    def _is_pytest_fixture(self, path, function):
        if len(function.decorator_list) != 1:
            return False
        decorator = function.decorator_list[0]
        if isinstance(decorator, ast.Call):
            if decorator.args or decorator.keywords:
                return False
            decorator = decorator.func
        provider = self.audit._resolved_ast_name(decorator, self.aliases[path])
        if provider not in {"pytest.fixture", "pytest_asyncio.fixture"}:
            return False
        return self._provider_is_unmodified(provider.split(".")[0], {"fixture"})

    def _nearest_fixture(self, path, name, scope=None):
        def alias_override(body):
            return any(
                isinstance(decorator, ast.Call)
                and any(
                    keyword.arg == "name"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value == name
                    for keyword in decorator.keywords
                )
                for statement in body
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
                for decorator in statement.decorator_list
            )

        owner = self.parents.get(id(scope))
        if isinstance(owner, ast.ClassDef):
            if owner.bases or alias_override(owner.body):
                return None
            for statement in owner.body:
                if name in self.audit._bound_names(statement):
                    return None
        candidates = [
            path,
            *(
                parent / "conftest.py"
                for parent in path.parents
                if parent == self.root or parent.is_relative_to(self.root)
            ),
        ]
        for candidate in dict.fromkeys(candidates):
            tree = self.trees.get(candidate)
            if tree is None:
                continue
            if alias_override(tree.body):
                return None
            bindings = [
                statement
                for statement in tree.body
                if name in self.audit._bound_names(statement)
            ]
            if bindings:
                return (
                    (candidate, bindings[0])
                    if (
                        len(bindings) == 1
                        and isinstance(
                            bindings[0], (ast.FunctionDef, ast.AsyncFunctionDef)
                        )
                    )
                    else None
                )
        return None

    def _test_client_fixture(self, test_path, fixture, app_name, yielded_name):
        key = test_path, fixture.name, app_name, yielded_name
        if key in self.fixture_cache:
            return self.fixture_cache[key]
        if not self._is_pytest_fixture(test_path, fixture):
            self.fixture_cache[key] = False
            return False
        loops = [
            node
            for node in self._walk(fixture)
            if isinstance(node, ast.AsyncFor)
            and isinstance(node.target, ast.Name)
            and node.target.id == yielded_name
            and isinstance(node.iter, ast.Call)
            and isinstance(node.iter.func, ast.Name)
            and len(node.iter.args) == 1
            and isinstance(node.iter.args[0], ast.Name)
            and node.iter.args[0].id == app_name
            and not node.iter.keywords
        ]
        if len(loops) != 1:
            self.fixture_cache[key] = False
            return False
        loop = loops[0]
        helper_name = loop.iter.func.id
        if any(
            helper_name in self.audit._bound_names(statement)
            for statement in fixture.body
        ):
            self.fixture_cache[key] = False
            return False
        if (
            len(loop.body) != 1
            or loop.orelse
            or not isinstance(loop.body[0], ast.Expr)
            or not isinstance(loop.body[0].value, ast.Yield)
            or sum(
                isinstance(use, ast.Name) and use.id == yielded_name
                for use in self._walk(fixture)
            )
            != 2
            or any(
                isinstance(use, ast.Name)
                and use.id == helper_name
                and isinstance(use.ctx, ast.Load)
                and use is not loop.iter.func
                for use in self._walk(fixture)
            )
        ):
            self.fixture_cache[key] = False
            return False
        if not any(arg.arg == loop.iter.func.id for arg in fixture.args.args):
            self.fixture_cache[key] = False
            return False
        yields = [node for node in self._walk(loop) if isinstance(node, ast.Yield)]
        if (
            len(yields) != 1
            or not isinstance(yields[0].value, ast.Name)
            or yields[0].value.id != yielded_name
        ):
            self.fixture_cache[key] = False
            return False
        origin = self._nearest_fixture(test_path, loop.iter.func.id)
        if origin is None:
            self.fixture_cache[key] = False
            return False
        provider_path, provider = origin
        result = self._returned_httpx_client(provider_path, provider)
        self.fixture_cache[key] = result
        return result

    def _returned_httpx_client(self, path, fixture):
        if not self._is_pytest_fixture(path, fixture):
            return False
        returns = [
            node
            for node in fixture.body
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Name)
        ]
        inner = [
            node for node in fixture.body if isinstance(node, ast.AsyncFunctionDef)
        ]
        if (
            len(returns) != 1
            or len(inner) != 1
            or len(fixture.body) != 2
            or returns[0].value.id != inner[0].name
            or len(inner[0].args.args) != 1
        ):
            return False
        outer = [node for node in inner[0].body if isinstance(node, ast.AsyncWith)]
        if len(outer) != 1 or len(inner[0].body) != 1 or len(outer[0].items) != 1:
            return False
        manager = outer[0].items[0].context_expr
        if (
            not isinstance(manager, ast.Call)
            or self.audit._resolved_ast_name(manager.func, self.aliases[path])
            != "asgi_lifespan.LifespanManager"
            or len(outer[0].body) != 1
            or not isinstance(outer[0].body[0], ast.AsyncWith)
        ):
            return False
        client_with = outer[0].body[0]
        if len(client_with.items) != 1:
            return False
        item = client_with.items[0]
        client, call = item.optional_vars, item.context_expr
        if (
            not isinstance(client, ast.Name)
            or not isinstance(call, ast.Call)
            or call.args
            or len(call.keywords) != 2
            or {keyword.arg for keyword in call.keywords} != {"transport", "base_url"}
            or self.audit._resolved_ast_name(call.func, self.aliases[path])
            != "httpx.AsyncClient"
            or len(client_with.body) != 1
            or not isinstance(client_with.body[0], ast.Expr)
            or not isinstance(client_with.body[0].value, ast.Yield)
            or not isinstance(client_with.body[0].value.value, ast.Name)
            or client_with.body[0].value.value.id != client.id
        ):
            return False
        transport = [kw.value for kw in call.keywords if kw.arg == "transport"]
        if len(transport) != 1 or not isinstance(transport[0], ast.Call):
            return False
        transport_call = transport[0]
        app_name = inner[0].args.args[0].arg
        if (
            self.audit._resolved_ast_name(transport_call.func, self.aliases[path])
            != "httpx.ASGITransport"
            or not any(
                isinstance(arg, ast.Name) and arg.id == app_name
                for arg in transport_call.args
            )
            and not any(
                kw.arg == app_name and isinstance(kw.value, ast.Name)
                for kw in transport_call.keywords
            )
        ):
            return False
        return self._provider_is_unmodified("httpx", {"AsyncClient", "ASGITransport"})

    def _public_assertion(self, path, node, parent):
        return public_json_assertion(self, path, node, parent)

    def _primitive_assertion(self, path, node, parent):
        if isinstance(parent, ast.Compare):
            if not all(
                part is node
                or isinstance(part, ast.Constant)
                and type(part.value) in {str, bytes, int, float, bool, type(None)}
                for part in [parent.left, *parent.comparators]
            ):
                return False
            parent = self.parents.get(id(parent))
        relative = path.relative_to(self.root)
        return isinstance(parent, ast.Assert) and (
            "tests" in relative.parts or relative.name.startswith("test_")
        )

    def _request_client_origin(self, path, function, request):
        client_name = request.value.func.value.id
        if not any(arg.arg == client_name for arg in function.args.args):
            return False
        if any(
            client_name in self.audit._bound_names(statement)
            for statement in function.body
        ):
            return False
        for use in self._walk(function):
            if (
                isinstance(use, ast.Name)
                and use.id == client_name
                and isinstance(use.ctx, ast.Load)
            ):
                attribute = self.parents.get(id(use))
                if (
                    not isinstance(attribute, ast.Attribute)
                    or self.parents.get(id(attribute)) is not request.value
                    or request.value.func is not attribute
                ):
                    return False
        client_fixture = self._nearest_fixture(path, client_name, function)
        if client_fixture is None or client_fixture[0] != path:
            return False
        fixture = client_fixture[1]
        loops = [
            item
            for item in self._walk(fixture)
            if isinstance(item, ast.AsyncFor)
            and isinstance(item.target, ast.Name)
            and isinstance(item.iter, ast.Call)
            and len(item.iter.args) == 1
            and isinstance(item.iter.args[0], ast.Name)
        ]
        if len(loops) != 1 or not self._test_client_fixture(
            path, fixture, loops[0].iter.args[0].id, loops[0].target.id
        ):
            return False
        return True

    def _containing_function(self, node):
        while node is not None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node
            node = self.parents.get(id(node))
        return None

    def _json_expected_member(self, path, key, value):
        if not isinstance(key, ast.Constant) or type(key.value) is not str:
            return False
        if isinstance(value, ast.Constant):
            return type(value.value) in {str, int, bool, type(None)}
        if not isinstance(value, ast.Attribute):
            return False
        origin = self.resolve(path, tuple(self.audit._name(value).split(".")))
        if not origin or origin[0] != "class" or len(origin[3]) != 1:
            return False
        owner = self.objects[origin[1:3]]
        bound_names = self.audit._bound_names
        body_names = set().union(*(bound_names(statement) for statement in owner.body))
        refs = self.refs.get(origin[:3], [])
        return (
            not any(name[:2] == name[-2:] == "__" for name in body_names)
            and not any(t and t[0][:2] == t[0][-2:] == "__" for _, _, t in refs)
            and origin[1:3] + (origin[3][0],) in self.members
        )

    def _public_assignment(self, path, parent, seen):
        targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            return False
        key = self.resolve(path, (targets[0].id,))
        if key is None:
            return False
        if key[0] == "class" and not key[3]:
            return True  # Every load of the alias is independently indexed.
        if key[0] == "class":
            return False
        refs = self.refs.get(key[:3], [])
        return bool(refs) and all(
            not tail and self.public(p, use, seen) for p, use, tail in refs
        )

    def witnesses(self):
        """Collect consumer witnesses only when source analysis is complete and every relevant reference is public; return no witnesses for incomplete evidence."""
        if self.enum_demand_only:
            return (
                dict(self.enum_demand_witnesses)
                if self.enum_demand_complete and self.snapshot_complete
                else {}
            )
        if not self.complete:
            return {}
        return self._public_witnesses()

    def _public_witnesses(self):
        result = {}
        for (path, cls, member), declaration in self.members.items():
            witness = self._public_member_witness(path, cls, member, declaration)
            if witness is not None:
                result[path, declaration.lineno, member] = witness
        return result if self.complete else {}

    def _public_member_witness(self, path, cls, member, declaration):
        refs = self.refs.get(("class", path, cls), [])
        if not refs:
            return None
        if not self._tick(len(refs)):
            return None
        relevant = [
            (p, node, tail) for p, node, tail in refs if not tail or tail[0] == member
        ]
        if not any(tail == (member,) for _, _, tail in relevant):
            return None
        enum_key = ("class", path, cls)
        effects = [
            self._enum_reference_effect(p, node, tail, member, enum_key)
            for p, node, tail in relevant
        ]
        if not effects or any(effect is None for effect in effects):
            return None
        return [
            {
                "path": p.relative_to(self.root).as_posix(),
                "line": node.lineno,
                "span": [
                    node.lineno,
                    node.col_offset,
                    node.end_lineno,
                    node.end_col_offset,
                ],
                "effect": effect,
                "source_sha256": getattr(self.trees[p], "_oracle_source_sha256", None),
                **(
                    {"source_profile": self.source_profiles[p]}
                    if p in self.source_profiles
                    else {}
                ),
            }
            for (p, node, _tail), effect in zip(relevant, effects)
        ]

    def _walk(self, node):
        skip = (ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)
        ast_cls, list_cls = ast.AST, list
        todo = deque([node])
        while todo:
            child = todo.popleft()
            ndict = child.__dict__
            for field in child._fields:
                val = ndict.get(field)
                if type(val) is list_cls:
                    for item in val:
                        if isinstance(item, ast_cls) and not isinstance(item, skip):
                            todo.append(item)
                elif isinstance(val, ast_cls) and not isinstance(val, skip):
                    todo.append(val)
            if isinstance(child, skip):
                continue
            if not self._tick():
                return
            yield child

    def _tick(self, amount=1):
        self.remaining_work -= amount
        if self.remaining_work < 0:
            self.complete = False
            self.snapshot_complete = False
        return self.remaining_work >= 0

    def _snapshot_incomplete(self):
        self.snapshot_complete = False
        self.complete = False


class NativeOraclePayload(str):
    """Native in-memory cache checksum; not signing or invocation authority."""

    __slots__ = ("_seal",)

    def __new__(cls, text, key):
        value = super().__new__(cls, text)
        object.__setattr__(
            value, "_seal", (key, hashlib.sha256(text.encode("utf-8")).digest())
        )
        return value

    def __setattr__(self, *args):
        raise AttributeError("native cache metadata is immutable")

    __delattr__ = __setattr__

    def valid(self, key):
        """Confirm a native oracle payload has the exact payload type, sealing key, and matching UTF-8 content digest."""
        return type(self) is NativeOraclePayload and getattr(self, "_seal", None) == (
            key,
            hashlib.sha256(self.encode("utf-8")).digest(),
        )


def public_symbolic_findings(relative, node, findings, integrity):
    """Attach native source proofs; preserve the original primitive observation."""
    context = findings and _symbolic_finding_context(relative, node, integrity)
    if not context:
        return findings
    raw, profile = context
    for finding in findings:
        _attach_symbolic_finding(relative, node, finding, raw, profile)

    return annotate_endpoint_findings(relative, node, findings, integrity)


def _symbolic_finding_context(relative, node, integrity):
    module = integrity._security_module_scope(
        getattr(node, "_security_lexical_scope", None)
    )
    context = getattr(module, "_security_source_context", None)
    profile = getattr(module, "_fixed_program_workspace", {})
    if (
        not isinstance(context, tuple)
        or len(context) != 2
        or not isinstance(profile, dict)
    ):
        return None
    root, sources = context
    raw = sources.get(root / relative) if isinstance(sources, dict) else None
    if not isinstance(raw, bytes) or hashlib.sha256(raw).hexdigest() != getattr(
        module, "_oracle_source_sha256", None
    ):
        return None
    return raw, profile


def _attach_symbolic_finding(relative, node, finding, raw, profile):
    facts = finding.get("facts", {})
    if (
        finding.get("code") != "SECURITY_HARDCODED_SECRET"
        or facts.get("role_candidate") != "symbolic_enum_identifier"
    ):
        return
    evidence = profile.get("credential_consumers", {}).get(
        f"{node.lineno}:{facts.get('name')}"
    )
    if not isinstance(evidence, dict) or not evidence.get("consumers"):
        return
    proof = _symbolic_finding_facts(relative, node, facts, evidence, raw, profile)
    proof["proof_facts_sha256"] = hashlib.sha256(
        json.dumps(proof, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    finding["facts"] = proof


def _symbolic_finding_facts(relative, node, facts, evidence, raw, profile):
    return {
        **facts,
        **evidence,
        "schema": "factory.public-symbolic-identifier.v1",
        "disposition": "PROVEN_PUBLIC_SYMBOLIC_IDENTIFIER",
        "source_path": relative,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "workspace_sources_sha256": profile.get("sources_sha256"),
        "declaration_span": [
            node.lineno,
            node.col_offset,
            node.end_lineno,
            node.end_col_offset,
        ],
        "runtime_assurance": "INCOMPLETE",
        "target_execution": "not_performed",
        "evidence_scope": "source-snapshot-publication-boundary",
        "downstream_consumer_security": "UNASSESSED",
    }


def public_symbolic_binding(finding, sources, bindings):
    """Verify retained evidence integrity, without granting execution authority."""
    from .review_integrity import _valid_source_span

    facts = finding.get("facts", {})
    consumers, profiles = facts.get("consumers"), facts.get("source_profiles")
    if not _symbolic_binding_header(
        finding, facts, consumers, profiles, bindings, _valid_source_span
    ):
        return False
    if not _symbolic_consumer_rows(consumers, profiles, bindings):
        return False
    digest, workspace, proof = _symbolic_binding_digests(
        consumers, profiles, sources, facts, hashlib, json
    )
    return (
        facts.get("consumer_evidence_sha256") == digest
        and facts.get("workspace_sources_sha256") == workspace
        and facts.get("proof_facts_sha256") == proof
    )


def _symbolic_binding_header(finding, facts, consumers, profiles, bindings, valid_span):
    span = facts.get("declaration_span")
    return bool(
        finding.get("code") == "SECURITY_HARDCODED_SECRET"
        and facts.get("schema") == "factory.public-symbolic-identifier.v1"
        and facts.get("disposition") == "PROVEN_PUBLIC_SYMBOLIC_IDENTIFIER"
        and facts.get("role_candidate") == "symbolic_enum_identifier"
        and facts.get("runtime_assurance") == "INCOMPLETE"
        and facts.get("target_execution") == "not_performed"
        and facts.get("source_path") == finding.get("path")
        and facts.get("source_sha256") == bindings.get(finding.get("path"))
        and valid_span(span)
        and span[:2] == [finding.get("line"), finding.get("column")]
        and isinstance(consumers, list)
        and 0 < len(consumers) <= 200_000
        and isinstance(profiles, list)
        and len(profiles) <= 2000
    )


def _symbolic_consumer_rows(consumers, profiles, bindings):
    valid_effects = {
        "PUBLIC_ASSERTION_OR_RESPONSE",
        "TYPED_METADATA_CONSTRUCTOR",
        "ENUM_TYPE_ANNOTATION",
        "ENUM_TYPE_CHECK",
    }
    if any(
        not isinstance(row, dict)
        or row.get("source_sha256") != bindings.get(row.get("path"))
        or type(row.get("line")) is not int
        or row["line"] < 1
        or row.get("effect") not in valid_effects
        or not _symbolic_consumer_span(row.get("span"), row.get("line"))
        for row in consumers
    ):
        return False
    if any(
        not isinstance(row, dict)
        or row.get("entrypoint_sha256") != bindings.get(row.get("entrypoint"))
        or row.get("module_sha256") != bindings.get(row.get("source_path"))
        or row.get("runtime_assurance") != "INCOMPLETE"
        for row in profiles
    ):
        return False
    return True


def _symbolic_consumer_span(span, line):
    return bool(
        isinstance(span, list)
        and len(span) == 4
        and all(type(value) is int for value in span)
        and span[0] == line
        and span[0] >= 1
        and span[1] >= 0
        and span[2] >= span[0]
        and span[3] >= 0
        and (span[2] > span[0] or span[3] > span[1])
    )


def _symbolic_binding_digests(consumers, profiles, sources, facts, hashlib, json):
    digest = hashlib.sha256(
        json.dumps(
            {"consumers": consumers, "source_profiles": profiles},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    workspace = _source_workspace_digest(sources, hashlib, json)
    proof = _facts_digest(facts, hashlib, json)
    return digest, workspace, proof


def _symbolic_consumers_possible(snapshots, inventory, contexts, audit, integrity):
    """Check the two source shapes that can yield evidence before indexing a workspace.

    A consumer witness needs a class member with a secret-like name. A template
    witness needs a function with the finite capture shape.
    """
    if not _symbolic_inventory_complete(inventory, contexts):
        return False
    for tree in snapshots.values():
        aliases = audit._module_security_aliases(tree)
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                if _secret_named_member(node, audit):
                    return True
            elif finite_template_capture_shape(node, aliases, audit, integrity):
                return True
    return False


def _secret_named_member(owner, audit):
    """Skip the workspace graph for ordinary annotations and non-enum fields.

    Class members can supply a bound cookie role or a literal str/Enum member.
    Leave alias resolution and verification to the graph on every candidate.
    """
    enum_shape = len(owner.bases) == 2 and _credential_enum_class(owner, audit)
    return any(
        isinstance(target, ast.Name)
        and audit._SECRET_ASSIGNMENT.search(target.id)
        and (
            getattr(item, "_security_cookie_role_facts", None)
            or (enum_shape and _credential_enum_literal(item, target, audit))
        )
        for item in owner.body
        if isinstance(item, (ast.Assign, ast.AnnAssign))
        for target in (item.targets if isinstance(item, ast.Assign) else [item.target])
    )


def _clear_symbolic_evidence(contexts):
    for context in contexts.values():
        context["credential_consumers"] = {}
        context["finite_template_inputs"] = {}


def bind_public_symbolic_consumers(
    root, snapshots, imports, contexts, source_bytes, inventory, integrity
):
    """Bind consumer and template evidence only for a complete source inventory."""
    from . import review_audits as audit

    _clear_symbolic_evidence(contexts)
    try:
        if not _symbolic_consumers_possible(
            snapshots, inventory, contexts, audit, integrity
        ):
            return
        graph = _LiteralConsumers(
            root,
            snapshots,
            {path: dict(view) for path, view in imports.items()},
            audit,
            integrity,
            source_bytes=source_bytes,
            inventory=inventory,
        )
        witnesses = graph.witnesses()
        demand_enum_only = bool(
            getattr(graph, "enum_demand_only", False)
            and getattr(graph, "enum_demand_complete", False)
        )
        templates = {} if demand_enum_only else graph.finite_template_inputs()
        if graph.snapshot_complete is not True:
            return
        if not graph.complete and not demand_enum_only:
            witnesses = {}
        _bind_public_symbolic_evidence(
            root, inventory, contexts, graph, templates, witnesses, demand_enum_only
        )
    except (
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
        RecursionError,
        MemoryError,
    ):
        _clear_symbolic_evidence(contexts)


def finite_template_witness(relative, node, call_name, root, sources, profile):
    """Read native finite-input evidence; never evaluate generated target code."""
    facts = _finite_template_facts(relative, node, call_name, profile)
    if facts is None:
        return {}
    return dict(facts) if _finite_template_sources_match(facts, root, sources) else {}


def _finite_template_facts(relative, node, call_name, profile):
    if call_name not in {"exec", "builtins.exec"} or not isinstance(node, ast.Call):
        return None
    ledger = profile.get("finite_template_inputs", {})
    if not isinstance(ledger, dict):
        return None
    facts = ledger.get(f"{node.lineno}:{node.col_offset}")
    if not isinstance(facts, dict) or facts.get("source_path") != relative:
        return None
    if facts.get("call_span") != [
        node.lineno,
        node.col_offset,
        node.end_lineno,
        node.end_col_offset,
    ]:
        return None
    return facts


def _finite_template_sources_match(facts, root, sources):
    for path_key, hash_key in (
        ("source_path", "source_sha256"),
        ("capture_path", "capture_sha256"),
        ("domain_path", "domain_sha256"),
    ):
        name = facts.get(path_key)
        raw = sources.get(root / name) if isinstance(name, str) else None
        if not isinstance(raw, bytes) or hashlib.sha256(raw).hexdigest() != facts.get(
            hash_key
        ):
            return False
    return True


def finite_template_binding(finding, sources, bindings):
    """Check the stated input-closure envelope, not runtime harmlessness."""
    from .review_integrity import _valid_source_span

    facts = finding.get("facts", {})
    if not _finite_template_header(finding, facts, _valid_source_span, re):
        return False
    if not _finite_template_paths_bound(facts, sources, bindings):
        return False
    workspace = _source_workspace_digest(sources, hashlib, json)
    proof = _facts_digest(facts, hashlib, json)
    return (
        facts.get("workspace_sources_sha256") == workspace
        and facts.get("proof_facts_sha256") == proof
    )


def _finite_template_header(finding, facts, valid_span, re):
    if not isinstance(facts, dict):
        return False
    span, template = facts.get("call_span"), facts.get("template_span")
    programs, size = facts.get("program_hashes"), facts.get("domain_size")
    return bool(
        finding.get("code") == "SECURITY_DYNAMIC_EXECUTION"
        and facts.get("schema") == "factory.finite-template-input.v1"
        and facts.get("disposition") == "PROVEN_FINITE_TEMPLATE_INPUT"
        and facts.get("scope_profile") == "pytest-collection-finite-parameter"
        and facts.get("hypothesis") == "ARGUMENT_CODE_INJECTION"
        and facts.get("input_effect") == "FINITE_SOURCE_TEMPLATE_INPUT"
        and facts.get("runtime_assurance") == "INCOMPLETE"
        and facts.get("execution_effects") == "UNASSESSED"
        and facts.get("target_execution") == "not_performed"
        and facts.get("source_path") == finding.get("path")
        and facts.get("capture_path") == finding.get("path")
        and valid_span(span)
        and valid_span(template)
        and span[:2] == [finding.get("line"), finding.get("column")]
        and tuple(span[:2])
        <= tuple(template[:2])
        <= tuple(template[2:])
        <= tuple(span[2:])
        and valid_span(facts.get("capture_span"))
        and tuple(facts["capture_span"][2:]) <= tuple(span[:2])
        and valid_span(facts.get("domain_span"))
        and type(size) is int
        and 1 <= size <= 64
        and isinstance(programs, list)
        and len(programs) == size
        and all(
            isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
            for digest in programs
        )
        and isinstance(facts.get("template_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", facts["template_sha256"])
    )


def _finite_template_paths_bound(facts, sources, bindings):
    for path_key, hash_key in (
        ("source_path", "source_sha256"),
        ("capture_path", "capture_sha256"),
        ("domain_path", "domain_sha256"),
    ):
        name = facts.get(path_key)
        if (
            not isinstance(name, str)
            or sum(row["path"] == name for row in sources) != 1
        ):
            return False
        if not isinstance(facts.get(hash_key), str) or facts[hash_key] != bindings.get(
            name
        ):
            return False
    return True


def _source_workspace_digest(sources, hashlib, json):
    return hashlib.sha256(
        json.dumps(
            sorted((row["path"], row["sha256"]) for row in sources),
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


def _facts_digest(facts, hashlib, json):
    return hashlib.sha256(
        json.dumps(
            {key: value for key, value in facts.items() if key != "proof_facts_sha256"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


def _local_control_literal_binding(binding, parents):
    owner = parents.get(binding)
    targets = (
        owner.targets
        if isinstance(owner, ast.Assign)
        else [owner.target]
        if isinstance(owner, ast.AnnAssign)
        else []
    )
    return (
        isinstance(binding, ast.Name)
        and isinstance(binding.ctx, ast.Store)
        and targets == [binding]
        and isinstance(owner.value, ast.Constant)
        and type(owner.value.value) is str
    )


def _local_control_literal_use(reference, scope, parents):
    comparison = parents.get(reference)
    if not isinstance(comparison, ast.Compare) or not all(
        isinstance(op, (ast.Eq, ast.NotEq)) for op in comparison.ops
    ):
        return False
    if not all(
        item is reference or isinstance(item, ast.Constant) and type(item.value) is str
        for item in [comparison.left, *comparison.comparators]
    ):
        return False
    current = reference
    while current in parents:
        current = parents[current]
        if isinstance(
            current,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.Lambda,
                ast.ClassDef,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
            ),
        ):
            return current is scope
    return False


def _local_control_reflection(module, scope_nodes, aliases):
    reflective = {
        "eval",
        "exec",
        "locals",
        "globals",
        "vars",
        "builtins",
        "__builtins__",
        "__import__",
        "_getframe",
        "currentframe",
        "f_locals",
        "f_globals",
        "f_back",
        "gi_frame",
        "cr_frame",
        "ag_frame",
    }
    for item in ast.walk(module):
        name = (
            aliases.get(item.id, item.id).split(".")[-1]
            if isinstance(item, ast.Name)
            else item.attr
            if isinstance(item, ast.Attribute)
            else item.name.split(".")[-1]
            if isinstance(item, ast.alias)
            else None
        )
        if name in reflective:
            return True
        if name == "getattr":
            parent = getattr(item, "_security_parent", None)
            if (
                item in scope_nodes
                or not isinstance(parent, ast.Call)
                or parent.func is not item
            ):
                return True
    return False


def _local_control_label_witness(audit, node, target, aliases):
    """Prove only a closed fast-local label, never a supplied-value comparison."""
    from .credential_role_constructor_provider import binding_occurrences
    from .context_efficiency import _SECRET_BYTES

    scope = getattr(node, "_security_lexical_scope", None)
    if not isinstance(target, ast.Name) or not isinstance(
        scope, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        return {}
    if target.id in audit._scope_parameters(scope):
        return {}
    module = audit.integrity._security_module_scope(scope)
    digest = getattr(module, "_oracle_source_sha256", None)
    if not isinstance(digest, str) or len(digest) != 64:
        return {}
    nodes = list(ast.walk(scope))
    if len(nodes) > 4096 or any(
        isinstance(item, (ast.Global, ast.Nonlocal)) and target.id in item.names
        for item in nodes
    ):
        return {}
    if _local_control_reflection(module, set(nodes), aliases):
        return {}
    parents = {child: owner for owner in nodes for child in ast.iter_child_nodes(owner)}
    bindings = binding_occurrences(scope.body, target.id)
    if (
        not bindings
        or target not in bindings
        or not all(
            _local_control_literal_binding(binding, parents) for binding in bindings
        )
    ):
        return {}
    references = [
        item
        for item in nodes
        if isinstance(item, ast.Name)
        and item.id == target.id
        and isinstance(item.ctx, ast.Load)
    ]
    if not references or not all(
        _local_control_literal_use(item, scope, parents) for item in references
    ):
        return {}
    literals = [parents[binding].value for binding in bindings]
    literals.extend(
        item
        for reference in references
        for item in [parents[reference].left, *parents[reference].comparators]
        if item is not reference
    )
    if any(
        pattern.search(item.value.encode("utf-8"))
        for item in literals
        for pattern in _SECRET_BYTES
    ):
        return {}
    return {
        "schema": "factory.local-control-label.v1",
        "disposition": "PROVEN_LOCAL_CONTROL_LABEL",
        "source_sha256": digest,
        "declaration_span": _fixed_program_span(node),
        "scope_span": _fixed_program_span(scope),
        "binding_spans": sorted(_fixed_program_span(binding) for binding in bindings),
        "use_spans": sorted(_fixed_program_span(reference) for reference in references),
        "evidence_scope": "source-visible-local-binding-and-literal-comparison-closure",
        "runtime_assurance": "INCOMPLETE",
    }


def credential_role_witness(audit, node, target, aliases):
    """Describe a symbolic declaration; it is not a non-credential exemption."""
    if cookie_name := getattr(node, "_security_cookie_role_facts", None):
        return cookie_name
    if label := _local_control_label_witness(audit, node, target, aliases):
        return label
    scope = getattr(node, "_security_lexical_scope", None)
    if not _credential_enum_class(scope, audit):
        return {}
    targets = node.targets if isinstance(node, audit.ast.Assign) else [node.target]
    if len(targets) != 1 or not isinstance(target, audit.ast.Name):
        return {}
    if not _credential_enum_literal(node, target, audit):
        return {}
    if audit.integrity._builtin_repr_names_shadowed(node, {"str"}):
        return {}

    if not _credential_enum_bases(scope, node, aliases, audit, _relative_binding):
        return {}
    return {
        "role_candidate": "symbolic_enum_identifier",
        "role_evidence_scope": "source_declaration_only",
        "declaration_class": scope.name,
        "declaration_line": scope.lineno,
        "credential_use": "UNVERIFIED",
        "missing_evidence": ["complete_import_reexport_and_consumer_closure"],
    }


def _credential_enum_class(scope, audit):
    return bool(
        isinstance(scope, audit.ast.ClassDef)
        and not scope.decorator_list
        and not scope.keywords
    )


def _credential_enum_literal(node, target, audit):
    if len(node.targets if isinstance(node, audit.ast.Assign) else [node.target]) != 1:
        return False
    if not isinstance(target, audit.ast.Name):
        return False
    # Enum member spelling and scalar value are independent.  Accept only the
    # immutable string scalar shape here; candidacy still requires the complete
    # source-bound consumer proof assembled by _LiteralConsumers.
    return isinstance(node.value, audit.ast.Constant) and type(node.value.value) is str


def _credential_enum_bases(scope, node, aliases, audit, relative_binding):
    bindings = audit.integrity._security_scope_request_aliases(
        getattr(scope, "_security_parent_scope", None), aliases, scope
    )
    bases = []
    for base in scope.bases:
        name = audit._name(base)
        head, separator, tail = name.partition(".")
        if relative_binding(node, head) or (head != "str" and head not in bindings):
            return False
        bases.append(bindings.get(head, head) + (separator + tail if separator else ""))
    return bases == ["str", "enum.Enum"]


def bind_credential_consumers(
    audit, root, snapshots, imports, contexts, source_bytes, *, inventory
):
    """Delegate credential-consumer binding to the shared symbolic-consumer analyzer."""
    return bind_public_symbolic_consumers(
        root, snapshots, imports, contexts, source_bytes, inventory, audit
    )


def credential_consumer_helpers(audit):
    """Return the source-binding and witness helpers required by credential-consumer analysis."""
    from .primitive_observation_binding import primitive_binding_helpers

    return (
        audit.bind_credential_consumers,
        bind_credential_consumers,
        bind_public_symbolic_consumers,
        _clear_symbolic_evidence,
        _symbolic_consumers_possible,
        _secret_named_member,
        _symbolic_inventory_complete,
        _bind_public_symbolic_evidence,
        public_symbolic_binding,
        _symbolic_binding_header,
        _symbolic_consumer_rows,
        _symbolic_binding_digests,
        credential_role_witness,
        _local_control_label_witness,
        _local_control_literal_binding,
        _local_control_literal_use,
        _local_control_reflection,
        _credential_enum_class,
        _credential_enum_literal,
        _credential_enum_bases,
        public_symbolic_findings,
        _symbolic_finding_context,
        _attach_symbolic_finding,
        _symbolic_finding_facts,
        finite_template_binding,
        _finite_template_header,
        _finite_template_paths_bound,
        _source_workspace_digest,
        _facts_digest,
        finite_template_witness,
        _finite_template_facts,
        _finite_template_sources_match,
        _ast_matches_source,
        audit._LiteralConsumers,
        _LiteralConsumers,
        *(value for value in vars(_LiteralConsumers).values() if callable(value)),
        *audit.native_execution_helpers(),
        *primitive_binding_helpers(),
        audit._oracle_bound_names,
        *(value for value in vars(audit._LiteralConsumers).values() if callable(value)),
    )


def _symbolic_inventory_complete(inventory, contexts):
    return isinstance(inventory, dict) and set(contexts) == set(inventory)


def _bind_public_symbolic_evidence(
    root, inventory, contexts, graph, templates, witnesses, demand_enum_only
):
    """Seal captured template and consumer facts to their shared source inventory."""

    workspace = hashlib.sha256(
        json.dumps(
            sorted(
                (path.relative_to(root).as_posix(), digest)
                for path, digest in inventory.items()
            ),
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    for (path, line, column), facts in templates.items():
        evidence = {**facts, "workspace_sources_sha256": workspace}
        evidence["proof_facts_sha256"] = hashlib.sha256(
            json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        contexts[path]["finite_template_inputs"][f"{line}:{column}"] = evidence
    profiles = (
        []
        if demand_enum_only
        else [
            {"source_path": path.relative_to(root).as_posix(), **profile}
            for path, profile in sorted(getattr(graph, "source_profiles", {}).items())
        ]
    )
    for (path, line, member), consumers in witnesses.items():
        evidence = {"consumers": consumers, "source_profiles": profiles}
        digest = hashlib.sha256(
            json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        contexts[path]["credential_consumers"][f"{line}:{member}"] = {
            **evidence,
            "consumer_evidence_sha256": digest,
        }


_OAUTH_TEMPLATE_SLOTS = (
    ("consumer_key", "CONSUMER_KEY"),
    ("consumer_secret", "CONSUMER_SECRET"),
    ("access_token", "ACCESS_TOKEN"),
    ("access_token_secret", "ACCESS_SECRET"),
)
_OAUTH_TEMPLATE_NAMESPACE_NAMES = frozenset(
    {
        "__import__",
        "__builtins__",
        "__loader__",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "globals",
        "locals",
        "setattr",
        "vars",
    }
)
_OAUTH_TEMPLATE_NAMESPACE_MEMBERS = frozenset(
    {
        "__bases__",
        "__class__",
        "__dict__",
        "__getattribute__",
        "__globals__",
        "__mro__",
        "__subclasses__",
        "delattr",
        "exec_module",
        "f_builtins",
        "f_globals",
        "f_locals",
        "import_module",
        "load_module",
        "modules",
        "patch",
        "patch_object",
        "setattr",
    }
)
_OAUTH_TEMPLATE_UNMODELED_IMPORTS = frozenset(
    {
        "__main__",
        "_pytest",
        "builtins",
        "ctypes",
        "importlib",
        "inspect",
        "mock",
        "pytest",
        "runpy",
        "types",
        "unittest",
    }
)


def captured_oauth_placeholder_proof(index, path, node):
    """Bind a literal to a complete SDK setup template and its exact consumers."""

    if _oauth_template_assignment(node) is None or not index.validate(path):
        return None
    tree = index.snapshots[path]
    frame = _oauth_template_frame(tree, node)
    if frame is None or not _oauth_template_provider_closed(index, path, frame[0]):
        return None
    _, fields, consumers = frame
    return {
        "hypothesis": "CAPTURED_OPERATIVE_OAUTH_CREDENTIAL",
        "scope": "CAPTURED_PYTHON_SOURCE",
        "literal_role": "COMPLETE_OAUTH_SETUP_FIELD_PLACEHOLDER",
        "provider": "tweepy.OAuthHandler",
        "slot": next(
            field for field, assignment in fields.items() if assignment is node
        ),
        "declaration_span": list(_native_span(node)),
        "transfers": [
            {"provider": owner, "span": list(_native_span(call)), "slots": list(slots)}
            for owner, call, slots in consumers
        ],
        "credential_literal_observation": "RETAINED",
        "external_runtime_authority": "UNASSESSED",
    }


def _oauth_template_assignment(node):
    match node:
        case ast.Assign(
            targets=[ast.Name() as target], value=ast.Constant(value=str() as value)
        ):
            for field, marker in _OAUTH_TEMPLATE_SLOTS:
                if value == marker:
                    return field, target
    return None


def _oauth_template_frame(tree, selected):
    statements = tree.body
    if ast.get_docstring(tree, clean=False) is not None:
        statements = statements[1:]
    if len(statements) < 8 or selected not in statements[1:5]:
        return None
    provider_import, *declarations = statements[:5]
    match provider_import:
        case ast.Import(names=[ast.alias(name="tweepy", asname=alias)]):
            provider = alias or "tweepy"
        case _:
            return None
    fields = _oauth_template_fields(declarations)
    if fields is None:
        return None
    consumer = _oauth_template_consumers(statements[5:8], provider, fields)
    if consumer is None:
        return None
    targets, reads, api, transfers = consumer
    declarations = {provider: provider_import, **{n.id: d for d, n in fields.values()}}
    if not _oauth_template_uses_closed(tree, declarations, targets, reads, api):
        return None
    return provider_import, {field: row[0] for field, row in fields.items()}, transfers


def _oauth_template_fields(declarations):
    result = {}
    for statement in declarations:
        row = _oauth_template_assignment(statement)
        if row is None or row[0] in result:
            return None
        field, target = row
        result[field] = statement, target
    if len({target.id for _, target in result.values()}) != len(_OAUTH_TEMPLATE_SLOTS):
        return None
    return result


def _oauth_template_positional_call(call, owner, method, arguments):
    match call:
        case ast.Call(
            func=ast.Attribute(value=ast.Name(id=receiver) as root, attr=member),
            args=args,
            keywords=[],
        ) if receiver == owner and member == method:
            if len(args) == len(arguments) and all(
                isinstance(arg, ast.Name) and arg.id == name
                for arg, name in zip(args, arguments)
            ):
                return root, *args
    return None


def _oauth_template_consumers(statements, provider, fields):
    match statements:
        case [
            ast.Assign(targets=[ast.Name(id=auth) as auth_target], value=constructor),
            ast.Expr(value=setter),
            ast.Assign(targets=[ast.Name() as api_target], value=client),
        ]:
            pass
        case _:
            return None
    constructor_slots = ("consumer_key", "consumer_secret")
    setter_slots = ("access_token", "access_token_secret")
    first = _oauth_template_positional_call(
        constructor,
        provider,
        "OAuthHandler",
        [fields[slot][1].id for slot in constructor_slots],
    )
    second = _oauth_template_positional_call(
        setter, auth, "set_access_token", [fields[slot][1].id for slot in setter_slots]
    )
    third = _oauth_template_positional_call(client, provider, "API", (auth,))
    if first is None or second is None or third is None:
        return None
    assignments = ((statements[0], auth_target), (statements[2], api_target))
    transfers = (
        ("tweepy.OAuthHandler", constructor, constructor_slots),
        ("tweepy.OAuthHandler.set_access_token", setter, setter_slots),
    )
    return assignments, (*first, *second, *third), api_target, transfers


def _oauth_template_uses_closed(tree, declarations, targets, reads, api):
    from .credential_role_constructor_provider import binding_occurrences

    names = {**declarations, **{target.id: statement for statement, target in targets}}
    if len(names) != len(_OAUTH_TEMPLATE_SLOTS) + 3:
        return False
    declared = {
        name: _oauth_template_binding(statement, name)
        for name, statement in names.items()
    }
    if any(
        binding_occurrences(tree.body, name) != [node]
        for name, node in declared.items()
    ):
        return False
    allowed_names = set(declared.values()) | set(reads)
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    return all(
        name in allowed_names or _oauth_template_api_read(name, api, parents)
        for name in parents
        if isinstance(name, ast.Name) and name.id in names
    )


def _oauth_template_binding(statement, name):
    if isinstance(statement, ast.Assign):
        return next(target for target in statement.targets if target.id == name)
    return statement


def _oauth_template_api_read(node, api, parents):
    if node.id != api.id or not isinstance(node.ctx, ast.Load):
        return False
    member = parents[node]
    call = parents.get(member)
    if not isinstance(call, ast.Call) or call.func is not member or call.keywords:
        return False
    match member, call.args:
        case ast.Attribute(attr="user_timeline"), []:
            return True
        case ast.Attribute(attr="get_user"), [ast.Constant(value=str())]:
            return True
    return False


def _oauth_template_provider_closed(index, path, statement):
    from . import review_audits as audit
    from .credential_role_constructor_provider import (
        _captured_module_shadows_terminal,
        _captured_terminal_provider_mutation,
    )

    if _captured_module_shadows_terminal(index, path, statement, "tweepy.OAuthHandler"):
        return False
    # A loaded child can be read from a regular or implicit parent package.
    protected_member = path.stem if path.parent != index.root else None
    if path.stem == "__init__" or not all(
        index.validate(peer)
        and _oauth_template_namespace_closed(
            index.snapshots[peer], path.stem, protected_member
        )
        for peer in index.snapshots
    ):
        return False
    return not _captured_terminal_provider_mutation(index, audit, "tweepy")


def _oauth_template_namespace_closed(tree, protected_module, protected_member):
    nodes = tuple(ast.walk(tree))
    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    return not any(
        _oauth_template_namespace_escape(
            node, protected_module, protected_member, parents.get(node)
        )
        for node in nodes
    )


def _oauth_template_namespace_escape(node, protected_module, protected_member, parent):
    match node:
        case ast.Name(id=name):
            return name in _OAUTH_TEMPLATE_NAMESPACE_NAMES
        case ast.Attribute(attr=name) if name == protected_member:
            return True
        case ast.Attribute(attr="__class__", ctx=ast.Load()):
            return not (
                isinstance(parent, ast.Attribute)
                and parent.attr in {"__name__", "__qualname__"}
                and isinstance(parent.ctx, ast.Load)
            )
        case ast.Attribute(attr=name):
            return name in _OAUTH_TEMPLATE_NAMESPACE_MEMBERS
        case ast.alias(name=name) | ast.ImportFrom(module=name) if name:
            parts = name.split(".")
            return (
                parts[0] in _OAUTH_TEMPLATE_UNMODELED_IMPORTS
                or name in _OAUTH_TEMPLATE_NAMESPACE_MEMBERS
                or protected_module in parts
            )
    return False


_OAUTH_TEMPLATE_HELPER_NAMES = tuple(
    name
    for name, value in globals().items()
    if name.startswith("_oauth_template_") and callable(value)
)


def oauth_placeholder_proof_helpers():
    """Bind the exact live OAuth template proof and its checked policy slots."""
    from . import review_audits as audit
    from .credential_role_constructor_provider import (
        _captured_module_shadows_terminal,
        _captured_terminal_provider_mutation,
        binding_occurrences,
    )

    return (
        captured_oauth_placeholder_proof,
        oauth_placeholder_proof_helpers,
        _OAUTH_TEMPLATE_SLOTS,
        _OAUTH_TEMPLATE_NAMESPACE_NAMES,
        _OAUTH_TEMPLATE_NAMESPACE_MEMBERS,
        _OAUTH_TEMPLATE_UNMODELED_IMPORTS,
        *[globals()[name] for name in _OAUTH_TEMPLATE_HELPER_NAMES],
        binding_occurrences,
        _captured_module_shadows_terminal,
        _captured_terminal_provider_mutation,
        audit._resolved_ast_name,
        _native_span,
        ast.get_docstring,
    )


_PUBLIC_OAUTH_TOKEN_ENDPOINTS = frozenset(
    {"https://github.com/login/oauth/access_token"}
)
_OAUTH_SERVICE_HTTP_PROVIDER = "aiohttp.ClientSession"
_OAUTH_SERVICE_MOCK_PROVIDER = "aioresponses.aioresponses"
_OAUTH_SERVICE_REFLECTION_NAMES = _OAUTH_TEMPLATE_NAMESPACE_NAMES | frozenset(
    {"attrgetter", "getmembers", "getmembers_static", "import_module", "methodcaller"}
)
_OAUTH_SERVICE_REFLECTION_ATTRIBUTES = _OAUTH_TEMPLATE_NAMESPACE_MEMBERS | frozenset(
    {"attrgetter", "getattr", "getmembers_static", "methodcaller"}
)


def captured_oauth_service_locator_proof(index, path, node):
    """Prove a documented OAuth address is used exclusively in request URL slots."""
    from .captured_security_audit import _captured_module_text_unchanged, _native_span

    binding = _oauth_service_binding(index, path, node)
    if binding is None:
        return None
    target, uses = binding
    transfers, providers = [], set()
    for ref, owner, aliases in uses:
        transfer = _oauth_service_transfer(index, owner, ref, aliases)
        if transfer is None:
            return None
        facts, provider = transfer
        transfers.append(facts)
        providers.add(provider)
    if _OAUTH_SERVICE_HTTP_PROVIDER not in providers:
        return None
    readonly = {ref for ref, _, _ in uses}
    if not _captured_module_text_unchanged(
        index, path, target, readonly, ("sys.modules",)
    ):
        return None
    return {
        "hypothesis": "CAPTURED_OAUTH_SERVICE_LOCATOR",
        "scope": "CAPTURED_PYTHON_SOURCE",
        "literal_role": "PUBLIC_OAUTH_TOKEN_ENDPOINT",
        "declaration_span": list(_native_span(node)),
        "transfers": transfers,
        "credential_literal_observation": "RETAINED",
        "external_runtime_authority": "UNASSESSED",
    }


def _oauth_service_binding(index, path, node):
    from . import review_audits as audit
    from .credential_role_constructor_provider import binding_occurrences
    from .credential_role_identity_effects import source_symbol_index

    match node:
        case ast.Assign(
            targets=[ast.Name() as target], value=ast.Constant(value=str() as value)
        ) if value in _PUBLIC_OAUTH_TOKEN_ENDPOINTS:
            pass
        case _:
            return None
    if not index.validate(path):
        return None
    tree = index.snapshots[path]
    if node not in tree.body or binding_occurrences(tree.body, target.id) != [target]:
        return None
    symbols = source_symbol_index(index)
    resolved = (
        _text_binding_reads(index, symbols, (path, node), None)
        if symbols is not None
        else None
    )
    if resolved is None or not _oauth_service_namespace_closed(index):
        return None
    local = {
        (ref, path)
        for ref in ast.walk(tree)
        if _oauth_service_local_candidate_read(ref, target)
    }
    references = local | resolved
    aliases = {
        owner: audit._module_security_aliases(index.snapshots[owner])
        for owner in {owner for _, owner in references}
    }
    uses = sorted(
        ((ref, owner, aliases[owner]) for ref, owner in references),
        key=lambda use: (use[1], use[0].lineno, use[0].col_offset),
    )
    return target, uses


def _oauth_service_local_candidate_read(node, target):
    match node:
        case ast.Name(id=name) if node is not target:
            return name == target.id
        case ast.Attribute(attr=member):
            return member == target.id
    return False


def _oauth_service_namespace_closed(index):
    for path, tree in index.snapshots.items():
        if not index.validate(path):
            return False
        for node in ast.walk(tree):
            match node:
                case ast.Attribute(attr="getmembers"):
                    if not _oauth_service_known_method_inspection(index, path, node):
                        return False
                case _ if _oauth_service_namespace_escape(index, path, node):
                    return False
    return True


def _oauth_service_namespace_escape(index, path, node):
    match node:
        case ast.Name(id=name) | ast.alias(name=name):
            return name in _OAUTH_SERVICE_REFLECTION_NAMES
        case ast.Attribute(attr="__class__", ctx=ast.Load()):
            parent = index.parents[path].get(id(node))
            return not (
                isinstance(parent, ast.Attribute)
                and parent.attr in {"__name__", "__qualname__"}
                and isinstance(parent.ctx, ast.Load)
            )
        case ast.Attribute(attr=name):
            return name in _OAUTH_SERVICE_REFLECTION_ATTRIBUTES
    return False


def _oauth_service_known_method_inspection(index, path, node):
    from . import review_audits as audit
    from .credential_role_constructor_provider import (
        _captured_module_shadows_terminal,
        binding_occurrences,
    )
    from .credential_role_identity_effects import _enclosing_function

    parents = index.parents[path]
    match parents.get(id(node)):
        case (
            ast.Call(
                func=ast.Attribute(value=ast.Name(id=inspect_alias)) as func,
                args=[ast.Name(id=instance)],
                keywords=[
                    ast.keyword(
                        arg="predicate",
                        value=ast.Attribute(
                            value=ast.Name(id=namespace), attr="ismethod"
                        ) as predicate,
                    )
                ],
            ) as call
        ) if func is node and inspect_alias == namespace:
            function = _enclosing_function(call, parents)
            aliases = audit._module_security_aliases(index.snapshots[path])
            provider = "inspect.getmembers"
            statement = _oauth_service_import(index, path, namespace, node)
            return (
                isinstance(statement, ast.Import)
                and any(item.name == "inspect" for item in statement.names)
                and _captured_call_provider(call, aliases, index, path) == provider
                and not _captured_module_shadows_terminal(
                    index, path, statement, provider
                )
                and _oauth_service_sitemap_receiver(
                    index, path, function, call, instance, aliases
                )
                and not binding_occurrences(function.body, instance)
                and _oauth_service_import_slot_unchanged(
                    index,
                    path,
                    namespace,
                    (provider, "inspect.ismethod"),
                    readonly=(predicate,),
                )
            )
    return False


def _oauth_service_import_slot_unchanged(index, path, name, providers, *, readonly=()):
    return _captured_named_provider_unchanged(
        index,
        path,
        name,
        providers,
        readonly_argument=lambda ref, _aliases, _parents: ref in readonly,
    )


def _oauth_service_sitemap_receiver(index, path, function, call, receiver, aliases):
    from . import review_audits as audit
    from .credential_role_constructor_provider import (
        _captured_module_shadows_terminal,
        binding_occurrences,
    )

    parents = index.parents[path]
    owner = parents.get(id(function))
    match function, parents.get(id(call)), owner:
        case (
            ast.AsyncFunctionDef(
                name="items",
                args=ast.arguments(
                    posonlyargs=[],
                    args=[ast.arg(arg=method_receiver)],
                    vararg=None,
                    kwonlyargs=[],
                    kwarg=None,
                    defaults=[],
                ),
            ),
            ast.For(iter=iterable) as loop,
            ast.ClassDef(
                bases=[ast.Attribute(value=ast.Name(id=namespace)) as base],
                keywords=[],
                decorator_list=[],
            ),
        ) if iterable is call and receiver == method_receiver:
            pass
        case _:
            return False
    if loop not in function.body or owner not in index.snapshots[path].body:
        return False
    if binding_occurrences(owner.body, "items") != [function]:
        return False
    if not _oauth_service_sitemap_class_body(owner, index.snapshots[path]):
        return False
    provider = "asgi_sitemaps.Sitemap"
    statement = _oauth_service_import(index, path, namespace, base)
    return (
        statement is not None
        and audit._resolved_ast_name(base, aliases) == provider
        and not _captured_module_shadows_terminal(index, path, statement, provider)
        and _oauth_service_import_slot_unchanged(index, path, namespace, (provider,))
        and _oauth_service_sitemap_application(index, path, owner, namespace, aliases)
    )


def _oauth_service_sitemap_class_body(owner, module):
    from .credential_role_constructor_provider import binding_occurrences

    for member in owner.body:
        if getattr(member, "name", None) == "__init__":
            if binding_occurrences(
                module.body, "super"
            ) or not _oauth_service_sitemap_initializer(member):
                return False
        elif not _oauth_service_sitemap_member_supported(member):
            return False
    return True


def _oauth_service_sitemap_initializer(member):
    match member:
        case ast.FunctionDef(
            args=ast.arguments(
                posonlyargs=[],
                args=[ast.arg(arg=receiver)],
                vararg=None,
                kwonlyargs=[],
                kwarg=None,
                defaults=[],
            ),
            decorator_list=[],
            body=[
                ast.Expr(
                    value=ast.Call(
                        func=ast.Attribute(
                            value=ast.Call(
                                func=ast.Name(id="super"), args=[], keywords=[]
                            ),
                            attr="__init__",
                        ),
                        args=[],
                        keywords=[],
                    )
                ),
                *initializers,
            ],
        ):
            return all(
                _oauth_service_sitemap_instance_field(statement, receiver)
                for statement in initializers
            )
    return False


def _oauth_service_sitemap_instance_field(statement, receiver):
    match statement:
        case (
            ast.Assign(
                targets=[ast.Attribute(value=ast.Name(id=owner), attr=field)],
                value=ast.Constant(),
            )
            | ast.AnnAssign(
                target=ast.Attribute(value=ast.Name(id=owner), attr=field), value=None
            )
        ):
            return owner == receiver and not field.startswith("__")
    return False


def _oauth_service_sitemap_member_supported(member):
    match member:
        case (
            ast.FunctionDef(name=name, decorator_list=[])
            | ast.AsyncFunctionDef(name=name, decorator_list=[])
        ):
            return not name.startswith("__")
        case ast.Expr(value=ast.Constant(value=str())):
            return True
    return False


def _oauth_service_sitemap_application(index, path, owner, namespace, aliases):
    from .captured_security_audit import (
        _captured_call_provider,
        _captured_named_provider_unchanged,
        _text_binding_reads,
    )
    from .credential_role_constructor_provider import binding_occurrences
    from .credential_role_identity_effects import source_symbol_index

    tree, parents = index.snapshots[path], index.parents[path]
    if binding_occurrences(tree.body, owner.name) != [owner]:
        return False
    symbols = source_symbol_index(index)
    reads = (
        _text_binding_reads(index, symbols, (path, owner), None)
        if symbols is not None
        else None
    )
    match tuple(reads or ()):
        case [(ast.Name() as ref, use_path)] if use_path == path:
            constructor = parents.get(id(ref))
            application = parents.get(id(constructor))
        case _:
            return False
    return _oauth_service_sitemap_constructor(
        application, constructor, ref, namespace, tree, parents
    ) and (
        _captured_call_provider(application, aliases, index, path)
        == "asgi_sitemaps.SitemapApp"
        and _captured_named_provider_unchanged(
            index,
            path,
            owner.name,
            ("asgi_sitemaps.Sitemap", "asgi_sitemaps.SitemapApp", "builtins.super"),
        )
    )


def _oauth_service_sitemap_constructor(
    application, constructor, ref, namespace, tree, parents
):
    match constructor, application, parents.get(id(application)):
        case (
            ast.Call(func=callee, args=[], keywords=[]),
            ast.Call(
                func=ast.Attribute(value=ast.Name(id=provider), attr="SitemapApp"),
                args=[site],
                keywords=[ast.keyword(arg="domain")],
            ),
            ast.Assign(targets=[ast.Name()], value=value) as declaration,
        ) if (
            callee is ref
            and site is constructor
            and value is application
            and provider == namespace
        ):
            return declaration in tree.body
    return False


def _oauth_service_transfer(index, path, ref, aliases):
    from .credential_role_constructor_provider import function_bindings
    from .credential_role_identity_effects import _enclosing_function
    from . import review_audits as audit

    parents = index.parents[path]
    function = _enclosing_function(ref, parents)
    if not (
        isinstance(function, ast.AsyncFunctionDef)
        and function in index.snapshots[path].body
        and isinstance(ref, ast.Name)
        and isinstance(ref.ctx, ast.Load)
        and function_bindings(function, ref.id, audit) == []
    ):
        return None
    formatted = parents.get(id(ref))
    url = parents.get(id(formatted))
    query_values = _oauth_service_query_values(url, formatted, ref)
    if query_values is None or not _oauth_service_import(
        index, path, query_values[0].value.id, query_values[0]
    ):
        return None
    assignment = parents.get(id(url))
    match assignment:
        case ast.Assign(targets=[ast.Name() as target], value=expression) if (
            expression is url
        ):
            operand = _oauth_service_single_local_read(function, target)
        case _:
            return None
    if not _oauth_service_authorization_code(
        function, assignment, parents, query_values[-1]
    ):
        return None
    post = parents.get(id(operand))
    match post:
        case ast.Call(
            func=ast.Attribute(value=ast.Name() as receiver, attr="post"), args=[arg]
        ) if arg is operand:
            use = _oauth_service_post(
                index, path, assignment, post, function, receiver, aliases
            )
        case _:
            return None
    if use is None:
        return None
    provider, result = use
    return {
        "source_path": index.relative(path),
        "provider": provider + ".post",
        "slot": "url",
        "span": list(_native_span(post)),
        "url_span": list(_native_span(url)),
        "separate_query_operand_spans": [
            list(_native_span(value)) for value in query_values
        ],
        **result,
    }, provider


def _oauth_service_query_values(expression, formatted, reference):
    match expression:
        case ast.JoinedStr(
            values=[
                ast.FormattedValue(
                    value=base, conversion=-1, format_spec=None
                ) as endpoint,
                ast.Constant(value="?client_id="),
                ast.FormattedValue(
                    value=ast.Attribute(value=ast.Name(id=config)) as client_id,
                    conversion=-1,
                    format_spec=None,
                ),
                ast.Constant(value="&client_secret="),
                ast.FormattedValue(
                    value=ast.Attribute(value=ast.Name(id=source)) as client_secret,
                    conversion=-1,
                    format_spec=None,
                ),
                ast.Constant(value="&code="),
                ast.FormattedValue(
                    value=ast.Name() as code, conversion=-1, format_spec=None
                ),
            ]
        ) if (
            endpoint is formatted
            and base is reference
            and config == source
            and client_id.attr != client_secret.attr
            and code.id != reference.id
        ):
            return client_id, client_secret, code
    return None


def _oauth_service_import(index, path, name, expression):
    from . import review_audits as audit
    from .credential_role_constructor_provider import (
        _presentation_provider_shadow,
        binding_occurrences,
    )

    tree = index.snapshots[path]
    match binding_occurrences(tree.body, name):
        case [ast.Import() | ast.ImportFrom() as statement] if statement in tree.body:
            if (
                statement.lineno < expression.lineno
                and not _presentation_provider_shadow(
                    expression, name, index, path, audit
                )
            ):
                return statement
    return None


def _oauth_service_single_local_read(function, target):
    if not _oauth_service_local_binding(function, target):
        return None
    match [
        item
        for item in ast.walk(function)
        if isinstance(item, ast.Name) and item.id == target.id and item is not target
    ]:
        case [ast.Name(ctx=ast.Load()) as read] if read.lineno > target.lineno:
            return read
    return None


def _oauth_service_local_binding(function, target):
    from .credential_role_constructor_provider import binding_occurrences
    from .credential_role_identity_effects import _argument_names

    return (
        target.id not in _argument_names(function)
        and binding_occurrences(function.body, target.id) == [target]
        and not any(
            isinstance(item, (ast.Global, ast.Nonlocal)) and target.id in item.names
            for item in ast.walk(function)
        )
    )


def _oauth_service_authorization_code(function, assignment, parents, ref):
    from .credential_role_constructor_provider import binding_occurrences
    from .credential_role_identity_effects import _argument_names

    bindings = binding_occurrences(function.body, ref.id)
    if ref.id in _argument_names(function):
        return not bindings
    match bindings:
        case [ast.Name() as target] if _oauth_service_local_binding(function, target):
            declaration = parents.get(id(target))
            match declaration:
                case ast.Assign(targets=[item], value=ast.Constant(value=str())) if (
                    item is target
                ):
                    return (
                        parents.get(id(declaration)) is parents.get(id(assignment))
                        and declaration.lineno < assignment.lineno
                    )
    return False


def _oauth_service_post(index, path, assignment, post, function, receiver, aliases):
    parents = index.parents[path]
    parent = parents.get(id(post))
    match parent, parents.get(id(parent)):
        case ast.withitem(
            context_expr=call, optional_vars=ast.Name() as response
        ), ast.AsyncWith(items=[item], body=body) as request if (
            call is post and item is parent
        ):
            session = parents.get(id(request))
            if (
                isinstance(session, ast.AsyncWith)
                and session in function.body
                and assignment in function.body
            ):
                return _oauth_service_http(
                    index,
                    path,
                    post,
                    function,
                    receiver,
                    aliases,
                    session,
                    body,
                    response,
                )
        case ast.Expr(value=call), ast.With(body=body) as mock if call is post:
            fields = [keyword.arg for keyword in post.keywords]
            if (
                mock in function.body
                and assignment in body
                and sorted(field or "" for field in fields) == ["payload", "status"]
            ):
                if _oauth_service_context(
                    index,
                    path,
                    mock,
                    function,
                    receiver,
                    aliases,
                    _OAUTH_SERVICE_MOCK_PROVIDER,
                ):
                    return _OAUTH_SERVICE_MOCK_PROVIDER, {
                        "context": "MOCK_ROUTE_REGISTRATION"
                    }
    return None


def _oauth_service_context(index, path, block, function, receiver, aliases, provider):
    from .credential_role_constructor_provider import _captured_module_shadows_terminal
    from .mock_fixture_provenance import _root_name

    match block.items:
        case [
            ast.withitem(
                context_expr=ast.Call(args=[], keywords=[]) as call,
                optional_vars=ast.Name() as target,
            )
        ]:
            pass
        case _:
            return False
    if _oauth_service_single_local_read(function, target) is not receiver:
        return False
    namespace = _root_name(call.func)
    statement = _oauth_service_import(index, path, namespace, call)
    return (
        statement is not None
        and _captured_call_provider(call, aliases, index, path) == provider
        and not _captured_module_shadows_terminal(index, path, statement, provider)
        and _oauth_service_import_slot_unchanged(index, path, namespace, (provider,))
    )


def _oauth_service_http(
    index, path, post, function, receiver, aliases, session, body, response
):
    if [kw.arg for kw in post.keywords] not in ([], ["headers"]):
        return None
    if not _oauth_service_context(
        index, path, session, function, receiver, aliases, _OAUTH_SERVICE_HTTP_PROVIDER
    ):
        return None
    parsed = _oauth_service_response_binding(
        function, body, response, index.parents[path]
    )
    return (
        (
            _OAUTH_SERVICE_HTTP_PROVIDER,
            {
                "context": "HTTP_REQUEST",
                "response_token_span": list(_native_span(parsed)),
            },
        )
        if parsed is not None
        else None
    )


def _oauth_service_response_binding(function, body, response, parents):
    from .credential_role_identity_effects import _enclosing_function, _has_nested_scope

    read = _oauth_service_single_local_read(function, response)
    match body:
        case [
            ast.Assign(
                targets=[ast.Name() as target],
                value=ast.Await(
                    value=ast.Call(
                        func=ast.Attribute(value=receiver, attr="json"),
                        args=[],
                        keywords=[],
                    )
                ),
            ),
            *remaining,
        ] if receiver is read:
            if _oauth_service_local_binding(function, target):
                return next(
                    (
                        node
                        for part in remaining
                        for node in ast.walk(part)
                        if isinstance(node, ast.Subscript)
                        and isinstance(node.ctx, ast.Load)
                        and isinstance(node.value, ast.Name)
                        and node.value.id == target.id
                        and isinstance(node.slice, ast.Constant)
                        and node.slice.value == "access_token"
                        and not _has_nested_scope(node, function, parents)
                        and _enclosing_function(node, parents) is function
                    ),
                    None,
                )
    return None


_OAUTH_SERVICE_HELPER_NAMES = tuple(
    name
    for name, value in globals().items()
    if name.startswith("_oauth_service_") and callable(value)
)


def oauth_service_locator_proof_helpers():
    """Bind the live locator proof and its source-role dependencies to the cache."""
    from . import review_audits as audit
    from .credential_role_constructor_provider import (
        _captured_module_shadows_terminal,
        _presentation_provider_shadow,
        binding_occurrences,
        function_bindings,
    )
    from .credential_role_identity_effects import (
        _argument_names,
        _enclosing_function,
        _has_nested_scope,
        source_symbol_index,
    )
    from .mock_fixture_provenance import _root_name

    return (
        captured_oauth_service_locator_proof,
        oauth_service_locator_proof_helpers,
        _PUBLIC_OAUTH_TOKEN_ENDPOINTS,
        _OAUTH_SERVICE_HTTP_PROVIDER,
        _OAUTH_SERVICE_MOCK_PROVIDER,
        _OAUTH_SERVICE_REFLECTION_NAMES,
        _OAUTH_SERVICE_REFLECTION_ATTRIBUTES,
        *[globals()[name] for name in _OAUTH_SERVICE_HELPER_NAMES],
        capture._captured_call_provider,
        capture._captured_module_text_unchanged,
        capture._captured_named_provider_unchanged,
        capture._text_binding_reads,
        capture._native_span,
        audit._module_security_aliases,
        audit._resolved_ast_name,
        _captured_module_shadows_terminal,
        _presentation_provider_shadow,
        binding_occurrences,
        function_bindings,
        _argument_names,
        _enclosing_function,
        _has_nested_scope,
        source_symbol_index,
        _root_name,
    )


# Value-shape credential routing shared by the assignment and positional sensors.
_TOKEN_NAME = re.compile(r"(?i)(?:^|[_-])(?:token|passwd|pwd|auth[_-]?key)s?(?:$|[_-])")
_DOTTED_IDENTIFIER = re.compile(r"(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*")


def _digit_letter_switches(chunk: str) -> int:
    kinds = [character.isdigit() for character in chunk]
    return sum(left != right for left, right in zip(kinds, kinds[1:]))


def secret_shaped_value(value) -> bool:
    """True for a literal shaped like generated key material, not prose or a label.

    Words joined by punctuation ("X-Auth-Token-Version-2"), dotted identifiers,
    locators and digit-free passphrases are labels here; at least one
    alphanumeric run must switch between letters and digits three times.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not 16 <= len(text) <= 512 or not text.isascii() or not text.isprintable():
        return False
    if any(character.isspace() for character in text) or "://" in text:
        return False
    if text.startswith(("/", "./", "../")) or _DOTTED_IDENTIFIER.fullmatch(text):
        return False
    return any(
        _digit_letter_switches(chunk) >= 3 for chunk in re.split(r"[^A-Za-z0-9]+", text)
    )


def _known_format_secret(audit, value, *, standalone=False) -> bool:
    """Match a vendor key format; ``standalone`` also requires a token boundary
    and an uppercase letter or digit, so ``offline-pypi-snapshot`` is a label."""
    from .context_efficiency import _SECRET_BYTES

    if not isinstance(value, str) or not value.strip():
        return False
    encoded = value.encode(errors="surrogatepass")
    return any(
        not audit._AWS_DEMO.match(match.string, match.start())
        and (
            not standalone
            or not encoded[max(match.start() - 1, 0) : match.start()].isalnum()
            and encoded[max(match.start() - 1, 0) : match.start()] not in (b"-", b"_")
            and any(byte in b"0123456789" or 65 <= byte <= 90 for byte in match.group())
        )
        for pattern in _SECRET_BYTES
        for match in pattern.finditer(encoded)
    )


def _credential_slot_name(audit, name) -> bool:
    return isinstance(name, str) and bool(
        audit._SECRET_ASSIGNMENT.search(name) or _TOKEN_NAME.search(name)
    )


def literal_credential_candidate(audit, node, target) -> bool:
    """Decide assignment eligibility; classification and proofs happen downstream."""
    if not isinstance(target, ast.Name):
        return False
    value = audit._secret_literal(node)
    if _known_format_secret(audit, value):
        return True
    if audit._SECRET_ASSIGNMENT.search(target.id):
        return True
    return bool(_TOKEN_NAME.search(target.id)) and secret_shaped_value(value)


_PASSWORD_SLOT = re.compile(r"(?i)pass(?:word|wd)|pwd")
_PASSWORD_HASH = re.compile(
    r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{56}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})"
    r"|\$(?:2[abxy]|argon2(?:id|i|d)|scrypt|5|6)\$.+|(?:pbkdf2|bcrypt|argon2|scrypt)[_:$].+"
)


def _stored_password_hash(slot, value) -> bool:
    """A digest-length hex or tagged hash in a password slot is a verifier, not a password."""
    return bool(
        _PASSWORD_SLOT.search(slot) and _PASSWORD_HASH.fullmatch(value.strip().lower())
    )


_CREDENTIAL_CONFIGURATION_KEY = re.compile(
    r"(?:^|_)(?:SECRET|SECRET_KEY|PASSWORD|PASSWD|PWD|TOKEN|API_KEY|APIKEY|"
    r"ACCESS_KEY|PRIVATE_KEY|SIGNING_KEY|CLIENT_SECRET|SALT|HMAC|AUTH_KEY)"
    r"(?:_[0-9]+)?$"
)


def _configuration_key(audit, key) -> bool:
    """An upper-case configuration key whose last word names the credential itself.

    ``SECRET_KEY``, ``MAIL_PASSWORD`` and ``SECRET_KEY_HMAC_2`` qualify;
    metadata about a credential (``TOKEN_EXPIRY``, ``PASSWORD_RESET_URL``,
    ``PASSWORD_HASHERS``) does not.
    """
    return (
        isinstance(key, str)
        and key.isupper()
        and key.isidentifier()
        and bool(_CREDENTIAL_CONFIGURATION_KEY.search(key))
    )


def _configuration_value(audit, value: str) -> bool:
    text = value.strip()
    return not (
        audit._PLACEHOLDER_SECRET.match(text)
        or text.isdigit()
        or text.startswith(("/", "./", "../"))
        or "://" in text
        or _DOTTED_IDENTIFIER.fullmatch(text)
    )


def _configuration_receiver(node) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "config") or (
        isinstance(node, ast.Name) and node.id == "config"
    )


def _assignment_slots(audit, node, slots):
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    if any(isinstance(target, ast.Name) for target in targets):
        slots[id(node.value)] = None
        return
    for target in targets:
        if isinstance(target, ast.Attribute):
            slots[id(node.value)] = (
                "attribute",
                target.attr,
                target.attr == "secret_key",
            )
            return
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            key = target.slice.value
            configured = _configuration_receiver(target.value) and _configuration_key(
                audit, key
            )
            slots[id(node.value)] = "mapping_value", key, configured
            return


def _literal_slots(audit, nodes):
    """Map literal node ids to (position, slot name, configuration slot).

    ``None`` marks the value of a ``NAME = literal`` assignment, which the
    assignment rule owns; literals absent from the map are plain expressions.
    """
    slots = {}
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            _assignment_slots(audit, node, slots)
        elif isinstance(node, ast.Call):
            configured = (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"update", "from_mapping"}
                and _configuration_receiver(node.func.value)
            )
            for keyword in node.keywords:
                slots[id(keyword.value)] = (
                    "keyword",
                    keyword.arg,
                    configured and _configuration_key(audit, keyword.arg),
                )
        elif isinstance(node, ast.Dict):
            for key, item in zip(node.keys, node.values):
                slots[id(item)] = "mapping_value", getattr(key, "value", None), False
    return slots


def _positional_evidence(audit, node, located, consumed):
    """Name the evidence that makes one located literal a credential candidate."""
    _, slot, configured = located
    if _known_format_secret(audit, node.value, standalone=True):
        return "recognized_key_format"
    if configured and _configuration_value(audit, node.value):
        return "configuration_slot"
    if id(node) in consumed or audit._PLACEHOLDER_SECRET.match(node.value.strip()):
        return None
    if not _credential_slot_name(audit, slot) or not secret_shaped_value(node.value):
        return None
    return None if _stored_password_hash(slot, node.value) else "generated_shape"


def _string_literals(nodes):
    return [
        node
        for node in nodes
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.strip()
    ]


def fixture_secret_key(audit, relative, node, target):
    """Recognize known test-only key assignments in isolated fixture code."""
    from .security_configuration import file_role

    path = Path(relative)
    return (
        (
            file_role(relative) == "fixture"
            or (
                "tests" in path.parts[:-1]
                and (path.name == "conftest.py" or path.name.startswith("test_"))
            )
        )
        and isinstance(target, ast.Name)
        and target.id == "SECRET_KEY"
        and isinstance(node.value, ast.Constant)
        and node.value.value in {"test key", "test-key", "test_key"}
        and _local_pytest_key(audit, node)
    )


def _local_pytest_key(audit, node):
    from . import mock_fixture_provenance as provenance

    func = audit._security_parent(node)
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    tree = audit._security_parent(func)
    if not isinstance(tree, ast.Module) or len(func.decorator_list) != 1:
        return False
    if any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in ast.walk(func)):
        return False
    aliases = audit._scope_security_aliases(audit._module_security_aliases(tree), tree)
    fixtures = provenance._source_fixture_declarations(tree, aliases, audit)
    return fixtures.get(func.name) == [
        (func, True)
    ] and provenance._pytest_fixture_provider_safe(tree, audit)


def bind_product_imports(root, contexts):
    """Retain product authority for harness modules reachable from runtime imports."""
    from .security_configuration import file_role

    sources = {
        path.relative_to(root).as_posix(): facts for path, facts in contexts.items()
    }
    pending = [name for name in sources if file_role(name) == "product"]
    while pending:
        caller = pending.pop()
        for target, _ in sources[caller].get("captured_imports", {}).values():
            if target in sources and file_role(target) in {"test", "fixture"}:
                if not sources[target].get("product_consumer"):
                    sources[target]["product_consumer"] = caller
                    pending.append(target)


def _positional_signing_source_role(relative, slot, value, evidence):
    """Keep unverified local signing values visible with their static source role."""
    if evidence != "configuration_slot" or slot not in {"SECRET_KEY", "secret_key"}:
        return None
    # A short literal in a test may still be a deployed signing key. Require
    # an explicit fixture marker, even when the path looks like test code.
    from .security_configuration import file_role

    if (_is_test_module(relative) or file_role(relative) == "fixture") and re.fullmatch(
        r"config|secret_key|(?:test|sample|dummy|fixture|example)(?:[ _.-](?:key|secret|only))?",
        value,
        re.IGNORECASE | re.ASCII,
    ):
        return "test_signing_value"
    if relative.startswith(("examples/", "sample/")) and value == "dev":
        return "example_signing_default"
    return None


def positional_credential_findings(tree, relative, nodes, consumed=frozenset()):
    """Report credential literals outside ``NAME = literal`` assignments.

    A literal qualifies by where it sits and what it is: a recognized vendor key
    format in any position; generated-looking material in a credential-named
    attribute, keyword or mapping slot (stored password hashes excepted); or any
    non-placeholder value written to an application signing/credential
    configuration slot (``app.secret_key``, ``app.config["SECRET_KEY"]``).
    ``consumed`` holds the ids of literal nodes an HTTP credential finding
    already reports, so the same literal is not reported twice while other
    literals in that call still are. The literal itself never enters the finding.
    """
    from . import review_audits as audit

    nodes = tuple(ast.walk(tree)) if nodes is None else nodes
    literals = _string_literals(nodes)
    if not literals:
        return []
    slots = _literal_slots(audit, nodes)
    findings = []
    for node in literals:
        located = slots.get(id(node), ("expression", None, False))
        evidence = located and _positional_evidence(audit, node, located, consumed)
        if not evidence:
            continue
        slot = located[1]
        role = _positional_signing_source_role(relative, slot, node.value, evidence)
        findings.append(
            audit._security_finding(
                "SECURITY_HARDCODED_SECRET",
                relative,
                node,
                "Credential-like material is assigned as a source literal.",
                "MEDIUM" if role else "CRITICAL",
                name=slot
                if isinstance(slot, str) and slot.isidentifier()
                else "literal",
                credential_position=located[0],
                value_evidence=evidence,
                **(
                    {"source_role": role, "severity_downgrade_from": "CRITICAL"}
                    if role
                    else {}
                ),
            )
        )
    return sorted(findings, key=lambda row: (row["line"], row["column"]))


def consumed_http_literals(tree, aliases, nodes, findings):
    """Ids of the exact literals behind reported HTTP credential findings."""
    calls = {
        (row["line"], row["column"])
        for row in findings
        if row["code"] == "SECURITY_LITERAL_HTTP_CREDENTIAL"
    }
    if not calls:
        return frozenset()

    return frozenset(
        id(value)
        for node in (ast.walk(tree) if nodes is None else nodes)
        if isinstance(node, ast.Call) and (node.lineno, node.col_offset) in calls
        for value, _, _ in _auth_literal_nodes(node, aliases)
    )


# P1: a module literal credential passed straight to an outbound authentication
# consumer. Inbound verification keys (JWT, HMAC, framework signing) are left to
# their own contracts, which also require proof that the verifier runs.
LITERAL_CONSUMER_SCHEMA = "factory.security.literal-credential-consumer.v1"
SAME_MODULE_CREDENTIAL_SCOPES = {
    (
        "captured_same_module_static_wiring",
        "factory.security.private-key-auth-flow.v1",
        "embedded_private_key",
        "django_password_verifier",
    ): "source_bound_private_key_http_authentication_flow",
    **{
        (
            "captured_same_module_static_wiring",
            LITERAL_CONSUMER_SCHEMA,
            "module_literal_credential",
            role,
        ): "source_bound_literal_credential_consumer"
        for role in (
            "http_basic_auth",
            "http_bearer_auth",
            "database_password",
            "cloud_sdk_secret",
            "smtp_login",
        )
    },
}
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
_DB_CONNECT = {"psycopg2.connect", "pymysql.connect", "MySQLdb.connect"}
_DB_CONNECT |= {"mysql.connector.connect"}
_BOTO = {"boto3.client", "boto3.resource", "boto3.Session", "boto3.session.Session"}
_SMTP = {"smtplib.SMTP", "smtplib.SMTP_SSL"}


def _is_test_module(relative: str) -> bool:
    parts = [part.lower() for part in Path(relative).parts]
    name = parts[-1] if parts else ""
    return (
        any(part in {"test", "tests", "testing"} for part in parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    )


def _references(node, name) -> bool:
    """The value is the global name itself, ``name.encode(...)`` or a bearer string."""
    if isinstance(node, ast.Name):
        return node.id == name
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr == "encode" and _references(node.func.value, name)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        prefix = node.left
        return (
            isinstance(prefix, ast.Constant)
            and prefix.value in {"Bearer ", "Token ", "token "}
            and _references(node.right, name)
        )
    if isinstance(node, ast.JoinedStr) and len(node.values) == 2:
        prefix, value = node.values
        return (
            isinstance(prefix, ast.Constant)
            and prefix.value in {"Bearer ", "Token ", "token "}
            and isinstance(value, ast.FormattedValue)
            and _references(value.value, name)
        )
    return False


def _argument(call, keyword, position):
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    if position is not None and len(call.args) > position:
        return call.args[position]
    return None


def _http_role(call, name):
    auth = _argument(call, "auth", None)
    if isinstance(auth, ast.Tuple) and len(auth.elts) == 2:
        if _references(auth.elts[1], name):
            return "http_basic_auth", auth.elts[1]
    headers = _argument(call, "headers", None)
    if isinstance(headers, ast.Dict):
        for key, value in zip(headers.keys, headers.values):
            if getattr(key, "value", None) == "Authorization" and _references(
                value, name
            ):
                return "http_bearer_auth", value
    return None


def _consumer_role(call, canonical, name):
    head, _, verb = canonical.rpartition(".")
    if head == "requests" and verb in _HTTP_VERBS:
        return _http_role(call, name)
    table = (
        (_DB_CONNECT, "database_password", ("password", "passwd"), None),
        (_BOTO, "cloud_sdk_secret", ("aws_secret_access_key",), None),
    )
    for names, role, keywords, position in table:
        if canonical in names:
            for keyword in keywords:
                value = _argument(call, keyword, position)
                if value is not None and _references(value, name):
                    return role, value
    return None


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _own_scope(function):
    """Nodes that execute in the function's own scope, nested scopes excluded."""
    pending = list(function.body)
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, _SCOPES):
            pending.extend(ast.iter_child_nodes(node))


def _binds(node, name) -> bool:
    """Any construct that can bind, rebind or unbind ``name``."""
    if isinstance(node, ast.Name):
        return node.id == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return name in node.names
    if isinstance(node, ast.alias):
        return (node.asname or node.name.split(".", 1)[0]) == name or node.name == "*"
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == name
    if isinstance(node, ast.arg):
        return node.arg == name
    if isinstance(node, ast.ExceptHandler):
        return node.name == name
    if isinstance(node, (ast.MatchAs, ast.MatchStar)):
        return node.name == name
    return isinstance(node, ast.MatchMapping) and node.rest == name


def _dynamic_namespace(tree) -> bool:
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"globals", "exec", "eval", "setattr", "vars"}
        for node in ast.walk(tree)
    )


def _sole_binding(tree, declaration) -> bool:
    """The declaration is the only place in the whole module that binds its name."""
    name, target = declaration.targets[0].id, declaration.targets[0]
    return not _dynamic_namespace(tree) and not any(
        node is not target and _binds(node, name) for node in ast.walk(tree)
    )


def _smtp_receiver(function, call, aliases) -> bool:
    """``<name>.login`` where the name is bound once, to an SMTP client, before the call."""

    func = call.func
    if not (
        isinstance(func, ast.Attribute)
        and func.attr == "login"
        and isinstance(func.value, ast.Name)
    ):
        return False
    receiver = func.value.id
    if sum(_binds(node, receiver) for node in ast.walk(function)) != 1:
        return False
    for node in _own_scope(function):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if (
                    _binds(item.optional_vars, receiver)
                    if item.optional_vars
                    else False
                ):
                    return (
                        isinstance(item.context_expr, ast.Call)
                        and _canonical(item.context_expr, aliases) in _SMTP
                        and any(inner is call for inner in ast.walk(node))
                    )
    for statement in function.body:
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and _binds(statement.targets[0], receiver)
        ):
            return (
                isinstance(statement.value, ast.Call)
                and _canonical(statement.value, aliases) in _SMTP
                and statement.end_lineno < call.lineno
            )
    return False


def _literal_declaration(finding, tree):
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and (node.lineno, node.col_offset)
            == (finding.get("line"), finding.get("column", 0))
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node
    return None


def _module_functions(tree):
    """Module-level functions and methods of module-level classes."""
    kinds = (ast.FunctionDef, ast.AsyncFunctionDef)
    for node in tree.body:
        if isinstance(node, kinds):
            yield node
        elif isinstance(node, ast.ClassDef):
            yield from (item for item in node.body if isinstance(item, kinds))


def _consumer_witness(tree, declaration, aliases):
    name = declaration.targets[0].id
    for function in _module_functions(tree):
        for call in _own_scope(function):
            if not isinstance(call, ast.Call):
                continue
            canonical = _canonical(call, aliases) or ""
            found = _consumer_role(call, canonical, name)
            if found is None and _smtp_receiver(function, call, aliases):
                value = _argument(call, "password", 1)
                if value is not None and _references(value, name):
                    found = "smtp_login", value
            if found is not None:
                return found[0], found[1], call
    return None


def _consumer_provider_uncertain(context, tree, aliases, witness):
    """A repository module named like the provider, or a rebound provider, voids the proof."""
    from .semantic_credential_sensor import _provider_identity_uncertain

    role, _, call = witness
    if role == "smtp_login":
        root = "smtplib"
    else:
        root = (_canonical(call, aliases) or "").split(".", 1)[0]
    shadowed = any(
        part.removesuffix(".py") == root
        for item in context["paths"]
        for part in Path(item).parts
    )
    return (
        not root
        or shadowed
        or _provider_identity_uncertain(tree, aliases, roots=(root,))
    )


def literal_credential_consumer_evidence(finding, context):
    """Bind a module credential literal to a same-module authentication consumer.

    Proof: nothing else anywhere in the module binds the literal's name (no
    assignment, parameter, import, ``global`` write or dynamic namespace use),
    the module is not a test module, no repository module shadows the provider,
    and a module-level function or method passes the name directly, in its own
    scope, to a closed-list consumer argument. Deployment and validity stay
    unassessed.
    """

    if context is None or finding.get("code") != "SECURITY_HARDCODED_SECRET":
        return None
    path = Path(finding.get("path", ""))
    index = context["index"]
    tree = index.snapshots.get(path)
    if tree is None or not index.validate(path) or _is_test_module(str(path)):
        return None
    declaration = _literal_declaration(finding, tree)
    if declaration is None or not _sole_binding(tree, declaration):
        return None
    aliases = context["aliases"][path]
    witness = _consumer_witness(tree, declaration, aliases)
    if witness is None or _consumer_provider_uncertain(context, tree, aliases, witness):
        return None
    role, reference, call = witness
    return {
        "schema": LITERAL_CONSUMER_SCHEMA,
        "source_role": "module_literal_credential",
        "consumer_role": role,
        "transfers": [
            _signing_source_span(index, path, node)
            for node in (declaration, reference, call)
        ],
        "proof_scope": "captured_same_module_static_wiring",
        "runtime_execution": "not_performed",
        "deployment": "UNASSESSED",
        "credential_validity": "NOT_ESTABLISHED",
        "claim": "A module-level credential literal is passed directly to an "
        "authentication consumer argument in the same non-test module.",
    }


_CAPTURE_ASSIGN_NODES = (ast.Assign, ast.AnnAssign, ast.NamedExpr)


def _capture_batch_file_parts(fc, module, data, source_hash, audit, alias_reader):
    try:
        nodes_f, foreign_aliases, parents_f, bindings_f = fc._foreign_provider_inputs(
            module, data, source_hash, alias_reader
        )
    except (SyntaxError, UnicodeError, AttributeError, TypeError, ValueError):
        return None
    events = fc._local_provider_events(
        nodes_f, parents_f, foreign_aliases, audit, True, None
    )[0]
    captures, non_assign = [], []
    for node in events:
        (captures if isinstance(node, _CAPTURE_ASSIGN_NODES) else non_assign).append(
            node
        )
    base_facts = set()
    fc._provider_mutation_facts(
        tuple(non_assign),
        foreign_aliases,
        audit,
        parents_f,
        bindings_f,
        base_facts,
        None,
        None,
    )
    return (
        frozenset(base_facts),
        tuple(captures),
        foreign_aliases,
        parents_f,
        bindings_f,
    )


def _build_capture_manifest(fc, module, sources, digest_fn):
    rows, wildcard_for_all, total = [], False, 0
    for source_path, source in sources.items():
        if not str(source_path).lower().endswith(".py"):
            continue
        data = fc._foreign_provider_source_bytes(source)
        if data is None:
            wildcard_for_all = True
            continue
        total += len(data)
        if total > 64 * 1024 * 1024:
            wildcard_for_all = True
            break
        rows.append((source_path, data, digest_fn(module, data)))
    return tuple(rows), wildcard_for_all


def normalized_provider_source(data, store, normalize):
    """Share normalized UTF-8 across root probes within one captured batch."""
    import sys

    cache = None
    if type(store) is dict and type(data) is bytes:
        cache = store.setdefault("_normalized_sources", {})
        key = (data, normalize, getattr(normalize, "__code__", None))
        if key in cache:
            return cache[key]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("\ufeff"):
        return None
    normalized = normalize("NFKC", text).encode("utf-8")
    if cache is not None and len(cache) < 2048:
        size = cache.get("bytes", 0) + sys.getsizeof(normalized)
        if size <= 16 * 1024 * 1024:
            cache[key] = normalized
            cache["bytes"] = size
    return normalized


def _capture_batch_state(fc, module, sources, batch_index, agg_key, digest_fn):
    val_snapshot = tuple(sources.items())
    cached = batch_index.get(agg_key)
    if cached is not None and cached[0] == val_snapshot:
        return cached[1]
    manifest, wildcard_for_all = _build_capture_manifest(fc, module, sources, digest_fn)
    state = (manifest, wildcard_for_all, {})
    if len(batch_index) < 512:
        batch_index[agg_key] = (val_snapshot, state)
    return state


def _capture_batch_parts(
    fc, module, data, source_hash, audit, alias_reader, parts_cache
):
    if source_hash in parts_cache:
        return parts_cache[source_hash]
    parts = _capture_batch_file_parts(
        fc, module, data, source_hash, audit, alias_reader
    )
    if len(parts_cache) < 4096:
        parts_cache[source_hash] = parts
    return parts


def _lazy_root_entries(
    fc,
    module,
    manifest,
    audit,
    alias_reader,
    argument_predicate,
    inventory_projector,
    foreign_root,
    silent_fn,
    file_facts_fn,
    facts_cache,
    by_root,
):
    rkey = (foreign_root, silent_fn, getattr(silent_fn, "__code__", None))
    cached = by_root.get(rkey)
    if cached is not None:
        return cached
    entries, error_hashes = [], set()
    for source_path, data, source_hash in manifest:
        if silent_fn(module, source_path, data, source_hash, foreign_root):
            continue
        if source_hash not in facts_cache:
            facts = file_facts_fn(
                fc,
                module,
                data,
                source_hash,
                audit,
                alias_reader,
                argument_predicate,
                inventory_projector,
            )
            if len(facts_cache) < 4096:
                facts_cache[source_hash] = facts
        else:
            facts = facts_cache[source_hash]
        if facts is None:
            error_hashes.add(source_hash)
        else:
            entries.append((source_hash, facts))
    result = (tuple(entries), frozenset(error_hashes))
    if len(by_root) < 256:
        by_root[rkey] = result
    return result


def foreign_provider_lazy_batch(
    fc,
    module,
    sources,
    current_hash,
    audit,
    aliases,
    alias_reader,
    argument_predicate,
    inventory_projector,
    foreign_root,
    batch_index,
    agg_key,
    digest_fn,
    silent_fn,
    file_facts_fn,
):
    """Lazily compute per-file facts only for siblings not silent for `foreign_root`."""
    manifest, wildcard, state_cache = _capture_batch_state(
        fc, module, sources, batch_index, ("lazy-root", agg_key), digest_fn
    )
    facts_cache = state_cache.setdefault("facts", {})
    by_root = state_cache.setdefault("by_root", {})
    entries, error_hashes = _lazy_root_entries(
        fc,
        module,
        manifest,
        audit,
        alias_reader,
        argument_predicate,
        inventory_projector,
        foreign_root,
        silent_fn,
        file_facts_fn,
        facts_cache,
        by_root,
    )
    facts = set()
    for source_hash, file_facts in entries:
        if source_hash != current_hash:
            facts.update(file_facts)
    if wildcard or any(h != current_hash for h in error_hashes):
        facts.update((path.partition(".")[0], "*") for path in aliases.values())
    return facts


def foreign_provider_capture_batch(
    fc,
    module,
    sources,
    current_hash,
    audit,
    aliases,
    alias_reader,
    capture_predicate,
    foreign_root,
    batch_index,
    base_key,
    resolver,
    digest_fn,
    silent_fn,
):
    """Lazily parse only non-silent siblings and reuse parts across capture_predicate calls."""
    agg_key = (
        "capture-lazy",
        id(sources),
        base_key,
        resolver,
        getattr(resolver, "__code__", None),
    )
    manifest, wildcard, parts_cache = _capture_batch_state(
        fc, module, sources, batch_index, agg_key, digest_fn
    )
    facts = set()
    for source_path, data, source_hash in manifest:
        if source_hash == current_hash:
            continue
        if foreign_root is not None and silent_fn(
            module, source_path, data, source_hash, foreign_root
        ):
            continue
        parts = _capture_batch_parts(
            fc, module, data, source_hash, audit, alias_reader, parts_cache
        )
        if parts is None:
            wildcard = True
            continue
        base_facts, captures, foreign_aliases, parents_f, bindings_f = parts
        facts.update(base_facts)
        if captures:
            fc._provider_mutation_facts(
                captures,
                foreign_aliases,
                audit,
                parents_f,
                bindings_f,
                facts,
                capture_predicate,
                None,
            )
    if wildcard:
        facts.update((path.partition(".")[0], "*") for path in aliases.values())
    return facts


def _foreign_batch_file_facts(
    fc,
    module,
    data,
    source_hash,
    audit,
    alias_reader,
    argument_predicate,
    inventory_projector,
):
    try:
        nodes_f, foreign_aliases, parents_f, bindings_f = fc._foreign_provider_inputs(
            module, data, source_hash, alias_reader
        )
    except (SyntaxError, UnicodeError, AttributeError, TypeError, ValueError):
        return None
    nodes_f, bindings_f = fc._project_provider_inventory(
        nodes_f, foreign_aliases, parents_f, bindings_f, inventory_projector
    )
    if inventory_projector is None:
        nodes_f = fc._local_provider_events(
            nodes_f, parents_f, foreign_aliases, audit, None, argument_predicate
        )[0]
    file_facts = set()
    fc._provider_mutation_facts(
        nodes_f,
        foreign_aliases,
        audit,
        parents_f,
        bindings_f,
        file_facts,
        None,
        argument_predicate,
    )
    return frozenset(file_facts)


def _other_provider_facts(entry, current_hash, aliases):
    by_hash, fact_counts, all_facts, wildcard_for_all, error_hashes = entry
    my_facts = by_hash.get(current_hash)
    facts = (
        set(all_facts)
        if not my_facts
        else {
            fact for fact in all_facts if fact not in my_facts or fact_counts[fact] > 1
        }
    )
    if wildcard_for_all or any(h != current_hash for h in error_hashes):
        facts.update((path.partition(".")[0], "*") for path in aliases.values())
    return facts
