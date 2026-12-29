"""Context-bounded search over Code Factory's six-lane rejection inventory.

The index is derived from the repository's deterministic rejection markers at
read time.  It is deliberately advisory: searching rules never executes an
audit, changes a gate, or grants authority.  A signed runtime-audit plan and
the existing human-controlled CLI remain the only execution path.
"""

from __future__ import annotations

import ast
from hashlib import sha256
import json
from pathlib import Path
import math
import re
from typing import Any, Callable, Mapping
from array import array

from .atomic_review_audit import (
    _native_observation_entry,
    retain_native_observations as retain_native_observations,
)


def _native_observation_delivery(payload, finding):
    """Decode only this finding; retained observations have no proof authority."""
    from .jev_classifier import JevClassificationError
    from .primitive_observation_binding import _same_rule_span

    try:
        if isinstance(payload, str):
            return [
                row for row in json.loads(payload) if _same_rule_span(row, finding)
            ], None
        entry = _native_observation_entry(payload, finding)
        rows = []
        if entry is not None:
            encoded = "".join(entry["chunks"])
            if sha256(encoded.encode()).hexdigest() != entry["sha256"]:
                raise ValueError("native observation digest mismatch")
            rows = json.loads(encoded)
            if len(rows) != entry["count"] or any(
                not _same_rule_span(row, finding) for row in rows
            ):
                raise ValueError("native observation identity/count mismatch")
        return rows, {
            "status": "COMPLETE",
            "authority": "none",
            "retained_observations": payload["count"],
            "delivered_observations": len(rows),
            "delivery": "EXACT_FINDING_SUBSET",
            "retention": "COMPLETE_CHUNKED",
        }
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise JevClassificationError("NATIVE_OBSERVATION_TRANSPORT_INVALID") from error


def _actionability_source_refs(context, artifacts, location):
    """Index relevant source for the judge while preserving unresolved semantics."""
    roles = {}
    for row in context["excerpts"]:
        key = (row["path"], row["start_line"], row["end_line"])
        roles.setdefault(key, set()).add(row["kind"])
    slots = {
        name: {"status": "unknown", "artifacts": []}
        for name in (
            "input_origin",
            "sink_behavior",
            "callers",
            "trust_boundary",
            "counterevidence",
        )
    }
    for artifact in artifacts:
        bounds = artifact["source_binding"]
        path, first, last = (bounds[key] for key in ("path", "start_line", "end_line"))
        if not artifact["content"].strip():
            continue
        span = (first, last)
        ref = {
            "path": path,
            "sha256": artifact["sha256"],
            "start_line": first,
            "end_line": last,
        }
        kinds = roles[(path, *span)]
        if (
            kinds & {"sink", "declaration", "caller", "body", "helper", "signature"}
            and path == location["path"]
            and first <= location["start_line"] <= location["end_line"] <= last
        ):
            slots["sink_behavior"]["artifacts"].append(ref)
        if "caller" in kinds:
            slots["callers"]["artifacts"].append(ref)
        if kinds & {"body", "helper", "caller"}:
            slots["input_origin"]["artifacts"].append(ref)
            slots["counterevidence"]["artifacts"].append(ref)
    return slots


def _sink_trace_sha256(context, candidate, location, artifacts, slots):
    """Portable ordered projection shared with scripts/jev_evidence.mjs."""
    record = context["retrieval"]

    def span(row):
        return [row[key] for key in ("path", "sha256", "start_line", "end_line")]

    trace = [
        "factory.sink-trace.v1",
        candidate["commit"],
        candidate["path"],
        candidate["sha256"],
        location["start_line"],
        location["end_line"],
        context["status"],
        record["finding_sha256"],
        record["source_manifest_sha256"],
        record["query_sha256"],
        [[row["path"], row["sha256"]] for row in context["dependency_sources"]],
        [[*span(row["source_binding"]), row["sha256"]] for row in artifacts],
        [
            [name, slot["status"], [span(ref) for ref in slot["artifacts"]]]
            for name, slot in sorted(slots.items())
        ],
    ]
    return sha256(
        json.dumps(trace, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def _enrich_review(context, index, requirement, retriever, error):
    """Keep native roles and checkpoints outside the retriever's mutable input."""
    extra = dict(
        excerpts=[],
        edges=[],
        unknowns=[],
        truncation=[],
        dependency_sources=[row.copy() for row in context["dependency_sources"]],
    )
    retriever.enrich(extra, index, requirement)
    _check_retrieved_sources(extra, index, error)
    if any(
        row["kind"] not in {"retrieval_hint", "retrieved_helper"}
        for row in extra["excerpts"]
    ):
        raise error("SINK_RETRIEVAL_ROLE_INVALID")
    if (
        extra["dependency_sources"][: len(context["dependency_sources"])]
        != context["dependency_sources"]
    ):
        raise error("SINK_SOURCE_STALE")
    for name in ("excerpts", "edges", "unknowns", "truncation"):
        context[name].extend(extra[name])
    if context["truncation"]:
        context["status"] = "INCOMPLETE"
    context["dependency_sources"] = extra["dependency_sources"]
    context["retrieval"] = extra["retrieval"]


def _check_retrieved_sources(context, index, error):
    """Rebind all projected excerpts after enrichment, before deduplication."""
    if len(context["dependency_sources"]) > 64 or len(context["excerpts"]) > 32:
        raise error("SINK_BUDGET_EXHAUSTED")
    sources = {}
    for row in context["dependency_sources"]:
        path = index.root / row["path"]
        if (
            row["path"] in sources
            or index.inventory.get(path) != row["sha256"]
            or index.relative(path) != row["path"]
            or not index.validate(path)
        ):
            raise error("SINK_SOURCE_STALE")
        sources[row["path"]] = row["sha256"]
    lines = {}
    for row in context["excerpts"]:
        name = row["path"]
        if name not in sources or sources[name] != row["sha256"]:
            raise error("SINK_SOURCE_STALE")
        if name not in lines:
            lines[name] = (
                index.source_bytes[index.root / name].decode().splitlines(keepends=True)
            )
        _check_excerpt(row, lines[name], error)


def _check_excerpt(row, lines, error):
    start, end = row["start_line"], row["end_line"]
    if (
        type(start) is not int
        or type(end) is not int
        or not 1 <= start <= end <= len(lines)
        or row["content"] != "".join(lines[start - 1 : end])
    ):
        raise error("SINK_EXCERPT_MISMATCH")


def build_retrieval_context(finding, index, requirement, retriever):
    """Carry every supported source location into secondary review, with gaps explicit."""
    from .context_efficiency import build_informed_sink_context, _informed_failure
    from .jev_classifier import JevClassificationError, _digest

    context = build_informed_sink_context(finding, index)
    if context["status"] == "SINK_LOCATION_UNRESOLVED":
        context = _unresolved_declaration_context(
            finding, index, context, JevClassificationError, _informed_failure
        )
    if context["status"] not in {"CAPTURED", "INCOMPLETE"}:
        raise JevClassificationError(context["status"])
    path = index.root / finding["path"]
    observed = getattr(index.snapshots[path], "_secondary_native_observations", None)
    if (
        isinstance(observed, tuple)
        and len(observed) == 2
        and observed[0] is index.source_bytes[path]
        and index.validate(path)
    ):
        rows, transport = _native_observation_delivery(observed[1], finding)
        context["producer_reported_preconditions"] = {
            "status": "REPORTED_NOT_INDEPENDENTLY_VERIFIED",
            "authority": "none",
            "source_sha256": index.inventory[path],
            "observations": rows,
        }
        if transport is not None:
            context["producer_precondition_transport"] = transport
    if retriever is not None:
        _enrich_review(context, index, requirement, retriever, JevClassificationError)
    else:
        context["retrieval"] = {
            "status": "NOT_RUN",
            "reason": "local_encoder_not_configured",
            "authority": "none",
        }
    hints = [row for row in context["excerpts"] if row["kind"] == "retrieval_hint"]
    context["retrieval"].update(
        {
            "authority": "none",
            "schema": "factory.retrieval-transport.v2",
            "finding_sha256": _digest(finding),
            "query_sha256": sha256(requirement.encode("utf-8")).hexdigest(),
            "source_manifest_sha256": _digest(
                sorted(
                    (index.relative(path), digest)
                    for path, digest in index.inventory.items()
                )
            ),
            "hint_manifest": [
                {
                    **{
                        key: row[key]
                        for key in ("path", "sha256", "start_line", "end_line")
                    },
                    "content_sha256": sha256(
                        row["content"].encode("utf-8")
                    ).hexdigest(),
                }
                for row in hints
            ],
            "delivered_hints": len(hints),
            "coverage": "RANKED_SUBSET_NOT_EXHAUSTIVE",
            "validated_trace_edges": 0,
            "classification_effect": "NONE",
            "consumption": "UNASSESSED",
        }
    )
    if "structural_context" in context:
        _declaration_transport_budget(context, finding, index, requirement)
    return context


def _unresolved_declaration_context(
    finding, index, context, classification_error, informed_failure
):
    """Build conservative context from one exact security assignment span."""
    path = index.root / finding["path"]
    matches = [
        node
        for node in ast.walk(index.snapshots[path])
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        if node.lineno == finding.get("line")
        if node.col_offset == finding.get("column")
        if all(
            finding.get(key, getattr(node, attr)) == getattr(node, attr)
            for key, attr in (
                ("end_line", "end_lineno"),
                ("end_column", "end_col_offset"),
            )
        )
    ]
    if len(matches) != 1 or not str(finding.get("code", "")).startswith("SECURITY_"):
        raise classification_error(context["status"])
    node = matches[0]
    context = informed_failure("INCOMPLETE", "assignment_consumer_closure_unresolved")
    context["excerpts"] = [
        {
            "path": finding["path"],
            "sha256": index.inventory[path],
            "start_line": node.lineno,
            "end_line": node.end_lineno,
            "kind": "declaration",
            "content": "".join(
                index.source_bytes[path]
                .decode("utf-8")
                .splitlines(keepends=True)[node.lineno - 1 : node.end_lineno]
            ),
        }
    ]
    context["dependency_sources"] = [
        {"path": finding["path"], "sha256": index.inventory[path]}
    ]
    _declaration_neighborhood(context, index, path, node)
    return context


def _informed_actionability_artifacts(context, candidate_commit, candidate, location):
    """Materialize deduplicated source excerpts and the native sink ledger."""
    artifacts, seen = [], set()
    for excerpt in context["excerpts"]:
        identity = tuple(excerpt[key] for key in ("path", "start_line", "end_line"))
        if identity in seen:
            continue
        seen.add(identity)
        artifacts.append(
            {
                "kind": "source_excerpt",
                "path": excerpt["path"],
                "content": excerpt["content"],
                "sha256": sha256(excerpt["content"].encode("utf-8")).hexdigest(),
                "candidate_commit": candidate_commit,
                "candidate_sha256": candidate["sha256"],
                "source_binding": {
                    key: excerpt[key]
                    for key in ("path", "sha256", "start_line", "end_line")
                },
            }
        )
    slots = _actionability_source_refs(context, artifacts, location)
    context["retrieval"]["trace_sha256"] = _sink_trace_sha256(
        context, candidate, location, artifacts, slots
    )
    ledger = json.dumps(
        {key: value for key, value in context.items() if key != "excerpts"},
        sort_keys=True,
        separators=(",", ":"),
    )
    artifacts.append(
        {
            "kind": "native_sink_evidence",
            "path": "evidence/native-sink.json",
            "content": ledger,
            "sha256": sha256(ledger.encode("utf-8")).hexdigest(),
            "candidate_commit": candidate_commit,
            "candidate_sha256": candidate["sha256"],
        }
    )
    return artifacts, slots


def _informed_actionability_item(
    finding,
    requirement,
    candidate,
    context,
    candidate_commit,
    digest,
    classification_error,
):
    """Build the bounded review envelope and enforce evidence and size limits."""
    location = {
        "path": candidate["path"],
        "start_line": finding["line"],
        "end_line": finding.get("end_line", finding["line"]),
    }
    artifacts, slots = _informed_actionability_artifacts(
        context, candidate_commit, candidate, location
    )
    item = {
        "id": "sink-"
        + digest(
            {
                "candidate": candidate,
                "rule": finding.get("code"),
                "span": [
                    finding.get(key)
                    for key in ("line", "column", "end_line", "end_column")
                ],
                "criterion_sha256": sha256(requirement.encode("utf-8")).hexdigest(),
            }
        )[:24],
        "category": "security_actionability",
        "state": {
            "requirement": requirement,
            "candidate": candidate,
            "evidence": {
                "location": location,
                "artifacts": artifacts,
                "dependencies": context["dependency_sources"],
                "actionability": {
                    **slots,
                    "unknowns": [
                        "Native source capture does not establish complete callers, authority or opaque object effects."
                    ],
                },
            },
        },
    }
    if not any(
        row["kind"] == "source_excerpt" and row["path"] == candidate["path"]
        for row in artifacts
    ):
        raise classification_error("SINK_LOCATION_UNRESOLVED")
    if (
        len(json.dumps(item, ensure_ascii=False).encode("utf-8")) > 64_000
        or len(artifacts) > 32
    ):
        raise classification_error("SINK_BUDGET_EXHAUSTED")
    return item


def build_informed_actionability_case(
    finding: Mapping[str, Any],
    source_index: Any,
    *,
    candidate_commit: str,
    requirement: str,
    retriever=None,
) -> dict[str, Any]:
    """Project captured evidence without granting authority or admission."""
    from .jev_classifier import JevClassificationError, _digest

    if (
        not isinstance(candidate_commit, str)
        or len(candidate_commit) != 40
        or any(c not in "0123456789abcdef" for c in candidate_commit)
        or not isinstance(requirement, str)
        or not requirement.strip()
        or len(requirement.encode("utf-8")) > 8192
    ):
        raise JevClassificationError("invalid informed review criterion or revision")
    context = build_retrieval_context(finding, source_index, requirement, retriever)
    candidate = {
        "commit": candidate_commit,
        "path": finding["path"],
        "sha256": source_index.inventory[source_index.root / finding["path"]],
    }
    return _informed_actionability_item(
        finding,
        requirement,
        candidate,
        context,
        candidate_commit,
        _digest,
        JevClassificationError,
    )


def _declaration_transport_budget(context, finding, index, requirement):
    """Use the existing final projector to fit combined optional source context."""
    from .jev_classifier import JevClassificationError, _digest

    # Real candidate revisions are fixed-width hex; only their value differs.
    revision = "0" * 40
    candidate = dict(
        commit=revision,
        path=finding["path"],
        sha256=index.inventory[index.root / finding["path"]],
    )
    while True:
        try:
            _informed_actionability_item(
                finding,
                requirement,
                candidate,
                context,
                revision,
                _digest,
                JevClassificationError,
            )
            return
        except JevClassificationError as error:
            if str(error) != "SINK_BUDGET_EXHAUSTED" or len(context["excerpts"]) <= 1:
                raise
        removed = context["excerpts"].pop()
        context["status"] = "INCOMPLETE"
        if "combined_context_transport_budget" not in context["truncation"]:
            context["truncation"].append("combined_context_transport_budget")
        record = context["retrieval"]
        record["hint_manifest"] = [
            hint
            for hint in record["hint_manifest"]
            if any(
                all(
                    hint[key] == row[key]
                    for key in ("path", "sha256", "start_line", "end_line")
                )
                for row in context["excerpts"]
                if row["kind"] == "retrieval_hint"
            )
        ]
        record["delivered_hints"] = len(record["hint_manifest"])
        if removed["kind"] == "structural_hint":
            context["structural_context"]["delivered_excerpts"] -= 1


def _declaration_scope(
    index, path, node, kinds=(ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
):
    """Locate lexical context without treating enclosure as an execution edge."""
    while node is not None:
        if isinstance(node, kinds):
            return node
        node = index.parents[path].get(id(node))
    return index.snapshots[path]


def _declaration_excerpt(context, index, path, node, capture):
    from .context_efficiency import _informed_admit, _informed_excerpt

    if not _informed_admit(index, path, capture):
        return
    if isinstance(node, tuple):
        start, end = node
        lines = index.source_bytes[path].decode("utf-8").splitlines(keepends=True)
        if (
            type(start) is not int
            or type(end) is not int
            or start < 1
            or end < start
            or end > len(lines)
        ):
            context["truncation"].append("declaration_neighborhood_budget")
            return
        row = dict(
            path=index.relative(path),
            sha256=index.inventory[path],
            start_line=start,
            end_line=end,
            content="".join(lines[start - 1 : end]),
            kind="structural_hint",
        )
    elif isinstance(node, ast.Module):
        content = index.source_bytes[path].decode("utf-8")
        row = dict(
            path=index.relative(path),
            sha256=index.inventory[path],
            start_line=1,
            end_line=len(content.splitlines()),
            content=content,
            kind="structural_hint",
        )
    else:
        row = _informed_excerpt(index, path, node, "structural_hint")
    if not row["content"]:
        return
    identity = row["path"], row["start_line"], row["end_line"]
    if identity in capture["seen"]:
        return
    size = len(row["content"].encode("utf-8"))
    if size > 8192 or capture["bytes"] + size > 16384 or len(capture["seen"]) >= 8:
        context["truncation"].append("declaration_neighborhood_budget")
        return
    capture["seen"].add(identity)
    capture["bytes"] += size
    context["excerpts"].append(row)


def _declaration_reference(index, current, expression, selected, declaration, capture):
    """Require an exact stable captured import, never a same-spelled global."""
    from .context_efficiency import (
        _informed_import,
        _informed_owner,
        _informed_unshadowed,
    )
    from .credential_role_constructor_provider import binding_occurrences
    from .import_context import captured_import_inventory

    root = expression.value if isinstance(expression, ast.Attribute) else expression
    if not isinstance(root, ast.Name) or not isinstance(root.ctx, ast.Load):
        return False
    tree = index.snapshots[current]
    owner = _informed_owner(index, current, expression)
    if not _informed_unshadowed(index, current, owner, tree, root.id):
        return False
    bindings = binding_occurrences(tree.body, root.id)
    if len(bindings) != 1 or not isinstance(bindings[0], (ast.Import, ast.ImportFrom)):
        return False
    target = _informed_import(
        index,
        current,
        bindings[0],
        root.id,
        expression,
        captured_import_inventory(index),
        capture,
    )
    return (
        target is not None
        and target[0] == selected
        and target[1] in ast.walk(declaration)
    )


def _declaration_seed(index, path, scope, aliases):
    """Retain selected base/decorator bindings and literal module context as hints."""
    from .credential_role_constructor_provider import binding_occurrences

    pending, seen = [scope], set()
    while pending and len(seen) < 8:
        selected = pending.pop()
        for expression in (
            *getattr(selected, "bases", ()),
            *getattr(selected, "decorator_list", ()),
        ):
            names = {
                node.id
                for node in ast.walk(expression)
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
            }
            for name in names:
                bindings = binding_occurrences(index.snapshots[path].body, name)
                if len(bindings) != 1 or bindings[0] in seen:
                    continue
                seen.add(bindings[0])
                if isinstance(bindings[0], (ast.ClassDef, ast.Import, ast.ImportFrom)):
                    yield path, bindings[0]
                    pending.append(bindings[0])
    for node in ast.walk(scope):
        target = (
            aliases.get(node.value)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            else None
        )
        if target is not None and target != path:
            yield target, index.snapshots[target]


def _declaration_module_aliases(index):
    """Normalize captured module spellings without choosing colliding packages."""
    choices = {}
    for name, target in (index.module_paths() or {}).items():
        module = name.removesuffix("/__init__.py").removesuffix(".py")
        if name.endswith(".py") and all(
            part.isidentifier() for part in module.split("/")
        ):
            choices.setdefault(module.replace("/", "."), set()).add(target)
    return {
        name: next(iter(paths)) if len(paths) == 1 else None
        for name, paths in choices.items()
    }


def _declaration_binding_statement(index, path, node):
    while node is not None and not isinstance(node, ast.stmt):
        node = index.parents[path].get(id(node))
    return node


def _declaration_function_bindings(function, name):
    from .credential_role_constructor_provider import (
        binding_occurrences,
        function_bindings,
    )

    pending = (
        list(function.body) if isinstance(function.body, list) else [function.body]
    )
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return None
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            continue
        pending.extend(ast.iter_child_nodes(node))
    if isinstance(function, ast.Lambda):
        args = [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
        args.extend(arg for arg in (function.args.vararg, function.args.kwarg) if arg)
        return (
            None
            if any(arg.arg == name for arg in args)
            else binding_occurrences([function.body], name)
        )
    return function_bindings(function, name, None)


def _declaration_binding_fact(capture, scope, name, kind, build):
    key = (id(scope), name, kind)
    if key not in capture["bindings"]:
        capture["bindings"][key] = build()
    return capture["bindings"][key]


def _declaration_name_owner(index, path, use, name, scope, declaration, capture):
    from .credential_role_constructor_provider import (
        binding_occurrences,
        binding_dominates,
    )

    tree, parents = index.snapshots[path], index.parents[path]
    functions, current, child = [], use, use
    while current is not tree:
        parent = parents.get(id(current))
        if parent is None:
            return None
        if isinstance(parent, ast.ClassDef) and not functions:
            return None
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            in_body = (
                child in parent.body
                if isinstance(parent.body, list)
                else child is parent.body
            )
            if in_body:
                if parent is scope:
                    functions.append(parent)
                    break
                local = _declaration_binding_fact(
                    capture,
                    parent,
                    name,
                    "lexical",
                    lambda: _declaration_function_bindings(parent, name),
                )
                if local is None or local:
                    return None
                functions.append(parent)
        child, current = parent, parent
    if scope is tree:
        selected = _declaration_binding_fact(
            capture, tree, name, "module", lambda: binding_occurrences(tree.body, name)
        )
        return (
            (functions[0] if functions else tree)
            if len(selected) == 1
            and _declaration_binding_statement(index, path, selected[0]) is declaration
            else None
        )
    if not functions or functions[0] is not scope:
        return None
    from .credential_role_constructor_provider import function_bindings

    selected = _declaration_binding_fact(
        capture, scope, name, "function", lambda: function_bindings(scope, name, None)
    )
    return (
        scope
        if selected == [declaration]
        and binding_dominates(declaration, use, parents, scope)
        else None
    )


def _declaration_use_span(index, path, use, owner, capture):
    current = use
    statement = control = None
    oversized = False
    controls = (
        ast.If,
        ast.While,
        ast.For,
        ast.AsyncFor,
        ast.With,
        ast.AsyncWith,
        ast.Try,
        getattr(ast, "TryStar", ast.Try),
        ast.Match,
    )
    lines = index.source_bytes[path].splitlines(keepends=True)
    while current is not owner:
        parent = index.parents[path].get(id(current))
        if parent is None or isinstance(
            parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            break
        if statement is None and isinstance(parent, ast.stmt):
            statement = parent
        if isinstance(parent, controls):
            size = len(b"".join(lines[parent.lineno - 1 : parent.end_lineno]))
            if size <= 8192:
                control = parent
            else:
                oversized = True
        current = parent
    if oversized and "declaration_neighborhood_budget" not in capture["truncation"]:
        capture["truncation"].append("declaration_neighborhood_budget")
    return control or statement


def _declaration_local_origins(index, path, declaration, scope, tree):
    from .context_efficiency import _informed_mutation
    from .credential_role_constructor_provider import binding_occurrences

    targets = (
        declaration.targets
        if isinstance(declaration, ast.Assign)
        else [declaration.target]
    )
    names = {
        node.id
        for target in targets
        for node in ast.walk(target)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }
    origins = []
    for name in names:
        if _informed_mutation(tree, name):
            continue
        if scope is tree:
            bindings = binding_occurrences(tree.body, name)
            unique = (
                len(bindings) == 1
                and _declaration_binding_statement(index, path, bindings[0])
                is declaration
            )
        else:
            unique = _declaration_function_bindings(scope, name) == [declaration]
        if unique:
            origins.append((name, scope, declaration))
    return origins


def _declaration_alias_state(index, path, statement, name, tree):
    from .context_efficiency import _informed_mutation
    from .credential_role_constructor_provider import binding_occurrences

    target = (
        statement.targets[0]
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1
        else statement.target
        if isinstance(statement, ast.AnnAssign)
        else None
    )
    value = (
        statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
    )
    if (
        not isinstance(target, ast.Name)
        or target.id == name
        or not isinstance(value, ast.Name)
        or value.id != name
    ):
        return None
    alias_scope = _declaration_scope(index, path, statement)
    if _informed_mutation(tree, target.id):
        return None
    if alias_scope is tree:
        bindings = binding_occurrences(tree.body, target.id)
        unique = (
            len(bindings) == 1
            and _declaration_binding_statement(index, path, bindings[0]) is statement
        )
    elif isinstance(alias_scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        unique = _declaration_function_bindings(alias_scope, target.id) == [statement]
    else:
        unique = False
    return (target.id, alias_scope, statement) if unique else None


def _declaration_expression_key(node):
    if isinstance(node, ast.Name):
        return "name", node.id
    if isinstance(node, ast.Attribute):
        parent = _declaration_expression_key(node.value)
        return ("attribute", parent, node.attr) if parent is not None else None
    return None


def _declaration_receiver_excerpt(context, index, path, use, statement, owner, capture):
    from .credential_role_constructor_provider import binding_dominates

    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return
    for call in ast.walk(statement):
        if not isinstance(call, ast.Call) or not any(
            node is use for node in ast.walk(call)
        ):
            continue
        receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
        if isinstance(receiver, ast.Name):
            initializers = _declaration_binding_fact(
                capture,
                owner,
                receiver.id,
                "lexical",
                lambda: _declaration_function_bindings(owner, receiver.id),
            )
            selected = (
                initializers[0]
                if initializers is not None
                and len(initializers) == 1
                and binding_dominates(initializers[0], call, index.parents[path], owner)
                else None
            )
        else:
            key = _declaration_expression_key(receiver)
            writes = [
                _declaration_binding_statement(index, path, node)
                for node in ast.walk(owner)
                if isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Store)
                and key is not None
                and _declaration_expression_key(node) == key
            ]
            writes = [node for node in writes if node is not None]
            selected = (
                writes[0]
                if len(writes) == 1
                and binding_dominates(writes[0], call, index.parents[path], owner)
                else None
            )
        if selected is not None:
            _declaration_excerpt(context, index, path, selected, capture)


def _declaration_class_context(context, index, path, owner, capture):
    current = owner
    while current is not None and not isinstance(current, ast.Module):
        parent = index.parents[path].get(id(current))
        if parent is None:
            return
        if isinstance(parent, ast.ClassDef):
            start = min(
                [parent.lineno, *(node.lineno for node in parent.decorator_list)]
            )
            end = parent.body[0].lineno - 1 if parent.body else parent.lineno
            _declaration_excerpt(
                context, index, path, (start, max(start, end)), capture
            )
            for selected, node in _declaration_seed(index, path, parent, {}):
                if selected == path:
                    _declaration_excerpt(context, index, selected, node, capture)
            return
        current = parent


def _declaration_local_context(context, index, path, use, owner, statement, capture):
    _declaration_excerpt(context, index, path, statement, capture)
    _declaration_receiver_excerpt(context, index, path, use, statement, owner, capture)
    if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        start = min([owner.lineno, *(node.lineno for node in owner.decorator_list)])
        end = owner.body[0].lineno - 1 if owner.body else owner.lineno
        _declaration_excerpt(context, index, path, (start, max(start, end)), capture)
        _declaration_class_context(context, index, path, owner, capture)
    current = use
    while current is not owner:
        parent = index.parents[path].get(id(current))
        if parent is None:
            break
        guard = None
        if isinstance(parent, (ast.If, ast.While)):
            guard = parent.test
        elif isinstance(parent, ast.ExceptHandler):
            guard = parent.type
        elif isinstance(parent, ast.match_case):
            guard = parent.guard
        elif isinstance(parent, ast.With):
            guard = next(
                (
                    item.context_expr
                    for item in parent.items
                    if current in ast.walk(item.context_expr)
                ),
                None,
            )
        if guard is not None:
            _declaration_excerpt(context, index, path, guard, capture)
        current = parent


def _declaration_scope_excerpted(index, path, scope, tree, capture):
    if scope is tree:
        lines = index.source_bytes[path].decode("utf-8").splitlines()
        span = index.relative(path), 1, len(lines)
    else:
        span = index.relative(path), scope.lineno, scope.end_lineno
    return span in capture["seen"]


def _declaration_local_site(context, index, path, name, origin, binding, use, capture):
    owner = _declaration_name_owner(index, path, use, name, origin, binding, capture)
    if owner is None or _declaration_binding_statement(index, path, use) is binding:
        return None
    statement = _declaration_use_span(index, path, use, owner, capture)
    if statement is None:
        return None
    _declaration_local_context(context, index, path, use, owner, statement, capture)
    return _declaration_alias_state(index, path, statement, name, index.snapshots[path])


def _declaration_class_member_path(index, path, declaration, scope):
    targets = (
        declaration.targets
        if isinstance(declaration, ast.Assign)
        else [declaration.target]
    )
    if declaration not in scope.body or len(targets) != 1:
        return None
    if not isinstance(targets[0], ast.Name):
        return None
    member = [targets[0].id]
    owner = scope
    while isinstance(parent := index.parents[path].get(id(owner)), ast.ClassDef):
        member.insert(0, owner.name)
        owner = parent
    return owner, tuple(member)


def _declaration_method_attribute(node, method, owner, member, allowed):
    if not isinstance(node, ast.Attribute) or not isinstance(node.ctx, ast.Load):
        return False
    attributes = []
    receiver = node
    while isinstance(receiver, ast.Attribute):
        attributes.append(receiver.attr)
        receiver = receiver.value
    if not isinstance(receiver, ast.Name):
        return False
    chain = tuple(reversed(attributes))
    args = method.args.posonlyargs + method.args.args
    if args and receiver.id == args[0].arg:
        return allowed[0] and chain in {member, ("__class__", *member)}
    return allowed[1] and receiver.id == owner.name and chain == member


def _declaration_class_method_hints(method, owner, member):
    from .credential_role_constructor_provider import binding_occurrences

    args = method.args.posonlyargs + method.args.args
    allowed = (
        bool(
            args
            and not method.decorator_list
            and not binding_occurrences(method.body, args[0].arg)
        ),
        _declaration_function_bindings(method, owner.name) == [],
    )
    pending = list(reversed(method.body))
    while pending:
        node = pending.pop()
        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Lambda,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
            ),
        ):
            continue
        if _declaration_method_attribute(node, method, owner, member, allowed):
            yield node
        pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _declaration_charge_search(nodes, context, capture):
    for _ in nodes:
        capture["class_member_states"] = capture.get("class_member_states", 0) + 1
        if capture["class_member_states"] > 512:
            context["truncation"].append("declaration_reference_search_budget")
            return False
    return True


def _declaration_class_member_frontier(
    context, index, path, declaration, scope, capture
):
    """Supply possible same-owner class member uses as context, never flow edges."""
    selected = _declaration_class_member_path(index, path, declaration, scope)
    if selected is None:
        return
    owner, member = selected
    for method in owner.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not _declaration_charge_search((method,), context, capture):
                return
            continue
        if not _declaration_charge_search(ast.walk(method), context, capture):
            return
        for node in _declaration_class_method_hints(method, owner, member):
            statement = _declaration_use_span(index, path, node, method, capture)
            if statement is not None:
                before = len(context["excerpts"])
                _declaration_excerpt(context, index, path, statement, capture)
                if len(context["excerpts"]) > before:
                    capture["class_member_receiver_identity"] = "UNVERIFIED"


def _declaration_local_frontier(context, index, path, declaration, scope, capture):
    tree = index.snapshots[path]
    if scope is not tree and not isinstance(
        scope, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        return
    if _declaration_scope_excerpted(index, path, scope, tree, capture):
        return
    loads = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loads.setdefault(node.id, []).append(node)
    pending = _declaration_local_origins(index, path, declaration, scope, tree)
    visited = set()
    while pending:
        name, origin, binding = pending.pop()
        state = name, id(origin), id(binding)
        if state in visited:
            continue
        visited.add(state)
        for use in loads.get(name, ()):
            capture["states"] += 1
            if capture["states"] > 512:
                context["truncation"].append("declaration_reference_search_budget")
                return
            alias = _declaration_local_site(
                context, index, path, name, origin, binding, use, capture
            )
            if alias is not None:
                pending.append(alias)


def _declaration_candidates(context, index, path, declaration, scope, capture):
    """One bounded source frontier: lexical bases, module literals and exact imports."""
    aliases = _declaration_module_aliases(index)
    names = {
        n.id
        for n in ast.walk(declaration)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    }
    yield from _declaration_seed(index, path, scope, aliases)
    for current in sorted(index.snapshots):
        if current == path:
            continue
        if capture["inspected"] >= 64:
            context["truncation"].append("declaration_source_search_budget")
            return
        capture["inspected"] += 1
        if not index.validate(current):
            capture["stale"] = True
            return
        imported_names = {
            alias.asname or alias.name.split(".")[0]
            for statement in ast.walk(index.snapshots[current])
            if isinstance(statement, (ast.Import, ast.ImportFrom))
            for alias in statement.names
        }
        checked = set()
        for node in ast.walk(index.snapshots[current]):
            literal = (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and aliases.get(node.value) == path
            )
            reference = (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and node.id in imported_names
                or isinstance(node, ast.Attribute)
                and node.attr in names
            )
            if not literal and not reference:
                continue
            selected_scope = _declaration_scope(index, current, node)
            root = node.value if isinstance(node, ast.Attribute) else node
            identity = (
                id(selected_scope),
                None
                if literal
                else (
                    id(
                        _declaration_scope(
                            index,
                            current,
                            node,
                            (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda),
                        )
                    ),
                    getattr(root, "id", None),
                    getattr(node, "attr", None),
                ),
            )
            if identity in checked:
                continue
            checked.add(identity)
            capture["states"] += 1
            if capture["states"] > 512:
                context["truncation"].append("declaration_reference_search_budget")
                return
            if literal or _declaration_reference(
                index, current, node, path, declaration, capture
            ):
                yield current, selected_scope


def _declaration_neighborhood(context, index, path, declaration):
    from .context_efficiency import _informed_sink_dependency_sources
    from .jev_classifier import JevClassificationError

    capture = dict(
        dependencies={path: index.inventory[path]},
        max_sources=64,
        truncation=context["truncation"],
        stale=False,
        seen=set(),
        bytes=0,
        inspected=0,
        states=0,
        bindings={},
    )
    scope = _declaration_scope(index, path, declaration)
    _declaration_excerpt(context, index, path, scope, capture)
    class_declaration = isinstance(scope, ast.ClassDef)
    if not class_declaration:
        _declaration_local_frontier(context, index, path, declaration, scope, capture)
    for selected, node in _declaration_candidates(
        context, index, path, declaration, scope, capture
    ):
        _declaration_excerpt(context, index, selected, node, capture)
    if class_declaration:
        # Supplement the established frontier with an independent traversal cap;
        # both frontiers still share the same excerpt and packet limits.
        _declaration_class_member_frontier(
            context, index, path, declaration, scope, capture
        )
    if _informed_sink_dependency_sources(context, index, capture):
        raise JevClassificationError("SINK_SOURCE_STALE")
    context["structural_context"] = dict(
        status="DELIVERED_UNVALIDATED",
        authority="none",
        validated_trace_edges=0,
        coverage="BOUNDED_DECLARATION_NEIGHBORHOOD_NOT_EXHAUSTIVE",
        delivered_excerpts=len(capture["seen"]),
        inspected_sources=capture["inspected"],
    )
    if "class_member_receiver_identity" in capture:
        context["structural_context"]["class_member_receiver_identity"] = capture[
            "class_member_receiver_identity"
        ]
    context["truncation"] = list(dict.fromkeys(context["truncation"]))


def _hybrid_vectors(rows, count, width=None):
    """Validate and normalize bounded embeddings without a mandatory ML runtime."""
    if len(rows) != count:
        raise ValueError("hybrid embedding count mismatch")
    result = []
    for row in rows:
        if not 1 <= len(row) <= 768 or (width is not None and len(row) != width):
            raise ValueError("hybrid embedding dimension mismatch")
        values = array("f", (float(value) for value in row))
        norm = math.sqrt(sum(value * value for value in values))
        if not math.isfinite(norm) or norm == 0:
            raise ValueError("hybrid embeddings must be finite and nonzero")
        width = len(values)
        result.append(array("f", (value / norm for value in values)))
    return result


class HybridSourceRetriever:
    """Explicit local evidence locator; similarity never establishes a flow edge.

    The caller owns a local encoder and its model identity. Construct once per
    immutable capture, reuse its compact vectors across findings, then discard.
    No model loading, downloads, target execution or persistent index occur here.
    Exact cosine is bounded to 1024 chunks; it does not claim ANN acceleration.
    """

    def __init__(self, source_index, encode, *, model_id):
        if (
            not callable(encode)
            or not isinstance(model_id, str)
            or not 1 <= len(model_id) <= 256
        ):
            raise ValueError(
                "hybrid retrieval requires a local encoder and model identity"
            )
        self.index, self.encode, self.model_id = source_index, encode, model_id
        self.sources = tuple(sorted(source_index.inventory.items()))
        if not source_index.bounded or len(self.sources) > 2000:
            raise ValueError("hybrid capture exceeds source budget")
        self.documents = self._documents()
        if not self.documents:
            raise ValueError("hybrid capture is empty")
        self.vectors = _hybrid_vectors(
            encode([row["content"] for row in self.documents]), len(self.documents)
        )
        self._validate()

    def _validate(self):
        if tuple(sorted(self.index.inventory.items())) != self.sources:
            raise ValueError("hybrid source inventory changed")
        for path, digest in self.sources:
            if (
                not self.index.validate(path)
                or sha256(self.index.source_bytes[path]).hexdigest() != digest
            ):
                raise ValueError("hybrid source snapshot is stale")

    def _documents(self):
        self._validate()
        result, total = [], 0
        for path, digest in self.sources:
            relative = self.index.relative(path)
            if not relative:
                raise ValueError("hybrid source escapes captured root")
            lines = (
                self.index.source_bytes[path].decode("utf-8").splitlines(keepends=True)
            )
            for start in range(0, len(lines), 16):
                text = "".join(lines[start : start + 16])
                total += len(text.encode("utf-8"))
                if (
                    len(text.encode("utf-8")) > 8192
                    or total > 2 * 1024 * 1024
                    or len(result) >= 1024
                ):
                    raise ValueError("hybrid chunk or corpus budget exceeded")
                result.append(
                    {
                        "ruleId": str(len(result)),
                        "description": text,
                        "path": relative,
                        "sha256": digest,
                        "content": text,
                        "start_line": start + 1,
                        "end_line": min(start + 16, len(lines)),
                        "kind": "retrieval_hint",
                    }
                )
        return result

    def search(self, query, *, limit=6):
        """Rank bounded captured-source hints without granting evidence authority."""
        if (
            not isinstance(query, str)
            or not query.strip()
            or len(query.encode("utf-8")) > 8192
        ):
            raise ValueError("hybrid query must be nonempty and bounded")
        if type(limit) is not int or not 1 <= limit <= 8:
            raise ValueError("hybrid result limit must be 1 through 8")
        self._validate()
        query_vector = _hybrid_vectors(self.encode([query]), 1, len(self.vectors[0]))[0]
        lexical = _bm25_scores(self.documents, query, fielded=False)
        dense = {
            str(i): sum(a * b for a, b in zip(vector, query_vector))
            for i, vector in enumerate(self.vectors)
        }
        ranks = [
            {
                key: rank
                for rank, key in enumerate(
                    sorted(
                        (key for key in scores if scores[key] > 0),
                        key=lambda key: (-scores[key], int(key)),
                    )[:32],
                    1,
                )
            }
            for scores in (lexical, dense)
        ]
        selected = sorted(
            set(ranks[0]) | set(ranks[1]),
            key=lambda key: (
                -sum(1 / (60 + lane[key]) for lane in ranks if key in lane),
                int(key),
            ),
        )[:limit]
        self._validate()
        return [
            {
                **{
                    key: value
                    for key, value in self.documents[int(identity)].items()
                    if key not in {"ruleId", "description"}
                },
                "bm25_rank": ranks[0].get(identity),
                "semantic_rank": ranks[1].get(identity),
                "semantics": "similarity_hint_only_not_a_verified_trace_or_authority",
            }
            for identity in selected
        ]

    def enrich(self, context, source_index, query):
        """Deliver source-bound hints to the existing secondary-review envelope."""
        if source_index is not self.index:
            raise ValueError("hybrid retriever belongs to a different capture")
        hits = self.search(query)
        dependencies = {row["path"]: row for row in context["dependency_sources"]}
        dependencies.update(
            {row["path"]: {key: row[key] for key in ("path", "sha256")} for row in hits}
        )
        if len(dependencies) > 64:
            raise ValueError("hybrid combined source budget exceeded")
        context["dependency_sources"] = list(dependencies.values())
        context["excerpts"].extend(hits)
        self._follow_captured_calls(context, hits)
        if context["truncation"]:
            context["status"] = "INCOMPLETE"
        context["retrieval"] = {
            "status": "DELIVERED_UNVALIDATED",
            "method": "bm25+exact-cosine+rrf60",
            "model_id": self.model_id,
            "corpus_chunks": len(self.documents),
            "hint_count": len(hits),
            "authority": "none",
            "trace_validation": "required",
        }

    def _follow_captured_calls(self, context, hits):
        """Reuse native source binding for retrieved calls; opaque effects stay unknown."""
        from .context_efficiency import (
            _informed_target,
            _informed_edges,
            _informed_excerpt,
        )
        from .import_context import CapturedImportInventory

        index = self.index
        inventory = getattr(self, "_callee_inventory", None) or CapturedImportInventory(
            index.root, tuple(index.snapshots)
        )
        self._callee_inventory = inventory
        capture = {
            "dependencies": {
                index.root / row["path"]: row["sha256"]
                for row in context["dependency_sources"]
            },
            "max_sources": 64,
            "truncation": context["truncation"],
            "stale": False,
        }
        visited, remaining = set(), 512
        for hit in hits:
            path = index.root / hit["path"]
            calls = (
                node
                for node in ast.walk(index.snapshots[path])
                if isinstance(node, ast.Call)
                and hit["start_line"] <= node.lineno <= hit["end_line"]
            )
            for call in calls:
                remaining -= 1
                if remaining < 0 or len(visited) >= 8:
                    context["truncation"].append("retrieved_callee_expansion_budget")
                    remaining = -1
                    break
                target = _informed_target(index, path, call, inventory, capture)
                if target is None:
                    context["unknowns"].append(
                        {
                            "path": hit["path"],
                            "line": call.lineno,
                            "status": "UNKNOWN",
                            "reason": "retrieved_callee_binding_unresolved",
                        }
                    )
                    continue
                try:
                    edges = _informed_edges(index, path, call, target)
                except ValueError:
                    context["unknowns"].append(
                        {
                            "path": hit["path"],
                            "line": call.lineno,
                            "status": "UNKNOWN",
                            "reason": "retrieved_argument_binding_unresolved",
                        }
                    )
                    continue
                context["edges"].extend(edges)
                identity = target[0], id(target[1])
                if identity not in visited:
                    visited.add(identity)
                    context["excerpts"].append(
                        _informed_excerpt(
                            index, target[0], target[1], "retrieved_helper"
                        )
                    )
            if remaining < 0:
                break
        self._validate()
        if capture["stale"]:
            raise ValueError("retrieved callee source is stale")
        context["dependency_sources"] = [
            {"path": index.relative(path), "sha256": digest}
            for path, digest in capture["dependencies"].items()
        ]


class AuditRuleSearchError(ValueError):
    """Stable validation error for the read-only rule search surface."""

    def __init__(self, message: str, marker: str = "MCP_AUDIT_RULE_SEARCH_INVALID"):
        super().__init__(message)
        self.marker = marker


_MAX_JEV_QUERY = 200
_MAX_JEV_CANDIDATES = 20
_NO_RELEASE_DECISION = {"authority": "none", "releaseDecision": False}


def _candidate_ids(search_payload: Mapping[str, Any]) -> list[str]:
    from .jev_classifier import JevClassificationError

    rules = search_payload.get("rules")
    if not isinstance(rules, list) or len(rules) > _MAX_JEV_CANDIDATES:
        raise JevClassificationError("search payload must contain at most 20 rules")
    ids = []
    for rule in rules:
        if not isinstance(rule, Mapping) or not isinstance(rule.get("ruleId"), str):
            raise JevClassificationError("search payload contains an invalid rule")
        ids.append(rule["ruleId"])
    return ids


def build_jev_input(search_payload: Mapping[str, Any]) -> dict[str, Any]:
    """Build the secret-free advisory request for ranked audit retrieval."""
    from .jev_classifier import JevClassificationError, JEV_LABELS, _digest

    query = search_payload.get("query")
    ranking = search_payload.get("ranking")
    if not isinstance(query, str) or not query or len(query) > _MAX_JEV_QUERY:
        raise JevClassificationError("search query is missing or too long")
    if ranking not in {"bm25", "bm25f"}:
        raise JevClassificationError("Jev handoff requires BM25 or BM25F retrieval")
    candidate_ids = _candidate_ids(search_payload)
    context = {
        "query": query,
        "ranking": ranking,
        "ruleIndexSha256": search_payload.get("ruleIndexSha256"),
        "candidateRuleIds": candidate_ids,
    }
    return {
        "schema": "factory.jev-classification-input.v1",
        "query": query,
        "ranking": ranking,
        "candidateRuleIds": candidate_ids,
        "contextSha256": _digest(context),
        "allowedLabels": sorted(JEV_LABELS),
        "authority": "none",
        "claimBoundary": "Advisory routing only; deterministic CF gates remain authoritative.",
    }


def _probability(value: object, label: str) -> float:
    from .jev_classifier import JevClassificationError

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise JevClassificationError(f"{label} must be numeric")
    if not 0.0 <= float(value) <= 1.0:
        raise JevClassificationError(f"{label} must be between 0 and 1")
    return round(float(value), 6)


def _rule_scores(raw: object, allowed: set[str]) -> dict[str, float]:
    from .jev_classifier import JevClassificationError

    if not isinstance(raw, Mapping):
        raise JevClassificationError("ruleScores must be an object")
    normalized = {}
    for rule_id, score in raw.items():
        if rule_id not in allowed:
            raise JevClassificationError(
                "Jev scored a rule outside the retrieved candidates"
            )
        normalized[rule_id] = _probability(score, "Jev rule score")
    return normalized


def normalize_jev_result(
    raw: Mapping[str, Any],
    *,
    request: Mapping[str, Any],
    model_id: str = "jev",
    model_version: str = "unspecified",
) -> dict[str, Any]:
    """Validate a typed Jev response and bind it to the exact request context."""
    from .jev_classifier import JevClassificationError, JEV_LABELS

    if not isinstance(raw, Mapping):
        raise JevClassificationError("Jev response must be an object")
    label = raw.get("label")
    probability = raw.get("probability")
    context_sha = raw.get("contextSha256")
    selected = raw.get("selectedRuleIds", [])
    rule_scores = raw.get("ruleScores", {})
    if label not in JEV_LABELS:
        raise JevClassificationError("Jev returned an unsupported label")
    probability = _probability(probability, "Jev probability")
    if context_sha != request.get("contextSha256"):
        raise JevClassificationError("Jev context hash does not match retrieval")
    if not isinstance(selected, list) or not all(
        isinstance(item, str) for item in selected
    ):
        raise JevClassificationError("selectedRuleIds must be a list of strings")
    allowed = set(request.get("candidateRuleIds", []))
    if not set(selected) <= allowed:
        raise JevClassificationError(
            "Jev selected a rule outside the retrieved candidates"
        )
    return {
        "schema": "factory.jev-classification-result.v1",
        "label": label,
        "probability": probability,
        "selectedRuleIds": selected,
        "ruleScores": _rule_scores(rule_scores, allowed),
        "modelId": model_id,
        "modelVersion": model_version,
        "requestId": str(raw.get("requestId", "unassigned")),
        "contextSha256": request["contextSha256"],
        "status": "ADVISORY",
        **_NO_RELEASE_DECISION,
        "claimBoundary": "Typed classification is advisory and does not prove semantics or authorize execution.",
    }


def _retrieval_fallback(request, model_id, model_version, request_id, reason, boundary):
    return {
        "schema": "factory.jev-classification-result.v1",
        "label": "HUMAN_REVIEW",
        "probability": 0.0,
        "selectedRuleIds": request["candidateRuleIds"],
        "ruleScores": {},
        "modelId": model_id,
        "modelVersion": model_version,
        "requestId": request_id,
        "contextSha256": request["contextSha256"],
        "status": "FALLBACK",
        "fallbackReason": reason,
        **_NO_RELEASE_DECISION,
        "claimBoundary": boundary,
    }


def classify_retrieval(
    search_payload: Mapping[str, Any],
    *,
    transport: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    model_id: str = "jev",
    model_version: str = "unspecified",
) -> dict[str, Any]:
    """Classify BM25/BM25F candidates, failing closed when Jev is unavailable."""
    from .jev_classifier import (
        _TRANSPORT_ERRORS,
        build_jev_input,
        normalize_jev_result,
    )

    request = build_jev_input(search_payload)
    if transport is None:
        return _retrieval_fallback(
            request,
            model_id,
            model_version,
            "unavailable",
            "JEV_UNAVAILABLE",
            "Jev is optional; human review is required when the classifier is unavailable.",
        )
    try:
        raw = transport(request)
        return normalize_jev_result(
            raw,
            request=request,
            model_id=model_id,
            model_version=model_version,
        )
    except _TRANSPORT_ERRORS as exc:
        return _retrieval_fallback(
            request,
            model_id,
            model_version,
            "fallback",
            type(exc).__name__,
            "Invalid or unavailable Jev output fails closed to human review.",
        )


_LANE_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "stateful_workflows",
        "Stateful workflows and business invariants",
        "Do workflow sequences preserve business invariants after retries and reversals?",
    ),
    (
        "authorization_tenant_isolation",
        "Authorization and tenant isolation",
        "Can one tenant reach another tenant's data through every request and background surface?",
    ),
    (
        "failure_recovery",
        "Failure, concurrency, retries and recovery",
        "Do timeouts, duplicate events, concurrent writes, and worker crashes recover safely?",
    ),
    (
        "api_consumer_compatibility",
        "API and consumer compatibility",
        "Will existing consumers continue to work with this contract and deployment?",
    ),
    (
        "migration_data_integrity",
        "Database migration and data integrity",
        "Can old and new versions migrate and recover without loss or constraint drift?",
    ),
    (
        "performance_resources",
        "Performance, memory and resource regression",
        "Does the candidate stay within approved latency, resource, and leak budgets?",
    ),
)
_LANE_MODULES = {
    "stateful_workflows": "runtime_audit_stateful.py",
    "authorization_tenant_isolation": "runtime_audit_tenant.py",
    "failure_recovery": "runtime_audit_recovery.py",
    "api_consumer_compatibility": "runtime_audit_compatibility.py",
    "migration_data_integrity": "runtime_audit_migration.py",
    "performance_resources": "runtime_audit_performance.py",
}
_CROSSCUTTING_MODULES = (
    "runtime_audit_contract.py",
    "runtime_audit_common.py",
    "runtime_audit_policy.py",
    "runtime_audit_runner.py",
    "runtime_audit_integrity.py",
    "import_context.py",
    "runtime_audit.py",
    "runtime_audit_process.py",
)
_REJECTION_PREFIXES = ("E_", "RUNTIME_", "CROSS_", "HOLLOW_", "INCOMPLETE_")
_NON_REJECTION_MARKERS = {
    "BEGIN",  # SQLite transaction boundaries.
    "COMMIT",
    "ROLLBACK",
    "E_SCAN_DRAIN",  # Worker teardown, not a stateful contract rejection.
    "FACTORY_SCAN_WORKERS",  # Cold-scan configuration, never a rejection code.
    "FACTORY_SCAN_CACHE_DIR",  # Cache location or cold-run switch.
    "O_BINARY",  # Optional platform file flag.
    "CLEAN",  # Static scan summary state.
    "NO_SOURCES",  # Static scan summary state.
    "QUALITY_PRODUCTION_MOCK",  # Advisory finding for human review.
    "MEDIUM",  # Finding severity.
    "HIGH",
    "COMPLETE",  # Semantic coverage states.
    "NOT_APPLICABLE",
    "CONSTANT",  # Value-flow origin.
    "SECURITY_SQL_INJECTION",  # Static SQL findings outside the tenant matrix.
    "SQLI_SQLALCHEMY_TEXT",
    "SQLI_DYNAMIC_EXECUTE",
    "UNKNOWN_REVIEW_REQUIRED",  # Finding intent.
    "ABSTAIN",
    "BOUND_LOCAL_EVIDENCE",
    "REGRESSION_GATES",
    "PASS",
    "FAIL",
    "INCOMPLETE",
    "STATEFUL_INVARIANTS_HELD",
    "TENANT_MATRIX_HELD",
    "RECOVERY_INVARIANTS_HELD",
    "CONSUMER_CONTRACTS_HELD",
    "MIGRATION_REHEARSAL_HELD",
    "PERFORMANCE_AND_RESOURCES_HELD",
    "BLOCKED",
    "NOT_RUN",
    "READY_FOR_HUMAN_REVIEW",
    "SUPERVISED_ONLY",
}
_EVIDENCE_TYPES = {
    "stateful_workflows": [
        "state-machine traces",
        "property examples",
        "known-bad invariant result",
    ],
    "authorization_tenant_isolation": [
        "runtime request matrix",
        "tenant/resource identities",
        "denial evidence",
    ],
    "failure_recovery": [
        "fault schedule",
        "concurrency trace",
        "recovery postconditions",
    ],
    "api_consumer_compatibility": [
        "consumer contract",
        "schema digest",
        "deployment matrix",
    ],
    "migration_data_integrity": [
        "before/after schema digests",
        "sanitized fixture counts",
        "rollback or forward-fix evidence",
    ],
    "performance_resources": [
        "approved workload baseline",
        "latency/resource samples",
        "leak or retention evidence",
    ],
    "cross_cutting": [
        "signed plan",
        "candidate digest",
        "source and evidence hashes",
        "human release decision",
    ],
}
_ROOT = Path(__file__).resolve().parent
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SEARCH_FIELDS = (
    "name",
    "description",
    "practicalQuestion",
    "rejectionCondition",
    "lane",
    "laneLabel",
    "requiredEvidenceTypes",
    "sourceModule",
)
_BM25F_FIELDS = {
    # Higher weights keep rule identifiers and the human-facing name precise.
    "name": (2.8, 0.55),
    "rejectionCondition": (3.2, 0.45),
    "practicalQuestion": (2.0, 0.70),
    "laneLabel": (1.5, 0.70),
    "description": (1.0, 0.80),
    "requiredEvidenceTypes": (0.9, 0.75),
    "lane": (0.8, 0.60),
    "sourceModule": (0.6, 0.65),
}


def _markers(module: str, *, lane_specific: bool = False) -> list[str]:
    try:
        tree = ast.parse((_ROOT / module).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError):
        return []
    values = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and len(node.value) >= 4
        and node.value.replace("_", "").isalnum()
        and node.value.upper() == node.value
    }
    return sorted(
        value
        for value in values
        if value not in _NON_REJECTION_MARKERS
        and (lane_specific or value.startswith(_REJECTION_PREFIXES))
    )


def _rule(
    rule_id: str, code: str, lane: str, label: str, module: str
) -> dict[str, Any]:
    name = code.replace("_", " ").title()
    return {
        "ruleId": rule_id,
        "name": name,
        "lane": lane,
        "laneLabel": label,
        "description": f"Deterministic Code Factory rejection condition {code} in the {label} lane.",
        "practicalQuestion": next(
            question for key, _, question in _LANE_SPECS if key == lane
        )
        if lane != "cross_cutting"
        else "Is the signed contract, evidence, and execution boundary still intact?",
        "rejectionCondition": code,
        "requiredEvidenceTypes": list(_EVIDENCE_TYPES[lane]),
        "sourceModule": module,
    }


def _inventory() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for lane, label, _ in _LANE_SPECS:
        for code in _markers(_LANE_MODULES[lane], lane_specific=True):
            rules.append(
                _rule(f"CF-RULE-{code}", code, lane, label, _LANE_MODULES[lane])
            )
    seen_cross_cutting: set[str] = set()
    for module in _CROSSCUTTING_MODULES:
        for code in _markers(module):
            if code in seen_cross_cutting:
                continue
            seen_cross_cutting.add(code)
            rules.append(
                _rule(
                    f"CF-RULE-{code}",
                    code,
                    "cross_cutting",
                    "Cross-cutting contract, policy, provenance, evidence and execution integrity",
                    module,
                )
            )
    return sorted(
        rules,
        key=lambda item: (
            item["lane"],
            item["rejectionCondition"],
            item["sourceModule"],
        ),
    )


def _search_arguments(arguments: object) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise AuditRuleSearchError("factory.search_audit_rules requires an object")
    allowed = {"query", "lane", "includeCrossCutting", "limit", "ranking"}
    unknown = sorted(set(arguments) - allowed)
    if unknown:
        raise AuditRuleSearchError("unsupported search fields: " + ", ".join(unknown))
    return arguments


def _validate_query(arguments: dict[str, Any]) -> str:
    query = arguments.get("query")
    if not isinstance(query, str) or not query.strip() or len(query) > 200:
        raise AuditRuleSearchError(
            "query must be a non-empty string of at most 200 characters"
        )
    return query


def _validate_lane(arguments: dict[str, Any]) -> str | None:
    lane = arguments.get("lane")
    if lane is not None and (
        not isinstance(lane, str) or lane not in {key for key, _, _ in _LANE_SPECS}
    ):
        raise AuditRuleSearchError(
            "lane must name one of the six mandatory audit lanes"
        )
    return lane


def _validate_cross_cutting(arguments: dict[str, Any]) -> bool:
    include_cross_cutting = arguments.get("includeCrossCutting", True)
    if type(include_cross_cutting) is not bool:
        raise AuditRuleSearchError("includeCrossCutting must be boolean")
    return include_cross_cutting


def _validate_limit(arguments: dict[str, Any]) -> int:
    limit = arguments.get("limit", 5)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
        raise AuditRuleSearchError("limit must be an integer from 1 to 20")
    return limit


def _validate_ranking(arguments: dict[str, Any]) -> str:
    ranking = arguments.get("ranking", "bm25f")
    if ranking not in {"lexical", "bm25", "bm25f"}:
        raise AuditRuleSearchError("ranking must be lexical, bm25, or bm25f")
    return ranking


def _validate(arguments: object) -> tuple[str, str | None, bool, int, str]:
    values = _search_arguments(arguments)
    query = _validate_query(values)
    lane = _validate_lane(values)
    include_cross_cutting = _validate_cross_cutting(values)
    limit = _validate_limit(values)
    ranking = _validate_ranking(values)
    return query.strip().lower(), lane, include_cross_cutting, limit, ranking


def _tokens(value: object) -> list[str]:
    """Tokenize search text without locale, stemming, or model dependencies."""
    if isinstance(value, list):
        value = " ".join(str(item) for item in value)
    return _TOKEN_RE.findall(str(value).lower())


def _field_values(rule: dict[str, Any]) -> dict[str, str]:
    return {field: str(rule.get(field, "")) for field in _SEARCH_FIELDS}


def _bm25_scores(
    rules: list[dict[str, Any]], query: str, *, fielded: bool
) -> dict[str, float]:
    """Return explainable BM25/BM25F scores for the bounded in-memory index.

    This intentionally stays local and deterministic.  It is a retrieval aid,
    not a semantic verifier and never changes the rule inventory or authority.
    """
    return _bm25_scores_batch(rules, [query], fielded=fielded)[0]


def _bm25_scores_batch(
    rules: list[dict[str, Any]], queries: list[str], *, fielded: bool
) -> list[dict[str, float]]:
    """Prepare only this request's corpus; never cache evidence admission."""
    terms = [sorted(set(_tokens(query))) for query in queries]
    if not any(terms):
        return [{str(rule["ruleId"]): 0.0 for rule in rules} for _ in queries]
    field_tokens = [
        {field: _tokens(value) for field, value in _field_values(rule).items()}
        for rule in rules
    ]
    doc_frequency = {
        term: sum(
            any(term in tokens for tokens in fields.values()) for fields in field_tokens
        )
        for term in set().union(*terms)
    }
    if not fielded:
        flattened = [
            [token for tokens in fields.values() for token in tokens]
            for fields in field_tokens
        ]
        average = sum(map(len, flattened)) / len(rules) if rules else 0.0
        return [
            _bm25_scores_flat(rules, query, flattened, doc_frequency, average)
            for query in terms
        ]
    n_docs = len(rules)
    avg_len = {
        field: (sum(len(item[field]) for item in field_tokens) / n_docs)
        if n_docs
        else 0.0
        for field in _SEARCH_FIELDS
    }
    return [
        _bm25f_scores(rules, query, field_tokens, avg_len, doc_frequency)
        for query in terms
    ]


def _bm25_scores_flat(
    rules: list[dict[str, Any]],
    query_terms: list[str],
    flattened: list[list[str]],
    doc_frequency: dict[str, int],
    avg: float,
) -> dict[str, float]:
    n_docs = len(flattened)
    scores: dict[str, float] = {}
    for rule, tokens in zip(rules, flattened):
        length = len(tokens)
        score = 0.0
        for term in query_terms:
            df = doc_frequency[term]
            count = tokens.count(term)
            if not count or not df:
                continue
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            norm = 1.2 * (1.0 - 0.75 + 0.75 * length / avg) if avg else 1.2
            score += idf * (count * 2.2) / (count + norm)
        scores[str(rule["ruleId"])] = round(score, 8)
    return scores


def _bm25f_scores(
    rules: list[dict[str, Any]],
    query_terms: list[str],
    field_tokens: list[dict[str, list[str]]],
    avg_len: dict[str, float],
    doc_frequency: dict[str, int],
) -> dict[str, float]:
    n_docs = len(field_tokens)
    scores = {}
    for rule, fields in zip(rules, field_tokens):
        score = 0.0
        for term in query_terms:
            df = doc_frequency[term]
            if not df:
                continue
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            weighted_tf = 0.0
            for field, (boost, b_value) in _BM25F_FIELDS.items():
                tokens = fields[field]
                count = tokens.count(term)
                if not count:
                    continue
                average = avg_len[field]
                normalization = (
                    1.0 - b_value + b_value * len(tokens) / average if average else 1.0
                )
                weighted_tf += boost * count / normalization
            if weighted_tf:
                score += idf * (2.2 * weighted_tf) / (2.2 + weighted_tf)
        scores[str(rule["ruleId"])] = round(score, 8)
    return scores


def _filter_rules(
    inventory: list[dict[str, Any]],
    query: str,
    lane: str | None,
    include_cross_cutting: bool,
    ranking: str,
) -> list[dict[str, Any]]:
    candidates = []
    for rule in inventory:
        if lane is not None and rule["lane"] not in {lane, "cross_cutting"}:
            continue
        if not include_cross_cutting and rule["lane"] == "cross_cutting":
            continue
        if ranking != "lexical":
            candidates.append(rule)
            continue
        haystack = " ".join(
            str(rule[field]).lower()
            for field in (
                "name",
                "description",
                "practicalQuestion",
                "rejectionCondition",
                "lane",
                "laneLabel",
            )
        )
        if query in haystack:
            candidates.append(rule)
    return candidates


def _rank_rules(
    candidates: list[dict[str, Any]], query: str, ranking: str
) -> tuple[list[dict[str, Any]], dict[str, float]]:
    scores = _bm25_scores(candidates, query, fielded=ranking == "bm25f")
    if ranking == "lexical":
        return candidates, scores
    ranked = [rule for rule in candidates if scores.get(str(rule["ruleId"]), 0.0) > 0.0]
    ranked.sort(key=lambda rule: (-scores[str(rule["ruleId"])], str(rule["ruleId"])))
    return ranked, scores


def _render_rules(
    rules: list[dict[str, Any]], scores: dict[str, float], ranking: str, limit: int
) -> list[dict[str, Any]]:
    rendered = []
    for rule in rules[:limit]:
        item = dict(rule)
        if ranking != "lexical":
            item["retrievalScore"] = scores[str(rule["ruleId"])]
        rendered.append(item)
    return rendered


def search_audit_rules(arguments: object) -> dict[str, object]:
    """Return bounded deterministic lexical/BM25/BM25F results over the index."""
    query, lane, include_cross_cutting, limit, ranking = _validate(arguments)
    inventory = _inventory()
    searchable = _filter_rules(inventory, query, lane, include_cross_cutting, ranking)
    searchable, scores = _rank_rules(searchable, query, ranking)
    result_rules = _render_rules(searchable, scores, ranking, limit)
    index_sha256 = sha256(
        json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    payload: dict[str, object] = {
        "marker": "MCP_AUDIT_RULE_SEARCH_READ_ONLY",
        "schema": "factory.audit-rule-search.v1",
        "query": query,
        "lane": lane,
        "includeCrossCutting": include_cross_cutting,
        "ranking": ranking,
        "totalMatched": len(searchable),
        "returned": len(result_rules),
        "ruleIndexSha256": index_sha256,
        "rules": result_rules,
        "nextRecommendedStep": (
            "Use the matching rule IDs to select a signed runtime-audit lane plan; execution remains human-controlled through the CLI."
            if result_rules
            else "No matching rules found. Try broader terms or include cross-cutting rules."
        ),
        "action_summary": "Search the bounded six-lane rejection inventory with deterministic lexical or BM25 retrieval without executing an audit or changing a gate.",
        "authority": "none",
        "claim_boundary": "Rule discovery is advisory context only; BM25/BM25F ranks text matches but does not prove semantics, execute, approve, weaken, or release an audit lane.",
    }
    if ranking in {"bm25", "bm25f"}:
        # The handoff is a hash-bound, secret-free request.  It does not call
        # a provider; callers explicitly inject an optional Jev transport.
        from .jev_classifier import build_jev_input

        payload["jevHandoff"] = build_jev_input(payload)
    return payload
