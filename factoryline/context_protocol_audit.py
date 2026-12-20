"""Source-bound protocol dispatch and its deterministic helper inventory."""

from __future__ import annotations

from .runtime_integrity_audit_base import _late_module
import ast
import hashlib as hashlib
from copy import deepcopy
from .context_efficiency_audit_base import (
    _PROTOCOL_EXTERNAL_BINDINGS as _PROTOCOL_EXTERNAL_BINDINGS,
    _protocol_source_record as _protocol_source_record,
    _protocol_dependency as _protocol_dependency,
    _protocol_preceding_statement as _protocol_preceding_statement,
    _protocol_class_reference as _protocol_class_reference,
    _protocol_class_name as _protocol_class_name,
    _protocol_class_chain as _protocol_class_chain,
    _protocol_class_shape as _protocol_class_shape,
    _protocol_repr_method as _protocol_repr_method,
    _protocol_class_bound_names as _protocol_class_bound_names,
    _protocol_executed_nodes as _protocol_executed_nodes,
    _protocol_dependencies_closed as _protocol_dependencies_closed,
    _protocol_closed_nodes as _protocol_closed_nodes,
    _protocol_target_relevant as _protocol_target_relevant,
    _protocol_reference_use_closed as _protocol_reference_use_closed,
    _protocol_constructor_receiver_safe as _protocol_constructor_receiver_safe,
    _protocol_builtin_repr_closed as _protocol_builtin_repr_closed,
    _protocol_builtin_unshadowed as _protocol_builtin_unshadowed,
    _protocol_local_class as _protocol_local_class,
    _protocol_constructor_bindings_closed as _protocol_constructor_bindings_closed,
    _protocol_constructor_callee as _protocol_constructor_callee,
    _protocol_active_binding as _protocol_active_binding,
    _protocol_profile_truth as _protocol_profile_truth,
    _protocol_identity_decorator as _protocol_identity_decorator,
    _protocol_metadata_statement as _protocol_metadata_statement,
    _protocol_demand_visit as _protocol_demand_visit,
    _protocol_demand_target as _protocol_demand_target,
    _protocol_reachable_call as _protocol_reachable_call,
    _protocol_parameter_decorator as _protocol_parameter_decorator,
    _protocol_pytest_closed as _protocol_pytest_closed,
    _protocol_fresh_list_append as _protocol_fresh_list_append,
    _protocol_receiver_transfer as _protocol_receiver_transfer,
    _protocol_chain_bindings as _protocol_chain_bindings,
)


def protocol_call_context(
    root,
    files,
    snapshots,
    *,
    source_hashes=None,
    max_nodes=None,
    python_profile=None,
    import_resolver=None,
    eligible=None,
):
    """Describe captured repr dispatch; never grant an assertion or suppress a finding."""
    from .context_efficiency_audit_base import MAX_AST_NODES

    audit = _late_module("review_audits")
    import sys

    limit = MAX_AST_NODES if max_nodes is None else max_nodes
    if (
        not isinstance(limit, int)
        or not 1 <= limit <= MAX_AST_NODES
        or len(snapshots) > 460
    ):
        return {}
    profile = (
        python_profile
        if python_profile is not None
        else {
            "implementation": sys.implementation.name,
            "version": ".".join(map(str, sys.version_info[:3])),
        }
    )
    state = {
        "root": root,
        "snapshots": snapshots,
        "eligible": {p.resolve(): p for p in files} if eligible is None else eligible,
        "import_resolver": audit._oracle_imports
        if import_resolver is None
        else import_resolver,
        "records": {},
        "limit": limit,
        "hashes": source_hashes,
        "profile": profile,
        "audit": audit,
    }
    result = {}
    for path in snapshots:
        relative = path.relative_to(root).as_posix()
        summary = _protocol_context_for_snapshot(path, state)
        if summary is not None:
            result[relative] = summary
    return result


def _protocol_context_for_snapshot(path, state):
    try:
        record = _protocol_source_record(path, state)
    except ValueError as exc:
        return dict(schema="factory.protocol-context.v1", summaries=[], gaps=[str(exc)])
    summaries = []
    for test in record["nodes"]:
        is_function = isinstance(test, (ast.FunctionDef, ast.AsyncFunctionDef))
        if not is_function or not test.name.startswith("test_"):
            continue
        test_nodes = list(ast.walk(test))
        state["active_test_nodes"] = (
            test,
            test_nodes,
            any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in test_nodes),
        )
        summaries.extend(
            summary
            for call in test_nodes
            if isinstance(call, ast.Call)
            if (
                summary := (
                    _protocol_call_summary
                    if isinstance(call.func, ast.Name) and call.func.id == "repr"
                    else _protocol_demand_summary
                )(path, test, call, state)
            )
            is not None
        )
    if not summaries:
        return None
    return dict(schema="factory.protocol-context.v1", summaries=summaries, gaps=[])


def _protocol_call_summary(path, test, call, state):
    summary = {
        "status": "UNKNOWN",
        "python_profile": deepcopy(state["profile"]),
        "protocol": "builtins.repr",
        "test": test.name,
        "line": call.lineno,
        "column": call.col_offset,
        "output_checked": False,
        "runtime_observed": False,
        "conditional_on_successful_construction": True,
        "conditional_on_unchanged_dispatch": True,
        "dependencies": [],
        "assumptions": [],
        "unresolved_effects": [
            "CONSTRUCTOR_SUCCESS_AND_EFFECTS_NOT_VERIFIED",
            "CLASS_BODY_EFFECTS_NOT_VERIFIED",
            "NESTED_FORMAT_PROTOCOLS_NOT_VERIFIED",
        ],
        "unknown_reasons": [],
    }
    state["constructor_effect_dependencies"] = []
    state["receiver_safe_calls"] = set()
    try:
        summary["dependencies"].append(_protocol_dependency(path, test, "test", state))
        _protocol_reachable_repr(path, test, call, state)
        receiver = call.args[0]
        target = _protocol_class_reference(receiver.func, path, test, state)
        if (
            not isinstance(target, tuple)
            or len(target) != 2
            or not isinstance(target[1], ast.ClassDef)
        ):
            raise ValueError("RECEIVER_CLASS_UNRESOLVED")
        declaration_parent = _protocol_source_record(target[0], state)["parents"].get(
            id(target[1])
        )
        if declaration_parent is test and target[1].lineno >= call.lineno:
            raise ValueError("LOCAL_CLASS_NOT_YET_DECLARED")
        chain, assumptions = _protocol_class_chain(target, state)
        summary["assumptions"].extend(assumptions)
        summary["dependencies"].extend(
            _protocol_dependency(p, cls, "receiver_class", state) for p, cls in chain
        )
        method_path, method = _protocol_repr_method(chain)
        summary["dependencies"].append(
            _protocol_dependency(method_path, method, "protocol_method", state)
        )
        summary["receiver"] = {
            "source": target[0].relative_to(state["root"]).as_posix(),
            "class": target[1].name,
            "allocation_line": receiver.lineno,
        }
        summary["method_decorators"] = [
            ast.unparse(item) for item in method.decorator_list
        ]
        decorators = _protocol_validate_repr_method(method_path, method, state)
        summary["dependencies"].extend(
            _protocol_dependency(p, fn, "identity_decorator", state)
            for p, fn in decorators
        )
        if decorators:
            summary["assumptions"].append(
                {
                    "contract": "source.metadata-identity-transfer.v1",
                    "profile": deepcopy(state["profile"]),
                    "boundary": "Supported source shape returns the exact input with only boolean __override__/__final__ writes; typing.TYPE_CHECKING is false at runtime; standard contextlib.suppress handles only AttributeError/TypeError. No runtime purity is proved.",
                }
            )
        _protocol_dependencies_closed(path, test, [*chain, *decorators], state)
        summary.update(
            status="WEAK_PROTOCOL",
            builtin_identity="unshadowed builtins.repr",
            dispatch="source lookup conditional on unchanged bindings across construction",
            exception_edge="propagates from direct statement if construction and dispatch execute",
        )
    except ValueError as exc:
        summary["unknown_reasons"].append(str(exc.args[0]))
        if len(exc.args) > 1:
            summary["blocking_evidence"] = exc.args[1]
    summary["dependencies"].extend(state["constructor_effect_dependencies"])
    return summary


def _protocol_reachable_repr(path, test, call, state):
    preceding = _protocol_reachable_call(path, test, call, state)
    _protocol_builtin_unshadowed(path, test, state)
    if len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.Call):
        raise ValueError("RECEIVER_NOT_DIRECT_ALLOCATION")
    for statement in preceding:
        if not _protocol_preceding_statement(statement):
            raise ValueError("PRECEDING_CONTROL_OR_EFFECT_UNKNOWN")
    if call.args[0].args or call.args[0].keywords:
        raise ValueError("DYNAMIC_CONSTRUCTOR_ARGUMENTS")


def _protocol_validate_repr_method(path, method, state):
    from .context_efficiency_audit_base import _async_runner_docstring

    decorators = [
        _protocol_identity_decorator(item, path, state)
        for item in method.decorator_list
    ]
    body = method.body[1:] if _async_runner_docstring(method.body) else method.body
    if len(body) != 1 or not isinstance(body[0], ast.Return) or not method.args.args:
        raise ValueError("PROTOCOL_BODY_UNSUPPORTED")
    receiver = method.args.args[0].arg
    nodes = list(ast.walk(body[0].value))
    if not any(
        isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == receiver
        and isinstance(n.ctx, ast.Load)
        for n in nodes
    ):
        raise ValueError("CONSTANT_OR_DEFAULT_REPRESENTATION")
    deferred = tuple(
        getattr(ast, kind)
        for kind in "Yield YieldFrom Await Lambda IfExp BoolOp GeneratorExp".split()
    )
    if any(isinstance(n, deferred) for n in nodes):
        raise ValueError("DEFERRED_OR_CONDITIONAL_PROTOCOL_BODY")
    return decorators


def protocol_call_helpers():
    """Bind the producer, deterministic local helper inventory, and inventory code."""
    from .type_intent_provider_provenance import _capability_reflection_names
    from .context_efficiency_audit_base import _require

    from .review_integrity_audit_base import source_binding_helpers
    from .context_protocol_audit import protocol_call_context

    oracle = _late_module("test_oracle_misuse")

    helpers = tuple(
        fn
        for name, fn in sorted(globals().items())
        if name.startswith("_protocol_") and callable(fn)
    )
    return (
        protocol_call_context,
        protocol_call_helpers,
        _capability_reflection_names,
        _require,
        *helpers,
        *(
            getattr(oracle, name)
            for name in (
                "_protocol_chain_bindings",
                "_protocol_demand_summary",
                "_protocol_demand_target",
                "_protocol_demand_visit",
                "_protocol_fresh_list_append",
                "_protocol_receiver_transfer",
            )
        ),
        *source_binding_helpers(),
    )


def _protocol_annotate_finding(finding, node, context):
    observations = context.get("protocol_observations", {})
    if not isinstance(observations, dict):
        return finding
    summaries = observations.get("summaries")
    if not isinstance(summaries, list):
        return finding
    matched = []
    for summary in summaries:
        if isinstance(summary, dict) and summary.get("test") == node.name:
            dependencies = summary.get("dependencies")
            if not isinstance(dependencies, list):
                continue
            positions = [
                d.get("line")
                for d in dependencies
                if isinstance(d, dict)
                and d.get("role") == "test"
                and type(d.get("line")) is int
            ]
            if node.lineno in positions:
                matched.append(summary)
    if matched:
        finding.setdefault("facts", {})["protocol_observations"] = dict(
            schema="factory.protocol-observations.v1", summaries=deepcopy(matched)
        )
    return finding


def _protocol_demand_summary(path, test, call, state):
    """Delegate iteration-demand analysis to the canonical oracle owner."""
    from .test_oracle_misuse_audit_base import _protocol_demand_summary as analyze

    return analyze(path, test, call, state)
