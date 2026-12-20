"""Regression coverage for receiver field lineage, identity field transport."""

from importlib import import_module
from types import ModuleType
import ast
import hashlib
from hashlib import sha256
from pathlib import Path
from textwrap import dedent
from unittest.mock import Mock

import pytest

from factoryline import review_audits as audit
from factoryline import review_integrity
from factoryline.credential_role_constructor_provider import SourceSnapshotIndex
from factoryline.credential_role_identity_effects import (
    _Value,
    summarize_identity_effect,
)
from factoryline.review_integrity import bind_security_call_scopes
from factoryline.semantic_credential_sensor import signing_configuration_inventory


def _patch_layers(patcher, target, name, value, *args, **kwargs):
    """Patch a helper where tests reach it and where moved callers now read it."""
    original = getattr(target, name, None)
    patcher.setattr(target, name, value, *args, **kwargs)
    module = getattr(target, "__name__", "")
    if not isinstance(target, ModuleType) or not module.startswith("factoryline."):
        return
    from factoryline.runtime_integrity_audit_base import _LOWER_LAYERS, _owned_names

    owners = {f"factoryline.{lower}" for lower in _LOWER_LAYERS.values()}
    definer = getattr(original, "__module__", None)
    if isinstance(definer, str) and definer.startswith("factoryline."):
        owners.update(_owned_names(definer))
    owners.discard(module)
    for owner in sorted(owners):
        try:
            lower = import_module(owner)
        except ModuleNotFoundError:
            continue
        if original is not None and vars(lower).get(name) is original:
            patcher.setattr(lower, name, value)


def context(source):
    raw = source.encode()
    path = Path("entry.py")
    tree = ast.parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    tree._oracle_source_sha256 = digest
    bind_security_call_scopes(tree)
    index = SourceSnapshotIndex(Path("."), {path: tree}, {path: raw}, {path: digest})
    assert index.validate(path)
    return path, tree, index


@pytest.mark.parametrize("mutate", [False, True])
def test_local_security_snapshot_batch_reuses_receiver_validation(
    tmp_path, monkeypatch, mutate
):
    from factoryline import credential_role_constructor_provider as provider
    from factoryline import credential_role_method_use_getter_audit as receiver

    path = tmp_path / "record.py"
    path.write_text(
        dedent("""\
        class Record:
            def __init__(self, label):
                self.label = label

            def display(self):
                left = self.label
                right = self.label
                return left, right

        def ready():
            return Record('sample').display()
        """),
        encoding="utf-8",
    )
    validate = Mock(wraps=provider._ast_matches_source)
    select = Mock(wraps=receiver.selected_receiver_field_value)
    batch = Mock(wraps=review_integrity.local_security_snapshot_batch)
    _patch_layers(monkeypatch, provider, "_ast_matches_source", validate)
    _patch_layers(monkeypatch, receiver, "selected_receiver_field_value", select)
    _patch_layers(monkeypatch, review_integrity, "local_security_snapshot_batch", batch)
    scan_tree = audit._security_scan_tree

    def scan_then_mutate(root, source_path, tree, *args):
        rows = scan_tree(root, source_path, tree, *args)
        tree.body[0].name = "Changed"
        return rows

    if mutate:
        _patch_layers(monkeypatch, audit, "_security_scan_tree", scan_then_mutate)
        with pytest.raises(audit.RuntimeAuditError, match="Shared batch rejected"):
            audit._security_scan_file(tmp_path, path)
    else:
        binding, findings, outcome = audit._security_scan_file(tmp_path, path)
        assert binding["path"] == "record.py"
        assert (findings, outcome) == ([], "audited")

    assert select.call_count >= 2
    assert validate.call_count == 2
    batch.assert_called_once()


@pytest.mark.parametrize(
    "options,unknown",
    [({}, False), ({"strict_calls": True}, True), ({"role_view": True}, True)],
)
def test_rootless_ambient_alias_retains_strict_and_role_uncertainty(options, unknown):
    path, tree, index = context("def work(self):\n    value = ambient()\n")
    result = summarize_identity_effect(
        tree.body[0], path, index, {"self": "receiver"}, **options
    )
    assert bool(result.unknowns) is unknown
    assert not result.class_writes and not result.field_writes and not result.escapes


@pytest.mark.parametrize(
    "value",
    [
        _Value(roots=frozenset({"receiver"}), unknown=True),
        _Value(roots=frozenset({"mutable"}), content_unknown=True, unknown=True),
    ],
)
def test_unknown_tracked_receiver_or_mutable_value_does_not_become_rootless(value):
    path, tree, index = context(
        "def work(self, raw):\n    copied = raw\n    unknown(copied)\n"
    )
    result = summarize_identity_effect(
        tree.body[0], path, index, {"self": "receiver", "raw": value}
    )
    assert result.status == "UNKNOWN"
    assert "alias receives unresolved tracked expression" in result.unknowns


@pytest.mark.parametrize(
    "options,unknown",
    [({}, False), ({"strict_calls": True}, True), ({"role_view": True}, True)],
)
def test_rootless_unknown_argument_preserves_strict_and_role_modes(options, unknown):
    path, tree, index = context("def work(self):\n    consume(ambient())\n")
    result = summarize_identity_effect(
        tree.body[0], path, index, {"self": "receiver"}, **options
    )
    assert bool(result.unknowns) is unknown
    if options.get("role_view"):
        assert any(event.uncertain for event in result.role_events)


@pytest.mark.parametrize(
    "value",
    [
        _Value(roots=frozenset({"receiver"}), unknown=True),
        _Value(roots=frozenset({"mutable"}), content_unknown=True, unknown=True),
    ],
)
def test_unknown_identity_argument_stays_unknown(value):
    path, tree, index = context("def work(self, raw):\n    consume(raw)\n")
    result = summarize_identity_effect(
        tree.body[0], path, index, {"self": "receiver", "raw": value}
    )
    assert "call receives an unresolved tracked value" in result.unknowns


def test_unresolved_return_capture_does_not_become_known_value():
    from factoryline.credential_role_identity_effects import summarize_identity_call

    path, tree, index = context("def work():\n    return ambient()\n")
    call = tree.body[0].body[0].value
    result = summarize_identity_call(
        call, path, index, {}, resolve_call=lambda call, path: None
    )
    assert result.return_status == "UNKNOWN"
    assert result.return_values and result.return_values[0].value.unknown


SOURCE = """import subprocess
class Worker:
    def __init__(self, raw):
        self.command = raw
    def ready(self):
        unrelated = ambient()
    def go(self):
        subprocess.call("echo {}".format(self.command), shell=True)
def run():
    raw = input("command: ")
    r = Worker(raw)
    r.ready()
    r.go()
"""


def native(tmp_path, source):
    (tmp_path / "entry.py").write_text(source)
    result = audit.security_scan(tmp_path, cache_enabled=False, security_only=True)
    return [
        r
        for r in result["finding_tier_report"]["ledger"]
        if r["raw_finding"]["code"] == "SECURITY_SHELL_COMMAND"
    ]


def test_receiver_value_reaches_admission_with_source_proof(tmp_path):
    rows = native(tmp_path, SOURCE)
    assert len(rows) == 1 and rows[0]["tier"] == "SUPPORTED_DEFECT"
    flow = rows[0]["raw_finding"]["facts"]["security_precondition"]["input_value_flow"]
    operations = {s["operation"] for s in flow["steps"]}
    assert {
        "BUILTIN_INPUT",
        "EXACT_CONSTRUCTOR_ARGUMENT",
        "ORDINARY_FIELD_STORE",
        "POSSIBLE_ORDERED_RECEIVER_ACTIVATION",
        "ORDINARY_FIELD_READ",
    } <= operations


@pytest.mark.parametrize(
    "expression", ['"echo " + self.command', 'f"echo {self.command}"']
)
def test_composed_receiver_value_reaches_admission_with_source_proof(
    tmp_path, expression
):
    source = SOURCE.replace('"echo {}".format(self.command)', expression)
    rows = native(tmp_path, source)
    assert len(rows) == 1 and rows[0]["tier"] == "SUPPORTED_DEFECT"
    flow = rows[0]["raw_finding"]["facts"]["security_precondition"]["input_value_flow"]
    assert "ORDINARY_FIELD_READ" in {step["operation"] for step in flow["steps"]}


@pytest.mark.parametrize(
    "source",
    [
        SOURCE.replace("def run():", "def run(Worker):"),
        SOURCE.replace("def go(self):", "def go(self):\n        self = Safe()"),
        SOURCE.replace(
            "raw = input", "def clean():\n        r.command = 'safe'\n    raw = input"
        ).replace("r.ready()", "clean()"),
        SOURCE.replace("r.ready()", "unknown(r)"),
        SOURCE.replace("r.ready()", "alias = r\n    unknown(alias)"),
        SOURCE.replace("unrelated = ambient()", "self.command = 'fixed'"),
        SOURCE.replace("r.go()", "other = Worker('fixed')\n    other.go()"),
        SOURCE.replace(
            "def ready(self):",
            "def __setattr__(self, name, value):\n        pass\n    def ready(self):",
        ),
        SOURCE.replace("r.ready()", "Worker.go = replacement"),
        SOURCE.replace("raw = input", "input = replacement\n    raw = input"),
        SOURCE.replace('"echo {}".format(self.command)', "callback(self)").replace(
            "def go(self):", 'def go(self):\n        self.command = "safe"'
        ),
    ],
)
def test_receiver_counterexamples_do_not_admit(tmp_path, source):
    rows = native(tmp_path, source)
    assert len(rows) == 1 and rows[0]["tier"] != "SUPPORTED_DEFECT"


@pytest.mark.parametrize(
    "declaration",
    [
        "def standalone(self):\n    return self.command\n",
        "def outside():\n    def inner(self):\n        return self.command\n",
    ],
)
def test_standalone_and_nested_self_spelling_does_not_crash(tmp_path, declaration):
    rows = native(tmp_path, SOURCE + declaration)
    assert len(rows) == 1 and rows[0]["tier"] == "SUPPORTED_DEFECT"
    assert "subprocess.call(" in SOURCE.splitlines()[rows[0]["raw_finding"]["line"] - 1]


def test_receiver_argument_callback_is_not_ignored(tmp_path):
    source = SOURCE.replace('"echo {}".format(self.command)', "mutating(self)")
    rows = native(tmp_path, source)
    assert rows[0]["tier"] != "SUPPORTED_DEFECT"


@pytest.mark.parametrize(
    "owner",
    ("inherited", "decorated", "metaclass", "nested"),
)
def test_unsupported_receiver_owner_skips_helper_epoch(monkeypatch, owner):
    from textwrap import indent

    from factoryline import credential_role_method_use_getter_audit as receiver

    declarations = {
        "inherited": "class Worker(Base):",
        "decorated": "@decorate\nclass Worker:",
        "metaclass": "class Worker(metaclass=Meta):",
    }
    source = (
        "def wrapper():\n" + indent(SOURCE, "    ")
        if owner == "nested"
        else SOURCE.replace("class Worker:", declarations[owner])
    )
    path, tree, index = context(source)
    field = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr == "command"
        and isinstance(node.ctx, ast.Load)
    )
    assert receiver._SelectedReceiverState.eligible(field)

    def unexpected_epoch():
        pytest.fail("unsupported owner must not start the expensive proof")

    monkeypatch.setattr(receiver, "_selected_receiver_helpers", unexpected_epoch)
    assert receiver.selected_receiver_field_value(field, index, path) is None
    assert not hasattr(index, "class_chain_memo")


def test_receiver_namespace_reused_only_for_identical_aliases(monkeypatch):
    from factoryline import credential_role_method_use_getter_audit as receiver
    from factoryline.credential_role_constructor_provider import ClassChainMemo

    path, tree, index = context(SOURCE)
    field = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute)
        and n.attr == "command"
        and isinstance(n.ctx, ast.Load)
    )
    calls = Mock(wraps=receiver._namespace_effect_unknown)
    monkeypatch.setattr(receiver, "_namespace_effect_unknown", calls)
    index.class_chain_memo = memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        item = receiver._SelectedReceiverState(field, index, path)
        assert item.owner_closed() and item.owner_closed()
        assert calls.call_count == 1
        item.aliases = {**item.aliases, "ambient": "builtins.globals"}
        assert not item.owner_closed()
        assert calls.call_count == 2
    assert batch.accepted


def test_receiver_lookup_shares_walk_preserving_order_and_vetoes(monkeypatch):
    from factoryline import credential_role_method_use_getter_audit as receiver
    from factoryline.credential_role_constructor_provider import ClassChainMemo

    source = SOURCE.replace(
        "    def ready(self):",
        "    def unused(self):\n        return self.other\n    def ready(self):",
    )
    path, tree, index = context(source)
    fields = {
        node.attr: node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load)
    }
    collect = Mock(wraps=receiver._receiver_calls)
    monkeypatch.setattr(receiver, "_receiver_calls", collect)
    index.class_chain_memo = memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        with monkeypatch.context() as local:
            verify = Mock(side_effect=AssertionError("No possible activation"))
            local.setattr(receiver._SelectedReceiverState, "owner_closed", verify)
            assert (
                receiver.selected_receiver_field_value(fields["other"], index, path)
                is None
            )
        # Changing the proof helper invalidates the batch even for a cached lookup.
        receiver.selected_receiver_field_value(fields["command"], index, path)
    assert not batch.accepted
    with memo.analysis_batch() as batch:
        collect.reset_mock()
        assert (
            receiver.selected_receiver_field_value(fields["other"], index, path) is None
        )
        assert receiver.selected_receiver_field_value(fields["command"], index, path)
        collect.assert_called_once_with(tree)
    assert batch.accepted
    calls = receiver._receiver_calls(tree)
    assert calls["go"] == [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "go"
    ]


def test_unsupported_receiver_does_not_hide_helper_drift_in_active_batch(monkeypatch):
    from factoryline import credential_role_method_use_getter_audit as receiver
    from factoryline.credential_role_constructor_provider import ClassChainMemo

    source = (
        SOURCE
        + "class Unsupported(Base):\n    def go(self):\n        return self.ignored\n"
    )
    path, tree, index = context(source)
    fields = {
        node.attr: node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load)
    }
    index.class_chain_memo = memo = ClassChainMemo(index, {}, {}, audit)
    with memo.analysis_batch() as batch:
        assert receiver.selected_receiver_field_value(fields["command"], index, path)
        monkeypatch.setattr(
            receiver._SelectedReceiverState, "input_origin", lambda *args: None
        )
        assert (
            receiver.selected_receiver_field_value(fields["ignored"], index, path)
            is None
        )
        assert (
            receiver.selected_receiver_field_value(fields["command"], index, path)
            is None
        )
    assert not batch.accepted


def test_receiver_query_reuses_only_current_source_and_helper_epoch(monkeypatch):
    from factoryline.credential_role_method_use_getter_audit import (
        _SelectedReceiverState,
        selected_receiver_field_value,
    )

    path, tree, index = context(SOURCE)
    field = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute)
        and n.attr == "command"
        and isinstance(n.ctx, ast.Load)
    )
    first = selected_receiver_field_value(field, index, path)
    assert first is not None
    assert selected_receiver_field_value(field, index, path) == first
    monkeypatch.setattr(_SelectedReceiverState, "input_origin", lambda self, node: None)
    assert selected_receiver_field_value(field, index, path) is None
    index.inventory[path] = "0" * 64
    assert selected_receiver_field_value(field, index, path) is None


@pytest.mark.parametrize(
    "source",
    [
        SOURCE.replace(
            "r = Worker(raw)",
            'if raw not in {"start", "stop"}:\n        return\n    r = Worker(raw)',
        ),
        SOURCE.replace(
            "r = Worker(raw)", 'if raw != "safe":\n        return\n    r = Worker(raw)'
        ),
        'import builtins\nbuiltins.input = lambda prompt: "fixed"\n'
        + SOURCE.replace("raw = input", "raw = builtins.input"),
        "import builtins\nbuiltins.str = replacement\n"
        + SOURCE.replace('raw = input("command: ")', 'raw = str(input("command: "))'),
    ],
)
def test_input_origin_retains_domain_and_provider_guards(tmp_path, source):
    rows = native(tmp_path, source)
    assert len(rows) == 1 and rows[0]["tier"] != "SUPPORTED_DEFECT"


def test_finite_exclusion_does_not_turn_unbounded_text_into_an_allowlist(tmp_path):
    source = SOURCE.replace(
        "r = Worker(raw)", 'if raw == "":\n        return\n    r = Worker(raw)'
    )
    rows = native(tmp_path, source)
    assert len(rows) == 1 and rows[0]["tier"] == "SUPPORTED_DEFECT"


@pytest.mark.parametrize(
    "expression,tracked",
    [
        ("opaque().format(self.command)", False),
        ("opaque().format(self)", True),
        ("opaque().format(mutating(self), self.command)", True),
        ("opaque(self.command, mutating(self))", True),
    ],
)
def test_opaque_expression_composes_proven_field_values_without_hiding_callbacks(
    expression, tracked
):
    from factoryline.credential_role_identity_effects import (
        identity_value,
        tracked_roots,
    )

    tree = ast.parse(expression, mode="eval")
    value = identity_value(
        tree.body,
        {
            "self": _Value(roots=frozenset({"receiver"})),
            ("receiver", "command"): _Value(inert_kind="scalar", scalar_kind="text"),
        },
        strict_calls=True,
        material_values=True,
    )
    assert value.unknown  # No invented type or call-safety proof.
    assert bool(tracked_roots(value)) is tracked


def test_repeated_field_reads_share_a_proof_but_keep_distinct_source_spans(monkeypatch):
    from factoryline.credential_role_method_use_getter_audit import (
        _SelectedReceiverState,
        selected_receiver_field_value,
    )

    source = SOURCE.replace(
        '"echo {}".format(self.command)',
        '"echo {} {}".format(self.command, self.command)',
    )
    path, tree, index = context(source)
    fields = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute)
        and n.attr == "command"
        and isinstance(n.ctx, ast.Load)
    ]
    count = []
    original = _SelectedReceiverState.derive

    def counted(self):
        count.append(1)
        return original(self)

    monkeypatch.setattr(_SelectedReceiverState, "derive", counted)
    values = [selected_receiver_field_value(field, index, path) for field in fields]
    assert all(values) and len(count) == 1
    assert values[0].trace[-1][1] != values[1].trace[-1][1]


@pytest.mark.parametrize(
    "source,positive",
    [
        (
            SOURCE.replace(
                "def __init__(self, raw):",
                "def __init__(self, raw, label):\n        self.label = label",
            )
            .replace(
                'subprocess.call("echo {}".format(self.command)',
                'rendered = opaque().format(self.label)\n        subprocess.call("echo {}".format(self.command)',
            )
            .replace(
                "Worker(raw)",
                'Worker(raw, str(raw).rsplit("/")[len(str(raw).split("/")) - 1])',
            ),
            True,
        ),
        (
            SOURCE.replace(
                "def __init__(self, raw):",
                "def __init__(self, raw, label):\n        self.label = label",
            )
            .replace(
                'subprocess.call("echo {}".format(self.command)',
                'rendered = opaque().format(self.label)\n        subprocess.call("echo {}".format(self.command)',
            )
            .replace("Worker(raw)", 'Worker(raw, fake(raw).split("/")[0])'),
            False,
        ),
    ],
)
def test_constructor_text_element_type_is_source_owned(tmp_path, source, positive):
    rows = native(tmp_path, source)
    assert len(rows) == 1
    assert (rows[0]["tier"] == "SUPPORTED_DEFECT") is positive


@pytest.mark.parametrize(
    "expression,tracked",
    [
        ("opaque(key=self)", True),
        ("opaque([item for item in self])", True),
        ("opaque([item for item in values if check(self)])", True),
        ("opaque(key=self.command)", False),
        ("opaque([item for item in self.command])", False),
    ],
)
def test_opaque_expression_preserves_container_child_roots(expression, tracked):
    from factoryline.credential_role_identity_effects import (
        identity_value,
        tracked_roots,
    )

    value = identity_value(
        ast.parse(expression, mode="eval").body,
        {
            "self": _Value(roots=frozenset({"receiver"})),
            ("receiver", "command"): _Value(inert_kind="scalar", scalar_kind="text"),
        },
        strict_calls=True,
        material_values=True,
    )
    assert value.unknown
    assert bool(tracked_roots(value)) is tracked


@pytest.mark.parametrize(
    "source",
    [
        SOURCE.replace("unrelated = ambient()", "opaque((self.command for _ in (0,)))"),
        SOURCE.replace(
            "r = Worker(raw)", 'assert raw in ("safe",)\n    r = Worker(raw)'
        ),
        SOURCE.replace("r = Worker(raw)", "assert raw.isalnum()\n    r = Worker(raw)"),
    ],
)
def test_lazy_capture_and_asserted_input_domain_do_not_admit(tmp_path, source):
    rows = native(tmp_path, source)
    assert len(rows) == 1 and rows[0]["tier"] != "SUPPORTED_DEFECT"


@pytest.mark.parametrize("proven", [False, True])
def test_shared_receiver_projection_preserves_proof_or_unknown_roots(proven):
    from factoryline.finite_capture import _security_structural_receiver_value

    expression = ast.parse("self.command", mode="eval").body
    known = _Value(inert_kind="scalar", scalar_kind="text")
    aliases = {"self": _Value(roots=frozenset({"receiver"}))}
    from factoryline.credential_role_identity_effects import identity_value

    value = (
        known
        if proven
        else identity_value(
            expression, aliases, strict_calls=True, material_values=True
        )
    )
    result = _security_structural_receiver_value(expression, aliases, value)
    if proven:
        assert result is known
    else:
        assert result.unknown and result.roots == frozenset({"receiver"})
    assert aliases == {"self": _Value(roots=frozenset({"receiver"}))}


@pytest.mark.parametrize("expression", ["self.command", '"{}".format(self.command)'])
def test_typed_field_return_preserves_origin_kind_and_trace(expression):
    raw = {"module.py": f"def run(self):\n    return {expression}\n".encode()}
    context = signing_configuration_inventory(
        raw, {name: sha256(value).hexdigest() for name, value in raw.items()}
    )
    index, path = context["index"], Path("module.py")
    origin = ("ORIGIN", (1, 0, 1, 1), "a" * 64)
    value = _Value(
        roots=frozenset({"captured-input"}),
        inert_kind="scalar",
        scalar_kind="text",
        trace=(origin,),
    )
    summary = summarize_identity_effect(
        index.snapshots[path].body[0],
        path,
        index,
        {"self": "receiver"},
        field_roots={("receiver", "command"): value},
        ordinary_fields=("command",),
        role_view=True,
    )
    assert summary.return_status == "COMPLETE"
    projected = summary.return_values[0].value
    assert projected.roots == value.roots
    assert projected.inert_kind == "scalar" and projected.scalar_kind == "text"
    assert origin in projected.trace
    assert not projected.unknown and not projected.content_unknown
    # Transporting value evidence does not remove the independent effect gate.
    assert summary.status != "NO_CLASS_EFFECT"


@pytest.mark.parametrize("uncertainty", ["unknown", "content_unknown"])
def test_typed_field_transport_never_clears_uncertainty(uncertainty):
    raw = {"module.py": b"def run(self):\n    return self.command\n"}
    context = signing_configuration_inventory(
        raw, {name: sha256(value).hexdigest() for name, value in raw.items()}
    )
    index, path = context["index"], Path("module.py")
    value = _Value(roots=frozenset({"captured-input"}), **{uncertainty: True})
    summary = summarize_identity_effect(
        index.snapshots[path].body[0],
        path,
        index,
        {"self": "receiver"},
        field_roots={("receiver", "command"): value},
        ordinary_fields=("command",),
        role_view=True,
    )
    assert summary.status != "NO_CLASS_EFFECT"
    assert any(event.uncertain for event in summary.role_events)
    assert getattr(summary.return_values[0].value, uncertainty)


def test_typed_field_overwrite_removes_old_origin():
    raw = {
        "module.py": b"def run(self):\n    self.command = 'safe'\n    return self.command\n"
    }
    context = signing_configuration_inventory(
        raw, {name: sha256(value).hexdigest() for name, value in raw.items()}
    )
    index, path = context["index"], Path("module.py")
    value = _Value(
        roots=frozenset({"captured-input"}), inert_kind="scalar", scalar_kind="text"
    )
    summary = summarize_identity_effect(
        index.snapshots[path].body[0],
        path,
        index,
        {"self": "receiver"},
        field_roots={("receiver", "command"): value},
        ordinary_fields=("command",),
        role_view=True,
    )
    assert "captured-input" not in summary.return_values[0].value.roots
    assert summary.field_writes


@pytest.mark.parametrize("typed_scalar", [False, True])
def test_field_transport_does_not_exempt_opaque_consumer_effects(typed_scalar):
    raw = {"module.py": b"def run(self):\n    opaque(self.command)\n"}
    context = signing_configuration_inventory(
        raw, {name: sha256(value).hexdigest() for name, value in raw.items()}
    )
    index, path = context["index"], Path("module.py")
    value = _Value(
        roots=frozenset({"selected"}),
        inert_kind="scalar" if typed_scalar else None,
        scalar_kind="text" if typed_scalar else None,
    )
    summary = summarize_identity_effect(
        index.snapshots[path].body[0],
        path,
        index,
        {"self": "receiver"},
        field_roots={("receiver", "command"): value},
        ordinary_fields=("command",),
        role_view=True,
    )
    assert summary.status != "NO_CLASS_EFFECT"
    assert summary.escapes or summary.unknowns


@pytest.mark.parametrize(
    "changes",
    [
        {"unknown": True},
        {"content_unknown": True},
        {"inert_kind": None},
        {"class_roots": frozenset({"class-capability"})},
        {"items": (("nested", _Value(roots=frozenset({"nested-origin"}))),)},
    ],
)
def test_scalar_flow_bridge_rejects_uncertainty_and_nonscalar_capabilities(changes):
    import ast
    from dataclasses import replace

    from factoryline.finite_capture import security_structural_value

    origin = ("REQUEST_SOURCE", (1, 0, 1, 5), "a" * 64)
    value = _Value(
        roots=frozenset({"source-origin"}),
        inert_kind="scalar",
        scalar_kind="text",
        trace=(origin,),
    )
    result = security_structural_value(
        ast.parse('"prefix" + item', mode="eval").body,
        {"item": replace(value, **changes)},
    )
    assert result.unknown or result.content_unknown


def test_generator_capture_keeps_lazy_uses_and_eager_input_separate():
    import ast

    from factoryline.credential_role_identity_effects import own_function_nodes

    raw = {
        "module.py": b"def run(self):\n    pending = (consume(self) for item in source(self) if guard(self))\n"
    }
    context = signing_configuration_inventory(
        raw, {name: sha256(value).hexdigest() for name, value in raw.items()}
    )
    index, path = context["index"], Path("module.py")
    function = index.snapshots[path].body[0]
    calls = {
        node.func.id
        for node in own_function_nodes(function, path, index)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert calls == {"source"}
    summary = summarize_identity_effect(
        function, path, index, {"self": "receiver"}, strict_calls=True, role_view=True
    )
    assert summary.status == "UNKNOWN"
    assert any(event.kind == "nested_capture" for event in summary.role_events)


@pytest.mark.parametrize("iterable", ["None", "True", "1", "1.0", "1j", "..."])
def test_invalid_generator_construction_cannot_prove_receiver_effects(iterable):
    raw = {
        "module.py": (
            "def run(self):\n"
            f"    pending = (item for item in {iterable})\n"
            "    return self\n"
        ).encode()
    }
    context = signing_configuration_inventory(
        raw, {name: sha256(value).hexdigest() for name, value in raw.items()}
    )
    index, path = context["index"], Path("module.py")
    summary = summarize_identity_effect(
        index.snapshots[path].body[0],
        path,
        index,
        {"self": "receiver"},
        strict_calls=True,
        role_view=True,
    )
    assert summary.status == "UNKNOWN"
    assert "unmodeled nested definition-time effects" in summary.unknowns
    with pytest.raises(TypeError):
        eval(f"(item for item in {iterable})")


@pytest.mark.parametrize(
    ("expression", "unknown"),
    [
        ("(item for item in ())", False),
        ("(item for item in (1, (2,)))", False),
        ('(item for item in "text")', False),
        ('(item for item in b"text")', False),
        ('(item for item in b"x" * 2)', False),
        ("(item async for item in ())", True),
        ("(item for item in source())", True),
        ("(item for item in unknown)", True),
    ],
)
def test_generator_construction_requires_proven_builtin_iterable(expression, unknown):
    import ast

    from factoryline.credential_role_identity_effects import _definition_effects_unknown

    assert (
        _definition_effects_unknown(ast.parse(expression, mode="eval").body) is unknown
    )
