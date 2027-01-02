import shutil
import time

import pytest

from factoryline.e2e_proof import node_mutant_proof


@pytest.mark.skipif(not shutil.which("node"), reason="Node required")
@pytest.mark.parametrize("extension", ["js", "mjs", "cjs", "ts", "mts", "cts"])
def test_paired_node_mutants(tmp_path, extension):
    name = "shipping." + extension
    source = tmp_path / name
    common = extension.startswith("c")
    typed = ": number" if extension.endswith("ts") else ""
    original = f"function free(total{typed}) {{ return total >= 50; }}\n"
    original = (
        original + "module.exports = { free };\n" if common else "export " + original
    )
    source.write_text(original)
    (tmp_path / "package.json").write_text('{"type":"module"}')
    load = (
        f"const {{ free }} = require('./{name}');"
        if common
        else f"import {{ free }} from './{name}';"
    )
    test = tmp_path / ("shipping.test." + extension)
    assertion = (
        "const assert = require('node:assert/strict');"
        if common
        else "import assert from 'node:assert/strict';"
    )
    for total, status in [(51, "SURVIVING_MUTANTS"), (50, "PROVEN")]:
        runner = (
            "const test = require('node:test');"
            if common
            else "import test from 'node:test';"
        )
        test.write_text(
            f"{load}\n{assertion}\n{runner}\ntest('free', () => assert.ok(free({total})));\n"
        )
        proof = node_mutant_proof(tmp_path, {name: {1}}, 1, time.monotonic() + 10, [])
        assert proof["status"] == status
        assert source.read_text() == original


@pytest.mark.skipif(not shutil.which("node"), reason="Node required")
@pytest.mark.parametrize(
    ("body", "check", "error"),
    [
        (
            "return total >= 50;",
            "if (!free(50)) throw new Error('AssertionError');",
            "runner",
        ),
        ("if (total) return total >= 50;", "free(0);", "coverage"),
        (
            "return total >= 50;",
            "if (!free(50)) test('different', () => assert.ok(false));",
            "runner",
        ),
    ],
)
def test_node_rejects_false_proof(tmp_path, body, check, error):
    source = tmp_path / "shipping.mjs"
    source.write_text(f"export function free(total) {{ {body} }}\n")
    (tmp_path / "shipping.test.mjs").write_text(
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
        f"import {{ free }} from './shipping.mjs';\ntest('baseline', () => {{ {check} }});\n"
    )
    with pytest.raises(ValueError, match=error):
        node_mutant_proof(tmp_path, {source.name: {1}}, 1, time.monotonic() + 10, [])


def test_node_rejects_return_outside_named_function(tmp_path):
    (tmp_path / "shipping.mjs").write_text(
        "function prior() {}\nexport const free = total => {\nreturn total >= 50;\n};\n"
    )
    (tmp_path / "shipping.test.mjs").write_text(
        "import { free } from './shipping.mjs';"
    )
    with pytest.raises(ValueError, match="Unsupported Node mutation"):
        node_mutant_proof(tmp_path, {"shipping.mjs": {3}}, 1, time.monotonic() + 10, [])
