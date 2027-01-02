import json
import subprocess

from factoryline import adoption


def _repo(tmp_path, monkeypatch, test):
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.setattr(adoption, "_proof_cache_dir", lambda: tmp_path / "cache")
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / "rules.py").write_text("def eligible(item):\n    return item in {'ok'}\n")
    (root / "tests").mkdir()
    path = root / "tests/test_rules.py"
    path.write_text(test)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    return root


def test_member_survives_then_is_killed(tmp_path, monkeypatch):
    weak = (
        "from rules import eligible\ndef test_rule():\n"
        "    assert isinstance(eligible('ok'), bool)\n"
    )
    root = _repo(tmp_path, monkeypatch, weak)
    run = adoption.factory_run_mutant_proof
    assert run(root)["status"] == "RUNNER_ERROR"
    first = run(root, trusted=True)
    assert first["status"] == "SURVIVING_MUTANTS", first.get("error")
    survivor = first["surviving_mutants"][0]
    assert survivor["operator"] == "invert_membership"
    assert run(root) == first
    assert run(root, max_mutants=1)["status"] == "RUNNER_ERROR"
    (root / "tests/test_rules.py").write_text(weak + "    assert not eligible('bad')\n")
    assert run(root)["status"] == "RUNNER_ERROR"
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    second = run(root, trusted=True)
    assert second["status"] == "PROVEN", second
    assert second["mutants_killed"] == 1
    assert run(root) == second
    cache = tmp_path / "cache"
    for path in cache.glob("*.json"):
        entry = json.loads(path.read_text())
        if entry["facts"].get("result") == second:
            second["mutants_killed"] = 0
            entry["facts"]["result"] = second
            entry["facts"]["sha256"] = adoption._sha([entry["digest"], second])
            path.write_text(json.dumps(entry))
    assert run(root)["status"] == "RUNNER_ERROR"


def test_uncovered(tmp_path, monkeypatch):
    root = _repo(
        tmp_path,
        monkeypatch,
        "from rules import eligible\ndef test_rule():\n    assert callable(eligible)\n",
    )
    result = adoption.factory_run_mutant_proof(root, trusted=True)
    assert result["status"] == "UNCOVERED_CHANGED_FUNCTION", result
    assert result["uncovered_functions"] == ["rules.py:eligible"]


def test_guard():
    def round_result(*ids):
        return {
            "status": "SURVIVING_MUTANTS",
            "mutants_survived": len(ids),
            "surviving_mutants": [{"mutant_id": item} for item in ids],
        }

    first = round_result("a", "b")
    assert (
        adoption.mutant_repair_guard([first, round_result("a")])["sudhi"]["round"] == 2
    )
    assert (
        adoption.mutant_repair_guard(
            [first, round_result("c", "d")], passing_counts=[10, 9]
        )["action"]
        == "stop"
    )
    assert (
        adoption.mutant_repair_guard([first, round_result("c")])["action"] == "continue"
    )


def test_candidate_target_and_scope(tmp_path, monkeypatch):
    root = _repo(tmp_path, monkeypatch, "def test_rule():\n    assert True\n")
    target = root / "checks.py"
    target.write_text(
        "from rules import eligible\ndef test_rule():\n    assert eligible('ok')\n"
    )
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    run = adoption.factory_run_mutant_proof
    assert (
        run(root, candidate_tests=["../checks.py"], trusted=True)["status"]
        == "RUNNER_ERROR"
    )
    options = {"candidate_tests": ["checks.py::test_rule"]}
    result = run(root, trusted=True, **options)
    assert result["status"] == "PROVEN", result.get("error")
    assert run(root, **options) == result
    target.write_text("def test_rule():\n    assert True\n")
    assert run(root, **options)["status"] == "RUNNER_ERROR"


def test_incomplete_scope_fails_closed(tmp_path, monkeypatch):
    root = _repo(tmp_path, monkeypatch, "def test_rule():\n    assert True\n")
    run = adoption.factory_run_mutant_proof
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=local",
            "-c",
            "user.email=local@example.test",
            "commit",
            "-qm",
            "baseline",
        ],
        cwd=root,
        check=True,
    )
    path = root / "rules.py"
    path.write_text("def eligible(item):\n    return item not in {'ok'}\n")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    (root / "tests/test_rules.py").write_text("def test_rule():\n    assert False\n")
    assert "unstaged" in run(root, trusted=True)["error"]
    (root / "tests/test_rules.py").unlink()
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    assert "Deleted" in run(root, trusted=True)["error"]


def test_syntax_and_non_function_scope(tmp_path, monkeypatch):
    root = _repo(tmp_path, monkeypatch, "def test_rule():\n    assert True\n")
    for source in ("def broken(:\n", "CONST = 1\ndef f(x):\n    return x in {1}\n"):
        (root / "rules.py").write_text(source)
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        assert (
            adoption.factory_run_mutant_proof(root, trusted=True)["status"]
            == "RUNNER_ERROR"
        )
