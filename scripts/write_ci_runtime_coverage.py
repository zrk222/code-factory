"""Write a source-bound, explicitly unsigned GitHub Actions coverage receipt."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from xml.etree import ElementTree

from factoryline import file_sha256
from factoryline.contract import write_atomic_bytes
from factoryline.runtime_coverage import (
    CI_COVERAGE_COMMAND,
    CI_SHARDED_COVERAGE_COMMAND,
    MAX_REPORT_BYTES,
    MAX_RECEIPT_BYTES,
    _JUNIT_MAX_REPORT_BYTES,
    _unique_json_object,
    _validate_junit_content,
    digest_test_sources,
    source_code_digest,
)


ROOT = Path(__file__).resolve().parents[1]
REPORTS = Path(".factory/test-reports")
SHARDS = range(1, 5)
ARTIFACTS = {
    "junit_xml": ".factory/test-reports/pytest.xml",
    "coverage_json": ".factory/test-reports/coverage.json",
    "coverage_xml": ".factory/test-reports/coverage.xml",
}


def pytest_sessionfinish(session, exitstatus):
    """Export the successful xdist controller's selected count for CI validation."""
    config = session.config
    env_file = os.environ.get("GITHUB_ENV")
    if (
        env_file
        and exitstatus == 0
        and not hasattr(config, "workerinput")
        and config.getoption("--factory-ci-shard")
    ):
        with open(env_file, "a", encoding="utf-8") as stream:
            stream.write(f"FACTORY_SHARD_COLLECTED={session.testscollected}\n")


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", *arguments], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


def _write(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _artifact_hashes(root: Path) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for name, relative in ARTIFACTS.items():
        path = root / relative
        if not path.is_file():
            raise FileNotFoundError(f"required CI artifact is missing: {relative}")
        result[name] = {
            "path": relative,
            "sha256": file_sha256(path),
        }
    return result


def _bounded_bytes(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds the reader limit")
    return data


def _metadata(path: Path) -> dict:
    data = json.loads(
        _bounded_bytes(path, MAX_RECEIPT_BYTES), object_pairs_hook=_unique_json_object
    )
    if not isinstance(data, dict):
        raise ValueError("invalid coverage metadata")
    return data


def _start(root: Path = ROOT) -> int:
    start_path = root / ".factory" / "test-reports" / "coverage.start.json"
    head = _git(root, "rev-parse", "HEAD")
    dirty = bool(_git(root, "status", "--porcelain"))
    if dirty:
        raise RuntimeError("coverage CI must start from a clean checkout")
    import pytest_cov

    payload = {
        "commit": head,
        "dirty_tree": False,
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "source_code_sha256_before": source_code_digest(root),
        "test_code_sha256_before": digest_test_sources(root),
        "python": sys.version.split()[0],
        "pytest_cov": pytest_cov.__version__,
    }
    _write(start_path, payload)
    print("CI_COVERAGE_RUN_STARTED")
    return 0


def _finish(root: Path = ROOT, command: str = CI_COVERAGE_COMMAND) -> int:
    start_path = root / ".factory" / "test-reports" / "coverage.start.json"
    receipt_path = root / ".factory" / "test-reports" / "coverage.run.json"
    start = _metadata(start_path)
    finished = datetime.now(timezone.utc)
    head = _git(root, "rev-parse", "HEAD")
    dirty = bool(_git(root, "status", "--porcelain"))
    source_after = source_code_digest(root)
    tests_after = digest_test_sources(root)
    outcome = os.environ.get("TEST_OUTCOME", "").lower()
    github = {
        "repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "ref": os.environ.get("GITHUB_REF", ""),
        "commit": os.environ.get("GITHUB_SHA", ""),
    }
    artifacts: dict[str, dict[str, str]] = {}
    artifact_error: str | None = None
    try:
        artifacts = _artifact_hashes(root)
    except (OSError, ValueError) as exc:
        artifact_error = str(exc)
    passed = all(
        (
            os.environ.get("GITHUB_ACTIONS", "").lower() == "true",
            outcome == "success",
            not dirty,
            head == start.get("commit") == github["commit"],
            source_after == start.get("source_code_sha256_before"),
            tests_after == start.get("test_code_sha256_before"),
            all(github.values()),
            start.get("dirty_tree") is False,
            artifact_error is None,
        )
    )
    if "shard_attempts" in start:
        github["shard_attempts"] = start["shard_attempts"]
    receipt = {
        "schema": "factory.runtime-coverage-run.v1",
        "runner": "github-actions",
        "authentication": "UNAUTHENTICATED",
        "commit": head,
        "dirty_tree": dirty,
        "command": command,
        "exit_code": 0 if passed else 1,
        "started_at": start.get("started_at"),
        "finished_at": finished.isoformat(),
        "source_code_sha256_before": start.get("source_code_sha256_before"),
        "source_code_sha256_after": source_after,
        "test_code_sha256_before": start.get("test_code_sha256_before"),
        "test_code_sha256_after": tests_after,
        "environment": {
            "os": sys.platform,
            "python": f"Python {start.get('python', '')}",
            "pytest_plugin_autoload": "disabled",
            "pytest_cov": start.get("pytest_cov"),
        },
        "github_actions": github,
        "artifacts": artifacts,
        "failure_reason": artifact_error
        or (
            None if passed else "test, clean-checkout, commit, or source binding failed"
        ),
    }
    _write(receipt_path, receipt)
    if not passed:
        print(
            f"CI_COVERAGE_RECEIPT_FAILED: {receipt['failure_reason']}", file=sys.stderr
        )
        return 1
    print("CI_COVERAGE_RECEIPT_WRITTEN_UNAUTHENTICATED")
    return 0


def _shard_binding(root: Path) -> dict[str, object]:
    """Bind shard output to a clean checkout and its current Actions run."""
    return {
        "commit": _git(root, "rev-parse", "HEAD"),
        "dirty_tree": bool(_git(root, "status", "--porcelain")),
        "source_code_sha256_before": source_code_digest(root),
        "test_code_sha256_before": digest_test_sources(root),
        "run_id": os.environ["GITHUB_RUN_ID"],
    }


def _shard_hashes(directory: Path, content: bytes) -> dict[str, str]:
    from coverage import CoverageData
    from coverage.exceptions import CoverageException

    data = CoverageData(basename=str(directory / ".coverage"))
    try:
        data.read()
        if not data.has_arcs() or not data.measured_files():
            raise ValueError("coverage shard has no measured branch data")
    except CoverageException as exc:
        raise ValueError("coverage shard database is unreadable") from exc
    return {
        ".coverage": file_sha256(directory / ".coverage"),
        "pytest.xml": sha256(content).hexdigest(),
    }


def _seal_shard(root: Path, shard: int) -> int:
    """Record a passing partition and the bytes needed for combination."""
    directory = root / REPORTS
    start = _metadata(directory / "coverage.start.json")
    binding = _shard_binding(root)
    _validate_start(start, binding, os.environ["GITHUB_RUN_ATTEMPT"])
    if (
        shard not in SHARDS
        or os.environ.get("TEST_OUTCOME") != "success"
        or binding["dirty_tree"]
        or binding["commit"] != os.environ.get("GITHUB_SHA")
    ):
        raise ValueError("coverage shard failed or did not test the expected checkout")
    content = _bounded_bytes(directory / "pytest.xml", _JUNIT_MAX_REPORT_BYTES)
    collected = int(os.environ["FACTORY_SHARD_COLLECTED"])
    _junit(content, set(), collected)
    _write(
        directory / "coverage.shard.json",
        {
            "shard": shard,
            "collected": collected,
            "run_attempt": start["run_attempt"],
            "start": start,
            "binding": binding,
            "sha256": _shard_hashes(directory, content),
        },
    )
    return 0


def _validate_start(start: dict, binding: dict, attempt: str) -> None:
    if (
        not isinstance(start, dict)
        or any(start.get(key) != value for key, value in binding.items())
        or start.get("dirty_tree") is not False
        or not isinstance(attempt, str)
        or not attempt.isdecimal()
        or not 1 <= int(attempt) <= int(os.environ["GITHUB_RUN_ATTEMPT"])
        or start.get("run_attempt") != attempt
        or not isinstance(start.get("started_at"), str)
    ):
        raise ValueError("coverage shard start does not match its run")
    timestamp = datetime.fromisoformat(start["started_at"])
    if timestamp.tzinfo is None or timestamp > datetime.now(timezone.utc):
        raise ValueError("invalid coverage shard start time")


def _junit(content: bytes, seen: set, collected: int) -> list:
    previous = len(seen)
    if not _validate_junit_content(content, {}):
        raise ValueError("unreadable JUnit report")
    report = ElementTree.fromstring(content)
    suites = list(report) if report.tag == "testsuites" else [report]
    if not suites or any(s.tag != "testsuite" for s in suites):
        raise ValueError("invalid JUnit suites")
    for suite in suites:
        cases = suite.findall("testcase")
        skipped = len(suite.findall("testcase/skipped"))
        if (
            len(cases) <= skipped
            or len(cases) != int(suite.attrib["tests"])
            or skipped != int(suite.attrib["skipped"])
            or int(suite.attrib["failures"])
            or int(suite.attrib["errors"])
            or suite.findall(".//failure")
            or suite.findall(".//error")
            or cases != suite.findall(".//testcase")
        ):
            raise ValueError("incomplete or failed JUnit suite")
        for case in cases:
            identity = (case.get("classname"), case.get("name"))
            if not all(identity) or identity in seen:
                raise ValueError("missing or duplicate JUnit test identity")
            seen.add(identity)
    if type(collected) is not int or len(seen) - previous != collected:
        raise ValueError("JUnit case count does not match the shard collection")
    return suites


def _read_shard(
    directory: Path, shard: int, binding: dict, seen: set
) -> tuple[dict, list]:
    """Read only the expected partition and verify its artifact hashes."""
    manifest = _metadata(directory / "coverage.shard.json")
    _validate_start(manifest["start"], binding, manifest["run_attempt"])
    content = _bounded_bytes(directory / "pytest.xml", _JUNIT_MAX_REPORT_BYTES)
    if (
        manifest["shard"] != shard
        or manifest["binding"] != binding
        or manifest["sha256"] != _shard_hashes(directory, content)
    ):
        raise ValueError(f"coverage shard {shard} has missing or mismatched evidence")
    return manifest["start"], _junit(content, seen, manifest["collected"])


def _prepare_coverage_json(path: Path) -> None:
    """Compact freshly generated data and resolve runner-local time before hashing."""
    report = json.loads(path.read_bytes(), object_pairs_hook=_unique_json_object)
    meta = report["meta"]
    timestamp = datetime.fromisoformat(meta["timestamp"])
    meta["timestamp"] = timestamp.astimezone(timezone.utc).isoformat()
    data = json.dumps(report, separators=(",", ":"), allow_nan=False).encode()
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("coverage report exceeds the reader limit after compaction")
    write_atomic_bytes(path, data, force=True, on_exists=FileExistsError)


def _combine(root: Path = ROOT) -> int:
    """Combine branch counts and JUnit reports for all four passing partitions."""
    reports = root / REPORTS
    binding = _shard_binding(root)
    if binding["dirty_tree"] or binding["commit"] != os.environ.get("GITHUB_SHA"):
        raise ValueError("coverage combination requires the same clean checkout")
    report = ElementTree.Element("testsuites")
    starts = []
    databases = []
    seen = set()
    for shard in SHARDS:
        directory = reports / "shards" / f"runtime-coverage-shard-{shard}"
        start, suites = _read_shard(directory, shard, binding, seen)
        starts.append(start)
        report.extend(suites)
        databases.append(str(directory / ".coverage"))
    ElementTree.ElementTree(report).write(
        reports / "pytest.xml", encoding="utf-8", xml_declaration=True
    )
    if (reports / "pytest.xml").stat().st_size > _JUNIT_MAX_REPORT_BYTES:
        raise ValueError("combined JUnit report exceeds the reader limit")
    start = min(starts, key=lambda row: datetime.fromisoformat(row["started_at"]))
    start["shard_attempts"] = [row["run_attempt"] for row in starts]
    _write(reports / "coverage.start.json", start)
    env = {**os.environ, "COVERAGE_FILE": str(reports / ".coverage")}
    for args in (
        ("combine", "--keep", *databases),
        ("json", "-o", str(reports / "coverage.json")),
        ("xml", "-o", str(reports / "coverage.xml")),
    ):
        subprocess.run(
            [sys.executable, "-m", "coverage", *args], cwd=root, env=env, check=True
        )
    _prepare_coverage_json(reports / "coverage.json")
    return _finish(root, CI_SHARDED_COVERAGE_COMMAND)


def main() -> int:
    try:
        args = sys.argv[1:]
        if len(args) == 2 and args[0] == "validate-junit":
            _junit(
                _bounded_bytes(Path(args[1]), _JUNIT_MAX_REPORT_BYTES),
                set(),
                int(os.environ["FACTORY_SHARD_COLLECTED"]),
            )
            return 0
        if args == ["start"]:
            return _start()
        if args == ["finish"]:
            return _finish()
        if args == ["combine"]:
            return _combine()
        if len(args) == 2 and args[0] == "seal-shard":
            return _seal_shard(ROOT, int(args[1]))
        print(
            "usage: write-ci-runtime-coverage.py start|finish|combine|seal-shard N|validate-junit PATH",
            file=sys.stderr,
        )
        return 2
    except (
        KeyError,
        OSError,
        ValueError,
        RuntimeError,
        ElementTree.ParseError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"CI_COVERAGE_RECEIPT_ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
