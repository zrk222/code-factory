"""CLI commands for assurance, saas."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

COMMAND_GROUP = "assurance"
OWNER = "assurance-maintainers"


def add_parser(sub: Any) -> None:
    """Register assurance commands without importing evidence engines."""
    parser = sub.add_parser(
        "assurance", help="produce deterministic assurance artifacts"
    )
    commands = parser.add_subparsers(required=True, dest="assurance_cmd")

    diff = commands.add_parser(
        "differential", help="compare bounded JSON implementations on identical vectors"
    )
    diff.add_argument("manifest")
    portfolio = commands.add_parser(
        "portfolio", help="prioritize exact changed-path clusters for review"
    )
    portfolio.add_argument("manifest")
    portfolio.add_argument("--policy")
    window = commands.add_parser(
        "integration-window",
        help="test a temporary Git merge of two to eight trusted changes",
    )
    window.add_argument("--root", default=".")
    window.add_argument("--base", required=True, help="full base commit ID")
    window.add_argument(
        "--head",
        action="append",
        required=True,
        help="repeat in queue order with full commit IDs",
    )
    window.add_argument(
        "--probe",
        action="append",
        required=True,
        help="tests/test_file.py::test_name=module.py:function",
    )
    window.add_argument("--policy", help="local shadow policy JSON for review only")
    window.add_argument("--seconds", type=int, default=120)
    window.add_argument(
        "--trust-tests",
        action="store_true",
        help="allow local execution of trusted repository tests",
    )
    graph = commands.add_parser("graph", help="build a tenant-scoped evidence graph")
    graph.add_argument("records")
    graph.add_argument("--tenant", required=True)
    graph.add_argument("--out", required=True)
    sbom = commands.add_parser("sbom", help="build a sorted CycloneDX-shaped SBOM")
    sbom.add_argument("components")
    sbom.add_argument("--out", required=True)
    vex = commands.add_parser("vex", help="build a validated VEX artifact")
    vex.add_argument("entries")
    vex.add_argument("--out", required=True)
    mutation = commands.add_parser(
        "policy-mutate", help="emit explicit policy mutations for a challenge run"
    )
    mutation.add_argument("policy")
    mutation.add_argument("--out", required=True)
    supply_chain = commands.add_parser(
        "supply-chain",
        help="verify a local source, dependency, vulnerability and reproducible-build manifest",
    )
    supply_chain.add_argument(
        "manifest", help="workspace-relative supply-chain attestation JSON"
    )
    supply_chain.add_argument("--root", default=".")
    supply_chain.add_argument(
        "--out", default=".factory/supply-chain/supply-chain-receipt.json"
    )
    supply_chain.add_argument("--candidate-sha256")
    supply_chain.add_argument("--json", action="store_true")
    verify = commands.add_parser(
        "supply-chain-verify",
        help="verify an independently collected signed supply-chain attestation",
    )
    verify.add_argument("attestation")
    verify.add_argument("--root", default=".")
    verify.add_argument("--trust-root", required=True)
    verify.add_argument("--candidate-sha256")
    verify.add_argument("--json", action="store_true")


def _run_supply_chain(args: Any) -> int:
    from .supply_chain import write_supply_chain_receipt

    root = Path(args.root).resolve()
    manifest = Path(args.manifest)
    manifest = manifest if manifest.is_absolute() else root / manifest
    result = write_supply_chain_receipt(
        root, manifest, Path(args.out), candidate_sha256=args.candidate_sha256
    )
    print(
        json.dumps(result, indent=2, sort_keys=True)
        if args.json
        else f"supply-chain: {result.get('decision')} ({result.get('path')})"
    )
    return 0 if result.get("decision") == "PASS" else 1


def _run_supply_chain_verify(args: Any) -> int:
    from .supply_chain import verify_signed_supply_chain_attestation

    root = Path(args.root).resolve()
    attestation = Path(args.attestation)
    trust_root = Path(args.trust_root)
    if not attestation.is_absolute():
        attestation = root / attestation
    if not trust_root.is_absolute():
        trust_root = root / trust_root
    result = verify_signed_supply_chain_attestation(
        attestation, trust_root, root, candidate_sha256=args.candidate_sha256
    )
    print(
        json.dumps(result, indent=2, sort_keys=True)
        if args.json
        else f"supply-chain signature: {result.get('state')} ({result.get('attestation_id')})"
    )
    return 0


def _assurance_result(args: Any) -> dict[str, Any]:
    from .assurance import (
        build_cyclonedx_sbom,
        build_evidence_graph,
        build_vex,
        policy_mutations,
    )

    if args.assurance_cmd == "graph":
        return build_evidence_graph(
            json.loads(Path(args.records).read_text(encoding="utf-8")),
            tenant_id=args.tenant,
        )
    if args.assurance_cmd == "sbom":
        return build_cyclonedx_sbom(
            json.loads(Path(args.components).read_text(encoding="utf-8"))
        )
    if args.assurance_cmd == "vex":
        return build_vex(json.loads(Path(args.entries).read_text(encoding="utf-8")))
    return {
        "schema": "factory.assurance.policy-mutations.v1",
        "mutations": policy_mutations(
            json.loads(Path(args.policy).read_text(encoding="utf-8"))
        ),
    }


def _write_assurance_result(path: str, result: dict[str, Any]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")


def _print_assurance_error(code: str, message: str) -> None:
    print(
        json.dumps(
            {
                "schema": "factory.assurance.result.v1",
                "verdict": "ERROR",
                "error": {"code": code, "message": message},
            },
            indent=2,
        )
    )


def _local_input(path):
    from .deep_audit_io import strict_json

    with Path(path).open("rb") as stream:
        return strict_json(stream.read(131073), max_bytes=131072)


def _portfolio(receipts, policy):
    from . import canonical_or_bytes_sha as sha
    from .operations_control import integration_review

    if not isinstance(receipts, list) or not 1 <= len(receipts) <= 128:
        raise ValueError("Provide 1–128 integration receipts")
    clusters = {}
    for receipt in receipts:
        row = integration_review(receipt, policy=policy)
        group = clusters.setdefault(
            row["portfolio"]["scope_sha256"],
            dict(
                changed_paths=receipt["changed_paths"],
                sources=[],
                attention=0,
                sensitive=0,
            ),
        )
        group["sources"].append(
            dict(
                receipt_sha256=receipt["receipt_sha256"],
                state=receipt["state"],
                heads=receipt["heads"],
                reasons=row["reasons"],
            )
        )
        group["attention"] += int(not row["evidence_qualified"])
        group["sensitive"] = len(row["sensitive_paths"])
    ordered = sorted(
        clusters.values(),
        key=lambda c: (
            -c["sensitive"],
            -c["attention"],
            -len(c["changed_paths"]),
            c["changed_paths"],
        ),
    )
    body = dict(
        schema="factory.portfolio-review.v1",
        groups=ordered,
        verdict_reuse=False,
        approval=False,
        policy_sha256=row["policy_sha256"],
    )
    return dict(body, receipt_sha256=sha(body))


def _local_assurance(args):
    from . import canonical_or_bytes_sha as sha

    if args.assurance_cmd == "differential":
        from .run_metrics import differential_review

        result = differential_review(_local_input(args.manifest))
        return result, int(result["decision"] != "AGREEMENT")
    policy = _local_input(args.policy) if args.policy else None
    if args.assurance_cmd == "portfolio":
        return _portfolio(_local_input(args.manifest)["receipts"], policy), 0
    from .cli_first_lap import _check_child
    from .operations_control import integration_review

    result = integration_window(
        Path(args.root).resolve(),
        args.base,
        args.head,
        args.probe,
        seconds=args.seconds,
        trust_tests=args.trust_tests,
        run=_check_child,
    )
    result["review"] = integration_review(result["receipt"], policy=policy)
    result["bundle_sha256"] = sha(result)
    return result, 0 if result["review"]["evidence_qualified"] else 2


def run(args: Any) -> int:
    """Execute assurance commands without granting release authority."""
    try:
        if args.assurance_cmd in ("integration-window", "differential", "portfolio"):
            result, code = _local_assurance(args)
            print(json.dumps(result, indent=2, sort_keys=True))
            return code
        if args.assurance_cmd == "supply-chain":
            return _run_supply_chain(args)
        if args.assurance_cmd == "supply-chain-verify":
            return _run_supply_chain_verify(args)
        result = _assurance_result(args)
        _write_assurance_result(args.out, result)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _print_assurance_error("E_INPUT", str(exc))
        return 1
    except Exception as exc:
        _print_assurance_error(
            getattr(exc, "code", "E_ASSURANCE"), getattr(exc, "message", str(exc))
        )
        return 1
    print(
        json.dumps(
            {
                "schema": "factory.assurance.result.v1",
                "verdict": "WRITTEN",
                "path": str(Path(args.out).resolve()),
            },
            indent=2,
        )
    )
    return 0


class _Window:
    def __init__(self, root, folder, base, seconds):
        import os

        self.folder, self.store = folder, folder / "git"
        self.deadline = time.monotonic() + seconds
        self.base = base
        self.env = {
            k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")
        }
        self.env.update(
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_NO_LAZY_FETCH="1",
            GIT_TERMINAL_PROMPT="0",
            GIT_AUTHOR_NAME="CF",
            GIT_COMMITTER_NAME="CF",
            GIT_AUTHOR_EMAIL="window@example.invalid",
            GIT_COMMITTER_EMAIL="window@example.invalid",
            GIT_AUTHOR_DATE="2000-01-01T00:00:00Z",
            GIT_COMMITTER_DATE="2000-01-01T00:00:00Z",
        )
        objects = self.git(
            "rev-parse", "--path-format=absolute", "--git-path", "objects", cwd=root
        ).removesuffix(b"\n")
        if any(c in objects for c in (b"\n", b"\r", b'"')):
            raise ValueError("Unsupported object path")
        self.git(
            "init",
            "--bare",
            "--template=",
            "--object-format=" + ("sha1" if len(base) == 40 else "sha256"),
            str(self.store),
            cwd=folder,
        )
        (self.store / "objects/info/alternates").write_bytes(objects + b"\n")

    def git(self, *args, cwd=None):
        import subprocess

        from .repo_coordination import _remaining

        result = subprocess.run(
            [
                "git",
                "--no-replace-objects",
                "-c",
                f"core.hooksPath={self.folder / 'no-hooks'}",
                *args,
            ],
            cwd=cwd or self.store,
            env=self.env,
            timeout=_remaining(self.deadline),
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )
        if result.returncode or len(result.stdout) > 8_000_000:
            raise ValueError(
                "Integration window incomplete at git "
                + args[0]
                + ". Check local commits, ancestry, conflicts and size."
            )
        return result.stdout

    def paths(self, rev):
        raw = self.git(
            "diff", "--no-renames", "--name-only", "-z", self.base, rev, "--"
        )
        return set(raw.decode().split("\0")) - {""}

    def combine(self, heads):
        current = self.base
        for rev in (self.base, *heads):
            if self.git("cat-file", "-t", rev) != b"commit\n":
                raise ValueError("Expected commit pins")
        for head in heads:
            self.git("merge-base", "--is-ancestor", self.base, head)
            tree = (
                self.git("merge-tree", "--write-tree", current, head).decode().strip()
            )
            current = (
                self.git(
                    "commit-tree", tree, "-p", current, "-p", head, "-m", "local review"
                )
                .decode()
                .strip()
            )
        return tree

    def snapshot(self, revision):
        from tempfile import mkdtemp

        from .live_feedback import _incident_extract
        from .repo_coordination import _remaining

        entries = self.git("ls-tree", "--full-tree", "-rz", "-l", revision).split(
            b"\0"
        )[:-1]
        blobs = {}
        total = 0
        for row in entries:
            meta, name = row.split(b"\t", 1)
            mode, _, oid, size = meta.split()
            if mode not in (b"100644", b"100755"):
                raise ValueError("Only regular tracked files can be tested")
            blobs[name.decode()] = oid.decode()
            total += int(size)
        if len(entries) > 20000 or total > 128 * 1024 * 1024:
            raise ValueError("Integration snapshot exceeds local budget")
        slot = Path(mkdtemp(dir=self.folder))
        target, archive = slot / "src", slot / "src.tar"
        self.git("archive", "--format=tar", "--output=" + str(archive), revision)
        _incident_extract(archive, target, self.deadline)
        archive.unlink()
        for path, oid in blobs.items():
            _remaining(self.deadline)
            raw = (target / path).read_bytes()
            digest = hashlib.new(
                "sha1" if len(oid) == 40 else "sha256",
                f"blob {len(raw)}\0".encode(),
                usedforsecurity=False,
            )
            digest.update(raw)
            if digest.hexdigest() != oid:
                raise ValueError("Exported files differ from integration tree")
        return target

    def replay(self, revision, probe, expected_error):
        import sys

        from .live_feedback import _INCIDENT_RUNNER, _incident_run_copy

        target = self.snapshot(revision)
        runner = target.parent / "observe.py"
        runner.write_text(_INCIDENT_RUNNER, encoding="utf-8")
        return _incident_run_copy(
            sys.executable,
            runner,
            target,
            target.parent / "result.json",
            probe,
            self.deadline,
            expected_error=expected_error,
        )

    def isolate(self, heads, tree, probe):
        from .live_feedback import LiveFeedbackError

        rows = {}
        try:
            rows[tree] = self.replay(tree, probe, True)
            for head in heads:
                rows[head] = self.replay(head, probe, False)
            repeat = self.replay(tree, probe, True)
        except (LiveFeedbackError, ValueError, OSError, TimeoutError):
            return dict(state="INCONCLUSIVE", runs=rows)
        return dict(
            state="COMBINED_ASSERTION_FAILURE", runs=rows, repeat=repeat, heads=heads
        )


def _probe(value):
    node, _, symbol = value.partition("=")
    module, _, function = symbol.partition(":")
    from .live_feedback import _invalid_incident_target

    probe = dict(test_nodeid=node, affected_file=module, changed_function=function)
    if _invalid_incident_target(probe) or node.startswith("-"):
        raise ValueError("Use tests/test_file.py::test_name=module.py:function")
    return probe


def _window_check(window, tree, probe, run, heads):
    import sys

    from . import canonical_or_bytes_sha as sha

    node = probe["test_nodeid"]
    record = dict(
        nodeid_sha256=sha(node),
        test_path=node.partition("::")[0],
        module_path=probe["affected_file"],
    )
    try:
        activation = run(
            window.snapshot(tree),
            window.deadline,
            "first-proof",
            "--test",
            node,
            "--python",
            sys.executable,
        )["activation"]
        subject = activation["subject"]
        if (
            activation["demo"] is not False
            or subject["test"] != node
            or subject["function"]
            != probe["affected_file"] + ":" + probe["changed_function"]
        ):
            raise ValueError("Proof target differs from probe")
        marker = {"TEST_CAUGHT_BREAK": "CAUGHT", "HOLLOW_TEST_DETECTED": "MISSED"}[
            activation["marker"]
        ]
        return dict(
            record, marker=marker, receipt_sha256=activation["receipt_sha256"]
        ), dict(
            probe=probe,
            mutation_sha256=sha(subject["mutation"]),
            proof=activation["receipt_sha256"],
        )
    except (ValueError, KeyError, TypeError):
        detail = dict(probe=probe, diagnosis=window.isolate(heads, tree, probe))
        return dict(record, marker="INCOMPLETE", receipt_sha256=sha(detail)), detail


def _window_state(changes, checks):
    if any(c["marker"] == "INCOMPLETE" for c in checks):
        return "INCOMPLETE"
    if any(c["marker"] == "MISSED" for c in checks):
        return "MISSED"
    linked = set()
    for check in checks:
        for head, paths in changes.items():
            if check["module_path"] in paths or check["test_path"] in paths:
                linked.add(head)
    return "CAUGHT" if linked == set(changes) else "INCOMPLETE"


def integration_window(
    root, base, heads, probes, *, run, seconds=120, trust_tests=False
):
    """Prove exact Python assertions against a temporary, ordered merge of pinned heads."""
    import sys
    from tempfile import TemporaryDirectory

    from . import canonical_or_bytes_sha as sha

    targets = _window_inputs(base, heads, probes, seconds, trust_tests)
    with TemporaryDirectory(prefix="cf-window-") as folder:
        window = _Window(root, Path(folder).resolve(), base, seconds)
        tree = window.combine(heads)
        changes = {h: window.paths(h) for h in heads}
        paths = sorted(window.paths(tree))
        if len(paths) > 128 or not all(changes.values()):
            raise ValueError(
                "Expected 1–128 integrated paths and a real change per head"
            )
        checks, details = zip(
            *(_window_check(window, tree, p, run, heads) for p in targets)
        )
    core = dict(
        schema="factory.integration-window.v1",
        base=base,
        heads=list(heads),
        tree=tree,
        changed_paths=paths,
        checks=list(checks),
        state=_window_state(
            {h: changed.intersection(paths) for h, changed in changes.items()}, checks
        )
        if paths
        else "INCOMPLETE",
        approval=False,
        merge=False,
    )
    return dict(
        receipt=dict(core, receipt_sha256=sha(core)),
        observations=list(details),
        runtime=sys.version,
        engine_sha256=sha(Path(__file__).read_bytes()),
    )


def _window_inputs(base, heads, probes, seconds, trust_tests):
    if (
        trust_tests is not True
        or not 1 <= seconds <= 600
        or not 2 <= len(heads) <= 8
        or not 1 <= len(probes) <= 16
    ):
        raise ValueError(
            "Require trusted tests, 2–8 heads, 1–16 probes and 1–600 seconds"
        )
    if not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", base) or any(
        not re.fullmatch("[a-f0-9]{" + str(len(base)) + "}", h) for h in heads
    ):
        raise ValueError("Pin every commit by full Git object ID")
    targets = [_probe(p) for p in probes]
    if len({base, *heads}) != 1 + len(heads) or len(
        {p["test_nodeid"] for p in targets}
    ) != len(probes):
        raise ValueError("Duplicate revisions or probes")
    return targets


def add_saas_parser(sub) -> None:
    """Register SaaS proof verification and local receipt status commands."""
    saas = sub.add_parser(
        "saas",
        help="verify provider-neutral SaaS identity, billing, entitlement, and revocation evidence",
    )
    saas_sub = saas.add_subparsers(required=True, dest="saas_cmd")
    saas_verify = saas_sub.add_parser(
        "verify",
        help="compare local OAuth/OIDC and entitlement observations with a reviewed promise contract",
    )
    saas_verify.add_argument("--root", default=".")
    saas_verify.add_argument("--contract", required=True)
    saas_verify.add_argument("--evidence", required=True)
    saas_verify.add_argument("--out", default=".factory/saas-proof/latest.json")
    saas_verify.add_argument("--json", action="store_true")
    saas_status = saas_sub.add_parser(
        "status", help="read hash-valid local SaaS proof receipt status"
    )
    saas_status.add_argument("--root", default=".")
    saas_status.add_argument("--json", action="store_true")


def run_saas(a) -> int:
    """Dispatch SaaS proof work without contacting providers or changing source."""
    from .saas_proof import SaasProofError, saas_proof_projection, verify_saas_proof

    root = Path(a.root).resolve()
    try:
        payload = (
            verify_saas_proof(root, Path(a.contract), Path(a.evidence), Path(a.out))
            if a.saas_cmd == "verify"
            else saas_proof_projection(root)
        )
    except (
        SaasProofError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        error = {
            "schema": "factory.saas-proof.error.v1",
            "marker": "SAAS_PROOF_REFUSED",
            "code": getattr(exc, "code", "SAAS_PROOF_INPUT_INVALID"),
            "message": str(exc),
        }
        print(
            json.dumps(error, indent=2, sort_keys=True)
            if a.json
            else f"saas {a.saas_cmd} refused: {error['code']}: {exc}",
            file=sys.stderr,
        )
        return 2
    print(
        json.dumps(payload, indent=2, sort_keys=True)
        if a.json
        else payload.get("marker", "SAAS_PROOF_OK")
    )
    return 0 if a.saas_cmd == "status" or payload.get("verdict") == "verified" else 1
