"""CLI commands for blueprint, pack, targets, proofsearch."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic_ns
from typing import Any

from . import file_sha256
from .failure_guidance import explain_failure


def add_parser(sub: Any) -> None:
    """Register the lazy blueprint command group on the factory CLI."""
    blueprint = sub.add_parser(
        "blueprint",
        help="validate local AI-native SDLC memory, trust, access, signal, and team contracts",
    )
    commands = blueprint.add_subparsers(required=True, dest="blueprint_cmd")
    status = commands.add_parser(
        "status", help="read local blueprint receipt inventory"
    )
    status.add_argument("--root", default=".")
    status.add_argument("--json", action="store_true")
    retain = commands.add_parser("retain", help="seal one Bronze memory observation")
    retain.add_argument("payload")
    retain.add_argument("--out", required=True)
    retain.add_argument("--json", action="store_true")
    recall = commands.add_parser("recall", help="recall observations from a JSON list")
    recall.add_argument("observations")
    recall.add_argument("--project")
    recall.add_argument("--query")
    recall.add_argument("--tag", action="append", default=[])
    recall.add_argument("--limit", type=int, default=50)
    recall.add_argument("--json", action="store_true")
    reflect = commands.add_parser(
        "reflect", help="aggregate recalled memory without an LLM"
    )
    reflect.add_argument("observations")
    reflect.add_argument("--json", action="store_true")
    librarian = commands.add_parser(
        "librarian", help="promote one observation through human review"
    )
    librarian.add_argument("observation")
    librarian.add_argument("--reviewer", required=True)
    librarian.add_argument(
        "--stage", required=True, choices=["silver", "gold", "contested"]
    )
    librarian.add_argument("--source-digest", required=True)
    librarian.add_argument("--feedback", default="")
    librarian.add_argument("--out", required=True)
    librarian.add_argument("--json", action="store_true")
    signal = commands.add_parser(
        "signal-intent",
        help="create a human-reviewable intent proposal from a normalized signal",
    )
    signal.add_argument("signal")
    signal.add_argument("--owner", required=True)
    signal.add_argument("--out", required=True)
    signal.add_argument("--json", action="store_true")
    access = commands.add_parser(
        "access", help="seal a declaration-only runtime access profile"
    )
    access.add_argument("payload")
    access.add_argument("--out", required=True)
    access.add_argument("--json", action="store_true")
    team = commands.add_parser(
        "team-plan", help="compile a typed, non-dispatching team plan"
    )
    team.add_argument("payload")
    team.add_argument("--out", required=True)
    team.add_argument("--json", action="store_true")
    chain = commands.add_parser(
        "artifact-chain", help="bind Intent, Spec, and Plan documents"
    )
    chain_sub = chain.add_subparsers(required=True, dest="artifact_cmd")
    build = chain_sub.add_parser("build", help="seal an Intent-to-Plan lineage receipt")
    build.add_argument("--intent", required=True)
    build.add_argument("--spec", required=True)
    build.add_argument("--plan", required=True)
    build.add_argument("--author", required=True)
    build.add_argument("--project", required=True)
    build.add_argument(
        "--intent-status", choices=["draft", "approved", "processed"], default="draft"
    )
    build.add_argument("--files-changed", nargs="+", required=True)
    build.add_argument("--work-order", nargs="+", required=True)
    build.add_argument("--risks", nargs="*", default=[])
    build.add_argument("--proof-of-completion", nargs="+", required=True)
    build.add_argument("--out", required=True)
    build.add_argument("--json", action="store_true")
    verify = chain_sub.add_parser(
        "verify", help="verify an Intent-to-Plan lineage receipt"
    )
    verify.add_argument("receipt")
    verify.add_argument("--json", action="store_true")


def _read(path: str) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("payload must be a JSON object")
    return value


def _write(path: str, value: dict[str, Any]) -> dict[str, Any]:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {
        "path": str(destination),
        "sha256": value.get("memory_sha256")
        or value.get("librarian_sha256")
        or value.get("intent_sha256")
        or value.get("access_sha256")
        or value.get("plan_sha256")
        or value.get("chain_sha256"),
    }


def _read_observation_list(path: str) -> list[Any]:
    observations = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(observations, list):
        raise ValueError("observations must be a JSON list")
    return observations


def _run_memory_command(args: Any, engines: dict[str, Any]) -> tuple[bool, Any]:
    """Run status, observation, and librarian memory commands."""
    if args.blueprint_cmd == "status":
        return True, engines["blueprint_projection"](Path(args.root))
    if args.blueprint_cmd == "retain":
        result = engines["retain_observation"](**_read(args.payload))
        result["artifact"] = _write(args.out, result)
        return True, result
    if args.blueprint_cmd == "recall":
        result = engines["recall_observations"](
            _read_observation_list(args.observations),
            project=args.project,
            query=args.query,
            tags=args.tag,
            limit=args.limit,
        )
        return True, result
    if args.blueprint_cmd == "reflect":
        result = engines["reflect_observations"](
            _read_observation_list(args.observations)
        )
        return True, result
    if args.blueprint_cmd == "librarian":
        result = engines["librarian_promotion"](
            _read(args.observation),
            reviewer=args.reviewer,
            stage=args.stage,
            source_digest=args.source_digest,
            feedback=args.feedback,
        )
        result["artifact"] = _write(args.out, result)
        return True, result
    return False, None


def _run_artifact_chain(args: Any, engines: dict[str, Any]) -> dict[str, Any]:
    if args.artifact_cmd == "build":
        result = engines["build_artifact_chain"](
            intent=Path(args.intent).read_text(encoding="utf-8"),
            spec=Path(args.spec).read_text(encoding="utf-8"),
            plan=Path(args.plan).read_text(encoding="utf-8"),
            author=args.author,
            project=args.project,
            intent_status=args.intent_status,
            files_changed=args.files_changed,
            work_order=args.work_order,
            risks=args.risks,
            proof_of_completion=args.proof_of_completion,
        )
        result["artifact"] = _write(args.out, result)
        return result
    return engines["verify_artifact_chain"](_read(args.receipt))


def _run_contract_command(args: Any, engines: dict[str, Any]) -> Any:
    """Run intent, access, artifact-chain, and team-plan commands."""
    if args.blueprint_cmd == "signal-intent":
        result = engines["signal_intent_proposal"](_read(args.signal), owner=args.owner)
        result["artifact"] = _write(args.out, result)
        return result
    if args.blueprint_cmd == "access":
        result = engines["access_profile"](**_read(args.payload))
        result["artifact"] = _write(args.out, result)
        return result
    if args.blueprint_cmd == "artifact-chain":
        return _run_artifact_chain(args, engines)
    result = engines["team_plan"](**_read(args.payload))
    result["artifact"] = _write(args.out, result)
    return result


def _dispatch_blueprint_command(args: Any, engines: dict[str, Any]) -> Any:
    matched, result = _run_memory_command(args, engines)
    if matched:
        return result
    return _run_contract_command(args, engines)


def run(args: Any) -> int:
    """Execute a blueprint subcommand and emit deterministic JSON errors."""
    from .blueprint import (
        BlueprintError,
        access_profile,
        blueprint_projection,
        build_artifact_chain,
        librarian_promotion,
        recall_observations,
        reflect_observations,
        retain_observation,
        signal_intent_proposal,
        team_plan,
        verify_artifact_chain,
    )

    engines = {
        "access_profile": access_profile,
        "build_artifact_chain": build_artifact_chain,
        "blueprint_projection": blueprint_projection,
        "librarian_promotion": librarian_promotion,
        "recall_observations": recall_observations,
        "reflect_observations": reflect_observations,
        "retain_observation": retain_observation,
        "signal_intent_proposal": signal_intent_proposal,
        "team_plan": team_plan,
        "verify_artifact_chain": verify_artifact_chain,
    }
    try:
        result = _dispatch_blueprint_command(args, engines)
    except (
        BlueprintError,
        OSError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.blueprint.error.v1",
                    "marker": "BLUEPRINT_REFUSED",
                    "code": getattr(exc, "code", "E_INPUT"),
                    "message": str(exc),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1
    print(
        json.dumps(result, indent=2, sort_keys=True)
        if args.json
        else result.get("marker", "BLUEPRINT_OK")
    )
    return 0


PACK_COMMAND_GROUP = "pack"
PACK_OWNER = "capability-governance"


def add_pack_parser(sub: Any) -> None:
    """Register pack commands without importing pack validators."""
    pack = sub.add_parser(
        "pack", help="list, verify, and install signed mutation-tested capability packs"
    )
    pack_sub = pack.add_subparsers(dest="pack_cmd", required=True)
    pack_sub.add_parser("list", help="list first-party packs and their trust status")
    validate = pack_sub.add_parser(
        "validate", help="verify structure, signature, and validator mutations"
    )
    validate.add_argument("path")
    install = pack_sub.add_parser(
        "install", help="atomically install one verified pack into a workspace"
    )
    install.add_argument("path")
    install.add_argument("--root", default=".")
    install.add_argument("--force", action="store_true")
    compose = pack_sub.add_parser(
        "compose", help="write a compatible, hash-bound pack composition plan"
    )
    compose.add_argument("paths", nargs="+")
    compose.add_argument("--root", default=".")
    compose.add_argument("--name", default="default")
    compose.add_argument("--force", action="store_true")


def run_pack(args: Any) -> int:
    """Execute a pack command and render its deterministic JSON receipt."""
    from .capability_packs import (
        CapabilityPackError,
        builtin_packs,
        compose_packs,
        install_pack,
        validate_pack,
    )

    try:
        if args.pack_cmd == "list":
            packs = []
            for item in builtin_packs():
                validation = validate_pack(Path(item["path"]))
                packs.append(
                    {
                        "id": item["id"],
                        "version": item["version"],
                        "kind": item["kind"],
                        "target_kind": item.get("target_kind"),
                        "label": item["label"],
                        "path": item["path"],
                        "valid": validation["valid"],
                        "signature": validation["signature"],
                        "mutations": validation["mutations"],
                    }
                )
            result = {
                "schema": "factory.capability_pack.inventory.v1",
                "packs": packs,
                "markers": ["PACK_INVENTORY_DERIVED", "PACK_SIGNATURE_BYPASS_DENIED"],
            }
        elif args.pack_cmd == "validate":
            result = validate_pack(Path(args.path), verify_signature=True, mutate=True)
        elif args.pack_cmd == "install":
            result = install_pack(Path(args.path), Path(args.root), force=args.force)
        else:
            result = compose_packs(
                [Path(path) for path in args.paths],
                Path(args.root),
                name=args.name,
                force=args.force,
            )
    except CapabilityPackError as exc:
        print(
            json.dumps(
                {
                    "schema": "factory.capability_pack.error.v1",
                    "status": "failed",
                    "code": exc.code,
                    "message": exc.message,
                    "markers": exc.markers,
                    "failure": exc.guidance,
                },
                indent=2,
            )
        )
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("valid", True) else 1


TARGET_KINDS = ("agent-ui", "api", "cli", "mcp", "mobile", "web", "worker")
SUPPORTED_TRIGGERS = ("manual", "cron", "hook", "goal", "heartbeat")


def add_targets_parser(sub) -> None:
    """Register target inventory, compilation, and MVP commands."""
    targets = sub.add_parser(
        "targets", help="list target kinds supported by the deterministic compiler"
    )
    targets.add_argument(
        "--json", action="store_true", help="emit the target inventory as JSON"
    )
    blood = targets.add_subparsers(dest="target_command").add_parser(
        "blood",
        help="compile a trusted standalone Blood package to Wasm or a native library",
    )
    source = blood.add_mutually_exclusive_group(required=True)
    source.add_argument("--project", help="standalone package.blood directory")
    source.add_argument(
        "--janitor",
        action="store_true",
        help="build the bundled Wasm preview and compare it with HSF",
    )
    blood.add_argument(
        "--entry", default="", help="qualified exported function for --project"
    )
    blood.add_argument("--target", choices=("wasm", "native", "both"), default="wasm")
    blood.add_argument("--out", required=True, help="new or empty artifact directory")
    blood.add_argument(
        "--compiler", required=True, help="absolute path to Blood 0.0.25"
    )
    blood.add_argument(
        "--compiler-sha256", required=True, help="trusted executable digest"
    )
    blood.add_argument(
        "--trust-project",
        action="store_true",
        help="allow local compilation of this reviewed package",
    )
    blood.add_argument(
        "--json", action="store_true", help="emit the build receipt (default)"
    )
    target = sub.add_parser(
        "create", help="compile one prompt or PRD into one governed starter target"
    )
    target.add_argument(
        "prompt", nargs="?", help="plain-language intent; mutually exclusive with --prd"
    )
    target.add_argument("--prd", help="UTF-8 PRD path; mutually exclusive with prompt")
    target.add_argument("--target", required=True, choices=TARGET_KINDS)
    target.add_argument("--out", required=True, help="empty output directory")
    target.add_argument("--name", help="target slug override")
    target.add_argument(
        "--purpose",
        default="auto",
        help="auto, developer, healthcare, fintech, marketplace, saas",
    )
    target.add_argument("--trigger", default="manual", choices=SUPPORTED_TRIGGERS)
    target.add_argument(
        "--deployment-profile",
        help="deployment route id shown by `factory targets --json`; defaults to the local or preview route",
    )
    target.add_argument("--json", action="store_true")
    mvp = sub.add_parser(
        "mvp", help="turn one outcome into a contained local web MVP starter"
    )
    mvp.add_argument("outcome", help="plain-language outcome for the first MVP")
    mvp.add_argument(
        "--root", default=".", help="workspace that receives the new my-mvp directory"
    )
    mvp.add_argument(
        "--name", help="optional product name; the output directory remains my-mvp"
    )
    mvp.add_argument(
        "--purpose",
        default="auto",
        help="auto, developer, healthcare, fintech, marketplace, saas",
    )
    mvp.add_argument("--json", action="store_true")


def run_targets(a) -> int:
    """Dispatch target commands without executing deployment or publication."""
    if getattr(a, "target_command", None) == "blood":
        return _run_blood(a)
    if a.cmd == "targets":
        from .target_compiler import TARGETS

        payload = {"schema": "factory.targets.v1", "targets": TARGETS}
        if a.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            for target_kind, metadata in TARGETS.items():
                print(f"{target_kind}: {metadata['label']}")
                print(f"  {metadata['summary']}")
                for profile in metadata["deployment_profiles"]:
                    print(
                        f"  - {profile['id']}: {profile['label']} [approval: {profile['approval']}]"
                    )
        return 0
    if a.cmd == "create":
        return _run_create(a)
    return _run_mvp(a)


def _blood_janitor_parity(output, compiled):
    """Compare the bundled browser preview to the actual HSF rotation engine."""
    from .cli_ops import _janitor_rotation_policy
    from .target_compiler import _blood_invoke, TargetCompileError

    node = shutil.which("node")
    if not node:
        raise TargetCompileError(
            "BLOOD_NODE", "Install Node to verify the browser preview."
        )
    module = output / "module.wasm"
    if file_sha256(module) != compiled["artifacts"]["wasm"]["sha256"]:
        raise TargetCompileError(
            "BLOOD_DRIFT", "The preview changed before verification."
        )
    ages = [None, -4000000, -3999999, 0, 59, 60, 61, 89, 90, 91, 3999999, 4000000]
    try:
        proof, decisions = _janitor_rotation_policy(set(ages))
    except KeyError as exc:
        raise TargetCompileError(
            "BLOOD_POLICY", "Unexpected HSF policy response."
        ) from exc
    script = """
const bytes = require('node:fs').readFileSync('module.wasm');
if (require('node:crypto').createHash('sha256').update(bytes).digest('hex') !== process.argv[2])
    throw Error('changed module');
const m = new WebAssembly.Module(bytes);
if (WebAssembly.Module.imports(m).length) throw Error('unexpected imports');
const rotate = new WebAssembly.Instance(m).exports.cf_rotation;
const values = ['UNKNOWN_AGE','HOLD','WARN','ROTATE','REVIEW_BOUNDS'];
console.log(JSON.stringify(JSON.parse(process.argv[1]).map(n => values[rotate(+(n!==null),n??0)])));
"""
    # Windows command shims can truncate a multiline -e argument at its first LF.
    args = [
        "-e",
        " ".join(script.splitlines()),
        json.dumps(ages),
        compiled["artifacts"]["wasm"]["sha256"],
    ]
    try:
        deadline_ns = monotonic_ns() + 10_000_000_000
        observed = json.loads(_blood_invoke(node, args, output, deadline_ns))
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise TargetCompileError(
            "BLOOD_RUNTIME", "Node returned no valid preview results."
        ) from exc
    if observed != [decisions[x] for x in ages]:
        raise TargetCompileError(
            "BLOOD_PARITY", "Wasm disagreed with the HSF rotation policy."
        )
    return {
        "scope": "bundled_rotation_preview",
        "hsf": proof,
        "ages": ages,
        "results": observed,
        "wasm_sha256": compiled["artifacts"]["wasm"]["sha256"],
        "release_approval": False,
    }


def _blood_janitor(a):
    from .target_compiler import (
        TargetCompileError,
        _write,
        _write_json,
        _staged_scaffold,
        compile_blood_target,
        _verification_digest,
    )

    if a.entry or a.target == "native":
        raise TargetCompileError(
            "BLOOD_PREVIEW", "Use --janitor without --entry and select wasm or both."
        )
    with (
        TemporaryDirectory(prefix="cf-rotation-") as tmp,
        _staged_scaffold(Path(a.out), "rotation") as stage,
    ):
        source = Path(tmp)
        _write(
            source / "package.blood",
            """Package {
    name: "cfrotation"
    version: "0.1.0"
    entry: "cfrotation.preview"
    caps: []
    test_caps: []
    ffi: Ffi { symbols: ["cf_rotation"] }
}""",
        )
        _write(
            source / "main.blood",
            """namespace cfrotation

/// 0 unknown, 1 recent, 2 due soon, 3 rotation required, 4 outside policy.
@export("cf_rotation")
pub fn preview(known: i32, days: i32) -> i32 {
    if days <= -4000000 || days >= 4000000 { return 4 }
    if known != 1 { return 0 }
    if days >= 90 { return 3 }
    if days >= 60 { return 2 }
    1
}""",
        )
        output = stage / "build"
        result = compile_blood_target(
            output,
            project=source,
            entry="cfrotation.preview",
            compiler=a.compiler,
            compiler_sha256=a.compiler_sha256,
            target=a.target,
            trust_project=a.trust_project,
        )
        parity = _blood_janitor_parity(output, result)
        parity["build_receipt_sha256"] = result["receipt_sha256"]
        parity["receipt_sha256"] = _verification_digest(parity)
        _write_json(stage / "parity.json", parity)
    return parity


def _run_blood(a):
    from .target_compiler import (
        TargetCompileError,
        compile_blood_target,
        ScaffoldOutputExists,
    )

    try:
        result = (
            _blood_janitor(a)
            if a.janitor
            else compile_blood_target(
                a.out,
                project=a.project,
                entry=a.entry,
                compiler=a.compiler,
                compiler_sha256=a.compiler_sha256,
                target=a.target,
                trust_project=a.trust_project,
            )
        )
    except (TargetCompileError, OSError, ValueError, ScaffoldOutputExists) as exc:
        code = getattr(exc, "code", None) or "BLOOD_IO"
        message = (
            exc.message
            if isinstance(exc, TargetCompileError)
            else "Check source, tool and empty output paths."
        )
        print(
            json.dumps(
                {
                    "schema": "factory.blood-build.v1",
                    "code": code,
                    "message": message,
                    "status": "INCOMPLETE",
                    "release_approval": False,
                }
            ),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


def _run_create(a) -> int:
    from .target_compiler import (
        TargetCompileError,
        create_target_from_prd,
        create_target_from_prompt,
    )

    if bool(a.prompt) == bool(a.prd):
        payload = {
            "schema": "factory.target_compile_error.v1",
            "status": "failed",
            "code": "SOURCE_EXACTLY_ONE",
            "marker": "COMPILE_FAILED",
            "message": "provide exactly one source: prompt or --prd",
            "failure": explain_failure(
                "SOURCE_EXACTLY_ONE", "provide exactly one source: prompt or --prd"
            ),
        }
        print(json.dumps(payload, indent=2), file=__import__("sys").stderr)
        return 2
    try:
        if a.prd:
            result = create_target_from_prd(
                Path(a.prd),
                target=a.target,
                out_dir=Path(a.out),
                name=a.name,
                purpose=a.purpose,
                trigger=a.trigger,
                deployment_profile=a.deployment_profile,
            )
        else:
            result = create_target_from_prompt(
                a.prompt,
                target=a.target,
                out_dir=Path(a.out),
                name=a.name,
                purpose=a.purpose,
                trigger=a.trigger,
                deployment_profile=a.deployment_profile,
            )
    except (TargetCompileError, UnicodeDecodeError) as exc:
        code = (
            exc.code if isinstance(exc, TargetCompileError) else "PRD_ENCODING_INVALID"
        )
        message = (
            exc.message
            if isinstance(exc, TargetCompileError)
            else "PRD must be valid UTF-8"
        )
        payload = {
            "schema": "factory.target_compile_error.v1",
            "status": "failed",
            "code": code,
            "marker": "COMPILE_FAILED",
            "message": message,
            "failure": exc.guidance
            if isinstance(exc, TargetCompileError)
            else explain_failure(code, message),
        }
        print(json.dumps(payload, indent=2), file=__import__("sys").stderr)
        return 1
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"target compiled: {result['out_dir']}")
        print(f"kind           : {result['target_kind']}")
        print(f"state          : {result['status']}")
        print(
            f"deploy route   : {result['deployment']['profile']['label']} ({result['deployment']['selected_profile_id']})"
        )
        print(f"deploy approval: {result['deployment']['profile']['approval']}")
        print(f"receipt        : {result['receipt']}")
    return 0


def _run_mvp(a) -> int:
    from .target_compiler import TargetCompileError, create_target_from_prompt

    root = Path(a.root).resolve()
    try:
        result = create_target_from_prompt(
            a.outcome,
            target="web",
            out_dir=root / "my-mvp",
            name=a.name,
            purpose=a.purpose,
            trigger="manual",
        )
    except TargetCompileError as exc:
        payload = {
            "schema": "factory.mvp.error.v1",
            "status": "failed",
            "code": exc.code,
            "marker": "MVP_STARTER_FAILED",
            "message": exc.message,
            "failure": exc.guidance,
        }
        print(
            json.dumps(payload, indent=2)
            if a.json
            else f"MVP starter failed: {exc.code}: {exc.message}",
            file=__import__("sys").stderr,
        )
        return 1
    payload = {
        "schema": "factory.mvp.v1",
        "marker": "MVP_STARTER_CONTAINED",
        "markers": sorted(
            set(
                result["markers"] + ["MVP_STARTER_CONTAINED", "MVP_PROOF_PATH_EXPLICIT"]
            )
        ),
        "status": result["status"],
        "out_dir": result["out_dir"],
        "target_kind": result["target_kind"],
        "name": result["name"],
        "output_map": result["output_map"],
        "output_map_sha256": result["output_map_sha256"],
        "next_proof_commands": result["next_commands"],
        "authority": {
            "execution": False,
            "approval": False,
            "publication": False,
            "deployment": False,
            "signing": False,
            "messaging": False,
            "credential": False,
            "connector": False,
        },
        "claims": result["claims"],
    }
    if a.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("Your local MVP starter is ready.")
        print(f"path       : {payload['out_dir']}")
        print(f"output map : {payload['output_map']}")
        print("next proof :")
        for command in payload["next_proof_commands"]:
            print(f"  {command}")
        print(
            "boundary   : deployment, publication, credentials, connectors, and messages remain unavailable"
        )
    return 0


PROOFSEARCH_COMMAND_GROUP = "proofsearch"
PROOFSEARCH_OWNER = "proof-evidence-maintainers"


def add_proofsearch_parser(sub: Any) -> None:
    """Register proof-search and worklog commands without loading engines."""
    worklog = sub.add_parser(
        "worklog",
        help="draft a local review-required update from one sealed Oracle Contract; never posts externally",
    )
    worklog_sub = worklog.add_subparsers(required=True, dest="worklog_cmd")
    draft = worklog_sub.add_parser(
        "draft", help="write one immutable local proof worklog draft"
    )
    draft.add_argument("--root", default=".")
    draft.add_argument(
        "--contract",
        required=True,
        help="workspace-relative current sealed Oracle Contract",
    )
    draft.add_argument("--out", help="workspace-relative immutable local draft path")
    draft.add_argument("--json", action="store_true")
    verify = worklog_sub.add_parser(
        "verify", help="verify one local proof worklog draft and current Oracle binding"
    )
    verify.add_argument("draft")
    verify.add_argument("--root", default=".")
    verify.add_argument("--json", action="store_true")
    status = worklog_sub.add_parser(
        "status", help="read bounded local proof worklog facts without posting anything"
    )
    status.add_argument("--root", default=".")
    status.add_argument("--json", action="store_true")

    proof = sub.add_parser(
        "proofsearch", help="compare hash-bound repair candidates without applying them"
    )
    proof_sub = proof.add_subparsers(required=True, dest="proofsearch_cmd")
    plan = proof_sub.add_parser(
        "plan", help="seal one graph divergence and its exact proof-impact slice"
    )
    plan.add_argument("--root", default=".")
    plan.add_argument("--baseline", required=True)
    plan.add_argument("--candidate", required=True)
    plan.add_argument("--changed", action="append", required=True)
    plan.add_argument("--out", required=True)
    plan.add_argument("--json", action="store_true")
    evaluate = proof_sub.add_parser(
        "evaluate", help="verify, reject, and rank supplied candidate evidence"
    )
    evaluate.add_argument("request")
    evaluate.add_argument("--root", default=".")
    evaluate.add_argument("--out", required=True)
    evaluate.add_argument("--json", action="store_true")
    verify = proof_sub.add_parser(
        "verify", help="verify one sealed ProofSearch evaluation and its evidence"
    )
    verify.add_argument("evaluation")
    verify.add_argument("--root", default=".")
    verify.add_argument("--json", action="store_true")
    frontier = proof_sub.add_parser(
        "frontier", help="rank or verify the next evidence experiment"
    )
    frontier_sub = frontier.add_subparsers(required=True, dest="frontier_cmd")
    frontier_plan = frontier_sub.add_parser(
        "plan", help="rank the next evidence experiment without executing it"
    )
    frontier_plan.add_argument("request")
    frontier_plan.add_argument("--root", default=".")
    frontier_plan.add_argument("--out", required=True)
    frontier_plan.add_argument("--json", action="store_true")
    frontier_verify = frontier_sub.add_parser(
        "verify", help="verify one sealed evidence frontier"
    )
    frontier_verify.add_argument("frontier")
    frontier_verify.add_argument("--root", default=".")
    frontier_verify.add_argument("--json", action="store_true")


def _run_worklog(args: Any) -> int:
    from .proof_worklog import (
        ProofWorklogError,
        create_proof_worklog,
        proof_worklog_projection,
        verify_proof_worklog,
    )

    root = Path(args.root).resolve()
    try:
        if args.worklog_cmd == "draft":
            result = create_proof_worklog(
                root, Path(args.contract), Path(args.out) if args.out else None
            )
        elif args.worklog_cmd == "verify":
            result = verify_proof_worklog(root, Path(args.draft))
        else:
            result = proof_worklog_projection(root)
        code = (
            0
            if result.get("ok", True) and int(result.get("invalid_count", 0)) == 0
            else 1
        )
    except (
        ProofWorklogError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        result = {
            "schema": "factory.proof-worklog.error.v1",
            "marker": "PROOF_WORKLOG_INPUT_REJECTED",
            "code": getattr(exc, "code", "E_PROOF_WORKLOG_SCHEMA"),
            "message": str(exc),
        }
        code = 2
    print(
        json.dumps(result, indent=2, sort_keys=True),
        file=sys.stderr if code else sys.stdout,
    )
    return code


def _proofsearch_payload(
    args: Any,
    create_plan: Any,
    evaluate: Any,
    plan_frontier: Any,
    verify_frontier: Any,
    verify_evaluation: Any,
) -> dict[str, Any]:
    if args.proofsearch_cmd == "plan":
        return create_plan(
            Path(args.root),
            Path(args.baseline),
            Path(args.candidate),
            args.changed,
            Path(args.out),
        )
    if args.proofsearch_cmd == "evaluate":
        return evaluate(Path(args.root), Path(args.request), Path(args.out))
    if args.proofsearch_cmd == "frontier":
        if args.frontier_cmd == "plan":
            return plan_frontier(Path(args.root), Path(args.request), Path(args.out))
        return verify_frontier(Path(args.root), Path(args.frontier))
    return verify_evaluation(Path(args.root), Path(args.evaluation))


def _proofsearch_error(exc: Exception, frontier_error: type[Exception]) -> int:
    schema = (
        "factory.evidence-frontier.error.v1"
        if isinstance(exc, frontier_error)
        else "factory.proofsearch.error.v1"
    )
    print(
        json.dumps({"schema": schema, "code": exc.code, "message": str(exc)}, indent=2),
        file=sys.stderr,
    )
    return 2


def _print_proofsearch_payload(args: Any, payload: dict[str, Any]) -> None:
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("factory ProofSearch (review only)")
        print("=" * 44)
        print(f"marker : {payload['marker']}")
        if "winner" in payload:
            print(f"winner : {payload['winner'] or 'none'}")
        if "next_experiment" in payload:
            print(f"next evidence : {payload['next_experiment'] or 'none'}")
        if "path" in payload:
            print(f"receipt: {payload['path']}")
        print("apply  : locked")


def _proofsearch_exit_code(args: Any, payload: dict[str, Any]) -> int:
    if args.proofsearch_cmd == "verify" or (
        args.proofsearch_cmd == "frontier" and args.frontier_cmd == "verify"
    ):
        return 0 if payload["valid"] else 1
    return 0


def _run_proofsearch(args: Any) -> int:
    from .evidence_frontier import (
        EvidenceFrontierError,
        plan_evidence_frontier,
        verify_evidence_frontier,
    )
    from .proofsearch import (
        ProofSearchError,
        create_proofsearch_plan,
        evaluate_proofsearch,
        verify_proofsearch_evaluation,
    )

    try:
        payload = _proofsearch_payload(
            args,
            create_proofsearch_plan,
            evaluate_proofsearch,
            plan_evidence_frontier,
            verify_evidence_frontier,
            verify_proofsearch_evaluation,
        )
    except (ProofSearchError, EvidenceFrontierError) as exc:
        return _proofsearch_error(exc, EvidenceFrontierError)
    _print_proofsearch_payload(args, payload)
    return _proofsearch_exit_code(args, payload)


def run_proofsearch(args: Any) -> int:
    """Dispatch proof evidence commands lazily."""
    return _run_worklog(args) if args.cmd == "worklog" else _run_proofsearch(args)
