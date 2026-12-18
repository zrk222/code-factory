import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from factoryline.webmcp import WEBMCP_TOOLS, webmcp_manifest


ROOT = Path(__file__).resolve().parents[1]


def test_webmcp_manifest_is_deterministic_read_only_and_progressive() -> None:
    first = webmcp_manifest()
    second = webmcp_manifest()
    assert first == second
    assert first["marker"] == "FACTORY_WEBMCP_PROGRESSIVE_READ_ONLY"
    assert first["spec_status"] == "draft-community-group-report"
    assert [item["name"] for item in first["tools"]] == [
        item["name"] for item in WEBMCP_TOOLS
    ]
    assert "factory.first_lap_status" in [item["name"] for item in first["tools"]]
    assert "factory.agui_review_events" in [item["name"] for item in first["tools"]]
    assert "factory.deep_audit_status" in [item["name"] for item in first["tools"]]
    assert "factory.runtime_audit_status" in [item["name"] for item in first["tools"]]
    assert "factory.saas_status" in [item["name"] for item in first["tools"]]
    assert "factory.oracle_firewall_status" in [item["name"] for item in first["tools"]]
    assert "factory.atomic_status" in [item["name"] for item in first["tools"]]
    assert "factory.context_efficiency_status" in [
        item["name"] for item in first["tools"]
    ]
    assert "factory.appforge_oracle_status" in [item["name"] for item in first["tools"]]
    assert "factory.appforge_device_reality_status" in [
        item["name"] for item in first["tools"]
    ]
    assert "factory.appforge_release_rehearsal_status" in [
        item["name"] for item in first["tools"]
    ]
    assert "factory.appforge_native_surface_status" in [
        item["name"] for item in first["tools"]
    ]
    assert "factory.appforge_surface_matrix_status" in [
        item["name"] for item in first["tools"]
    ]
    assert "factory.appforge_mobile_evidence_status" in [
        item["name"] for item in first["tools"]
    ]
    assert "factory.appforge_storefront_story_status" in [
        item["name"] for item in first["tools"]
    ]
    assert "factory.jetbrains_handshake_status" in [
        item["name"] for item in first["tools"]
    ]
    assert all(
        item["inputSchema"]["additionalProperties"] is False for item in first["tools"]
    )
    assert all(
        item["annotations"] == {"readOnlyHint": True, "untrustedContentHint": True}
        for item in first["tools"]
    )
    assert all(value is False for value in first["authority"].values())


def test_audit_webmcp_registration_and_projection_in_node_vm() -> None:
    node = shutil.which("node")
    assert node, "Node.js is required to verify the actual browser registration code"
    html = (ROOT / "factoryline" / "graph_ops.html").read_text(encoding="utf-8")
    assert "const setText=(id,text)=>{byId(id).textContent=String(text);};" in html
    names_start = html.index("    const WEBMCP_TOOL_NAMES=")
    names_end = html.index("\n", names_start)
    names = html[names_start:names_end]
    start = html.index("    const webmcpUnavailable=")
    end = html.index("    async function registerMobileEvidenceWebMcp()", start)
    source = html[start:end]
    render_start = html.index("    function renderControlPlane(payload){")
    render_end = html.index("    function renderAgenticControl(payload){", render_start)
    source += html[render_start:render_end]
    script = f"""
const assert = require('assert');
const vm = require('vm');
const registered = [];
const messages = [];
const ui = {{}};
const document = {{modelContext: {{registerTool: async (tool) => registered.push(tool)}}}};
const setText = (id, value) => {{ui[id] = value; messages.push(value)}};
const context = {{assert, registered, messages, document, setText, ui, byId: () => null, latestGraphOpsPayload: null}};
const checks = {json.dumps(names)} + '\\n' + {json.dumps(source)} + '\\n' + `(async () => {{
  await registerFactoryWebMcp();
  assert.strictEqual(JSON.stringify(registered.map((tool) => tool.name)), JSON.stringify(WEBMCP_TOOL_NAMES));
  assert.strictEqual(registered.length, WEBMCP_TOOL_NAMES.length);
  const deepTool = registered.find((tool) => tool.name === 'factory.deep_audit_status');
  const runtimeTool = registered.find((tool) => tool.name === 'factory.runtime_audit_status');
  assert(deepTool && runtimeTool);
  for (const tool of registered) {{
    assert.strictEqual(tool.annotations.readOnlyHint, true);
    assert.strictEqual(tool.annotations.untrustedContentHint, true);
    assert.strictEqual(tool.inputSchema.additionalProperties, false);
  }}
  const unavailable = await deepTool.execute({{}});
  assert.strictEqual(unavailable.marker, 'FACTORY_WEBMCP_DATA_UNAVAILABLE');
  for (const invalid of [null, [], 'malformed', 1]) {{
    latestGraphOpsPayload = {{deep_audit: invalid, mission_control: {{evidence: {{runtime_assurance: invalid}}}}}};
    assert.strictEqual((await deepTool.execute({{}})).marker, 'FACTORY_WEBMCP_DATA_UNAVAILABLE');
    assert.strictEqual((await runtimeTool.execute({{}})).marker, 'FACTORY_WEBMCP_DATA_UNAVAILABLE');
  }}
  latestGraphOpsPayload = {{
    deep_audit: {{state: 'READY_FOR_HUMAN_REVIEW', chains: [{{finding_id: 'private-finding', source: 'C:/private/source.py',
      receipt_path: 'C:/private/receipt.json', repair_command: 'private repair'}}], receipt_sha256: 'a'.repeat(64), authority: 'none'}},
    mission_control: {{evidence: {{runtime_assurance: {{schema: 'factory.runtime-audit-status.v1',
      state: 'READY_FOR_HUMAN_REVIEW', lanes: Array.from({{length: 6}}, () => ({{lane_id: 'private-lane', state: 'PASS', repair_command: 'private repair'}})),
      receipt_sha256: 'c'.repeat(64), candidate_sha256: 'd'.repeat(64), authority: 'none'}}}}}}
  }};
  const deep = await deepTool.execute({{}});
  const runtime = await runtimeTool.execute({{}});
  assert.strictEqual(deep.state, 'READY_FOR_HUMAN_REVIEW');
  assert.strictEqual(deep.finding_count, null);
  assert.strictEqual(deep.chain_count, 1);
  assert.strictEqual(deep.candidate_sha256, null);
  assert.strictEqual(runtime.state, 'READY_FOR_HUMAN_REVIEW');
  assert.strictEqual(runtime.finding_count, null);
  assert.strictEqual(runtime.lane_count, 6);
  assert.strictEqual(runtime.receipt_sha256, 'c'.repeat(64));
  assert.strictEqual(runtime.candidate_sha256, 'd'.repeat(64));
  for (const result of [deep, runtime]) {{
    assert.strictEqual(JSON.stringify(Object.keys(result).sort()),
      JSON.stringify(['authority','candidate_sha256','chain_count','claim_boundary','finding_count','lane_count','marker','receipt_sha256','state','tool'].sort()));
    assert(Object.values(result.authority).every((value) => value === false));
    assert(!JSON.stringify(result).includes('private'));
    assert(!JSON.stringify(result).includes('repair'));
    assert(!JSON.stringify(result).includes('source.py'));
  }}
  assert.strictEqual(deep.receipt_sha256, 'a'.repeat(64));
  latestGraphOpsPayload = {{
    deep_audit: {{state: 'EXECUTE', finding_count: -1, chains: [{{}}], receipt_sha256: 'A'.repeat(64), candidate_sha256: 'b'.repeat(63)}},
    mission_control: {{evidence: {{runtime_assurance: {{state: 'PASS', finding_count: Number.POSITIVE_INFINITY,
      lanes: [{{}}], receipt_sha256: 'g'.repeat(64), candidate_sha256: null}}}}}}
  }};
  const invalidDeep = await deepTool.execute({{}});
  const invalidRuntime = await runtimeTool.execute({{}});
  assert.strictEqual(invalidDeep.state, 'UNKNOWN');
  assert.strictEqual(invalidDeep.finding_count, null);
  assert.strictEqual(invalidDeep.receipt_sha256, null);
  assert.strictEqual(invalidDeep.candidate_sha256, null);
  assert.strictEqual(invalidRuntime.state, 'UNKNOWN');
  assert.strictEqual(invalidRuntime.finding_count, null);
  assert.strictEqual(invalidRuntime.receipt_sha256, null);
  assert.strictEqual(invalidRuntime.candidate_sha256, null);
  const label = 'Review <script>' + 'x'.repeat(300);
  latestGraphOpsPayload = {{graph_sha256: 'e'.repeat(64), recommendation: 'legacy', mission_control: {{state: 'review_required',
    human_control_plane: {{next_action: 'old human action'}}, daily_action: {{schema: 'factory.daily-action.v1', evidence_state: 'review_required',
      audit_state: 'PLAN_ONLY', execution: 'NOT_RUN', proof_counts: {{RUN: 1, REUSE: 2, SKIP: 3, BLOCK: 0}},
      primary_action: {{id: 'private-id', label, command: 'C:/private/secret'}}, private_status: 'private'}}}}}};
  renderControlPlane(latestGraphOpsPayload);
  const next = boundedNextAction();
  assert.strictEqual(ui['control-plane-next'], label.slice(0, 256));
  assert.strictEqual(next.recommendation, ui['control-plane-next']);
  assert.deepStrictEqual(Object.keys(next.daily_action).sort(), ['audit_state','evidence_state','execution','primary_action','proof_counts'].sort());
  assert.deepStrictEqual(next.daily_action.proof_counts, {{RUN: 1, REUSE: 2, SKIP: 3, BLOCK: 0}});
  assert(!JSON.stringify(next).includes('private') && !JSON.stringify(next).includes('command'));
  assert(Object.values(next.authority).every((value) => value === false));
  const daily = latestGraphOpsPayload.mission_control.daily_action;
  for (const proof_counts of [null, [], {{RUN: Infinity, REUSE: 0, SKIP: 0, BLOCK: 0}}]) {{ daily.proof_counts = proof_counts; assert.strictEqual(boundedDailyAction(latestGraphOpsPayload), null); }}
  daily.proof_counts = {{RUN: 1, REUSE: 2, SKIP: 3, BLOCK: 0}}; daily.evidence_state = 'PRIVATE';
  assert.strictEqual(boundedDailyAction(latestGraphOpsPayload), null);
  latestGraphOpsPayload = {{mission_control: {{human_control_plane: {{next_action: 'old human action'}}, daily_action: {{primary_action: {{label: 'ignored'}}}}}}, recommendation: 'legacy'}};
  renderControlPlane(latestGraphOpsPayload);
  assert.strictEqual(ui['control-plane-next'], 'old human action');
  assert.strictEqual(boundedNextAction().recommendation, 'legacy');
  const modern=[];
  globalThis.toolManager={{registerTool:async tool=>modern.push(tool)}};
  await registerFactoryWebMcp();
  assert.deepStrictEqual(modern.map(t=>t.name),WEBMCP_TOOL_NAMES);
  assert(modern.every(t=>t.naturalLanguageProperties.outputSchema.type==="object"));
  await assert.rejects(modern[0].execute({{path:"private"}}));
  latestGraphOpsPayload=null;
  assert.strictEqual((await modern[0].execute({{}})).marker,"FACTORY_WEBMCP_DATA_UNAVAILABLE");
  globalThis.testOutcome = {{registered: registered.length, projections: 2, unavailable: 8, all_authority_false: true}};
}})()`;
(async () => {{ await vm.runInNewContext(checks, context, {{timeout: 5000}}); console.log(JSON.stringify(context.testOutcome)); }})()
  .catch((error) => {{ console.error(error); process.exitCode = 1; }});
"""
    artifact_dir = ROOT / ".factory" / "mcp-refresh"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".cjs", encoding="utf-8", dir=artifact_dir, delete=False
    ) as node_script:
        node_script.write(script)
        script_path = Path(node_script.name)
    try:
        result = subprocess.run(
            [node, str(script_path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
    finally:
        script_path.unlink(missing_ok=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "registered": 17,
        "projections": 2,
        "unavailable": 8,
        "all_authority_false": True,
    }


def test_live_jev_report_is_advisory_bounded_and_invalidated(tmp_path, monkeypatch):
    from factoryline.live_activity import live_view_snapshot

    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)

    def snapshot():
        return live_view_snapshot(tmp_path)["jev"]

    assert snapshot() is None
    path = tmp_path / ".factory/jev/actionability-report.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    trial = dict(
        schema="factory.jev-experimental-trial.v1",
        model="typesafe-ai/jev",
        mode="live",
        state="INCOMPLETE",
        authority=dict(
            experimental=True, release=False, approval=False, scanner_override=False
        ),
        metrics=dict(total=2, decided=1, unresolved=1),
        results=[
            dict(prediction=True, advisory_label="ACTIONABLE", source="private"),
            dict(prediction=None, advisory_label="INSUFFICIENT_EVIDENCE"),
        ],
    )
    # An existing report can have distinct creation and change times on Windows.
    path.write_text("pending")
    path.write_text(json.dumps(trial))
    result = snapshot()
    assert result == {
        "state": "INCOMPLETE",
        "actionable": 1,
        "other": 0,
        "unresolved": 1,
    }
    assert snapshot() == result
    link = tmp_path / "second-name.json"
    link.hardlink_to(path)
    assert snapshot() == {"state": "UNAVAILABLE"}
    link.unlink()
    assert snapshot() == result
    path.write_text(json.dumps({**trial, "mode": "dry_run", "state": "NOT_RUN"}))
    assert snapshot() == {"state": "UNAVAILABLE"}
    dry = dict(
        trial,
        mode="dry_run",
        state="NOT_RUN",
        metrics=dict(total=1, decided=0, unresolved=1),
        results=[
            dict(
                status="not_run",
                admission="not_run",
                prediction=None,
                advisory_label="INSUFFICIENT_EVIDENCE",
            )
        ],
    )
    path.write_text(json.dumps(dry))
    assert snapshot() == {"state": "NOT_RUN"}
    for bad in (
        {"state": "MEASURED_TRIAL"},
        {"authority": {"approval": True}},
        {"metrics": {}},
        {"results": [{}]},
        {"mode": "dry_run"},
        {"model": "private"},
    ):
        path.write_text(json.dumps({**trial, **bad}))
        assert snapshot() == {"state": "UNAVAILABLE"}
    trial["results"][1].update(prediction=False, advisory_label="NOT_ACTIONABLE")
    trial["metrics"].update(decided=2, unresolved=0)
    trial.update(state="ADVISORY_REVIEW")
    path.write_text(json.dumps(trial))
    assert snapshot() == {
        "state": "ADVISORY_REVIEW",
        "actionable": 1,
        "other": 1,
        "unresolved": 0,
    }
    path.write_text("[" * 1100)
    assert snapshot() == {"state": "UNAVAILABLE"}
    path.write_text(" " * 1048577)
    assert snapshot() == {"state": "UNAVAILABLE"}
    path.unlink()
    assert snapshot() is None


def test_live_jev_cli_isolates_app_and_thread_reports(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from factoryline import cli_audit, live_activity

    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.setattr(cli_audit, "_jev_node", lambda: "node")
    root = tmp_path.resolve()
    (root / "cases.json").write_text("[]")
    args = SimpleNamespace(cases="cases.json", out=None, timeout_ms=1000, live=False)

    def target():
        argv = cli_audit._jev_review_command(args, root)["argv"]
        return Path(argv[argv.index("--out") + 1])

    shared = target()
    assert shared == root / ".factory/jev/actionability-report.json"
    shared.parent.mkdir(parents=True)
    shared.write_text("{}")
    with live_activity.app_scope("project-private"):
        assert live_activity._jev_advisory(root) is None
        app = target()
        app.write_text("{}")
        assert live_activity._jev_advisory(root) == {"state": "UNAVAILABLE"}
        monkeypatch.setenv("T3CODE_THREAD_ID", "thread-private")
        first = target()
        assert live_activity._jev_advisory(root) is None
        first.write_text("{}")
        monkeypatch.setenv("T3CODE_THREAD_ID", "other-private")
        assert live_activity._jev_advisory(root) is None
        paths = {shared, app, first, target()}
        assert len(paths) == 4 and all(p.parent == shared.parent for p in paths)
        assert all("private" not in p.name for p in paths)
        args.out = "custom.json"
        assert target() == root / args.out


def test_live_studio_jev_handoff_resumes_only_the_same_app_and_thread(
    tmp_path, monkeypatch, capsys
):
    from factoryline import cli_studio, live_activity

    monkeypatch.delenv("T3CODE_THREAD_ID", raising=False)
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    observed = []

    def discover(root, directory):
        assert root == tmp_path.resolve()
        name = live_activity.jev_report_name()
        assert name == f"actionability-report{directory.name.removeprefix('live')}.json"
        observed.append(name)
        return "http://127.0.0.1:4321/activity"

    monkeypatch.setattr(cli_studio, "_attach_activity", discover)
    before = live_activity.jev_report_name()
    assert before == "actionability-report.json"
    keys = []
    for app, thread in (("one", "a"), ("two", "a"), ("one", "b"), ("one", "a")):
        monkeypatch.setenv("T3CODE_THREAD_ID", "private-thread-" + thread)
        outer = live_activity.jev_report_name()
        argv = ["--attach", "--root", str(tmp_path), "--json", "--no-browser"]
        assert (
            cli_studio.attach_studio([*argv, "--app", "private-" + app], None, "codex")
            == 0
        )
        assert live_activity.jev_report_name() == outer != before
        packet = json.loads(capsys.readouterr().out)
        assert packet["read_only"] and packet["presentation_requested"] is None
        assert "private-" not in json.dumps(packet) + observed[-1]
        keys.append((packet["workspace_sha256"], observed[-1]))
    for ids in zip(*keys):
        assert len(set(ids)) == 3 and ids[0] == ids[-1]


def test_live_webmcp_read_only_revisions_and_freshness():
    from factoryline.live_activity import viewer_template

    source = viewer_template("studio_live.html", "fixture")
    block = source[
        source.index("    let agentFrameAt") : source.index(
            '    agentGo.addEventListener("click"'
        )
    ]
    block += source[
        source.index('    pilotCheck.addEventListener("click"') : source.index(
            "    function paintRunProgress"
        )
    ]
    card = (ROOT / "docs/assets/first-proof-demo-proof-card.json").read_text("utf-8")
    assert webmcp_manifest()["live_tools"][0]["name"] == "factory.live_status"
    script = (
        r"""
const assert=require('node:assert/strict');
let now=50, hidden=false, paused=false, failures=0, scopePending=false, isActive=false, scopePoll=50;
const performance={now:()=>now}, document={get hidden(){return hidden}}, window={};
const cards=[{dataset:{brick:"hsf",state:"complete"}},{dataset:{brick:"factory",state:"running",openError:"true"}}];
for (const brick of ['specline','forge','prestige','appforge','redteam']) cards.push({dataset:{brick,state:"idle"}});
let latestLive={daily_check:{verdict:"PASS",receipt_bound:true,receipt_sha256:"a".repeat(64)},jev:{state:"INCOMPLETE",actionable:1,other:2,unresolved:1,source:"private"}};
let scopeData={receipt:"a".repeat(64),state:"match"};
const agentPanel={open:false}, agentStatus={},agentSummary={},agentCopy={},agentResult={};
let submit, finish, requestingCheck=false, checkGeneration=0, idleTag, timer;
const pilotCheck={addEventListener:(_,fn)=>submit=fn}, token='fixture';
const transitions=[];
const stopStream=()=>transitions.push("stop"),startStream=()=>transitions.push("start");
const paintRetry=()=>{},pollSignal=()=>{},announce=()=>{},poll=()=>{};
const fetch=()=>new Promise(resolve=>finish=resolve);
const recorded=[];
window.toolManager={registerTool:async tool=>recorded.push(tool)};
"""
        + block
        + r"""
(async()=>{
 await registerLiveAgent();
 const [tool]=recorded;
 const tag="a".repeat(64), pulse=`: unchanged "${tag}"`;
 assert.equal(confirmsFrame(pulse,tag),true);
 for(const id of [undefined,null,"","b".repeat(64),"short"]) assert(!confirmsFrame(pulse,id));
 for(const msg of [": busy",": keepalive",pulse+" extra",pulse+"\ndata: {}"]) assert(!confirmsFrame(msg,tag));
 const read=async(name,args={})=>recorded.find(t=>t.name==="factory."+name).execute(args);
 assert.equal(tool.name,'factory.live_status');
 assert(tool.naturalLanguageProperties.annotations.readOnlyHint);
 assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 agentFrameAt=now;
 const first=await tool.execute({});
 assert.equal(first.verdict,null);
 assert.equal(first.next,'REVIEW_ISSUES');
 assert.equal(first.jev.unresolved,1);
 assert(!JSON.stringify(first).includes("private"));
 assert.equal((await tool.execute({since:first.revision})).state,'UNCHANGED');
 cards[1].dataset.openError="false";cards[1].dataset.state="complete";
 assert.equal((await tool.execute({})).verdict,'PASS');
 assert.equal((await tool.execute({since:first.revision})).next,'REVIEW_JEV');
 const beforeRetry=await tool.execute({});
 const cap=()=>read("capabilities");
 const q=async(name,args={})=>read(name,{ticket:(await cap()).ticket,...args});
 const rights=await cap();
 assert.equal(rights.tools.length,8);
 assert(rights.tools.every(t=>pinOK(t.schema_sha256)));
 assert(Object.values(rights.grants).every(v=>!v));
 const ticket=rights.ticket;
 const check=latestLive.daily_check;
 check.evidence={total:2,files:4,omitted:0,items:[
   {severity:"HIGH",lane:"static",baseline:"accepted",reviewable_fix:true},
   {severity:"HIGH",lane:"pattern",baseline:"unknown",reviewable_fix:null}],
   gaps:[{file:3,reason:"Missing evidence"}]};
 const list=await read("findings",{ticket,severity:"HIGH",lane:"static",baseline:"accepted"});
 assert.equal(list.rows.length,1);
 assert.equal(list.rows[0].reviewable_fix,true);
 assert.equal((await read("coverage",{ticket})).state,"STALE_TICKET");
 assert.equal((await q("coverage")).rows[0].file,3);
 assert.equal((await q("prepare",{kind:"waiver"})).human_required,true);
 await assert.rejects(read("findings",{ticket,execute:true}));
 await assert.rejects(read("findings",{ticket,offset:-1}));
 const oldEvidence=await cap();
 check.evidence_revision="c".repeat(64);
 assert.equal((await read("coverage",{ticket:oldEvidence.ticket})).state,"STALE_TICKET");
 const recordedReads=readJournal.length;
 const originalHash=hashRead;
 const cancel=new AbortController();
 hashRead=async value=>{cancel.abort();return originalHash(value)};
 await assert.rejects(tool.execute({}, {signal:cancel.signal}));
 assert.equal(readJournal.length,recordedReads);
 hashRead=async value=>{check.evidence_revision="d".repeat(64);return originalHash(value)};
 assert.equal((await tool.execute({})).state,"UNAVAILABLE");
 assert.equal(readJournal.length,recordedReads);
 hashRead=async value=>{permissionEpoch+=2;return originalHash(value)};
 assert.equal((await tool.execute({})).state,"UNAVAILABLE");
 assert.equal(readJournal.length,recordedReads);
 hashRead=originalHash;
 const stale=await cap();
 check.thread_state="match";check.thread_checkpoint="e".repeat(64);
 assert.equal((await read("coverage",{ticket:stale.ticket})).state,"STALE_TICKET");
 assert.equal((await tool.execute({})).checkpoint_sha256,check.thread_checkpoint);
 check.thread_state="unverified";
 assert.equal((await tool.execute({})).verdict,null);
 assert.equal((await q("coverage")).state,"UNAVAILABLE");
 delete check.thread_state;delete check.thread_checkpoint;
 latestLive.operations=[{brick:"factory",action:"check",verdict:"BLOCK",receipt_sha256:"d".repeat(64),
    retry_receipt_sha256:"a".repeat(64),resolved:true},{brick:"factory",action:"check",verdict:"PASS",receipt_sha256:"b".repeat(64)}];
 assert.equal((await q("timeline")).events[0].retry,"a".repeat(64));
 assert.equal((await q("scan.delta")).previous,"b".repeat(64));
 const card=__OFFLINE_CARD__;
 assert.equal((await q("proof.verify",{card})).integrity,"MATCH");
 assert.equal((await q("proof.verify",{card:{...card,headline:"changed"}})).integrity,"INVALID");
 assert(!JSON.stringify(readJournal).includes(card.headline));
 assert.equal(readJournal.at(-1).previous,readJournal.at(-2).sha256);
 enabledReads.delete("factory.findings");
 assert.equal((await q("findings")).state,"UNAVAILABLE");
 enabledReads.add("factory.findings");
 globalThis.location={protocol:"https:",hostname:"outside.invalid"};
 assert.equal((await tool.execute()).state,"UNAVAILABLE");
 delete globalThis.location;
 assert.equal(finish,undefined);
 const earlyPoll=agentEpoch;
 const pending=submit();
 const concurrentPoll=agentEpoch;
 assert.deepEqual(transitions,["stop"]);
 assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 bindAgentFrame(earlyPoll);
 assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 finish({status:409});
 await pending;
 assert.deepEqual(transitions,["stop","start"]);
 bindAgentFrame(concurrentPoll);
 assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 bindAgentFrame(earlyPoll);
 assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 bindAgentFrame(agentEpoch);
 const afterRetry=await tool.execute({since:beforeRetry.revision});
 assert.equal(afterRetry.verdict,'PASS');
 assert.notEqual(afterRetry.revision,beforeRetry.revision);
 scopeData.impact={dependencies:1};
 latestLive.daily_check.binding={base_commit:"b".repeat(40)};
 const deps=await tool.execute({});
 assert.equal(deps.next,"REVIEW_DEPENDENCIES");
 assert.equal(deps.verdict,null);
 assert(!JSON.stringify(deps).includes("b".repeat(40)));
 latestLive.daily_check.dependency_check="BLOCK";
 assert.equal((await tool.execute({})).verdict,"BLOCK");
 latestLive.daily_check.dependency_check="PASS";
 assert.equal((await tool.execute({})).verdict,"PASS");
 latestLive.assistant={state:"CHECKING"};
 assert.equal((await tool.execute({})).next,"WAIT");
 latestLive.assistant=null;
 scopePoll=now-16000;
 assert.equal((await tool.execute({})).verdict,null);
 scopePoll=now;
 scopeData.impact={};
 const spare=cards.pop();
 assert.equal((await tool.execute({})).verdict,null);
 cards.push(spare);spare.dataset.state="unrecognized";
 assert.equal((await tool.execute({})).verdict,null);
 spare.dataset.state="idle";
 scopeData.receipt=latestLive.daily_check.receipt_sha256="invalid";
 assert.equal((await tool.execute({})).verdict,null);
 scopeData.receipt=latestLive.daily_check.receipt_sha256="a".repeat(64);
 latestLive.assembly={status:"waiting_for_human"};
 assert.equal((await tool.execute({})).next,'HUMAN_CHECKPOINT');
 latestLive.assembly=null;
 latestLive.daily_check.verdict="BLOCK";
 assert.equal((await tool.execute({})).next,'REVIEW_CHECK');
 latestLive.jev=null;
 latestLive.daily_check.verdict="PASS";
 assert.equal((await tool.execute({})).next,'REVIEW_PROOF');
 isActive=true;
 assert.equal((await tool.execute({})).next,'WAIT');
 isActive=false;
 scopeData.state="changed";
 assert.equal((await tool.execute({})).verdict,null);
 latestLive.daily_check.verdict="private";
 assert(!JSON.stringify(await tool.execute({})).includes("private"));
 await assert.rejects(tool.execute({write:true}));
 await assert.rejects(tool.execute({}, {signal:AbortSignal.abort()}));
 const beforePause=await tool.execute({});
 paused=true;assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 paused=false;assert.equal((await tool.execute({since:beforePause.revision})).state,'READY');
 paused=false; hidden=true;assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 hidden=false; failures=1;assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 failures=0;now+=6000;assert.equal((await tool.execute({})).state,'UNAVAILABLE');
 delete window.toolManager;
 document.modelContext={registerTool:async tool=>recorded.push(tool)};
 await registerLiveAgent();
 assert.equal(recorded.length,liveReads.length*2);
 allowance=0;
 assert.equal((await tool.execute()).state,"LIMIT");
 assert(recorded.slice(liveReads.length).every(t=>t.annotations.readOnlyHint));
})().catch(error=>{console.error(error);process.exitCode=1});
"""
    )
    script = script.replace("__OFFLINE_CARD__", card)
    result = subprocess.run(
        ["node", "-"], input=script, text=True, capture_output=True, timeout=12
    )
    assert result.returncode == 0, result.stderr


def test_review_convergence_webmcp_is_registered_as_read_only_snapshot_tool() -> None:
    html = (Path(__file__).parents[1] / "factoryline" / "graph_ops.html").read_text(
        encoding="utf-8"
    )
    assert "boundedReviewConvergenceStatus" in html
    assert '"factory.audit_convergence_status"]' in html
    assert '"factory.audit_convergence_status":boundedReviewConvergenceStatus' in html
    assert "WEBMCP_TOOL_NAMES.length+1" in html
    assert "no message was sent" in html


def test_webmcp_index_keeps_hints_and_drops_untrusted_fields(tmp_path):
    from factoryline.webmcp import compact_review, read_review, scan_index

    secret = "private-value"
    fid = "b" * 64
    row = dict(
        severity="HIGH",
        finding_id=fid,
        code="SECURITY_UNSAFE_YAML",
        path=secret,
        summary=secret,
    )
    scan = dict(
        static_security=dict(findings=[row], sources=[dict(path=secret, bytes=12)]),
        fast_checks=dict(findings=[dict(row, finding_id="d" * 64)]),
        gate=dict(
            baseline={"path": secret},
            accepted_findings=[dict(finding_id=fid, reason=secret)],
        ),
    )
    index = scan_index(scan, tmp_path, lambda *_: [{"fid": fid}])
    compact = compact_review(
        dict(
            review_index=index,
            file_policy=dict(files=[dict(path=secret, reason_code="limit")]),
        )
    )
    result = read_review(compact, {"limit": "Too large"})
    assert secret not in str(result) and secret not in str(index)
    first, second = result["items"]
    assert (
        first["baseline"] == "accepted"
        and first["reviewable_fix"]
        and "safe_load" in first["fix_hint"]
    )
    assert second["baseline"] == "unknown" and second["evidence_class"] == "heuristic"
    assert result["gaps"] == [{"file": 1, "reason": "Too large"}]
    compact["items"][0][0] = secret
    assert read_review(compact, {"limit": "Too large"}) is None


def test_live_t3_rewind_removes_queryable_check(tmp_path, monkeypatch):
    from factoryline import live_activity as live, compat_sha

    monkeypatch.setenv("T3CODE_THREAD_ID", "private-thread")
    monkeypatch.delenv("FACTORY_LIVE_APP", raising=False)
    monkeypatch.setattr(live, "_DIRECT", type(live._DIRECT)("test", default=None))
    directory = live.live_directory(tmp_path, create=True)

    def start(action):
        op = live.LiveOperation(directory, "factory", action, "terminal")
        op.record(status="running")
        monkeypatch.setenv("FACTORY_LIVE_OPERATION", op.path.name)
        return op

    def observe(generation):
        op = start("first-proof")
        live.record_live_checkpoint(
            tmp_path,
            dict(
                thread_id="private-thread",
                generation=generation,
                candidate_commit="a" * 40,
            ),
        )
        op.record(status="finished", exit_code=0)

    observe("before")
    op = start("check")
    report = dict(
        schema="factory.check.v1",
        scope="staged",
        task=None,
        verdict="PASS",
        elapsed_ms=1,
        lanes=[dict(lane="scan", review_index={"items": [], "total": 0})],
        snapshot=dict(base="a" * 40, change_sha256="b" * 64),
    )
    report["receipt_sha256"] = compat_sha(report)
    live.record_daily_check(tmp_path, report)
    op.record(status="finished", exit_code=0)

    def read():
        return live.live_view_snapshot(tmp_path)["daily_check"]

    assert read()["thread_state"] == "match" and read()["evidence"]["total"] == 0
    assert "private-thread" not in str(read())
    pending = start("first-proof")
    cp = dict(
        thread_id="private-thread", generation="before", candidate_commit="a" * 40
    )
    live.record_live_checkpoint(tmp_path, cp)
    assert (
        read()["thread_state"] == "unverified"
        and live._latest_checkpoint(directory) is None
    )
    pending.record(status="finished", exit_code=2)
    assert (
        read()["thread_state"] == "unverified"
        and live._latest_checkpoint(directory) is None
    )
    observe("before")
    assert read()["thread_state"] == "match"
    observe("after")
    assert read()["thread_state"] == "unverified" and "evidence" not in read()


def test_webmcp_unknown_fix_and_malformed_coverage_do_not_claim_success(tmp_path):
    from factoryline.webmcp import compact_review, read_review, scan_index

    def unavailable(*args):
        raise OSError("private detail")

    empty = scan_index({}, tmp_path, unavailable)
    assert empty == {"total": 0, "items": []}
    assert compact_review({}) is None
    static = dict(findings=[dict(finding_id="e" * 64, path="file.py")])
    for size in (40, 262145):
        static["sources"] = [dict(path="file.py", bytes=size)]
        data = scan_index({"static_security": static}, tmp_path, unavailable)
        compact = compact_review({"review_index": data})
        entry = read_review(compact, {})["items"][0]
        assert entry["reviewable_fix"] is None and entry["baseline"] == "unknown"
        assert "private" not in str(entry)
    for invalid in (
        None,
        dict(compact, files=True),
        dict(compact, total=3),
        dict(compact, gaps={"limit": [1]}),
    ):
        assert read_review(invalid, {"limit": "bounded"}) is None
    compact["items"][0][2] = "secret"
    assert read_review(compact, {}) is None
