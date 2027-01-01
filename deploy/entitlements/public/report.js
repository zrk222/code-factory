"use strict";
const el = id => document.getElementById(id);
const note = text => { el("status").textContent = text; };
const fromStripe = new URLSearchParams(location.hash.slice(1)).get("session");
history.replaceState(null, "", location.pathname);
let selected, checkout, generation = 0;
const severity = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"];
function plan(scan) {
  const meta = scan?.schema === "factory.meta.audit.v1";
  const array = v => Array.isArray(v) ? v : [];
  const text = v => typeof v === "string" ? v.trim() : "";
  if (meta ? (!scan.outcomes || !Array.isArray(scan.findings) || !Object.keys(scan.outcomes).length)
    : (scan?.schema !== "factory.repo-scan.v1" || !text(scan.state) ||
       !Array.isArray(scan.fast_checks?.findings) || !Array.isArray(scan.static_security?.findings)))
    throw Error("Unsupported summary");
  const findings = meta ? scan.findings : [...scan.static_security.findings,...scan.fast_checks.findings];
  const priorities = findings.map(f => {
    const level = text(f.severity).toUpperCase();
    const rank = severity.indexOf(level);
    const title = text(f.title)||text(f.message)||text(f.rule_id)||"Review finding";
    const path = text(f.path)||text(f.file);
    const where = path ? path + (Number.isInteger(f.line) ? ":" + f.line : "") : text(f.lane);
    const fix = text(f.resolution)||text(f.remediation)||text(f.fix_hint)||
      "Reproduce this finding, add a regression test, then rerun the affected check.";
    return {priority:rank < 0 ? 2 : rank,level:level||"REVIEW",title,where,fix};
  }).sort((a,b)=>a.priority-b.priority);
  const lanes = meta ? Object.entries(scan.outcomes).map(([measurement_id,state])=>({measurement_id,state}))
    : array(scan.deep_audit?.lanes);
  const gaps = lanes.filter(l=>!["PASS","CLEAN","NOT_APPLICABLE","OK"].includes(l.state))
    .map(l=>[text(l.measurement_id),text(l.state),text(l.next_action)].filter(Boolean).join(" · "));
  if (!lanes.length) gaps.push("No lane details supplied. Verify coverage before release.");
  const urgent = priorities.filter(f=>f.priority<2).length;
  const state = meta ? text(scan.outcomes.full_depth)||"UNKNOWN" : scan.state;
  const scope = meta ? [text(scan.repository),text(scan.commit_sha)].filter(Boolean).join(" · ") :
    "Scan " + (text(scan.scan_sha256).slice(0,12)||"without identifier");
  const next = urgent ? "Resolve "+urgent+" critical or high findings first. Test the affected paths before rechecking coverage."
    : gaps.length || state !== "PASS" || scan.gate?.decision === "BLOCK" ? "Review outstanding checks and the original verdict before making a release decision."
    : "Review residual risk and run integration checks on this exact revision before release.";
  return {schema:"factory.launch-plan.v1",scope,state,gate:text(scan.gate?.decision),next,priorities,gaps,
    actions:array(scan.next_actions).map(text).filter(Boolean),limits:array(meta ? scan.coverage : scan.evidence_limits).map(text).filter(Boolean)};
}
async function hash(data) {
  const raw = await crypto.subtle.digest("SHA-256",data);
  return Array.from(new Uint8Array(raw),n=>n.toString(16).padStart(2,"0")).join("");
}
function retrieve() {
  el("return").open = true;
  el("pay").hidden = true;
}
if (fromStripe) {
  retrieve();
  el("session").value = fromStripe;
  note("Save your reference now. Select the same file and enter your checkout email to retrieve the report.");
}
el("recover").onclick = retrieve;
el("return").ontoggle = () => { el("pay").hidden = el("return").open || !!fromStripe; };
function ready() { el("pay").disabled = !checkout || !selected; }
fetch("/report",{cache:"no-store",signal:AbortSignal.timeout(12000)}).then(r=>r.json()).then(o=>{
  if (o.amount_cents !== 2900 || o.currency !== "usd" || !/^https:\/\/buy\.stripe\.com\/[a-zA-Z0-9]+$/.test(o.checkout)) throw Error();
  checkout=o.checkout; ready();
}).catch(()=>{if (!fromStripe) note("New orders are unavailable. Paid reports can still be retrieved below.");});
el("file").onchange = async () => {
  const turn = ++generation;
  selected=null; ready();
  el("report").hidden=true;
  el("results").replaceChildren();
  el("preview").textContent="Checking your file locally…";
  const file=el("file").files[0];
  try {
    if (!file || file.size>20*1024*1024) throw Error();
    const bytes=await file.arrayBuffer();
    const report=plan(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes)));
    const summary_sha256=await hash(bytes);
    const report_sha256=await hash(new TextEncoder().encode(JSON.stringify(report)));
    if(turn!==generation) return;
    selected={report,summary_sha256,report_sha256};
    el("preview").textContent=[report.state,report.priorities.length+" findings",report.gaps.length+" checks to review"].join(" · ");
    note(checkout||el("return").open ? "Keep the exact file. Your first download binds this order to it." : "Waiting for checkout availability.");
    ready();
  } catch {
    if(turn===generation) el("preview").textContent="Choose a valid Code Factory scan or Audit Evidence JSON file up to 20 MiB. No payment was made.";
  }
};
el("pay").onclick=()=>{if(selected && checkout){el("pay").disabled=true;location.assign(checkout);}};
window.addEventListener("pageshow",ready);
function save(name,content){
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([content],{type:"application/octet-stream"}));
  a.download=name; a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1500);
}
el("save").onclick=()=>{
  const ref=el("session").value.trim();
  if(!/^cs_live_[A-Za-z0-9]{24,248}$/.test(ref))return note("Enter the reference you received after checkout.");
  save("private-cf-reference.txt",ref);note("Keep this reference private with your original scan.");
};
function deliver(result,paid) {
  const {report}=result;
  const target=el("results");
  target.replaceChildren();
  function add(tag,value,parent=target) {
    const node=document.createElement(tag); node.textContent=value;parent.append(node);return node;
  }
  add("p",[report.scope,report.state,report.gate && "Gate "+report.gate].filter(Boolean).join(" · "));
  add("p",report.next);
  for(const [label,items] of [
    ["Repair order",report.priorities.map(f=>[f.level,f.title,f.where,f.fix].filter(Boolean).join(" · "))],
    ["Checks to review",report.gaps],["Next steps",report.actions],["Evidence limits",report.limits]]) {
    add("h3",label);
    if(!items.length){add("p","None reported in this summary.");continue;}
    const list=add("ol","");
    for(const item of items)add("li",item,list);
  }
  add("p","Based solely on the selected summary. No independent audit or release approval.");
  add("small","Input SHA-256 "+result.summary_sha256+" · Access ends "+new Date(paid.expires*1000).toUTCString());
  el("download").onclick=()=>save("launch-report.json",JSON.stringify({...result,...paid},null,2));
  el("report").hidden=false;el("report").focus();note("Report ready. Save a copy and your private reference.");
}
el("print").onclick=()=>window.print();
el("claim").onclick=async()=>{
  const input=selected,session=el("session").value.trim(),email=el("email").value.trim();
  if(!input || !session || !email || !el("email").checkValidity())return note("Select your original scan, then enter the checkout reference and email.");
  el("claim").disabled=true;
  el("report").hidden=true;
  const {summary_sha256,report_sha256}=input;
  try{
    for(const delay of [0,1300,2600,4500]){
      if(delay)await new Promise(resolve=>setTimeout(resolve,delay));
      if(input!==selected || session!==el("session").value.trim() || email!==el("email").value.trim())return;
      note("Checking payment. Please don’t pay again.");
      const response=await fetch("/report",{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({session,email,summary_sha256,report_sha256}),signal:AbortSignal.timeout(10000)});
      if(response.status===409)continue;
      if(!response.ok)break;
      const paid=await response.json();
      if(input===selected && paid.receipt && paid.expires) return deliver(input,paid);
      break;
    }
    note("Access unavailable. Check the original file, email and reference. If paid within seven days, contact support with your receipt. Don’t pay again.");
  } catch {note("Connection interrupted. Retry retrieval with the same reference. Don’t pay again.");}
  finally{el("claim").disabled=false;}
};
