import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,rmSync,appendFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {coordinator} from './builds.mjs';
import {importDevice} from './evidence.mjs';

const fixture=String.raw`
from pathlib import Path
import json, runpy, sys
f=runpy.run_path("tests/test_appforge_device_reality.py")
root=Path(sys.argv[1])
path=f["_device_proof"](root, '<failure message="APPFORGE_ASSERTION:expired-access-blocked"/>')
path=path.replace(root / "manifest.json") if path.name!="manifest.json" else path
print(json.dumps(dict(artifact=f["_sha"](root/"original.apk"),
    evidence=f["_sha"](path),approval=f["_sha"](root/"approval.json"))))
`;
test('local verifier checks pinned device proof and rejects changes',t=>{
  const root=mkdtempSync(join(tmpdir(),'cf-device-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const pins=JSON.parse(execFileSync(process.env.PYTHON || (process.platform==='win32'?'python':'python3'),
    ['-B','-c',fixture,root],{encoding:'utf8',windowsHide:true}));
  const project={project:'1'.repeat(64),tenant:'2'.repeat(64)};
  const device='d'.repeat(64),worker='e'.repeat(64),submitter='f'.repeat(64);
  const grants=Object.entries({device,worker,submitter}).map(([role,peer])=>({
    ...project,peer,role,expiresAt:Date.now()+120000}));
  const p={...project,grants,enabled:true,revision:'a'.repeat(40),toolchain:'7'.repeat(64),
    generation:1,platform:'android',requiredMiB:1,approval:pins.approval};
  const ledger=mkdtempSync(join(tmpdir(),'cf-ledger-'));
  t.after(()=>rmSync(ledger,{recursive:true,force:true}));
  const c=coordinator(()=>p,ledger);
  const lease=c.claim(submitter,p,[{...p,path:'direct',peer:worker,draining:false,
    heartbeat:Date.now(),slots:1,availableMiB:500,samples:[{path:'direct',toolchain:p.toolchain,
      execution:1,setup:0,queue:0,transfer:0,return:0,validation:0}]}]);
  assert.equal(c.finish(worker,{...lease,...pins}),'PENDING_LOCAL_VERIFICATION');
  const read=(peer=device)=>importDevice({policy:()=>p,peer,coordinator:c,root});
  assert.equal(read(worker).state,'DENY');
  const receipt=read();
  assert.equal(receipt.state,'IMPORTED');
  assert.match(receipt.receipt,/^[0-9a-f]{64}$/);
  p.approval=worker;
  assert.equal(read().state,'ATTENTION');
  p.approval=pins.approval;
  appendFileSync(join(root,'original.apk'),'modified');
  assert.equal(read().state,'ATTENTION');
  p.generation++;
  assert.equal(read().state,'DENY');
});

test('importDevice rejects relative paths before spawning verifier',t=>{
  const project={project:'1'.repeat(64),tenant:'2'.repeat(64)};
  const device='d'.repeat(64),worker='e'.repeat(64),submitter='f'.repeat(64);
  const grants=Object.entries({device,worker,submitter}).map(([role,peer])=>({
    ...project,peer,role,expiresAt:Date.now()+120000}));
  const p={...project,grants,enabled:true,revision:'a'.repeat(40),toolchain:'7'.repeat(64),
    generation:1,platform:'android',requiredMiB:1,approval:'8'.repeat(64)};
  const ledger=mkdtempSync(join(tmpdir(),'cf-ledger-rel-'));
  t.after(()=>rmSync(ledger,{recursive:true,force:true}));
  const c=coordinator(()=>p,ledger);
  const lease=c.claim(submitter,p,[{...p,path:'direct',peer:worker,draining:false,
    heartbeat:Date.now(),slots:1,availableMiB:500,samples:[{path:'direct',toolchain:p.toolchain,
      execution:1,setup:0,queue:0,transfer:0,return:0,validation:0}]}]);
  assert.equal(c.finish(worker,{...lease,artifact:'4'.repeat(64),evidence:'5'.repeat(64)}),'PENDING_LOCAL_VERIFICATION');
  assert.equal(importDevice({policy:()=>p,peer:device,coordinator:c,root:'.'}).state,'DENY');
});
