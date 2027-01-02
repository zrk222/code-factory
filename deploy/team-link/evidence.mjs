import {spawnSync} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {allowed,count,digest,revision,sameProject} from './status.mjs';

function isDirectDirectory(root) {
  if (typeof root!=='string' || !isAbsolute(root)) return false;
  try {
    const info=lstatSync(root);
    return info.isDirectory() && !info.isSymbolicLink();
  } catch {
    return false;
  }
}

const verify = String.raw`
import json, sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from factoryline.appforge_device_reality import verify_device_first_proof
pin = json.load(sys.stdin)
root = Path(pin["root"]).resolve(strict=True)
r = verify_device_first_proof(root, root / "manifest.json", expected_sha256=pin["evidence"])
if (r["ok"] is not True or r["device"]["kind"] != "physical"
    or r["approval_sha256"] != pin["approval"]
    or r["candidate"]["source_commit"] != pin["revision"]
    or r["platform"] != pin["platform"]
    or r["runs"][0]["binary_sha256"] != pin["artifact"]):
    sys.exit(2)
print(r["receipt_sha256"])
`;

// Only the local operator chooses the import directory and reviewed approval.
// A successful import is not a physical release matrix or a release grant.
export function importDevice({policy,peer,coordinator,root}) {
  const pending=coordinator.pending();
  const matches=p=>allowed(p,peer,'device',Date.now()) && sameProject(p,pending) &&
    peer!==pending.worker && allowed(p,pending.worker,'worker',Date.now()) &&
    revision(p.revision) && pending.revision===p.revision &&
    count(p.generation) && pending.generation===p.generation &&
    ['ios','android'].includes(p.platform) && pending.platform===p.platform &&
    digest(p.approval) && digest(p.toolchain) && pending.toolchain===p.toolchain &&
    digest(pending.artifact) && digest(pending.evidence);
  const current=policy();
  if (!matches(current) || !isDirectDirectory(root)) return {state:'DENY'};
  const {approval,revision:commit,platform}=current;
  const run=spawnSync(process.env.PYTHON || (process.platform==='win32'?'python':'python3'),
    ['-I','-B','-c',verify],{cwd:fileURLToPath(new URL('../../',import.meta.url)),
      input:JSON.stringify({root,evidence:pending.evidence,artifact:pending.artifact,
        approval,revision:commit,platform}),encoding:'utf8',maxBuffer:8192,timeout:15000,windowsHide:true});
  const after=policy();
  if (!matches(after) || after.approval!==approval || coordinator.pending()!==pending)
    return {state:'DENY'};
  const receipt=run.stdout?.trim();
  return run.status===0 && digest(receipt) ? {state:'IMPORTED',receipt} : {state:'ATTENTION'};
}
