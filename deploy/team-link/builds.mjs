// In-process, one project and build lane per coordinator. The policy and
// measurements are local inputs. Peer identity comes from the approved transport.
import {randomUUID} from 'node:crypto';
import {lstatSync,writeFileSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {allowed,count,digest,revision,sameProject} from './status.mjs';

const platforms = ['macos','windows','linux','android','ios'];
const positive = x => count(x) && x>0;
const paths = ['local','direct','relay'];

function timing(host) {
  if (!paths.includes(host.path) || !Array.isArray(host.samples) ||
      host.samples.length<1 || host.samples.length>64) return Infinity;
  const totals=[];
  for (const row of host.samples) {
    const phases=['queue','setup','transfer','execution','return','validation'].map(k=>row?.[k]);
    if (!phases.every(count)) return Infinity;
    const total=phases.reduce((s,v)=>s+v,0);
    if (!positive(total) || row.path!==host.path ||
        row.toolchain!==host.toolchain) return Infinity;
    totals.push(total);
  }
  return totals.sort((a,b)=>a-b)[Math.ceil(.95*totals.length)-1];
}

function matches(p,r) {
  return sameProject(p,r) && revision(p.revision) && r.revision===p.revision &&
    count(p.generation) && r.generation===p.generation && digest(p.toolchain) &&
    r.toolchain===p.toolchain && platforms.includes(p.platform) && r.platform===p.platform;
}

function availableWorker(p,h,now) {
  return sameProject(p,h) && allowed(p,h.peer,'worker',now) && h.draining===false &&
    count(h.heartbeat) && h.heartbeat<=now && now-h.heartbeat<15000;
}

function fitsBuild(p,h) {
  return h.platform===p.platform && h.toolchain===p.toolchain &&
    positive(h.slots) && count(h.availableMiB) && h.availableMiB>=p.requiredMiB;
}

export function selectHost(p,hosts,previous,now) {
  if (!Array.isArray(hosts) || hosts.length>128 || !positive(p?.requiredMiB)) return null;
  const eligible=[];
  for (const h of hosts) {
    if (!availableWorker(p,h,now) || !fitsBuild(p,h)) continue;
    const ms=timing(h);
    if (Number.isFinite(ms)) eligible.push({peer:h.peer,path:h.path,ms});
  }
  eligible.sort((a,b)=>a.ms-b.ms || a.peer.localeCompare(b.peer));
  const best=eligible[0];
  const prior=eligible.find(x=>x.peer===previous);
  return prior && best.ms>=prior.ms*.90 ? prior : best ?? null;
}

// Claim once across process restarts. Only the original coordinator can
// replace its expired worker lease. A restarted supervisor advances generation.
function reserve(directory,p) {
  try {
    if (!isAbsolute(directory) || !lstatSync(directory).isDirectory()) return false;
    const name=`${p.tenant}-${p.project}-${p.platform}-${p.generation}.claim`;
    writeFileSync(join(directory,name),p.revision+'\n',{flag:'wx',mode:0o600,flush:true});
    return true;
  } catch {
    return false;
  }
}

export function coordinator(policy,directory,clock=Date.now) {
  let binding,active,completed,previous,highest=-1,lastTime=-1;
  const read=()=>{
    const p=policy(), now=clock();
    if (!count(now) || now<lastTime || !matches(p,p) || p.generation<highest) return {};
    if (binding && (!sameProject(binding,p) || binding.platform!==p.platform)) return {};
    binding ??= {tenant:p.tenant,project:p.project,platform:p.platform};
    lastTime=now;
    return {p,now};
  };
  return {
    claim(peer,request,hosts) {
      const {p,now}=read();
      if (!matches(p,request) || !allowed(p,peer,'submitter',now) ||
          completed?.generation===p.generation) return null;
      if (active && active.generation===p.generation && now<active.expiresAt) return null;
      const host=selectHost(p,hosts,previous,now);
      if (!host) return null;
      if (highest===p.generation ? !matches(p,active) : !reserve(directory,p)) return null;
      highest=p.generation;
      previous=host.peer;
      active=Object.freeze({tenant:p.tenant,project:p.project,revision:p.revision,
        toolchain:p.toolchain,platform:p.platform,generation:p.generation,
        worker:host.peer,path:host.path,id:randomUUID(),expiresAt:now+60000});
      return active;
    },
    finish(peer,result) {
      const {p,now}=read();
      if (!matches(p,result) || !allowed(p,peer,'worker',now) ||
          !digest(result.artifact) || !digest(result.evidence)) return 'DENY';
      if (completed?.generation===p.generation) {
        return matches(p,completed) && completed.worker===peer && completed.id===result.id &&
          completed.artifact===result.artifact && completed.evidence===result.evidence ?
          'DUPLICATE' : 'DENY';
      }
      if (!matches(p,active) || active.worker!==peer || active.id!==result.id ||
          now>=active.expiresAt) return 'DENY';
      completed=Object.freeze({...active,artifact:result.artifact,evidence:result.evidence});
      active=null;
      return 'PENDING_LOCAL_VERIFICATION';
    },
    // Only the local verifier consumes this. Receiving output does not approve it.
    pending() {
      const {p,now}=read();
      return matches(p,completed) && allowed(p,completed.worker,'worker',now) ? completed : null;
    }
  };
}
