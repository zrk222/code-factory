// Inspect operator-provided measurements locally. This report never grants
// approval, provisions a service, connects a device or attests a live trial.
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {count,digest,revision} from './status.mjs';

function elapsed(row) {
  if (!row || row.outcome!=='PASS' || !digest(row.output)) return null;
  const phases=['queue','setup','transfer','execution','return','validation'].map(k=>row[k]);
  if (!phases.every(count) || !count(row.peakMiB) || !row.peakMiB) return null;
  const total=phases.reduce((s,n)=>s+n,0);
  return count(total) && total>0 ? total : null;
}

function p95(values) {
  return values.sort((a,b)=>a-b)[Math.ceil(values.length*.95)-1] ?? null;
}

function stats(rows,key) {
  const items=rows.map(row=>row[key]);
  return {wallMs:p95(items.map(elapsed)),queueMs:p95(items.map(r=>r.queue)),
    peakMiB:p95(items.map(r=>r.peakMiB))};
}

function validateReport(report) {
  const {kind,path,temperature,pairs}=report;
  if (!['simulation','operator-records'].includes(kind) || !['direct','relay'].includes(path)
      || !['cold','warm'].includes(temperature) || !Array.isArray(pairs) || pairs.length>1000 ||
      !digest(report.project) || !revision(report.revision) || !digest(report.toolchain))
    throw new TypeError('Expected one bounded project, revision, toolchain, route and cache condition');
}

function matchesTrial(report,item) {
  return elapsed(item)!==null && item.project===report.project &&
    item.revision===report.revision && item.toolchain===report.toolchain &&
    item.temperature===report.temperature;
}

function matchingPair(report,{local,remote}) {
  return matchesTrial(report,local) && matchesTrial(report,remote) &&
    local.path==='local' && remote.path===report.path && local.output===remote.output;
}

export function compare(report) {
  validateReport(report);
  const {kind,path,temperature,pairs}=report;
  const ids=new Set(),orders=new Set(),valid=[];
  for (const row of pairs) {
    if (!digest(row?.id) || ids.has(row.id)) continue;
    ids.add(row.id);
    if (!['local-first','remote-first'].includes(row.order)) continue;
    if (!matchingPair(report,row)) continue;
    valid.push(row);
    orders.add(row.order);
  }
  const local=stats(valid,'local'),remote=stats(valid,'remote');
  const complete=valid.length>=30 && valid.length===pairs.length && orders.size===2;
  return {kind,path,temperature,pairs:pairs.length,failed:pairs.length-valid.length,
    localP95:local,remoteP95:remote,comparable:complete,
    meetsTimingThreshold:complete && remote.wallMs<=.8*local.wallMs,
    liveVerified:false};
}

if (process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  try {
    const chunks=[];
    let size=0;
    for await (const chunk of process.stdin) {
      size+=chunk.length;
      if (size>4*1024*1024) throw new RangeError();
      chunks.push(chunk);
    }
    const report=compare(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    console.log(JSON.stringify(report,null,2));
    if (!report.comparable || !report.meetsTimingThreshold) process.exitCode=1;
  } catch {
    console.error('Invalid paired measurements');
    process.exitCode=2;
  }
}
