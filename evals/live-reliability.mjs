// Local fixture only. Compare independent and shared Live snapshot readers on
// identical inputs. No checks, application data or network calls are needed.
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';

const runner = String.raw`
import hashlib, json, random, sys, threading, time, tracemalloc
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from factoryline.studio import _ActivityHandler
from factoryline.mission_control_status import issue_dependencies

pairs, readers, seed = map(int, sys.argv[1:])
rng = random.Random(seed)
root = Path.cwd()
clock = time.perf_counter_ns
history = [dict(brick="factory", action="check", host="test",
                target_sha256="a"*64, receipt_sha256=f"{n//2:064x}") for n in range(128)]

def trial(pool, seq, shared):
    start = threading.Barrier(readers+1, timeout=5)
    captures, delays = [], []
    server = SimpleNamespace()
    def snapshot(_):
        captures.append(1)
        return dict(generation=seq, issue_history=history,
                    issue_dependencies=issue_dependencies(history),
                    saved_tokens=seq, verdict="BLOCK")
    def read():
        start.wait()
        delays.append((clock()-released)/1e6)
        client = SimpleNamespace(server=server if shared else SimpleNamespace(), _snapshot=snapshot)
        body, etag = _ActivityHandler._shared_snapshot(client, root)
        frame = json.loads(body)
        if (frame["generation"] != seq or frame["saved_tokens"] != seq or
                frame["verdict"] != "BLOCK" or len(frame["issue_dependencies"]) != 64 or
                etag.strip('"') != hashlib.sha256(body).hexdigest()):
            raise ValueError("Snapshot mismatch")
        return etag.strip('"')
    tasks = [pool.submit(read) for _ in range(readers)]
    tracemalloc.reset_peak()
    base = tracemalloc.get_traced_memory()[0]
    cpu, released = time.process_time_ns(), clock()
    outputs, errors = [], []
    try:
        start.wait()
    except threading.BrokenBarrierError:
        errors.append("Barrier")
    for task in tasks:
        try:
            outputs.append(task.result(timeout=5))
        except Exception as err:
            errors.append(type(err).__name__)
    elapsed = (clock()-released)/1e6
    return dict(mode="shared" if shared else "independent", generation=seq,
                wallMs=elapsed, cpuMs=(time.process_time_ns()-cpu)/1e6,
                peakPythonBytes=max(0,tracemalloc.get_traced_memory()[1]-base),
                maxReaderDispatchMs=max(delays,default=0), captures=len(captures),
                completed=len(outputs), errors=errors,
                digest=outputs[0] if len(set(outputs))==1 else None)

tracemalloc.start()
rows = []
with ThreadPoolExecutor(readers) as pool:
    for seq in range(1,pairs+1):
        order = [False,True]
        rng.shuffle(order)
        rows.append([trial(pool,seq,shared) for shared in order])
print(json.dumps(rows))
`;

function p95(values) {
  return values.sort((a,b)=>a-b)[Math.ceil(values.length * .95)-1] ?? null;
}

export function summarize(rows, readers) {
  const modes = ['independent','shared'];
  const valid = rows.filter((pair,i) => pair.length===2 && modes.every(mode=>pair.some(r=>
    r.mode===mode && r.generation===i+1 && r.completed===readers && !r.errors.length &&
    r.captures>=1 && r.captures<=readers && (mode==='shared' || r.captures===readers) &&
    /^[a-f0-9]{64}$/.test(r.digest) && r.digest===pair[0].digest &&
    [r.wallMs,r.cpuMs,r.peakPythonBytes,r.maxReaderDispatchMs].every(n=>Number.isFinite(n) && n>=0))));
  const stats = {};
  for (const mode of modes) {
    const runs = valid.flat().filter(r=>r.mode===mode);
    stats[mode] = {
      p95Ms:p95(runs.map(r=>r.wallMs)), p95CpuMs:p95(runs.map(r=>r.cpuMs)),
      p95PeakPythonBytes:p95(runs.map(r=>r.peakPythonBytes)),
      p95DispatchMs:p95(runs.map(r=>r.maxReaderDispatchMs)),
      captures:runs.reduce((n,r)=>n+r.captures,0)
    };
  }
  return {pairs:rows.length,failedPairs:rows.length-valid.length,
    eligible:valid.length>=30 && valid.length===rows.length,stats};
}

function validateTrialBounds(pairs, readers, seed) {
  if (![pairs,readers,seed].every(Number.isSafeInteger) || pairs<1 || pairs>200 ||
      readers<2 || readers>20) throw new RangeError('Invalid trial bounds');
}

export function measure({pairs=30, readers=8, seed=133}={}) {
  validateTrialBounds(pairs, readers, seed);
  const result=spawnSync(process.env.PYTHON || (process.platform==='win32'?'python':'python3'),
    ['-B','-c',runner,String(pairs),String(readers),String(seed)],
    {cwd:fileURLToPath(new URL('../',import.meta.url)),encoding:'utf8',timeout:120000,windowsHide:true});
  if (result.status!==0) throw result.error || new Error(result.stderr || 'No measurements');
  const rows=JSON.parse(result.stdout);
  if (rows.length!==pairs) throw new Error('Missing trial');
  return {scope:'local-fixture-live-snapshot',readers,seed,...summarize(rows,readers),rows};
}

if (process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  const output=measure();
  console.log(JSON.stringify(output));
  if (!output.eligible) process.exitCode=1;
}
