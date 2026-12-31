// Replay a 427-file cold trial or monitor the append-only telemetry during a run.
// node evals/scan_workers.mjs --eval-run DIR | --watch-run DIR
// Input: timing.json, report.json, memory.jsonl and progress.txt from the same run.
// Exit 0 for measured targets and full PASS, 1 for misses, 2 for unusable evidence.
// This diagnostic never starts a scan, changes worker settings or approves delivery.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

// Windows cold trial samples: [seconds, free MiB, [[PID, parent PID, RSS MiB, CPU seconds], ...]].
// Count activity across adjacent observations. A loaded DLL or an idle pool is not work.
const seconds = n => Number(n.toFixed(3));
const digest = data => createHash('sha256').update(data).digest('hex');
function intervals(samples, starting = false) {
  const parents = new Set(), children = new Set();
  let previous = 0;
  for (const [time, free, rows] of samples) {
    if (!Number.isFinite(time) || time <= previous || time - previous > 5 ||
        !Number.isFinite(free) || free < 0 || !Array.isArray(rows)) throw Error('invalid sampling interval');
    const ids = new Set();
    for (const [pid, parent, rss, cpu] of rows) {
      if (![pid, parent].every(Number.isSafeInteger) || pid <= 0 || pid === parent || ids.has(pid) ||
          ![rss, cpu].every(v => Number.isFinite(v) && v >= 0)) throw Error('invalid process counters');
      ids.add(pid);
    }
    for (const [pid, parent] of rows) if (ids.has(parent)) {
      parents.add(parent);
      children.add(pid);
    }
    previous = time;
  }
  const roots = [...parents].filter(pid => !children.has(pid));
  if (starting && !parents.size) return [];
  if (roots.length !== 1) throw Error('missing or ambiguous scanner process');
  const root = roots[0];
  return samples.slice(1).map(([end, , rows], i) => {
    const [start, , before] = samples[i];
    const prior = new Map(before.map(row => [row[0], row]));
    let active = 0;
    for (const [pid, parent, , cpu] of rows) {
      const old = prior.get(pid);
      if (parent !== root || !old || old[1] !== parent) continue;
      if (cpu < old[3]) throw Error('worker CPU counter reset');
      if (cpu - old[3] >= .05 * (end - start)) active++;
    }
    const observed = prior.has(root) && rows.some(row => row[0] === root);
    return { start, end, active, observed };
  });
}

function phaseStats(observations, from, to) {
  const rows = observations.filter(row => row.start >= from && row.end <= to);
  const duration = predicate => seconds(rows.reduce((s, r) => s + (predicate(r) ? r.end - r.start : 0), 0));
  const counts = rows.map(row => row.active).sort((a,b) => a-b);
  return { samples: rows.length, sampled_s: duration(() => true),
    min: counts[0] ?? null, median: counts[Math.floor(counts.length/2)] ?? null, peak: counts.at(-1) ?? null,
    below_four_s: duration(r => r.active < 4), above_eight_s: duration(r => r.active > 8),
    missing_parent_s: duration(r => !r.observed) };
}

function milestones(progress) {
  const marks = [];
  for (const line of progress.split(/\r?\n/)) {
    const match = line.match(/^Scanning · (\d+)s · ([^·]+)/);
    if (!match) continue;
    const visited = line.match(/(\d+)\/(\d+) visited/);
    const time = Number(match[1]);
    if (time <= (marks.at(-1)?.time ?? -1)) throw Error('out of order progress');
    marks.push({ time, phase: match[2].trim(), done: visited && Number(visited[1]),
      total: visited && Number(visited[2]) });
  }
  return marks;
}

function validateMetrics(raw) {
  const coverage = raw.static_security?.audit_coverage, timing = raw.timing;
  const counts = [coverage?.files_audited, timing?.python_files_scanned, timing?.python_files_reused,
    timing?.python_ms, timing?.other_ms];
  const states = ['PASS','WARN','FAIL','INVALID','BLOCKED','BLOCK','INCOMPLETE','ERROR','TIMEOUT'];
  if (counts.some(n => n != null && !(Number.isSafeInteger(n) && n >= 0)) ||
      [raw.verdict, raw.gate?.decision].some(s => s != null && !states.includes(s)) ||
      (raw.fast_checks?.findings != null && !Array.isArray(raw.fast_checks.findings)))
    throw Error('invalid trial metrics');
}

function readTrial(dir) {
  const read = name => readFileSync(join(dir, name));
  const bundle = ['timing.json', 'report.json', 'memory.jsonl', 'progress.txt'].map(read);
  const [meta, report, memory, progress] = bundle.map(data => data.toString('utf8').replace(/^\uFEFF/, ''));
  const stamp = JSON.parse(meta), raw = JSON.parse(report);
  const wall = stamp.wall_s;
  if (![stamp.head, stamp.index_tree].every(v => typeof v === 'string' && /^[\da-f]{40}$/.test(v)) ||
      stamp.result_sha256 !== digest(bundle[1])) throw Error('trial identity or report digest mismatch');
  validateMetrics(raw);
  const samples = memory.trim().split(/\r?\n/).map(line => JSON.parse(line));
  const rows = intervals(samples);
  const marks = milestones(progress);
  if (!Number.isFinite(wall) || wall <= 0 || wall < samples.at(-1)[0] ||
      wall - samples.at(-1)[0] > 5 || !marks.length || marks.at(-1).time > wall)
    throw Error('missing or inconsistent timing evidence');
  return {raw, stamp, rows, samples, marks, evidence_sha256:digest(JSON.stringify(bundle.map(digest)))};
}

function validProgress(marks, start, end, fast, wall) {
  const counts = marks.filter(m => m.total !== null);
  if (!counts.length || counts[0].time < start || counts.at(-1).time > end) return false;
  const consistent = counts.every((m,i) => m.total === 427 && m.done <= 427 && m.done >= (counts[i-1]?.done ?? 0));
  const regular = marks.every((m,i) => m.time - (marks[i-1]?.time ?? 0) <= 10);
  return [start < end, end <= fast, consistent, regular, wall - marks.at(-1).time <= 10].every(Boolean);
}

function completeFiles(stamp, raw) {
  const coverage = raw.static_security?.audit_coverage;
  const counts = [stamp.files, coverage?.files_discovered, coverage?.files_audited, raw.timing?.python_files_scanned];
  return counts.every(n => n === 427) && coverage.complete === true &&
    coverage.inventory_complete === true && raw.file_policy?.gaps === 0;
}

// Never take the checkout path from a saved command. A historical trial can
// still be inspected, but cannot pass for a different commit or dirty checkout.
function currentCheckout(stamp, cwd) {
  const git = (...args) => execFileSync('git', ['--no-optional-locks', ...args], {
    cwd, encoding:'utf8', timeout:5000, stdio:['ignore','pipe','pipe']
  }).trim();
  try {
    const [head, tree] = git('rev-parse','HEAD','HEAD^{tree}').split(/\r?\n/);
    return stamp.head === head && stamp.index_tree === tree &&
      !git('status','--porcelain=v1','--untracked-files=normal','--ignore-submodules=none');
  } catch {
    return false;
  }
}

function evidenceScope(stamp, cwd) {
  return {
    current_checkout: currentCheckout(stamp, cwd),
    full_scope: Array.isArray(stamp.command) && stamp.command.includes('scan') &&
      !stamp.command.includes('--static-only')
  };
}

function trialChecks(stamp, raw, progress, cross, cwd) {
  return {
    ...evidenceScope(stamp, cwd),
    cold: stamp.cache === 'new empty directory' && raw.timing?.python_files_reused === 0,
    unchanged: stamp.unchanged === true,
    files: completeFiles(stamp, raw),
    progress,
    deadline: stamp.user_limit === 270 && stamp.wall_s <= 270 && !raw.deadline,
    concurrency: cross.samples >= 2 && [cross.below_four_s, cross.above_eight_s, cross.missing_parent_s].every(s => s === 0),
    scan: stamp.exit_code === 0 && [raw.gate?.decision, raw.verdict, raw.state].every(s => s === 'PASS')
  };
}

export function evaluateTrial(dir, cwd = process.cwd()) {
  const {raw, stamp, rows, samples, marks, evidence_sha256} = readTrial(dir);
  const wall = stamp.wall_s;
  const start = marks.find(r => /^Python (spawn|fork|serial) analysis/.test(r.phase))?.time;
  const fast = marks.find(r => r.phase === 'fast checks')?.time ?? wall;
  const end = marks.find(r => r.phase === 'checking coverage')?.time ?? fast;
  const cross = phaseStats(rows, start, end);
  const coverage = raw.static_security?.audit_coverage, timing = raw.timing;
  const checks = trialChecks(stamp, raw, validProgress(marks, start, end, fast, wall), cross, cwd);
  return { schema:'factory.worker-speed.v1', head:stamp.head, tree:stamp.index_tree,
    evidence_sha256, release_authority:false,
    checks, failed:Object.keys(checks).filter(k => !checks[k]), wall_s:wall, within_target_220s:wall <= 220,
    audited:coverage?.files_audited ?? null, scanned:timing?.python_files_scanned ?? null,
    reused:timing?.python_files_reused ?? null, python_ms:timing?.python_ms ?? null, other_ms:timing?.other_ms ?? null,
    files_per_second:coverage ? seconds(coverage.files_audited / wall) : null,
    min_free_mib:Math.min(...samples.map(r => r[1])),
    peak_sampled_rss_mib:Math.max(...samples.map(r => r[2].reduce((s,p) => s + p[2], 0))),
    worker_measure:'Direct children using at least 5% of a CPU between samples, approximate phase boundaries',
    preparation:phaseStats(rows, 0, start), analysis:cross, fast_checks:phaseStats(rows, fast, wall),
    verdict:raw.verdict ?? null, gate:raw.gate?.decision ?? null, observations:raw.fast_checks?.findings?.length ?? null };
}

function replay(dir) {
  try {
    const result = evaluateTrial(dir);
    console.log(JSON.stringify(result, null, 2));
    return result.failed.length ? 1 : 0;
  } catch (error) {
    console.error('Invalid worker trial', error.code ?? error.name);
    return 2;
  }
}

function liveSamples(path) {
  const fd = openSync(path, 'r');
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || Date.now() - stat.mtimeMs > 10000) throw Error('stale telemetry');
    return readFileSync(fd, 'utf8').split('\n').slice(0,-1).map(line => JSON.parse(line));
  } finally {
    closeSync(fd);
  }
}

// Watch the collector's append-only samples. Never execute the recorded command.
async function watch(dir) {
  const samples = join(dir, 'memory.jsonl');
  let invalidReads = 0;
  let initialized = false;
  let checkedScope = false;
  for (const began = Date.now(); Date.now() - began < 280000; await delay(1500)) {
    try {
      const stamp = JSON.parse(readFileSync(join(dir, 'timing.json'), 'utf8'));
      if (stamp.result_sha256) return replay(dir);
      if (!checkedScope && stamp.command) {
        const scope = evidenceScope(stamp, process.cwd());
        if (!scope.current_checkout || !scope.full_scope) {
          console.error(JSON.stringify({checks:scope, release_authority:false}));
          return 1;
        }
        checkedScope = true;
      }
      const data = liveSamples(samples);
      const mark = milestones(readFileSync(join(dir, 'progress.txt'), 'utf8')).at(-1);
      initialized = true;
      if (data.length < 2 || !mark) continue;
      invalidReads = 0;
      const [elapsed, free] = data.at(-1);
      if (elapsed > 270) return 1;
      const last = intervals(data,true).at(-1);
      const analysis = /^Python (spawn|fork|serial) analysis/.test(mark.phase);
      console.error(JSON.stringify({elapsed, free_mib:free, active:last?.observed ? last.active : null,
        phase:analysis ? 'analysis' : mark.phase === 'fast checks' ? 'fast checks' : 'other',
        visited:mark.done, total:mark.total, files_per_second:mark.done && seconds(mark.done / elapsed),
        below_floor:analysis && (!last?.observed || last.active < 4)}));
    } catch (err) {
      if (!initialized && err.code === 'ENOENT' && Date.now() - began < 5000) {
        console.error('Waiting for initial worker samples');
        continue;
      }
      if (err instanceof SyntaxError && ++invalidReads <= 2) continue; // timing.json may be mid-write
      console.error('Worker telemetry unavailable', err.code ?? err.name);
      return 2;
    }
  }
  return 2;
}


if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [mode, dir, ...rest] = process.argv.slice(2);
  if (!dir || rest.length || !['--eval-run','--watch-run'].includes(mode)) {
    console.error('Usage: node evals/scan_workers.mjs --eval-run DIR or --watch-run DIR');
    process.exitCode = 2;
  } else {
    process.exitCode = mode === '--eval-run' ? replay(dir) : await watch(dir);
  }
}
