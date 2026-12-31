import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync, utimesSync } from 'node:fs';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { corpusDigest, summarize, scanCosts } from './scan_benchmark.mjs';
import { evaluateTrial as evaluateInCheckout } from '../evals/scan_workers.mjs';

const workerScript = join(process.cwd(), 'evals/scan_workers.mjs');
const evaluateTrial = dir => evaluateInCheckout(dir, join(dir, 'project'));

function trial(t, workers = 4, wall = 20) {
  const dir = mkdtempSync(join(tmpdir(), 'cf-workers-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const write = (name, data) => writeFileSync(join(dir, name), data);
  const cwd = join(dir, 'project');
  mkdirSync(cwd);
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^GIT_/i.test(name)));
  const git = (...args) => execFileSync('git', args, {cwd,env,encoding:'utf8'}).trim();
  git('init','--quiet','--template=');
  git('config','core.autocrlf','false');
  write('project/example.txt','original\n');
  git('add','example.txt');
  git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
    '-c','commit.gpgsign=false','commit','-qm','Trial baseline');
  const state = {head:git('rev-parse','HEAD'), index_tree:git('rev-parse','HEAD^{tree}'),
    command:['factory','scan','--json'], wall_s:wall, exit_code:0,
    user_limit:270, unchanged:true, files:427, cache:'new empty directory'};
  const report = {state:'PASS', verdict:'PASS', gate:{decision:'PASS'}, file_policy:{gaps:0},
    static_security:{audit_coverage:{complete:true, inventory_complete:true, files_audited:427, files_discovered:427}},
    timing:{python_files_scanned:427, python_files_reused:0}};
  const memory = Array.from({length:Math.floor(wall)}, (_,i) => [i+1, 8000-i,
    [[1,0,600,i], [2,100,50,i], ...Array.from({length:workers}, (_,p) => [10+p,1,120,i/2])]]);
  const marks = ['Scanning · 5s · Python spawn analysis · 2/427 visited',
    'Scanning · 10s · Python spawn analysis · 209/427 visited',
    'Scanning · 15s · Python spawn analysis · 427/427 visited'];
  for (let i=20; i<=wall; i+=5) marks.push('Scanning · '+i+'s · fast checks');
  const save = () => {
    const raw = JSON.stringify(report);
    write('report.json', raw);
    state.result_sha256 = createHash('sha256').update(raw).digest('hex');
    write('timing.json', JSON.stringify(state));
    write('progress.txt', marks.join('\n'));
    write('memory.jsonl', memory.map(m => JSON.stringify(m)).join('\n')+'\n');
    return dir;
  };
  const cli = flag => spawnSync(process.execPath, [workerScript, flag, dir], {cwd,env,encoding:'utf8'});
  return {dir, cwd, env, git, marks, memory, state, report, save, write, cli};
}

test('worker speed refuses stale receipts for changed HEAD, index, working files and untracked files', t => {
  const f = trial(t);
  for (const key of ['head','index_tree']) {
    const saved = f.state[key];
    f.state[key] = 'a'.repeat(40);
    assert.deepEqual(evaluateTrial(f.save()).failed,['current_checkout']);
    assert.equal(f.cli('--watch-run').status,1);
    f.state[key] = saved;
  }
  f.save();
  f.write('project/extra.txt','untracked');
  assert.equal(f.cli('--eval-run').status,1);
  rmSync(join(f.cwd,'extra.txt'));
  f.write('project/example.txt','edited');
  assert.deepEqual(evaluateTrial(f.dir).failed,['current_checkout']);
  f.git('add','example.txt');
  assert.deepEqual(evaluateTrial(f.dir).failed,['current_checkout']);
  assert.equal(f.cli('--eval-run').status,1);
});

test('worker speed distinguishes static-only timing from complete verification even on exit zero', t => {
  const f = trial(t);
  f.state.command.push('--static-only');
  assert.deepEqual(evaluateTrial(f.save()).failed,['full_scope']);
  assert.equal(f.cli('--watch-run').status,1);
  delete f.state.command;
  assert.deepEqual(evaluateTrial(f.save()).failed,['full_scope']);
});

test('worker speed watch refuses the wrong scope before waiting for samples', t => {
  const f = trial(t);
  for (const [change, check] of [
    [{head:'0'.repeat(40)},'current_checkout'],
    [{command:['factory','scan','--static-only','private-test-marker']},'full_scope']
  ]) {
    f.write('timing.json',JSON.stringify({...f.state, ...change}));
    const out = f.cli('--watch-run');
    assert.equal(out.status,1);
    assert.equal(JSON.parse(out.stderr).checks[check],false);
    assert.doesNotMatch(out.stderr, /private-test-marker/);
    assert.equal(out.stdout,'');
  }
});

test('worker speed accepts 4 and 8 active children and exactly 270 seconds', t => {
  for (const n of [4,8]) {
    const result = evaluateTrial(trial(t,n,270).save());
    assert.deepEqual(result.failed, []);
    assert.equal(result.analysis.min,n);
    assert.equal(result.analysis.peak,n);
    assert.equal(result.within_target_220s,false);
    assert.equal(result.release_authority,false);
  }
});

test('worker speed rejects a mid-run drop despite a healthy peak, idle pool and busy parent', t => {
  const f = trial(t);
  for (const row of f.memory.slice(7,10)) row[2][2][3] = 3;
  const result = evaluateTrial(f.save());
  assert.deepEqual(result.failed,['concurrency']);
  assert.equal(result.analysis.peak,4);
  assert.equal(result.analysis.below_four_s,3);
  const excess = evaluateTrial(trial(t,9).save());
  assert.deepEqual(excess.failed,['concurrency']);
  assert.equal(excess.analysis.above_eight_s,15);
});

test('worker speed monitors the tail after all visits until the phase changes', t => {
  const f = trial(t);
  for (const row of f.memory.slice(16)) row[2].splice(3);
  assert.deepEqual(evaluateTrial(f.save()).failed,['concurrency']);
});

test('worker speed waits for children and handles a partial sample during startup', {timeout:12000}, async t => {
  const f = trial(t);
  const root = f.dir;
  f.write('timing.json','{}');
  f.write('memory.jsonl','[2,3000,[[1,0,50,1]]]\n[4,3000,[[1,0,50,2]]]\n[6,');
  const child = spawn(process.execPath, [workerScript,'--watch-run',root], {cwd:f.cwd,env:f.env});
  t.after(() => child.kill());
  const finished = once(child, 'close');
  const [waiting] = await once(child.stderr, 'data');
  assert.match(waiting.toString(), /Waiting for initial worker samples/);
  f.write('progress.txt',f.marks.join('\n'));
  const [line] = await once(child.stderr, 'data');
  assert.equal(JSON.parse(line.toString()).active,null);
  f.save();
  assert.equal((await finished)[0],0);
});

test('worker speed rejects a stale live stream without reporting activity', t => {
  const f = trial(t);
  const path = join(f.save(), 'memory.jsonl');
  f.write('timing.json','{}');
  utimesSync(path, 1, 1);
  const stale = f.cli('--watch-run');
  assert.equal(stale.status,2);
  assert.equal(stale.stdout,'');
  assert.doesNotMatch(stale.stderr, /"active"/);
});

test('worker speed rejects partial, reused, drifted and late evidence even with exit zero', t => {
  const f = trial(t,4,270.01);
  f.state.unchanged = false;
  f.report.timing.python_files_reused = 1;
  f.report.static_security.audit_coverage.files_audited = 426;
  f.report.verdict = 'INCOMPLETE';
  assert.deepEqual(evaluateTrial(f.save()).failed,['cold','unchanged','files','deadline','scan']);
  assert.equal(f.cli('--eval-run').status,1);
});

test('worker speed catches missing samples, PID reuse and inconsistent progress', t => {
  const f = trial(t);
  f.marks[1] = 'Scanning · 10s · Python spawn analysis · 1/426 visited';
  assert.deepEqual(evaluateTrial(f.save()).failed,['progress']);
  f.memory[9][2][3][3] = 0;
  assert.throws(() => evaluateTrial(f.save()), /CPU counter/);
  f.memory.splice(7,6);
  assert.throws(() => evaluateTrial(f.save()), /interval/);
});

test('worker speed never prints report contents or accepts a replaced report', t => {
  const f = trial(t);
  f.report.private = 'private-test-marker';
  f.save();
  const watch = f.cli('--watch-run');
  assert.equal(watch.status,0);
  assert.doesNotMatch(watch.stdout + watch.stderr,/private-test-marker/);
  for (const object of [f.report.gate,f.report.timing]) {
    object[object === f.report.gate ? 'decision' : 'python_ms'] = {secret:'private-test-marker'};
    f.save();
    const bad = f.cli('--eval-run');
    assert.equal(bad.status,2);
    assert.doesNotMatch(bad.stdout + bad.stderr,/private-test-marker/);
    f.report.gate.decision = 'PASS';
  }
  f.write('report.json', '{}');
  assert.equal(f.cli('--eval-run').status,2);
});

test('worker speed replay is read-only and preserves the measured source identity', t => {
  const f = trial(t);
  const dir = f.save();
  const before = evaluateTrial(dir);
  const cli = f.cli('--eval-run');
  assert.equal(cli.status,0);
  assert.deepEqual(JSON.parse(cli.stdout),before);
  assert.deepEqual(evaluateTrial(dir),before);
  assert.equal(before.tree, f.state.index_tree);
});

test('cold matrix excludes editor tags and still exercises scanner changes before release', () => {
  const workflow = readFileSync(new URL('../.github/workflows/audit-benchmark.yml', import.meta.url), 'utf8');
  const tag = workflow.match(/^    tags: \['([^']+)'\]/m)?.[1];
  assert.equal(tag, 'v[0-9]+.[0-9]+.[0-9]+');
  const pattern = new RegExp('^' + tag.replaceAll('.', '\\.') + '$');
  for (const name of ['v0.56.7', 'v12.300.101']) assert.match(name, pattern);
  for (const name of ['vscode-v2.1.6', 'vscode-v2.1.6+build.1', 'jetbrains-v2.1.6', 'v1x2x3'])
    assert.doesNotMatch(name, pattern);
  assert.match(workflow, /--generate 10 --workers 1 --runs 2/);
  assert.match(workflow, /workflow_dispatch:/);
  assert.match(workflow, /files: \[10, 100, 1000\]/);
});

test('one-worker release timing pools only two matching five-run shards', t => {
  const workflow = readFileSync(new URL('../.github/workflows/audit-benchmark.yml', import.meta.url), 'utf8');
  const source = workflow.split("node --input-type=module <<'JS'")[1].split(/\r?\n +JS\b/)[0];
  const root = mkdtempSync(join(tmpdir(), 'cf-cold-'));
  t.after(() => rmSync(root, {recursive:true, force:true}));
  const sha = '1'.repeat(40);
  const part = {schema:'factory.scan-benchmark.v1', host:{source_commit:sha,python:'3.12',cpus:4,system:'linux'},
    corpus_sha256:'b'.repeat(64), python_files:1000, lines:40000, workers:1, overall_state:'INCOMPLETE',
    static_files_audited:1000, sample_count:5, runs_seconds:[1,2,3,4,5], output_sha256:['c'.repeat(64)], peak_parent_rss_bytes:100};
  const put = (key,data) => {
    const dir=join(root,'parts',`timing-part-${sha}-${key}`);
    mkdirSync(dir,{recursive:true});
    writeFileSync(join(dir,'cold-scan.json'),JSON.stringify({...part,...data}));
  };
  const run = () => spawnSync(process.execPath,['--input-type=module','-e',
    source.replace('./scripts/scan_benchmark.mjs',new URL('./scan_benchmark.mjs',import.meta.url).href)],
    {cwd:root,env:{...process.env,GITHUB_SHA:sha},encoding:'utf8'});
  put('a',{});
  assert.notEqual(run().status,0);
  put('b',{runs_seconds:[6,7,8,9,10],peak_parent_rss_bytes:200});
  const good=run();
  assert.equal(good.status,0,good.stderr);
  const combined=JSON.parse(readFileSync(join(root,'cold-scan.json')));
  assert.deepEqual([combined.sample_count,combined.median_seconds,combined.p95_seconds,combined.peak_parent_rss_bytes],[10,5.5,10,200]);
  for(const change of [{sample_count:4},{static_files_audited:999},{output_sha256:['d'.repeat(64)]},
                       {host:{...part.host,source_commit:'2'.repeat(40)}},{overall_state:'PASS'}]) {
    put('b',change);
    assert.notEqual(run().status,0);
  }
});

test('corpus digest binds names and bytes of Python files only', t => {
  const dir = mkdtempSync(join(tmpdir(), 'scan-bench-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'pkg'));
  writeFileSync(join(dir, 'pkg', 'a.py'), 'x = 1\ny = 2\n');
  writeFileSync(join(dir, 'notes.txt'), 'ignored\n');
  const first = corpusDigest(dir);
  assert.equal(first.python_files, 1);
  assert.equal(first.lines, 2);
  writeFileSync(join(dir, 'pkg', 'a.py'), 'x = 1\ny = 3\n');
  assert.notEqual(corpusDigest(dir).corpus_sha256, first.corpus_sha256);
});

test('summary requires identical output and reports the spread', () => {
  const corpus = { corpus_sha256: 'c', python_files: 1, lines: 100 };
  const stable = summarize(corpus, 0, [{ seconds: 10, digest: 'a' }, { seconds: 10.5, digest: 'a' }, { seconds: 10.2, digest: 'a' }], {});
  assert.equal(stable.median_seconds, 10.2);
  assert.equal(stable.stable_output, true);
  assert.equal(stable.stable_timing, true);
  const drift = summarize(corpus, 0, [{ seconds: 10, digest: 'a' }, { seconds: 12, digest: 'b' }], {});
  assert.equal(drift.stable_output, false);
  assert.equal(drift.stable_timing, false);
});

test('incomplete cold runs and drift in coverage or interpreter fail closed', () => {
  const row = { seconds: 1, audited: 10, digest: 'same', state: 'ok', version: '3.12' };
  assert.throws(() => summarize({}, 1, [row], {}, 2), /incomplete/);
  for (const change of [{audited:9}, {version:'3.11'}, {state:'error'}, {digest:''}]) {
    assert.throws(() => summarize({}, 1, [row, {...row, ...change}], {}), /inconsistent/);
  }
});

test('cold samples retain upper tails and resource spikes', () => {
  const samples = Array.from({length: 100}, (_, i) => ({seconds: i + 1, peak: 500 - i, digest:'same'}));
  const row = summarize({lines: 100}, 1, samples, {});
  assert.equal(row.median_seconds, 50.5);
  assert.equal(row.p95_seconds, 95);
  assert.equal(row.p99_seconds, 99);
  assert.equal(row.peak_parent_rss_bytes, 500);
  assert.throws(() => summarize({}, 1, [], {}), /invalid timings/);
});

test('one-file reference separates fixed and marginal cost without clipping noise', () => {
  const base = {python_files:1, median_seconds:2, stable_output:true, sample_count:3,
    workers:1, static_files_audited:1, host:{python:'3.11'}, overall_state:'INCOMPLETE'};
  const full = {...base, python_files:101, static_files_audited:101, median_seconds:3};
  assert.equal(scanCosts(base,full).incremental_ms_per_file,10);
  assert.equal(scanCosts(base,full).estimated_fixed_seconds,1.99);
  assert.equal(scanCosts(base,{...full,median_seconds:1}).incremental_ms_per_file,-10);
  for (const mismatch of [{workers:2},{stable_output:false},{sample_count:2},{static_files_audited:100},
      {host:{python:'3.12'}},{overall_state:'BLOCKED'},{python_files:1}]) {
    assert.throws(()=>scanCosts(base,{...full,...mismatch}),/incomparable/);
  }
});
