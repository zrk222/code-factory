import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { corpusDigest, summarize, scanCosts } from './scan_benchmark.mjs';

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
