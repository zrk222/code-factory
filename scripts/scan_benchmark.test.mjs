import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { corpusDigest, summarize } from './scan_benchmark.mjs';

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
