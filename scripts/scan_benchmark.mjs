// Cold timing for `factory scan --static-only` (plan milestone M0).
//   node scripts/scan_benchmark.mjs CORPUS_DIR OUT_JSON [--runs N] [--workers N] [--python BIN] [--generate FILES] [--reference ONE_FILE_DIR]
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { cpus, platform } from 'node:os';
import { pathToFileURL } from 'node:url';
import { join, relative } from 'node:path';
export function corpusDigest(root) {
  const files = readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile() && entry.name.endsWith('.py'))
    .map(entry => relative(root, join(entry.parentPath ?? entry.path, entry.name)).split('\\').join('/')).sort();
  const digest = createHash('sha256');
  let lines = 0;
  for (const path of files) {
    const data = readFileSync(join(root, path));
    digest.update(Buffer.concat([Buffer.from(path + '\0'), createHash('sha256').update(data).digest()]));
    lines += data.toString('latin1').split('\n').length - 1;
  }
  return { corpus_sha256: digest.digest('hex'), python_files: files.length, lines };
}
export function summarize(corpus, workers, results, host, expectedRuns = results.length) {
  if (results.length !== expectedRuns) throw new Error('incomplete trial count');
  if (results.some(r => typeof r.digest !== 'string' || !r.digest ||
      r.audited !== results[0].audited || r.state !== results[0].state || r.version !== results[0].version))
    throw new Error('inconsistent measurement profile');
  const times = results.map(run => run.seconds).sort((a, b) => a - b);
  const outputs = [...new Set(results.map(run => run.digest))].sort();
  const quantile = q => times[Math.ceil(times.length * q) - 1];
  const median = (quantile(.5) + times[Math.floor(times.length/2)]) / 2;
  const rss = results.map(r => r.peak);
  if (!times.length || times.some(t => !Number.isFinite(t) || t < 0)) throw new Error('invalid timings');
  const spread = median ? (times.at(-1) - times[0]) / median : 0;
  const round = (value, places) => Number(value.toFixed(places));
  return { schema: 'factory.scan-benchmark.v1', ...corpus, host, workers,
    sample_count: results.length, p95_seconds: round(quantile(.95), 3), p99_seconds: round(quantile(.99), 3),
    peak_parent_rss_bytes: rss.every(Number.isSafeInteger) ? Math.max(...rss) : null,
    overall_state: results[0].state, static_files_audited: results[0].audited,
    runs_seconds: times.map(time => round(time, 3)), median_seconds: round(median, 3), spread: round(spread, 4),
    lines_per_second: median ? Math.round(corpus.lines / median) : null, output_sha256: outputs,
    stable_output: outputs.length === 1, stable_timing: spread <= 0.10 };
}
export function scanCosts(base, full) {
  const same = key => JSON.stringify(base[key]) === JSON.stringify(full[key]);
  if (![base, full].every(r => r.stable_output && r.static_files_audited === r.python_files) ||
      base.python_files !== 1 || full.python_files <= 1 ||
      !['workers','host','sample_count','overall_state'].every(same)) throw new Error('incomparable scan measurements');
  const slope = (full.median_seconds - base.median_seconds) / (full.python_files - 1);
  return { reference: base, estimated_fixed_seconds: Number((base.median_seconds - slope).toFixed(6)),
    incremental_ms_per_file: Number((1000 * slope).toFixed(4)) };
}

function main(argv) {
  const [corpus, out, ...rest] = argv;
  const option = (name, fallback) => (rest.includes(name) ? rest[rest.indexOf(name) + 1] : fallback);
  if (!corpus || !out) throw new Error('Usage: scan_benchmark.mjs CORPUS_DIR OUT_JSON [options]');
  const runs = Number(option('--runs', '3')), workers = Number(option('--workers', '0'));
  const python = option('--python', process.platform === 'win32' ? 'python' : 'python3');
  if (!Number.isSafeInteger(runs) || runs < 1 || !Number.isSafeInteger(workers) || workers < 0)
    throw new Error('runs must be positive and workers nonnegative integers');
  const invoke = args => {
    const result = spawnSync(python, ['-m','factoryline.runtime_audit_performance',...args], {encoding:'utf8'});
    if (result.status !== 0) throw new Error(result.stderr || String(result.error));
    return result.stdout;
  };
  if (rest.includes('--generate')) invoke(['--generate', corpus, option('--generate')]);
  const measure = root => {
    const before = corpusDigest(root);
    if (!before.python_files) throw new Error('empty Python corpus');
    const results = JSON.parse(invoke(['--measure', root, String(runs), String(workers)]));
    if (before.corpus_sha256 !== corpusDigest(root).corpus_sha256 ||
        results.some(r => r.audited !== before.python_files)) throw new Error('input or coverage mismatch');
    return summarize(before, workers, results, { cpus: cpus().length, system: platform(),
      python: results[0].version, source_commit: process.env.GITHUB_SHA ?? null }, runs);
  };
  const receipt = measure(corpus);
  if (rest.includes('--reference')) receipt.costs = scanCosts(measure(option('--reference')), receipt);
  receipt.tail_note = runs < 100 ? 'Sample quantiles only. Fewer than 100 cold starts.' : 'Empirical sample quantiles.';
  writeFileSync(out, JSON.stringify(receipt, null, 2) + '\n');
  console.log(JSON.stringify({ median_seconds: receipt.median_seconds, spread: receipt.spread, stable_output: receipt.stable_output, stable_timing: receipt.stable_timing }));
  return receipt.stable_output ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = main(process.argv.slice(2));
