// Source-scope hunt sources: for each manifest case, the fix diff and the old-side files over
// every source or template file type, whatever the advisory's ecosystem. The recall harness
// keeps its registered ecosystem scope for the static arms; this widens only what the lead
// hunter reads and what the source-scope union counts (registered from Q9 on).
//
//   node scripts/hunt_sources.mjs fetch --manifest M --workdir W --out INDEX [--repo-base URL] [--jobs 4]
//
// Per case: fetch the fix with --filter=blob:none --depth=2, verify the fix sha, diff the
// parent with the harness's diff options over SOURCE_EXTENSIONS, and write
// W/cases/<GHSA>/diff.patch and the old side of every file with old hunk lines (test paths,
// symlinks, submodules and files over MAX_FILE_BYTES skipped) under W/cases/<GHSA>/old/.
import { execFile } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { caseDigest, familiesFor, isTestPath, parseHunks, SCANNABLE_EXTENSIONS, sha256, validateRecallManifest } from './recall_harness.mjs';

/** Scannable code plus templates and markup a fix may change (CWE-79/94 fixes often live there). */
export const SOURCE_EXTENSIONS = Object.freeze([...new Set([...SCANNABLE_EXTENSIONS,
  'html', 'htm', 'xhtml', 'vue', 'svelte', 'astro', 'twig', 'tpl', 'tmpl', 'gohtml', 'gotmpl', 'jinja', 'jinja2', 'j2',
  'njk', 'erb', 'haml', 'slim', 'jsp', 'jspx', 'vm', 'ftl', 'ftlh', 'mustache', 'hbs', 'handlebars', 'ejs', 'pug', 'jade',
  'cshtml', 'razor', 'liquid', 'latte', 'kt', 'kts', 'scala', 'groovy', 'gsp'])]);
export const HUNT_SOURCES_SCHEMA = 'factory.hunt-sources.v1';
export const MAX_FILE_BYTES = 2 * 1024 * 1024;

// The harness's byte-pinned diff options (recall_harness.mjs prepareChanges).
const DIFF_ARGS = ['-c', 'core.quotePath=false', '-c', 'diff.suppressBlankEmpty=false', 'diff', '--no-color', '--no-ext-diff',
  '--no-textconv', '-O/dev/null', '--src-prefix=a/', '--dst-prefix=b/', '--diff-algorithm=myers', '--indent-heuristic',
  '--find-renames=50%', '-l1000', '--inter-hunk-context=0', '-U5'];

export class HuntSourcesUsageError extends Error {}
export const HUNT_SOURCES_USAGE = 'usage: hunt_sources.mjs fetch --manifest M --workdir W --out INDEX [--repo-base URL] [--jobs N]';

function git(cwd, args, { encoding = 'utf8' } = {}) {
  return new Promise(done => execFile('git', args, { cwd, encoding: encoding === 'buffer' ? 'buffer' : 'utf8', maxBuffer: 256 * 1024 * 1024,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } }, (error, stdout, stderr) => done({ status: error ? (error.code ?? 1) : 0, stdout, stderr })));
}

/** A diff path is written only if it stays inside `root` and has no empty, dot, backslash or NUL segments. */
export function containedPath(root, path) {
  const bad = part => !part || part === '.' || part === '..' || /[\\\0]/.test(part);
  if (path.startsWith('/') || path.split('/').some(bad)) return null;
  const target = resolve(root, ...path.split('/'));
  return target.startsWith(resolve(root) + sep) ? target : null;
}

/** Old-side source files with old hunk lines, test paths excluded, sorted. */
export function huntPaths(diff) {
  return Object.entries(parseHunks(diff, SOURCE_EXTENSIONS)).filter(([path, hunk]) => hunk.old.length && !isTestPath(path)).map(([path]) => path).sort();
}

async function treeModes(repo, revision, paths) {
  const modes = new Map();
  for (let index = 0; index < paths.length; index += 200) {
    const listed = await git(repo, ['--literal-pathspecs', 'ls-tree', '-z', revision, '--', ...paths.slice(index, index + 200)]);
    if (listed.status !== 0) throw new Error('old tree could not be listed');
    for (const entry of listed.stdout.split('\0').filter(Boolean)) {
      const [meta, path] = [entry.slice(0, entry.indexOf('\t')), entry.slice(entry.indexOf('\t') + 1)];
      modes.set(path, meta.split(' ')[0]);
    }
  }
  return modes;
}

// Fetch the fix and its parent into a bare, blob-less repository; null when the fix is unreachable.
async function fetchFix(repo, url, fix) {
  for (const args of [['init', '-q', '--bare'], ['remote', 'add', 'origin', url]]) {
    if ((await git(repo, args)).status !== 0) throw new Error('git setup failed');
  }
  const fetched = await git(repo, ['fetch', '-q', '--filter=blob:none', '--depth=2', 'origin', fix]);
  if (fetched.status !== 0) return null;
  const revision = await git(repo, ['rev-list', '--parents', '--max-count=1', 'FETCH_HEAD']);
  const [fetchedFix, parent] = revision.stdout.trim().split(/\s+/);
  if (revision.status !== 0 || fetchedFix !== fix) throw new Error('fetched revision differs from the manifest');
  return { parent: parent ?? null };
}

// Why a hunted path is not written, or null when it is a regular file inside the case directory.
const skipReason = (target, mode) => (!target ? 'unsafe path' : ['100644', '100755'].includes(mode) ? null : 'not a regular file');

// Write the old side of every hunted path under caseDir/old.
async function materializeOld(repo, parent, caseDir, paths) {
  const modes = await treeModes(repo, parent, paths);
  const old = [], skipped = [];
  for (const path of paths) {
    const target = containedPath(join(caseDir, 'old'), path);
    const reason = skipReason(target, modes.get(path));
    if (reason) { skipped.push({ path, reason }); continue; }
    const blob = await git(repo, ['cat-file', 'blob', `${parent}:${path}`], { encoding: 'buffer' });
    if (blob.status !== 0) throw new Error(`old file could not be read: ${path}`);
    if (blob.stdout.length > MAX_FILE_BYTES) { skipped.push({ path, reason: 'too large' }); continue; }
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, blob.stdout);
    old.push({ path, sha256: sha256(blob.stdout), bytes: blob.stdout.length });
  }
  return { old, skipped };
}

async function prepareCase(row, repo, caseDir, repoBase) {
  const fetched = await fetchFix(repo, `${repoBase.replace(/\/?$/, '/')}${row.repository}.git`, row.fix);
  if (!fetched) return { status: 'unfetchable' };
  if (!fetched.parent) return { status: 'no_parent' };
  const diff = await git(repo, [...DIFF_ARGS, fetched.parent, row.fix, '--', ...SOURCE_EXTENSIONS.map(ext => `*.${ext}`)], { encoding: 'buffer' });
  if (diff.status !== 0) throw new Error('diff could not be read');
  writeFileSync(join(caseDir, 'diff.patch'), diff.stdout);
  const { old, skipped } = await materializeOld(repo, fetched.parent, caseDir, huntPaths(diff.stdout.toString('utf8')));
  return { status: old.length ? 'ready' : 'no_source_change', root: join('cases', row.ghsa), revisions: { old: fetched.parent, fixed: row.fix },
    diff_sha256: sha256(diff.stdout), old, skipped };
}

/** Fetch, diff and materialize one case; returns its index row. The fetched repository is removed. */
export async function huntCase(row, { workdir, repoBase = 'https://github.com/' }) {
  const base = { ghsa: row.ghsa, ecosystem: row.ecosystem, families: familiesFor(row.cwes) };
  const caseDir = join(workdir, 'cases', row.ghsa);
  rmSync(caseDir, { recursive: true, force: true });
  const repo = join(caseDir, 'repo');
  mkdirSync(repo, { recursive: true });
  try {
    return { ...base, ...await prepareCase(row, repo, caseDir, repoBase) };
  } catch (error) {
    return { ...base, status: 'incomplete', error: String(error.message ?? error).slice(0, 300) };
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
}

async function pool(items, jobs, run) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(jobs, items.length) }, async () => {
    while (next < items.length) { const index = next++; out[index] = await run(items[index]); }
  }));
  return out;
}

export async function huntSources(manifest, { workdir, repoBase, jobs = 4 }) {
  const manifestDigest = validateRecallManifest(manifest);
  const cases = await pool(manifest.cases, jobs, row => huntCase(row, { workdir, repoBase }));
  const counts = {};
  for (const row of cases) counts[row.status] = (counts[row.status] ?? 0) + 1;
  return { schema: HUNT_SOURCES_SCHEMA, manifest_cases_sha256: manifestDigest, extensions_sha256: caseDigest([SOURCE_EXTENSIONS]),
    max_file_bytes: MAX_FILE_BYTES, counts, cases };
}

function cliOptions(args) {
  const option = name => { const index = args.indexOf(`--${name}`); return index < 0 ? null : args[index + 1] ?? null; };
  const [manifest, workdir, out] = ['manifest', 'workdir', 'out'].map(option);
  if (!manifest || !workdir || !out) throw new HuntSourcesUsageError('--manifest, --workdir and --out are required');
  const jobs = Number(option('jobs') ?? 4);
  if (!Number.isInteger(jobs) || jobs < 1 || jobs > 16) throw new HuntSourcesUsageError('--jobs must be 1..16');
  return { manifest, workdir, out, jobs, repoBase: option('repo-base') ?? undefined };
}

/** CLI entry: `fetch` writes the index and returns its status counts. */
export async function huntSourcesMain(argv) {
  const [command, ...args] = argv;
  if (command !== 'fetch') throw new HuntSourcesUsageError(HUNT_SOURCES_USAGE);
  const { manifest, workdir, out, jobs, repoBase } = cliOptions(args);
  const index = await huntSources(JSON.parse(readFileSync(manifest, 'utf8')), { workdir, repoBase, jobs });
  writeFileSync(out, `${JSON.stringify(index, null, 1)}\n`);
  return index.counts;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  huntSourcesMain(process.argv.slice(2)).then(counts => process.stdout.write(`${JSON.stringify(counts)}\n`),
    error => { process.stderr.write(`${error.message}\n`); process.exitCode = error instanceof HuntSourcesUsageError ? 2 : 1; });
}
