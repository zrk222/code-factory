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
import { availableParallelism } from 'node:os';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { caseDigest, familiesFor, isTestPath, parseHunks, SCANNABLE_EXTENSIONS, sha256, validateRecallManifest } from './recall_harness.mjs';

/** Scannable code plus templates, markup, scripts and config-templates a fix may change (CWE-79/94/22/78 fixes often live there). */
export const SOURCE_EXTENSIONS = Object.freeze([...new Set([...SCANNABLE_EXTENSIONS,
  'html', 'htm', 'xhtml', 'svg', 'xml', 'xsl', 'xslt', 'vue', 'svelte', 'astro', 'mdx', 'twig', 'tpl', 'tmpl', 'gohtml', 'gotmpl',
  'jinja', 'jinja2', 'j2', 'njk', 'erb', 'haml', 'slim', 'jsp', 'jspx', 'jspf', 'tag', 'vm', 'ftl', 'ftlh', 'mustache', 'hbs',
  'handlebars', 'ejs', 'pug', 'jade', 'cshtml', 'razor', 'aspx', 'ascx', 'master', 'liquid', 'latte', 'phtml', 'inc',
  'eex', 'heex', 'ex', 'exs', 'kt', 'kts', 'scala', 'groovy', 'gsp', 'sh', 'bash', 'sql', 'graphql'])]);
export const HUNT_SOURCES_SCHEMA = 'factory.hunt-sources.v1';
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_CALLERS_PER_SYMBOL = 3;
export const CALLER_SNIPPET_RADIUS = 10;

// The harness's byte-pinned diff options (recall_harness.mjs prepareChanges).
const DIFF_ARGS = ['-c', 'core.quotePath=false', '-c', 'diff.suppressBlankEmpty=false', 'diff', '--no-color', '--no-ext-diff',
  '--no-textconv', '-O/dev/null', '--src-prefix=a/', '--dst-prefix=b/', '--diff-algorithm=myers', '--indent-heuristic',
  '--find-renames=50%', '-l1000', '--inter-hunk-context=0', '-U5'];

export class HuntSourcesUsageError extends Error {}
export const HUNT_SOURCES_USAGE = 'usage: hunt_sources.mjs fetch --manifest M --workdir W --out INDEX [--repo-base URL] [--jobs N] [--with-callers]';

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

const SYMBOL_DEF_RE = /(?:^|\s)(?:async\s+)?(?:def|function|func|fn|public|private|protected|static|export)\s+(?:async\s+)?(?:function\s+)?(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]{2,63})\s*\(/gm;
const SKIP_SYMBOLS = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'init', 'main', 'get', 'set', 'run', 'new', 'test', 'constructor']);

/** Extract bounded candidate symbol names defined in old-side hunted files (for 1-hop caller lookup). */
export function extractDefinedSymbols(text, maxSymbols = 24) {
  const found = [];
  const seen = new Set();
  for (const match of String(text).matchAll(SYMBOL_DEF_RE)) {
    const name = match[1];
    if (seen.has(name) || SKIP_SYMBOLS.has(name.toLowerCase())) continue;
    seen.add(name);
    found.push(name);
    if (found.length >= maxSymbols) break;
  }
  return found;
}

function callerWindow(text, lineNumber) {
  const lines = text.split('\n');
  const low = Math.max(1, lineNumber - CALLER_SNIPPET_RADIUS);
  const high = Math.min(lines.length, lineNumber + CALLER_SNIPPET_RADIUS);
  const out = [];
  for (let n = low; n <= high; n += 1) {
    out.push(`${n === lineNumber ? '>>' : '  '} ${String(n).padStart(5)} | ${lines[n - 1].slice(0, 240)}`);
  }
  return out.join('\n');
}

async function grepSymbolCallers(repo, parent, symbol, excludePaths) {
  const res = await git(repo, ['grep', '-n', '-I', '-F', '--max-count=6', `${symbol}(`, parent]);
  if (res.status !== 0 || !res.stdout) return [];
  const callRe = new RegExp(`\\b${symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`);
  const hits = [];
  const seenPaths = new Set();
  for (const line of res.stdout.split('\n')) {
    const match = line.match(/^[^:]+:([^:]+):(\d+):(.*)$/);
    if (!match) continue;
    const [, path, lineStr, body] = match;
    if (excludePaths.has(path) || isTestPath(path) || seenPaths.has(path)) continue;
    if (!callRe.test(body) || !SOURCE_EXTENSIONS.some(ext => path.endsWith(`.${ext}`))) continue;
    seenPaths.add(path);
    const blob = await git(repo, ['cat-file', 'blob', `${parent}:${path}`], { encoding: 'buffer' });
    if (blob.status !== 0 || blob.stdout.length > MAX_FILE_BYTES) continue;
    hits.push({ path, line: Number(lineStr), context: callerWindow(blob.stdout.toString('utf8'), Number(lineStr)) });
    if (hits.length >= MAX_CALLERS_PER_SYMBOL) break;
  }
  return hits;
}

async function collectCaseCallers(repo, parent, caseDir, oldFiles) {
  const excludePaths = new Set(oldFiles.map(item => item.path));
  const symbols = new Set();
  for (const item of oldFiles) {
    const text = readFileSync(join(caseDir, 'old', ...item.path.split('/')), 'utf8');
    for (const sym of extractDefinedSymbols(text, 12)) symbols.add(sym);
    if (symbols.size >= 36) break;
  }
  const callers = {};
  for (const symbol of symbols) {
    const hits = await grepSymbolCallers(repo, parent, symbol, excludePaths);
    if (hits.length) callers[symbol] = hits;
  }
  const payload = `${JSON.stringify({ schema: 'factory.hunt-callers.v1', callers }, null, 1)}\n`;
  writeFileSync(join(caseDir, 'callers.json'), payload);
  return { callers_sha256: sha256(payload), caller_symbols: Object.keys(callers).length };
}

async function prepareCase(row, repo, caseDir, repoBase, { withCallers = false } = {}) {
  const fetched = await fetchFix(repo, `${repoBase.replace(/\/?$/, '/')}${row.repository}.git`, row.fix);
  if (!fetched) return { status: 'unfetchable' };
  if (!fetched.parent) return { status: 'no_parent' };
  const diff = await git(repo, [...DIFF_ARGS, fetched.parent, row.fix, '--', ...SOURCE_EXTENSIONS.map(ext => `*.${ext}`)], { encoding: 'buffer' });
  if (diff.status !== 0) throw new Error('diff could not be read');
  writeFileSync(join(caseDir, 'diff.patch'), diff.stdout);
  const { old, skipped } = await materializeOld(repo, fetched.parent, caseDir, huntPaths(diff.stdout.toString('utf8')));
  const callerInfo = withCallers && old.length ? await collectCaseCallers(repo, fetched.parent, caseDir, old) : {};
  return { status: old.length ? 'ready' : 'no_source_change', root: join('cases', row.ghsa), revisions: { old: fetched.parent, fixed: row.fix },
    diff_sha256: sha256(diff.stdout), ...callerInfo, old, skipped };
}

/** Fetch, diff and materialize one case; returns its index row. The fetched repository is removed. */
export async function huntCase(row, { workdir, repoBase = 'https://github.com/', withCallers = false }) {
  const base = { ghsa: row.ghsa, ecosystem: row.ecosystem, families: familiesFor(row.cwes) };
  const caseDir = join(workdir, 'cases', row.ghsa);
  rmSync(caseDir, { recursive: true, force: true });
  const repo = join(caseDir, 'repo');
  mkdirSync(repo, { recursive: true });
  try {
    return { ...base, ...await prepareCase(row, repo, caseDir, repoBase, { withCallers }) };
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

export async function huntSources(manifest, { workdir, repoBase, jobs = Math.min(12, Math.max(4, availableParallelism())), withCallers = false }) {
  const manifestDigest = validateRecallManifest(manifest);
  const cases = await pool(manifest.cases, jobs, row => huntCase(row, { workdir, repoBase, withCallers }));
  const counts = {};
  for (const row of cases) counts[row.status] = (counts[row.status] ?? 0) + 1;
  return { schema: HUNT_SOURCES_SCHEMA, manifest_cases_sha256: manifestDigest, extensions_sha256: caseDigest([SOURCE_EXTENSIONS]),
    max_file_bytes: MAX_FILE_BYTES, counts, cases };
}

function cliOptions(args) {
  const option = name => { const index = args.indexOf(`--${name}`); return index < 0 ? null : args[index + 1] ?? null; };
  const [manifest, workdir, out] = ['manifest', 'workdir', 'out'].map(option);
  if (!manifest || !workdir || !out) throw new HuntSourcesUsageError('--manifest, --workdir and --out are required');
  const jobs = Number(option('jobs') ?? Math.min(12, Math.max(4, availableParallelism())));
  if (!Number.isInteger(jobs) || jobs < 1 || jobs > 16) throw new HuntSourcesUsageError('--jobs must be 1..16');
  return { manifest, workdir, out, jobs, repoBase: option('repo-base') ?? undefined, withCallers: args.includes('--with-callers') };
}

/** CLI entry: `fetch` writes the index and returns its status counts. */
export async function huntSourcesMain(argv) {
  const [command, ...args] = argv;
  if (command !== 'fetch') throw new HuntSourcesUsageError(HUNT_SOURCES_USAGE);
  const { manifest, workdir, out, jobs, repoBase, withCallers } = cliOptions(args);
  const index = await huntSources(JSON.parse(readFileSync(manifest, 'utf8')), { workdir, repoBase, jobs, withCallers });
  writeFileSync(out, `${JSON.stringify(index, null, 1)}\n`);
  return index.counts;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  huntSourcesMain(process.argv.slice(2)).then(counts => process.stdout.write(`${JSON.stringify(counts)}\n`),
    error => { process.stderr.write(`${error.message}\n`); process.exitCode = error instanceof HuntSourcesUsageError ? 2 : 1; });
}
