// Source-scope hunt sources: per manifest case, the fix diff and the old side of every source or template file, whatever
// the ecosystem. The harness keeps its registered scope for the static arms; this widens only what the lead hunter reads
// and what the source-scope union counts (registered from Q9 on). Usage: HUNT_SOURCES_USAGE.
// Per case: a blob-less --depth=2 fetch, the fix sha checked, the parent diffed with the harness's options over
// SOURCE_EXTENSIONS, then W/cases/<GHSA>/diff.patch and old/ (no tests, symlinks, submodules or files over MAX_FILE_BYTES).
import { execFile } from 'node:child_process';
import { availableParallelism } from 'node:os';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { caseDigest, familiesFor, isTestPath, parseHunks, SCANNABLE_EXTENSIONS, sha256, validateRecallManifest } from './recall_harness.mjs';
import { definedSymbol } from './lead_hunter.mjs';
import { snippet } from './lead_router.mjs';

/** Scannable code plus templates, markup, scripts and config-templates a fix may change (CWE-79/94/22/78 fixes often live there). */
export const SOURCE_EXTENSIONS = Object.freeze([...new Set([...SCANNABLE_EXTENSIONS,
  'html', 'htm', 'xhtml', 'svg', 'xml', 'xsl', 'xslt', 'vue', 'svelte', 'astro', 'mdx', 'twig', 'tpl', 'tmpl', 'gohtml', 'gotmpl',
  'jinja', 'jinja2', 'j2', 'njk', 'erb', 'haml', 'slim', 'jsp', 'jspx', 'jspf', 'tag', 'vm', 'ftl', 'ftlh', 'mustache', 'hbs',
  'handlebars', 'ejs', 'pug', 'jade', 'cshtml', 'razor', 'aspx', 'ascx', 'master', 'liquid', 'latte', 'phtml', 'inc',
  'eex', 'heex', 'ex', 'exs', 'kt', 'kts', 'scala', 'groovy', 'gsp', 'sh', 'bash', 'sql', 'graphql'])]);
export const HUNT_SOURCES_SCHEMA = 'factory.hunt-sources.v1';
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_CALLERS_PER_SYMBOL = 3, GREP_SYMBOLS_PER_CALL = 50;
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
      const tab = entry.indexOf('\t');
      modes.set(entry.slice(tab + 1), entry.slice(0, tab).split(' ')[0]);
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

const SKIP_SYMBOLS = new Set(['init', 'main', 'get', 'set', 'run', 'test', 'call', 'apply', 'handle', 'process', 'execute', 'update',
  'create', 'delete', 'render', 'index', 'show', 'load', 'save', 'open', 'close', 'read', 'write', 'start', 'stop', 'value', 'toString']);
/** Symbols indexed per hunted file and per case; every definition in file order, none chosen by the fix. */
export const CALLER_SYMBOLS = Object.freeze({ perFile: 60, perCase: 200 });
const escapeRe = text => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Symbol names an old-side hunted file defines, in file order; generic names a text search cannot tell apart are skipped. */
export function extractDefinedSymbols(text, maxSymbols = CALLER_SYMBOLS.perFile) {
  const found = new Set();
  for (const name of String(text).split('\n').map(definedSymbol)) {
    if (name?.length >= 3 && !SKIP_SYMBOLS.has(name)) found.add(name);
    if (found.size >= maxSymbols) break;
  }
  return [...found];
}

/** Calls of `symbols` in `git grep -n` output outside the fix files and tests.
 * One a file and MAX_CALLERS_PER_SYMBOL a symbol, in path order; never a definition. */
export function parseSymbolCalls(grepOutput, symbols, excludePaths) {
  const calls = symbols.map(symbol => ({ symbol, re: new RegExp(`(?:^|[^A-Za-z0-9_$])${escapeRe(symbol)}\\s*\\(`), hits: [] }));
  const rows = String(grepOutput).split('\n').map(line => line.match(/^[^:]+:([^:]+):(\d+):(.*)$/)).filter(Boolean)
    .map(([, path, line, body]) => ({ path, line: Number(line), body }))
    .filter(({ path }) => !excludePaths.has(path) && !isTestPath(path) && SOURCE_EXTENSIONS.some(ext => path.endsWith(`.${ext}`)))
    .sort((a, b) => a.path.localeCompare(b.path, 'en') || a.line - b.line);
  for (const { path, line, body } of rows) {
    const defined = definedSymbol(body);
    for (const call of calls) {
      const room = call.hits.length < MAX_CALLERS_PER_SYMBOL && !call.hits.some(hit => hit.path === path);
      if (room && defined !== call.symbol && call.re.test(body)) call.hits.push({ path, line });
    }
  }
  return new Map(calls.filter(call => call.hits.length).map(call => [call.symbol, call.hits]));
}

async function grepSymbolCallers(repo, parent, symbols, excludePaths) {
  // The fetch was blob-less: read the parent's blobs in one pack rather than one by one.
  await git(repo, ['fetch', '-q', '--refetch', `--filter=blob:limit=${MAX_FILE_BYTES}`, '--depth=1', 'origin', parent]);
  let output = '';
  for (let i = 0; i < symbols.length; i += GREP_SYMBOLS_PER_CALL) { // bounded command lines: Windows caps them near 32k characters
    const patterns = symbols.slice(i, i + GREP_SYMBOLS_PER_CALL).flatMap(symbol => ['-e', `${symbol}(`, '-e', `${symbol} (`]);
    const res = await git(repo, ['grep', '-n', '-I', '-F', ...patterns, parent, '--', ...SOURCE_EXTENSIONS.map(ext => `*.${ext}`)]);
    if (res.status > 1) throw new Error('caller search failed'); // status 1 only means no match
    output += res.stdout ?? '';
  }
  const found = parseSymbolCalls(output, symbols, excludePaths), texts = new Map();
  for (const hit of [...found.values()].flat()) {
    if (!texts.has(hit.path)) {
      const blob = await git(repo, ['cat-file', 'blob', `${parent}:${hit.path}`], { encoding: 'buffer' });
      texts.set(hit.path, blob.status === 0 && blob.stdout.length <= MAX_FILE_BYTES ? blob.stdout.toString('utf8') : null);
    }
    if (texts.get(hit.path) !== null) hit.context = snippet(texts.get(hit.path), hit.line, { before: CALLER_SNIPPET_RADIUS, after: CALLER_SNIPPET_RADIUS });
  }
  return new Map([...found].map(([symbol, hits]) => [symbol, hits.filter(hit => hit.context)]).filter(([, hits]) => hits.length));
}

async function collectCaseCallers(repo, parent, caseDir, oldFiles) {
  const symbols = new Set();
  for (const item of oldFiles) {
    const text = readFileSync(join(caseDir, 'old', ...item.path.split('/')), 'utf8');
    for (const sym of extractDefinedSymbols(text)) if (symbols.size < CALLER_SYMBOLS.perCase) symbols.add(sym);
  }
  const found = symbols.size ? await grepSymbolCallers(repo, parent, [...symbols], new Set(oldFiles.map(item => item.path))) : new Map();
  const callers = Object.fromEntries([...found].sort(([a], [b]) => (a < b ? -1 : 1)));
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
  const out = new Array(items.length); let next = 0;
  await Promise.all(Array.from({ length: Math.min(jobs, items.length) }, async () => {
    while (next < items.length) { const index = next++; out[index] = await run(items[index]); }
  }));
  return out;
}

export async function huntSources(manifest, { workdir, repoBase, jobs = Math.min(12, Math.max(4, availableParallelism())), withCallers = false }) {
  const manifestDigest = validateRecallManifest(manifest);
  const cases = await pool(manifest.cases, jobs, row => huntCase(row, { workdir, repoBase, withCallers }));
  const counts = cases.reduce((acc, row) => ({ ...acc, [row.status]: (acc[row.status] ?? 0) + 1 }), {});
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
