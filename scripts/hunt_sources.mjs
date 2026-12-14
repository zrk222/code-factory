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
import { calledNames, calleeSnippet, definedSymbol } from './lead_hunter.mjs';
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
export const HUNT_SOURCES_USAGE = 'usage: hunt_sources.mjs fetch --manifest M --workdir W --out INDEX [--repo-base URL] [--jobs N] [--with-callers] [--with-callees]';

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

// `git grep -n` rows outside the fix files, tests and (unless `vendored`) vendored or built code, in path and line order.
const grepRows = (output, exclude, vendored = true) => String(output).split('\n').map(line => line.match(/^[^:]+:([^:]+):(\d+):(.*)$/)).filter(Boolean)
  .map(([, path, line, body]) => ({ path, line: Number(line), body, defined: definedSymbol(body) })).filter(({ path }) => !exclude.has(path) && !isTestPath(path)
    && (vendored || !/(?:^|\/)(?:vendor|node_modules|third_party|thirdparty|bower_components|dist|build|min)\//i.test(path)) && SOURCE_EXTENSIONS.some(ext => path.endsWith(`.${ext}`)))
  .sort((a, b) => a.path.localeCompare(b.path, 'en') || a.line - b.line);

/** Calls of `symbols` in `git grep -n` output outside the fix files and tests.
 * One a file and MAX_CALLERS_PER_SYMBOL a symbol, in path order; never a definition. */
export function parseSymbolCalls(grepOutput, symbols, excludePaths) {
  const calls = symbols.map(symbol => ({ symbol, re: new RegExp(`(?:^|[^A-Za-z0-9_$])${escapeRe(symbol)}\\s*\\(`), hits: [] }));
  for (const { path, line, body, defined } of grepRows(grepOutput, excludePaths)) {
    for (const call of calls) {
      const room = call.hits.length < MAX_CALLERS_PER_SYMBOL && !call.hits.some(hit => hit.path === path);
      if (room && defined !== call.symbol && call.re.test(body)) call.hits.push({ path, line });
    }
  }
  return new Map(calls.filter(call => call.hits.length).map(call => [call.symbol, call.hits]));
}

/** Each symbol's one definition outside fix files, tests and vendored code: a name defined twice cannot be resolved by text. */
export function parseSymbolDefinitions(grepOutput, symbols, excludePaths) {
  const wanted = new Set(symbols), found = new Map();
  for (const { path, line, defined } of grepRows(grepOutput, excludePaths, false)) if (wanted.has(defined)) found.set(defined, found.has(defined) ? null : { path, line });
  return new Map([...found].filter(([, hit]) => hit));
}

/** Names an old-side hunted file calls but does not define, in file order: the names its packets look callees up by. */
export function extractCalledSymbols(text, defined, maxSymbols = CALLER_SYMBOLS.perFile) { return [...new Set(String(text).split('\n')
  .flatMap(row => calledNames(row).filter(name => !defined.has(name) && name !== definedSymbol(row))))].slice(0, maxSymbols); }

async function grepSymbols(repo, parent, symbols) { // `symbol(` and `symbol (` lines of the parent tree
  let output = '';
  for (let i = 0; i < symbols.length; i += GREP_SYMBOLS_PER_CALL) { // bounded command lines: Windows caps them near 32k characters
    const patterns = symbols.slice(i, i + GREP_SYMBOLS_PER_CALL).flatMap(symbol => ['-e', `${symbol}(`, '-e', `${symbol} (`]);
    const res = await git(repo, ['grep', '-n', '-I', '-F', ...patterns, parent, '--', ...SOURCE_EXTENSIONS.map(ext => `*.${ext}`)]);
    if (res.status > 1) throw new Error('symbol search failed'); // status 1 only means no match
    output += res.stdout ?? '';
  }
  return output;
}

async function collectCaseCallers(repo, parent, caseDir, oldFiles, withCallees = false) {
  const texts = oldFiles.map(item => readFileSync(join(caseDir, 'old', ...item.path.split('/')), 'utf8'));
  const symbols = [...new Set(texts.flatMap(text => extractDefinedSymbols(text)))].slice(0, CALLER_SYMBOLS.perCase);
  const called = withCallees ? [...new Set(texts.flatMap(text => extractCalledSymbols(text, new Set(symbols))))].slice(0, CALLER_SYMBOLS.perCase) : [];
  // The fetch was blob-less: read the parent's blobs in one pack rather than one by one.
  if (symbols.length || called.length) await git(repo, ['fetch', '-q', '--refetch', `--filter=blob:limit=${MAX_FILE_BYTES}`, '--depth=1', 'origin', parent]);
  const exclude = new Set(oldFiles.map(item => item.path)), blobs = new Map(), textOf = path => blobs.get(path) ?? blobs.set(path, git(repo, ['cat-file', 'blob',
    `${parent}:${path}`], { encoding: 'buffer' }).then(b => (b.status === 0 && b.stdout.length <= MAX_FILE_BYTES ? b.stdout.toString('utf8') : null))).get(path);
  const callers = {}, callees = {};
  for (const [symbol, hits] of symbols.length ? parseSymbolCalls(await grepSymbols(repo, parent, symbols), symbols, exclude) : []) {
    for (const hit of hits) if ((await textOf(hit.path)) !== null) hit.context = snippet(await textOf(hit.path), hit.line, { before: CALLER_SNIPPET_RADIUS, after: CALLER_SNIPPET_RADIUS });
    if (hits.some(hit => hit.context)) callers[symbol] = hits.filter(hit => hit.context);
  }
  for (const [symbol, hit] of called.length ? parseSymbolDefinitions(await grepSymbols(repo, parent, called), called, exclude) : []) {
    if ((await textOf(hit.path)) !== null) callees[symbol] = { ...hit, snippet: calleeSnippet((await textOf(hit.path)).split('\n'), hit.line - 1) };
  }
  const sorted = map => Object.fromEntries(Object.entries(map).sort(([a], [b]) => (a < b ? -1 : 1)));
  const payload = `${JSON.stringify({ schema: 'factory.hunt-callers.v1', callers: sorted(callers), ...(withCallees ? { callees: sorted(callees) } : {}) }, null, 1)}\n`;
  writeFileSync(join(caseDir, 'callers.json'), payload);
  return { callers_sha256: sha256(payload), caller_symbols: Object.keys(callers).length, ...(withCallees ? { callee_symbols: Object.keys(callees).length } : {}) };
}

async function prepareCase(row, repo, caseDir, repoBase, { withCallers = false, withCallees = false } = {}) {
  const fetched = await fetchFix(repo, `${repoBase.replace(/\/?$/, '/')}${row.repository}.git`, row.fix);
  if (!fetched) return { status: 'unfetchable' };
  if (!fetched.parent) return { status: 'no_parent' };
  const diff = await git(repo, [...DIFF_ARGS, fetched.parent, row.fix, '--', ...SOURCE_EXTENSIONS.map(ext => `*.${ext}`)], { encoding: 'buffer' });
  if (diff.status !== 0) throw new Error('diff could not be read');
  writeFileSync(join(caseDir, 'diff.patch'), diff.stdout);
  const { old, skipped } = await materializeOld(repo, fetched.parent, caseDir, huntPaths(diff.stdout.toString('utf8')));
  const callerInfo = (withCallers || withCallees) && old.length ? await collectCaseCallers(repo, fetched.parent, caseDir, old, withCallees) : {};
  return { status: old.length ? 'ready' : 'no_source_change', root: join('cases', row.ghsa), revisions: { old: fetched.parent, fixed: row.fix },
    diff_sha256: sha256(diff.stdout), ...callerInfo, old, skipped };
}

/** Fetch, diff and materialize one case; returns its index row. The fetched repository is removed. */
export async function huntCase(row, { workdir, repoBase = 'https://github.com/', withCallers = false, withCallees = false }) {
  const base = { ghsa: row.ghsa, ecosystem: row.ecosystem, families: familiesFor(row.cwes) };
  const caseDir = join(workdir, 'cases', row.ghsa);
  rmSync(caseDir, { recursive: true, force: true });
  const repo = join(caseDir, 'repo');
  mkdirSync(repo, { recursive: true });
  try {
    return { ...base, ...await prepareCase(row, repo, caseDir, repoBase, { withCallers, withCallees }) };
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

export async function huntSources(manifest, { workdir, repoBase, jobs = Math.min(12, Math.max(4, availableParallelism())), withCallers = false, withCallees = false }) {
  const manifestDigest = validateRecallManifest(manifest);
  const cases = await pool(manifest.cases, jobs, row => huntCase(row, { workdir, repoBase, withCallers, withCallees }));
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
  return { manifest, workdir, out, jobs, repoBase: option('repo-base') ?? undefined, withCallers: args.includes('--with-callers'), withCallees: args.includes('--with-callees') };
}

/** CLI entry: `fetch` writes the index and returns its status counts. */
export async function huntSourcesMain(argv) {
  const [command, ...args] = argv;
  if (command !== 'fetch') throw new HuntSourcesUsageError(HUNT_SOURCES_USAGE);
  const { manifest, workdir, out, jobs, repoBase, withCallers, withCallees } = cliOptions(args);
  const index = await huntSources(JSON.parse(readFileSync(manifest, 'utf8')), { workdir, repoBase, jobs, withCallers, withCallees });
  writeFileSync(out, `${JSON.stringify(index, null, 1)}\n`);
  return index.counts;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  huntSourcesMain(process.argv.slice(2)).then(counts => process.stdout.write(`${JSON.stringify(counts)}\n`),
    error => { process.stderr.write(`${error.message}\n`); process.exitCode = error instanceof HuntSourcesUsageError ? 2 : 1; });
}
