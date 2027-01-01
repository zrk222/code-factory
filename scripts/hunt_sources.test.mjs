import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { CALLER_SYMBOLS, containedPath, extractCalledSymbols, extractDefinedSymbols, huntCase, parseSymbolCalls, parseSymbolDefinitions, huntPaths, huntSources, huntSourcesMain, HUNT_SOURCES_SCHEMA, HUNT_SOURCES_USAGE, HuntSourcesUsageError, MAX_FILE_BYTES,
  SOURCE_EXTENSIONS } from './hunt_sources.mjs';
import { caseDigest, LANGUAGES, SCANNABLE_EXTENSIONS, sha256 } from './recall_harness.mjs';

const run = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env,
  GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' } }).trim();

function fixtureRepo(root) {
  const repo = join(root, 'acme', 'shop.git');
  mkdirSync(join(repo, 'templates'), { recursive: true });
  mkdirSync(join(repo, 'tests'), { recursive: true });
  run(repo, 'init', '-q', '-b', 'main');
  for (const [key, value] of [['uploadpack.allowFilter', 'true'], ['uploadpack.allowAnySHA1InWant', 'true']]) run(repo, 'config', key, value);
  writeFileSync(join(repo, 'app.go'), 'package app\n\nfunc Name(v string) string {\n\treturn v\n}\n');
  writeFileSync(join(repo, 'templates', 'page.html'), '<p>\n{{ .Name | safe }}\n</p>\n');
  writeFileSync(join(repo, 'tests', 'page_test.go'), 'package tests\n// old\n');
  writeFileSync(join(repo, 'README.md'), 'old\n');
  writeFileSync(join(repo, 'big.go'), `package app\n${'// pad\n'.repeat(MAX_FILE_BYTES / 7 + 10)}`);
  symlinkSync('app.go', join(repo, 'link.go'));
  run(repo, 'add', '-A');
  run(repo, 'commit', '-q', '-m', 'one');
  writeFileSync(join(repo, 'templates', 'page.html'), '<p>\n{{ .Name }}\n</p>\n');
  writeFileSync(join(repo, 'tests', 'page_test.go'), 'package tests\n// new\n');
  writeFileSync(join(repo, 'README.md'), 'new\n');
  writeFileSync(join(repo, 'big.go'), 'package app\n');
  writeFileSync(join(repo, 'added.go'), 'package app\n');
  rmSync(join(repo, 'link.go'));
  symlinkSync('added.go', join(repo, 'link.go'));
  run(repo, 'add', '-A');
  run(repo, 'commit', '-q', '-m', 'fix');
  return { parent: run(repo, 'rev-parse', 'HEAD~1'), fix: run(repo, 'rev-parse', 'HEAD') };
}

const manifestOf = cases => ({ cases, cases_sha256: caseDigest(cases) });

test('source scope widens the harness scope with templates and markup', () => {
  for (const ext of SCANNABLE_EXTENSIONS) assert.ok(SOURCE_EXTENSIONS.includes(ext));
  for (const exts of Object.values(LANGUAGES)) for (const ext of exts) assert.ok(SOURCE_EXTENSIONS.includes(ext));
  for (const ext of ['html', 'twig', 'jsp', 'erb', 'gohtml', 'vue', 'kt', 'svg', 'xml', 'phtml', 'aspx', 'mdx', 'eex', 'sh', 'sql']) assert.ok(SOURCE_EXTENSIONS.includes(ext));
  assert.equal(new Set(SOURCE_EXTENSIONS).size, SOURCE_EXTENSIONS.length);
});

test('extractDefinedSymbols and --with-callers index 1-hop callers from the old-side tree', async () => {
  assert.deepEqual(extractDefinedSymbols('def render_note(body):\n    return body\n'), ['render_note']);
  const root = mkdtempSync(join(tmpdir(), 'hunt-callers-'));
  try {
    const repo = join(root, 'remotes', 'acme', 'app.git');
    mkdirSync(repo, { recursive: true });
    run(repo, 'init', '-q', '-b', 'main');
    for (const [k, v] of [['uploadpack.allowFilter', 'true'], ['uploadpack.allowAnySHA1InWant', 'true']]) run(repo, 'config', k, v);
    // 55 earlier definitions put load_user_file in the second git grep batch.
    const fillers = Array.from({ length: 55 }, (_, i) => `def filler_${i}(x):\n    return x\n`).join('');
    writeFileSync(join(repo, 'helper.py'), `${fillers}def load_user_file(name):\n    return open(name).read()\n`);
    writeFileSync(join(repo, 'views.py'), 'from helper import load_user_file\ndef view(req):\n    return load_user_file(req.args["p"])\n');
    run(repo, 'add', '-A');
    run(repo, 'commit', '-q', '-m', 'base');
    writeFileSync(join(repo, 'helper.py'), `${fillers}def load_user_file(name):\n    return open(safe(name)).read()\n`);
    run(repo, 'add', '-A');
    run(repo, 'commit', '-q', '-m', 'fix');
    const fix = run(repo, 'rev-parse', 'HEAD');
    const workdir = join(root, 'work');
    const row = { ghsa: 'GHSA-1111-2222-3333', ecosystem: 'PyPI', cwes: ['CWE-22'], repository: 'acme/app', fix };
    const idx = await huntSources(manifestOf([row]), { workdir, repoBase: pathToFileURL(join(root, 'remotes')).href, withCallers: true });
    assert.equal(idx.cases[0].caller_symbols, 1);
    const callers = JSON.parse(readFileSync(join(workdir, idx.cases[0].root, 'callers.json'), 'utf8'));
    assert.equal(callers.callers.load_user_file[0].path, 'views.py');
    assert.equal(callers.callers.load_user_file[0].line, 3);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('caller index reads every definition and keeps one real call per file', () => {
  const text = ['class Store {', '  public String renderPage(String name) {', '    return name;', '  }', '}',
    'def fetch_page(url):', '    return url', 'export const parse = (raw) => raw', 'def read(x):', '    pass'].join('\n');
  assert.deepEqual(extractDefinedSymbols(text), ['renderPage', 'fetch_page', 'parse']);
  assert.equal(extractDefinedSymbols(text, 1).length, 1);
  const grep = ['P:web/a.py:4:    return fetch_page(u)', 'P:web/a.py:9:    fetch_page(v)', 'P:web/b.py:2:def fetch_page(url):',
    'P:tests/t.py:1:fetch_page(1)', 'P:fix.py:3:fetch_page(2)', 'P:web/c.java:7:  s = store.renderPage (n);', 'P:web/d.md:1:fetch_page(3)',
    'P:web/e.py:1:prefetch_page(4)', 'P:web/f.py:1:x.fetch_page(5)', 'P:web/g.py:1:fetch_page(6)', 'P:web/h.py:1:fetch_page(7)'].join('\n');
  const found = parseSymbolCalls(grep, ['fetch_page', 'renderPage', 'absent'], new Set(['fix.py']));
  assert.deepEqual(found.get('fetch_page'), [{ path: 'web/a.py', line: 4 }, { path: 'web/f.py', line: 1 }, { path: 'web/g.py', line: 1 }]);
  assert.deepEqual(found.get('renderPage'), [{ path: 'web/c.java', line: 7 }]);
  assert.equal(found.has('absent'), false);
  assert.deepEqual(CALLER_SYMBOLS, { perFile: 60, perCase: 200 });
});

test('callee index: called-not-defined names, first real definition outside fix files and tests', () => {
  const text = ['def view(req):', '    if check(req):', '        return render_note(load_user_file(req.args["p"]))', '    print(x)', 'def render_note(b):', '    return b'].join('\n');
  assert.deepEqual(extractCalledSymbols(text, new Set(['render_note'])), ['check', 'load_user_file']);
  assert.equal(extractCalledSymbols(text, new Set(), 1).length, 1);
  const grep = ['P:tests/t.py:1:def load_user_file(n):', 'P:fix.py:2:def load_user_file(n):', 'P:vendor/x/u.py:4:def load_user_file(n):',
    'P:lib/a.py:3:    return load_user_file(n)', 'P:lib/b.py:5:def load_user_file(name):', 'P:lib/c.md:1:def check(x):',
    'P:lib/m.py:1:def get_name(self):', 'P:lib/n.py:7:def get_name(self):'].join('\n');
  const found = parseSymbolDefinitions(grep, ['load_user_file', 'check', 'get_name'], new Set(['fix.py']));
  // Fix files, tests, vendored code and non-source files are not definitions; a name defined twice is ambiguous and dropped.
  assert.deepEqual(found.get('load_user_file'), { path: 'lib/b.py', line: 5 });
  assert.deepEqual([found.has('check'), found.has('get_name')], [false, false]);
});

test('--with-callees indexes the definitions a hunted file calls, beside its callers', async () => {
  const root = mkdtempSync(join(tmpdir(), 'hunt-callees-'));
  try {
    const repo = join(root, 'remotes', 'acme', 'app.git');
    mkdirSync(repo, { recursive: true });
    run(repo, 'init', '-q', '-b', 'main');
    for (const [k, v] of [['uploadpack.allowFilter', 'true'], ['uploadpack.allowAnySHA1InWant', 'true']]) run(repo, 'config', k, v);
    writeFileSync(join(repo, 'helper.py'), 'def load_user_file(name):\n    return open(name).read()\n');
    writeFileSync(join(repo, 'views.py'), 'from helper import load_user_file\ndef view(req):\n    return load_user_file(req.args["p"])\n');
    run(repo, 'add', '-A');
    run(repo, 'commit', '-q', '-m', 'base');
    writeFileSync(join(repo, 'views.py'), 'from helper import load_user_file\ndef view(req):\n    return load_user_file(safe(req.args["p"]))\n');
    run(repo, 'add', '-A');
    run(repo, 'commit', '-q', '-m', 'fix');
    const row = { ghsa: 'GHSA-1111-2222-4444', ecosystem: 'PyPI', cwes: ['CWE-22'], repository: 'acme/app', fix: run(repo, 'rev-parse', 'HEAD') };
    const workdir = join(root, 'work'), repoBase = pathToFileURL(join(root, 'remotes')).href;
    const idx = await huntSources(manifestOf([row]), { workdir, repoBase, withCallees: true });
    assert.equal(idx.cases[0].callee_symbols, 1);
    const index = JSON.parse(readFileSync(join(workdir, idx.cases[0].root, 'callers.json'), 'utf8'));
    assert.equal(index.schema, 'factory.hunt-callers.v1');
    assert.deepEqual([index.callees.load_user_file.path, index.callees.load_user_file.line], ['helper.py', 1]);
    assert.match(index.callees.load_user_file.snippet, /^ +1 \| def load_user_file\(name\):\n +2 \| +return open/);
    const plain = await huntSources(manifestOf([row]), { workdir: join(root, 'plain'), repoBase, withCallers: true });
    assert.equal('callees' in JSON.parse(readFileSync(join(root, 'plain', plain.cases[0].root, 'callers.json'), 'utf8')), false);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('diff paths are contained and test paths are not hunted', () => {
  const root = join(tmpdir(), 'hunt-root');
  assert.equal(containedPath(root, 'a/b.go'), join(root, 'a', 'b.go'));
  for (const bad of ['', '/etc/x', '../x', 'a/../../x', 'a//b', 'a/./b', 'a\\b', 'a\0b']) assert.equal(containedPath(root, bad), null, bad);
  const diff = ['diff --git a/t.html b/t.html', '--- a/t.html', '+++ b/t.html', '@@ -1,2 +1,2 @@', ' x', '-y', '+z',
    'diff --git a/tests/a.go b/tests/a.go', '--- a/tests/a.go', '+++ b/tests/a.go', '@@ -1 +1 @@', '-a', '+b',
    'diff --git a/n.go b/n.go', 'new file mode 100644', '--- /dev/null', '+++ b/n.go', '@@ -0,0 +1 @@', '+n'].join('\n');
  assert.deepEqual(huntPaths(diff), ['t.html']);
});

test('fetch materializes old-side source and template files for each case', async () => {
  const root = mkdtempSync(join(tmpdir(), 'hunt-sources-'));
  try {
    const remotes = join(root, 'remotes');
    const { parent, fix } = fixtureRepo(remotes);
    const ok = { ghsa: 'GHSA-aaaa-bbbb-cccc', ecosystem: 'Go', cwes: ['CWE-79'], repository: 'acme/shop', fix };
    const missing = { ghsa: 'GHSA-dddd-eeee-ffff', ecosystem: 'Go', cwes: ['CWE-79'], repository: 'acme/gone', fix };
    const workdir = join(root, 'work');
    const index = await huntSources(manifestOf([ok, missing]), { workdir, repoBase: pathToFileURL(remotes).href, jobs: 2 });
    assert.equal(index.schema, HUNT_SOURCES_SCHEMA);
    assert.deepEqual(index.counts, { ready: 1, unfetchable: 1 });
    const [row, gone] = index.cases;
    assert.equal(gone.status, 'unfetchable');
    assert.equal(row.status, 'ready');
    assert.deepEqual(row.revisions, { old: parent, fixed: fix });
    assert.deepEqual(row.families, ['xss']);
    const old = readFileSync(join(workdir, row.root, 'old', 'templates', 'page.html'));
    assert.deepEqual(row.old, [{ path: 'templates/page.html', sha256: sha256(old), bytes: old.length }]);
    assert.match(old.toString(), /\| safe/);
    assert.deepEqual(row.skipped, [{ path: 'big.go', reason: 'too large' }, { path: 'link.go', reason: 'not a regular file' }]);
    const diff = readFileSync(join(workdir, row.root, 'diff.patch'));
    assert.equal(row.diff_sha256, sha256(diff));
    assert.doesNotMatch(diff.toString(), /README/);
    assert.equal(existsSync(join(workdir, row.root, 'repo')), false);
    assert.equal(existsSync(join(workdir, row.root, 'old', 'tests')), false);
    await assert.rejects(huntSources({ cases: [ok], cases_sha256: 'x' }, { workdir }), /digest/);
    const first = await huntCase({ ...ok, fix: parent }, { workdir, repoBase: pathToFileURL(remotes).href });
    assert.equal(first.status, 'no_parent');
    const wrong = await huntCase({ ...ok, repository: 'acme/shop', fix: 'f'.repeat(40) }, { workdir, repoBase: pathToFileURL(remotes).href });
    assert.equal(wrong.status, 'unfetchable');
    writeFileSync(join(root, 'manifest.json'), JSON.stringify(manifestOf([ok])));
    const args = ['fetch', '--manifest', join(root, 'manifest.json'), '--workdir', join(root, 'cli'), '--out', join(root, 'index.json'), '--repo-base', pathToFileURL(remotes).href];
    assert.deepEqual(await huntSourcesMain(args), { ready: 1 });
    assert.equal(JSON.parse(readFileSync(join(root, 'index.json'), 'utf8')).cases[0].status, 'ready');
    await assert.rejects(huntSourcesMain(['scan']), error => error instanceof HuntSourcesUsageError && error.message === HUNT_SOURCES_USAGE);
    await assert.rejects(huntSourcesMain(['fetch', '--manifest', 'm']), /are required/);
    await assert.rejects(huntSourcesMain([...args, '--jobs', '0']), /1\.\.16/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
