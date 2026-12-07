import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { containedPath, huntPaths, huntSources, HUNT_SOURCES_SCHEMA, SOURCE_EXTENSIONS } from './hunt_sources.mjs';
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
  symlinkSync('app.go', join(repo, 'link.go'));
  run(repo, 'add', '-A');
  run(repo, 'commit', '-q', '-m', 'one');
  writeFileSync(join(repo, 'templates', 'page.html'), '<p>\n{{ .Name }}\n</p>\n');
  writeFileSync(join(repo, 'tests', 'page_test.go'), 'package tests\n// new\n');
  writeFileSync(join(repo, 'README.md'), 'new\n');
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
  for (const ext of ['html', 'twig', 'jsp', 'erb', 'gohtml', 'vue', 'kt']) assert.ok(SOURCE_EXTENSIONS.includes(ext));
  assert.equal(new Set(SOURCE_EXTENSIONS).size, SOURCE_EXTENSIONS.length);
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
    assert.deepEqual(row.skipped, [{ path: 'link.go', reason: 'not a regular file' }]);
    const diff = readFileSync(join(workdir, row.root, 'diff.patch'));
    assert.equal(row.diff_sha256, sha256(diff));
    assert.doesNotMatch(diff.toString(), /README/);
    assert.equal(existsSync(join(workdir, row.root, 'repo')), false);
    assert.equal(existsSync(join(workdir, row.root, 'old', 'tests')), false);
    await assert.rejects(huntSources({ cases: [ok], cases_sha256: 'x' }, { workdir }), /digest/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
