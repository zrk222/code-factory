import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { completeRegisteredPhpReport, prepareRegisteredPhpPair } from './php_registered_pair.mjs';

test('prepareRegisteredPhpPair refuses unrelated Git objects before staging sources', t => {
  const parent = resolve(tmpdir());
  const root = mkdtempSync(join(parent, 'cf-php-pair-test-'));
  t.after(() => {
    assert.ok(root.startsWith(join(parent, 'cf-php-pair-test-')));
    rmSync(root, { recursive: true, force: true });
  });
  const wrong = join(root, 'empty.git');
  execFileSync('git', ['init', '--bare', '--quiet', wrong]);
  assert.throws(() => prepareRegisteredPhpPair(root, wrong), /rev-parse/);
  assert.equal(existsSync(join(root, 'old', 'source')), false);
  assert.equal(existsSync(join(root, 'fixed', 'source')), false);
});

test('registered PHP completeness requires a completed SARIF invocation and rejects depth limits', () => {
  const report = overrides => ({ version: '2.1.0', runs: [{ invocations: [{ executionSuccessful: true, ...overrides }] }] });
  const depth = { descriptor: { id: 'SemgrepWarning' }, level: 'warning', message: {
    text: 'SemgrepWarning:\n rule fixture: the interfile search stopped at depth 8 with calls beyond it, so a longer chain of calls from a source to a sink is not followed',
  } };
  assert.equal(completeRegisteredPhpReport(report()), true);
  assert.equal(completeRegisteredPhpReport({}), false);
  assert.equal(completeRegisteredPhpReport(report({ executionSuccessful: false })), false);
  assert.equal(completeRegisteredPhpReport(report({ toolExecutionNotifications: [depth] })), false);
  assert.equal(completeRegisteredPhpReport(report({ toolConfigurationNotifications: [{ level: 'warning' }] })), false);
});

test('only the extended verifier accepts a registered pair', () => {
  const result = spawnSync(process.execPath,
    ['scripts/verify_php_interfile.mjs', 'unused-image', 'unused-receipt.json', '--wide', '--registered-pair'],
    { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Usage: verify_php_interfile/);
});
