import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { prepareRegisteredPhpPair } from './php_registered_pair.mjs';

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

test('only the extended verifier accepts a registered pair', () => {
  const result = spawnSync(process.execPath,
    ['scripts/verify_php_interfile.mjs', 'unused-image', 'unused-receipt.json', '--wide', '--registered-pair'],
    { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Usage: verify_php_interfile/);
});
