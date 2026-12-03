import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { scanNotes } from './recall_harness.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const revisions = {
  old: {
    revision: '5ea172de7b1b2e61dcdd50d73f8368886c549fb4',
    tree: 'f617f002036e102d1c8facd854f338f5c22403bc',
    tree_list_sha256: '1690377eb1f922caa3cb24adaea2bff1a9019a0e69e0bb4298af49e74165753f',
    inventory_sha256: '73866fab03f98d6dd5f54a0854ba1f1acc0b733c9a1614b67322e09bef302c68',
  },
  fixed: {
    revision: '802a108057d250ee563120eaa5365a519afc0a71',
    tree: 'e775716296d2026efaff18efe2e8ce1ed52e90c1',
    tree_list_sha256: '720e3ace67247d044a8b3d7005c276007b37616feb3962b859090425b73cdd5d',
    inventory_sha256: '6a9e1cdc6470b22e5edfa45067f419b79e43b62853b42072d917f95d1719b89e',
  },
};
export const phpRegisteredAdvisory = 'GHSA-4574-qv3w-fcmg';

export function completeRegisteredPhpReport(report) {
  const calls = report?.runs?.[0]?.invocations;
  if (report?.version !== '2.1.0' || report.runs?.length !== 1 || !Array.isArray(calls) || !calls.length
    || calls.some(call => call?.executionSuccessful !== true
      || call.toolConfigurationNotifications?.some(note => ['warning', 'error'].includes(note.level ?? 'warning')))) {
    return false;
  }
  const { timeouts, blocking_parse_errors, other } = scanNotes(report);
  return !timeouts && !blocking_parse_errors && !other;
}

export function prepareRegisteredPhpPair(root, objectStore) {
  const git = (args, input) => execFileSync('git', args, { input, timeout: 90000, maxBuffer: 8 << 20 });
  const store = objectStore ?? join(root, 'objects.git');
  const readGit = (args, input) => git(['--git-dir', store, ...args], input);
  if (!objectStore) {
    git(['init', '--bare', '--quiet', store]);
    readGit(['fetch', '--no-tags', '--depth=1', 'https://github.com/Codeception/Codeception.git',
      ...Object.values(revisions).map(pin => pin.revision)]);
  }
  return Object.fromEntries(Object.entries(revisions).map(([side, pin]) => {
    const { revision, tree } = pin;
    assert.equal(readGit(['rev-parse', revision + '^{tree}']).toString().trim(), tree);
    const treeBytes = readGit(['ls-tree', '-r', '-z', '--full-tree', revision]);
    assert.equal(hash(treeBytes), pin.tree_list_sha256);
    const catalog = treeBytes.toString('utf8').split('\0');
    assert.equal(catalog.pop(), '');
    assert.equal(catalog.length, 997);
    const selected = catalog.map(entry => {
      const match = entry.match(/^100(?:644|755) blob ([a-f0-9]{40})\t([^\r\n]+)$/);
      assert.ok(match, 'Registered source must contain regular Git blobs');
      return { oid: match[1], path: match[2] };
    }).filter(({ path }) => path.endsWith('.php') && !/^(?:tests\/|src\/Codeception\/Test\/)/.test(path));
    assert.equal(selected.length, 247);
    assert.equal(hash(selected.map(({ path }) => path + '\n').join('')),
      '4abd07ab4fe134bdbbe680132ce92043331e2db8f4a398e9be66173363ca6722');
    const blobs = readGit(['cat-file', '--batch'], selected.map(({ oid }) => oid + '\n').join(''));
    const dir = join(root, side, 'source');
    let offset = 0;
    const files = selected.map(({ oid, path }) => {
      assert.ok(path.split('/').every(segment => segment && !['.', '..', '.git'].includes(segment.toLowerCase()))
        && !/[\\:]/.test(path));
      const lineEnd = blobs.indexOf(10, offset);
      assert.ok(lineEnd > offset);
      const [seen, type, length] = blobs.subarray(offset, lineEnd).toString().split(' ');
      assert.equal(seen, oid);
      assert.equal(type, 'blob');
      assert.match(length, /^(?:0|[1-9][0-9]*)$/);
      offset = lineEnd + 1;
      const bytes = blobs.subarray(offset, offset + Number(length));
      assert.equal(bytes.length, Number(length));
      offset += bytes.length;
      assert.equal(blobs[offset++], 10);
      const target = join(dir, ...path.split('/'));
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, bytes, { flag: 'wx' });
      return { path, language: 'php', sha256: hash(bytes) };
    });
    assert.equal(offset, blobs.length);
    assert.equal(hash(JSON.stringify(files)), pin.inventory_sha256);
    return [side, { revision, tree, dir, files, inventory_sha256: pin.inventory_sha256 }];
  }));
}
