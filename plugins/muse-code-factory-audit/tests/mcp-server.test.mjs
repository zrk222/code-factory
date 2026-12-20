import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { readinessReport } from '../mcp/readiness.mjs';

const server = fileURLToPath(new URL('../mcp/server.mjs', import.meta.url));

test('Muse advertises the installed edition and six distinct local operations', () => {
  const pkg = JSON.parse(readFileSync(new URL('../.muse-plugin/plugin.json', import.meta.url)));
  const input = ['initialize', 'tools/list'].map((method, id) =>
    JSON.stringify({jsonrpc:'2.0',id,method})).join('\n') + '\n';
  const run = spawnSync(process.execPath, [server], {input,encoding:'utf8',timeout:5000});
  assert.equal(run.status, 0, run.stderr);
  const [hello, list] = run.stdout.trim().split('\n').map(line => JSON.parse(line).result);
  assert.equal(hello.serverInfo.version, pkg.version);
  assert.equal(list.tools.length, 6);
  assert.equal(new Set(list.tools.map(t => t.description)).size, 6);
  assert.match(list.tools.find(t => t.name === 'cf_pr_review_brief').description, /coverage/i);
});

test('ping bypasses queued tool work and closed input drains replies', () => {
  const input = [
    { jsonrpc:'2.0', id:1, method:'tools/call', params:{name:'cf_readiness', arguments:{workspace:'relative'}} },
    { jsonrpc:'2.0', id:2, method:'ping' },
  ].map(x => JSON.stringify(x)).join('\n') + '\n';
  const child = spawnSync(process.execPath,[server],{input,encoding:'utf8',timeout:5000});
  assert.equal(child.status,0,child.stderr);
  const [ping,failed] = child.stdout.trim().split('\n').map(x => JSON.parse(x));
  assert.deepEqual(ping,{jsonrpc:'2.0',id:2,result:{}});
  assert.equal(failed.id,1);
  assert.equal(failed.error.code,-32602);
});

test('readiness rejects changed bytes, extra fields, invented authority and contradictory actions', () => {
  const data = {schema:'factory.project-readiness.v1', situation:'IDLE', focus_brick:'factory',
    worker_state:'MISSING', worker_stage:null, worker_scope:null, operator_check:false,
    attempted:0, caught:0, active_days:0, repeat_proof:false, time_to_second_seconds:null,
    release_approval:false, coverage_verified:false, independent_review_required:true, next_action:'CHECK_CHANGES'};
  function encode(change = {}) {
    const value = {...data,...change};
    const receipt_sha256 = createHash('sha256').update(JSON.stringify(value,Object.keys(value).sort())).digest('hex');
    return JSON.stringify({...value,receipt_sha256});
  }
  const valid = encode();
  assert.equal(readinessReport(0,valid).next_action,'CHECK_CHANGES');
  assert.deepEqual(readinessReport(0, valid).proofSummary.attempted, 0);
  assert.equal(readinessReport(0, valid).proofSummary.unresolved, 0);
  const withAttempt = encode({attempted:1, caught:0, active_days:1});
  assert.equal(readinessReport(0, withAttempt).proofSummary.unresolved, 1);
  assert.match(readinessReport(0, withAttempt).proofSummary.nextStep, /Inspect/);
  for (const text of [valid.replace('factory"', 'forge"'), encode({secret:'private'}), encode({release_approval:true}),
    encode({next_action:'ASK_HUMAN'}), encode({caught:1}), ' '.repeat(8193), '{']) {
    assert.equal(readinessReport(0,text).status,'INCOMPLETE');
  }
  assert.equal(readinessReport(2,valid).status,'INCOMPLETE');
});

test('MCP method dispatch rejects prototype property names as unknown methods', () => {
  const requests = ['constructor', '__proto__', 'toString'].map((method, index) =>
    JSON.stringify({ jsonrpc: '2.0', id: index + 1, method }),
  );
  const child = spawnSync(process.execPath, [server], {
    input: `${requests.join('\n')}\n`,
    encoding: 'utf8',
    timeout: 5_000,
  });

  assert.equal(child.status, 0, child.stderr);
  const responses = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(
    responses.map((response) => response.error?.code),
    [-32601, -32601, -32601],
  );
  assert.deepEqual(
    responses.map((response) => response.id),
    [1, 2, 3],
  );
});

test('receipt MAC creation is stable for the local key and rejects corrupt key bytes', () => {
  const directory = mkdtempSync(path.join(os.tmpdir(), 'muse-receipt-mac-'));
  try {
    mkdirSync(path.join(directory, 'cf-build-audit'), { recursive: true });
    const script = `import { receiptMac } from ${JSON.stringify(new URL('../hooks/audit.mjs', import.meta.url).href)};\nconst a=receiptMac('payload',true); const b=receiptMac('payload'); if(a!==b || !/^[a-f0-9]{64}$/.test(a)) process.exit(2);`;
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8', timeout: 5_000, env: { ...process.env, MUSE_PLUGIN_DATA_DIR: directory },
    });
    assert.equal(run.status, 0, run.stderr);
    const keyPath = path.join(directory, 'cf-build-audit', 'receipt-key.bin');
    assert.equal(readFileSync(keyPath).length, 32);
    writeFileSync(keyPath, Buffer.alloc(31));
    const corrupt = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8', timeout: 5_000, env: { ...process.env, MUSE_PLUGIN_DATA_DIR: directory },
    });
    assert.notEqual(corrupt.status, 0);
    assert.match(corrupt.stderr, /Invalid local audit key/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('runHook honors explicit event matching and ignores unrelated hook events', () => {
  const audit = fileURLToPath(new URL('../hooks/audit.mjs', import.meta.url));
  const directory = mkdtempSync(path.join(os.tmpdir(), 'muse-run-hook-'));
  try {
    const launcher = `import { runHook } from ${JSON.stringify(new URL('../hooks/audit.mjs', import.meta.url).href)}; runHook('PostToolUse');`;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', launcher], {
      input: JSON.stringify({ hook_event_name: 'Stop', cwd: directory }), encoding: 'utf8', timeout: 5_000,
      env: { ...process.env, MUSE_PLUGIN_DATA_DIR: path.join(directory, 'state') },
    });
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stdout, '');
    assert.ok(readFileSync(audit, 'utf8').includes('runHook(expectedEvent)'));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
