import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

// Run a script against the audit module with its own state folder.
function auditScript(script) {
  const state = mkdtempSync(path.join(os.tmpdir(), 'cf-muse-race-'));
  try {
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8', timeout: 20_000,
      env: { ...process.env, MUSE_PLUGIN_DATA_DIR: state,
        AUDIT: new URL('../hooks/audit.mjs', import.meta.url).href },
    });
    assert.equal(run.status, 0, run.stderr);
    return JSON.parse(run.stdout);
  } finally { rmSync(state, { recursive: true, force: true }); }
}

test('a key swapped in after the check is never used', () => {
  const result = auditScript(`
    import fs from 'node:fs'; import path from 'node:path'; import { createHmac } from 'node:crypto';
    import { syncBuiltinESMExports } from 'node:module';
    const dir = path.join(process.env.MUSE_PLUGIN_DATA_DIR, 'cf-build-audit');
    const key = path.join(dir, 'receipt-key.bin'), checked = Buffer.alloc(32, 1);
    fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(key, checked);
    const lstat = fs.lstatSync; let swapped = false;
    fs.lstatSync = (target, ...rest) => {
      const info = lstat(target, ...rest);
      if (target === key && !swapped) {
        swapped = true; fs.renameSync(key, key + '.old'); fs.writeFileSync(key, Buffer.alloc(32, 2));
      }
      return info;
    };
    syncBuiltinESMExports();
    const { receiptMac } = await import(process.env.AUDIT);
    console.log(JSON.stringify([receiptMac('x'), createHmac('sha256', checked).update('x').digest('hex'), swapped]));
  `);
  assert.equal(result[0], result[1]);
  assert.equal(result[2], true);
});

test('a bounded read refuses folders, large files and files that grow', () => {
  const result = auditScript(`
    import fs from 'node:fs'; import path from 'node:path'; import { syncBuiltinESMExports } from 'node:module';
    const file = path.join(process.env.MUSE_PLUGIN_DATA_DIR, 'data.txt'); fs.writeFileSync(file, 'four');
    const fstat = fs.fstatSync; let grow = false;
    fs.fstatSync = (...args) => { const info = fstat(...args); if (grow) fs.appendFileSync(file, '!'); return info; };
    syncBuiltinESMExports();
    const { readBoundedFile, receiptMac } = await import(process.env.AUDIT);
    const refused = (...args) => { try { readBoundedFile(...args); return false; } catch { return true; } };
    const kept = readBoundedFile(file, 4).toString();
    const out = [kept, refused(file, 3), refused(path.dirname(file), 1e6), refused(file, 4, () => false)];
    const key = path.join(process.env.MUSE_PLUGIN_DATA_DIR, 'cf-build-audit', 'receipt-key.bin');
    fs.mkdirSync(path.dirname(key), { recursive: true }); fs.writeFileSync(key, Buffer.alloc(64));
    let message; try { receiptMac('x'); } catch (error) { message = error.message; }
    out.push(message); grow = true;
    console.log(JSON.stringify([...out, refused(file, 1e6)]));
  `);
  assert.deepEqual(result, ['four', true, true, true, 'Invalid local audit key', true]);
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
    const receipt_sha256 = createHash('sha256').update(JSON.stringify(value,[...Object.keys(value).sort(),...Object.keys(value.static_languages ?? {}).sort()])).digest('hex');
    return JSON.stringify({...value,receipt_sha256});
  }
  const valid = encode();
  assert.equal(readinessReport(0, encode({static_languages:{}})).worker_state, 'MISSING');
  const signed = {worker_state:'SIGNATURE_VERIFIED',worker_scope:'local-static'};
  const withPlan = encode({...signed,static_languages:{typescript:'limited',python:'full'}});
  const report = readinessReport(0, withPlan);
  assert.deepEqual(report.static_languages, {typescript:'limited',python:'full'});
  assert.equal(report.coverage_verified,false);
  assert.equal(report.release_approval,false);
  for (const text of [withPlan.replace('limited','full'), encode({static_languages:{python:'full'}}),
    encode({...signed,static_languages:{unlisted:'limited'}}), encode({...signed,static_languages:{python:'executed'}}),
    encode({...signed,static_languages:[]}), encode({...signed,static_languages:null}), encode(signed)]) {
    assert.equal(readinessReport(0,text).status,'INCOMPLETE');
  }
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

test('build audit refuses a hard-linked turn marker before writing or running checks', (t) => {
  const directory = mkdtempSync(path.join(os.tmpdir(), 'muse-marker-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const state = path.join(directory, 'cf-build-audit');
  mkdirSync(state);
  const original = path.join(directory, 'original');
  writeFileSync(original, 'unchanged');
  const key = createHash('sha256').update(`s|t|${directory}`).digest('hex');
  linkSync(original, path.join(state, `${key}.jsonl`));
  const launcher = `import { buildAudit } from ${JSON.stringify(new URL('../hooks/audit.mjs', import.meta.url).href)};
    buildAudit({ cwd: process.env.MUSE_PLUGIN_DATA_DIR, session_id: 's', turn_id: 't',
      tool_name: 'Bash', tool_input: { command: 'npm run build' } },
      { runRtk() { throw new Error('unexpected check'); }, emit: console.log });`;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', launcher], {
    encoding: 'utf8', timeout: 5000, env: { ...process.env, MUSE_PLUGIN_DATA_DIR: directory },
  });
  assert.equal(readFileSync(original, 'utf8'), 'unchanged');
  assert.equal(child.status, 0, child.stderr);
  assert.match(child.stdout, /could not create its timeout-enforcement marker/);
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

test('server skips blank stdin lines without emitting parse errors', () => {
  const input = `\n   \r\n${JSON.stringify({ jsonrpc: '2.0', id: 42, method: 'ping' })}\n\n`;
  const child = spawnSync(process.execPath, [server], { input, encoding: 'utf8', timeout: 5_000 });
  assert.equal(child.status, 0, child.stderr);
  const lines = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
  assert.equal(lines.length, 1);
  assert.equal(lines[0].id, 42);
  assert.deepEqual(lines[0].result, {});
});

test('batch replies preserve request IDs and omit notification responses', () => {
  const input = JSON.stringify([
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 0, method: 'ping' },
    { jsonrpc: '2.0', id: 'audit', method: 'tools/call', params: {name: 'cf_readiness', arguments: {workspace: 'relative'}} },
  ]) + '\n';
  const child = spawnSync(process.execPath, [server], { input, encoding: 'utf8', timeout: 5000 });
  assert.equal(child.status, 0, child.stderr);
  const replies = JSON.parse(child.stdout);
  assert.deepEqual(replies.map(reply => reply.id), [0, 'audit']);
  assert.deepEqual(replies[0].result, {});
  assert.ok(replies[1].error || replies[1].result?.isError);
});

test('stopCheck blocks corrupt, pending, invalid and mismatched state, and clears exact matches', () => {
  const directory = mkdtempSync(path.join(os.tmpdir(), 'muse-stop-check-'));
  const stateDir = path.join(directory, 'cf-build-audit');
  mkdirSync(stateDir, { recursive: true });
  const key = createHash('sha256').update(`s|t|${directory}`).digest('hex');
  const marker = path.join(stateDir, `${key}.jsonl`);
  const auditUrl = JSON.stringify(new URL('../hooks/audit.mjs', import.meta.url).href);
  const runStop = (message) => spawnSync(
    process.execPath,
    ['--input-type=module', '-e', `import { runHook } from ${auditUrl}; runHook('Stop');`],
    {
      input: JSON.stringify({
        hook_event_name: 'Stop',
        cwd: directory,
        session_id: 's',
        turn_id: 't',
        last_assistant_message: message,
      }),
      encoding: 'utf8',
      timeout: 5_000,
      env: { ...process.env, MUSE_PLUGIN_DATA_DIR: directory },
    },
  );
  try {
    // 1. Corrupt marker blocks.
    writeFileSync(marker, '{not-json\n');
    let res = runStop('Code Factory: pass');
    assert.equal(res.status, 0, res.stderr);
    assert.equal(JSON.parse(res.stdout).decision, 'block');
    assert.match(JSON.parse(res.stdout).reason, /empty or corrupt/);

    // 2. Pending started record without completed record forces incomplete reporting.
    writeFileSync(marker, JSON.stringify({ phase: 'started', audit_id: 'a1' }) + '\n');
    res = runStop('Code Factory: pass\nForgeLine: pass\nAppForge: pass\nSaaSForge: pass\nFull-depth penetration: incomplete');
    assert.equal(JSON.parse(res.stdout).decision, 'block');
    assert.match(JSON.parse(res.stdout).reason, /expected incomplete/);

    // 3. Invalid outcomes block fail-closed.
    writeFileSync(marker, JSON.stringify({ phase: 'completed', audit_id: 'a2', outcomes: { codeFactory: 'maybe' } }) + '\n');
    res = runStop('Code Factory: pass');
    assert.equal(JSON.parse(res.stdout).decision, 'block');
    assert.match(JSON.parse(res.stdout).reason, /invalid/);

    // 4. Exact matching labels pass and clear the marker file.
    writeFileSync(
      marker,
      JSON.stringify({
        phase: 'completed',
        audit_id: 'a3',
        summary: 'Verified local lanes.',
        outcomes: {
          codeFactory: 'passed',
          forgeLine: 'passed',
          appForge: 'not_routed',
          saasForge: 'not_routed',
          deepPenetration: 'incomplete',
        },
      }) + '\n',
    );
    const matching = [
      'Code Factory: passed',
      'ForgeLine: passed',
      'AppForge: not_routed',
      'SaaSForge: not_routed',
      'Full-depth penetration: incomplete',
    ].join('\n');
    res = runStop(matching);
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stdout, '');

    // 5. Missing marker is a clean no-op.
    res = runStop('done');
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stdout, '');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('buildAudit runs isolated mocked lanes and rejects unrelated commands', () => {
  const directory = mkdtempSync(path.join(os.tmpdir(), 'muse-build-audit-'));
  const auditUrl = JSON.stringify(new URL('../hooks/audit.mjs', import.meta.url).href);
  try {
    const launcher = `import { buildAudit } from ${auditUrl};
      const out = buildAudit(
        { cwd: process.env.MUSE_PLUGIN_DATA_DIR, session_id: 's', turn_id: 't',
          tool_name: 'Bash', tool_input: { command: 'npm run build' } },
        {
          runGit: () => ({ items: [], ok: false }),
          runRtk: (args) => ({ exitCode: 0, stdout: JSON.stringify({ verdict: 'PASS', state: 'PASS', findings: [], args }), stderr: '' }),
          runForge: () => ({ exitCode: 0, stdout: JSON.stringify({ verdict: 'PASS', grade: 'A' }), stderr: '' }),
          emit: (payload) => console.log(JSON.stringify(payload)),
        },
      );
      console.log('SUMMARY:' + (out?.summary ? 'ok' : 'none'));`;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', launcher], {
      encoding: 'utf8',
      timeout: 5_000,
      env: { ...process.env, MUSE_PLUGIN_DATA_DIR: directory },
    });
    assert.equal(child.status, 0, child.stderr);
    assert.match(child.stdout, /SUMMARY:ok/);

    // Non-build commands return without emitting or creating markers.
    const skipped = spawnSync(
      process.execPath,
      ['--input-type=module', '-e', `import { buildAudit } from ${auditUrl};
        const out = buildAudit({ cwd: process.env.MUSE_PLUGIN_DATA_DIR, session_id: 's', turn_id: 't2',
          tool_name: 'Read', tool_input: { path: 'README.md' } }, {});
        console.log('SKIPPED:' + String(out));`],
      { encoding: 'utf8', timeout: 5_000, env: { ...process.env, MUSE_PLUGIN_DATA_DIR: directory } },
    );
    assert.equal(skipped.status, 0, skipped.stderr);
    assert.match(skipped.stdout, /SKIPPED:undefined/);
  } finally {
    rmSync(directory, { recursive: true, force: true, maxRetries: 3 });
  }
});
