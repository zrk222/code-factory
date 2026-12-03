import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const codeql = '/opt/codeql/codeql/codeql';
const stock = '/opt/codeql/codeql/qlpacks/codeql/javascript-queries/2.4.6/Security/CWE-079/Xss';
const pack = 'factory/javascript-https-guard';
const inputs = {
  '/model/qlpack.yml': 'qlpack.yml',
  '/model/StockWithPolicy.ql': 'StockWithPolicy.ql',
  '/model/StrictHttpsUrlPolicy.qll': 'StrictHttpsUrlPolicy.qll',
  '/fixture/controls.ts': 'controls.fixture',
};
const stockDigests = {
  [stock + '.ql']: 'bfbd13ad80c2740ad8ce1f7a8e73107477422ea3045f0dfe0dd19ef446ed31e9',
  [stock + '.qlx']: 'c17c3c9b3bc42134ff0c07ed1553db2f01871bcdf21aad2c59583555811bd6b1',
};
const reports = ['inputs.sha256', 'version.json', 'stock.sarif', 'candidate.sarif'];

function runPair() {
  const analyze = `${codeql} database analyze /out/db --threads=1 --ram=3072 --format=sarif-latest`;
  return [
    'export HOME=/out',
    `${codeql} version --format=json > /out/version.json`,
    `sha256sum ${[...Object.keys(stockDigests), ...Object.keys(inputs)].join(' ')} > /out/inputs.sha256`,
    'mkdir /out/pack && cp /model/* /out/pack/',
    `${codeql} database create /out/db --language=javascript-typescript --build-mode=none --source-root=/fixture --threads=1 >&2`,
    `${analyze} ${stock}.ql --output=/out/stock.sarif >&2`,
    `${analyze} /out/pack/StockWithPolicy.ql --output=/out/candidate.sarif >&2`,
    `/usr/local/bin/python -I -c 'import base64,json,sys; from pathlib import Path; print(json.dumps({name:base64.b64encode((Path("/out")/name).read_bytes()).decode("ascii") for name in sys.argv[1:]}))' ${reports.join(' ')}`,
  ].join('\n');
}

function location(physical) {
  assert.equal(physical.artifactLocation.uri, 'controls.ts');
  return physical.region;
}

function findings(bytes, rule, packName, version) {
  const { runs } = JSON.parse(bytes);
  assert.equal(runs.length, 1);
  const [run] = runs;
  assert.equal(run.tool.driver.semanticVersion, '2.27.1');
  assert.ok(run.invocations.some(invocation => invocation.executionSuccessful));
  const versions = new Map(run.tool.extensions.map(item => [item.name, item.semanticVersion?.split('+')[0]]));
  assert.equal(versions.get('codeql/javascript-all'), '2.10.2');
  assert.equal(versions.get(packName), version);
  return run.results.map(result => {
    assert.equal(result.ruleId, rule);
    const sink = location(result.locations[0].physicalLocation);
    const source = location(result.relatedLocations.find(item => item.id === 1).physicalLocation);
    const paths = (result.codeFlows ?? []).flatMap(flow => flow.threadFlows)
      .map(thread => thread.locations.map(item => location(item.location.physicalLocation)));
    assert.ok(paths.length || sink.startLine === source.startLine);
    return { sink, source, paths };
  }).sort((a, b) => a.sink.startLine - b.sink.startLine);
}

export function verifyJavaScriptHttpsGuard({ image, output, docker, workspace }) {
  assert.match(image, /^sha256:[a-f0-9]{64}$/, 'Immutable image ID required');
  const digests = {};
  for (const dir of ['model', 'fixture']) {
    const path = join(workspace, dir);
    mkdirSync(path);
    chmodSync(path, 0o755);
  }
  for (const [path, name] of Object.entries(inputs)) {
    const bytes = readFileSync(new URL(name, import.meta.url));
    const target = join(workspace, path.slice(1));
    writeFileSync(target, bytes);
    chmodSync(target, 0o644);
    digests[path] = sha256(bytes);
  }
  const argv = ['run', '--rm', '--pull=never', '--network=none', '--read-only', '--user=1000:1000',
    '--cap-drop=ALL', '--security-opt=no-new-privileges=true', '--pids-limit=256',
    '--memory=4500m', '--cpus=2', '--tmpfs', '/tmp:rw,nosuid,nodev,size=1024m,mode=1777',
    '--mount', `type=bind,source=${join(workspace, 'model')},target=/model,readonly`,
    '--mount', `type=bind,source=${join(workspace, 'fixture')},target=/fixture,readonly`,
    '--tmpfs', '/out:rw,nosuid,nodev,noexec,size=768m,mode=0700,uid=1000,gid=1000',
    '--entrypoint', '/bin/sh', image, '-ec', runPair()];
  const verifierDigest = sha256(readFileSync(new URL(import.meta.url)));
  const started = performance.now();
  const received = JSON.parse(docker(argv, 480000));
  const elapsed_ms = Math.round(performance.now() - started);
  assert.deepEqual(Object.keys(received).sort(), [...reports].sort());
  const bytes = Object.fromEntries(reports.map(name => {
    const decoded = Buffer.from(received[name], 'base64');
    assert.equal(decoded.toString('base64'), received[name], `Invalid output encoding: ${name}`);
    return [name, decoded];
  }));
  const hashes = bytes['inputs.sha256'].toString('utf8').trim().split('\n')
    .map(line => line.trim().split(/\s+/).reverse());
  assert.deepEqual(Object.fromEntries(hashes), { ...stockDigests, ...digests });
  const version = JSON.parse(bytes['version.json']);
  assert.equal(version.version, '2.27.1');
  const baseline = findings(bytes['stock.sarif'], 'js/xss', 'codeql/javascript-queries', '2.4.6');
  const candidate = findings(bytes['candidate.sarif'], 'factory/js/xss-with-strict-https-guard', pack, '0.0.1');
  assert.deepEqual(baseline.map(item => item.sink.startLine), [5, 17, 19, 26]);
  assert.deepEqual(baseline.map(item => item.source.startLine), [5, 14, 14, 23]);
  assert.deepEqual(candidate, [baseline[0], baseline[2], baseline[3]]);
  for (const name of ['stock.sarif', 'candidate.sarif']) writeFileSync(`${output}.${name}`, bytes[name]);
  return { image_id: image, image_argv_sha256: sha256(JSON.stringify(argv)), tool_version: version.version,
    inputs_sha256: { ...stockDigests, ...digests, 'verify.mjs': verifierDigest },
    claim_boundary: 'Static synthetic controls exercising built-in browser ingress and the opt-in HTTPS guard.',
    elapsed_ms, controls: [
      { sink_line: 5, control: 'unguarded browser ingress', stock: 1, candidate: 1 },
      { sink_line: 10, control: 'trusted literal', stock: 0, candidate: 0 },
      { sink_line: 17, control: 'strict HTTPS URL guard', stock: 1, candidate: 0 },
      { sink_line: 19, control: 'HTML after URL guard', stock: 1, candidate: 1 },
      { sink_line: 26, control: 'unknown options override', stock: 1, candidate: 1 },
    ], baseline, candidate, stock_sha256: sha256(bytes['stock.sarif']),
    candidate_sha256: sha256(bytes['candidate.sarif']) };
}
