import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { downloadFeed, evaluate, matchesVersion, parseManifest, parseTrackerSnapshot, targets, trackerUrl, useTrackerSnapshot } from './verify_worker_cves.mjs';
import { assertStructuralParity, verifyGoBuildOptions, verifyGoPeerCertificate, verifyJavaLegacyTls, verifyStructuralBundle } from './verify_codeql_structural.mjs';

test('tracker fallback binds exact bytes and uses only unqualified unstable package rows', () => {
  const [id] = targets;
  const raw = Buffer.from(`${id} (test entry)\n\t- sample-package 1:2.0-1\n\t[stable] - sample-package 1.0-1\n\t- other-package <unfixed>\n`);
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  const feed = parseTrackerSnapshot(raw, sha(raw), [id]);
  const packageRow = source => ({ source, source_version: '1:2.0-1' });
  assert.equal(evaluate(feed, [packageRow('sample-package')], (a, b) => a === b, [id])[0].state, 'RESOLVED');
  assert.equal(evaluate(feed, [packageRow('other-package')], () => true, [id])[0].state, 'BLOCKED');
  assert.throws(() => parseTrackerSnapshot(raw, '0'.repeat(64), [id]), /digest differs/);
  assert.throws(() => parseTrackerSnapshot(raw, sha(raw), targets), /missing required CVE/);
  const ambiguous = Buffer.concat([raw, Buffer.from('\t- sample-package 3.0-1\n')]);
  assert.throws(() => parseTrackerSnapshot(ambiguous, sha(ambiguous), [id]), /Ambiguous tracker package/);
  const malformed = Buffer.concat([raw, Buffer.from('\t- another-package\n')]);
  assert.throws(() => parseTrackerSnapshot(malformed, sha(malformed), [id]), /Malformed tracker package/);
});

test('tracker snapshot is limited to the recorded feed incident', () => {
  const sha256 = 'cc620dbf2b6666f78cc56d3b42025e6e4e206259f7233793cbb9dc391e235190';
  const at = Date.parse('2026-12-05T12:00:00Z');
  assert.equal(useTrackerSnapshot({ feed: {}, sha256 }, at), true);
  for (const [feed, hash, now] of [[{}, '0'.repeat(64), at],
    [{ source: { [targets[0]]: {} } }, sha256, at], [{}, sha256, at + 8 * 86400000]]) {
    assert.throws(() => useTrackerSnapshot({ feed, sha256: hash }, now), /lacks required CVE records/);
  }
  const complete = { source: Object.fromEntries(targets.map(id => [id, {}])) };
  assert.equal(useTrackerSnapshot({ feed: complete, sha256: '2'.repeat(64) }, at), false);
});

test('a listed CVE cannot pass with a missing installed source association', () => {
  const [id] = targets;
  const feed = { zlib: { [id]: { releases: { sid: { status: 'resolved', fixed_version: '1.0-1' } } } } };
  const sources = ['zlib', 'minizip'].map(source => ({ source, source_version: '1.0-1' }));
  assert.equal(evaluate(feed, sources.slice(0, 1), () => true, [id])[0].state, 'RESOLVED');
  const result = evaluate(feed, sources, () => true, [id])[0];
  assert.equal(result.state, 'BLOCKED');
  assert.deepEqual(result.missing_source_packages, ['minizip']);
});

test('Go build-option controls require one primary location per finding', () => {
  const ruleId = 'go/factory-file-derived-build-option';
  const results = [24, 39].map(startLine => ({
    ruleId,
    locations: [{ physicalLocation: { artifactLocation: { uri: 'nested/compiler_options.go' }, region: { startLine } } }],
  }));
  const run = {
    tool: { driver: { rules: [{ id: ruleId, properties: { tags: ['external/cwe/cwe-078'] } }] } },
    results,
  };
  const sarif = { runs: [run] };
  assert.equal(verifyGoBuildOptions(sarif).locations.length, 2);
  run.results = [{ ruleId, locations: results.flatMap(result => result.locations) }];
  assert.throws(() => verifyGoBuildOptions(sarif), /Expected only the two/);
  run.results = [...results, { ruleId, locations: [] }];
  assert.throws(() => verifyGoBuildOptions(sarif), /Expected only the two/);
});

test('Go peer-certificate control requires its pinned location and CWE', () => {
  const rule = 'go/factory-empty-peer-certificate-check';
  const region = { startLine: 16 };
  const run = { tool: { driver: { rules: [{ id: rule, properties: { tags: ['external/cwe/cwe-295'] } }] } },
    results: [{ ruleId: rule, locations: [{ physicalLocation: {
      artifactLocation: { uri: 'nested/peer/peer_certificates.go' }, region,
    } }] }] };
  const sarif = { runs: [run] };
  assert.deepEqual(verifyGoPeerCertificate(sarif), { rule, locations: [['nested/peer/peer_certificates.go', 16]] });
  region.startLine = 17;
  assert.throws(() => verifyGoPeerCertificate(sarif), /Unexpected locations/);
});

test('Java qualification requires the legacy TLS control at the exact span and CWE', () => {
  const rule = 'factory/java/svconfigurator-legacy-tls';
  const cwe = 'external/cwe/cwe-295';
  const region = { startLine: 4, startColumn: 35, endColumn: 96 };
  const location = { physicalLocation: { artifactLocation: { uri: 'Controls.java' }, region } };
  const run = {
    tool: { driver: { rules: [{ id: rule, properties: { tags: [cwe] } }] } },
    results: [{ ruleId: rule, locations: [location] }],
  };
  const sarif = { runs: [run] };
  assert.deepEqual(verifyJavaLegacyTls(sarif), { rule, cwe, locations: [['Controls.java', 4, 35, 96]] });
  for (const mutate of [
    value => { value.results = []; },
    value => { value.results.push({ ruleId: rule, locations: [location] }); },
    value => { value.results[0].locations[0].physicalLocation.region.endColumn--; },
    value => { value.tool.driver.rules[0].properties.tags = []; },
  ]) {
    const changed = structuredClone(run);
    mutate(changed);
    assert.throws(() => verifyJavaLegacyTls({ runs: [changed] }), /Expected one exact legacy TLS finding/);
  }
});

test('compiled fixture parity ignores known timing fields and detects native evidence drift', () => {
  const expected = [{ path: 'Example.java', sha256: 'source-hash' }];
  const pins = { profile_sha256: 'profile-hash', ruleset_sha256: 'ruleset-hash',
    mode: 'interprocedural-full', tool_version: '2.27.1' };
  const bundle = {
    candidate_sha256: 'candidate',
    artifacts: {
      'native.json': {
        version: '2.1.0',
        properties: { factory_native_raw_sha256: 'first-digest' },
        runs: [{
          tool: { driver: { name: 'CodeQL' } },
          invocations: [{ executionSuccessful: true, toolExecutionNotifications: [{
            descriptor: { id: 'cli/file-coverage-baseline' }, timeUtc: 'first',
            properties: { attributes: { durationMilliseconds: 20 } },
          }, {
            descriptor: { id: 'rust/extractor/telemetry' },
            properties: { attributes: { durations: { loadManifest: { ms: 7 } }, numberOfFiles: 2 } },
          }] }],
          properties: { metricResults: [{ ruleId: 'count', value: 2 }, { ruleId: 'types', value: 1 }] },
          results: [{ ruleId: 'fixture-control', locations: [{ physicalLocation: { region: { startLine: 2 } } }] }],
        }],
      },
      'coverage.json': {
        ...pins,
        complete: false,
        errors: ['NATIVE_SOURCE_ACCOUNTING_REQUIRED', 'NATIVE_CHALLENGES_REQUIRED'],
        source_accounting: { state: 'COMPLETE', checks: { 'Example.java': { state: 'EXTRACTED', sha256: 'source-hash' } } },
        codeql_source_execution: {
          rows: { 'Example.java': { parse_errors: 0, syntax_nodes: 1 } },
          archived_sources: { 'Example.java': 'source-hash' },
        },
      },
      'challenges.json': { observations: [] },
    },
  };
  const first = verifyStructuralBundle(bundle, 'candidate', expected, pins);
  const fallback = structuredClone(bundle);
  fallback.artifacts['native.json'].runs[0].invocations[0].toolExecutionNotifications.push({
    descriptor: { id: 'java/autobuilder/buildless/jdk-codeql-minimal-jdk' },
  });
  assert.throws(() => verifyStructuralBundle(fallback, 'candidate', expected, pins), /minimal CodeQL JDK/);
  const repeat = structuredClone(first);
  repeat.sarif.properties.factory_native_raw_sha256 = 'repeat-digest';
  const notification = repeat.sarif.runs[0].invocations[0].toolExecutionNotifications[0];
  notification.timeUtc = 'second';
  notification.properties.attributes.durationMilliseconds = 12;
  const telemetry = repeat.sarif.runs[0].invocations[0].toolExecutionNotifications[1].properties.attributes;
  telemetry.durations.loadManifest.ms = 11;
  repeat.sarif.runs[0].properties.metricResults.reverse();
  repeat.sarif.runs[0].properties.metricResults[0] = { value: 1, ruleId: 'types' };
  assertStructuralParity(first, repeat);
  telemetry.numberOfFiles = 3;
  assert.throws(() => assertStructuralParity(first, repeat), /changed on repeat \(report\)/);
  telemetry.numberOfFiles = 2;
  notification.descriptor.id = 'unexpected-diagnostic';
  assert.throws(() => assertStructuralParity(first, repeat), /changed on repeat \(report\)/);
  notification.descriptor.id = 'cli/file-coverage-baseline';
  repeat.sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine = 3;
  assert.throws(() => assertStructuralParity(first, repeat), /Native report or source coverage changed/);
  repeat.sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine = 2;
  repeat.coverage.codeql_source_execution.rows['Example.java'].parse_errors = 1;
  assert.throws(() => assertStructuralParity(first, repeat), /Native report or source coverage changed/);
  for (const change of [
    coverage => { delete coverage.codeql_source_execution; },
    coverage => { coverage.codeql_source_execution.rows['Example.java'].syntax_nodes = 0; },
    coverage => { coverage.codeql_source_execution.rows['Example.java'].parse_errors = 1; },
    coverage => { coverage.codeql_source_execution.archived_sources['Example.java'] = 'other-bytes'; },
    coverage => { coverage.profile_sha256 = 'other-profile'; },
    coverage => { coverage.ruleset_sha256 = 'other-rules'; },
  ]) {
    const changed = structuredClone(bundle);
    change(changed.artifacts['coverage.json']);
    assert.throws(() => verifyStructuralBundle(changed, 'candidate', expected, pins), /exact native file coverage/);
  }
  const invalid = structuredClone(bundle);
  invalid.artifacts['native.json'].runs = [{}];
  assert.throws(() => verifyStructuralBundle(invalid, 'candidate', expected, pins), /exact native file coverage/);
  invalid.artifacts['native.json'] = bundle.artifacts['native.json'];
  invalid.artifacts['coverage.json'].errors.push('ADAPTER_ERROR');
  assert.throws(() => verifyStructuralBundle(invalid, 'candidate', expected, pins), /exact native file coverage/);
  bundle.artifacts['coverage.json'].source_accounting.checks['Example.java'].sha256 = 'other-bytes';
  assert.throws(() => verifyStructuralBundle(bundle, 'candidate', expected, pins), /exact native file coverage/);
});

test('Go fixture parity permits unordered extraction evidence with unreferenced artifact indices', () => {
  const paths = ['nested/go.mod', 'nested/compute.go', 'nested/compute_test.go'];
  const extraction = uri => ({
    descriptor: { id: 'go/diagnostics/successfully-extracted-files', index: 0 },
    locations: [{ physicalLocation: { artifactLocation: { uri } } }],
  });
  const bundle = order => {
    const notifications = order.map(extraction);
    notifications.splice(1, 0, { descriptor: { id: 'go/baseline/expected-extracted-files', index: 2 } });
    return {
      sarif: { runs: [{
        artifacts: order.map((uri, index) => ({ location: { uri, index, uriBaseId: '%SRCROOT%' } })),
        invocations: [{ toolExecutionNotifications: notifications }],
        properties: { metricResults: [{ rule: { id: 'go/summary/lines-of-code', index: 34 }, value: 3 }] },
        results: [{ rule: { id: 'go/fixture', index: 35 },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'nested/compute.go' }, region: { startLine: 4 } } }] }],
      }] },
      coverage: {},
    };
  };
  const first = bundle(paths);
  const repeat = bundle([paths[1], paths[2], paths[0]]);
  const original = structuredClone(repeat);
  assertStructuralParity(first, repeat);
  assert.deepEqual(repeat, original);

  const ruleDrift = structuredClone(repeat);
  ruleDrift.sarif.runs[0].results[0].rule.index = 36;
  assert.throws(() => assertStructuralParity(first, ruleDrift), /changed on repeat \(report\)/);

  const artifactDrift = structuredClone(repeat);
  artifactDrift.sarif.runs[0].artifacts[0].hashes = { 'sha-256': 'changed' };
  assert.throws(() => assertStructuralParity(first, artifactDrift), /changed on repeat \(report\)/);
  const diagnosticDrift = structuredClone(repeat);
  diagnosticDrift.sarif.runs[0].invocations[0].toolExecutionNotifications[0].locations =
    extraction('nested/unexpected.go').locations;
  assert.throws(() => assertStructuralParity(first, diagnosticDrift), /changed on repeat \(report\)/);

  for (const evidence of [first, repeat]) {
    evidence.sarif.runs[0].results = [{
      relatedLocations: [{ physicalLocation: { artifactLocation: { index: 0 } } }],
    }];
  }
  assert.throws(() => assertStructuralParity(first, repeat), /changed on repeat \(report\)/);
});

test('worker workflow path filters cover every Docker build input without framework scope', () => {
  const workflow = readFileSync('.github/workflows/worker-verification.yml', 'utf8').replace(/\r\n/g, '\n');
  const dockerfile = readFileSync('deploy/deep-adapters/Dockerfile', 'utf8').replace(/\r\n/g, '\n');
  const copySources = [...dockerfile.matchAll(/^COPY\s+(.+)$/gm)]
    .flatMap(match => match[1].trim().split(/\s+/).slice(0, -1));
  const bindSources = [...dockerfile.matchAll(/^RUN\s+.*?--mount=type=bind,source=([^,\s]+)/gm)]
    .map(match => match[1]);
  const dockerSourceFiles = [...new Set([...copySources, ...bindSources]
    .filter(path => path.startsWith('factoryline/')))];
  assert.deepEqual(dockerSourceFiles.sort(), [
    'factoryline/__init__.py', 'factoryline/agent_contract.py',
    'factoryline/assembly_process.py',
    'factoryline/audit_taxonomy.py',
    'factoryline/data/junie_pack.json',
    'factoryline/deep_audit.py',
    'factoryline/deep_audit_attestation.py',
    'factoryline/deep_audit_io.py',
    'factoryline/deep_audit_contract.py',
    'factoryline/deep_audit_loop.py',
    'factoryline/deep_audit_sarif.py',
    'factoryline/enterprise_receipts.py',
    'factoryline/repository_checkpoint_audit.py',
    'factoryline/runtime_audit_common.py',
    'factoryline/runtime_audit_process.py',
  ].sort());

  const triggers = [...workflow.matchAll(/^  (pull_request|push):\n([\s\S]*?)(?=^  [a-z_]+:|^permissions:)/gm)];
  assert.deepEqual(triggers.map(match => match[1]).sort(), ['pull_request', 'push']);
  for (const trigger of triggers) {
    const paths = [...trigger[2].matchAll(/^      - (.+)$/gm)].map(match => match[1]);
    assert(paths.includes('deploy/deep-adapters/**'));
    assert(paths.includes('.dockerignore'));
    assert(paths.includes('scripts/verify_worker_cves*.mjs'));
    assert(paths.includes('scripts/verify_semgrep_surface.mjs'));
    assert(paths.includes('scripts/verify_codeql_cross_file.mjs'));
    assert(paths.includes('scripts/verify_codeql_structural.mjs'));
    assert(paths.includes('.github/workflows/worker-verification.yml'));
    for (const path of dockerSourceFiles) assert(paths.includes(path), `missing Docker build input ${path}`);
    assert.deepEqual(paths.filter(path => path.startsWith('factoryline/')).sort(), dockerSourceFiles.slice().sort());
    assert.equal(paths.includes('factoryline/**'), false);
    assert.equal(paths.some(path => path.startsWith('factoryline/') && path.endsWith('/judge_framework.json')), false);
  }
  assert.match(workflow, /^  workflow_dispatch:\s*$/m);
});

test('tool versions require exact tokens, not a substring or prerelease', () => {
  assert(matchesVersion('Version: v2.27.1\n', '2.27.1'));
  assert(matchesVersion('{"version":"2.27.1"}', '2.27.1'));
  for (const value of ['2.27.10', '12.27.1', '2.27.1-rc1', '2.27.1+local']) {
    assert.equal(matchesVersion(value, '2.27.1'), false);
  }
});

const pkg = { binary: 'libfoo', version: '99', source: 'foo', source_version: '1:2.0-1' };
const feed = release => ({ foo: { 'CVE-example': { releases: { sid: release } } } });
const check = (data, compare = () => true, packages = [pkg]) => evaluate(data, packages, compare, ['CVE-example'])[0];
test('baseline remains exactly fifteen original unique CVE IDs', () => {
  assert.equal(targets.length, 15);
  assert.equal(new Set(targets).size, 15);
  assert(targets.every(id => /^CVE-\d{4}-\d+$/.test(id)));
});
test('compare uses source version, including epoch, not binary version', () => {
  const result = check(feed({ status: 'resolved', fixed_version: '1:2.0-1' }), (installed, fixed) => {
    assert.equal(installed, pkg.source_version);
    assert.equal(fixed, '1:2.0-1');
    return true;
  });
  assert.equal(result.state, 'RESOLVED');
});
test('unfixed version and open advisory block', () => {
  assert.equal(check(feed({ status: 'resolved', fixed_version: '3' }), () => false).state, 'BLOCKED');
  assert.equal(check(feed({ status: 'open', fixed_version: '0' })).state, 'BLOCKED');
});
test('unknown, absent, malformed and missing source records fail closed', () => {
  for (const data of [{}, { foo: { 'CVE-example': {} } }, feed({ status: 'resolved' }), feed({ status: 'resolved', fixed_version: 0 }), feed({ status: 'undetermined' })]) {
    assert.equal(check(data).state, 'BLOCKED');
  }
});
test('all installed binary variants of a source must be resolved', () => {
  assert.equal(check(feed({ status: 'resolved', fixed_version: '3' }), value => value === pkg.source_version,
    [pkg, { ...pkg, binary: 'libfoo-extra', source_version: '1' }]).state, 'BLOCKED');
});
test('Debian fixed_version zero means not affected without comparison', () => {
  assert.equal(check(feed({ status: 'resolved', fixed_version: '0' }), () => { throw Error('unexpected comparison'); }).state, 'RESOLVED');
});
test('manifest rejects empty or incomplete source metadata', () => {
  assert.deepEqual(parseManifest('libfoo\t99\tfoo\t1:2.0-1\n'), [pkg]);
  for (const text of ['', 'libfoo\t99\t\t', 'libfoo\t99']) assert.throws(() => parseManifest(text));
});
test('official HTTPS feed preserves raw SHA256 and rejects errors, redirects and oversize data', async () => {
  const raw = Buffer.from('{"foo":{}}');
  const result = await downloadFeed(async (url, options) => {
    assert.equal(url, trackerUrl);
    assert.equal(new URL(url).protocol, 'https:');
    assert.equal(options.redirect, 'error');
    assert(options.signal instanceof AbortSignal);
    return new Response(raw);
  });
  assert.equal(result.sha256, createHash('sha256').update(raw).digest('hex'));
  await assert.rejects(downloadFeed(async () => new Response(raw), 1), /byte limit/);
  await assert.rejects(downloadFeed(async () => new Response('', { status: 503 })), /HTTP 503/);
  await assert.rejects(downloadFeed(async () => new Response('[]')), /Invalid tracker/);
  await assert.rejects(downloadFeed(async () => new Response('{')), SyntaxError);
});

test('PHP controls preserve source gaps without excusing them on registered replays', async () => {
  const { verifyPhpScope } = await import('./verify_polyglot_qualification.mjs');
  const paths = ['main.php'], excluded = ['tests/probe.php'], unsupported = ['view.blade.php'];
  const missing = [...excluded, ...unsupported], required = [...paths, ...missing];
  const scope = { required_paths: required, measured_paths: paths, missing_paths: missing,
    policy_excluded_paths: excluded, state: 'INCOMPLETE' };
  const coverage = { source_accounting: scope, complete: false, errors: ['NATIVE_SOURCE_ACCOUNTING_REQUIRED'] };
  verifyPhpScope(coverage, paths, excluded, unsupported);
  assert.throws(() => verifyPhpScope(coverage, required));
  for (const change of [{ state: 'COMPLETE' }, { missing_paths: unsupported }, { required_paths: paths },
    { measured_paths: required }, { policy_excluded_paths: missing }]) {
    assert.throws(() => verifyPhpScope({ ...coverage, source_accounting: { ...scope, ...change } },
      paths, excluded, unsupported));
  }
  verifyPhpScope({ source_accounting: { state: 'COMPLETE', required_paths: paths,
    measured_paths: paths, missing_paths: [] } }, paths);
});

test("compiledStructure rejects another worker or commit before reading any bundles", async () => {
  const { compiledStructure } = await import("./verify_polyglot_qualification.mjs");
  const unopened = () => assert.fail("unexpected bundle read");
  assert.throws(() => compiledStructure({ target: "codeql-go-worker" }, unopened, "pinned", "java"));
  assert.throws(() => compiledStructure({ target: "codeql-java-worker", candidate_commit: "pinned" }, unopened, "pinned", "rust"));
  assert.throws(() => compiledStructure({ target: "codeql-java-worker", candidate_commit: "other" }, unopened, "pinned", "java"));
});
