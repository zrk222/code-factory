import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { assertStructuralParity, javaStructuralFixture, rustStructuralFixture, verifyJavaLegacyTls, verifyGoBuildOptions, verifyGoPeerCertificate, verifyStructuralBundle } from './verify_codeql_structural.mjs';
import { retryableThreadFailure, verifyRuleMutation } from './semgrep_mutation_controls.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const jsonHash = value => hash(JSON.stringify(value));
const sourceHashes = files => Object.fromEntries(files.map(({ path, sha256 }) => [path, sha256]));
const profiles = 'deploy/deep-adapters/profiles';
const receiptNames = {
  typescript: ['codeql-cross-file-verification', 'codeql-typescript-verification.json'],
  ruby: ['codeql-ruby-verification', 'codeql-ruby-verification.json'],
  java: ['compiled-codeql-codeql-java-worker', 'compiled-codeql.json'],
  go: ['compiled-codeql-codeql-go-worker', 'compiled-codeql.json'],
  rust: ['compiled-codeql-codeql-rust-worker', 'compiled-codeql.json'],
  php: ['php-interfile-verification', 'php-interfile.json'],
  patterns: ['semgrep-surface-verification', 'semgrep-surface-verification.json'],
};

function sourceBindings(files, language, paths) {
  assert.deepEqual(files.filter(file => file.language === language).map(file => file.path).sort(), paths);
  assert.equal(new Set(files.map(file => file.path)).size, files.length);
  for (const file of files) assert.match(file.sha256, /^[a-f0-9]{64}$/);
  return jsonHash(files);
}

function sourcePins(pins, required) {
  for (const path of required) assert.ok(Object.hasOwn(pins, path), `Missing source hash for ${path}`);
  for (const [path, sha256] of Object.entries(pins)) {
    assert.match(path, /^(deploy\/deep-adapters|factoryline|scripts)\/[\w./-]+$/);
    assert.ok(!path.split('/').includes('..'), 'Source path escapes its directory');
    assert.equal(hash(readFileSync(path)), sha256, `Source hash differs for ${path}`);
  }
}

function codeqlPins(language) {
  const profile = JSON.parse(readFileSync(`${profiles}/codeql-${language}-full.json`, 'utf8'));
  const { ruleset_sha256, mode, tool_version } = profile;
  const profile_sha256 = hash(JSON.stringify(profile, (_, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value));
  return { profile_sha256, ruleset_sha256, mode, tool_version };
}

function verifyIframeControls(findings, proof) {
  const rule = 'js/factory-iframe-url-without-validator';
  const locations = findings.filter(finding => finding.ruleId === rule).map(finding => {
    assert.equal(finding.locations?.length, 1);
    const location = finding.locations[0].physicalLocation;
    return [location.artifactLocation.uri, location.region.startLine];
  }).sort((left, right) => left[1] - right[1]);
  assert.deepEqual(locations, [3, 14, 20, 30, 42].map(line => ['iframe-input.ts', line]));
  assert.deepEqual(proof, { rule, locations, guarded_controls: 2 });
}

function crossFile(receipt, load, variant) {
  assert.equal(receipt.variant, variant);
  const ruby = variant === 'ruby';
  const [from, to] = ruby ? ['app/controllers/reports_controller.rb', 'lib/exporter.rb'] : ['route.ts', 'service.ts'];
  const paths = (ruby ? [from, to, 'app/controllers/application_controller.rb'] : [from, to]).sort();
  const profile = ruby ? 'ruby' : 'javascript';
  const fixtureRoot = 'deploy/deep-adapters/rules/tests/codeql-cross-file';
  const fixtures = ruby ? ['ruby-application.fixture', 'ruby-controller.fixture', 'ruby-exporter.fixture']
    : ['route.js', 'service.fixture', 'iframe-input.fixture'];
  sourcePins(receipt.source, [`${profiles}/codeql-${profile}-full.json`, ...fixtures.map(name => `${fixtureRoot}/${name}`)]);
  assert.equal(receipt.controls.length, 2);
  assert.equal(receipt.executions.length, 4);
  const executions = receipt.executions.map((execution, index) => {
    const result = load(`.execution-${index}.json`, execution.sha256);
    assert.equal(result.schema, 'factory.codeql-control-execution.v1');
    assert.equal(result.exit_status, 0);
    assert.equal(result.timed_out, false);
    assert.equal(result.error, null);
    return result;
  });
  const rule = ruby ? 'rb/command-line-injection' : 'js/command-line-injection';
  const controls = Object.fromEntries(['vulnerable', 'safe'].map((name, index) => {
    const control = receipt.controls[index];
    assert.equal(control.positive, index === 0);
    assert.equal(control.state, 'PASS');
    const expectedPaths = !ruby && index === 0 ? ['iframe-input.ts', ...paths] : paths;
    assert.equal(sourceBindings(control.source_bindings, variant, expectedPaths), control.candidate_sha256);
    const bundle = load(`.${name}.bundle.json`, hash(executions[index + 2].stdout));
    const { sarif, coverage } = verifyStructuralBundle(bundle, control.candidate_sha256,
      control.source_bindings, codeqlPins(profile));
    assert.equal(coverage.fallback, false);
    assert.equal(jsonHash(sarif), control.artifact_sha256);
    if (!ruby) assert.equal(jsonHash(coverage.source_accounting), control.source_accounting_sha256);
    const findings = sarif.runs.flatMap(run => run.results ?? []);
    if (!ruby && index === 0) verifyIframeControls(findings, control.iframe_validation);
    const matches = findings.filter(finding => finding.ruleId === rule);
    assert.equal(findings.length, control.findings);
    assert.equal(matches.length, control.target_rule_findings);
    if (index === 0) {
      const flows = matches.flatMap(result => (result.codeFlows ?? []).flatMap(flow => flow.threadFlows ?? []));
      assert.ok(flows.some(flow => {
        const ordered = flow.locations.map(step => step.location?.physicalLocation?.artifactLocation?.uri);
        const source = ordered.indexOf(from);
        return source >= 0 && ordered.slice(source + 1).includes(to);
      }), `${variant} requires an ordered native cross-file flow`);
    } else {
      assert.equal(findings.length, 0, `${variant} safe control produced findings`);
    }
    return [name, { findings: findings.length, source_sha256: sourceHashes(control.source_bindings) }];
  }));
  assert.notDeepEqual(controls.vulnerable.source_sha256, controls.safe.source_sha256);
  return controls;
}

export function compiledStructure(receipt, load, commit, language) {
  assert.equal(receipt.target, `codeql-${language}-worker`);
  assert.equal(receipt.candidate_commit, commit);
  sourcePins({ 'deploy/deep-adapters/Dockerfile': receipt.recipe_sha256,
    [`${profiles}/codeql-${language}-full.json`]: receipt.profile_sha256 }, []);
  const files = receipt.source_bindings;
  const fixture = { java: javaStructuralFixture, rust: rustStructuralFixture }[language];
  if (fixture) {
    const expected = Object.entries(fixture).map(([path, content]) => ({
      path, sha256: hash(content), language: /^Cargo\.(?:toml|lock)$/.test(path) ? 'dependency' : language,
    }));
    assert.deepEqual(files, expected, `${language} bindings differ from the structural control sources`);
    assert.equal(jsonHash(expected), receipt.candidate_sha256);
    if (language === 'java') assert.equal(receipt.compiled_query_readable, true);
  } else {
    assert.equal(language, 'go');
    const paths = ['nested/compiler_options.go', 'nested/compute.go', 'nested/compute_test.go', 'nested/peer/peer_certificates.go'];
    assert.equal(sourceBindings(files, 'go', paths), receipt.candidate_sha256);
    assert.deepEqual(files.filter(file => file.language === 'dependency').map(file => file.path), ['nested/go.mod']);
  }
  const runs = ['', '.repeat'].map((suffix, index) => {
    const run = receipt.repeat.runs[index === 0 ? 'first' : 'second'];
    assert.equal(run.status, 0);
    load(`${suffix}.stderr.txt`, run.stderr_sha256, false);
    const bundle = load(`${suffix}.bundle.json`, run.stdout_sha256);
    const result = verifyStructuralBundle(bundle, receipt.candidate_sha256,
      files.filter(file => file.language === language), codeqlPins(language));
    assert.equal(result.coverage.fallback, false);
    return result;
  });
  assertStructuralParity(...runs);
  if (language === 'java') {
    assert.deepEqual(verifyJavaLegacyTls(runs[0].sarif), receipt.legacy_tls_control);
  } else if (language === 'go') {
    assert.deepEqual(verifyGoBuildOptions(runs[0].sarif), receipt.build_option_control);
    assert.deepEqual(verifyGoPeerCertificate(runs[0].sarif), receipt.peer_certificate_control);
  }
  return { structural_repeats: runs.length, source_sha256: sourceHashes(files) };
}

// Only explicitly planted controls may be missing. A registered replay passes no exceptions.
export function verifyPhpScope(coverage, measured, excluded = [], unsupported = []) {
  const scope = coverage.source_accounting;
  const missing = [...excluded, ...unsupported].sort();
  const required = [...measured, ...missing].sort();
  assert.equal(new Set(required).size, required.length);
  assert.deepEqual(scope.required_paths, required);
  assert.deepEqual(scope.measured_paths, [...measured].sort());
  assert.deepEqual(scope.policy_excluded_paths ?? [], excluded);
  assert.deepEqual(scope.missing_paths, missing);
  assert.equal(scope.state, missing.length ? 'INCOMPLETE' : 'COMPLETE');
  if (missing.length) {
    assert.equal(coverage.complete, false);
    assert.ok(coverage.errors.includes('NATIVE_SOURCE_ACCOUNTING_REQUIRED'));
  }
}

function phpInterfile(receipt, load, commit) {
  assert.equal(receipt.candidate_commit, commit);
  sourcePins({ [`${profiles}/semgrep-php-interfile.json`]: receipt.profile_sha256 }, []);
  const files = receipt.source_bindings;
  const paths = ['helper.php', 'main.php'];
  const excluded = ['tests/scope-probe.php'];
  const candidate = sourceBindings(files, 'php', [...paths, ...excluded]);
  const bundle = load('.adapter.json', receipt.adapter_sha256);
  const coverage = bundle.artifacts['coverage.json'];
  assert.equal(bundle.candidate_sha256, candidate);
  assert.equal(coverage.fallback, false);
  assert.deepEqual(coverage.sources, sourceHashes(files));
  verifyPhpScope(coverage, paths, excluded);
  const mixed = load('.mixed.adapter.json', receipt.blade_scope.sha256).artifacts['coverage.json'];
  verifyPhpScope(mixed, paths, excluded, ['tests/view.blade.php']);
  assert.deepEqual(receipt.blade_scope.missing_paths, mixed.source_accounting.missing_paths);
  const findings = {};
  for (const name of ['interfile', 'disabled', 'safe']) {
    const native = load(`.${name}.json`, receipt.controls[name].sha256);
    findings[name] = native.results.length;
    assert.deepEqual(native.errors, []);
    assert.equal(findings[name], name === 'interfile' ? 1 : 0);
    assert.equal(receipt.controls[name].findings, findings[name]);
    if (name === 'interfile') {
      assert.match(native.results[0].path, /(?:^|\/)helper\.php$/);
      const source = native.results[0].extra.dataflow_trace.find(step => step.kind === 'source');
      assert.match(source.location.path, /(?:^|\/)main\.php$/);
    }
  }
  return { findings, source_sha256: sourceHashes(files), blade_interfile: { state: 'INCOMPLETE',
    missing_paths: mixed.source_accounting.missing_paths } };
}

function patternControls(receipt, load) {
  const rules = 'deploy/deep-adapters/rules/semgrep-pattern-limited.yml';
  const profilePath = `${profiles}/semgrep-pattern-limited.json`;
  const swiftFixture = 'deploy/deep-adapters/rules/tests/swift-trust-controls.txt';
  sourcePins(receipt.source, [rules, profilePath, 'scripts/verify_semgrep_surface.mjs', swiftFixture]);
  const profile = JSON.parse(readFileSync(profilePath, 'utf8'));
  assert.equal(receipt.tool_version, profile.tool_version);
  const { verified, evidence } = load('.rule-execution.json', receipt.native_rule_execution_sha256);
  assert.equal(hash(Buffer.from(evidence.ruleset_base64, 'base64')), profile.ruleset_sha256);
  assert.equal(verified.state, 'VERIFIED');
  assert.equal(verified.findings, receipt.native_findings);
  assert.deepEqual(verified, receipt.native_rule_execution);
  const baseline = load('.sarif', receipt.native_sarif_sha256);
  assert.deepEqual(receipt.detector_mutations.map(control => control.disabled_rule_id), receipt.native_rule_ids);
  for (const [index, control] of receipt.detector_mutations.entries()) {
    if (control.resource_retry) {
      const original = load(`.mutation-${index}-resource.sarif`, control.resource_retry.native_sarif_sha256);
      assert(retryableThreadFailure(original), 'Invalid native retry evidence');
    }
    const mutated = load(`.mutation-${index}.sarif`, control.native_sarif_sha256);
    const checked = verifyRuleMutation(baseline, mutated, control.disabled_rule_id);
    assert.deepEqual(checked, Object.fromEntries(Object.keys(checked).map(key => [key, control[key]])));
  }
  const findings = baseline.runs.flatMap(run => {
    assert.match(run.tool.driver.name, /^Opengrep(?: OSS)?$/);
    assert.equal(run.tool.driver.semanticVersion, profile.tool_version);
    return run.results;
  });
  assert.equal(findings.length, verified.findings);
  const pathOf = result => result.locations[0].physicalLocation.artifactLocation.uri.replace(/^\/src\//, '');
  const validatePath = path => {
    const ruleIds = verified.rules.filter(rule => rule.executed_sources.includes(path)).map(rule => rule.rule_id);
    const observed = findings.filter(result => pathOf(result) === path);
    const expected = receipt.fixture_manifest.filter(item => item.path === path);
    const keys = results => [...new Set(results)].sort();
    assert.ok(expected.length > 0, `Missing positive pattern controls for ${path}`);
    assert.deepEqual(keys(observed.map(result => `${result.ruleId}|${result.locations[0].physicalLocation.region.startLine}`)),
      keys(expected.map(item => `${item.rule}|${item.line}`)));
    assert.ok(expected.every(item => ruleIds.includes(item.rule.replace(/^opt\.factory\.rules\./, ''))));
    return { annotated_findings: expected.length, executed_rule_count: ruleIds.length };
  };
  const formats = {};
  for (const [path, source] of Object.entries({
    'format.mts': 'typescript-dom-attribute-controls.txt',
    'format.cts': 'typescript-dom-attribute-controls.txt',
    'format.phtml': 'php-controls.php',
  })) {
    const { source_sha256, ...counts } = receipt.format_qualification[path];
    assert.equal(source_sha256, hash(readFileSync(`deploy/deep-adapters/rules/tests/${source}`)));
    assert.deepEqual(counts, validatePath(path));
    formats[path] = receipt.format_qualification[path];
  }
  assert.equal(receipt.polyglot_controls.state, 'PASS');
  assert.equal(receipt.tsx_qualification.state, 'PASS');
  const tsx = Object.fromEntries(['semgrep-pattern-limited.tsx', 'report-cli-markup.tsx']
    .map(path => [path, validatePath(path)]));
  assert.equal(Object.values(tsx).reduce((count, path) => count + path.annotated_findings, 0),
    receipt.tsx_qualification.expected_tsx_findings);
  return { formats, tsx, detector_removal_controls: receipt.detector_mutations.length,
    ruby: validatePath('semgrep-pattern-limited.rb'), go: validatePath('semgrep-pattern-limited.go'),
    swift: { engine: 'opengrep', tool_version: profile.tool_version,
      source_sha256: receipt.source[swiftFixture], ...validatePath('semgrep-pattern-limited.swift') } };
}

function producerRecord(name, receiptHash, provenance) {
  return { schema: 'factory.polyglot-static-producer.v1', lane: name,
    provenance, receipt_sha256: receiptHash };
}

export function qualify(evidenceRoot, provenance) {
  const artifact_sha256 = {};
  const loadArtifact = (path, expected, parse = true) => {
    const bytes = readFileSync(join(evidenceRoot, path));
    artifact_sha256[path] = hash(bytes);
    if (expected !== undefined) assert.equal(artifact_sha256[path], expected, `Artifact hash differs for ${path}`);
    return parse ? JSON.parse(bytes) : undefined;
  };
  const lane = (name, schema) => {
    const [directory, basename] = receiptNames[name];
    const load = (suffix, expected, parse) => {
      if (suffix) assert.match(expected, /^[a-f0-9]{64}$/, `Missing digest for ${basename}${suffix}`);
      return loadArtifact(`${directory}/${basename}${suffix}`, expected, parse);
    };
    const receipt = load('');
    const producer = loadArtifact(`polyglot-producer-${name}-${provenance.qualification_attempt}/polyglot-producer.json`);
    assert.deepEqual(producer, producerRecord(name, artifact_sha256[`${directory}/${basename}`], provenance),
      `${name} success marker does not bind this workflow attempt and receipt`);
    assert.equal(receipt.schema, schema);
    assert.equal(receipt.state, 'PASS', `${name} producer did not pass`);
    assert.match(receipt.image_id, /^sha256:[a-f0-9]{64}$/);
    return [receipt, load];
  };
  const patterns = patternControls(...lane('patterns', 'factory.semgrep-surface-controls.v1'));
  return {
    schema: 'factory.polyglot-static-qualification.v1',
    state: 'PASS',
    authority: 'none',
    scope: 'Seven language lanes on bounded static fixtures only. No recall, production, six-family assurance, or release qualification.',
    provenance,
    lanes: {
      typescript: crossFile(...lane('typescript', 'factory.codeql-cross-file-controls.v1'), 'typescript'),
      ruby: crossFile(...lane('ruby', 'factory.codeql-cross-file-controls.v1'), 'ruby'),
      go: compiledStructure(...lane('go', 'factory.codeql-structural-controls.v1'), provenance.candidate_commit, 'go'),
      java: compiledStructure(...lane('java', 'factory.codeql-structural-controls.v1'), provenance.candidate_commit, 'java'),
      rust: compiledStructure(...lane('rust', 'factory.codeql-structural-controls.v1'), provenance.candidate_commit, 'rust'),
      swift: patterns.swift,
      php: phpInterfile(...lane('php', 'factory.php-interfile-verification.v1'), provenance.candidate_commit),
    },
    opengrep_pattern_controls: patterns,
    artifact_sha256,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [operation, argument] = process.argv.slice(2);
  const env = process.env;
  assert.ok(operation && argument, 'Use --seal LANE or ARTIFACT_DIRECTORY OUTPUT');
  assert.equal(env.GITHUB_REPOSITORY, 'zrk222/code-factory');
  assert.equal(env.GITHUB_EVENT_NAME, 'push');
  assert.equal(env.GITHUB_REF, 'refs/heads/main');
  assert.equal(env.GITHUB_REF_PROTECTED, 'true');
  assert.match(env.GITHUB_SHA, /^[a-f0-9]{40}$/);
  assert.equal(env.GITHUB_WORKFLOW_REF,
    'zrk222/code-factory/.github/workflows/worker-verification.yml@refs/heads/main');
  assert.equal(env.GITHUB_WORKFLOW_SHA, env.GITHUB_SHA);
  assert.match(env.GITHUB_RUN_ID, /^[1-9][0-9]*$/);
  assert.match(env.GITHUB_RUN_ATTEMPT, /^[1-9][0-9]*$/);
  const provenance = { repository: env.GITHUB_REPOSITORY,
    event: env.GITHUB_EVENT_NAME, ref: env.GITHUB_REF, candidate_commit: env.GITHUB_SHA,
    workflow_ref: env.GITHUB_WORKFLOW_REF, workflow_sha: env.GITHUB_WORKFLOW_SHA,
    run_id: env.GITHUB_RUN_ID, qualification_attempt: env.GITHUB_RUN_ATTEMPT };
  if (operation === '--seal') {
    assert.ok(Object.hasOwn(receiptNames, argument), 'Unknown qualification lane');
    const receiptBytes = readFileSync(receiptNames[argument][1]);
    assert.equal(JSON.parse(receiptBytes).state, 'PASS');
    writeFileSync('polyglot-producer.json', `${JSON.stringify(producerRecord(argument, hash(receiptBytes), provenance))}\n`);
  } else {
    const payload = qualify(operation, provenance);
    writeFileSync(argument, `${JSON.stringify(payload, null, 2)}\n`);
  }
}
