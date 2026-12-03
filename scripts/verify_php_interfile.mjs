import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { docker } from './verify_worker_cves.mjs';
import { completeRegisteredPhpReport, phpRegisteredAdvisory, prepareRegisteredPhpPair } from './php_registered_pair.mjs';
import { profileArgv } from './recall_harness.mjs';

const [image, output, variant, ...extra] = process.argv.slice(2);
const replayPair = variant === '--extended' && extra.length === 1 && extra[0] === '--registered-pair';
if (!image || !output || (extra.length && !replayPair) || (variant && !['--extended', '--wide'].includes(variant))) {
  throw new Error('Usage: verify_php_interfile.mjs IMAGE RECEIPT [--extended [--registered-pair]|--wide]');
}
const hash = value => createHash('sha256').update(value).digest('hex');
function verifySourceAccounting(accounting, files) {
  assert.equal(accounting.state, 'COMPLETE');
  assert.deepEqual(accounting.missing_paths, []);
  assert.deepEqual(accounting.measured_paths, accounting.required_paths);
  const excluded = accounting.policy_excluded_paths ?? [];
  assert.deepEqual([...accounting.measured_paths, ...excluded].sort(), files.map(file => file.path).sort());
  return excluded;
}

const root = mkdtempSync(join(tmpdir(), 'cf-php-interfile-'));
const suffix = variant ? variant.slice(1) : '';
const profileBytes = readFileSync(`deploy/deep-adapters/profiles/semgrep-php-interfile${suffix}.json`);
const profile = JSON.parse(profileBytes);
const receipt = {
  schema: 'factory.php-interfile-verification.v1', state: 'BLOCKED',
  candidate_commit: process.env.GITHUB_SHA ?? null, profile_sha256: hash(profileBytes),
  scope: 'Unsigned PHP worker fixture with pinned rule accounting and separate benign cross-file flow controls.',
};
let replay;
try {
  const id = docker(['image', 'inspect', image, '--format', '{{.Id}}']).stdout.trim();
  assert.match(id, /^sha256:[a-f0-9]{64}$/);
  receipt.image_id = id;
  const isolation = ['run', '--rm', '--pull=never', '--network=none', '--read-only', '--user=1000:1000',
    '--cap-drop=ALL', '--security-opt=no-new-privileges=true', '--pids-limit=64', variant ? '--memory=2200m' : '--memory=768m',
    '--cpus=1', '--tmpfs', '/tmp:rw,nosuid,nodev,size=128m,mode=1777',
    '--tmpfs', '/out:rw,nosuid,nodev,noexec,size=32m,mode=1777'];
  const fromImage = path => docker([...isolation, '--entrypoint', '/bin/cat', id, path]).stdout;
  assert.equal(hash(fromImage('/opt/factory/adapter-profile.json')), receipt.profile_sha256);
  const rules = fromImage('/opt/factory/rules/semgrep-pattern-limited.yml');
  assert.equal(hash(rules), profile.ruleset_sha256);
  const ruleIds = JSON.parse(rules).rules.map(rule => rule.id).sort();
  const addedRules = ['php.archive-path-traversal', 'php.parameter-shell-command'];
  const inclusion = 'php.request-file-inclusion';
  const branches = [inclusion + '-parameter', inclusion + '-request'];
  assert.equal(ruleIds.length, variant === '--wide' ? addedRules.length : variant === '--extended' ? 6 : 5);
  assert.equal(addedRules.every(rule => ruleIds.includes(rule)), variant === '--wide');
  assert.deepEqual(ruleIds.filter(rule => rule.startsWith(inclusion)),
    variant === '--extended' ? branches : variant === '--wide' ? [] : [inclusion]);
  const source = join(root, 'source'), safe = join(root, 'safe'), mixed = join(root, 'mixed');
  const scopeProbe = 'tests/scope-probe.php';
  const fixture = {
    [scopeProbe]: "<?php\nconst LOCAL_TEST_MARKER = 'fixture';\n",
    'helper.php': '<?php\nfunction store_fixture_output($value) { return record_test_marker($value); }\n',
    'main.php': "<?php\nrequire_once __DIR__ . '/helper.php';\nstore_fixture_output(marker_from_fixture());\n",
  };
  if (variant === '--wide') fixture['migrations/label.php'] = "<?php\nconst MIGRATION_LABEL = 'fixture';\n";
  const scannedPaths = Object.keys(fixture).filter(path => path !== scopeProbe).sort();
  for (const dir of [source, safe, mixed]) {
    mkdirSync(dir);
    for (const [name, text] of Object.entries(fixture)) {
      const path = join(dir, name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, dir === safe ? text.replace('marker_from_fixture()', "'fixed'") : text);
    }
  }
  const template = '<p>{{ $message }}</p>\n';
  const templatePath = 'tests/view.blade.php';
  writeFileSync(join(mixed, templatePath), template);
  const files = Object.entries(fixture).map(([path, text]) => ({ path, language: 'php', sha256: hash(text) }));
  const lane = { id: 'php-control', family: 'static', languages: ['php'], timeout_seconds: variant ? 240 : 90,
    memory_mib: variant ? 2200 : 768, native_artifact_roles: ['rule_inventory', 'sarif_report'], rule_ids: ruleIds,
    report: 'native.json', coverage: 'coverage.json', challenge_report: 'challenges.json' };
  for (const key of ['engine', 'mode', 'tool_version', 'ruleset_sha256']) lane[key] = profile[key];
  const contract = join(root, 'contract.json');
  const mount = (from, to) => ['--mount', `type=bind,source=${from},target=${to},readonly`];
  const runAdapter = (dir, inventory, timeout = 100000) => {
    writeFileSync(contract, JSON.stringify({ schema: 'factory.deep-adapter-input.v1', run_id: 'php-control',
      manifest_sha256: hash(JSON.stringify(lane)),
      inventory: { candidate_sha256: hash(JSON.stringify(inventory)), files: inventory }, lane, obligations: [] }));
    return docker([...isolation, ...mount(dir, '/src'), ...mount(contract, '/factory-contract.json'),
      id, 'semgrep', '--mode', profile.mode], [0, 1, 2], timeout);
  };
  const adapter = runAdapter(source, files);
  writeFileSync(`${output}.adapter.json`, adapter.stdout);
  writeFileSync(`${output}.adapter.stderr`, adapter.stderr);
  assert.equal(adapter.status, 0, 'Native adapter command failed');
  const bundle = JSON.parse(adapter.stdout);
  assert.equal(bundle.candidate_sha256, hash(JSON.stringify(files)));
  const coverage = bundle.artifacts['coverage.json'];
  assert.equal(coverage.complete, false, 'Unsigned fixture lacks admission challenges');
  assert.deepEqual(verifySourceAccounting(coverage.source_accounting, files), [scopeProbe]);
  assert.deepEqual(coverage.source_accounting.required_paths, scannedPaths);
  const observations = coverage.semgrep_rule_execution.observations;
  assert.deepEqual(observations.map(row => row.rule_id), ruleIds);
  for (const observation of observations) {
    assert.deepEqual(observation.native_report.paths.scanned.map(path => path.replace(/^\/src\//, '')).sort(),
      scannedPaths, 'Each pinned rule must scan its declared PHP source scope');
  }
  receipt.adapter_sha256 = hash(adapter.stdout);
  receipt.source_bindings = files;
  const unsupported = runAdapter(mixed, [...files, { path: templatePath, language: 'php', sha256: hash(template) }]);
  assert.equal(unsupported.status, 0, 'A Blade template should preserve ordinary PHP evidence');
  writeFileSync(`${output}.mixed.adapter.json`, unsupported.stdout);
  const mixedCoverage = JSON.parse(unsupported.stdout).artifacts['coverage.json'];
  const accounting = mixedCoverage.source_accounting;
  assert.equal(mixedCoverage.complete, false);
  assert.ok(mixedCoverage.errors.includes('NATIVE_SOURCE_ACCOUNTING_REQUIRED'));
  assert.equal(accounting.state, 'INCOMPLETE');
  assert.deepEqual(accounting.measured_paths, scannedPaths);
  assert.deepEqual(accounting.missing_paths, [templatePath]);
  assert.deepEqual(accounting.policy_excluded_paths, [scopeProbe]);
  receipt.blade_scope = { state: accounting.state, missing_paths: accounting.missing_paths,
    retained_php_paths: accounting.measured_paths, sha256: hash(unsupported.stdout) };

  const marker = join(root, 'marker.json');
  writeFileSync(marker, JSON.stringify({ rules: [{ id: 'benign-cross-file-marker', languages: ['php'],
    mode: 'taint', message: 'Marker passed into fixture recorder', severity: 'INFO',
    options: { taint_interfile: true }, 'pattern-sources': [{ pattern: 'marker_from_fixture()' }],
    'pattern-sinks': [{ pattern: 'record_test_marker(...)' }],
  }] }));
  const scan = (dir, rules, mounts = [], interfile = true) => {
    const argv = profile.commands[0].argv.filter(arg => interfile || arg !== '--enable-interfile');
    const [bin, ...args] = profileArgv({ ...profile, commands: [{ argv }] }, {
      bin: argv[0], rules, report: '/out/fixture.sarif', source: '/src',
      extra: ['--strict', '--quiet', '--no-rewrite-rule-ids'],
    });
    const output = args.indexOf('--sarif-output');
    assert.ok(output >= 0, 'PHP interfile profile requires a SARIF output argument');
    args.splice(output, 2, '--json');
    return docker([...isolation, ...mount(dir, '/src'), ...mounts, '--entrypoint', bin, id, ...args]).stdout;
  };
  receipt.controls = {};
  for (const [name, dir] of [['interfile', source], ['disabled', source], ['safe', safe]]) {
    const raw = scan(dir, '/proof/marker.json', mount(marker, '/proof/marker.json'), name !== 'disabled');
    writeFileSync(`${output}.${name}.json`, raw);
    const native = JSON.parse(raw);
    assert.deepEqual(native.errors, []);
    assert.equal(native.results.length, name === 'interfile' ? 1 : 0);
    if (name === 'interfile') {
      assert.match(native.results[0].path, /(?:^|\/)helper\.php$/);
      const origin = native.results[0].extra.dataflow_trace.find(step => step.kind === 'source');
      assert.match(origin.location.path, /(?:^|\/)main\.php$/);
    }
    receipt.controls[name] = { findings: native.results.length, sha256: hash(raw) };
  }
  if (variant === '--wide') {
    // These PHP files are static scanner inputs. The verifier never executes them.
    for (const [name, dir, guarded] of [['wide-positive', source, false], ['wide-guarded', safe, true]]) {
      const commandValue = guarded ? 'escapeshellarg($value)' : '$value';
      const archiveName = 'archive_fixture_name($archive)';
      const fileName = guarded ? `basename(${archiveName})` : archiveName;
      const helper = `<?php\nfunction format_fixture_value($value) { return ${commandValue}; }\n`
        + 'function archive_fixture_name($archive) { return $archive->getNameIndex(0); }\n';
      const main = "<?php\nrequire_once __DIR__ . '/helper.php';\n"
        + "function render_fixture($label) { return system('echo ' . format_fixture_value($label)); }\n"
        + `function store_fixture_name($archive) { return file_put_contents('/work/' . ${fileName}, 'fixture'); }\n`;
      writeFileSync(join(dir, 'helper.php'), helper);
      writeFileSync(join(dir, 'main.php'), main);
      const raw = scan(dir, '/opt/factory/rules/semgrep-pattern-limited.yml');
      const { results, errors } = JSON.parse(raw);
      assert.deepEqual(errors, []);
      assert.deepEqual(results.map(result => result.check_id).sort(), guarded ? [] : addedRules);
      for (const result of results) {
        assert.match(result.path, /(?:^|\/)main\.php$/);
        assert.ok(result.extra.dataflow_trace.some(step => step.kind === 'source_in_call'));
      }
      writeFileSync(`${output}.${name}.json`, raw);
      receipt.controls[name] = { findings: results.length, sha256: hash(raw),
        sources: { 'helper.php': hash(helper), 'main.php': hash(main) } };
    }
  }
  if (variant === '--extended') {
    const dir = join(root, 'inclusion');
    mkdirSync(dir);
    const expected = [];
    for (const name of ['php-controls.php', 'php-parameter-sink-controls.php']) {
      const text = readFileSync(join('deploy/deep-adapters/rules/tests', name), 'utf8');
      writeFileSync(join(dir, name), text);
      for (const [index, line] of text.split(/\r?\n/).entries()) {
        if (line.includes('// ruleid: ' + inclusion)) expected.push(name + ':' + (index + 2));
      }
    }
    assert.equal(expected.length, 5);
    const raw = scan(dir, '/opt/factory/rules/semgrep-pattern-limited.yml');
    const { results, errors } = JSON.parse(raw);
    assert.deepEqual(errors, []);
    const findings = results.filter(result => branches.includes(result.check_id));
    assert.deepEqual([...new Set(findings.map(result => result.check_id))].sort(), branches);
    assert.deepEqual(findings.map(result => result.path.replace(/^\/src\//, '') + ':' + result.start.line).sort(),
      expected.sort());
    writeFileSync(`${output}.inclusion-branches.json`, raw);
    receipt.controls['inclusion-branches'] = { findings: findings.length, sha256: hash(raw) };
  }
  receipt.state = 'PASS';
  if (replayPair) {
    replay = { schema: 'factory.php-registered-pair-capture.v1', state: 'BLOCKED', advisory: phpRegisteredAdvisory,
      image_id: id, profile_sha256: receipt.profile_sha256, worker_sha256: hash(JSON.stringify(receipt, null, 2) + '\n'),
      sides: {} };
    try {
      for (const [side, item] of Object.entries(prepareRegisteredPhpPair(root))) {
        const stem = `${output}.${side}.registered`;
        const captured = runAdapter(item.dir, item.files, 250000);
        const bytes = readFileSync(contract);
        writeFileSync(stem + '.contract.json', bytes);
        writeFileSync(stem + '.adapter.json', captured.stdout);
        writeFileSync(stem + '.adapter.stderr', captured.stderr);
        assert.equal(captured.status, 0, 'Registered adapter command failed on ' + side);
        const bound = JSON.parse(captured.stdout);
        const accounting = bound.artifacts['coverage.json'].source_accounting;
        assert.equal(bound.candidate_sha256, item.inventory_sha256);
        const excluded = verifySourceAccounting(accounting, item.files);
        assert.ok(completeRegisteredPhpReport(bound.artifacts['native.json']), 'Registered PHP analysis incomplete on ' + side);
        replay.sides[side] = { revision: item.revision, tree: item.tree, inventory_sha256: item.inventory_sha256,
          contract_sha256: hash(bytes), adapter_sha256: hash(captured.stdout), scanned: accounting.measured_paths.length,
          ...(excluded.length && { policy_excluded_paths: excluded }) };
      }
      replay.state = 'PASS';
    } catch (error) {
      replay.error = error.message;
    }
  }
} catch (error) {
  receipt.error = error.message;
} finally {
  rmSync(root, { recursive: true, force: true });
  writeFileSync(output, JSON.stringify(receipt, null, 2) + '\n');
  if (replay) writeFileSync(output + '.registered-pair.json', JSON.stringify(replay, null, 2) + '\n');
}
console.log(JSON.stringify({ state: receipt.state, image_id: receipt.image_id, error: receipt.error,
  ...(replay && { registered_pair: replay.state, registered_pair_error: replay.error }) }));
process.exitCode = receipt.state === 'PASS' && (!replayPair || replay?.state === 'PASS') ? 0 : 1;
