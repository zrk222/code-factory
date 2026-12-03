import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { arch, platform, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { docker } from './verify_worker_cves.mjs';

function hasExactSourceAccounting(accounting, expected) {
  return expected.length > 0 && accounting?.state === 'COMPLETE'
    && Object.keys(accounting.checks ?? {}).length === expected.length
    && expected.every(file => accounting.checks[file.path]?.state === 'EXTRACTED'
      && accounting.checks[file.path]?.sha256 === file.sha256);
}

function hasBoundNativeSources(execution, expected) {
  return expected.every(({ path, sha256 }) => {
    const row = execution?.rows?.[path];
    const nodes = row?.syntax_nodes;
    return Number.isInteger(nodes) && nodes > 0 && nodes <= 0x7fffffff
      && row.parse_errors === 0 && execution.archived_sources?.[path] === sha256;
  });
}

function isSuccessfulCodeQLReport(sarif) {
  return sarif?.version === '2.1.0'
    && Array.isArray(sarif.runs) && sarif.runs.length > 0
    && sarif.runs.every(run => run?.tool?.driver?.name === 'CodeQL'
      && Array.isArray(run.invocations) && run.invocations.length > 0
      && run.invocations.every(invocation => invocation?.executionSuccessful === true));
}

function hasMinimalJavaJdk(sarif) {
  return sarif.runs.some(run => run.invocations.some(invocation =>
    (invocation.toolExecutionNotifications ?? []).some(notification =>
      notification.descriptor?.id === 'java/autobuilder/buildless/jdk-codeql-minimal-jdk')));
}

export function verifyStructuralBundle(bundle, candidate, expected, pins) {
  const coverage = bundle.artifacts?.['coverage.json'];
  const sarif = bundle.artifacts?.['native.json'];
  // This unsigned fixture has no signed obligations or independent challenges.
  const fixtureOnly = ['NATIVE_SOURCE_ACCOUNTING_REQUIRED', 'NATIVE_CHALLENGES_REQUIRED'];
  if (bundle.candidate_sha256 !== candidate || !isSuccessfulCodeQLReport(sarif)
      || !Array.isArray(coverage?.errors) || coverage.errors.some(error => !fixtureOnly.includes(error))
      || !hasExactSourceAccounting(coverage.source_accounting, expected)
      || !hasBoundNativeSources(coverage.codeql_source_execution, expected)
      || !Object.entries(pins).every(([key, value]) => coverage[key] === value)) {
    throw new Error('Expected exact native file coverage and a source-bound report');
  }
  if (hasMinimalJavaJdk(sarif)) throw new Error('Java extraction used the minimal CodeQL JDK');
  return { sarif, coverage, challenges: bundle.artifacts['challenges.json'] };
}

const stableJson = value => JSON.stringify(value, (_, item) =>
  item && typeof item === 'object' && !Array.isArray(item)
    ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);
const compareRecords = (a, b) => {
  const left = stableJson(a);
  const right = stableJson(b);
  return Number(left > right) - Number(left < right);
};
const isGoExtraction = item => item.descriptor?.id === 'go/diagnostics/successfully-extracted-files';

const knownIndexOwners = new Set([
  ['artifacts', null, 'location'], // Validated self-indices.
  ['invocations', null, 'toolExecutionNotifications', null, 'descriptor'],
  ['properties', 'metricResults', null, 'rule'],
  ['results', null, 'rule'],
].map(path => JSON.stringify(path)));

function hasArtifactIndexReference(value, path = []) {
  if (Array.isArray(value)) return value.some(item => hasArtifactIndexReference(item, [...path, null]));
  return value && typeof value === 'object' && Object.entries(value).some(([key, item]) =>
    key === 'artifactIndex' || key === 'parentIndex'
    || (key === 'index' && !knownIndexOwners.has(JSON.stringify(path)))
    || hasArtifactIndexReference(item, [...path, key]));
}

function sortUnreferencedGoArtifacts(run) {
  if (!Array.isArray(run.artifacts) || !run.artifacts.every((artifact, index) => {
    const location = artifact?.location;
    return typeof location?.uri === 'string' && (!Object.hasOwn(location, 'index') || location.index === index);
  }) || hasArtifactIndexReference(run)) return;
  // CodeQL can number extracted files in either order, even when no consumer uses the indices.
  for (const artifact of run.artifacts) delete artifact.location.index;
  run.artifacts.sort(compareRecords);
}

export function assertStructuralParity(first, repeat) {
  const semantics = ({ sarif, coverage, challenges }) => {
    const report = structuredClone(sarif);
    // The raw digest includes CodeQL telemetry timestamps. Keep it in the stored bundle.
    delete report.properties?.factory_native_raw_sha256;
    for (const run of report.runs) {
      let hasGoExtraction = false;
      for (const invocation of run.invocations ?? []) {
        const notifications = invocation.toolExecutionNotifications ?? [];
        for (const notification of notifications) {
          delete notification.timeUtc;
          if (['cli/file-coverage-baseline', 'cli/platform'].includes(notification.descriptor?.id)) {
            delete notification.properties?.attributes?.durationMilliseconds;
          } else if (notification.descriptor?.id === 'rust/extractor/telemetry') {
            delete notification.properties?.attributes?.durations;
          }
        }
        const extracted = notifications.filter(isGoExtraction);
        if (extracted.length) {
          hasGoExtraction = true;
          const sorted = extracted.sort(compareRecords).values();
          invocation.toolExecutionNotifications = notifications.map(notification =>
            isGoExtraction(notification) ? sorted.next().value : notification);
        }
      }
      if (hasGoExtraction) sortUnreferencedGoArtifacts(run);
      // CodeQL exports these counters as an unordered list.
      run.properties?.metricResults?.sort(compareRecords);
    }
    // Wrapper executions and archive/stream hashes are retained in the raw bundle.
    // These fields describe the analysis result and the exact inputs it covered.
    const {
      schema, complete, errors, fallback, mode, obligations, codeql_query_execution,
      profile_sha256, ruleset_sha256, source_accounting, sources, tool_version,
    } = coverage;
    return {
      report, challenges, schema, complete, errors, fallback, mode, obligations,
      queries: codeql_query_execution?.rules?.map(({ rule_id, query_path, query_sha256, result_sets }) =>
        ({ rule_id, query_path, query_sha256, result_sets })),
      query_inventory: codeql_query_execution?.query_inventory_sha256,
      suite: codeql_query_execution?.suite_sha256,
      profile_sha256, ruleset_sha256, source_accounting, sources, tool_version,
      source_rows: coverage.codeql_source_execution?.rows,
      archived_sources: coverage.codeql_source_execution?.archived_sources,
    };
  };
  const previous = semantics(first);
  const current = semantics(repeat);
  const differing = Object.keys(previous).find(key => !isDeepStrictEqual(previous[key], current[key]));
  if (differing) throw new Error(`Native report or source coverage changed on repeat (${differing})`);
}

function main([image, output, target]) {
  const language = {
    'codeql-java-worker': 'java',
    'codeql-csharp-worker': 'csharp',
    'codeql-go-worker': 'go',
    'codeql-rust-worker': 'rust',
  }[target];
  if (!image || !output || !language) throw new Error('Specify image, output, and a compiled CodeQL target');
  const fixtures = {
    java: { 'Example.java': 'public class Example { int sum(int x, int y) { return x + y; } }\n',
      'Controls.java': `import java.net.URL;
import com.microfocus.sv.svconfigurator.serverclient.impl.CommandExecutorFactory;
class Controls {
  Object legacy(URL url) { return new CommandExecutorFactory().createCommandExecutor(url, null); }
  Object verified(URL url) { return new CommandExecutorFactory().createCommandExecutor(url, false, null); }
  Object unrelated(URL url) { return new OtherFactory().createCommandExecutor(url, null); }
}
class OtherFactory {
  Object createCommandExecutor(URL url, Object context) { return new Object(); }
}
`,
      'CommandExecutorFactory.java': `package com.microfocus.sv.svconfigurator.serverclient.impl;
import java.net.URL;
public class CommandExecutorFactory {
  public Object createCommandExecutor(URL address, Object context) { return new Object(); }
  public Object createCommandExecutor(URL address, boolean trustAll, Object context) { return new Object(); }
}
` },
    csharp: { 'FrameWriter.cs': `using System;
class FrameWriter {
    void WriteInt32(int value) { }
    void Encode(ReadOnlyMemory<byte> bytes) {
        WriteInt32(bytes.Length + 8);
    }
    void Checked(ReadOnlyMemory<byte> bytes) {
        WriteInt32(checked(bytes.Length + 8));
    }
    void Bounded(ReadOnlySpan<byte> bytes) {
        if (bytes.Length > int.MaxValue - 8) { throw new ArgumentException(); }
        WriteInt32(bytes.Length + 8);
    }
}
`, 'RevocationPolicy.cs': `using System.Net.Http;
class ForwardedPolicy {
    readonly bool checkRevocation;
    public ForwardedPolicy(bool checkRevocation) { this.checkRevocation = checkRevocation; }
    public void Configure(HttpClientHandler handler) { handler.CheckCertificateRevocationList = checkRevocation; }
}
class UnrelatedPolicy {
    readonly bool useCookies;
    public UnrelatedPolicy(bool useCookies) { this.useCookies = useCookies; }
    public void Configure(HttpClientHandler handler) { handler.UseCookies = useCookies; }
}
class PolicyControls {
    static ForwardedPolicy Forward(bool insecureMode) => new ForwardedPolicy(insecureMode);
    static ForwardedPolicy Negate(bool insecureMode) => new ForwardedPolicy(!insecureMode);
    static ForwardedPolicy Strict(bool checkRevocation) => new ForwardedPolicy(checkRevocation);
    static UnrelatedPolicy Cookies(bool insecureMode) => new UnrelatedPolicy(insecureMode);
}
` },
    go: {
      'nested/go.mod': 'module example.test/native\n\ngo 1.24.0\n',
      'nested/compute.go': 'package native\n\nfunc Add(x, y int) int { return x + y }\n',
      'nested/compute_test.go': 'package native\n\nimport "testing"\n\nfunc TestCompileOnly(*testing.T) { panic("not an execution test") }\n',
      'nested/compiler_options.go': readFileSync(new URL('../deploy/deep-adapters/rules/codeql-models/go-build-options/controls.fixture', import.meta.url), 'utf8'),
      'nested/peer/peer_certificates.go': readFileSync(new URL('../deploy/deep-adapters/rules/codeql-models/go-build-options/peer-certificates.fixture', import.meta.url), 'utf8'),
    },
    rust: {
      'Cargo.toml': '[package]\nname = "native_control"\nversion = "0.0.1"\nedition = "2021"\n',
      'Cargo.lock': 'version = 4\n\n[[package]]\nname = "native_control"\nversion = "0.0.1"\n',
      'src/lib.rs': 'pub mod arithmetic;\n',
      'src/arithmetic.rs': 'pub fn add(left: i32, right: i32) -> i32 { left.wrapping_add(right) }\n',
    },
  }[language];
  const hash = value => createHash('sha256').update(value).digest('hex');
  const profilePath = `deploy/deep-adapters/profiles/codeql-${language}-full.json`;
  const profileRaw = readFileSync(profilePath);
  const profile = JSON.parse(profileRaw);
  const workspace = mkdtempSync(join(tmpdir(), 'cf-codeql-structural-'));
  const receipt = {
    schema: 'factory.codeql-structural-controls.v1',
    state: 'BLOCKED',
    scope: 'Benign offline source accounting fixture. No recall, signed family qualification, or release claim.',
    target, image, observed_at: new Date().toISOString(),
    candidate_commit: process.env.GITHUB_SHA ?? null,
    host: { platform: platform(), architecture: arch() },
    profile_sha256: hash(profileRaw),
    recipe_sha256: hash(readFileSync('deploy/deep-adapters/Dockerfile')),
  };
  try {
    mkdirSync(dirname(resolve(output)), { recursive: true });
    const id = docker(['image', 'inspect', image, '--format', '{{.Id}}']).stdout.trim();
    if (!/^sha256:[a-f0-9]{64}$/.test(id)) throw new Error('Immutable image ID required');
    receipt.image_id = id;
    receipt.host.docker = JSON.parse(docker(['version', '--format', '{{json .Server}}']).stdout);
    const isolation = ['run', '--rm', '--pull=never', '--network=none', '--read-only', '--user=1000:1000',
      '--cap-drop=ALL', '--security-opt=no-new-privileges=true', '--pids-limit=128', '--memory=3g', '--cpus=2',
      '--tmpfs', '/tmp:rw,nosuid,nodev,size=1024m,mode=1777', '--tmpfs', '/out:rw,nosuid,nodev,noexec,size=64m,mode=1777'];
    const installed = docker([...isolation, '--entrypoint', '/bin/cat', id, '/opt/factory/adapter-profile.json']).stdout;
    if (hash(installed) !== receipt.profile_sha256) throw new Error('Image profile differs from candidate');
    if (language === 'java') {
      docker([...isolation, '--entrypoint', '/bin/sh', id, '-ec',
        'test -r "$1/LegacyTlsFactory.qlx"; for file in "$1"/.codeql/precompiled/*.bytes.qlx; do test -r "$file"; done',
        'verify-java-pack', '/opt/codeql/codeql/qlpacks/factory/java-legacy-tls/0.0.1']);
      receipt.compiled_query_readable = true;
    }
    const source = join(workspace, 'source');
    const files = Object.entries(fixtures).map(([path, content]) => {
      mkdirSync(dirname(join(source, path)), { recursive: true });
      writeFileSync(join(source, path), content);
      const isDependency = /(?:^|\/)(?:go\.mod|Cargo\.(?:toml|lock))$/.test(path);
      return { path, sha256: hash(content), language: isDependency ? 'dependency' : language };
    });
    const candidate = hash(JSON.stringify(files));
    const lane = { id: 'codeql-structural-control', family: 'static', languages: [language],
      timeout_seconds: 900, memory_mib: 3072, report: 'native.json',
      coverage: 'coverage.json', challenge_report: 'challenges.json' };
    for (const key of ['engine', 'mode', 'tool_version', 'ruleset_sha256']) lane[key] = profile[key];
    const contract = { schema: 'factory.deep-adapter-input.v1', run_id: 'codeql-structural-control',
      manifest_sha256: hash(JSON.stringify({ profile: receipt.profile_sha256, candidate })),
      inventory: { candidate_sha256: candidate, files }, lane, obligations: [] };
    const contractPath = join(workspace, 'contract.json');
    writeFileSync(contractPath, JSON.stringify(contract));
    const argv = [...isolation,
      '--mount', `type=bind,source=${source},target=/src,readonly`,
      '--mount', `type=bind,source=${contractPath},target=/factory-contract.json,readonly`,
      id, profile.engine, '--mode', profile.mode];
    const expected = files.filter(file => file.language === language);
    // The adapter binds canonical profile JSON. The image check above binds the raw file bytes.
    const pins = { profile_sha256: hash(stableJson(profile)), ruleset_sha256: profile.ruleset_sha256,
      mode: profile.mode, tool_version: profile.tool_version };
    receipt.source_bindings = files;
    receipt.candidate_sha256 = candidate;
    receipt.repeat = { scope: 'Two fresh containers and tmpfs mounts on one host with the same local image.', runs: {} };
    const runs = ['', '.repeat'].map(suffix => {
      const started = performance.now();
      const { stdout, stderr, status } = docker(argv, [0, 1, 2], 960000);
      const elapsed_ms = Math.round(performance.now() - started);
      writeFileSync(`${output}${suffix}.bundle.json`, stdout);
      writeFileSync(`${output}${suffix}.stderr.txt`, stderr);
      const execution = { status, elapsed_ms, stdout_sha256: hash(stdout), stderr_sha256: hash(stderr) };
      receipt.repeat.runs[suffix ? 'second' : 'first'] = execution;
      if (status !== 0) {
        const code = stderr.match(/^E_[A-Z0-9_]+\r?$/m)?.[0].trim() ?? ('exit ' + status);
        throw new Error('Native control failed (' + code + ')');
      }
      return verifyStructuralBundle(JSON.parse(stdout), candidate, expected, pins);
    });
    assertStructuralParity(...runs);
    if (language === 'go') {
      receipt.build_option_control = verifyGoBuildOptions(runs[0].sarif);
      receipt.peer_certificate_control = verifyGoRuleLocations(runs[0].sarif, 'go/factory-empty-peer-certificate-check',
        [['nested/peer/peer_certificates.go', 16]], 'external/cwe/cwe-295');
    }
    if (language === 'java') {
      const rule = 'factory/java/svconfigurator-legacy-tls';
      const cwe = 'external/cwe/cwe-295';
      const alerts = runs[0].sarif.runs.flatMap(run => run.results ?? []).filter(result => result.ruleId === rule);
      const locations = alerts.flatMap(alert => alert.locations ?? []).map(({ physicalLocation }) => {
        const region = physicalLocation?.region;
        return [physicalLocation?.artifactLocation?.uri, region?.startLine, region?.startColumn, region?.endColumn];
      });
      const metadata = runs[0].sarif.runs.flatMap(run => run.tool.driver.rules ?? [])
        .filter(descriptor => descriptor.id === rule);
      if (alerts.length !== 1 || !isDeepStrictEqual(locations, [['Controls.java', 4, 35, 96]])
          || metadata.length !== 1 || !metadata[0].properties?.tags?.includes(cwe)) {
        throw new Error('Expected one exact legacy TLS finding with CWE-295 and clean verified and unrelated controls');
      }
      receipt.legacy_tls_control = { rule, cwe, locations };
    }
    if (language === 'csharp') {
      const rule = 'factory/cs/unchecked-binary-frame-length';
      const alerts = runs[0].sarif.runs.flatMap(run => run.results ?? []).filter(result => result.ruleId === rule);
      const locations = alerts.flatMap(alert => alert.locations ?? []).map(({ physicalLocation }) =>
        [physicalLocation?.artifactLocation?.uri, physicalLocation?.region?.startLine]);
      if (alerts.length !== 1 || !isDeepStrictEqual(locations, [['FrameWriter.cs', 5]])) {
        throw new Error('Expected one exact frame-length finding and clean checked and bounded controls');
      }
      receipt.detector_control = { rule, locations };
      const tlsRule = 'factory/cs/revocation-flag-polarity';
      const tlsAlerts = runs[0].sarif.runs.flatMap(run => run.results ?? []).filter(result => result.ruleId === tlsRule);
      const tlsLocations = tlsAlerts.flatMap(alert => alert.locations ?? []).map(({ physicalLocation }) =>
        [physicalLocation?.artifactLocation?.uri, physicalLocation?.region?.startLine]);
      const tlsRuleMetadata = runs[0].sarif.runs.flatMap(run => run.tool.driver.rules ?? [])
        .filter(descriptor => descriptor.id === tlsRule);
      if (tlsRuleMetadata.length !== 1 || !tlsRuleMetadata[0].properties?.tags?.includes('external/cwe/cwe-295')
          || tlsAlerts.length !== 1 || !isDeepStrictEqual(tlsLocations, [['RevocationPolicy.cs', 13]])) {
        throw new Error('Expected one exact revocation polarity finding and clean negated, strict, and unrelated controls');
      }
      receipt.revocation_control = { rule: tlsRule, locations: tlsLocations };
    }
    receipt.state = 'PASS';
  } catch (error) {
    receipt.error = error.message;
  } finally {
    rmSync(workspace, { recursive: true, force: true });
    mkdirSync(dirname(resolve(output)), { recursive: true });
    writeFileSync(output, `${JSON.stringify(receipt, null, 2)}\n`);
  }
  console.log(JSON.stringify({ state: receipt.state, image_id: receipt.image_id, error: receipt.error }));
  process.exitCode = receipt.state === 'PASS' ? 0 : 1;
}

export function verifyGoBuildOptions(sarif) {
  return verifyGoRuleLocations(sarif, 'go/factory-file-derived-build-option',
    [['nested/compiler_options.go', 24], ['nested/compiler_options.go', 39]], 'external/cwe/cwe-078',
    'Expected only the two executed file-derived compiler options');
}

function verifyGoRuleLocations(sarif, rule, expected, cwe, errorMessage = `Unexpected locations or CWE binding for ${rule}`) {
  const alerts = sarif.runs.flatMap(run => run.results ?? []).filter(result => result.ruleId === rule);
  const locations = alerts.flatMap(alert => alert.locations ?? []).map(({ physicalLocation }) =>
    [physicalLocation?.artifactLocation?.uri, physicalLocation?.region?.startLine]);
  const metadata = sarif.runs.flatMap(run => run.tool.driver.rules ?? []).filter(descriptor => descriptor.id === rule);
  if (alerts.length !== expected.length || alerts.some(alert => alert.locations?.length !== 1)
      || !isDeepStrictEqual(locations.sort(compareRecords), expected)
      || metadata.length !== 1 || !metadata[0].properties?.tags?.includes(cwe)) {
    throw new Error(errorMessage);
  }
  return { rule, locations };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2));
}
