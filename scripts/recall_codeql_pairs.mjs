#!/usr/bin/env node
// Supplementary scoring of paired native SARIF against a registered reference.
// A v1 bundle pins the query for each targeted case. A v2 bundle pins a
// separate plan that assigns one query inventory to each supported ecosystem.
// Each old/fixed capture pins observation JSON, SARIF and the CodeQL source ZIP.
// A v2 row may reuse a verified capture from another advisory in the same plan.
// A cohort bundle joins pinned, advisory-disjoint pair bundles from one registry.
// Artifact paths are relative to the bundle, and archive prefixes identify source roots.
import { spawnSync } from 'node:child_process';
import { existsSync, linkSync, mkdtempSync, readFileSync, realpathSync, rmSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { anchoredTraceMatches, caseDigest, checkpointable, checkpointArtifactsIntact, sarifTraceThreads, lineCoordinatesOnly, familiesByRule, familiesFor, isTestPath, outcomeOf, parseHunks, reviewCapturePath, sarifFindings, scopeExtensions,
  requireRuleMetadata, scannableFollowUpPath, scoreCase, sha256, validateRecallManifest, verifiedTraceSteps } from './recall_harness.mjs';
import { changedFiles, completeFixedCoverage as completePatternCoverage, parseEngineCoverage, PARSER_LANGUAGE, sarifPath } from './recall_coverage.mjs';
import { inputFingerprint, replayRegisteredCaptures } from './verify_registered_recall.mjs';
import { completeNativeAlertTrace, loadRecallReviewContext, writeRecallObservations } from './recall_observer.mjs';
import { completeRegisteredPhpReport } from './php_registered_pair.mjs';

const FORMAT = 'factory.recall-codeql-pairs.v1';
const PLAN_BUNDLE = 'factory.recall-codeql-pairs.v2';
const COHORT_BUNDLE = 'factory.recall-codeql-cohort.v1';
const ARM_COHORT = 'factory.recall-codeql-cohort.v2';
const extractionDiagnostics = new Map([
  ['Go', 'go/diagnostics/successfully-extracted-files'],
  ['Maven', 'java/diagnostics/successfully-extracted-files'],
  ['NuGet', 'cs/diagnostics/successfully-extracted-files'],
  ['npm', 'factory/js/diagnostics/parsed-source-files'],
  ['PyPI', 'py/diagnostics/successfully-extracted-files'],
  ['RubyGems', 'rb/diagnostics/successfully-extracted-files'],
  ['crates.io', 'rust/diagnostics/successfully-extracted-files'],
]);
const digest = /^[0-9a-f]{64}$/;
const revision = /^[0-9a-f]{40}$/;
const extractionErrors = new Set([
  'cs/diagnostics/extraction-errors', 'go/diagnostics/extraction-errors', 'rust/diagnostics/extraction-errors',
]);
const relativeEntry = path => typeof path === 'string' && !path.includes('\\')
  && path.split('/').every(part => part && part !== '.' && part !== '..');
const json = bytes => JSON.parse(bytes.toString('utf8').replace(/^\uFEFF/, ''));
const familiesFromTags = tags => familiesFor(tags.flatMap(tag => {
  const match = tag.match(/^external\/cwe\/cwe-(\d+)$/);
  return match ? ['CWE-' + Number(match[1])] : [];
}));

function requireProof(condition, message) {
  if (!condition) throw new Error(message);
}

function boundPath(root, pin) {
  requireProof(digest.test(pin?.sha256), 'Artifact SHA-256 is required');
  return reviewCapturePath(root, pin.path);
}

function readPinnedArtifact(path, pin) {
  const bytes = readFileSync(path);
  requireProof(sha256(bytes) === pin.sha256, 'Artifact fingerprint differs for ' + pin.path);
  return bytes;
}

function artifact(root, pin) {
  return readPinnedArtifact(boundPath(root, pin), pin);
}

function queryBinding(root, id, pin) {
  const header = artifact(root, pin).toString('utf8').split('*/', 1)[0];
  requireProof(typeof id === 'string' && id.length > 0 && header.match(/^\s*\*\s+@id\s+(\S+)/m)?.[1] === id,
    'Query source ID differs for ' + id);
  return { id, sha256: pin.sha256, families: familiesFromTags(header.match(/external\/cwe\/cwe-\d+/g) ?? []) };
}

function registeredPolicies(root, bundle, manifest) {
  const plan = json(artifact(root, bundle.plan));
  requireProof(plan.schema === 'factory.recall-codeql-plan.v1' && plan.manifest_sha256 === bundle.manifest.sha256
    && plan.reference_sha256 === bundle.reference.sha256 && plan.engine_version === bundle.engine_version
    && Array.isArray(plan.policies) && plan.policies.length > 0, 'CodeQL plan differs from the registered inputs');
  const ecosystems = new Set(manifest.cases.map(row => row.ecosystem));
  const policies = new Map();
  for (const entry of plan.policies) {
    requireProof(ecosystems.has(entry.ecosystem) && !policies.has(entry.ecosystem)
      && Array.isArray(entry.queries) && entry.queries.length > 0, 'Invalid CodeQL ecosystem policy');
    const queries = entry.queries.map(query => queryBinding(root, query.id, query.source));
    requireProof(new Set(queries.map(q => q.id)).size === queries.length
      && queries.every(q => q.families.length), 'Duplicate or unclassified query in ecosystem policy');
    policies.set(entry.ecosystem, { queries, families: new Set(queries.flatMap(query => query.families)),
      planSha256: bundle.plan.sha256,
      queriesSha256: caseDigest(queries.map(({ id, sha256 }) => ({ id, sha256 }))) });
  }
  const planned = manifest.cases.filter(row => policies.has(row.ecosystem)).map(row => row.ghsa);
  requireProof(Array.isArray(plan.advisory_schedule), 'CodeQL plan schedule is missing');
  const scheduled = new Set(plan.advisory_schedule);
  requireProof(plan.advisory_schedule.length === planned.length && scheduled.size === planned.length
    && planned.every(id => scheduled.has(id)), 'CodeQL plan schedule omits or adds registered cases');
  return policies;
}

// Check the actual archive bytes and exact entry names, lengths and hashes.
const archiveVerifier = String.raw`
import hashlib, json, sys, zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, sys.argv[1])
from factoryline.deep_audit_sarif import MAX_MAPPER_SOURCE_BYTES, mapper_file_bindings

def digest_of(content, prefix=b"", raw_digest=None):
    digest = hashlib.sha256(prefix)
    for chunk in iter(lambda: content.read(1024 * 1024), b""):
        digest.update(chunk)
        if raw_digest is not None:
            raw_digest.update(chunk)
    return digest.hexdigest()

def mapper_bindings(archive, entries, prefix, packets, contexts):
    prefix = prefix + "/" if prefix else ""
    changed_xml = {prefix + path for path in contexts if path.endswith(".xml")}
    by_basename = {}
    for name, count in entries.items():
        if count == 1 and name.startswith(prefix) and name.endswith(".xml"):
            by_basename.setdefault(name.rsplit("/", 1)[-1], []).append(name)

    def candidate_xml(names):
        for name in sorted(names):
            if entries[name] == 1:
                member = archive.getinfo(name)
                if member.file_size <= MAX_MAPPER_SOURCE_BYTES:
                    yield name[len(prefix):], archive.read(member)

    for path in packets:
        if not path.endswith(".java"):
            continue
        member = archive.getinfo(prefix + path)
        if member.file_size <= MAX_MAPPER_SOURCE_BYTES:
            basename = path.rsplit("/", 1)[-1][:-5] + ".xml"
            names = set(by_basename.get(basename, ())) | changed_xml
            yield from mapper_file_bindings(path, archive.read(member), candidate_xml(names))

def verify_group(items):
    bindings = {}
    for item in items:
        with open(item["archive"], "rb") as content:
            if digest_of(content) != item["sha256"]:
                raise ValueError("Source archive hash differs for " + item["side"])
            content.seek(0)
            with zipfile.ZipFile(content) as archive:
                entries = Counter(entry.filename for entry in archive.infolist())
                verified = {}
                bom_reconstructions = []
                for packet in item["packets"]:
                    name = item["prefix"] + "/" + packet["path"] if item["prefix"] else packet["path"]
                    if entries[name] != 1:
                        raise ValueError("Source archive entry is missing or ambiguous for " + item["side"] + ": " + packet["path"])
                    entry = archive.getinfo(name)
                    # The pinned C# extractor can omit a UTF-8 BOM in its ZIP.
                    # Restore it in the digest only and prove the original fingerprint.
                    bom = b"\xef\xbb\xbf" if (item["csharp_utf8_bom"]
                        and packet["path"].lower().endswith(".cs")
                        and entry.file_size + 3 == packet["bytes"]) else b""
                    raw_digest = hashlib.sha256() if bom else None
                    with archive.open(entry) as data:
                        if (entry.is_dir() or entry.file_size + len(bom) != packet["bytes"]
                                or digest_of(data, bom, raw_digest) != packet["sha256"]):
                            raise ValueError("Source archive packet bytes differ for " + item["side"] + ": " + packet["path"])
                    verified[packet["path"]] = {"state": "packet_verified", "sha256": packet["sha256"]}
                    if raw_digest is not None:
                        bom_reconstructions.append({"path": packet["path"],
                            "source_sha256": packet["sha256"], "archive_member_sha256": raw_digest.hexdigest()})
                def source_binding(path):
                    if path not in verified:
                        name = item["prefix"] + "/" + path if item["prefix"] else path
                        entry = archive.getinfo(name) if entries[name] == 1 else None
                        if entry and not entry.is_dir() and (entry.external_attr >> 16 & 0o170000) != 0o120000:
                            with archive.open(entry) as data:
                                verified[path] = {"state": "archive_verified", "sha256": digest_of(data)}
                        else:
                            verified[path] = {"state": "ambiguous" if entries[name] > 1 else "missing"}
                    return {"path": path, **verified[path]}

                side = {"sources": [source_binding(path) for path in item["references"]],
                        "bom_reconstructions": bom_reconstructions}
                if item.get("contexts"):
                    side["context_sources"] = [source_binding(path) for path in item["contexts"]]
                if item.get("java_sql_context"):
                    side["sql_mapper_bindings"] = list(mapper_bindings(
                        archive, entries, item["prefix"], verified, item["contexts"]))
                bindings[item["side"]] = side
    return bindings

def verify_groups(groups):
    results = [{} for _ in groups]
    jobs = [(index, item) for index, items in enumerate(groups) for item in items]
    pool = ThreadPoolExecutor(max_workers=min(int(sys.argv[2]), max(1, len(jobs))))
    try:
        outputs = pool.map(verify_group, ([item] for _, item in jobs))
        for (index, _), binding in zip(jobs, outputs):
            results[index].update(binding)
    finally:
        pool.shutdown(cancel_futures=True)
    return results

print(json.dumps(verify_groups(json.load(sys.stdin)), separators=(",", ":")))
`;

function nativeUriPath(uri) {
  const encoded = /^file:\/\/(?=\/)/i.test(uri);
  const path = encoded ? decodeURIComponent(uri.slice(7)) : uri;
  if (!/^\/?[a-z]:[\\/]/i.test(path)) return path;
  const canonical = path.replace(/^\/?([a-z]):/i, (_, drive) => `/${drive.toUpperCase()}:`);
  return encoded ? canonical : canonical.replaceAll('\\', '/');
}

class NativeLocationError extends Error {}

function requireNativeLocation(condition, message) {
  if (!condition) throw new NativeLocationError(message);
}

function nativeSourcePath(location, run, packetPaths, roots) {
  const uri = location?.uri;
  requireNativeLocation(typeof uri === 'string' && uri.length > 0, 'Native artifact URI is missing');
  const path = nativeUriPath(uri);
  requireNativeLocation(!/^[a-z][a-z\d+.-]*:/i.test(path), 'Untrusted native source URI');
  if (location.uriBaseId !== undefined) {
    const base = run.originalUriBaseIds?.[location.uriBaseId];
    const implicitRoot = location.uriBaseId === '%SRCROOT%' && base === undefined;
    const trustedRoot = typeof base?.uri === 'string' && base.uriBaseId === undefined
      && roots.includes(nativeUriPath(base.uri).replace(/\/$/, ''));
    requireNativeLocation(implicitRoot || trustedRoot, 'Untrusted native source base');
  }
  const root = roots.find(candidate => path.startsWith(candidate + '/'));
  requireNativeLocation(root || !path.startsWith('/'), 'Untrusted native source root');
  const relative = root ? path.slice(root.length + 1) : path;
  const resolved = /^file:\/\//i.test(uri) ? relative : sarifPath(relative, packetPaths);
  requireNativeLocation(relativeEntry(resolved) && !resolved.includes('\0'), 'Invalid native source path');
  return resolved;
}

function nativeArtifactPath(location, run, packetPaths, roots) {
  if (location?.index === undefined) return nativeSourcePath(location, run, packetPaths, roots);
  const index = location.index;
  requireNativeLocation(Number.isSafeInteger(index) && index >= 0 && index < (run.artifacts?.length ?? 0),
    'Native artifact index is absent');
  const indexed = nativeSourcePath(run.artifacts[index]?.location, run, packetPaths, roots);
  requireNativeLocation(location.uri === undefined || nativeSourcePath(location, run, packetPaths, roots) === indexed,
    'Native inline and indexed artifacts disagree');
  return indexed;
}

function captureFingerprints(capture, revision, policy, packets, findings, flows) {
  const locations = findings.map(({ rule, path, line, span, trace }) =>
    ({ rule, path, line, span: span ?? null, trace: trace ?? [] }));
  const steps = flows.flat(3);
  const unboundSteps = steps.filter(step => step.path === null).length;
  return { revision, query_sha256: policy.queriesSha256 ?? policy.queries[0].sha256,
    packet_list_sha256: caseDigest(packets), observation_sha256: capture.observation.sha256,
    sarif_sha256: capture.sarif.sha256, archive_sha256: capture.archive.sha256,
    location_trace_sha256: caseDigest(locations), flow_trace_sha256: caseDigest(flows),
    trace_steps: steps.length, nonphysical_trace_steps: steps.filter(step => step.state === 'nonphysical').length,
    invalid_trace_steps: steps.filter(step => step.state === 'invalid_line' || step.mixed_coordinates).length,
    ...(unboundSteps ? { unbound_trace_steps: unboundSteps } : {}),
    traced_findings: locations.filter(row => row.trace.length).length };
}

function nativeExtractionCoverage(invocations, packetPaths, resolvePath, extractionId) {
  const extracted = new Set();
  const parseFailed = new Set();
  let unlocatedErrors = 0;
  for (const invocation of invocations) {
    for (const note of invocation.toolExecutionNotifications ?? []) {
      const id = note.descriptor?.id ?? '';
      // Rust can report extracted syntax even when semantic analysis failed.
      const extractionError = extractionErrors.has(id)
        || (extractionId === extractionDiagnostics.get('crates.io') && id === 'rust/diagnostics/extraction-warnings');
      const paths = id === extractionId ? extracted
        : extractionError || /(?:parse|syntax)[_-]?(?:error|failure)/i.test(id) ? parseFailed : null;
      if (!paths) continue;
      let located = false, unresolved = false;
      for (const entry of note.locations ?? []) {
        const location = entry.physicalLocation?.artifactLocation;
        if (!location) { unresolved = true; continue; }
        // A whole-repo extraction can also report files outside the bound packets.
        let path;
        try { path = resolvePath(location); } catch { unresolved = true; continue; }
        located = true;
        if (packetPaths.has(path)) paths.add(path);
      }
      if (paths === parseFailed && (!located || unresolved)) unlocatedErrors++;
    }
  }
  const expected = [...packetPaths].sort();
  const missing = expected.filter(path => !extracted.has(path));
  return { expected, extracted: [...extracted].sort(), parse_failed: [...parseFailed].sort(),
    ...(unlocatedErrors ? { unlocated_extraction_errors: unlocatedErrors } : {}),
    missing, complete: !missing.length && !parseFailed.size && !unlocatedErrors };
}

function nativeCapture(root, capture, side, input, engineVersion, policy, extractionId) {
  const observed = json(artifact(root, capture?.observation));
  requireProof(observed.case === input.ghsa && observed.side === side && observed.revision === input.revisions[side],
    'Native case or revision differs for ' + side);
  const exactQuery = policy.queries[0];
  const analysisMatches = policy.planSha256
    ? observed.plan_sha256 === policy.planSha256 && observed.queries_sha256 === policy.queriesSha256
    : observed.query === exactQuery.id && observed.query_sha256 === exactQuery.sha256;
  requireProof(analysisMatches && observed.native_sha256 === capture.sarif.sha256,
    'Native query or report binding differs for ' + side);
  requireProof(capture.archive_prefix === '' || relativeEntry(capture.archive_prefix), 'Invalid archive prefix for ' + side);
  const packets = input.source_packets[side];
  requireProof(Array.isArray(packets) && packets.every(p => relativeEntry(p.path)
    && Number.isSafeInteger(p.bytes) && p.bytes >= 0 && digest.test(p.sha256))
    && new Set(packets.map(p => p.path)).size === packets.length, 'Invalid source packet list for ' + side);

  const report = json(artifact(root, capture.sarif));
  const run = report.runs?.[0];
  const driver = run?.tool?.driver;
  // C# emits per-file compiler diagnostics at error level on successful analyses.
  // Let coverage account for those locations and fail closed on unlocated errors.
  const fatalNotification = note => note.level === 'error'
    && !(extractionId === extractionDiagnostics.get('NuGet') && note.descriptor?.id === 'cs/diagnostics/extraction-errors');
  requireProof(report.version === '2.1.0' && report.runs?.length === 1
    && driver?.name === 'CodeQL' && (driver.semanticVersion ?? driver.version) === engineVersion
    && Array.isArray(run.results) && Array.isArray(run.invocations) && run.invocations.length > 0
    && run.invocations.every(call => call.executionSuccessful === true
      && !call.toolExecutionNotifications?.some(fatalNotification)), 'Unqualified CodeQL report for ' + side);
  const classpathDiagnostics = [...new Set(run.invocations.flatMap(call =>
    (call.toolExecutionNotifications ?? []).map(note => note.descriptor?.id).filter(id =>
      id === 'java/autobuilder/buildless/classpath-from-tool-failed'
      || id === 'java/extractor/buildless/supplied-classpath-insufficient')))].sort();
  requireProof(!classpathDiagnostics.includes('java/autobuilder/buildless/classpath-from-tool-failed'),
    'Unqualified CodeQL Java classpath for ' + side);
  const descriptors = new Map((driver.rules ?? []).map(rule => [rule.id, rule]));
  requireProof(descriptors.size === policy.queries.length && descriptors.size === driver.rules?.length
    && run.results.every(result => descriptors.has(result.ruleId)) && run.results.length === observed.reported_alerts,
    'CodeQL query inventory or alert count differs for ' + side);
  for (const query of policy.queries) {
    requireProof(descriptors.has(query.id), 'CodeQL query ID differs for ' + side);
    const tags = descriptors.get(query.id).properties?.tags ?? [];
    requireProof(JSON.stringify(query.families) === JSON.stringify(familiesFromTags(tags)),
      'CodeQL family metadata differs for ' + side);
  }
  const packetPaths = new Set(packets.map(p => p.path));
  const roots = ['/src'];
  if (capture.archive_prefix) {
    // CodeQL encodes Windows drive roots as entries such as D_/work/src.
    const archiveRoot = '/' + capture.archive_prefix.replace(/^([a-z])_\//i, (_, drive) => drive.toUpperCase() + ':/');
    roots.unshift(archiveRoot);
  }
  const resolvePath = location => nativeArtifactPath(location, run, packetPaths, roots);
  const resolveTracePath = location => {
    try {
      return resolvePath(location);
    } catch (error) {
      if (error instanceof NativeLocationError || error instanceof URIError) return null;
      throw error;
    }
  };
  const coverage = nativeExtractionCoverage(run.invocations, packetPaths, resolvePath, extractionId);
  const findings = sarifFindings(report, packetPaths, id => id, resolvePath, false, resolveTracePath);
  requireProof(findings.length === run.results.length
    && findings.every(finding => finding.path && Number.isSafeInteger(finding.line) && finding.line > 0),
    'Native alert location is missing for ' + side);
  const flows = run.results.map(result => sarifTraceThreads(result, resolveTracePath, true));
  const locationsUnresolved = run.results.map(({ locations }) => locations.length !== 1
    || !lineCoordinatesOnly(locations[0].physicalLocation?.region));
  const references = [...new Set([...findings.map(row => row.path),
    ...flows.flat(3).map(step => step.path).filter(Boolean)])].sort();
  return { findings, flows, locationsUnresolved, coverage,
    fingerprints: { ...captureFingerprints(capture, input.revisions[side], policy, packets, findings, flows),
      extraction_coverage_sha256: caseDigest([coverage]),
      ...(classpathDiagnostics.length ? { java_classpath_diagnostics: classpathDiagnostics } : {}) },
    archive: { archive: boundPath(root, capture.archive), sha256: capture.archive.sha256,
      prefix: capture.archive_prefix, packets, references, side: input.ghsa + '/' + side,
      csharp_utf8_bom: extractionId === 'cs/diagnostics/successfully-extracted-files' && engineVersion === '2.27.1' } };
}

const pendingFamilyAlerts = Symbol('pendingFamilyAlerts');
const pendingTraceSinks = Symbol('pendingTraceSinks');
const pendingMapperEdits = Symbol('pendingMapperEdits');
const scheduledQueryIds = Symbol('scheduledQueryIds');

function alternateChangedAlerts(capture, paths, selected, rules) {
  return capture.findings.flatMap((row, index) => {
    const detector_families = rules[row.rule];
    return paths.has(row.path) && !selected.has(row.rule) && detector_families?.length
      ? [{ row, flows: capture.flows[index], locationsUnresolved: capture.locationsUnresolved[index], detector_families }]
      : [];
  });
}

function collectFamilyAlerts(old, fixed, families, rules, changes, hunks, deleted) {
  const wanted = new Set(families);
  const selected = new Set(Object.keys(rules).filter(rule => rules[rule].some(family => wanted.has(family))));
  const oldPaths = new Set(changes.filter(change => change.status !== 'A').map(change => change.path));
  const fixedPaths = new Set(changes.filter(change => change.status !== 'D').map(change => change.path));
  const fixedRulePaths = new Set(fixed.findings.map(({ rule, path }) => JSON.stringify([rule, path])));
  const alternate = alternateChangedAlerts(old, oldPaths, selected, rules)
    .filter(({ row }) => !fixedRulePaths.has(JSON.stringify([row.rule, row.path])));
  const side = (capture, changed) => {
    const inChangedFiles = [], outside = [];
    let total = 0, unresolved = 0;
    for (const [index, row] of capture.findings.entries()) {
      if (!selected.has(row.rule)) continue;
      total++;
      const locationsUnresolved = capture.locationsUnresolved[index];
      if (locationsUnresolved) unresolved++;
      const alerts = changed(row.path) ? inChangedFiles : outside;
      alerts.push({ row, flows: capture.flows[index], locationsUnresolved });
    }
    return { total, changed: inChangedFiles, outside, unresolved };
  };
  return { matching_query_count: selected.size, old: side(old, path => oldPaths.has(path)),
    fixed: side(fixed, path => fixedPaths.has(path)), alternate, hunks, deleted,
    needsAlternatePairProof: fixed.findings.length > 0 };
}

function oldAlertLocalization({ path, line }, hunks, deleted) {
  const on_registered_hunk = hunks[path]?.old.includes(line) ?? false;
  return { on_registered_hunk, ...(deleted ? { on_deleted_line: deleted.get(path)?.has(line) ?? false } : {}) };
}

function fingerprintAlert({ row, flows, locationsUnresolved }, bindings) {
  const hash = bindings.get(row.path)?.sha256;
  if (!hash || locationsUnresolved) return null;
  const trace = flows.map(flow => flow.map(thread => thread.map(step => step.state === 'nonphysical'
    ? null : [step.path, step.line, bindings.get(step.path)?.sha256, (step.state ?? step.mixed_coordinates) ?? null, step.span ?? null])));
  if (trace.flat(2).some(step => !step || !step[2] || step[3])) return null;
  return JSON.stringify([row.rule, row.path, row.line, row.span ?? null, hash, trace]);
}

function summarizeFamilyAlerts(input, sources, completePair) {
  const keys = (rows, bindings) => {
    const counts = new Map();
    for (const alert of rows) {
      const key = fingerprintAlert(alert, bindings);
      if (key) counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return counts;
  };
  const old = keys(input.old.outside, sources.old);
  const fixed = keys(input.fixed.outside, sources.fixed);
  const retained = [...old].reduce((sum, [key, count]) => sum + Math.min(count, fixed.get(key) ?? 0), 0);
  const side = ({ total, outside, unresolved }, counts) => ({
    total, changed_file: total - outside.length, outside_changed_files: outside.length, unresolved_locations: unresolved,
    byte_verified_outside: [...counts.values()].reduce((sum, count) => sum + count, 0),
  });
  const difference = (from, to, retainTrace = false) => [...from].flatMap(([key, count]) => {
    const occurrences = count - (to.get(key) ?? 0);
    if (occurrences <= 0) return [];
    const [rule, path, line, span, source_sha256, trace] = JSON.parse(key);
    const alert = { rule, path, line, span, source_sha256, trace_sha256: caseDigest(trace),
      alert_sha256: sha256(key), occurrences };
    if (retainTrace && completeNativeAlertTrace(alert, trace)) alert.trace_threads = trace;
    return [alert];
  }).sort((a, b) => a.alert_sha256.localeCompare(b.alert_sha256));
  const oldSummary = side(input.old, old), fixedSummary = side(input.fixed, fixed);
  const changed = Math.max(oldSummary.byte_verified_outside, fixedSummary.byte_verified_outside) > retained;
  const changedFiles = Object.fromEntries(['old', 'fixed'].map(side => {
    const alerts = keys(input[side].changed, sources[side]);
    const findings = difference(alerts, new Map());
    return [side, { alerts: side === 'old' ? findings.map(alert =>
      ({ ...alert, ...oldAlertLocalization(alert, input.hunks, input.deleted) })) : findings,
      unverified: input[side].changed.length - [...alerts.values()].reduce((sum, count) => sum + count, 0) }];
  }));
  const hasChangedFileAlerts = input.old.changed.length || input.fixed.changed.length;
  const alternate = completePair && !input.old.total
    ? input.alternate.filter(({ row }) => sources.old.get(row.path)?.state === 'packet_verified'
      && (!input.needsAlternatePairProof || sources.fixed.get(row.path)?.state === 'packet_verified')) : [];
  const alternateFamilies = new Map(alternate.map(({ row, detector_families }) => [row.rule, detector_families]));
  const attribution = difference(keys(alternate, sources.old), new Map(), true)
    .map(alert => ({ ...alert, detector_families: alternateFamilies.get(alert.rule),
      ...(input.needsAlternatePairProof ? { fixed_rule_path_absent: true } : {}),
      ...oldAlertLocalization(alert, input.hunks, input.deleted) }));
  return { matching_query_count: input.matching_query_count,
    unresolved_locations: input.old.unresolved + input.fixed.unresolved,
    old: oldSummary, fixed: fixedSummary, retained_outside: retained,
    ...(hasChangedFileAlerts ? { changed_file_evidence: changedFiles } : {}),
    ...(attribution.length ? { alternate_family_changed_files: attribution } : {}),
    ...(changed ? { outside_fingerprint_deltas: {
      old: difference(old, fixed, completePair), fixed: difference(fixed, old, completePair),
    } } : {}) };
}

function nativeSearchFollowUp(arms) {
  const evidence = arms.map(arm => arm.native_family_alerts).filter(row => row?.matching_query_count);
  if (evidence.some(({ old, fixed, unresolved_locations }) => unresolved_locations
    || [old, fixed].some(side => side.outside_changed_files > side.byte_verified_outside))) {
    return 'review_native_alert_locations';
  }
  if (evidence.some(row => row.old.changed_file || row.fixed.changed_file)) return 'review_bound_path';
  if (evidence.some(row => row.outside_fingerprint_deltas)) return 'review_nonlocal_family_alerts';
  return evidence.length ? 'enhance_native_family_model' : 'completed_native_search';
}

function unresolvedClasspath(native) {
  return Object.values(native.fingerprints).some(proof => proof.java_classpath_diagnostics?.length);
}

function unmatchedNativeDisposition(native, extractionComplete) {
  if (!extractionComplete) return 'native_extraction_unresolved';
  if (native.fixed_hunk_residuals) return 'fixed_side_residual';
  if (!native.native_family_alerts.matching_query_count) return 'native_family_unmapped';
  return unresolvedClasspath(native) ? 'native_classpath_unresolved' : 'native_miss';
}

function nativeDisposition(native, pattern, outcome, extractionComplete, coverageGap) {
  if (!native.hunk_hit) return unmatchedNativeDisposition(native, extractionComplete);
  if (outcome === 'hit') return 'overlap';
  if (outcome !== 'miss') return 'pattern_unresolved';
  if (native.fixed_hunk_residuals || pattern.fix_side_residual.length) return 'fixed_side_residual';
  if (native.native_family_alerts?.unresolved_locations) return 'native_alert_locations_unresolved';
  if (Object.values(native.fingerprints).some(side => side.trace_source_states.missing
    || side.trace_source_states.ambiguous || side.invalid_trace_steps)) return 'native_trace_source_unresolved';
  if (coverageGap) return coverageGap;
  if (extractionComplete && unresolvedClasspath(native)) return 'native_classpath_unresolved';
  return extractionComplete ? 'eligible' : 'native_extraction_unresolved';
}

function patternCaptureState(row, side) {
  const packets = row.source_packets?.[side];
  const capture = row.captures?.[side], notes = row.scan_sides?.[side];
  if (!Array.isArray(packets)) return 'missing_inventory';
  if (!packets.length && !capture && !notes) return 'no_in_scope_source';
  if (!capture?.sarif || !capture?.native_report || !notes) return 'missing_capture';
  const sameReport = (report, hash) => relativeEntry(report.path) && digest.test(hash) && report.sha256 === hash;
  const complete = relativeEntry(capture.source_root) && notes.failed_exit === false
    && [0, 1].includes(notes.exit_code) && notes.timeouts === 0 && notes.other === 0
    && notes.blocking_parse_errors === 0 && sameReport(capture.sarif, notes.report_sha256)
    && sameReport(capture.native_report, notes.coverage_report_sha256);
  return packets.length && complete ? 'report_pinned' : 'unverified_capture';
}

function patternCoverageGap(pattern, captureStates, pairedPolicy = false) {
  for (const side of ['old', 'fixed']) {
    if (captureStates[side] === 'no_in_scope_source') continue;
    const peer = pairedPolicy ? pattern.file_coverage?.[side === 'old' ? 'fixed' : 'old'] : undefined;
    if (captureStates[side] !== 'report_pinned'
      || !completePatternCoverage(pattern.file_coverage?.[side], pattern.source_packets?.[side], peer)) {
      return side + '_coverage_unresolved';
    }
  }
  return null;
}

function joinedDisposition(selected, native, evidence, completePatternMiss) {
  if (completePatternMiss && evidence.some(({ arm }) => arm.fixed_hunk_residuals
    && arm.native_coverage.fixed.complete)) return 'fixed_side_residual';
  if (selected.disposition !== 'eligible') return selected.disposition;
  if (native.fixed_hunk_residuals) return 'fixed_side_residual';
  if (evidence.some(({ arm }) => arm.native_family_alerts?.fixed.unresolved_locations)) {
    return 'native_alert_locations_unresolved';
  }
  return 'eligible';
}

function searchedFileHit(row, outcome) {
  return ['hit', 'miss'].includes(outcome) && row.file_hit;
}

function verifiedPatternOutcome(row) {
  const outcome = outcomeOf(row);
  requireProof(row.outcome === outcome && Array.isArray(row.fix_side_residual)
    && typeof row.file_hit === 'boolean', 'Pattern outcome evidence differs for ' + row.ghsa);
  requireProof(outcome !== 'hit' || (row.hunk_findings?.length > 0 && row.file_hit),
    'Pattern hunk evidence differs for ' + row.ghsa);
  return outcome;
}

function heldoutUnscoredRow(row) {
  if (row.outcome !== undefined || row.captures !== undefined || row.source_packets !== undefined) return row;
  const outcome = outcomeOf(row);
  if (outcome !== 'unknown' && outcome !== 'error') return row;
  requireProof(!row.hunk_hit && !row.file_hit && !row.hunk_findings?.length && !row.fix_side_residual?.length,
    'Unscored held-out row contains unsupported findings');
  return { ...row, outcome, file_hit: false, fix_side_residual: [] };
}

function registeredPhpPlan(pin, manifestSha, cases, referenceCases) {
  const explicit = Boolean(pin);
  if (!pin && manifestSha === 'bb7a28c66c7062256851933a1e746c1fb33327021e53294d3a2e6e10d04deb60') {
    pin = { path: new URL('../docs/evidence/recall-exposed-php-interfile-plan.json', import.meta.url),
      sha256: '469b7e6d375c6c7a94d6565aa2a6d0169a6d14892b8ab537a61fd88154f179f5' };
  }
  if (!pin) return new Map();
  const plan = json(readPinnedArtifact(pin.path, pin));
  const profiles = ['semgrep-php-interfile.json', 'semgrep-php-interfile-extended.json', 'semgrep-php-interfile-wide.json'];
  const profileBytes = profiles.map(name => readFileSync(new URL(
    '../deploy/deep-adapters/profiles/' + name, import.meta.url))).find(bytes => sha256(bytes) === plan.profile_sha256);
  const profile = profileBytes && json(profileBytes);
  const profileMatches = Boolean(profile && plan.ruleset_sha256 === profile.ruleset_sha256
    && plan.tool_version === profile.tool_version);
  requireProof(plan.schema === 'factory.recall-php-interfile-plan.v1'
    && plan.manifest_sha256 === manifestSha && (!explicit || profileMatches)
    && /^sha256:[0-9a-f]{64}$/.test(plan.image_id) && digest.test(plan.worker_qualification_sha256)
    && Array.isArray(plan.cases) && plan.cases.length > 0, 'PHP native plan or worker profile differs');
  const routes = new Map();
  for (const row of plan.cases) {
    const registered = cases.get(row.advisory);
    requireProof(registered?.ecosystem === 'Packagist' && !routes.has(row.advisory)
      && row.input_sha256 === referenceCases.get(row.advisory).input_sha256
      && row.revisions?.fixed === registered.fix && revision.test(row.revisions.old)
      && caseDigest([row.cwes]) === caseDigest([registered.cwes]) && digest.test(row.diff_sha256)
      && digest.test(row.prepared_sha256), 'PHP native plan case differs for ' + row.advisory);
    routes.set(row.advisory, { sha256: pin.sha256, profileMatches, profile, profileSha256: plan.profile_sha256,
      imageId: plan.image_id, qualificationSha256: plan.worker_qualification_sha256, casePin: row });
  }
  return routes;
}

// Measure a supplemental PHP arm without promoting source coverage or off-hunk
// alerts to confirmed recall.
export function scoreVerifiedPhpFindings(row, diff, oldFindings, newFindings, rules, profileMode, ruleSources) {
  requireProof(sha256(diff) === row.diff_sha256, 'PHP paired diff digest differs');
  const hunks = parseHunks(diff.toString('utf8'), scopeExtensions(row.ecosystem, 'ecosystem'));
  const families = familiesFor(row.cwes);
  const localized = ruleSources && oldFindings.filter(({ path, line, rule }) =>
    hunks[path]?.old.includes(line) && rules[rule]?.some(family => families.includes(family)));
  const paired = localized?.length && localized.every(({ path, rule }) => {
    const peer = hunks[path].new_path;
    return ruleSources.old[rule]?.includes(path) && (!peer || ruleSources.fixed[rule]?.includes(peer));
  });
  if (profileMode === 'pattern-php-interfile-extended') {
    const parent = 'php.request-file-inclusion';
    const [request, parameter] = [parent + '-request', parent + '-parameter'];
    requireProof(Array.isArray(rules[request]) && Array.isArray(rules[parameter])
      && caseDigest(rules[request]) === caseDigest(rules[parameter]), 'PHP inclusion variant families differ');
    const canonical = findings => {
      const seen = new Set();
      return findings.flatMap(finding => {
        if (finding.rule !== request && finding.rule !== parameter) return [finding];
        const key = JSON.stringify([finding.path, finding.line, finding.span ?? null]);
        if (seen.has(key)) return [];
        seen.add(key);
        return [{ ...finding, rule: parent }];
      });
    };
    rules = { ...rules, [parent]: rules[request] };
    oldFindings = canonical(oldFindings);
    newFindings = canonical(newFindings);
  }
  const score = scoreCase({ families, hunks, oldFindings, newFindings, rules });
  const changed = (findings, paths) => findings
    .filter(({ path, rule }) => paths.has(path) && rules[rule]?.some(family => families.includes(family)))
    .map(({ rule, path, line, span }) => ({ rule, path, line, ...(span ? { span } : {}) }));
  const changedFileAlerts = score.file_hit && {
    old: changed(oldFindings, new Set(Object.keys(hunks))),
    fixed: changed(newFindings, new Set(Object.values(hunks).map(hunk => hunk.new_path).filter(Boolean))),
  };
  return { hunk_hit: score.hunk_hit, file_hit: score.file_hit, hunk_findings: score.hunk_findings,
    ...(changedFileAlerts ? { changed_file_alerts: changedFileAlerts } : {}),
    ...(paired ? { paired_hunk_coverage: true } : {}),
    matched_hunk_families: score.matched_hunk_families, fixed_hunk_residuals: score.fix_side_residual,
    fixed_hunk_residual_spans: score.fix_side_residual_spans ?? [],
    hunk_spans: score.hunk_spans ?? [] };
}

function verifiedPhpExtraction(pin, score, routes, pattern, reference) {
  const path = realpathSync(pin.path);
  const root = dirname(path);
  const bundle = json(readPinnedArtifact(path, pin));
  const worker = json(artifact(root, bundle.worker));
  requireProof(bundle.schema === 'factory.recall-php-extraction.v1' && bundle.score_sha256 === score.sha256
    && worker.schema === 'factory.php-interfile-verification.v1' && worker.state === 'PASS'
    && digest.test(worker.profile_sha256) && /^sha256:[0-9a-f]{64}$/.test(worker.image_id)
    && Array.isArray(bundle.cases) && bundle.cases.length > 0 && bundle.cases.length <= routes.size,
  'Invalid PHP extraction bundle or worker qualification');
  const seen = new Set();
  let profile;
  const cases = bundle.cases.map(row => {
    const entry = pattern.get(row.advisory);
    const route = routes.get(row.advisory);
    requireProof(route?.profileMatches && route.profileSha256 === worker.profile_sha256 && route.imageId === worker.image_id
      && route.qualificationSha256 === bundle.worker.sha256 && entry && !seen.has(row.advisory)
      && row.input_sha256 === reference.get(row.advisory).input_sha256, 'PHP extraction case differs');
    seen.add(row.advisory);
    profile = route.profile;
    requireProof(route.casePin.diff_sha256 === entry.diff_sha256
      && ['old', 'fixed'].every(side => route.casePin.revisions[side] === entry.revisions[side]),
    'PHP plan revision or diff differs from registered capture');
    const sides = Object.fromEntries(['old', 'fixed'].map(side => {
      const capture = row[side];
      requireProof(capture.revision === entry.revisions[side] && entry.source_packets[side].length > 0,
        'PHP extraction revision or packet list differs');
      const adapter = json(artifact(root, capture.adapter));
      requireProof(completeRegisteredPhpReport(adapter.artifacts?.['native.json']),
        'PHP analysis incomplete for ' + row.advisory + ' (' + side + ')');
      return [side, { packets: entry.source_packets[side],
        contract: json(artifact(root, capture.contract)), adapter }];
    }));
    return { advisory: row.advisory, sides };
  });
  const replay = spawnSync(process.env.CF_RECALL_PYTHON ?? 'python', ['-I', '-c', `
import json, sys
sys.path.insert(0, sys.argv[1])
from factoryline.deep_audit_attestation import _semgrep_source_accounting
from factoryline.deep_audit_io import digest
from factoryline.deep_audit_sarif import _semgrep_sarif_findings
request = json.load(sys.stdin)
profile = request["profile"]
rows = []
for case in request["cases"]:
    sides, findings, rule_ids, rule_sources = {}, {}, {}, {}
    for side, item in case["sides"].items():
        c, adapter = item["contract"], item["adapter"]
        coverage = adapter["artifacts"]["coverage.json"]
        lane, inventory = c["lane"], c["inventory"]
        if (c["schema"] != "factory.deep-adapter-input.v1"
                or adapter["run_id"] != c["run_id"]
                or adapter["candidate_sha256"] != inventory["candidate_sha256"]
                or any(lane[k] != profile[k] for k in ("engine", "mode", "tool_version", "ruleset_sha256"))
                or coverage["profile_sha256"] != digest(profile)):
            raise ValueError("PHP adapter identity differs")
        bound = {f["path"]: f["sha256"] for f in inventory["files"]}
        if len(bound) != len(inventory["files"]) or bound != coverage["sources"]:
            raise ValueError("PHP inventory differs")
        raw = adapter["artifacts"]["native.json"]
        executed = {}
        accounting = _semgrep_source_accounting(
            {"semgrep_rule_execution": coverage["semgrep_rule_execution"], "raw_report": raw}, inventory, lane,
            rule_sources=executed)
        if accounting != coverage["source_accounting"] or accounting["state"] != "COMPLETE":
            raise ValueError("PHP source accounting is incomplete")
        scanned = set(accounting["measured_paths"])
        if any(p["path"] not in scanned or bound.get(p["path"]) != p["sha256"] for p in item["packets"]):
            raise ValueError("PHP registered source packets differ")
        findings[side] = _semgrep_sarif_findings(raw, lane["rule_ids"], bound)
        if any(finding[1] not in scanned for finding in findings[side]):
            raise ValueError("PHP finding source was not analyzed")
        rule_ids[side] = lane["rule_ids"]
        registered = {p["path"] for p in item["packets"]}
        rule_sources[side] = {
            rule: sorted(registered.intersection(paths)) for rule, paths in executed.items()
        }
        sides[side] = {"registered_packets": len(item["packets"]), "scanned_files": len(scanned),
                       "packet_list_sha256": digest(item["packets"]), "sarif_sha256": digest(raw),
                       "rule_execution_sha256": accounting["rule_execution_sha256"]}
    rows.append({"advisory": case["advisory"], "sides": sides, "findings": findings,
                 "rule_ids": rule_ids, "rule_sources": rule_sources})
print(json.dumps(rows))
`, fileURLToPath(new URL('..', import.meta.url))], {
    input: JSON.stringify({ profile, cases }), encoding: 'utf8', windowsHide: true,
    timeout: 60000, maxBuffer: 1024 * 1024,
  });
  requireProof(replay.status === 0, 'PHP extraction evidence replay failed: ' + (replay.stderr?.trim().split('\n').at(-1) || replay.error?.message || replay.status));
  const replayed = JSON.parse(replay.stdout);
  const ruleset = Buffer.from(cases[0].sides.old.adapter.artifacts['coverage.json'].semgrep_rule_execution.ruleset_base64, 'base64');
  requireProof(sha256(ruleset) === profile.ruleset_sha256, 'PHP scoring rules digest differs');
  const rules = familiesByRule(requireRuleMetadata(ruleset.toString('utf8')));
  const work = dirname(realpathSync(score.path));
  const asFindings = rows => rows.map(([rule, path, line, start, endLine, end]) => ({
    rule, path, line, ...(start === undefined ? {} : { span: [start, endLine - line, end] }),
  }));
  const detection = replayed.map(({ advisory, findings, rule_ids, rule_sources, sides }) => {
    const entry = pattern.get(advisory);
    const fixedRules = new Set(rule_ids.fixed);
    requireProof(rule_ids.old.length === fixedRules.size && rule_ids.old.every(rule => fixedRules.has(rule)),
      'PHP detector inventory differs between revisions');
    const families = new Set(familiesFor(entry.cwes));
    const paired_families = [...new Set(rule_ids.old.flatMap(rule => rules[rule] ?? []))]
      .filter(family => families.has(family)).sort();
    const source = reviewCapturePath(work, entry.captures?.old?.source_root);
    const patch = reviewCapturePath(work, relative(work, join(dirname(source), 'diff.patch')));
    const { changed_file_alerts, ...scored } = scoreVerifiedPhpFindings(entry, readFileSync(patch),
      asFindings(findings.old), asFindings(findings.fixed), rules, profile.mode, rule_sources);
    const review_alerts = changed_file_alerts && Object.fromEntries(['old', 'fixed'].map(side => {
      const packets = new Map(entry.source_packets[side].map(({ path, sha256 }) => [path, sha256]));
      return [side, { sarif_sha256: sides[side].sarif_sha256,
        alerts: changed_file_alerts[side].filter(alert => packets.has(alert.path)).map(alert =>
          ({ ...alert, source_sha256: packets.get(alert.path), registered_family_match: true })) }];
    }));
    return { advisory, paired_families, ...scored, ...(review_alerts ? { review_alerts } : {}) };
  });
  return { bundle_sha256: pin.sha256, verified_pairs: cases.length,
    cases: replayed.map(({ advisory, sides }) => ({ advisory, sides })),
    detection: summarizePhpDetection(detection, worker.profile_sha256) };
}

function summarizePhpDetection(cases, profile_sha256) {
  return { scope: 'supplemental PHP paired replay', ...(profile_sha256 ? { profile_sha256 } : {}),
    hunk_hits: cases.filter(row => row.hunk_hit).length,
    hunk_hits_without_fixed_residual: cases.filter(row => row.hunk_hit && !row.fixed_hunk_residuals.length).length, cases };
}

function phpExtractionGroups(pin, caseCount) {
  const capture = pin.phpExtraction;
  const bundle = capture && json(readPinnedArtifact(capture.path, capture));
  if (bundle?.schema !== 'factory.recall-php-extraction-cohort.v1') {
    return { grouped: false, inputs: [{ plan: pin.phpNativePlan, capture }] };
  }
  requireProof(!pin.phpNativePlan && Array.isArray(bundle.bundles) && bundle.bundles.length > 0
    && bundle.bundles.length <= caseCount, 'PHP cohort must bind its own plans and captures');
  const root = dirname(realpathSync(capture.path));
  const resolvePin = ref => ({ ...ref, path: boundPath(root, ref) });
  return { grouped: true, inputs: bundle.bundles.map(({ plan, capture }) =>
    ({ plan: resolvePin(plan), capture: resolvePin(capture) })) };
}

function joinedPhpEvidence(pin, manifestSha, cases, pattern, referenceCases) {
  const defaults = registeredPhpPlan(null, manifestSha, cases, referenceCases);
  const { grouped, inputs } = phpExtractionGroups(pin, cases.size);
  const routes = new Map(defaults), phpCases = new Map(), verified = [];
  for (const { plan, capture } of inputs) {
    const planned = plan ? registeredPhpPlan(plan, manifestSha, cases, referenceCases) : defaults;
    if (!grouped) for (const [advisory, route] of planned) routes.set(advisory, route);
    if (!capture) continue;
    const result = verifiedPhpExtraction(capture, pin, planned, pattern, referenceCases);
    verified.push(result);
    for (const [index, { advisory, sides }] of result.cases.entries()) {
      requireProof(!phpCases.has(advisory), 'Duplicate PHP extraction case ' + advisory);
      const route = planned.get(advisory);
      routes.set(advisory, route);
      phpCases.set(advisory, { bundle_sha256: result.bundle_sha256, plan_sha256: route.sha256,
        sides, detection: result.detection.cases[index] });
    }
  }
  const combined = grouped ? summarizePhpCohort(pin.phpExtraction.sha256, verified, phpCases.size) : verified[0];
  return { routes, phpCases, combined };
}

function summarizePhpCohort(bundle_sha256, verified, verified_pairs) {
  const bundles = verified.map(({ bundle_sha256, verified_pairs, detection }) =>
    ({ bundle_sha256, verified_pairs, profile_sha256: detection.profile_sha256 }));
  return { bundle_sha256, verified_pairs, bundles, cases: verified.flatMap(bundle => bundle.cases),
    detection: summarizePhpDetection(verified.flatMap(bundle => bundle.detection.cases)) };
}

function pendingEvidence(pattern, outcomes, coverageGaps, referenceCases, dispositions, observations, plans, phpRoutes, phpCases,
  patternProof) {
  const native = new Map(dispositions.map(row => [row.advisory, row]));
  const byAdvisory = new Map(observations.map(row => [row.advisory, row]));
  return [...pattern].flatMap(([advisory, row]) => {
    const outcome = outcomes.get(advisory), result = native.get(advisory);
    const observed = byAdvisory.get(advisory);
    const traces = observed?.anchored_trace_matches ?? [];
    const nativeArms = observed?.arms ?? (observed ? [observed] : []);
    const mapperEvidence = nativeArms.flatMap(arm => arm.sql_mapper_handoffs ?? []);
    if (outcome === 'hit' || result?.disposition === 'eligible' || phpCases.get(advisory)?.strict) return [];
    const registered = plans.filter(plan => !plan.unsupported_advisories.includes(advisory));
    const families = familiesFor(row.cwes);
    const compatible = registered.filter(plan => !plan.uncovered_advisory_families.some(
      gap => gap.advisory === advisory && families.every(family => gap.families.includes(family))));
    const arms = result?.arm_dispositions.filter(arm => arm.families.some(family => families.includes(family))) ?? [];
    const attempted = new Set(arms.map(arm => arm.plan_sha256));
    const capturedQueries = new Set(result?.arm_dispositions.flatMap(arm => arm.query_ids));
    // A follow-up arm must satisfy the same disjoint-query rule as the cohort join.
    const readyPlans = [...new Set(compatible.filter(plan => !attempted.has(plan.plan_sha256)
      && !plan[scheduledQueryIds].get(row.ecosystem).some(id => capturedQueries.has(id)))
      .map(plan => plan.plan_sha256))].sort();
    const phpPlan = phpRoutes.get(advisory);
    const php = phpCases.get(advisory)?.detection;
    const patternTraces = patternProof?.traced.has(advisory) ? row.anchored_trace_matches : [];
    const patternResidual = patternTraces.length && (row.fix_side_residual.length || php?.fixed_hunk_residuals.length
      || patternTraces.every(trace => trace.fixed_sink_residual));
    let next;
    // Replayed exclusions can release a capture plan. Native result admission still uses strict coverage.
    const captureReady = readyPlans.length && patternProof?.pairedPolicy.has(advisory);
    const gap = coverageGaps.get(advisory);
    if (!gap && outcome === 'unknown' && row.source_packets?.old?.length === 0 && checkpointable(row)) {
      next = 'review_registered_fix';
    } else if (outcome !== 'miss' || (gap && !captureReady)) {
      next = 'resolve_pattern_coverage';
    } else if (row.version_assignments_only === true) next = 'review_registered_fix';
    else if (result?.disposition === 'fixed_side_residual') next = 'review_fixed_side_path';
    else if (result?.disposition === 'native_alert_locations_unresolved') next = 'review_native_alert_locations';
    else if (arms.some(arm => !arm.extraction_complete)) next = 'resolve_native_extraction';
    else if (!readyPlans.length && result?.disposition === 'native_classpath_unresolved') next = 'resolve_native_classpath';
    else if (patternResidual || (traces.length && traces.every(trace => trace.fixed_sink_residual))
      || (!traces.length && mapperEvidence.length
        && mapperEvidence.every(handoff => handoff.fixed?.binding === 'raw_in_list'))) {
      next = 'review_fixed_side_path';
    } else if (result?.pattern_file_hit || result?.native_file_hit || result?.native_hunk_hit
      || traces.length || mapperEvidence.length || patternTraces.length) {
      next = 'review_bound_path';
    } else if (readyPlans.length) next = 'capture_registered_pair';
    else if (result?.native_extraction_complete && families.some(family =>
      !arms.some(arm => arm.extraction_complete && Object.hasOwn(arm.case_family_queries, family)))) {
      next = 'native_family_unmapped';
    } else if (arms.length) next = nativeSearchFollowUp(arms);
    else if (php) {
      next = php.fixed_hunk_residuals.length ? 'review_fixed_side_path'
        : php.file_hit ? 'review_bound_path' : 'enhance_native_family_model';
    } else if (phpPlan) next = phpPlan.profileMatches ? 'capture_registered_php_pair' : 'refresh_registered_php_plan';
    else next = registered.length ? 'native_family_unmapped' : 'no_registered_native_plan';
    const plan_sha256s = next === 'capture_registered_pair' ? readyPlans
      : next === 'capture_registered_php_pair' ? [phpPlan.sha256] : [];
    const deferred = [...readyPlans, ...(phpPlan?.profileMatches && !php ? [phpPlan.sha256] : [])]
      .filter(digest => !plan_sha256s.includes(digest));
    return [{ advisory, input_sha256: referenceCases.get(advisory).input_sha256,
      pattern_outcome: outcome, next, plan_sha256s, ...(deferred.length ? { deferred_plan_sha256s: deferred } : {}) }];
  });
}

const contextualSource = /\.(?:blade\.php|erb|html?|jinja2?|j2|svelte|twig|vue|xml|ya?ml|toml|sql|properties|sh)$/i;

function engineScanned(file, packet) {
  return file?.sha256 === packet.sha256 && file.bytes === packet.bytes && file.submitted === true
    && file.state === 'reported_scanned' && file.reason === 'engine_scan_paths';
}

function configuredFamilyGaps(path, wanted, byLanguage) {
  const language = PARSER_LANGUAGE[extname(path).slice(1).toLowerCase()];
  if (!byLanguage || !language) return {};
  // Use the union for extensions shared by affiliated parsers.
  const languages = ['javascript', 'typescript'].includes(language) ? ['javascript', 'typescript']
    : ['c', 'cpp'].includes(language) ? ['c', 'cpp'] : [language];
  const configured = new Set([...languages, 'generic', 'regex']
    .flatMap(name => (byLanguage.get(name) ?? []).flatMap(rule => rule.families)));
  const missing = [...wanted].filter(family => !configured.has(family)).sort();
  return missing.length ? { missing_configured_families: missing } : {};
}

function localizePatternReview(root, row, scope, source, alerts) {
  if (!alerts.length) return alerts;
  const patch = reviewCapturePath(root, relative(root, join(dirname(source), 'diff.patch')));
  const raw = readFileSync(patch);
  requireProof(sha256(raw) === row.diff_sha256, 'Pattern review diff differs: ' + row.ghsa);
  const edits = {};
  const hunks = parseHunks(raw.toString('utf8'), scopeExtensions(row.ecosystem, scope), edits);
  return alerts.map(alert => ({ ...alert, ...oldAlertLocalization(alert, hunks, edits.deleted),
    localization_diff_sha256: row.diff_sha256 }));
}

function scannableRoutes(pin, primary, cases, pattern, patternProof) {
  const bytes = readFileSync(pin.path);
  requireProof(sha256(bytes) === pin.sha256, 'Scannable score digest mismatch');
  const score = json(bytes);
  const scanner = row => [row.ruleset_sha256, row.profile_sha256, row.engine?.executable_sha256,
    row.engine_args, row.scanner_path_policy];
  requireProof(score.schema === 'factory.recall-result.v1' && score.scope === 'scannable'
    && caseDigest(scanner(score)) === caseDigest(scanner(primary))
    && Array.isArray(score.cases) && score.cases.length > 0 && score.summary?.cases === score.cases.length,
  'Scannable score does not match the registered scanner');
  const workdir = dirname(realpathSync(pin.path));
  const routes = new Map();
  const ruleFamilies = patternProof?.ruleFamilies;
  const ruleMetadata = patternProof?.ruleMetadata;
  const byLanguage = ruleMetadata?.every(rule => rule.languages.length) ? Map.groupBy(ruleMetadata.flatMap(rule =>
    rule.languages.map(language => ({ language, families: ruleFamilies[rule.id] }))), rule => rule.language) : null;
  const metadata = score.cases.map(row => {
    const registered = cases.get(row.ghsa), original = pattern.get(row.ghsa);
    requireProof(registered && !routes.has(row.ghsa)
      && caseDigest([registered]) === caseDigest([Object.fromEntries(Object.keys(registered).map(key => [key, row[key]]))])
      && caseDigest([row.revisions, row.changed_files_sha256]) === caseDigest([original.revisions, original.changed_files_sha256]),
    'Scannable case differs from the registered revisions or changed inventory');
    const wanted = new Set(familiesFor(registered.cwes));
    const retained = {};
    requireProof(checkpointArtifactsIntact(workdir, row, retained),
      'Scannable report or source bytes differ from the pinned captures');
    routes.set(row.ghsa, Object.fromEntries(['old', 'fixed'].map(side => {
      const packets = row.source_packets?.[side] ?? [];
      const byPath = new Map(packets.map(packet => [packet.path, packet]));
      requireProof(byPath.size === packets.length && packets.every(({ path, bytes, sha256 }) =>
        relativeEntry(path) && Number.isSafeInteger(bytes) && bytes >= 0 && digest.test(sha256))
        && (original.source_packets?.[side] ?? []).every(packet =>
          caseDigest([byPath.get(packet.path)]) === caseDigest([packet])),
      'Scannable source packets differ from registered bytes');
      if (patternCaptureState(row, side) !== 'report_pinned') return [side, { paths: new Map() }];
      const coverage = row.file_coverage?.[side] ?? [];
      const inventory = new Map(coverage.map(file => [file.path, file]));
      requireProof(inventory.size === coverage.length, 'Duplicate scannable coverage path');
      const observed = parseEngineCoverage(retained[side].native_report);
      requireProof(observed.timeouts === 0, 'Scannable coverage report contains a timeout');
      const parsed = (path, packet) => engineScanned(inventory.get(path), packet)
        && observed.scanned.has(path) && !observed.problems.has(path) && !observed.skipped.has(path);
      const paths = new Map([...byPath].filter(([path, packet]) => parsed(path, packet)));
      const outside = new Set((original.file_coverage?.[side] ?? [])
        .filter(file => file.reason === 'outside_ecosystem_language' && paths.has(file.path)).map(file => file.path));
      for (const path of outside) paths.set(path, { ...paths.get(path), ...configuredFamilyGaps(path, wanted, byLanguage) });
      // Supplemental findings are evidence for review. Registered verdicts use the ecosystem score.
      const alerts = outside.size ? sarifFindings(json(retained[side].sarif), new Set(byPath.keys()))
        .filter(({ path, line }) => outside.has(path) && Number.isSafeInteger(line) && line > 0)
        .map(({ rule, path, line, span }) => {
          const families = ruleFamilies && Object.hasOwn(ruleFamilies, rule) ? ruleFamilies[rule] : [];
          return { rule, path, line, ...(span ? { span } : {}), source_sha256: paths.get(path).sha256,
            ...(ruleFamilies ? { families, registered_family_match: families.length
              ? families.some(family => wanted.has(family)) : null } : {}) };
        }) : [];
      return [side, { paths, alerts: side === 'old'
        ? localizePatternReview(workdir, row, 'scannable', retained[side].source, alerts) : alerts,
        sarif_sha256: row.captures[side].sarif.sha256, coverage_sha256: row.captures[side].native_report.sha256 }];
    })));
    return registered;
  });
  requireProof(caseDigest(metadata) === score.manifest_cases_sha256, 'Scannable case list digest mismatch');
  return routes;
}

function sourceRoute(file, packet, nativePaths, extensions, findings, capturePinned, mapperDigests, scannable, contexts) {
  if (packet) {
    const parsed = capturePinned && engineScanned(file, packet);
    return { ...packet, state: parsed ? 'pattern_parsed' : nativePaths.has(packet.path) ? 'native_parsed' : 'parser_recheck',
      pattern_reason: file?.reason ?? 'missing_parser_receipt', hunk_findings: findings.get(packet.path) ?? 0 };
  }
  if (file?.reason !== 'outside_ecosystem_language') return null;
  if (extensions.some(ext => file.path.endsWith('.' + ext))) {
    if (!scannableFollowUpPath(file.path)) {
      return { path: file.path, state: 'pattern_policy_excluded', pattern_reason: 'test_path' };
    }
    const scanned = scannable?.paths.get(file.path);
    return scanned ? { ...scanned, state: 'pattern_parsed', scope: 'scannable' } : { path: file.path, state: 'cross_language' };
  }
  if (!contextualSource.test(file.path)) return null;
  const sha256 = mapperDigests.get(file.path);
  const archives = contexts.get(file.path);
  return sha256 ? { path: file.path, state: 'context_verified', sha256 }
    : { path: file.path, state: 'context_required', ...(archives?.length ? { context_archives: archives } : {}) };
}

function sourceRouting(row, arms, captureStates, scannable, pairedPolicy) {
  const extensions = scopeExtensions(row.ecosystem, 'scannable');
  return Object.fromEntries(['old', 'fixed'].map(side => {
    const coverage = row.file_coverage?.[side] ?? [];
    const byPath = new Map();
    for (const file of coverage) byPath.set(file.path, byPath.has(file.path) ? null : file);
    const packetList = row.source_packets?.[side] ?? [];
    const packets = new Map(packetList.map(packet => [packet.path, packet]));
    requireProof(packets.size === packetList.length, 'Duplicate source route packet for ' + side);
    const paths = [...new Set([...byPath.keys(), ...packets.keys()])].sort();
    const nativePaths = new Set();
    const mapperDigests = new Map(), contexts = new Map();
    const sourceDigest = caseDigest(packetList);
    for (const arm of arms) {
      requireProof(arm.fingerprints[side].packet_list_sha256 === sourceDigest,
        'Native source route packet fingerprint differs for ' + side);
      for (const handoff of arm.sql_mapper_handoffs ?? []) {
        const mapper = handoff[side]?.mapper;
        if (!mapper) continue;
        const { path, sha256 } = mapper;
        mapperDigests.set(path, !mapperDigests.has(path) || mapperDigests.get(path) === sha256 ? sha256 : null);
      }
      for (const { path, sha256 } of arm.fingerprints[side].context_sources ?? []) {
        if (!contexts.has(path)) contexts.set(path, []);
        contexts.get(path).push({ sha256, archive_sha256: arm.fingerprints[side].archive_sha256,
          bundle_sha256: arm.native_bundle_sha256 });
      }
      const parsed = arm.native_coverage[side];
      if (parsed.unlocated_extraction_errors) continue;
      const failed = new Set(parsed.parse_failed);
      for (const path of parsed.extracted) if (!failed.has(path)) nativePaths.add(path);
    }
    const findings = new Map();
    for (const [, path] of (side === 'old' ? row.hunk_findings : row.fix_side_residual) ?? []) {
      findings.set(path, (findings.get(path) ?? 0) + 1);
    }
    const routes = paths.map(path => {
      const route = sourceRoute(byPath.get(path), packets.get(path), nativePaths, extensions, findings,
        captureStates[side] === 'report_pinned', mapperDigests, scannable?.[side], contexts);
      return pairedPolicy && route?.state === 'parser_recheck' && route.pattern_reason === 'scanner_path_policy'
        ? { ...route, state: 'pattern_policy_excluded' } : route;
    }).filter(Boolean);
    const proof = scannable?.[side];
    return [side, { inventory_sha256: caseDigest(coverage), inventoried_paths: paths.length, routes,
      ...(routes.some(route => route.scope === 'scannable') ? {
        scannable_capture: { sarif_sha256: proof.sarif_sha256, coverage_sha256: proof.coverage_sha256 },
      } : {}) }];
  }));
}

function patternTraceEvidence(row, captureStates, coverageGap, replayed) {
  if (coverageGap || captureStates.old !== 'report_pinned' || captureStates.fixed !== 'report_pinned'
    || row.anchored_trace_matches === undefined) return null;
  const traces = row.anchored_trace_matches;
  requireProof(Array.isArray(traces), 'Invalid pattern trace evidence for ' + row.ghsa);
  if (!traces.length) return null;
  const sources = new Map(row.source_packets.old.map(({ path, sha256 }) => [path, sha256]));
  const boundLocation = loc => Number.isSafeInteger(loc?.line) && loc.line > 0 && sources.has(loc.path);
  requireProof(traces.every(trace => trace && typeof trace.rule === 'string'
    && boundLocation(trace.anchor) && boundLocation(trace.sink) && typeof trace.fixed_sink_residual === 'boolean'
    && Array.isArray(trace.source_paths) && trace.source_paths.includes(trace.anchor.path)
    && trace.source_paths.includes(trace.sink.path) && trace.source_paths.every(path => sources.has(path))),
  'Pattern trace has no bound source packet for ' + row.ghsa);
  return { ...(replayed ? { paired_replay_verified: true } : {}),
    trace_sha256: caseDigest(traces), old_sarif_sha256: row.captures.old.sarif.sha256,
    fixed_sarif_sha256: row.captures.fixed.sarif.sha256, candidates: traces.map(trace => ({ ...trace,
      old_sources: trace.source_paths.map(path => ({ path, sha256: sources.get(path) })) })),
  };
}

function caseEvidence(pattern, outcomes, coverageGaps, captureStates, referenceCases, observations, dispositions, followUp, proofPins, scannable, scannableSha256, patternProof, phpCases) {
  const nativeByCase = new Map(observations.map(row => [row.advisory, row]));
  const pendingByCase = new Map(followUp.map(row => [row.advisory, row]));
  const decisions = new Map(dispositions.map(row => [row.advisory, row]));
  return [...pattern].map(([advisory, row]) => {
    const native = nativeByCase.get(advisory);
    const arms = native?.arms ?? (native ? [native] : []);
    const pending = pendingByCase.get(advisory);
    const decision = decisions.get(advisory);
    const nativeAddition = decision?.disposition === 'eligible';
    const fixedResiduals = native?.fixed_hunk_residuals ?? null;
    const historical = outcomes.get(advisory) === 'hit';
    const coverageGap = coverageGaps.get(advisory);
    const fixedReview = row.fix_side_residual.length || fixedResiduals ? 'review_fixed_side_path' : null;
    const pattern_captures = captureStates.get(advisory);
    const completeArms = arms.filter(arm => arm.native_coverage.old.complete && arm.native_coverage.fixed.complete);
    const php = phpCases.get(advisory);
    const pairedFamilies = new Set([...completeArms.flatMap(arm => Object.keys(arm.detector_arm.case_family_queries)),
      ...(php?.detection.paired_families ?? [])]);
    const detectorInputs = completeArms.map(arm => ({
      bundle_sha256: arm.native_bundle_sha256,
      family_queries: arm.detector_arm.case_family_queries,
      raw_alert_counts: arm.native_alerts,
      ...(arm.native_family_alerts.alternate_family_changed_files
        ? { alternate_family_changed_files: arm.native_family_alerts.alternate_family_changed_files } : {}),
      family_alert_counts: {
        old: arm.native_family_alerts.old,
        fixed: arm.native_family_alerts.fixed,
        retained_outside: arm.native_family_alerts.retained_outside,
      },
      sides: Object.fromEntries(Object.entries(arm.fingerprints).map(([side, proof]) => [side, {
        packet_list_sha256: proof.packet_list_sha256,
        extraction_coverage_sha256: proof.extraction_coverage_sha256,
        sarif_sha256: proof.sarif_sha256,
        query_sha256: proof.query_sha256,
        archive_sha256: proof.archive_sha256,
        ...(proof.java_classpath_diagnostics ? { java_classpath_diagnostics: proof.java_classpath_diagnostics } : {}),
      }])),
    }));
    const supplemental = scannable?.get(advisory);
    const pairedPolicy = patternProof?.pairedPolicy.has(advisory);
    const source_routing = sourceRouting(row, arms, pattern_captures, supplemental, pairedPolicy);
    const cross_language_pattern_alerts = Object.fromEntries(Object.entries(supplemental ?? {})
      .filter(([, proof]) => proof.alerts?.length).map(([side, proof]) =>
        [side, { sarif_sha256: proof.sarif_sha256, alerts: proof.alerts }]));
    const pattern_trace_evidence = patternTraceEvidence(row, pattern_captures, coverageGap, patternProof?.traced.has(advisory));
    const pattern_review_alerts = pending && patternProof?.reviewAlerts.get(advisory);
    const changed_file_family_alerts = arms.flatMap(arm => {
      const evidence = arm.native_family_alerts.changed_file_evidence;
      return evidence ? [{ bundle_sha256: arm.native_bundle_sha256, old_sarif_sha256: arm.fingerprints.old.sarif_sha256,
        fixed_sarif_sha256: arm.fingerprints.fixed.sarif_sha256, ...evidence }] : [];
    });
    const outside_family_alert_changes = arms.flatMap(arm => {
      const changes = arm.native_family_alerts.outside_fingerprint_deltas;
      return changes ? [{ bundle_sha256: arm.native_bundle_sha256, old_sarif_sha256: arm.fingerprints.old.sarif_sha256,
        fixed_sarif_sha256: arm.fingerprints.fixed.sarif_sha256, ...changes }] : [];
    });
    const source_follow_up = Object.entries(source_routing).flatMap(([side, { routes }]) => routes
      .filter(route => !['pattern_parsed', 'native_parsed', 'context_verified', 'pattern_policy_excluded'].includes(route.state))
      .map(({ path, state, context_archives }) => ({ side, path, state,
        ...(context_archives ? { context_archives } : {}) })));
    let next = pending?.next ?? (coverageGap ? 'resolve_pattern_coverage' : fixedReview)
      ?? (source_follow_up.length ? 'resolve_source_routes' : null);
    // An exhausted detector plan cannot rule out evidence in inputs it never received.
    const deferFamilyReview = next === 'enhance_native_family_model' && source_follow_up.length > 0;
    if (deferFamilyReview) next = 'resolve_source_routes';
    // A version-only hunk describes the registered language. Other changed source can carry the fix.
    if (next === 'review_registered_fix') {
      if (source_follow_up.some(route => route.state === 'cross_language')) next = 'resolve_source_routes';
      else if (Object.values(source_routing).some(side => side.routes.some(route => route.scope === 'scannable'))) {
        next = 'review_cross_language_change';
      }
    }
    if (php?.strict) next = null;
    const pins = {
      ...proofPins, advisory, input_sha256: referenceCases.get(advisory).input_sha256,
      diff_sha256: row.diff_sha256, changed_files_sha256: row.changed_files_sha256,
      pattern_artifacts: row.captures ?? null,
      ...(Object.values(source_routing).some(side => side.scannable_capture)
        ? { scannable_score_sha256: scannableSha256 } : {}),
      ...(php ? { php_extraction_bundle_sha256: php.bundle_sha256, php_native_plan_sha256: php.plan_sha256 } : {}),
      native_bundles: arms.map(arm => arm.native_bundle_sha256),
      native_arm_proofs: arms.map(arm => ({
        bundle_sha256: arm.native_bundle_sha256, arm_sha256: caseDigest([arm]),
      })),
    };
    const layers = [
        { stage: 'sink_collection', pattern_alerts_in_changed_files: row.captures?.old ? row.alerts_in_changed_files ?? null : null,
          native_alerts: native ? arms.reduce((sum, arm) => sum + arm.native_alerts.old, 0) : null },
        { stage: 'parser_coverage', pattern: coverageGap ?? outcomes.get(advisory), pattern_captures, source_routing,
          ...(pairedPolicy ? { paired_path_policy_verified: true } : {}),
           ...(row.version_assignments_only === true ? { version_assignments_only: true } : {}),
          native_captures: arms.length, complete_native_captures: completeArms.length,
          ...(php ? { php_source_accounting: php.sides } : {}) },
        { stage: 'source_to_sink', native_detector_pairing: {
            paired_families: [...pairedFamilies].sort(),
            missing_families: familiesFor(row.cwes).filter(family => !pairedFamilies.has(family)),
          }, ...(detectorInputs.length ? { native_detector_inputs: detectorInputs } : {}),
          ...(php ? { php_detector_replay: php.detection } : {}),
          same_family_pattern_alerts: row.captures?.old ? row.family_alerts_in_changed_files ?? null : null,
          ...(pattern_trace_evidence ? { pattern_trace_evidence } : {}),
          ...(pattern_review_alerts ? { pattern_review_alerts } : {}),
          ...(Object.keys(cross_language_pattern_alerts).length ? { cross_language_pattern_alerts } : {}),
          ...(outside_family_alert_changes.length ? { outside_family_alert_changes } : {}),
          ...(changed_file_family_alerts.length ? { changed_file_family_alerts } : {}),
          archive_bound_trace_anchors: native ? (native.anchored_trace_matches?.length ?? 0) : null,
          bound_native_traces: arms.filter(arm => arm.anchored_trace_matches?.length).map(arm =>
            ({ bundle_sha256: arm.native_bundle_sha256, trace_sha256: caseDigest(arm.anchored_trace_matches),
              old_flow_sha256: arm.fingerprints.old.flow_trace_sha256,
              old_sarif_sha256: arm.fingerprints.old.sarif_sha256,
              fixed_sarif_sha256: arm.fingerprints.fixed.sarif_sha256,
              fixed_sources_sha256: arm.fingerprints.fixed.trace_sources_sha256,
              candidates: arm.bound_trace_candidates })),
           ...(arms.some(arm => arm.sql_mapper_handoffs?.length) ? {
             sql_mapper_handoffs: arms.flatMap(arm => (arm.sql_mapper_handoffs ?? []).map(handoff =>
               ({ ...handoff, bundle_sha256: arm.native_bundle_sha256 }))),
           } : {}) },
        { stage: 'fixed_side', pattern_hunk_residuals: row.captures?.fixed || row.fix_side_residual.length ? row.fix_side_residual.length : null,
          native_hunk_residuals: fixedResiduals,
          ...(php ? { php_hunk_residuals: php.detection.fixed_hunk_residuals.length } : {}) },
        { stage: 'verdict', state: historical ? 'registered_hunk_hit' : nativeAddition ? 'verified_native_addition'
          : php?.strict ? 'verified_php_addition' : 'unresolved',
          historical_hunk_hit: historical, counted_in_strict_recall: historical || nativeAddition || php?.strict === true,
          complete_native_bundle_sha256: decision?.complete_native_bundle_sha256 ?? null,
          next, next_plan_sha256s: pending?.plan_sha256s ?? [], source_follow_up,
          ...(deferFamilyReview && next === 'resolve_source_routes' ? { next_after_source_routes: 'enhance_native_family_model' } : {}),
          ...(pending?.deferred_plan_sha256s ? { deferred_plan_sha256s: pending.deferred_plan_sha256s } : {}) },
    ];
    let prior = caseDigest([pins]);
    const evidence = { ...pins, layers: layers.map(layer => {
      const packet = { ...layer, input_sha256: prior };
      prior = caseDigest([packet]);
      return { ...packet, output_sha256: prior };
    }) };
    return { ...evidence, evidence_sha256: caseDigest([evidence]) };
  });
}

function registerUnresolvedCases(caseEvidence, outcomes) {
  return caseEvidence.flatMap(({ advisory, input_sha256, evidence_sha256, layers }) => {
    const verdict = layers.at(-1);
    if (!verdict.next) return [];
    const { bound_native_traces, pattern_trace_evidence, sql_mapper_handoffs, outside_family_alert_changes,
      cross_language_pattern_alerts, changed_file_family_alerts } = layers.find(layer => layer.stage === 'source_to_sink');
    return [{ advisory, input_sha256, evidence_sha256, pattern_outcome: outcomes.get(advisory),
      next: verdict.next, plan_sha256s: verdict.next_plan_sha256s, source_follow_up: verdict.source_follow_up,
      ...(verdict.next_after_source_routes ? { next_after_source_routes: verdict.next_after_source_routes } : {}),
      ...(verdict.deferred_plan_sha256s ? { deferred_plan_sha256s: verdict.deferred_plan_sha256s } : {}),
      ...(bound_native_traces.length ? { bound_native_traces } : {}),
      ...(pattern_trace_evidence ? { pattern_trace_evidence } : {}),
      ...(outside_family_alert_changes ? { outside_family_alert_changes } : {}),
      ...(changed_file_family_alerts ? { changed_file_family_alerts } : {}),
      ...(cross_language_pattern_alerts ? { cross_language_pattern_alerts } : {}),
      ...(sql_mapper_handoffs?.length ? { sql_mapper_handoffs } : {}) }];
  });
}

function sharedStrictEvidence(pattern, outcomes, coverageGaps, dispositions, observations, phpCases) {
  const native = new Map(observations.map(row => [row.advisory, row]));
  const added = new Map(dispositions.filter(row => row.disposition === 'eligible')
    .map(row => [row.advisory, row.selected_native_bundle_sha256]));
  const hits = [...pattern.values()].filter(row => outcomes.get(row.ghsa) === 'hit' || added.has(row.ghsa)
    || phpCases.get(row.ghsa)?.strict);
  const byFix = Map.groupBy(hits, row => row.repository + '@' + row.fix);
  const groups = new Map();
  for (const candidates of byFix.values()) {
    if (candidates.length < 2) continue;
    for (const row of candidates) {
      const nativeCase = native.get(row.ghsa);
      const historical = outcomes.get(row.ghsa) === 'hit';
      // Leave overlaps and missing coverage for advisory-level review.
      if (coverageGaps.get(row.ghsa) || (historical && nativeCase?.hunk_hit)) continue;
      const arm = (nativeCase?.arms ?? (nativeCase ? [nativeCase] : []))
        .find(value => value.native_bundle_sha256 === added.get(row.ghsa));
      const php = phpCases.get(row.ghsa);
      const selected = historical ? row : php?.strict ? php.detection : arm;
      const findings = selected?.hunk_findings ?? selected?.hunk_matches;
      const spans = selected?.hunk_spans;
      if (!findings?.length || findings.length !== spans?.length) continue;
      const paths = new Set(row.source_packets.old.map(packet => packet.path));
      const exact = ([rule, path, startLine], index) => {
        const span = spans[index];
        if (typeof rule !== 'string' || !paths.has(path) || !Array.isArray(span) || span.length !== 3) return false;
        const [start, offset, end] = span;
        return Number.isSafeInteger(offset) && (offset > 0 || start !== null || end !== null)
          && lineCoordinatesOnly({ startLine, endLine: startLine + offset,
            startColumn: start ?? 1, endColumn: end ?? undefined });
      };
      if (!findings.every(exact)) continue;
      const evidence = findings.map((finding, index) => JSON.stringify([...finding, spans[index]])).sort();
      const evidence_sha256 = caseDigest([row.repository, row.ecosystem, familiesFor(row.cwes), row.revisions,
        row.source_packets, row.diff_sha256, row.changed_files_sha256, historical ? 'pattern' : php?.strict ? 'php' : 'native',
        evidence, arm?.fingerprints.old.flow_trace_sha256 ?? null]);
      if (!groups.has(evidence_sha256)) groups.set(evidence_sha256, []);
      groups.get(evidence_sha256).push({ advisory: row.ghsa, input_sha256: inputFingerprint(row) });
    }
  }
  return [...groups].filter(([, advisories]) => advisories.length > 1)
    .map(([evidence_sha256, advisories]) => ({ evidence_sha256, advisories }))
    .sort((a, b) => a.evidence_sha256.localeCompare(b.evidence_sha256));
}

function ruleEvidence(pattern, dispositions, observations, evidence) {
  const rows = new Map();
  const native = new Map(observations.map(row => [row.advisory, row.arms ?? [row]]));
  const selected = new Map(dispositions.filter(row => row.disposition === 'eligible')
    .map(row => [row.advisory, row.selected_native_bundle_sha256]));
  for (const { advisory, layers } of evidence) {
    const record = (lane, metric, findings) => {
      for (const rule of findings ?? []) {
        if (typeof rule !== 'string' || !rule) continue;
        const key = JSON.stringify([lane, rule]);
        if (!rows.has(key)) rows.set(key, { lane, rule, strict_cases: new Set(),
          review_cases: new Set(), fixed_hunk_residual_cases: new Set() });
        rows.get(key)[metric].add(advisory);
      }
    };
    const row = pattern.get(advisory);
    const arms = native.get(advisory) ?? [];
    const flow = layers[2], verdict = layers.at(-1);
    const tuples = findings => findings?.map(([rule]) => rule);
    const alerts = findings => findings?.map(({ rule }) => rule);
    if (verdict.historical_hunk_hit) record('pattern', 'strict_cases', tuples(row.hunk_findings));
    if (verdict.state === 'verified_php_addition') record('php', 'strict_cases', tuples(flow.php_detector_replay.hunk_findings));
    for (const arm of arms) {
      if (selected.has(advisory) && selected.get(advisory) === arm.native_bundle_sha256) {
        record('codeql', 'strict_cases', tuples(arm.hunk_matches));
      }
      record('codeql', 'fixed_hunk_residual_cases', tuples(arm.fixed_hunk_matches));
    }
    record('pattern', 'fixed_hunk_residual_cases', tuples(row.fix_side_residual));
    record('php', 'fixed_hunk_residual_cases', tuples(flow.php_detector_replay?.fixed_hunk_residuals));
    if (verdict.counted_in_strict_recall) continue;
    for (const [lane, report] of [['pattern', flow.pattern_review_alerts], ['scannable', flow.cross_language_pattern_alerts]]) {
      record(lane, 'review_cases', alerts(report?.old?.alerts?.filter(alert => alert.registered_family_match === true)));
    }
    if (flow.pattern_trace_evidence?.paired_replay_verified) {
      record('pattern', 'review_cases', alerts(flow.pattern_trace_evidence.candidates));
    }
    for (const trace of flow.bound_native_traces) record('codeql', 'review_cases', alerts(trace.candidates));
    for (const pair of flow.changed_file_family_alerts ?? []) record('codeql', 'review_cases', alerts(pair.old.alerts));
    const completeBundles = new Set(flow.native_detector_inputs?.map(input => input.bundle_sha256));
    for (const pair of flow.outside_family_alert_changes ?? []) {
      if (completeBundles.has(pair.bundle_sha256)) record('codeql', 'review_cases', alerts(pair.old));
    }
    if (flow.php_detector_replay?.file_hit) record('php', 'review_cases',
      alerts(flow.php_detector_replay.review_alerts?.old?.alerts) ?? tuples(flow.php_detector_replay.hunk_findings));
  }
  return [...rows.values()].map(({ lane, rule, strict_cases, review_cases, fixed_hunk_residual_cases }) => ({
    lane, rule, strict_cases: strict_cases.size, review_cases: review_cases.size,
    fixed_hunk_residual_cases: fixed_hunk_residual_cases.size,
  })).sort((a, b) => a.lane.localeCompare(b.lane) || a.rule.localeCompare(b.rule));
}

function patternReviewAlerts(root, row, ruleFamilies) {
  const retained = {};
  requireProof(checkpointArtifactsIntact(root, row, retained), 'Pattern review capture differs: ' + row.ghsa);
  const families = new Set(familiesFor(row.cwes));
  return Object.fromEntries(['old', 'fixed'].map(side => {
    const inventory = new Map(row.file_coverage[side].map(file => [file.path, file]));
    const coverage = parseEngineCoverage(retained[side].native_report);
    const sources = new Map(row.source_packets[side].filter(packet => engineScanned(inventory.get(packet.path), packet)
      && coverage.scanned.has(packet.path) && !coverage.skipped.has(packet.path)
      && !coverage.problems.has(packet.path)).map(packet => [packet.path, packet.sha256]));
    const alerts = sarifFindings(json(retained[side].sarif), new Set(sources.keys()), undefined, undefined, true)
      .filter(({ rule, path, line }) => sources.has(path) && Number.isSafeInteger(line) && line > 0
        && Object.hasOwn(ruleFamilies, rule) && ruleFamilies[rule].length > 0)
      .map(finding => {
        const { rule, path, line, span, threads = [] } = finding;
        const traces = threads.flat().flatMap(thread => {
          const steps = verifiedTraceSteps(thread, finding);
          return steps && steps.every(step => sources.has(step.path))
            ? [steps.map(step => ({ ...step, source_sha256: sources.get(step.path) }))] : [];
        });
        return { rule, path, line, ...(span ? { span } : {}), source_sha256: sources.get(path),
          registered_family_match: ruleFamilies[rule].some(family => families.has(family)),
          ...(traces.length ? { traces } : {}) };
      });
    return [side, { sarif_sha256: row.captures[side].sarif.sha256,
      alerts: side === 'old' ? localizePatternReview(root, row, 'ecosystem', retained[side].source, alerts) : alerts }];
  }));
}

function replayPatternEvidence(pin, score, cases, policyRows) {
  if (!pin.traceRules) return null;
  const rules = readFileSync(pin.traceRules);
  requireProof(sha256(rules) === score.ruleset_sha256, 'Pattern trace rules digest mismatch');
  const rulesText = rules.toString('utf8'), metadata = requireRuleMetadata(rulesText);
  // Rebuild every submitted trace from its paired reports, source bytes and Git diff.
  const traced = score.cases.filter(row => row.anchored_trace_matches?.length);
  const root = dirname(realpathSync(pin.path));
  const replay = replayRegisteredCaptures({ ...score, cases: [...new Set([...traced, ...policyRows])] }, root,
    { cases: [...cases.values()] }, rulesText, metadata);
  const failed = new Set([...replay.invalid, ...replay.unreproduced]);
  requireProof(traced.every(row => !failed.has(row.ghsa)
    && ['old', 'fixed'].some(side => row.source_packets?.[side]?.length)),
  'Pattern traces did not replay: ' + [...failed].join(', '));
  const pairedPolicy = new Set(policyRows.filter(row => !failed.has(row.ghsa)).map(row => row.ghsa));
  const ruleFamilies = familiesByRule(metadata);
  const reviewAlerts = new Map(score.cases.filter(row => row.outcome === 'miss' && row.alerts_in_changed_files > 0
    && ['old', 'fixed'].every(side => patternCaptureState(row, side) === 'report_pinned'))
    .flatMap(row => {
      const alerts = patternReviewAlerts(root, row, ruleFamilies);
      return alerts.old.alerts.length ? [[row.ghsa, alerts]] : [];
    }));
  return { traced: new Set(traced.map(row => row.ghsa)), pairedPolicy, ruleFamilies, ruleMetadata: metadata, reviewAlerts };
}

function joinPatternScore(pin, manifestSha, casesSha, cases, referenceCases, observations, plans, cohortPins) {
  requireProof(typeof pin.path === 'string' && digest.test(pin.sha256), 'Pattern score path and SHA-256 are required');
  const bytes = readFileSync(pin.path);
  requireProof(sha256(bytes) === pin.sha256, 'Pattern score digest mismatch');
  const score = json(bytes);
  requireProof(score.schema === 'factory.recall-result.v1' && score.scope === 'ecosystem'
    && score.manifest_sha256 === manifestSha && score.manifest_cases_sha256 === casesSha
    && digest.test(score.ruleset_sha256) && digest.test(score.profile_sha256) && digest.test(score.engine?.executable_sha256)
    && Array.isArray(score.cases) && score.cases.length === cases.size && score.summary?.cases === cases.size,
  'Pattern score is for another registered cohort or lacks scanner pins');

  const inventory = score.pattern_rule_inventory;
  if (inventory !== undefined) {
    const ids = inventory?.ids;
    requireProof(Array.isArray(ids) && ids.length > 0 && ids.every((id, index) =>
      typeof id === 'string' && id.length && (index === 0 || ids[index - 1] < id))
      && caseDigest(ids) === inventory.sha256, 'Pattern rule inventory digest differs');
    requireProof(score.cases.every(row => ['old', 'fixed'].every(side => {
      const scan = row.scan_sides?.[side];
      return !scan?.report_sha256 || scan.failed_exit || scan.rule_inventory_sha256 === inventory.sha256;
    })), 'Pattern capture lacks the pinned rule inventory');
  }
  const pattern = new Map();
  const outcomes = new Map(), coverageGaps = new Map(), captureStates = new Map();
  for (const original of score.cases) {
    const row = pin.sha256 === cohortPins.reference_sha256 ? heldoutUnscoredRow(original) : original;
    const registered = cases.get(row.ghsa);
    requireProof(registered && !pattern.has(row.ghsa), 'Missing or duplicate registered pattern case');
    const metadata = Object.fromEntries(Object.keys(registered).map(key => [key, row[key]]));
    requireProof(caseDigest([metadata]) === caseDigest([registered])
      && inputFingerprint(row) === referenceCases.get(row.ghsa).input_sha256,
    'Pattern case input differs from registered evidence for ' + row.ghsa);
    const outcome = verifiedPatternOutcome(row);
    pattern.set(row.ghsa, row);
    outcomes.set(row.ghsa, outcome);
    const capture = { old: patternCaptureState(row, 'old'), fixed: patternCaptureState(row, 'fixed') };
    captureStates.set(row.ghsa, capture);
    coverageGaps.set(row.ghsa, patternCoverageGap(row, capture));
  }
  const hunkHits = [...outcomes.values()].filter(outcome => outcome === 'hit').length;
  const fileHits = [...pattern].filter(([id, row]) => searchedFileHit(row, outcomes.get(id))).length;
  requireProof(score.summary.hunk_hits === hunkHits && score.summary.file_hits === fileHits,
    'Pattern hit count differs');
  const policyRows = score.scanner_path_policy ? [...pattern.values()].filter(row =>
    outcomes.get(row.ghsa) === 'miss' && coverageGaps.get(row.ghsa)
      && !patternCoverageGap(row, captureStates.get(row.ghsa), true)) : [];
  const patternProof = replayPatternEvidence(pin, score, cases, policyRows);
  const traceReplays = patternProof?.traced;
  const dispositions = observations.map(native => {
    const row = pattern.get(native.advisory), outcome = outcomes.get(native.advisory);
    const evidence = (native.arms ?? [native]).map(arm => {
      const extraction_complete = arm.native_coverage.old.complete && arm.native_coverage.fixed.complete;
      return { arm, extraction_complete, disposition: nativeDisposition(arm, row, outcome, extraction_complete, coverageGaps.get(native.advisory)) };
    });
    const selected = evidence.find(item => item.disposition === 'eligible')
      ?? evidence.find(item => item.arm.hunk_hit && item.extraction_complete)
      ?? evidence.find(item => item.arm.hunk_hit)
      ?? evidence.find(item => item.disposition === 'fixed_side_residual')
      ?? evidence.find(item => item.disposition === 'native_miss') ?? evidence[0];
    const disposition = joinedDisposition(selected, native, evidence,
      outcome === 'miss' && !coverageGaps.get(native.advisory));
    const complete = selected.extraction_complete ? selected : evidence.find(item => item.extraction_complete);
    return { advisory: native.advisory, input_sha256: native.input_sha256, pattern_outcome: outcome,
      pattern_file_hit: searchedFileHit(row, outcome), native_hunk_hit: native.hunk_hit, native_file_hit: native.file_hit,
      native_extraction_complete: Boolean(complete), disposition,
      complete_native_bundle_sha256: complete?.arm.native_bundle_sha256 ?? null,
      selected_native_bundle_sha256: selected.arm.native_bundle_sha256,
      arm_dispositions: evidence.map(({ arm, extraction_complete, disposition }) =>
        ({ ...arm.detector_arm, native_bundle_sha256: arm.native_bundle_sha256,
          native_family_alerts: arm.native_family_alerts, extraction_complete, disposition })) };
  });
  const additions = dispositions.filter(row => row.disposition === 'eligible').length;
  const scannable = pin.scannable && scannableRoutes(pin.scannable, score, cases, pattern, patternProof);
  const { routes: phpFollowUpRoutes, phpCases, combined: phpExtraction } =
    joinedPhpEvidence(pin, manifestSha, cases, pattern, referenceCases);
  const nativeByCase = new Map(dispositions.map(row => [row.advisory, row]));
  for (const [advisory, php] of phpCases) {
    const native = nativeByCase.get(advisory);
    php.strict = outcomes.get(advisory) === 'miss' && !coverageGaps.get(advisory)
      && !pattern.get(advisory).fix_side_residual.length && php.detection.paired_hunk_coverage === true
      && !php.detection.fixed_hunk_residuals.length
      && !['eligible', 'fixed_side_residual', 'native_alert_locations_unresolved'].includes(native?.disposition);
  }
  const shared_strict_evidence = sharedStrictEvidence(pattern, outcomes, coverageGaps, dispositions, observations, phpCases);
  const repeatedEvidence = shared_strict_evidence.reduce((sum, group) => sum + group.advisories.length - 1, 0);
  const registeredEvidence = caseEvidence(pattern, outcomes, coverageGaps, captureStates, referenceCases, observations, dispositions,
    pendingEvidence(pattern, outcomes, coverageGaps, referenceCases, dispositions, observations, plans ?? [],
      phpFollowUpRoutes, phpCases, patternProof),
    { ...cohortPins, pattern_score_sha256: pin.sha256, pattern_rules_sha256: score.ruleset_sha256,
      pattern_profile_sha256: score.profile_sha256, pattern_executable_sha256: score.engine.executable_sha256 },
    scannable, pin.scannable?.sha256, patternProof, phpCases);
  const traceOnly = traceReplays && registeredEvidence.filter(row =>
    !row.layers.at(-1).counted_in_strict_recall && outcomes.get(row.advisory) === 'miss'
      && row.layers[2].pattern_trace_evidence?.candidates.some(trace =>
        trace.anchor.on_deleted_line === true && trace.fixed_sink_residual === false)
      && row.layers[3].pattern_hunk_residuals === 0).map(row => row.advisory);
  const phpAdditions = [...phpCases.values()].filter(php => php.strict).length;
  const combinedHits = registeredEvidence.filter(row => row.layers.at(-1).counted_in_strict_recall).length;
  const nativeHunks = new Set(dispositions.filter(row => row.native_hunk_hit).map(row => row.advisory));
  const nativeFiles = new Set(dispositions.filter(row => row.native_file_hit).map(row => row.advisory));
  for (const [advisory, { detection }] of phpCases) {
    if (detection.hunk_hit) nativeHunks.add(advisory);
    if (detection.file_hit) nativeFiles.add(advisory);
  }
  const newHunkHits = [...nativeHunks].filter(advisory => outcomes.get(advisory) !== 'hit').length;
  const newFileHits = [...nativeFiles].filter(advisory => !searchedFileHit(pattern.get(advisory), outcomes.get(advisory))).length;
  return { scope: 'supplemental paired comparison', pattern_score_sha256: pin.sha256,
    ...(inventory ? { pattern_rule_inventory: inventory } : {}),
    ...(traceReplays ? { pattern_trace_replay: { replayed_cases: traceReplays.size, off_hunk_advisories: traceOnly } } : {}),
    ...(phpExtraction ? { php_source_extraction: phpExtraction, eligible_php_additions: phpAdditions } : {}),
    pattern_hunk_hits: hunkHits, pattern_file_hits: fileHits,
    verified_pattern_cases: pattern.size, verified_native_pairs: dispositions.length,
    native_extraction_complete_pairs: dispositions.filter(row => row.native_extraction_complete).length,
    observed_union_hunk_hits: hunkHits + newHunkHits, observed_union_file_hits: fileHits + newFileHits,
    eligible_native_additions: additions, combined_hunk_hits: combinedHits,
    distinct_strict_evidence_hits: combinedHits - repeatedEvidence, shared_strict_evidence, cases: dispositions,
    rule_evidence: ruleEvidence(pattern, dispositions, observations, registeredEvidence),
    follow_up: registerUnresolvedCases(registeredEvidence, outcomes), case_evidence: registeredEvidence };
}

function heldoutPatternReference(score, manifest, bundle) {
  requireProof(manifest.schema === 'factory.recall-heldout.v1' && score.scope === 'ecosystem'
    && digest.test(score.ruleset_sha256) && digest.test(score.profile_sha256)
    && digest.test(score.engine?.executable_sha256) && digest.test(score.pattern_rule_inventory?.sha256),
  'Held-out native reference requires the fingerprinted pattern score and rule inventory');
  const rows = new Map(manifest.cases.map(row => [row.ghsa, row]));
  const cases = score.cases.map(row => {
    const registered = rows.get(row.ghsa);
    requireProof(registered && Object.keys(registered).every(key => caseDigest([row[key]]) === caseDigest([registered[key]])),
      'Held-out reference case differs from the registered metadata');
    return { advisory: row.ghsa, after: outcomeOf(row), input_sha256: inputFingerprint(row) };
  });
  return { cases, candidate: { registered: score.summary?.cases, hunk_hits: score.summary?.hunk_hits },
    pattern_score_sha256: bundle.reference.sha256 };
}

function readPairRegistry(root, bundle) {
  const manifest = json(artifact(root, bundle.manifest));
  const manifestDigest = validateRecallManifest(manifest);
  const input = json(artifact(root, bundle.reference));
  requireProof(['factory.recall-exposed-run-readback.v1', 'factory.recall-result.v1'].includes(input.schema)
    && input.manifest_sha256 === bundle.manifest.sha256 && input.manifest_cases_sha256 === manifestDigest
    && input.cases?.length === manifest.cases.length, 'Reference is for another registered cohort');
  const reference = input.schema === 'factory.recall-result.v1' ? heldoutPatternReference(input, manifest, bundle) : input;

  const cases = new Map(manifest.cases.map(row => [row.ghsa, row]));
  const referenceCases = new Map(reference.cases.map(row => [row.advisory, row]));
  requireProof(referenceCases.size === cases.size && [...cases.keys()].every(id => referenceCases.has(id))
    && reference.candidate?.registered === cases.size
    && reference.candidate.hunk_hits === reference.cases.filter(row => row.after === 'hit').length,
    'Reference case inventory or hit count differs');
  return { manifest, manifestDigest, reference, cases, referenceCases };
}

function verifiedPairInput(row, { root, cases, referenceCases }) {
  const registered = cases.get(row.advisory);
  const before = referenceCases.get(row.advisory);
  requireProof(registered && before, 'CodeQL advisory is absent from the registered cohort');
  const prepared = json(artifact(root, row.prepared));
  requireProof(prepared.status === 'ready' && prepared.case_sha256 === caseDigest([registered])
    && prepared.revisions?.fixed === registered.fix && revision.test(prepared.revisions.old),
    'Prepared case revision or registry differs for ' + row.advisory);
  const input = { ghsa: row.advisory, revisions: prepared.revisions, source_packets: prepared.source_packets,
    diff_sha256: prepared.diff_sha256, changed_files_sha256: prepared.changed_files_sha256 };
  requireProof(inputFingerprint(input) === before.input_sha256,
    'Prepared case bytes differ from the reference for ' + row.advisory);
  const preparedDir = dirname(row.prepared.path);
  const patch = artifact(root, { path: join(preparedDir, 'diff.patch'), sha256: input.diff_sha256 });
  const changes = changedFiles(artifact(root, { path: join(preparedDir, 'changes.z'), sha256: input.changed_files_sha256 }));
  return { registered, before, input, patch, changes };
}

function scorePreparedPair(row, context) {
  const { root, policies, engineVersion, archives } = context;
  const { registered, before, input, patch, changes } = verifiedPairInput(row, context);
  const families = familiesFor(registered.cwes);
  const policy = policies ? policies.get(registered.ecosystem) : { queries: [queryBinding(root, row.query_id, row.query)] };
  requireProof(policy, 'No registered CodeQL ecosystem policy for ' + row.advisory);
  if (!policies) {
    requireProof(policy.queries[0].families.some(family => families.includes(family)),
      'CodeQL query family differs for ' + row.advisory);
  }
  const extractionId = extractionDiagnostics.get(registered.ecosystem);
  const old = nativeCapture(root, row.old, 'old', input, engineVersion, policy, extractionId);
  const fixed = nativeCapture(root, row.fixed, 'fixed', input, engineVersion, policy, extractionId);
  const mapperContext = registered.ecosystem === 'Maven' && families.includes('sql');
  const extensions = scopeExtensions(registered.ecosystem, 'scannable');
  const contexts = changes.filter(({ path, status }) => status !== 'T' && relativeEntry(path)
    && contextualSource.test(path) && !isTestPath(path) && !extensions.some(ext => path.endsWith('.' + ext)));
  for (const [capture, absent] of [[old, 'A'], [fixed, 'D']]) {
    const { archive } = capture;
    archive.java_sql_context = mapperContext;
    archive.contexts = [...new Set(contexts.filter(({ status }) => status !== absent).map(({ path }) => path))].sort();
    archives.push(archive);
  }

  const editedLines = {};
  const hunks = parseHunks(patch.toString('utf8'), scopeExtensions(registered.ecosystem), editedLines);
  const rules = Object.fromEntries(policy.queries.map(query => [query.id, query.families]));
  const familyAlerts = collectFamilyAlerts(old, fixed, families, rules, changes, hunks, editedLines.deleted);
  if (familyAlerts.needsAlternatePairProof && !familyAlerts.old.total && familyAlerts.alternate.length) {
    fixed.archive.references = [...new Set([...fixed.archive.references,
      ...familyAlerts.alternate.map(({ row }) => row.path)])].sort();
  }
  const score = scoreCase({ families, hunks, editedLines, oldFindings: old.findings, newFindings: fixed.findings, rules });
  const anchored = anchoredTraceMatches({ oldFindings: old.findings, newFindings: fixed.findings,
    flows: old.flows, hunks, families, rules, deletedLines: editedLines.deleted });
  return { advisory: row.advisory, reference: before.after, input_sha256: before.input_sha256,
    ...(policies ? { queries_sha256: policy.queriesSha256 } : { query_id: row.query_id }),
    detector_arm: { engine: 'codeql', ecosystem: registered.ecosystem,
      ...(policy.planSha256 ? { plan_sha256: policy.planSha256 } : {}),
      source_extensions: scopeExtensions(registered.ecosystem),
      query_ids: policy.queries.map(query => query.id).sort(),
      case_family_queries: Object.fromEntries(families.flatMap(family => {
        const ids = policy.queries.filter(query => query.families.includes(family)).map(query => query.id).sort();
        return ids.length ? [[family, ids]] : [];
      })),
      families: [...new Set(policy.queries.flatMap(query => query.families))].sort() },
    hunk_hit: score.hunk_hit,
    file_hit: score.file_hit,
    trace_hit: score.trace_hit, matched_hunk_families: score.matched_hunk_families,
    hunk_matches: score.hunk_findings, fixed_hunk_matches: score.fix_side_residual,
    ...(score.hunk_spans ? { hunk_spans: score.hunk_spans } : {}),
    ...(score.fix_side_residual_spans ? { fix_side_residual_spans: score.fix_side_residual_spans } : {}),
    ...(anchored.length ? { anchored_trace_matches: anchored, [pendingTraceSinks]: {
      paths: new Map(anchored.map(({ sink }) => [sink.path, hunks[sink.path]?.new_path ?? sink.path])),
      findings: fixed.findings, unresolved: fixed.locationsUnresolved,
    } } : {}),
    cross_file_trace_matches: anchored.filter(match => !Object.hasOwn(hunks, match.sink.path))
      .map(match => ({ ...match, sink: { path: match.sink.path, line: match.sink.line } })),
    deleted_line_hit: score.edited_lines.deleted_line_hit, fixed_hunk_residuals: score.fix_side_residual.length,
    ...(mapperContext ? { [pendingMapperEdits]: editedLines } : {}),
    [pendingFamilyAlerts]: familyAlerts,
    native_alerts: { old: old.findings.length, fixed: fixed.findings.length },
    native_coverage: { old: old.coverage, fixed: fixed.coverage },
    fingerprints: { old: old.fingerprints, fixed: fixed.fingerprints },
    packets: { old: old.archive.packets.length, fixed: fixed.archive.packets.length } };
}

function reuseCapture(row, captured, context) {
  const source = captured.get(row.capture_reused_from);
  requireProof(context.policies && source && !Object.hasOwn(row, 'old') && !Object.hasOwn(row, 'fixed'),
    'Capture reuse requires a directly captured pair in the same registered plan');
  const { registered, before, input } = verifiedPairInput(row, context);
  const original = context.cases.get(source.advisory);
  requireProof(registered.repository === original.repository && registered.ecosystem === original.ecosystem
    && caseDigest(familiesFor(registered.cwes)) === caseDigest(familiesFor(original.cwes)),
  'Capture reuse repository, ecosystem or scored families differ for ' + row.advisory);
  requireProof(inputFingerprint({ ...input, ghsa: source.advisory }) === source.input_sha256,
    'Capture reuse source inputs differ for ' + row.advisory);
  return { ...source, advisory: row.advisory, reference: before.after, input_sha256: before.input_sha256,
    capture_reused_from: source.advisory };
}

function verifySourceArchives(groups) {
  const workers = process.platform === 'win32' && availableParallelism() >= 16 ? '8' : '4';
  const verified = spawnSync(process.env.CF_RECALL_PYTHON ?? 'python',
    ['-I', '-c', archiveVerifier, fileURLToPath(new URL('..', import.meta.url)), workers],
    { input: JSON.stringify(groups), encoding: 'utf8', windowsHide: true, maxBuffer: 32 * 1024 * 1024 });
  // Retain the per-bundle limit when a combined response exceeds it.
  if (verified.error?.code === 'ENOBUFS' && groups.length > 1) {
    return groups.flatMap(group => verifySourceArchives([group]));
  }
  if (verified.error) throw verified.error;
  requireProof(verified.status === 0, 'Source archive verification failed: ' + verified.stderr.trim());
  return json(Buffer.from(verified.stdout, 'utf8'));
}

function bindTraceCandidates(anchors, fixed, sources) {
  const sinks = new Map();
  const fixedPaths = new Set(fixed.paths.values());
  for (const [index, { rule, path, line, span }] of fixed.findings.entries()) {
    if (!fixedPaths.has(path)) continue;
    const key = JSON.stringify([rule, path]);
    if (!sinks.has(key)) sinks.set(key, []);
    const sha256 = sources.fixed.get(path)?.sha256;
    sinks.get(key).push({ path, line, span: span ?? null, sha256: sha256 ?? null,
      location_verified: Boolean(sha256 && !fixed.unresolved[index]) });
  }
  return anchors.map(match => ({
    ...match,
    old_sources: match.source_paths.map(path => ({ path, sha256: sources.old.get(path).sha256 })),
    fixed_sinks: sinks.get(JSON.stringify([match.rule, fixed.paths.get(match.sink.path)])) ?? [],
  }));
}

function pairMapperBindings(old, fixed, edited) {
  const key = ({ namespace, statement, parameter, interface: source, mapper }) =>
    JSON.stringify([namespace, statement, parameter, source.path, mapper.path]);
  const fixedByKey = new Map(fixed.map(entry => [key(entry), entry]));
  const bind = (entry, lines) => {
    if (!entry || !lines) return entry ?? null;
    const source = entry.interface;
    return { ...entry, interface: { ...source, on_edited_line: lines.get(source.path)?.has(source.line) ?? false } };
  };
  return old.filter(entry => entry.binding === 'raw_in_list').map(entry =>
    ({ old: bind(entry, edited?.deleted), fixed: bind(fixedByKey.get(key(entry)), edited?.added) }));
}

function bindTraceSources(observations, bindings) {
  for (const row of observations) {
    const sourcesBySide = {};
    for (const side of ['old', 'fixed']) {
      const { sources, bom_reconstructions: bom, context_sources = [] } = bindings[row.advisory + '/' + side] ?? {};
      requireProof(Array.isArray(sources), 'Missing trace-source verification for ' + row.advisory + '/' + side);
      sourcesBySide[side] = new Map(sources.map(source => [source.path, source]));
      const states = {};
      for (const source of sources) states[source.state] = (states[source.state] ?? 0) + 1;
      Object.assign(row.fingerprints[side], { trace_sources_sha256: caseDigest(sources), trace_source_states: states });
      if (bom.length) row.fingerprints[side].csharp_utf8_bom_reconstructions = bom;
      // Archive-bound bytes can be handed to review without asserting parser or detector coverage.
      const retained = context_sources.filter(source => source.sha256).map(({ path, sha256 }) => ({ path, sha256 }));
      if (retained.length) row.fingerprints[side].context_sources = retained;
    }
    if (row.native_coverage.old.complete && row.native_coverage.fixed.complete) {
      const old = bindings[row.advisory + '/old'].sql_mapper_bindings ?? [];
      const fixed = bindings[row.advisory + '/fixed'].sql_mapper_bindings ?? [];
      const handoffs = pairMapperBindings(old, fixed, row[pendingMapperEdits]);
      if (handoffs.length) row.sql_mapper_handoffs = handoffs;
    }
    delete row[pendingMapperEdits];
    row.native_family_alerts = summarizeFamilyAlerts(row[pendingFamilyAlerts], sourcesBySide,
      row.native_coverage.old.complete && row.native_coverage.fixed.complete);
    delete row[pendingFamilyAlerts];
    const verifiedTrace = match => sourcesBySide.old.get(match.anchor.path)?.state === 'packet_verified'
      && match.source_paths.every(path => ['packet_verified', 'archive_verified'].includes(sourcesBySide.old.get(path)?.state));
    const anchors = row.anchored_trace_matches?.filter(verifiedTrace);
    if (anchors?.length) {
      row.anchored_trace_matches = anchors;
      row.bound_trace_candidates = bindTraceCandidates(anchors, row[pendingTraceSinks], sourcesBySide);
    } else delete row.anchored_trace_matches;
    delete row[pendingTraceSinks];
    row.cross_file_trace_matches = row.cross_file_trace_matches.filter(verifiedTrace);
  }
}

function scheduledCoverage(plan, policies, manifest, observations) {
  const cohortCoverage = {};
  if (policies) {
    const observed = new Set(observations.map(row => row.advisory));
    const eligible = manifest.cases.filter(row => policies.has(row.ecosystem));
    cohortCoverage.plan_sha256 = plan.sha256;
    Object.defineProperty(cohortCoverage, scheduledQueryIds, {
      value: new Map([...policies].map(([ecosystem, policy]) => [ecosystem, policy.queries.map(query => query.id)])),
    });
    cohortCoverage.planned_cases = eligible.length;
    cohortCoverage.unobserved_advisories = eligible.filter(row => !observed.has(row.ghsa)).map(row => row.ghsa);
    cohortCoverage.unsupported_advisories = manifest.cases.filter(row => !policies.has(row.ecosystem)).map(row => row.ghsa);
    cohortCoverage.uncovered_advisory_families = eligible.flatMap(row => {
      const unsupported = familiesFor(row.cwes).filter(family => !policies.get(row.ecosystem).families.has(family));
      return unsupported.length ? [{ advisory: row.ghsa, families: unsupported }] : [];
    });
  }
  return cohortCoverage;
}

function preparePairBundle(root, bundle) {
  requireProof([FORMAT, PLAN_BUNDLE].includes(bundle.schema) && typeof bundle.engine_version === 'string'
    && Array.isArray(bundle.cases) && bundle.cases.length > 0, 'Invalid paired CodeQL bundle');
  const registry = readPairRegistry(root, bundle);
  const { manifest, cases, referenceCases } = registry;
  requireProof(new Set(bundle.cases.map(row => row.advisory)).size === bundle.cases.length,
    'Duplicate CodeQL advisory pair');
  const policies = bundle.schema === PLAN_BUNDLE ? registeredPolicies(root, bundle, manifest) : null;

  const archives = [];
  const context = { root, cases, referenceCases, policies, engineVersion: bundle.engine_version, archives };
  const captured = new Map(bundle.cases.filter(row => !Object.hasOwn(row, 'capture_reused_from'))
    .map(row => [row.advisory, scorePreparedPair(row, context)]));
  return { archives, complete(bindings) {
    bindTraceSources(captured.values(), bindings);
    const observations = bundle.cases.map(row => captured.get(row.advisory) ?? reuseCapture(row, captured, context));
    return { registry, observations, scope: policies ? 'registered-codeql-plan' : 'supplemental',
      coverage: scheduledCoverage(bundle.plan, policies, manifest, observations) };
  } };
}

function verifyPairBundles(lanes) {
  const prepared = lanes.map(({ root, input }) => preparePairBundle(root, input));
  const bindings = verifySourceArchives(prepared.map(lane => lane.archives));
  requireProof(Array.isArray(bindings) && bindings.length === prepared.length, 'Missing archive verification group');
  return prepared.map((lane, index) => lane.complete(bindings[index]));
}

function summarizeVerifiedPairs(bundle, registry, observations, patternPin, plans, cohortPins) {
  const { manifestDigest, reference, cases, referenceCases } = registry;
  requireProof(!reference.pattern_score_sha256 || patternPin?.sha256 === reference.pattern_score_sha256,
    'Held-out paired scoring requires the exact reference pattern score and observer handoff');
  const patternJoin = patternPin && joinPatternScore(
    patternPin, bundle.manifest.sha256, manifestDigest, cases, referenceCases, observations, plans, cohortPins);
  const reused = observations.filter(row => (row.arms ?? [row])
    .every(arm => Object.hasOwn(arm, 'capture_reused_from'))).length;
  return { ...(patternJoin ? { pattern_join: patternJoin } : {}),
    reference_sha256: bundle.reference.sha256, registered_cases: cases.size, reference_hunk_hits: reference.candidate.hunk_hits,
    scored_pairs: observations.length, captured_pairs: observations.length - reused, reused_capture_pairs: reused,
    strict_hunk_hits: observations.filter(row => row.hunk_hit).length,
    changed_file_hits: observations.filter(row => row.file_hit).length,
    cross_file_trace_hits: observations.filter(row => row.cross_file_trace_matches.length > 0).length,
    strict_hits_on_reference_misses: observations.filter(row => row.reference === 'miss' && row.hunk_hit).length,
    deleted_line_hits: observations.filter(row => row.deleted_line_hit).length,
    fixed_hunk_residuals: observations.reduce((sum, row) => sum + row.fixed_hunk_residuals, 0), cases: observations };
}

function mergeVerifiedArms(observations) {
  return [...Map.groupBy(observations, row => row.advisory)].map(([advisory, arms]) => {
    const { input_sha256, reference } = arms[0];
    const queries = arms.flatMap(arm => arm.detector_arm.query_ids);
    requireProof(arms.every(arm => arm.input_sha256 === input_sha256 && arm.reference === reference)
      && queries.length === new Set(queries).size, 'Detector arms have different cases or overlapping query IDs');
    const hit = field => arms.some(arm => arm[field]);
    const anchors = arms.flatMap(arm => arm.anchored_trace_matches ?? []);
    return { advisory, input_sha256, reference, arms, hunk_hit: hit('hunk_hit'),
      ...(anchors.length ? { anchored_trace_matches: anchors } : {}),
      file_hit: hit('file_hit'), trace_hit: hit('trace_hit'), deleted_line_hit: hit('deleted_line_hit'),
      matched_hunk_families: [...new Set(arms.flatMap(arm => arm.matched_hunk_families))].sort(),
      cross_file_trace_matches: arms.flatMap(arm => arm.cross_file_trace_matches),
      fixed_hunk_residuals: arms.reduce((sum, arm) => sum + arm.fixed_hunk_residuals, 0) };
  });
}

function scoreCohortBundle(root, bytes, bundle, patternPin) {
  requireProof(Array.isArray(bundle.bundles) && bundle.bundles.length > 0
    && new Set(bundle.bundles.map(pin => pin?.sha256)).size === bundle.bundles.length, 'Missing or duplicate cohort bundle pins');
  const lanes = bundle.bundles.map(pin => {
    const path = boundPath(root, pin);
    return { pin, input: json(readPinnedArtifact(path, pin)), root: dirname(path) };
  });
  const first = lanes[0].input;
  requireProof(lanes.every(({ input }) => input.manifest?.sha256 === first.manifest?.sha256
    && input.reference?.sha256 === first.reference?.sha256 && input.engine_version === first.engine_version),
  'Cohort bundles use different registry, reference or engine pins');

  const verified = verifyPairBundles(lanes);
  const captures = verified.flatMap(({ observations }, index) =>
    observations.map(row => ({ ...row, native_bundle_sha256: lanes[index].pin.sha256 })));
  const grouped = bundle.schema === ARM_COHORT;
  const observations = grouped ? mergeVerifiedArms(captures) : captures;
  const covered = new Set(observations.map(row => row.advisory));
  requireProof(covered.size === observations.length, 'Duplicate CodeQL advisory across cohort bundles');
  const { registry } = verified[0];
  const cohortSha = sha256(bytes);
  return { schema: grouped ? 'factory.recall-codeql-cohort-score.v2' : 'factory.recall-codeql-cohort-score.v1',
    scope: 'verified paired native cohort', ...(grouped ? { scored_arm_pairs: captures.length } : {}),
    input_sha256: cohortSha, manifest_sha256: first.manifest.sha256, engine_version: first.engine_version,
    bundles: verified.map((lane, index) => ({ ...lanes[index].pin, scope: lane.scope,
      scored_pairs: lane.observations.length, ...lane.coverage })),
    unscored_advisories: [...registry.cases.keys()].filter(id => !covered.has(id)),
    ...summarizeVerifiedPairs(first, registry, observations, patternPin, grouped
      ? verified.map(lane => lane.coverage).filter(coverage => coverage.plan_sha256) : undefined,
    { cohort_sha256: cohortSha, manifest_sha256: first.manifest.sha256, reference_sha256: first.reference.sha256 }) };
}

export function scoreCodeqlPairs(bundlePath, patternPin = null) {
  const bytes = readFileSync(bundlePath);
  const root = realpathSync(dirname(bundlePath));
  const bundle = json(bytes);
  if ([COHORT_BUNDLE, ARM_COHORT].includes(bundle.schema)) return scoreCohortBundle(root, bytes, bundle, patternPin);
  const [{ registry, observations, scope, coverage }] = verifyPairBundles([{ root, input: bundle }]);
  const inputSha = sha256(bytes);
  for (const row of observations) row.native_bundle_sha256 = inputSha;
  return { schema: 'factory.recall-codeql-pair-score.v1', scope, input_sha256: inputSha,
    manifest_sha256: bundle.manifest.sha256, ...coverage,
    ...summarizeVerifiedPairs(bundle, registry, observations, patternPin, coverage.plan_sha256 ? [coverage] : [],
      { cohort_sha256: inputSha, manifest_sha256: bundle.manifest.sha256, reference_sha256: bundle.reference.sha256 }) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [bundle, out, ...extra] = process.argv.slice(2);
    const archiveArgs = extra.at(-3) === '--archive-context' ? extra.splice(-3) : null;
    const gitArgs = extra.at(-3) === '--git-context' ? extra.splice(-3) : null;
    const customObservationsOut = extra.at(-2) === '--observations-out' ? extra.splice(-2)[1] : null;
    const priorArgs = extra.at(-4) === '--prior-observations' ? extra.splice(-4) : null;
    requireProof([archiveArgs, gitArgs].every(args => !args || digest.test(args[2]))
      && (!priorArgs || (priorArgs[2] === '--prior-observations-sha256' && digest.test(priorArgs[3]))),
    'Observer inputs require SHA-256 fingerprints');
    const extractionArgs = extra.at(-4) === '--php-extraction' ? extra.splice(-4) : null;
    const phpExtraction = extractionArgs && { path: extractionArgs[1], sha256: extractionArgs[3] };
    requireProof(!extractionArgs || (extractionArgs[2] === '--php-extraction-sha256' && digest.test(phpExtraction.sha256)
      && extra.length), 'PHP extraction bundle requires a SHA-256 and pattern score');
    const phpArgs = extra.at(-4) === '--php-native-plan' ? extra.splice(-4) : null;
    const phpNativePlan = phpArgs && { path: phpArgs[1], sha256: phpArgs[3] };
    requireProof(!phpArgs || (phpArgs[2] === '--php-native-plan-sha256' && digest.test(phpNativePlan.sha256)
      && extra.length), 'PHP native plan requires a SHA-256 and pattern score');
    const traceRules = extra.at(-2) === '--pattern-trace-rules' ? extra.splice(-2)[1] : null;
    const [flag, path, hashFlag, patternSha256, scannableFlag, scannablePath, scannableHashFlag, scannableSha256] = extra;
    const validScannable = extra.length === 8 && scannableFlag === '--scannable-score'
      && scannableHashFlag === '--scannable-score-sha256' && digest.test(scannableSha256);
    requireProof(bundle && out && (!extra.length && !traceRules || ((extra.length === 4 || validScannable)
      && flag === '--pattern-score' && hashFlag === '--pattern-score-sha256')),
    'Usage: node scripts/recall_codeql_pairs.mjs BUNDLE OUTPUT [--pattern-score FILE --pattern-score-sha256 HEX'
      + ' [--scannable-score FILE --scannable-score-sha256 HEX] [--pattern-trace-rules FILE] [--php-native-plan FILE --php-native-plan-sha256 HEX] [--php-extraction FILE --php-extraction-sha256 HEX]];'
       + ' Paired scoring always emits observations. Use [--prior-observations FILE --prior-observations-sha256 HEX]'
       + ' [--observations-out FILE] [--git-context RECEIPT SHA256] [--archive-context RECEIPT SHA256].'
       + ' PHP extraction accepts one bundle or a cohort of independently pinned plans and bundles.'
       + ' Use pinned rules for trace replay and supplemental CWE attribution, and keep captures beside each score.');
    const paired = extra.length > 0;
    requireProof(paired || !(customObservationsOut || priorArgs || gitArgs || archiveArgs),
      'Observations require a paired pattern score');
    const observationsOut = paired ? customObservationsOut ?? out + '.observations.json' : null;
    requireProof(!observationsOut || resolve(out) !== resolve(observationsOut),
      'Observations require a separate output');
    requireProof(!existsSync(out) && (!observationsOut || !existsSync(observationsOut)), 'Score or observations output already exists');
    const prior = priorArgs && json(readPinnedArtifact(priorArgs[1], { path: priorArgs[1], sha256: priorArgs[3] }));
    const scannable = validScannable ? { path: scannablePath, sha256: scannableSha256 } : null;
    const receipt = scoreCodeqlPairs(bundle, extra.length
      ? { path, sha256: patternSha256, scannable, traceRules, phpNativePlan, phpExtraction } : null);
    const context = observationsOut && loadRecallReviewContext(receipt, {
      git: gitArgs && { path: gitArgs[1], sha256: gitArgs[2], patternPath: path },
      archive: archiveArgs && { path: archiveArgs[1], sha256: archiveArgs[2] },
    });
    const bytes = JSON.stringify(receipt, null, 2) + '\n';
    const staging = mkdtempSync(join(dirname(resolve(out)), '.recall-score-'));
    const stagedScore = join(staging, 'score.json');
    try {
      writeFileSync(stagedScore, bytes, { flag: 'wx' });
      if (observationsOut) writeRecallObservations(observationsOut, receipt, sha256(bytes), { ...context, prior });
      try {
        // Publish the complete score exclusively after the observer receipt succeeds.
        linkSync(stagedScore, out);
      } catch (error) {
        if (observationsOut) unlinkSync(observationsOut);
        throw error;
      }
    } finally {
      rmSync(stagedScore, { force: true });
      rmdirSync(staging);
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
