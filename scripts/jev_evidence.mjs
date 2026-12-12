// Candidate-bound evidence validators; no provider or release authority.
import { lstat, realpath } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';

const encode = value => JSON.stringify(value);
const HASH = /^[a-f0-9]{64}$/i;
const REVISION = /^[a-f0-9]{40}$/i;
// Lexical intake only; captured sources still require physical containment and exact hashes.
const SAFE_RELPATH = { test: value => typeof value === 'string' && value.length > 0
  && value.length <= 512 && Buffer.byteLength(value, 'utf8') <= 512
  && !/[\\:\p{Cc}\p{Cs}]/u.test(value)
  && value.split('/').every(part => part !== '' && part !== '.' && part !== '..' && !/[. ]$/.test(part)) };
const SECRET_KEY = /(?:secret|token|password|credential|private[_-]?key|authorization|api[_-]?key|raw[_-]?value)/i;
const SECRET_VALUE = /(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b)/;
const ACTIONABILITY_SLOTS = {
  input_origin: 'known', sink_behavior: 'known', callers: 'resolved',
  trust_boundary: 'known', counterevidence: 'reviewed',
};

/** Bind one isolated validator instance to its required evidence services. */
export function createEvidenceValidators({ requireValue, object, sha, TrialError, readBounded }) {
  const dependencies = { requireValue, object, sha, TrialError, readBounded };
  const EVIDENCE_PROFILES = new Set(['static', 'secrets', 'configuration', 'dependencies', 'runtime', 'fuzz', 'security_actionability']);
  return { EVIDENCE_PROFILES, validateEvidenceReviewCases: validateEvidenceReviewCases.bind(null, dependencies), validateTestOracleCases: validateTestOracleCases.bind(null, dependencies), verifySourceBindings: verifySourceBindings.bind(null, dependencies), validateNoRawSecrets: validateNoRawSecrets.bind(null, dependencies), validateActionabilityState: validateActionabilityState.bind(null, dependencies) };
}

const validSpan = row => Number.isInteger(row.start_line) && row.start_line > 0
  && Number.isInteger(row.end_line) && row.end_line >= row.start_line;

function validateBoundArtifact(dependencies, artifact, candidate) {
  const { requireValue, object, sha } = dependencies;
  requireValue(object(artifact) && typeof artifact.kind === 'string'
    && typeof artifact.path === 'string' && SAFE_RELPATH.test(artifact.path) && typeof artifact.content === 'string'
    && HASH.test(artifact.sha256) && artifact.sha256.toLowerCase() === sha(Buffer.from(artifact.content, 'utf8'))
    && artifact.candidate_commit === candidate.commit
    && artifact.candidate_sha256 === candidate.sha256,
  'invalid_review_artifact_binding');
  if (artifact.kind === 'source_excerpt') {
    const bound = artifact.source_binding;
    requireValue(object(bound) && Object.keys(bound).every(key =>
      ['path', 'sha256', 'start_line', 'end_line'].includes(key))
      && SAFE_RELPATH.test(bound.path) && HASH.test(bound.sha256)
      && validSpan(bound),
    'invalid_source_binding');
  } else requireValue(artifact.source_binding === undefined, 'invalid_source_binding');
}

async function readCapturedSource(dependencies, root, descriptor) {
  const { requireValue, object, readBounded, sha, TrialError } = dependencies;
  requireValue(object(descriptor) && typeof descriptor.path === 'string'
    && SAFE_RELPATH.test(descriptor.path) && HASH.test(descriptor.sha256), 'invalid_source_binding');
  let path = await realpath(root);
  try {
    for (const component of descriptor.path.split('/')) {
      requireValue(component && component !== '.', 'source_path_invalid');
      path = resolve(path, component);
      requireValue(!(await lstat(path)).isSymbolicLink(), 'source_path_invalid');
    }
    const suffix = relative(await realpath(root), await realpath(path));
    requireValue(suffix && !isAbsolute(suffix) && suffix !== '..'
      && !suffix.startsWith(`..${sep}`), 'source_path_invalid');
    requireValue((await lstat(path)).size <= 1_000_000, 'source_input_too_large');
    const bytes = await readBounded(path);
    requireValue(bytes.length <= 1_000_000, 'source_input_too_large');
    requireValue(sha(bytes) === descriptor.sha256.toLowerCase(), 'source_binding_stale');
    return bytes;
  } catch (error) { throw error instanceof TrialError ? error : new TrialError('source_read_error'); }
}

async function verifySourceBindings(dependencies, item, root) {
  const { requireValue, TrialError } = dependencies;
  const evidence = item.state?.evidence;
  const excerpts = evidence?.artifacts?.filter(artifact => artifact.kind === 'source_excerpt') ?? [];
  const fullSources = evidence?.artifacts?.filter(artifact => artifact.kind === 'source') ?? [];
  const descriptors = [...(evidence?.dependencies ?? []), ...fullSources.map(({ path, sha256 }) => ({ path, sha256 })),
    ...excerpts.map(artifact => artifact.source_binding)];
  const sources = new Map();
  let total = 0;
  for (const descriptor of descriptors) {
    const previous = sources.get(descriptor.path);
    if (previous) {
      requireValue(previous.sha256 === descriptor.sha256, 'source_binding_conflict');
      continue;
    }
    requireValue(sources.size < 64, 'source_count_exceeded');
    const bytes = await readCapturedSource(dependencies, root, descriptor);
    total += bytes.length;
    requireValue(total <= 32_000_000, 'source_inventory_too_large');
    sources.set(descriptor.path, { sha256: descriptor.sha256, bytes });
  }
  for (const artifact of excerpts) {
    const bound = artifact.source_binding;
    let source;
    try { source = new TextDecoder('utf-8', { fatal: true }).decode(sources.get(bound.path).bytes); }
    catch { throw new TrialError('source_encoding_invalid'); }
    const lines = source.match(/[^\n]*(?:\n|$)/g).filter(line => line.length > 0);
    requireValue(bound.end_line <= lines.length
      && lines.slice(bound.start_line - 1, bound.end_line).join('') === artifact.content,
    'source_excerpt_mismatch');
  }
}

function validateNoRawSecrets(dependencies, value, checkKeys = true) {
  const { requireValue, object } = dependencies;
  if (typeof value === 'string') requireValue(!SECRET_VALUE.test(value), 'raw_secret_forbidden');
  else if (Array.isArray(value) || object(value)) {
    for (const [key, child] of Object.entries(value)) {
      if (checkKeys) requireValue(!SECRET_KEY.test(key), 'raw_secret_field_forbidden');
      validateNoRawSecrets(dependencies, child, checkKeys);
    }
  }
}

function sourceSpanBound(dependencies, ref, artifacts, slot = false) {
  // Operation references still require a unique artifact by path and content.
  const matches = artifacts.filter(artifact => artifact.path === ref.path && artifact.sha256 === ref.sha256
    && (!slot || artifact.kind !== 'source_excerpt' || (artifact.source_binding.path === ref.path
      && artifact.source_binding.start_line <= ref.start_line && artifact.source_binding.end_line >= ref.end_line)));
  const lines = matches.length === 1 ? matches[0].content.replace(/\r?\n$/, '').split(/\r?\n/) : [];
  const first = matches[0]?.kind === 'source_excerpt' ? matches[0].source_binding.start_line : 1;
  return matches.length === 1 && ['source', 'source_excerpt'].includes(matches[0].kind)
    && validSpan(ref) && ref.start_line >= first
    && ref.end_line < first + lines.length
    && lines.slice(ref.start_line - first, ref.end_line - first + 1).join('\n').trim().length > 0;
}

function validateOperationReference(dependencies, state) {
  const { requireValue, object } = dependencies;
  const { operation, location, artifacts } = state.evidence;
  if (operation === undefined) return;
  requireValue(object(operation) && Object.keys(operation).every(key =>
    ['path', 'sha256', 'start_line', 'end_line'].includes(key))
    && operation.path === state.candidate.path && HASH.test(operation.sha256),
  'invalid_review_operation');
  const source = artifacts.find(row => row.path === operation.path && row.sha256 === operation.sha256);
  const sourceBinding = source?.kind === 'source' ? source : source?.source_binding;
  requireValue(sourceBinding?.path === operation.path && sourceBinding.sha256 === state.candidate.sha256
    && sourceSpanBound(dependencies, operation, artifacts)
    && sourceSpanBound(dependencies, { ...location, sha256: operation.sha256 }, artifacts),
  'invalid_review_operation_binding');
}

function validateActionabilityState(dependencies, state) {
  const { requireValue, object } = dependencies;
  requireValue(Object.keys(state).every(key => ['requirement', 'candidate', 'evidence'].includes(key)),
    'invalid_actionability_state');
  const evidence = state.evidence, context = evidence.actionability;
  requireValue(Object.keys(state.candidate).every(key => ['commit', 'path', 'sha256'].includes(key))
    && Object.keys(evidence).every(key => ['location', 'operation', 'artifacts', 'actionability', 'dependencies'].includes(key))
    && Object.keys(evidence.location).every(key => ['path', 'start_line', 'end_line'].includes(key))
    && evidence.artifacts.every(artifact => Object.keys(artifact).every(key =>
      ['kind', 'path', 'content', 'sha256', 'candidate_commit', 'candidate_sha256', 'source_binding'].includes(key))),
  'invalid_actionability_fields');
  requireValue(evidence.dependencies === undefined || (Array.isArray(evidence.dependencies)
    && evidence.dependencies.length <= 64 && evidence.dependencies.every(dependency => object(dependency)
      && Object.keys(dependency).length === 2 && SAFE_RELPATH.test(dependency.path) && HASH.test(dependency.sha256))),
  'invalid_source_dependencies');
  validateNoRawSecrets(dependencies, state, false);
  validateOperationReference(dependencies, state);
  validateRetrievalTransport(dependencies, state);
  if (context === undefined) return; // Missing semantics remain a review question.
  requireValue(object(context) && Object.keys(context).every(key => Object.hasOwn(ACTIONABILITY_SLOTS, key) || key === 'unknowns')
    && (context.unknowns === undefined || (Array.isArray(context.unknowns) && context.unknowns.length <= 32
      && context.unknowns.every(value => typeof value === 'string' && value.length > 0 && value.length <= 1024))),
    'invalid_actionability_context');
  for (const [slot, known] of Object.entries(ACTIONABILITY_SLOTS)) {
    const value = context[slot];
    if (value === undefined) continue;
    requireValue(object(value) && Object.keys(value).every(key => ['status', 'artifacts'].includes(key))
      && [known, 'unknown'].includes(value.status) && Array.isArray(value.artifacts) && value.artifacts.length <= 32
      && (value.status === 'unknown' || value.artifacts.length > 0),
    'invalid_actionability_slot');
    for (const ref of value.artifacts) requireValue(object(ref)
      && Object.keys(ref).every(key => ['path', 'sha256', 'start_line', 'end_line'].includes(key))
      && evidence.artifacts.some(artifact => artifact.path === ref.path && artifact.sha256 === ref.sha256)
      && ((ref.start_line === undefined && ref.end_line === undefined) || sourceSpanBound(dependencies, ref, evidence.artifacts, true)),
    'invalid_actionability_reference');
  }
}

// Match the ordered UTF-8 projection from audit_rule_search._sink_trace_sha256.
function validateSinkTrace({ requireValue, sha, object }, { candidate, evidence }, ledger, artifact) {
  const { actionability, location } = evidence;
  const record = ledger.retrieval;
  const sources = evidence.artifacts.slice(0, -1);
  const span = row => [row.path, row.sha256, row.start_line, row.end_line];
  const slots = Object.keys(ACTIONABILITY_SLOTS).sort();
  requireValue(evidence.artifacts.at(-1) === artifact && object(actionability)
    && slots.every(name => Array.isArray(actionability[name]?.artifacts) && actionability[name].artifacts.every(object))
    && Array.isArray(ledger.dependency_sources) && ledger.dependency_sources.length === evidence.dependencies?.length
    && ledger.dependency_sources.every((row, i) => row?.path === evidence.dependencies[i].path
      && row.sha256 === evidence.dependencies[i].sha256)
    && Array.isArray(evidence.dependencies) && sources.length > 0
    && sources.every(row => row.kind === 'source_excerpt' && row.source_binding.path === row.path
      && evidence.dependencies.some(dep => dep.path === row.path && dep.sha256 === row.source_binding.sha256)),
  'invalid_sink_trace');
  const trace = [
    'factory.sink-trace.v1', candidate.commit, candidate.path, candidate.sha256,
    location.start_line, location.end_line, ledger.status,
    record.finding_sha256, record.source_manifest_sha256, record.query_sha256,
    evidence.dependencies.map(row => [row.path, row.sha256]),
    sources.map(row => [...span(row.source_binding), row.sha256]),
    slots.map(name => [name, actionability[name].status, actionability[name].artifacts.map(span)]),
  ];
  requireValue(sha(encode(trace)) === record.trace_sha256, 'invalid_sink_trace');
}

function validateRetrievalTransport({ requireValue, object, sha }, state) {
  for (const artifact of state.evidence.artifacts.filter(row => row.kind === 'native_sink_evidence')) {
    let ledger;
    try { ledger = JSON.parse(artifact.content); } catch { requireValue(false, 'invalid_native_sink_ledger'); }
    requireValue(object(ledger) && ledger.schema === 'factory.informed-sink-context.v1'
      && ['CAPTURED', 'INCOMPLETE'].includes(ledger.status)
      && Array.isArray(ledger.truncation) && ledger.truncation.every(reason =>
        typeof reason === 'string' && reason.length > 0 && reason.length <= 1024)
      && (ledger.status !== 'CAPTURED' || ledger.truncation.length === 0),
    'invalid_retrieval_checkpoint');
    const record = ledger?.retrieval;
    requireValue(object(record) && ['factory.retrieval-transport.v1', 'factory.retrieval-transport.v2'].includes(record.schema)
      && ['NOT_RUN', 'DELIVERED_UNVALIDATED'].includes(record.status)
      && record.authority === 'none' && record.classification_effect === 'NONE'
      && record.consumption === 'UNASSESSED' && record.validated_trace_edges === 0
      && record.coverage === 'RANKED_SUBSET_NOT_EXHAUSTIVE'
      && HASH.test(record.finding_sha256) && HASH.test(record.source_manifest_sha256)
      && record.query_sha256 === sha(state.requirement)
      && Array.isArray(record.hint_manifest) && record.hint_manifest.length <= 8
      && record.delivered_hints === record.hint_manifest.length,
    'invalid_retrieval_transport');
    if (record.schema === 'factory.retrieval-transport.v2') {
      validateSinkTrace({ requireValue, sha, object }, state, ledger, artifact);
    } else requireValue(record.trace_sha256 === undefined, 'invalid_sink_trace');
    requireValue(record.status !== 'NOT_RUN' || record.delivered_hints === 0, 'invalid_retrieval_not_run');
    for (const hint of record.hint_manifest) requireValue(object(hint)
      && SAFE_RELPATH.test(hint.path) && HASH.test(hint.sha256) && HASH.test(hint.content_sha256)
      && validSpan(hint)
      && state.evidence.dependencies?.some(row => row.path === hint.path && row.sha256 === hint.sha256)
      && state.evidence.artifacts.some(row => row.kind === 'source_excerpt'
        && row.path === hint.path && row.sha256 === hint.content_sha256
        && row.source_binding?.sha256 === hint.sha256
        && row.source_binding?.start_line === hint.start_line && row.source_binding?.end_line === hint.end_line),
    'retrieval_hint_not_delivered');
  }
}

function validateEvidenceReviewCases(dependencies, cases, profile) {
  const { requireValue, object, TrialError } = dependencies;
  for (const item of cases) {
    const state = item.state;
    const candidate = state?.candidate;
    const evidence = state?.evidence;
    requireValue(object(state) && typeof state.requirement === 'string' && state.requirement.trim().length > 0
      && Buffer.byteLength(state.requirement) <= 8192 && object(candidate) && object(evidence)
      && REVISION.test(candidate.commit) && typeof candidate.path === 'string' && SAFE_RELPATH.test(candidate.path)
      && HASH.test(candidate.sha256) && Array.isArray(evidence.artifacts)
      && evidence.artifacts.length > 0 && evidence.artifacts.length <= 32,
    'invalid_review_candidate_binding');
    const { artifacts, location } = evidence;
    for (const artifact of artifacts) validateBoundArtifact(dependencies, artifact, candidate);
    const matches = (...kinds) => artifacts.some(row => kinds.includes(row.kind)
      && row.path === candidate.path && row.sha256.toLowerCase() === candidate.sha256.toLowerCase());
    const located = object(location) && location.path === candidate.path && validSpan(location);
    const parse = (row, error) => {
      try { return JSON.parse(row?.content ?? 'null'); } catch { throw new TrialError(error); }
    };
    if (profile === 'static' || profile === 'security_actionability') {
      const captured = profile === 'security_actionability' && artifacts.some(row => row.kind === 'source_excerpt'
        && row.path === candidate.path && row.source_binding.sha256.toLowerCase() === candidate.sha256.toLowerCase());
      requireValue(located && (matches('source') || captured), 'missing_static_source');
      if (profile === 'security_actionability') validateActionabilityState(dependencies, state);
    } else if (profile === 'secrets') {
      requireValue(['secret_pattern_detected', 'credential_exposure_metadata', 'redacted_secret_finding']
        .includes(state.requirement), 'invalid_secret_criterion');
      requireValue(artifacts.length === 1 && matches('redacted_report'), 'invalid_redacted_report');
      requireValue(Object.keys(state).every((key) => ['requirement', 'candidate', 'evidence'].includes(key))
        && Object.keys(evidence).every((key) => key === 'artifacts'), 'raw_secret_field_forbidden');
      const report = parse(artifacts[0], 'invalid_redacted_report');
      requireValue(object(report) && report.schema === 'factory.jev-redacted-secret-report.v1'
        && Array.isArray(report.features) && report.features.length > 0 && report.features.length <= 256
        && Object.keys(report).every((key) => ['schema', 'features'].includes(key)), 'invalid_redacted_report');
      for (const feature of report.features) {
        requireValue(object(feature) && Object.keys(feature).every((key) =>
          ['kind', 'location', 'fingerprint', 'entropy_bucket', 'context_redacted'].includes(key))
          && ['high_entropy', 'credential_assignment', 'key_material', 'known_token_pattern'].includes(feature.kind)
          && typeof feature.location === 'string' && /^[\w./@+-]{1,512}(?::\d+)?$/.test(feature.location)
          && typeof feature.fingerprint === 'string' && /^[a-f0-9]{8,64}$/i.test(feature.fingerprint)
          && (feature.entropy_bucket === undefined || ['low', 'medium', 'high'].includes(feature.entropy_bucket))
          && (feature.context_redacted === undefined || feature.context_redacted === true), 'raw_secret_forbidden');
      }
      validateNoRawSecrets(dependencies, state);
    } else if (profile === 'configuration') {
      requireValue(located && matches('configuration_source', 'configuration_report'), 'missing_configuration_evidence');
    } else if (profile === 'dependencies') {
      const packages = evidence.packages;
      const declaredPackages = parse(artifacts.find(row => row.kind === 'package_manifest'), 'invalid_dependency_manifest');
      const advisories = artifacts.filter(row => row.kind === 'advisory');
      requireValue(Array.isArray(packages) && packages.length > 0 && packages.length <= 256
        && packages.every((pkg) => object(pkg) && typeof pkg.ecosystem === 'string' && /^[\w.-]{1,64}$/.test(pkg.ecosystem)
          && typeof pkg.name === 'string' && /^[\w.@/+:-]{1,256}$/.test(pkg.name)
          && typeof pkg.version === 'string' && /^[\w.+-]{1,128}$/.test(pkg.version))
        && encode(declaredPackages) === encode(packages) && matches('package_manifest')
        && advisories.length > 0, 'missing_dependency_advisory_evidence');
      for (const advisory of advisories) {
        const record = parse(advisory, 'invalid_advisory_evidence');
        requireValue(object(record) && typeof (record.advisory_id ?? record.id) === 'string'
          && (record.advisory_id ?? record.id).trim().length > 0
          && Object.keys(record).every((key) => ['advisory_id', 'id', 'source', 'details'].includes(key)),
        'invalid_advisory_evidence');
      }
    } else {
      const execution = evidence.execution;
      const traceRecord = parse(artifacts.find(row => row.kind === 'trace'), 'invalid_execution_trace');
      requireValue(object(execution) && typeof execution.command === 'string' && execution.command.trim().length > 0
        && Buffer.byteLength(execution.command) <= 8192 && typeof execution.engine === 'string'
        && /^[\w .@/+:-]{1,128}$/.test(execution.engine)
        && ((Number.isInteger(execution.exit_code) && execution.exit_code >= -1 && execution.exit_code <= 255)
          || execution.timed_out === true)
        && (execution.timed_out === undefined || typeof execution.timed_out === 'boolean')
        && matches('source')
        && object(traceRecord) && traceRecord.schema === 'factory.jev-execution-trace.v1'
        && traceRecord.command === execution.command && traceRecord.engine === execution.engine
        && traceRecord.exit_code === execution.exit_code && traceRecord.timed_out === execution.timed_out
        && traceRecord.candidate_commit === candidate.commit && traceRecord.candidate_sha256 === candidate.sha256
        && typeof traceRecord.trace === 'string' && traceRecord.trace.length > 0,
      profile === 'runtime' ? 'missing_runtime_execution_evidence' : 'missing_fuzz_execution_evidence');
    }
  }
}

function validateTestOracleCases(dependencies, cases) {
  const { requireValue, object, sha } = dependencies;
  for (const item of cases) {
    const candidate = item.state?.candidate;
    const source = item.state?.evidence?.source;
    requireValue(object(item.state) && object(candidate) && object(item.state.evidence)
      && typeof candidate.commit === 'string' && /^[a-f0-9]{40}$/i.test(candidate.commit)
      && typeof candidate.path === 'string' && candidate.path.trim().length > 0
      && typeof source === 'string' && source.length > 0
      && typeof candidate.excerpt_sha256 === 'string' && /^[a-f0-9]{64}$/i.test(candidate.excerpt_sha256)
      && candidate.excerpt_sha256.toLowerCase() === sha(Buffer.from(source, 'utf8')),
    'invalid_test_oracle_evidence_binding');
    const selected = item.state.evidence.selected_test;
    if (selected !== undefined) {
      const firstLine = item.state.evidence.source_start_line ?? 1;
      const lines = source.split(/\r?\n/);
      if (lines.at(-1) === '') lines.pop();
      requireValue(object(selected) && typeof selected.name === 'string'
        && /^[A-Za-z_]\w*$/.test(selected.name)
        && Number.isInteger(firstLine) && firstLine > 0
        && Number.isInteger(selected.start_line) && selected.start_line >= firstLine
        && Number.isInteger(selected.end_line) && selected.end_line >= selected.start_line
        && selected.end_line < firstLine + lines.length,
      'invalid_test_oracle_target_binding');
      requireValue(new RegExp(`^\\s*(?:async\\s+)?def\\s+${selected.name}\\s*\\(`)
        .test(lines[selected.start_line - firstLine]), 'invalid_test_oracle_target_binding');
    }
  }
}
