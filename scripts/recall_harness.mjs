#!/usr/bin/env node
// Recall/precision harness for the pattern lane, so held-out numbers are
// reproducible and overlap-safe instead of living in scratch scripts.
//
//   freeze   --candidates rows.json --from YYYY-MM-DD --to YYYY-MM-DD --out manifest.json
//            [--exclude-dir ADDITIONAL_EVIDENCE_DIR]... [--per-repo 3] [--per-ecosystem N]
//   score    --manifest manifest.json --rules ruleset.yml --out results.json
//            [--opengrep BIN] [--profile profile.json] [--workdir DIR] [--jobs 6] [--extra-arg ARG]...
//            [--scanner-path-policy true|false] [--scannable-follow-up-out FILE]
//   controls --rules old.yml --rules new.yml --dir DIR [--dir DIR]... [--control-timeout SECONDS]
//            [--parallel-controls WORKERS_PER_ARM] [--control-plan plan.json] --out deltas.json
//   evaluate --baseline base.yml --candidate new.yml --manifest dev.json [--manifest ...] [--dir CONTROL]...
//            [--max-control-increase N] [--extra-arg ARG]... [--candidate-extra-arg ARG]... --out verdict.json
//            [--probe-coverage true] [--control-exclude DIRECTORY]... [--control-timeout SECONDS]
//            [--parallel-controls WORKERS_PER_ARM] [--control-plan plan.json]
//            [--adjudicated-losses plan.json] [--checkpoint-dir DIR]
//            [--retain-gains-from verdict.json [--gain-adjudicated-losses plan.json]]
//            [--labels labels.json] [--require-reviewed-controls true]
//   observe  --controls deltas.json --labels labels.json   (queue emitted control alerts for review)
//   review-alerts --score result.json --score-sha256 HEX --workdir DIR --out alerts.json
//                 [--side fixed --rules ruleset.yml [--include-off-hunk true]]
//   compare  before.json after.json
//
// Scoring runs the production profile argv (deploy/deep-adapters/profiles),
// with the binary, ruleset and report/source paths substituted, plus an
// OpenGrep coverage report for diagnostics. The scoring rule is fixed: a
// CWE-family-matching alert on an old-side line of a `git diff -U5` hunk in
// an in-language, non-test changed file at the fix parent. Alerts still on
// new-side hunk lines at the fix commit are reported as fix-side residuals,
// a precision proxy.
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { accessSync, closeSync, constants, createReadStream, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readlinkSync, realpathSync, readdirSync, renameSync, rmdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { basename, delimiter, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { changedFiles, completeFixedCoverage, coverageGapEntries, coverageGaps, fileCoverage, parseEngineCoverage, sarifPath, summarizeCoverage } from './recall_coverage.mjs';
import { engineTargetIgnores, PARSER_LANGUAGE, readRuleMetadata, scannerPathPolicy } from './recall_coverage.mjs';
import { hunkAdjudicationIdentity, loadAdjudicatedLosses } from './recall_losses.mjs';

export const FAMILIES = Object.freeze({
  'CWE-78': 'cmd', 'CWE-88': 'cmd', 'CWE-77': 'cmd', 'CWE-89': 'sql',
  'CWE-22': 'path', 'CWE-23': 'path', 'CWE-36': 'path', 'CWE-73': 'path', 'CWE-99': 'path',
  'CWE-79': 'xss', 'CWE-116': 'xss', 'CWE-80': 'xss', 'CWE-502': 'deser',
  'CWE-295': 'tls', 'CWE-297': 'tls', 'CWE-98': 'incl', 'CWE-94': 'code', 'CWE-190': 'overflow',
});
export const LANGUAGES = Object.freeze({
  PyPI: ['py'], npm: ['js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'mts', 'cts'], Packagist: ['php'],
  Go: ['go'], Maven: ['java'], RubyGems: ['rb'], NuGet: ['cs'], 'crates.io': ['rs'],
});

// Secondary, pre-registered scope: every file type the production semgrep lane
// receives (deep_audit_io.SEMGREP_SOURCE_LANGUAGES), whatever the advisory's
// ecosystem. The primary score keeps the ecosystem-language scope.
export const SCANNABLE_EXTENSIONS = Object.freeze(['py', 'pyi', 'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'mts', 'cts',
  'php', 'phtml', 'go', 'rs', 'java', 'c', 'h', 'cpp', 'cc', 'cxx', 'hpp', 'cs', 'rb', 'swift']);
export const scopeExtensions = (ecosystem, scope = 'ecosystem') =>
  scope === 'scannable' ? SCANNABLE_EXTENSIONS : LANGUAGES[ecosystem];

const TEST_PATH = /(^|\/)(tests?|__tests__|spec|specs|testdata|fixtures?)(\/|$)|_test\.|\.test\.|\.spec\.|Tests?\.(java|cs)$/;

export function isTestPath(path) {
  return TEST_PATH.test(path);
}
export function familiesFor(cwes) {
  return [...new Set(cwes.map(cwe => FAMILIES[cwe]).filter(Boolean))].sort();
}
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const caseDigest = cases => sha256(JSON.stringify(cases.map(sortKeys)));

export function inputFingerprint({ ghsa, revisions, source_packets, diff_sha256, changed_files_sha256 }) {
  // The published receipt hashes the advisory and its source bindings as one object.
  return sha256(JSON.stringify(sortKeys({ ghsa, revisions, source_packets, diff_sha256, changed_files_sha256 })));
}

export function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, sortKeys(value[key])]));
  }
  return value;
}

export function wilson(successes, trials, z = 1.96) {
  if (!trials) return null;
  const p = successes / trials;
  const denominator = 1 + z * z / trials;
  const centre = p + z * z / (2 * trials);
  const spread = z * Math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials));
  return [(centre - spread) / denominator, (centre + spread) / denominator].map(x => Math.round(x * 1000) / 10);
}

function appendHunk(files, match, oldPath, newPath, keep) {
  const [oldStart, oldCount, newStart, newCount] = [match[1], match[2] ?? '1', match[3], match[4] ?? '1'].map(Number);
  if (keep(oldPath)) {
    const entry = files[oldPath] ??= { old: [], new: [], new_path: newPath };
    for (let i = oldStart; i < oldStart + oldCount; i++) entry.old.push(i);
  }
  if (keep(newPath) && keep(oldPath ?? newPath)) {
    const entry = files[oldPath ?? newPath] ??= { old: [], new: [], new_path: newPath };
    for (let i = newStart; i < newStart + newCount; i++) entry.new.push(i);
  }
}

const gitPathUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function diffPath(header, prefix) {
  const raw = header.slice(4).replace(/\t$/, '');
  // Git also quotes UTF-8 bytes as octal and uses two C escapes that JSON lacks.
  const path = raw.startsWith('"') ? JSON.parse(raw.replace(/((?:\\[0-3][0-7]{2})+)|\\([av])|\\./g,
    (token, octal, control) => {
      if (octal) {
        const bytes = Buffer.from(octal.slice(1).split('\\').map(byte => Number.parseInt(byte, 8)));
        return JSON.stringify(gitPathUtf8.decode(bytes)).slice(1, -1);
      }
      if (control) return control === 'a' ? '\\u0007' : '\\u000b';
      return token;
    })) : raw;
  return path.startsWith(prefix) ? path.slice(prefix.length) : null;
}

const editLanes = { '-': ['old'], '+': ['fixed'], ' ': ['old', 'fixed'] };
const hunkHasLines = cursor => Boolean(cursor?.old.remaining || cursor?.fixed.remaining);

function markEdit(lines, path, line) {
  if (!path) return;
  if (!lines.has(path)) lines.set(path, new Set());
  lines.get(path).add(line);
}

function readEditLine(cursor, line) {
  if (line === '\\ No newline at end of file') return true;
  const lanes = editLanes[line[0] ?? ' '];
  if (!lanes || lanes.some(side => cursor[side].remaining === 0)) return false;
  for (const side of lanes) {
    const position = cursor[side];
    if (lanes.length === 1) markEdit(position.edits, position.path, position.line);
    position.line++;
    position.remaining--;
  }
  return true;
}

const versionAssignment = /^\s*(VERSION|__version__)\s*=\s*(['"])\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?\2\s*;?\s*$/;

function editRecorder(keep) {
  const deleted = new Map(), added = new Map();
  const versionLines = { '-': new Set(), '+': new Set() };
  let cursor = null, valid = true, versionsOnly = true;
  function recordVersion(line) {
    const side = line[0];
    const hits = versionLines[side];
    if (!hits || !versionsOnly) return;
    const { path } = cursor[side === '-' ? 'old' : 'fixed'];
    if (!keep(path)) return;
    const match = versionAssignment.exec(line.slice(1));
    const key = match && JSON.stringify([path, match[1]]);
    if (!key || hits.has(key)) versionsOnly = false;
    else hits.add(key);
  }
  return {
    start(match, oldPath, newPath) {
      const [oldStart, oldCount, newStart, newCount] = [match[1], match[2] ?? '1', match[3], match[4] ?? '1'].map(Number);
      cursor = {
        old: { path: oldPath, line: oldStart, remaining: oldCount, edits: deleted },
        fixed: { path: newPath, line: newStart, remaining: newCount, edits: added },
      };
    },
    consume(line) {
      if (!hunkHasLines(cursor)) return false;
      if (readEditLine(cursor, line)) {
        recordVersion(line);
        return true;
      }
      cursor = null;
      valid = false;
      return false;
    },
    finish(editedLines) {
      if (!valid || hunkHasLines(cursor)) return;
      Object.assign(editedLines, { deleted, added });
      const removed = versionLines['-'], inserted = versionLines['+'];
      if (versionsOnly && removed.size && removed.size === inserted.size && [...removed].every(key => inserted.has(key))) {
        editedLines.version_assignments_only = true;
      }
    },
  };
}

// Old- and new-side line sets of every in-language, non-test file in a -U5 diff.
export function parseHunks(diff, extensions, editedLines = null) {
  const files = {};
  let oldPath = null, newPath = null;
  let inHunks = false;
  const keep = path => path && extensions.some(ext => path.endsWith(`.${ext}`)) && !isTestPath(path);
  const edits = editedLines ? editRecorder(keep) : null;
  for (const line of diff.replace(/\n$/, '').split('\n')) {
    if (edits?.consume(line)) continue;
    if (line.startsWith('diff --git ')) { oldPath = newPath = null; inHunks = false; continue; }
    if (!inHunks && line.startsWith('--- ')) { oldPath = diffPath(line, 'a/'); continue; }
    if (!inHunks && line.startsWith('+++ ')) { newPath = diffPath(line, 'b/'); continue; }
    const match = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (!match) continue;
    inHunks = true;
    appendHunk(files, match, oldPath, newPath, keep);
    edits?.start(match, oldPath, newPath);
  }
  edits?.finish(editedLines);
  return files;
}

export function requireRuleMetadata(rules) {
  const records = readRuleMetadata(rules);
  if (!records?.length) throw new Error('Recall requires parseable YAML rules with unique ids. Check the rules and Code Factory Python runtime.');
  return records;
}

export function familiesByRule(records) {
  return Object.fromEntries(records.map(({ id, cwes }) => [id,
    familiesFor(cwes.map(cwe => cwe.replace(/[-\s"']/g, '').replace(/^CWE/, 'CWE-')))]));
}

export function ruleFamilies(rulesText) {
  return familiesByRule(requireRuleMetadata(rulesText));
}

// Earlier advisory IDs and commit identities from every manifest
// and result file under the evidence directories.
export function priorExposure(paths) {
  const ids = new Set(), fixes = new Set();
  const visit = path => {
    for (const name of readdirSync(path, { withFileTypes: true })) {
      const full = join(path, name.name);
      if (name.isDirectory()) visit(full);
      else if (name.name.endsWith('.json')) {
        const text = readFileSync(full, 'utf8');
        for (const id of text.matchAll(/GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}/g)) ids.add(id[0]);
        for (const fix of text.matchAll(/\b[0-9a-f]{40}\b/g)) fixes.add(fix[0]);
      }
    }
  };
  for (const path of paths) if (existsSync(path)) visit(path);
  return { ids, fixes };
}

function caseExclusion(row, from, to, prior) {
  if (!Object.hasOwn(LANGUAGES, row.ecosystem)) return 'ecosystem';
  if (!(row.published >= from && row.published <= to)) return 'window';
  if (!/^[0-9a-f]{40}$/.test(row.fix ?? '') || !/^[\w.-]+\/[\w.-]+$/.test(row.repository ?? '')) return 'fix_commit';
  if (!Array.isArray(row.cwes) || !familiesFor(row.cwes).length) return 'family';
  if (prior.ids.has(row.ghsa)) return 'prior_id';
  if (prior.fixes.has(row.fix)) return 'prior_fix';
  return null;
}

function distinctCandidates(candidates, { from, to, prior }, drop) {
  const eligible = new Map();
  for (const row of candidates) {
    const reason = caseExclusion(row, from, to, prior);
    if (reason) { drop(reason); continue; }
    const candidate = { ghsa: row.ghsa, ecosystem: row.ecosystem, cwes: [...row.cwes].sort(), published: row.published,
      repository: row.repository, fix: row.fix };
    const previous = eligible.get(candidate.ghsa);
    if (!previous) eligible.set(candidate.ghsa, candidate);
    else if (caseDigest([previous]) === caseDigest([candidate])) drop('duplicate_case');
    else throw new Error('Conflicting advisory metadata for ' + candidate.ghsa);
  }
  return [...eligible.values()].sort((a, b) => b.published.localeCompare(a.published) || a.ghsa.localeCompare(b.ghsa));
}

// Deterministic, overlap-safe selection from advisory metadata only.
export function selectCases(candidates, options) {
  const { from, to, prior = { ids: new Set(), fixes: new Set() }, perRepo = 3, perEcosystem = Infinity } = options;
  const dropped = {};
  const drop = reason => { dropped[reason] = (dropped[reason] ?? 0) + 1; };
  const ordered = distinctCandidates(candidates, { from, to, prior }, drop);
  const seenFix = new Set(), repoCount = {}, ecoCount = {}, cases = [];
  for (const row of ordered) {
    if (seenFix.has(row.fix)) { drop('duplicate_fix'); continue; }
    if ((repoCount[row.repository] ?? 0) >= perRepo) { drop('repository_cap'); continue; }
    if ((ecoCount[row.ecosystem] ?? 0) >= perEcosystem) { drop('ecosystem_cap'); continue; }
    seenFix.add(row.fix);
    repoCount[row.repository] = (repoCount[row.repository] ?? 0) + 1;
    ecoCount[row.ecosystem] = (ecoCount[row.ecosystem] ?? 0) + 1;
    cases.push(row);
  }
  return { cases, dropped };
}

const advisoryId = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/;

function validManifestRow(row) {
  return row && typeof row.ghsa === 'string' && advisoryId.test(row.ghsa)
    && Object.hasOwn(LANGUAGES, row.ecosystem) && Array.isArray(row.cwes)
    && row.cwes.every(cwe => typeof cwe === 'string') && familiesFor(row.cwes).length > 0
    && typeof row.repository === 'string' && /^[\w.-]+\/[\w.-]+$/.test(row.repository)
    && !row.repository.split('/').some(part => part === '.' || part === '..')
    && typeof row.fix === 'string' && /^[0-9a-f]{40}$/.test(row.fix);
}

export function validateRecallManifest(manifest) {
  if (!Array.isArray(manifest?.cases) || !manifest.cases.length || !manifest.cases.every(validManifestRow)) {
    throw new Error('Invalid recall case metadata');
  }
  if (new Set(manifest.cases.map(row => row.ghsa)).size !== manifest.cases.length) {
    throw new Error('Duplicate advisory ID in recall manifest');
  }
  const observed = caseDigest(manifest.cases);
  const expected = manifest.cases_sha256 ?? (manifest.schema === 'factory.heldout-advisory-manifest.v1'
    ? manifest.manifest_sha256 : undefined);
  if (observed !== expected) throw new Error('Recall manifest case digest differs');
  return observed;
}

// Bind the scanner and report to the staged source; interfile scans also need its project root.
export function profileArgv(profile, { bin, rules, report, source, extra = [] }) {
  const argv = profile.commands[0].argv.map(arg => arg === '{report}' ? report : arg === '{source}' ? source : arg);
  argv[0] = bin;
  const config = argv.indexOf('--config');
  if (config < 0) throw new Error('profile has no --config');
  argv[config + 1] = rules;
  argv.splice(argv.length - 1, 0, ...extra);
  if (profile.engine === 'semgrep' && argv.includes('--enable-interfile')
    && !argv.some(arg => arg === '--project-root' || arg.startsWith('--project-root='))) {
    argv.splice(argv.length - 1, 0, '--project-root', source);
  }
  return argv;
}

function regionSpan({ startLine, startColumn, endLine, endColumn }) {
  const lineOffset = (endLine ?? startLine) - startLine;
  if (startColumn === undefined && lineOffset === 0 && endColumn === undefined) return null;
  return [startColumn ?? null, lineOffset, endColumn ?? null];
}

export function lineCoordinatesOnly(region) {
  const { startLine, endLine = startLine, startColumn = 1, endColumn } = region ?? {};
  const positive = value => Number.isSafeInteger(value) && value > 0;
  if (![startLine, endLine, startColumn].every(positive) || endLine < startLine) return false;
  if (endColumn !== undefined && (!positive(endColumn) || (endLine === startLine && endColumn < startColumn))) {
    return false;
  }
  return !['charOffset', 'charLength', 'byteOffset', 'byteLength'].some(key => Object.hasOwn(region, key));
}

export function sarifTraceThreads(result, resolvePath, includeSpans = false) {
  return (result.codeFlows ?? []).map(flow =>
    (flow.threadFlows ?? []).map(thread => (thread.locations ?? []).map(step => {
      const location = step.location?.physicalLocation;
      if (!location?.artifactLocation) return { state: 'nonphysical' };
      const path = resolvePath(location.artifactLocation);
      const line = location.region?.startLine;
      if (!Number.isSafeInteger(line) || line < 1) return { path, state: 'invalid_line' };
      const span = includeSpans ? regionSpan(location.region) : null;
      return { path, line, ...(span ? { span } : {}),
        ...(!lineCoordinatesOnly(location.region) ? { mixed_coordinates: true } : {}) };
    })));
}

function disjointTraceSpans(a, b) {
  if (!a || !b) return false;
  return [a, b].some(([, lines, end], index, spans) =>
    lines === 0 && end != null && spans[1 - index][0] != null && end <= spans[1 - index][0]);
}

export function verifiedTraceSteps(thread, finding) {
  const steps = thread.filter(step => step.state !== 'nonphysical');
  const sink = steps.at(-1);
  if (steps.length < 2 || sink.path !== finding.path || sink.line !== finding.line
    || finding.mixed_coordinates || disjointTraceSpans(sink.span, finding.span)
    || steps.some(step => step.state || step.mixed_coordinates || !step.path
      || !Number.isSafeInteger(step.line) || step.line < 1)) {
    return null;
  }
  return steps;
}

// Match a complete, source-bound flow to a changed line while keeping its actual endpoint.
export function anchoredTraceMatches({ oldFindings, newFindings, hunks, families, rules, flows, deletedLines }) {
  const wanted = new Set(families);
  const sinkKey = (rule, path) => JSON.stringify([rule, path]);
  const fixedSinks = new Set(newFindings.map(({ rule, path }) => sinkKey(rule, path)));
  const matches = new Map();
  const onDeletedLine = ({ path, line }) => deletedLines?.get(path)?.has(line) === true;
  for (const [index, finding] of oldFindings.entries()) {
    const { rule, path, line, span } = finding;
    if (hunks[path]?.old?.includes(line) || !rules[rule]?.some(family => wanted.has(family))) continue;
    for (const thread of (flows?.[index] ?? finding.threads ?? []).flat()) {
      const steps = verifiedTraceSteps(thread, finding);
      if (!steps) continue;
      const candidates = steps.slice(0, -1).filter(step => hunks[step.path]?.old?.includes(step.line));
      const anchor = (deletedLines && candidates.find(onDeletedLine)) ?? candidates[0];
      if (!anchor) continue;
      const match = {
        rule, sink: { path, line, ...(span ? { span } : {}) },
        anchor: { path: anchor.path, line: anchor.line, ...(deletedLines && { on_deleted_line: onDeletedLine(anchor) }) },
        source_paths: [...new Set(steps.map(step => step.path))].sort(),
        fixed_sink_residual: fixedSinks.has(sinkKey(rule, hunks[path]?.new_path ?? path)),
      };
      matches.set(JSON.stringify(match), match);
    }
  }
  return [...matches.values()];
}

export function sarifFindings(sarif, packetPaths, normalizeRuleId = id => id.split('.').slice(-2).join('.'),
  resolveArtifact = artifact => sarifPath(artifact.uri, packetPaths), retainThreads = false,
  resolveTraceArtifact = resolveArtifact) {
  const out = [];
  for (const run of sarif.runs ?? []) {
    const clean = loc => resolveArtifact(loc.artifactLocation, run);
    for (const result of run.results ?? []) {
      const location = result.locations?.[0]?.physicalLocation;
      if (!location) continue;
      const trace = (result.codeFlows ?? []).flatMap(flow => flow.threadFlows ?? [])
        .flatMap(thread => thread.locations ?? []).map(step => step.location?.physicalLocation)
        .filter(step => step?.artifactLocation && step.region).flatMap(step => {
          const path = resolveTraceArtifact(step.artifactLocation, run);
          return path === null ? [] : [[path, step.region.startLine]];
        });
      const span = regionSpan(location.region);
      const threads = retainThreads && result.codeFlows?.length ? sarifTraceThreads(result, artifact => {
        const path = resolveArtifact(artifact, run);
        return packetPaths?.has(path) ? path : null;
      }, true) : [];
      out.push({ rule: normalizeRuleId(result.ruleId), path: clean(location),
        line: location.region.startLine, ...(span ? { span } : {}), trace,
        ...(!lineCoordinatesOnly(location.region) ? { mixed_coordinates: true } : {}),
        ...(threads.length ? { threads } : {}), });
    }
  }
  return out;
}

function fixedHunkResiduals(hunks, relevantFixed) {
  const fixedHunks = relevantFixed.length ? Object.values(hunks) : [];
  // Small cases are cheaper to check directly. Index once for wider comparisons.
  const fixedLines = fixedHunks.length * relevantFixed.length > 64 ? new Map() : null;
  if (fixedLines) {
    for (const { new_path: path, new: lines } of fixedHunks) {
      let indexed = fixedLines.get(path);
      if (!indexed) {
        indexed = new Set();
        fixedLines.set(path, indexed);
      }
      for (const line of lines) indexed.add(line);
    }
  }
  return relevantFixed.filter(f => fixedLines
    ? fixedLines.get(f.path)?.has(f.line)
    : fixedHunks.some(entry => entry.new_path === f.path && entry.new.includes(f.line)));
}

// Hunk/file hit and fix-side residuals for one case.
export function scoreCase({ families, hunks, editedLines, oldFindings, newFindings, rules }) {
  const wanted = new Set(families);
  const relevant = finding => (rules[finding.rule] ?? []).some(family => wanted.has(family));
  const changedFindings = oldFindings.filter(f => Object.hasOwn(hunks, f.path));
  const oldHits = changedFindings.filter(relevant);
  const hunkHits = oldHits.filter(f => hunks[f.path]?.old.includes(f.line));
  const matchedFamilies = [...new Set(hunkHits.flatMap(f => rules[f.rule].filter(family => wanted.has(family))))].sort();
  // Keep the registered overlap on changed-file alerts. Outside that scope,
  // require a verified cross-file thread before crediting a trace diagnostic.
  const traceHits = oldHits.filter(f => [[f.path, f.line], ...(f.trace ?? [])]
    .some(([path, line]) => hunks[path]?.old.includes(line)));
  const residual = fixedHunkResiduals(hunks, newFindings.filter(relevant));
  const hunkSpans = hunkHits.map(f => f.span ?? null);
  const residualSpans = residual.map(f => f.span ?? null);
  const editedLineEvidence = editedLines?.deleted && {
    deleted_line_hit: hunkHits.some(f => editedLines.deleted.get(f.path)?.has(f.line)),
    added_line_residuals: residual.filter(f => editedLines.added.get(f.path)?.has(f.line)).map(f => [f.rule, f.path, f.line]),
  };
  const anchored = oldFindings.some(f => f.threads?.length)
    ? anchoredTraceMatches({ oldFindings, newFindings, hunks, families, rules, deletedLines: editedLines?.deleted }) : [];
  return { ...(anchored.length ? { anchored_trace_matches: anchored } : {}), hunk_hit: hunkHits.length > 0,
    trace_hit: traceHits.length > 0 || anchored.length > 0, file_hit: oldHits.length > 0,
    hunk_findings: hunkHits.map(f => [f.rule, f.path, f.line]),
    ...(hunkSpans.some(Boolean) ? { hunk_spans: hunkSpans } : {}), matched_hunk_families: matchedFamilies,
    alerts_in_changed_files: changedFindings.length, family_alerts_in_changed_files: oldHits.length,
    fix_side_residual: residual.map(f => [f.rule, f.path, f.line]),
    ...(residualSpans.some(Boolean) ? { fix_side_residual_spans: residualSpans } : {}),
    ...(editedLineEvidence ? { edited_lines: editedLineEvidence } : {}) };
}

function hasScanError(notes) {
  return notes?.blocking_parse_errors > 0 || notes?.other > 0 || notes?.failed_exit === true;
}

function scanIssue(notes) {
  if (notes?.timeouts > 0) return 'timeout';
  if (hasScanError(notes)) return 'error';
  return null;
}

export function outcomeOf(row) {
  if (row.status === 'error') return 'error';
  const sides = row.scan_sides ?? { old: row.scan_notes };
  const issues = Object.values(sides).map(scanIssue);
  if (issues.includes('timeout')) return 'timeout';
  if (issues.includes('error')) return 'error';
  if (!row.hunk_hit && coverageGaps(row.file_coverage?.old).length) return 'coverage_incomplete';
  if (row.status !== 'scored') return 'unknown';
  return row.hunk_hit ? 'hit' : 'miss';
}

export function summarize(rows) {
  const outcomes = rows.map(outcomeOf);
  const scored = rows.filter((_, index) => ['hit', 'miss'].includes(outcomes[index]));
  const pairedCoverageGaps = rows.flatMap((row, index) => {
    const gaps = Object.fromEntries(['old', 'fixed'].map(side => [side,
      coverageGapEntries(row.file_coverage?.[side]).map(({ path, state, reason }) => ({ path, state, reason }))]));
    return gaps.old.length || gaps.fixed.length
      ? [{ ghsa: row.ghsa, outcome: outcomes[index], ...gaps }] : [];
  });
  const tally = (key, hit) => {
    const out = new Map();
    for (const row of scored) {
      for (const value of [].concat(row[key])) {
        const label = String(value);
        let entry = out.get(label);
        if (!entry) out.set(label, entry = { hits: 0, scored: 0 });
        entry.scored++; entry.hits += hit(row, value) ? 1 : 0;
      }
    }
    return Object.fromEntries(out);
  };
  const hits = scored.filter(row => row.hunk_hit).length;
  const localized = scored.filter(row => row.edited_lines);
  const localization = localized.reduce((totals, row) => {
    const { deleted_line_hit: hit, added_line_residuals: residuals } = row.edited_lines;
    totals.deleted_line_hits += Number(hit);
    totals.context_only_hunk_hits += Number(row.hunk_hit && !hit);
    totals.added_line_residual_alerts += residuals.length;
    totals.context_only_residual_alerts += row.fix_side_residual.length - residuals.length;
    return totals;
  }, { scored: localized.length, deleted_line_hits: 0, context_only_hunk_hits: 0,
    added_line_residual_alerts: 0, context_only_residual_alerts: 0 });
  const fileHits = scored.filter(row => row.file_hit).length;
  const alerts = rows.reduce((n, row) => n + (row.alerts_in_changed_files ?? 0), 0);
  const scoredAlerts = scored.reduce((n, row) => n + (row.alerts_in_changed_files ?? 0), 0);
  return {
    cases: rows.length, scored: scored.length, file_coverage: summarizeCoverage(rows),
    ...(pairedCoverageGaps.length ? { paired_coverage_gaps: pairedCoverageGaps } : {}),
    status: rows.reduce((acc, row) => ({ ...acc, [row.status]: (acc[row.status] ?? 0) + 1 }), {}),
    hunk_hits: hits, hunk_recall_wilson95: wilson(hits, scored.length),
    ...(localized.length ? { edited_lines: localization } : {}),
    hunk_hits_over_registered_cases: { hits, cases: rows.length, wilson95: wilson(hits, rows.length) },
    trace_hits: scored.filter(row => row.trace_hit).length,
    trace_recall_wilson95: wilson(scored.filter(row => row.trace_hit).length, scored.length),
    file_hits: fileHits, file_recall_wilson95: wilson(fileHits, scored.length),
    distinct_fixes_hit: new Set(scored.filter(row => row.hunk_hit).map(row => row.fix)).size,
    outcomes: outcomes.reduce((acc, outcome) => { acc[outcome]++; return acc; },
      { hit: 0, miss: 0, timeout: 0, unknown: 0, error: 0, coverage_incomplete: 0 }),
    diagnostics: rows.flatMap((row, index) => ['hit', 'miss'].includes(outcomes[index]) ? [] : [{
      ghsa: row.ghsa, status: row.status, outcome: outcomes[index],
      scan_sides: row.scan_sides ?? { old: row.scan_notes }, detail: row.detail,
      old_coverage_gaps: coverageGaps(row.file_coverage?.old),
    }]),
    // Review budget: every alert in a changed file is something a reviewer reads.
    review_budget: { alerts_in_changed_files: alerts,
      family_alerts_in_changed_files: rows.reduce((n, row) => n + (row.family_alerts_in_changed_files ?? 0), 0),
      per_scored_case: scored.length ? Math.round(10 * scoredAlerts / scored.length) / 10 : 0 },
    fix_side_residual_alerts: scored.reduce((n, row) => n + row.fix_side_residual.length, 0),
    by_family: tally('families', (row, family) => row.matched_hunk_families?.includes(family)),
    by_ecosystem: tally('ecosystem', row => row.hunk_hit),
  };
}

// Async child processes so --jobs really runs cases side by side.
const SCAN_PROCESS_TIMEOUT_MS = 30 * 60_000;

function runProcess(command, args, { cwd, env, timeout = SCAN_PROCESS_TIMEOUT_MS, bytes = false, discardStdout = false } = {}) {
  return new Promise(done => {
    const child = spawn(command, args, { cwd, env: { ...process.env, ...env },
      ...(discardStdout ? { stdio: ['ignore', 'ignore', 'pipe'] } : {}) });
    const out = [], err = [];
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeout);
    child.stdout?.on('data', chunk => out.push(chunk));
    child.stderr.on('data', chunk => err.push(chunk));
    child.on('error', error => { clearTimeout(timer); done({ status: -1, stdout: '', stderr: String(error) }); });
    child.on('close', status => { clearTimeout(timer);
      const stdout = Buffer.concat(out);
      done({ status, timedOut, stdout: bytes ? stdout : stdout.toString('utf8'), stderr: Buffer.concat(err).toString('utf8') });
    });
  });
}

const git = (dir, ...args) => runProcess('git', ['-C', dir, ...args], { timeout: 900000 });

const gitBytes = (dir, ...args) => runProcess('git', ['-C', dir, ...args], {
  timeout: 900000, bytes: true, env: { GIT_DIFF_OPTS: '',
    GIT_LITERAL_PATHSPECS: '0', GIT_GLOB_PATHSPECS: '0', GIT_NOGLOB_PATHSPECS: '0', GIT_ICASE_PATHSPECS: '0' },
});
const byPath = (a, b) => a.path < b.path ? -1 : a.path === b.path ? 0 : 1;
const utf8 = raw => new TextDecoder('utf-8', { fatal: true }).decode(raw);
const packet = (path, raw) => ({ path, bytes: raw.length, sha256: sha256(raw) });

async function nextBlobChunk(reader, path) {
  const chunk = await reader.next();
  if (chunk.done) throw new Error('Truncated prepared source: ' + path);
  return chunk.value;
}

async function readBatchBlob(stream, path) {
  let end = stream.pending.indexOf(10);
  while (end < 0 && stream.pending.length <= 128) {
    stream.pending = Buffer.concat([stream.pending, await nextBlobChunk(stream.reader, path)]);
    end = stream.pending.indexOf(10);
  }
  const header = end >= 0 && end <= 128 && stream.pending.toString('ascii', 0, end).match(/^blob (0|[1-9]\d*)$/);
  if (!header) throw new Error('Prepared source could not be read: ' + path);
  stream.pending = stream.pending.subarray(end + 1);
  const size = Number(header[1]);
  let raw = stream.pending.subarray(0, size);
  stream.pending = stream.pending.subarray(raw.length);
  if (raw.length < size) {
    const first = raw;
    raw = Buffer.allocUnsafe(size);
    first.copy(raw);
    for (let offset = first.length; offset < size;) {
      if (!stream.pending.length) stream.pending = await nextBlobChunk(stream.reader, path);
      const bytes = Math.min(size - offset, stream.pending.length);
      stream.pending.copy(raw, offset, 0, bytes);
      stream.pending = stream.pending.subarray(bytes);
      offset += bytes;
    }
  }
  if (!stream.pending.length) stream.pending = await nextBlobChunk(stream.reader, path);
  if (stream.pending[0] !== 10) throw new Error('Invalid prepared source framing: ' + path);
  stream.pending = stream.pending.subarray(1);
  return raw;
}

async function materialize(repo, sources) {
  const requests = sources.flatMap(({ revision, paths }) => paths.map(path => revision + ':' + path + '\0'));
  const packets = sources.map(() => []);
  if (!requests.length) return packets;
  // NUL-delimited requests preserve arbitrary Git paths. Read one blob at a time.
  const child = spawn('git', ['-C', repo, 'cat-file', '--batch=%(objecttype) %(objectsize)', '-z'],
    { stdio: ['pipe', 'pipe', 'ignore'] });
  const status = new Promise(done => {
    child.once('error', () => done(-1));
    child.once('close', done);
  });
  const timer = setTimeout(() => child.kill('SIGKILL'), 900000);
  child.stdin.on('error', () => {}); // Child failure is checked via the stream and exit code.
  child.stdin.end(requests.join(''));
  const stream = { reader: child.stdout[Symbol.asyncIterator](), pending: Buffer.alloc(0) };
  try {
    for (const [index, { paths, target }] of sources.entries()) {
      if (!paths.length) continue;
      timer.refresh();
      const directories = new Set();
      for (const path of paths) {
        const raw = await readBatchBlob(stream, path);
        const location = join(target, path);
        const directory = dirname(location);
        if (!directories.has(directory)) {
          mkdirSync(directory, { recursive: true });
          directories.add(directory);
        }
        writeFileSync(location, raw);
        packets[index].push(packet(path, raw));
      }
    }
    if (stream.pending.length || !(await stream.reader.next()).done || await status !== 0) {
      throw new Error('Unexpected Git response while preparing source blobs');
    }
    return packets.map(side => side.sort(byPath));
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await status;
  }
}

function verifyPreparedBytes(root, expected) {
  const files = [];
  const visit = (directory, prefix) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const location = join(directory, entry.name), relative = prefix + entry.name;
      if (entry.isDirectory()) visit(location, relative + '/');
      else if (entry.isFile()) files.push(packet(relative, readFileSync(location)));
      else throw new Error('Unexpected input in prepared source: ' + relative);
    }
  };
  visit(root, '');
  if (caseDigest(files.sort(byPath)) !== caseDigest(expected)) {
    throw new Error('Prepared source byte fingerprints differ');
  }
}

function readCoverage(path, notes) {
  try {
    const raw = readFileSync(path);
    notes.coverage_report_sha256 = sha256(raw);
    notes.coverage_report_bytes = raw.length;
    return parseEngineCoverage(raw);
  } catch (error) {
    notes.coverage_report_issue = error.code === 'ENOENT' ? 'missing' : 'invalid';
    return null;
  }
}

export function verifyPatternRuleInventory(sarif, inventory, coverage, failedExit = false) {
  if (!inventory || failedExit) return undefined;
  const expected = new Set(inventory.ids);
  const normalize = id => typeof id === 'string' && id.split('.').slice(-2).join('.');
  for (const run of sarif.runs) {
    const rules = run?.tool?.driver?.rules;
    const reported = Array.isArray(rules) ? rules.map(rule => normalize(rule?.id)) : [];
    if (reported.length !== expected.size || new Set(reported).size !== expected.size
      || !reported.every(id => expected.has(id))
      || (run?.results ?? []).some(item => !expected.has(normalize(item?.ruleId)))) {
      throw new RecallInputDrift('Scanner rule inventory differs from the pinned rules');
    }
  }
  if (![undefined, 0].includes(coverage?.skippedRules)) {
    throw new RecallInputDrift('Scanner reported skipped rules or an invalid rule execution record');
  }
  return inventory.sha256;
}

function coverageReportPath(profile, report, collectCoverage) {
  if (collectCoverage && profile.engine === 'semgrep' && profile.commands[0].argv.includes('--sarif-output')) {
    return report + '.coverage.json';
  }
  return null;
}

// Scan with the source as cwd so SARIF URIs are relative to it.
export async function scan(context, source, report = `${source}.sarif`, collectCoverage = false) {
  rmSync(report, { force: true });
  mkdirSync(dirname(report), { recursive: true });
  const coveragePath = coverageReportPath(context.profile, report, collectCoverage);
  if (coveragePath) rmSync(coveragePath, { force: true });
  const extra = coveragePath ? [...context.extra, '--json-output', coveragePath, '--verbose'] : context.extra;
  const argv = profileArgv(context.profile, { bin: context.bin, rules: context.rules, report, source: '.', extra });
  const started = performance.now();
  const run = await runProcess(argv[0], argv.slice(1), { cwd: source,
    env: { HOME: process.env.HOME ?? '/tmp', PYTHONIOENCODING: 'utf-8', LANG: 'C.UTF-8' } });
  const execution = { failed_exit: ![0, 1].includes(run.status), exit_code: run.status,
    ...(run.timedOut ? { watchdog_timeout: true } : {}),
    timeouts: Number(Boolean(run.timedOut)), duration_ms: Math.round(performance.now() - started) };
  const coverage = coveragePath && readCoverage(coveragePath, execution);
  execution.timeouts = Math.max(execution.timeouts, coverage?.timeouts ?? 0);
  if (!existsSync(report)) {
    throw Object.assign(new Error('Scan produced no SARIF report'), {
      diagnostics: execution,
    });
  }
  const reportBytes = readFileSync(report);
  const diagnostics = { ...execution, report_sha256: sha256(reportBytes), report_bytes: reportBytes.length };
  try {
    const sarif = JSON.parse(utf8(reportBytes));
    if (!Array.isArray(sarif?.runs) || !sarif.runs.length) throw new Error('Scan produced no SARIF run');
    diagnostics.rule_inventory_sha256 = verifyPatternRuleInventory(sarif, context.ruleInventory, coverage, execution.failed_exit);
    const findings = sarifFindings(sarif, context.packetPaths, undefined, undefined, true);
    findings.notes = { ...diagnostics, ...scanNotes(sarif) };
    findings.coverage = coverage;
    findings.notes.timeouts = Math.max(execution.timeouts, findings.notes.timeouts);
    return findings;
  } catch (error) {
    throw Object.assign(error, { diagnostics });
  }
}

// Keep engine failures and incomplete analysis out of detector miss counts.
function notificationKind(note) {
  const descriptor = note.descriptor?.id ?? '';
  const detail = note.message?.text ?? '';
  if (descriptor === 'Out of memory') return 'incomplete';
  if (descriptor === 'SemgrepWarning' && detail.startsWith('SemgrepWarning:')) {
    const graphMissing = detail.includes('the interfile graph could not be built:')
      && detail.trimEnd().endsWith('interfile taint rules did not run on them');
    const depthLimited = detail.includes('the interfile search stopped at depth ')
      && detail.includes('with calls beyond it, so a longer chain of calls from a source to a sink is not followed');
    if (graphMissing || depthLimited) return 'incomplete';
  }
  // Parse messages can quote arbitrary source text after the diagnostic header.
  const message = detail.split(/\n|`/)[0];
  if (/syntax|pars/i.test(descriptor)) return 'parse';
  if (/timeout|timed out/i.test(`${descriptor} ${message}`)) return 'timeout';
  return /syntax|pars/i.test(message) ? 'parse' : 'other';
}

export function scanNotes(sarif) {
  const notes = { timeouts: 0, parse_errors: 0, blocking_parse_errors: 0, other: 0 };
  for (const run of sarif.runs ?? []) {
    for (const invocation of run.invocations ?? []) {
      if (invocation.executionSuccessful === false) notes.other++;
      for (const note of invocation.toolExecutionNotifications ?? []) {
        const kind = notificationKind(note);
        if (kind === 'timeout') notes.timeouts++;
        else if (kind === 'parse') {
          notes.parse_errors++;
          if (!['warning', 'note'].includes(note.level)) notes.blocking_parse_errors++;
        }
        else if (kind === 'incomplete' || note.level === 'error') notes.other++;
      }
    }
  }
  return notes;
}

const emptyPreparedDiff = Buffer.alloc(0);
const emptyPreparedDiffSha256 = sha256(emptyPreparedDiff);

function readPreparedEvidence(read, record, restoreEmptyDiff) {
  const inventory = read('changes.z');
  if (sha256(inventory) !== record.changed_files_sha256) throw new Error('Prepared changed-file inventory fingerprint differs');
  let patch;
  try {
    patch = read('diff.patch');
  } catch (error) {
    const packets = record.source_packets;
    if (error.code !== 'ENOENT' || !restoreEmptyDiff || record.diff_sha256 !== emptyPreparedDiffSha256
      || !['old', 'fixed'].every(side => Array.isArray(packets?.[side]) && packets[side].length === 0)) throw error;
    patch = restoreEmptyDiff();
  }
  if (sha256(patch) !== record.diff_sha256) throw new Error('Prepared diff byte fingerprint differs');
  return { patch, inventory };
}

// Fetch once per case and keep the old/new trees, so several rulesets can be
// scored against the same materialized fixes.
function bindPreparedCase(directory, record, key, row, scope, restoreEmptyDiff) {
  if (record.case_sha256 !== key) throw new Error('Prepared case fingerprint differs');
  if (record.status !== 'ready') return record;
  if (record.revisions?.fixed !== row.fix || !/^[0-9a-f]{40}$/.test(record.revisions?.old ?? '')) {
    throw new Error('Prepared source revisions differ');
  }
  const { patch, inventory } = readPreparedEvidence(name => readFileSync(join(directory, name)), record, restoreEmptyDiff);
  const editedLines = {};
  const hunks = parseHunks(patch.toString('utf8'), scopeExtensions(row.ecosystem, scope), editedLines);
  return { ...record, changes: changedFiles(inventory), hunks, editedLines,
    old: record.source_packets.old.length ? join(directory, 'old') : null,
    new: record.source_packets.fixed.length ? join(directory, 'new') : null };
}

async function prepareChanges(repo, dir, parent, fix, extensions) {
  // The byte-pinned evidence uses Git's standard paths and hunk context.
  const diffOptions = ['--no-color', '--no-ext-diff', '--no-textconv', '-O/dev/null'];
  const [inventory, diff] = await Promise.all([
    gitBytes(repo, 'diff', ...diffOptions, '--name-status', '--no-renames', '-z', parent, fix, '--'),
    gitBytes(repo, '-c', 'core.quotePath=false', '-c', 'diff.suppressBlankEmpty=false', 'diff', ...diffOptions,
      '--src-prefix=a/', '--dst-prefix=b/', '--diff-algorithm=myers', '--indent-heuristic',
      '--find-renames=50%', '-l1000', '--inter-hunk-context=0', '-U5', parent, fix, '--',
      ...extensions.map(ext => '*.' + ext)),
  ]);
  if (inventory.status !== 0) throw new Error('Prepared changed-file inventory could not be read');
  const changes = changedFiles(inventory.stdout);
  const additions = new Set(changes.filter(row => row.status === 'A').map(row => row.path));
  if (diff.status !== 0) throw new Error('Prepared case diff could not be read');
  const hunks = parseHunks(diff.stdout.toString('utf8'), extensions);
  const oldPaths = Object.keys(hunks).filter(path => !additions.has(path));
  const fixedPaths = [...new Set(Object.values(hunks).map(entry => entry.new_path).filter(Boolean))];
  const [old, fixed] = await materialize(repo, [
    { revision: parent, paths: oldPaths, target: join(dir, 'old') },
    { revision: fix, paths: fixedPaths, target: join(dir, 'new') },
  ]);
  writeFileSync(join(dir, 'changes.z'), inventory.stdout);
  writeFileSync(join(dir, 'diff.patch'), diff.stdout);
  return { status: 'ready', revisions: { old: parent, fixed: fix },
    changed_files_sha256: sha256(inventory.stdout), diff_sha256: sha256(diff.stdout), source_packets: { old, fixed } };
}

let revisionCloneSupport;
const gitSupportsRevisionClone = () => revisionCloneSupport ??= runProcess('git', ['clone', '-h'], { timeout: 30000 })
  .then(({ stdout, stderr }) => /--(?:\[no-\])?revision(?:\s|=)/.test(`${stdout}\n${stderr}`));

async function buildPreparedCase(dir, row, scope) {
  const repo = join(dir, 'repo');
  const url = `https://github.com/${row.repository}.git`;
  const clone = await gitSupportsRevisionClone();
  const transport = ['--filter=blob:none', '--depth=2'];
  const fetched = clone
    ? await git(dir, 'clone', '-q', '--bare', '--no-tags', ...transport, '--revision', row.fix, url, repo)
    : await fetchRevision(repo, url, row.fix, transport);
  if (fetched.status !== 0) return { status: 'unfetchable' };
  const revision = await git(repo, 'rev-list', '--parents', '--max-count=1', clone ? 'HEAD' : 'FETCH_HEAD');
  const [fix, parent] = revision.stdout.trim().split(/\s+/);
  if (revision.status !== 0 || fix !== row.fix) throw new Error('Fetched case revision differs from the manifest');
  if (!parent) return { status: 'no_parent' };
  return prepareChanges(repo, dir, parent, fix, scopeExtensions(row.ecosystem, scope));
}

async function fetchRevision(repo, url, fix, transport) {
  mkdirSync(repo, { recursive: true });
  const initialized = await git(repo, 'init', '-q');
  if (initialized.status !== 0) return initialized;
  const remote = await git(repo, 'remote', 'add', 'origin', url);
  if (remote.status !== 0) return remote;
  return git(repo, 'fetch', '-q', ...transport, 'origin', fix);
}

export async function publishPreparedCase(staging, directory, { rename = renameSync, platform = process.platform } = {}) {
  const record = join(directory, 'case.json');
  for (const wait of [25, 75, 150, null]) {
    try {
      rename(staging, directory);
      return;
    } catch (error) {
      if (existsSync(record)) return;
      if (wait === null || platform !== 'win32' || !['EACCES', 'EBUSY', 'EPERM'].includes(error.code)) throw error;
    }
    await delay(wait);
  }
}

function preparedCaseDirectory(workdir, key, scope) {
  return join(workdir, scope === 'scannable' ? 'cases-v4-scannable' : 'cases-v4', key);
}

function restorePreparedEmptyDiff(workdir, directory) {
  const root = realpathSync.native(workdir);
  const name = relative(workdir, directory);
  const target = reviewCapturePath(root, name);
  if (target !== join(root, name)) throw new Error('Prepared case cache directory is redirected');
  try { writeFileSync(join(target, 'diff.patch'), emptyPreparedDiff, { flag: 'wx' }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  return readFileSync(reviewCapturePath(target, 'diff.patch'));
}

async function prepareCase(workdir, row, scope = 'ecosystem') {
  const key = caseDigest([row]);
  const directory = preparedCaseDirectory(workdir, key, scope), cache = dirname(directory);
  const record = join(directory, 'case.json');
  const read = () => bindPreparedCase(directory, JSON.parse(readFileSync(record, 'utf8')), key, row, scope,
    () => restorePreparedEmptyDiff(workdir, directory));
  if (existsSync(record)) return read();

  mkdirSync(cache, { recursive: true });
  // Keep Git pack paths short on Windows and publish the staging directory by rename.
  const staging = mkdtempSync(join(workdir, 'c-'));
  try {
    const data = await buildPreparedCase(staging, row, scope);
    if (data.status === 'unfetchable') return data;
    rmSync(join(staging, 'repo'), { recursive: true, force: true });
    writeFileSync(join(staging, 'case.json'), JSON.stringify({ ...data, case_sha256: key }));
    await publishPreparedCase(staging, directory);
    return read();
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

class RecallInputDrift extends Error {}

function verifyRulesBytes(context) {
  if (sha256(readFileSync(context.rules)) !== context.rulesSha256) {
    throw new RecallInputDrift('Scan ruleset byte fingerprint differs');
  }
}

function reportReferences(context, report, diagnostics) {
  const local = path => relative(context.workdir, path).split(sep).join('/');
  const coverage = coverageReportPath(context.profile, report, true);
  return { sarif: diagnostics.report_sha256 ? { path: local(report), sha256: diagnostics.report_sha256 } : null,
    native_report: coverage && diagnostics.coverage_report_sha256
      ? { path: local(coverage), sha256: diagnostics.coverage_report_sha256 } : null,
    ...(diagnostics.target_inventory_sha256 ? {
      target_inventory: { path: local(`${report}.targets`), sha256: diagnostics.target_inventory_sha256 },
    } : {}) };
}

function uncoveredPolicyPaths(paths, findings, ruleExcludes) {
  const { coverage, notes } = findings;
  if (!coverage || notes.failed_exit !== false || notes.timeouts || notes.other || notes.blocking_parse_errors) return [];
  const reported = new Set(findings.map(finding => finding.path));
  return [...paths].filter(path => {
    if (reported.has(path) || coverage.scanned.has(path) || coverage.problems.has(path)) return false;
    const skip = coverage.skipped.get(path);
    // A generic engine skip needs independent proof from the applicable rules.
    return !coverage.skipped.has(path) || skip === 'semgrepignore_patterns_match'
      || (skip === 'always_skipped' && ruleExcludes(path));
  });
}

function confirmPathExclusions(coverage, unresolved, policy, ignored = null) {
  coverage.policyExclusions = new Map();
  for (const path of unresolved) {
    if (policy.ruleExcludes(path)) coverage.policyExclusions.set(path, 'rule_path_exclusions');
    else if (policy.usesTargetInventory) {
      if (ignored?.(path)) coverage.policyExclusions.set(path, 'engine_target_ignore');
    } else if (coverage.skipped.get(path) === 'semgrepignore_patterns_match') {
      coverage.policyExclusions.set(path, 'engine_coverage_ignore');
    }
  }
}

async function observePathPolicy(context, source, report, paths, findings) {
  const policy = context.pathPolicy;
  if (!policy) return;
  const unresolved = uncoveredPolicyPaths(paths, findings, policy.ruleExcludes);
  if (!unresolved.length) return;
  const { coverage, notes } = findings;
  let ignored = null;
  if (policy.usesTargetInventory && unresolved.some(path => !policy.ruleExcludes(path))) {
    const [bin, ...argv] = profileArgv(context.profile, { bin: context.bin, rules: context.rules,
      report, source: '.', extra: context.extra });
    const outputArg = argv.indexOf('--sarif-output');
    if (outputArg >= 0) {
      argv.splice(outputArg, 2);
      argv.splice(argv.length - 1, 0, '--x-ls-long');
      const observed = await runProcess(bin, argv, { cwd: source, timeout: 30000 });
      if (observed.status === 0) ignored = engineTargetIgnores(observed.stdout, source);
      if (ignored) {
        writeFileSync(`${report}.targets`, observed.stdout);
        notes.target_inventory_sha256 = sha256(observed.stdout);
      }
    }
  }
  confirmPathExclusions(coverage, unresolved, policy, ignored);
}

function captureReference(context, source, report, diagnostics) {
  return { source_root: relative(context.workdir, source).split(sep).join('/'), ...reportReferences(context, report, diagnostics) };
}

async function withOpenGrepSource(profile, source, paths, run) {
  const exceedsWindowsLimit = root => [...paths].some(path => join(root, path).length >= 260);
  if (process.platform !== 'win32' || profile.engine !== 'semgrep' || !exceedsWindowsLimit(source)) return run(source);
  // OpenGrep's native scanner may silently drop findings when it cannot open long paths.
  const root = mkdtempSync(join(tmpdir(), 'cf-scan-'));
  const alias = join(root, basename(source));
  try {
    if (exceedsWindowsLimit(alias)) throw new Error('OpenGrep input path exceeds the Windows limit under the temporary directory');
    symlinkSync(source, alias, 'junction');
    return await run(alias);
  } finally {
    rmSync(alias, { force: true });
    rmdirSync(root);
  }
}

async function observeSide(context, source, report, expected) {
  if (!source) return { findings: [], diagnostics: null, submitted: false };
  let diagnostics;
  let submitted = false;
  try {
    verifyPreparedBytes(source, expected);
    verifyRulesBytes(context);
    submitted = true;
    const packetPaths = new Set(expected.map(row => row.path));
    const findings = await withOpenGrepSource(context.profile, source, packetPaths, async scanSource => {
      const result = await scan({ ...context, packetPaths }, scanSource, report, true);
      await observePathPolicy(context, scanSource, report, packetPaths, result);
      if (scanSource !== source) result.notes.windows_source_alias = true;
      return result;
    });
    diagnostics = findings.notes;
    verifyRulesBytes(context);
    verifyPreparedBytes(source, expected);
    const capture = captureReference(context, source, report, diagnostics);
    return { findings, diagnostics, coverage: findings.coverage, capture, submitted, verified: true };
  } catch (error) {
    if (error instanceof RecallInputDrift) throw error;
    return { findings: [], submitted, diagnostics: { ...(diagnostics ?? error.diagnostics),
      other: 1, detail: String(error.message).slice(-300) } };
  }
}

function classifyCaseScore(result, old, fixed) {
  const status = old.length ? 'scored' : fixed.length ? 'no_old_side_source' : 'no_in_language_source_change';
  const outcome = outcomeOf({ ...result, status });
  return { status: ['error', 'timeout', 'coverage_incomplete'].includes(outcome) ? 'incomplete' : status, outcome };
}

function ensureScanDirectory(path) {
  mkdirSync(path, { recursive: true });
  if (!lstatSync(path).isDirectory()) throw new Error('Scan directory is not a regular directory');
  return path;
}

function reserveCaseReports(root, advisory) {
  const path = join(root, advisory);
  try { mkdirSync(path); return path; }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    // A retry may share the scan root, while existing receipts retain their exact capture.
    return mkdtempSync(path + '-');
  }
}

async function scoreOne(context, row, scanRoot) {
  const prepared = await prepareCase(context.workdir, row, context.scope);
  if (prepared.status !== 'ready') return { status: prepared.status };
  const reports = prepared.old || prepared.new ? reserveCaseReports(scanRoot(), row.ghsa) : null;
  const { old: oldPackets, fixed: fixedPackets } = prepared.source_packets;
  const old = await observeSide(context, prepared.old, reports && join(reports, 'old.sarif'), oldPackets);
  const fixed = await observeSide(context, prepared.new, reports && join(reports, 'new.sarif'), fixedPackets);
  const families = familiesFor(row.cwes);
  const result = scoreCase({ families, hunks: prepared.hunks, editedLines: prepared.editedLines, oldFindings: old.findings,
    newFindings: fixed.findings, rules: context.ruleMap });
  const coverage = fileCoverage(prepared.changes, { packets: prepared.source_packets,
    scans: { old, fixed }, extensions: scopeExtensions(row.ecosystem, context.scope), isTestPath });
  const rowResult = { families, changed_files: Object.keys(prepared.hunks).sort(),
    ...(prepared.editedLines.version_assignments_only ? { version_assignments_only: true } : {}),
    revisions: prepared.revisions, source_packets: prepared.source_packets, diff_sha256: prepared.diff_sha256,
    changed_files_sha256: prepared.changed_files_sha256, file_coverage: coverage,
    scan_notes: old.diagnostics, scan_sides: { old: old.diagnostics, fixed: fixed.diagnostics },
    captures: { old: old.capture ?? null, fixed: fixed.capture ?? null }, ...result };
  return { ...rowResult, ...classifyCaseScore(rowResult, oldPackets, fixedPackets) };
}

async function pool(items, jobs, worker) {
  if (!Number.isSafeInteger(jobs) || jobs < 1) throw new Error('Recall jobs must be a positive integer');
  const out = new Array(items.length);
  let next = 0;
  let failure;
  await Promise.all(Array.from({ length: Math.min(jobs, items.length) }, async () => {
    try {
      while (!failure && next < items.length) {
        const index = next++;
        out[index] = await worker(items[index]);
      }
    } catch (error) { failure ??= { error }; }
  }));
  if (failure) throw failure.error;
  return out;
}

function options(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    if (!argv[i].startsWith('--')) { out._.push(argv[i]); continue; }
    const key = argv[i].slice(2);
    const value = argv[++i];
    out[key] = key in out ? [].concat(out[key], value) : value;
  }
  return out;
}


const scoreOptions = new Set(['manifest', 'rules', 'out', 'opengrep', 'profile', 'workdir', 'jobs',
  'extra-arg', 'checkpoint-dir', 'scope', 'scanner-path-policy', 'scannable-follow-up-out']);

function scoreWorkers(opts) {
  const jobs = Number(opts.jobs ?? 6);
  if (Array.isArray(opts.jobs) || !Number.isSafeInteger(jobs) || jobs < 1) {
    throw new Error('--jobs must be one positive integer');
  }
  return jobs;
}

function verifyScoreOptions(opts) {
  if (opts._.length) throw new Error('Unexpected positional arguments for score');
  if (Object.hasOwn(opts, 'workers')) throw new Error('Unknown score option --workers; use --jobs');
  for (const [key, value] of Object.entries(opts)) {
    if (key === '_') continue;
    if (!scoreOptions.has(key)) throw new Error('Unknown score option --' + key);
    const values = key === 'extra-arg' ? [].concat(value) : [value];
    if (values.some(arg => typeof arg !== 'string' || !arg
      || (key !== 'extra-arg' && arg.startsWith('--')))) {
      throw new Error('Expected a value for --' + key + ' (repeat only --extra-arg)');
    }
  }
  for (const key of ['manifest', 'rules', 'out']) {
    if (!opts[key]) throw new Error('Score requires --' + key);
  }
  if (opts.scope && !['ecosystem', 'scannable'].includes(opts.scope)) {
    throw new Error('--scope must be ecosystem or scannable');
  }
  const followUp = opts['scannable-follow-up-out'];
  if (followUp && (opts.scope === 'scannable' || resolve(followUp) === resolve(opts.out)
    || resolve(followUp + '.manifest.json') === resolve(opts.out)
    || [resolve(followUp), resolve(followUp + '.manifest.json')].includes(resolve(opts.manifest)))) {
    throw new Error('Scannable follow-up requires an ecosystem score and separate output paths');
  }
  scoreWorkers(opts);
  scannerPathPolicyEnabled(opts);
}

function freeze(opts) {
  const accepted = ['candidates', 'from', 'to', 'out', 'exclude-dir', 'per-repo', 'per-ecosystem'];
  if (opts._.length || Object.keys(opts).some(key => key !== '_' && !accepted.includes(key))) {
    throw new Error('Unexpected option for freeze');
  }
  const explicit = Object.hasOwn(opts, 'exclude-dir') ? [].concat(opts['exclude-dir']) : [];
  for (const directory of explicit) {
    if (typeof directory !== 'string' || !directory || directory.startsWith('--')
      || !statSync(directory, { throwIfNoEntry: false })?.isDirectory()) {
      throw new Error('--exclude-dir must name an existing evidence directory');
    }
  }
  const candidateBytes = readFileSync(opts.candidates);
  const candidates = JSON.parse(utf8(candidateBytes));
  const directories = new Set(explicit.map(directory => realpathSync(directory)));
  if (existsSync('docs/evidence')) directories.add(realpathSync('docs/evidence'));
  const prior = priorExposure(directories);
  const priorSetSha256 = sha256(JSON.stringify({ ids: [...prior.ids].sort(), fixes: [...prior.fixes].sort() }));
  const { cases, dropped } = selectCases(candidates, { from: opts.from, to: opts.to, prior,
    perRepo: Number(opts['per-repo'] ?? 3), perEcosystem: Number(opts['per-ecosystem'] ?? Infinity) });
  const manifest = { schema: 'factory.recall-heldout.v1', frozen_from: 'advisory metadata only; no fix diff read',
    candidate_metadata_sha256: sha256(candidateBytes),
    window: [opts.from, opts.to], exclusions: {
      prior_ids: prior.ids.size, prior_fix_commits: prior.fixes.size, prior_set_sha256: priorSetSha256,
    },
    dropped, counts: cases.reduce((acc, row) => ({ ...acc, [row.ecosystem]: (acc[row.ecosystem] ?? 0) + 1 }), {}),
    cases_sha256: caseDigest(cases), scoring_rule: 'hunk rule: CWE-family alert on an old-side -U5 hunk line, in-language non-test file, fix parent',
    cases };
  validateRecallManifest(manifest);
  writeFileSync(opts.out, `${JSON.stringify(manifest, null, 1)}\n`);
  console.log(`froze ${cases.length} cases (${manifest.cases_sha256})`, dropped);
}

function scoringContext(opts, rulesPath) {
  const rulesBytes = readFileSync(rulesPath);
  const records = requireRuleMetadata(rulesBytes);
  const ids = records.map(record => record.id).sort();
  // evaluate() reads the profile once so a working-tree edit during a long
  // paired run cannot give the two sides different profiles.
  const profileBytes = opts.profileBytes ?? readFileSync(opts.profile ?? 'deploy/deep-adapters/profiles/semgrep-pattern-limited.json');
  const profile = JSON.parse(utf8(profileBytes));
  const extra = [].concat(opts['extra-arg'] ?? []);
  const changesRuleSelection = /^(?:--(?:config|exclude-rule|severity|pattern|lang)(?:=|$)|-[cefl])/;
  if (extra.some(arg => changesRuleSelection.test(arg))) throw new Error('Extra scanner arguments cannot change the pinned rule selection');
  return { profile, profileSha256: sha256(profileBytes),
    pathPolicy: optionalScannerPolicy(opts, profile, records),
    bin: opts.opengrep ?? process.env.OPENGREP ?? 'opengrep', rules: resolve(rulesPath),
    rulesSha256: sha256(rulesBytes), ruleMap: familiesByRule(records), ruleInventory: { ids, sha256: caseDigest(ids) },
    extra, workdir: resolve(opts.workdir ?? '.factory/recall-work'),
    scope: opts.scope === 'scannable' ? 'scannable' : 'ecosystem' };
}

function scannerPathPolicyEnabled(opts) {
  const value = opts['scanner-path-policy'];
  if (Object.hasOwn(opts, 'scanner-path-policy') && !['true', 'false'].includes(value)) {
    throw new Error('--scanner-path-policy requires one value, true or false');
  }
  return value === 'true';
}

function optionalScannerPolicy(opts, profile, records) {
  if (!scannerPathPolicyEnabled(opts)) return null;
  const policy = scannerPathPolicy(profile, records);
  if (!policy) throw new Error('Scanner path evidence requires a verified OpenGrep coverage profile');
  return policy;
}

// Restartable qualification: a completed scored case (or control pair) is
// kept under the exact fingerprint of everything that decides its outcome,
// and reused only when every input matches. Timeouts and errors are never
// kept, so a resumed run rescans them.
export function checkpointKey(inputs) {
  return sha256(Buffer.from(JSON.stringify(inputs)));
}

export function readCheckpoint(root, inputs) {
  if (!root) return null;
  const path = join(root, `${checkpointKey(inputs)}.json`);
  if (!existsSync(path)) return null;
  try {
    const saved = JSON.parse(readFileSync(path, 'utf8'));
    return JSON.stringify(saved.inputs) === JSON.stringify(inputs)
      && saved.result_sha256 === sha256(JSON.stringify(saved.result)) ? saved.result : null;
  } catch { return null; }
}

export function writeCheckpoint(root, inputs, result) {
  if (!root) return;
  mkdirSync(root, { recursive: true });
  const path = join(root, `${checkpointKey(inputs)}.json`);
  const staging = `${path}.${process.pid}.tmp`;
  writeFileSync(staging, JSON.stringify({ inputs, result, result_sha256: sha256(JSON.stringify(result)) }));
  renameSync(staging, path);
}

// Only a finished, fully covered outcome is kept: scored hits and misses, and
// cases whose fix changes no in-language source. Incomplete coverage,
// unfetchable or parentless cases, timeouts and errors are always rescanned.
const EMPTY_CASE_STATUSES = new Set(['no_old_side_source', 'no_in_language_source_change']);
const scoredCase = row => row.status === 'scored' && ['hit', 'miss'].includes(row.outcome);
export function checkpointable(row) {
  return (scoredCase(row) || (EMPTY_CASE_STATUSES.has(row.status) && row.outcome === 'unknown'))
    && ['old', 'fixed'].every(side => Array.isArray(row.file_coverage?.[side])
      && !coverageGaps(row.file_coverage[side]).length);
}

// The scorer's own code is part of every checkpoint key.
let scorerFingerprint;
export function scorerSha256() {
  scorerFingerprint ??= caseDigest(['recall_harness.mjs', 'recall_coverage.mjs', 'recall_losses.mjs'].map(name =>
    packet(name, readFileSync(new URL(`./${name}`, import.meta.url)))));
  return scorerFingerprint;
}

// A saved row is reusable only while the captures and source packets it cites
// are still present in this work directory with the same bytes.
function checkpointCaptureIntact(root, capture, notes, packets, checkedSources, retained, initial = false) {
  if (!capture) {
    if (notes?.report_sha256 || notes?.coverage_report_sha256 || notes?.target_inventory_sha256) return false;
    return packets.length === 0 || (initial && notes?.watchdog_timeout === true
      && notes.failed_exit === true && notes.timeouts > 0);
  }
  if (!capture.sarif || capture.sarif.sha256 !== notes?.report_sha256
    || capture.native_report?.sha256 !== notes?.coverage_report_sha256) return false;
  if (capture.target_inventory?.sha256 !== notes?.target_inventory_sha256) return false;
  for (const kind of ['sarif', 'native_report', 'target_inventory']) {
    const artifact = capture[kind];
    if (!artifact) continue;
    const raw = readFileSync(reviewCapturePath(root, artifact.path));
    if (sha256(raw) !== artifact.sha256) return false;
    if (retained) retained[kind] = raw;
  }
  const source = reviewCapturePath(root, capture.source_root);
  if (!checkedSources.has(source)) {
    verifyPreparedBytes(source, packets);
    checkedSources.add(source);
  }
  if (retained) retained.source = source;
  return true;
}

function checkpointSideIntact(root, row, side, retained) {
  const packets = row.source_packets?.[side] ?? [];
  const checkedSources = new Set();
  const captured = retained ? (retained[side] = {}) : null;
  if (!checkpointCaptureIntact(root, row.captures?.[side], row.scan_sides?.[side], packets, checkedSources, captured)) return false;
  return !row.retried_serially || checkpointCaptureIntact(root, row.initial_captures?.[side],
    row.initial_scan_sides?.[side], packets, checkedSources, null, true);
}

export function checkpointArtifactsIntact(workdir, row, retained) {
  try {
    const root = realpathSync(workdir);
    return ['old', 'fixed'].every(side => checkpointSideIntact(root, row, side, retained));
  } catch { return false; }
}

function checkpointScoreIntact(workdir, row, input, scope) {
  try {
    const root = realpathSync(workdir);
    const key = caseDigest([input]);
    const directory = preparedCaseDirectory(root, key, scope);
    const read = name => readFileSync(reviewCapturePath(root, relative(root, join(directory, name))));
    const record = JSON.parse(utf8(read('case.json')));
    if (record.status !== 'ready' || record.case_sha256 !== key || record.revisions?.fixed !== input.fix
      || !/^[0-9a-f]{40}$/.test(record.revisions?.old ?? '') || caseInputFingerprint(record) !== caseInputFingerprint(row)) return false;
    readPreparedEvidence(read, record);
    return checkpointArtifactsIntact(root, row);
  } catch { return false; }
}

function readScoringManifest(path) {
  const bytes = readFileSync(path);
  const manifest = JSON.parse(utf8(bytes));
  return { path, cases: manifest.cases, casesSha256: validateRecallManifest(manifest), sha256: sha256(bytes) };
}

export async function scoreManifest(manifestPath, rulesPath, opts = {}, context = null) {
  return scorePreparedManifest(readScoringManifest(manifestPath), opts, context ?? scoringContext(opts, rulesPath));
}

async function scorePreparedManifest(manifest, opts, context) {
  const jobs = scoreWorkers(opts);
  const checkpoints = opts['checkpoint-dir'] ? resolve(opts['checkpoint-dir']) : null;
  const engine = context.engine ?? (checkpoints ? await bindRecallEngine(context.profile, context.bin) : null);
  if (engine) context.bin = engine.path;
  const verifyPins = async operation => {
    if (engine) await verifyBoundEngine(engine, operation);
    verifyRulesBytes(context);
  };
  await verifyPins('case scoring');
  mkdirSync(context.workdir, { recursive: true });
  const checkpointInputs = row => ({ schema: 'factory.recall-case-checkpoint.v3', scorer_sha256: scorerSha256(),
    manifest_cases_sha256: manifest.casesSha256, case_sha256: caseDigest([row]), ruleset_sha256: context.rulesSha256,
    profile_sha256: context.profileSha256, engine_sha256: engine.receipt.executable_sha256,
    engine_args: context.extra, scope: context.scope, case_workers: jobs, scanner_path_policy: Boolean(context.pathPolicy) });
  let scanDirectory;
  const scanRoot = () => {
    if (scanDirectory) return scanDirectory;
    const prefix = join(context.workdir, 'scan-');
    if (!checkpoints) return scanDirectory = mkdtempSync(prefix);
    const key = checkpointKey({ directory: checkpoints, inputs: checkpointInputs(manifest.cases[0]) });
    return scanDirectory = ensureScanDirectory(prefix + key.slice(0, 16));
  };
  const one = async (row, reports = scanRoot) => {
    try { return { ...row, ...(await scoreOne(context, row, reports)) }; }
    catch (error) {
      if (error instanceof RecallInputDrift) throw error;
      return { ...row, status: 'error', detail: String(error.message).slice(-300) };
    }
  };
  const resumed = [];
  const checkpointed = async (row, staged) => {
    const inputs = checkpointInputs(row);
    const saved = readCheckpoint(checkpoints, inputs);
    if (saved && checkpointable(saved) && checkpointScoreIntact(context.workdir, saved, row, context.scope)) {
      resumed.push(row.ghsa);
      return saved;
    }
    const result = await one(row);
    if (checkpointable(result)) staged.push({ inputs, result });
    return result;
  };
  const rows = [];
  if (checkpoints) {
    const staged = [];
    let publishing = Promise.resolve();
    const publish = () => {
      const batch = staged.splice(0);
      publishing = publishing.then(async () => {
        await verifyPins('case checkpoint');
        for (const { inputs, result } of batch) writeCheckpoint(checkpoints, inputs, result);
      });
      return publishing;
    };
    const batchSize = Math.max(16, jobs);
    // A slow case does not keep idle workers at a checkpoint boundary.
    rows.push(...await pool(manifest.cases, jobs, async row => {
      const result = await checkpointed(row, staged);
      if (staged.length >= batchSize) await publish();
      return result;
    }));
    if (staged.length) await publish();
    else await verifyPins('case scoring');
  } else {
    rows.push(...await pool(manifest.cases, jobs, row => one(row)));
  }
  // Engine timeouts depend on machine load; repeat those cases one at a time
  // A retry keeps the same scanner settings and runs without peer cases.
  let retried = false;
  for (let index = 0; index < rows.length; index++) {
    if (rows[index].outcome !== 'timeout') continue;
    retried = true;
    const initial = rows[index];
    const row = manifest.cases[index];
    const recovered = { ...(await one(row, () => ensureScanDirectory(join(scanRoot(), 'serial')))), retried_serially: true,
      initial_scan_sides: initial.scan_sides, initial_captures: initial.captures };
    rows[index] = recovered;
    if (checkpoints && checkpointable(recovered) && checkpointScoreIntact(context.workdir, recovered, row, context.scope)) {
      await verifyPins('serial case checkpoint');
      writeCheckpoint(checkpoints, checkpointInputs(row), recovered);
    }
  }
  if (!checkpoints || retried) await verifyPins('case scoring');
  return { schema: 'factory.recall-result.v1', manifest: manifest.path, manifest_cases_sha256: manifest.casesSha256,
    manifest_sha256: manifest.sha256, ruleset_sha256: context.rulesSha256, profile_sha256: context.profileSha256,
    scope: context.scope, engine_args: context.extra, case_workers: jobs,
    ...(context.ruleInventory ? { pattern_rule_inventory: context.ruleInventory } : {}),
    ...(context.pathPolicy ? { scanner_path_policy: context.pathPolicy.proof } : {}),
    scan_directory: scanDirectory ? basename(scanDirectory) : null,
    ...(checkpoints ? { resumed_cases: resumed.sort() } : {}),
    argv: profileArgv(context.profile, { bin: context.bin, rules: '{rules}', report: '{report}', source: '{source}', extra: context.extra }),
    summary: summarize(rows), cases: rows };
}

export function scannableFollowUpPath(path) {
  return !isTestPath(path) && SCANNABLE_EXTENSIONS.includes(extname(path).slice(1));
}

function needsScannableFollowUp(row) {
  return outcomeOf(row) !== 'hit' && Object.values(row.file_coverage ?? {}).some(files =>
    files.some(file => file.reason === 'outside_ecosystem_language' && scannableFollowUpPath(file.path)));
}

async function score(opts) {
  verifyScoreOptions(opts);
  const manifest = readScoringManifest(opts.manifest);
  const context = scoringContext(opts, opts.rules);
  const engine = await bindRecallEngine(context.profile, context.bin);
  context.engine = engine;
  const out = await scorePreparedManifest(manifest, opts, context);
  await verifyBoundEngine(engine, 'scoring');
  verifyEvaluationManifests([manifest], 'Score');
  writeFileSync(opts.out, `${JSON.stringify({ ...out, engine: engine.receipt }, null, 1)}\n`);
  console.log(JSON.stringify(out.summary, null, 1));
  const followUp = opts['scannable-follow-up-out'];
  if (!followUp) return;
  const selected = new Set(out.cases.filter(needsScannableFollowUp).map(row => row.ghsa));
  if (selected.size === 0) {
    console.log('Scannable follow-up has no eligible unresolved cases');
    return;
  }
  const cases = manifest.cases.filter(row => selected.has(row.ghsa));
  const path = followUp + '.manifest.json';
  const bytes = Buffer.from(`${JSON.stringify({ schema: 'factory.recall-scannable-follow-up.v1',
    parent_manifest_sha256: manifest.sha256, cases_sha256: caseDigest(cases), cases }, null, 1)}\n`);
  if (!existsSync(path)) writeFileSync(path, bytes, { flag: 'wx' });
  const subset = readScoringManifest(path);
  if (subset.sha256 !== sha256(bytes)) throw new Error('Scannable follow-up manifest differs from the selected cases');
  const secondary = await scorePreparedManifest(subset, opts, { ...context, scope: 'scannable' });
  await verifyBoundEngine(engine, 'scannable follow-up');
  verifyEvaluationManifests([manifest, subset], 'Scannable follow-up');
  writeFileSync(followUp, `${JSON.stringify({ ...secondary, engine: engine.receipt }, null, 1)}\n`, { flag: 'wx' });
  console.log(JSON.stringify({ scannable_follow_up: secondary.summary }, null, 1));
}

// Accept/reject gates for one candidate ruleset against a baseline.
function measuredOutcome(row) {
  return row.status ? outcomeOf(row) : row.hunk_hit ? 'hit' : 'miss';
}

function caseInputFingerprint(row) {
  return caseDigest([row.revisions ?? null, row.diff_sha256 ?? null, row.source_packets ?? null,
    row.changed_files_sha256 ?? null]);
}

function sameAdjudicationScope(result, evidence) {
  return ['manifest_sha256', 'manifest_cases_sha256', 'profile_sha256']
    .every(name => result[name] === evidence[name]);
}

function completeCandidateMiss(row) {
  return row.status === 'scored' && measuredOutcome(row) === 'miss'
    && Array.isArray(row.file_coverage?.old) && Array.isArray(row.file_coverage?.fixed)
    && !coverageGaps(row.file_coverage.fixed).length;
}

function adjudicatedFpMiss(policy, before, old, after, row) {
  const known = policy?.cases.get(old.ghsa);
  if (!known || !completeCandidateMiss(row)) return false;
  const evidence = policy.receipt;
  if (before.ruleset_sha256 !== evidence.ruleset_sha256) return false;
  if (JSON.stringify(before.engine_args ?? []) !== JSON.stringify(evidence.engine_args)) return false;
  if (!sameAdjudicationScope(before, evidence) || !sameAdjudicationScope(after, evidence)) return false;
  const input = caseInputFingerprint(known.source);
  return caseInputFingerprint(old) === input && caseInputFingerprint(row) === input
    && hunkAdjudicationIdentity(old, known.spanBound) === known.identity;
}

function recordLostHit(changes, pair, old, row) {
  const target = adjudicatedFpMiss(changes.lossPolicy, pair.before, old, pair.after, row)
    ? changes.lostFpOnly : changes.lost;
  target.push(row.ghsa);
  changes.rawLost.push(row.ghsa);
}

function newCoverageEntries(before, after, side) {
  const key = ({ path, state, reason }) => JSON.stringify([path, state, reason]);
  const previous = new Set(coverageGapEntries(before.file_coverage?.[side]).map(key));
  const candidate = after.file_coverage?.[side] ?? [];
  const nativeScanned = new Set((before.file_coverage?.[side] ?? [])
    .filter(file => file.state === 'reported_scanned').map(file => file.path));
  const lostScope = candidate.filter(file => file.reason === 'scanner_path_policy' && nativeScanned.has(file.path))
    .map(file => ({ ...file, state: 'partial', reason: 'scanner_policy_scope_loss' }));
  return [...coverageGapEntries(candidate).filter(file => !previous.has(key(file))), ...lostScope];
}

const isParserGap = file => file.state === 'partial' && file.reason === 'parse';

function hasNewCoverageGaps(before, after) {
  return ['old', 'fixed'].some(side => {
    const observations = after.parser_probe?.[side]?.observations ?? [];
    return newCoverageEntries(before, after, side).some(file => !isParserGap(file) ||
      !file.sha256 || !observations.some(item => item.state === 'parse_limited'
        && item.path === file.path && item.sha256 === file.sha256));
  });
}

function parserProbeState(run, target) {
  if (run.timedOut) return 'unresolved';
  if (run.status === 0) return 'parsed';
  if (run.status === 3 && /node type: ERROR|(?:syntax|parse) error|PartialParsing/i.test(run.stderr)) return 'parse_limited';
  // A fatal syntax diagnostic can mean broken source, so it cannot clear a coverage regression.
  const fatalSyntax = `Error: exception Parsing_error.Syntax_error (${target}:`;
  if (run.status === 2 && run.stderr.split('\n').some(line =>
    line.replace(/^\[[\d.]+\]\[ERROR\]: /, '').startsWith(fatalSyntax))) return 'syntax_error';
  return 'unresolved';
}

async function probeCoverage(dev, opts) {
  const workdir = resolve(opts.workdir ?? '.factory/recall-work');
  const profile = JSON.parse(utf8(opts.profileBytes));
  if (profile.engine !== 'semgrep') throw new Error('Fixed parser probe requires an OpenGrep profile');
  const prefix = [profile.commands[0].argv[1], '--dump-ast', '--json', '--disable-version-check'];
  for (const { before, after } of dev) {
    const baseline = indexCases(before.cases);
    await pool(after.cases, Number(opts.jobs ?? 6), async row => {
      const old = baseline.get(row.ghsa);
      if (!old || caseInputFingerprint(old) !== caseInputFingerprint(row)) return;
      for (const side of ['old', 'fixed']) {
        const paths = newCoverageEntries(old, row, side).filter(isParserGap).map(file => file.path);
        if (!paths.length || !row.captures?.[side]) continue;
        const source = resolve(workdir, row.captures[side].source_root);
        const packets = row.source_packets[side];
        const packetsByPath = new Map(packets.map(packet => [packet.path, packet]));
        verifyPreparedBytes(source, packets);
        const observations = [];
        await withOpenGrepSource(profile, source, paths, async scanSource => {
          for (const path of paths) {
            const language = PARSER_LANGUAGE[extname(path).slice(1).toLowerCase()];
            const packet = packetsByPath.get(path);
            if (!language || !packet) continue;
            const target = join(scanSource, path);
            const run = await runProcess(opts.opengrep, [...prefix, '--lang', language, target],
              { cwd: scanSource, timeout: 60000, discardStdout: true });
            observations.push({ path, language, sha256: packet.sha256,
              exit_code: run.status, timed_out: run.timedOut, diagnostic_sha256: sha256(run.stderr),
              state: parserProbeState(run, target) });
          }
        });
        verifyPreparedBytes(source, packets);
        row.parser_probe ??= {};
        row.parser_probe[side] = { disputed_paths: paths, observations,
          confirmed_limits: observations.filter(item => item.state === 'parse_limited').map(item => item.path) };
      }
    });
  }
  return { method: 'opengrep_dump_ast_v1', profile_sha256: sha256(opts.profileBytes), options: prefix.slice(1) };
}

const duplicateAdvisory = ghsa => 'Duplicate advisory ID across paired recall cohorts: ' + ghsa;

const registeredFamilies = row => familiesFor(row.cwes ?? []);

function familyObservation(row, family) {
  const outcome = measuredOutcome(row);
  if (!['hit', 'miss'].includes(outcome)) return 'unresolved';
  if (outcome === 'hit') {
    if (row.matched_hunk_families?.includes(family)) return 'hit';
    if (!row.matched_hunk_families?.length) return 'unresolved';
  }
  const old = row.file_coverage?.old;
  return old?.some(file => file.submitted) && !coverageGaps(old).length ? 'miss' : 'unresolved';
}

function measureFamilies(old, row, families, transitions) {
  for (const family of families) {
    const counts = () => ({ hit: 0, miss: 0, unresolved: 0 });
    const entry = transitions[family] ??= {
      paired_cases: 0, before: counts(), after: counts(), gained: [], lost: [], unresolved: [],
    };
    const before = familyObservation(old, family), after = familyObservation(row, family);
    entry.paired_cases++;
    entry.before[before]++;
    entry.after[after]++;
    if (before === 'miss' && after === 'hit') entry.gained.push(row.ghsa);
    if (before === 'hit' && after === 'miss') entry.lost.push(row.ghsa);
    if (before === 'unresolved' || after === 'unresolved') entry.unresolved.push(row.ghsa);
  }
}

function fixedSpanFindings(row) {
  const findings = row.fix_side_residual, spans = row.fix_side_residual_spans;
  const packets = row.source_packets?.fixed;
  if (scanIssue(row.scan_sides?.fixed) || !Array.isArray(findings)
    || !completeFixedCoverage(row.file_coverage?.fixed, packets)) return null;
  if (!findings.length) return [];
  if (!hunkAdjudicationIdentity({ hunk_findings: findings, hunk_spans: spans }, true)) return null;
  const hashes = new Map(packets.map(packet => [packet.path, packet.sha256]));
  const bound = findings.map(([rule, path, line], index) => ({
    rule, path, line, span: spans[index], source_sha256: hashes.get(path),
  }));
  return bound.every(finding => /^[a-f0-9]{64}$/.test(finding.source_sha256 ?? '')) ? bound : null;
}

function measureFixedSpanChange(old, row, ledger) {
  const baseline = fixedSpanFindings(old), candidate = fixedSpanFindings(row);
  if (!baseline || !candidate) {
    ledger.unresolved_advisories.push(row.ghsa);
    return;
  }
  ledger.compared_cases++;
  const counts = new Map();
  for (const [findings, direction] of [[baseline, -1], [candidate, 1]]) {
    for (const finding of findings) {
      const key = JSON.stringify(finding);
      counts.set(key, (counts.get(key) ?? 0) + direction);
    }
  }
  for (const [key, count] of counts) {
    if (count) ledger[count > 0 ? 'added' : 'removed'].push({
      advisory: row.ghsa, ...JSON.parse(key), count: Math.abs(count),
    });
  }
}

function measureCaseChange(old, row, pair, changes) {
  const { gained, newErrors, newCoverageGaps, failures, seenAdvisories } = changes;
  if (seenAdvisories.has(row.ghsa)) {
    failures.push(duplicateAdvisory(row.ghsa));
    return;
  }
  seenAdvisories.add(row.ghsa);
  if (caseInputFingerprint(old) !== caseInputFingerprint(row)) {
    failures.push('Baseline and candidate source byte fingerprints differ for ' + row.ghsa);
    return;
  }
  const families = registeredFamilies(row);
  if (JSON.stringify(registeredFamilies(old)) !== JSON.stringify(families)) {
    failures.push('Baseline and candidate registered families differ for ' + row.ghsa);
    return;
  }
  measureFamilies(old, row, families, changes.familyTransitions);
  measureFixedSpanChange(old, row, changes.fixedSpans);
  const previous = measuredOutcome(old), current = measuredOutcome(row);
  if (previous === 'hit' && current !== 'hit') recordLostHit(changes, pair, old, row);
  if (previous === 'miss' && current === 'hit') gained.push(row.ghsa);
  const failure = ['error', 'timeout'];
  if (failure.includes(current) && !failure.includes(previous)) newErrors.push(row.ghsa);
  if (hasNewCoverageGaps(old, row)) newCoverageGaps.push(row.ghsa);
}

const indexCases = rows => new Map(rows.map(row => [row.ghsa, row]));

function measureDevPair({ before, after }, changes) {
  if (before.manifest_sha256 !== after.manifest_sha256 || before.profile_sha256 !== after.profile_sha256
      || before.scope !== after.scope) {
    changes.failures.push('Baseline and candidate manifest, profile or scoring scope differs');
    return;
  }
  const baseline = indexCases(before.cases), candidate = indexCases(after.cases);
  if (baseline.size !== before.cases.length || candidate.size !== after.cases.length) {
    changes.failures.push('Duplicate advisory ID in paired recall cases');
    return;
  }
  for (const [ghsa, old] of baseline) {
    const row = candidate.get(ghsa);
    if (!row) changes.failures.push('Candidate case missing for ' + ghsa);
    else measureCaseChange(old, row, { before, after }, changes);
  }
  for (const ghsa of candidate.keys()) {
    if (!baseline.has(ghsa)) changes.failures.push('Baseline case missing for ' + ghsa);
  }
}

export function gate({ dev, controls, maxControlIncrease = 0, residualTolerance = 0.1, lossPolicy = null }) {
  const lost = [], gained = [], newErrors = [], newCoverageGaps = [], failures = [], lostFpOnly = [], rawLost = [];
  const familyTransitions = {};
  const fixedSpans = { compared_cases: 0, added: [], removed: [], unresolved_advisories: [] };
  const changes = { lost, gained, newErrors, newCoverageGaps, failures, lossPolicy, lostFpOnly, rawLost,
    familyTransitions, fixedSpans, seenAdvisories: new Set() };
  for (const pair of dev) measureDevPair(pair, changes);
  const residualBefore = dev.reduce((n, pair) => n + pair.before.summary.fix_side_residual_alerts, 0);
  const residualAfter = dev.reduce((n, pair) => n + pair.after.summary.fix_side_residual_alerts, 0);
  const controlIncrease = controls.reduce((n, delta) => n + (delta.after ?? 0) - (delta.before ?? 0), 0);
  if (newErrors.length) failures.push(`new engine errors/timeouts: ${newErrors.join(', ')}`);
  if (lost.length) failures.push(`lost ${lost.length} dev hit(s): ${lost.join(', ')}`);
  if (newCoverageGaps.length) failures.push(`new engine coverage gaps: ${newCoverageGaps.join(', ')}`);
  // Residuals are judged per strict hit: a rule that finds more fixes also sees
  // more fixed code it cannot prove safe. The rate may not rise by more than
  // residualTolerance (default 10%).
  const hitsBefore = dev.reduce((n, pair) => n + pair.before.summary.hunk_hits, 0);
  const hitsAfter = dev.reduce((n, pair) => n + pair.after.summary.hunk_hits, 0);
  const rateBefore = residualBefore / Math.max(hitsBefore, 1), rateAfter = residualAfter / Math.max(hitsAfter, 1);
  if (rateAfter > rateBefore * (1 + residualTolerance)) {
    failures.push(`fix-side residuals per hit ${rateBefore.toFixed(2)} -> ${rateAfter.toFixed(2)} (${residualBefore} -> ${residualAfter})`);
  }
  if (controlIncrease > maxControlIncrease) failures.push(`control alerts +${controlIncrease} > ${maxControlIncrease}`);
  if (controls.some(delta => delta.error || delta.incomplete_on_both)) failures.push('a control scan failed');
  return { decision: failures.length ? 'REJECT' : 'ACCEPT', failures, gained, lost_baseline_hits: lost, new_errors: newErrors,
    ...(lossPolicy ? { lost_fp_only: lostFpOnly, raw_lost_baseline_hits: rawLost,
      adjudicated_loss_basis: lossPolicy.receipt } : {}),
    new_coverage_gaps: newCoverageGaps,
    family_transitions: familyTransitions, fixed_side_span_delta: fixedSpans,
    residual: [residualBefore, residualAfter], residual_per_hit: [rateBefore, rateAfter].map(x => Math.round(x * 100) / 100),
    control_increase: controlIncrease, max_control_increase: maxControlIncrease };
}

function evaluationEvidence(result) {
  return { manifest_sha256: result.manifest_sha256, cases_sha256: result.manifest_cases_sha256,
    profile_sha256: result.profile_sha256, ruleset_sha256: result.ruleset_sha256, scan_directory: result.scan_directory,
    cases: result.cases.map(({ ghsa, revisions, source_packets, diff_sha256, changed_files_sha256, file_coverage,
      scan_sides, initial_scan_sides, captures, initial_captures, parser_probe, retried_serially, outcome, status }) =>
      ({ ghsa, revisions, source_packets, diff_sha256, changed_files_sha256,
        file_coverage, scan_sides, initial_scan_sides, captures, initial_captures, parser_probe, retried_serially, outcome, status })) };
}

function pairedCaseEvidence({ before, after }) {
  const baseline = indexCases(before.cases);
  return after.cases.map(row => {
    const previous = baseline.get(row.ghsa);
    const rawLoss = previous && measuredOutcome(previous) === 'hit' && measuredOutcome(row) !== 'hit';
    const baselineFamilies = previous?.matched_hunk_families ?? [];
    const familyLoss = baselineFamilies.some(family => familyObservation(row, family) === 'miss');
    return { ghsa: row.ghsa, fix: row.fix, before: previous?.outcome ?? previous?.status ?? null,
      after: row.outcome ?? row.status, hunk_findings: row.hunk_findings ?? [],
      ...(row.hunk_spans ? { hunk_spans: row.hunk_spans } : {}),
      ...(rawLoss || familyLoss ? { baseline_hunk_findings: previous.hunk_findings ?? [],
        ...(previous.hunk_spans ? { baseline_hunk_spans: previous.hunk_spans } : {}) } : {}),
      registered_families: registeredFamilies(row), baseline_matched_hunk_families: baselineFamilies,
      matched_hunk_families: row.matched_hunk_families ?? [], fix_side_residual: row.fix_side_residual ?? [],
      ...(row.fix_side_residual_spans ? { fix_side_residual_spans: row.fix_side_residual_spans } : {}),
      ...(previous?.edited_lines && scoredCase(previous) ? { before_edited_lines: previous.edited_lines } : {}),
      ...(scoredCase(row) && row.edited_lines ? { after_edited_lines: row.edited_lines } : {}),
      retried_serially: Boolean(row.retried_serially) };
  });
}

function executablePath(command) {
  const directories = /[\\/]/.test(command) ? [''] : (process.env.PATH ?? '/usr/bin:/bin').split(delimiter);
  const suffixes = process.platform === 'win32' && !extname(command) ? ['.exe', '.com', ''] : [''];
  for (const directory of directories) {
    for (const suffix of suffixes) {
      try {
        const path = realpathSync(resolve(directory, command + suffix));
        accessSync(path, constants.X_OK);
        if (statSync(path).isFile()) return path;
      } catch (error) {
        if (!['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(error.code)) throw error;
      }
    }
  }
  throw new Error('Recall engine executable could not be resolved');
}

const ENGINE_HASH_READ_BYTES = 1024 * 1024;

async function fileFingerprint(path, highWaterMark) {
  const digest = createHash('sha256');
  for await (const bytes of createReadStream(path, { highWaterMark })) digest.update(bytes);
  return digest.digest('hex');
}

async function bindRecallEngine(profile, command) {
  const path = executablePath(command);
  const executable_sha256 = await fileFingerprint(path, ENGINE_HASH_READ_BYTES);
  const args = profile.version_argv?.slice(1) ?? ['--version'];
  const probe = await runProcess(path, args, { timeout: 30000 });
  const version = probe.stdout.trim();
  if (probe.status !== 0 || !/^[^\r\n]{1,128}$/.test(version)) throw new Error('Recall engine version probe failed');
  if (profile.tool_version && version !== profile.tool_version) throw new Error('Recall engine version differs from profile');
  return { path, receipt: { executable: basename(path), executable_sha256, version } };
}

async function verifyBoundEngine(engine, operation) {
  if (await fileFingerprint(engine.path, ENGINE_HASH_READ_BYTES) !== engine.receipt.executable_sha256) {
    throw new RecallInputDrift(`Recall engine executable bytes changed during ${operation}`);
  }
}

function evaluationRules(opts) {
  return { baseline_sha256: sha256(readFileSync(opts.baseline)), candidate_sha256: sha256(readFileSync(opts.candidate)) };
}

function verifyEvaluationRules(opts, expected) {
  const actual = evaluationRules(opts);
  if (actual.baseline_sha256 !== expected.baseline_sha256 || actual.candidate_sha256 !== expected.candidate_sha256) {
    throw new RecallInputDrift('Evaluation ruleset bytes changed during scoring');
  }
}

function recordedGainsIn(block, required, engineArgs) {
  const cohort = block.manifest_cases_sha256;
  if (!/^[a-f0-9]{64}$/.test(cohort)) throw new Error('Invalid recall gain checkpoint manifest');
  const evidence = indexCases(block.after_evidence.cases);
  return block.cases.filter(row => required.has(row.ghsa) && row.before === 'miss' && row.after === 'hit')
    .map(row => {
      const source = evidence.get(row.ghsa);
      if (!source?.revisions || !source.source_packets) throw new Error('Recall gain checkpoint is missing case input evidence');
      return [row.ghsa, { cohort, input: caseInputFingerprint(source),
        prior: { ...source, hunk_findings: row.hunk_findings, hunk_spans: row.hunk_spans },
        scope: { manifest_cases_sha256: cohort, manifest_sha256: block.after_evidence.manifest_sha256,
          profile_sha256: block.after_evidence.profile_sha256, ruleset_sha256: block.after_evidence.ruleset_sha256,
          engine_args: engineArgs } }];
    });
}

// Gains are only comparable on one scanner binary: a retention checkpoint must name the bound engine.
export function assertPinnedRetention(bytes, engineSha256) {
  const pin = JSON.parse(utf8(bytes))?.engine?.executable_sha256;
  if (!/^[a-f0-9]{64}$/.test(pin ?? '')) throw new Error('Retention checkpoint is not engine-pinned');
  if (pin !== engineSha256) throw new Error('Retention checkpoint engine differs from the current execution');
}

function recordedGains(reference) {
  if (reference?.schema !== 'factory.recall-evaluation.v1' || !Array.isArray(reference.gained)
      || !reference.gained.length || !Array.isArray(reference.dev)) throw new Error('Invalid recall gain checkpoint');
  const required = new Set(reference.gained);
  const engineArgs = [].concat(reference.extra_args ?? [], reference.candidate_extra_args ?? []);
  const entries = reference.dev.flatMap(block => recordedGainsIn(block, required, engineArgs));
  const records = new Map(entries);
  if (records.size !== entries.length || records.size !== reference.gained.length) {
    throw new Error('Recall gain checkpoint membership differs');
  }
  return records;
}

export function gainRetention(reference, pairs, lossPolicy = null) {
  const required = recordedGains(reference);
  const candidate = new Map(pairs.map(({ after }) => [after.manifest_cases_sha256, { after, cases: indexCases(after.cases) }]));
  if (candidate.size !== pairs.length) throw new Error('Duplicate manifest in recall gain replay');
  const lost = [], fpOnly = [];
  for (const [id, { cohort, input, prior, scope }] of required) {
    const entry = candidate.get(cohort), row = entry?.cases.get(id);
    if (row && measuredOutcome(row) === 'hit' && caseInputFingerprint(row) === input) continue;
    if (row && adjudicatedFpMiss(lossPolicy, scope, prior, entry.after, row)) fpOnly.push(id);
    else lost.push(id);
  }
  return { required: required.size, retained: required.size - lost.length - fpOnly.length, lost: lost.sort(),
    ...(lossPolicy ? { lost_fp_only: fpOnly.sort() } : {}) };
}

function applyGainRetention(verdict, bytes, pairs, lossPolicy) {
  const checkpointSha256 = sha256(bytes);
  const compatible = lossPolicy?.receipt.score_sha256 === checkpointSha256 ? lossPolicy : null;
  const retention = gainRetention(JSON.parse(utf8(bytes)), pairs, compatible);
  verdict.gain_retention = { checkpoint_sha256: checkpointSha256, ...retention,
    ...(compatible ? { adjudicated_loss_basis: compatible.receipt } : {}) };
  if (retention.lost.length) verdict.failures.push(`lost ${retention.lost.length} checkpoint hit(s): ${retention.lost.join(', ')}`);
}

function suppliedLabels(opts) {
  if (!opts.labels) return null;
  if (!opts.dir) throw new Error('Control directories are required when reviewing labels');
  const labels = JSON.parse(utf8(readFileSync(opts.labels)));
  if (!Array.isArray(labels?.labels)) throw new Error('Invalid control label sheet');
  return labels;
}

function precisionState(controls, review) {
  if (!controls.length) return 'not_run';
  if (controls.some(delta => delta.error || delta.incomplete_on_both)) return 'incomplete';
  if (!review.emitted) return 'no_alerts';
  if (!review.judged) return 'unreviewed';
  return review.unreviewed_emitted || review.ambiguous_labels.length ? 'partially_reviewed' : 'reviewed';
}

function precisionEvidence(verdict, labels, controls, population, requireReviewed) {
  const review = checkLabels(labels, controls);
  const state = precisionState(controls, review);
  const populationBound = labels?.control_population_sha256 === population;
  if (requireReviewed && (state !== 'reviewed' || !populationBound)) {
    verdict.failures.push('complete source-bound control review required (' + state + ')');
  }
  if (labels) {
    verdict.labels = review;
    if (review.fp_returned.length) verdict.failures.push(`labeled false positives emitted again: ${review.fp_returned.length}`);
    if (review.tp_dropped.length) verdict.failures.push(`labeled true positives no longer emitted: ${review.tp_dropped.length}`);
    if (review.ambiguous_labels.length) verdict.failures.push(`ambiguous control label matches: ${review.ambiguous_labels.length}`);
  }
  return { state, emitted: review.emitted, adjudicated: review.judged,
    unreviewed: review.unreviewed_emitted, population_bound: populationBound,
    review_independence: 'unestablished' };
}

function reviewPopulation(context, deltas) {
  return caseDigest([{ ...context, controls: deltas.map(delta => ({
    dir: delta.dir, source_tree: delta.source_tree ?? null, coverage: [
      delta.scan_sides?.before?.control_coverage ?? null, delta.scan_sides?.after?.control_coverage ?? null,
    ], emitted: (delta.emitted ?? []).map(alert => labelKey(repoName(delta.dir), alert)).sort(),
  })) }]);
}

function readEvaluationManifests(paths) {
  const seen = new Set();
  return [].concat(paths).map(path => {
    const manifest = readScoringManifest(path);
    for (const { ghsa } of manifest.cases) {
      if (seen.has(ghsa)) throw new Error(duplicateAdvisory(ghsa));
      seen.add(ghsa);
    }
    return manifest;
  });
}

function verifyEvaluationManifests(manifests, mode = 'Evaluation') {
  for (const { path, sha256: expected } of manifests) {
    if (sha256(readFileSync(path)) !== expected) throw new Error(mode + ' manifest bytes changed during scoring');
  }
}

async function evaluate(input) {
  scannerPathPolicyEnabled(input);
  scoreWorkers(input);
  const opts = { ...input, profileBytes: input.profileBytes
    ?? readFileSync(input.profile ?? 'deploy/deep-adapters/profiles/semgrep-pattern-limited.json') };
  const profile = JSON.parse(utf8(opts.profileBytes));
  const controlSettings = { ...controlTimeoutSettings(opts, profile), ...parallelControlSettings(opts, profile) };
  const checkpoint = opts['retain-gains-from'] ? readFileSync(opts['retain-gains-from']) : null;
  const gainPlan = opts['gain-adjudicated-losses'];
  if ('gain-adjudicated-losses' in opts && (!checkpoint || typeof gainPlan !== 'string' || !gainPlan)) {
    throw new Error('--gain-adjudicated-losses requires one plan and --retain-gains-from');
  }
  const controlLimit = 'max-control-increase' in opts ? opts['max-control-increase'] : '0';
  const maxControlIncrease = Number(controlLimit);
  if (typeof controlLimit !== 'string' || !/^-?\d+$/.test(controlLimit) || !Number.isSafeInteger(maxControlIncrease)) {
    throw new Error('--max-control-increase requires one safe integer');
  }
  const excludedDirs = controlExcludedDirectories(opts);
  const labels = suppliedLabels(opts);
  const reviewOption = opts['require-reviewed-controls'];
  if (reviewOption !== undefined && reviewOption !== 'true') {
    throw new Error('--require-reviewed-controls accepts true');
  }
  const manifests = readEvaluationManifests(opts.manifest);
  const engine = await bindRecallEngine(profile, opts.opengrep ?? process.env.OPENGREP ?? 'opengrep');
  if (checkpoint) assertPinnedRetention(checkpoint, engine.receipt.executable_sha256);
  const lossPolicy = opts['adjudicated-losses']
    ? loadAdjudicatedLosses(opts['adjudicated-losses'], engine.receipt.executable_sha256) : null;
  const gainPolicy = gainPlan
    ? loadAdjudicatedLosses(gainPlan, engine.receipt.executable_sha256, { requireBoundSpans: true }) : lossPolicy;
  if (gainPlan && gainPolicy.receipt.score_sha256 !== sha256(checkpoint)) {
    throw new Error('Gain adjudication must reference the exact retention checkpoint');
  }
  opts.opengrep = engine.path;
  const rules = evaluationRules(opts);
  const controlPlan = loadControlPlan(opts, profile, rules);
  const scanControls = () => controlDeltas_({ ...opts,
    rules: [opts.baseline, opts.candidate], ruleFingerprints: rules }, engine, controlSettings, controlPlan);
  // Validate registered repositories before spending time on the development arms.
  const registeredControls = controlPlan ? await scanControls() : null;
  // A flag under test (for example --taint-intrafile) applies to the candidate only.
  const candidateOpts = { ...opts, 'extra-arg': [].concat(opts['extra-arg'] ?? [], opts['candidate-extra-arg'] ?? []) };
  if (opts['probe-coverage'] !== undefined && !['true', 'false'].includes(opts['probe-coverage'])) {
    throw new Error('--probe-coverage requires true or false');
  }
  const scoreArm = (manifest, path, settings, expectedRules) => {
    const context = scoringContext(settings, path);
    if (context.rulesSha256 !== expectedRules) throw new RecallInputDrift('Evaluation ruleset bytes changed during scoring');
    return scorePreparedManifest(manifest, settings, { ...context, engine });
  };
  const dev = [];
  for (const manifest of manifests) {
    const before = await scoreArm(manifest, opts.baseline, opts, rules.baseline_sha256);
    const after = await scoreArm(manifest, opts.candidate, candidateOpts, rules.candidate_sha256);
    dev.push({ manifest: manifest.path, before, after });
  }
  const controlDeltas = registeredControls ?? (opts.dir ? await scanControls() : []);
  const parserProbe = opts['probe-coverage'] === 'true' ? await probeCoverage(dev, opts) : null;
  await verifyBoundEngine(engine, 'evaluation');
  verifyEvaluationManifests(manifests);
  verifyEvaluationRules(opts, rules);
  verifyControlPlan(controlPlan);
  const verdict = gate({ dev, controls: controlDeltas, maxControlIncrease, lossPolicy });
  if (checkpoint) applyGainRetention(verdict, checkpoint, dev, gainPolicy);
  const settings = { ...rules, ...controlSettings, engine: engine.receipt, profile_sha256: sha256(opts.profileBytes),
    extra_args: [].concat(opts['extra-arg'] ?? []), candidate_extra_args: [].concat(opts['candidate-extra-arg'] ?? []),
    ...(controlPlan ? { control_plan_sha256: controlPlan.digest } : {}),
    ...(excludedDirs.length ? { control_excluded_directories: excludedDirs } : {}) };
  const population = reviewPopulation(settings, controlDeltas);
  const requireReviewed = reviewOption === 'true';
  verdict.precision_evidence = precisionEvidence(verdict, labels, controlDeltas, population, requireReviewed);
  verdict.decision = verdict.failures.length ? 'REJECT' : 'ACCEPT';
  const out = { schema: 'factory.recall-evaluation.v1', ...settings, ...verdict,
    parser_probe: parserProbe,
    decision_scope: requireReviewed ? 'reviewed_development_controls' : 'development',
    control_population_sha256: population,
    dev: dev.map(pair => ({ manifest: pair.manifest, manifest_cases_sha256: pair.after.manifest_cases_sha256,
      before: pair.before.summary, after: pair.after.summary,
      before_evidence: evaluationEvidence(pair.before), after_evidence: evaluationEvidence(pair.after),
      cases: pairedCaseEvidence(pair) })),
    controls: controlDeltas.map(({ emitted, ...delta }) => emitted ? {
      ...delta, emitted: emitted.map(({ snippet, ...finding }) => ({ ...finding, snippet_sha256: sha256(snippet ?? '') })),
    } : delta) };
  writeFileSync(opts.out, `${JSON.stringify(out, null, 1)}\n`);
  console.log(out.decision, out.failures, `gained ${out.gained.length}`, `controls +${out.control_increase}`);
  if (out.decision === 'REJECT') process.exitCode = 2;
}

const CONTROL_TIMEOUT_RETRY_SECONDS = 15;
const OPENGREP_TIMEOUT_FLAG = /^--(?:timeout(?:=|$)|dynamic-timeout|allow-rule-timeout-control)/;
const OPENGREP_WORKER_FLAG = /^(?:--jobs(?:=|$)|-j(?:=|\d|$))/;
const OPENGREP_DEFAULT_TARGET_BYTES = 1_000_000;
const CONTROL_SOURCE_MAX_BYTES = 2 * 1024 * 1024;
const CONTROL_HASH_BATCH_SIZE = 16;

function controlTargetBytes(directory, source, base, candidate) {
  if (base.profile.engine !== 'semgrep') return null;
  const argv = [...base.profile.commands[0].argv, ...base.extra, ...candidate.extra];
  if (argv.some(arg => /^--max-target-bytes(?:=|$)/.test(arg))) return null;
  // Match the existing source-evidence envelope for bounded local files.
  const largest = source.eligible.reduce((limit, path) => {
    const bytes = statSync(join(directory, path)).size;
    return bytes <= CONTROL_SOURCE_MAX_BYTES && bytes > limit ? bytes : limit;
  }, OPENGREP_DEFAULT_TARGET_BYTES);
  return largest > OPENGREP_DEFAULT_TARGET_BYTES ? largest : null;
}

function controlRetryArgs(profile, baselineArgs, candidateArgs) {
  if (profile.engine !== 'semgrep') return [];
  const argv = [...profile.commands[0].argv, ...baselineArgs, ...candidateArgs];
  const retry = [];
  if (!argv.some(arg => OPENGREP_TIMEOUT_FLAG.test(arg))) {
    retry.push(`--timeout=${CONTROL_TIMEOUT_RETRY_SECONDS}`);
  }
  // Retry under a single worker to keep the existing per-rule budget usable under load.
  if (!argv.some(arg => OPENGREP_WORKER_FLAG.test(arg))) retry.push('--jobs=1');
  return retry;
}

function insideControl(root, path) {
  const local = relative(root, path);
  return !isAbsolute(local) && local !== '..' && !local.startsWith(`..${sep}`);
}

function controlSourceExtension(path) {
  return SCANNABLE_EXTENSIONS.includes(extname(path).slice(1).toLowerCase());
}

function controlLinkTarget(root, target) {
  const parts = relative(root, target).split(sep);
  if (!insideControl(root, target) || parts.includes('.git')) {
    throw new Error('Control source link leaves the source tree');
  }
  return parts.join('/');
}

function controlLink(root, location, eligible) {
  const link = readlinkSync(location);
  const target = isAbsolute(link) ? link : `${dirname(location)}${sep}${link}`;
  controlLinkTarget(root, resolve(target));
  try {
    return { link_target: controlLinkTarget(root, realpathSync.native(location)) };
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    if (eligible) throw new Error('Dangling control link occupies an eligible source path');
    // Only record a missing final component with a resolvable in-tree parent.
    const parent = realpathSync.native(dirname(target));
    controlLinkTarget(root, parent);
    const missing = join(parent, basename(target));
    if (lstatSync(missing, { throwIfNoEntry: false })) throw error;
    return { link_target: controlLinkTarget(root, missing), link_state: 'dangling' };
  }
}

async function controlSource(root, excludedDirs) {
  const files = [];
  const pending = [];
  const hashBatch = async () => {
    files.push(...await Promise.all(pending.splice(0).map(async ({ path, location }) => ({
      path, sha256: await fileFingerprint(location),
    }))));
  };
  const exclusionReason = path => {
    if (path.split('/').slice(0, -1).some(part => excludedDirs.includes(part))) return 'declared_control_exclusion';
    if (isTestPath(path) || path.endsWith('_spec.rb')) return 'test_path';
    return null;
  };
  const visit = async (directory, prefix) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      if (entry.name === '.git') continue;
      const location = join(directory, entry.name), path = prefix + entry.name;
      if (entry.isDirectory()) {
        await visit(location, path + '/');
      } else if (entry.isFile()) {
        pending.push({ path, location });
        if (pending.length === CONTROL_HASH_BATCH_SIZE) await hashBatch();
      } else if (entry.isSymbolicLink()) {
        files.push({ path, ...controlLink(root, location, controlSourceExtension(path) && !exclusionReason(path)) });
      } else {
        throw new Error('Unsupported entry in control source tree');
      }
    }
  };
  await visit(root, '');
  if (pending.length) await hashBatch();
  const supported = files.filter(file => file.sha256 && controlSourceExtension(file.path));
  const excluded = new Map(supported.map(({ path }) => [path, exclusionReason(path)])
    .filter(([, reason]) => reason));
  return { paths: new Set(files.map(file => file.path)), hashes: new Map(files.map(file => [file.path, file.sha256])),
    eligible: supported.map(file => file.path).filter(path => !excluded.has(path)).sort(), excluded, excludedDirs,
    evidence: { sha256: caseDigest(files.sort(byPath)), entries: files.length } };
}

function controlScanCoverage(eligible, engine) {
  const gaps = [];
  for (const path of eligible) {
    const reason = !engine ? 'missing_engine_coverage' : engine.problems.get(path)
      ?? (engine.policyExclusions?.has(path) ? 'scanner_policy_scope_loss' : null)
      ?? (engine.skipped.has(path) ? engine.skipped.get(path) ?? 'engine_reported_skip' : null)
      ?? (engine.scanned.has(path) ? null : 'absent_from_engine_paths');
    if (reason) gaps.push({ path, reason });
  }
  return { complete: eligible.length > 0 && !gaps.length,
    expected: eligible.length, reported: eligible.length - gaps.length, gaps };
}

async function controlObservation(context, directory, report, source) {
  let notes, coverage, findings = [];
  try {
    if (context.rulesSha256) verifyRulesBytes(context);
    findings = await scan({ ...context, packetPaths: source.paths }, directory, report, true);
    await observePathPolicy(context, directory, report, source.eligible, findings);
    notes = findings.notes;
    coverage = findings.coverage;
    if (context.rulesSha256) verifyRulesBytes(context);
    if (findings.some(finding => !source.paths.has(finding.path))) {
      throw new Error('Control finding path is absent from the source tree');
    }
    if (findings.some(finding => source.excluded.get(finding.path) === 'declared_control_exclusion')) {
      throw new Error('Scanner emitted findings outside the declared control scope');
    }
    const eligibleFindings = findings.filter(finding => !source.excluded.has(finding.path));
    if (eligibleFindings.length !== findings.length) notes.excluded_test_findings = findings.length - eligibleFindings.length;
    findings = eligibleFindings;
  } catch (error) {
    if (error instanceof RecallInputDrift) throw error;
    findings = [];
    notes = { ...(notes ?? error.diagnostics), other: 1, detail: String(error.message).slice(-300) };
  }
  notes.reports = reportReferences(context, report, notes);
  try {
    if ((await controlSource(directory, source.excludedDirs)).evidence.sha256 !== source.evidence.sha256) {
      throw new Error('Control source byte fingerprints differ');
    }
  } catch (error) {
    return { findings: [], notes: { ...notes, other: 1, source_error: String(error.message).slice(-300) }, sourceInvalid: true };
  }
  return { findings, notes, coverage };
}

function sharedControlPathExclusion(sides, path) {
  const [left, right] = sides.map(({ coverage }) => coverage.policyExclusions?.get(path));
  if (left && left === right) return `shared_${left}`;
  const agreed = sides.every(({ coverage }) => coverage.skipped.get(path) === 'semgrepignore_patterns_match'
    && !coverage.scanned.has(path) && !coverage.problems.has(path));
  return agreed ? 'shared_semgrepignore_patterns_match' : null;
}

function pairedControlScope(source, sides) {
  const exclusions = new Map(source.excluded);
  const targets = new Set(source.plan?.targets);
  const registered = new Set(source.plan?.exclude_paths);
  if (sides.every(({ coverage, sourceInvalid, notes }) => coverage && !sourceInvalid
      && controlPathEvidence(notes) && !notes.blocking_parse_errors && !notes.other)) {
    const reported = new Set(sides.flatMap(side => side.findings.map(finding => finding.path)));
    for (const path of source.eligible) {
      if (targets.has(path) || (registered.size && !registered.has(path))) continue;
      const reason = sharedControlPathExclusion(sides, path);
      if (reason && !reported.has(path)) exclusions.set(path, reason);
    }
  }
  const eligible = source.eligible.filter(path => !exclusions.has(path));
  const excluded = [...exclusions].map(([path, reason]) => ({ path, reason })).sort(byPath);
  const unapplied = [...registered].filter(path => !exclusions.has(path));
  return { eligible, excluded, unapplied,
    sha256: caseDigest([{ source_sha256: source.evidence.sha256, eligible, excluded }]) };
}

function controlPathEvidence(notes) {
  return notes?.failed_exit === false && !notes.source_error && notes.coverage_report_sha256
    && notes.reports?.native_report?.sha256 === notes.coverage_report_sha256;
}

export function controlGapDelta(scanSides) {
  const { before, after } = scanSides;
  if (![before, after].every(side => controlPathEvidence(side) && Array.isArray(side.control_coverage?.gaps))) {
    return { state: 'UNCOMPARABLE' };
  }
  const old = before.control_coverage.gaps;
  const now = after.control_coverage.gaps;
  const key = ({ path, reason }) => JSON.stringify([path, reason]);
  const oldKeys = new Set(old.map(key));
  const nowKeys = new Set(now.map(key));
  return { state: 'COMPARED', shared: old.filter(gap => nowKeys.has(key(gap))),
    baseline_only: old.filter(gap => !nowKeys.has(key(gap))), candidate_only: now.filter(gap => !oldKeys.has(key(gap))) };
}

function recordControlCoverage(side, scope) {
  if (!side.notes) return;
  const coverage = controlScanCoverage(scope.eligible, side.coverage);
  if (scope.unapplied.length) {
    coverage.complete = false;
    coverage.unapplied_exclusions = scope.unapplied;
  }
  if (scope.excluded.length) coverage.excluded = scope.excluded;
  side.notes.control_coverage = coverage;
  if (!coverage.complete && !scanIssue(side.notes)) {
    side.notes.detail = 'Control scan must cover every eligible source file';
  }
}

async function controlPair({ base, candidate, directory, reports, source, workdir }, suffix, scanArgs = [], parallel = false) {
  const observeArm = (settings, arm) => controlObservation({ ...settings, workdir, extra: [...settings.extra, ...scanArgs] },
    directory, `${reports}/${arm}${suffix}.sarif`, source);
  let old, now;
  if (parallel) {
    const observations = await Promise.allSettled([observeArm(base, 'before'), observeArm(candidate, 'after')]);
    const failed = observations.find(result => result.status === 'rejected');
    if (failed) throw failed.reason;
    [old, now] = observations.map(result => result.value);
  } else {
    old = await observeArm(base, 'before');
    now = old.sourceInvalid ? { findings: [], notes: null } : await observeArm(candidate, 'after');
  }
  const scope = pairedControlScope(source, [old, now]);
  for (const side of [old, now]) recordControlCoverage(side, scope);
  const scan_sides = { before: old.notes, after: now.notes };
  const issues = [old, now].map(controlIssue);
  return { old: old.findings, now: now.findings, scan_sides, issues, control_scope_sha256: scope.sha256 };
}

export function controlIssue({ sourceInvalid, notes }) {
  if (sourceInvalid) return 'error';
  if (notes?.watchdog_timeout) return 'timeout';
  return hasScanError(notes) ? 'error' : scanIssue(notes);
}

function controlFindingIndex(findings) {
  const bySpan = new Map(findings.map(finding => [
    JSON.stringify([finding.rule, finding.path, finding.line, finding.span ?? null]), finding,
  ]));
  if (bySpan.size !== findings.length) throw new Error('Duplicate scanner span in precision controls');
  return bySpan;
}

export function controlFindingDeltas(before, after) {
  const old = controlFindingIndex(before), now = controlFindingIndex(after);
  const onlyIn = (left, right) => [...left.entries()].filter(([key]) => !right.has(key)).map(([, finding]) => finding);
  return { added: onlyIn(now, old), removed: onlyIn(old, now) };
}

function controlExcludedDirectories(opts) {
  const excludedDirs = [...new Set([].concat(opts['control-exclude'] ?? []))].sort();
  if (excludedDirs.some(path => typeof path !== 'string' || !/^[\w-][\w.-]*$/.test(path))) {
    throw new Error('--control-exclude requires a single directory name');
  }
  return excludedDirs;
}

function controlPlanPaths(value = []) {
  if (!Array.isArray(value) || new Set(value).size !== value.length || value.some(path =>
    typeof path !== 'string' || !path.split('/').every(part =>
      /^[\w.-]+$/.test(part) && !['.', '..', '.git'].includes(part)))) {
    throw new Error('Control plan paths must be distinct exact relative files');
  }
  return [...value].sort();
}

function loadControlPlan(opts, profile, rules) {
  const path = opts['control-plan'];
  if (path === undefined) return null;
  if (typeof path !== 'string' || !path || !opts.dir || profile.engine !== 'semgrep') {
    throw new Error('--control-plan requires one plan and OpenGrep controls');
  }
  const bytes = readFileSync(path), plan = JSON.parse(utf8(bytes));
  const { schema, baseline_sha256, candidate_sha256, profile_sha256, controls, ...unknown } = plan ?? {};
  if (schema !== 'factory.recall-control-plan.v1' || Object.keys(unknown).length ||
      baseline_sha256 !== rules.baseline_sha256 || candidate_sha256 !== rules.candidate_sha256 ||
      profile_sha256 !== sha256(opts.profileBytes) || !Array.isArray(controls) || !controls.length) {
    throw new Error('Control plan schema or scanner input hashes differ');
  }
  const directories = new Set([].concat(opts.dir).map(dir => resolve(dir)));
  const entries = new Map();
  for (const value of controls) {
    const { directory, source_sha256, targets, exclude_paths, timeout_seconds, ...rest } = value ?? {};
    const dir = typeof directory === 'string' && directory ? resolve(directory) : null;
    if (!directories.has(dir) || entries.has(dir) || !/^[a-f0-9]{64}$/.test(source_sha256) ||
        Object.keys(rest).length) throw new Error('Control plan entry is invalid, duplicated or unrequested');
    const entry = { source_sha256, targets: controlPlanPaths(targets), exclude_paths: controlPlanPaths(exclude_paths) };
    if (entry.targets.some(target => entry.exclude_paths.includes(target))) {
      throw new Error('Control plan cannot target and exclude the same file');
    }
    if (entry.exclude_paths.length && profile.commands[0].argv
      .concat(opts['extra-arg'] ?? [], opts['candidate-extra-arg'] ?? [])
      .some(arg => /^--semgrepignore-filename(?:=|$)/.test(arg))) {
      throw new Error('Control plan exclusions conflict with a scanner ignore file override');
    }
    if (timeout_seconds !== undefined) {
      if (!Number.isSafeInteger(timeout_seconds)) throw new Error('Control plan timeout must be a whole number');
      entry.timeout_seconds = controlTimeoutSettings({ ...opts, 'control-timeout': String(timeout_seconds) },
        profile).control_timeout_seconds;
    }
    entries.set(dir, entry);
  }
  return { path, digest: sha256(bytes), entries };
}

function verifyControlPlan(plan) {
  if (plan && sha256(readFileSync(plan.path)) !== plan.digest) {
    throw new RecallInputDrift('Control plan bytes changed during scanning');
  }
}

function controlTimeoutSettings(opts, profile) {
  if (!('control-timeout' in opts)) return {};
  const value = opts['control-timeout'];
  const processLimitSeconds = SCAN_PROCESS_TIMEOUT_MS / 1000;
  if (typeof value !== 'string' || !/^[1-9]\d*$/.test(value) || Number(value) >= processLimitSeconds) {
    throw new Error(`--control-timeout requires positive whole seconds below the ${processLimitSeconds}-second scan deadline`);
  }
  if (!opts.dir || profile.engine !== 'semgrep') {
    throw new Error('--control-timeout requires OpenGrep controls');
  }
  const argv = profile.commands[0].argv.concat(opts['extra-arg'] ?? [], opts['candidate-extra-arg'] ?? []);
  if (argv.some(arg => OPENGREP_TIMEOUT_FLAG.test(arg))) {
    throw new Error('--control-timeout conflicts with an existing scanner timeout flag');
  }
  return { control_timeout_seconds: Number(value) };
}

function parallelControlSettings(opts, profile) {
  if (!('parallel-controls' in opts)) return {};
  const value = opts['parallel-controls'];
  if (typeof value !== 'string' || !/^[1-9]\d*$/.test(value) || Number(value) * 2 > availableParallelism()) {
    throw new Error('--parallel-controls requires a positive worker count per arm within the available CPU budget');
  }
  if (!opts.dir || profile.engine !== 'semgrep') throw new Error('--parallel-controls requires OpenGrep controls');
  const argv = profile.commands[0].argv.concat(opts['extra-arg'] ?? [], opts['candidate-extra-arg'] ?? []);
  if (argv.some(arg => OPENGREP_WORKER_FLAG.test(arg))) {
    throw new Error('--parallel-controls conflicts with an existing scanner worker flag');
  }
  return { control_parallel_workers_per_arm: Number(value) };
}

async function retainedReportMatches(root, reference, expected, required) {
  if (!expected) return !required && !reference;
  if (reference?.sha256 !== expected || typeof reference.path !== 'string' || isAbsolute(reference.path)) return false;
  const path = resolve(root, reference.path);
  if (!insideControl(root, path)) return false;
  const canonical = realpathSync(path);
  return insideControl(root, canonical) && statSync(canonical).isFile() && await fileFingerprint(canonical) === expected;
}

async function controlReportsIntact(root, notes, required) {
  if (!notes) return !required;
  if (required && !notes.control_coverage?.complete) return false;
  const matches = await Promise.all([
    retainedReportMatches(root, notes.reports?.sarif, notes.report_sha256, required),
    retainedReportMatches(root, notes.reports?.native_report, notes.coverage_report_sha256, required),
    retainedReportMatches(root, notes.reports?.target_inventory, notes.target_inventory_sha256, false),
  ]);
  return matches.every(Boolean);
}

async function controlCheckpointIntact(root, delta) {
  if (delta.error) return false;
  try {
    const matches = await Promise.all(['before', 'after'].flatMap(side => [
      controlReportsIntact(root, delta.scan_sides?.[side], true),
      controlReportsIntact(root, delta.initial_scan_sides?.[side], false),
    ]));
    return matches.every(Boolean);
  } catch { return false; }
}

async function controlDeltas_(opts, engine, controlSettings, plan = null) {
  const [before, after] = [].concat(opts.rules);
  const excludedDirs = controlExcludedDirectories(opts);
  // A directory-only ignore pattern covers all depths and preserves files with the same name.
  const exclusionArgs = excludedDirs.flatMap(path => ['--exclude', `${path}/`]);
  const { control_timeout_seconds, control_parallel_workers_per_arm } = controlSettings;
  const parallel = control_parallel_workers_per_arm !== undefined;
  const firstPass = parallel ? [`--jobs=${control_parallel_workers_per_arm}`] : [];
  const rules = opts.ruleFingerprints;
  const profile = JSON.parse(utf8(opts.profileBytes));
  const pathPolicy = name => opts['scanner-path-policy'] === 'true'
    ? optionalScannerPolicy(opts, profile, readFileSync(name)) : null;
  const base = { profile,
    bin: engine.path, extra: [].concat(opts['extra-arg'] ?? [], exclusionArgs),
    rules: resolve(before), rulesSha256: rules.baseline_sha256, pathPolicy: pathPolicy(before) };
  const candidate = { ...base, extra: [...base.extra, ...[].concat(opts['candidate-extra-arg'] ?? [])],
    rules: resolve(after), rulesSha256: rules.candidate_sha256, pathPolicy: pathPolicy(after) };
  const checkpointProfile = sha256(Buffer.from(JSON.stringify(base.profile)));
  const deltas = [];
  const workdir = resolve(opts.workdir ?? '.factory/recall-work');
  const registered = new Map();
  for (const [dir, entry] of plan?.entries ?? []) {
    const source = await controlSource(realpathSync(dir), excludedDirs);
    if (source.evidence.sha256 !== entry.source_sha256) {
      throw new RecallInputDrift(`Registered control source fingerprint differs: ${dir}`);
    }
    const eligible = new Set(source.eligible);
    if ([...entry.targets, ...entry.exclude_paths].some(path => !eligible.has(path))) {
      throw new Error(`Control plan refers to an ineligible source file: ${dir}`);
    }
    registered.set(dir, { ...source, plan: entry });
  }
  verifyControlPlan(plan);
  let scanRoot;
  for (const dir of [].concat(opts.dir)) {
    try {
      const directory = realpathSync(resolve(dir));
      if (insideControl(directory, workdir)) throw new Error('Control scan reports must be outside the source tree');
      mkdirSync(workdir, { recursive: true });
      const reportsRoot = realpathSync(workdir);
      if (insideControl(directory, reportsRoot)) throw new Error('Control scan reports must be outside the source tree');
      const source = registered.get(resolve(dir)) ?? await controlSource(directory, excludedDirs);
      const maxTargetBytes = controlTargetBytes(directory, source, base, candidate);
      const repoArgs = [];
      if (maxTargetBytes) repoArgs.push(`--max-target-bytes=${maxTargetBytes}`);
      const timeout = source.plan?.timeout_seconds ?? control_timeout_seconds;
      if (timeout !== undefined) repoArgs.push(`--timeout=${timeout}`);
      const ignoreContents = source.plan?.exclude_paths.map(path => `/${path}\n`).join('');
      const ignoreDigest = ignoreContents ? sha256(ignoreContents) : null;
      let ignoreFile;
      repoArgs.push(...(source.plan?.targets ?? []).map(path => `./${path}`));
      const verifyInputs = () => {
        verifyControlPlan(plan);
        if (ignoreFile && sha256(readFileSync(ignoreFile)) !== ignoreDigest) {
          throw new RecallInputDrift('Registered control ignore bytes changed during scanning');
        }
      };
      verifyInputs();
      const scope = source.plan ? { control_plan_entry: source.plan, original_expected: source.eligible.length,
        ...(ignoreDigest ? { control_ignore_sha256: ignoreDigest } : {}) } : {};
      const effectiveBase = { ...base, extra: [...base.extra, ...repoArgs] };
      const effectiveCandidate = { ...candidate, extra: [...candidate.extra, ...repoArgs] };
      const checkpointInputs = opts['checkpoint-dir'] ? { schema: 'factory.recall-control-checkpoint.v3',
        scorer_sha256: scorerSha256(), dir,
        source_tree: source.evidence, excluded: excludedDirs, ...rules, ...controlSettings,
        ...(plan ? { control_plan_sha256: plan.digest } : {}), ...scope,
        profile_sha256: checkpointProfile,
        scanner_path_policy: Boolean(base.pathPolicy),
        engine_sha256: engine.receipt.executable_sha256, extra: effectiveBase.extra,
        candidate_extra: effectiveCandidate.extra } : null;
      const savedDelta = checkpointInputs && readCheckpoint(resolve(opts['checkpoint-dir']), checkpointInputs);
      if (savedDelta && await controlCheckpointIntact(reportsRoot, savedDelta)) {
        if (source.plan && (await controlSource(directory, excludedDirs)).evidence.sha256 !== source.evidence.sha256) {
          throw new RecallInputDrift(`Registered control source fingerprint differs: ${directory}`);
        }
        verifyInputs();
        deltas.push({ ...savedDelta, resumed_from_checkpoint: true });
        continue;
      }
      scanRoot ??= mkdtempSync(join(reportsRoot, 'controls-'));
      if (ignoreContents) {
        // The checkpoint binds the bytes. Each native scan uses a private path.
        ignoreFile = join(mkdtempSync(join(scanRoot, 'scope-')), 'registered.ignore');
        writeFileSync(ignoreFile, ignoreContents, { flag: 'wx', mode: 0o600 });
        // OpenGrep's inventory flag also disables an explicitly named ignore file.
        const keep = arg => !/^--x-ignore-semgrepignore-files(?:=|$)/.test(arg);
        const [command, ...remaining] = base.profile.commands;
        const profile = { ...base.profile, commands: [{ ...command, argv: command.argv.filter(keep) }, ...remaining] };
        for (const arm of [effectiveBase, effectiveCandidate]) {
          arm.profile = profile;
          arm.extra = [...arm.extra.filter(keep), `--semgrepignore-filename=${ignoreFile}`];
        }
        verifyInputs();
      }
      const context = { base: effectiveBase, candidate: effectiveCandidate, directory, source,
        workdir: reportsRoot, reports: join(scanRoot, sha256(directory).slice(0, 16)) };
      let attempt = await controlPair(context, '', firstPass, parallel);
      verifyInputs();
      const sizing = { ...scope, ...(maxTargetBytes ? { max_target_bytes: maxTargetBytes } : {}) };
      let recovery = sizing;
      if (attempt.issues.includes('timeout') && !attempt.issues.includes('error')) {
        const extra = controlRetryArgs(base.profile, effectiveBase.extra, effectiveCandidate.extra);
        recovery = { ...sizing, initial_scan_sides: attempt.scan_sides, retry_extra_args: extra };
        attempt = await controlPair(context, '-retry', extra);
        verifyInputs();
      }
      const { old, now, scan_sides, issues, control_scope_sha256 } = attempt;
      if (issues.some(Boolean) || Object.values(scan_sides).some(side => !side?.control_coverage?.complete)) {
        deltas.push({ dir, error: 'Control scan incomplete', source_tree: source.evidence, scan_sides,
          control_scope_sha256, coverage_gap_delta: controlGapDelta(scan_sides), ...recovery });
        continue;
      }
      const { added, removed } = controlFindingDeltas(old, now);
      const lines = controlSnippets(directory, [...old, ...now], source.hashes);
      const snip = f => withSnippet(lines, f);
      const delta = { dir, before: old.length, after: now.length, source_tree: source.evidence, scan_sides, control_scope_sha256, ...recovery,
        added: added.map(snip), removed: removed.map(snip),
        emitted: now.map(snip) };
      if (checkpointInputs) {
        await verifyBoundEngine(engine, 'control checkpoint');
        verifyEvaluationRules({ baseline: base.rules, candidate: candidate.rules }, rules);
        writeCheckpoint(resolve(opts['checkpoint-dir']), checkpointInputs, delta);
      }
      deltas.push(delta);
    } catch (error) {
      if (error instanceof RecallInputDrift) throw error;
      deltas.push({ dir, error: String(error.message).slice(-300) });
    }
  }
  return deltas;
}

// Observation loop: control alerts become a label queue; labels gate later changes.
function controlSnippets(root, findings, hashes) {
  const snippets = new Map();
  for (const { path, line } of findings) {
    if (!snippets.has(path)) snippets.set(path, new Map());
    snippets.get(path).set(line, '');
  }
  for (const [path, lines] of snippets) {
    const bytes = readFileSync(join(root, path));
    if (sha256(bytes) !== hashes.get(path)) throw new Error('Control finding source bytes differ');
    const source = bytes.toString('utf8').split('\n');
    for (const line of lines.keys()) lines.set(line, (source[line - 1] ?? '').trim().slice(0, 200));
  }
  return snippets;
}

function withSnippet(snippets, finding) {
  const { rule, path, line, span } = finding;
  return { rule, path, line, ...(span ? { span } : {}), snippet: snippets.get(path).get(line) };
}

const legacyLabelKey = (repo, alert) => `${alert.rule}|${repo}|${alert.path}|${(alert.snippet_sha256 ?? sha256(alert.snippet ?? '')).slice(0, 16)}`;
export function labelKey(repo, alert) {
  const legacy = legacyLabelKey(repo, alert);
  return alert.span ? `${legacy}|${alert.line}:${alert.span.join(':')}` : legacy;
}
const repoName = dir => basename(resolve(dir.replaceAll('\\', '/')));

function keyCounts(values) {
  const counts = new Map();
  for (const key of values) counts.set(key, (counts.get(key) ?? 0) + 1);
  return counts;
}

function alertKeys(repo, alerts) {
  return (alerts ?? []).map(alert => ({ key: labelKey(repo, alert), legacy: legacyLabelKey(repo, alert) }));
}

function legacyAlternatives(entries) {
  return keyCounts(new Map(entries.map(item => [item.key, item.legacy])).values());
}

function queueControlDelta(labels, delta) {
  const repo = repoName(delta.dir);
  const legacyCount = delta.emitted ? legacyAlternatives(alertKeys(repo, [...delta.emitted, ...(delta.removed ?? [])])) : new Map();
  for (const alert of delta.emitted ?? delta.added ?? []) {
    const key = labelKey(repo, alert), legacy = legacyLabelKey(repo, alert);
    if (labels.has(legacy) && legacyCount.get(legacy) === 1) continue;
    if (!labels.has(key)) labels.set(key, { key, repo, ...alert, verdict: null, note: '' });
  }
}

function validateControlPopulation(binding) {
  if (binding != null && (typeof binding !== 'string' || !/^[a-f0-9]{64}$/.test(binding))) {
    throw new Error('Invalid control population fingerprint');
  }
}

export function queueLabels(existing, deltas, population) {
  validateControlPopulation(population);
  validateControlPopulation(existing?.control_population_sha256);
  const changed = population && existing && existing.control_population_sha256 !== population;
  const archived = { ...existing?.archived_labels };
  if (changed && existing.labels?.length) {
    archived[existing.control_population_sha256 ?? 'unbound'] = existing.labels;
  }
  const labels = new Map((changed ? [] : existing?.labels ?? []).map(label => [label.key, label]));
  for (const delta of deltas) queueControlDelta(labels, delta);
  return { schema: 'factory.recall-labels.v1', ...(population ? { control_population_sha256: population } : {}),
    ...(Object.keys(archived).length ? { archived_labels: archived } : {}),
    labels: [...labels.values()].sort((a, b) => a.key.localeCompare(b.key)) };
}

function controlLabelEvidence(deltas) {
  const completed = deltas.filter(delta => !delta.error && !delta.incomplete_on_both);
  const repos = new Set(completed.map(delta => repoName(delta.dir)));
  const emitted = completed.flatMap(delta => alertKeys(repoName(delta.dir), delta.emitted));
  const removed = completed.flatMap(delta => alertKeys(repoName(delta.dir), delta.removed));
  return { repos, emitted, exact: keyCounts(emitted.map(item => item.key)),
    legacy: keyCounts(emitted.map(item => item.legacy)), alternatives: legacyAlternatives([...emitted, ...removed]) };
}

function reviewedCount(label, evidence) {
  if (label.span) return evidence.exact.get(label.key) ?? 0;
  const count = evidence.legacy.get(label.key) ?? 0;
  return count ? Math.max(count, evidence.alternatives.get(label.key)) : 0;
}

function reviewedControlMatches(rows, evidence) {
  const matches = new Map(), ambiguous = [], fpReturned = [], tpDropped = [];
  for (const label of rows) {
    if (!evidence.repos.has(label.repo ?? label.key.split('|')[1])) continue;
    const count = reviewedCount(label, evidence);
    if (count > 1) {
      ambiguous.push(label.key);
      continue;
    }
    if (count === 1) matches.set(label.key, label.verdict);
    if (count === 1 && label.verdict === 'FP') fpReturned.push(label.key);
    if (count === 0 && label.verdict === 'TP') tpDropped.push(label.key);
  }
  return { matches, ambiguous, fpReturned, tpDropped };
}

export function checkLabels(labels, deltas) {
  const sheet = labels?.labels ?? [];
  const reviewed = sheet.filter(label => label.verdict === 'TP' || label.verdict === 'FP');
  const evidence = controlLabelEvidence(deltas);
  const { matches, ambiguous, fpReturned, tpDropped } = reviewedControlMatches(reviewed, evidence);
  const decisions = evidence.emitted.map(item => matches.get(item.key) ?? matches.get(item.legacy));
  const tp = decisions.filter(verdict => verdict === 'TP').length;
  const fp = decisions.filter(verdict => verdict === 'FP').length;
  const judged = tp + fp;
  return { judged, emitted: decisions.length, unreviewed_emitted: decisions.length - judged,
    labeled_precision: judged ? { tp, fp, wilson95: wilson(tp, judged) } : null,
    fp_returned: fpReturned, tp_dropped: tpDropped, ambiguous_labels: ambiguous,
    pending: sheet.filter(label => !label.verdict).length, unclear: sheet.filter(label => label.verdict === 'UNCLEAR').length };
}

function readOptionalLabels(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return null;
  }
}

function updateLabels(path, deltas, population) {
  const destination = resolve(path);
  const lock = destination + '.lock';
  const descriptor = openSync(lock, 'wx', 0o600);
  try {
    const queued = queueLabels(readOptionalLabels(destination), deltas, population);
    const staging = mkdtempSync(join(dirname(destination), '.recall-labels-'));
    try {
      const staged = join(staging, 'labels.json');
      writeFileSync(staged, `${JSON.stringify(queued, null, 1)}\n`, { mode: 0o600 });
      renameSync(staged, destination);
    } finally {
      rmSync(staging, { recursive: true, force: true });
    }
    return queued;
  } finally {
    closeSync(descriptor);
    rmSync(lock, { force: true });
  }
}

async function observe(opts) {
  const deltas = JSON.parse(readFileSync(opts.controls, 'utf8'));
  const queued = updateLabels(opts.labels, deltas.deltas ?? deltas.controls ?? [], deltas.control_population_sha256);
  console.log(`${queued.labels.length} labels, ${queued.labels.filter(label => !label.verdict).length} pending`);
}

export function reviewCapturePath(root, name) {
  if (typeof name !== 'string' || isAbsolute(name) || !insideControl(root, resolve(root, name))) {
    throw new Error('Review capture path leaves the work directory');
  }
  const target = realpathSync.native(resolve(root, name));
  if (!insideControl(root, target)) throw new Error('Review capture path leaves the work directory');
  return target;
}

function capturedFindings(report, packets, sarifCache = null, verifiedDigest = null, inventory = null, coverage = null) {
  const hashes = new Map(packets.map(packet => [packet.path, packet.sha256]));
  const sarif = sarifCache?.get(verifiedDigest) ?? JSON.parse(utf8(report));
  if (!Array.isArray(sarif?.runs) || !sarif.runs.length) throw new Error('Review SARIF has no run');
  sarifCache?.set(verifiedDigest, sarif);
  const findings = sarifFindings(sarif, new Set(hashes.keys()), undefined, undefined, true);
  if (findings.some(finding => !hashes.has(finding.path))) throw new Error('Review finding has no source packet');
  const diagnostics = scanNotes(sarif);
  if (inventory) diagnostics.rule_inventory_sha256 = verifyPatternRuleInventory(sarif, inventory, coverage);
  return { hashes, findings, diagnostics };
}

function reviewFindings(root, row, side) {
  const capture = row.captures?.[side];
  const notes = row.scan_sides?.[side];
  if (!notes || notes.failed_exit !== false || ![0, 1].includes(notes.exit_code) || scanIssue(notes) || !capture?.sarif) {
    throw new Error('Review score has no successful ' + side + '-side capture');
  }
  const source = reviewCapturePath(root, capture.source_root);
  const packets = row.source_packets[side];
  verifyPreparedBytes(source, packets);
  const report = readFileSync(reviewCapturePath(root, capture.sarif.path));
  if (sha256(report) !== capture.sarif.sha256 || capture.sarif.sha256 !== notes.report_sha256) {
    throw new Error('Review SARIF digest differs from score capture');
  }
  return { source, ...capturedFindings(report, packets) };
}

function replayCaseSide(row, side, retained, preparedSource, pathPolicy, sarifCache, inventory) {
  const notes = row.scan_sides?.[side];
  if (!preparedSource && !retained.source && notes == null) {
    return { findings: [], submitted: false };
  }
  if (!notes || notes.failed_exit !== false || ![0, 1].includes(notes.exit_code) || scanIssue(notes)
    || !retained.sarif || retained.source !== realpathSync(preparedSource)) {
    throw new Error('Replay has no successful capture of the prepared source');
  }
  const coverage = retained.native_report ? parseEngineCoverage(retained.native_report) : null;
  const { hashes, findings, diagnostics } = capturedFindings(retained.sarif, row.source_packets[side], sarifCache,
    notes.report_sha256, notes.rule_inventory_sha256 ? inventory : null, coverage);
  diagnostics.timeouts = Math.max(diagnostics.timeouts, coverage?.timeouts ?? 0);
  if (Object.entries(diagnostics).some(([key, value]) => value !== notes[key])) {
    throw new Error('Scan diagnostics differ from retained reports');
  }
  if (pathPolicy) {
    const unresolved = uncoveredPolicyPaths(hashes.keys(), Object.assign(findings, { coverage, notes }), pathPolicy.ruleExcludes);
    if (unresolved.length) {
      const ignored = pathPolicy.usesTargetInventory && retained.target_inventory
        ? engineTargetIgnores(utf8(retained.target_inventory), retained.source) : null;
      confirmPathExclusions(coverage, unresolved, pathPolicy, ignored);
    }
  }
  return { findings, coverage, submitted: true, verified: true };
}

export function replayCaseScore(root, input, row, retained, rules, scope, pathPolicy = null, sarifCache = null) {
  const key = caseDigest([input]);
  const directory = preparedCaseDirectory(root, key, scope);
  const recordPath = reviewCapturePath(root, relative(root, join(directory, 'case.json')));
  const record = JSON.parse(readFileSync(recordPath, 'utf8'));
  const prepared = bindPreparedCase(dirname(recordPath), record, key, input, scope);
  if (prepared.status !== 'ready') throw new Error('Prepared case is unavailable for replay');
  const bindings = ['revisions', 'source_packets', 'diff_sha256', 'changed_files_sha256'];
  if (Object.keys(input).some(field => caseDigest([input[field]]) !== caseDigest([row[field]]))
    || bindings.some(field => caseDigest([prepared[field]]) !== caseDigest([row[field]]))) {
    throw new Error('Replay inputs differ from the manifest or prepared case');
  }
  const ids = Object.keys(rules).sort();
  const inventory = { ids, sha256: caseDigest(ids) };
  const old = replayCaseSide(row, 'old', retained.old, prepared.old, pathPolicy, sarifCache, inventory);
  const fixed = replayCaseSide(row, 'fixed', retained.fixed, prepared.new, pathPolicy, sarifCache, inventory);
  const families = familiesFor(input.cwes);
  const file_coverage = fileCoverage(prepared.changes, { packets: prepared.source_packets,
    scans: { old, fixed }, extensions: scopeExtensions(input.ecosystem, scope), isTestPath });
  const scored = scoreCase({ families, hunks: prepared.hunks, editedLines: prepared.editedLines,
    oldFindings: old.findings, newFindings: fixed.findings, rules });
  const classification = classifyCaseScore({ ...scored, file_coverage,
    scan_sides: { old: row.scan_sides?.old, fixed: row.scan_sides?.fixed } },
  prepared.source_packets.old, prepared.source_packets.fixed);
  return { ...scored, hunk_spans: scored.hunk_spans, fix_side_residual_spans: scored.fix_side_residual_spans,
    ...classification, families, file_coverage, changed_files: Object.keys(prepared.hunks).sort(),
    ...(Object.hasOwn(row, 'version_assignments_only') ? { version_assignments_only: prepared.editedLines.version_assignments_only } : {}) };
}

function oldReviewAlerts(root, row, rulesSha256) {
  const { source, hashes, findings } = reviewFindings(root, row, 'old');
  const changed = new Set(row.changed_files);
  const selected = findings.filter(finding => changed.has(finding.path));
  if (selected.length !== row.alerts_in_changed_files || (row.hunk_spans && row.hunk_spans.length !== row.hunk_findings.length)) {
    throw new Error('Review findings differ from score capture');
  }
  const counts = new Map();
  const actual = new Map();
  const identity = (location, span) => JSON.stringify(row.hunk_spans ? [...location, span ?? null] : location);
  for (const [index, location] of row.hunk_findings.entries()) {
    const key = identity(location, row.hunk_spans?.[index]);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const alerts = selected.map(({ rule, path, line, span }) => {
    const key = identity([rule, path, line], span);
    const on_fix_hunk = counts.has(key);
    if (on_fix_hunk) actual.set(key, (actual.get(key) ?? 0) + 1);
    return { case: row.ghsa, root: source, path, line, rule, ...(span ? { span } : {}),
      source_sha256: hashes.get(path), rules_sha256: rulesSha256, on_fix_hunk };
  });
  if ([...counts].some(([key, expected]) => actual.get(key) !== expected)) {
    throw new Error('Review hunk positions differ from score capture');
  }
  return alerts;
}

function fixedReviewAlerts(root, row, rulesSha256, rules, scope, includeOffHunk) {
  const packets = row.source_packets?.fixed;
  if (!Array.isArray(packets) || !Array.isArray(row.fix_side_residual)) {
    throw new Error('Review score has no fixed-side packet or residual evidence');
  }
  if (!packets.length && !row.fix_side_residual.length && !row.captures?.fixed) return [];
  const { source, hashes, findings } = reviewFindings(root, row, 'fixed');
  const diffPath = reviewCapturePath(root, relative(root, join(dirname(source), 'diff.patch')));
  const diff = readFileSync(diffPath);
  if (sha256(diff) !== row.diff_sha256) throw new Error('Review diff digest differs from score capture');
  const hunks = parseHunks(utf8(diff), scopeExtensions(row.ecosystem, scope));
  const computed = scoreCase({ families: familiesFor(row.cwes), hunks, oldFindings: [], newFindings: findings, rules });
  const spans = computed.fix_side_residual_spans;
  if (caseDigest(row.fix_side_residual) !== caseDigest(computed.fix_side_residual)
    || (row.fix_side_residual_spans && caseDigest(row.fix_side_residual_spans) !== caseDigest(spans ?? []))) {
    throw new Error('Review fixed-side hunk positions or spans differ from score capture');
  }
  const alert = (rule, path, line, span, onFixHunk) => ({
    case: row.ghsa, root: source, path, line, rule, ...(span ? { span } : {}),
    source_sha256: hashes.get(path), rules_sha256: rulesSha256, on_fix_hunk: onFixHunk, side: 'fixed',
  });
  const residuals = computed.fix_side_residual;
  if (!includeOffHunk) return residuals.map(([rule, path, line], index) => alert(rule, path, line, spans?.[index], true));
  const identity = (location, span) => JSON.stringify([...location, span ?? null]);
  const onHunk = new Set(residuals.map((location, index) => identity(location, spans?.[index])));
  return findings.map(({ rule, path, line, span }) =>
    alert(rule, path, line, span, onHunk.has(identity([rule, path, line], span))));
}

function requireDistinctOutput(real, output, input, label) {
  if (!input) return;
  const canonical = realpathSync(resolve(input));
  const identity = statSync(canonical, { bigint: true });
  if (real === canonical || (output && identity.ino !== 0n && output.dev === identity.dev && output.ino === identity.ino)) {
    throw new Error('Review export output is the ' + label);
  }
}

// The export never replaces its pinned score, ruleset or retained captures.
export function assertReviewOutput(out, score, workRoot, rules) {
  if (typeof out !== 'string' || !out) throw new Error('Review export requires --out');
  const parent = realpathSync(dirname(resolve(out)));
  const target = join(parent, basename(resolve(out)));
  const real = existsSync(target) ? realpathSync(target) : target;
  const output = existsSync(real) ? statSync(real, { bigint: true }) : null;
  requireDistinctOutput(real, output, score, 'score receipt');
  requireDistinctOutput(real, output, rules, 'ruleset');
  if (insideControl(workRoot, real)) throw new Error('Review export output is inside the capture workdir');
}

function reviewAlerts(opts) {
  const bytes = readFileSync(opts.score);
  if (sha256(bytes) !== opts['score-sha256']) throw new Error('Review score digest mismatch');
  const saved = JSON.parse(utf8(bytes));
  if (saved.schema !== 'factory.recall-result.v1' || !Array.isArray(saved.cases)
      || !/^[a-f0-9]{64}$/.test(saved.ruleset_sha256) || !/^[a-f0-9]{64}$/.test(saved.engine?.executable_sha256)) {
    throw new Error('Review export requires a pinned standalone score receipt');
  }
  const root = realpathSync(resolve(opts.workdir ?? '.factory/recall-work'));
  const side = opts.side ?? 'old';
  if (!['old', 'fixed'].includes(side)) throw new Error('Review --side must be old or fixed');
  if (side === 'fixed' && typeof opts.rules !== 'string') throw new Error('Fixed-side review requires --rules');
  const includeOffHunk = opts['include-off-hunk'];
  if (Object.hasOwn(opts, 'include-off-hunk') && (side !== 'fixed' || !['true', 'false'].includes(includeOffHunk))) {
    throw new Error('Review --include-off-hunk must be true or false and requires --side fixed');
  }
  assertReviewOutput(opts.out, opts.score, root, side === 'fixed' ? opts.rules : undefined);
  let rules;
  if (side === 'fixed') {
    const ruleBytes = readFileSync(opts.rules);
    if (sha256(ruleBytes) !== saved.ruleset_sha256) throw new Error('Review rules digest differs from score capture');
    rules = ruleFamilies(utf8(ruleBytes));
  }
  const cases = saved.cases.filter(row => scoredCase(row) && (side === 'old' || checkpointable(row)));
  const alerts = cases.flatMap(row => side === 'old' ? oldReviewAlerts(root, row, saved.ruleset_sha256)
    : fixedReviewAlerts(root, row, saved.ruleset_sha256, rules, saved.scope, includeOffHunk === 'true'));
  writeFileSync(opts.out, `${JSON.stringify(alerts, null, 1)}\n`);
  console.log(JSON.stringify({ alerts: alerts.length, scored_cases: cases.length, omitted_cases: saved.cases.length - cases.length }));
}

async function controls(opts) {
  scannerPathPolicyEnabled(opts);
  const [before, after] = [].concat(opts.rules);
  const profileBytes = readFileSync(opts.profile ?? 'deploy/deep-adapters/profiles/semgrep-pattern-limited.json');
  const profile = JSON.parse(utf8(profileBytes));
  const controlSettings = { ...controlTimeoutSettings(opts, profile), ...parallelControlSettings(opts, profile) };
  const settings = { ...opts, baseline: before, candidate: after, profileBytes };
  const rules = evaluationRules(settings);
  const plan = loadControlPlan(settings, profile, rules);
  const engine = await bindRecallEngine(profile, opts.opengrep ?? process.env.OPENGREP ?? 'opengrep');
  const deltas = await controlDeltas_({ ...settings, ruleFingerprints: rules }, engine, controlSettings, plan);
  await verifyBoundEngine(engine, 'control scoring');
  verifyEvaluationRules(settings, rules);
  verifyControlPlan(plan);
  writeFileSync(opts.out, `${JSON.stringify({ schema: 'factory.recall-controls.v1', before_sha256: rules.baseline_sha256,
    after_sha256: rules.candidate_sha256, profile_sha256: sha256(profileBytes), engine: engine.receipt,
    ...controlSettings, ...(plan ? { control_plan_sha256: plan.digest } : {}),
    control_excluded_directories: controlExcludedDirectories(opts), deltas }, null, 1)}\n`);
  for (const delta of deltas) console.log(delta.dir, delta.before, '->', delta.after, delta.error ?? '');
  if (deltas.some(delta => delta.error)) process.exitCode = 2;
}

function compare([before, after]) {
  const [a, b] = [before, after].map(path => JSON.parse(readFileSync(path, 'utf8')));
  if (a.manifest_sha256 !== b.manifest_sha256) throw new Error('Compared manifest byte fingerprints differ');
  const index = new Map(a.cases.map(row => [row.ghsa, row]));
  for (const row of b.cases) {
    const old = index.get(row.ghsa);
    if (old && (measuredOutcome(old) === 'hit') !== (measuredOutcome(row) === 'hit')) {
      console.log(`${measuredOutcome(row) === 'hit' ? 'GAINED' : 'LOST  '} ${row.ghsa} ${row.repository} ${row.families}`);
    }
  }
  console.log(`hunk ${a.summary.hunk_hits}/${a.summary.scored} -> ${b.summary.hunk_hits}/${b.summary.scored}`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [command, ...rest] = process.argv.slice(2);
  const opts = options(rest);
  if (command === 'freeze') freeze(opts);
  else if (command === 'score') await score(opts);
  else if (command === 'controls') await controls(opts);
  else if (command === 'evaluate') await evaluate(opts);
  else if (command === 'observe') await observe(opts);
  else if (command === 'review-alerts') reviewAlerts(opts);
  else if (command === 'compare') compare(opts._);
  else { console.error('usage: recall_harness.mjs freeze|score|evaluate|controls|observe|compare ...'); process.exit(2); }
}
