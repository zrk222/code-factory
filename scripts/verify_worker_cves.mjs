import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const trackerUrl = 'https://security-tracker.debian.org/tracker/data/json';
const trackerSnapshotUrl = 'https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/65000708ecf8d962df57febc979fcda36386d274/data/CVE/list';
const trackerSnapshotSha256 = 'c0922df1ab7b09f59376de59f87870247b576ae722472e140fb54f81ab3dc703';
const truncatedTrackerSha256 = 'cc620dbf2b6666f78cc56d3b42025e6e4e206259f7233793cbb9dc391e235190';
// Original HIGH/CRITICAL identities and their Debian source associations, report SHA256:
// 43b969f7bd1882b8167458b9a698c0774003acc556bd6fd99ce2a6a8dc5a8ed5
const regressionSources = Object.freeze({
  'CVE-2023-45853': ['zlib', 'minizip'], 'CVE-2025-69720': ['ncurses'], 'CVE-2025-7458': ['sqlite3'],
  'CVE-2026-11822': ['sqlite3'], 'CVE-2026-11824': ['sqlite3'], 'CVE-2026-16742': ['systemd'],
  'CVE-2026-41992': ['gzip'], 'CVE-2026-53613': ['util-linux'], 'CVE-2026-54369': ['acl'],
  'CVE-2026-76642': ['util-linux'], 'CVE-2026-78408': ['util-linux'], 'CVE-2026-78409': ['util-linux'],
  'CVE-2026-78410': ['util-linux'], 'CVE-2026-84782': ['openssl'], 'CVE-2026-9538': ['perl'],
});
export const targets = Object.freeze(Object.keys(regressionSources));
export const toolSmokes = Object.freeze({
  'codeql-python-worker': ['/opt/codeql/codeql/codeql', ['version', '--format=json'], '2.27.1'],
  'codeql-javascript-worker': ['/opt/codeql/codeql/codeql', ['version', '--format=json'], '2.27.1'],
  'codeql-actions-worker': ['/opt/codeql/codeql/codeql', ['version', '--format=json'], '2.27.1'],
  'codeql-ruby-worker': ['/opt/codeql/codeql/codeql', ['version', '--format=json'], '2.27.1'],
  'codeql-java-worker': ['/opt/codeql/codeql/codeql', ['version', '--format=json'], '2.27.1'],
  'codeql-csharp-worker': ['/opt/codeql/codeql/codeql', ['version', '--format=json'], '2.27.1'],
  'codeql-go-worker': ['/opt/codeql/codeql/codeql', ['version', '--format=json'], '2.27.1'],
  'codeql-rust-worker': ['/opt/factory/bin/codeql-rust', ['version', '--format=json'], '2.27.1'],
  'php-interfile-worker': ['/usr/bin/opengrep', ['--version'], '2.0.0'],
  'osv-worker': ['/usr/local/bin/osv-scanner', ['--version'], '2.2.0'],
  'syft-worker': ['/usr/local/bin/syft', ['version'], '1.33.0'],
  'gitleaks-worker': ['/usr/bin/gitleaks', ['version'], '8.28.0'],
  'trivy-worker': ['/usr/local/bin/trivy', ['--version'], '0.68.1'],
  'runtime-worker': ['/usr/local/bin/python', ['-I', '-m', 'coverage', '--version'], '7.16.1'],
  'fuzz-worker': ['/usr/local/bin/python', ['-I', '-c', 'import atheris; from importlib.metadata import version; print(version("atheris"))'], '3.0.0'],
});
export function docker(args, allowed = [0], timeout = 120000) {
  const result = spawnSync('docker', args, { encoding: 'utf8', timeout, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || !allowed.includes(result.status)) throw new Error(`docker ${args[0]} failed: ${result.error?.message || result.stderr}`);
  return result;
}
export function matchesVersion(output, expected) {
  const escaped = expected.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(^|[^0-9A-Za-z.+-])v?${escaped}(?=$|[^0-9A-Za-z.+-])`).test(output);
}
export async function downloadFeed(fetcher = fetch, maxBytes = 128 * 1024 * 1024) {
  const raw = await downloadTracker(trackerUrl, fetcher, maxBytes);
  const feed = JSON.parse(raw.toString('utf8'));
  if (!feed || Array.isArray(feed) || typeof feed !== 'object') throw new Error('Invalid tracker object');
  return { feed, sha256: createHash('sha256').update(raw).digest('hex'), bytes: raw.length };
}
async function downloadTracker(url, fetcher, maxBytes = 128 * 1024 * 1024) {
  const response = await fetcher(url, { signal: AbortSignal.timeout(60000), redirect: 'error' });
  if (!response.ok || !response.body) throw new Error(`Tracker HTTP ${response.status}`);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > maxBytes) throw new Error('Tracker exceeds byte limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}
export function parseTrackerSnapshot(raw, expectedSha256, required = targets) {
  if (createHash('sha256').update(raw).digest('hex') !== expectedSha256) throw new Error('Tracker snapshot digest differs');
  const feed = Object.create(null), found = new Set();
  const stanzas = new RegExp('^(' + required.join('|') + ')\\s[^\\n]*\\n((?:[ \\t]+[^\\n]*\\n)*)', 'gm');
  for (const [, id, rows] of raw.toString('utf8').matchAll(stanzas)) {
    if (found.has(id)) throw new Error('Duplicate tracker entry: ' + id);
    found.add(id);
    // Unqualified package rows describe Debian unstable. Unknown markers stay blocked.
    for (const [row] of rows.matchAll(/^[ \t]+-[^\n]*/gm)) recordTrackerPackage(feed, row, id);
  }
  if (found.size !== required.length) throw new Error('Tracker snapshot is missing required CVE records');
  return feed;
}
function recordTrackerPackage(feed, row, id) {
  const parsed = row.trim().match(/^- ([a-z0-9][a-z0-9+.-]+) (\S+)(?:\s|$)/);
  if (!parsed) throw new Error('Malformed tracker package: ' + id);
  const [, source, value] = parsed;
  const advisories = (feed[source] ??= Object.create(null));
  if (Object.hasOwn(advisories, id)) throw new Error('Ambiguous tracker package: ' + id);
  const sid = /^[0-9][0-9A-Za-z.+:~\-]*$/.test(value)
    ? { status: 'resolved', fixed_version: value } : { status: 'unknown' };
  advisories[id] = { releases: { sid } };
}
export function useTrackerSnapshot({ feed, sha256 }, now = Date.now()) {
  const sources = Object.values(feed);
  const present = targets.filter(id => sources.some(advisories => Object.hasOwn(advisories ?? {}, id))).length;
  if (present === targets.length) return false;
  if (present === 0 && sha256 === truncatedTrackerSha256 && now < Date.parse('2026-12-12T00:00:00Z')) return true;
  throw new Error('Live tracker feed lacks required CVE records');
}
async function completeTrackerFeed(downloaded, result) {
  if (!useTrackerSnapshot(downloaded)) return downloaded.feed;
  const snapshot = await downloadTracker(trackerSnapshotUrl, fetch);
  const recovered = parseTrackerSnapshot(snapshot, trackerSnapshotSha256);
  result.tracker_fallback = { url: trackerSnapshotUrl, sha256: trackerSnapshotSha256, bytes: snapshot.length, cves: targets };
  return recovered;
}
export function parseManifest(text) {
  const packages = text.trim().split('\n').map(line => {
    const fields = line.replace(/\r$/, '').split('\t');
    if (fields.length !== 4 || fields.some(value => !value)) throw new Error('Incomplete source package manifest');
    return Object.fromEntries(['binary', 'version', 'source', 'source_version'].map((key, i) => [key, fields[i]]));
  });
  return packages;
}
export function evaluate(feed, packages, compare, cves = targets) {
  return cves.map(cve => {
    const matches = packages.filter(pkg => feed[pkg.source]?.[cve])
      .map(pkg => evaluatePackage(feed[pkg.source][cve], pkg, compare));
    const missing = (regressionSources[cve] ?? []).filter(source => !feed[source]?.[cve]
      && packages.some(pkg => pkg.source === source));
    return { cve, state: !missing.length && matches.length && matches.every(match => match.state === 'RESOLVED')
      ? 'RESOLVED' : 'BLOCKED', packages: matches, ...(missing.length ? { missing_source_packages: missing } : {}) };
  });
}
function evaluatePackage(advisory, pkg, compare) {
  const release = advisory.releases?.sid;
  return { package: pkg, state: releaseState(release, pkg.source_version, compare), advisory: release ?? null };
}
function releaseState(release, installed, compare) {
  if (release?.status === 'open') return 'UNRESOLVED';
  const fixed = release?.fixed_version;
  if (release?.status !== 'resolved' || typeof fixed !== 'string' || !fixed.length) return 'UNKNOWN';
  return fixed === '0' || compare(installed, fixed) ? 'RESOLVED' : 'UNRESOLVED';
}
export async function verify(image, output, target) {
  const result = { schema: 'factory.worker-cve-regression.v1', observed_at: new Date().toISOString(), image,
    candidate_commit: process.env.GITHUB_SHA ?? null,
    tracker_url: trackerUrl, target_cves: targets, state: 'BLOCKED',
    claim_boundary: 'Only the original 15 HIGH/CRITICAL IDs, Debian source versions and sid records are checked. This is not evidence of absence of all CVEs or supported Trivy OS coverage.' };
  try {
    if (!Object.hasOwn(toolSmokes, target)) throw new Error('Unknown SDK worker target');
    const id = docker(['image', 'inspect', image, '--format', '{{.Id}}']).stdout.trim();
    if (!/^sha256:[a-f0-9]{64}$/.test(id)) throw new Error('Invalid immutable image ID');
    result.image_id = id;
    const run = (entry, args, allowed) => docker(['run', '--rm', '--pull=never', '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges=true', '--pids-limit=128', '--memory=2g', '--cpus=2', '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m,mode=1777', '--entrypoint', entry, id, ...args], allowed);
    const downloaded = await downloadFeed();
    result.tracker_sha256 = downloaded.sha256;
    result.tracker_bytes = downloaded.bytes;
    result.installed_packages = parseManifest(run('dpkg-query', ['-W', '-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n']).stdout);
    const feed = await completeTrackerFeed(downloaded, result);
    result.checks = evaluate(feed, result.installed_packages, (installed, fixed) =>
      run('dpkg', ['--compare-versions', installed, 'ge', fixed], [0, 1]).status === 0);
    run('/usr/local/bin/python', ['-I', '-c', 'import ssl,sqlite3,ctypes,bz2,lzma,readline,curses,uuid,factoryline.deep_audit_io; print(ssl.OPENSSL_VERSION)']);
    run('/usr/local/bin/python', ['-I', '-m', 'pip', 'check']);
    result.package_import_smoke = 'PASS';
    const [tool, args, expected] = toolSmokes[target];
    const smoke = run(tool, args);
    const versionOutput = smoke.stdout + smoke.stderr;
    if (!matchesVersion(versionOutput, expected)) throw new Error(`Tool version mismatch: expected ${expected}`);
    result.tool_smoke = { target, tool, expected_version: expected, state: 'PASS', output_sha256: createHash('sha256').update(versionOutput).digest('hex') };
    result.state = result.checks.every(check => check.state === 'RESOLVED') ? 'PASS' : 'BLOCKED';
  } catch (error) { result.error = error.message; }
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, `${JSON.stringify(result, null, 2)}\n`);
  return result;
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [image, output, target] = process.argv.slice(2);
  if (!image || !output || !target) throw new Error('Usage: node scripts/verify_worker_cves.mjs IMAGE OUTPUT SDK_TARGET');
  const result = await verify(image, output, target);
  console.log(JSON.stringify({ state: result.state, image_id: result.image_id, error: result.error }));
  process.exitCode = result.state === 'PASS' ? 0 : 1;
}
