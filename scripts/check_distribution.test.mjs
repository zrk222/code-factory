import { test } from 'node:test';
import assert from 'node:assert/strict';
// Read public listings only. Release jobs and tags alone do not prove publication.
import { readFileSync } from 'node:fs';

const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const version = value => {
  if (!/^\d+\.\d+\.\d+$/.test(value)) throw new Error('Missing release version');
  return value;
};

function expectedVersions() {
  const core = version(read('pyproject.toml').match(/^version = "([^"]+)"/m)?.[1]);
  const editor = version(JSON.parse(read('editors/vscode/package.json')).version);
  const idea = version(read('editors/intellij/build.gradle.kts').match(/^version = "([^"]+)"/m)?.[1]);
  return { core, editor, idea };
}

// Publishers dispatch from main but select a separate release tag. Their
// candidate artifact names carry that tag even when the dispatch SHA differs.
// GitHub can put a dynamic run-name in workflow_run.name. Bind to the file instead.
const publishers = new Map([
  ['.github/workflows/publish.yml', ['core', 'Publish the verified GitHub draft', 'release-contract-v']],
  ['.github/workflows/vscode-marketplace.yml', ['editor', 'publish verified Marketplace candidate', 'vscode-marketplace-candidate-vscode-v']],
  ['.github/workflows/openvsx.yml', ['editor', 'publish verified Open VSX candidate', 'openvsx-candidate-vscode-v']],
  ['.github/workflows/jetbrains-marketplace.yml', ['idea', 'publish verified Marketplace candidate', 'jetbrains-marketplace-jetbrains-v']],
]);

async function runMetadata(path) {
  const token = process.env.CF_RUN_TOKEN;
  if (!token) throw new Error('Missing run metadata access');
  const response = await fetch('https://api.github.com/repos/zrk222/code-factory/actions/runs/' + path, {
    headers: { Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json' },
    redirect: 'error', signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error(`Run metadata HTTP ${response.status}`);
  return response.json();
}

async function verifyPublisher(pins, run, request = runMetadata) {
  const publisher = publishers.get(run.path);
  if (!publisher || run.event !== 'workflow_dispatch' || run.head_branch !== 'main'
      || run.conclusion !== 'success' || !Number.isSafeInteger(run.id) || run.id < 1
      || !Number.isSafeInteger(run.run_attempt) || run.run_attempt < 1) {
    throw new Error('Unexpected publishing run');
  }
  const [product, job, prefix] = publisher;
  const jobs = await request(`${run.id}/attempts/${run.run_attempt}/jobs?per_page=100`);
  const matches = jobs.jobs.filter(row => row.name === job);
  if (jobs.total_count !== jobs.jobs.length || matches.length !== 1) throw new Error('Missing publish job');
  if (matches[0].conclusion === 'skipped' && product === 'editor') return false;
  if (matches[0].conclusion !== 'success') throw new Error('Publication did not succeed');
  const page = await request(`${run.id}/artifacts?per_page=100`);
  const candidates = page.artifacts.filter(row => row.name.startsWith(prefix));
  if (page.total_count !== page.artifacts.length || candidates.length !== 1 || candidates[0].expired) {
    throw new Error('Missing or ambiguous release tag');
  }
  const tag = candidates[0].name.slice(prefix.length);
  // The approved VSIX rebuild retains its Marketplace manifest version.
  const published = product === 'editor' && tag === '2.1.6+build.1' ? '2.1.6' : version(tag);
  assert.equal(pins[product], published, `${product} pin differs from published version ${published}`);
  return true;
}

function overviewMatches(text, core) {
  const pins = [...text.matchAll(/factoryline-code-factory(?:\[factory\])?==([\d.]+)/g)];
  return pins.length > 0 && pins.every(pin => pin[1] === core)
    && text.includes(`[Core ${core}](https://github.com/zrk222/code-factory/releases/tag/v${core})`)
    && text.includes(`https://pypi.org/project/factoryline-code-factory/${core}/`);
}

async function query(url, body) {
  const headers = { Accept: 'application/json', 'User-Agent': 'code-factory-distribution-check' };
  if (body) {
    headers.Accept = 'application/json;api-version=7.2-preview.1';
    headers['Content-Type'] = 'application/json';
  }
  const reply = await fetch(url, {
    headers, method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });
  if (!reply.ok) throw new Error(`HTTP ${reply.status}`);
  return reply.json();
}

async function inspect({ core, editor, idea }, request = query, overview = read('docs/OVERVIEW.md')) {
  const probes = [
    ['Overview', core, () => overviewMatches(overview, core) ? core : 'stale'],
    ['PyPI', core, async () => {
      const row = await request('https://pypi.org/pypi/factoryline-code-factory/json');
      if (!row.urls.some(file => !file.yanked && file.packagetype === 'bdist_wheel')) throw new Error('No installable wheel');
      return row.info.version;
    }],
    ['GitHub', core, async () => {
      const row = await request('https://api.github.com/repos/zrk222/code-factory/releases/latest');
      if (row.draft || row.prerelease) throw new Error('No public stable release');
      return row.tag_name.replace(/^v/, '');
    }],
    ['MCP', core, async () => {
      const row = await request('https://registry.modelcontextprotocol.io/v0.1/servers/io.github.zrk222%2Fcode-factory/versions/latest');
      const meta = row._meta['io.modelcontextprotocol.registry/official'];
      if (!meta.isLatest || meta.status !== 'active') throw new Error('Inactive registry entry');
      return row.server.version;
    }],
    ['Open VSX', editor, async () => (await request('https://open-vsx.org/api/zrk222/factoryline-vscode/latest')).version],
    ['VS Marketplace', editor, async () => {
      const page = await request('https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery', {
        filters: [{ criteria: [{ filterType: 7, value: 'zrk222.factoryline-vscode' }], pageNumber: 1, pageSize: 1 }],
        flags: 1,
      });
      const ext = page.results[0].extensions[0];
      if (ext.publisher.publisherName !== 'zrk222' || ext.extensionName !== 'factoryline-vscode') throw new Error('Wrong extension');
      return ext.versions[0].version;
    }],
    ['JetBrains', idea, async () => {
      const updates = await request('https://plugins.jetbrains.com/api/plugins/33009/updates?size=10');
      return updates.find(row => !row.channel && row.approve === true && row.listed && !row.hidden)?.version;
    }],
  ];
  return Promise.all(probes.map(async ([name, expected, probe]) => {
    try {
      const observed = await probe();
      return { name, expected, observed: observed ?? null, ok: observed === expected };
    } catch (error) {
      return { name, expected, error: error.message, ok: false };
    }
  }));
}


const versions = { core: '0.56.7', editor: '2.1.6', idea: '2.1.7' };
const overview = '[Core 0.56.7](https://github.com/zrk222/code-factory/releases/tag/v0.56.7)\n'
  + 'https://pypi.org/project/factoryline-code-factory/0.56.7/\nfactoryline-code-factory==0.56.7';

function fixtures() {
  return {
    'pypi.org': { info: { version: versions.core }, urls: [{ packagetype: 'bdist_wheel', yanked: false }] },
    'api.github.com': { tag_name: 'v' + versions.core, draft: false, prerelease: false },
    'registry.modelcontextprotocol.io': {
      _meta: { 'io.modelcontextprotocol.registry/official': { status: 'active', isLatest: true } },
      server: { version: versions.core },
    },
    'open-vsx.org': { version: versions.editor },
    'marketplace.visualstudio.com': { results: [{ extensions: [{
      publisher: { publisherName: 'zrk222' }, extensionName: 'factoryline-vscode',
      versions: [{ version: versions.editor }],
    }] }] },
    'plugins.jetbrains.com': [{ version: versions.idea, approve: true, listed: true, channel: '' }],
  };
}

test('checks independent editor trains and the declared core install pins', async () => {
  assert.ok(expectedVersions().core);
  const data = fixtures();
  const rows = await inspect(versions, url => data[new URL(url).hostname], overview);
  assert.equal(rows.length, 7);
  assert.ok(rows.every(row => row.ok));
  assert.ok(!overviewMatches(overview + '\nfactoryline-code-factory[factory]==0.56.1', versions.core));
});

test('a sealed candidate, stale listing and missing API cannot count as publication', async () => {
  const data = fixtures();
  data['api.github.com'].draft = true;
  data['pypi.org'].urls[0].yanked = true;
  data['plugins.jetbrains.com'][0].hidden = true;
  data['marketplace.visualstudio.com'].results[0].extensions[0].versions[0].version = '2.0.0';
  const rows = await inspect(versions, url => {
    if (new URL(url).hostname === 'registry.modelcontextprotocol.io') throw new Error('offline');
    return data[new URL(url).hostname];
  }, overview);
  assert.deepEqual(rows.filter(row => row.ok).map(row => row.name), ['Overview', 'Open VSX']);
  assert.equal(rows.find(row => row.name === 'MCP').error, 'offline');
});

test('binds only the publishing product to the triggering run and attempt', async () => {
  const run = { id: 17, run_attempt: 2, event: 'workflow_dispatch', head_branch: 'main', conclusion: 'success' };
  const cases = [
    ['publish', 'core', 'Publish the verified GitHub draft', 'release-contract-v0.56.7'],
    ['vscode-marketplace', 'editor', 'publish verified Marketplace candidate', 'vscode-marketplace-candidate-vscode-v2.1.6+build.1'],
    ['openvsx', 'editor', 'publish verified Open VSX candidate', 'openvsx-candidate-vscode-v2.1.6'],
    ['jetbrains-marketplace', 'idea', 'publish verified Marketplace candidate', 'jetbrains-marketplace-jetbrains-v2.1.7'],
  ];
  for (const [workflow, product, job, artifact] of cases) {
    const event = { ...run, path: `.github/workflows/${workflow}.yml`, name: 'Publish core v0.56.7 at ' + 'a'.repeat(40) };
    const request = path => {
      if (path === '17/attempts/2/jobs?per_page=100') return { total_count: 1, jobs: [{ name: job, conclusion: 'success' }] };
      assert.equal(path, '17/artifacts?per_page=100');
      return { total_count: 1, artifacts: [{ name: artifact }] };
    };
    assert.ok(await verifyPublisher(versions, event, request));
    await assert.rejects(verifyPublisher({ ...versions, [product]: '1.0.0' }, event, request), /pin differs/);
  }
});

test('validation-only runs skip listings and missing or ambiguous metadata fails closed', async () => {
  const run = { id: 17, run_attempt: 1, event: 'workflow_dispatch', head_branch: 'main', conclusion: 'success',
    name: 'Publish Open VSX extension', path: '.github/workflows/openvsx.yml' };
  for (const path of [undefined, '.github/workflows/unrelated.yml', 'constructor']) {
    await assert.rejects(verifyPublisher(versions, { ...run, path }), /Unexpected/);
  }
  const job = { name: 'publish verified Open VSX candidate', conclusion: 'skipped' };
  const jobs = { total_count: 1, jobs: [job] };
  assert.equal(await verifyPublisher(versions, run, () => jobs), false);
  await assert.rejects(verifyPublisher(versions, { ...run, head_branch: 'other' }, () => jobs), /Unexpected/);
  await assert.rejects(verifyPublisher(versions, run, () => ({ ...jobs, jobs: [] })), /Missing publish job/);
  job.conclusion = 'failure';
  await assert.rejects(verifyPublisher(versions, run, () => jobs), /did not succeed/);
  job.conclusion = 'success';
  const candidate = { name: 'openvsx-candidate-vscode-v2.1.6' };
  await assert.rejects(verifyPublisher(versions, run, path => path.includes('/jobs?')
    ? jobs : { total_count: 1, artifacts: [{ name: candidate.name + '-rc1' }] }), /Missing release version/);
  await assert.rejects(verifyPublisher(versions, run, path => path.includes('/jobs?')
    ? jobs : { total_count: 1, artifacts: [{ name: candidate.name + '+build.2' }] }), /Missing release version/);
  for (const artifacts of [[], [candidate, candidate], [{ ...candidate, expired: true }]]) {
    await assert.rejects(verifyPublisher(versions, run, path => path.includes('/jobs?')
      ? jobs : { total_count: artifacts.length, artifacts }), /release tag/);
  }
});

if (process.env.CF_VERIFY_PUBLIC_LISTINGS === '1') {
  test('public listings match install pins after publication', async t => {
    const pins = expectedVersions();
    if (process.env.GITHUB_EVENT_NAME === 'workflow_run') {
      const { workflow_run: run } = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
      if (!await verifyPublisher(pins, run)) return t.skip('Editor validation only, publish job skipped');
    }
    const rows = await inspect(pins);
    console.table(rows);
    assert.deepEqual(rows.filter(row => !row.ok), []);
  });
}
