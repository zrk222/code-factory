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

if (process.env.CF_VERIFY_PUBLIC_LISTINGS === '1') {
  test('public listings match install pins after publication', async () => {
    const rows = await inspect(expectedVersions());
    console.table(rows);
    assert.deepEqual(rows.filter(row => !row.ok), []);
  });
}
