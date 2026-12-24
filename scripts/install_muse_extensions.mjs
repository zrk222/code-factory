// Install the supported standalone Muse Code surfaces for this package.
// Use this when the host build does not expose the preview plugin commands.
import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { values } = parseArgs({ options: { 'dry-run': { type: 'boolean' }, 'config-home': { type: 'string' } } });
const dryRun = values['dry-run'] ?? false;
if (values['config-home'] === '') throw new Error('--config-home needs a path');
const configHome = path.resolve(values['config-home'] || process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'));
const museHome = path.join(configHome, 'muse');
const installRoot = path.join(museHome, 'extensions', 'code-factory');
const audit = 'muse-code-factory-audit', expertise = 'muse-expertise-agent-workflows';
const hookTarget = path.join(installRoot, 'hooks', 'standalone.mjs');
const mcpTarget = path.join(installRoot, 'expertise', 'server.mjs');
const auditMcpTarget = path.join(installRoot, 'audit', 'server.mjs');
const skillPlugins = { 'cf-fl-build-audit': audit, 'expertise-agent-workflows': expertise };
const skills = Object.keys(skillPlugins);
const skillPath = id => path.join('skills', id, 'SKILL.md');
const files = [
  [audit, 'hooks/audit.mjs', path.join(installRoot, 'hooks', 'audit.mjs')],
  [audit, 'hooks/standalone.mjs', hookTarget],
  [expertise, 'mcp/server.mjs', mcpTarget],
  [audit, 'mcp/readiness.mjs', path.join(installRoot, 'audit', 'readiness.mjs')],
  [audit, 'mcp/server.mjs', auditMcpTarget],
  ...skills.map(id => [skillPlugins[id], skillPath(id), path.join(museHome, skillPath(id))]),
].map(([plugin, file, target]) => [path.join(repoRoot, 'plugins', plugin, file), target]);
for (const [source] of files) {
  if (!existsSync(source)) throw new Error('Required Muse extension file is missing: ' + source);
}

function readSettings(settingsPath) {
  if (!existsSync(settingsPath)) return { schema_version: 1 };
  try {
    return JSON.parse(readFileSync(settingsPath, 'utf8'));
  } catch (error) {
    throw new Error(`Refusing to replace invalid Muse settings: ${error.message}`);
  }
}

function validateSettings(settings) {
  if (!settings || typeof settings !== 'object' || Array.isArray(settings) || settings.schema_version !== 1) {
    throw new Error('Muse settings must be a JSON object with schema_version 1.');
  }
  for (const key of ['hooks', 'mcpServers']) {
    if (settings[key] != null && (typeof settings[key] !== 'object' || Array.isArray(settings[key]))) {
      throw new Error(`Refusing to replace malformed Muse settings member: ${key}`);
    }
  }
}

function addHook(settings, event, matcher, statusMessage) {
  settings.hooks ||= {};
  const groups = (settings.hooks[event] ??= []);
  if (!Array.isArray(groups)) throw new Error('Refusing to replace malformed hooks.' + event + '.');
  let group = groups.find((item) => (item.matcher ?? '') === (matcher ?? ''));
  if (!group) {
    group = matcher ? { matcher, hooks: [] } : { hooks: [] };
    groups.push(group);
  }
  if (!Array.isArray(group.hooks)) throw new Error(`Refusing to replace malformed hooks.${event} matcher group.`);
  const command = `node "${hookTarget.replaceAll('"', '\\"')}"`;
  const timeout = event === 'Stop' ? 10 : 240;
  const managedHook = group.hooks.find((handler) => handler.type === 'command' && handler.command === command);
  if (managedHook) Object.assign(managedHook, { timeout, statusMessage });
  else group.hooks.push({ type: 'command', command, timeout, statusMessage });
}

function removeObsoleteHooks(settings) {
  const obsoleteHookCommand = `node "${path.join(installRoot, 'hooks', 'build-audit.mjs').replaceAll('"', '\\"')}"`;
  for (const groups of Object.values(settings.hooks || {})) {
    if (!Array.isArray(groups)) continue;
    for (const group of groups) {
      if (!Array.isArray(group?.hooks)) continue;
      group.hooks = group.hooks.filter((handler) => !(
        handler.type === 'command' && handler.command === obsoleteHookCommand
      ));
    }
  }
}

function configureHooks(settings) {
  addHook(settings, 'PostToolUse', 'Bash|shell|Edit|Write|MultiEdit|NotebookEdit|ApplyPatch', 'Running bounded Code Factory and ForgeLine checks; full-depth penetration remains incomplete');
  addHook(settings, 'PostToolUseFailure', 'Bash|shell|Edit|Write|MultiEdit|NotebookEdit|ApplyPatch', 'Checking bounded audit results and actionable resolutions after a failed build');
  addHook(settings, 'Stop', undefined, 'Checking final audit outcomes and required next actions');
}

function configureMcp(settings) {
  settings.mcpServers ||= {};
  for (const [id, target] of [['expertise-agent-workflows', mcpTarget], [audit, auditMcpTarget]]) {
    const config = { type: 'stdio', command: process.execPath, args: [target], cwd: installRoot };
    const existing = settings.mcpServers[id];
    if (existing && JSON.stringify(existing) !== JSON.stringify(config)) {
      const pointsToManagedInstall = Array.isArray(existing.args) &&
        existing.args.some((value) => typeof value === 'string' && value.includes(`${path.sep}extensions${path.sep}code-factory${path.sep}`));
      if (!pointsToManagedInstall) {
        throw new Error(`Muse MCP server id \`${id}\` is already configured differently; refusing to replace it.`);
      }
    }
    settings.mcpServers[id] = config;
  }
}

const settingsPath = path.join(museHome, 'settings.json');
const settings = readSettings(settingsPath);
validateSettings(settings);
removeObsoleteHooks(settings);
configureHooks(settings);
configureMcp(settings);
const plan = {
  mode: 'standalone-muse-code', installed: !dryRun,
  reason: 'This Muse build does not provide the plugin-management command; skills, user hooks, and a stdio MCP server are native supported extension points.',
  settingsPath, hookPath: hookTarget, mcpServerPath: mcpTarget, auditMcpServerPath: auditMcpTarget, skills,
  hookEvents: ['PostToolUse:Bash|shell|Edit|Write|MultiEdit|NotebookEdit|ApplyPatch', 'PostToolUseFailure:Bash|shell|Edit|Write|MultiEdit|NotebookEdit|ApplyPatch', 'Stop'],
  mcpServer: 'expertise-agent-workflows', auditMcpServer: 'muse-code-factory-audit',
  toolNames: [
    'expertise_earnie_vendor_value_review', 'expertise_cluso_account_impact_review',
    'expertise_surely_portfolio_watch',
    'cf_audit_run', 'cf_audit_status', 'cf_audit_findings', 'cf_audit_coverage', 'cf_pr_review_brief', 'cf_readiness',
  ],
};

if (!dryRun) {
  for (const [source, target] of files) {
    mkdirSync(path.dirname(target), { recursive: true });
    copyFileSync(source, target);
  }
  const temporaryPath = `${settingsPath}.code-factory-tmp`;
  writeFileSync(temporaryPath, `${JSON.stringify(settings, null, 2)}\n`, 'utf8');
  renameSync(temporaryPath, settingsPath);
}
process.stdout.write(`${JSON.stringify(plan)}\n`);
