// Shared with the bundled OpenCode plugin. Never forward arbitrary CLI text to an agent.
import { createHash } from 'node:crypto';

export const readinessArgs = ['mcp', 'status', '--readiness', '--json', '--root'];
const actions = new Map([
  ['IDLE', ['CHECK_CHANGES']],
  ['RUNNING', ['WAIT_FOR_RESULT']],
  ['RETRYING', ['WAIT_FOR_RESULT']],
  ['INTERRUPTED', ['CHECK_RUN_STATE']],
  ['ATTENTION', ['REVIEW_FAILURE', 'REVIEW_ASSEMBLY']],
  ['GAPS', ['INSPECT_LAST_CHECK']],
  ['WORKER_BLOCKED', ['VERIFY_WORKERS']],
  ['CHECKPOINT', ['ASK_HUMAN']],
]);
const fields = 'active_days attempted caught coverage_verified focus_brick independent_review_required next_action operator_check release_approval repeat_proof schema situation time_to_second_seconds worker_scope worker_stage worker_state';

// Older v1 receipts omit static_languages. Current signed plans may declare a
// language without having executed a worker or earned any coverage credit.
const languages = new Set('python javascript typescript java kotlin go rust swift c cpp csharp ruby php shell powershell web configuration dependency archive batch codeql source-fixture patch notebook data document-code structured-data log'.split(' '));

function validStaticPlan(data) {
  if (!Object.hasOwn(data, 'static_languages')) return data.worker_scope !== 'local-static';
  const plan = data.static_languages;
  if (!plan || typeof plan !== 'object' || Array.isArray(plan)) return false;
  return Object.entries(plan).every(([language, mode]) =>
    data.worker_state === 'SIGNATURE_VERIFIED' && languages.has(language) &&
    (mode === 'limited' || mode === 'full'));
}

function validCounts(data) {
  const { attempted, caught, active_days: days, time_to_second_seconds: elapsed } = data;
  return [attempted, caught, days].every(n => Number.isSafeInteger(n) && n >= 0) &&
    attempted <= 24 && caught <= attempted && days <= attempted && !!days === !!attempted &&
    data.repeat_proof === (attempted >= 2) &&
    (data.repeat_proof ? Number.isSafeInteger(elapsed) && elapsed >= 0 : elapsed === null);
}

function validBoundary(data) {
  return data.schema === 'factory.project-readiness.v1' && data.coverage_verified === false &&
    data.release_approval === false && data.independent_review_required === true &&
    ['factory','specline','forge','hsf','prestige','appforge','redteam'].includes(data.focus_brick) &&
    actions.get(data.situation)?.includes(data.next_action) &&
    ['MISSING','BLOCKED','SIGNATURE_VERIFIED'].includes(data.worker_state) &&
    (data.situation !== 'WORKER_BLOCKED' || data.worker_state === 'BLOCKED') &&
    (data.situation !== 'IDLE' || data.worker_state !== 'BLOCKED') &&
    typeof data.operator_check === 'boolean' && (!data.operator_check || data.worker_stage === 'manifest') &&
    (data.worker_state === 'SIGNATURE_VERIFIED' ? ['full', 'local-static'].includes(data.worker_scope) : data.worker_scope === null) &&
    (data.worker_state === 'BLOCKED' ? ['configuration', 'manifest', 'authorization'].includes(data.worker_stage) : data.worker_stage === null);
}

function proofAction(data) {
  if (!data.attempted) return 'Run a local First Proof check when ready.';
  if (data.caught < data.attempted) return 'Inspect the last local proof result and determine why it was not caught.';
  return data.repeat_proof ? 'Review the local proof receipts independently.' :
    'Repeat the local proof on another change before treating the pattern as established.';
}

export function readinessReport(exitCode, stdout) {
  try {
    if (exitCode !== 0 || typeof stdout !== 'string' || stdout.length > 8192) throw new Error();
    const { receipt_sha256: pin, ...data } = JSON.parse(stdout);
    const keys = Object.keys(data).sort();
    if (keys.filter(k => k !== 'static_languages').join(' ') !== fields ||
        !validCounts(data) || !validBoundary(data) || !validStaticPlan(data)) throw new Error();
    // A replacer array would drop nested language names from the digest.
    const canonical = JSON.stringify(data, (_, value) => value && typeof value === 'object'
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]])) : value);
    if (createHash('sha256').update(canonical).digest('hex') !== pin) throw new Error();
    const proofSummary = {
      attempted: data.attempted,
      caught: data.caught,
      unresolved: data.attempted - data.caught,
      repeatProof: data.repeat_proof,
      basis: 'validated local readiness receipt; attempted minus caught is not a survived mutation count',
      nextStep: proofAction(data),
    };
    return { ...data, receipt_sha256: pin, proofSummary };
  } catch {
    return { status: 'INCOMPLETE', release_approval: false,
      reason: 'Check the installed Code Factory version and run factory mcp status --readiness --json locally.' };
  }
}
