// Only local policy and authenticated peer fingerprints enter this adapter.
// The viewer cannot supply a project, viewer role or a source of evidence.
export const digest = x => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x);
export const revision = x => typeof x === 'string' && /^[0-9a-f]{40}$/.test(x);
export const count = x => Number.isSafeInteger(x) && x >= 0;
export const sameProject = (p, item) => digest(p?.tenant) && digest(p.project)
  && p.tenant === item?.tenant && p.project === item.project;

export function allowed(policy, peer, role, now) {
  return policy?.enabled === true && count(now) && digest(peer)
    && ['viewer','submitter','worker','device'].includes(role)
    && Array.isArray(policy.grants) && policy.grants.some(grant =>
      sameProject(policy, grant) && grant.peer === peer && grant.role === role
      && count(grant.expiresAt) && now < grant.expiresAt);
}

function fresh(policy, observation, now) {
  const {generation,observedAt} = observation;
  return revision(policy.revision) && observation.revision === policy.revision
    && count(generation) && generation === policy.generation && count(observedAt)
    && observedAt <= now && now-observedAt < 30_000;
}

function validFields({check,scope,verdict,failed,waiting}) {
  return ['check','scan','assembly','build','device'].includes(check)
    && ['staged','branch','workspace','candidate'].includes(scope)
    && ['PASS','FAIL','BLOCK','WARN','INCOMPLETE','RUNNING','INVALID'].includes(verdict)
    && count(failed) && count(waiting);
}

function displayState(verified, {failed,waiting,verdict}) {
  return verified && !failed && !waiting && verdict === 'PASS' ? 'CURRENT' : 'ATTENTION';
}

export function summary(policy, peer, observation, now) {
  if (!allowed(policy, peer, 'viewer', now) || !sameProject(policy, observation)) {
    return {state:'DENY'};
  }
  const {project,check,scope,verdict,failed,waiting,receipt,observedAt} = observation;
  if (!fresh(policy, observation, now) || !validFields(observation)) return {state:'REFRESH'};
  const verified = digest(receipt) && observation.verified === true;
  const state = displayState(verified, observation);
  return {state,project,revision:policy.revision,check,scope,verdict,failed,waiting,
    ageMs:now-observedAt,receipt:verified ? receipt : null};
}
