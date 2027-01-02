import {test} from 'node:test';
import assert from 'node:assert/strict';
import {allowed,sameProject,summary} from './status.mjs';

const peer = 'c'.repeat(64), now = 100000;
const project = {project:'a'.repeat(64),tenant:'b'.repeat(64)};
const grant = {...project,role:'viewer',peer,expiresAt:now+1};
const policy = {...project,enabled:true,revision:'e'.repeat(40),generation:5,grants:[grant]};
const sample = {...policy,observedAt:now-1000,check:'check',scope:'staged',verdict:'PASS',
  failed:0,waiting:0,receipt:'f'.repeat(64),verified:true,logs:'private',user:'private'};

test('sameProject requires matching tenant and project digests',()=>{
  assert.equal(sameProject(policy,grant),true);
  assert.equal(sameProject(policy,null),false);
  for (const field of ['tenant','project']) {
    assert.equal(sameProject(policy,{...grant,[field]:peer}),false);
    const invalid = {...project,[field]:'invalid'};
    assert.equal(sameProject(invalid,invalid),false);
  }
});
test('allowed requires an active grant for the requested role',()=>{
  assert.equal(allowed(policy,peer,'viewer',now),true);
  assert.equal(allowed(policy,peer,'worker',now),false);
  assert.equal(allowed(policy,peer,'viewer',grant.expiresAt),false);
});
test('only named public fields leave a verified observation',()=>{
  assert.deepEqual(summary(policy,peer,sample,now),{
    state:'CURRENT',project:policy.project,revision:policy.revision,ageMs:1000,
    check:'check',scope:'staged',verdict:'PASS',failed:0,waiting:0,receipt:sample.receipt});
});
test('authorization precedes freshness and is checked on each read',()=>{
  for (const delta of [{role:'worker'},{peer:null},{expiresAt:now},{tenant:peer},{project:peer}]) {
    const denied = {...policy,grants:[{...grant,...delta}]};
    assert.deepEqual(summary(denied,peer,{...sample,observedAt:0},now),{state:'DENY'});
  }
  assert.deepEqual(summary({...policy,enabled:false},peer,sample,now),{state:'DENY'});
  assert.deepEqual(summary(policy,peer,{...sample,tenant:peer},now),{state:'DENY'});
});
test('stale and invalid data never echo observation fields',()=>{
  for (const delta of [{revision:'0'.repeat(40)},{generation:4},{observedAt:now-30000},
    {observedAt:now+1},{check:'private'},{failed:-1},{waiting:NaN},{scope:'path'},{verdict:'unknown'}])
    assert.deepEqual(summary(policy,peer,{...sample,...delta},now),{state:'REFRESH'});
});
test('unresolved and missing evidence are actionable',()=>{
  for (const delta of [{verdict:'WARN'},{failed:1},{waiting:2},{verified:false},{receipt:'private'}])
    assert.equal(summary(policy,peer,{...sample,...delta},now).state,'ATTENTION');
  assert.equal(summary(policy,peer,{...sample,verified:false},now).receipt,null);
});
