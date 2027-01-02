import assert from 'node:assert/strict';
import {test} from 'node:test';
import {coordinator,selectHost} from './builds.mjs';

const a='a'.repeat(64), b='b'.repeat(64), submit='c'.repeat(64), toolchain='d'.repeat(64);
const project={project:'1'.repeat(64),tenant:'2'.repeat(64)};
const request={...project,revision:'0'.repeat(40),generation:1,toolchain,platform:'linux'};
const config={...request,enabled:true,requiredMiB:512,
  grants:[a,b,submit].map(peer=>({...project,peer,expiresAt:500000,
    role:peer===submit?'submitter':'worker'}))};
const host=(peer,execution,queue=0,heartbeat=50000)=>({...project,peer,heartbeat,
  platform:'linux',toolchain,draining:false,path:'direct',slots:1,availableMiB:512,
  samples:[{path:'direct',toolchain,queue,execution,setup:0,transfer:2,return:2,validation:1}]});
const result=lease=>({...lease,artifact:'4'.repeat(64),evidence:'5'.repeat(64)});

test('queue and return costs matter, avoid churn and drop draining hosts',()=>{
  const pick=(h,k)=>selectHost(config,[h,k],a,50000)?.peer;
  assert.equal(pick(host(a,95),host(b,87)),a);
  assert.equal(pick(host(a,95),host(b,60)),b);
  assert.equal(pick(host(a,95),host(b,60,42)),a);
  for (const delta of [{draining:true},{heartbeat:35000},{heartbeat:50001},{slots:0},
    {availableMiB:511},{platform:'macos'},{toolchain:a},{path:'relay'},{samples:[]},
    {project:b},{tenant:b},{peer:submit}])
    assert.equal(pick({...host(a,5),...delta},host(b,90)),b);
});

test('one live lease, independent submitter, no approval on return',()=>{
  let now=50000;
  const c=coordinator(()=>config,()=>now);
  const hosts=[host(a,10)];
  assert.equal(c.claim(a,request,hosts),null);
  assert.equal(c.claim(submit,{...request,revision:'7'.repeat(40)},hosts),null);
  const lease=c.claim(submit,request,hosts);
  assert.equal(c.claim(submit,request,hosts),null);
  const output=result(lease);
  assert.equal(c.finish(b,output),'DENY');
  assert.equal(c.finish(a,{...output,toolchain:b}),'DENY');
  assert.equal(c.pending(),null);
  assert.equal(c.finish(a,output),'PENDING_LOCAL_VERIFICATION');
  assert.equal(c.finish(a,output),'DUPLICATE');
  assert.equal(c.finish(a,{...output,evidence:a}),'DENY');
  assert.equal(c.claim(submit,request,hosts),null);
  assert.deepEqual(c.pending(),output);
  now=40000;
  assert.equal(c.pending(),null);
});

test('expire, replace and reject late results from retired hosts or generations',()=>{
  let now=50000,p=config;
  const c=coordinator(()=>p,()=>now);
  const old=c.claim(submit,request,[host(a,1)]);
  now=old.expiresAt;
  assert.equal(c.finish(a,result(old)),'DENY');
  const replacement=c.claim(submit,request,[host(b,2,0,now)]);
  assert.notEqual(replacement.id,old.id);
  assert.equal(c.finish(a,result(old)),'DENY');
  p={...config,grants:[]};
  assert.equal(c.finish(b,result(replacement)),'DENY');
  p={...config,generation:2};
  assert.equal(c.finish(b,result(replacement)),'DENY');
  assert.equal(c.pending(),null);
});
