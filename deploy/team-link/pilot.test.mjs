import {test} from 'node:test';
import assert from 'node:assert/strict';
import {compare} from './pilot.mjs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

function series() {
  const scope={project:'1'.repeat(64),revision:'2'.repeat(40),toolchain:'3'.repeat(64),temperature:'cold'};
  const sample={...scope,outcome:'PASS',queue:4,setup:2,execution:90,transfer:1,
    return:1,validation:2,peakMiB:128,output:'d'.repeat(64)};
  return {...scope,kind:'simulation',path:'direct',pairs:Array.from({length:30},(_,n)=>({
    id:n.toString(16).padStart(64,'0'),order:n%2?'local-first':'remote-first',
    local:{...sample,path:'local'},remote:{...sample,path:'direct',execution:70}
  }))};
}

test('paired synthetic timings count all phases without granting pilot credit',()=>{
  const data=series();
  const result=compare(data);
  assert.equal(result.comparable,true);
  assert.equal(result.meetsTimingThreshold,true);
  assert.equal(result.liveVerified,false);
  assert.equal(result.remoteP95.wallMs,80);
  assert.equal(result.remoteP95.peakMiB,128);
  for (const r of data.pairs) r.remote.queue++;
  assert.equal(compare(data).meetsTimingThreshold,false);
  data.kind='operator-records';
  assert.equal(compare(data).liveVerified,false);
});

test('missing, failed, mismatched, mixed or expired trials remain in the denominator',()=>{
  for (const delta of [{outcome:'EXPIRED'},{path:'relay'},{project:'0'.repeat(64)},
    {temperature:'warm'},{toolchain:'1'.repeat(64)},{revision:'a'.repeat(40)},
    {output:'a'.repeat(64)},{peakMiB:null},{validation:-1},{execution:Infinity}]) {
    const data=series();
    Object.assign(data.pairs[0].remote,delta);
    assert.equal(compare(data).failed,1);
    assert.equal(compare(data).comparable,false);
  }
});

test('reject short, duplicate and fixed-order measurements',()=>{
  const data=series();
  for (const row of data.pairs) row.order='local-first';
  assert.equal(compare(data).comparable,false);
  data.pairs[1]=data.pairs[0];
  assert.equal(compare(data).failed,1);
  data.pairs=[];
  assert.equal(compare(data).meetsTimingThreshold,false);
  assert.throws(()=>compare({...data,pairs:Array(1001)}),TypeError);
});

test('CLI distinguishes comparable, failed and invalid inputs without echoing records',()=>{
  const path=fileURLToPath(new URL('./pilot.mjs',import.meta.url));
  const run=input=>spawnSync(process.execPath,[path],{input,encoding:'utf8',windowsHide:true});
  const good=run(JSON.stringify(series()));
  assert.equal(good.status,0);
  assert.equal(JSON.parse(good.stdout).liveVerified,false);
  const data=series();
  data.pairs[0].remote.outcome='EXPIRED';
  const failed=run(JSON.stringify(data));
  assert.equal(failed.status,1);
  assert.equal(JSON.parse(failed.stdout).failed,1);
  for (const bad of ['private','private'.repeat(600000)]) {
    const result=run(bad);
    assert.equal(result.status,2);
    assert.equal(result.stdout,'');
    assert.doesNotMatch(result.stderr,/private/);
  }
});
