import {test} from 'node:test';
import assert from 'node:assert/strict';
import {measure,summarize} from './live-reliability.mjs';

test('paired snapshots preserve terminal state and bytes',()=>{
  const result=measure({pairs:2,readers:3});
  assert.equal(result.failedPairs,0);
  assert.equal(result.eligible,false);
  assert.equal(result.stats.independent.captures,6);
  assert.ok(result.stats.shared.p95PeakPythonBytes>0);
  assert.deepEqual(result.rows.map(pair=>pair.map(r=>r.mode).sort()),
    Array.from({length:2},()=>['independent','shared']));
});

function fixture(){
  return Array.from({length:30},(_,i)=>['shared','independent'].map(mode=>({
    generation:i+1,mode,completed:3,errors:[],captures:mode==='shared'?1:3,digest:'a'.repeat(64),
    wallMs:i+1,cpuMs:1,peakPythonBytes:100,maxReaderDispatchMs:1
  })));
}

test('nearest rank p95 uses matched trials only',()=>{
  const rows=fixture();
  const before=summarize(rows,3);
  assert.equal(before.eligible,true);
  assert.equal(before.stats.shared.p95Ms,29);
  for (const change of [{digest:'b'.repeat(64)},{generation:0},{errors:['TimeoutError']},
    {completed:1},{mode:'shared'},{cpuMs:NaN},{wallMs:-1},{captures:0}]){
    const trials=fixture();
    Object.assign(trials[0][1],change);
    const after=summarize(trials,3);
    assert.equal(after.eligible,false);
    assert.equal(after.failedPairs,1);
    assert.equal(after.stats.shared.captures,29);
  }
});

test('bound resource requests before starting Python',()=>{
  for (const options of [{readers:21},{readers:1},{pairs:0},{pairs:201},{seed:0.2}]){
    assert.throws(()=>measure(options),RangeError);
  }
});
