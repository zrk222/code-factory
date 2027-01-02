import {test} from 'node:test';
import assert from 'node:assert/strict';
import {request} from 'node:https';
import {once} from 'node:events';
import {execFileSync} from 'node:child_process';
import {X509Certificate} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {listen} from './server.mjs';

test('listen rejects invalid ports before creating a server',()=>{
  for (const port of [-1,65536,1.5,'443']) {
    assert.throws(()=>listen({enabled:true,policy:()=>({enabled:true}),ca:'x',cert:'x',key:'x',
      observation:()=>null,port}),/disabled/);
  }
});
test('no listener without both opt-ins',()=>{
  for (const enabled of [true,false,'true']) {
    assert.throws(()=>listen({enabled,policy:()=>({enabled:false}),ca:'x',cert:'x',key:'x',
      observation:()=>null}),/disabled/);
  }
});

test('loopback mTLS authenticates per read and never forwards to the dashboard',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'cf-test-tls-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const gitSSL='C:/Program Files/Git/usr/bin/openssl.exe';
  const openssl=process.platform==='win32' && existsSync(gitSSL)?gitSSL:'openssl';
  function identity(name) {
    execFileSync(openssl,['req','-new','-x509','-newkey','rsa:2048','-nodes','-days','1',
      '-subj','/CN='+name,'-addext','subjectAltName=IP:127.0.0.1',
      '-keyout',name+'.key','-out',name+'.crt'],{cwd:dir,stdio:'pipe',windowsHide:true});
    return {key:readFileSync(join(dir,name+'.key')),cert:readFileSync(join(dir,name+'.crt'))};
  }
  const host=identity('server'),viewer=identity('viewer');
  const peer=new X509Certificate(viewer.cert).fingerprint256.replaceAll(':','').toLowerCase();
  const project={tenant:'a'.repeat(64),project:'b'.repeat(64)};
  const grant={...project,peer,role:'viewer',expiresAt:Date.now()+60000};
  const policy={...project,enabled:true,generation:1,revision:'c'.repeat(40),grants:[grant]};
  let reads=0;
  const server=listen({...host,ca:viewer.cert,enabled:true,policy:()=>policy,observation:()=>{
    reads++;
    if (reads===2) throw new Error('private local path');
    return {...policy,check:'build',scope:'candidate',observedAt:Date.now(),
      verdict:'FAIL',failed:1,waiting:0,logs:'private'};
  }});
  t.after(()=>server.close());
  await once(server,'listening');
  const {address,port}=server.address();
  assert.equal(address,'127.0.0.1');
  const read=(path='/status',method='GET',client=viewer)=>new Promise((ok,fail)=>{
    const req=request({host:address,port,path,method,...client,ca:host.cert,agent:false,
      headers:{'Tailscale-User-Login':'untrusted'}},res=>{
      let body='';
      res.on('data',chunk=>body+=chunk);
      res.on('end',()=>ok([res.statusCode,body,res.headers['cache-control']]));
    });
    req.on('error',fail);
    req.end();
  });
  await assert.rejects(read('/status','GET',{}));
  for (const [url,method] of [['/activity','GET'],['/status?query','GET'],['/status','POST']])
    assert.equal((await read(url,method))[0],404);
  assert.equal(reads,0);
  const [code,body,cache]=await read();
  assert.equal(code,200);
  assert.equal(JSON.parse(body).state,'ATTENTION');
  assert.equal(cache,'no-store');
  assert.ok(!body.includes('private') && !body.includes(peer));
  assert.deepEqual(await read(),[503,'{"state":"REFRESH"}','no-store']);
  policy.grants=[];
  assert.deepEqual(await read(),[403,'{"state":"DENY"}','no-store']);
  assert.equal(reads,2);
});
