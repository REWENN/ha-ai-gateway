import test from 'node:test';
import assert from 'node:assert/strict';
import {configuration,sync,manager} from '../ai_gateway/source-ddns.mjs';
import {devices} from '../ai_gateway/devices.mjs';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {makeHandler} from '../ai_gateway/server.mjs';

const cfg={mode:'manual',source:'wan.example.org',port:8447,interval:5};
const t={id:'lab',type:'ssh',ssh:{user:'maint',host:'target.example.org',port:22},keyDir:'/unused',
  shared:true,sourceDdns:cfg,revision:'r1'};
const addr='89.160.20.31', proof='haig-proof-v2-'+'a'.repeat(64), ticket='b'.repeat(64);
const identity=()=>({fingerprint:'d'.repeat(64)});
const positive=async(_t,_a,op,b)=>{
  assert.equal(b.user,'maint');assert.equal(b.source,cfg.source);assert.equal(b.port,22);
  return op==='check'?{protocol:2,pending_until:null,matched:true,state:'verified',observed:addr,active:false}:
    op==='stage'?{protocol:2,matched:true,state:'candidate',observed:addr,ticket,expires:1060}:
    {protocol:2,matched:b.ticket===ticket && b.proof===proof,state:'rotated',observed:addr};
};
const env={identity,now:()=>1000,send:positive,ssh:async()=>({observed:addr,proof})};

test('source DDNS only accepts a named IPv4 source on a dedicated generated shared key',()=>{
  const device={type:'ssh',auth:'generated',shared:true,user:'maint',port:22};
  assert.deepEqual(configuration(cfg,device),cfg);
  const {interval,...older}=cfg;assert.deepEqual(configuration(older,device),cfg);assert.equal(configuration(null,device),undefined);
  for(const s of [{...cfg,source:'1.2.3.4'},{...cfg,source:'https://x.example'},{...cfg,port:22},
      {...cfg,mode:'full'},{...cfg,interval:0},{...cfg,interval:61},{...cfg,interval:'5'},{...cfg,host:'elsewhere.example'}])assert.throws(()=>configuration(s,device));
  for(const d of [{...device,auth:'password'},{...device,shared:false},{...device,user:'root'}])
    assert.throws(()=>configuration(cfg,d));
});
test('read-only check never stages or accesses SSH; mismatch is useful but safe',async()=>{
  for(const mismatch of [true,false]){
    let calls=0;
    const run=await sync(t,'check',()=>true,{identity,send:async(_t,_a,op,b)=>{
      calls++;assert.equal(op,'check');return mismatch?{protocol:2,pending_until:null,matched:false,state:'mismatch',observed:addr,resolved:'89.160.20.1'}:positive(_t,_a,op,b);
    },ssh:()=>assert.fail()});
    assert.equal(run.state,mismatch?'mismatch':'verified');assert.equal(calls,1);
  }
});
test('only candidate with full SSH proof can commit; do not expose ticket/proof',async()=>{
  const ops=[];const s=await sync(t,'sync',()=>true,{...env,send:(...p)=>{ops.push(p[2]);return positive(...p)}});
  assert.deepEqual(ops,['check','stage','commit']);assert.deepEqual(s,{state:'rotated',observed:addr});
});
test('DNS, TLS, bad candidate, failed SSH, different egress and in-flight revocation never commit',async()=>{
  for(const kind of ['DNS_MISMATCH','TLS_FAILED','expired','wrong ticket','ssh fail','wrong source','revoke']){
    let calls=0,good=true;
    await assert.rejects(sync(t,'sync',()=>good,{...env,send:async(...a)=>{
      calls++;
      if(['DNS_MISMATCH','TLS_FAILED'].includes(kind))throw Object.assign(Error(),{reason:kind});
      if(a[2]==='check')return positive(...a);
      assert.equal(a[2],'stage');
      const v=await positive(...a);if(kind==='expired')v.expires=900;if(kind==='wrong ticket')v.ticket='abc';return v;
    },ssh:async()=>{
      if(kind==='ssh fail')throw Object.assign(Error(),{reason:'SSH_PROOF_FAILED'});
      if(kind==='revoke')good=false;
      return {proof,observed:kind==='wrong source'?'89.160.20.10':addr};
    }}));assert.equal(calls,['DNS_MISMATCH','TLS_FAILED'].includes(kind)?1:2,kind);
  }
});
test('unreachable commit is unknown, with no replay',async()=>{
  const ops=[];await assert.rejects(sync(t,'sync',()=>true,{...env,send:async(...a)=>{
    ops.push(a[2]);if(a[2]==='commit')throw Object.assign(Error(),{reason:'TLS_FAILED'});return positive(...a);
  }}),{reason:'UNKNOWN'});assert.deepEqual(ops,['check','stage','commit']);
});
test('simultaneous runs serialize, disabled or changed profiles do not commit',async()=>{
  let exit;const ready=new Promise(r=>exit=r),items=new Map([['lab',t]]),m=manager(items,'/unused',
    {...env,ssh:async()=>{await ready;return {observed:addr,proof}}});
  const first=m.perform('lab','sync');await assert.rejects(m.perform('lab','check'),{reason:'BUSY'});
  items.delete('lab');exit();await assert.rejects(first,{reason:'REVOKED'});m.stop();
  await assert.rejects(m.perform('lab','sync'),{reason:'DISABLED'});
});

test('owner Ingress endpoint only; config persists, secrets do not leak to catalog or response',async ctx=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-src-')),owner='c'.repeat(32),items=new Map();
  ctx.after(()=>rmSync(dir,{recursive:true,force:true}));
  const reg=devices({targets:[],approver_id:owner},items,dir,()=>{},()=>({}),null,'/not-read',
    {...env,send:async(_t,_a,op,b)=>{if(op==='check')return {protocol:2,pending_until:null,matched:true,observed:addr,active:true,state:'verified'};return positive(_t,_a,op,b)}});
  const initial={op:'add',id:'lab',label:'VPS',type:'ssh',host:'target.example.org',port:22,user:'maint',
    auth:'generated',hostKey:'ssh-ed25519 '+Buffer.alloc(51,1).toString('base64'),actions:['uptime'],
    mode:'read',commands:[],files:[],shared:true,sourceDdns:cfg};
  reg.update({...initial,rev:reg.list().rev});
  assert.deepEqual(reg.list().rows[0].sourceDdns,cfg);
  assert(!JSON.stringify([...reg.visible.values()]).includes('wan.example.org'));
  const server=createServer(makeHandler(items,()=>assert.fail(),'ingress',()=>true,null,null,reg));
  server.listen(0,'127.0.0.1');await once(server,'listening');ctx.after(()=>server.close());
  const url='http://127.0.0.1:'+server.address().port+'/v1/devices';
  const ask=(op,usr,rev)=>fetch(url,{method:'POST',headers:{'X-Gateway-Request':'1','x-remote-user-id':usr},body:JSON.stringify({op,id:'lab',rev})});
  assert.equal((await ask('source-sync','not-owner',reg.list().rev)).status,403);
  assert.equal((await ask('source-sync',owner,'stale')).status,400);
  const ok=await ask('source-check',owner,reg.list().rev);assert.equal(ok.status,200);assert.equal((await ok.json()).active,true);
  reg.update({...initial,op:'edit',sourceDdns:null,rev:reg.list().rev});
  assert.equal(items.get('lab').sourceDdns,undefined);
  assert.equal((await ask('source-sync',owner,reg.list().rev)).status,400);
});

test('only opted-in profiles run at their own intervals; unknown confirmation is reconciled read-only',async ctx=>{
  ctx.mock.timers.enable({apis:['Date','setTimeout'],now:1000000});
  const log=[],auto={...t,id:'auto',sourceDdns:{...cfg,mode:'auto'}},fast={...auto,id:'fast',sourceDdns:{...auto.sourceDdns,interval:1}};
  const items=new Map([['lab',t],['auto',auto],['fast',fast]]);
  const m=manager(items,'/unused',{...env,now:()=>Date.now()/1000,send:async(...a)=>{
    log.push([a[0].id,a[2]]);
    if(a[2]==='commit')throw Object.assign(Error(),{reason:'TLS_FAILED'});
    if(a[2]==='check'&&a[0].id==='fast')return {protocol:2,matched:true,state:'verified',active:true,pending_until:null,observed:addr};
    const result=await positive(...a);if(result.state==='candidate')result.expires=Date.now()/1000+120;
    return result;
  }});
  const advance=async ms=>{ctx.mock.timers.tick(ms);await new Promise(r=>setImmediate(r))};
  m.start();m.start();await advance(29999);assert.deepEqual(log,[]);
  await advance(1);assert.deepEqual(log,[['auto','check'],['auto','stage'],['auto','commit'],['fast','check']]);
  assert.equal(m.summary('auto').error,'UNKNOWN');
  await advance(30000);await advance(30000);
  assert.deepEqual(log.filter(x=>x[0]==='fast'),[['fast','check'],['fast','check']]);
  for(let i=0;i<8;i++)await advance(30000);
  assert.equal(m.summary('auto').state,'verified');
  assert.deepEqual(log.filter(x=>x[0]==='auto'),[['auto','check'],['auto','stage'],['auto','commit'],['auto','check']]);
  assert(log.every(x=>x[0]!=='lab'));
  const count=log.length;m.stop();await advance(1000000);assert.equal(log.length,count);
});
test('local guard covers an in-flight sync and holds a failed candidate only until expiry',async()=>{
  let clock=1000000,next,started;
  const waiting=new Promise(r=>next=r),begin=new Promise(r=>started=r);
  const items=new Map([['lab',t]]),m=manager(items,'/unused',{...env,clock:()=>clock,now:()=>clock/1000,
    ssh:async()=>{started();await waiting;throw Object.assign(Error(),{reason:'SSH_PROOF_FAILED'})}});
  const job=m.perform('lab','sync');await begin;
  assert.throws(()=>m.guard(t),{code:'SSH_DDNS_PENDING'});
  m.guard({...t,id:'other'});
  next();await assert.rejects(job,{reason:'SSH_PROOF_FAILED'});
  assert.throws(()=>m.guard(t),{code:'SSH_DDNS_PENDING'});assert.equal(m.summary('lab').pendingUntil,1060);
  clock=1060000;m.guard(t);assert.equal(m.summary('lab').pendingUntil,null);
  m.stop();
});
test('owner can detect old helper on read-only preview; no silent v1 proof compatibility',async()=>{
  await assert.rejects(sync(t,'check',()=>true,{...env,send:async()=>({matched:true,state:'verified',observed:addr,active:false})}),
    {reason:'HELPER_INCOMPATIBLE'});
});

test('an unreachable read-only helper alone never reserves the working SSH path',async()=>{
  const items=new Map([['lab',t]]),m=manager(items,'/unused',{...env,send:async(_t,_a,op)=>{
    assert.equal(op,'check');throw Object.assign(Error(),{reason:'TLS_FAILED'});}});
  const job=m.perform('lab','sync');m.guard(t);
  await assert.rejects(job,{reason:'TLS_FAILED'});m.guard(t);
  assert.equal(m.summary('lab').pendingUntil,null);m.stop();
});
