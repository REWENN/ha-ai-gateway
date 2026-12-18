import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {devices} from '../ai_gateway/devices.mjs';
import {makeHandler} from '../ai_gateway/server.mjs';

import {owner,card} from './panel-status-fixture.mjs';

test('compact owner-only status separates configuration and SSH changes, without keys, history or group listings',async ctx=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-status-')),items=new Map(),events=[];
  ctx.after(()=>rmSync(dir,{recursive:true,force:true}));
  const raw={targets:Array.from({length:53},(_,i)=>({id:'website_'+i,https:['example.org']})),approver_id:owner};
  const reg=devices(raw,items,dir,entry=>events.push(entry),()=>({online:true,master:true}),null,'/not-read',
    {identity:()=>({fingerprint:'f'.repeat(64)}),send:async()=>({protocol:2,state:'verified',observed:'89.160.20.21',
      matched:true,active:true,pending_until:null})});
  reg.update({...card,rev:reg.list().rev});
  const servers={};
  for(const kind of ['ingress','mcp','agent']){
    const s=createServer(makeHandler(items,()=>assert.fail(),kind,()=>true,null,null,reg));
    s.listen(0,'127.0.0.1');await once(s,'listening');ctx.after(()=>s.close());servers[kind]=s.address().port;
  }
  const get=(kind,path,options={})=>fetch('http://127.0.0.1:'+servers[kind]+'/v1/devices'+path,
    {headers:{'x-remote-user-id':owner},...options});
  const status=async()=>await (await get('ingress','/status')).json();
  assert.equal((await get('ingress','/status',{headers:{}})).status,403);
  assert.equal((await get('mcp','/status')).status,404);
  assert.equal((await get('agent','/status')).status,404);
  assert.equal((await get('ingress','/status',{method:'POST'})).status,405);
  const old=await status(),full=await (await get('ingress','')).json();
  assert.equal(full.rows.length,54);assert(full.rows.at(-1).publicKey);
  assert.deepEqual(old.active,[]);assert.equal(old.catalogRev,full.catalogRev);
  await reg.sourceDDNS.perform(card.id,'check');
  reg.update({op:'unlock',id:card.id,auth:'shared',confirm:true,minutes:15,rev:old.rev});
  const next=await status();
  assert.equal(next.catalogRev,old.catalogRev);assert.notEqual(next.rev,old.rev);
  assert.equal(next.active[0].access.ssh_user,'maint');assert.equal(next.active[0].sourceStatus.state,'verified');
  assert.equal(next.active[0].sourceStatus.observed,'89.160.20.21');assert.equal(next.active.length,1);
  assert(Buffer.byteLength(JSON.stringify(next))<512);
  assert.doesNotMatch(JSON.stringify(next),/description|publicKey|history|sourceDdns|wan\.example|proof|website|f{64}/);
  assert.deepEqual(events.filter(e=>e.state==='opened').map(e=>e.id),[card.id]);
  assert.deepEqual(await (await get('ingress','/history')).json(),{history:[]});
  const lock=await get('ingress','',{method:'POST',headers:{'x-remote-user-id':owner,'x-gateway-request':'1',
    'x-gateway-status-only':'1','content-type':'application/json'},body:JSON.stringify({op:'lock',id:card.id,rev:next.rev})});
  assert.equal(lock.status,200);assert(!Object.hasOwn(await lock.json(),'rows'));
  const locked=await status();
  assert.equal(locked.active[0].access,undefined);assert.equal(locked.catalogRev,old.catalogRev);
  reg.update({op:'home',mode:'approval',rev:locked.rev});
  assert.notEqual((await status()).catalogRev,old.catalogRev);
});


test('only owner Ingress may reschedule the exact current session, without persisting or republishing it',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-deadline-')),items=new Map(),eventLog=[];
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  let master=true;
  const reg=devices({targets:[],approver_id:owner},items,dir,event=>eventLog.push(event),()=>({online:true,master}));
  t.after(()=>reg.shell.closeAll());
  reg.update({...card,sourceDdns:undefined,rev:reg.list().rev});
  const unlock=()=>reg.update({op:'unlock',id:card.id,auth:'shared',confirm:true,minutes:15,rev:reg.list().rev});
  const servers={};
  for(const kind of ['ingress','mcp','agent']){
    const s=createServer(makeHandler(items,()=>assert.fail('deadline changes do not use SSH'),kind,()=>true,null,null,reg));
    s.listen(0,'127.0.0.1');await once(s,'listening');t.after(()=>s.close());servers[kind]=s.address().port;
  }
  const headers={'x-remote-user-id':owner,'x-gateway-request':'1','x-gateway-status-only':'1','content-type':'application/json'};
  const call=(body,kind='ingress',overrides={})=>fetch('http://127.0.0.1:'+servers[kind]+'/v1/devices',
    {method:'POST',headers:{...headers,...overrides},body:JSON.stringify(body)});
  const storedPath=join(dir,'devices.json'),persisted=readFileSync(storedPath),original=unlock();
  const base=items.get(card.id),access=reg.shell.info(card.id);
  const valid={op:'reschedule',id:card.id,rev:original.rev,session:access.session,minutes:0};
  assert.equal((await call(valid,'ingress',{'x-remote-user-id':'not-owner'})).status,403);
  assert.equal((await call(valid,'ingress',{'x-gateway-request':'0'})).status,400);
  assert.equal((await call(valid,'mcp')).status,404);
  assert.equal((await call(valid,'agent')).status,404);
  assert.equal((await call({...valid,session:'stale',confirmManual:true})).status,409);
  assert.equal((await (await call({...valid,minutes:'0',confirmManual:true})).json()).error,'INVALID_DURATION');
  assert.equal((await (await call({...valid,confirmManual:1})).json()).error,'CONFIRM_MANUAL');
  assert.equal((await call({...valid,confirmManual:true,user:'different'})).status,400);
  assert.deepEqual(reg.shell.info(card.id),access);

  const started=Date.now(),timed=await call({...valid,minutes:60});
  assert.equal(timed.status,200);
  const next=await timed.json();
  assert.equal(next.catalogRev,original.catalogRev);
  assert.notEqual(next.rev,original.rev);
  assert(!Object.hasOwn(next,'rows'));
  const scheduled=next.active[0].access;
  const end=Date.parse(scheduled.expires);
  assert(end>=started+3600000&&end<=Date.now()+3600000);
  assert.deepEqual(scheduled,{...access,expires:scheduled.expires});
  assert.equal((await (await call({...valid,confirmManual:true})).json()).error,'STALE');

  const forever=await call({...valid,rev:next.rev,confirmManual:true});
  assert.equal(forever.status,200);
  const current=await forever.json();
  assert.deepEqual(current.active[0].access,{...access,expires:null});
  assert.equal(current.catalogRev,original.catalogRev);
  assert.equal(items.get(card.id),base);
  assert.equal(items.get(card.id).mode,'read');
  assert.equal(reg.list().rows[0].publicKey,original.rows[0].publicKey);
  assert(persisted.equals(readFileSync(storedPath)));
  assert.equal(eventLog.filter(x=>x.state==='opened').length,1);
  assert.equal(eventLog.filter(x=>x.state==='rescheduled').length,2);

  const stopped=await (await call({op:'lock',id:card.id,rev:current.rev})).json();
  assert.deepEqual(stopped.active,[]);
  assert.equal((await call({...valid,rev:stopped.rev,confirmManual:true})).status,409);
  const reopened=unlock(),another=reg.shell.info(card.id);
  assert.notEqual(another.session,access.session);
  master=false;
  assert.equal((await call({...valid,rev:reopened.rev,session:another.session,confirmManual:true})).status,409);
  assert.equal(reg.shell.info(card.id),undefined);
});
