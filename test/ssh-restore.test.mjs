import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,appendFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {devices} from '../ai_gateway/devices.mjs';
import {bridge} from '../ai_gateway/bridge.mjs';
import {Readable} from 'node:stream';
import {sessions} from '../ai_gateway/session.mjs';
import {card,owner} from './panel-status-fixture.mjs';

const id=card.id;
const grant={op:'unlock',id,minutes:0,auth:'shared',confirm:true,restoreSSH:true};
const verified={protocol:2,state:'verified',observed:'89.160.20.21',matched:true,active:true,pending_until:null};
function lab(t,device={},send=async()=>verified){
  const dir=mkdtempSync(join(tmpdir(),'haig-restore-')),events=[];
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const status={master:true,online:true};
  const start=(pair='paired')=>{
    const reg=devices({targets:[],approver_id:owner},new Map(),dir,e=>events.push(e),()=>status,
      null,dir,{identity:()=>({fingerprint:'f'.repeat(64)}),send},pair);
    t.after(()=>reg.disconnect());
    return reg;
  };
  const reg=start();
  reg.update({...card,sourceDdns:undefined,...device,rev:reg.list().rev});
  return {reg,start,dir,status,events};
}
const change=(reg,data)=>reg.update({...data,rev:reg.list().rev});
test('explicit key grant survives app and Core restarts, preserves base mode and revokes old tokens',async t=>{
  const {reg,start,status,dir,events}=lab(t);
  const first=change(reg,grant).rows[0].access;
  const disk=readFileSync(join(dir,'devices.json'),'utf8');
  assert(!disk.includes(first.session)&&!disk.includes('paired'));
  reg.disconnect();
  const next=start();
  status.master=false;await next.restore();
  assert(!next.shell.info(id));
  status.master=true;await next.restore();
  const second=next.shell.info(id);
  assert(second.session!==first.session && second.expires===null);
  assert.equal(next.visible.get(id).mode,'read');
  await assert.rejects(next.shell.execute({id,kind:'shell',name:first.session,text:'id'}));
  await next.restore();
  assert.equal(next.shell.info(id).session,second.session);
  next.disconnect();await next.restore();
  assert.notEqual(next.shell.info(id).session,second.session);
  assert.equal(events.filter(e=>e.state==='restored').length,2);
  change(next,{op:'lock',id});
  const final=start();await final.restore();
  assert(!final.shell.info(id)&&!final.list().rows[0].restoreSSH);
});
test('timed sessions, password sessions and changed identities cannot gain persistent access',async t=>{
  const {reg,start,dir}=lab(t);
  assert.throws(()=>change(reg,{...grant,minutes:15}),/INVALID_DURATION/);
  change(reg,grant);reg.disconnect();
  const other=start('changed');await other.restore();assert(!other.shell.info(id));
  const keyDir=JSON.parse(readFileSync(join(dir,'devices.json'),'utf8')).rows[0].keyId;
  appendFileSync(join(dir,keyDir,'known_hosts'),'# changed');
  await reg.restore();assert(!reg.shell.info(id));
  change(reg,{...card,op:'edit',sourceDdns:undefined,label:'changed'});
  assert(!reg.list().rows[0].restoreSSH);
  const pwd=lab(t,{auth:'password',secret:'test-password'}).reg;
  assert.throws(()=>change(pwd,grant),/RESTORE_KEY/);
  assert(!pwd.shell.info(id));
});
test('separate maintenance key can opt in on reschedule and timed access clears the grant',async t=>{
  const {reg,start}=lab(t,{shared:false});
  change(reg,{op:'prepare',id,user:'ops'});
  const first=change(reg,{...grant,auth:'key',user:'ops',restoreSSH:false}).rows[0].access;
  change(reg,{op:'reschedule',id,session:first.session,minutes:0,restoreSSH:true});
  reg.disconnect();
  const next=start();await next.restore();
  assert.equal(next.shell.info(id).ssh_user,'ops');
  change(next,{op:'reschedule',id,session:next.shell.info(id).session,minutes:15});
  next.disconnect();await next.restore();assert(!next.shell.info(id));
});
test('DDNS must confirm active source, lock wins over an in-flight check',async t=>{
  let resolve,reply={...verified,active:false};
  const {reg,start}=lab(t,{sourceDdns:card.sourceDdns},async(_target,_auth,op)=>{
    assert.equal(op,'check');return reply;
  });
  change(reg,grant);reg.disconnect();
  await reg.restore();assert(!reg.shell.info(id));
  reply=verified;
  const ok=start();await ok.restore();assert.ok(ok.shell.info(id));ok.disconnect();
  reply=new Promise(r=>resolve=r);
  const pending=ok.restore();
  change(ok,{op:'lock',id});
  resolve(verified);await pending;
  assert(!ok.shell.info(id));
  const next=start();await next.restore();assert(!next.shell.info(id));
});
test('authenticated Core reconnect rotates authority only after the master switch is on',async t=>{
  const {reg}=lab(t);
  const token=change(reg,grant).rows[0].access.session;
  const key='b'.repeat(64);
  const items=new Map();
  const link=bridge(items,key,()=>reg.disconnect(),()=>reg.restore());
  async function poll(full,auth=key){
    const req=Readable.from([JSON.stringify({initial:true,full})]);
    req.headers={authorization:'Bearer '+auth,'content-length':'64'};
    req.method='POST';
    if(auth===key){
      // Let the long poll finish immediately with a stale native job.
      const job=link.run({id:'gone',entity:'sensor.gone',revision:'stale'});
      t.after(()=>job);
    }
    let status;
    await link.handler(req,code=>{status=code});
    return status;
  }
  assert.equal(await poll(false),200);
  assert(!reg.shell.info(id));
  assert.equal(await poll(true,'wrong'),403);
  assert(!reg.shell.info(id));
  assert.equal(await poll(true),200);
  assert.notEqual(reg.shell.info(id).session,token);
});
test('privilege check runs a fixed non-interactive command under a current token',async t=>{
  const {reg,dir}=lab(t);
  const items=new Map([[id,{ssh:{user:'maint'},shared:true}]]);
  let result={state:'ok',stdout:'0\n'};
  const shell=sessions(dir,items,reg.visible,()=>({master:true}),()=>{},async(_t,_k,text)=>{
    assert.equal(text,'sudo -n id -u');return result;
  });
  shell.open(id,undefined,0,'maint',undefined,true);
  await assert.rejects(shell.check(id,'session_admin','bad'));
  const check=()=>shell.check(id,'session_admin',shell.info(id).session);
  assert.equal((await check()).state,'ok');
  result={state:'failed',exit:1};
  assert.deepEqual((await check()).data.issues,['SSH_SUDO_DENIED']);
});
