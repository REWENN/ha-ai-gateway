import {pairing} from '../ai_gateway/setup.mjs';
import {sessions} from '../ai_gateway/session.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,existsSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {Readable} from 'node:stream';
import {devices} from '../ai_gateway/devices.mjs';
import {parseConfig,catalog} from '../ai_gateway/gateway.mjs';
import {changes} from '../ai_gateway/changes.mjs';
import {bridge} from '../ai_gateway/bridge.mjs';
import {randomUUID} from 'node:crypto';
import {makeHandler,mcpHandler} from '../ai_gateway/server.mjs';

const owner='a'.repeat(32),key='b'.repeat(64);
const raw={approver_id:owner,mcp_targets:['server1'],mcp_changes:['server1'],targets:[
  {id:'server1',ssh:{user:'observer',host:'lab.local',port:22,actions:['disk','memory']},
    changes:{files:['note'],commands:['backup']}}]};
const demo={id:'lab',label:'Дом',mode:'read',type:'https',host:'example.org',actions:['https'],files:[],commands:[]};
function fixture(t){
  const root=mkdtempSync(join(tmpdir(),'haig-registry-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const items=parseConfig(raw), reg=devices(raw,items,root,()=>{});
  const save=(op,fields)=>reg.update({...fields,op,rev:reg.list().rev});
  return {items,reg,root,save};
}
function input(url,body,user=owner,auth=key){
  const text=JSON.stringify(body)||'';
  return Object.assign(Readable.from([Buffer.from(text)]),{url,method:body===undefined?'GET':'POST',
    headers:{'content-length':Buffer.byteLength(text),'x-remote-user-id':user,'x-gateway-request':'1',authorization:'Bearer '+auth},socket:{authorized:true}});
}
test('owner-only registry, stale forms, no MCP or agent management',async t=>{
  const {reg,items,save,root}=fixture(t);
  const old=reg.list().rev;
  let code;
  await reg.handler(input('/v1/devices',undefined,'bad'),s=>code=s);
  assert.equal(code,403);
  const gate=mcpHandler(items,[],null,()=>{},null,[],reg);
  await gate(input('/v1/devices',{}),{setHeader(){},writeHead(s){code=s},end(){}});
  assert.equal(code,404);
  save('add',demo);
  assert.throws(()=>reg.update({rev:old,op:'remove',id:'lab'}),/STALE/);
  assert.throws(()=>save('add',demo),/DUPLICATE/);
  assert.equal(reg.legacy.has('lab'),false);
  assert.equal(reg.visible.get('lab').mode,'read');
  const reload=devices(raw,parseConfig(raw),root,()=>{});
  assert.equal(reload.visible.get('lab').label,'Дом');
  save('remove',{id:'lab'});
  assert.equal(reg.visible.has('lab'),false);
  assert.throws(()=>save('remove',{id:'server1'}));
});
test('secrets hidden, blocked credential forwarding, bad addresses fail closed',t=>{
  const {save,reg}=fixture(t);
  const d={...demo,type:'api',port:443,path:'/status',auth:'bearer',secret:'private-value'};
  save('add',d);
  assert.doesNotMatch(JSON.stringify([catalog(reg.visible),reg.list()]),/private-value/);
  assert.throws(()=>save('edit',{...d,host:'other.example',secret:''}));
  for(const field of [{path:'//evil'},{id:'../x'},{port:0},{mode:'full'},{host:'server:123'}])
    assert.throws(()=>save('add',{...d,id:'other',...field}));
});
test('new SSH profiles share one key, access still requires explicit approval and a live session',async t=>{
  const {root,items}=fixture(t);
  let master=false;
  const reg=devices(raw,items,root,()=>{},()=>({master}));
  const save=(op,fields)=>reg.update({...fields,op,rev:reg.list().rev});
  const ssh={...demo,type:'ssh',user:'observer',auth:'generated',actions:['disk'],port:22,
    hostKey:'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'};
  const row=save('add',ssh).rows.at(-1),id=ssh.id,dir=items.get(id).keyDir;
  assert.equal(row.shared,true);
  assert.ok(row.publicKey);
  assert.equal(row.opsPublicKey,undefined);
  assert.equal(existsSync(join(dir,'lab.ops.key')),false);
  assert.equal(reg.shell.info(id),undefined);
  const fields={id,auth:'shared',minutes:15,confirm:true};
  assert.throws(()=>save('unlock',fields),/MASTER_OFF/);
  master=true;
  assert.throws(()=>save('prepare',{id}));
  for(const extra of [{user:'root'},{confirm:false},{auth:'key'},{minutes:90},{secret:'other'}])
    assert.throws(()=>save('unlock',{...fields,...extra}));
  const a=save('unlock',fields).rows.at(-1).access;
  assert.equal(a.ssh_user,'observer');
  assert.equal(a.auth,'key');
  assert.equal(devices(raw,new Map(),root,()=>{},()=>({master})).shell.info(id),undefined);
  const split=save('edit',{...ssh,shared:false}).rows.at(-1);
  assert.equal(split.access,undefined);
  assert.equal(split.publicKey,row.publicKey);
  assert.ok(split.opsPublicKey);
  assert.throws(()=>save('unlock',fields));
  const other=save('prepare',{id}).rows.at(-1).shellKey;
  const unified=save('edit',{...ssh,shared:true}).rows.at(-1);
  assert.equal(unified.shellKey,undefined);
  assert.equal(unified.opsPublicKey,undefined);
  assert.equal(save('edit',{...ssh,shared:false}).rows.at(-1).shellKey,other);
  const dbPath=join(root,'devices.json'),db=JSON.parse(readFileSync(dbPath));
  delete db.rows[0].shared;
  writeFileSync(dbPath,JSON.stringify(db));
  const old=devices(raw,new Map(),root,()=>{},()=>({master}));
  assert.equal(old.list().rows.at(-1).shared,false);
  assert.equal(old.list().rows.at(-1).shellKey,other);
  assert.equal(old.list().rows[0].shared,false);
});
test('shared sessions use the exact diagnostic identity for a key or a password',async t=>{
  const {root,items,reg}=fixture(t),id='server1',target=items.get(id);
  target.shared=true;
  target.keyDir=root;
  const shell=sessions(root,items,reg.visible,()=>({master:true}),()=>{},async(t,key)=>{
    assert.equal(t,target);
    assert.equal(key,join(root,id+'.key'));
    return {state:'ok',exit:0,stdout:t.ssh.user};
  });
  for(const secret of [undefined,'only-in-the-device']){
    target.password=secret;
    assert.throws(()=>shell.open(id,undefined,15,'maint',undefined,true));
    shell.open(id,undefined,15,target.ssh.user,undefined,true);
    const info=shell.info(id);
    assert.equal(info.auth,secret?'password':'key');
    assert.equal((await shell.check(id,'session_login',info.session)).state,'ok');
    assert.doesNotMatch(JSON.stringify([info,shell.history]),/only-in-the-device/);
    shell.stop(id);
    await assert.rejects(shell.check(id,'session_login',info.session));
  }
});
test('new keys are independent, pinned, private and removed with device',t=>{
  const {save,items,reg}=fixture(t);
  const ssh={...demo,shared:false,type:'ssh',user:'observer',auth:'generated',actions:['disk'],port:2222,
    hostKey:'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'};
  save('add',ssh);
  const row=reg.list().rows.find(r=>r.id===ssh.id);
  assert.match(row.publicKey,/^ssh-ed25519 /);
  assert.notEqual(row.publicKey.split(' ')[1],row.opsPublicKey.split(' ')[1]);
  assert.doesNotMatch(JSON.stringify(row),/PRIVATE KEY/);
  const root=items.get('lab').keyDir;
  assert.equal(readFileSync(join(root,'known_hosts'),'utf8'),'[example.org]:2222 '+ssh.hostKey+'\n');
  assert.throws(()=>save('edit',{...ssh,host:'other.example'}));
  save('remove',ssh);
  assert.equal(existsSync(root),false);
});
test('SSH password is bound to the pinned login and redacted in all catalogs',t=>{
  const {save,items,reg,root}=fixture(t);
  const d={...demo,type:'ssh',port:22,user:'observer',auth:'password',actions:['disk'],
    hostKey:'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    secret:'a test password @ $'};
  save('add',d);
  const dir=items.get(d.id).keyDir;
  assert.equal(existsSync(join(dir,'lab.key')),false);
  assert.equal(readFileSync(join(dir,'known_hosts'),'utf8'),d.host+' '+d.hostKey+'\n');
  const reload=devices(raw,new Map(),root,()=>{});
  assert.doesNotMatch(JSON.stringify([reg.list(),catalog(items),catalog(reload.visible),reload.list()]),/test password/);
  save('edit',{...d,secret:''});
  assert.equal(items.get(d.id).password,d.secret);
  for(const field of [{port:2222},{host:'example.net'},{user:'other'},{hostKey:d.hostKey+'A'}])
    assert.throws(()=>save('edit',{...d,...field,secret:''}),/CREDENTIAL/);
  for(const secret of ['bad\nline','bad\0value',123,'x'.repeat(1025)])
    assert.throws(()=>save('edit',{...d,secret}),/CREDENTIAL/);
  save('edit',{...d,secret:'rotated'});
  assert.equal(items.get(d.id).password,'rotated');
  save('edit',{...d,auth:'generated',changeAuth:true});
  assert.equal(items.get(d.id).password,undefined);
  assert.equal(existsSync(dir),false);
  assert.ok(reg.list().rows.find(r=>r.id===d.id).publicKey);
  save('edit',{...d,changeAuth:true});
  save('remove',d);
  assert.doesNotMatch(readFileSync(join(root,'devices.json'),'utf8'),/test password|rotated/);
});
test('password shell is transient, independent of stored login and closed on imported removal',t=>{
  const {items,root}=fixture(t),log=[];
  const reg=devices(raw,items,root,e=>log.push(e),()=>({master:true}));
  const save=(op,fields)=>reg.update({...fields,op,rev:reg.list().rev});
  const id='server1',session={id,user:'maint',auth:'password',confirm:true,minutes:15,secret:'session-only'};
  assert.throws(()=>save('unlock',{...session,confirm:false}));
  assert.throws(()=>save('unlock',{...session,secret:''}));
  save('unlock',session);
  assert.equal(reg.shell.info(id).auth,'password');
  assert.equal(reg.shell.info(id).ssh_user,'maint');
  assert.doesNotMatch(JSON.stringify([reg.list(),reg.shell.info(id),log]),/session-only/);
  save('remove',{id,removeImported:true});
  assert.equal(reg.shell.info(id),undefined);
  assert.doesNotMatch(readFileSync(join(root,'devices.json'),'utf8'),/session-only/);
  const reload=devices(raw,items,root,()=>{});
  assert.equal(items.size+reload.visible.size+reload.legacy.size,0);
  assert.throws(()=>save('add',{...demo,id}),/DUPLICATE/);
  assert.throws(()=>save('remove',{id:'homeassistant',removeImported:true}));
  assert.equal(raw.targets.length,1);
});
test('a session never reuses or exposes the diagnostic password',async t=>{
  const {items,root,reg}=fixture(t),id='server1';
  items.get(id).password='diagnostics';
  const received=[];
  const shell=sessions(root,items,reg.visible,()=>({master:true}),()=>{},async(target,key)=>{
    received.push([target.password,key]);
    return {state:'ok',exit:0,stdout:'maint'};
  });
  const slot=randomUUID();
  shell.prepare(slot);
  shell.open(id,slot,15,'maint');
  await shell.check(id,'session_login',shell.info(id).session);
  shell.stop(id);
  shell.open(id,undefined,15,'maint','session-only');
  await shell.check(id,'session_login',shell.info(id).session);
  shell.stop(id);
  assert.deepEqual(received,[[undefined,join(root,slot+'.shell.key')],['session-only',undefined]]);
  assert.doesNotMatch(JSON.stringify(shell.history),/session-only|diagnostics/);
});
test('independent modes, full credential alone is insufficient and stale approvals cannot run',async t=>{
  const {save,items,reg}=fixture(t);
  let count=0;
  const handler=changes(items,owner,async(t,p)=>{
    if(p.phase==='execute'){count++;return {applied:true}}
    return {detail:'demo',digest:'f'.repeat(64),text:'current'};
  },()=>{},Date.now,reg.changeIds,key);
  const call=async(path,body,channel='mcp',auth=key)=>{
    let response;
    await handler(input('/v1/requests'+path,body,owner,auth),channel,(s,data)=>response={s,...data});
    return response;
  };
  const id='server1',body={kind:'command',id,name:'backup'},initial=reg.list().rows[0];
  const pending=await call('',body);
  assert.equal(pending.state,'pending');
  assert.equal((await call('/execute',body)).s,403);
  save('edit',{...initial,mode:'read'});
  assert.equal((await call('',body)).s,403);
  assert.equal((await call('/'+pending.request+'/approve',{},'ingress')).s,400);
  const approve=input('/v1/requests/'+pending.request+'/approve',undefined);
  approve.method='POST';
  await handler(approve,'ingress',(s,r)=>assert.equal(r.error,'STALE'));
  assert.equal(count,0);
  save('add',demo);
  save('edit',{...initial,mode:'full',actions:['disk']});
  assert.equal((await call('/execute',body,'mcp','wrong')).s,403);
  assert.equal((await call('/execute',body)).state,'applied');
  assert.equal((await call('',body)).state,'pending');
  assert.equal(reg.visible.get('lab').mode,'read');
  assert.equal(reg.home,'read');
  assert.deepEqual(reg.visible.get(id).actions,['disk']);
  assert.equal(count,1);
});
test('native checks and command previews, entity restrictions, private worker',async t=>{
  const {save,items}=fixture(t);
  const d={...demo,type:'native',actions:['state'],entity:'switch.lamp',mode:'approval',commands:['turn_on']};
  save('add',d);
  assert.throws(()=>save('add',{...d,id:'second'}));
  for(const entity of ['sensor.foo','lock.front','switch.*'])assert.throws(()=>save('add',{...d,id:'second',entity}));
  const b=bridge(items,key),target=items.get('lab');
  let job;
  const poll=(data,auth=key)=>b.handler(input('/v1/bridge',data,owner,auth),(s,result)=>job={s,...result});
  await poll({},'bad');assert.equal(job.s,403);
  const pending=b.run(target);
  await poll({});assert.equal(job.action,'state');
  const preview=await b.operation(target,{phase:'preview',kind:'command',name:'turn_on'});
  assert.equal(preview.detail,'switch.lamp · turn_on');
  const next=b.operation(target,{phase:'execute',kind:'command',name:'turn_on',digest:preview.digest});
  await poll({result:{token:job.token,ok:true,state:'off',unit:'unit-test'}});
  assert.deepEqual((await pending).metrics,{state:'off',unit:'unit-test'});
  assert.equal(job.action,'turn_on');
  assert.equal(job.direct,false);
  const tail=poll({result:{token:job.token,ok:true,state:'on'}});
  assert.ok((await next).applied);
  const changed=b.run(target);
  save('edit',{...d,mode:'read'});
  await tail;
  assert.deepEqual((await changed).issues,['HA_ENTITY_UNAVAILABLE']);
});

test('full from 0.6 remains named only, shell requires explicit owner session and fresh confirmation',async t=>{
  const {root,items}=fixture(t),id='server1';
  let master=false;
  const start=()=>devices(raw,items,root,()=>{},()=>({master}));
  const reg=start();
  const update=(op,fields={})=>reg.update({op,id,rev:reg.list().rev,...fields});
  update('edit',{...reg.list().rows[0],mode:'full'});
  const catalog=async()=>{
    let data;
    await mcpHandler(items,[],null,()=>{},null,[],reg)(input('/v1/targets'),{
      setHeader(){},writeHead(){},end(text){data=JSON.parse(text)}
    });
    return data[0];
  };
  assert.equal((await catalog()).mode,'direct');
  assert.equal((await catalog()).session,undefined);
  const fields={minutes:15,confirm:true,user:'observer'};
  assert.throws(()=>update('unlock',fields));
  const row=update('prepare').rows[0];
  assert.match(row.shellKey,/^ssh-ed25519 /);
  assert.throws(()=>update('unlock',fields),/MASTER_OFF/);
  master=true;
  for(const extra of [{user:'root'},{confirm:false},{minutes:90},{minutes:'0'}])
    assert.throws(()=>update('unlock',{...fields,...extra}));
  const opened=update('unlock',fields).rows[0].access;
  assert.equal((await catalog()).session,opened.session);
  assert.equal((await catalog()).base_mode,'direct');
  assert.equal(start().list().rows[0].access,undefined);
  assert.throws(()=>update('unlock',fields));
  update('lock');
  assert.equal((await catalog()).mode,'direct');
  const next=update('unlock',{...fields,minutes:0}).rows[0].access;
  assert.notEqual(next.session,opened.session);
  assert.equal(next.expires,null);
  update('edit',{...row,mode:'read'});
  assert.equal(reg.shell.info(id),undefined);
  update('unlock',fields);
  master=false;
  assert.equal(reg.shell.info(id),undefined);
});
test('timeout, stale session, target isolation, private durable history and interruption',async t=>{
  const {root,items,reg}=fixture(t), id='server1',slot='a'.repeat(36);
  let time=1000,called=0;
  const logs=[];
  const shell=sessions(root,items,reg.visible,()=>({master:true}),e=>logs.push(e),
    async(t,k,cmd,signal)=>{
      called++;
      if(cmd==='wait')await new Promise(r=>signal.addEventListener('abort',r));
      return {state:'ok',exit:0,stdout:'private output'};
    },()=>time);
  shell.prepare(slot);
  const body=()=>({id,name:shell.info(id)?.session,kind:'shell',text:'pwd'});
  for(const minutes of [15,60]){
    shell.open(id,slot,minutes);
    const previous=body();
    time+=minutes*60000-1;
    assert.ok(shell.info(id));
    time++;
    await assert.rejects(shell.execute(previous),/DENIED/);
    time-=minutes*60000;
    assert.equal(shell.info(id),undefined);
  }
  shell.open(id,slot,0);
  const first=body();
  shell.stop(id);shell.open(id,slot,0);
  for(const value of [first,{...body(),id:'other'},{...body(),text:'a\0b'},{...body(),user:'root'}])
    await assert.rejects(shell.execute(value));
  assert.equal(called,0);
  assert.equal((await shell.execute(body())).stdout,'private output');
  const pending=shell.execute({...body(),text:'wait'});
  await assert.rejects(shell.execute(body()),/BUSY/);
  shell.closeAll();
  assert.equal((await pending).error,'REVOKED');
  assert.doesNotMatch(JSON.stringify(logs),/pwd|private output/);
  const restored=devices(raw,items,root,()=>{}).list().history;
  assert.equal(restored.length,4);
  assert.equal(restored.at(-1).command,'pwd');
  assert.doesNotMatch(JSON.stringify(restored),/private output/);
});
test('changing a live deadline preserves command identity and cancels only the replaced timer',async t=>{
  const {root,items,reg}=fixture(t),id='server1',events=[],calls=[];
  t.mock.timers.enable({apis:['Date','setTimeout'],now:1000});
  let complete;
  const shell=sessions(root,items,reg.visible,()=>({master:true}),item=>events.push(item),
    async(target,key,_text,signal,timeout)=>{
      calls.push({user:target.ssh.user,key,signal,timeout});
      await new Promise(resolve=>{complete=resolve;signal.addEventListener('abort',resolve,{once:true})});
      return {state:'ok',exit:0,stdout:'fixture'};
    });
  t.after(()=>shell.closeAll());
  const slot='7'.repeat(36);
  shell.prepare(slot);
  shell.open(id,slot,15,'observer');
  const opened=shell.info(id);
  const issue=()=>shell.execute({id,kind:'shell',name:opened.session,text:'pwd'});
  t.mock.timers.tick(15*60000-5);
  const inFlight=issue();
  assert.equal(calls[0].timeout,30_000);
  assert.throws(()=>shell.reschedule(id,opened.session,0,false),/CONFIRM_MANUAL/);
  assert.deepEqual(shell.info(id),opened);
  shell.reschedule(id,opened.session,0,true);
  assert.deepEqual(shell.info(id),{...opened,expires:null});
  t.mock.timers.tick(5);
  assert.equal(calls[0].signal.aborted,false);
  complete();
  assert.equal((await inFlight).state,'ok');

  shell.reschedule(id,opened.session,15);
  assert.deepEqual(shell.info(id),{...opened,expires:new Date(Date.now()+15*60000).toISOString()});
  t.mock.timers.tick(15*60000-1);
  const revoked=issue();
  assert.equal(calls[1].signal,calls[0].signal);
  assert.equal(calls[1].key,calls[0].key);
  assert.equal(calls[1].user,calls[0].user);
  t.mock.timers.tick(1);
  assert.equal((await revoked).error,'REVOKED');
  assert.equal(shell.info(id),undefined);
  assert.throws(()=>shell.reschedule(id,opened.session,0,true),/SESSION_ENDED/);

  shell.open(id,slot,15,'observer');
  const next=shell.info(id);
  assert.notEqual(next.session,opened.session);
  assert.throws(()=>shell.reschedule(id,opened.session,0,true),/SESSION_ENDED/);
  assert.deepEqual(shell.info(id),next);
  // Expiry is enforced even if its scheduled callback hasn't run yet.
  t.mock.timers.setTime(Date.parse(next.expires));
  assert.throws(()=>shell.reschedule(id,next.session,0,true),/SESSION_ENDED/);
  assert.equal(shell.info(id),undefined);
  assert.equal(events.filter(x=>x.state==='rescheduled').length,2);
  assert.doesNotMatch(JSON.stringify(events),new RegExp(opened.session));
});

test('only authenticated direct MCP reaches the SSH route',async()=>{
  let calls=0;
  const handler=changes(new Map(),owner,null,()=>{},Date.now,[],key,{execute(){calls++;return {state:'ok'}}});
  for(const [channel,credential,route] of [['agent',key,'/execute'],['ingress',key,'/execute'],['mcp','wrong','/execute'],['mcp',key,''],['mcp',key,'/execute']]){
    let status;
    await handler(input('/v1/requests'+route,{kind:'shell'},owner,credential),channel,s=>status=s);
    assert.equal(status===200,calls===1);
  }
  assert.equal(calls,1);
});

test('one-use codes expire after five minutes and cannot target arbitrary hosts',{skip:!process.env.HA_GATEWAY_TEST_DIR},t=>{
  const {root}=fixture(t),file=join(root,'pair.json');
  const cert=readFileSync(join(process.env.HA_GATEWAY_TEST_DIR,'server.crt'),'utf8');
  let now=0;
  assert.throws(()=>pairing(file,'example.org'));
  const api=pairing(file,'abcdef12-ai-gateway',()=>({cert,key:'test'}),()=>now);
  assert.throws(()=>api.issue('bad'));
  const token=api.issue(owner).code.split('.')[2];
  now=300000;
  assert.throws(()=>api.consume({token,client:cert,full:key}),/Denied/);
  assert.equal(existsSync(file),false);
});
test('session login is isolated from diagnostic account',async t=>{
  const {items,root,reg}=fixture(t),slot='1'.repeat(36),id='server1';
  const shell=sessions(root,items,reg.visible,()=>({master:true}),()=>{},async target=>({state:'ok',stdout:target.ssh.user}));
  shell.prepare(slot);
  assert.throws(()=>shell.open(id,slot,15,'admin@other'));
  shell.open(id,slot,15,'maint');
  assert.equal((await shell.execute({id,name:shell.info(id).session,text:'whoami',kind:'shell'})).stdout,'maint');
  assert.equal(items.get(id).ssh.user,'observer');
  assert.equal(shell.history[0].user,'maint');
  shell.stop(id);
});

test('only the owner can explicitly check a live SSH session, with no custom commands or fallback',async t=>{
  const {root,items,reg}=fixture(t),id='server1',slot='b'.repeat(36),seen=[];
  const shell=sessions(root,items,reg.visible,()=>({master:true}),()=>{},async (target,k,cmd)=>{
    seen.push([target.ssh.user,cmd]);
    return {state:'ok',stdout:cmd==='id -un'?'maint\n':'/dev/lab 100 20 80 20% /'};
  });
  shell.prepare(slot);
  shell.open(id,slot,15,'maint');
  const token=shell.info(id).session;
  let standard=0;
  async function check(action,session=token,user=owner,source='ingress'){
    const req=input('/v1/check/'+id+'/'+action,undefined,user);
    req.method='POST';
    if(session!==null)req.headers['x-gateway-session']=session;
    const h=makeHandler(items,async()=>{standard++;return {state:'error',data:{issues:['SSH_AUTH']}}},
      source,()=>true,null,null,{...reg,shell});
    let code,result;
    await h(req,{setHeader(){},writeHead(s){code=s},end(body){result=JSON.parse(body)}});
    return {code,...result};
  }
  assert.equal((await check('session_login')).state,'ok');
  assert.equal((await check('disk')).data.metrics.usedPercent,20);
  assert.equal((await check('disk',null)).data.issues[0],'SSH_AUTH');
  for(const path of ['agent','mcp'])assert.equal((await check('disk',token,owner,path)).code,403);
  assert.equal((await check('disk',token,'another')).code,403);
  for(const action of ['uptime','probe','whoami','constructor'])assert.equal((await check(action)).code,403);
  shell.stop(id);
  assert.equal((await check('disk')).code,403);
  assert.deepEqual(seen,[['maint','id -un'],['maint','LC_ALL=C df -Pk /']]);
  assert.equal(standard,1);
  assert.equal(shell.history[0].source,'ingress');
});
test('HA admin proposals require explicit owner approval, expire and never replay',async t=>{
  const {items,reg,save}=fixture(t);
  let now=Date.now(),calls=0;
  const logs=[];
  const home={
    allowed:r=>reg.home==='approval'&&reg.homeRevision===r,
    dispatch:async j=>{calls++;assert.equal(j.text,'{"entity_id":"light.demo"}');return {ok:true,data:'{"changed":true}'}}
  };
  const handler=changes(items,owner,null,j=>logs.push(j),()=>now,[],key,null,home);
  async function call(path,body,source='mcp',user=owner,auth=key){
    const req=input('/v1/requests'+path,body,user,auth);
    if(path.endsWith('/approve')||path.endsWith('/reject'))req.method='POST';
    let answer;
    await handler(req,source,(code,data)=>answer={code,...data});
    return answer;
  }
  const action=()=>({revision:reg.homeRevision,request:randomUUID(),name:'homeassistant__Demo',
    arguments_json:'{"entity_id":"light.demo"}'});
  const request=async()=>'/'+(await call('/home',action())).request;
  assert.equal((await call('/home',action())).code,403);
  save('home',{mode:'approval'});
  assert.equal((await call('/home',action(),'mcp',owner,'wrong')).code,403);
  for(const source of ['agent','ingress'])assert.equal((await call('/home',action(),source)).code,403);
  const a=action();
  assert.equal((await call('/home',a)).state,'pending');
  assert.equal((await call('/home',a)).code,409);
  const path='/'+a.request;
  assert.equal((await call(path)).text,undefined);
  assert.equal((await call(path,undefined,'ingress')).text,a.arguments_json);
  assert.equal((await call(path+'/approve')).code,403);
  assert.equal((await call(path+'/approve',undefined,'ingress','bad')).code,403);
  assert.equal((await call(path+'/reject',undefined,'ingress')).state,'rejected');
  assert.equal((await call(path+'/approve',undefined,'ingress')).code,409);
  const stale=await request();
  save('home',{mode:'full'});save('home',{mode:'approval'});
  assert.equal((await call(stale)).error,'STALE');
  assert.equal((await call(stale+'/approve',undefined,'ingress')).code,409);
  const expired=await request();
  now+=600001;
  assert.equal((await call(expired)).state,'expired');
  assert.equal((await call(expired+'/approve',undefined,'ingress')).code,409);
  const fresh=await request();
  assert.equal(calls,0);
  assert.equal((await call(fresh+'/approve',undefined,'ingress')).state,'applied');
  assert.equal((await call(fresh)).result.changed,true);
  assert.equal((await call(fresh+'/approve',undefined,'ingress')).code,409);
  assert.equal(calls,1);
  assert.doesNotMatch(JSON.stringify(logs),/light\.demo/);
});
test('authenticated Core bridge dispatches an admin proposal once without enabling full mode',async()=>{
  const b=bridge(new Map(),key);
  const request=randomUUID();
  const next=()=>b.admin({request,revision:'r1',name:'test',text:'{}'},()=>true);
  const job=next();
  const poll=async body=>{
    let answer;
    await b.handler(input('/v1/bridge',body),(_,data)=>answer=data);
    return answer;
  };
  const op=await poll({full:false});
  assert.equal(op.request,request);
  assert.equal(op.action,'admin');
  assert.equal(op.arguments_json,'{}');
  assert.equal(b.status().master,false);
  const second=next();
  const another=await poll({result:{token:op.token,ok:true,data:'{"done":true}'}});
  assert.equal((await job).data,'{"done":true}');
  assert.notEqual(another.token,op.token);
  const stale=b.admin({request},()=>true);
  const finish=poll({result:{token:another.token,unknown:true}});
  assert.equal((await second).unknown,true);
  const last=await finish;
  let allow=true;
  const wake=b.admin({request},()=>allow);
  allow=false;
  await poll({result:{token:last.token,ok:false}});
  assert.equal((await stale).ok,false);
  assert.equal((await wake).ok,false);
});
