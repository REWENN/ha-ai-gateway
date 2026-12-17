import {pairing} from '../ai_gateway/setup.mjs';
import {sessions} from '../ai_gateway/session.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {Readable} from 'node:stream';
import {devices} from '../ai_gateway/devices.mjs';
import {parseConfig,catalog} from '../ai_gateway/gateway.mjs';
import {changes} from '../ai_gateway/changes.mjs';
import {bridge} from '../ai_gateway/bridge.mjs';
import {mcpHandler} from '../ai_gateway/server.mjs';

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
test('new keys are independent, pinned, private and removed with device',t=>{
  const {save,items,reg}=fixture(t);
  const ssh={...demo,type:'ssh',user:'observer',auth:'generated',actions:['disk'],port:2222,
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
