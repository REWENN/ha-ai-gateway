import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { changes } from '../ai_gateway/changes.mjs';
import { parseConfig } from '../ai_gateway/gateway.mjs';
import { connectionArgs,sshProofResponse } from '../ai_gateway/ssh.mjs';

const owner='1'.repeat(32);
const fullKey='b'.repeat(64);
const cfg={approver_id:owner,targets:[{id:'demo',ssh:{user:'observer',host:'example.org',port:22,actions:['disk']},
  changes:{files:['note'],commands:['backup']}}]};
const post={id:'demo',kind:'replace',name:'note',text:'new text'};
function fixture(execute=async()=>({applied:true})){
  const logs=[],calls=[];
  let now=Date.now();
  const handler=changes(parseConfig(cfg),owner,async(t,p)=>{
    if(p.phase==='execute'){calls.push(p);return execute(p)}
    return {detail:'/srv/demo',text:p.text??'file',old:'previous',digest:'f'.repeat(64)};
  },e=>logs.push(e),()=>now,['demo'],fullKey);
  const api=async(path='',body,source='agent',user,method='POST',header='1',authorization)=>{
    const input=JSON.stringify(body)||'';
    const req=Object.assign(Readable.from([Buffer.from(input)]),{
      url:'/v1/requests'+path,method,headers:{authorization,'content-length':Buffer.byteLength(input),'x-gateway-request':header,'x-remote-user-id':user}
    });
    let r;
    await handler(req,source,(code,data)=>{r={code,...data}});
    return r;
  };
  return {api,calls,logs,advance:()=>now+=600001};
}
test('MCP opt-in, owner approval, private previews and isolated status', async()=>{
  assert.throws(()=>parseConfig({...cfg,mcp_changes:['demo']}));
  assert.throws(()=>parseConfig({...cfg,mcp_targets:['demo'],mcp_changes:['other']}));
  const {api,calls,logs}=fixture();
  const j=await api('',post,'mcp',owner,'POST','1','Bearer '+fullKey);
  assert.equal(j.state,'pending');
  assert.equal(j.text,undefined);
  const path='/'+j.request;
  for(const action of ['approve','reject'])
    assert.equal((await api(path+'/'+action,undefined,'mcp',owner)).code,403);
  assert.equal((await api('',undefined,'mcp',owner,'GET')).code,403);
  assert.equal((await api(path,undefined,'agent',owner,'GET')).code,404);
  assert.equal((await api(path,undefined,'ingress',owner,'GET')).text,post.text);
  assert.equal(calls.length,0);
  assert.equal((await api(path+'/approve',undefined,'ingress',owner)).state,'applied');
  const status=await api(path,undefined,'mcp',owner,'GET');
  assert.equal(status.state,'applied');
  assert.equal(status.old,undefined);
  assert.equal(calls.length,1);
  assert.ok(logs.every(x=>x.source==='mcp' && x.mode==='approval'));
});
test('read route cannot submit operations or access other targets',async()=>{
  const {api,calls}=fixture();
  const body={id:'demo',kind:'read',name:'note'};
  assert.equal((await api('/read',body,'mcp')).text,'file');
  assert.equal((await api('/read',post,'mcp')).code,400);
  assert.equal((await api('/read',{...body,id:'hidden'},'mcp')).code,403);
  assert.equal((await api('',body,'mcp')).code,400);
  assert.equal(calls.length,0);
});
test('direct execution requires separate credential and the MCP channel', async()=>{
  const {api,calls,logs}=fixture();
  const direct=(source,token,body=post)=>api('/execute',body,source,owner,'POST','1','Bearer '+token);
  for(const source of ['agent','ingress'])assert.ok((await direct(source,fullKey)).code>=400);
  for(const token of ['', 'a'.repeat(64)])assert.equal((await direct('mcp',token)).code,403);
  assert.equal((await direct('mcp',fullKey,{...post,name:'other'})).code,403);
  assert.equal(calls.length,0);
  const j=await direct('mcp',fullKey);
  assert.equal(j.state,'applied');
  assert.equal(j.mode,'full');
  assert.equal(calls.length,1);
  assert.deepEqual(logs.map(x=>x.state),['running','applied']);
  assert.doesNotMatch(JSON.stringify(logs),/bbbbbbbb|new text|previous/);
  assert.equal((await api('/'+j.request+'/approve',undefined,'ingress',owner)).code,409);
});
test('operations require explicit owner, SSH and separate identity',()=>{
  assert.throws(()=>parseConfig({...cfg,approver_id:undefined}));
  const args=connectionArgs(cfg.targets[0],'/config','demo.ops','haig-v1',false);
  assert.ok(args.includes('/config/demo.ops.key'));
  assert.ok(!args.includes('-n'));
  assert.equal(args.at(-1),'haig-v1');
});
test('mTLS agent cannot approve even with forged owner header',async()=>{
  const {api,calls}=fixture();
  const j=await api('',post);
  assert.equal(j.state,'pending');
  const p='/'+j.request+'/approve';
  assert.equal((await api(p,undefined,'agent',owner)).code,403);
  assert.equal((await api(p,undefined,'ingress','wrong')).code,403);
  assert.equal((await api(p,undefined,'ingress',owner,'POST','')).code,403);
  assert.equal((await api(p,{text:'changed'},'ingress',owner)).code,400);
  assert.equal(calls.length,0);
});
test('expiry and rejection permanently close requests',async()=>{
  const {api,calls,advance}=fixture();
  for(const kind of ['expired','rejected']){
    const p='/'+(await api('',post)).request;
    if(kind==='expired')advance();
    else await api(p+'/reject',undefined,'ingress',owner);
    assert.equal((await api(p+'/approve',undefined,'ingress',owner)).code,409);
    assert.equal((await api(p,undefined,'agent',null,'GET')).state,kind);
  }
  assert.equal(calls.length,0);
});
test('concurrent double approval executes once, no text in audit',async()=>{
  const {api,calls,logs}=fixture();
  const p='/'+(await api('',post)).request+'/approve';
  const results=await Promise.all([1,2].map(()=>api(p,undefined,'ingress',owner)));
  assert.deepEqual(results.map(r=>r.code).sort(),[200,409]);
  assert.equal(calls.length,1);
  assert.equal(calls[0].text,post.text);
  assert.doesNotMatch(JSON.stringify(logs),/new text|previous/);
});
test('stale preview and uncertain completion do not retry',async()=>{
  for(const error of ['STALE',null]){
    const {api,calls}=fixture(async()=>{if(error)return {error};throw Error('disconnect')});
    const p='/'+(await api('',post)).request+'/approve';
    assert.equal((await api(p,undefined,'ingress',owner)).state,error?'failed':'unknown');
    assert.equal((await api(p,undefined,'ingress',owner)).code,409);
    assert.equal(calls.length,1);
  }
});
test('a damaged execution receipt leaves the write unknown and cannot execute again',async()=>{
  const {api,calls,logs}=fixture(async()=>{throw sshProofResponse()});
  const j=await api('',post);
  const route='/'+j.request;
  const r=await api(route+'/approve',undefined,'ingress',owner);
  assert.equal(r.state,'unknown');assert.equal(r.error,'VERIFY_MANUALLY');
  assert.equal((await api(route+'/approve',undefined,'ingress',owner)).code,409);
  assert.equal((await api(route,undefined,'agent',null,'GET')).error,'VERIFY_MANUALLY');
  assert.equal(calls.length,1);assert(!JSON.stringify(logs).includes('haig-proof'));
});

test('no free-form commands, paths, invisible controls or oversized bodies',async()=>{
  const {api}=fixture();
  for(const patch of [{name:'../note'},{kind:'shell'},{command:'whoami'},{text:'a\u202eb'},{text:'x'.repeat(4097)}])
    assert.ok((await api('',{...post,...patch})).code>=400);
  assert.equal((await api('',{id:'demo',kind:'command',name:'backup'})).state,'pending');
  assert.equal((await api('',{id:'demo',kind:'rollback',name:'note'})).state,'pending');
});
