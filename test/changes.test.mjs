import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { changes } from '../ai_gateway/changes.mjs';
import { parseConfig } from '../ai_gateway/gateway.mjs';
import { connectionArgs } from '../ai_gateway/ssh.mjs';

const owner='1'.repeat(32);
const cfg={approver_id:owner,targets:[{id:'demo',ssh:{user:'observer',host:'example.org',port:22,actions:['disk']},
  changes:{files:['note'],commands:['backup']}}]};
const post={id:'demo',kind:'replace',name:'note',text:'new text'};
function fixture(execute=async()=>({applied:true})){
  const logs=[],calls=[];
  let now=Date.now();
  const handler=changes(parseConfig(cfg),owner,async(t,p)=>{
    if(p.phase==='execute'){calls.push(p);return execute(p)}
    return {detail:'/srv/demo',text:p.text??'file',old:'previous',digest:'f'.repeat(64)};
  },e=>logs.push(e),()=>now);
  const api=async(path='',body,source='agent',user,method='POST',header='1')=>{
    const input=JSON.stringify(body)||'';
    const req=Object.assign(Readable.from([Buffer.from(input)]),{
      url:'/v1/requests'+path,method,headers:{'content-length':Buffer.byteLength(input),'x-gateway-request':header,'x-remote-user-id':user}
    });
    let r;
    await handler(req,source,(code,data)=>{r={code,...data}});
    return r;
  };
  return {api,calls,logs,advance:()=>now+=600001};
}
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
test('no free-form commands, paths, invisible controls or oversized bodies',async()=>{
  const {api}=fixture();
  for(const patch of [{name:'../note'},{kind:'shell'},{command:'whoami'},{text:'a\u202eb'},{text:'x'.repeat(4097)}])
    assert.ok((await api('',{...post,...patch})).code>=400);
  assert.equal((await api('',{id:'demo',kind:'command',name:'backup'})).state,'pending');
  assert.equal((await api('',{id:'demo',kind:'rollback',name:'note'})).state,'pending');
});
