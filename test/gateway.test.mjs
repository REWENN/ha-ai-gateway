import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync as read } from 'node:fs';
import { once } from 'node:events';
import { request } from 'node:https';
import http from 'node:http';
import { parseConfig,catalog,analyzePilot,sshArgs,gateway,timingReport } from '../ai_gateway/gateway.mjs';
import { makeHandler,build,mcpHandler } from '../ai_gateway/server.mjs';
import { call } from '../ai_gateway/client.mjs';

const ssh = {id:'lab',ssh:{host:'lab.example.org',port:22,user:'observer',actions:['uptime','disk']}};
const cfg = {targets:[ssh,{id:'alpha',https:['example.org']}]};
const items = parseConfig(cfg);
const now = Date.now();
const iso = (ms=0)=>new Date(now-ms).toISOString();
const sample = {checked_utc:iso(),ssh:{ok:true,caddy:'active',updates_cached:'0',index_timestamp:iso(7200000)}};
const noop=()=>{};
test('Separate name lookup delay from application latency',()=>{
  assert.deepEqual(timingReport({lookup:4006,tcp:4011,tls:4032,headers:4036}),
    {phases:{lookup:4006,tcp:5,tls:21,headers:4},issues:['SLOW_LOOKUP']});
  assert.deepEqual(timingReport({tcp:10,tls:40,headers:2600}).issues,['SLOW_HEADERS']);
});
async function listen(t,server) {
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>{server.closeAllConnections();server.close()});
  return server.address().port;
}
test('Only names and enabled actions shown to clients',()=>{
  assert.deepEqual(catalog(items),[{id:'lab',actions:['uptime','disk']},{id:'alpha',actions:['https']}]);
});
test('Reject unsafe or duplicate targets and unknown actions',()=>{
  const invalid = [[ssh,ssh],[{id:'a',https:['foo/bar']}],[{id:'a',https:['localhost:80']}],
    [{...ssh,id:'../lab'}],[{...ssh,ssh:{...ssh.ssh,user:'-oProxyCommand'}}],
    [{...ssh,ssh:{...ssh.ssh,actions:['exec']}}],[{id:'a',pilot:'host:80/path'}]];
  for(const targets of invalid) assert.throws(()=>parseConfig({targets}));
});
test('SSH uses a fixed command, pinned hosts and separate identity',()=>{
  const args=sshArgs(ssh,'disk');
  assert.ok(args.includes('StrictHostKeyChecking=yes'));
  assert.ok(args.includes('/config/lab.key'));
  assert.equal(args.at(-1),'LC_ALL=C df -Pk /');
  assert.throws(()=>sshArgs(ssh,'memory'));
});
test('Fresh report and old APT indexes are evaluated separately',()=>{
  assert.deepEqual(analyzePilot(sample,now).issues,[]);
  const old = analyzePilot({...sample,ssh:{...sample.ssh,index_timestamp:iso(90000000)}},now);
  assert.deepEqual(old.issues,['APT_CACHE_UNCERTAIN']);
  assert.throws(()=>analyzePilot({...sample,checked_utc:iso(300000)},now),/STALE_REPORT/);
  assert.throws(()=>analyzePilot({...sample,checked_utc:iso(-300000)},now),/STALE_REPORT/);
});
test('Failed SSH cannot produce a reassuring zero',()=>{
  const r=analyzePilot({...sample,ssh:{...sample.ssh,ok:false}},now);
  assert.equal(r.updatesCached,null);
  assert.ok(r.issues.includes('SSH_FAILED'));
});
test('Never call the adapter on denied operations or log rejected inputs',async()=>{
  const log=[];
  const go=gateway(items,r=>log.push(r),()=>assert.fail());
  for(const action of ['reboot','disk;id','memory','toString','https','pilot']){
    assert.equal((await go('lab',action)).state,'denied');
  }
  assert.equal((await go('private','disk')).state,'denied');
  assert.doesNotMatch(JSON.stringify(log),/private|disk;id/);
});
test('One check per target at a time, released after error',async()=>{
  let end;
  const go=gateway(items,noop,()=>new Promise((resolve,reject)=>{end=reject}));
  const first=go('lab','disk');
  assert.equal((await go('lab','uptime')).state,'busy');
  end(Error('sensitive'));
  const r=await first;
  assert.equal(r.state,'error');
  assert.doesNotMatch(JSON.stringify(r),/sensitive/);
  const retry=go('lab','disk');end(Error());assert.equal((await retry).state,'error');
});
test('Agent listener off by default, ingress refuses non-Supervisor traffic',async t=>{
  const {ingress,agent}=build(cfg);
  assert.equal(agent,null);
  const port=await listen(t,ingress);
  assert.equal((await fetch('http://127.0.0.1:'+port+'/',{headers:{'X-Forwarded-For':'172.30.32.2'}})).status,403);
});
test('Panel, checks, unknown operations, request bodies and CSRF header',async t=>{
  const logs=[];
  const go=gateway(items,r=>logs.push(r),async()=>({issues:[],output:'private'}));
  const page=read(new URL('../ai_gateway/index.html',import.meta.url),'utf8');
  const js=page.match(/<script>([\s\S]+?)<\/script>/)[1];new Function(js);
  const server=http.createServer(makeHandler(items,go,'ingress',()=>true,page));
  const base='http://127.0.0.1:'+await listen(t,server);
  assert.match(await (await fetch(base)).text(),/HA AI Gateway/);
  const url=base+'/v1/check/lab/';
  const opts={method:'POST',headers:{'X-Gateway-Request':'1'}};
  assert.equal((await fetch(url+'disk',{method:'POST'})).status,400);
  assert.equal((await fetch(url+'disk',{...opts,body:'abc'})).status,400);
  assert.equal((await fetch(url+'shell',opts)).status,403);
  assert.equal((await fetch(url+'disk?cmd=bad',opts)).status,404);
  assert.equal((await (await fetch(url+'disk',opts)).json()).state,'ok');
  assert.doesNotMatch(JSON.stringify(logs),/private/);
});
const dir=process.env.HA_GATEWAY_TEST_DIR;
test('MCP opt-in, catalog isolation, redaction and denied routes',async ()=>{
  assert.equal(build({targets:[]}).mcp,null);
  for (const ids of [null,{},'lab',['lab','lab'],['other'],['hidden']])
    assert.throws(()=>parseConfig({targets:[ssh,{id:'hidden',pilot:'lab'}],mcp_targets:ids}));
  const items=parseConfig({approver_id:'a'.repeat(32),targets:[
    {id:'hidden',https:['hidden.example.org']},
    {...ssh,changes:{commands:['restart'],files:['note']},ssh:{...ssh.ssh,
      actions:['service'],unit:'sample.service',probes:{custom:['whoami']}}}
  ]});
  const calls=[];
  const handler=mcpHandler(items,['lab'],async (...args)=>{
    calls.push(args);
    return {request:'id',state:'ok',data:{output:'private',metrics:{ActiveState:'active'}}};
  },noop);
  async function send(url,method='POST') {
    let status,body;
    await handler({url,method,headers:{'x-gateway-request':'1'},socket:{authorized:true}},
      {setHeader:noop,writeHead:s=>{status=s},end:b=>{body=JSON.parse(b)}});
    return {status,body};
  }
  assert.deepEqual((await send('/v1/targets','GET')).body,[{id:'lab',actions:['service']}]);
  for(const path of ['requests','requests/approve','check/hidden/https','check/lab/custom','check/lab/../service'])
    assert.ok([403,404].includes((await send('/v1/'+path)).status));
  const result=await send('/v1/check/lab/service');
  assert.deepEqual(result.body.data,{unit:'sample.service',metrics:{ActiveState:'active'}});
  assert.deepEqual(calls,[['lab','service','mcp']]);
});
test('MCP uses a distinct trust store and rejects the agent',{skip:!dir},async t=>{
  const {mcp}=build({targets:[ssh],mcp_targets:['lab']},dir,noop);
  const port=await listen(t,mcp);
  await assert.rejects(call('127.0.0.1',dir,undefined,undefined,port));
  const result=await new Promise((resolve,reject)=>{
    const req=request({host:'127.0.0.1',port,path:'/v1/targets',agent:false,ca:read(dir+'/server-ca.crt'),
      key:read(dir+'/stranger.key'),cert:read(dir+'/stranger.crt')},res=>{
      let data='';res.on('data',b=>{data+=b});
      res.on('end',()=>resolve([res.statusCode,Number(res.headers['content-length']),Buffer.byteLength(data)]));
    });
    req.on('error',reject);req.end();
  });
  assert.equal(result[0],200);
  assert.ok(result[1]>0 && result[1]===result[2]);
});
test('Paired client → HTTPS server → simulated pilot → redacted audit',{skip:!dir},async t=>{
  const logs=[];
  const report={...sample,checked_utc:new Date().toISOString(),sensitive:'not-for-client'};
  const mock=t.mock.method(globalThis,'fetch',async()=>Response.json(report));
  const {agent}=build({targets:[{id:'example',pilot:'lab-pilot'}],agent_enabled:true},dir,r=>logs.push(r));
  const port=await listen(t,agent);
  const response=await call('127.0.0.1',dir,'example','pilot',port);
  assert.equal(mock.mock.calls[0].arguments[0],'http://lab-pilot:8099/internal/status');
  assert.equal(response.status,200);
  assert.equal(response.body.data.caddy,'active');
  assert.equal(response.body.request,logs[0].request);
  assert.doesNotMatch(JSON.stringify(response),/not-for-client/);
  assert.doesNotMatch(JSON.stringify(logs),/caddy|sensitive/);
});
test('Mutual TLS accepts a paired client and rejects unknown and missing certificates',{skip:!dir},async t=>{
  const {agent}=build({...cfg,agent_enabled:true},dir,noop);
  const host='127.0.0.1';
  const port=await listen(t,agent);
  const result=await call(host,dir,undefined,undefined,port);
  assert.deepEqual(result.body,catalog(items));
  assert.equal((await call(host,dir,'lab','denied',port)).status,403);
  for(const auth of [{},{key:read(dir+'/stranger.key'),cert:read(dir+'/stranger.crt')}]) {
    const rejected=await new Promise(resolve=>{
      const req=request({host,port,path:'/v1/targets',agent:false,ca:read(dir+'/server-ca.crt'),
        ...auth,signal:AbortSignal.timeout(3000)},res=>{res.resume();resolve(false)});
      req.on('error',e=>resolve(e.code!=='ABORT_ERR'));req.end();
    });
    assert.ok(rejected);
  }
});
