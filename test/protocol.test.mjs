import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {bridge} from '../ai_gateway/bridge.mjs';
import {makeHandler} from '../ai_gateway/server.mjs';

const key='a'.repeat(64), feature='ha-device-registry-v1';
const modern={major:1,version:'0.10.0',features:[feature]};
const native={id:'old',entity:'sensor.temp',mode:'read',revision:'r'};
const grouped={id:'new',entity:'sensor.group',group:'lab',device:'device',key:'key',mode:'read',revision:'r'};

test('authenticated bridge status distinguishes offline, legacy, malformed, missing feature and matched versions; legacy stays usable',async t=>{
  const items=new Map([[native.id,native],[grouped.id,grouped]]);
  const b=bridge(items,key), dispatcher=makeHandler(items,()=>assert.fail(),'mcp',()=>true,null,null,null,b);
  const srv=createServer(dispatcher);srv.listen(0,'127.0.0.1');await once(srv,'listening');t.after(()=>srv.close());
  const ask=(body,token=key)=>fetch('http://127.0.0.1:'+srv.address().port+'/v1/bridge',{
    method:'POST',headers:{authorization:'Bearer '+token},body:JSON.stringify(body)});
  assert.equal(b.status().compatibility.state,'offline');
  assert.equal((await ask({protocol:modern},'invalid')).status,403);
  assert.equal(b.status().compatibility.state,'offline');
  for(const [proto,state] of [[undefined,'legacy'],[null,'incompatible'],[{...modern,major:99},'incompatible'],
    [{...modern,features:[{},feature]},'incompatible'],[{...modern,features:['future-feature']},'partial'],
    [{...modern,version:'0.10.1'},'partial'],[modern,'ok']]){
    const reading=b.run(native), response=await ask(proto===undefined?{}:{protocol:proto});
    assert.equal(response.status,200);
    const job=await response.json();
    assert.equal(job.entity,native.entity);assert.equal(job.action,'state');
    assert.equal('_protocol' in job,proto!==undefined);
    assert.equal(b.status().compatibility.state,state);
    const follow=b.run(native);
    const done=await (await ask({protocol:proto,result:{token:job.token,ok:true,state:'23'}})).json();
    assert.equal((await reading).metrics.state,'23');
    assert.equal(done.entity,native.entity);
    const final=ask({protocol:proto,result:{token:done.token,ok:true,state:'24'}});
    assert.equal((await follow).metrics.state,'24');
    if(!b.status().compatibility.features.includes(feature)){
      await assert.rejects(b.registry({view:'devices'}),/REGISTRY_UNAVAILABLE/);
      assert.deepEqual((await b.run(grouped)).issues,['HA_ENTITY_UNAVAILABLE']);
    }
    const discard=b.run(native);items.delete(native.id);
    assert.deepEqual((await discard).issues,['HA_ENTITY_UNAVAILABLE']);
    const empty=await (await final).json();
    assert.equal('action' in empty,false);
    items.set(native.id,native);
  }
});

test('outdated, missing or malformed feature cannot accept in-flight group results; hello envelope never enters plain legacy responses',async()=>{
  for(const proto of [undefined,null,{...modern,major:3},{...modern,features:[]},{...modern,features:[feature,1]}]){
    const items=new Map([[native.id,native],[grouped.id,grouped]]);
    const b=bridge(items,key),poll=(body)=>{
      const req=Readable.from([JSON.stringify(body)]);
      req.headers={authorization:'Bearer '+key,'content-length':'512'};
      req.method='POST';
      return new Promise(resolve=>b.handler(req,(code,res)=>resolve({code,res})));
    };
    const first=poll({protocol:modern});
    await new Promise(resolve=>setImmediate(resolve));
    const r=b.run(grouped), original=(await first).res;
    assert.equal(original.device,'device');assert.equal(original._protocol.major,1);
    const complete=poll({protocol:proto,result:{token:original.token,ok:true,state:'must not accept'}});
    await new Promise(resolve=>setImmediate(resolve));
    assert.deepEqual((await r).issues,['HA_ENTITY_UNAVAILABLE']);
    await assert.rejects(b.registry({view:'devices'}),/REGISTRY_UNAVAILABLE/);
    assert.deepEqual(await b.operation(grouped,{phase:'preview',kind:'command',name:'turn_on'}),{error:'DENIED'});
    const legacy=b.run(native), job=(await complete).res;
    assert.equal(job.entity,native.entity);assert.equal('_protocol' in job,proto!==undefined);
    // Set an already stale queued job to wake the poll and return {}, without waiting 15 seconds.
    const end=poll({protocol:proto,result:{token:job.token,ok:true,state:'off'}});
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal((await legacy).metrics.state,'off');
    const discard=b.run(native);items.delete(native.id);
    assert.deepEqual((await discard).issues,['HA_ENTITY_UNAVAILABLE']);
    const {res}=await end;assert.equal('action' in res,false);
  }
});
