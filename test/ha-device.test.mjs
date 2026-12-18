import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Readable} from 'node:stream';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {devices} from '../ai_gateway/devices.mjs';
import {makeHandler,mcpHandler} from '../ai_gateway/server.mjs';
import {bridge} from '../ai_gateway/bridge.mjs';
import {changes} from '../ai_gateway/changes.mjs';
import {memberId} from '../ai_gateway/ha-device.mjs';

const owner='a'.repeat(32),device='b'.repeat(32),pw='c'.repeat(64),raw={targets:[],approver_id:owner};
const k=i=>i.toString(16).padStart(32,'0');
const lamp={key:k(1),entity:'light.desk',commands:['turn_on','turn_off']},
      temp={key:k(2),entity:'sensor.desk_temperature',commands:[]};
const form={id:'desk',label:'Стол',type:'ha_device',device,mode:'approval',actions:['state'],commands:[],files:[],
  explicitCommands:true,members:[lamp,temp]};
function req(url,body,user=owner,method=body?'POST':'GET'){
  const b=Buffer.from(body?JSON.stringify(body):'');
  return Object.assign(Readable.from([b]),{url,method,headers:{'content-length':b.length,'x-remote-user-id':user,
    'x-gateway-request':'1',authorization:'Bearer '+pw},socket:{authorized:true}});
}
function fixture(t,discover=async()=>({ok:true})){
  const root=mkdtempSync(join(tmpdir(),'haig-device-group-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const items=new Map(), reg=devices(raw,items,root,()=>{},()=>({online:true}),discover);
  const admin=(op,x)=>reg.update({...x,op,rev:reg.list().rev});
  return {items,reg,root,admin};
}
test('device groups materialize only selected members, retain IDs and invalidate approvals on edits',async t=>{
  const {items,reg,root,admin}=fixture(t),id=memberId('desk',lamp.key);
  admin('add',form);
  assert.equal(reg.list().rows.length,1);assert.equal(items.has('desk'),false);
  assert.deepEqual(reg.list().rows[0].members.map(m=>m.target),[id,memberId('desk',temp.key)]);
  assert.equal(items.get(id).mode,'approval');assert.equal(items.get(memberId('desk',temp.key)).mode,'read');
  assert.equal(reg.legacy.size,0);
  assert.equal(devices(raw,new Map(),root,()=>{}).visible.has(id),true);
  assert.throws(()=>admin('add',{...form,id:'other'}),/DUPLICATE/);
  assert.throws(()=>admin('add',{...form,id:'other',device:'f'.repeat(32)}),/DUPLICATE/);
  assert.throws(()=>admin('add',{...form,type:'native',id:'manual',entity:lamp.entity}),/DUPLICATE|INVALID_DEVICE/);
  assert.throws(()=>admin('edit',{...form,members:[{...temp,commands:['turn_off']}]}),/INVALID_SELECTION/);
  const code=await new Promise(resolve=>mcpHandler(items,[],null,()=>{},null,[],reg)(req('/v1/targets'),{
    setHeader(){},writeHead(){},end(s){resolve(JSON.parse(s))}}));
  assert.equal(code.length,2);
  assert.deepEqual(code.find(t=>t.id===id).changes.commands,['turn_on','turn_off']);
  assert.ok(code.every(t=>t.group==='desk'));

  let called=0;
  const requests=changes(items,owner,async(t,p)=>p.phase==='preview'?{detail:t.entity,digest:'f'.repeat(64)}:
    (++called,{applied:true}),()=>{},Date.now,reg.changeIds,pw);
  async function call(path,body,source='mcp',method){
    let result;await requests(req('/v1/requests'+path,body,owner,method),source,(code,data)=>result={code,...data});
    return result;
  }
  const op={id,kind:'command',name:'turn_on'};
  assert.equal((await call('/execute',op)).code,403);
  const pending=await call('',op);assert.equal(pending.state,'pending');
  assert.equal((await call('/'+pending.request+'/approve',undefined,'ingress','POST')).state,'applied');
  assert.equal(called,1);
  const stale=await call('',op);
  admin('edit',{...form,mode:'full',members:[{...lamp,commands:['turn_off']}]});
  assert.equal(id,reg.list().rows[0].members[0].target);
  assert.equal((await call('/'+stale.request+'/approve',undefined,'ingress','POST')).error,'STALE');
  assert.equal((await call('/execute',op)).code,403);
  assert.equal((await call('/execute',{...op,name:'turn_off'})).state,'applied');
  admin('edit',{...form,mode:'read'});assert.deepEqual(reg.visible.get(id).changes.commands,[]);
  assert.equal((await call('',op)).code,403);assert.equal(called,2);
  admin('remove',{id:'desk'});assert.equal(reg.visible.size,0);assert.equal(items.size,0);
});
test('legacy hidden read defaults cannot become writes, but explicit saved commands survive edits',t=>{
  const root=mkdtempSync(join(tmpdir(),'haig-group-grants-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  // A pre-fix picker filled both commands even in read mode. A separate active
  // legacy approval was already granted and remains authorized.
  const second={...form,id:'other',device:'e'.repeat(32),members:[{...lamp,key:k(3),entity:'light.hall'}],rev:'b'};
  writeFileSync(join(root,'devices.json'),JSON.stringify({
    version:1,home:'read',overrides:[],rows:[
      {...form,rev:'a',mode:'read',explicitCommands:undefined},{...second,explicitCommands:undefined}]
  }));
  function open(){return devices(raw,new Map(),root,()=>{})}
  let reg=open();
  const id=memberId('desk',lamp.key),other=memberId('other',k(3));
  assert.deepEqual(reg.list().rows[0].members[0].commands,[]);
  assert.deepEqual(reg.visible.get(other).changes.commands,['turn_on','turn_off']);
  const edit=x=>reg.update({op:'edit',rev:reg.list().rev,...form,...x});
  edit({mode:'full',explicitCommands:undefined}); // stale UI still sends both old defaults
  assert.equal(reg.list().rows[0].mode,'full');
  assert.equal(reg.visible.get(id).mode,'read');
  assert.equal(reg.visible.get(id).changes,undefined);
  edit({mode:'full',members:[{...lamp,commands:['turn_on']}]});
  assert.deepEqual(reg.visible.get(id).changes.commands,['turn_on']);
  edit({mode:'read',members:[{...lamp,commands:['turn_on']}]});
  reg=open();
  assert.deepEqual(reg.list().rows[0].members[0].commands,['turn_on']);
  assert.deepEqual(reg.visible.get(id).changes.commands,[]);
  // An obsolete form may preserve a prior grant, but not silently add turn_off.
  edit({mode:'approval',explicitCommands:undefined});
  assert.deepEqual(reg.visible.get(id).changes.commands,['turn_on']);
  assert.deepEqual(reg.visible.get(other).changes.commands,['turn_on','turn_off']);
});
test('inventory is owner-only and grants are validated before saving against current HA membership',async t=>{
  let seen=[],valid=false;
  const {reg,items}=fixture(t,async q=>{
    seen.push(q);
    return q.view==='verify'?{ok:valid}:{ok:true,rows:[{key:k(1),rooms:[{key:'desk',label:'Кабинет'}]}],next:null};
  });
  const h=makeHandler(items,null,'ingress',()=>true,null,null,reg);
  async function invoke(path,body,user){
    let code,bodyOut;
    await h(req(path,body,user),{setHeader(){},writeHead(s){code=s},end(body){bodyOut=JSON.parse(body)}});
    return [code,bodyOut];
  }
  assert.equal((await invoke('/v1/ha-registry',null,'not-owner'))[0],403);
  assert.equal((await invoke('/v1/ha-registry/not-a-device'))[0],400);
  assert.deepEqual(seen,[]);
  const preview=await invoke('/v1/ha-registry/'+device+'?after='+k(1));
  assert.equal(preview[0],200);
  assert.deepEqual(preview[1].rows[0].rooms,[{key:'desk',label:'Кабинет'}]);
  assert.deepEqual(seen.pop(),{view:'entities',device,cursor:k(1)});
  const body={...form,op:'add',rev:reg.list().rev};
  assert.equal((await invoke('/v1/devices',body))[1].error,'REGISTRY_CHANGED');
  assert.equal(items.size,0);valid=true;
  assert.equal((await invoke('/v1/devices',body))[0],200);
  assert.deepEqual(seen.at(-1).members.map(m=>m.control),[true,false]);
  let code, payload;
  const mcp=mcpHandler(items,[],null,()=>{},null,[],reg);
  const response={setHeader(){},writeHead(s){code=s},end(s){payload=JSON.parse(s)}};
  await mcp(req('/v1/ha-registry'),response);assert.equal(code,404);
  await mcp(req('/v1/targets'),response);assert.equal(code,200);
  assert.equal(payload.length,2);
  assert.ok(payload.every(t=>!('rooms' in t)&&!('room' in t)&&!('state' in t)&&!('device' in t)));
});
test('device registry discovery and typed entity calls use the paired worker, with stable identity',async t=>{
  const {items,admin}=fixture(t);admin('add',form);
  const b=bridge(items,pw),read=()=>b.run(items.get(memberId('desk',lamp.key)));
  const poll=async body=>{
    let answer;await b.handler(req('/v1/bridge',{protocol:{major:1,version:'0.10.0',features:['ha-device-registry-v1']},...body}),(_,data)=>answer=data);return answer;
  };
  const page=poll({initial:true,full:false});
  await new Promise(resolve=>setImmediate(resolve)); // allow the first Core heartbeat to be parsed
  const first=b.registry({view:'devices',cursor:''}),job=await page;
  assert.equal(job.action,'registry');assert.equal(job.view,'devices');
  const reading=read();
  const next=await poll({result:{token:job.token,ok:true,rows:[{key:device}],next:null}});
  assert.equal((await first).rows[0].key,device);
  assert.equal(next.entity,lamp.entity);assert.equal(next.device,device);assert.equal(next.key,lamp.key);
  const tail=poll({result:{token:next.token,ok:true,state:'off'}});
  assert.equal((await reading).metrics.state,'off');
  // Wake the long poll and resolve a final read using the short-circuit revision check.
  const ignored=read();admin('remove',{id:'desk'});
  await tail;assert.deepEqual((await ignored).issues,['HA_ENTITY_UNAVAILABLE']);
});

test('MCP finds a published entity by both verified HA names without replacing its technical ID or rights',async t=>{
  let worker='old';
  // This ID must not itself contain "temperature", or the alias test would pass without the fix.
  const entity='sensor.th_01',selected={key:k(2),entity,commands:[],entity_label:'Имя из браузера',
    entity_original_name:'Forged alias'};
  const card={...form,label:'Климат',members:[selected]};
  const {items,reg,root}=fixture(t,async q=>{
    assert.equal(q.include_original_name,true);
    assert.deepEqual(q.members,[{key:selected.key,entity,control:false}]);
    if(worker==='old')return {ok:true};
    if(worker==='deny')return {ok:false};
    const row={key:selected.key,entity,room:null,entity_label:'Температура воздуха'};
    if(worker==='new')row.entity_original_name='Temperature';
    if(worker==='removed-original')row.entity_original_name=null;
    return {ok:true,rows:[row]};
  });
  const server=createServer((req,res)=>{
    if(req.url.startsWith('/v1/catalog')){
      req.socket.authorized=true;
      return mcpHandler(items,[],null,()=>{},null,[],reg)(req,res);
    }
    return makeHandler(items,null,'ingress',()=>true,null,null,reg)(req,res);
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());
  const base='http://127.0.0.1:'+server.address().port;
  const find=async name=>(await (await fetch(base+'/v1/catalog?'+new URLSearchParams({name}))).json()).targets;
  const save=op=>fetch(base+'/v1/devices',{method:'POST',
    headers:{'x-gateway-request':'1','x-remote-user-id':owner},
    body:JSON.stringify({...card,op,rev:reg.list().rev})});
  assert.equal((await save('add')).status,200);
  assert.equal((await find(entity)).length,1);
  assert.deepEqual(await find('из браузера'),[]);
  assert.deepEqual(await find('Forged alias'),[]);
  assert.deepEqual(await find('Температура воздуха'),[]);
  assert.deepEqual(await find('Temperature'),[]);
  worker='new';
  assert.equal((await save('edit')).status,200);
  const [hit]=await find('температура воздуха');
  assert.equal(hit.entity_label,'Температура воздуха');
  assert.equal(hit.id,memberId('desk',selected.key));
  for(const name of ['TEMPERATURE','Климат','sensor.th_01']){
    assert.deepEqual(await find(name),[hit]);
  }
  assert.equal(hit.mode,'read');
  assert.ok(!hit.changes&&!Object.hasOwn(hit,'entity_original_name'));
  assert.equal(devices(raw,new Map(),root,()=>{}).visible.get(hit.id).entity_original_name,'Temperature');
  assert.deepEqual(await find('из браузера'),[]);
  assert.deepEqual(await find('Forged alias'),[]);
  worker='display-only';
  assert.equal((await save('edit')).status,200);
  assert.deepEqual(await find('Temperature'),[hit]);
  worker='deny';
  assert.equal((await save('edit')).status,400);
  assert.deepEqual(await find('Температура воздуха'),[hit]);
  assert.deepEqual(await find('Temperature'),[hit]);
  worker='removed-original';
  assert.equal((await save('edit')).status,200);
  assert.deepEqual(await find('Temperature'),[]);
  assert.deepEqual(await find('Температура воздуха'),[hit]);
  assert.deepEqual(await find(entity),[hit]);
});
