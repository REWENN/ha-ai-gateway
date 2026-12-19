import {catalogPage} from '../ai_gateway/gateway.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {makeHandler,mcpHandler} from '../ai_gateway/server.mjs';

test('paged MCP catalog returns all 1109 published targets without exposing Ingress-only devices',async t=>{
  const items=new Map(),visible=new Map(), legacy=new Map();
  for(let i=1110;i>=0;i--){
    const id='outlet_'+String(i).padStart(4,'0');
    const target={id,label:'Розетка '+i,type:'native',group_label:'Ряд A',group:'fixture',
      actions:['state'],mode:'read',room:i%2?'Кухня':'Гостиная',key:'internal-only'};
    items.set(id,target);if(i<1109)visible.set(id,target);
  }
  const registry={visible,legacy,owns:req=>req.headers['x-remote-user-id']==='fixture',
    shell:{info:()=>null}};
  const mcp=mcpHandler(items,[],async id=>({state:'ok',data:{metrics:{id},issues:[]}}),()=>{},null,[],registry);
  // Mock only socket trust; request parsing, authorization map, and routes are production handlers.
  const http=(f)=>createServer((req,res)=>{req.socket.authorized=true;return f(req,res)});
  const m=http(mcp), ingress=http(makeHandler(items,()=>assert.fail(),'ingress',()=>true,null,null,registry));
  for(const s of [m,ingress]){s.listen(0,'127.0.0.1');await once(s,'listening');t.after(()=>s.close())}
  const get=(path,server=m,options)=>fetch('http://127.0.0.1:'+server.address().port+path,options);
  const old=await get('/v1/targets');assert.equal(old.status,409);
  assert.equal((await old.json()).error,'catalog_upgrade_required');
  assert.equal((await get('/v1/catalog',ingress)).status,404);
  assert.equal((await (await get('/v1/targets',ingress,{headers:{'x-remote-user-id':'fixture'}})).json()).length,1111);
  let all=[],cursor=null;
  do{
    const query=new URLSearchParams({limit:20});if(cursor)query.set('cursor',cursor);
    const page=await (await get('/v1/catalog?'+query)).json();
    assert.equal(page.protocol,1);assert(page.targets.length<=20);
    assert(page.targets.every(x=>!Object.hasOwn(x,'key')));
    all.push(...page.targets.map(x=>x.id));cursor=page.next_cursor;
  }while(cursor&&all.length<=1111);
  assert.deepEqual(all,[...visible.keys()].sort());
  const query=new URLSearchParams({name:'ряд A',type:'NATIVE',room:'кухня',limit:3});
  const first=await (await get('/v1/catalog?'+query)).json();
  assert.deepEqual(first.targets.map(x=>x.id),['outlet_0001','outlet_0003','outlet_0005']);
  query.set('cursor',first.next_cursor);
  const second=await (await get('/v1/catalog?'+query)).json();
  assert.equal(second.targets[0].id,'outlet_0007');
  query.set('room','гостиная');
  assert.equal((await get('/v1/catalog?'+query)).status,400);
  assert.equal((await get('/v1/catalog?limit=21')).status,400);
  assert.equal((await get('/v1/catalog?name=a&name=b')).status,400);
  const exact=await (await get('/v1/catalog?id=outlet_1108')).json();
  assert.equal(exact.targets[0].id,'outlet_1108');assert.equal(exact.next_cursor,null);
  assert.deepEqual((await (await get('/v1/catalog?id=outlet_1109')).json()).targets,[]);
  assert.equal((await get('/v1/check/outlet_1108/state',m,{method:'POST',headers:{'x-gateway-request':'1'}})).status,200);
  assert.equal((await get('/v1/check/outlet_1109/state',m,{method:'POST',headers:{'x-gateway-request':'1'}})).status,403);
});

test('a configuration revision invalidates a previous catalog cursor rather than silently skipping new targets',()=>{
  const rows=new Map([['lab',{id:'lab',pilot:'fixture',actions:['pilot']}],['west',{id:'west',pilot:'fixture',actions:['pilot']}]]);
  const params=new URLSearchParams({limit:'1',type:'pilot'});
  const first=catalogPage(rows,params,'rev1');
  assert.equal(first.targets[0].id,'lab');
  assert.equal(first.targets[0].type,'pilot');
  assert(first.next_cursor);
  params.set('cursor',first.next_cursor);
  assert.throws(()=>catalogPage(rows,params,'rev2'),{message:'INVALID_CATALOG_CURSOR'});
  assert.equal(catalogPage(rows,params,'rev1').targets[0].id,'west');
});
