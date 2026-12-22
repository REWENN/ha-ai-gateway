import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import * as crypto from 'node:crypto';
import {devices} from '../ai_gateway/devices.mjs';
import {changes} from '../ai_gateway/changes.mjs';
import {catalogPage} from '../ai_gateway/gateway.mjs';
import {keeneticClient,routerChecks} from '../ai_gateway/keenetic.mjs';

const owner='a'.repeat(32),key='b'.repeat(64),raw={targets:[],approver_id:owner};
const card={type:'keenetic',id:'edge',label:'Keenetic',auth:'https',host:'edge.example.org',port:443,
  user:'demo',secret:'example only',mode:'read',commands:[],files:[]};
const command={id:'edge',kind:'router',name:'cli',text:'show version'};
function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'haig-router-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const items=new Map(),reg=devices(raw,items,dir,()=>{});
  const save=(fields={},op='edit')=>reg.update({...card,secret:'',...fields,op,rev:reg.list().rev});
  save(card,'add');
  const calls=[],logs=[];
  const handler=changes(items,owner,async(_,args)=>{
    calls.push(args);
    return {applied:true,result:{ok:true}};
  },e=>logs.push(e),Date.now,reg.changeIds,key);
  async function api(path,body,channel='mcp',auth,method='POST'){
    const data=Buffer.from(JSON.stringify(body)||'');
    const req=Object.assign(Readable.from([data]),{url:'/v1/requests'+path,method,
      headers:{authorization:auth,'content-length':data.length,'x-gateway-request':'1','x-remote-user-id':owner}});
    let result;
    await handler(req,channel,(code,resultBody)=>{result={code,...resultBody}});
    return result;
  }
  return {save,api,reg,dir,calls,logs};
}
test('Router endpoint binding, restart persistence and public catalog',t=>{
  const {save,reg,dir}=fixture(t);
  assert.throws(()=>save({user:'other'}));
  assert.throws(()=>save({port:80,auth:'http',secret:card.secret}));
  assert.throws(()=>save({port:80,auth:'http',host:'127.0.0.1',secret:card.secret}));
  assert.throws(()=>save({host:'evil.org/path',secret:card.secret}));
  save({mode:'full',port:80,auth:'http',host:'192.168.1.1',secret:card.secret});
  const fresh=devices(raw,new Map(),dir,()=>{});
  const [row]=catalogPage(fresh.visible,new URLSearchParams('type=keenetic')).targets;
  assert.deepEqual(row.actions,routerChecks);
  assert.deepEqual(row.changes.commands,['cli']);
  assert.equal(row.mode,'full');
  assert.equal(row.host,undefined);
  assert.equal(JSON.stringify([reg.list(),fresh.list(),row]).includes(card.secret),false);
});
test('Router CLI requires owner approval or full mode and full key, never agent',async t=>{
  const {save,api,calls,logs}=fixture(t);
  const direct=(cmd=command)=>api('/execute',cmd,'mcp','Bearer '+key);
  assert.equal((await api('',command)).code,403);
  assert.equal((await direct()).code,403);
  save({mode:'approval'});
  assert.equal((await direct()).code,403);
  const j=await api('',command);
  assert.equal(j.state,'pending');
  assert.equal(calls.length,0);
  assert.equal(j.text,undefined);
  assert.equal((await api('/'+j.request,undefined,'ingress',null,'GET')).text,command.text);
  const approve=id=>api('/'+id+'/approve',undefined,'ingress');
  assert.equal((await approve(j.request)).state,'applied');
  assert.equal((await approve(j.request)).code,409);
  assert.equal(calls[0].text,command.text);
  const next=await api('',command);
  save({mode:'full'});
  assert.equal((await approve(next.request)).error,'STALE');
  assert.equal((await api('/execute',command)).code,403);
  assert.equal((await api('',command,'agent')).code,403);
  for(const bad of [{kind:'command'},{text:'show\nsystem'},{text:' '},{text:'x'.repeat(4097)},{name:'other'},{host:'elsewhere'}])
    assert.ok((await direct({...command,...bad})).code>=400);
  assert.equal((await direct()).state,'applied');
  assert.equal(calls.length,2);
  assert.equal(JSON.stringify(logs).includes(command.text),false);
});
const ok=(value,headers={})=>({status:200,body:JSON.stringify(value),headers});
const challenge={status:401,headers:{'x-ndm-challenge':'challenge','x-ndm-realm':'realm','set-cookie':['session=one; Path=/']}};
const target={router:card};
test('NDW2 session, fixed RCI reads, filtered diagnostics and no command replay',async()=>{
  const paths=[];
  let valid=true;
  const client=keeneticClient(async(cfg,path,value,cookie)=>{
    paths.push(path);
    if(path==='/auth'&&!value)return challenge;
    if(path==='/auth'){
      assert.equal(cookie,'session=one');
      const hash=crypto.createHash('md5').update('demo:realm:example only').digest('hex');
      assert.equal(value.password,crypto.createHash('sha256').update('challenge'+hash).digest('hex'));
      return ok({}, {'set-cookie':['session=two; HttpOnly']});
    }
    assert.equal(cookie,'session=two');
    if(path==='/rci/show/interface')return ok({WifiMaster0:{ssid:'test',password:'never'},Wireguard0:{state:'up',key:'never'}});
    if(path==='/rci/show/ip/hotspot/host')return ok({hosts:[{ip:'192.168.1.10',interface:{name:'LAN'},token:'never'}]});
    if(path==='/rci/show/mws/member')return ok([{cid:'c1','known-host':'office',system:{uptime:42},rci:{secret:'never'}}]);
    assert.equal(path,'/rci/parse');
    if(value==='unknown')throw Error('timeout');
    return ok({status:[{status:value==='invalid'?'error':'message',message:'done'}]});
  });
  const wifi=await client.check(target,'wifi');
  assert.deepEqual(wifi.metrics.items,[{id:'WifiMaster0',ssid:'test'}]);
  assert.equal((await client.check(target,'vpn')).metrics.total,1);
  assert.deepEqual((await client.check(target,'clients')).metrics.items,[{ip:'192.168.1.10',interface:'LAN'}]);
  assert.deepEqual((await client.check(target,'mesh')).metrics.items,[{id:'c1',name:'office',uptime:42}]);
  await assert.rejects(client.check(target,'../../auth'));
  const run=text=>client.execute(target,text,()=>valid);
  assert.equal((await run('test')).applied,true);
  assert.equal((await run('invalid')).error,'COMMAND_FAILED');
  await assert.rejects(run('unknown'));
  valid=false;
  await assert.rejects(run('test'),/STALE/);
  assert.equal(paths.filter(p=>p==='/rci/parse').length,3);
  assert.equal(paths.filter(p=>p==='/auth').length,2);
});
test('NDW4 validates the server signature, ignores external offers and rejects excess costs',async()=>{
  const b64=x=>Buffer.from(x).toString('base64');
  const salt=Buffer.alloc(16,1);
  const hmac=(key,value)=>crypto.createHmac('sha3-512',key).update(value).digest();
  for(const mode of ['external','cost','signature','valid']){
    let signed=false,complete=false,first;
    const send=async(_,path,v)=>{
      if(path==='/auth'&&complete)return ok({});
      if(path==='/auth')return {status:401,headers:{...challenge.headers,
        'www-authenticate':'x-ndw4-interactive endpoint="'+(mode==='external'?'//bad':'/auth/interactive')+'"'}};
      if(path==='/rci/show/system')return ok({uptime:500});
      assert.equal(path,'/auth/interactive');
      const reply=data=>ok({},{'x-ndm-data':b64(JSON.stringify(data))});
      if(!first){
        first=v.nonce;
        return reply({salt:b64(salt),nonce:first+'server',iter:1,memcost:mode==='cost'?999999:32});
      }
      if(v.proof){
        signed=true;
        const k=crypto.argon2Sync('argon2id',{message:card.secret,nonce:salt,parallelism:1,passes:1,memory:32,tagLength:64});
        const signature=hmac(hmac(k,'NDW4 Interactive Server Key'),
          'login1=demo,nonce1='+first+';iter2=1,memcost2=32,nonce2='+first+'server,salt2='+b64(salt)+';login3=demo,nonce3='+first+'server');
        return reply({signature:b64(mode==='signature'?salt:signature)});
      }
      assert.ok(v['signature-proof']);
      complete=true;
      return ok({});
    };
    const result=keeneticClient(send).check(target,'router');
    if(mode==='valid')assert.equal((await result).metrics.uptime,500);
    else await assert.rejects(result,/ROUTER_/);
    assert.equal(signed,['signature','valid'].includes(mode));
    assert.equal(complete,mode==='valid');
  }
});
