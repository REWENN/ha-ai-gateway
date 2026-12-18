import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Readable} from 'node:stream';
import {devices} from '../ai_gateway/devices.mjs';
import {memberId} from '../ai_gateway/ha-device.mjs';
import {catalogPage} from '../ai_gateway/gateway.mjs';

const owner='a'.repeat(32),device='b'.repeat(32);
const makeMember=i=>({key:i.toString(16).padStart(32,'0'),entity:'switch.big_'+i,commands:[]});
function fixture(t,discover,raw={targets:[],approver_id:owner}){
  const root=mkdtempSync(join(tmpdir(),'haig-scale-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const items=new Map(), reg=devices(raw,items,root,()=>{},()=>({online:true}),discover);
  async function send(input,user=owner,advertisedLength){
    const body=Buffer.from(JSON.stringify(input));
    const req=Object.assign(Readable.from([body]),{url:'/v1/devices',method:'POST',
      headers:{'content-length':advertisedLength??body.length,'x-remote-user-id':user,'x-gateway-request':'1'}});
    let result;
    await reg.handler(req,(code,details)=>result={code,...details});
    return result;
  }
  return {root,items,reg,send};
}
const group={id:'big',label:'Большой стенд',type:'ha_device',device,mode:'full',explicitCommands:true,
  actions:['state'],commands:[],files:[]};
async function begin({reg,send},count,change='add'){
  const rev=reg.list().rev, out=await send({...group,op:'group-begin',change,rev,count});
  assert.equal(out.code,200);
  assert.ok(out.batch<=48);
  return {...out,rev};
}
async function upload(send,token,members){
  for(let offset=0;offset<members.length;offset+=token.batch){
    const part=members.slice(offset,offset+token.batch);
    const out=await send({op:'group-part',draft:token.draft,rev:token.rev,offset,members:part});
    assert.equal(out.code,200);
    assert.equal(out.received,offset+part.length);
  }
}
function checkRooms(query,room='Кабинет'){
  return {ok:true,...(query.include_room?{rows:query.members.map(m=>({key:m.key,entity:m.entity,room}))}:{})};
}

test('over 1000 configured devices and over 1000 selected entities persist, with bounded frames and verified rooms',async t=>{
  const raw={approver_id:owner,targets:Array.from({length:1050},(_,i)=>({id:'website_'+i,https:['example.org']}))};
  const calls=[];
  const f=fixture(t,async q=>{
    assert.equal(q.view,'verify');assert.ok(q.members.length<=48);
    assert.ok(Buffer.byteLength(JSON.stringify(q))<16_384);
    calls.push(q);return checkRooms(q,q.include_room?'Кабинет':'Не используется');
  },raw);
  const members=Array.from({length:1075},(_,i)=>({...makeMember(i),room:'подделка'}));
  members[850].commands=['turn_off'];
  const token=await begin(f,members.length);
  assert.equal((await f.send({op:'group-commit',draft:token.draft,rev:token.rev})).error,'GROUP_SAVE_INCOMPLETE');
  await upload(f.send,token,members);
  assert.equal(f.items.size,1050);
  assert.equal(f.reg.visible.size,0);
  const saved=await f.send({op:'group-commit',draft:token.draft,rev:token.rev});
  assert.equal(saved.code,200);
  assert.equal(saved.rows.length,1051);
  assert.equal(saved.rows.at(-1).members.length,1075);
  assert.equal(f.items.size,2125);
  assert.equal(f.reg.visible.size,1075);
  const metadataCalls=calls.filter(q=>q.include_room);
  assert.equal(calls.length,Math.ceil(members.length/token.batch)+metadataCalls.length);
  assert.equal(metadataCalls.length,Math.ceil(members.length/20));
  assert.ok(metadataCalls.every(q=>q.members.length<=20&&q.include_original_name===true));
  assert.equal(calls.flatMap(q=>q.members).filter(m=>m.control).length,2);
  assert.equal(f.reg.visible.get(memberId('big',members[0].key)).mode,'read');
  const leaf=f.reg.visible.get(memberId('big',members[850].key));
  assert.deepEqual(leaf.changes.commands,['turn_off']);
  assert.equal(leaf.room,'Кабинет');assert.equal(leaf.group_label,'Большой стенд');
  assert.equal([...f.reg.visible.values()].some(t=>t.room==='подделка'),false);
  const reopened=devices(raw,new Map(),f.root,()=>{});
  assert.equal(reopened.visible.size,1075);
  const filters=new URLSearchParams({name:'Большой стенд',type:'native',room:'Кабинет',limit:'20'});
  const catalog=[];
  for(let i=0;i<60;i++){
    const page=catalogPage(reopened.visible,filters,reopened.catalogRevision);
    catalog.push(...page.targets);
    if(!page.next_cursor)break;
    filters.set('cursor',page.next_cursor);
  }
  assert.equal(catalog.length,1075);
  assert.equal(new Set(catalog.map(t=>t.id)).size,1075);
  assert(catalog.every(t=>t.room==='Кабинет'));
  assert.equal(f.reg.list().rows.at(-1).members.length,1075);
  assert.notEqual(f.reg.list().rev,token.rev);
});

test('reject incomplete, duplicate, non-owner and oversized frames; recheck revoked rights before publishing',async t=>{
  const chosen=Array.from({length:49},(_,i)=>makeMember(i));chosen[12].commands=['turn_on'];
  let revoked=false;
  const f=fixture(t,async q=>revoked&&q.members.some(m=>m.key===chosen[12].key&&m.control)
    ?{ok:false}:checkRooms(q));
  const first=await begin(f,chosen.length);
  const add= (offset,members)=>({op:'group-part',draft:first.draft,rev:first.rev,offset,members});
  assert.equal((await f.send(add(0,[chosen[0]]),'not-owner')).code,403);
  assert.equal((await f.send(add(0,chosen))).error,'GROUP_SAVE_INCOMPLETE');
  assert.equal((await f.send(add(1,[chosen[0]]))).error,'GROUP_SAVE_INCOMPLETE');
  assert.equal((await f.send({...add(0,[chosen[0]]),extra:'x'.repeat(66_000)},owner,200)).code,413);
  assert.equal((await f.send(add(0,chosen.slice(0,48)))).received,48);
  assert.equal((await f.send(add(48,[chosen[0]]))).error,'DUPLICATE');
  assert.equal((await f.send(add(48,[chosen[48]]))).received,49);
  revoked=true;
  const commit={op:'group-commit',draft:first.draft,rev:first.rev};
  assert.equal((await f.send(commit)).error,'REGISTRY_CHANGED');
  assert.equal((await f.send(commit)).error,'GROUP_SAVE_EXPIRED');
  assert.equal(f.reg.list().rows.length,0);
  assert.equal(f.reg.visible.size,0);
  assert.throws(()=>readFileSync(join(f.root,'devices.json')),{code:'ENOENT'});
  const next=await begin(f,1);
  assert.equal((await f.send({op:'group-abort',draft:next.draft,rev:next.rev})).code,200);
  assert.equal(f.reg.list().rev,first.rev);
});

test('single-save callers and earlier workers stay compatible, stale drafts cannot overwrite a concurrent edit',async t=>{
  let metadata=true, actual='Старая';
  const f=fixture(t,async q=>metadata?checkRooms(q,actual):{ok:true});
  const entries=Array.from({length:155},(_,i)=>makeMember(i));
  let saved=await f.send({...group,op:'add',rev:f.reg.list().rev,members:entries});
  assert.equal(saved.code,200);
  assert.equal(saved.rows[0].members[0].room,'Старая');
  const draft=await begin(f,1,'edit');
  assert.equal((await f.send({...group,op:'group-begin',change:'edit',rev:draft.rev,count:1})).error,'GROUP_SAVE_BUSY');
  await upload(f.send,draft,[entries[0]]);
  f.reg.update({op:'home',mode:'approval',rev:draft.rev});
  assert.equal((await f.send({op:'group-commit',draft:draft.draft,rev:draft.rev})).error,'STALE');
  assert.equal(f.reg.list().rows[0].members.length,155);
  metadata=false;
  saved=await f.send({...group,op:'edit',rev:f.reg.list().rev,members:entries.slice(0,1)});
  assert.equal(saved.rows[0].members[0].room,'Старая');
  metadata=true;actual=null;
  saved=await f.send({...group,op:'edit',rev:f.reg.list().rev,members:entries.slice(0,1)});
  assert.equal(saved.rows[0].members[0].room,undefined);
});
