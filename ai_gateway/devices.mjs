import {configuration as sourceConfig,manager as sourceManager} from './source-ddns.mjs';
import {expandGroup,memberId,normalizedGroup} from './ha-device.mjs';
import {validPassword} from './ssh.mjs';
import {sessions} from './session.mjs';
import {execFileSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, unlinkSync, rmdirSync} from 'node:fs';
import {join} from 'node:path';
import {parseConfig,diagnostics} from './gateway.mjs';

const validId = x=>typeof x==='string' && /^[a-z][a-z0-9_-]{0,39}$/.test(x);
function requireValue(ok,code='INVALID_DEVICE'){
  if(!ok)throw Object.assign(Error(code),{reason:code});
}
function names(values,limit=16){
  requireValue(Array.isArray(values) && values.length<=limit && values.every(validId));
  return [...new Set(values)];
}
const keyPattern=/^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/]{40,1400}={0,2}$/;
function save(file,data){
  const tmp=file+'.'+randomUUID()+'.tmp';
  writeFileSync(tmp,data,{flag:'wx',mode:0o600,flush:true});
  renameSync(tmp,file);
}
function makeKeys(root,d){
  const folder=join(root,d.keyId);
  mkdirSync(folder,{mode:0o700});
  const host=d.port===22?d.host:'['+d.host+']:'+d.port;
  save(join(folder,'known_hosts'),host+' '+d.hostKey+'\n');
  if(d.auth==='password')return;
  generateKey(folder,d.id);
}
function generateKey(folder,name){
  execFileSync(process.platform==='win32'?'ssh-keygen.exe':'/usr/bin/ssh-keygen',
    ['-q','-t','ed25519','-N','','-C','haig-'+name,'-f',join(folder,name+'.key')],
    {windowsHide:true,timeout:6000,stdio:'ignore'});
}
function ensureOpsKey(root,d){
  const folder=join(root,d.keyId),name=d.id+'.ops';
  if(!existsSync(join(folder,name+'.key')))generateKey(folder,name);
  requireValue(existsSync(join(folder,name+'.key.pub')),'SAVE_FAILED');
}
function removeKeys(root,d){
  if(!d?.keyId || !/^[0-9a-f-]{36}$/.test(d.keyId) || !validId(d.id))return;
  const path=join(root,d.keyId);
  for(const file of ['known_hosts',...['.key','.ops.key'].flatMap(s=>[d.id+s,d.id+s+'.pub'])]){
    const p=join(path,file);
    if(existsSync(p))unlinkSync(p);
  }
  if(existsSync(path))rmdirSync(path);
}
function toTarget(d,root,owner){
  const {id,label,type,mode}=d;
  requireValue(validId(id) && id!=='homeassistant' && typeof label==='string' &&
    label.trim().length && label.length<=64 && !/[\p{C}]/u.test(label));
  requireValue(['read','approval','full'].includes(mode));
  const actions=names(d.actions);
  const files=names(d.files),commands=names(d.commands);
  const info={id,label,type,mode,revision:d.rev,managed:true};
  if(type==='native'){
    requireValue(typeof d.entity==='string' && /^(light|fan|switch|input_boolean|sensor|binary_sensor)\.[a-z0-9_]{1,100}$/.test(d.entity));
    requireValue(!files.length && actions.length===1 && actions[0]==='state' &&
      commands.every(c=>['turn_on','turn_off'].includes(c)));
    if(/^(binary_)?sensor\./.test(d.entity))requireValue(!commands.length && mode==='read');
    requireValue(mode==='read'||commands.length);
    return {...info,entity:d.entity,actions,changes:commands.length?{files,commands}:undefined};
  }
  requireValue(['ssh','https','api'].includes(type));
  if(type==='ssh'){
    requireValue(['generated','existing','password'].includes(d.auth));
    requireValue(mode==='read'||files.length||commands.length,'NO_OPERATIONS');
    const ssh={host:d.host,user:d.user,port:d.port,actions};
    if(actions.includes('service'))ssh.unit=d.unit;
    const target={id,ssh};
    if(files.length||commands.length)target.changes={files,commands};
    const parsed=parseConfig({approver_id:owner,targets:[target]}).get(id);
    if(d.auth!=='existing'){
      requireValue(typeof d.hostKey==='string' && keyPattern.test(d.hostKey),'HOST_KEY');
      requireValue(/^[0-9a-f-]{36}$/.test(d.keyId));
      parsed.keyDir=join(root,d.keyId);
      if(d.auth==='password'){
        requireValue(validPassword(d.secret),'CREDENTIAL');
        parsed.password=d.secret;
      }
    }else{
      requireValue(!['full','server','client','mcp-client','agent-client'].includes(id),'RESERVED');
    }
    return {...parsed,...info,shared:d.shared===true,sourceDdns:sourceConfig(d.sourceDdns,d)};
  }
  requireValue(mode==='read' && !files.length && !commands.length && actions.length===1 && actions[0]==='https');
  const target=parseConfig({targets:[{id,https:[d.host]}]}).get(id);
  if(type==='api'){
    requireValue(Number.isInteger(d.port) && d.port>0 && d.port<=65535 &&
      typeof d.path==='string' && /^\/[a-zA-Z0-9_/.~-]{0,200}$/.test(d.path) &&
      !d.path.includes('..') && !d.path.includes('//'));
    requireValue(['none','basic','bearer'].includes(d.auth));
    if(d.auth!=='none')requireValue(typeof d.secret==='string' && /^[\x20-\x7e]{1,2048}$/.test(d.secret),'CREDENTIAL');
    if(d.auth==='basic')requireValue(typeof d.user==='string' && /^[a-zA-Z0-9_.@-]{1,100}$/.test(d.user));
    target.api={port:d.port,path:d.path,auth:d.auth,user:d.user,secret:d.secret};
  }
  return {...target,...info};
}

// Old pickers populated power commands even while the read mode hid the checkboxes.
// In a legacy read card they are not evidence of an explicit grant. Leave active
// legacy grants intact; the renewed picker can mark independent choices explicitly.
function savedGroupMembers(d){
  const members=normalizedGroup(d);
  return d.mode==='read'&&d.explicitCommands!==true
    ?members.map(m=>({...m,commands:[]})):members;
}
function proposedGroupMembers(input,old){
  const members=normalizedGroup(input);
  if(input.explicitCommands===true)return members;
  const previous=new Map(old?.type==='ha_device'&&old.device===input.device?savedGroupMembers(old).map(m=>[m.key,m]):[]);
  // A stale editor can keep or revoke previously explicit rights, not create them.
  return members.map(m=>{
    const saved=previous.get(m.key);
    return {...m,commands:saved?.entity===m.entity?m.commands.filter(c=>saved.commands.includes(c)):[]};
  });
}
function normalize(input,old){
  const d={};
  for(const k of ['id','label','type','mode','host','port','user','auth','unit','hostKey','path','entity','files','commands','actions']){
    if(input[k]!==undefined)d[k]=input[k];
  }
  d.rev=randomUUID();
  // New devices share one login. Absence of the flag on disk means a pre-0.9 split profile.
  if(d.type==='ha_device'){
    d.device=input.device;
    d.explicitCommands=true;
    d.members=proposedGroupMembers({...d,members:input.members,explicitCommands:input.explicitCommands},old);
  }
  if(d.type==='ssh'){
    requireValue(input.shared===undefined || typeof input.shared==='boolean');
    d.shared=input.shared??(old?old.shared===true:true);
    const source=sourceConfig(input.sourceDdns===undefined?old?.sourceDdns:input.sourceDdns,d);
    if(source)d.sourceDdns=source;
  }
  if(d.type==='ssh' && d.auth!=='existing'){
    const same=old?.keyId && old.auth===d.auth && ['host','port','hostKey','user'].every(k=>d[k]===old[k]);
    if(old?.auth==='generated' && d.auth==='generated')requireValue(same,'NEW_ID_REQUIRED');
    d.keyId=same?old.keyId:randomUUID();
    if(d.auth==='password')d.secret=input.secret || (same?old.secret:undefined);
  }
  if(d.type==='api' && d.auth!=='none'){
    const same=old && ['host','port','auth','user','path'].every(k=>d[k]===old[k]);
    d.secret=input.secret || (same?old.secret:undefined);
  }
  return d;
}

export function devices(raw,items,root,log,bridgeStatus=()=>({}),discover,configDir='/config',sourceOptions={}){
  const owner=raw.approver_id, original=parseConfig(raw);
  const sourceDDNS=sourceManager(items,configDir,sourceOptions);
  const path=join(root,'devices.json');
  const visible=new Map(), changeIds=[],legacy=new Map();
  let db=existsSync(path)?JSON.parse(readFileSync(path,'utf8')):{version:1,rows:[],overrides:[],home:'read',rev:randomUUID()};
  db.rev=randomUUID(); // Reject forms left open across restarts.
  let homeRevision=randomUUID();
  const shell=sessions(root,items,visible,bridgeStatus,log,undefined,undefined,sourceDDNS.guard);
  const binding=t=>JSON.stringify([t.ssh.host,t.ssh.port,t.ssh.user,t.keyDir]);
  function getSlot(t){
    const row=db.shellKeys?.find(r=>r.id===t.id);
    return t.ssh && row?.binding===binding(t)?row.slot:undefined;
  }
  function compile(data){
    requireValue(data.version===1 && ['read','approval','full'].includes(data.home));
    const map=new Map(),ids=new Set(raw.mcp_targets||[]);
    for(const [id,t] of original){
      const o=data.overrides.find(r=>r.id===id);
      // File configuration is read-only. A tombstone removes it from all runtime channels.
      if(o?.removed){ids.delete(id);continue}
      const mayChange=raw.mcp_changes?.includes(id) || (!raw.mcp_targets?.includes(id) && t.changes);
      const mode=o?.mode??(mayChange?'approval':'read');
      requireValue(['read','approval','full'].includes(mode) && (mode==='read'||mayChange));
      const actions=o? t.actions.filter(a=>o.actions.includes(a)):t.actions;
      requireValue(actions.length);
      const allowed=o&&t.changes?{
        files:t.changes.files.filter(f=>o.files.includes(f)),
        commands:t.changes.commands.filter(c=>o.commands.includes(c))
      }:t.changes;
      const label=o?.label??id;
      requireValue(typeof label==='string' && label.trim().length && label.length<=64 && !/[\p{C}]/u.test(label));
      const target={...t,label,actions,changes:allowed,mode,revision:o?.rev??'initial',
        type:t.ssh?'ssh':t.https?'https':'pilot'};
      if(t.ssh)target.shared=o?.shared===true;
      if(o?.published===false)ids.delete(id);
      else if(o?.published===true && diagnostics(t).length)ids.add(id);
      map.set(id,target);
    }
    const reserved=new Set(original.keys()), entities=new Set(), groups=new Set();
    for(const d of data.rows){
      requireValue(!reserved.has(d.id),'DUPLICATE');
      reserved.add(d.id);
    }
    requireValue(map.size+data.rows.length<=32,'LIMIT');
    for(const d of data.rows){
      let targets;
      if(d.type==='ha_device'){
        requireValue(validId(d.id)&&d.id!=='homeassistant'&&typeof d.label==='string'&&d.label.trim()&&
          d.label.length<=64&&!/[\p{C}]/u.test(d.label)&&['read','approval','full'].includes(d.mode));
        requireValue(!groups.has(d.device),'DUPLICATE');groups.add(d.device);
        targets=expandGroup({...d,members:savedGroupMembers(d)});
      }else targets=[toTarget(d,root,owner)];
      for(const t of targets){
        requireValue(!map.has(t.id)&&(!t.group||!reserved.has(t.id)),'DUPLICATE');
        if(t.entity){requireValue(!entities.has(t.entity),'DUPLICATE');entities.add(t.entity)}
        map.set(t.id,t);ids.add(t.id);
      }
    }
    requireValue(map.size<=256,'ENTITY_LIMIT');
    return {map,ids};
  }
  function apply(data,{map,ids}){
    db=data;
    items.clear(); visible.clear(); legacy.clear(); changeIds.length=0;
    for(const [id,t] of map){
      items.set(id,t);
      if(original.has(id))legacy.set(id,t);
      if(!ids.has(id))continue;
      const actions=diagnostics(t).filter(a=>t.actions.includes(a));
      const exposed={id,label:t.label,type:t.type,actions,mode:t.mode,...(t.group?{group:t.group}: {})};
      if(t.changes && (t.managed || raw.mcp_changes?.includes(id))){
        changeIds.push(id);
        exposed.changes={files:t.changes.files,commands:t.mode==='read'?[]:t.changes.commands};
      }
      visible.set(id,exposed);
    }
  }
  apply(db,compile(db));
  function list(){
    const rows=[...items.values()].filter(t=>!t.group).map(t=>{
      const d=db.rows.find(x=>x.id===t.id);
      if(d){
        const {secret,keyId,...out}=d;
        if(keyId)for(const [field,suffix] of [['publicKey','.key.pub'],['opsPublicKey','.ops.key.pub']]){
          if(d.shared && field==='opsPublicKey')continue;
          const file=join(root,keyId,d.id+suffix);
          if(existsSync(file))out[field]=readFileSync(file,'utf8').trim();
        }
        return {...out,hasSecret:Boolean(secret),managed:true,published:true};
      }
      const base=original.get(t.id);
      return {id:t.id,label:t.label,type:t.type,mode:t.mode,host:t.ssh?.host??t.https?.[0]??t.pilot,
        port:t.ssh?.port,user:t.ssh?.user,actions:t.actions,files:t.changes?.files||[],commands:t.changes?.commands||[],
        available:base.actions,policy:base.changes,published:visible.has(t.id),mayChange:Boolean(raw.mcp_changes?.includes(t.id))};
    });
    for(const d of db.rows.filter(r=>r.type==='ha_device'))rows.push({...d,managed:true,published:true,
      members:savedGroupMembers(d).map(m=>({...m,target:memberId(d.id,m.key)}))});
    for(const row of rows){
      if(row.type!=='ssh')continue;
      const t=items.get(row.id);
      row.shared=t.shared;
      if(t.sourceDdns)row.sourceStatus=sourceDDNS.summary(row.id);
      row.access=shell.info(row.id);
      if(!t.shared){
        row.shellKey=shell.publicKey(getSlot(t));
        row.shellUser=row.access?.ssh_user??db.shellKeys?.find(k=>k.id===row.id)?.user??row.user;
      }
    }
    return {rows,home:db.home,rev:db.rev,bridge:bridgeStatus(),history:shell.history};
  }
  function update(input){
    requireValue(input && input.rev===db.rev,'STALE');
    const data=structuredClone(db), {op,id}=input;
    const idx=data.rows.findIndex(t=>t.id===id),old=data.rows[idx];
    let row,create;
    const target=items.get(id);
    if(['prepare','unlock','lock'].includes(op)){
      requireValue(target?.ssh && visible.has(id));
      if(target.shared && op!=='lock'){
        requireValue(op==='unlock' && input.auth==='shared' && input.confirm===true &&
          input.user===undefined && input.secret===undefined,'DENIED');
        shell.open(id,undefined,input.minutes,target.ssh.user,undefined,true);
        db.rev=randomUUID();
        return list();
      }
      requireValue(input.auth!=='shared','DENIED');
      if(op==='unlock' && input.auth==='password'){
        requireValue(input.confirm===true && validPassword(input.secret),'CREDENTIAL');
        requireValue(typeof input.user==='string');
        shell.open(id,undefined,input.minutes,input.user,input.secret);
        db.rev=randomUUID();
        return list();
      }
      if(op==='prepare'){
        requireValue(!getSlot(target));
        create=randomUUID();
        data.shellKeys=(data.shellKeys||[]).filter(r=>r.id!==id);
        const user=input.user??target.ssh.user;
        requireValue(typeof user==='string' && /^[a-z_][a-z0-9_-]{0,39}$/.test(user));
        data.shellKeys.push({id,slot:create,user,binding:binding(target)});
      }else if(op==='unlock'){
        const profile=data.shellKeys?.find(k=>k.id===id);
        requireValue(input.confirm===true && getSlot(target) && (input.user===(profile.user??target.ssh.user)
          || input.confirmUser===input.user && typeof input.user==='string'));
        shell.open(id,getSlot(target),input.minutes,input.user);
        if(input.user!==profile.user){
          profile.user=input.user;
          data.rev=randomUUID();
          try{save(path,JSON.stringify(data))}catch{shell.stop(id);requireValue(false,'SAVE_FAILED')}
          db=data;
        }
      }else shell.stop(id);
      if(op!=='prepare'){
        db.rev=randomUUID();
        return list();
      }
    }else if(op==='home'){
      requireValue(['full','approval','read'].includes(input.mode));
      data.home=input.mode;
    }else if(op==='remove'){
      requireValue((target&&!target.group)||old?.type==='ha_device','LOCKED');
      if(idx!==-1)data.rows.splice(idx,1);
      else{
        requireValue(original.has(id) && input.removeImported===true,'LOCKED');
        data.overrides=data.overrides.filter(o=>o.id!==id);
        data.overrides.push({id,removed:true});
      }
    }else if(op==='edit' && target && original.has(id)){
      requireValue(Array.isArray(input.actions) && input.actions.every(a=>original.get(id).actions.includes(a)));
      data.overrides=data.overrides.filter(o=>o.id!==id);
      requireValue(input.shared===undefined || typeof input.shared==='boolean');
      data.overrides.push({id,shared:input.shared??target.shared,label:input.label,mode:input.mode,actions:input.actions,published:input.published===true,
        commands:names(input.commands),files:names(input.files),rev:randomUUID()});
    }else{
      requireValue(op==='add'?idx===-1&&!items.has(id):op==='edit' && idx!==-1,'DUPLICATE');
      row=normalize(input,old);
      if(old){
        requireValue(old.type===row.type && (row.type!=='ha_device'||old.device===row.device),'NEW_ID_REQUIRED');
        if(row.type==='ssh' && old.auth!==row.auth)
          requireValue(input.changeAuth===true && row.auth!=='existing','NEW_ID_REQUIRED');
      }
      if(idx===-1)data.rows.push(row);else data.rows[idx]=row;
    }
    data.rev=randomUUID();
    const compiled=compile(data);
    const oldSlot=target && getSlot(target);
    const removeSlot=oldSlot && (op==='remove'||(op==='edit' && binding(compiled.map.get(id))!==binding(target)));
    if(removeSlot)data.shellKeys=data.shellKeys.filter(r=>r.id!==id);
    mkdirSync(root,{recursive:true,mode:0o700});
    try{
      if(create)shell.prepare(create);
      if(row?.keyId && row.keyId!==old?.keyId)makeKeys(root,row);
      if(row?.type==='ssh' && row.auth==='generated' && !row.shared)ensureOpsKey(root,row);
      save(path,JSON.stringify(data));
    }catch{
      if(create)shell.drop(create);
      if(row?.keyId && row.keyId!==old?.keyId)removeKeys(root,row);
      requireValue(false,'SAVE_FAILED');
    }
    if(op==='edit'||op==='remove')shell.stop(id,'changed');
    if(op==='home')homeRevision=randomUUID();
    apply(data,compiled);
    if(removeSlot)try{shell.drop(oldSlot)}catch{log({event:'key_cleanup_failed',id})}
    if(old?.keyId && (op==='remove'||op==='edit' && row.keyId!==old.keyId))try{removeKeys(root,old)}catch{log({event:'key_cleanup_failed',id})}
    log({event:'device',op,id:op==='home'?'homeassistant':id,mode:input.mode,at:new Date().toISOString()});
    return list();
  }
  const owns=req=>Boolean(owner && req.headers['x-remote-user-id']===owner);
  async function inventory(req,send){
    if(!owns(req))return send(403,{error:'OWNER_ONLY'});
    try{
      requireValue(req.method==='GET','INVALID_DEVICE');
      const m=/^\/v1\/ha-registry(?:\/([a-f0-9]{32}))?(?:\?after=([a-f0-9]{32}))?$/.exec(req.url);
      requireValue(m,'INVALID_DEVICE');
      const result=await discover({view:m[1]?'entities':'devices',device:m[1],cursor:m[2]||''});
      if(!result?.ok || !Array.isArray(result.rows))return send(503,{error:'REGISTRY_UNAVAILABLE'});
      return send(200,{rows:result.rows,next:result.next??null});
    }catch(e){send(e.reason?400:503,{error:e.reason||'REGISTRY_UNAVAILABLE'})}
  }
  async function handler(req,send){
    if(!owns(req))return send(403,{error:'OWNER_ONLY'});
    try{
      if(req.method==='GET')return send(200,list());
      requireValue(req.method==='POST' && req.headers['x-gateway-request']==='1'
        && !req.headers['transfer-encoding'] && Number(req.headers['content-length'])<=65536);
      let body='';
      req.setEncoding('utf8');
      for await(const piece of req)body+=piece;
      const input=JSON.parse(body);
      if(input?.op==='source-preview'){
        requireValue(input.rev===db.rev,'STALE');
        requireValue(Buffer.byteLength(body)<=2048 && typeof input.id==='string' && input.sourceDdns?.mode==='manual','SOURCE_DDNS_CONFIG');
        const d=db.rows.find(r=>r.id===input.id);
        requireValue(d?.type==='ssh','SOURCE_DDNS_CONFIG');
        const source=sourceConfig(input.sourceDdns,d);
        try{return send(200,await sourceDDNS.preview(d.id,source))}
        catch(e){return send(409,{error:e.reason||'UNAVAILABLE'})}
      }
      if(input?.op==='source-check'||input?.op==='source-sync'){
        requireValue(input.rev===db.rev,'STALE');
        requireValue(typeof input.id==='string' && items.get(input.id)?.sourceDdns,'SOURCE_DDNS_CONFIG');
        try{return send(200,await sourceDDNS.perform(input.id,input.op==='source-sync'?'sync':'check'))}
        catch(e){return send(409,{error:e.reason||'UNAVAILABLE'})}
      }
      if(input?.type==='ha_device' && ['add','edit'].includes(input.op)){
        requireValue(input.rev===db.rev,'STALE');
        const members=proposedGroupMembers(input,db.rows.find(row=>row.id===input.id));
        let result;
        try{result=await discover({view:'verify',device:input.device,
          members:members.map(m=>({key:m.key,entity:m.entity,control:input.mode!=='read'&&m.commands.length>0}))})}
        catch{return send(503,{error:'REGISTRY_UNAVAILABLE'})}
        requireValue(result?.ok,'REGISTRY_CHANGED');
      }else requireValue(Buffer.byteLength(body)<=16384);
      return send(200,update(input));
    }catch(e){send(400,{error:e.reason||'INVALID_DEVICE'})}
  }
  return {visible,legacy,changeIds,owns,handler,inventory,list,update,shell,sourceDDNS,get home(){return db.home},get homeRevision(){return homeRevision}};
}
