import {configuration as sourceConfig,manager as sourceManager} from './source-ddns.mjs';
import {expandGroup,memberId,normalizedGroup,registryId,roomLabel,VERIFIED_GROUP_METADATA} from './ha-device.mjs';
import {validPassword} from './ssh.mjs';
import {routerChecks,localIPv4} from './keenetic.mjs';
import {sessions} from './session.mjs';
import {execFileSync} from 'node:child_process';
import {randomUUID,createHash} from 'node:crypto';
import {lstatSync,existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, unlinkSync, rmdirSync} from 'node:fs';
import {join} from 'node:path';
import {parseConfig,diagnostics} from './gateway.mjs';

const validId = x=>typeof x==='string' && /^[a-z][a-z0-9_-]{0,39}$/.test(x);
const OWNER_BODY=65536, GROUP_BATCH=48, GROUP_META_BATCH=20, GROUP_DRAFT_BYTES=8*1024*1024, GROUP_IDLE_MS=90000;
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
  if(type==='keenetic'){
    requireValue(['https','http'].includes(d.auth) && Number.isInteger(d.port) && d.port>0 && d.port<=65535);
    requireValue(typeof d.host==='string' && d.host.length<=253 &&
      d.host.split('.').every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p)));
    requireValue(d.auth!=='http'||localIPv4(d.host),'ROUTER_LOCAL');
    requireValue(typeof d.user==='string' && /^[a-zA-Z0-9_.@-]{1,100}$/.test(d.user) && validPassword(d.secret),'CREDENTIAL');
    requireValue(!files.length&&!commands.length&&actions.length===routerChecks.length&&actions.every(a=>routerChecks.includes(a)));
    const router={host:d.host,port:d.port,auth:d.auth,user:d.user,secret:d.secret};
    return {...info,router,actions,changes:mode==='read'?undefined:{files:[],commands:['cli']}};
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
  const members=normalizedGroup(d,true);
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
function normalize(input,old,metadataByMember){
  const d={};
  for(const k of ['id','label','type','mode','host','port','user','auth','unit','hostKey','path','entity','files','commands','actions']){
    if(input[k]!==undefined)d[k]=input[k];
  }
  d.rev=randomUUID();
  // New devices share one login. Absence of the flag on disk means a pre-0.9 split profile.
  if(d.type==='ha_device'){
    d.device=input.device;
    d.explicitCommands=true;
    const previous=new Map(old?.type==='ha_device'&&old.device===d.device?savedGroupMembers(old).map(m=>[m.key,m]):[]);
    d.members=proposedGroupMembers({...d,members:input.members,explicitCommands:input.explicitCommands},old).map(m=>{
      // An older worker omits fields it does not know. Preserve only previously
      // verified metadata for the same binding, not metadata from the editor.
      const prior=previous.get(m.key);
      const same=prior?.entity===m.entity?prior:undefined, verified=metadataByMember?.get(m.key);
      const metadata=Object.fromEntries(VERIFIED_GROUP_METADATA.flatMap(field=>{
        const value=verified&&Object.hasOwn(verified,field)?verified[field]:same?.[field];
        return value?[[field,value]]:[];
      }));
      return {...m,...metadata};
    });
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
  if(d.type==='keenetic'){
    const same=old?.type==='keenetic' && ['host','port','auth','user'].every(k=>d[k]===old[k]);
    d.secret=input.secret || (same?old.secret:undefined);
    d.actions=[...routerChecks];
  }
  if(d.type==='api' && d.auth!=='none'){
    const same=old && ['host','port','auth','user','path'].every(k=>d[k]===old[k]);
    d.secret=input.secret || (same?old.secret:undefined);
  }
  return d;
}

export function devices(raw,items,root,log,bridgeStatus=()=>({}),discover,configDir='/config',sourceOptions={},pairKey){
  const owner=raw.approver_id, original=parseConfig(raw);
  const sourceDDNS=sourceManager(items,configDir,sourceOptions);
  const path=join(root,'devices.json');
  const visible=new Map(), changeIds=[],legacy=new Map();
  let db=existsSync(path)?JSON.parse(readFileSync(path,'utf8')):{version:1,rows:[],overrides:[],home:'read',rev:randomUUID()};
  db.rev=randomUUID(); // Reject forms left open across restarts.
  let homeRevision=randomUUID(), catalogRev=db.rev, draft;
  const ddnsIds=new Set();
  const shell=sessions(root,items,visible,bridgeStatus,log,undefined,undefined,sourceDDNS.guard);
  const binding=t=>JSON.stringify([t.ssh.host,t.ssh.port,t.ssh.user,t.keyDir]);
  function getSlot(t){
    const row=db.shellKeys?.find(r=>r.id===t.id);
    return t.ssh && row?.binding===binding(t)?row.slot:undefined;
  }
  // The policy is an owner decision, never a serialized SSH session. Re-pairing,
  // credential rotation and device edits invalidate the exact authorization.
  const retries=new Map(),restoring=new Set();
  let epoch=0;
  const policy=id=>db.restoreSSH?.find(r=>r.id===id);
  function fingerprint(t,user){
    const slot=t.shared?undefined:getSlot(t);
    requireValue(owner && (t.shared?t.password===undefined&&user===t.ssh.user:!!slot),'RESTORE_KEY');
    const dir=t.keyDir??configDir;
    const key=t.shared?join(dir,t.id+'.key'):join(root,slot+'.shell.key');
    const digest=createHash('sha256');
    digest.update(JSON.stringify([owner,pairKey,t.id,t.revision,binding(t),t.shared,slot,user,t.sourceDdns]));
    for(const path of [key,join(dir,'known_hosts')]){
      const st=lstatSync(path);
      requireValue(st.isFile() && st.size && st.size<=1024*1024,'RESTORE_KEY');
      digest.update(String(st.size)+':').update(readFileSync(path));
    }
    return digest.digest('hex');
  }
  function savePolicy(id,enabled,next){
    const old=policy(id);
    if(!old&&!enabled&&!next)return;
    next??={...db};
    const user=shell.info(id)?.ssh_user;
    if(enabled)requireValue(shell.info(id)?.auth==='key','RESTORE_KEY');
    next.restoreSSH=(next.restoreSSH||[]).filter(r=>r.id!==id);
    if(enabled)next.restoreSSH.push({id,user,binding:fingerprint(items.get(id),user)});
    next.rev=randomUUID();
    try{save(path,JSON.stringify(next))}catch{requireValue(false,'SAVE_FAILED')}
    db=next;
    retries.delete(id);
    if(old||enabled)log({id,kind:'shell',state:enabled?'restore_enabled':'restore_disabled',at:new Date().toISOString()});
  }
  function disconnect(){
    epoch++;retries.clear();shell.closeAll();
  }
  async function recover(grant){
    const {id,user}=grant,t=items.get(id),generation=epoch;
    if(!t?.ssh||!visible.has(id)||shell.info(id)||restoring.has(id)||Date.now()<(retries.get(id)??0))return;
    restoring.add(id);
    const current=()=>generation===epoch && bridgeStatus().master && policy(id)===grant &&
      items.get(id)===t && visible.has(id) && !shell.info(id);
    try{
      if(!current())return;
      requireValue(fingerprint(t,user)===grant.binding,'RESTORE_CHANGED');
      if(t.sourceDdns){
        const result=await sourceDDNS.perform(id,'check');
        requireValue(result.state==='verified' && result.active===true && !result.pendingUntil,'RESTORE_DDNS');
        if(!current())return;
        requireValue(fingerprint(t,user)===grant.binding,'RESTORE_CHANGED');
      }
      sourceDDNS.guard(t);
      shell.open(id,t.shared?undefined:getSlot(t),0,user,undefined,t.shared);
      db.rev=randomUUID();
      retries.delete(id);
      log({id,kind:'shell',state:'restored',at:new Date().toISOString()});
    }catch(e){
      if(current()){
        retries.set(id,Date.now()+60000);
        log({id,kind:'shell',state:'restore_failed',reason:e.reason||'RESTORE_KEY',at:new Date().toISOString()});
      }
    }finally{restoring.delete(id)}
  }
  async function restore(){
    if(bridgeStatus().master && db.restoreSSH?.length)await Promise.all(db.restoreSSH.map(recover));
  }
  function compile(data){
    requireValue(data.version===1 && ['read','approval','full'].includes(data.home));
    const map=new Map(),ids=new Set(raw.mcp_targets||[]),overrides=new Map(data.overrides.map(r=>[r.id,r]));
    const editable=new Set(raw.mcp_changes||[]);
    for(const [id,t] of original){
      const o=overrides.get(id);
      // File configuration is read-only. A tombstone removes it from all runtime channels.
      if(o?.removed){ids.delete(id);continue}
      const mayChange=editable.has(id) || (!ids.has(id) && t.changes);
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
    return {map,ids};
  }
  function apply(data,{map,ids}){
    db=data;catalogRev=db.rev;
    items.clear(); visible.clear(); legacy.clear(); ddnsIds.clear(); changeIds.length=0;
    const optedIn=new Set(raw.mcp_changes||[]);
    for(const [id,t] of map){
      items.set(id,t);
      if(t.sourceDdns)ddnsIds.add(id);
      if(original.has(id))legacy.set(id,t);
      if(!ids.has(id))continue;
      const actions=diagnostics(t).filter(a=>t.actions.includes(a));
      const exposed={id,label:t.label,type:t.type,actions,mode:t.mode,
        ...(t.group?{group:t.group,group_label:t.group_label}: {}),
        ...Object.fromEntries(VERIFIED_GROUP_METADATA.filter(field=>t[field]).map(field=>[field,t[field]]))};
      if(t.changes && (t.managed || optedIn.has(id))){
        changeIds.push(id);
        exposed.changes={files:t.changes.files,commands:t.mode==='read'?[]:t.changes.commands};
      }
      visible.set(id,exposed);
    }
  }
  apply(db,compile(db));
  function list(){
    const rowsById=new Map(db.rows.map(d=>[d.id,d])), editable=new Set(raw.mcp_changes||[]);
    const rows=[...items.values()].filter(t=>!t.group).map(t=>{
      const d=rowsById.get(t.id);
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
        available:base.actions,policy:base.changes,published:visible.has(t.id),mayChange:editable.has(t.id)};
    });
    for(const d of db.rows.filter(r=>r.type==='ha_device'))rows.push({...d,managed:true,published:true,
      members:savedGroupMembers(d).map(m=>({...m,target:memberId(d.id,m.key)}))});
    for(const row of rows){
      if(row.type!=='ssh')continue;
      const t=items.get(row.id);
      row.shared=t.shared;
      if(t.sourceDdns)row.sourceStatus=sourceDDNS.summary(row.id);
      row.access=shell.info(row.id);
      if(policy(row.id))row.restoreSSH=true;
      if(!t.shared){
        row.shellKey=shell.publicKey(getSlot(t));
        row.shellUser=db.shellKeys?.find(k=>k.id===row.id)?.user??row.user;
      }
    }
    return {rows,home:db.home,rev:db.rev,catalogRev,bridge:bridgeStatus(),history:shell.history};
  }
  function update(input,metadataByMember,compact=false){
    requireValue(input && input.rev===db.rev,'STALE');
    const {op,id}=input,target=items.get(id);
    if(op==='reschedule'||op==='unlock'){
      requireValue(input.restoreSSH===undefined||typeof input.restoreSSH==='boolean','RESTORE_KEY');
      requireValue(!input.restoreSSH || input.minutes===0,'INVALID_DURATION');
    }
    function opened(next){
      try{savePolicy(id,input.restoreSSH===true,next)}
      catch(e){shell.stop(id);throw e}
      db.rev=randomUUID();
      if(next)catalogRev=db.rev;
      return compact?status():list();
    }
    if(op==='reschedule'){
      requireValue(target?.ssh && visible.has(id));
      requireValue(Object.keys(input).every(k=>['op','id','rev','session','minutes','confirmManual','restoreSSH'].includes(k)));
      shell.reschedule(id,input.session,input.minutes,input.confirmManual,
        ()=>savePolicy(id,input.restoreSSH===true));
      db.rev=randomUUID();
      return compact?status():list();
    }
    const data=structuredClone(db);
    const idx=data.rows.findIndex(t=>t.id===id),old=data.rows[idx];
    let row,create;
    if(['prepare','unlock','lock'].includes(op)){
      requireValue(target?.ssh && visible.has(id));
      if(target.shared && op!=='lock'){
        requireValue(op==='unlock' && input.auth==='shared' && input.confirm===true &&
          input.user===undefined && input.secret===undefined,'DENIED');
        shell.open(id,undefined,input.minutes,target.ssh.user,undefined,true);
        return opened();
      }
      requireValue(input.auth!=='shared','DENIED');
      if(op==='unlock' && input.auth==='password'){
        requireValue(input.confirm===true && validPassword(input.secret),'CREDENTIAL');
        requireValue(typeof input.user==='string');
        requireValue(!input.restoreSSH,'RESTORE_KEY');
        shell.open(id,undefined,input.minutes,input.user,input.secret);
        return opened();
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
          return opened(data);
        }
        return opened();
      }else{
        savePolicy(id,false);
        shell.stop(id);
        db.rev=randomUUID();
        return compact?status():list();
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
      row=normalize(input,old,metadataByMember);
      if(old){
        requireValue(old.type===row.type && (row.type!=='ha_device'||old.device===row.device),'NEW_ID_REQUIRED');
        if(row.type==='ssh' && old.auth!==row.auth)
          requireValue(input.changeAuth===true && row.auth!=='existing','NEW_ID_REQUIRED');
      }
      if(idx===-1)data.rows.push(row);else data.rows[idx]=row;
    }
    data.rev=randomUUID();
    if((op==='edit'||op==='remove')&&data.restoreSSH)data.restoreSSH=data.restoreSSH.filter(r=>r.id!==id);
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
  function status(){
    // Only the owner sees these few live rows. Do not compile the device list, read public
    // keys, load group members or include history on the heartbeat.
    const rows=new Map(shell.activeRows().map(r=>[r.id,r]));
    for(const {id} of db.restoreSSH||[]){
      const row=rows.get(id)??{id};
      row.restoreSSH=true;
      rows.set(id,row);
    }
    for(const id of ddnsIds){
      const sourceStatus=sourceDDNS.summary(id);
      if(!sourceStatus)continue;
      const row=rows.get(id);
      if(row)row.sourceStatus=sourceStatus;else rows.set(id,{id,sourceStatus});
    }
    return {rev:db.rev,catalogRev,bridge:bridgeStatus(),active:[...rows.values()]};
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
  function endDraft(tx){
    if(draft!==tx)return;
    clearTimeout(tx.timer);draft=undefined;
  }
  function keepDraft(tx){
    clearTimeout(tx.timer);
    tx.timer=setTimeout(()=>endDraft(tx),GROUP_IDLE_MS);
    tx.timer.unref?.();
  }
  function groupBegin(input){
    requireValue(input.rev===db.rev,'STALE');
    if(draft && draft.proposal.rev!==db.rev)endDraft(draft);
    requireValue(!draft,'GROUP_SAVE_BUSY');
    const {change,id,label,mode,device,count}=input;
    requireValue(validId(id)&&id!=='homeassistant'&&typeof label==='string'&&label.trim()&&label.length<=64&&
      !/[\p{C}]/u.test(label)&&['read','approval','full'].includes(mode)&&registryId(device)&&
      Number.isSafeInteger(count)&&count>0,'INVALID_SELECTION');
    const old=db.rows.find(r=>r.id===id);
    requireValue(change==='add'?!old&&!items.has(id)&&!original.has(id)&&
      !db.rows.some(r=>r.type==='ha_device'&&r.device===device):
      change==='edit'&&old?.type==='ha_device'&&old.device===device,'DUPLICATE');
    const proposal={op:change,id,label,mode,type:'ha_device',device,rev:input.rev,
      explicitCommands:input.explicitCommands===true,actions:['state'],files:[],commands:[]};
    draft={id:randomUUID(),proposal,old,count,members:[],keys:new Set(),entities:new Set(),bytes:0};
    keepDraft(draft);
    return {draft:draft.id,batch:GROUP_BATCH,total:count};
  }
  function getDraft(input){
    requireValue(draft && input.draft===draft.id,'GROUP_SAVE_EXPIRED');
    requireValue(input.rev===db.rev && draft.proposal.rev===db.rev,'STALE');
    requireValue(!draft.busy,'GROUP_SAVE_BUSY');
    return draft;
  }
  async function verifiedMetadata(input,members,includeMetadata=true){
    let result;
    try{result=await discover({view:'verify',device:input.device,
      ...(includeMetadata?{include_room:true,include_original_name:true}:{}),
      members:members.map(m=>({key:m.key,entity:m.entity,control:input.mode!=='read'&&m.commands.length>0}))})}
    catch{throw Object.assign(Error('REGISTRY_UNAVAILABLE'),{reason:'REGISTRY_UNAVAILABLE'})}
    requireValue(result?.ok,'REGISTRY_CHANGED');
    if(!includeMetadata||result.rows===undefined)return new Map(); // earlier worker used {ok:true}
    requireValue(Array.isArray(result.rows)&&result.rows.length===members.length,'REGISTRY_CHANGED');
    const expected=new Map(members.map(m=>[m.key,m.entity])), out=new Map();
    for(const row of result.rows){
      requireValue(row&&expected.get(row.key)===row.entity&&expected.has(row.key)&&!out.has(row.key)&&
        Object.hasOwn(row,'room')&&VERIFIED_GROUP_METADATA.every(field=>
          !Object.hasOwn(row,field)||row[field]===null||typeof row[field]==='string'),'REGISTRY_CHANGED');
      out.set(row.key,Object.fromEntries(VERIFIED_GROUP_METADATA.filter(field=>Object.hasOwn(row,field))
        .map(field=>[field,roomLabel(row[field])])));
    }
    return out;
  }
  async function groupPart(input){
    const tx=getDraft(input);
    requireValue(input.offset===tx.members.length&&Array.isArray(input.members)&&input.members.length>0&&
      input.members.length<=GROUP_BATCH&&tx.members.length+input.members.length<=tx.count,'GROUP_SAVE_INCOMPLETE');
    const members=proposedGroupMembers({...tx.proposal,members:input.members},tx.old);
    for(const m of members)requireValue(!tx.keys.has(m.key)&&!tx.entities.has(m.entity),'DUPLICATE');
    const bytes=Buffer.byteLength(JSON.stringify(members), 'utf8')+members.length;
    requireValue(tx.bytes+bytes<=GROUP_DRAFT_BYTES,'GROUP_SAVE_SIZE');
    tx.busy=true;
    try{
      await verifiedMetadata(tx.proposal,members,false);
      requireValue(draft===tx,'GROUP_SAVE_EXPIRED');
      requireValue(tx.proposal.rev===db.rev,'STALE');
      for(const m of members){tx.keys.add(m.key);tx.entities.add(m.entity);tx.members.push(m)}
      tx.bytes+=bytes;
      keepDraft(tx);
      return {received:tx.members.length,total:tx.count};
    }finally{tx.busy=false}
  }
  async function groupCommit(input){
    const tx=getDraft(input);
    requireValue(tx.members.length===tx.count,'GROUP_SAVE_INCOMPLETE');
    tx.busy=true;
    try{
      // The form may have spent time uploading after validating its first part.
      // Re-read permissions and area metadata now; no partial runtime publication.
      const metadataByMember=new Map();let total=tx.bytes;
      for(let i=0;i<tx.members.length;i+=GROUP_META_BATCH){
        const checked=await verifiedMetadata(tx.proposal,tx.members.slice(i,i+GROUP_META_BATCH));
        requireValue(draft===tx,'GROUP_SAVE_EXPIRED');
        requireValue(tx.proposal.rev===db.rev,'STALE');
        total+=Buffer.byteLength(JSON.stringify([...checked]),'utf8');
        requireValue(total<=GROUP_DRAFT_BYTES,'GROUP_SAVE_SIZE');
        for(const [key,value] of checked)metadataByMember.set(key,value);
        keepDraft(tx);
      }
      return update({...tx.proposal,members:tx.members},metadataByMember);
    }finally{endDraft(tx)}
  }
  async function handler(req,send){
    if(!owns(req))return send(403,{error:'OWNER_ONLY'});
    try{
      if(req.url==='/v1/devices/status'||req.url==='/v1/devices/history'){
        if(req.method!=='GET')return send(405,{error:'METHOD_NOT_ALLOWED'});
        return send(200,req.url.endsWith('/status')?status():{history:shell.history});
      }
      if(req.method==='GET')return send(200,list());
      requireValue(req.method==='POST' && req.headers['x-gateway-request']==='1' && !req.headers['transfer-encoding']);
      const length=Number(req.headers['content-length']);
      requireValue(Number.isSafeInteger(length)&&length>0&&length<=OWNER_BODY,'PAYLOAD_TOO_LARGE');
      let body='', bytes=0;
      req.setEncoding('utf8');
      for await(const piece of req){
        bytes+=Buffer.byteLength(piece,'utf8');
        requireValue(bytes<=OWNER_BODY,'PAYLOAD_TOO_LARGE');
        body+=piece;
      }
      const input=JSON.parse(body);
      if(input?.op==='group-begin')return send(200,groupBegin(input));
      if(input?.op==='group-part')return send(200,await groupPart(input));
      if(input?.op==='group-commit')return send(200,await groupCommit(input));
      if(input?.op==='group-abort'){
        if(draft&&input.draft===draft.id)endDraft(draft);
        return send(200,{aborted:true});
      }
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
        const members=proposedGroupMembers(input,db.rows.find(row=>row.id===input.id)), metadataByMember=new Map();
        for(let i=0;i<members.length;i+=GROUP_META_BATCH){
          const batch=await verifiedMetadata(input,members.slice(i,i+GROUP_META_BATCH));
          requireValue(input.rev===db.rev,'STALE');
          for(const [key,value] of batch)metadataByMember.set(key,value);
        }
        return send(200,update(input,metadataByMember));
      }
      requireValue(bytes<=16384,'PAYLOAD_TOO_LARGE');
      return send(200,update(input,undefined,req.headers['x-gateway-status-only']==='1'));
    }catch(e){send(({PAYLOAD_TOO_LARGE:413,REGISTRY_UNAVAILABLE:503,GROUP_SAVE_BUSY:409,SESSION_ENDED:409})[e.reason]||400,
      {error:e.reason||'INVALID_DEVICE'})}
  }
  return {visible,legacy,changeIds,owns,handler,inventory,list,update,shell,sourceDDNS,restore,disconnect,get home(){return db.home},get homeRevision(){return homeRevision},get catalogRevision(){return catalogRev}};
}
