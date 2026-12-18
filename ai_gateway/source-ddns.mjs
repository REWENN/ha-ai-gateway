// Owner-only HA egress DDNS. No MCP operation exposes this enrollment or its secrets.
import https from 'node:https';
import {isIPv4} from 'node:net';
import {join} from 'node:path';
import {lstatSync, readFileSync} from 'node:fs';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createHash} from 'node:crypto';
import {connectionArgs,parseSourceProof,SOURCE_PROOF_COMMAND,sourceProofToken,sshPending} from './ssh.mjs';

const exec=promisify(execFile), hex=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x);
const intervals=[1,5,10,15,30,60];
const tickMs=30_000, reserveMs=150_000;
const user=x=>typeof x==='string' && /^[a-z_][a-z0-9_-]{0,31}$/.test(x) && !['root','nobody'].includes(x);
const reason=(code)=>Object.assign(Error(code),{reason:code});
const need=(v,code)=>{if(!v)throw reason(code)};
const codes=new Set(['DNS_UNAVAILABLE','DNS_AMBIGUOUS','DNS_MISMATCH','PUBLIC_IPV4_REQUIRED',
  'CLIENT_DENIED','BINDING_MISMATCH','PROOF_REJECTED','BUSY','UNMANAGED_FILE','POLICY_CHANGED',
  'UNSAFE_STORAGE','STATE_INVALID','UNAVAILABLE','CONFIG','SSH_PROOF_FAILED','PEER_CHANGED','REVOKED',
  'TLS_FAILED','CREDENTIALS_MISSING','INVALID_RESPONSE','UNKNOWN','DISABLED','HELPER_INCOMPATIBLE']);
export function configuration(obj,device){
  if(obj==null)return undefined;
  need(device.type==='ssh'&&device.auth==='generated'&&device.shared===true&&user(device.user)&&
    obj && typeof obj==='object' && !Array.isArray(obj) && ['mode,port,source','interval,mode,port,source'].includes(Object.keys(obj).sort().join(',')) &&
    intervals.includes(obj.interval===undefined?5:obj.interval) &&
    ['manual','auto'].includes(obj.mode) && typeof obj.source==='string' && obj.source.length<=253 &&
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(obj.source) &&
    Number.isInteger(obj.port)&&obj.port>=1024&&obj.port<=65535&&obj.port!==device.port,'SOURCE_DDNS_CONFIG');
  return {mode:obj.mode,source:obj.source,port:obj.port,interval:obj.interval??5};
}
function loadFile(path,secret=false){
  try{
    const s=lstatSync(path);
    need(s.isFile() && s.size>0 && s.size<=65536 && (!secret || (s.mode&0o077)===0),'CREDENTIALS_MISSING');
    return readFileSync(path);
  }catch{throw reason('CREDENTIALS_MISSING')}
}
export function readIdentity(t,configDir){
  need(t.sourceDdns && t.keyDir && t.shared && t.password===undefined,'CONFIG');
  const folder=join(configDir,'source-ddns',t.id);
  const pub=loadFile(join(t.keyDir,t.id+'.key.pub')).toString('ascii').trim().split(/\s+/);
  need(pub[0]==='ssh-ed25519' && /^[a-zA-Z0-9+/]{68}$/.test(pub[1]),'CREDENTIALS_MISSING');
  return {ca:loadFile(join(folder,'server-ca.crt')),key:loadFile(join(folder,'client.key'),true),
    cert:loadFile(join(folder,'client.crt')),fingerprint:createHash('sha256').update(Buffer.from(pub[1],'base64')).digest('hex')};
}
export function post(t,auth,op,data){
  const payload=Buffer.from(JSON.stringify(data));
  return new Promise((ok,fail)=>{
    const req=https.request({hostname:t.ssh.host,port:t.sourceDdns.port,path:'/v2/'+op,
      method:'POST',family:4,agent:false,rejectUnauthorized:true,minVersion:'TLSv1.3',
      ca:auth.ca,key:auth.key,cert:auth.cert,signal:AbortSignal.timeout(9000),
      headers:{'content-type':'application/json','content-length':payload.length,'connection':'close'}},res=>{
      const buf=[];let size=0;
      res.on('error',()=>fail(reason('TLS_FAILED')));
      res.on('data',chunk=>{
        size+=chunk.length;
        if(size>2048){fail(reason('INVALID_RESPONSE'));res.destroy();return}
        buf.push(chunk);
      });
      res.on('end',()=>{
        try{
          const answer=JSON.parse(Buffer.concat(buf).toString('utf8'));
          if(res.statusCode!==200)return fail(reason((res.statusCode===404||answer?.error==='BAD_REQUEST')?
            'HELPER_INCOMPATIBLE':codes.has(answer?.error)?answer.error:'TLS_FAILED'));
          ok(answer);
        }catch{fail(reason('INVALID_RESPONSE'))}
      });
    });
    req.on('error',()=>fail(reason('TLS_FAILED')));
    req.end(payload);
  });
}
// Fixed command only, with the enrolled diagnostic key and pinned known_hosts, never shell text from UI.
export async function proofSSH(t){
  // An ordinary SSH account cannot run this nonexistent command. Only the matching
  // candidate key's server-side forced command may complete the private proof protocol.
  const args=connectionArgs(t,t.keyDir,t.id,SOURCE_PROOF_COMMAND,true);
  try{
    const {stdout,stderr}=await exec('/usr/bin/ssh',['-4',...args],{env:{PATH:'/usr/bin:/bin',LC_ALL:'C'},
      timeout:12000,killSignal:'SIGKILL',maxBuffer:1024});
    need(!stderr.trim(),'SSH_PROOF_FAILED');
    return parseSourceProof(stdout,t.ssh.port);
  }catch{throw reason('SSH_PROOF_FAILED')}
}

export async function sync(t,op,valid,{identity,send=post,ssh=proofSSH,now=()=>Date.now()/1000,
  reserve=()=>{},observed=()=>{}}={}){
  need(['check','sync'].includes(op) && valid(),'REVOKED');
  const auth=identity(t);
  const bound={source:t.sourceDdns.source,user:t.ssh.user,port:t.ssh.port,key_sha256:auth.fingerprint};
  // Establish that the helper understands v2 and that this egress is valid before
  // reserving the ordinary SSH path. Broken TLS/DNS alone must not block a working login.
  const check=await send(t,auth,'check',bound);
  need(check?.protocol===2,'HELPER_INCOMPATIBLE');
  const validPending=p=>p===null||Number.isSafeInteger(p)&&p>now()&&p<=now()+150;
  const pending=check.pending_until;
  need(validPending(pending),'INVALID_RESPONSE');
  if(check.state==='mismatch' && check.matched===false && isIPv4(check.observed) && isIPv4(check.resolved)){
    observed(pending);
    if(op==='sync')throw reason('DNS_MISMATCH');
    return {state:'mismatch',observed:check.observed,resolved:check.resolved,pendingUntil:pending};
  }
  need(check.state==='verified' && check.matched===true && isIPv4(check.observed) && typeof check.active==='boolean','INVALID_RESPONSE');
  observed(pending);
  if(op==='check')return {state:'verified',observed:check.observed,active:check.active,pendingUntil:pending};
  if(check.active)return {state:'unchanged',observed:check.observed,pendingUntil:pending};
  need(valid(),'REVOKED');
  reserve(); // A lost stage response might still have installed a short-lived candidate.
  const stage=await send(t,auth,'stage',bound);
  need(stage?.protocol===2,'HELPER_INCOMPATIBLE');
  need(stage.matched===true && isIPv4(stage.observed),'INVALID_RESPONSE');
  if(stage.state==='unchanged'){
    need(validPending(stage.pending_until),'INVALID_RESPONSE');observed(stage.pending_until);
    return {state:'unchanged',observed:stage.observed,pendingUntil:stage.pending_until};
  }
  need(stage.state==='candidate' && hex(stage.ticket) && Number.isSafeInteger(stage.expires) &&
    stage.expires>now() && stage.expires<=now()+150,'INVALID_RESPONSE');
  observed(stage.expires);
  need(valid(),'REVOKED');
  const proof=await ssh(t);
  need(valid() && stage.expires>now(),'REVOKED');
  need(proof?.observed===stage.observed && sourceProofToken(proof.proof),'PEER_CHANGED');
  let done;
  try{done=await send(t,auth,'commit',{...bound,ticket:stage.ticket,proof:proof.proof})}
  catch(e){if(['TLS_FAILED','INVALID_RESPONSE','UNAVAILABLE','HELPER_INCOMPATIBLE'].includes(e.reason))throw reason('UNKNOWN');throw e}
  need(done?.protocol===2 && done.matched===true && done.state==='rotated' && done.observed===stage.observed,'UNKNOWN');
  observed(null);
  return {state:'rotated',observed:done.observed};
}

export function manager(items,configDir,options={}){
  const last=new Map(), active=new Map(), held=new Map(), uncertain=new Map(), due=new Map();
  const clock=options.clock??Date.now;
  const identity=t=>readIdentity(t,configDir);
  const binding=t=>JSON.stringify([t?.keyDir,t?.ssh?.host,t?.ssh?.port,t?.ssh?.user]);
  let timer,closed=false;
  function guard(t){
    const known=held.get(t.id);
    if(known?.binding===binding(t) && known.until>clock())throw sshPending();
  }
  function retain(t,until){
    if(until===null)held.delete(t.id);
    else held.set(t.id,{binding:binding(t),until});
  }
  async function perform(id,requested){
    const t=items.get(id);
    need(!closed && !!t?.sourceDdns,'DISABLED');
    need(!active.has(id),'BUSY');
    const bind=binding(t);
    const op=uncertain.get(id)===bind?'check':requested;
    active.set(id,true);
    const valid=()=>!closed && items.get(id)?.revision===t.revision && items.get(id)?.keyDir===t.keyDir;
    let reservation;
    const priorHold=held.get(id);
    try{
      const data=await sync(t,op,valid,{identity,...options,reserve:()=>{
        retain(t,Math.max(clock()+reserveMs,priorHold?.until??0));reservation=held.get(id);
      },observed:until=>retain(t,until===null?null:until*1000)});
      if(data.state==='verified')uncertain.delete(id);
      const result={...data,at:new Date(clock()).toISOString()};
      if(valid())last.set(id,{...result,rev:t.revision});
      return result;
    }catch(e){
      const code=codes.has(e.reason)?e.reason:'UNAVAILABLE';
      if(code==='UNKNOWN')uncertain.set(id,bind);
      // An authenticated definitive policy rejection did not write anything; if we had no prior
      // candidate, don't block SSH for the reservation made just before this rejected HTTP call.
      if(reservation&&['DNS_UNAVAILABLE','DNS_MISMATCH','DNS_AMBIGUOUS','PUBLIC_IPV4_REQUIRED',
        'HELPER_INCOMPATIBLE','CLIENT_DENIED','BINDING_MISMATCH','UNMANAGED_FILE','POLICY_CHANGED'].includes(code)
         && held.get(id)===reservation){
        if(priorHold?.binding===bind&&priorHold.until>clock())held.set(id,priorHold);else retain(t,null);
      }
      if(valid())last.set(id,{state:'error',error:code,at:new Date(clock()).toISOString(),rev:t.revision});
      throw reason(code);
    }finally{active.delete(id)}
  }
  async function tick(){
    if(closed)return;
    for(const [id,t] of items)if(!closed && t.sourceDdns?.mode==='auto'){
      const at=clock(),prior=due.get(id);
      if(prior?.revision===t.revision && prior.at>at)continue;
      due.set(id,{revision:t.revision,at:at+(t.sourceDdns.interval??5)*60_000});
      try{await perform(id,'sync')}catch{}
    }
    for(const [id,row] of held)if(row.until<=clock())held.delete(id);
    for(const id of due.keys())if(items.get(id)?.sourceDdns?.mode!=='auto')due.delete(id);
    for(const id of uncertain.keys())if(!items.has(id))uncertain.delete(id);
    if(!closed)timer=setTimeout(tick,tickMs).unref();
  }
  async function preview(id,sourceDdns){
    const t=items.get(id);
    need(!closed && !!t?.ssh,'DISABLED');
    const valid=()=>!closed && items.get(id)?.revision===t.revision;
    const value=await sync({...t,sourceDdns},'check',valid,{identity,...options});
    need(valid(),'REVOKED');
    return {...value,at:new Date(clock()).toISOString()};
  }
  return {perform,preview,guard,summary:(id)=>{
      const s=last.get(id),t=items.get(id),pending=held.get(id);
      const pendingUntil=pending && pending.binding===binding(t) && pending.until>clock()?Math.ceil(pending.until/1000):null;
      if(!s||s.rev!==t?.revision)return pendingUntil?{state:'pending',pendingUntil}:undefined;
      const {rev,...v}=s;return {...v,pendingUntil}
    },
    start(){if(!timer&&!closed)timer=setTimeout(tick,tickMs).unref()},
    stop(){closed=true;clearTimeout(timer);last.clear();held.clear()}};
}
