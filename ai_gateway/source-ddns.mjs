// Owner-only HA egress DDNS. No MCP operation exposes this enrollment or its secrets.
import https from 'node:https';
import {isIPv4} from 'node:net';
import {join} from 'node:path';
import {lstatSync, readFileSync} from 'node:fs';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createHash} from 'node:crypto';
import {connectionArgs} from './ssh.mjs';

const exec=promisify(execFile), hex=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x);
const user=x=>typeof x==='string' && /^[a-z_][a-z0-9_-]{0,31}$/.test(x) && !['root','nobody'].includes(x);
const reason=(code)=>Object.assign(Error(code),{reason:code});
const need=(v,code)=>{if(!v)throw reason(code)};
const codes=new Set(['DNS_UNAVAILABLE','DNS_AMBIGUOUS','DNS_MISMATCH','PUBLIC_IPV4_REQUIRED',
  'CLIENT_DENIED','BINDING_MISMATCH','PROOF_REJECTED','BUSY','UNMANAGED_FILE','POLICY_CHANGED',
  'UNSAFE_STORAGE','STATE_INVALID','UNAVAILABLE','CONFIG','SSH_PROOF_FAILED','PEER_CHANGED','REVOKED',
  'TLS_FAILED','CREDENTIALS_MISSING','INVALID_RESPONSE','UNKNOWN','DISABLED']);
export function configuration(obj,device){
  if(obj==null)return undefined;
  need(device.type==='ssh'&&device.auth==='generated'&&device.shared===true&&user(device.user)&&
    obj && typeof obj==='object' && !Array.isArray(obj) && Object.keys(obj).sort().join(',')==='mode,port,source' &&
    ['manual','auto'].includes(obj.mode) && typeof obj.source==='string' && obj.source.length<=253 &&
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(obj.source) &&
    Number.isInteger(obj.port)&&obj.port>=1024&&obj.port<=65535&&obj.port!==device.port,'SOURCE_DDNS_CONFIG');
  return {mode:obj.mode,source:obj.source,port:obj.port};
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
    const req=https.request({hostname:t.ssh.host,port:t.sourceDdns.port,path:'/v1/'+op,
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
          if(res.statusCode!==200)return fail(reason(codes.has(answer?.error)?answer.error:'TLS_FAILED'));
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
  // Only the candidate's server-side forced command can return the challenge. An unrestricted
  // duplicate key or a different login path running this literal command must fail instead.
  const cmd='/bin/false';
  const args=connectionArgs(t,t.keyDir,t.id,cmd,true);
  try{
    const {stdout}=await exec('/usr/bin/ssh',['-4',...args],{env:{PATH:'/usr/bin:/bin',LC_ALL:'C'},
      timeout:12000,killSignal:'SIGKILL',maxBuffer:1024});
    const rows=stdout.trimEnd().split('\n'),connection=rows[0].split(' ');
    need(rows.length===2 && connection.length===4 && isIPv4(connection[0]) &&
      Number(connection[3])===t.ssh.port && hex(rows[1]),'SSH_PROOF_FAILED');
    return {observed:connection[0],proof:rows[1]};
  }catch{throw reason('SSH_PROOF_FAILED')}
}

export async function sync(t,op,valid,{identity,send=post,ssh=proofSSH,now=()=>Date.now()/1000}={}){
  need(['check','sync'].includes(op) && valid(),'REVOKED');
  const auth=identity(t);
  const bound={source:t.sourceDdns.source,user:t.ssh.user,port:t.ssh.port,key_sha256:auth.fingerprint};
  const stage=await send(t,auth,op==='check'?'check':'stage',bound);
  if(op==='check'&&stage?.state==='mismatch' && stage.matched===false && isIPv4(stage.observed) && isIPv4(stage.resolved)){
    return {state:'mismatch',observed:stage.observed,resolved:stage.resolved};
  }
  need(stage?.matched===true && isIPv4(stage.observed),'INVALID_RESPONSE');
  if(op==='check'){
    need(stage.state==='verified' && typeof stage.active==='boolean','INVALID_RESPONSE');
    return {state:'verified',observed:stage.observed,active:stage.active};
  }
  if(stage.state==='unchanged')return {state:'unchanged',observed:stage.observed};
  need(stage.state==='candidate' && hex(stage.ticket) && Number.isSafeInteger(stage.expires) &&
    stage.expires>now() && stage.expires<=now()+150,'INVALID_RESPONSE');
  need(valid(),'REVOKED');
  const proof=await ssh(t);
  need(valid() && stage.expires>now(),'REVOKED');
  need(proof?.observed===stage.observed && hex(proof.proof),'PEER_CHANGED');
  let done;
  try{done=await send(t,auth,'commit',{...bound,ticket:stage.ticket,proof:proof.proof})}
  catch(e){if(['TLS_FAILED','INVALID_RESPONSE','UNAVAILABLE'].includes(e.reason))throw reason('UNKNOWN');throw e}
  need(done?.matched===true && done.state==='rotated' && done.observed===stage.observed,'UNKNOWN');
  return {state:'rotated',observed:done.observed};
}

export function manager(items,configDir,options={}){
  const last=new Map(), active=new Set();let timer,closed=false;
  async function perform(id,op){
    const t=items.get(id);
    need(!closed && !!t?.sourceDdns,'DISABLED');
    need(!active.has(id),'BUSY');active.add(id);
    const valid=()=>!closed && items.get(id)?.revision===t.revision && items.get(id)?.keyDir===t.keyDir;
    try{
      const data=await sync(t,op,valid,{identity:t=>readIdentity(t,configDir),...options});
      if(valid())last.set(id,{...data,at:new Date().toISOString(),rev:t.revision});
      return data;
    }catch(e){
      const code=codes.has(e.reason)?e.reason:'UNAVAILABLE';
      if(valid())last.set(id,{state:'error',error:code,at:new Date().toISOString(),rev:t.revision});
      throw reason(code);
    }finally{active.delete(id)}
  }
  async function tick(){
    // Sequential and at most one pass in progress; per-device failure does not starve other profiles.
    if(closed)return;
    for(const [id,t] of items)if(!closed && t.sourceDdns?.mode==='auto'){
      // A lost commit reply is ambiguous. Reconcile via read-only status on the next pass.
      const prior=last.get(id);
      const probeOnly=prior?.rev===t.revision && prior.error==='UNKNOWN';
      try{await perform(id,probeOnly?'check':'sync')}catch{}
    }
    if(!closed)timer=setTimeout(tick,300000).unref();
  }
  return {perform,summary:(id)=>{const s=last.get(id);if(!s||s.rev!==items.get(id)?.revision)return;
      const {rev,...v}=s;return v},
    start(){if(!timer&&!closed)timer=setTimeout(tick,30000).unref()},
    stop(){closed=true;clearTimeout(timer);last.clear()}};
}
