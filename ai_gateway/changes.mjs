import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { connectionArgs } from './ssh.mjs';

const validText = s => typeof s==='string' && Buffer.byteLength(s)<=4096 &&
  !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(s.replace(/[\n\t]/g,''));
function failure(status,error){throw Object.assign(Error(error),{status,reason:error});}

export function remote(target,dir,payload) {
  const args=connectionArgs(target,dir,target.id+'.ops','haig-v1',false);
  return new Promise((resolve,reject)=>{
    const child=execFile('/usr/bin/ssh',args,{timeout:20000,killSignal:'SIGKILL',
      env:{PATH:'/usr/bin:/bin',LC_ALL:'C'},maxBuffer:65536},(err,out)=>{
      if(err) return reject(Error('SSH'));
      try {resolve(JSON.parse(out))}catch{reject(Error('FORMAT'))}
    });
    child.stdin.on('error',()=>{});
    child.stdin.end(JSON.stringify(payload));
  });
}

const knownErrors=['DENIED','STALE','INVALID_TEXT','UNSAFE_FILE','MISSING_FILE','NO_CHANGE','COMMAND_FAILED','VERIFY_FAILED'];
export function changes(items,owner,invoke,log,now=Date.now) {
  const jobs=new Map(), busy=new Set();
  const view=({digest,...rest})=>rest;
  function state(j,value,error){
    j.state=value;
    if(error) j.error=error;
    log({at:new Date(now()).toISOString(),request:j.request,id:j.id,kind:j.kind,name:j.name,state:value,error});
    return view(j);
  }
  function sweep(){
    for(const j of jobs.values()){
      if(j.state==='pending' && now()>=Date.parse(j.expires)) state(j,'expired');
      if(j.state!=='running' && now()>Date.parse(j.expires)+3600000) jobs.delete(j.request);
    }
    while(jobs.size>=64){
      const ended=[...jobs.values()].find(j=>!['pending','running'].includes(j.state));
      if(!ended)break;
      jobs.delete(ended.request);
    }
  }
  async function submit(body){
    if(!body || typeof body!=='object') failure(400,'INVALID');
    const {id,kind,name,text}=body;
    const t=items.get(id);
    const group=kind==='command'?'commands':'files';
    if(!owner || !['read','replace','rollback','command'].includes(kind) ||
      !t?.changes?.[group].includes(name)) failure(403,'DENIED');
    if(Object.keys(body).some(k=>!['id','kind','name'].includes(k) && !(k==='text' && kind==='replace')) ||
       (kind==='replace' && !validText(text))) failure(400,'INVALID');
    if(busy.has(id) || jobs.size>=64) failure(429,'BUSY');
    busy.add(id);
    try {
      const p=await invoke(t,{phase:'preview',kind,name,text});
      if(p?.error)failure(409,knownErrors.includes(p.error)?p.error:'UNAVAILABLE');
      if(!validText(p?.detail))failure(502,'INVALID_PREVIEW');
      if(kind==='read'){
        if(!validText(p.text))failure(502,'INVALID_PREVIEW');
        return {id,name,text:p.text,detail:p.detail};
      }
      if(!/^[a-f0-9]{64}$/.test(p.digest) || (kind!=='command' &&
        (!validText(p.old)||!validText(p.text)||(kind==='replace'&&text!==p.text))))failure(502,'INVALID_PREVIEW');
      const j={request:randomUUID(),id,kind,name,detail:p.detail,old:p.old,text:p.text,
        digest:p.digest,expires:new Date(now()+600000).toISOString()};
      jobs.set(j.request,j);
      return state(j,'pending');
    }finally{busy.delete(id)}
  }
  async function route(method,path,channel,user,body){
    sweep();
    const admin=Boolean(owner) && channel==='ingress' && user===owner;
    if(path==='/v1/requests' && method==='GET'){
      if(!admin)failure(403,'OWNER_ONLY');
      return [...jobs.values()].reverse().map(view);
    }
    if(path==='/v1/requests' && method==='POST'){
      if(channel!=='agent')failure(403,'AGENT_ONLY');
      return submit(body);
    }
    const match=/^\/v1\/requests\/([a-f0-9-]{36})(?:\/(approve|reject))?$/.exec(path);
    if(!match)failure(404,'NOT_FOUND');
    if(channel!=='agent' && !admin)failure(403,'OWNER_ONLY');
    if(match[2] && !admin)failure(403,'OWNER_ONLY');
    const j=jobs.get(match[1]);
    if(!j)failure(404,'NOT_FOUND');
    if(!match[2] && method==='GET') return view(j);
    if(!match[2] || method!=='POST' || body!==undefined) failure(400,'INVALID');
    if(j.state!=='pending')failure(409,'CLOSED');
    if(match[2]==='reject')return state(j,'rejected');
    if(busy.has(j.id))failure(429,'BUSY');
    busy.add(j.id);
    state(j,'running');
    try{
      const answer=await invoke(items.get(j.id),{phase:'execute',digest:j.digest,
        kind:j.kind,name:j.name,text:j.kind==='replace'?j.text:undefined});
      if(answer?.applied===true)return state(j,'applied');
      if(knownErrors.includes(answer?.error))return state(j,'failed',answer.error);
    }catch{ /* Connection loss makes the outcome uncertain. Never retry automatically. */ }
    finally{busy.delete(j.id)}
    return state(j,'unknown','VERIFY_MANUALLY');
  }
  return async(req,source,send)=>{
    try{
      if(req.method==='POST' && req.headers['x-gateway-request']!=='1')failure(403,'HEADER_REQUIRED');
      let body;
      if(req.method==='POST'){
        const size=Number(req.headers['content-length']||0);
        if(req.headers['transfer-encoding'] || size>32768)failure(413,'SIZE');
        if(size){
          let raw='';
          req.setEncoding('utf8');
          for await(const c of req)raw+=c;
          try{body=JSON.parse(raw)}catch{failure(400,'INVALID')}
        }
      }
      send(200,await route(req.method,req.url,source,req.headers['x-remote-user-id'],body));
    }catch(e){send(e.status||502,{error:e.reason||'UNAVAILABLE'})}
  };
}
