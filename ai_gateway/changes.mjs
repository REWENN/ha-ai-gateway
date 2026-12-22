import { randomUUID, timingSafeEqual } from 'node:crypto';
import { execFile } from 'node:child_process';
import { withAuth,connectionArgs,prepareOrdinarySSH,ordinaryResult,containsSourceProof,sshProofResponse,sshApplicationFailure } from './ssh.mjs';

const validText = s => typeof s==='string' && Buffer.byteLength(s)<=4096 &&
  !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(s.replace(/[\n\t]/g,''));
function failure(status,error){throw Object.assign(Error(error),{status,reason:error});}

export function remote(target,dir,payload) {
  const forced=!target.shared && target.password===undefined;
  const cmd=forced?'haig-v1':'/usr/local/libexec/ha-ai-gateway-ops --stdio';
  const expected=prepareOrdinarySSH(target,cmd);
  const args=connectionArgs(target,dir,forced?target.id+'.ops':target.id,expected.command,false);
  return withAuth(target,{PATH:'/usr/bin:/bin',LC_ALL:'C'},env=>new Promise((resolve,reject)=>{
    const child=execFile('/usr/bin/ssh',args,{timeout:20000,killSignal:'SIGKILL',
      env,maxBuffer:65536+expected.extra},(err,out,stderr)=>{
      if(containsSourceProof(out,stderr)||expected.frame&&err&&
         (out?.startsWith(expected.frame)||Number.isInteger(err.code)&&err.code>0&&err.code<255))
        return reject(sshProofResponse());
      if(err)return reject(Error('SSH'));
      try{
        const reply=ordinaryResult(expected,out,stderr);
        const data=JSON.parse(reply.stdout);
        if(reply.exit!==0&&!knownErrors.includes(data?.error))return reject(sshApplicationFailure(reply));
        return resolve(data);
      }catch(e){reject(e.code?e:Error('FORMAT'))}
    });
    child.stdin.on('error',()=>{});
    child.stdin.end(JSON.stringify(payload));
  }));
}

const knownErrors=['SSH_DDNS_PENDING','SSH_DDNS_PROTOCOL','DENIED','STALE','INVALID_TEXT','UNSAFE_FILE','MISSING_FILE','NO_CHANGE','COMMAND_FAILED','VERIFY_FAILED'];
export function changes(items,owner,invoke,log,now=Date.now,changeIds=[],fullKey,shell,home) {
  if(fullKey!==undefined && !/^[a-f0-9]{64}$/.test(fullKey)) throw Error('INVALID_FULL_KEY');
  function authorizedFull(header) {
    if(!fullKey || typeof header!=='string')return false;
    const expected=Buffer.from('Bearer '+fullKey), actual=Buffer.from(header);
    return expected.length===actual.length && timingSafeEqual(expected,actual);
  }
  const jobs=new Map(), busy=new Set();
  const view=({digest,revision,...rest})=>rest;
  function state(j,value,error){
    j.state=value;
    if(['admin','router'].includes(j.kind) && !['pending','running'].includes(value))delete j.text;
    if(error) j.error=error;
    log({at:new Date(now()).toISOString(),request:j.request,source:j.source,mode:j.mode,id:j.id,kind:j.kind,name:j.name,state:value,error});
    return view(j);
  }
  function sweep(){
    for(const j of jobs.values()){
      if(j.state==='pending' && now()>=Date.parse(j.expires))state(j,'expired');
      if(j.state==='pending' && j.kind!=='admin' && !items.has(j.id))state(j,'failed','STALE');
      if(j.state==='pending' && j.kind==='admin' && !home.allowed(j.revision))state(j,'failed','STALE');
      if(j.state!=='running' && now()>Date.parse(j.expires)+3600000) jobs.delete(j.request);
    }
    while(jobs.size>=64){
      const ended=[...jobs.values()].find(j=>!['pending','running'].includes(j.state));
      if(!ended)break;
      jobs.delete(ended.request);
    }
  }
  async function submit(body,source,direct=false){
    if(!body || typeof body!=='object') failure(400,'INVALID');
    const {id,kind,name,text}=body;
    const t=items.get(id);
    if(t?.router){
      if(!owner||source!=='mcp'||!changeIds.includes(id)||kind!=='router'||name!=='cli'||
          t.mode==='read'||direct&&t.mode!=='full')failure(403,'DENIED');
      if(Object.keys(body).some(k=>!['id','kind','name','text'].includes(k))||
          !validText(text)||/[\n\t]/.test(text)||!text.trim())failure(400,'INVALID');
      if(busy.has(id)||jobs.size>=64)failure(429,'BUSY');
      const j={request:randomUUID(),id,kind,name,text,source,mode:direct?'full':'approval',
        detail:'Keenetic CLI · '+t.label+' · '+t.router.user+'@'+t.router.host+':'+t.router.port,
        revision:t.revision,expires:new Date(now()+600000).toISOString()};
      jobs.set(j.request,j);
      if(!direct)return state(j,'pending');
      busy.add(id);
      try{return await execute(j)}finally{busy.delete(id)}
    }
    const group=kind==='command'?'commands':'files';
    if(!owner || (source==='mcp' && !changeIds.includes(id)) || (source==='agent' && t?.managed) ||
      (kind!=='read' && t?.mode==='read') || (direct && t?.mode && t.mode!=='full') ||
      !['read','replace','rollback','command'].includes(kind) ||
      !t?.changes?.[group].includes(name)) failure(403,'DENIED');
    if(Object.keys(body).some(k=>!['id','kind','name'].includes(k) && !(k==='text' && kind==='replace')) ||
       (kind==='replace' && !validText(text))) failure(400,'INVALID');
    if(busy.has(id) || jobs.size>=64) failure(429,'BUSY');
    busy.add(id);
    try {
      let p;
      try{p=await invoke(t,{phase:'preview',kind,name,text})}
      catch(e){if(['SSH_DDNS_PENDING','SSH_DDNS_PROTOCOL'].includes(e.code))failure(409,e.code);throw e}
      if(items.get(id)!==t && (!items.get(id) || items.get(id).revision!==t.revision))failure(409,'STALE');
      if(p?.error)failure(409,knownErrors.includes(p.error)?p.error:'UNAVAILABLE');
      if(!validText(p?.detail))failure(502,'INVALID_PREVIEW');
      if(kind==='read'){
        if(!validText(p.text))failure(502,'INVALID_PREVIEW');
        const request=randomUUID();
        log({request,at:new Date(now()).toISOString(),source,id,kind,name,state:'ok'});
        return {request,id,name,text:p.text,detail:p.detail};
      }
      if(!/^[a-f0-9]{64}$/.test(p.digest) || (kind!=='command' &&
        (!validText(p.old)||!validText(p.text)||(kind==='replace'&&text!==p.text))))failure(502,'INVALID_PREVIEW');
      const j={request:randomUUID(),id,kind,name,source,mode:direct?'full':'approval',detail:p.detail,old:p.old,text:p.text,
        digest:p.digest,revision:t.revision,expires:new Date(now()+600000).toISOString()};
      jobs.set(j.request,j);
      if(direct)return await execute(j);
      return state(j,'pending');
    }finally{busy.delete(id)}
  }
  function proposeHome(body){
    if(!owner||!home||!body||typeof body.revision!=='string'||!home.allowed(body.revision))failure(403,'DENIED');
    if(jobs.size>=64)failure(429,'BUSY');
    const {name,arguments_json:text,request,revision}=body;
    if(typeof name!=='string'||!/^[a-zA-Z0-9_.-]{1,200}$/.test(name)||
       typeof request!=='string'||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(request)||
       typeof text!=='string'||Buffer.byteLength(text)>32768||/[\p{Cf}\p{Cs}]/u.test(text))failure(400,'INVALID');
    let values;
    try{values=JSON.parse(text)}catch{failure(400,'INVALID')}
    if(!values||Array.isArray(values)||typeof values!=='object')failure(400,'INVALID');
    if(jobs.has(request))failure(409,'DUPLICATE');
    const j={request,id:'homeassistant',kind:'admin',name,source:'mcp',mode:'approval',
      detail:'Администрирование Home Assistant · '+name,text,revision,
      expires:new Date(now()+600000).toISOString()};
    jobs.set(request,j);
    return state(j,'pending');
  }
  async function route(method,path,channel,user,body,authorization){
    sweep();
    const admin=Boolean(owner) && channel==='ingress' && user===owner;
    if(path==='/v1/requests' && method==='GET'){
      if(!admin)failure(403,'OWNER_ONLY');
      return [...jobs.values()].reverse().map(j=>{const {result,...row}=view(j);return row});
    }
    if(path==='/v1/requests/home' && method==='POST'){
      if(channel!=='mcp'||!authorizedFull(authorization))failure(403,'DENIED');
      return proposeHome(body);
    }
    if(channel==='mcp' && method==='POST' &&
       ['/v1/requests','/v1/requests/read','/v1/requests/execute'].includes(path)){
      const direct=path.endsWith('/execute');
      if(direct && !authorizedFull(authorization))failure(403,'FULL_DISABLED');
      if(direct && body?.kind==='shell' && owner && shell)return shell.execute(body);
      if((body?.kind==='read')!==path.endsWith('/read'))failure(400,'INVALID');
      return submit(body,channel,direct);
    }
    if(path==='/v1/requests' && method==='POST'){
      if(channel!=='agent')failure(403,'AGENT_ONLY');
      return submit(body,channel);
    }
    const match=/^\/v1\/requests\/([a-f0-9-]{36})(?:\/(approve|reject))?$/.exec(path);
    if(!match)failure(404,'NOT_FOUND');
    if(channel!=='agent' && channel!=='mcp' && !admin)failure(403,'OWNER_ONLY');
    if(match[2] && !admin)failure(403,'OWNER_ONLY');
    const j=jobs.get(match[1]);
    if(!j || (!admin && j.source!==channel))failure(404,'NOT_FOUND');
    if(!match[2] && method==='GET') return view(j);
    if(!match[2] || method!=='POST' || body!==undefined) failure(400,'INVALID');
    if(j.state!=='pending')failure(409,'CLOSED');
    if(match[2]==='reject')return state(j,'rejected');
    if(busy.has(j.id))failure(429,'BUSY');
    busy.add(j.id);
    try{return await execute(j)}finally{busy.delete(j.id)}
  }
  async function execute(j){
    if(j.kind==='admin'){
      const valid=()=>home.allowed(j.revision) && now()<Date.parse(j.expires);
      if(!valid())return state(j,'failed','STALE');
      state(j,'running');
      try{
        const answer=await home.dispatch(j,valid);
        if(answer.ok){
          if(answer.data)j.result=JSON.parse(answer.data);
          return state(j,'applied');
        }
        if(!answer.unknown)return state(j,'failed','HA_CALL_FAILED');
      }catch{ /* No automatic replay after a lost response. */ }
      return state(j,'unknown','VERIFY_MANUALLY');
    }
    const t=items.get(j.id);
    if(!t || t.revision!==j.revision || t.mode==='read' || (j.mode==='full' && t.mode && t.mode!=='full'))
      return state(j,'failed','STALE');
    state(j,'running');
    try{
      if(j.kind==='router'&&(!t.router||!changeIds.includes(j.id)))return state(j,'failed','STALE');
      const answer=await invoke(items.get(j.id),{phase:'execute',digest:j.digest,
        kind:j.kind,name:j.name,text:['replace','router'].includes(j.kind)?j.text:undefined,direct:j.mode==='full'});
      if(answer?.applied===true){
        if(j.kind==='router'&&answer.result)j.result=answer.result;
        return state(j,'applied');
      }
      if(answer?.error==='SSH_DDNS_PROTOCOL')return state(j,'unknown','VERIFY_MANUALLY');
      if(knownErrors.includes(answer?.error))return state(j,'failed',answer.error);
    }catch(e){
      if(e.code==='SSH_DDNS_PENDING')return state(j,'failed',e.code);
      // A damaged reply cannot prove a write never ran. Never repeat the operation.
      /* Connection loss makes the outcome uncertain. Never retry automatically. */
    }
    return state(j,'unknown','VERIFY_MANUALLY');
  }
  return async(req,source,send)=>{
    try{
      if(req.method==='POST' && req.headers['x-gateway-request']!=='1')failure(403,'HEADER_REQUIRED');
      let body;
      if(req.method==='POST'){
        const size=Number(req.headers['content-length']||0);
        if(req.headers['transfer-encoding'] || size>(source==='mcp' && req.url==='/v1/requests/home'?220000:32768))failure(413,'SIZE');
        if(size){
          let raw='';
          req.setEncoding('utf8');
          for await(const c of req)raw+=c;
          try{body=JSON.parse(raw)}catch{failure(400,'INVALID')}
        }
      }
      const data=await route(req.method,req.url,source,req.headers['x-remote-user-id'],body,req.headers.authorization);
      if(source==='mcp'){
        const {old,detail,text,...summary}=data;
        if(req.url==='/v1/requests/read')summary.text=text;
        return send(200,summary);
      }
      send(200,data);
    }catch(e){send(e.status||502,{error:e.reason||'UNAVAILABLE'})}
  };
}
