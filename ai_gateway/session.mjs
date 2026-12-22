import {execFile,execFileSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {lstatSync,existsSync,readFileSync,mkdirSync,unlinkSync,renameSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {validPassword,withAuth,connectionArgs,sshFailure,analyzeSSH,builtinCommand,prepareOrdinarySSH,ordinaryResult,containsSourceProof} from './ssh.mjs';

const win=process.platform==='win32';
function requireAccess(ok,reason='DENIED',status=403){
  if(!ok)throw Object.assign(Error(reason),{reason,status});
}

export function runCommand(target,key,command,signal,timeout){
  if(target.password===undefined){
    const identity=lstatSync(key);
    requireAccess(identity.isFile() && identity.size && (win || !(identity.mode&0o077)));
  }
  const framed=prepareOrdinarySSH(target,'sh -s');
  const args=connectionArgs(target,target.keyDir??'/config','shell',framed.command,false,key);
  const bin=win?join(process.env.SystemRoot,'System32','OpenSSH','ssh.exe'):'/usr/bin/ssh';
  const env=win?{SystemRoot:process.env.SystemRoot,ProgramData:process.env.ProgramData,USERPROFILE:process.env.USERPROFILE}:{PATH:'/usr/bin:/bin',LC_ALL:'C'};
  return withAuth(target,env,auth=>new Promise(resolve=>{
    const child=execFile(bin,args,{env:auth,timeout,signal,killSignal:'SIGKILL',maxBuffer:8192+framed.extra,windowsHide:true},(err,stdout,stderr)=>{
      const verify=()=>resolve({state:'unknown',error:'VERIFY_MANUALLY'});
      if(containsSourceProof(stdout,stderr))return verify();
      const transportIssue=err&&(framed.frame||!Number.isInteger(err.code)||err.code<1||err.code>=255);
      if(transportIssue){
        if(!signal.aborted&&framed.frame&&(stdout?.startsWith(framed.frame)||
          Number.isInteger(err.code)&&err.code>0&&err.code<255))return verify();
        return resolve({state:'unknown',error:signal.aborted?'REVOKED':sshFailure({code:err.code,killed:err.killed,stderr})});
      }
      let reply;
      try{reply=ordinaryResult(framed,stdout,stderr,err?.code??0)}catch{return verify()}
      const clean=s=>s.replace(/[\x00-\x08\x0b-\x1f\x7f]/g,'');
      if(Buffer.byteLength(reply.stdout)>8192||Buffer.byteLength(reply.stderr)>8192)
        return resolve({state:'unknown',error:'SSH_OUTPUT_LIMIT'});
      resolve({state:reply.exit?'failed':'ok',exit:reply.exit,stdout:clean(reply.stdout),stderr:clean(reply.stderr)});
    });
    child.stdin.on('error',()=>{});
    child.stdin.end(command+'\n');
  }));
}

// Live tokens and passwords never survive a restart. Only the registry may reauthorize a key.
export function sessions(root,items,visible,status,log,run=runCommand,now=Date.now,guard=()=>{}){
  const live=new Map(),busy=new Set();
  const file=join(root,'ssh-history.json');
  const history=existsSync(file)?JSON.parse(readFileSync(file,'utf8')):[];
  const path=slot=>{
    requireAccess(/^[a-f0-9-]{36}$/.test(slot));
    return join(root,slot+'.shell.key');
  };
  function record(event){
    const {command,...summary}=event;
    const at=new Date(now()).toISOString();
    log({...summary,kind:'shell',at});
    const next=[{...event,at},...history.slice(0,199)];
    const temp=file+'.tmp';
    writeFileSync(temp,JSON.stringify(next),{mode:0o600,flush:true});
    renameSync(temp,file);
    history.splice(0,history.length,...next);
  }
  function drop(slot){
    for(const f of [path(slot),path(slot)+'.pub'])if(existsSync(f))unlinkSync(f);
  }
  function prepare(slot){
    mkdirSync(root,{recursive:true,mode:0o700});
    execFileSync(win?'ssh-keygen.exe':'/usr/bin/ssh-keygen',
      ['-q','-t','ed25519','-N','','-C','haig-session','-f',path(slot)],
      {timeout:6000,windowsHide:true,stdio:'ignore'});
  }
  function publicKey(slot){
    if(slot && existsSync(path(slot)) && existsSync(path(slot)+'.pub'))
      return readFileSync(path(slot)+'.pub','utf8').trim();
  }
  function stop(id,reason='closed'){
    const s=live.get(id);
    if(!s)return;
    live.delete(id);clearTimeout(s.timer);s.controller.abort();
    log({id,kind:'shell',state:reason,at:new Date(now()).toISOString()});
  }
  function active(id,at=now()){
    const s=live.get(id);
    if(!s)return;
    if((s.until && (at>=s.until || at<s.start))||!status().master||!visible.has(id)||items.get(id)?.revision!==s.revision){
      stop(id,'expired');return;
    }
    return s;
  }
  function setDeadline(id,s,minutes,at){
    clearTimeout(s.timer);
    s.until=minutes?at+minutes*60000:null;
    s.timer=undefined;
    if(s.until!==null){
      const timer=setTimeout(()=>{
        // A replaced timer must never close this or a later session.
        if(live.get(id)===s && s.timer===timer)stop(id,'expired');
      },Math.max(1,s.until-now())).unref();
      s.timer=timer;
    }
  }
  function reschedule(id,token,minutes,confirmManual,beforeChange=()=>{}){
    const at=now(),s=active(id,at);
    requireAccess(s&&s.token===token,'SESSION_ENDED',409);
    requireAccess([15,60,0].includes(minutes),'INVALID_DURATION',400);
    if(minutes===0&&s.until!==null)requireAccess(confirmManual===true,'CONFIRM_MANUAL',400);
    beforeChange();
    setDeadline(id,s,minutes,at);
    log({id,kind:'shell',state:'rescheduled',minutes,at:new Date(at).toISOString()});
  }
  function open(id,slot,minutes,user=items.get(id)?.ssh?.user,password,shared=false){
    requireAccess(typeof user==='string' && /^[a-z_][a-z0-9_-]{0,39}$/.test(user));
    const t=items.get(id);
    requireAccess(t?.ssh && visible.has(id) && !active(id) && shared===(t.shared===true));
    if(shared)requireAccess(!slot && password===undefined && user===t.ssh.user);
    else requireAccess(password===undefined?publicKey(slot):!slot && validPassword(password));
    requireAccess(status().master,'MASTER_OFF');
    requireAccess([15,60,0].includes(minutes),'INVALID_DURATION',400);
    const at=now(),s={token:randomUUID(),start:at,user,slot,password,shared,revision:t.revision,controller:new AbortController()};
    setDeadline(id,s,minutes,at);
    live.set(id,s);
    log({id,kind:'shell',state:'opened',minutes,at:new Date(at).toISOString()});
  }
  function info(id){
    const s=active(id);
    return s?{session:s.token,ssh_user:s.user,auth:s.shared?(items.get(id).password===undefined?'key':'password'):(s.slot?'key':'password'),expires:s.until?new Date(s.until).toISOString():null}:undefined;
  }
  // Ingress accepts a fixed check name, never a script from the browser.
  async function check(id,action,token){
    const s=active(id),target=items.get(id);
    requireAccess(s && s.token===token);
    const login=action==='session_login';
    const admin=action==='session_admin';
    if(!login&&!admin)requireAccess(target.actions.includes(action) && target.ssh.actions.includes(action));
    const text=login?'id -un':admin?'sudo -n id -u':builtinCommand(target.ssh,action);
    const start=now();
    const r=await execute({id,kind:'shell',name:token,text},'ingress');
    const info={id,action,request:r.request,at:new Date(start).toISOString(),ms:now()-start,user:s.user};
    const fail=issue=>({...info,state:'error',data:{issues:[issue]}});
    if(active(id)!==s)return fail('REVOKED');
    if(admin && r.state==='failed')return fail('SSH_SUDO_DENIED');
    if(r.state!=='ok')return fail(r.error||'SSH_REMOTE');
    if(admin)return r.stdout.trim()==='0'?{...info,state:'ok',data:{issues:[]}}:fail('SSH_SUDO_DENIED');
    if(login){
      if(r.stdout.trim()!==s.user)return fail('SSH_WRONG_USER');
      return {...info,state:'ok',data:{issues:[]}};
    }
    try{
      const data=analyzeSSH(action,r.stdout);
      return {...info,state:data.issues.length?'warning':'ok',data};
    }catch{return fail('SSH_FORMAT')}
  }
  async function execute(body,source='mcp'){
    const {id,kind,name,text}=body;
    const s=active(id);
    requireAccess(s && s.token===name && kind==='shell');
    requireAccess(Object.keys(body).length===4 && typeof text==='string' && text.trim() &&
      Buffer.byteLength(text)<=4096 && !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(text.replace(/[\n\t]/g,'')),'INVALID',400);
    requireAccess(!busy.has(id),'BUSY',429);
    const request=randomUUID(),base=items.get(id);
    // Separate sessions must never fall back to the diagnostic password or identity.
    const t=s.shared?base:{...base,password:s.password,ssh:{...base.ssh,user:s.user}};
    if(containsSourceProof(text))return {id,request,kind,state:'failed',error:'SSH_DDNS_PROTOCOL'};
    try{guard(t)}catch(e){
      if(e.code==='SSH_DDNS_PENDING')return {id,request,kind,state:'failed',error:e.code};
      throw e;
    }
    const event={id,request,source,command:text,user:t.ssh.user};
    record({...event,state:'started'});
    busy.add(id);
    try{
      requireAccess(active(id)===s);
      let result;
      try{
        const key=s.shared?join(base.keyDir??'/config',id+'.key'):s.slot?path(s.slot):undefined;
        // The current deadline aborts the same controller. Do not pin a command to
        // an old deadline, but keep the independent 30-second execution cap.
        result=await run(t,key,text,s.controller.signal,30000);
      }catch{result={state:'unknown',error:'SSH_ERROR'}}
      if(containsSourceProof(result.stdout,result.stderr))result={state:'unknown',error:'VERIFY_MANUALLY'};
      if(active(id)!==s)result={state:'unknown',error:'REVOKED'};
      record({...event,state:result.state,exit:result.exit,error:result.error});
      return {id,request,kind,...result};
    }finally{busy.delete(id)}
  }
  function activeRows(){
    const rows=[];
    for(const id of live.keys()){
      const access=info(id);
      if(access)rows.push({id,access});
    }
    return rows;
  }
  return {prepare,drop,publicKey,open,reschedule,stop,info,activeRows,execute,check,history,
    closeAll(){for(const id of live.keys())stop(id,'disabled')}};
}
