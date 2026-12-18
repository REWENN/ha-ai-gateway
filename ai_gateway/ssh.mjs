import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {createServer} from 'node:net';
import {randomUUID,randomBytes} from 'node:crypto';
import {isIPv4} from 'node:net';
import {fileURLToPath} from 'node:url';
import {once} from 'node:events';
import { lstatSync, mkdtempSync, rmdirSync } from 'node:fs';
import { join } from 'node:path';

const exec = promisify(execFile);
export function validPassword(value){
  return typeof value==='string' && value.length>0 && Buffer.byteLength(value)<=1024 && !/[\p{Cc}\p{Cs}]/u.test(value);
}

// One private socket per invocation. Keep credentials out of argv, env, stdin and temp files.
export async function withAuth(t,env,invoke){
  if(t.password===undefined)return invoke(env);
  if(!validPassword(t.password))throw Object.assign(Error('Missing password'),{code:'SSH_CONFIG'});
  const win=process.platform==='win32';
  const dir=win?null:mkdtempSync('/tmp/haig-');
  const path=win?'\\\\.\\pipe\\haig-'+randomUUID():join(dir,'password');
  let sent=false;
  const server=createServer(socket=>{
    socket.on('error',()=>{});
    if(sent)return socket.destroy();
    sent=true;
    socket.end(t.password+'\n');
  });
  try{
    server.listen(path);
    await once(server,'listening');
    return await invoke({...env,SSH_ASKPASS:fileURLToPath(new URL('./askpass.mjs',import.meta.url)),
      SSH_ASKPASS_REQUIRE:'force',HAIG_ASKPASS_SOCKET:path,DISPLAY:':0',PATH:win?process.env.PATH:'/usr/local/bin:/usr/bin:/bin'});
  }finally{
    server.close();
    if(dir)rmdirSync(dir);
  }
}
const commands = Object.freeze({
  disk: 'LC_ALL=C df -Pk /',
  inodes: 'LC_ALL=C df -Pi /',
  memory: 'LC_ALL=C free -m',
  uptime: 'LC_ALL=C uptime',
  cpu: 'cat /proc/loadavg',
  failed: 'LC_ALL=C systemctl --failed --no-legend --no-pager --plain',
  service: 'LC_ALL=C systemctl show'
});
const validUnit = s => typeof s === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,110}\.service$/.test(s);
export function validProbes(probes={}) {
  if (!probes || typeof probes!=='object' || Array.isArray(probes)) return false;
  const entries=Object.entries(probes);
  return entries.length<=12 && entries.every(([name,args])=>
    /^[a-z][a-z0-9_]{0,30}$/.test(name) && !Object.hasOwn(commands,name) &&
    !['https','pilot','constructor'].includes(name) &&
    Array.isArray(args) && args.length>=1 && args.length<=16 &&
    args.every(a=>typeof a==='string' && /^[a-zA-Z0-9_./:=,+@%-]{1,128}$/.test(a)) &&
    /^[a-zA-Z0-9_/]/.test(args[0]));
}
export function validActions(s) {
  return validProbes(s.probes) && Array.isArray(s.actions) && (s.actions.length>0 || Object.keys(s.probes||{}).length>0) &&
    s.actions.every(a => typeof a === 'string' && Object.hasOwn(commands,a)) &&
    (s.actions.includes('service') ? validUnit(s.unit) : s.unit === undefined);
}
export function builtinCommand(s,action) {
  if(!s || !validActions(s) || !s.actions.includes(action)) throw Error('DENIED');
  return action==='service'
    ? commands.service+' '+s.unit+' --property=ActiveState,SubState,LoadState --no-pager'
    : commands[action];
}
export function sshArgs(t,action,dir='/config') {
  const s = t.ssh;
  if (!s || !validActions(s) || (!s.actions.includes(action) && !Object.hasOwn(s.probes||{},action))) throw Error('DENIED');
  const cmd = Object.hasOwn(s.probes||{},action) ? 'LC_ALL=C '+s.probes[action].join(' ')
    : builtinCommand(s,action);
  return connectionArgs(t,dir,t.id,cmd,true);
}
export function connectionArgs(t,dir,identity,cmd,noInput,identityPath=dir+'/'+identity+'.key') {
  const s=t.ssh;
  const known = dir.replaceAll('\\','/')+'/known_hosts';
  const password=t.password!==undefined;
  return [...(t.sourceDdns?['-4']:[]),'-F','none','-T',...(noInput?['-n']:[]),'-o',password?'BatchMode=no':'BatchMode=yes','-o','IdentitiesOnly=yes',
    '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile="'+known+'"',
    '-o','GlobalKnownHostsFile=none','-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes',
    '-o','IdentityAgent=none','-o','ForwardAgent=no','-o','ConnectTimeout=6',
    ...(password?['-o','PreferredAuthentications=password','-o','PubkeyAuthentication=no',
      '-o','NumberOfPasswordPrompts=1','-o','KbdInteractiveAuthentication=no']:
      ['-o','PreferredAuthentications=publickey','-i',identityPath]),
    '-p',String(s.port),s.user+'@'+s.host,cmd];
}
// Source DDNS and normal SSH deliberately use different, reserved wire formats.
export const SOURCE_PROOF_COMMAND='haig-ddns-proof-v2';
export const SOURCE_PROOF_FRAME='HAIG_DDNS_PROOF/2';
export const sourceProofToken=value=>typeof value==='string' && /^haig-proof-v2-[a-f0-9]{64}$/.test(value);
export const sshPending=()=>Object.assign(Error('SSH_DDNS_PENDING'),{code:'SSH_DDNS_PENDING'});
export const sshProofResponse=()=>Object.assign(Error('SSH_DDNS_PROTOCOL'),{code:'SSH_DDNS_PROTOCOL'});

function connectionLine(line=''){
  const c=line.trim().split(/[ \t]+/);
  const port=v=>/^[0-9]{1,5}$/.test(v)&&Number(v)>0&&Number(v)<=65535;
  return c.length===4 && isIPv4(c[0]) && port(c[1]) && isIPv4(c[2]) && port(c[3])?c:undefined;
}
export function parseSourceProof(stdout,port){
  const line=String(stdout).replaceAll('\r\n','\n').split('\n'),connection=connectionLine(line[1]);
  if(line.length!==4 || line[3]!=='' || line[0]!==SOURCE_PROOF_FRAME || !connection ||
    Number(connection[3])!==port || !sourceProofToken(line[2]))throw sshProofResponse();
  return {observed:connection[0],proof:line[2]};
}

// V2 tokens carry a private wire tag. Suppress the whole response, never return even stderr.
// Also recognize a legacy helper's two-line proof even on an already-disabled/recreated card.
export function containsSourceProof(...streams){
  for(const raw of streams){
    if(typeof raw!=='string')continue;
    if(/HAIG_DDNS_PROOF\/|haig-proof-v2-[a-f0-9]{64}/i.test(raw))return true;
    const rows=raw.split('\n');
    if(rows.some((line,i)=>connectionLine(line)&&/^[a-f0-9]{64}$/.test(rows[i+1]?.trim()||'')))return true;
  }
  return false;
}

export function prepareOrdinarySSH(target,command){
  if(!target.sourceDdns)return {command,extra:0};
  const id='HAIG_SSH_RESULT/2:'+randomBytes(16).toString('hex');
  const frame=id+':begin\n',tail='\n'+id+':exit:';
  const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
  // SSH's exit status describes the SSH channel only. After an ordinary command actually
  // returns, emit a separate nonce-bound application status. A candidate forced command,
  // truncated output or broken transport cannot synthesize a complete execution receipt.
  return {command:"printf '%s\\n' "+quote(frame.trimEnd())+"; /bin/sh -c "+quote(command)+
    '; haig_status=$?; printf '+quote('\n%s%d\n')+' '+quote(id+':exit:')+' "$haig_status"; exit 0',
    frame,tail,extra:256};
}
export function ordinaryResult(expected,stdout='',stderr='',transportExit=0){
  if(containsSourceProof(stdout,stderr))throw sshProofResponse();
  if(!expected.frame)return {stdout,stderr,exit:transportExit};
  const end=stdout.lastIndexOf(expected.tail);
  if(transportExit!==0||!stdout.startsWith(expected.frame)||end<expected.frame.length)throw sshProofResponse();
  const status=stdout.slice(end+expected.tail.length);
  const body=stdout.slice(expected.frame.length,end);
  if(!/^(?:0|[1-9][0-9]{0,2})\n(?![\s\S])/.test(status)||Number(status)>255||
    body.includes(expected.frame)||body.includes(expected.tail))throw sshProofResponse();
  return {stdout:body,stderr,exit:Number(status)};
}
export function sshApplicationFailure(result){
  // Only fully framed ordinary responses reach here, never a proof or a raw transport reply.
  const text=result.stdout.replace(/[^\x20-\x7e\n\t]/g,'').trim();
  return Object.assign(Error('SSH program returned nonzero'),{code:'SSH_APPLICATION',exit:result.exit,
    output:text.slice(0,4096),truncated:text.length>4096});
}
export function sshFailure(e) {
  if(['SSH_DDNS_PENDING','SSH_DDNS_PROTOCOL'].includes(e.code))return e.code;
  if(e.code==='SSH_APPLICATION')return 'SSH_REMOTE';
  if (e.code==='ERR_CHILD_PROCESS_STDIO_MAXBUFFER') return 'SSH_OUTPUT_LIMIT';
  if (e.killed || e.code==='ETIMEDOUT') return 'SSH_TIMEOUT';
  if (e.code==='ENOENT') return 'SSH_BINARY_MISSING';
  if (e.code==='SSH_FORMAT') return 'SSH_FORMAT';
  if (e.code==='SSH_CONFIG') return 'SSH_CONFIG';
  if (typeof e.code!=='number') return 'SSH_ERROR';
  if (e.code!==255) return 'SSH_REMOTE';
  const msg=String(e.stderr);
  if (/host key verification failed|host identification has changed|no matching host key/i.test(msg)) return 'SSH_HOST_KEY';
  if (/could not resolve hostname/i.test(msg)) return 'SSH_DNS';
  if (/timed out|timeout/i.test(msg)) return 'SSH_TIMEOUT';
  if (/bad permissions|load key|identity file .*not accessible|invalid format/i.test(msg)) return 'SSH_CONFIG';
  if (/permission denied|authentication failed/i.test(msg)) return 'SSH_AUTH';
  return 'SSH_CONNECT';
}
function invalid() { throw Object.assign(Error('Invalid diagnostic output'),{code:'SSH_FORMAT'}); }
export function analyzeSSH(action,raw) {
  if(containsSourceProof(raw))throw sshProofResponse();
  const text=raw.replace(/[^\x20-\x7e\n\t]/g,'').trim();
  const metrics={}, issues=[];
  if (action==='failed') {
    metrics.failedUnits=text ? text.split('\n').length : 0;
    if (text) issues.push('FAILED_UNITS');
  } else if (action==='disk' || action==='inodes') {
    const row=text.match(/\s(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+\/$/);
    if (!row) invalid();
    metrics.usedPercent=Number(row[4]);
    metrics[action==='disk'?'availableKiB':'freeInodes']=Number(row[3]);
    if (metrics.usedPercent>=90) issues.push(action==='disk'?'DISK_LOW':'INODES_LOW');
  } else if (action==='memory') {
    const row=text.match(/^Mem:\s+(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s*$/m);
    if (!row || !Number(row[1])) invalid();
    metrics.totalMiB=Number(row[1]);
    metrics.availableMiB=Number(row[2]);
    if (metrics.availableMiB < metrics.totalMiB/10) issues.push('MEMORY_LOW');
  } else if (action==='cpu' || action==='uptime') {
    const loads=action==='cpu' ? text : text.split(/load averages?:/).at(1)?.trim();
    const row=loads?.match(/^(\d+\.\d+),?\s+(\d+\.\d+),?\s+(\d+\.\d+)(?:\s|$)/);
    if (!row) invalid();
    metrics.loadAvg=row.slice(1).map(Number);
  } else if (action==='service') {
    for (const field of ['ActiveState','SubState','LoadState']) {
      const match=text.match(new RegExp('^'+field+'=([a-z-]+)$','m'));
      if (!match) invalid();
      metrics[field]=match[1];
    }
    if (metrics.ActiveState!=='active' || metrics.LoadState!=='loaded') issues.push('SERVICE_INACTIVE');
  } else invalid();
  return {output:text.slice(0,4096),truncated:text.length>4096,metrics,issues};
}

// Runtime paths come only from the process owner. Clients cannot supply them.
export async function runSSH(t,action,{dir='/config',timeout=14000}={}) {
  const args=sshArgs(t,action,dir);
  const expected=prepareOrdinarySSH(t,args.at(-1));args[args.length-1]=expected.command;
  try {
    if(t.password===undefined){
      const key=lstatSync(join(dir,t.id+'.key'));
      if(!key.isFile() || !key.size || (process.platform!=='win32' && (key.mode & 0o077)))throw Error();
    }
    const hosts=lstatSync(join(dir,'known_hosts'));
    if(!hosts.isFile() || !hosts.size) throw Error();
  } catch { throw Object.assign(Error('SSH configuration unavailable'),{code:'SSH_CONFIG'}); }
  const win=process.platform==='win32';
  const bin=win ? join(process.env.SystemRoot,'System32','OpenSSH','ssh.exe') : '/usr/bin/ssh';
  const env=win ? {ProgramData:process.env.ProgramData,SystemRoot:process.env.SystemRoot,USERPROFILE:process.env.USERPROFILE} :
    {PATH:'/usr/bin:/bin',LC_ALL:'C'};
  let result;
  try{result=await withAuth(t,env,auth=>exec(bin,args,{timeout,killSignal:'SIGKILL',maxBuffer:16384+expected.extra,env:auth,windowsHide:true}))}
  catch(e){
    if(containsSourceProof(e.stdout,e.stderr)||expected.frame&&(e.stdout?.startsWith(expected.frame)||
      Number.isInteger(e.code)&&e.code>0&&e.code<255))throw sshProofResponse();
    throw e;
  }
  const reply=ordinaryResult(expected,result.stdout,result.stderr);
  if(reply.exit!==0)throw sshApplicationFailure(reply);
  const {stdout}=reply;
  if (Object.hasOwn(t.ssh.probes||{},action)) {
    const output=stdout.replace(/[^\x20-\x7e\n\t]/g,'').trim();
    return {output:output.slice(0,4096),truncated:output.length>4096,issues:[]};
  }
  return analyzeSSH(action,stdout);
}
