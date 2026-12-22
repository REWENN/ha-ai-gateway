import { readFileSync } from 'node:fs';
import { validActions, runSSH, sshFailure } from './ssh.mjs';
export { sshArgs } from './ssh.mjs';
import { createHash, randomUUID } from 'node:crypto';
import { request } from 'node:https';
import { pathToFileURL } from 'node:url';

const validName = x => typeof x === 'string' && /^[a-z][a-z0-9_-]{0,39}$/.test(x);
function validHost(host) {
  return typeof host === 'string' && host.length <= 253 &&
    host.split('.').every(p => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p));
}
function check(condition, code = 'INVALID_CONFIG') {
  if (!condition) throw new Error(code);
}
export function parseConfig(raw) {
  check(Array.isArray(raw?.targets));
  check(raw.agent_enabled === undefined || typeof raw.agent_enabled === 'boolean');
  check(Object.keys(raw).every(k=>['targets','agent_enabled','approver_id','mcp_targets','mcp_changes'].includes(k)));
  check(raw.approver_id===undefined || (typeof raw.approver_id==='string' && /^[a-f0-9]{32}$/.test(raw.approver_id)));
  const items = new Map();
  for (const t of raw.targets) {
    check(validName(t?.id) && !items.has(t.id));
    check(Object.keys(t).every(k=>['id','pilot','https','ssh','changes'].includes(k)));
    const actions = [];
    if (t.https !== undefined) {
      check(Array.isArray(t.https) && t.https.length > 0 && t.https.length <= 8 &&
        t.https.every(validHost) && new Set(t.https).size === t.https.length);
      actions.push('https');
    }
    if (t.pilot !== undefined) {
      check(typeof t.pilot === 'string' && /^[a-z0-9][a-z0-9-]{0,62}$/.test(t.pilot));
      actions.push('pilot');
    }
    if (t.ssh !== undefined) {
      check(t.ssh && Object.keys(t.ssh).every(k=>['host','port','user','actions','unit','probes'].includes(k)));
      check(validHost(t.ssh?.host) && validName(t.ssh.user) &&
        Number.isInteger(t.ssh.port) && t.ssh.port > 0 && t.ssh.port <= 65535);
      check(validActions(t.ssh));
      actions.push(...new Set(t.ssh.actions),...Object.keys(t.ssh.probes||{}));
    }
    if(t.changes!==undefined){
      check(raw.approver_id && t.ssh && t.changes && Object.keys(t.changes).every(k=>['commands','files'].includes(k)));
      for(const names of [t.changes.files,t.changes.commands]) check(Array.isArray(names) && names.length<=16 && names.every(validName));
    }
    check(actions.length > 0);
    items.set(t.id, { ...t, actions });
  }
  if (raw.mcp_targets !== undefined) {
    const ids = raw.mcp_targets;
    check(Array.isArray(ids) && new Set(ids).size === ids.length &&
      ids.every(id=>items.has(id) && diagnostics(items.get(id)).length));
  }
  if (raw.mcp_changes !== undefined) {
    const ids = raw.mcp_changes, published = new Set(raw.mcp_targets);
    check(Array.isArray(ids) && new Set(ids).size === ids.length &&
      ids.every(id=>published.has(id) && items.get(id)?.changes));
  }
  return items;
}
// Only built-in diagnostics. Custom probes may return private data or have side effects.
export function diagnostics(t) {
  if(t.type==='keenetic')return t.actions;
  if(t.type==='native')return ['state'];
  return [...(t.ssh?.actions ?? []), ...(t.https ? ['https'] : [])];
}
export function catalog(items) {
  return Array.from(items.values(), ({id,actions,changes,label,type,mode,group}) => ({
    id,actions,...(type==='keenetic'&&changes?{cli:{kind:'router',name:'cli',text:'One KeeneticOS CLI line. Use request for approval or execute only with direct=true. Never repeat automatically.'}}:{}),...(group?{group}:{}),...(changes?{changes}:{}),...(label?{label,type,mode}:{})
  }));
}
const CATALOG_FILTERS=['name','type','room','id'];
export const CATALOG_PAGE_MAX=20;
const catalogType=t=>t.type??(t.ssh?'ssh':t.https?'https':t.pilot?'pilot':'other');
export function catalogPage(items,params,revision=''){
  const validId=/^[a-z][a-z0-9_-]{0,39}$/;
  const fields=[...CATALOG_FILTERS,'cursor','limit'];
  if([...params.keys()].some(k=>!fields.includes(k)||params.getAll(k).length!==1))throw Error('INVALID_CATALOG_FILTER');
  const limit=params.has('limit')?Number(params.get('limit')):10;
  if((params.has('limit')&&!/^\d{1,2}$/.test(params.get('limit')))||!Number.isInteger(limit)||limit<1||limit>CATALOG_PAGE_MAX)
    throw Error('INVALID_CATALOG_FILTER');
  const normalize=x=>x.normalize('NFKC').toLowerCase().trim();
  const filters=Object.fromEntries(CATALOG_FILTERS.map(k=>{
    const v=params.get(k)??'';
    if(params.has(k)&&(!v.trim()||v.length>100||/[\p{Cc}\p{Cf}\p{Cs}]/u.test(v)||k==='id'&&!validId.test(v)))
      throw Error('INVALID_CATALOG_FILTER');
    return [k,normalize(v)];
  }));
  const signature=createHash('sha256').update(JSON.stringify([revision,filters])).digest('hex').slice(0,20);
  let after='';
  if(params.has('cursor')){
    const match=/^([a-f0-9]{20})\.([a-z][a-z0-9_-]{0,39})$/.exec(params.get('cursor'));
    if(!match||match[1]!==signature)throw Error('INVALID_CATALOG_CURSOR');
    after=match[2];
  }
  const suitable=t=>{
    const part=(x,q)=>typeof x==='string'&&normalize(x).includes(q);
    const kind=catalogType(t);
    // The verified original name is a search alias, not a catalog response field.
    return (!filters.id||t.id===filters.id)&&(!filters.type||kind===filters.type)&&
      (!filters.name||[t.label,t.id,t.group_label,t.entity_label,t.entity_original_name].some(x=>part(x,filters.name)))&&
      (!filters.room||part(t.room,filters.room));
  };
  const page=[];
  for(const id of [...items.keys()].sort()){
    if(id<=after)continue;
    const t=items.get(id);
    if(!suitable(t))continue;
    page.push(t);
    if(page.length>limit)break;
  }
  const more=page.length>limit;
  if(more)page.pop();
  return {protocol:1,targets:catalog(new Map(page.map(t=>[t.id,t]))).map((row,i)=>{
    const t=page[i];
    return {...row,label:row.label??row.id,type:catalogType(t),
      ...(typeof t.room==='string'&&t.room.length<=100?{room:t.room}:{}),
      ...(typeof t.entity_label==='string'&&t.entity_label.length<=100?{entity_label:t.entity_label}:{})};
  }),next_cursor:more?signature+'.'+page.at(-1).id:null};
}
export function analyzePilot(data, now = Date.now()) {
  const age = now - Date.parse(data?.checked_utc);
  check(Number.isFinite(age) && age >= -60000 && age <= 120000, 'STALE_REPORT');
  check(typeof data?.ssh?.ok === 'boolean', 'INVALID_REPORT');
  const {ok,caddy,updates_cached,index_timestamp} = data.ssh;
  const count = /^\d{1,7}$/.test(String(updates_cached)) ? Number(updates_cached) : null;
  const hours = (now - Date.parse(index_timestamp)) / 3600000;
  const aptAgeHours = Number.isFinite(hours) && hours >= 0 ? Math.round(hours*10)/10 : null;
  const issues = [];
  if (!ok) issues.push('SSH_FAILED');
  if (caddy !== 'active') issues.push('CADDY_NOT_ACTIVE');
  if (!ok || count === null || aptAgeHours === null || hours > 24) issues.push('APT_CACHE_UNCERTAIN');
  if (ok && count > 0) issues.push('UPDATES_IN_CACHE');
  return {issues, checkedAt:new Date(data.checked_utc).toISOString(), ssh:ok,
    caddy: ['active','inactive','failed','activating'].includes(caddy) ? caddy : 'unknown',
    updatesCached:ok ? count : null, aptAgeHours};
}
async function pilot(name) {
  const r = await fetch('http://'+name+':8099/internal/status',
    {redirect:'error',signal:AbortSignal.timeout(25000)});
  check(r.ok, 'PILOT_UNAVAILABLE');
  let buf = Buffer.alloc(0);
  for await (const chunk of r.body) {
    check(buf.length+chunk.length <= 32768,'INVALID_REPORT');
    buf = Buffer.concat([buf,chunk]);
  }
  return analyzePilot(JSON.parse(buf.toString()));
}
export function timingReport(times) {
  const phases = {};
  const issues = [];
  let prev = 0;
  for (const phase of ['lookup','tcp','tls','headers']) {
    if (!Number.isFinite(times[phase])) continue;
    const duration = Math.max(0, Math.round(times[phase] - prev));
    phases[phase] = duration;
    if (duration >= 1500) issues.push('SLOW_'+phase.toUpperCase());
    prev = times[phase];
  }
  return {phases,issues};
}
export function probe(host,api) {
  return new Promise(resolve => {
    const start = performance.now();
    const times = {};
    const elapsed = () => performance.now()-start;
    const headers={'User-Agent':'HA-AI-Gateway/0.6'};
    if(api?.auth==='basic')headers.Authorization='Basic '+Buffer.from(api.user+':'+api.secret).toString('base64');
    if(api?.auth==='bearer')headers.Authorization='Bearer '+api.secret;
    const req = request({hostname:host,port:api?.port??443,path:api?.path??'/', method:api?'GET':'HEAD', agent:false,
      signal:AbortSignal.timeout(8000), rejectUnauthorized:true,
      headers}, res => {
        times.headers = elapsed();
        const cert = res.socket.getPeerCertificate();
        const expiry = Date.parse(cert.valid_to);
        const days = Number.isFinite(expiry) ? Math.floor((expiry-Date.now())/86400000) : null;
        const {phases,issues} = timingReport(times);
        if (res.statusCode < 200 || res.statusCode >= (api?300:400)) issues.push('HTTP_'+res.statusCode);
        if (days === null || days < 14) issues.push('TLS_RENEWAL');
        res.destroy();
        resolve({host,ms:Math.round(times.headers),phases,http:res.statusCode,days,
          expires:days === null ? null : new Date(expiry).toISOString(),issues});
    });
    req.once('socket',sock=>{
      sock.once('lookup',()=>{times.lookup=elapsed()});
      sock.once('connect',()=>{times.tcp=elapsed()});
      sock.once('secureConnect',()=>{times.tls=elapsed()});
    });
    req.on('error', e => {
      const {phases,issues} = timingReport(times);
      issues.push(e.code || 'CONNECTION_ERROR');
      resolve({host,ms:Math.round(elapsed()),phases,issues});
    });
    req.end();
  });
}
export async function run(t,action,dir='/config') {
  if (action === 'pilot') return pilot(t.pilot);
  if (action === 'https') {
    const sites = await Promise.all(t.https.map(host=>probe(host,t.api)));
    return {sites,issues:sites.flatMap(s=>s.issues.map(i=>s.host+' '+i))};
  }
  return runSSH(t,action,{dir});
}
export function gateway(items, audit, perform = run) {
  const running = new Set();
  return async (id,action,source='cli') => {
    const t = items.get(id);
    const started = Date.now();
    const log = {request:randomUUID(),at:new Date(started).toISOString(),source,
      id:t?.id ?? '?',action:t?.actions.includes(action) ? action : '?'};
    let data;
    if (!t || t.router&&source!=='mcp'&&source!=='ingress' || !t.actions.includes(action)) log.state = 'denied';
    else if (running.has(id) || running.size >= 4) log.state = 'busy';
    else {
      running.add(id);
      try {
        data = await perform(t,action);
        log.state = data.issues.length ? 'warning' : 'ok';
      } catch(e) {
        log.state = 'error';
        const code = t.router ? (/^ROUTER_[A-Z_]+$/.test(e.message)?e.message:'ROUTER_PROTOCOL')
          : t.ssh && action!=='https' && action!=='pilot' ? sshFailure(e)
          : ['STALE_REPORT','PILOT_UNAVAILABLE','INVALID_REPORT'].includes(e.message)
          ? e.message : e.name === 'TimeoutError' ? 'TIMEOUT' : action === 'pilot' ? 'PILOT_ERROR' : 'HTTPS_ERROR';
        data = {issues:[code],...(e.code==='SSH_APPLICATION'?{exit:e.exit,output:e.output,truncated:e.truncated}:{})};
      } finally { running.delete(id); }
    }
    log.ms = Date.now()-started;
    audit({...log});
    return {...log,data};
  };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [file,id,action,...extra] = process.argv.slice(2);
    const items = parseConfig(JSON.parse(readFileSync(file,'utf8')));
    if (!id) console.log(JSON.stringify(catalog(items)));
    else {
      check(!extra.length);
      const result = await gateway(items,()=>{})(id,action);
      console.log(JSON.stringify(result));
      process.exitCode = {ok:0,warning:1,error:2,denied:3,busy:4}[result.state];
    }
  } catch { console.error('Usage: node gateway.mjs targets.json [id action]'); process.exitCode=2; }
}
