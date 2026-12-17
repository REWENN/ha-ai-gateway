import { readFileSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { request } from 'node:https';
import { pathToFileURL } from 'node:url';

const exec = promisify(execFile);
const allowed = {
  disk: 'LC_ALL=C df -Pk /',
  memory: 'LC_ALL=C free -m',
  uptime: 'LC_ALL=C uptime',
  failed: 'LC_ALL=C systemctl --failed --no-legend --no-pager --plain'
};
const validName = x => typeof x === 'string' && /^[a-z][a-z0-9_-]{0,39}$/.test(x);
function validHost(host) {
  return typeof host === 'string' && host.length <= 253 &&
    host.split('.').every(p => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p));
}
function check(condition, code = 'INVALID_CONFIG') {
  if (!condition) throw new Error(code);
}
export function parseConfig(raw) {
  check(Array.isArray(raw?.targets) && raw.targets.length <= 32);
  check(raw.agent_enabled === undefined || typeof raw.agent_enabled === 'boolean');
  check(Object.keys(raw).every(k=>['targets','agent_enabled'].includes(k)));
  const items = new Map();
  for (const t of raw.targets) {
    check(validName(t?.id) && !items.has(t.id));
    check(Object.keys(t).every(k=>['id','pilot','https','ssh'].includes(k)));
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
      check(t.ssh && Object.keys(t.ssh).every(k=>['host','port','user','actions'].includes(k)));
      check(validHost(t.ssh?.host) && validName(t.ssh.user) &&
        Number.isInteger(t.ssh.port) && t.ssh.port > 0 && t.ssh.port <= 65535);
      check(Array.isArray(t.ssh.actions) && t.ssh.actions.length > 0 &&
        t.ssh.actions.every(a => typeof a === 'string' && Object.hasOwn(allowed,a)));
      actions.push(...new Set(t.ssh.actions));
    }
    check(actions.length > 0);
    items.set(t.id, { ...t, actions });
  }
  return items;
}
export function catalog(items) {
  return Array.from(items.values(), ({id,actions}) => ({id,actions}));
}
export function sshArgs(t, action) {
  check(t.ssh?.actions.includes(action) && Object.hasOwn(allowed,action), 'DENIED');
  return ['-F','/dev/null','-T','-n','-o','BatchMode=yes','-o','IdentitiesOnly=yes',
    '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile=/config/known_hosts',
    '-o','GlobalKnownHostsFile=/dev/null','-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes',
    '-o','ForwardAgent=no','-o','ConnectTimeout=6','-o','PreferredAuthentications=publickey',
    '-i','/config/'+t.id+'.key','-p',String(t.ssh.port),
    t.ssh.user+'@'+t.ssh.host,allowed[action]];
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
export function probe(host) {
  return new Promise(resolve => {
    const start = performance.now();
    const times = {};
    const elapsed = () => performance.now()-start;
    const req = request({hostname:host, path:'/', method:'HEAD', agent:false,
      signal:AbortSignal.timeout(8000), rejectUnauthorized:true,
      headers:{'User-Agent':'HA-AI-Gateway/0.1'}}, res => {
        times.headers = elapsed();
        const cert = res.socket.getPeerCertificate();
        const expiry = Date.parse(cert.valid_to);
        const days = Number.isFinite(expiry) ? Math.floor((expiry-Date.now())/86400000) : null;
        const {phases,issues} = timingReport(times);
        if (res.statusCode < 200 || res.statusCode >= 400) issues.push('HTTP_'+res.statusCode);
        if (days === null || days < 14) issues.push('TLS_RENEWAL');
        res.resume();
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
async function run(t,action) {
  if (action === 'pilot') return pilot(t.pilot);
  if (action === 'https') {
    const sites = await Promise.all(t.https.map(probe));
    return {sites,issues:sites.flatMap(s=>s.issues.map(i=>s.host+' '+i))};
  }
  const {stdout} = await exec('/usr/bin/ssh',sshArgs(t,action),
    {timeout:14000,killSignal:'SIGKILL',maxBuffer:16384,env:{PATH:'/usr/bin:/bin',LC_ALL:'C'}});
  const output = stdout.replace(/[^\x20-\x7e\n\t]/g,'').trim().slice(0,4096);
  return {output,issues:action === 'failed' && output ? ['FAILED_UNITS'] : []};
}
export function gateway(items, audit, perform = run) {
  const running = new Set();
  return async (id,action,source='cli') => {
    const t = items.get(id);
    const started = Date.now();
    const log = {request:randomUUID(),at:new Date(started).toISOString(),source,
      id:t?.id ?? '?',action:t?.actions.includes(action) ? action : '?'};
    let data;
    if (!t || !t.actions.includes(action)) log.state = 'denied';
    else if (running.has(id) || running.size >= 4) log.state = 'busy';
    else {
      running.add(id);
      try {
        data = await perform(t,action);
        log.state = data.issues.length ? 'warning' : 'ok';
      } catch(e) {
        log.state = 'error';
        const code = ['STALE_REPORT','PILOT_UNAVAILABLE','INVALID_REPORT'].includes(e.message)
          ? e.message : e.killed || e.name === 'TimeoutError' ? 'TIMEOUT'
          : e.code === 'ENOENT' ? 'SSH_BINARY_MISSING' : action === 'pilot' ? 'PILOT_ERROR' : 'SSH_ERROR';
        data = {issues:[code]};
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
