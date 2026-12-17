import { changes,remote } from './changes.mjs';
import http from 'node:http';
import https from 'node:https';
import { existsSync, readFileSync as read } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseConfig, catalog, gateway, run, diagnostics } from './gateway.mjs';

export function makeHandler(items, execute, source, allowed, page, requests) {
  return async (req,res) => {
    res.setHeader('Cache-Control','no-store');
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'");
    const send = (status,obj) => {
      const body=JSON.stringify(obj);
      res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Content-Length':Buffer.byteLength(body)});
      res.end(body);
    };
    if (!allowed(req)) return send(403,{error:'forbidden'});
    if (requests && req.url.startsWith('/v1/requests'))return requests(req,source,send);
    if (page && req.method==='GET' && req.url==='/') {
      res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});
      return res.end(page);
    }
    if (req.method==='GET' && req.url==='/v1/targets') return send(200,catalog(items));
    const match = /^\/v1\/check\/([a-z][a-z0-9_-]{0,39})\/([a-z][a-z0-9_]{0,30})$/.exec(req.url);
    if (!match) return send(404,{error:'not_found'});
    if (req.method!=='POST' || req.headers['x-gateway-request']!=='1' ||
        req.headers['transfer-encoding'] || Number(req.headers['content-length'] || 0)!==0)
      return send(400,{error:'empty_post_required'});
    try {
      const r = await execute(match[1],match[2],source);
      send(({denied:403,busy:429,error:502})[r.state] ?? 200,r);
    } catch { send(500,{error:'internal'}); }
  };
}
export function mcpHandler(items,ids,execute,log,requests,changeIds=[]) {
  const visible = new Map(ids.map(id=>[id,{id,actions:diagnostics(items.get(id)),
    changes:changeIds.includes(id)?items.get(id).changes:undefined}]));
  async function check(id,action) {
    if (!visible.get(id)?.actions.includes(action)) {
      log({source:'mcp',at:new Date().toISOString(),state:'denied'});
      return {state:'denied'};
    }
    const {data,...result} = await execute(id,action,'mcp');
    const unit = action==='service' ? items.get(id).ssh.unit : undefined;
    const uptime = action==='uptime' ? data?.output?.match(/\bup\s+([0-9a-z: ,]+?),\s+\d+ users?\b/)?.[1] : undefined;
    return {...result,data:{unit,uptime,metrics:data?.metrics,sites:data?.sites,issues:data?.issues}};
  }
  return makeHandler(visible,check,'mcp',r=>r.socket.authorized,null,changeIds.length?requests:null);
}
export function build(raw,dir='/config',log=record=>console.log(JSON.stringify(record))) {
  const items = parseConfig(raw);
  const execute = gateway(items,log,(t,a)=>run(t,a,dir));
  const changeIds=raw.mcp_changes ?? [];
  const fullKey=changeIds.length && existsSync(dir+'/full.key') ? read(dir+'/full.key','utf8').trim() : undefined;
  const requests=changes(items,raw.approver_id,(t,p)=>remote(t,dir,p),log,Date.now,changeIds,fullKey);
  const page = read(new URL('./index.html',import.meta.url));
  const ingress = http.createServer({headersTimeout:5000,requestTimeout:10000},
    makeHandler(items,execute,'ingress',r=>r.socket.remoteAddress==='172.30.32.2',page,requests));
  const listenTLS = (trust,handler)=>https.createServer({
    cert:read(dir+'/server.crt'),key:read(dir+'/server.key'),ca:read(dir+'/'+trust),
    requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',handshakeTimeout:6000,
    headersTimeout:5000,requestTimeout:10000
  },handler);
  const agent = raw.agent_enabled === true ? listenTLS('client-ca.crt',
    makeHandler(items,execute,'agent',r=>r.socket.authorized,null,requests)) : null;
  const mcp = raw.mcp_targets?.length ? listenTLS('mcp-client.crt',
    mcpHandler(items,raw.mcp_targets,execute,log,requests,changeIds)) : null;
  return {ingress,agent,mcp};
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const raw = JSON.parse(read('/config/targets.json','utf8'));
    const {ingress,agent,mcp} = build(raw);
    ingress.listen(8099,'0.0.0.0');
    agent?.listen(8443,'0.0.0.0');
    mcp?.listen(8444,'0.0.0.0');
    console.log('HA AI Gateway ready. Agent mTLS: '+Boolean(agent)+'. MCP mTLS: '+Boolean(mcp));
  } catch { console.error('Check /config/targets.json and TLS files.'); process.exitCode=1; }
}
