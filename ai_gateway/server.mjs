import {pages,language,panelPath} from './language.mjs';
import {startManaged} from './setup.mjs';
import { changes,remote } from './changes.mjs';
import {keeneticClient} from './keenetic.mjs';
import {devices} from './devices.mjs';
import {bridge} from './bridge.mjs';
import http from 'node:http';
import https from 'node:https';
import { existsSync, readFileSync as read } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseConfig, catalog, catalogPage, CATALOG_PAGE_MAX, gateway, run, diagnostics } from './gateway.mjs';

export function makeHandler(items, execute, source, allowed, page, requests,registry,link) {
  const localized=page?pages(page):null;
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
    if(registry && source==='ingress' && req.url.startsWith('/v1/ha-registry'))return registry.inventory(req,send);
    if(registry && source==='ingress' && ['/v1/devices','/v1/devices/status','/v1/devices/history'].includes(req.url))return registry.handler(req,send);
    if(registry && source==='mcp' && req.url==='/v1/home' && req.method==='GET')return send(200,{mode:registry.home,revision:registry.homeRevision});
    if(link && source==='mcp' && req.url==='/v1/bridge')return link.handler(req,send);
    if (requests && req.url.startsWith('/v1/requests'))return requests(req,source,send);
    if (page && req.method==='GET' && panelPath(req.url)) {
      res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});
      return res.end(localized[language(req)]);
    }
    const restricted=source==='ingress' && registry && !registry.owns(req);
    const capabilities=rows=>{
      if(source==='mcp' && registry)for(const row of rows){
        const access=registry.shell.info(row.id);
        if(row.mode==='full')row.mode='direct';
        if(access)Object.assign(row,{base_mode:row.mode,mode:'shell',...access});
      }
      return rows;
    };
    if (req.method==='GET' && (req.url==='/v1/catalog'||req.url.startsWith('/v1/catalog?'))) {
      if(source!=='mcp')return send(404,{error:'not_found'});
      if(req.url.length>4096)return send(400,{error:'INVALID_CATALOG_FILTER'});
      try{
        const page=catalogPage(items,new URL(req.url,'http://localhost').searchParams,registry?.catalogRevision);
        capabilities(page.targets);
        if(Buffer.byteLength(JSON.stringify(page))>65536)return send(413,{error:'catalog_page_too_large',message:'Request a smaller limit.'});
        return send(200,page);
      }catch(e){return send(400,e.message==='INVALID_CATALOG_CURSOR'?
        {error:e.message,message:'The catalog or filters changed; start at the first page.'}:
        {error:'INVALID_CATALOG_FILTER'})}
    }
    if (req.method==='GET' && req.url==='/v1/targets') {
      const upgrade={error:'catalog_upgrade_required',message:'Update the Home Assistant integration to search the paginated catalog. Known target IDs still work.'};
      if(source==='mcp'&&items.size>CATALOG_PAGE_MAX)return send(409,upgrade);
      const rows=capabilities(catalog(restricted?registry.legacy:items));
      if(source==='mcp'&&Buffer.byteLength(JSON.stringify(rows))>65536)return send(409,upgrade);
      return send(200,rows);
    }
    const match = /^\/v1\/check\/([a-z][a-z0-9_-]{0,39})\/([a-z][a-z0-9_]{0,30})$/.exec(req.url);
    if (!match) return send(404,{error:'not_found'});
    if (req.method!=='POST' || req.headers['x-gateway-request']!=='1' ||
        req.headers['transfer-encoding'] || Number(req.headers['content-length'] || 0)!==0)
      return send(400,{error:'empty_post_required'});
    try {
      if((source==='agent' && !items.has(match[1])) || (restricted && !registry.legacy.has(match[1])))
        return send(403,{state:'denied'});
      const session=req.headers['x-gateway-session'];
      if(session!==undefined){
        if(source!=='ingress'||!registry?.owns(req))return send(403,{state:'denied'});
        try{
          const result=await registry.shell.check(match[1],match[2],session);
          return send(result.state==='error'?502:200,result);
        }catch(e){
          if(e.status===429)return send(429,{state:'busy'});
          if(e.status===403)return send(403,{state:'denied',data:{issues:['SESSION_DENIED']}});
          return send(500,{state:'error',data:{issues:['SSH_ERROR']}});
        }
      }
      const r = await execute(match[1],match[2],source);
      send(({denied:403,busy:429,error:502})[r.state] ?? 200,r);
    } catch { send(500,{error:'internal'}); }
  };
}
export function mcpHandler(items,ids,execute,log,requests,changeIds=[],registry,link) {
  const visible = registry?.visible ?? new Map(ids.map(id=>[id,{id,label:items.get(id).label,type:items.get(id).type,ssh:items.get(id).ssh,https:items.get(id).https,pilot:items.get(id).pilot,actions:diagnostics(items.get(id)),
    changes:changeIds.includes(id)?items.get(id).changes:undefined}]));
  async function check(id,action) {
    if (!visible.get(id)?.actions.includes(action)) {
      log({source:'mcp',at:new Date().toISOString(),state:'denied'});
      return {state:'denied'};
    }
    const unit = action==='service' ? items.get(id).ssh.unit : undefined;
    const {data,...result} = await execute(id,action,'mcp');
    const uptime = action==='uptime' && result.state!=='error' ? data?.output?.match(/\bup\s+([0-9a-z: ,]+?),\s+\d+ users?\b/)?.[1] : undefined;
    return {...result,data:{unit,uptime,exit:data?.exit,metrics:data?.metrics,sites:data?.sites,issues:data?.issues}};
  }
  return makeHandler(visible,check,'mcp',r=>r.socket.authorized,null,registry||changeIds.length?requests:null,registry,link);
}
export function build(raw,dir='/config',log=record=>console.log(JSON.stringify(record)),root,pair,allowIngress) {
  const items = parseConfig(raw);
  const fullKey=pair?.full??(existsSync(dir+'/full.key') ? read(dir+'/full.key','utf8').trim() : undefined);
  let registry;
  const link=bridge(items,fullKey,()=>registry?.disconnect(),()=>registry?.restore());
  registry=root?devices(raw,items,root,log,link.status,link.registry,dir,{},fullKey):null;
  const routers=keeneticClient();
  const current=t=>items.get(t.id)?.revision===t.revision && registry.visible.has(t.id);
  const execute = gateway(items,log,(t,a)=>{
    if(t.router)return routers.check(t,a,()=>current(t));
    if(t.ssh && a!=='https' && a!=='pilot')registry?.sourceDDNS.guard(t);
    return t.entity?link.run(t):run(t,a,t.keyDir??dir);
  });
  const changeIds=registry?.changeIds ?? raw.mcp_changes ?? [];
  const requests=changes(items,raw.approver_id,(t,p)=>{
    if(t.router)return routers.execute(t,p.text,()=>current(t));
    if(t.ssh)registry?.sourceDDNS.guard(t);
    return t.entity?link.operation(t,p):remote(t,t.keyDir??dir,p);
  },log,Date.now,changeIds,fullKey,registry?.shell,registry?{
    allowed:revision=>registry.home==='approval' && registry.homeRevision===revision,
    dispatch:(job,valid)=>link.admin(job,valid)
  }:undefined);
  const [deviceUI,deviceScript]=read(new URL('./devices.html',import.meta.url),'utf8').split('<script>');
  const page = read(new URL('./index.html',import.meta.url),'utf8')
    .replace('<!-- SETUP -->',pair?'<p style="margin-top:32px"><a style="color:#85efcf" href="./setup">Повторное сопряжение с HA</a></p>':'')
    .replace('<!-- DEVICES -->',()=>deviceUI).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+deviceScript);
  const ingress = http.createServer({headersTimeout:5000,requestTimeout:10000},
    makeHandler(items,execute,'ingress',allowIngress??(r=>r.socket.remoteAddress==='172.30.32.2'),page,requests,registry));
  const listenTLS = (trust,handler)=>https.createServer({
    cert:pair?.cert??read(dir+'/server.crt'),key:pair?.key??read(dir+'/server.key'),ca:pair?.client??read(dir+'/'+trust),
    requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3',handshakeTimeout:6000,
    headersTimeout:5000,requestTimeout:10000
  },handler);
  const agent = raw.agent_enabled === true ? listenTLS('client-ca.crt',
    makeHandler(registry?.legacy??items,execute,'agent',r=>r.socket.authorized,null,requests)) : null;
  const mcp = pair || raw.mcp_targets?.length || (registry && existsSync(dir+'/mcp-client.crt')) ? listenTLS('mcp-client.crt',
    mcpHandler(items,raw.mcp_targets??[],execute,log,requests,changeIds,registry,link)) : null;
  // The paired setup dispatches Ingress internally and listens only on mcp; legacy may listen on either.
  for(const s of [ingress,mcp].filter(Boolean)){
    s.once('listening',()=>registry?.sourceDDNS.start());
    s.once('close',()=>registry?.sourceDDNS.stop());
  }
  return {ingress,agent,mcp,registry};
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if(!existsSync('/config/targets.json')){
      startManaged(build);
      console.log('HA AI Gateway 0.12.0 • Ingress ready');
    }else{
    const raw = JSON.parse(read('/config/targets.json','utf8'));
    const {ingress,agent,mcp} = build(raw,'/config',undefined,'/data/haig-devices');
    ingress.listen(8099,'0.0.0.0');
    agent?.listen(8443,'0.0.0.0');
    mcp?.listen(8444,'0.0.0.0');
    console.log('HA AI Gateway ready. Agent mTLS: '+Boolean(agent)+'. MCP mTLS: '+Boolean(mcp));
    }
  } catch { console.error('Check app hostname, storage, targets.json and TLS files.'); process.exitCode=1; }
}
