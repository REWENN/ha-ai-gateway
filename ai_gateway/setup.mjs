// Enrollment is available only through the administrator's Ingress page.
import {pages,language,panelPath,setupPath} from './language.mjs';
import {execFileSync} from 'node:child_process';
import {randomBytes,timingSafeEqual,X509Certificate} from 'node:crypto';
import {existsSync,readFileSync,writeFileSync,renameSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir,hostname} from 'node:os';
import {join} from 'node:path';
import http from 'node:http';
import https from 'node:https';

const read=file=>readFileSync(file,'utf8');
const hostPattern=/^(local|[a-f0-9]{8})-ai-gateway$/;
function identity(host){
  const tmp=mkdtempSync(join(tmpdir(),'haig-'));
  try{
    execFileSync('/usr/bin/openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
      '-noenc','-days','730','-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host,
      '-addext','extendedKeyUsage=serverAuth','-addext','basicConstraints=critical,CA:FALSE',
      '-keyout',join(tmp,'key'),'-out',join(tmp,'cert')],{timeout:10000,stdio:'ignore'});
    return {cert:read(join(tmp,'cert')),key:read(join(tmp,'key'))};
  }finally{rmSync(tmp,{recursive:true,force:true})}
}

export function pairing(file,host,generate=identity,now=Date.now){
  if(!hostPattern.test(host))throw Error('Invalid app hostname');
  let config=existsSync(file)?JSON.parse(read(file)):null;
  let pending;
  function issue(owner){
    if(!/^[a-f0-9]{32}$/.test(owner)||config&&config.owner!==owner)throw Error('Owner only');
    const tls=generate(host);
    const pin=new X509Certificate(tls.cert).fingerprint256.replaceAll(':','').toLowerCase();
    const token=randomBytes(24).toString('hex');
    pending={owner,tls,token,expires:now()+300000};
    return {tls,code:[host,pin,token].join('.')};
  }
  function consume(body){
    if(!pending||now()>=pending.expires||typeof body?.token!=='string'||
      !/^[a-f0-9]{48}$/.test(body.token)||!timingSafeEqual(Buffer.from(body.token),Buffer.from(pending.token))||
      typeof body.full!=='string'||!/^[a-f0-9]{64}$/.test(body.full))throw Error('Denied');
    const client=new X509Certificate(body.client);
    if(client.ca||!client.verify(client.publicKey)||!client.keyUsage?.includes('1.3.6.1.5.5.7.3.2'))throw Error('Invalid client');
    const next={owner:pending.owner,...pending.tls,client:client.toString(),full:body.full};
    writeFileSync(file+'.tmp',JSON.stringify(next),{mode:0o600,flush:true});
    renameSync(file+'.tmp',file);
    pending=null;config=next;
    return next;
  }
  return {issue,consume,get config(){return config}};
}

export function startManaged(build,root='/data',host=hostname(),options={}){
  const state=pairing(join(root,'pair.json'),host,options.identity);
  const allow=options.allow??(req=>req.socket.remoteAddress==='172.30.32.2');
  const bind=options.bind??'0.0.0.0';
  let active,server,timer;
  function activate(pair){
    const old=active;
    old?.registry.shell.closeAll();
    old?.registry.sourceDDNS.stop();
    old?.mcp.close();
    old?.mcp.closeAllConnections();
    active=build({targets:[],approver_id:pair.owner},'/config',undefined,join(root,'haig-devices'),pair,allow);
    active.mcp.listen(options.mcpPort??8444,bind);
  }
  if(state.config)activate(state.config);
  function closePair(){
    clearTimeout(timer);
    server?.close();
    server?.closeAllConnections();
    server=null;
  }
  async function begin(user){
    closePair();
    const {tls,code}=state.issue(user);
    const instance=https.createServer({...tls,minVersion:'TLSv1.3',requestTimeout:10000,headersTimeout:5000},async(req,res)=>{
      res.setHeader('Cache-Control','no-store');
      try{
        if(req.method!=='POST'||req.url!=='/pair'||req.headers['transfer-encoding']||
          !(Number(req.headers['content-length'])<=8192))throw Error();
        req.setEncoding('utf8');
        let data='';
        for await(const part of req)data+=part;
        if(instance!==server)throw Error();
        const config=state.consume(JSON.parse(data));
        activate(config);
        res.writeHead(200,{'Content-Type':'application/json','Connection':'close'});
        res.end(JSON.stringify({cert:config.cert}),()=>{if(server===instance){clearTimeout(timer);instance.close();server=null}});
      }catch{res.writeHead(403);res.end()}
    });
    server=instance;
    await new Promise((ok,fail)=>{
      instance.once('error',fail);
      instance.listen(options.pairPort??8445,bind,ok);
    });
    timer=setTimeout(closePair,300000).unref();
    return code;
  }
  const page=pages(read(new URL('./setup.html',import.meta.url)));
  const ingress=http.createServer({requestTimeout:10000,headersTimeout:5000},async(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'");
    const user=req.headers['x-remote-user-id'];
    if(!allow(req)||!user||!/^[a-f0-9]{32}$/.test(user)||state.config&&state.config.owner!==user){
      res.writeHead(403);return res.end();
    }
    if(req.url==='/v1/enroll' && req.method==='POST' && req.headers['x-gateway-request']==='1'){
      try{
        if(active && req.headers['x-replace']!=='1')throw Error();
        const code=await begin(user);
        res.writeHead(200,{'Content-Type':'application/json'});return res.end(JSON.stringify({code}));
      }catch{res.writeHead(409);return res.end()}
    }
    if(req.method==='GET' && req.url==='/v1/paired')return res.end(state.config?'yes':'no');
    if(active && !setupPath(req.url))return active.ingress.emit('request',req,res);
    if(req.method==='GET' && (panelPath(req.url)||setupPath(req.url))){
      res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});
      return res.end(page[language(req)].replace('data-replace="0"',state.config?'data-replace="1"':'data-replace="0"'));
    }
    res.writeHead(404);res.end();
  });
  ingress.listen(options.ingressPort??8099,bind);
  return {ingress,get pairing(){return server},get active(){return active},
    close(){closePair();ingress.close();active?.mcp.close()}};
}
