// Direct KeeneticOS RCI. The owner sets the endpoint. MCP cannot supply URLs or headers.
import * as crypto from 'node:crypto';
import {promisify} from 'node:util';
import https from 'node:https';
import http from 'node:http';
import {isIPv4} from 'node:net';

const views={
  router:['system','uptime cpuload memory memtotal memfree cpucount loadavg hostname'],
  firmware:['version','release title model device hw_id arch ndm'],
  interfaces:['interface','id name type description state link connected address mask global default gateway uptime speed rxbytes txbytes'],
  clients:['ip/hotspot/host','name hostname ip mac interface active registered access uptime link ssid rssi txrate last-seen rxbytes txbytes'],
  wifi:['interface','id name type description state link connected ssid channel frequency associations'],
  mesh:['mws/member','id name model ip mac version online connected internet-available state mode associations uptime rssi'],
  vpn:['interface','id name description type state link connected address uptime rxbytes txbytes']
};
export const routerChecks=Object.keys(views);
export function localIPv4(host){
  return isIPv4(host)&&/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(host);
}
function ensure(ok,code='ROUTER_PROTOCOL'){
  if(!ok)throw Error(code);
}
const record=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const hash=(algo,data)=>crypto.createHash(algo).update(data).digest();
const mac=(key,data)=>crypto.createHmac('sha3-512',key).update(data).digest();
const b64=data=>data.toString('base64');

async function ndw4(send,path,login,password){
  ensure(/^\/[a-z0-9_~.-]+(?:\/[a-z0-9_~.-]+)*$/i.test(path)&&!path.includes('..'));
  async function step(fields){
    const {headers}=await send(path,{login,...fields});
    const data=headers['x-ndm-data'];
    ensure(data,'ROUTER_AUTH');
    const reply=JSON.parse(Buffer.from(data,'base64'));
    ensure(record(reply)&&!reply.error,'ROUTER_AUTH');
    return reply;
  }
  const first=b64(crypto.randomBytes(16));
  const {salt,nonce,iter,memcost}=await step({nonce:first});
  ensure(typeof nonce==='string'&&nonce.startsWith(first)&&nonce.length>first.length&&nonce.length<=512);
  ensure(typeof salt==='string'&&Buffer.from(salt,'base64').length===16);
  const cost=(x,max)=>['number','string'].includes(typeof x)&&/^\d{1,6}$/.test(x)&&+x>0&&+x<=max;
  ensure(cost(iter,64)&&cost(memcost,262144)&&+memcost>=8,'ROUTER_AUTH_COST');
  ensure(typeof crypto.argon2==='function','ROUTER_RUNTIME');
  const key=await promisify(crypto.argon2)('argon2id',{message:Buffer.from(password),nonce:Buffer.from(salt,'base64'),
    passes:+iter,memory:+memcost,parallelism:1,tagLength:64});
  const transcript='login1='+login+',nonce1='+first+';iter2='+iter+',memcost2='+memcost+
    ',nonce2='+nonce+',salt2='+salt+';login3='+login+',nonce3='+nonce;
  const client=mac(key,'NDW4 Interactive Client Key');
  const proof=message=>{
    const bytes=mac(hash('sha3-512',client),message);
    return b64(bytes.map((v,i)=>v^client[i]));
  };
  const {signature}=await step({nonce,proof:proof(transcript)});
  const expected=mac(mac(key,'NDW4 Interactive Server Key'),transcript);
  ensure(typeof signature==='string'&&Buffer.from(signature,'base64').length===expected.length&&
    crypto.timingSafeEqual(Buffer.from(signature,'base64'),expected),'ROUTER_AUTH');
  ensure((await send(path,{login,nonce,'signature-proof':proof(transcript+';signature4='+signature)})).status===200,'ROUTER_AUTH');
  ensure((await send('/auth')).status===200,'ROUTER_AUTH');
}

async function login(send,{user,secret}){
  const {status,headers:h}=await send('/auth');
  ensure(status===401,'ROUTER_AUTH');
  const offers=h['www-authenticate']||'';
  if(/x-ndw4-interactive/i.test(offers)){
    const path=/x-ndw4-interactive\s+[^,]*?endpoint="([^"]+)"/i.exec(offers)?.[1];
    ensure(path);
    await ndw4(send,path,user,secret);
    return;
  }
  const challenge=h['x-ndm-challenge'],realm=h['x-ndm-realm'];
  ensure(challenge&&realm,'ROUTER_AUTH');
  const digest=hash('md5',user+':'+realm+':'+secret).toString('hex');
  const password=hash('sha256',challenge+digest).toString('hex');
  ensure((await send('/auth',{login:user,password})).status===200,'ROUTER_AUTH');
}

function transport({host,port,auth},path,value,cookie){
  ensure(auth==='https'||auth==='http'&&localIPv4(host));
  const body=value===undefined?undefined:Buffer.from(JSON.stringify(value));
  const headers={Accept:'application/json',...(cookie?{Cookie:cookie}:{})};
  if(body)Object.assign(headers,{'Content-Type':'application/json','Content-Length':body.length});
  return new Promise((resolve,reject)=>{
    const client=auth==='https'?https:http;
    const req=client.request({hostname:host,port,path,headers,agent:false,method:body?'POST':'GET',
      signal:AbortSignal.timeout(6000)},async res=>{
      try{
        const chunks=[];
        let size=0;
        for await(const chunk of res){
          ensure((size+=chunk.length)<=2*1024*1024,'ROUTER_SIZE');
          chunks.push(chunk);
        }
        resolve({status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks).toString('utf8')});
      }catch(e){reject(e)}
    });
    req.on('error',()=>reject(Error('ROUTER_CONNECT')));
    req.end(body);
  });
}

function rows(data,key){
  if(record(data)&&key&&Object.hasOwn(data,key))data=data[key];
  if(Array.isArray(data))return data.filter(record);
  if(!record(data))return [];
  if('id' in data||'mac' in data)return [data];
  return Object.entries(data).filter(([,v])=>record(v)).map(([id,v])=>({...v,id:v.id??id}));
}
function report(action,data){
  const fields=views[action][1].split(' ');
  const pick=row=>Object.fromEntries(fields.flatMap(k=>{
    const v=row[k];
    if(typeof v==='string')return [[k,v.slice(0,100)]];
    return ['boolean','number'].includes(typeof v)?[[k,v]]:[];
  }));
  if(['router','firmware'].includes(action)){
    const metrics=pick(data);
    ensure(Object.keys(metrics).length);
    return {issues:[],metrics};
  }
  if(action==='clients'&&record(data))data=data.hosts??data.host??data.items??data;
  let list=rows(data,action==='mesh'?'member':null);
  if(action==='clients')list=list.map(x=>({...x,interface:x.interface?.name??x.interface?.id??x.interface}));
  if(action==='mesh')list=list.map(x=>({...x,id:x.cid??x.id,name:x['known-host']??x.name,
    version:x.fw??x.version,uptime:x.system?.uptime??x.uptime}));
  if(action==='wifi'||action==='vpn'){
    const pattern=action==='wifi'?/wifi|accesspoint/i:/wireguard|openvpn|ipsec|sstp|l2tp|pptp|vpnclient|ipip|gre\d/i;
    list=list.filter(r=>pattern.test([r.id,r.type,r.name].join(' ')));
  }
  const items=[];
  let bytes=0;
  for(const row of list){
    const item=pick(row);
    if((bytes+=Buffer.byteLength(JSON.stringify(item))+1)>48000)break;
    items.push(item);
  }
  return {issues:[],metrics:{items,total:list.length,truncated:items.length<list.length}};
}
function failed(value){
  return Array.isArray(value)?value.some(failed):record(value)&&
    (value.status==='error'||value.level==='error'||Boolean(value.error)||Object.values(value).some(failed));
}
export function keeneticClient(request=transport){
  const sessions=new WeakMap();
  async function call(target,path,body,valid){
    const cfg=target.router;
    let state=sessions.get(target);
    if(!state||state.until<Date.now()){
      let cookie;
      const send=async(path,value)=>{
        const r=await request(cfg,path,value,cookie);
        ensure(r.status<300||r.status===401||r.status===403);
        const token=r.headers['set-cookie']?.[0]?.split(';')[0];
        if(token)cookie=token;
        return r;
      };
      state={send,until:Date.now()+220000};
      sessions.set(target,state);
      state.ready=login(send,cfg).then(()=>ensure(cookie,'ROUTER_AUTH')).catch(e=>{
        state.until=Date.now()+15000;
        throw e;
      });
    }
    await state.ready;
    ensure(valid(),'STALE');
    const response=await state.send(path,body);
    if(response.status===401||response.status===403){
      sessions.delete(target);
      throw Error('ROUTER_AUTH');
    }
    ensure(response.status===200&&response.body.trim());
    const data=JSON.parse(response.body);
    ensure(data!==null&&typeof data==='object');
    return data;
  }
  return {
    async check(t,action,valid=()=>true){
      ensure(routerChecks.includes(action),'DENIED');
      const data=await call(t,'/rci/show/'+views[action][0],undefined,valid);
      ensure(!failed(data),'ROUTER_REJECTED');
      return report(action,data);
    },
    async execute(t,command,valid){
      // A lost or ambiguous reply must never trigger a second POST.
      const data=await call(t,'/rci/parse',command,valid);
      if(failed(data))return {error:'COMMAND_FAILED'};
      const reply=data.parse??data;
      const status=Array.isArray(reply.status)?reply.status:Array.isArray(reply)?reply:[reply];
      const acknowledged=status.length&&status.every(x=>record(x)&&['message','ok'].includes(x.status));
      const reportOnly=/^show\s/i.test(command.trim()) && typeof reply.prompt==='string' &&
        (Object.hasOwn(reply,'result')||Object.hasOwn(reply,'output'));
      ensure(acknowledged||reportOnly);
      // Do not forward the router's session, credentials, or raw configuration dumps.
      const output=reply.result??reply.output??status.map(r=>r.message).filter(Boolean);
      const safe=JSON.stringify(output,(k,v)=>/password|secret|cookie|token|credential|private|key|config|auth|psk|passphrase/i.test(k)||
        typeof v==='string'&&(v.includes(t.router.secret)||/password|private key|secret|token|cookie|passphrase|pre-shared|psk/i.test(v))?'[redacted]':v);
      const omitted=Buffer.byteLength(safe)>24000||/\b(?:more|running-config|startup-config|configuration)\b/i.test(command);
      return {applied:true,result:omitted?{output_omitted:true}:JSON.parse(safe)};
    }
  };
}
