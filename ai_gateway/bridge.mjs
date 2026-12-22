import {randomUUID,timingSafeEqual} from 'node:crypto';

const FEATURE='ha-device-registry-v1';
const HELLO={major:1,version:'0.12.0',features:[FEATURE]};
function negotiate(value){
  if(value===undefined)return {state:'legacy',features:[]};
  const version=typeof value?.version==='string' && /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/.test(value.version)?value.version:undefined;
  const valid=version && value.major===HELLO.major && Array.isArray(value.features) && value.features.length<=16 &&
    value.features.every(f=>typeof f==='string' && /^[a-z0-9-]{1,40}$/.test(f));
  const features=valid?HELLO.features.filter(f=>value.features.includes(f)):[];
  return {state:!valid?'incompatible':features.length?(version===HELLO.version?'ok':'partial'):'partial',coreVersion:version,features};
}

// Core pulls typed HA operations over mTLS. No inbound Core port or admin API token.
export function bridge(items,key,onDisable=()=>{},onReady=()=>{}){
  const pending=new Map();
  let notify,lastSeen=0,master=false,peer=negotiate();
  const online=()=>Date.now()-lastSeen<40000;
  const supports=()=>online()&&peer.features.includes(FEATURE);
  async function handler(req,send){
    const auth=Buffer.from(req.headers.authorization||''), correct=Buffer.from('Bearer '+key);
    if(!key || auth.length!==correct.length || !timingSafeEqual(auth,correct))
      return send(403,{error:'forbidden'});
    if(req.method!=='POST' || !(Number(req.headers['content-length'])<=65536))return send(400,{error:'invalid'});
    try{
      let raw='';req.setEncoding('utf8');
      for await(const part of req)raw+=part;
      const {result,full,initial,protocol}=JSON.parse(raw);
      if(initial || !full || Date.now()-lastSeen>=40000)onDisable();
      lastSeen=Date.now(); master=full===true;
      const current=peer=negotiate(protocol);
      if(master && current.state!=='incompatible')onReady();
      const modern=protocol!==undefined;
      const reply=payload=>send(200,modern?{...payload,_protocol:HELLO}:payload);
      const compatible=j=>!(j.registry||j.target?.group) || (supports()&&current.features.includes(FEATURE));
      const job=pending.get(result?.token);
      if(job?.sent && !compatible(job))job.finish({ok:false});
      else if(job?.sent && job.registry)job.finish(result.ok===true?{ok:true,rows:result.rows,next:result.next}:{ok:false});
      else if(job?.sent && job.valid)job.finish({ok:result.ok===true,unknown:result.unknown===true,
        data:typeof result.data==='string' && result.data.length<=16384?result.data:undefined});
      else if(job?.sent)job.finish(result.ok===true?{ok:true,state:String(result.state).slice(0,200),
        unit:typeof result.unit==='string'?result.unit.slice(0,40):undefined}:{ok:false});
      if(![...pending.values()].some(j=>!j.sent)){
        if(notify)return send(409,{error:'busy'});
        await new Promise(resolve=>{
          const timer=setTimeout(()=>{notify=null;resolve()},15000);
          notify=()=>{clearTimeout(timer);notify=null;resolve()};
        });
      }
      for(const j of pending.values()){
        if(j.sent)continue;
        if(!compatible(j) || !j.registry && (j.valid?!j.valid():items.get(j.target.id)?.revision!==j.target.revision)){j.finish({ok:false});continue}
        j.sent=true;
        return reply(j.payload);
      }
      reply({});
    }catch{send(400,{error:'invalid'})}
  }
  function invoke(target,action,direct=false){
    if(!key||pending.size>=8||!target.entity || !['state','turn_on','turn_off'].includes(action))
      return Promise.reject(Error('BRIDGE_UNAVAILABLE'));
    if(target.group && !supports())return Promise.resolve({ok:false});
    const token=randomUUID();
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{pending.delete(token);reject(Error('TIMEOUT'))},17000);
      pending.set(token,{target,payload:{token,action,entity:target.entity,mode:target.mode,direct,
        ...(target.group?{device:target.device,key:target.key}:{})},
        finish(result){clearTimeout(timer);pending.delete(token);resolve(result)}});
      notify?.();
    });
  }
  function registry(query){
    if(!key||pending.size>=8||!supports())return Promise.reject(Error('REGISTRY_UNAVAILABLE'));
    const token=randomUUID();
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{pending.delete(token);reject(Error('REGISTRY_UNAVAILABLE'))},17000);
      pending.set(token,{registry:true,payload:{...query,token,action:'registry'},
        finish(result){clearTimeout(timer);pending.delete(token);resolve(result)}});
      notify?.();
    });
  }
  function admin(job,valid){
    if(!key||pending.size>=8||!valid())return Promise.resolve({ok:false});
    const token=randomUUID();
    return new Promise(resolve=>{
      const timer=setTimeout(()=>{
        const unknown=pending.get(token)?.sent===true;
        pending.delete(token);resolve({ok:false,unknown});
      },30000);
      pending.set(token,{valid,payload:{token,action:'admin',request:job.request,revision:job.revision,
        name:job.name,arguments_json:job.text},
        finish(result){clearTimeout(timer);pending.delete(token);resolve(result)}});
      notify?.();
    });
  }
  async function run(t){
    const r=await invoke(t,'state');
    return r.ok?{metrics:{state:r.state,unit:r.unit},issues:['unavailable','unknown'].includes(r.state)?['HA_UNAVAILABLE']:[]}
      :{issues:['HA_ENTITY_UNAVAILABLE']};
  }
  async function operation(t,p){
    if((t.group&&!supports())||p.kind!=='command'||!t.changes.commands.includes(p.name))return {error:'DENIED'};
    const detail=t.entity+' · '+p.name;
    const digest=t.revision.replaceAll('-','').repeat(2);
    if(p.phase==='preview')return {detail,digest};
    if(p.digest!==digest)return {error:'STALE'};
    const r=await invoke(t,p.name,p.direct);
    return r.ok?{applied:true}:{error:'COMMAND_FAILED'};
  }
  return {handler,run,operation,admin,registry,status:()=>({online:online(),master:master&&online(),
    compatibility:{...(online()?peer:{state:'offline',features:[]}),addonVersion:HELLO.version}})};
}
