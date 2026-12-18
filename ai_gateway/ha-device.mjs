import {createHash} from 'node:crypto';

// A device is an editor group. Only the finite saved leaves become MCP targets.
// Its ID is not a wildcard, an MCP target or an arbitrary HA service selector.
export const registryId=s=>typeof s==='string' && /^[a-f0-9]{32}$/.test(s);
const entityId=s=>typeof s==='string' && /^(light|fan|switch|input_boolean|sensor|binary_sensor)\.[a-z0-9_]{1,100}$/.test(s);
function invalid(code='INVALID_DEVICE'){throw Object.assign(Error(code),{reason:code})}
export function normalizedGroup(d){
  if(!registryId(d.device) || !Array.isArray(d.members) || !d.members.length || d.members.length>128)
    invalid('INVALID_SELECTION');
  if(!Array.isArray(d.files)||d.files.length||!Array.isArray(d.commands)||d.commands.length||
     !Array.isArray(d.actions)||d.actions.length!==1||d.actions[0]!=='state')invalid();
  const keys=new Set(), entities=new Set();
  return d.members.map(m=>{
    if(!m || !registryId(m.key) || !entityId(m.entity) || keys.has(m.key) || entities.has(m.entity) ||
       !Array.isArray(m.commands) || m.commands.length>2 ||
       !m.commands.every(c=>c==='turn_on'||c==='turn_off') || new Set(m.commands).size!==m.commands.length ||
       (m.commands.length && /^(binary_)?sensor\./.test(m.entity)))invalid('INVALID_SELECTION');
    keys.add(m.key);entities.add(m.entity);
    return {key:m.key,entity:m.entity,commands:[...m.commands]};
  });
}
export function memberId(group,key){
  const suffix=createHash('sha256').update(group+':'+key).digest('hex').slice(0,16);
  return group.slice(0,22)+'_'+suffix;
}
export function expandGroup(d){
  return normalizedGroup(d).map(m=>{
    // A selected sensor stays a sensor in any card mode; it has no write commands.
    const mode=m.commands.length?d.mode:'read';
    return {id:memberId(d.id,m.key),type:'native',managed:true,label:m.entity,group:d.id,device:d.device,key:m.key,
      entity:m.entity,revision:d.rev,mode,actions:['state'],
      changes:m.commands.length?{commands:m.commands,files:[]}:undefined};
  });
}
