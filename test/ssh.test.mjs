import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSSH, sshArgs, sshFailure } from '../ai_gateway/ssh.mjs';
import { parseConfig,catalog } from '../ai_gateway/gateway.mjs';
const config = options=>parseConfig({targets:[{id:'one',ssh:{user:'test',port:22,
  host:'example.org',actions:['disk'],...options}}]});

test('reject unsafe systemd identifiers and missing units',()=>{
  for (const unit of [undefined,'-bad.service','a.service;id','a/b.service','x service','service\n.service'])
    assert.throws(()=>config({actions:['service'],unit}));
});
test('probe arguments are fixed in the configuration',()=>{
  const items=config({probes:{check_1:['df','-Pk','/srv']}});
  assert.deepEqual(catalog(items)[0].actions,['disk','check_1']);
  assert.equal(sshArgs(items.get('one'),'check_1').at(-1),'LC_ALL=C df -Pk /srv');
  for(const name of ['disk','https','pilot','constructor','cpu','bad/key','bad name'])
    assert.throws(()=>config({probes:{[name]:['uptime']}}));
  for (const argv of [[],['echo','a;b'],['echo','$(id)'],['echo','a\nid'],['df -Pk /'],['echo','a|b']])
    assert.throws(()=>config({probes:{x:argv}}));
  assert.throws(()=>config({probes:Object.fromEntries(Array.from({length:13},(_,i)=>['x'+i,['uptime']]))}));
});
test('disk and inode warnings start at 90 percent',()=>{
  for(const a of ['disk','inodes']){
    const report=analyzeSSH(a,'/dev/test 1000 900 100 90% /');
    assert.equal(report.metrics.usedPercent,90);
    assert.deepEqual(report.issues,[a.toUpperCase()+'_LOW']);
    assert.deepEqual(analyzeSSH(a,'/dev/test 1000 890 110 89% /').issues,[]);
  }
});
test('uses available memory and parses both load formats',()=>{
  const r=analyzeSSH('memory','Mem: 1000 930 10 5 60 70\nSwap: 0 0 0');
  assert.equal(r.metrics.availableMiB,70);
  assert.deepEqual(r.issues,['MEMORY_LOW']);
  const avg=[0.1,0.2,0.3];
  assert.deepEqual(analyzeSSH('cpu','0.10 0.20 0.30 3/200 404').metrics.loadAvg,avg);
  assert.deepEqual(analyzeSSH('uptime','up 3 days, load average: 0.10, 0.20, 0.30').metrics.loadAvg,avg);
});
test('failed and inactive units are warnings, unexpected text is not success',()=>{
  assert.equal(analyzeSSH('failed','').metrics.failedUnits,0);
  assert.deepEqual(analyzeSSH('failed','example.service loaded failed failed').issues,['FAILED_UNITS']);
  assert.deepEqual(analyzeSSH('service','SubState=dead\nActiveState=inactive\nLoadState=loaded').issues,['SERVICE_INACTIVE']);
  for (const action of ['disk','memory','inodes','service','cpu','uptime'])
    assert.throws(()=>analyzeSSH(action,'unexpected server response'),{code:'SSH_FORMAT'});
});
test('connection errors stay distinct from command failures',()=>{
  assert.equal(sshFailure({code:255,stderr:'Could not resolve hostname'}),'SSH_DNS');
  assert.equal(sshFailure({code:255,stderr:'Connection refused'}),'SSH_CONNECT');
  assert.equal(sshFailure({code:7,stderr:'Permission denied'}),'SSH_REMOTE');
});
