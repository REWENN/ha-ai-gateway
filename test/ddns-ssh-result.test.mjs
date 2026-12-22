import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {parseSourceProof,prepareOrdinarySSH,ordinaryResult,containsSourceProof,analyzeSSH,connectionArgs,sshArgs} from '../ai_gateway/ssh.mjs';
const peer='89.160.20.31 20310 90.160.20.31 22';
const token='haig-proof-v2-'+'a'.repeat(64);
const proof='HAIG_DDNS_PROOF/2\n'+peer+'\n'+token+'\n';
test('exact SSH proof parser rejects receipt collisions, wrong peer format and legacy wire protocol',()=>{
  assert.deepEqual(parseSourceProof(proof,22),{observed:'89.160.20.31',proof:token});
  for(const [text,port] of [[proof,23],[proof+'noise\n',22],[proof.replace('/2','/1'),22],
    [proof.replace('20310','65536'),22],[peer+'\n'+'a'.repeat(64)+'\n',22],[proof.replace('89.160.20.31','::ffff:89.160.20.31'),22]])
    assert.throws(()=>parseSourceProof(text,port),{code:'SSH_DDNS_PROTOCOL'});
});
const ddns={mode:'manual',source:'wan.example.org',port:8447};
const ssh={host:'vps.example.org',user:'ha',port:22,actions:['cpu']};
const target={id:'lab',ssh,sourceDdns:ddns};
const expectedResult=(wire,payload='',code=0)=>wire.frame+payload+wire.tail+code+'\n';

test('ordinary SSH requires its own one-shot result frame, strips it and rejects both proof formats everywhere',()=>{
  const a=prepareOrdinarySSH(target,'sh -s'),b=prepareOrdinarySSH(target,'sh -s');
  assert.notEqual(a.frame,b.frame);
  assert.deepEqual(ordinaryResult(a,expectedResult(a,'ok\n')),{stdout:'ok\n',stderr:'',exit:0});
  for(const [out,err,transport] of [[proof,''],[expectedResult(a,'ok\n'),token],
    [expectedResult(b,'ok\n'),''],['ordinary\n',''],[a.frame+'ran, no end',''],[expectedResult(a,'ok')+'\n',''],
    [expectedResult(a,peer+'\n'+'a'.repeat(64)+'\n'),''],[expectedResult(a,'ok',256),''],
    [expectedResult(a,'ok'),' ',84],[expectedResult(a,'ok'),' ',255],[expectedResult(a,a.frame),'']])
    assert.throws(()=>ordinaryResult(a,out,err,transport),{code:'SSH_DDNS_PROTOCOL'});
  assert(containsSourceProof('unrelated',peer+'\n'+'b'.repeat(64)+'\n'));
  assert.throws(()=>analyzeSSH('failed',proof),{code:'SSH_DDNS_PROTOCOL'});
  assert.deepEqual(ordinaryResult({},'plain legacy SSH output\n','',84),
    {stdout:'plain legacy SSH output\n',stderr:'',exit:84});
});

test('one connection builder forces IPv4 only for DDNS across all four SSH command paths',()=>{
  for(const command of ['cat /proc/loadavg','/usr/local/libexec/ha-ai-gateway-ops --stdio','sh -s','haig-ddns-proof-v2']){
    assert.deepEqual(connectionArgs(target,'/tmp','lab',command,false).slice(0,2),['-4','-F']);
    const legacy={id:'lab',ssh};
    assert(!connectionArgs(legacy,'/tmp','lab',command,false).includes('-4'));
  }
  assert(sshArgs(target,'cpu','/tmp').includes('-4'));
});

test('a POSIX receipt distinguishes an application exit of 84 or 255 from channel status and preserves stdout',()=>{
  for(const code of [0,84,255]){
    const a=prepareOrdinarySSH(target,`printf '%s\\n' "d'Artagnan"; exit ${code}`);
    const out=execFileSync(process.env.HAIG_TEST_SH||'/bin/sh',['-c',a.command],{encoding:'utf8'});
    assert.deepEqual(ordinaryResult(a,out,'ordinary stderr'),{stdout:"d'Artagnan\n",stderr:'ordinary stderr',exit:code});
  }
});
