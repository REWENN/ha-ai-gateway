import test from 'node:test';
import assert from 'node:assert/strict';
import {parseSourceProof,prepareOrdinarySSH,ordinaryResult,containsSourceProof,analyzeSSH} from '../ai_gateway/ssh.mjs';
const peer='89.160.20.31 20310 90.160.20.31 22';
const token='haig-proof-v2-'+'a'.repeat(64);
const proof='HAIG_DDNS_PROOF/2\n'+peer+'\n'+token+'\n';
test('exact SSH proof parser rejects receipt collisions, wrong peer format and legacy wire protocol',()=>{
  assert.deepEqual(parseSourceProof(proof,22),{observed:'89.160.20.31',proof:token});
  for(const [text,port] of [[proof,23],[proof+'noise\n',22],[proof.replace('/2','/1'),22],
    [proof.replace('20310','65536'),22],[peer+'\n'+'a'.repeat(64)+'\n',22],[proof.replace('89.160.20.31','::ffff:89.160.20.31'),22]])
    assert.throws(()=>parseSourceProof(text,port),{code:'SSH_DDNS_PROTOCOL'});
});
test('ordinary SSH requires its own one-shot result frame, strips it and rejects both proof formats everywhere',()=>{
  const target={sourceDdns:{mode:'manual'}},a=prepareOrdinarySSH(target,'sh -s'),b=prepareOrdinarySSH(target,'sh -s');
  assert.notEqual(a.frame,b.frame);
  assert.deepEqual(ordinaryResult(a,a.frame+'ok\n'),{stdout:'ok\n',stderr:''});
  for(const [out,err] of [[proof,''],[a.frame+'ok\n',token],[b.frame+'ok\n',''],['ordinary\n',''],
    [a.frame+peer+'\n'+'a'.repeat(64)+'\n','']])
    assert.throws(()=>ordinaryResult(a,out,err),{code:'SSH_DDNS_PROTOCOL'});
  assert(containsSourceProof('unrelated',peer+'\n'+'b'.repeat(64)+'\n'));
  assert.throws(()=>analyzeSSH('failed',proof),{code:'SSH_DDNS_PROTOCOL'});
  assert.deepEqual(ordinaryResult({},'plain legacy SSH output\n'),{stdout:'plain legacy SSH output\n',stderr:''});
});
