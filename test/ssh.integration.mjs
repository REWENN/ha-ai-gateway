import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {withAuth,connectionArgs} from '../ai_gateway/ssh.mjs';
import {remote} from '../ai_gateway/changes.mjs';
import {sessions as sessionManager} from '../ai_gateway/session.mjs';
import {runCommand} from '../ai_gateway/session.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { build } from '../ai_gateway/server.mjs';
import { call } from '../ai_gateway/client.mjs';
import { copyFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { once } from 'node:events';
import { runSSH } from '../ai_gateway/ssh.mjs';
import { parseConfig,gateway } from '../ai_gateway/gateway.mjs';
const { Server,utils } = createRequire(import.meta.url)('ssh2');
const generate = () => utils.generateKeyPairSync('ed25519');

test('OpenSSH client against an isolated loopback SSH server',{timeout:30000},async t=>{
  const dir=mkdtempSync(join(tmpdir(),'gateway lab-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const host=generate(), client=generate(), other=generate();
  const trusted=utils.parseKey(client.public);
  const seen=[],passwordAttempts=[];
  const password='lab $! \'" with spaces';
  const sessions=new Set();
  let behavior='ok';
  const server=new Server({hostKeys:[host.private]},conn=>{
    sessions.add(conn);
    conn.on('error',()=>{});
    conn.on('close',()=>sessions.delete(conn));
    conn.on('authentication',ctx=>{
      if(ctx.method==='password'){
        passwordAttempts.push(ctx.username);
        if(ctx.username==='observer' && ctx.password===password)return ctx.accept();
      }
      if(ctx.method==='publickey' && ctx.username==='observer' &&
         trusted.getPublicSSH().equals(ctx.key.data) &&
         (!ctx.signature || trusted.verify(ctx.blob,ctx.signature)===true)) ctx.accept();
      else ctx.reject(['publickey','password']);
    });
    conn.on('ready',()=>conn.on('session',accept=>{
      const session=accept();
      session.on('exec',(open,deny,info)=>{
        seen.push(info.command);
        const stream=open();
        stream.on('error',()=>{});
        const marker=/HAIG_SSH_RESULT\/2:([a-f0-9]{32}):begin/.exec(info.command)?.[1];
        if(marker){
          // Synthetic enrolled server; simulate valid and truncated ordinary replies, not a live action.
          let input='';
          const write=(body,code=0)=>{
            const id='HAIG_SSH_RESULT/2:'+marker;
            stream.write(id+':begin\n'+body);
            if(behavior!=='ddns-no-footer')stream.write('\n'+id+':exit:'+code+'\n');
            stream.exit(0);stream.end();
          };
          if(info.command.includes('ha-ai-gateway-ops --stdio')){
            stream.on('data',data=>input+=data);
            stream.on('end',()=>write(JSON.stringify(behavior==='ddns-84'?{error:'COMMAND_FAILED'}:
              {name:JSON.parse(input).name}),behavior==='ddns-84'?84:0));
          }else if(info.command.includes('LC_ALL=C df -Pk /')){
            write(behavior==='ddns-84'?'real diagnostic output\n':
              'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/example 1000 100 900 10% /\n',
              behavior==='ddns-84'?84:0);
          }else{
            stream.on('data',()=>{});
            stream.on('end',()=>{stream.stderr.write('ordinary error stream\n');write('ordinary output\n',84)});
          }
          return;
        }
        if(info.command==='/usr/local/libexec/ha-ai-gateway-ops --stdio'){
          let input='';
          stream.on('data',data=>input+=data);
          stream.on('end',()=>{stream.write(JSON.stringify({name:JSON.parse(input).name}));stream.exit(0);stream.end()});
          return;
        }
        if(info.command==='sh -s'){
          let input='';
          stream.on('data',data=>input+=data);
          stream.on('end',()=>{stream.write(input);stream.exit(0);stream.end()});
          return;
        }
        if(behavior==='timeout')return;
        if(behavior==='large')stream.write('x'.repeat(25000));
        else if(behavior==='fail')stream.stderr.write('sensitive remote details');
        else if(info.command==='LC_ALL=C df -Pk /')stream.write('Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/example 1000 100 900 10% /\n');
        else if(info.command==='LC_ALL=C systemctl is-enabled caddy.service')stream.write('enabled\n');
        else if(info.command==='LC_ALL=C systemctl show caddy.service --property=ActiveState,SubState,LoadState --no-pager')
          stream.write('LoadState=loaded\nActiveState=active\nSubState=running\n');
        else {stream.exit(1);stream.end();return}
        stream.exit(behavior==='fail'?7:0);stream.end();
      });
    }));
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>{for(const c of sessions)c.end();server.close()});
  const port=server.address().port;
  const config={targets:[{id:'lab',ssh:{host:'127.0.0.1',port,user:'observer',
    probes:{proxy_status:['systemctl','is-enabled','caddy.service']},unit:'caddy.service',actions:['disk','service']}}]};
  const items=parseConfig(config);
  const key=k=>writeFileSync(join(dir,'lab.key'),k.private,{mode:0o600});
  const pin=k=>writeFileSync(join(dir,'known_hosts'),'[127.0.0.1]:'+port+' '+k.public+'\n');
  const audit=[];
  const go=gateway(items,entry=>audit.push(entry),(target,op)=>runSSH(target,op,{dir,timeout:behavior==='timeout'?1200:5000}));
  const check=async (action,code)=>{
    const report=await go('lab',action);
    assert.deepEqual(report.data.issues,code?[code]:[]);
    return report;
  };
  await t.test('missing files fail closed',async()=>{await check('disk','SSH_CONFIG')});
  key(client);pin(host);
  await t.test('pinned key and authorized user execute exact diagnostics',async()=>{
    assert.equal((await check('disk')).data.metrics.usedPercent,10);
    assert.equal((await check('service')).data.metrics.ActiveState,'active');
    assert.equal((await go('lab','disk;id')).state,'denied');
    assert.equal((await check('proxy_status')).data.output,'enabled');
    assert.equal(seen.length,3);
  });
  if (process.env.HA_GATEWAY_TEST_DIR) await t.test('paired client -> TLS -> gateway -> OpenSSH -> SSH fixture',async()=>{
    const tls=process.env.HA_GATEWAY_TEST_DIR;
    for (const f of ['server.key','server.crt','client-ca.crt']) copyFileSync(join(tls,f),join(dir,f));
    const {agent}=build({...config,agent_enabled:true},dir,e=>audit.push(e));
    agent.listen(0,'127.0.0.1');await once(agent,'listening');
    try {
      const port=agent.address().port;
      const response=await call('127.0.0.1',tls,'lab','proxy_status',port);
      assert.equal(response.body.data.output,'enabled');
      assert.equal(response.body.request,audit.at(-1).request);
      const disk=await call('127.0.0.1',tls,'lab','disk',port);
      assert.equal(disk.body.data.metrics.usedPercent,10);
      const n=seen.length;
      assert.equal((await call('127.0.0.1',tls,'lab','unknown',port)).status,403);
      assert.equal(seen.length,n);
    } finally {agent.closeAllConnections();agent.close()}
  });
  await t.test('mismatched host key stops execution',async()=>{
    const count=seen.length;
    pin(other);await check('disk','SSH_HOST_KEY');pin(host);
    assert.equal(seen.length,count);
  });
  await t.test('SSH script is only sent over stdin with dedicated key and pinned host',async()=>{
    const script="printf '%s' 'lab · тест'";
    const target={...items.get('lab'),keyDir:dir};
    const identity=join(dir,'session.key');
    writeFileSync(identity,client.private,{mode:0o600});
    key(other);
    const result=await runCommand(target,identity,script,new AbortController().signal,5000);
    key(client);
    assert.equal(result.state,'ok');
    assert.equal(result.stdout,script+'\n');
    assert.equal(seen.at(-1),'sh -s');
  });
  await t.test('untrusted identity cannot run commands',async()=>{
    const count=seen.length;
    key(other);await check('disk','SSH_AUTH');key(client);
    assert.equal(seen.length,count);
  });
  await t.test('password via OpenSSH askpass, pinned host, no fallback or stdin collision',async()=>{
    // On Windows run the Unix helper with Git for Windows' POSIX OpenSSH.
    const win=process.platform==='win32';
    if(!win){
      const target={...items.get('lab'),password,keyDir:dir};
      assert.equal((await runSSH(target,'disk',{dir})).metrics.usedPercent,10);
      assert.equal((await runCommand(target,undefined,'pwd',new AbortController().signal,5000)).stdout,'pwd\n');
      assert.deepEqual(passwordAttempts.splice(0),['observer','observer']);
    }
    const bin=win?process.env.HAIG_TEST_SSH:'/usr/bin/ssh';
    assert.ok(bin,'Set HAIG_TEST_SSH to the POSIX ssh.exe from Git for Windows');
    const login=async secret=>{
      const target={...items.get('lab'),password:secret};
      const args=connectionArgs(target,dir,target.id,'sh -s',false);
      assert.ok(!args.includes('-i'));
      assert.ok(!args.join(' ').includes(password));
      return withAuth(target,win?{SystemRoot:process.env.SystemRoot,HOME:dir}:{PATH:'/usr/bin:/bin'},auth=>{
        assert.ok(!JSON.stringify(auth).includes(password));
        const op=promisify(execFile)(bin,args,{env:auth,timeout:6000,windowsHide:true});
        op.child.stdin.on('error',()=>{});
        op.child.stdin.end('echo ok\n');
        return op;
      });
    };
    pin(other);
    await assert.rejects(login(password),{code:255});
    assert.equal(passwordAttempts.length,0);
    pin(host);
    const count=seen.length;
    await assert.rejects(login('incorrect'),{code:255});
    assert.equal(seen.length,count);
    assert.equal((await login(password)).stdout,'echo ok\n');
    assert.deepEqual(passwordAttempts,['observer','observer']);
  });
  await t.test('one SSH identity for checks, named operations and a gated shell',async()=>{
    const target={...items.get('lab'),shared:true,keyDir:dir,revision:'shared'};
    const map=new Map([['lab',target]]);
    const shell=sessionManager(dir,map,map,()=>({master:true}),()=>{});
    for(const secret of process.platform==='win32'?[undefined]:[undefined,password]){
      target.password=secret;
      assert.equal((await runSSH(target,'disk',{dir})).metrics.usedPercent,10);
      if(process.platform!=='win32')assert.deepEqual(await remote(target,dir,{name:'note'}),{name:'note'});
      shell.open('lab',undefined,15,'observer',undefined,true);
      const cmd={id:'lab',kind:'shell',name:shell.info('lab').session,text:'whoami'};
      assert.equal((await shell.execute(cmd)).stdout,'whoami\n');
      shell.stop('lab');
      await assert.rejects(shell.execute(cmd));
    }
  });
  await t.test('DDNS receipt preserves ordinary diagnostics and named errors, and rejects truncated replies',async()=>{
    if(process.platform==='win32')return;
    const target={...items.get('lab'),shared:true,keyDir:dir,sourceDdns:{mode:'manual',source:'wan.example.org',port:8447}};
    const payload={name:'note'};
    try{
      behavior='ok';
      assert.deepEqual(await remote(target,dir,payload),{name:'note'});
      assert.equal((await runSSH(target,'disk',{dir})).metrics.usedPercent,10);
      behavior='ddns-84';
      assert.deepEqual(await remote(target,dir,payload),{error:'COMMAND_FAILED'});
      await assert.rejects(runSSH(target,'disk',{dir}),{code:'SSH_APPLICATION',exit:84,output:'real diagnostic output'});
      const shell=await runCommand(target,join(dir,'lab.key'),'id -un',new AbortController().signal,5000);
      const {stderr,...commandResult}=shell;
      assert.deepEqual(commandResult,{state:'failed',exit:84,stdout:'ordinary output\n'});
      // A newer OpenSSH client may prepend transport notices to the fixture's genuine stderr.
      assert.match(stderr,/(?:^|\n)ordinary error stream\n/);
      behavior='ddns-no-footer';
      await assert.rejects(remote(target,dir,payload),{code:'SSH_DDNS_PROTOCOL'});
      assert.deepEqual(await runCommand(target,join(dir,'lab.key'),'id -un',new AbortController().signal,5000),
        {state:'unknown',error:'VERIFY_MANUALLY'});
    }finally{behavior='ok'}
  });
  await t.test('remote errors are redacted',async()=>{
    behavior='fail';
    const result=await check('disk','SSH_REMOTE');
    assert.doesNotMatch(JSON.stringify([result,audit]),/sensitive|\/dev\/example/);
  });
  await t.test('output cap',async()=>{behavior='large';await check('disk','SSH_OUTPUT_LIMIT')});
  await t.test('deadline and recovery',async()=>{
    behavior='timeout';await check('disk','SSH_TIMEOUT');
    behavior='ok';await check('disk');
  });
});
