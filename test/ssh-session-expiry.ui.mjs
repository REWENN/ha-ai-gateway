// Production Ingress and Chromium; no SSH command, live HA, or external network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {devices} from '../ai_gateway/devices.mjs';
import {makeHandler} from '../ai_gateway/server.mjs';
import {owner,card} from './panel-status-fixture.mjs';

const {chromium}=createRequire(import.meta.url)('playwright');

test('owner changes active SSH expiry in place, confirms manual mode, and can still disable access',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-expiry-ui-')),items=new Map();
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const ssh={...card,sourceDdns:undefined};
  const reg=devices({targets:[],approver_id:owner},items,dir,()=>{},()=>({online:true,master:true}));
  t.after(()=>reg.shell.closeAll());
  reg.update({...ssh,rev:reg.list().rev});
  const rev=reg.list().rev;
  reg.update({op:'unlock',id:ssh.id,auth:'shared',confirm:true,minutes:15,rev});
  const initial=reg.shell.info(ssh.id), initialRev=reg.list().rev;
  const catalogRev=reg.list().catalogRev, targetRev=items.get(ssh.id).revision;
  function persistedWithoutRebuild(previous){
    assert.notEqual(reg.list().rev,previous);
    assert.equal(reg.list().catalogRev,catalogRev);
    assert.equal(items.get(ssh.id).revision,targetRev);
    return reg.list().rev;
  }
  assert(initial?.session && initial.expires);
  const read=name=>readFileSync(new URL('../ai_gateway/'+name,import.meta.url),'utf8');
  const [ui,script]=read('devices.html').split('<script>');
  const page=read('index.html').replace('<!-- DEVICES -->',()=>ui).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
  const handler=makeHandler(items,()=>assert.fail('unexpected SSH check'),'ingress',()=>true,page,
    async(_req,_channel,send)=>send(200,[]),reg);
  const server=createServer(handler);
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});t.after(()=>browser.close());
  const context=await browser.newContext({locale:'ru-RU',extraHTTPHeaders:{'x-remote-user-id':owner}});
  const a=await context.newPage(),b=await context.newPage(),errors=[],counts={a:0,b:0},writes=[];
  for(const [name,tab] of [['a',a],['b',b]]){
    tab.on('pageerror',err=>errors.push(String(err)));
    tab.on('request',req=>{
      if(new URL(req.url()).pathname!=='/v1/devices')return;
      if(req.method()==='GET')counts[name]++;
      if(req.method()==='POST'&&name==='a')writes.push(req.postDataJSON());
    });
    tab.setDefaultTimeout(7500);
  }
  const url='http://127.0.0.1:'+server.address().port;
  await b.clock.install();
  await Promise.all([a.goto(url),b.goto(url)]);
  const row=tab=>tab.locator('#devicesList .row').filter({hasText:ssh.label});
  const date=tab=>row(tab).locator('time[datetime]');
  const checkDate=(tab,expiry)=>row(tab).locator('time[datetime="'+expiry+'"]').waitFor();
  await Promise.all([checkDate(a,initial.expires),checkDate(b,initial.expires)]);
  assert.deepEqual(counts,{a:1,b:1});
  async function edit(){
    await row(a).getByRole('button',{name:'Настроить',exact:true}).click();
    assert.equal(await a.locator('#deviceForm [name=mode]').inputValue(),'shell');
    await a.locator('#activeSshDeadline').waitFor();
    assert.equal(await a.locator('#saveDevice').innerText(),'Сохранить срок');
  }
  function mutation(reply){
    return new URL(reply.url()).pathname==='/v1/devices'&&reply.request().method()==='POST';
  }
  async function crossTab(condition){
    await b.bringToFront();
    const status=b.waitForResponse(r=>new URL(r.url()).pathname==='/v1/devices/status');
    await b.clock.fastForward(10_001);
    const reply=await status;
    assert.equal(reply.status(),200);
    assert(Number(reply.headers()['content-length'])<1000);
    await condition();
  }
  await edit();
  const proposedAt=Date.now();
  await a.locator('#deviceForm [name=minutes]').selectOption('60');
  const extended=a.waitForResponse(mutation);
  await a.locator('#saveDevice').click();
  assert.equal((await extended).status(),200);
  await a.locator('#deviceDialog').waitFor({state:'hidden'});
  const longer=reg.shell.info(ssh.id);
  assert.equal(longer.session,initial.session);
  const extendedRev=persistedWithoutRebuild(initialRev);
  assert(Date.parse(longer.expires)>=proposedAt+60*60_000);
  assert(Date.parse(longer.expires)<=Date.now()+60*60_000);
  await checkDate(a,longer.expires);
  await crossTab(()=>checkDate(b,longer.expires));

  await a.bringToFront();
  await edit();
  await a.locator('#deviceForm [name=minutes]').selectOption('0');
  const confirm=a.locator('#deviceForm [name=confirmManual]');
  await confirm.waitFor();
  assert.equal(await confirm.isChecked(),false);
  // A submit triggered independently of the visible button still cannot bypass confirmation.
  await a.locator('#deviceForm').evaluate(form=>form.requestSubmit());
  await a.evaluate(async()=>{await fetch('./v1/devices/status')});
  assert.equal(writes.length,1);
  assert.equal(reg.shell.info(ssh.id).expires,longer.expires);
  await confirm.check();
  const restore=a.locator('#deviceForm [name=restoreSSH]');
  assert.equal(await restore.isChecked(),false);
  await restore.check();
  const manual=a.waitForResponse(mutation);
  await a.locator('#saveDevice').click();
  assert.equal((await manual).status(),200);
  await a.locator('#deviceDialog').waitFor({state:'hidden'});
  assert.equal(reg.shell.info(ssh.id).session,initial.session);
  assert.equal(reg.shell.info(ssh.id).expires,null);
  const manualRev=persistedWithoutRebuild(extendedRev);
  assert.equal(reg.list().rows[0].restoreSSH,true);
  await row(a).getByText('Автовосстановление SSH включено').waitFor();
  await row(a).getByText(/До отключения/).waitFor();
  await date(a).waitFor({state:'detached'});
  await crossTab(async()=>{
    await row(b).getByText(/До отключения/).waitFor();
    await date(b).waitFor({state:'detached'});
  });

  await a.bringToFront();
  const locked=a.waitForResponse(mutation);
  await row(a).getByRole('button',{name:'Отключить полный доступ'}).click();
  assert.equal((await locked).status(),200);
  await row(a).getByRole('button',{name:'Проверить связь',exact:true}).waitFor();
  assert.equal(reg.shell.info(ssh.id),undefined);
  persistedWithoutRebuild(manualRev);
  assert(!reg.list().rows[0].restoreSSH);
  await crossTab(()=>row(b).getByRole('button',{name:'Проверить связь',exact:true}).waitFor());
  assert.deepEqual(counts,{a:1,b:1});
  assert.equal(writes.length,3);
  assert.deepEqual(errors,[]);
});
