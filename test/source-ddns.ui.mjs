// Optional Chromium fixture: no live Home Assistant, SSH or DNS calls.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {makeHandler} from '../ai_gateway/server.mjs';
import {devices} from '../ai_gateway/devices.mjs';
const {chromium}=createRequire(import.meta.url)('playwright');
test('Ingress wizard verifies read-only, chooses interval and refreshes without an SSH session',async ctx=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-src-ui-')),owner='d'.repeat(32),items=new Map(),calls=[];
  let mismatch=false;
  ctx.after(()=>rmSync(dir,{recursive:true,force:true}));
  const reg=devices({targets:[],approver_id:owner},items,dir,()=>{},()=>({online:true,compatibility:{state:'partial',addonVersion:'0.10.0',coreVersion:'0.9.0',features:[]}}),null,'/not-read',
    {identity:()=>({fingerprint:'f'.repeat(64)}),send:async(_t,_a,op)=>{
      calls.push(op);
      return {protocol:2,pending_until:null,observed:'89.160.20.21',matched:!mismatch,
        ...(op==='stage'?{state:'unchanged'}:mismatch?{state:'mismatch',resolved:'89.160.20.22'}:{state:'verified',active:false})};
    }});
  reg.update({op:'add',id:'lab',label:'VPS lab',type:'ssh',host:'target.example.org',port:22,user:'maint',
    auth:'generated',hostKey:'ssh-ed25519 '+Buffer.alloc(51,1).toString('base64'),actions:['uptime'],
    mode:'read',commands:[],files:[],shared:true,rev:reg.list().rev});
  const read=n=>readFileSync(new URL('../ai_gateway/'+n,import.meta.url),'utf8'),[ui,script]=read('devices.html').split('<script>');
  const page=read('index.html').replace('<!-- DEVICES -->',()=>ui).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
  const srv=createServer(makeHandler(items,()=>assert.fail(),'ingress',()=>true,page,async(q,c,send)=>send(200,[]),reg));
  srv.listen(0,'127.0.0.1');await once(srv,'listening');ctx.after(()=>srv.close());
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});ctx.after(()=>browser.close());
  const pg=await browser.newPage({locale:'ru-RU',extraHTTPHeaders:{'x-remote-user-id':owner}});pg.setDefaultTimeout(14000);
  const errors=[];pg.on('pageerror',e=>errors.push(String(e)));pg.on('dialog',d=>d.accept());
  await pg.goto('http://127.0.0.1:'+srv.address().port);
  await pg.getByText(/приложение 0\.10\.0, интеграция 0\.9\.0.*Обычные проверки остаются доступны/).waitFor();
  const card=pg.locator('#devicesList .row').filter({hasText:'VPS lab'});
  async function edit(mode){
    await card.getByText('Настроить',{exact:true}).click();
    await pg.getByText('Расширенные настройки SSH',{exact:true}).click();
    await pg.locator('[name=sourceMode]').selectOption(mode);
    if(mode!=='off')await pg.locator('[name=sourceName]').fill('wan.example.org');
    if(mode==='auto')await pg.locator('[name=sourceInterval]').selectOption('15');
    await pg.locator('#saveDevice').click();await pg.locator('#deviceDialog').waitFor({state:'hidden'});
  }
  await card.getByRole('button',{name:'Мастер DDNS'}).click();
  const wizard=pg.getByRole('dialog',{name:'Мастер DDNS'});
  assert.equal(await wizard.getByRole('button',{name:'Далее'}).isDisabled(),true);
  for(const name of [/Резервный вход проверен/,/Отдельный файл и помощник готовы/,/Сертификаты установлены/]){
    await wizard.getByRole('checkbox',{name}).check();
    await wizard.getByRole('button',{name:'Далее'}).click();
  }
  await wizard.getByLabel('DDNS-имя домашнего выхода HA').fill('wan.example.org');
  await wizard.getByRole('button',{name:'Сверить без изменений'}).click();
  await wizard.getByText(/Совпадает · VPS видит/).waitFor();
  assert.equal(items.get('lab').sourceDdns,undefined);
  assert.deepEqual(calls,['check']);
  await wizard.getByRole('button',{name:'Открыть настройки'}).click();
  assert.equal(await pg.locator('[name=sourceMode]').inputValue(),'manual');
  await pg.locator('#saveDevice').click();await pg.locator('#deviceDialog').waitFor({state:'hidden'});
  assert.equal(items.get('lab').sourceDdns.mode,'manual');
  await card.getByText('DDNS исходящего адреса HA · wan.example.org',{exact:true}).click();
  mismatch=true;
  await reg.sourceDDNS.perform('lab','check');
  await card.getByText(/Не совпадает · VPS видит: 89\.160\.20\.21 · DNS: 89\.160\.20\.22/).waitFor();
  assert.deepEqual(calls,['check','check']);assert.equal(reg.list().rows[0].access,undefined);
  mismatch=false;
  await edit('auto');assert.equal(items.get('lab').sourceDdns.mode,'auto');
  assert.equal(items.get('lab').sourceDdns.interval,15);
  const info=card.locator('details').filter({hasText:'DDNS исходящего адреса HA · wan.example.org'});
  if(!await info.evaluate(e=>e.open))await info.locator('summary').click();
  await card.getByText(/Автопроверка · интервал 15 мин/).waitFor();
  await card.getByText('Синхронизировать адрес',{exact:true}).click();
  await card.getByText(/Адрес ключа не изменился/).waitFor();assert.deepEqual(calls,['check','check','check','stage']);
  await edit('off');assert.equal(items.get('lab').sourceDdns,undefined);
  assert.deepEqual(errors,[]);
});
