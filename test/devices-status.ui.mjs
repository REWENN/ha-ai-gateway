// Real network and Ingress; only HA/VPS responses are fixtures.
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
import {owner,card} from './panel-status-fixture.mjs';
const {chromium}=createRequire(import.meta.url)('playwright');

test('large Ingress catalog only downloads after a real config change; DDNS and SSH update by small heartbeat',async ctx=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-status-ui-')),items=new Map();
  ctx.after(()=>rmSync(dir,{recursive:true,force:true}));
  let online=true,master=true;
  const raw={targets:Array.from({length:1100},(_,i)=>({id:'website_'+String(i).padStart(4,'0'),https:['example.org']})),approver_id:owner};
  const reg=devices(raw,items,dir,()=>{},()=>({online,master}),null,'/not-read',
    {identity:()=>({fingerprint:'f'.repeat(64)}),send:async()=>({protocol:2,state:'verified',observed:'89.160.20.21',
      matched:true,active:true,pending_until:null})});
  reg.update({...card,rev:reg.list().rev});
  const read=n=>readFileSync(new URL('../ai_gateway/'+n,import.meta.url),'utf8'),[ui,script]=read('devices.html').split('<script>');
  const page=read('index.html').replace('<!-- DEVICES -->',()=>ui).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
  const s=createServer(makeHandler(items,()=>assert.fail(),'ingress',()=>true,page,async(q,c,send)=>send(200,[]),reg));
  s.listen(0,'127.0.0.1');await once(s,'listening');ctx.after(()=>s.close());
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});ctx.after(()=>browser.close());
  const context=await browser.newContext({locale:'ru-RU',extraHTTPHeaders:{'x-remote-user-id':owner}});
  const a=await context.newPage(), requests=[],errors=[];
  a.on('pageerror',err=>errors.push(String(err)));
  a.on('response',r=>{
    const path=new URL(r.url()).pathname;
    if(r.request().method()==='GET'&&path.startsWith('/v1/devices'))
      requests.push({path,bytes:Number(r.headers()['content-length'])});
  });
  const url='http://127.0.0.1:'+s.address().port;
  await a.clock.install();await a.goto(url);
  const match=x=>a.locator('#devicesList .row').filter({hasText:x});
  const search=a.getByRole('searchbox',{name:'Поиск подключённых устройств'});
  const catalog=()=>requests.filter(r=>r.path==='/v1/devices');
  const status=()=>requests.filter(r=>r.path==='/v1/devices/status');
  await search.fill('VPS состояния');
  await match('VPS состояния').getByText('DDNS исходящего адреса HA · wan.example.org',{exact:true}).click();
  assert.equal(catalog().length,1);assert(catalog()[0].bytes>100_000);
  async function poll(wantsCatalog=false){
    const statusReply=a.waitForResponse(r=>new URL(r.url()).pathname==='/v1/devices/status');
    const configReply=wantsCatalog?a.waitForResponse(r=>new URL(r.url()).pathname==='/v1/devices'):Promise.resolve();
    await a.clock.fastForward(10_001);
    await statusReply;await configReply;
    await a.clock.runFor(100);
  }
  await poll();
  await reg.sourceDDNS.perform(card.id,'check');
  await poll();
  await match('VPS состояния').getByText(/Совпадает · VPS видит: 89\.160\.20\.21/).waitFor();
  reg.update({op:'unlock',id:card.id,auth:'shared',confirm:true,minutes:15,rev:reg.list().rev});
  await poll();await match('VPS состояния').getByRole('button',{name:'Проверить SSH-сеанс'}).waitFor();
  const lockReply=a.waitForResponse(r=>new URL(r.url()).pathname==='/v1/devices'&&r.request().method()==='POST');
  await match('VPS состояния').getByRole('button',{name:'Отключить полный доступ'}).click();
  assert(Number((await lockReply).headers()['content-length'])<512);
  await match('VPS состояния').getByRole('button',{name:'Проверить связь',exact:true}).waitFor();
  online=false;master=false;
  await poll();await match('VPS состояния').getByRole('button',{name:'Проверить связь',exact:true}).waitFor();
  await a.locator('#policyInfo').getByText(/связь с HA не подтверждена/).waitFor();
  assert.equal(catalog().length,1);
  const historyReply=a.waitForResponse(r=>new URL(r.url()).pathname==='/v1/devices/history');
  await a.getByText('Журнал SSH',{exact:true}).click();
  await a.getByRole('button',{name:'Обновить журнал'}).click();await historyReply;
  assert.equal(catalog().length,1);
  const b=await context.newPage();
  await b.goto(url);
  await b.getByRole('searchbox',{name:'Поиск подключённых устройств'}).fill('website_0001');
  await b.locator('#devicesList .row').filter({hasText:'website_0001'}).getByRole('button',{name:'Настроить',exact:true}).click();
  await b.locator('#deviceForm [name=label]').fill('Изменено во второй вкладке');
  await b.locator('#saveDevice').click();
  await b.locator('#deviceDialog').waitFor({state:'hidden'});
  await a.bringToFront();
  await poll(true);
  await search.fill('Изменено во второй вкладке');
  await match('Изменено во второй вкладке').waitFor();
  await poll();
  assert.equal(catalog().length,2);
  assert.equal(status().length,6);
  assert(status().every(r=>r.bytes>0&&r.bytes<600));
  assert.deepEqual(errors,[]);
  ctx.diagnostic('Каталог '+catalog()[0].bytes+' Б; шесть ответов статуса: '+status().map(r=>r.bytes).join(', ')+' Б');
});
