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
test('real Ingress form enables preview first, then auto; allows independent disable',async ctx=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-src-ui-')),owner='d'.repeat(32),items=new Map(),calls=[];
  ctx.after(()=>rmSync(dir,{recursive:true,force:true}));
  const reg=devices({targets:[],approver_id:owner},items,dir,()=>{},()=>({}),null,'/not-read',
    {identity:()=>({fingerprint:'f'.repeat(64)}),send:async(_t,_a,op)=>{
      calls.push(op);return op==='check'?{matched:false,state:'mismatch',observed:'89.160.20.21',resolved:'89.160.20.22'}:
        {matched:true,state:'unchanged',observed:'89.160.20.21'};
    }});
  reg.update({op:'add',id:'lab',label:'VPS lab',type:'ssh',host:'target.example.org',port:22,user:'maint',
    auth:'generated',hostKey:'ssh-ed25519 '+Buffer.alloc(51,1).toString('base64'),actions:['uptime'],
    mode:'read',commands:[],files:[],shared:true,rev:reg.list().rev});
  const read=n=>readFileSync(new URL('../ai_gateway/'+n,import.meta.url),'utf8'),[ui,script]=read('devices.html').split('<script>');
  const page=read('index.html').replace('<!-- DEVICES -->',()=>ui).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
  const srv=createServer(makeHandler(items,()=>assert.fail(),'ingress',()=>true,page,async(q,c,send)=>send(200,[]),reg));
  srv.listen(0,'127.0.0.1');await once(srv,'listening');ctx.after(()=>srv.close());
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});ctx.after(()=>browser.close());
  const pg=await browser.newPage({extraHTTPHeaders:{'x-remote-user-id':owner}});pg.setDefaultTimeout(7500);
  const errors=[];pg.on('pageerror',e=>errors.push(String(e)));pg.on('dialog',d=>d.accept());
  await pg.goto('http://127.0.0.1:'+srv.address().port);
  const card=pg.locator('#devicesList .row').filter({hasText:'VPS lab'});
  async function edit(mode){
    await card.getByText('Настроить',{exact:true}).click();
    await pg.getByText('Расширенные настройки SSH',{exact:true}).click();
    await pg.locator('[name=sourceMode]').selectOption(mode);
    if(mode!=='off')await pg.locator('[name=sourceName]').fill('wan.example.org');
    await pg.locator('#saveDevice').click();await pg.locator('#deviceDialog').waitFor({state:'hidden'});
  }
  await edit('manual');assert.equal(items.get('lab').sourceDdns.mode,'manual');
  await card.getByText('DDNS исходящего адреса HA · wan.example.org',{exact:true}).click();
  await card.getByText('Сверить без изменений',{exact:true}).click();
  await card.getByText(/Не совпадает · VPS видит: 89\.160\.20\.21 · DNS: 89\.160\.20\.22/).waitFor();
  assert.deepEqual(calls,['check']);
  await edit('auto');assert.equal(items.get('lab').sourceDdns.mode,'auto');
  await card.getByText('DDNS исходящего адреса HA · wan.example.org',{exact:true}).click();
  await card.getByText('Синхронизировать адрес',{exact:true}).click();
  await card.getByText(/Адрес ключа не изменился/).waitFor();assert.deepEqual(calls,['check','stage']);
  await edit('off');assert.equal(items.get('lab').sourceDdns,undefined);
  assert.deepEqual(errors,[]);
});
