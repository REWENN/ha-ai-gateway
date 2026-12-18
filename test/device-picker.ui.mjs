// Optional headless test: npm install --no-save playwright; npx playwright install chromium
// CHROMIUM_PATH may point to a system Chromium. No live HA or internet access is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createServer} from 'node:http';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {makeHandler} from '../ai_gateway/server.mjs';
import {devices} from '../ai_gateway/devices.mjs';

const {chromium}=createRequire(import.meta.url)('playwright');
test('owner can select, deselect, grant full and approval, edit and remove through the real Ingress form',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-ui-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const device='a'.repeat(32),owner='b'.repeat(32),items=new Map(),id=i=>i.toString(16).padStart(32,'0');
  const members=[{key:id(1),entity:'light.desk',label:'Лампа',supported:true,control:true},
    {key:id(2),entity:'sensor.temp',label:'Температура',supported:true,control:false},
    {key:id(3),entity:'camera.desk',label:'Камера',supported:false,control:false}];
  const reg=devices({targets:[],approver_id:owner},items,dir,()=>{},()=>({online:true,master:true}),
    async q=>q.view==='devices'?{ok:true,rows:[{key:device,label:'Стол'}],next:null}:
      q.view==='entities'?{ok:true,rows:members,next:null}:
      {ok:q.view==='verify'&&q.device===device&&q.members.every(m=>members.some(r=>r.key===m.key&&r.entity===m.entity&&r.supported&&(!m.control||r.control)))});
  const read=name=>readFileSync(new URL('../ai_gateway/'+name,import.meta.url),'utf8');
  const [ui,script]=read('devices.html').split('<script>');
  const page=read('index.html').replace('<!-- DEVICES -->',()=>ui).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
  const srv=createServer(makeHandler(items,async()=>({state:'ok',ms:1,data:{metrics:{state:'on'}}}),'ingress',()=>true,page,
    async(_req,_channel,send)=>send(200,[]),reg));
  await new Promise(ok=>srv.listen(0,'127.0.0.1',ok));t.after(()=>srv.close());
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});t.after(()=>browser.close());
  const uiPage=await browser.newPage({extraHTTPHeaders:{'x-remote-user-id':owner}});
  uiPage.setDefaultTimeout(7500);const errors=[];uiPage.on('pageerror',e=>errors.push(String(e)));
  uiPage.on('dialog',d=>d.accept());
  await uiPage.goto('http://127.0.0.1:'+srv.address().port);
  const type=uiPage.locator('[name=type]'), mode=uiPage.locator('[name=mode]'), count=uiPage.locator('#registryStatus');
  await uiPage.locator('#addDevice').click();
  await mode.selectOption('approval');await type.selectOption('ha_device');assert.equal(await mode.inputValue(),'approval');
  await uiPage.locator('#registryDevice').selectOption(device);
  await count.filter({hasText:'из 2 доступных'}).waitFor();
  await mode.selectOption('full');await uiPage.locator('#allEntities').click();
  assert.equal(await mode.inputValue(),'full');
  assert.equal(await uiPage.getByRole('checkbox',{name:/Камера/}).isEnabled(),false);
  assert.equal(await uiPage.getByRole('checkbox',{name:/Температура/}).isChecked(),true);
  await uiPage.getByRole('checkbox',{name:'Выключить',exact:true}).uncheck();
  await uiPage.locator('#saveDevice').click();await uiPage.locator('#deviceDialog').waitFor({state:'hidden'});
  let group=reg.list().rows[0];assert.equal(group.mode,'full');assert.equal(group.members.length,2);
  assert.deepEqual(group.members.find(m=>m.entity==='light.desk').commands,['turn_on']);
  const card=uiPage.locator('#devicesList .row').filter({hasText:'Стол'});
  await card.getByText('Выбранные сущности · 2').click();
  await card.getByText('Проверить состояние',{exact:true}).first().click();
  await uiPage.getByText('Состояние · on').waitFor();
  // A new physical entity arrives, but neither a saved card nor a freshly opened editor opts it in.
  members.push({key:id(4),entity:'switch.extra',label:'Дополнительный',supported:true,control:true});
  await card.getByText('Настроить',{exact:true}).click();
  await count.filter({hasText:'из 3 доступных'}).waitFor();
  assert.equal(await uiPage.getByRole('checkbox',{name:/Дополнительный/}).isChecked(),false);
  await uiPage.locator('#noEntities').click();await mode.selectOption('approval');
  await uiPage.getByRole('checkbox',{name:/Лампа/}).check();
  await uiPage.locator('#saveDevice').click();await uiPage.locator('#deviceDialog').waitFor({state:'hidden'});
  group=reg.list().rows[0];assert.equal(group.mode,'approval');assert.equal(group.members.length,1);
  await card.getByText('Настроить',{exact:true}).click();await count.filter({hasText:'из 3 доступных'}).waitFor();
  await mode.selectOption('read');await uiPage.locator('#saveDevice').click();await uiPage.locator('#deviceDialog').waitFor({state:'hidden'});
  assert.equal(reg.list().rows[0].mode,'read');
  await card.getByText('Удалить',{exact:true}).click();await card.waitFor({state:'detached'});
  assert.equal(reg.visible.size,0);assert.deepEqual(errors,[]);
});
