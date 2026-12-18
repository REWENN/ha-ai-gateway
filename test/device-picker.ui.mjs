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
test('the real Ingress picker filters by device and room, shows current states, and never grants power implicitly',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-ui-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const device='a'.repeat(32),owner='b'.repeat(32),other='c'.repeat(32),loose='d'.repeat(32),items=new Map();
  const id=i=>i.toString(16).padStart(32,'0');
  const desk={key:'desk',label:'Кабинет'}, kitchen={key:'kitchen',label:'Кухня'};
  const registry=[{key:device,label:'Ёжик на столе',rooms:[desk,kitchen],unassigned:false},
    {key:other,label:'Модуль кухни',rooms:[kitchen],unassigned:false},{key:loose,label:'Выключатель Дачи',rooms:[],unassigned:true}];
  const members=[{key:id(1),entity:'light.desk',label:'Лампа',supported:true,control:true,room:desk,state:'on'},
    {key:id(2),entity:'sensor.temp',label:'Температура',supported:true,control:false,room:kitchen,state:'22.4',unit:'°C'},
    {key:id(3),entity:'camera.desk',label:'Камера',supported:false,control:false,room:desk}];
  const reg=devices({targets:[],approver_id:owner},items,dir,()=>{},()=>({online:true,master:true}),
    async q=>q.view==='devices'?{ok:true,rows:registry,next:null}:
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
  const choice=uiPage.locator('#registryDevice'), search=uiPage.getByRole('searchbox',{name:'Поиск по названию'}),
        room=uiPage.getByLabel('Комната',{exact:true}), more=uiPage.locator('#registryFilterStatus');
  const options=()=>choice.locator('option').evaluateAll(o=>o.map(x=>x.value));
  const lamp=uiPage.locator('.registry-entity').filter({hasText:'light.desk'});
  const check=(parent,name)=>parent.getByRole('checkbox',{name,exact:typeof name==='string'});
  const on=check(lamp,'Включить'),off=check(lamp,'Выключить');
  const confirmSave=async()=>{await uiPage.locator('#saveDevice').click();await uiPage.locator('#deviceDialog').waitFor({state:'hidden'})};
  await uiPage.locator('#addDevice').click();
  await mode.selectOption('approval');await type.selectOption('ha_device');assert.equal(await mode.inputValue(),'approval');
  await more.filter({hasText:'Найдено: 3'}).waitFor();
  await room.selectOption({label:'Без комнаты'});
  assert.deepEqual(await options(),['',loose]);
  await room.selectOption({label:'Кухня'});
  assert.deepEqual(new Set(await options()),new Set(['',device,other]));
  await search.fill('ЕЖИК');
  assert.deepEqual(await options(),['',device]);
  await search.fill('Нет такого');
  await more.filter({hasText:'Ничего не найдено'}).waitFor();
  assert.equal(await choice.isEnabled(),false);
  await search.fill('ЕЖИК');
  await choice.selectOption(device);
  await count.filter({hasText:'из 2 доступных'}).waitFor();
  await lamp.getByText('Кабинет · Включено',{exact:true}).waitFor();
  await uiPage.getByText('Кухня · 22.4 °C',{exact:true}).waitFor();
  assert.equal(await uiPage.getByRole('checkbox',{name:/Камера/}).isEnabled(),false);

  // The selection remains even if an alternate device filter excludes the active one.
  await room.selectOption({label:'Без комнаты'});
  assert.equal(await choice.inputValue(),device);
  await choice.locator('option:checked').filter({hasText:'вне фильтра'}).waitFor({state:'attached'});
  await mode.selectOption('read');await uiPage.locator('#allEntities').click();
  assert.equal(await check(uiPage,/Температура/).isChecked(),true);
  assert.equal(await on.isEnabled(),false);
  assert.equal(await on.isChecked(),false);
  assert.equal(await off.isChecked(),false);
  await mode.selectOption('full');
  assert.equal(await on.isChecked(),false);
  assert.equal(await off.isChecked(),false);
  await confirmSave();
  let group=reg.list().rows[0];assert.equal(group.mode,'full');assert.equal(group.members.length,2);
  assert.ok(group.members.every(m=>!m.commands.length));
  assert.ok([...reg.visible.values()].every(m=>m.mode==='read'&&!m.changes));
  const card=uiPage.locator('#devicesList .row').filter({hasText:'Ёжик на столе'});
  await card.getByText('Выбранные сущности · 2').click();
  await card.getByText('Проверить состояние',{exact:true}).first().click();
  await uiPage.getByText('Состояние · on').waitFor();

  // Only an explicit command checkbox can grant a command. Refresh updates state, not rights.
  const edit=()=>card.getByText('Настроить',{exact:true}).click();
  await edit();await count.filter({hasText:'из 2 доступных'}).waitFor();
  assert.equal(await on.isChecked(),false);
  await on.check();
  members[0].state='off';
  await uiPage.locator('#refreshRegistry').click();
  await lamp.getByText('Кабинет · Выключено',{exact:true}).waitFor();
  assert.equal(await on.isChecked(),true);
  await uiPage.locator('#allEntities').click();
  assert.equal(await on.isChecked(),true);
  assert.equal(await off.isChecked(),false);
  await confirmSave();
  assert.deepEqual(reg.list().rows[0].members.find(m=>m.entity==='light.desk').commands,['turn_on']);

  // A new physical entity arrives, but neither a saved card nor a freshly opened editor opts it in.
  members.push({key:id(4),entity:'switch.extra',label:'Дополнительный',supported:true,control:true,room:null,state:'unavailable'});
  await edit();await count.filter({hasText:'из 3 доступных'}).waitFor();
  await uiPage.getByText('Без комнаты · Недоступно',{exact:true}).waitFor();
  assert.equal(await check(uiPage,/Дополнительный/).isChecked(),false);
  assert.equal(await on.isChecked(),true);
  await mode.selectOption('read');
  assert.equal(await on.isChecked(),true);
  assert.equal(await on.isEnabled(),false);
  await confirmSave();
  assert.equal(reg.list().rows[0].mode,'read');
  assert.deepEqual(reg.list().rows[0].members.find(m=>m.entity==='light.desk').commands,['turn_on']);
  await edit();await count.filter({hasText:'из 3 доступных'}).waitFor();
  await mode.selectOption('approval');
  assert.equal(await on.isChecked(),true);
  assert.equal(await off.isChecked(),false);
  await uiPage.locator('#noEntities').click();
  await lamp.getByRole('checkbox',{name:/Лампа/}).check();
  assert.equal(await on.isChecked(),false);
  assert.equal(await off.isChecked(),false);
  await off.check();
  await confirmSave();
  group=reg.list().rows[0];assert.equal(group.mode,'approval');assert.equal(group.members.length,1);
  assert.deepEqual(group.members[0].commands,['turn_off']);
  await card.getByText('Удалить',{exact:true}).click();await card.waitFor({state:'detached'});
  assert.equal(reg.visible.size,0);assert.deepEqual(errors,[]);
});
