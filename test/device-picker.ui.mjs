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

test('Keenetic wizard keeps credentials private, defaults to read and supports all three modes',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-keenetic-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const owner='b'.repeat(32),items=new Map();
  const reg=devices({targets:[],approver_id:owner},items,dir,()=>{},()=>({online:true,master:true}));
  const read=f=>readFileSync(new URL('../ai_gateway/'+f,import.meta.url),'utf8');
  const [ui,script]=read('devices.html').split('<script>');
  const html=read('index.html').replace('<!-- DEVICES -->',()=>ui).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
  const srv=createServer(makeHandler(items,()=>assert.fail(),'ingress',()=>true,html,async(_,c,send)=>send(200,[]),reg));
  await new Promise(ok=>srv.listen(0,'127.0.0.1',ok));t.after(()=>srv.close());
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});t.after(()=>browser.close());
  const p=await browser.newPage({locale:'ru-RU',extraHTTPHeaders:{'x-remote-user-id':owner}});
  p.setDefaultTimeout(5500);
  const messages=[];p.on('dialog',d=>{messages.push(d.message());return d.accept()});
  await p.goto('http://127.0.0.1:'+srv.address().port);
  const field=k=>p.locator('#deviceForm [name='+k+']');
  await p.locator('#addDevice').click();
  await field('type').selectOption('keenetic');
  assert.equal(await field('mode').inputValue(),'read');
  assert.equal(await field('port').inputValue(),'443');
  await field('auth').selectOption('http');
  assert.equal(await field('port').inputValue(),'80');
  for(const [k,v] of Object.entries({label:'Office',id:'office',host:'192.168.1.1',user:'observer',secret:'test only'}))
    await field(k).fill(v);
  const save=async()=>{await p.locator('#saveDevice').click();await p.locator('#deviceDialog').waitFor({state:'hidden'})};
  await save();
  assert.equal(items.get('office').mode,'read');
  const card=p.locator('#devicesList .row').filter({hasText:'Office'});
  for(const mode of ['approval','full']){
    await card.getByText('Настроить',{exact:true}).click();
    assert.equal(await field('secret').inputValue(),'');
    await field('mode').selectOption(mode);
    await save();
    assert.equal(items.get('office').mode,mode);
    assert.equal(items.get('office').router.secret,'test only');
  }
  assert.ok(messages.some(s=>s.includes('Keenetic CLI')));
  await card.getByText('Настроить',{exact:true}).click();
  await field('host').fill('192.168.1.2');
  await p.locator('#saveDevice').click();
  await p.locator('#deviceError').filter({hasText:/./}).waitFor();
  assert.equal(items.get('office').router.host,'192.168.1.1');
});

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
  const uiPage=await browser.newPage({locale:'ru-RU',extraHTTPHeaders:{'x-remote-user-id':owner}});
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

test('large picker applies both bulk actions to every filtered page without changing hidden grants',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'haig-scale-ui-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const k=i=>i.toString(16).padStart(32,'0'), owner='a'.repeat(32), allDevices=1100, allEntities=1065;
  const items=new Map(), dev=k(1042), room={key:'lab',label:'Лаборатория'};
  const registry=Array.from({length:allDevices},(_,i)=>({key:k(i+1),label:'Стенд '+String(i+1).padStart(4,'0'),rooms:[room]}));
  const members=Array.from({length:allEntities},(_,i)=>({key:k(i+1),entity:'switch.scale_'+String(i+1).padStart(4,'0'),
    label:'Сущность '+String(i+1).padStart(4,'0'),supported:true,control:true,room,state:'off'}));
  const byKey=new Map(members.map(m=>[m.key,m])), checks=[];
  let expectedRuntimeSize=39;
  const raw={approver_id:owner,targets:Array.from({length:39},(_,i)=>({id:'website_'+i,https:['example.org']}))};
  const pageAt=(rows,cursor)=>{
    const remaining=rows.filter(r=>r.key>cursor);
    return {ok:true,rows:remaining.slice(0,24),next:remaining.length>24?remaining[23].key:null};
  };
  const discover=async q=>{
    if(q.view==='devices')return pageAt(registry,q.cursor);
    if(q.view==='entities')return pageAt(members,q.cursor);
    assert.equal(q.device,dev);
    assert.ok(q.members.length>0&&q.members.length<=(q.include_room?20:48));
    assert.equal(q.include_original_name===true,q.include_room===true);
    checks.push(q);
    assert.ok(q.members.every(m=>byKey.get(m.key)?.entity===m.entity));
    assert.equal(items.size,expectedRuntimeSize); // Both verification passes leave the old catalogue active.
    return {ok:true,...(q.include_room?{rows:q.members.map(m=>({key:m.key,entity:m.entity,room:room.label}))}:{})};
  };
  const reg=devices(raw,items,dir,()=>{},()=>({online:true,master:true}),discover);
  const read=name=>readFileSync(new URL('../ai_gateway/'+name,import.meta.url),'utf8');
  const [ui,script]=read('devices.html').split('<script>');
  const page=read('index.html').replace('<!-- DEVICES -->',()=>ui).replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
  const srv=createServer(makeHandler(items,async()=>({state:'ok',ms:1,data:{metrics:{state:'on'}}}),'ingress',()=>true,page,
    async(_req,_channel,send)=>send(200,[]),reg));
  await new Promise(ok=>srv.listen(0,'127.0.0.1',ok));t.after(()=>srv.close());
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});t.after(()=>browser.close());
  const p=await browser.newPage({locale:'ru-RU',extraHTTPHeaders:{'x-remote-user-id':owner}});
  p.setDefaultTimeout(15000);const errors=[];p.on('pageerror',err=>errors.push(String(err)));
  p.on('dialog',d=>d.accept());
  await p.goto('http://127.0.0.1:'+srv.address().port);
  const rows=p.locator('#devicesList .row');
  await p.locator('#policyInfo').filter({hasText:'Подключено: 39'}).waitFor();
  assert.equal(await rows.count(),25); // 24 cards plus the independent HA policy card.
  await p.getByRole('button',{name:'Следующая страница подключённых устройств'}).click();
  assert.equal(await rows.count(),16);
  await p.getByRole('searchbox',{name:'Поиск подключённых устройств'}).fill('website_38');
  await rows.filter({hasText:'website_38'}).waitFor();
  assert.equal(await rows.count(),2);

  await p.locator('#addDevice').click();
  await p.locator('[name=type]').selectOption('ha_device');
  await p.locator('#registryFilterStatus').filter({hasText:'Найдено: '+allDevices}).waitFor();
  const choice=p.locator('#registryDevice');
  assert.equal(await choice.locator('option').count(),41);
  await p.getByRole('button',{name:'Следующая страница устройств HA'}).click();
  assert.equal(await choice.locator('option').nth(1).getAttribute('value'),k(41));
  await p.getByRole('searchbox',{name:'Поиск по названию'}).fill('Стенд 1042');
  await choice.selectOption(dev);

  const status=p.locator('#registryStatus'), entitySearch=p.getByRole('searchbox',{name:'Поиск сущности'});
  await status.filter({hasText:'из '+allEntities+' доступных'}).waitFor();
  assert.equal(await p.locator('.registry-entity').count(),32);
  await p.getByRole('button',{name:'Следующая страница сущностей',exact:true}).click();
  await p.locator('.registry-entity').first().filter({hasText:'Сущность 0033'}).waitFor();

  await p.locator('[name=mode]').selectOption('full');
  await entitySearch.fill('switch.scale_1050');
  await p.locator('#allEntities').click();
  await status.filter({hasText:'Выбрано: 1 из '+allEntities}).waitFor();
  assert.equal(await p.getByRole('checkbox',{name:'Включить',exact:true}).isChecked(),false);
  assert.equal(await p.getByRole('checkbox',{name:'Выключить',exact:true}).isChecked(),false);
  await p.getByRole('checkbox',{name:'Выключить',exact:true}).check();
  await entitySearch.fill('switch.scale_0099');
  await p.locator('#allEntities').click();
  await p.getByRole('checkbox',{name:'Включить',exact:true}).check();
  await entitySearch.clear();
  await p.locator('#allEntities').click();
  await status.filter({hasText:'Выбрано: '+allEntities+' из '+allEntities}).waitFor();
  await status.filter({hasText:'Список будет проверен по частям'}).waitFor();
  assert.equal(await p.locator('.registry-entity').count(),32);
  assert.equal(await p.getByRole('checkbox',{name:'Включить',exact:true}).first().isChecked(),false);
  assert.equal(await p.getByRole('checkbox',{name:'Выключить',exact:true}).first().isChecked(),false);
  await p.locator('#saveDevice').click();
  await p.locator('#deviceDialog').waitFor({state:'hidden',timeout:15000});
  let group=reg.list().rows.at(-1);
  const set=group.members.find(m=>m.entity==='switch.scale_1050');
  assert.equal(group.mode,'full');assert.equal(group.members.length,allEntities);
  const grants=checks.filter(check=>!check.include_room), metadata=checks.filter(check=>check.include_room);
  assert.equal(grants.length,Math.ceil(allEntities/48));
  assert.equal(metadata.length,Math.ceil(allEntities/20));
  for(const pass of [grants,metadata]){
    assert.deepEqual(pass.flatMap(check=>check.members.map(m=>m.key)).sort(),members.map(m=>m.key));
  }
  assert.equal(group.members.filter(m=>m.commands.length).length,2);
  assert.deepEqual(set.commands,['turn_off']);
  assert.equal(set.room,room.label);
  assert.equal(reg.visible.size,allEntities);
  const card=p.locator('#devicesList .row').filter({hasText:'Стенд 1042'});
  await card.getByText('Выбранные сущности · '+allEntities,{exact:true}).click();
  await card.getByRole('button',{name:'Проверить состояние',exact:true}).first().waitFor();
  assert.equal(await card.getByRole('button',{name:'Проверить состояние',exact:true}).count(),32);
  await card.getByRole('button',{name:'Следующая страница выбранных сущностей'}).click();
  await card.getByText('switch.scale_0033',{exact:true}).waitFor();

  // Remove a 99-entity filter match while on page two; the remaining 966 and
  // their grants must survive the actual save, not just the checkbox redraw.
  const outside=allEntities-99, select=p.locator('#allEntities'), clear=p.locator('#noEntities');
  const btnNext=p.getByRole('button',{name:'Следующая страница сущностей',exact:true});
  const edit=async()=>{
    await card.getByRole('button',{name:'Настроить',exact:true}).click();
    await status.filter({hasText:'из '+allEntities+' доступных'}).waitFor();
  };
  const submit=async()=>{
    await p.locator('#saveDevice').click();
    await p.locator('#deviceDialog').waitFor({state:'hidden',timeout:15000});
  };
  expectedRuntimeSize=39+allEntities;
  await edit();
  await entitySearch.fill('switch.scale_00');
  await status.filter({hasText:'Найдено по поиску: 99.'}).waitFor();
  await btnNext.click();
  await clear.click();
  await status.filter({hasText:'Выбрано: '+outside+' из '+allEntities}).waitFor();
  await status.filter({hasText:'Выбрано вне поиска: '+outside+'.'}).waitFor();
  assert.equal(await clear.isEnabled(),false);
  assert.equal(await p.getByRole('checkbox',{name:/Сущность 0033/}).isChecked(),false);
  await submit();
  group=reg.list().rows.at(-1);
  assert.equal(group.mode,'full');assert.equal(group.members.length,outside);
  assert.equal(group.members.some(m=>m.entity.startsWith('switch.scale_00')),false);
  assert.deepEqual(group.members.find(m=>m.entity==='switch.scale_1050').commands,['turn_off']);

  // Selecting all matches from page two brings all 99 back, without restoring
  // revoked commands, and doesn't disturb the explicitly saved hidden command.
  expectedRuntimeSize=39+outside;
  await edit();
  await entitySearch.fill('несуществующая сущность');
  assert.equal(await select.isEnabled(),false);assert.equal(await clear.isEnabled(),false);
  await entitySearch.fill('switch.scale_00');await btnNext.click();
  await select.click();
  await status.filter({hasText:'Выбрано: '+allEntities+' из '+allEntities}).waitFor();
  await entitySearch.fill('switch.scale_0099');
  assert.equal(await p.getByRole('checkbox',{name:'Включить',exact:true}).isChecked(),false);
  assert.equal(await p.getByRole('checkbox',{name:'Выключить',exact:true}).isChecked(),false);
  await entitySearch.fill('switch.scale_1050');
  assert.equal(await p.getByRole('checkbox',{name:'Выключить',exact:true}).isChecked(),true);
  await submit();
  group=reg.list().rows.at(-1);
  assert.equal(group.mode,'full');assert.equal(group.members.length,allEntities);
  assert.equal(group.members.filter(m=>m.commands.length).length,1);
  assert.deepEqual(group.members.find(m=>m.entity==='switch.scale_0099').commands,[]);
  assert.deepEqual(group.members.find(m=>m.entity==='switch.scale_1050').commands,['turn_off']);
  assert.deepEqual(errors,[]);
});
