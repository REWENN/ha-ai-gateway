// Real templates with local-only, synthetic responses. Set HAIG_SCREENSHOTS=1 to regenerate the gallery.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {readFileSync,mkdirSync} from 'node:fs';
import {createRequire} from 'node:module';
import {makeHandler} from '../ai_gateway/server.mjs';
import {pages,language,setupPath} from '../ai_gateway/language.mjs';

const {chromium}=createRequire(import.meta.url)('playwright');
const read=name=>readFileSync(new URL('../ai_gateway/'+name,import.meta.url),'utf8');
const [markup,script]=read('devices.html').split('<script>');
const dashboard=read('index.html').replace('<!-- DEVICES -->',()=>markup)
  .replace('<!-- DEVICES_SCRIPT -->',()=>'<script>'+script);
const setup=pages(read('setup.html'));
const rows=[
  {label:'Living room',id:'living_room',type:'native',entity:'sensor.living_room_temperature',actions:['state'],mode:'read'},
  {label:'Media server',id:'media',type:'ssh',host:'nas.example.org',port:22,user:'observer',shared:true,auth:'existing',
    actions:['disk','memory','uptime','cpu'],mode:'read'},
  {label:'Keenetic',id:'router',host:'router.example.org',type:'keenetic',port:443,auth:'https',user:'operator',
    actions:['router','firmware','interfaces','wifi','mesh','clients','vpn'],hasSecret:true,mode:'approval'},
  {label:'Workshop fan',id:'fan',type:'native',entity:'fan.workshop',actions:['state'],commands:['turn_on','turn_off'],mode:'approval'}
].map(r=>({published:true,managed:true,commands:[],files:[],...r}));
const fixture={home:'approval',rows,history:[],bridge:{online:true,master:false},rev:'demo',catalogRev:'demo'};
const queue=[{kind:'admin',id:'homeassistant',name:'ha_ai_gateway__dashboards',state:'pending',
  request:'00000000-0000-4000-8000-000000000001',source:'mcp',mode:'approval',
  text:JSON.stringify({operation:'create',url_path:'garden-view',title:'Garden',show_in_sidebar:true},null,2),
  expires:'2030-01-01T14:30:00Z'}];
const registry={owns:()=>true,handler:(req,send)=>send(200,fixture)};
const serve=makeHandler(new Map(),()=>assert.fail(),'ingress',()=>true,dashboard,
  (req,source,send)=>send(200,queue),registry);

test('Ingress and pairing choose a language, remember it, and leave device data intact',async t=>{
  const server=createServer((req,res)=>{
    if(setupPath(req.url)){res.setHeader('Content-Type','text/html; charset=utf-8');res.end(setup[language(req)]);return}
    return serve(req,res);
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());
  const base='http://127.0.0.1:'+server.address().port;
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});
  t.after(()=>browser.close());
  const page=await browser.newPage({locale:'en-US',timezoneId:'UTC',viewport:{width:1000,height:900}});
  page.setDefaultTimeout(6000);
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',r=>r.request().url().startsWith(base+'/')?r.continue():r.abort());
  async function capture(name,element){
    if(process.env.HAIG_SCREENSHOTS!=='1')return;
    mkdirSync('docs/images',{recursive:true});
    await (element??page).screenshot({path:'docs/images/'+name+'.png',animations:'disabled'});
  }
  const lang=async l=>page.locator('html[lang='+l+'] #gatewayLanguage').waitFor();
  const select=async l=>{await page.selectOption('#gatewayLanguage',l);await lang(l)};
  await page.goto(base+'/setup');await lang('en');
  assert.equal(await page.locator('#issue').innerText(),'Generate code');
  await page.setViewportSize({width:820,height:760});
  await page.setViewportSize({width:820,height:670});
  await capture('pairing');
  await select('ru');assert.equal(await page.locator('#issue').innerText(),'Получить код');
  await page.goto(base+'/');await lang('ru');
  await page.getByText('Проверить связь',{exact:true}).first().waitFor();
  await page.setViewportSize({width:1000,height:900});
  await select('en');
  await page.getByText('Test connection',{exact:true}).first().waitFor();
  await page.locator('#queue pre').waitFor();
  assert.equal(await page.locator('#queue pre').innerText(),queue[0].text);
  const focus=await page.locator('#queue').evaluate(el=>Math.ceil(el.getBoundingClientRect().bottom+24));
  await page.setViewportSize({width:1000,height:focus});
  await capture('approval');
  await page.setViewportSize({width:1000,height:1100});
  const card=page.locator('#devicesList .row').filter({hasText:'router.example.org'});
  await card.getByText('Configure',{exact:true}).click();
  assert.equal(await page.locator('[name=secret]').inputValue(),'');
  assert.equal(await page.locator('[name=mode]').inputValue(),'approval');
  await capture('router',page.locator('#deviceDialog'));
  await page.locator('#closeDevice').click();
  queue.length=0;
  await page.reload();await lang('en');
  await page.getByText('Test connection',{exact:true}).first().waitFor();
  await page.locator('#queue small').waitFor();
  const height=await page.locator('#devicesList').evaluate(el=>Math.ceil(el.getBoundingClientRect().bottom+62));
  await page.setViewportSize({width:1000,height});
  await capture('devices');
  await select('ru');await page.getByText('Проверить связь',{exact:true}).first().waitFor();
  const ruHeight=await page.locator('#devicesList').evaluate(el=>Math.ceil(el.getBoundingClientRect().bottom+62));
  await page.setViewportSize({width:1000,height:ruHeight});
  await capture('devices-ru');
  await page.setViewportSize({width:375,height:800});
  await select('en');await page.getByText('Test connection',{exact:true}).first().waitFor();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await page.goto(base+'/setup');await lang('en');
  assert.deepEqual(errors,[]);
});
