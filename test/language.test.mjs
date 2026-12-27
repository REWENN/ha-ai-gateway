import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {pages,language,setupPath,panelPath} from '../ai_gateway/language.mjs';

test('Localize every UI message in the templates and keep the Russian search normalizer',()=>{
  for(const page of ['index','devices','setup']){
    const source=readFileSync(new URL('../ai_gateway/'+page+'.html',import.meta.url),'utf8');
    const {en,ru}=pages(source);
    assert.match(ru,/[А-Яа-я]/);
    assert.doesNotMatch(en.replaceAll('Русский','').replaceAll("replaceAll('ё','е')",''),/[А-Яа-яЁё]/);
    for(const template of [en,ru])
      for(const [,script] of template.matchAll(/<script>([\s\S]*?)<\/script>/g))new Function(script);
  }
});
test('Language changes are restricted to the two HTML pages',()=>{
  const pick=(url,preference)=>language({url,headers:{'accept-language':preference}});
  assert.equal(pick('/','ru-RU,ru;q=0.9,en;q=0.7'),'ru');
  assert.equal(pick('/','de-DE,en;q=0.8'),'en');
  assert.equal(pick('/?lang=en','ru'),'en');
  assert.equal(pick('/setup?lang=ru','en-US'),'ru');
  for(const url of ['/v1/requests?lang=en','/?lang=xx','/?lang=ru&next=/','/setup?lang=ru#test']){
    assert.equal(setupPath(url)||panelPath(url),false);
  }
});
