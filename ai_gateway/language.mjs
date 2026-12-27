// Translate only exact literals in the bundled templates, before any request data
// is available. Device names, files, command previews and output are never translated.
import {readFileSync} from 'node:fs';

const messages=new Map(Object.entries(JSON.parse(readFileSync(new URL('./en.json',import.meta.url),'utf8'))));
function english(source){
  return source.split(/(<script>[\s\S]*?<\/script>)/g).map((part,index)=>{
    if(index%2){
      // The panel uses single-quoted strings. Escape translations for inline JS.
      return part.replace(/'((?:\\.|[^'\\\r\n])*)'/g,(original,key)=>{
        if(!messages.has(key))return original;
        return JSON.stringify(messages.get(key).replaceAll('\\n','\n')).replaceAll('<','\\u003c');
      });
    }
    return part.replace(/"([^"\r\n]*)"|>([^<>\r\n]+)(?=<|\r?$)/gm,(original,attr,content)=>{
      const key=attr??content.trim();
      if(!messages.has(key))return original;
      return original.replace(key,()=>messages.get(key).replaceAll('"','&quot;').replaceAll('<','&lt;'));
    });
  }).join('').replace('<html lang="ru">','<html lang="en">');
}

const selector='<select id="gatewayLanguage" aria-label="Язык" style="font:inherit;font-size:14px;background:#17252e;color:#edf4f9;border:1px solid #496273;border-radius:8px;padding:6px 8px"><option value="en">English</option><option value="ru">Русский</option></select>';
const preference=String.raw`<script>
(()=>{
  const lang=document.documentElement.lang;
  const key='ha_ai_gateway.language';
  const url=new URL(location.href);
  try{
    const saved=localStorage.getItem(key);
    if(!url.searchParams.has('lang')&&(saved==='en'||saved==='ru')&&saved!==lang){
      url.searchParams.set('lang',saved);
      location.replace(url.href);
    }
  }catch{}
  document.addEventListener('DOMContentLoaded',()=>{
    const select=document.getElementById('gatewayLanguage');
    select.value=lang;
    select.onchange=()=>{
      try{localStorage.setItem(key,select.value)}catch{}
      url.searchParams.set('lang',select.value);
      location.replace(url.href);
    };
  });
})();
</script>`;

export function pages(template){
  const ru=template.replace('<!-- LANGUAGE -->',selector).replace('</title>','</title>'+preference);
  return {ru,en:english(ru)};
}
export function language(req){
  const selected=req.url.split('?lang=')[1];
  if(selected==='ru'||selected==='en')return selected;
  const first=(req.headers['accept-language']||'').split(/[,;]/)[0].trim();
  return /^ru(?:-|$)/i.test(first)?'ru':'en';
}
export const panelPath=url=>/^\/(?:\?lang=(?:en|ru))?$/.test(url);
export const setupPath=url=>/^\/setup(?:\?lang=(?:en|ru))?$/.test(url);
