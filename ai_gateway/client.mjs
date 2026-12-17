import https from 'node:https';
import { readFileSync as read } from 'node:fs';
import { pathToFileURL } from 'node:url';
export function call(host,dir,id,action,port=8443) {
  if (!/^[a-z0-9][a-z0-9.-]{0,252}$/.test(host) ||
      (id!==undefined && (!/^[a-z][a-z0-9_-]{0,39}$/.test(id) || !/^[a-z][a-z0-9_]{0,30}$/.test(action ?? ''))) ||
      (id===undefined && action!==undefined)) throw Error('arguments');
  return new Promise((resolve,reject)=>{
    const req = https.request({hostname:host,port,agent:false,method:id?'POST':'GET',
      path:id?'/v1/check/'+id+'/'+action:'/v1/targets',headers:{'X-Gateway-Request':'1'},
      key:read(dir+'/client.key'),cert:read(dir+'/client.crt'),ca:read(dir+'/server-ca.crt'),
      minVersion:'TLSv1.3',rejectUnauthorized:true,signal:AbortSignal.timeout(32000)},res=>{
      let body='';
      res.setEncoding('utf8');
      res.on('data',chunk=>{body+=chunk;if(body.length>65536)res.destroy(Error('size'));});
      res.on('error',reject);
      res.on('end',()=>{
        try {resolve({status:res.statusCode,body:JSON.parse(body)});}
        catch { reject(Error('protocol')); }
      });
    });
    req.on('error',reject);
    req.end();
  });
}
if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [host,dir,id,action,...extra] = process.argv.slice(2);
  try {
    if (!host || !dir || extra.length) throw Error();
    const result = await call(host,dir,id,action);
    console.log(JSON.stringify(result.body));
    process.exitCode = result.status!==200 ? 2 : result.body.state==='warning' ? 1 : 0;
  } catch(e) {console.error('Gateway unavailable:',e.code||'check arguments or TLS');process.exitCode=2;}
}
