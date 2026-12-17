import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {startManaged} from '../ai_gateway/setup.mjs';
import {build} from '../ai_gateway/server.mjs';

const root=process.argv[2];
const gateway=startManaged(build,root,'local-ai-gateway',{
  identity:()=>({cert:readFileSync(join(root,'fixture.crt'),'utf8'),key:readFileSync(join(root,'fixture.key'),'utf8')}),
  bind:'127.0.0.1',ingressPort:0,pairPort:0,mcpPort:0,allow:()=>true
});
await once(gateway.ingress,'listening');
console.log(gateway.ingress.address().port);
for await(const line of createInterface({input:process.stdin})){
  if(line==='exit')break;
  console.log(JSON.stringify({pair:gateway.pairing?.address()?.port,mcp:gateway.active?.mcp.address()?.port}));
}
gateway.close();
process.stdin.destroy();
