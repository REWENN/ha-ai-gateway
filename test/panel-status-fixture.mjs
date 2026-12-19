export const owner='b'.repeat(32);
export const card={
  op:'add',id:'lab_status',label:'VPS состояния',type:'ssh',host:'target.example.org',port:22,user:'maint',
  auth:'generated',hostKey:'ssh-ed25519 '+Buffer.alloc(51,1).toString('base64'),actions:['uptime'],
  mode:'read',commands:[],files:[],shared:true,sourceDdns:{mode:'manual',source:'wan.example.org',port:8447}
};
