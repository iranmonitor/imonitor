// Use only with the disposable guest described in tests/fixtures/browser-README.md.
'use strict';
if (process.env.IMONITOR_ACCEPT_DISPOSABLE !== '1' || !process.argv[2]) {
  throw Error('Usage in an isolated test lab: IMONITOR_ACCEPT_DISPOSABLE=1 node tests/realtime-live.cjs /private/test-password');
}
const http=require('node:http'), crypto=require('node:crypto'), fs=require('node:fs'), assert=require('node:assert/strict');
const base='http://127.0.0.1:16543/api/v1';
async function api(path,method,token,body) {
 const res=await fetch(base+path,{method,headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:body?JSON.stringify(body):undefined});
 if (!res.ok) throw Error(path+' returned '+res.status);
 return (await res.json()).data;
}
function connect(token,origin) {
 return new Promise((resolve,reject)=>{
 const key=crypto.randomBytes(16).toString('base64');
 const req=http.get(base+'/events',{headers:{Connection:'Upgrade',Upgrade:'websocket','Sec-WebSocket-Key':key,'Sec-WebSocket-Version':'13',...(token?{Authorization:'Bearer '+token}:{}),...(origin?{Origin:origin}:{})}});
 req.on('response',res=>{res.resume();resolve({status:res.statusCode})});
 req.on('error',reject);
 req.on('upgrade',(res,socket,head)=>{
  assert.equal(res.headers['sec-websocket-accept'],crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64'));
  let messages=[],buffer=head;
  function send(op,body) {
   let mask=crypto.randomBytes(4);
   let payload=Buffer.from(body);
   for(let i=0;i<payload.length;i++) payload[i]^=mask[i%4];
   socket.write(Buffer.concat([Buffer.from([128|op,128|payload.length]),mask,payload]));
  }
  socket.on('error',reject);
  socket.on('data',chunk=>{
   buffer=Buffer.concat([buffer,chunk]);
   while(buffer.length>=2) {
    let op=buffer[0]&15,len=buffer[1]&127,n=2;
    if(len===126){if(buffer.length<4)return;len=buffer.readUInt16BE(2);n=4;}
    else if(len===127){if(buffer.length<10)return;len=Number(buffer.readBigUInt64BE(2));n=10;}
    if(buffer.length<n+len)return;
    const data=buffer.subarray(n,n+len);buffer=buffer.subarray(n+len);
    if(op===1) messages.push(JSON.parse(data));
    if(op===9) send(10,data);
    if(op===10) messages.push({type:'pong',text:data.toString()});
    if(op===8) messages.push({type:'closed',code:data.readUInt16BE(0)});
   }
  });
  async function wait(type,topic) {for(let i=0;i<300;i++){let index=messages.findIndex(m=>m.type===type&&(!topic||m.topic===topic));if(index>=0)return messages.splice(index,1)[0];await new Promise(r=>setTimeout(r,50));} throw Error('timed out '+type+' '+topic);}
  resolve({status:101,wait,send,sub:(topics,op='subscribe')=>send(1,JSON.stringify({op,topics})),close:()=>socket.destroy()});
 });
 });
}
(async()=>{
 const password=fs.readFileSync(process.argv[2],'utf8').trimEnd();
 const login=await api('/auth/login','POST',null,{username:'admin',password});
 const token=login.access_token;
 assert.equal((await connect(null,'http://127.0.0.1:16543')).status,401);
 assert.equal((await connect(token,'https://wrong.invalid')).status,403);
 console.log('PASS missing credential + cross-origin rejection');
 const ws=await connect(token);
 assert.equal(ws.status,101);
 ws.sub(['checks','system','activity','alerts','agents']);
 assert.ok((await ws.wait('subscribed')).topics.includes('agents'));
 for(const topic of ['checks','system','alerts','activity']){let data=(await ws.wait('event',topic)).data;assert.ok(topic==='system'?Number.isFinite(data.cpu_percent):Array.isArray(data));console.log('PASS event '+topic);}
 ws.send(9,'ping');assert.equal((await ws.wait('pong')).text,'ping');
 ws.sub(['system'],'unsubscribe');assert.ok(!(await ws.wait('subscribed')).topics.includes('system'));
 if(process.env.IMONITOR_BROWSER_GRE==='1'){
  const job=await api('/speed-tests','POST',token,{check_id:'gre-sample',duration:3,streams:1,direction:'upload',path:'tunnel',transport:'tcp',bandwidth_mbps:3});
  const topic='speed:'+job.job_id;
  ws.sub([topic]); await ws.wait('subscribed');
  let done=false,progress=false;
  for(let n=0;n<30;n++){
   const {data}=await ws.wait('event',topic);
   assert.equal(data.job_id,job.job_id);
   assert.ok(!data.ping.raw_output && !data.upload.raw_output);
   if(data.finished_at_unix!=null){assert.equal(data.path_verified,true);done=true;break;}
   progress=true;
  }
  assert.ok(progress && done);
  console.log('PASS active and completed GRE speed events');
 }
 ws.close();console.log('PASS pong + unsubscribe');
 const grant=await api('/tokens','POST',token,{name:'ws-qa',scopes:['monitoring:read'],expires_in:120});
 const limited=await connect(grant.access_token);
 assert.equal(limited.status,101);
 limited.sub(['agents']);assert.equal((await limited.wait('error')).code,'forbidden');
 limited.sub(['checks']);assert.equal((await limited.wait('error')).code,'forbidden');
 limited.sub(['system']);await limited.wait('subscribed');await limited.wait('event','system');
 console.log('PASS scope enforcement and resubscription');
 await api('/tokens/'+grant.id,'DELETE',token);limited.sub(['system']);assert.equal((await limited.wait('closed')).code,1008);
 limited.close();await api('/auth/logout','POST',token);console.log('PASS revoked credential closes socket');
})().then(()=>process.exit(0)).catch(e=>{console.log(e.stack);process.exit(1)});
