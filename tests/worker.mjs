import assert from 'node:assert/strict'
let origins=[],scripts=[],listener,db={},tabsOpened=[]
const event={addListener(){}}
const tab={id:6,url:'http://127.0.0.1:8080/'}
globalThis.chrome={storage:{local:{setAccessLevel:async()=>{},get:async x=>({...x,...db}),set:async x=>Object.assign(db,x),clear:async()=>db={}}},alarms:{onAlarm:event,create:async()=>{}},runtime:{id:'x',onMessage:{addListener:f=>listener=f},onStartup:event,onInstalled:event,getURL:p=>'chrome-extension://x/'+p},permissions:{getAll:async()=>({origins}),onRemoved:event},tabs:{create:async t=>tabsOpened.push(t.url),get:async()=>tab,query:async()=>[tab],sendMessage:async()=>{}},scripting:{getRegisteredContentScripts:async()=>scripts,registerContentScripts:async s=>scripts.push(...s),unregisterContentScripts:async()=>scripts=[],executeScript:async()=>{}}}
await import('../apps/browser-extension/worker.js')
const send=(m,s)=>new Promise(resolve=>{if(!listener(m,{id:'x',...s},resolve))resolve(false)})
const frame={url:tab.url,frameId:0,tab}
const popup={url:chrome.runtime.getURL('popup.html')}
const cmd={action:'enable'}
assert.equal(await send('lease',frame),false)
assert.equal(await send(cmd,popup),false)
origins=['http://*/*','https://*/*']
assert.equal(await send(cmd,frame),false)
assert.equal(await send('lease',frame),false)
assert.ok(await send(cmd,popup))
assert.equal(scripts.length,1)
assert.equal(await send('lease',frame),true)
const second={...frame,url:'https://mail.google.com/'}
assert.equal(await send('lease',second),true)
for(const change of [{frameId:1},{url:'chrome://extensions/'},{url:'https://chromewebstore.google.com/'},{id:'foreign'}])assert.equal(await send('lease',{...frame,...change}),false)
await send({action:'exclude',tab:6},popup)
assert.equal(await send('lease',frame),false)
assert.equal(await send('lease',second),true)
assert.equal(await send('report',frame),false)
await send('report',second);await send('feedback',second)
assert.deepEqual(tabsOpened,['https://cybercrime.gov.in/',chrome.runtime.getURL('feedback.html')])
await send({action:'include',host:'127.0.0.1'},popup)
assert.equal(await send('lease',frame),true)
for(const action of ['pause','off']){
 await send({action},popup)
 assert.equal(await send('lease',second),false)
 assert.equal(scripts.length,0)
 await send(cmd,popup)
}
origins=[]
assert.equal(await send('lease',frame),false)
console.log('Global grant, exclusions, pause, off, revoke, origin and action controls passed with mock bindings')
