import assert from 'node:assert/strict'
let origins=[],scripts=[],injected=0,listener
const event={addListener(){}}
const tab={id:6,url:'http://127.0.0.1:8080/'}
globalThis.chrome={runtime:{id:'x',onMessage:{addListener:f=>listener=f},onStartup:event,onInstalled:event,getURL:p=>'chrome-extension://x/'+p},permissions:{getAll:async()=>({origins}),onRemoved:event},tabs:{get:async()=>tab,query:async()=>[tab],sendMessage:async()=>{}},scripting:{getRegisteredContentScripts:async()=>scripts,registerContentScripts:async s=>scripts.push(...s),unregisterContentScripts:async()=>scripts=[],executeScript:async()=>injected++}}
await import('../apps/browser-extension/worker.js')
const send=(m,s)=>new Promise(resolve=>{if(!listener(m,{id:'x',...s},resolve))resolve(false)})
const frame={url:tab.url,frameId:0,tab}
const popup={url:chrome.runtime.getURL('popup.html')}
const cmd={enable:6,match:'http://127.0.0.1/*'}
assert.equal(await send('lease',frame),false)
assert.equal(await send(cmd,popup),false)
origins=[cmd.match]
assert.equal(await send(cmd,frame),false)
assert.equal(await send('lease',frame),false)
assert.equal(await send(cmd,popup),true)
assert.equal(injected,1)
assert.equal(await send('lease',frame),true)
for(const change of [{frameId:1},{url:'http://127.0.0.1:8765/'},{url:'http://other.invalid/'},{id:'foreign'}])assert.equal(await send('lease',{...frame,...change}),false)
origins=[]
assert.equal(await send('lease',frame),false)
console.log('Worker consent, registration, frame, port and revocation checks passed with mock bindings')
