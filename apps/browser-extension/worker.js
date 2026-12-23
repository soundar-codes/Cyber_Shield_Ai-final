// Consent lives in Chrome's exact-host permission AND an explicit registration.
const local='http://127.0.0.1/*'
function scope(url){
 try{
  const u=new URL(url)
  if(u.origin==='http://127.0.0.1:8080')return local
  if(u.protocol==='https:'&&!u.port&&/^[a-z0-9.-]+$/.test(u.hostname))return u.origin+'/*'
 }catch{}
 return null
}
const registered=()=>chrome.scripting.getRegisteredContentScripts()
const grants=async()=>new Set((await chrome.permissions.getAll()).origins)
async function allowed(match){
 return !!match && (await grants()).has(match) && (await registered()).some(s=>s.matches[0]===match)
}
async function sync(enable){
 const valid=await grants()
 const active=[]
 for(const s of await registered()){
  const match=s.matches[0]
  if(!valid.has(match)){
   await chrome.scripting.unregisterContentScripts({ids:[s.id]})
   for(const tab of await chrome.tabs.query({}))chrome.tabs.sendMessage(tab.id,{stop:match}).catch(()=>{})
  }else active.push(match)
 }
 if(enable && valid.has(enable) && !active.includes(enable)){
  await chrome.scripting.registerContentScripts([{id:'cs-'+crypto.randomUUID(),matches:[enable],js:['auto.js'],runAt:'document_idle',persistAcrossSessions:true}])
  active.push(enable)
 }
 for(const match of active){
  for(const tab of await chrome.tabs.query({url:match})){
   if(scope(tab.url)===match)await chrome.scripting.executeScript({target:{tabId:tab.id},files:['auto.js']}).catch(()=>{})
  }
 }
 return active
}
let queue=Promise.resolve()
function reconcile(origin){
 queue=queue.catch(()=>{}).then(()=>sync(origin))
 return queue
}
chrome.runtime.onStartup.addListener(()=>reconcile())
chrome.runtime.onInstalled.addListener(()=>reconcile())
chrome.permissions.onRemoved.addListener(()=>reconcile())
chrome.runtime.onMessage.addListener((msg,sender,reply)=>{
 if(sender.id!==chrome.runtime.id)return
 if(msg==='lease'&&sender.frameId===0&&sender.tab){
  allowed(scope(sender.url)).then(reply,()=>reply(false))
  return true
 }
 if(sender.url!==chrome.runtime.getURL('popup.html'))return
 if(!Number.isInteger(msg?.enable))return
 chrome.tabs.get(msg.enable).then(t=>{
  const match=scope(t.url)
  if(!match||match!==msg.match)return false
  return reconcile(match).then(()=>allowed(match))
 }).then(reply,()=>reply(false))
 return true
})
