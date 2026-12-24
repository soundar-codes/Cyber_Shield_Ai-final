const origins=['http://*/*','https://*/*']
const local=chrome.storage.local
const ready=local.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'})
const registered=()=>chrome.scripting.getRegisteredContentScripts()
const complete=async()=>{const g=await chrome.permissions.getAll();return origins.every(o=>g.origins?.includes(o))}
function host(url){
 try{
  const u=new URL(url)
  if(['http:','https:'].includes(u.protocol)&&!['chromewebstore.google.com','chrome.google.com'].includes(u.hostname))return u.hostname
 }catch{}
 return ''
}
async function settings(){
 await ready
 const s=await local.get({enabled:false,excluded:[],until:0})
 return {...s,granted:await complete()}
}
function enabled(s){return s.enabled&&s.granted&&s.until<=Date.now()}
async function allowed(url){
 const s=await settings()
 const site=host(url)
 return !!site&&enabled(s)&&!s.excluded.includes(site)
}
async function reconcile(){
 const s=await settings()
 const scripts=await registered()
 const remove=scripts.filter(x=>!enabled(s)||x.id!=='global-v7').map(x=>x.id)
 if(remove.length)await chrome.scripting.unregisterContentScripts({ids:remove})
 if(enabled(s)&&!scripts.some(x=>x.id==='global-v7'))
  await chrome.scripting.registerContentScripts([{id:'global-v7',matches:origins,js:['auto.js'],runAt:'document_idle',persistAcrossSessions:true}])
 for(const t of await chrome.tabs.query({})){
  const site=host(t.url)
  if(!enabled(s)||!site||s.excluded.includes(site)){
   chrome.tabs.sendMessage(t.id,{stop:true}).catch(()=>{})
  }else chrome.scripting.executeScript({target:{tabId:t.id},files:['auto.js']}).catch(()=>{})
 }
 return s
}
let queue=Promise.resolve()
function change(fn){
 queue=queue.catch(()=>{}).then(async()=>{await ready;await fn();return reconcile()})
 return queue
}
const recover=()=>change(async()=>{if(!await complete())await local.set({enabled:false})})
chrome.runtime.onInstalled.addListener(d=>{
 recover()
 if(d.reason==='install')chrome.runtime.openOptionsPage()
})
chrome.runtime.onStartup.addListener(recover)
chrome.permissions.onAdded?.addListener(()=>change(async()=>{if(await complete())await local.set({enabled:true,until:0})}))
chrome.permissions.onRemoved.addListener(()=>change(()=>local.set({enabled:false})))
chrome.alarms.onAlarm.addListener(a=>{
 if(a.name==='resume')recover()
 if(a.name==='threat-refresh')expireThreatFeed()
})
const defaultFeed={provider:'None (Offline local rules)',version:0,hashes:[],lastSuccessAt:0,nextRefreshAt:0,expires:0,offlineMode:true,state:'offline'}
async function expireThreatFeed(){
 await ready
 const f=await threatStatus()
 if(!f.offlineMode&&f.expires&&Date.now()>=f.expires){
  await local.set({threatFeed:{...f,state:'stale'}})
 }
}
async function threatStatus(){
 await ready
 const {threatFeed}=await local.get({threatFeed:defaultFeed})
 if(!threatFeed.offlineMode&&threatFeed.expires&&Date.now()>=threatFeed.expires)return {...threatFeed,state:'stale'}
 return threatFeed
}
async function manage(m){
 if(m.action==='state')return settings()
 if(m.action==='threatState')return threatStatus()
 if(m.action==='threatOffline'){
  await ready
  const cur=await threatStatus()
  const next={...cur,offlineMode:Boolean(m.offlineMode),state:m.offlineMode?(cur.hashes?.length?'offline_cached':'offline'):(cur.expires>Date.now()?'fresh':'stale')}
  await local.set({threatFeed:next})
  return next
 }
 if(m.action==='threatInstall'){
  await ready
  const now=Date.now()
  const expires=Number(m.expires)||0
  const next={provider:m.provider||'Signed local feed',version:Number(m.version)||0,hashes:Array.isArray(m.hashes)?m.hashes.slice(0,950):[],lastSuccessAt:Number(m.lastSuccessAt)||now,nextRefreshAt:Number(m.nextRefreshAt)||expires,expires,offlineMode:Boolean(m.offlineMode),state:m.state||(expires>now?'fresh':'stale')}
  await local.set({threatFeed:next})
  if(expires>now)await chrome.alarms.create('threat-refresh',{when:expires})
  for(const t of await chrome.tabs.query({}))if(host(t.url))chrome.tabs.sendMessage(t.id,{threatFeed:next}).catch(()=>{})
  return next
 }
 return change(async()=>{
  if(m.action==='enable'){
   if(!await complete())throw Error()
   await local.set({enabled:true,until:0})
  }else if(m.action==='off')await local.set({enabled:false,until:0})
  else if(m.action==='pause'){
   const until=Date.now()+900000
   await chrome.alarms.create('resume',{when:until})
   await local.set({until})
  }else if(m.action==='reset')await local.clear()
  else if(['exclude','include'].includes(m.action)){
   const s=await settings()
   const h=m.action==='exclude'?host((await chrome.tabs.get(m.tab)).url):m.host
   if(!h||typeof h!=='string')throw Error()
   const list=new Set(s.excluded)
   if(m.action==='exclude')list.add(h);else list.delete(h)
   if(list.size>256)throw Error()
   await local.set({excluded:[...list]})
  }else throw Error()
 })
}
chrome.runtime.onMessage.addListener((m,s,reply)=>{
 if(s.id!==chrome.runtime.id)return
 const finish=p=>{p.then(reply,()=>reply(false));return true}
 if(s.tab&&s.frameId===0&&host(s.url)){
  if(m==='lease')return finish(allowed(s.url).then(async ok=>{
   if(ok){
    const feed=await threatStatus()
    if(feed?.version||feed?.hashes?.length)chrome.tabs.sendMessage(s.tab.id,{threatFeed:feed}).catch(()=>{})
   }
   return ok
  }))
  if(m==='threatStatus')return finish(allowed(s.url).then(ok=>ok?threatStatus():null))
  if(['report','feedback'].includes(m)&&['https://web.whatsapp.com','https://mail.google.com'].includes(new URL(s.url).origin))
   return finish(allowed(s.url).then(async ok=>{
    if(!ok)return false
    await chrome.tabs.create({url:m==='report'?'https://cybercrime.gov.in/':chrome.runtime.getURL('feedback.html')})
    return true
   }))
  return
 }
 if(!['popup.html','dashboard.html'].some(p=>s.url===chrome.runtime.getURL(p))||!m?.action)return
 return finish(manage(m))
})
