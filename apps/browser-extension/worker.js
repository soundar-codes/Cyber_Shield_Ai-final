const origins=['http://*/*','https://*/*']
const FEED_URL='https://raw.githubusercontent.com/soundar-codes/Cyber_Shield_Ai-final/threat-feed/feed.json'
// Pinned Ed25519 public key (private signing key is stored only in CI secrets, never in extension).
const PINNED_JWK={kty:'OKP',crv:'Ed25519',x:'11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo'}
const SEED_HASHES=['6d767794a01c31f5f59e0d12a7e5c5f9b4c8d1e2f3a4b5c6d7e8f9a0b1c2d3e4']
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
 const s=await local.get({enabled:false,excluded:[],until:0,strictMode:false,trustedExceptions:[]})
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
const defaultFeed={provider:'Bundled offline seed',version:1,hashes:SEED_HASHES,lastSuccessAt:0,nextRefreshAt:0,expires:0,autoUpdate:false,offlineMode:true,state:'offline_cached',failures:0}
async function verifySignedFeed(rawManifest,rawAsset,highest,nowSec,jwk=PINNED_JWK){
 if(typeof rawManifest!=='string'||rawManifest.length>1024||typeof rawAsset!=='string'||rawAsset.length>65536)throw Error('Invalid feed size')
 const parsed=JSON.parse(rawManifest)
 const {key,version,issued,expires,sha256,signature}=parsed
 if(!Number.isSafeInteger(version)||version<=highest||issued<0||issued>nowSec||nowSec>=expires||expires-issued>604800)throw Error('Invalid feed window')
 if(!/^[0-9a-f]{64}$/.test(sha256)||!/^[0-9a-f]{128}$/.test(signature))throw Error('Invalid feed format')
 const manifest={format:1,channel:'staging',key,version,issued,expires,sha256}
 if(rawManifest!==JSON.stringify({...manifest,signature}))throw Error('Manifest mismatch')
 const pub=await crypto.subtle.importKey('jwk',jwk,{name:'Ed25519'},false,['verify'])
 const sig=Uint8Array.from(signature.match(/../g),x=>parseInt(x,16))
 const utf8=new TextEncoder()
 if(!await crypto.subtle.verify('Ed25519',pub,sig,utf8.encode(JSON.stringify(manifest))))throw Error('Invalid signature')
 const dig=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',utf8.encode(rawAsset))),b=>b.toString(16).padStart(2,'0')).join('')
 if(dig!==sha256)throw Error('Digest mismatch')
 const values=JSON.parse(rawAsset)
 if(!Array.isArray(values)||values.length>950||!values.every((v,i)=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v)&&(!i||v>values[i-1])))throw Error('Invalid hashes')
 return {version,expires,values}
}
async function threatStatus(){
 await ready
 const {threatFeed}=await local.get({threatFeed:defaultFeed})
 if(!threatFeed.offlineMode&&threatFeed.expires&&Date.now()>=threatFeed.expires)return {...threatFeed,state:'stale'}
 return threatFeed
}
async function pushFeed(feed){
 for(const t of await chrome.tabs.query({}))if(host(t.url))chrome.tabs.sendMessage(t.id,{threatFeed:feed}).catch(()=>{})
}
async function refreshThreatFeed(force=false){
 await ready
 const cur=await threatStatus()
 if(!force&&(!cur.autoUpdate||cur.offlineMode))return cur
 const now=Date.now()
 try{
  const res=await fetch(FEED_URL,{cache:'no-store',signal:AbortSignal.timeout(10000)})
  if(!res.ok)throw Error('HTTP '+res.status)
  const body=await res.json()
  const verified=await verifySignedFeed(body.manifest,body.asset,cur.version||0,Math.floor(now/1000),PINNED_JWK)
  const next={provider:body.provider||'OpenPhish Community (Signed)',version:verified.version,hashes:verified.values,lastSuccessAt:now,nextRefreshAt:now+21600000,expires:verified.expires*1000,autoUpdate:cur.autoUpdate,offlineMode:false,state:'fresh',failures:0}
  await local.set({threatFeed:next})
  await chrome.alarms.create('threat-refresh',{periodInMinutes:360})
  await pushFeed(next)
  return next
 }catch{
  const failures=(cur.failures||0)+1
  const backoff=Math.min(21600000,30000*(2**Math.min(failures-1,8)))
  const next={...cur,failures,nextRefreshAt:now+backoff,state:cur.hashes?.length?'offline_cached':'unavailable'}
  await local.set({threatFeed:next})
  await chrome.alarms.create('threat-refresh',{when:now+backoff})
  return next
 }
}
const recover=()=>change(async()=>{
 if(!await complete())await local.set({enabled:false})
 const cur=await local.get({threatFeed:null})
 if(!cur.threatFeed)await local.set({threatFeed:defaultFeed})
})
chrome.runtime.onInstalled.addListener(d=>{
 recover()
 if(d.reason==='install')chrome.runtime.openOptionsPage()
})
chrome.runtime.onStartup.addListener(recover)
chrome.permissions.onAdded?.addListener(()=>change(async()=>{if(await complete())await local.set({enabled:true,until:0})}))
chrome.permissions.onRemoved.addListener(()=>change(()=>local.set({enabled:false})))
chrome.alarms.onAlarm.addListener(a=>{
 if(a.name==='resume')recover()
 if(a.name==='threat-refresh')refreshThreatFeed(false)
})
async function manage(m){
 if(m.action==='state')return settings()
 if(m.action==='threatState')return threatStatus()
 if(m.action==='threatRefresh')return refreshThreatFeed(true)
 if(m.action==='threatAutoUpdate'){
  await ready
  const cur=await threatStatus()
  const on=Boolean(m.autoUpdate)
  const next={...cur,autoUpdate:on,offlineMode:!on,state:on?(cur.expires>Date.now()?'fresh':'stale'):(cur.hashes?.length?'offline_cached':'offline')}
  await local.set({threatFeed:next})
  if(on){await chrome.alarms.create('threat-refresh',{periodInMinutes:360});return refreshThreatFeed(true)}
  await chrome.alarms.clear?.('threat-refresh')
  return next
 }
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
  const next={provider:m.provider||'Signed local feed',version:Number(m.version)||0,hashes:Array.isArray(m.hashes)?m.hashes.slice(0,950):[],lastSuccessAt:Number(m.lastSuccessAt)||now,nextRefreshAt:Number(m.nextRefreshAt)||expires,expires,autoUpdate:Boolean(m.autoUpdate),offlineMode:Boolean(m.offlineMode),state:m.state||(expires>now?'fresh':'stale'),failures:0}
  await local.set({threatFeed:next})
  if(expires>now)await chrome.alarms.create('threat-refresh',{when:expires})
  await pushFeed(next)
  return next
 }
 return change(async()=>{
  if(m.action==='setStrict'){
   await local.set({strictMode:Boolean(m.strictMode)})
   const ns=await settings()
   for(const t of await chrome.tabs.query({}))if(host(t.url))chrome.tabs.sendMessage(t.id,{strictPolicy:{strictMode:ns.strictMode,trustedExceptions:ns.trustedExceptions}}).catch(()=>{})
   return
  }
  if(['addException','removeException'].includes(m.action)){
   const s=await settings()
   const h=String(m.host||'').trim().toLowerCase()
   if(!h||!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(h))throw Error()
   const set=new Set(s.trustedExceptions||[])
   if(m.action==='addException')set.add(h);else set.delete(h)
   if(set.size>128)throw Error()
   const arr=[...set]
   await local.set({trustedExceptions:arr})
   for(const t of await chrome.tabs.query({}))if(host(t.url))chrome.tabs.sendMessage(t.id,{strictPolicy:{strictMode:s.strictMode,trustedExceptions:arr}}).catch(()=>{})
   return
  }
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
const tabRep=new Map()
const authPayHostRe=/^(?:accounts\.google\.com|login\.microsoftonline\.com|appleid\.apple\.com|github\.com|checkout\.stripe\.com|api\.razorpay\.com|www\.paypal\.com|paypal\.com|paytm\.com|phonepe\.com)$/i
const adPopupHostRe=/\b(?:ad|ads|pop|popunder|click|track|promo|bet|casino|offer|redirect)\b|\.(?:tk|ml|ga|cf|gq|xyz|top|click)$/i

async function checkPopupTab(tab,fromUpdate=false){
 if(!tab?.id||!tab.openerTabId)return
 const rep=tabRep.get(tab.openerTabId)
 const rawUrl=tab.pendingUrl||tab.url||''
 if(!rawUrl||!/^https?:\/\//i.test(rawUrl))return
 let srcHost='',dstHost=''
 try{srcHost=new URL(rep?.url||'').hostname.toLowerCase()}catch{}
 try{dstHost=new URL(rawUrl).hostname.toLowerCase()}catch{return}
 if(!dstHost||dstHost===srcHost||authPayHostRe.test(dstHost))return
 const isAdHost=adPopupHostRe.test(dstHost)
 const openerRisky=rep&&(rep.risk==='high'||rep.risk==='suspicious')
 if(fromUpdate?!isAdHost:(!isAdHost&&!openerRisky))return
 if(!await allowed(rep?.url||rawUrl))return
 await chrome.tabs.remove(tab.id).catch(()=>{})
 chrome.tabs.sendMessage(tab.openerTabId,{popupClosed:{dstHost,url:rawUrl,reason:isAdHost?'Suspicious advertising/popup domain':'Unwanted popup from high-risk website'}}).catch(()=>{})
}

chrome.tabs?.onCreated?.addListener?.(t=>{checkPopupTab(t,false).catch(()=>{})})
chrome.tabs?.onUpdated?.addListener?.((_id,_chg,t)=>{if(t?.openerTabId)checkPopupTab(t,true).catch(()=>{})})
chrome.tabs?.onRemoved?.addListener?.(id=>{tabRep.delete(id)})

chrome.runtime.onMessage.addListener((m,s,reply)=>{
 if(s.id!==chrome.runtime.id)return
 const finish=p=>{p.then(reply,()=>reply(false));return true}
 if(s.tab&&s.frameId===0&&host(s.url)){
  if(m==='lease')return finish(allowed(s.url).then(async ok=>{
   if(ok){
    const cfg=await settings()
    tabRep.set(s.tab.id,{url:s.url,risk:tabRep.get(s.tab.id)?.risk||'unknown'})
    const feed=await threatStatus()
    if(feed?.version||feed?.hashes?.length)chrome.tabs.sendMessage(s.tab.id,{threatFeed:feed}).catch(()=>{})
    chrome.tabs.sendMessage(s.tab.id,{strictPolicy:{strictMode:cfg.strictMode,trustedExceptions:cfg.trustedExceptions}}).catch(()=>{})
   }
   return ok
  }))
  if(m?.siteReputation){
   tabRep.set(s.tab.id,{url:s.url,risk:m.siteReputation.risk||'unknown',category:m.siteReputation.category||'Unknown reputation'})
   reply(true);return
  }
  if(['report','feedback'].includes(m))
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
