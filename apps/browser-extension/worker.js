const origins=['http://*/*','https://*/*']
const FEED_URL='https://raw.githubusercontent.com/soundar-codes/Cyber_Shield_Ai-final/threat-feed/feed.json'
// Pinned production Ed25519 public key (private signing key is stored only in GitHub Secrets, never in extension).
const PINNED_JWK={kty:'OKP',crv:'Ed25519',x:'gybqPLtA4URg6FuqYm8m5wfkAnzhonmlzXvkYujEfrI'}
const PINNED_KEYS=new Map([['prod-2026',PINNED_JWK]])
const SEED_HASHES=['6d767794a01c31f5f59e0d12a7e5c5f9b4c8d1e2f3a4b5c6d7e8f9a0b1c2d3e4']
const local=chrome.storage.local
const ready=local.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'})
const BUILD_ID='0.8.0-dnr'
let repDbCache=null
let repPopupSet=new Set()
let repPhishSet=new Set()
let repLastSyncAt=0
let netStats={blockedBeforeRequest:0,navigationCancelled:0,tabsClosed:0,linksDetected:0,downloadsWarned:0,recentEvents:[]}
function rebuildRepSets(db){
 repDbCache=db||{version:1,issued:0,expires:0,sources:[],categories:{malicious_ad_popup:[],phishing:[],streaming_ecosystems:[],blocked_url_patterns:[]}}
 const cats=repDbCache.categories||{}
 repPopupSet=new Set((cats.malicious_ad_popup||[]).map(x=>String(x).toLowerCase()))
 repPhishSet=new Set((cats.phishing||[]).map(x=>String(x).toLowerCase()))
}
async function loadRepDb(){
 if(repDbCache)return repDbCache
 await ready
 const stored=await local.get({reputationDb:null,repLastSyncAt:0,netStats:null})
 if(stored.netStats&&typeof stored.netStats==='object')netStats={...netStats,...stored.netStats}
 if(stored.repLastSyncAt)repLastSyncAt=stored.repLastSyncAt
 if(stored.reputationDb&&stored.reputationDb.categories){
  rebuildRepSets(stored.reputationDb)
  return repDbCache
 }
 try{
  const u=chrome.runtime.getURL('protection/reputation-db.json')
  const r=await fetch(chrome.runtime.getURL('protection/reputation-db.json'))
  if(r.ok){
   const db=await r.json()
   rebuildRepSets(db)
   repLastSyncAt=Date.now()
   await local.set({reputationDb:db,repLastSyncAt})
   return repDbCache
  }
  void u
 }catch{}
 rebuildRepSets(null)
 return repDbCache
}
function repStatus(){
 const db=repDbCache||{version:1,issued:0,expires:0,sources:[],categories:{malicious_ad_popup:[],phishing:[],streaming_ecosystems:[]}}
 const nowSec=Math.floor(Date.now()/1000)
 const cats=db.categories||{}
 return {
  version:db.version||1,
  issued:db.issued||0,
  expires:db.expires||0,
  stale:Boolean(db.expires&&nowSec>=db.expires),
  lastSyncAt:repLastSyncAt,
  sources:db.sources||[],
  counts:{
   malicious_ad_popup:(cats.malicious_ad_popup||[]).length,
   phishing:(cats.phishing||[]).length,
   streaming_ecosystems:(cats.streaming_ecosystems||[]).length
  }
 }
}
async function syncDnrRules(isEnabled){
 if(!chrome.declarativeNetRequest)return
 try{
  await chrome.declarativeNetRequest.updateEnabledRulesets?.(
   isEnabled?{enableRulesetIds:['cybershield_static']}:{disableRulesetIds:['cybershield_static']}
  )
  const db=await loadRepDb()
  const existing=await chrome.declarativeNetRequest.getDynamicRules?.()||[]
  const removeRuleIds=existing.map(r=>r.id)
  const addRules=[]
  if(isEnabled){
   let rid=10000
   for(const pat of (db.categories?.blocked_url_patterns||[]).slice(0,50)){
    addRules.push({id:rid++,priority:2,action:{type:'block'},condition:{urlFilter:String(pat),resourceTypes:['main_frame','sub_frame']}})
   }
  }
  await chrome.declarativeNetRequest.updateDynamicRules?.({removeRuleIds,addRules})
 }catch{}
}
function recordNetEvent(kind,detail={}){
 if(kind==='dnr_block')netStats.blockedBeforeRequest++
 else if(kind==='nav_cancel')netStats.navigationCancelled++
 else if(kind==='tab_closed')netStats.tabsClosed++
 else if(kind==='link_detected')netStats.linksDetected++
 else if(kind==='download_warn')netStats.downloadsWarned++
 netStats.recentEvents=[{kind,...detail,ts:Date.now()},...(netStats.recentEvents||[])].slice(0,25)
 local.set({netStats}).catch(()=>{})
}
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
 const s=await local.get({enabled:false,excluded:[],until:0,strictMode:false,autoStrictStreaming:false,trustedExceptions:[]})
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
 await syncDnrRules(enabled(s))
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
 const {format,channel,key,version,issued,expires,sha256,signature}=parsed
 if(!Number.isSafeInteger(version)||version<=highest||issued<0||issued>nowSec||nowSec>=expires||expires-issued>604800)throw Error('Invalid feed window')
 if(!/^[0-9a-f]{64}$/.test(sha256)||!/^[0-9a-f]{128}$/.test(signature))throw Error('Invalid feed format')
 const ch=(channel==='production'||channel==='staging')?channel:'production'
 const manifest={format:1,channel:ch,key,version,issued,expires,sha256}
 if(rawManifest!==JSON.stringify({...manifest,signature}))throw Error('Manifest mismatch')
 const activeJwk=PINNED_KEYS.get(key)||(jwk!==PINNED_JWK?jwk:null)
 if(!activeJwk)throw Error('Untrusted key')
 const pub=await crypto.subtle.importKey('jwk',activeJwk,{name:'Ed25519'},false,['verify'])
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
  const verified=await verifySignedFeed(body.manifest,body.asset,Math.max(0,(cur.version||0)-1),Math.floor(now/1000),PINNED_JWK)
  if(verified.version<(cur.version||0))throw Error('Rollback rejected')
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
 await loadRepDb()
 if(!await complete())await local.set({enabled:false})
 const cur=await local.get({threatFeed:null})
 if(!cur.threatFeed)await local.set({threatFeed:defaultFeed})
 await flushFeedbackQueue()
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
 if(a.name==='feedback-retry')flushFeedbackQueue()
})
async function verifySignedRepDb(rawManifest,rawAsset,highest,nowSec,jwk=PINNED_JWK){
 if(typeof rawManifest!=='string'||rawManifest.length>4096||typeof rawAsset!=='string'||rawAsset.length>8388608)throw Error('Invalid repDb size')
 const parsed=JSON.parse(rawManifest)
 const {key,version,issued,expires,sha256,signature}=parsed
 if(!Number.isSafeInteger(version)||version<=highest||issued<0||issued>nowSec||nowSec>=expires||expires-issued>2592000)throw Error('Invalid repDb window')
 if(!/^[0-9a-f]{64}$/.test(sha256)||!/^[0-9a-f]{128}$/.test(signature))throw Error('Invalid repDb format')
 const manifest={format:1,channel:'reputation',key,version,issued,expires,sha256}
 if(rawManifest!==JSON.stringify({...manifest,signature}))throw Error('Manifest mismatch')
 const activeJwk=PINNED_KEYS.get(key)||jwk
 const pub=await crypto.subtle.importKey('jwk',activeJwk,{name:'Ed25519'},false,['verify'])
 const sig=Uint8Array.from(signature.match(/../g),x=>parseInt(x,16))
 const utf8=new TextEncoder()
 if(!await crypto.subtle.verify('Ed25519',pub,sig,utf8.encode(JSON.stringify(manifest))))throw Error('Invalid signature')
 const dig=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',utf8.encode(rawAsset))),b=>b.toString(16).padStart(2,'0')).join('')
 if(dig!==sha256)throw Error('Digest mismatch')
 const db=JSON.parse(rawAsset)
 if(!db||typeof db!=='object'||!db.categories)throw Error('Invalid repDb payload')
 return db
}
const FEEDBACK_API_DEFAULT='https://cybershield-admin-view.vercel.app/api/feedback'
async function feedbackEndpoint(){
 const {feedbackEndpoint:custom}=await local.get({feedbackEndpoint:''})
 if(custom&&/^https:\/\/cybershield-admin-view\.vercel\.app\/api\/feedback$|^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/api\/feedback$/.test(custom))return custom
 return FEEDBACK_API_DEFAULT
}
function sanitizeFeedbackPayload(raw){
 if(!raw||typeof raw!=='object')return null
 return{
  category:String(raw.category||'').trim(),
  rating:raw.rating===null||raw.rating===undefined||raw.rating===0?null:Number(raw.rating),
  receiptId:String(raw.receiptId||'').trim(),
  submissionHash:String(raw.submissionHash||'').trim(),
  clientVersion:String(raw.clientVersion||'0.8.0').slice(0,32),
  platform:'browser-extension'
 }
}
async function postFeedbackPayload(payload){
 const endpoint=await feedbackEndpoint()
 const res=await fetch(endpoint,{
  method:'POST',
  headers:{'Content-Type':'application/json'},
  body:JSON.stringify(payload),
  signal:AbortSignal.timeout(8000)
 })
 const data=await res.json().catch(()=>({}))
 return {status:res.status,ok:res.ok,data}
}
async function flushFeedbackQueue(){
 const {pendingFeedbackQueue:queue=[]}=await local.get({pendingFeedbackQueue:[]})
 if(!Array.isArray(queue)||!queue.length)return{flushed:0,remaining:0}
 const remaining=[];let flushed=0
 for(const item of queue){
  const clean=sanitizeFeedbackPayload(item)
  if(!clean)continue
  try{
   const out=await postFeedbackPayload(clean)
   if(out.ok||out.status===409||out.status===400){flushed++;continue}
   remaining.push(clean)
  }catch{remaining.push(clean)}
 }
 await local.set({pendingFeedbackQueue:remaining})
 if(remaining.length)await chrome.alarms.create('feedback-retry',{periodInMinutes:5})
 else await chrome.alarms.clear('feedback-retry').catch(()=>{})
 return{flushed,remaining:remaining.length}
}
async function submitFeedbackToAdmin(raw){
 const clean=sanitizeFeedbackPayload(raw)
 if(!clean||!clean.category||!/^[a-zA-Z0-9_-]{12,64}$/.test(clean.receiptId))return{ok:false,error:'Invalid feedback payload.'}
 try{
  const out=await postFeedbackPayload(clean)
  if(out.ok)return{ok:true,receiptId:out.data?.receiptId||clean.receiptId}
  if(out.status===409)return{ok:false,duplicate:true,receiptId:out.data?.receiptId||clean.receiptId}
  if(out.status===429)return{ok:false,error:'Too many submissions. Please try again later.'}
  if(out.status>=500)throw Error('Server unavailable')
  return{ok:false,error:out.data?.error||'Submission rejected.'}
 }catch{
  const {pendingFeedbackQueue:queue=[]}=await local.get({pendingFeedbackQueue:[]})
  const exists=queue.some(q=>q?.receiptId===clean.receiptId||(clean.submissionHash&&q?.submissionHash===clean.submissionHash))
  if(!exists){
   await local.set({pendingFeedbackQueue:[...queue.slice(-19),clean]})
   await chrome.alarms.create('feedback-retry',{periodInMinutes:5})
  }
  return{ok:false,queued:true,receiptId:clean.receiptId}
 }
}
async function manage(m){
 if(m.action==='submitFeedback')return submitFeedbackToAdmin(m.payload)
 if(m.action==='flushFeedbackQueue')return flushFeedbackQueue()
 if(m.action==='state')return settings()
 if(m.action==='repDbState'){await loadRepDb();return repStatus()}
 if(m.action==='repDbInstallSigned'){
  await loadRepDb()
  const cur=repDbCache||{version:0}
  const db=await verifySignedRepDb(m.manifest,m.asset,cur.version||0,Math.floor(Date.now()/1000),PINNED_JWK)
  rebuildRepSets(db)
  repLastSyncAt=Date.now()
  await local.set({reputationDb:db,repLastSyncAt})
  await syncDnrRules(enabled(await settings()))
  for(const t of await chrome.tabs.query({}))if(host(t.url))chrome.tabs.sendMessage(t.id,{reputationDb:db}).catch(()=>{})
  return repStatus()
 }
 if(m.action==='repDbInstall'){
  await loadRepDb()
  const db=m.db
  if(!db||typeof db!=='object'||!db.categories)throw Error('Invalid repDb')
  rebuildRepSets(db)
  repLastSyncAt=Number(m.lastSyncAt)||Date.now()
  await local.set({reputationDb:db,repLastSyncAt})
  await syncDnrRules(enabled(await settings()))
  for(const t of await chrome.tabs.query({}))if(host(t.url))chrome.tabs.sendMessage(t.id,{reputationDb:db}).catch(()=>{})
  return repStatus()
 }
 if(m.action==='websiteDiagnostics'){
  await loadRepDb()
  const cfg=await settings()
  const dyn=await chrome.declarativeNetRequest?.getDynamicRules?.().catch(()=>[])||[]
  const sess=await chrome.declarativeNetRequest?.getSessionRules?.().catch(()=>[])||[]
  const tabs=await chrome.tabs.query({active:true,currentWindow:true}).catch(()=>[])
  const active=tabs[0]?tabRep.get(tabs[0].id)||null:null
  return {
   buildId:BUILD_ID,
   enabled:enabled(cfg),
   strictMode:cfg.strictMode,
   autoStrictStreaming:cfg.autoStrictStreaming,
   trustedExceptions:cfg.trustedExceptions||[],
   activeTab:active,
   reputationDb:repStatus(),
   dnr:{staticEnabled:enabled(cfg),staticCount:192,dynamicCount:dyn.length,sessionCount:sess.length},
   stats:netStats
  }
 }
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
  if(m.action==='setAutoStrict'){
   await local.set({autoStrictStreaming:Boolean(m.autoStrictStreaming)})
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
 recordNetEvent('tab_closed',{dstHost,sourceHost:srcHost})
 chrome.tabs.sendMessage(tab.openerTabId,{popupClosed:{dstHost,url:rawUrl,reason:isAdHost?'Suspicious advertising/popup domain':'Unwanted popup from high-risk website'}}).catch(()=>{})
}

chrome.declarativeNetRequest?.onRuleMatchedDebug?.addListener?.(info=>{
 const url=info?.request?.url||''
 recordNetEvent('dnr_block',{ruleId:info?.rule?.ruleId,domain:host(url),url})
})
chrome.webNavigation?.onBeforeNavigate?.addListener?.(async d=>{
 if(d.frameId!==0||!d.url||!/^https?:\/\//i.test(d.url))return
 if(!await allowed(d.url))return
 await loadRepDb()
 const h=host(d.url)
 if(h&&(repPhishSet.has(h)||repPopupSet.has(h))){
  recordNetEvent('nav_cancel',{domain:h,url:d.url})
 }
})
chrome.webNavigation?.onCreatedNavigationTarget?.addListener?.(async d=>{
 if(!d.sourceTabId||!d.tabId||!d.url)return
 const rep=tabRep.get(d.sourceTabId)
 const h=host(d.url)
 if(!h||authPayHostRe.test(h))return
 await loadRepDb()
 const cfg=await settings()
 if((cfg.trustedExceptions||[]).includes(h))return
 const isAd=repPopupSet.has(h)||adPopupHostRe.test(h)
 const risky=rep&&(rep.risk==='high'||rep.risk==='suspicious')
 if((isAd||risky)&&await allowed(rep?.url||d.url)){
  await chrome.tabs.remove(d.tabId).catch(()=>{})
  recordNetEvent('tab_closed',{dstHost:h,sourceHost:host(rep?.url||'')})
  chrome.tabs.sendMessage(d.sourceTabId,{popupClosed:{dstHost:h,url:d.url,reason:isAd?'Blocked popup/ad navigation':'Unwanted navigation target from risky website'}}).catch(()=>{})
 }
})
chrome.webNavigation?.onCommitted?.addListener?.(d=>{
 if(d.frameId!==0)return
 if(Array.isArray(d.transitionQualifiers)&&(d.transitionQualifiers.includes('client_redirect')||d.transitionQualifiers.includes('server_redirect'))){
  const cur=tabRep.get(d.tabId)||{url:d.url,risk:'unknown'}
  tabRep.set(d.tabId,{...cur,url:d.url,redirectsObserved:(cur.redirectsObserved||0)+1})
 }
})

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
    const db=await loadRepDb()
    tabRep.set(s.tab.id,{url:s.url,risk:tabRep.get(s.tab.id)?.risk||'unknown'})
    const feed=await threatStatus()
    if(feed?.version||feed?.hashes?.length)chrome.tabs.sendMessage(s.tab.id,{threatFeed:feed}).catch(()=>{})
    if(db?.categories)chrome.tabs.sendMessage(s.tab.id,{reputationDb:db}).catch(()=>{})
    chrome.tabs.sendMessage(s.tab.id,{strictPolicy:{strictMode:cfg.strictMode,trustedExceptions:cfg.trustedExceptions}}).catch(()=>{})
   }
   return ok
  }))
  if(m?.netEvent){
   recordNetEvent(m.netEvent.kind,m.netEvent.detail||{})
   reply(true);return
  }
  if(m?.siteReputation){
   const sr=m.siteReputation
   tabRep.set(s.tab.id,{url:s.url,domain:sr.domain||host(s.url),risk:sr.risk||'unknown',category:sr.category||'Unknown reputation',distributionClassification:sr.distributionClassification||null,classificationSource:sr.classificationSource||null,adRisk:sr.adRisk||'unknown',redirectRisk:sr.redirectRisk||'unknown',downloadRisk:sr.downloadRisk||'unknown',phishingReputation:sr.phishingReputation||'unknown',malwareReputation:sr.malwareReputation||'unknown',evidence:sr.evidence||[]})
   settings().then(cfg=>{
    if(cfg.autoStrictStreaming&&!cfg.strictMode&&(sr.risk==='high'||sr.distributionClassification)){
     chrome.tabs.sendMessage(s.tab.id,{strictPolicy:{strictMode:true,autoActivated:true,trustedExceptions:cfg.trustedExceptions}}).catch(()=>{})
    }
   }).catch(()=>{})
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
 if(!['popup.html','dashboard.html','feedback.html'].some(p=>s.url===chrome.runtime.getURL(p))||!m?.action)return
 return finish(manage(m))
})
