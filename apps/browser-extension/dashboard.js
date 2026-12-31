import {review} from './detect.js'
const sample=document.querySelector('#sample')
const size=document.querySelector('#size')
sample.onchange=()=>{
 const answer=review(sample.value)
 document.querySelector('#example').textContent=answer.status+' · '+answer.reason
}
size.onchange=()=>document.body.classList.toggle('large',size.checked)
document.querySelector('#clear').onclick=()=>{
 size.checked=false
 size.onchange()
 sample.selectedIndex=0
 sample.onchange()
}
sample.onchange()
const theme=document.querySelector('#theme')
theme.onchange=()=>document.documentElement.dataset.theme=theme.value
document.querySelector('#clear').addEventListener('click',()=>{
 theme.value='auto'
 theme.onchange()
})
const result=document.querySelector('#result')
async function controls(action='state',host){
 try{
  const s=await chrome.runtime.sendMessage({action,host})
  if(!s)throw Error()
  const active=s.enabled&&s.granted&&s.until<=Date.now()
  result.textContent=!s.granted?'Permission required':active?'Global checks enabled · page support varies':'Protection paused'
  const toggle=document.querySelector('#global')
  toggle.textContent=active?'Turn off':'Enable global checks'
  const origins=['http://*/*','https://*/*']
  toggle.onclick=async()=>{
    if(!active&&!s.granted&&!await chrome.permissions.request({origins}))return
    controls(active?'off':'enable')
  }
  document.querySelector('#pause').onclick=()=>controls('pause')
  document.querySelector('#revoke').onclick=async()=>{await chrome.permissions.remove({origins});controls('off')}
  const box=document.querySelector('#hosts')
  box.replaceChildren()
  for(const h of s.excluded){
    const b=document.createElement('button')
    b.textContent='Resume '+h
    b.onclick=()=>controls('include',h)
    box.append(b)
  }
  if(!box.childElementCount)box.textContent='No exclusions'
  const strictEl=document.querySelector('#strict-mode')
  if(strictEl){
   strictEl.checked=Boolean(s.strictMode)
   strictEl.onchange=async()=>{await chrome.runtime.sendMessage({action:'setStrict',strictMode:strictEl.checked});controls()}
  }
  const autoStrictEl=document.querySelector('#auto-strict-streaming')
  if(autoStrictEl){
   autoStrictEl.checked=Boolean(s.autoStrictStreaming)
   autoStrictEl.onchange=async()=>{await chrome.runtime.sendMessage({action:'setAutoStrict',autoStrictStreaming:autoStrictEl.checked});controls()}
  }
  const excInput=document.querySelector('#exc-host'),excAdd=document.querySelector('#exc-add'),excList=document.querySelector('#exc-list')
  if(excAdd&&excInput){
   excAdd.onclick=async()=>{const h=excInput.value.trim();if(!h)return;excInput.value='';await chrome.runtime.sendMessage({action:'addException',host:h}).catch(()=>null);controls()}
  }
  if(excList){
   excList.replaceChildren()
   for(const h of s.trustedExceptions||[]){
    const b=document.createElement('button');b.textContent='Remove '+h;b.className='quiet'
    b.onclick=()=>controls('removeException',h)
    excList.append(b)
   }
  }
  const tf=await chrome.runtime.sendMessage({action:'threatState'}).catch(()=>null)
  if(tf&&document.querySelector('#ti-provider')){
   document.querySelector('#ti-provider').textContent=tf.provider||'Bundled offline seed'
   document.querySelector('#ti-state').textContent=tf.state||'offline'
   document.querySelector('#ti-count').textContent=(Array.isArray(tf.hashes)?tf.hashes.length:0)+' SHA-256 hashes'
   document.querySelector('#ti-last').textContent=tf.lastSuccessAt?new Date(tf.lastSuccessAt).toLocaleString():'Never'
   document.querySelector('#ti-next').textContent=tf.nextRefreshAt?new Date(tf.nextRefreshAt).toLocaleString():'Manual / Offline'
   const egressEl=document.querySelector('#priv-egress')
   if(egressEl){
    egressEl.textContent=(tf.autoUpdate&&!tf.offlineMode)?'Signed threat-feed sync only (raw.githubusercontent.com) · no message/file egress':'None (offline / local seed)'
   }
   const autoBox=document.querySelector('#ti-auto')
   if(autoBox){
    autoBox.checked=Boolean(tf.autoUpdate)
    autoBox.onchange=async()=>{await chrome.runtime.sendMessage({action:'threatAutoUpdate',autoUpdate:autoBox.checked});controls()}
   }
   const syncBtn=document.querySelector('#ti-sync')
   if(syncBtn){
    syncBtn.onclick=async()=>{syncBtn.disabled=true;await chrome.runtime.sendMessage({action:'threatRefresh'}).catch(()=>null);syncBtn.disabled=false;controls()}
   }
  }
  const diagEl=document.querySelector('#diag-summary')
  const diagBtn=document.querySelector('#diag-refresh')
  const loadDiag=async()=>{
   if(!diagEl||!chrome.tabs?.query)return
   const tabs=await chrome.tabs.query({lastFocusedWindow:true}).catch(()=>[])
   const target=tabs.find(t=>/^https?:\/\//.test(t.url||''))
   const d=target?await chrome.tabs.sendMessage(target.id,'diagnostics').catch(()=>null):null
   if(!d){diagEl.textContent='No active supported tab detected. Open a protected HTTPS page and refresh.';return}
   const a=d.adapter||{}
   const rej=a.rejections||{}
   diagEl.textContent=`Adapter: ${a.site||'unknown'} · Observer: ${a.observerConnected?'connected':'disconnected'} · Container: ${a.container?'ready':'none'} · Candidates: ${a.candidates??0} · Extracted: ${d.total} · URLs: ${a.urls??0} · Rejections (denied ${rej.denied??0}, hidden ${rej.invisible??0}, budget ${rej.budget??0}, empty ${rej.empty??0}) · Scan: ${d.lastScanMs}ms (p95 ${d.p95ScanMs}ms) · Errors: ${d.runtimeErrors}`
  }
  if(diagBtn)diagBtn.onclick=loadDiag
  loadDiag()
  const loadWp=async()=>{
   const wp=await chrome.runtime.sendMessage({action:'websiteDiagnostics'}).catch(()=>null)
   if(!wp)return
   const setT=(id,v)=>{const el=document.querySelector(id);if(el)el.textContent=v}
   setT('#wp-build',wp.buildId||'0.8.0-dnr')
   setT('#wp-category',wp.activeTab?.category||'Uncategorized website')
   setT('#wp-rep',wp.activeTab?.risk||'unknown')
   const dnr=wp.dnr||{}
   setT('#wp-dnr',`${dnr.staticEnabled?dnr.staticCount:0} static, ${dnr.dynamicCount||0} dynamic`)
   const rdb=wp.reputationDb||{}
   setT('#wp-sync',rdb.lastSyncAt?`${new Date(rdb.lastSyncAt).toLocaleString()} (v${rdb.version}${rdb.stale?' · stale':''})`:`Bundled v${rdb.version||1}`)
   const st=wp.stats||{}
   setT('#wp-stats',`${st.blockedBeforeRequest||0} pre-request blocks · ${st.navigationCancelled||0} nav cancelled · ${st.tabsClosed||0} tabs closed · ${st.downloadsWarned||0} downloads warned`)
   setT('#wp-diag',`DB counts: popup=${rdb.counts?.malicious_ad_popup||0}, phishing=${rdb.counts?.phishing||0}, ecosystems=${rdb.counts?.streaming_ecosystems||0} · Active domain=${wp.activeTab?.domain||'none'} · Source=${wp.activeTab?.classificationSource||'none'} · Strict=${wp.strictMode?'on':'off'} (auto=${wp.autoStrictStreaming?'on':'off'})`)
  }
  const wpBtn=document.querySelector('#wp-refresh')
  if(wpBtn)wpBtn.onclick=loadWp
  loadWp()
 }catch{result.textContent='Unavailable outside the extension'}
}
controls()
addEventListener('focus',()=>controls())

const byId=id=>document.getElementById(id)
const fileInput=byId('file-input'),fileDrop=byId('file-drop'),fileCancel=byId('file-cancel'),fileStatus=byId('file-status'),fileResult=byId('file-result'),hashConsent=byId('hash-consent')
let activeWorker=null,workerTimer=null
function stopFileWorker(msg){
 if(workerTimer){clearTimeout(workerTimer);workerTimer=null}
 if(activeWorker){activeWorker.terminate();activeWorker=null}
 if(fileCancel)fileCancel.disabled=true
 if(msg&&fileStatus)fileStatus.textContent=msg
}
if(fileCancel)fileCancel.onclick=()=>stopFileWorker('Scan cancelled')
async function runFileScan(file){
 if(!file)return
 stopFileWorker()
 fileResult.replaceChildren()
 fileStatus.textContent='Analyzing document…'
 fileCancel.disabled=false
 try{
  const buf=await file.arrayBuffer()
  fileStatus.textContent='Extracting text…'
  let threatHashes=[],fileHashes=null
  try{
   const feed=await chrome.runtime.sendMessage({action:'threatState'})
   if(Array.isArray(feed?.hashes))threatHashes=feed.hashes
   if(hashConsent?.checked)fileHashes=threatHashes
  }catch{}
  if(hashConsent?.checked)fileStatus.textContent='Checking reputation…'
  const worker=new Worker(chrome.runtime?.getURL?chrome.runtime.getURL('docworker.js'):'docworker.js',{type:'module'})
  activeWorker=worker
  workerTimer=setTimeout(()=>stopFileWorker('Scan timed out after 8s'),8000)
  worker.onmessage=ev=>{
   const d=ev.data
   stopFileWorker()
   if(!d?.ok){fileStatus.textContent='Scan incomplete';fileResult.textContent=d?.error||'Inspection error';return}
   const r=d.result
   fileStatus.textContent=`Analysis completed · ${r.status}${r.riskScore?' ('+r.riskScore+'/100)':''} (${r.durationMs} ms)`
   const summary=document.createElement('p')
   summary.textContent=`${r.filename} · ${r.reason}`
   const prov=document.createElement('p')
   prov.textContent=`Provenance: Metadata=${r.metadataChecked} | Content=${r.contentScanned} | Reputation=${r.reputationChecked} | QR=${r.qrScanned} | OCR=${r.ocrStatus}`
   fileResult.append(summary,prov)
   if(r.pages?.length){
    const pgP=document.createElement('p')
    pgP.textContent='Pages: '+r.pages.map(p=>`Page ${p.page} (${p.status})`).join(', ')
    fileResult.append(pgP)
   }
   if(r.indicators?.length){
    const ul=document.createElement('ul')
    for(const ind of r.indicators){const li=document.createElement('li');li.textContent=ind;ul.append(li)}
    fileResult.append(ul)
   }
   if(r.links?.length){
    const lp=document.createElement('p');lp.textContent='Embedded links: '+r.links.join(', ');fileResult.append(lp)
   }
   if(r.excerpt){
    const pre=document.createElement('pre');pre.textContent=r.excerpt;fileResult.append(pre)
   }
  }
  worker.onerror=()=>{stopFileWorker('Scan incomplete · worker error')}
  worker.postMessage({id:1,buffer:buf,filename:file.name,mime:file.type,threatHashes,fileHashes},[buf])
 }catch{stopFileWorker('Unable to inspect file')}
}
if(fileInput)fileInput.onchange=()=>{if(fileInput.files?.[0])runFileScan(fileInput.files[0])}
if(fileDrop){
 fileDrop.ondragover=e=>{e.preventDefault();fileDrop.style.borderColor='#22d3ee'}
 fileDrop.ondragleave=()=>{fileDrop.style.borderColor='#475569'}
 fileDrop.ondrop=e=>{e.preventDefault();fileDrop.style.borderColor='#475569';if(e.dataTransfer?.files?.[0])runFileScan(e.dataTransfer.files[0])}
}
