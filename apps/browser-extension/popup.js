import {selection} from './selection.js'
const button=document.querySelector('#scan')
const title=document.querySelector('#status')
const reason=document.querySelector('#reason')
let generation=0
function show(label,message,kind='') {
  title.textContent=label
  title.dataset.kind=kind
  reason.textContent=message
}
document.querySelector('#reset').onclick=()=>{
  generation++
  button.disabled=false
  show('Ready','Result cleared.')
}
button.onclick=async()=>{
  const id=++generation
  button.disabled=true
  show('Checking locally','Reading your selection…')
  try {
    const {review}=await import('./detect.js')
    const [tab]=await chrome.tabs.query({active:true,currentWindow:true})
    if (id!==generation) return
    const [{result}]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:selection,args:[Boolean(document.querySelector('#allowEditor')?.checked)]})
    if (id!==generation) return
    if (!result) return show('No eligible selection','Choose one visible text passage outside forms and editors.')
    const feed=await Promise.resolve().then(()=>send('threatState')).catch(()=>null)
    const threatHashes=Array.isArray(feed?.hashes)?new Set(feed.hashes):null
    const answer=review(result,undefined,{threatHashes})
    show(({SAFE:'Routine wording',UNCERTAIN:'Unverified',SUSPICIOUS:'Review carefully'})[answer.status],answer.reason,answer.status)
  } catch {
    if (id===generation) show('Check unavailable','The page or local model was unavailable. No online check was made.')
  } finally {
    if (id===generation) button.disabled=false
  }
}
document.querySelector('#panel').onclick=async()=>{
 try {
   const w=await chrome.windows.getCurrent()
   await chrome.sidePanel.open({windowId:w.id})
 } catch { show('Panel unavailable','Use the toolbar popup to grant access to the current tab.') }
}

const $=id=>document.querySelector('#'+id)
const send=action=>chrome.runtime.sendMessage({action})
const origins=['http://*/*','https://*/*']
async function setup(){
 const [tab]=await chrome.tabs.query({active:true,currentWindow:true})
 const s=await send('state')
 if(!s)throw Error()
 const u=new URL(tab.url||'about:blank')
 const supported=['http:','https:'].includes(u.protocol)&&!['chromewebstore.google.com','chrome.google.com'].includes(u.hostname)
 const on=s.granted&&s.enabled&&s.until<=Date.now()
 const excluded=s.excluded.includes(u.hostname)
 const page=m=>chrome.tabs.sendMessage(tab.id,m,{frameId:0})
 const info=on&&supported&&!excluded?await page('status').catch(()=>null):null
 $('mode').textContent=!s.granted?'Permission required':!on?'Global checks paused':!supported?'Unsupported page':excluded?'Website excluded':info?.ready?'Active · Local pilot':'Local check unavailable'
 $('site').textContent=u.hostname||'Browser page'
 $('toggle').textContent=on?'Turn off':s.granted?'Turn on':'Allow all sites'
 $('toggle').disabled=false
 $('consent').hidden=s.granted
 $('exclude').disabled=!supported||!on
 $('exclude').textContent=excluded?'Resume site':'Exclude site'
 $('numbers').textContent=info?info.total+' checked   ·   '+info.alerts+' warnings':'No active checks here'
 $('categories').textContent=info?[...Object.entries(info.categories).map(([k,n])=>k+' '+n), (info.duplicates||0)+' repeats'].join(' · '):'Counts reset on page reload'
 const refresh=async task=>{
  try{if(!await task)throw Error();setTimeout(()=>setup().catch(failed),500)}
  catch{failed()}
 }
 $('toggle').onclick=async()=>{
   if(!on&&!s.granted&&!await chrome.permissions.request({origins}))return
   await refresh(send(on?'off':'enable'))
 }
 $('exclude').onclick=()=>refresh(chrome.runtime.sendMessage({action:excluded?'include':'exclude',tab:tab.id,host:u.hostname}))
 $('zero').onclick=()=>refresh(page('reset'))
}
function failed(){$('mode').textContent='Protection status unavailable'}
setup().catch(failed)

const pDrop=document.querySelector('#popup-drop'),pFile=document.querySelector('#popup-file')
const pStatus=document.querySelector('#popup-file-status'),pRes=document.querySelector('#popup-file-result')
async function scanPopupFile(file){
 if(!file)return
 pRes.replaceChildren()
 pStatus.textContent='Scanning document locally…'
 try{
  const {inspectFileBuffer}=await import('./docscan.js')
  const buf=await file.arrayBuffer()
  const feed=await send('threatState').catch(()=>null)
  const threatHashes=Array.isArray(feed?.hashes)?new Set(feed.hashes):null
  const r=await inspectFileBuffer({buffer:new Uint8Array(buf),filename:file.name,mime:file.type,threatHashes})
  pStatus.textContent=`${r.filename} · ${r.status}${r.riskScore?' ('+r.riskScore+'/100)':''}`
  const msg=document.createElement('p');msg.textContent=r.reason;pRes.append(msg)
  if(r.pages?.length){
   const pgP=document.createElement('p')
   pgP.textContent='Pages: '+r.pages.map(p=>`Page ${p.page} (${p.status})`).join(', ')
   pRes.append(pgP)
  }
  if(r.indicators?.length){
   const ul=document.createElement('ul')
   for(const ind of r.indicators){const li=document.createElement('li');li.textContent=ind;ul.append(li)}
   pRes.append(ul)
  }
  if(r.links?.length){
   const lp=document.createElement('p');lp.textContent='Links: '+r.links.join(', ');pRes.append(lp)
  }
 }catch{pStatus.textContent='Unable to inspect file locally'}
}
if(pFile)pFile.onchange=()=>{if(pFile.files?.[0])scanPopupFile(pFile.files[0])}
if(pDrop){
 pDrop.ondragover=e=>{e.preventDefault();pDrop.style.borderColor='#22d3ee'}
 pDrop.ondragleave=()=>{pDrop.style.borderColor='#334155'}
 pDrop.ondrop=e=>{e.preventDefault();pDrop.style.borderColor='#334155';if(e.dataTransfer?.files?.[0])scanPopupFile(e.dataTransfer.files[0])}
}
