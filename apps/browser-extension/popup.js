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
    const [{result}]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:selection})
    if (id!==generation) return
    if (!result) return show('No eligible selection','Choose one visible text passage outside forms and editors.')
    const answer=review(result)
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

const toggle=document.querySelector('#toggle')
const site=document.querySelector('#site')
const mode=document.querySelector('#mode')
async function setup(){
 const [tab]=await chrome.tabs.query({active:true,currentWindow:true})
 const u=new URL(tab.url)
 if(!(u.protocol==='https:'&&!u.port&&/^[a-z0-9.-]+$/.test(u.hostname))&&u.origin!=='http://127.0.0.1:8080')throw Error()
 const match=u.protocol+'//'+u.hostname+'/*'
 site.textContent=u.host
 const has=(await chrome.permissions.getAll()).origins.includes(match)
 const send=m=>chrome.tabs.sendMessage(tab.id,m,{frameId:0})
 const state=has?await send('status').catch(()=>null):null
 mode.textContent=has?(state?.ready?'Automatic checks active · Local pilot':'Automatic checks unavailable · Reload the page or renew permission'):'Permission required'
 document.querySelector('#numbers').textContent=state?state.total+' checked · '+state.alerts+' warnings · '+state.ignored+' dismissed as false alarms '+Object.entries(state.categories).map(([k,n])=>k+' '+n).join(' · '):'No active page session'
 toggle.disabled=false
 toggle.textContent=has?'Stop and revoke access':'Enable on this site'
 toggle.onclick=async()=>{
  toggle.disabled=true
  try{
   if(has){
    await send({stop:match}).catch(()=>{})
    await chrome.permissions.remove({origins:[match]})
   }else if(await chrome.permissions.request({origins:[match]})){
    if(!await chrome.runtime.sendMessage({enable:tab.id,match}))throw Error()
   }
   setTimeout(()=>setup().catch(unsupported),350)
  }catch{mode.textContent='Change failed · Review site permissions in Chrome'}
 }
 document.querySelector('#zero').onclick=()=>send('reset').then(setup).catch(unsupported)
}
function unsupported(){mode.textContent='Automatic checks unavailable on this page';toggle.disabled=true}
setup().catch(unsupported)
