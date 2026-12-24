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
  const tf=await chrome.runtime.sendMessage({action:'threatState'}).catch(()=>null)
  if(tf&&document.querySelector('#ti-provider')){
   document.querySelector('#ti-provider').textContent=tf.provider||'Bundled offline seed'
   document.querySelector('#ti-state').textContent=tf.state||'offline'
   document.querySelector('#ti-count').textContent=(Array.isArray(tf.hashes)?tf.hashes.length:0)+' SHA-256 hashes'
   document.querySelector('#ti-last').textContent=tf.lastSuccessAt?new Date(tf.lastSuccessAt).toLocaleString():'Never'
   document.querySelector('#ti-next').textContent=tf.nextRefreshAt?new Date(tf.nextRefreshAt).toLocaleString():'Manual / Offline'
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
 }catch{result.textContent='Unavailable outside the extension'}
}
controls()
addEventListener('focus',()=>controls())
