import {scanDocument} from './adapters.js'
import {review} from './detect.js'
const el=id=>document.getElementById(id)
let target,run,epoch=0
const invoke=async(t,action,id)=>(await chrome.scripting.executeScript({target:t,func:scanDocument,args:[action,id]}))[0]
function stop(message='Monitoring off'){
 epoch++
 const last=run
 run=target=null
 if(last){
   clearTimeout(last.timer)
   invoke(last.t,'stop',last.id).catch(()=>{})
 }
 el('summary').textContent=message
 el('recent').replaceChildren()
 el('enable').disabled=true
 el('inspect').disabled=false
}
el('inspect').onclick=async()=>{
 stop()
 const e=epoch
 try{
   const [tab]=await chrome.tabs.query({active:true,currentWindow:true})
   const {documentId,result}=await invoke({tabId:tab.id},'identify','')
   if(e!==epoch)return
   if(!documentId||!result)throw Error()
   target={tabId:tab.id,documentIds:[documentId]}
   el('summary').textContent=result+' · Ready for this document only'
   el('enable').disabled=false
 }catch{if(e===epoch)stop('Open CyberShield from the toolbar on an HTTPS page first.')}
}
el('enable').onclick=async()=>{
 if(!target||run)return
 const s=run={t:target,id:crypto.randomUUID(),total:0,warnings:0}
 el('inspect').disabled=el('enable').disabled=true
 try{
   const {result}=await invoke(s.t,'start',s.id)
   if(run!==s)return
   if(!result)throw Error()
   s.site=result
   await tick(s)
 }catch{if(run===s)stop('Unavailable · check the site permission')}
}
async function tick(s){
 if(run!==s)return
 try{
   const [tab]=await chrome.tabs.query({active:true,currentWindow:true})
   if(tab.id!==s.t.tabId||document.hidden)throw Error()
   const {result}=await invoke(s.t,'read',s.id)
   if(run!==s)return
   if(!Array.isArray(result))throw Error()
   for(const text of result){
     const verdict=review(text)
     s.total++
     if(verdict.status==='SUSPICIOUS'){
       s.warnings++
       const item=document.createElement('li')
       item.textContent=verdict.reason
       const list=el('recent')
       list.prepend(item)
       if(list.children.length>5)list.lastChild.remove()
     }
   }
   el('summary').textContent=s.site+' · Running · '+s.total+' checked · '+s.warnings+' warnings'
   s.timer=setTimeout(()=>tick(s),1100)
 }catch{if(run===s)stop('Stopped · tab or permission changed')}
}
el('halt').onclick=()=>stop()
addEventListener('pagehide',()=>stop())
document.addEventListener('visibilitychange',()=>{if(document.hidden)stop()})
