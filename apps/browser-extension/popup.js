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
