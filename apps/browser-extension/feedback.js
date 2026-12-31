const $=id=>document.getElementById(id)
const FEEDBACK_API_DEFAULT='https://cybershield-admin-view.vercel.app/api/feedback'
const list=[
 'Incorrect scam detection',
 'Missed scam detection',
 'Suspicious link incorrectly classified',
 'Website compatibility',
 'Document detection problem',
 'Performance problem',
 'UI problem',
 'Feature suggestion',
 'General feedback'
]
list.forEach((label,i)=>$('category').add(new Option(label,String(i))))
const status=text=>$('result').textContent=text

function randomReceiptId(){
 const bytes=new Uint8Array(12)
 crypto.getRandomValues(bytes)
 return 'cs_'+Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('')
}

async function computeSubmissionHash(categoryLabel,ratingVal){
 const dayBucket=new Date().toISOString().slice(0,10)
 const raw=new TextEncoder().encode(`${categoryLabel}|${ratingVal}|${dayBucket}`)
 const dig=await crypto.subtle.digest('SHA-256',raw)
 return Array.from(new Uint8Array(dig),b=>b.toString(16).padStart(2,'0')).join('').slice(0,32)
}

async function feedbackEndpoint(){
 const {feedbackEndpoint:custom}=await chrome.storage.local.get({feedbackEndpoint:''})
 if(custom&&/^https:\/\/cybershield-admin-view\.vercel\.app\/api\/feedback$|^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/api\/feedback$/.test(custom))return custom
 return FEEDBACK_API_DEFAULT
}

async function postFeedback(payload){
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

export async function flushFeedbackQueue(){
 const {pendingFeedbackQueue:queue=[],sentFeedbackHashes={}}=await chrome.storage.local.get({pendingFeedbackQueue:[],sentFeedbackHashes:{}})
 if(!Array.isArray(queue)||!queue.length)return{flushed:0,remaining:0}
 const remaining=[];let flushed=0;const nextHashes={...sentFeedbackHashes}
 for(const item of queue){
  if(!item||typeof item!=='object')continue
  try{
   const out=await postFeedback(item)
   if(out.ok||out.status===409){
    if(item.submissionHash)nextHashes[item.submissionHash]=out.data?.receiptId||item.receiptId
    flushed++;continue
   }
   if(out.status===400){flushed++;continue}
   remaining.push(item)
  }catch{remaining.push(item)}
 }
 await chrome.storage.local.set({pendingFeedbackQueue:remaining,sentFeedbackHashes:nextHashes})
 return{flushed,remaining:remaining.length}
}
window.flushFeedbackQueue=flushFeedbackQueue

$('save').onclick=async()=>{
 const c=$('category').value,r=$('rating').value
 if(!/^[0-8]$/.test(c)||!/^[0-5]$/.test(r))return status('Choose a valid category and rating.')
 $('save').disabled=true
 try{
  const key='feedback-'+c+'-'+r
  if((await chrome.storage.local.get(key))[key])return status('Already saved on this device.')
  await chrome.storage.local.set({[key]:true})
  status('Saved locally. Nothing was sent.')
 }catch{status('Could not save on this device.')}
 finally{$('save').disabled=false}
}

if($('send'))$('send').onclick=async()=>{
 const c=$('category').value,r=$('rating').value
 if(!/^[0-8]$/.test(c)||!/^[0-5]$/.test(r))return status('Choose a valid category and rating.')
 const categoryLabel=list[Number(c)]
 const ratingVal=r==='0'?null:Number(r)
 $('send').disabled=true
 $('save').disabled=true
 try{
  const submissionHash=await computeSubmissionHash(categoryLabel,r)
  const stored=await chrome.storage.local.get({sentFeedbackHashes:{},pendingFeedbackQueue:[]})
  const existingReceipt=stored.sentFeedbackHashes?.[submissionHash]
  if(existingReceipt){
   return status(`Duplicate feedback prevented. Receipt ID: ${existingReceipt}`)
  }
  const receiptId=randomReceiptId()
  const payload={
   category:categoryLabel,
   rating:ratingVal,
   receiptId,
   submissionHash,
   clientVersion:chrome.runtime?.getManifest?.().version||'0.8.0',
   platform:'browser-extension'
  }
  try{
   const out=await postFeedback(payload)
   if(out.ok){
    const nextHashes={...(stored.sentFeedbackHashes||{}),[submissionHash]:out.data?.receiptId||receiptId}
    await chrome.storage.local.set({sentFeedbackHashes:nextHashes})
    return status(`Sent to admin. Receipt ID: ${out.data?.receiptId||receiptId}`)
   }
   if(out.status===409){
    const nextHashes={...(stored.sentFeedbackHashes||{}),[submissionHash]:out.data?.receiptId||receiptId}
    await chrome.storage.local.set({sentFeedbackHashes:nextHashes})
    return status(`Duplicate feedback prevented. Receipt ID: ${out.data?.receiptId||receiptId}`)
   }
   if(out.status===429)return status('Too many submissions. Please try again later.')
   if(out.status<500)return status(out.data?.error||'Could not send feedback right now.')
  }catch{}
  const queue=Array.isArray(stored.pendingFeedbackQueue)?stored.pendingFeedbackQueue:[]
  if(!queue.some(q=>q?.receiptId===receiptId||q?.submissionHash===submissionHash)){
   await chrome.storage.local.set({pendingFeedbackQueue:[...queue.slice(-19),payload]})
  }
  status(`Offline: queued for automatic retry. Receipt ID: ${receiptId}`)
 }catch{
  status('Could not send feedback right now.')
 }finally{
  $('send').disabled=false
  $('save').disabled=false
 }
}

$('erase').onclick=async()=>{
 try{
  await chrome.storage.local.remove([
   ...list.flatMap((_,i)=>Array.from({length:6},(_,r)=>'feedback-'+i+'-'+r)),
   'sentFeedbackHashes',
   'pendingFeedbackQueue'
  ])
  status('Local feedback cleared.')
 }catch{status('Could not clear local feedback.')}
}

window.addEventListener('online',()=>{flushFeedbackQueue().catch(()=>{})})
if(typeof chrome!=='undefined')flushFeedbackQueue().catch(()=>{})
