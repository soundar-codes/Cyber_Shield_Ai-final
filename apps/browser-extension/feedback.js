const $=id=>document.getElementById(id)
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
  const stored=await chrome.storage.local.get({sentFeedbackHashes:{}})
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
  const res=await chrome.runtime.sendMessage({action:'submitFeedback',payload})
  if(res?.ok){
   const nextHashes={...(stored.sentFeedbackHashes||{}),[submissionHash]:res.receiptId||receiptId}
   await chrome.storage.local.set({sentFeedbackHashes:nextHashes})
   return status(`Sent to admin. Receipt ID: ${res.receiptId||receiptId}`)
  }
  if(res?.duplicate){
   const nextHashes={...(stored.sentFeedbackHashes||{}),[submissionHash]:res.receiptId||receiptId}
   await chrome.storage.local.set({sentFeedbackHashes:nextHashes})
   return status(`Duplicate feedback prevented. Receipt ID: ${res.receiptId||receiptId}`)
  }
  if(res?.queued){
   return status(`Offline: queued for automatic retry. Receipt ID: ${res.receiptId||receiptId}`)
  }
  status(res?.error||'Could not send feedback right now.')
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
