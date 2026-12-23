const $=id=>document.getElementById(id)
const list=['Helpful','Incorrect scam detection','Uncertain','Missed detection','Warning interface problem','Website compatibility','Android app','Performance','Feature suggestion','General feedback']
list.forEach((label,i)=>$('category').add(new Option(label,String(i))))
const status=text=>$('result').textContent=text
$('save').onclick=async()=>{
 const c=$('category').value,r=$('rating').value
 if(!/^[0-9]$/.test(c)||!/^[0-5]$/.test(r))return status('Choose a valid category and rating.')
 $('save').disabled=true
 try{
  const key='feedback-'+c+'-'+r
  if((await chrome.storage.local.get(key))[key])return status('Already saved on this device.')
  await chrome.storage.local.set({[key]:true})
  status('Saved locally. Nothing was sent.')
 }catch{status('Could not save on this device.')}
 finally{$('save').disabled=false}
}
$('erase').onclick=async()=>{
 try{
  await chrome.storage.local.remove(list.flatMap((_,i)=>Array.from({length:6},(_,r)=>'feedback-'+i+'-'+r)))
  status('Local feedback cleared.')
 }catch{status('Could not clear local feedback.')}
}
