const by=id=>document.getElementById(id)
async function refresh(){
 by('connection').textContent='Reading local aggregate metadata…'
 for(const id of ['audit','roles','approvedVersion','extension','counts'])by(id).textContent='Unavailable'
 try{
  const r=await fetch('/overview',{credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer'})
  if(!r.ok)throw Error()
  const data=await r.json()
  for(const id of ['audit','roles','approvedVersion','extension'])by(id).textContent=data[id]??'Unavailable'
  by('counts').textContent=data.quarantine+' quarantined · '+data.unique+' distinct · '+data.approved+' approved. Historical job data lacks verified licensing. No private records displayed.'
  by('connection').textContent='Local evidence  /  Android '+data.android+'  /  Read only'
 }catch{by('connection').textContent='Local API unavailable. Showing saved research only.'}
}
by('menu').onclick=()=>{const n=document.querySelector('nav');n.hidden=!n.hidden;by('menu').setAttribute('aria-expanded',String(!n.hidden))}
by('refresh').onclick=refresh
by('contrast').onclick=()=>document.body.classList.toggle('large')
refresh()
