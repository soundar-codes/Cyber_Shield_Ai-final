;(()=>{
if(window!==top||globalThis.__shieldMonitor||!['http:','https:'].includes(location.protocol))return
const api=chrome.runtime
const session=Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-')
const special=['https://web.whatsapp.com','https://mail.google.com'].includes(location.origin)
const highRisk=new Set(['credentials','payment','remote','recruitment','investment'])
const titles={credentials:'Credential theft',payment:'Payment pressure',remote:'Remote access',recruitment:'Recruitment fee',investment:'Investment offer',reward:'Prize claim',download:'File download',link:'Suspicious link'}
const advice={
 credentials:'Never share OTPs, PINs, CVVs, or passwords. Open the official app or website directly.',
 payment:'Pause before transferring funds or scanning QR codes. Verify the recipient through a known number.',
 remote:'Never install remote-access tools (AnyDesk, TeamViewer) for an unverified caller or agent.',
 recruitment:'Legitimate employers never ask for registration, interview, or training fees upfront.',
 investment:'Be cautious of guaranteed returns or pressure to deposit quickly. Verify independently.',
 reward:'Unexpected prize claims requiring fees or links are commonly fraudulent.',
 download:'Do not open or run unknown executables or APKs from messages.',
 link:'Avoid shortened or lookalike links. Navigate to the official domain manually.'
}
const svgNS='http://www.w3.org/2000/svg'
function icon(kind){
 const s=document.createElementNS(svgNS,'svg')
 s.setAttribute('viewBox','0 0 24 24')
 s.setAttribute('width','18')
 s.setAttribute('height','18')
 s.setAttribute('fill','none')
 s.setAttribute('stroke','currentColor')
 s.setAttribute('stroke-width','2')
 s.setAttribute('stroke-linecap','round')
 s.setAttribute('stroke-linejoin','round')
 s.setAttribute('aria-hidden','true')
 const p1=document.createElementNS(svgNS,'path')
 p1.setAttribute('d','M12 2 20 5.5v6.2c0 5.1-3.4 9.6-8 10.8-4.6-1.2-8-5.7-8-10.8V5.5L12 2z')
 p1.setAttribute('class','sh-outline')
 const p2=document.createElementNS(svgNS,'path')
 p2.setAttribute('d',kind==='ok'?'m9 12 2 2 4-4':'M12 8v5m0 3.5h.01')
 p2.setAttribute('class','sh-inner')
 s.append(p1,p2)
 return s
}
const dragPositions=new Map()
const activeDraggables=new Set()
function dragGripIcon(){
 const g=document.createElementNS(svgNS,'svg')
 g.setAttribute('viewBox','0 0 12 16');g.setAttribute('width','10');g.setAttribute('height','14')
 g.setAttribute('fill','currentColor');g.setAttribute('aria-hidden','true')
 g.style.cssText='opacity:.55;flex-shrink:0;margin-right:2px'
 for(const cy of [3,8,13])for(const cx of [3,9]){
  const c=document.createElementNS(svgNS,'circle')
  c.setAttribute('cx',String(cx));c.setAttribute('cy',String(cy));c.setAttribute('r','1.25')
  g.append(c)
 }
 return g
}
function clampPos(x,y,el){
 const r=el.getBoundingClientRect()
 const w=r.width||260,h=r.height||80
 return {
  x:Math.max(8,Math.min(Math.max(8,innerWidth-w-8),x)),
  y:Math.max(8,Math.min(Math.max(8,innerHeight-h-8),y))
 }
}
function applyTargetPos(el,pos){
 el.style.setProperty('position','fixed','important')
 el.style.setProperty('left',Math.round(pos.x)+'px','important')
 el.style.setProperty('top',Math.round(pos.y)+'px','important')
 el.style.setProperty('right','auto','important')
 el.style.setProperty('bottom','auto','important')
 el.style.setProperty('margin','0','important')
}
function makeDraggable(hostBox,handleEl,key,targetEl=hostBox,opts={}){
 if(!hostBox||!handleEl||!targetEl)return
 handleEl.style.cursor='grab'
 handleEl.style.userSelect='none'
 handleEl.style.touchAction='none'
 handleEl.prepend(dragGripIcon())
 const applySaved=()=>{
  if(!dragPositions.has(key))return
  const clamped=clampPos(dragPositions.get(key).x,dragPositions.get(key).y,targetEl)
  dragPositions.set(key,clamped)
  applyTargetPos(targetEl,clamped)
 }
 if(dragPositions.has(key))requestAnimationFrame(applySaved)
 const entry={hostBox,targetEl,key,applySaved}
 activeDraggables.add(entry)
 let dragging=false,moved=false,pid=null,sx=0,sy=0,ox=0,oy=0,prevShadow='',suppressClick=false
 if(opts.isSummary){
  handleEl.addEventListener('click',e=>{
   if(suppressClick){suppressClick=false;e.preventDefault();e.stopPropagation()}
  },true)
 }
 handleEl.addEventListener('pointerdown',e=>{
  if(e.button!==0)return
  if(e.target?.closest?.('button,a,input,select,textarea,.cls,.x,[data-no-drag]'))return
  dragging=true;moved=false;pid=e.pointerId;sx=e.clientX;sy=e.clientY
  const r=targetEl.getBoundingClientRect()
  ox=r.left;oy=r.top
  prevShadow=targetEl.style.boxShadow
  handleEl.style.cursor='grabbing'
  try{handleEl.setPointerCapture(pid)}catch{}
 })
 handleEl.addEventListener('pointermove',e=>{
  if(!dragging||e.pointerId!==pid)return
  const dx=e.clientX-sx,dy=e.clientY-sy
  if(!moved&&Math.hypot(dx,dy)<4)return
  if(!moved){
   moved=true
   applyTargetPos(targetEl,{x:ox,y:oy})
   targetEl.style.willChange='transform'
   targetEl.style.boxShadow='0 26px 64px rgba(0,0,0,.72),0 0 22px rgba(34,211,238,.22)'
  }
  const c=clampPos(ox+dx,oy+dy,targetEl)
  targetEl.style.transform=`translate3d(${Math.round(c.x-ox)}px,${Math.round(c.y-oy)}px,0)`
 })
 const finish=e=>{
  if(!dragging||e.pointerId!==pid)return
  dragging=false
  handleEl.style.cursor='grab'
  try{handleEl.releasePointerCapture(pid)}catch{}
  if(moved){
   const c=clampPos(ox+(e.clientX-sx),oy+(e.clientY-sy),targetEl)
   targetEl.style.transform=''
   targetEl.style.willChange=''
   targetEl.style.boxShadow=prevShadow
   applyTargetPos(targetEl,c)
   dragPositions.set(key,c)
   if(opts.isSummary)suppressClick=true
  }
 }
 handleEl.addEventListener('pointerup',finish)
 handleEl.addEventListener('pointercancel',finish)
}
const onDragResize=()=>{
 for(const entry of [...activeDraggables]){
  if(!entry.hostBox.isConnected){activeDraggables.delete(entry);continue}
  entry.applySaved()
 }
}
let closed=false,timer=null,flushTimer=null,flushScheduled=false,ready=false,reconnecting=false,gmailRetry=0,total=0,alerts=0,duplicates=0,modal=null,badgeHidden=false,threatHashes=null,threatState='Offline · Local rules',pageThreat=null,leaseOkUntil=0,flushing=false,lastActiveCount=0,lastScanMs=0,lastScanAt=0,runtimeErrors=0
let redirectsBlocked=0,popupsBlocked=0,downloadsIntercepted=0,unsafeSiteDismissed=false,repScanned=false,strictMode=false,siteWarnBox=null,redirToastBox=null,redirToastTimer=null
let repStore=typeof createReputationStore==='function'?createReputationStore(null):null
let trustedExceptions=new Set()
let siteRep={category:'Unknown reputation',technicalCategory:'Unknown reputation',copyrightCategory:null,risk:'unknown',indicators:[],domain:location.hostname||''}
const scanLatencies=[],securityEvents=[]
let badge=null,badgeCard=null,badgeDot=null,badgeTitle=null,badgeMeta=null,badgeScanned=null,badgeActive=null,badgeScam=null,badgeSusp=null,badgeLink=null,badgeRep=null,badgeRedir=null,badgePopup=null,badgeDl=null,badgeLast=null,badgeList=null,badgeHost=null,badgeMode=null,badgeIcon=null
const categories={},classified=new Map(),instances=new Map(),activePopupHashes=new Set(),convAutoPopups=new Map(),cards=new Map(),closingBoxes=new Set(),pending=[]
const seen=new WeakMap()

function fnv1a(s){
 let h=2166136261
 for(let i=0;i<s.length;i++)h=Math.imul(h^s.charCodeAt(i),16777619)
 return (h>>>0).toString(36)
}
function getConversationId(){
 if(location.origin==='https://web.whatsapp.com'){
  const hdr=document.querySelector('#main header')?.innerText?.trim()||''
  if(hdr)return 'wa:'+fnv1a(hdr.slice(0,80))
 }
 if(location.origin==='https://mail.google.com')return 'gm:'+fnv1a(location.hash||location.pathname)
 return 'site:'+fnv1a(location.origin+location.pathname)
}
const isHighThreat=a=>highRisk.has(a.family)||Boolean(a.indicators?.some(i=>['OTP / credential request','Advance-fee recruitment fraud','Known phishing database match','Brand impersonation domain'].includes(i)))

function ensureBadge(){
 if(badgeHidden||badge?.isConnected||!document.body)return
 badge=document.createElement('div')
 badge.dataset.csBadge=''
 badge.style.cssText='all:initial!important;position:fixed!important;top:14px!important;right:14px!important;z-index:2147483647!important;pointer-events:auto!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'
 const root=badge.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`
  @keyframes csPulse{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.35);opacity:.55}}
  @keyframes csPanelIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
  @media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
  .wrap{font:500 12px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e2e8f0;background:rgba(10,17,32,.92);backdrop-filter:blur(14px);border:1px solid rgba(45,212,191,.35);border-radius:14px;box-shadow:0 14px 36px rgba(0,0,0,.45);min-width:210px;max-width:290px;overflow:hidden;direction:ltr;transition:border-color .25s ease,background-color .25s ease,box-shadow .25s ease,transform .18s ease}
  .wrap:hover{box-shadow:0 18px 42px rgba(0,0,0,.55)}
  .wrap.warn{border-color:rgba(245,158,11,.55);background:rgba(26,20,12,.94)}
  .wrap.danger{border-color:rgba(244,63,94,.65);background:rgba(28,12,20,.95)}
  summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:9px;padding:8px 12px;user-select:none;outline:none;transition:background-color .16s ease}
  summary:hover{background:rgba(148,163,184,.08)}
  summary::-webkit-details-marker{display:none}
  summary:focus-visible{box-shadow:inset 0 0 0 2px #22d3ee;border-radius:13px}
  .ico{position:relative;display:grid;place-items:center;width:26px;height:26px;border-radius:8px;background:rgba(16,185,129,.16);color:#34d399;flex-shrink:0;transition:background-color .25s ease,color .25s ease,box-shadow .25s ease}
  .warn .ico{background:rgba(245,158,11,.18);color:#fbbf24;box-shadow:0 0 12px rgba(245,158,11,.22)}
  .danger .ico{background:rgba(244,63,94,.2);color:#fb7185;box-shadow:0 0 12px rgba(244,63,94,.25)}
  .meta{display:flex;flex-direction:column;min-width:0;flex:1}
  .title{font:700 12px/1.2 system-ui,sans-serif;color:#f8fafc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .sub{font:500 11px/1.25 system-ui,sans-serif;color:#94a3b8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .dot{width:8px;height:8px;border-radius:999px;background:#10b981;box-shadow:0 0 8px #10b981;animation:csPulse 2.2s infinite;flex-shrink:0;transition:background-color .25s ease,box-shadow .25s ease}
  .warn .dot{background:#f59e0b;box-shadow:0 0 8px #f59e0b}
  .danger .dot{background:#f43f5e;box-shadow:0 0 8px #f43f5e}
  .cls{display:grid;place-items:center;width:20px;height:20px;border-radius:6px;color:#94a3b8;font:600 14px/1 system-ui,sans-serif;cursor:pointer;flex-shrink:0;transition:background-color .15s ease,color .15s ease,transform .14s ease}
  .cls:hover{background:rgba(148,163,184,.22);color:#f8fafc;transform:scale(1.06)}
  .cls:active{transform:scale(.94)}
  .cls:focus-visible{outline:2px solid #22d3ee;outline-offset:1px}
  .panel{border-top:1px solid rgba(148,163,184,.16);padding:10px 12px;display:grid;gap:6px;background:rgba(7,12,24,.55)}
  details[open] .panel{animation:csPanelIn .2s cubic-bezier(.16,1,.3,1)}
  .row{display:flex;justify-content:space-between;align-items:center;gap:10px;font-size:11px}
  .k{color:#94a3b8}.v{color:#f1f5f9;font-weight:600;text-align:right;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:165px}
  .priv{margin-top:2px;padding-top:6px;border-top:1px solid rgba(148,163,184,.12);font-size:10.5px;color:#5eead4;letter-spacing:.01em}
  .tlist{display:grid;gap:4px;max-height:110px;overflow-y:auto;margin-top:4px}
  .titem{all:unset;display:flex;align-items:center;justify-content:space-between;gap:6px;padding:4px 7px;border-radius:6px;background:rgba(30,41,59,.75);border:1px solid rgba(148,163,184,.2);font-size:10.5px;color:#e2e8f0;cursor:pointer;transition:background-color .15s,border-color .15s}
  .titem:hover{background:rgba(51,65,85,.9);border-color:#22d3ee}
  .titem:focus-visible{outline:2px solid #22d3ee}
 `
 const det=document.createElement('details')
 det.className='wrap'
 const sum=document.createElement('summary')
 sum.setAttribute('aria-label','CyberShield AI Protection Status')
 badgeIcon=document.createElement('span')
 badgeIcon.className='ico'
 badgeIcon.append(icon('ok'))
 const meta=document.createElement('div')
 meta.className='meta'
 badgeTitle=document.createElement('span')
 badgeTitle.className='title'
 badgeMeta=document.createElement('span')
 badgeMeta.className='sub'
 meta.append(badgeTitle,badgeMeta)
 badgeDot=document.createElement('span')
 badgeDot.className='dot'
 const cls=document.createElement('span')
 cls.className='cls'
 cls.tabIndex=0
 cls.title='Hide protection widget'
 cls.setAttribute('aria-label','Hide protection widget')
 cls.textContent='×'
 const hideBadge=e=>{
  if(!e.isTrusted)return
  e.preventDefault();e.stopPropagation()
  badgeHidden=true
  if(badge){badge.remove();badge=badgeCard=badgeDot=badgeTitle=badgeMeta=badgeScanned=badgeActive=badgeScam=badgeSusp=badgeLink=badgeLast=badgeList=badgeHost=badgeMode=badgeIcon=null}
 }
 cls.onclick=hideBadge
 cls.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){hideBadge(e)}}
 sum.append(badgeIcon,meta,badgeDot,cls)

 const panel=document.createElement('div')
 panel.className='panel'
 panel.setAttribute('role','status')
 const addRow=(k)=>{
  const r=document.createElement('div');r.className='row'
  const kl=document.createElement('span');kl.className='k';kl.textContent=k
  const vl=document.createElement('span');vl.className='v'
  r.append(kl,vl);panel.append(r);return vl
 }
 badgeMode=addRow('Monitoring')
 badgeHost=addRow('Website')
 badgeRep=addRow('Reputation')
 badgeScanned=addRow('Scanned')
 badgeActive=addRow('Active threats')
 badgeScam=addRow('High-risk / Scam')
 badgeSusp=addRow('Suspicious')
 badgeLink=addRow('Suspicious links')
 badgeRedir=addRow('Redirects blocked')
 badgePopup=addRow('Popups blocked')
 badgeDl=addRow('Risky downloads')
 badgeLast=addRow('Last scan')
 badgeList=document.createElement('div')
 badgeList.className='tlist'
 panel.append(badgeList)
 const priv=document.createElement('div')
 priv.className='priv'
 priv.textContent='On-device AI · Zero uploads · '+threatState
 panel.append(priv)

 det.append(sum,panel)
 badgeCard=det
 root.append(st,det)
 document.documentElement.append(badge)
 makeDraggable(badge,sum,'badge',badge,{isSummary:true})
}

function updateBadge(){
 ensureBadge()
 if(!badgeCard)return
 const count=instances.size+(pageThreat?1:0)
 let top=pageThreat,red=pageThreat?.risk==='high',highCount=0,suspCount=0,linkCount=pageThreat?1:0
 for(const item of instances.values()){
  top=item.result
  if(isHighThreat(item.result)){red=true;highCount++}
  else suspCount++
  if(item.result.family==='link'||item.links?.length)linkCount++
 }
 badgeCard.className='wrap'+(count>0?(red?' danger':' warn'):'')
 badgeIcon.replaceChildren(icon(count>0?'warn':'ok'))
 if(reconnecting&&count===0){
  badgeTitle.textContent='CyberShield AI · RECONNECTING'
  badgeMeta.textContent='Restoring protection…'
  badgeMode.textContent='RECONNECTING'
  badgeActive.style.color='#22d3ee'
 }else if(count>0){
  badgeTitle.textContent=(red?'THREATS DETECTED · ':'SUSPICIOUS · ')+(titles[top?.family]||'Threat')
  badgeMeta.textContent=count+' active '+(count===1?'threat':'threats')+' · '+total+' scanned'
  badgeMode.textContent='THREATS DETECTED'
  badgeActive.style.color=red?'#fda4af':'#fcd34d'
 }else if(total===0){
  badgeTitle.textContent='CyberShield AI · NO SCANNABLE CONTENT'
  badgeMeta.textContent='0 scanned · Use Scan selection'
  badgeMode.textContent='NO SCANNABLE CONTENT'
  badgeActive.style.color='#94a3b8'
 }else{
  badgeTitle.textContent='CyberShield AI · ACTIVATED'
  badgeMeta.textContent=total+' scanned · 0 threats'
  badgeMode.textContent='ACTIVATED'
  badgeActive.style.color='#34d399'
 }
 badgeHost.textContent=location.hostname||'Local page'
 if(badgeRep)badgeRep.textContent=siteRep.category||'Unknown reputation'
 badgeScanned.textContent=String(total)
 badgeActive.textContent=String(count)
 if(badgeScam)badgeScam.textContent=String(highCount)
 if(badgeSusp)badgeSusp.textContent=String(suspCount)
 if(badgeLink)badgeLink.textContent=String(linkCount)
 if(badgeRedir)badgeRedir.textContent=String(redirectsBlocked)
 if(badgePopup)badgePopup.textContent=String(popupsBlocked)
 if(badgeDl)badgeDl.textContent=String(downloadsIntercepted)
 if(badgeLast)badgeLast.textContent=lastScanAt?new Date(lastScanAt).toLocaleTimeString():'Pending'
 if(badgeList){
  badgeList.replaceChildren()
  let idx=0
  for(const [el,item] of instances){
   if(idx++>=6)break
   const b=document.createElement('button')
   b.type='button';b.className='titem'
   b.title='Click to view threat analysis'
   const lbl=document.createElement('span')
   lbl.textContent=(isHighThreat(item.result)?'SCAM · ':'SUSPICIOUS · ')+(titles[item.result.family]||'Threat')
   const act=document.createElement('span')
   act.textContent='View'
   act.style.color='#22d3ee'
   b.append(lbl,act)
   b.onclick=ev=>{ev.preventDefault();ev.stopPropagation();if(el.isConnected)show(el,item.result,true,item.text||'',{manual:true})}
   badgeList.append(b)
  }
  for(const evItem of securityEvents.slice(0,4)){
   const b=document.createElement('button')
   b.type='button';b.className='titem'
   b.title='Click to review blocked event'
   const lbl=document.createElement('span')
   lbl.textContent=`${evItem.title} (${evItem.dstHost})`
   const act=document.createElement('span')
   act.textContent='Info';act.style.color='#fbbf24'
   b.append(lbl,act)
   b.onclick=ev=>{ev.preventDefault();ev.stopPropagation();showRedirectNotice(evItem,true)}
   badgeList.append(b)
  }
  badgeList.hidden=!badgeList.childElementCount
 }
 if(count!==lastActiveCount&&!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches){
  lastActiveCount=count
  badgeActive.animate?.([{transform:'scale(1)'},{transform:'scale(1.28)'},{transform:'scale(1)'}],{duration:280,easing:'cubic-bezier(.22,1,.36,1)'})
  if(count>0)badgeIcon.animate?.([{transform:'scale(1)'},{transform:'scale(1.16)'},{transform:'scale(1)'}],{duration:360,easing:'ease-out'})
 }
}

function highlight(el,family,onReopen,hasLink=false){
 const prev={outline:el.style.outline,outlineOffset:el.style.outlineOffset,backgroundColor:el.style.backgroundColor,borderLeft:el.style.borderLeft,paddingLeft:el.style.paddingLeft,borderRadius:el.style.borderRadius,transition:el.style.transition}
 const high=highRisk.has(family)
 const color=high?'#ef4444':'#f59e0b'
 const tint=high?'rgba(239, 68, 68, 0.11)':'rgba(245, 158, 11, 0.11)'
 const glow=high?'rgba(239, 68, 68, 0.34)':'rgba(245, 158, 11, 0.34)'
 el.style.transition='outline-color .24s ease,background-color .24s ease'
 el.style.outline='1.5px solid '+color
 el.style.outlineOffset='2px'
 el.style.borderLeft='4px solid '+color
 el.style.paddingLeft=el.style.paddingLeft||'10px'
 el.style.backgroundColor=tint
 if(!el.style.borderRadius)el.style.borderRadius='8px'
 if(!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches){
  el.animate?.([{boxShadow:'0 0 0 0 rgba(0,0,0,0)'},{boxShadow:'0 0 0 6px '+glow},{boxShadow:'0 0 0 0 rgba(0,0,0,0)'}],{duration:580,easing:'ease-out'})
 }

 const pill=document.createElement('div')
 pill.dataset.csPill=''
 pill.style.cssText='all:initial!important;display:block!important;margin:4px 0 6px!important;pointer-events:auto!important'
 const root=pill.attachShadow({mode:'closed'})
 const pst=document.createElement('style')
 pst.textContent='@keyframes csPillIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}@media(prefers-reduced-motion:reduce){*{animation:none!important}}.t{display:inline-flex;align-items:center;gap:5px;font:700 10.5px/1.2 system-ui,-apple-system,sans-serif;letter-spacing:.04em;text-transform:uppercase;padding:3px 9px;border-radius:999px;direction:ltr;cursor:pointer;transition:transform .14s ease,filter .14s ease;animation:csPillIn .2s cubic-bezier(.16,1,.3,1);'+(high?'background:#7f1d1d;color:#fecaca;border:1px solid #ef4444':'background:#78350f;color:#fde68a;border:1px solid #f59e0b')+'}.t:hover{transform:translateY(-1px) scale(1.03);filter:brightness(1.14)}.t:focus-visible{outline:2px solid #22d3ee;outline-offset:2px}'
 const tag=document.createElement('span')
 tag.className='t'
 tag.tabIndex=0
 tag.title='Click to view threat analysis'
 const labelPrefix=family==='link'?'SUSPICIOUS LINK':(high?'HIGH RISK':(hasLink?'SUSPICIOUS LINK':'SUSPICIOUS'))
 tag.textContent=labelPrefix+' · '+(titles[family]||'Warning')
 const trigger=ev=>{
  ev.preventDefault();ev.stopPropagation();ev.stopImmediatePropagation?.()
  onReopen?.()
 }
 tag.addEventListener('click',trigger,true)
 tag.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){trigger(ev)}})
 root.append(pst,tag)
 el.after(pill)
 return {prev,pill}
}

function unhighlight(el,info){
 if(!info)return
 info.pill?.remove()
 const p=info.prev
 el.style.outline=p.outline
 el.style.outlineOffset=p.outlineOffset
 el.style.backgroundColor=p.backgroundColor
 el.style.borderLeft=p.borderLeft
 el.style.paddingLeft=p.paddingLeft
 el.style.borderRadius=p.borderRadius
 el.style.transition=p.transition
}

function removeCard(el,animate=false){
 const item=cards.get(el)
 if(!item)return
 cards.delete(el)
 if(modal===el){
  modal=null
  if(item.previous?.isConnected)item.previous.focus({preventScroll:true})
 }
 if(animate&&!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches){
  item.box.inert=true
  item.box.setAttribute('aria-hidden','true')
  item.box.style.pointerEvents='none'
  item.fadeOut?.()
  closingBoxes.add(item.box)
  setTimeout(()=>{closingBoxes.delete(item.box);item.box.remove()},item.delay??165)
 }else{
  item.box.remove()
 }
}

function removeInstance(el,dropSeen=true){
 const inst=instances.get(el)
 if(!inst)return
 unhighlight(el,inst.info)
 instances.delete(el)
 if(dropSeen)seen.delete(el)
 let stillActive=false
 for(const other of instances.values()){
  if(other.hash===inst.hash){stillActive=true;break}
 }
 if(!stillActive)activePopupHashes.delete(inst.hash)
}

function remove(el){
 removeCard(el)
 removeInstance(el)
 updateBadge()
}

function clear(){
 pending.length=0
 for(const el of [...cards.keys()])removeCard(el)
 for(const b of closingBoxes)b.remove()
 closingBoxes.clear()
 for(const el of [...instances.keys()])removeInstance(el)
 activePopupHashes.clear()
 updateBadge()
}

function next(){
 if(modal||closed)return
 while(pending.length){
  const [el,a,h,text]=pending.shift()
  if(el.isConnected&&seen.get(el)===h){show(el,a,true,text);break}
 }
}

function show(el,a,big,rawText='',opts={}){
 if(opts?.manual&&modal&&modal!==el){removeCard(modal,false)}
 if(big&&modal&&cards.has(modal)&&!opts?.manual){
  // Update existing floating panel instead of stacking/queuing multiple large panels.
  const cur=cards.get(modal)
  if(cur?.update){cur.update(a,rawText);return}
 }
 if(opts?.manual&&cards.has(el)){removeCard(el,false)}
 if(cards.size>=12)removeCard(cards.keys().next().value)
 const box=document.createElement('div')
 box.dataset.csAlert=''
 box.style.cssText='all:initial!important;display:block!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'+(big?'':';position:relative!important;max-width:100%!important')
 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`
  @keyframes csPanelSlideIn{from{opacity:0;transform:translateX(30px) scale(.96)}to{opacity:1;transform:translateX(0) scale(1)}}
  @keyframes csPanelSlideOut{from{opacity:1;transform:translateX(0) scale(1)}to{opacity:0;transform:translateX(30px) scale(.96)}}
  @keyframes csRiskBar{from{width:0}to{width:var(--risk,75%)}}
  @keyframes csBorderSweep{0%{background-position:-120% 0}100%{background-position:220% 0}}
  @keyframes csStrokeDraw{from{stroke-dashoffset:80}to{stroke-dashoffset:0}}
  @keyframes csInnerDraw{from{stroke-dashoffset:24}to{stroke-dashoffset:0}}
  @keyframes csScanSweep{0%{transform:translateX(-120%);opacity:0}40%{opacity:.75}100%{transform:translateX(140%);opacity:0}}
  @keyframes csShieldPop{0%{transform:scale(.84);opacity:0}65%{transform:scale(1.06);opacity:1}100%{transform:scale(1)}}
  @keyframes csRipple{0%{transform:scale(.9);opacity:.55}100%{transform:scale(1.75);opacity:0}}
  @keyframes csChipIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
  @keyframes csFadeUp{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
  @media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
  .modal{position:fixed;bottom:20px;right:20px;z-index:2147483647;overflow-x:hidden;pointer-events:auto;font:400 13px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#F8FAFC;background:linear-gradient(165deg,#080F1C 0%,#111C30 100%);border:1.5px solid rgba(255,54,95,.72);border-radius:14px;padding:14px 16px;width:min(340px,92vw);max-height:78vh;overflow-y:auto;box-shadow:0 16px 44px rgba(0,0,0,.62),0 0 24px rgba(255,54,95,.22);animation:csPanelSlideIn .26s cubic-bezier(.22,1,.36,1);direction:ltr;box-sizing:border-box}
  .modal.amber{border-color:rgba(245,158,11,.72);box-shadow:0 16px 44px rgba(0,0,0,.62),0 0 24px rgba(245,158,11,.2)}
  .modal::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,#FF365F,#22D3EE,#2DD4BF,#FF365F);background-size:200% 100%;animation:csBorderSweep 2.4s linear infinite;pointer-events:none}
  .modal.amber::before{background:linear-gradient(90deg,#F59E0B,#22D3EE,#F59E0B)}
  .modal.out,.inline.out{animation:csPanelSlideOut .18s cubic-bezier(.4,0,1,1) forwards}
  .inline{font:400 13px/1.42 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#F8FAFC;background:linear-gradient(165deg,#080F1C 0%,#111C30 100%);border:1px solid rgba(245,158,11,.45);border-inline-start:4px solid #F59E0B;border-radius:12px;padding:11px 14px;margin:6px 0;box-shadow:0 10px 26px rgba(0,0,0,.34);animation:csPanelSlideIn .24s cubic-bezier(.22,1,.36,1);direction:ltr;box-sizing:border-box;overflow-wrap:anywhere}
  .hdr{display:flex;align-items:center;justify-content:space-between;gap:8px;color:#2DD4BF;font:700 10.5px/1.2 system-ui,sans-serif;letter-spacing:.1em;text-transform:uppercase}
  .hdr-l{display:flex;align-items:center;gap:8px;min-width:0}
  .shield-wrap{position:relative;overflow:hidden;display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:rgba(255,54,95,.16);color:#FF365F;box-shadow:0 0 12px rgba(255,54,95,.28);animation:csShieldPop .28s cubic-bezier(.22,1,.36,1);flex-shrink:0}
  .amber .shield-wrap,.inline .shield-wrap{background:rgba(245,158,11,.16);color:#F59E0B;box-shadow:0 0 12px rgba(245,158,11,.24)}
  .shield-wrap::before{content:'';position:absolute;inset:0;background:linear-gradient(110deg,transparent,rgba(255,255,255,.35),transparent);animation:csScanSweep .6s ease-out .12s 1 both;pointer-events:none}
  .shield-wrap::after{content:'';position:absolute;inset:0;border-radius:8px;border:1.5px solid rgba(255,54,95,.55);animation:csRipple 1.4s ease-out 1 forwards;pointer-events:none}
  .amber .shield-wrap::after,.inline .shield-wrap::after{border-color:rgba(245,158,11,.55)}
  .shield-wrap .sh-outline{stroke-dasharray:80;stroke-dashoffset:80;animation:csStrokeDraw .32s ease-out forwards}
  .shield-wrap .sh-inner{stroke-dasharray:24;stroke-dashoffset:24;animation:csInnerDraw .18s ease-out .14s forwards}
  .x{display:grid;place-items:center;width:22px;height:22px;border-radius:6px;color:#94a3b8;font:600 15px/1 system-ui,sans-serif;cursor:pointer;text-transform:none;letter-spacing:0;transition:background-color .15s ease,color .15s ease,transform .14s ease;flex-shrink:0}
  .x:hover{background:rgba(148,163,184,.2);color:#F8FAFC;transform:scale(1.08)}
  .x:active{transform:scale(.92)}
  .inline .hdr{text-transform:none;letter-spacing:.01em;font-size:12.5px;justify-content:flex-start}
  .title-row{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:8px}
  h2{margin:0;font:800 16px/1.2 system-ui,sans-serif;color:#F8FAFC;letter-spacing:.01em}
  .cnt{font:700 10.5px/1 system-ui,sans-serif;padding:3px 7px;border-radius:999px;background:rgba(34,211,238,.14);color:#22D3EE;border:1px solid rgba(34,211,238,.35)}
  .risk-wrap{margin:8px 0}
  .risk-hdr{display:flex;justify-content:space-between;align-items:center;font-size:10px;color:#94a3b8;letter-spacing:.08em;text-transform:uppercase;margin-bottom:4px}
  .risk-val{font:800 12px/1 system-ui,sans-serif;color:#FF365F}
  .amber .risk-val{color:#F59E0B}
  .risk-track{height:6px;background:rgba(255,255,255,.08);border-radius:99px;overflow:hidden}
  .risk-fill{height:100%;width:var(--risk,75%);background:linear-gradient(90deg,#F59E0B,#FF365F);border-radius:99px;box-shadow:0 0 8px rgba(255,54,95,.6);animation:csRiskBar .75s cubic-bezier(.22,1,.36,1) forwards}
  p{margin:5px 0;color:#cbd5e1;font-size:12.5px}
  .beh{margin:8px 0;padding:8px 10px;border-radius:9px;background:rgba(17,28,48,.85);border:1px solid rgba(34,211,238,.2);animation:csFadeUp .22s cubic-bezier(.16,1,.3,1) both}
  .beh-t{font:700 10px/1.2 system-ui,sans-serif;letter-spacing:.07em;text-transform:uppercase;color:#22D3EE;margin-bottom:5px}
  .chips{display:flex;flex-wrap:wrap;gap:5px}
  .chip{font:600 10.5px/1.2 system-ui,sans-serif;padding:3px 7px;border-radius:999px;background:rgba(255,54,95,.14);color:#fecdd3;border:1px solid rgba(255,54,95,.32);animation:csChipIn .2s cubic-bezier(.16,1,.3,1) both;animation-delay:calc(60ms + var(--i,0) * 38ms)}
  .amber .chip,.inline .chip{background:rgba(245,158,11,.14);color:#fde68a;border-color:rgba(245,158,11,.32)}
  .tip{margin:7px 0;padding:8px 10px;border-radius:9px;background:rgba(17,28,48,.75);border:1px solid rgba(148,163,184,.18);font-size:12px;color:#cbd5e1}
  details{margin:7px 0;border-radius:9px;background:rgba(17,28,48,.6);border:1px solid rgba(148,163,184,.18);padding:6px 10px;transition:border-color .18s ease}
  details[open]{border-color:rgba(34,211,238,.35)}
  details[open] .help{animation:csFadeUp .18s cubic-bezier(.16,1,.3,1)}
  summary{cursor:pointer;font:600 11.5px/1.3 system-ui,sans-serif;color:#22D3EE;user-select:none}
  .preview{margin:6px 0;font:500 11.5px/1.4 ui-monospace,SFMono-Regular,monospace;color:#F8FAFC;background:rgba(8,15,28,.8);padding:7px 9px;border-radius:7px;border:1px solid rgba(148,163,184,.14);overflow-wrap:anywhere}
  .help{margin-top:6px;font-size:11px;color:#94a3b8}
  .actions{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
  button{font:600 12px/1 system-ui,sans-serif;padding:8px 11px;border:0;border-radius:8px;cursor:pointer;transition:transform .14s ease,filter .14s ease,box-shadow .14s ease}
  button:hover{filter:brightness(1.08);transform:translateY(-1px);box-shadow:0 5px 12px rgba(0,0,0,.3)}
  button:active{transform:scale(.97)}
  button:focus-visible{outline:2px solid #22D3EE;outline-offset:2px}
  .pri{background:linear-gradient(135deg,#2DD4BF,#22D3EE);color:#080F1C;font-weight:700}
  .sec{background:#111C30;color:#F8FAFC;border:1px solid rgba(148,163,184,.28)}
 `
 root.append(st)
 const panel=document.createElement('section')
 panel.setAttribute('role',big?'alertdialog':'alert')
 panel.setAttribute('aria-label',big?'Potential Scam Detected':'CyberShield warning')
 const dismiss=()=>{removeCard(el,true);next()}
 function action(text,fn,primary=false){
  const b=document.createElement('button')
  b.type='button'
  b.className=primary?'pri':'sec'
  b.textContent=text
  b.onclick=e=>{if(e.isTrusted)fn()}
  return b
 }
 const previous=document.activeElement
 let updateFn=null
 if(big){
  modal=el
  const isUrl=a.family==='link'||a.family==='download'
  const isHigh=highRisk.has(a.family)||a.indicators?.some(i=>['OTP / credential request','Advance-fee recruitment fraud','Known phishing database match','Brand impersonation domain'].includes(i))
  panel.className='modal'+(isHigh?'':' amber')
  const hdr=document.createElement('div');hdr.className='hdr'
  const hl=document.createElement('div');hl.className='hdr-l'
  const sw=document.createElement('span');sw.className='shield-wrap';sw.append(icon('warn'))
  hl.append(sw,document.createTextNode('CYBERSHIELD AI · '+(titles[a.family]||'ALERT').toUpperCase()))
  const x=document.createElement('span');x.className='x';x.tabIndex=0;x.setAttribute('aria-label','Close warning');x.textContent='×'
  x.onclick=e=>{if(e.isTrusted)dismiss()}
  x.onkeydown=e=>{if(e.isTrusted&&(e.key==='Enter'||e.key===' '))dismiss()}
  hdr.append(hl,x)
  const trow=document.createElement('div');trow.className='title-row'
  const h2=document.createElement('h2');h2.textContent=isUrl?(a.databaseMatch?'MALICIOUS URL':'Suspicious Link Detected'):(isHigh?'SCAM DETECTED':'SUSPICIOUS MESSAGE')
  const cnt=document.createElement('span');cnt.className='cnt'
  const refreshCnt=()=>{const n=instances.size;cnt.textContent=n>1?n+' threats':'Active'}
  refreshCnt()
  trow.append(h2,cnt)
  const rWrap=document.createElement('div');rWrap.className='risk-wrap'
  const rHdr=document.createElement('div');rHdr.className='risk-hdr'
  const rLbl=document.createElement('span');rLbl.textContent='Heuristic Risk Score'
  const rNum=document.createElement('span');rNum.className='risk-val'
  rHdr.append(rLbl,rNum)
  const rTrk=document.createElement('div');rTrk.className='risk-track'
  const rFil=document.createElement('div');rFil.className='risk-fill'
  rTrk.append(rFil);rWrap.append(rHdr,rTrk)
  const reason=document.createElement('p')
  const prevBox=document.createElement('div');prevBox.className='preview'
  const beh=document.createElement('div');beh.className='beh'
  const bt=document.createElement('div');bt.className='beh-t';bt.textContent='Detected Signals'
  const chips=document.createElement('div');chips.className='chips'
  beh.append(bt,chips)
  const tip=document.createElement('div');tip.className='tip'
  const det=document.createElement('details')
  const sum=document.createElement('summary');sum.textContent='Technical details'
  const tech=document.createElement('div');tech.className='help'
  det.append(sum,tech)
  const help=document.createElement('div');help.className='help'
  help.textContent='Helpline: 1930 · cybercrime.gov.in · Local on-device check'
  const act=document.createElement('div');act.className='actions'
  const ok=action('Okay',dismiss,true);ok.title='Got it'
  act.append(ok,action('Report Crime',()=>api.sendMessage('report')),action('Feedback',()=>api.sendMessage('feedback')))
  const applyData=(na,nt)=>{
   const scoreVal=Number.isFinite(na.riskScore)&&na.riskScore>0?na.riskScore:75
   rNum.textContent=scoreVal+'/100'
   rFil.style.setProperty('--risk',scoreVal+'%')
   reason.textContent=na.reason
   const sn=redactSensitive(String(nt||'').trim())
   prevBox.textContent=sn.length>180?sn.slice(0,177)+'…':sn
   prevBox.hidden=!sn
   const nInds=Array.isArray(na.indicators)?na.indicators:[]
   chips.replaceChildren()
   nInds.forEach((ind,idx)=>{const c=document.createElement('span');c.className='chip';c.style.setProperty('--i',idx);c.textContent=ind;chips.append(c)})
   beh.hidden=!nInds.length
   tip.textContent='What To Do Now: '+(advice[na.family]||'Verify the request independently before acting.')
   tech.textContent='Category: '+(titles[na.family]||'Threat')+' · '+threatState
   refreshCnt()
  }
  applyData(a,rawText)
  updateFn=applyData
  panel.append(hdr,trow,rWrap,reason,prevBox,beh,tip,det,help,act)
  root.append(panel)
  document.documentElement.append(box)
  makeDraggable(box,hdr,'alert',panel)
 }else{
  const inds=Array.isArray(a.indicators)?a.indicators:[]
  panel.className='inline'
  const hdr=document.createElement('div');hdr.className='hdr';hdr.style.marginBottom='6px'
  const sw=document.createElement('span');sw.className='shield-wrap';sw.append(icon('warn'))
  const ttl=document.createElement('strong');ttl.textContent='CyberShield · '+(titles[a.family]||'Check unavailable')
  hdr.append(sw,ttl)
  const reason=document.createElement('p');reason.style.margin='4px 0 6px';reason.textContent=a.reason
  panel.append(hdr,reason)
  if(inds.length){
   const chips=document.createElement('div');chips.className='chips';chips.style.marginBottom='6px'
   inds.slice(0,4).forEach((ind,idx)=>{const c=document.createElement('span');c.className='chip';c.style.setProperty('--i',idx);c.textContent=ind;chips.append(c)})
   panel.append(chips)
  }
  const act=document.createElement('div');act.className='actions';act.style.marginTop='6px'
  act.append(action('Dismiss',dismiss))
  panel.append(act)
  root.append(panel)
  const anchor=instances.get(el)?.info?.pill
  ;(anchor?.isConnected?anchor:el).after(box)
 }
 cards.set(el,{box,previous,delay:big?185:75,update:updateFn,fadeOut:()=>{panel.classList.add('out')}})
}

function classify(h,text,links,linkPairs){
 if(!links?.length&&!linkPairs?.length&&classified.has(h))return classified.get(h)
 const result=review(text,undefined,{links,linkPairs,threatHashes})
 if(!links?.length&&!linkPairs?.length){
  if(classified.size>=256)classified.delete(classified.keys().next().value)
  classified.set(h,result)
 }
 return result
}

function visit(el,text,links=[],linkPairs=[]){
 const normText=String(text||'').replace(/\s+/g,' ').trim()
 const sig=links.length?normText+'\0'+links.join('\0'):normText
 let h=2166136261
 for(let i=0;i<sig.length;i++)h=Math.imul(h^sig.charCodeAt(i),16777619)
 for(const [otherEl] of instances){
  if(otherEl!==el&&(otherEl.contains(el)||el.contains(otherEl)))return
 }
 let alreadyCounted=false
 if(seen.get(el)===h){
  const cur=instances.get(el)
  if(cur){
   if(!cur.info?.pill?.isConnected||!el.style.outline){
    cur.info?.pill?.remove()
    cur.info=highlight(el,cur.result.family,()=>show(el,cur.result,true,cur.text||text,{manual:true}),Boolean(links?.length))
    updateBadge()
   }
   return
  }
  const cached=(!links?.length&&!linkPairs?.length)?classified.get(h):null
  if(cached&&cached.status!=='SUSPICIOUS')return
  alreadyCounted=true
 }
 seen.set(el,h)
 removeInstance(el,false)
 if(!alreadyCounted)total++
 const a=classify(h,text,links,linkPairs)
 if(a.status!=='SUSPICIOUS'){updateBadge();return}
 const info=highlight(el,a.family,()=>show(el,a,true,text,{manual:true}),Boolean(links?.length))
 instances.set(el,{hash:h,result:a,info,text,links})
 updateBadge()
 if(alreadyCounted)return
 if(activePopupHashes.has(h)){duplicates++;return}
 activePopupHashes.add(h)
 alerts++
 categories[a.family]=(categories[a.family]||0)+1
 const isHigh=isHighThreat(a)
 const convId=getConversationId()
 const convState=convAutoPopups.get(convId)||{suspicious:false,high:false}
 const tier=isHigh?'high':'suspicious'
 if(special&&convState[tier])return
 convState[tier]=true
 convAutoPopups.set(convId,convState)
 const big=special
 if(big&&modal&&pending.length<8)pending.push([el,a,h,text])
 else show(el,a,big&&!modal,text)
}

function escape(e){
 if(e.isTrusted&&e.key==='Escape'){
  if(hoverCard){hideHoverCard(true);return}
  if(guardBox){closeGuard();return}
  if(modal){removeCard(modal,true);next();return}
  if(cards.size){for(const k of [...cards.keys()])removeCard(k,true)}
 }
}

const confirmedNavigations=new Set()
let guardBox=null

function closeGuard(){
 if(!guardBox)return
 const box=guardBox;guardBox=null
 box.remove()
}

function showLinkGuard(info){
 hideHoverCard(true)
 closeGuard()
 const isMal=Boolean(info.urlVerdict?.databaseMatch||info.urlVerdict?.risk==='high'||info.dlVerdict?.risk==='high')
 const isDl=Boolean(info.dlVerdict)
 let host=''
 try{host=new URL(info.url).hostname}catch{host=info.url}
 const reasons=isDl?info.dlVerdict.reasons:[info.urlVerdict?.reason,...(info.behReasons||[])].filter(Boolean)
 const uniqReasons=[...new Set(reasons)].slice(0,5)
 const riskScore=Math.min(99,(isMal?72:52)+uniqReasons.length*7+(info.urlVerdict?.databaseMatch?15:0))
 const box=document.createElement('div')
 box.setAttribute('data-cs-guard','')
 box.setAttribute('role','dialog')
 box.setAttribute('aria-modal','true')
 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`:host{all:initial;font:14px/1.45 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#F8FAFC}
 @keyframes csGIn{from{opacity:0;transform:translate3d(0,14px,0) scale(.96)}to{opacity:1;transform:translate3d(0,0,0) scale(1)}}
 @keyframes csGRipple{0%{box-shadow:0 0 0 0 ${isMal?'rgba(255,54,95,.45)':'rgba(245,158,11,.45)'}}100%{box-shadow:0 0 0 14px rgba(0,0,0,0)}}
 @keyframes csLiIn{from{opacity:0;transform:translateX(-6px)}to{opacity:1;transform:none}}
 .back{position:fixed;inset:0;z-index:2147483647;background:rgba(4,9,18,.64);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;padding:16px}
 .card{width:min(430px,94vw);background:#080F1C;border:1px solid ${isMal?'rgba(255,54,95,.55)':'rgba(245,158,11,.55)'};border-radius:14px;padding:18px;box-shadow:0 22px 54px rgba(0,0,0,.65);animation:csGIn .24s cubic-bezier(.2,.8,.2,1) both}
 .top{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px}
 .brand{display:flex;align-items:center;gap:8px;font-size:11px;font-weight:700;letter-spacing:.08em;color:${isMal?'#FF365F':'#F59E0B'};text-transform:uppercase}
 .ico{display:grid;place-items:center;width:26px;height:26px;border-radius:8px;background:${isMal?'rgba(255,54,95,.16)':'rgba(245,158,11,.16)'};animation:csGRipple 1s ease-out 2}
 .state{font-size:11px;padding:2px 8px;border-radius:999px;background:#111C30;color:#22D3EE;border:1px solid rgba(34,211,238,.28)}
 h2{margin:0 0 4px;font-size:17px;font-weight:700;color:#F8FAFC}
 .sub{margin:0 0 10px;font-size:12.5px;color:#CBD5E1}
 .target{font-family:ui-monospace,monospace;font-size:12px;background:#111C30;border:1px solid rgba(148,163,184,.22);border-radius:8px;padding:8px 10px;word-break:break-all;color:#E2E8F0;margin-bottom:10px}
 .prov{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}
 .tag{font-size:11px;padding:2px 7px;border-radius:6px;background:rgba(34,211,238,.1);color:#22D3EE;border:1px solid rgba(34,211,238,.22)}
 .tag.warn{background:rgba(245,158,11,.12);color:#FBBF24;border-color:rgba(245,158,11,.28)}
 .beh-h{font-size:11px;font-weight:700;letter-spacing:.06em;color:#94A3B8;text-transform:uppercase;margin:0 0 4px}
 ul{margin:0 0 10px;padding-left:18px;font-size:12.5px;color:#CBD5E1}
 li{margin:3px 0;animation:csLiIn .22s ease both;animation-delay:calc(var(--i,0)*45ms)}
 .cons{font-size:12px;color:#94A3B8;background:#0F172A;border-radius:8px;padding:7px 9px;margin-bottom:10px}
 .actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:12px}
 button{cursor:pointer;border-radius:9px;padding:9px 14px;font-size:13px;font-weight:600;border:1px solid transparent;transition:transform .12s,opacity .15s,background-color .15s}
 button:active{transform:scale(.97)}
 .safe{background:#2DD4BF;color:#080F1C;flex:1}
 .safe:hover{background:#5EEAD4}
 .sec{background:#111C30;color:#E2E8F0;border-color:rgba(148,163,184,.28)}
 .danger{background:transparent;color:#FCA5A5;border-color:rgba(255,54,95,.38);font-size:12px;padding:8px 11px}
 .danger:disabled{opacity:.42;cursor:not-allowed}
 .ack{display:flex;align-items:flex-start;gap:8px;font-size:12px;color:#CBD5E1;margin-top:8px;cursor:pointer}
 details{margin-top:8px;font-size:12px;color:#94A3B8}
 summary{cursor:pointer;color:#22D3EE}
 `
 const back=document.createElement('div');back.className='back'
 back.onclick=e=>{if(e.target===back)closeGuard()}
 const card=document.createElement('div');card.className='card'
 const top=document.createElement('div');top.className='top'
 const brand=document.createElement('div');brand.className='brand'
 const ico=document.createElement('span');ico.className='ico';ico.append(icon(isMal?'high':'warn'))
 brand.append(ico,document.createTextNode(isDl?'PRE-DOWNLOAD RISK CHECK':'TWO-STAGE LINK PROTECTION'))
 const stateEl=document.createElement('span');stateEl.className='state'
 stateEl.textContent=`${isMal?'High Risk':'Suspicious'} · ${riskScore}/100`
 top.append(brand,stateEl)

 const h2=document.createElement('h2')
 h2.textContent=info.urlVerdict?.databaseMatch?'Known Malicious Destination':(isDl?'Potentially Dangerous Download':'Potentially Dangerous Link')
 const sub=document.createElement('p');sub.className='sub'
 sub.textContent='CyberShield has paused this navigation because the destination contains suspicious security indicators.'

 const target=document.createElement('div');target.className='target'
 const safeUrl=redactUrlQuery(info.url)
 target.textContent=isDl?`${info.dlVerdict.filename} (${host})`:safeUrl

 const prov=document.createElement('div');prov.className='prov'
 const addTag=(txt,warn=false)=>{const s=document.createElement('span');s.className='tag'+(warn?' warn':'');s.textContent=txt;prov.append(s)}
 addTag('Domain: '+(host||'unknown'))
 addTag('URL checked')
 if(isDl){
  addTag('Metadata checked')
  addTag('Content not scanned',true)
 }else{
  addTag(info.urlVerdict?.databaseMatch?'Reputation matched':(threatHashes?.size?'Reputation checked':'Local rules only'))
 }

 const behH=document.createElement('div');behH.className='beh-h';behH.textContent='Behavioral Analysis'
 const ul=document.createElement('ul')
 uniqReasons.forEach((r,idx)=>{
  const li=document.createElement('li');li.style.setProperty('--i',idx);li.textContent=r;ul.append(li)
 })
 const cons=document.createElement('div');cons.className='cons'
 cons.textContent=isDl
  ?'Potential consequence: Installing or running untrusted files may compromise your device. Action: Cancel download unless independently verified.'
  :'Potential consequence: Visiting unverified lookalike or redirected pages may expose credentials or trigger unwanted downloads. Action: Go back to safety.'

 const det=document.createElement('details')
 const sum=document.createElement('summary');sum.textContent='Technical details'
 const detP=document.createElement('div');detP.style.marginTop='6px'
 detP.textContent=`Destination: ${safeUrl} · Heuristic Risk Score: ${riskScore}/100 · Stage: ${isDl?info.dlVerdict.stage:'click_time_analysis'} · Provider: ${info.urlVerdict?.matchedProvider||'Local on-device inspection'}`
 det.append(sum,detP)

 const actions=document.createElement('div');actions.className='actions'
 const safeBtn=document.createElement('button');safeBtn.className='safe';safeBtn.type='button'
 safeBtn.textContent=isDl?'Cancel Download':'Go Back to Safety'
 safeBtn.onclick=()=>closeGuard()

 const repBtn=document.createElement('button');repBtn.className='sec';repBtn.type='button'
 repBtn.textContent='Report error'
 repBtn.onclick=()=>{api.sendMessage('feedback').catch(()=>{});closeGuard()}

 const procBtn=document.createElement('button');procBtn.className='danger';procBtn.type='button'
 procBtn.textContent='Proceed at Your Own Risk'

 let ackBox=null
 if(isMal){
  procBtn.disabled=true
  ackBox=document.createElement('label');ackBox.className='ack'
  const cb=document.createElement('input');cb.type='checkbox'
  cb.onchange=()=>{procBtn.disabled=!cb.checked}
  ackBox.append(cb,document.createTextNode('I understand the risks and authorize this single navigation only.'))
 }
 procBtn.onclick=()=>{
  // One-time authorization only: never permanently whitelist domain or future clicks.
  closeGuard()
  if(info.newTab)window.open(info.url,'_blank','noopener')
  else location.assign(info.url)
 }

 actions.append(safeBtn,repBtn,procBtn)
 card.append(top,h2,sub,target,prov,behH,ul,cons,det,actions)
 if(ackBox)card.append(ackBox)
 back.append(card)
 root.append(st,back)
 document.documentElement.append(box)
 guardBox=box
 makeDraggable(box,top,'guard',card)
}

function recordSecurityEvent(ev){
 const existing=securityEvents.find(x=>x.kind===ev.kind&&x.dstHost===ev.dstHost)
 if(existing){existing.count=(existing.count||1)+1;existing.ts=Date.now()}
 else{
  securityEvents.unshift({...ev,count:1,ts:Date.now()})
  if(securityEvents.length>12)securityEvents.pop()
 }
 updateBadge()
}

function showRedirectNotice(ev,persistent=false){
 if(redirToastTimer){clearTimeout(redirToastTimer);redirToastTimer=null}
 if(redirToastBox){redirToastBox.remove();redirToastBox=null}
 const box=document.createElement('div')
 box.setAttribute('data-cs-redirect-notice','')
 const bottomOffset=siteWarnBox?.isConnected?320:20
 box.style.cssText=`all:initial!important;position:fixed!important;bottom:${bottomOffset}px!important;right:20px!important;z-index:2147483647!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important`
 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`@keyframes csRedIn{from{opacity:0;transform:translateX(24px) scale(.97)}to{opacity:1;transform:none}}
 .c{width:min(340px,92vw);background:#080F1C;color:#F8FAFC;border:1px solid rgba(34,211,238,.5);border-radius:12px;padding:13px 14px;box-shadow:0 16px 40px rgba(0,0,0,.55);animation:csRedIn .24s cubic-bezier(.16,1,.3,1)}
 .h{display:flex;align-items:center;justify-content:space-between;gap:8px;font:700 12px/1.2 system-ui,sans-serif;color:#22D3EE;margin-bottom:6px}
 .p{font:400 12.5px/1.45 system-ui,sans-serif;color:#CBD5E1;margin:0 0 8px}
 .kv{font:500 11.5px/1.4 ui-monospace,monospace;background:#111C30;border-radius:8px;padding:7px 9px;color:#E2E8F0;margin-bottom:8px;word-break:break-all}
 .x{all:unset;cursor:pointer;color:#94A3B8;font-size:15px;padding:0 4px}
 .x:hover{color:#F8FAFC}`
 const c=document.createElement('div');c.className='c'
 const h=document.createElement('div');h.className='h'
 const title=document.createElement('span')
 title.textContent=(ev.title||'Unauthorized Redirect Blocked')+(ev.count>1?` (×${ev.count})`:'')
 const x=document.createElement('button');x.className='x';x.type='button';x.textContent='×'
 x.onclick=()=>{box.remove();if(redirToastBox===box)redirToastBox=null}
 h.append(title,x)
 const p=document.createElement('p');p.className='p'
 p.textContent=ev.summary||'CyberShield prevented this website from redirecting you to a suspicious external destination.'
 const kv=document.createElement('div');kv.className='kv'
 kv.textContent=`From: ${ev.srcHost||location.hostname}\nTo: ${ev.dstHost}\nReason: ${ev.reason}\nAction: ${ev.actionTaken}`
 c.append(h,p,kv)
 root.append(st,c)
 document.documentElement.append(box)
 redirToastBox=box
 makeDraggable(box,h,'redirect',box)
 if(!persistent){
  redirToastTimer=setTimeout(()=>{if(redirToastBox===box){box.remove();redirToastBox=null}},5000)
 }
}

function showSiteWarning(){
 if(unsafeSiteDismissed||siteWarnBox?.isConnected||modal)return
 const box=document.createElement('div')
 box.setAttribute('data-cs-site-warn','')
 box.style.cssText='all:initial!important;position:fixed!important;bottom:20px!important;right:20px!important;z-index:2147483646!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'
 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`@keyframes csSiteIn{from{opacity:0;transform:translateX(26px) scale(.96)}to{opacity:1;transform:none}}
 .c{width:min(345px,92vw);background:#080F1C;color:#F8FAFC;border:1px solid ${siteRep.risk==='high'?'rgba(255,54,95,.55)':'rgba(245,158,11,.55)'};border-radius:14px;padding:15px;box-shadow:0 20px 50px rgba(0,0,0,.6);animation:csSiteIn .26s cubic-bezier(.16,1,.3,1)}
 .top{display:flex;align-items:center;justify-content:space-between;font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.06em;color:${siteRep.risk==='high'?'#FF365F':'#F59E0B'};margin-bottom:6px}
 h3{margin:0 0 6px;font:700 16px/1.25 system-ui,sans-serif;color:#F8FAFC}
 p{margin:0 0 10px;font:400 12.5px/1.45 system-ui,sans-serif;color:#CBD5E1}
 .meta{font:500 11.5px/1.45 system-ui,sans-serif;background:#111C30;border-radius:8px;padding:8px 10px;margin-bottom:10px;color:#E2E8F0}
 ul{margin:0 0 10px;padding-left:16px;font-size:12px;color:#CBD5E1}
 .acts{display:flex;flex-wrap:wrap;gap:6px}
 button{cursor:pointer;border-radius:8px;padding:7px 10px;font:600 12px/1.2 system-ui,sans-serif;border:1px solid rgba(148,163,184,.28);background:#111C30;color:#E2E8F0}
 .leave{background:#2DD4BF;color:#080F1C;border-color:transparent;flex:1}`
 const c=document.createElement('div');c.className='c'
 const top=document.createElement('div');top.className='top'
 top.textContent=`WEBSITE REPUTATION · ${siteRep.risk.toUpperCase()}`
 const h3=document.createElement('h3');h3.textContent=siteRep.distributionClassification?'Potentially Unauthorized Streaming Website':'Potentially Unsafe Website'
 const subCat=siteRep.copyrightCategory?document.createElement('div'):null
 if(subCat){subCat.style.cssText='font:600 11px/1.3 system-ui,sans-serif;color:#FBBF24;margin:-2px 0 6px';subCat.textContent=siteRep.distributionClassification||'Suspected Unauthorized Streaming or Distribution'}
 const p=document.createElement('p')
 p.textContent=siteRep.distributionClassification
  ?'This website matches indicators of an unauthorized streaming or movie distribution ecosystem with deceptive ads or redirects. CyberShield is monitoring navigation attempts.'
  :'This website shows indicators associated with deceptive advertising, unwanted redirects or risky downloads. CyberShield is monitoring navigation attempts.'
 const meta=document.createElement('div');meta.className='meta'
 meta.textContent=`Domain: ${siteRep.domain}\nCategory: ${siteRep.category}\nSource: ${siteRep.classificationSource||'Local behavioral analysis'}\nRedirects blocked: ${redirectsBlocked} · Popups prevented: ${popupsBlocked} · Downloads: ${downloadsIntercepted}`
 const det=document.createElement('details')
 const sum=document.createElement('summary');sum.textContent='View Analysis';sum.style.cursor='pointer';sum.style.color='#22D3EE';sum.style.fontSize='12px'
 const ul=document.createElement('ul')
 for(const ind of siteRep.indicators){const li=document.createElement('li');li.textContent=ind;ul.append(li)}
 det.append(sum,ul)
 const acts=document.createElement('div');acts.className='acts';acts.style.marginTop='10px'
 const leave=document.createElement('button');leave.className='leave';leave.type='button';leave.textContent='Leave Website'
 leave.onclick=()=>{if(history.length>1)history.back();else location.assign('about:blank')}
 const strictBtn=document.createElement('button');strictBtn.type='button';strictBtn.textContent=strictMode?'Strict Protection Active':'Enable Strict Protection'
 strictBtn.onclick=()=>{strictMode=true;strictBtn.textContent='Strict Protection Active';updateBadge()}
 const dis=document.createElement('button');dis.type='button';dis.textContent='Dismiss'
 dis.onclick=()=>{unsafeSiteDismissed=true;box.remove();siteWarnBox=null}
 const rep=document.createElement('button');rep.type='button';rep.textContent='Report Incorrect Classification'
 rep.onclick=()=>{api.sendMessage('feedback').catch(()=>{});unsafeSiteDismissed=true;box.remove();siteWarnBox=null}
 acts.append(leave,strictBtn,dis,rep)
 c.append(top,h3)
 if(subCat)c.append(subCat)
 c.append(p,meta,det,acts)
 root.append(st,c)
 document.documentElement.append(box)
 siteWarnBox=box
 makeDraggable(box,top,'siteWarn',box)
}

function scanPageReputation(){
 if(special||!document.body)return
 if(isPlatformHost(location.hostname)){
  siteRep={category:isSearchEngineHost(location.hostname)?'Search engine':'Verified platform',technicalCategory:'Unknown reputation',copyrightCategory:null,risk:'unknown',indicators:[],domain:location.hostname}
  api.sendMessage({siteReputation:siteRep}).catch(()=>{})
  return
 }
 const links=document.querySelectorAll('a[href],button,[role="button"]')
 let downloadButtonCount=0,hasFakePlay=false,hasFakeDownload=false,hasFakeUpdate=false
 for(let i=0;i<Math.min(links.length,120);i++){
  const el=links[i]
  if(el.closest('[data-cs-alert],[data-cs-badge],[data-cs-guard],[data-cs-site-warn],[data-cs-redirect-notice]'))continue
  const txt=(el.textContent||el.getAttribute('aria-label')||'').trim()
  const cls=(el.className&&typeof el.className==='string'?el.className:'')
  if(/\b(?:download|mirror|server\s*\d|get file)\b/i.test(txt))downloadButtonCount++
  if(el.hasAttribute('data-fake-play')||/fake-play/i.test(cls))hasFakePlay=true
  if(el.hasAttribute('data-fake-download')||/fake-download/i.test(cls))hasFakeDownload=true
  if(/\b(?:update (?:browser|flash|player)|device is infected|virus detected)\b/i.test(txt))hasFakeUpdate=true
 }
 const bodyText=(document.body.innerText||'').slice(0,2000)
 const metaDescription=document.querySelector('meta[name="description"]')?.getAttribute('content')||''
 const navLabels=[...document.querySelectorAll('nav a, header a')].slice(0,16).map(a=>(a.textContent||'').trim()).filter(Boolean)
 const legacyRep=assessWebsiteReputation({
  url:location.href,
  title:document.title||'',
  text:bodyText,
  hasFakePlay,
  hasFakeDownload,
  hasFakeUpdate,
  downloadButtonCount,
  popupAttempts:popupsBlocked,
  redirectAttempts:redirectsBlocked,
  threatHashes
 })
 const engineRep=typeof assessWebsite==='function'?assessWebsite({
  url:location.href,
  title:document.title||'',
  metaDescription,
  navLabels,
  bodyText,
  hasFakePlay,
  hasFakeDownload,
  hasFakeUpdate,
  downloadButtonCount,
  popupAttempts:popupsBlocked,
  redirectAttempts:redirectsBlocked,
  store:repStore
 }):null
 siteRep={
  ...legacyRep,
  domain:engineRep?.domain||legacyRep.domain,
  category:engineRep?.overallRisk==='high'||engineRep?.overallRisk==='suspicious'?engineRep.websiteCategory:legacyRep.category,
  distributionClassification:engineRep?.distributionClassification||legacyRep.copyrightCategory||null,
  copyrightCategory:engineRep?.distributionClassification||legacyRep.copyrightCategory||null,
  classificationSource:engineRep?.classificationSource||'Local behavioral analysis',
  adRisk:engineRep?.adRisk||'unknown',
  redirectRisk:engineRep?.redirectRisk||'unknown',
  downloadRisk:engineRep?.downloadRisk||'unknown',
  phishingReputation:engineRep?.phishingReputation||'unknown',
  malwareReputation:engineRep?.malwareReputation||'unknown',
  risk:engineRep?.overallRisk==='high'||legacyRep.risk==='high'?'high':(engineRep?.overallRisk==='suspicious'||legacyRep.risk==='suspicious'?'suspicious':legacyRep.risk),
  indicators:[...new Set([...(engineRep?.evidence||[]),...(legacyRep.indicators||[])])]
 }
 api.sendMessage({siteReputation:siteRep}).catch(()=>{})
 if(siteRep.risk==='high')showSiteWarning()
}

function handleLinkEvent(e,newTabHint=false){
 if(closed)return
 const t=e.target
 if(!t||typeof t.closest!=='function')return
 if(t.closest('[data-cs-alert],[data-cs-guard],[data-cs-badge],[data-cs-site-warn],[data-cs-redirect-notice]'))return
 const link=t.closest('a[href],area[href],[role="link"][data-href],button[data-href]')
 if(!link)return
 const rawHref=link.getAttribute('href')||link.getAttribute('data-href')||link.href||''
 if(!rawHref||rawHref.startsWith('#')||/^javascript:/i.test(rawHref))return
 let liveUrl=''
 try{liveUrl=new URL(rawHref,location.href).href}catch{return}
 const unwrapped=unwrapGmailUrl(liveUrl)
 if(!/^https?:/i.test(unwrapped))return
 if(confirmedNavigations.has(unwrapped))return

 const lTxt=(link.textContent||link.getAttribute('aria-label')||'').trim()
 const lCls=typeof link.className==='string'?link.className:''
 const dlAttr=link.hasAttribute('download')
 const dlName=link.getAttribute('download')||''
 const isDl=isDownloadUrl(unwrapped,dlAttr)
 const isPlay=link.hasAttribute('data-fake-play')||/play/i.test(lCls)||/^(?:play|watch now|stream hd|play movie)$/i.test(lTxt)
 const isFakeDl=link.hasAttribute('data-fake-download')||/fake-download/i.test(lCls)
 const isFakeUpd=/\b(?:update (?:browser|flash|player)|install codec|antivirus update)\b/i.test(lTxt)
 const userIntent=isDl?'download':(isPlay?'play_video':(isFakeDl?'fake_download':(isFakeUpd?'fake_update':'link_click')))

 const intent=classifyNavigationIntent({sourceUrl:location.href,targetUrl:unwrapped,userIntent,linkText:lTxt,reputation:siteRep,threatHashes})
 const navCheck=typeof assessNavigation==='function'?assessNavigation({sourceUrl:location.href,targetUrl:unwrapped,userIntent,siteAssessment:siteRep,store:repStore,strictMode,trustedExceptions:[...trustedExceptions]}):{action:'allow'}
 const urlVerdict=intent.urlVerdict||inspectUrl(unwrapped,threatHashes)
 const ctxEl=link.closest('[data-id],[data-message-id],[role="row"],.a3s,.ii.gt,article,p,div')
 const ctxText=ctxEl?(ctxEl.innerText||ctxEl.textContent||'').slice(0,600):''
 const dlVerdict=isDl?(intent.dlVerdict||inspectDownloadCandidate({url:unwrapped,filename:dlName,surroundingText:ctxText,threatHashes})):null
 const behReasons=analyzeBehavior(ctxText,[unwrapped],threatHashes,[{text:lTxt,href:unwrapped}])
 const flaggedParent=Boolean(ctxEl&&instances.has(ctxEl))
 let dstHostTmp=''
 try{dstHostTmp=new URL(unwrapped).hostname.toLowerCase()}catch{}
 const isTrusted=trustedExceptions.has(location.hostname.toLowerCase())||trustedExceptions.has(dstHostTmp)
 const crossDomainStrict=strictMode&&!isTrusted&&(siteRep.risk==='high'||siteRep.risk==='suspicious')&&dstHostTmp&&dstHostTmp!==location.hostname.toLowerCase()&&!isLegitimateAuthOrPaymentFlow(unwrapped)
 const shouldBlock=navCheck.action==='block'||navCheck.action==='warn'||intent.action==='block'||intent.action==='warn'||urlVerdict.risk==='high'||urlVerdict.risk==='suspicious'||urlVerdict.databaseMatch===true||Boolean(dlVerdict&&(dlVerdict.risk==='high'||dlVerdict.risk==='suspicious'))||behReasons.includes('Deceptive hyperlink text')||(flaggedParent&&urlVerdict.risk==='unknown')||crossDomainStrict
 if(!shouldBlock)return

 e.preventDefault()
 e.stopPropagation()
 e.stopImmediatePropagation()

 let dstHost=''
 try{dstHost=new URL(unwrapped).hostname}catch{dstHost=unwrapped}
 api.sendMessage({netEvent:{kind:isDl?'download_warn':'nav_cancel',detail:{dstHost,reason:navCheck.reason||intent.reason}}}).catch(()=>{})

 if(isDl||dlVerdict){
  downloadsIntercepted++
  recordSecurityEvent({kind:'download',title:'Risky Download Intercepted',srcHost:location.hostname,dstHost,reason:dlVerdict?.reasons?.[0]||intent.reason,actionTaken:'Prevented before download started'})
  showLinkGuard({url:unwrapped,rawUrl:liveUrl,newTab:true,urlVerdict,dlVerdict,behReasons})
  return
 }
 if(userIntent==='play_video'||userIntent==='fake_download'||userIntent==='fake_update'){
  redirectsBlocked++
  const evObj={kind:'redirect',title:'Unwanted Redirect Blocked',summary:'CyberShield prevented an unexpected navigation to an external destination.',srcHost:location.hostname,dstHost,reason:intent.reason,actionTaken:'Prevented before connection'}
  recordSecurityEvent(evObj)
  showRedirectNotice(evObj)
  return
 }
 showLinkGuard({
  url:unwrapped,
  rawUrl:liveUrl,
  newTab:newTabHint||e.ctrlKey||e.metaKey||e.shiftKey||link.target==='_blank',
  urlVerdict,
  dlVerdict,
  behReasons
 })
}

function onFormSubmit(e){
 if(closed)return
 const form=e.target
 if(!form||form.tagName!=='FORM')return
 const act=form.getAttribute('action')||''
 if(!act)return
 let targetUrl=''
 try{targetUrl=new URL(act,location.href).href}catch{return}
 const intent=classifyNavigationIntent({sourceUrl:location.href,targetUrl,userIntent:'auto_redirect',reputation:siteRep,threatHashes})
 if(intent.action==='block'){
  e.preventDefault();e.stopPropagation();e.stopImmediatePropagation()
  redirectsBlocked++
  let dstHost=''
  try{dstHost=new URL(targetUrl).hostname}catch{dstHost=targetUrl}
  const evObj={kind:'redirect',title:'Unauthorized Redirect Blocked',srcHost:location.hostname,dstHost,reason:intent.reason,actionTaken:'Prevented form redirect before connection'}
  recordSecurityEvent(evObj)
  showRedirectNotice(evObj)
 }
}

const linkCache=new Map()
const decoratedSearchLinks=new WeakSet()
const PROHIBITED_CURSOR='url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%2724%27 height=%2724%27 viewBox=%270 0 24 24%27%3E%3Ccircle cx=%2712%27 cy=%2712%27 r=%2710%27 fill=%27%23FF365F%27 stroke=%27%23FFFFFF%27 stroke-width=%271.5%27/%3E%3Cpath d=%27M7.5 7.5L16.5 16.5%27 stroke=%27%23FFFFFF%27 stroke-width=%272.5%27 stroke-linecap=%27round%27/%3E%3C/svg%3E") 12 12, not-allowed'
let hoverCard=null,hoverCloseTimer=null,hoveredEl=null,hoveredPrev=null,hoverMark=null

function evalLinkCached(rawUrl,visibleText=''){
 const key=rawUrl+'|'+visibleText.slice(0,80)
 if(linkCache.has(key))return linkCache.get(key)
 const res=inspectDestinationLink(rawUrl,visibleText,threatHashes)
 if(typeof lookupDomainReputation==='function'&&repStore){
  const domRep=lookupDomainReputation(rawUrl,repStore)
  if(domRep?.matched){
   const isHigh=domRep.kind==='phishing'||domRep.kind==='malicious_ad_popup'
   res.risk=isHigh?'high':(res.risk==='high'?'high':'suspicious')
   res.category=domRep.category||res.category
   const ind=`${domRep.category} (${domRep.source})`
   if(Array.isArray(res.indicators)&&!res.indicators.includes(ind))res.indicators.unshift(ind)
   if(Array.isArray(res.reasons)&&!res.reasons.includes(ind))res.reasons.unshift(ind)
  }
 }
 if(linkCache.size>=512)linkCache.delete(linkCache.keys().next().value)
 linkCache.set(key,res)
 return res
}

function restoreHoveredStyle(){
 if(hoverMark){hoverMark.remove();hoverMark=null}
 if(hoveredEl&&hoveredPrev){
  hoveredEl.style.cursor=hoveredPrev.cursor
  hoveredEl.style.outline=hoveredPrev.outline
  hoveredEl.style.outlineOffset=hoveredPrev.outlineOffset
  hoveredEl.style.textDecorationColor=hoveredPrev.textDecorationColor
 }
 hoveredEl=hoveredPrev=null
}

function hideHoverCard(immediate=false){
 if(hoverCloseTimer){clearTimeout(hoverCloseTimer);hoverCloseTimer=null}
 const closeNow=()=>{
  if(hoverCard){hoverCard.remove();hoverCard=null}
  restoreHoveredStyle()
 }
 if(immediate){closeNow();return}
 hoverCloseTimer=setTimeout(closeNow,180)
}

function showHoverCard(link,verdict){
 if(hoverCloseTimer){clearTimeout(hoverCloseTimer);hoverCloseTimer=null}
 if(hoverCard){hoverCard.remove();hoverCard=null}
 const isHigh=verdict.risk==='high'||verdict.databaseMatch
 const box=document.createElement('div')
 box.setAttribute('data-cs-hover-card','')
 box.style.cssText='all:initial!important;display:block!important;position:fixed!important;z-index:2147483647!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'
 box.addEventListener('pointerenter',()=>{if(hoverCloseTimer){clearTimeout(hoverCloseTimer);hoverCloseTimer=null}})
 box.addEventListener('pointerleave',()=>hideHoverCard(false))

 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`@keyframes csHoverIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
 .card{width:min(305px,90vw);background:#080F1C;color:#F8FAFC;border:1px solid ${isHigh?'rgba(255,54,95,.65)':'rgba(245,158,11,.65)'};border-radius:12px;padding:12px 13px;box-shadow:0 18px 42px rgba(0,0,0,.62),0 0 18px ${isHigh?'rgba(255,54,95,.18)':'rgba(245,158,11,.15)'};animation:csHoverIn .14s cubic-bezier(.16,1,.3,1)}
 .top{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px}
 .brand{display:flex;align-items:center;gap:6px;font:700 10.5px/1.2 system-ui,sans-serif;letter-spacing:.06em;color:${isHigh?'#FF365F':'#F59E0B'};text-transform:uppercase}
 .x{all:unset;cursor:pointer;color:#94A3B8;font-size:15px;padding:0 4px}.x:hover{color:#F8FAFC}
 .ttl{font:700 14px/1.25 system-ui,sans-serif;color:#F8FAFC;margin:0 0 4px}
 .dom{font:600 11.5px/1.35 ui-monospace,monospace;background:#111C30;border-radius:6px;padding:5px 8px;color:#22D3EE;word-break:break-all;margin-bottom:6px}
 .desc{font:400 12px/1.4 system-ui,sans-serif;color:#CBD5E1;margin:0 0 6px}
 ul{margin:0 0 8px;padding-left:16px;font:400 11.5px/1.35 system-ui,sans-serif;color:#E2E8F0}
 .foot{display:flex;align-items:center;justify-content:space-between;gap:8px;font:500 11px/1.2 system-ui,sans-serif;color:#94A3B8}
 .det{all:unset;cursor:pointer;color:#22D3EE;font-weight:600}.det:hover{text-decoration:underline}`

 const card=document.createElement('div');card.className='card'
 const top=document.createElement('div');top.className='top'
 const brand=document.createElement('div');brand.className='brand'
 brand.append(icon(isHigh?'high':'warn'),document.createTextNode('CYBERSHIELD AI · '+(isHigh?'HIGH RISK':'SUSPICIOUS')))
 const x=document.createElement('button');x.className='x';x.type='button';x.textContent='×';x.title='Dismiss tooltip'
 x.onclick=()=>hideHoverCard(true)
 top.append(brand,x)

 const ttl=document.createElement('div');ttl.className='ttl'
 ttl.textContent=isHigh?'Potentially Unsafe Link':'Suspicious Destination Link'
 const dom=document.createElement('div');dom.className='dom'
 dom.textContent=verdict.host||verdict.url
 const desc=document.createElement('p');desc.className='desc'
 desc.textContent=verdict.reason||'This destination may expose you to phishing, unwanted redirects, or suspicious downloads.'
 const ul=document.createElement('ul')
 for(const ind of (verdict.indicators||[]).slice(0,3)){const li=document.createElement('li');li.textContent=ind;ul.append(li)}
 const foot=document.createElement('div');foot.className='foot'
 const rep=document.createElement('span')
 rep.textContent='Click to review security analysis'
 const detBtn=document.createElement('button');detBtn.className='det';detBtn.type='button';detBtn.textContent='Details'
 detBtn.onclick=()=>{
  hideHoverCard(true)
  showLinkGuard({url:verdict.url,rawUrl:verdict.url,newTab:false,urlVerdict:{risk:verdict.risk,family:'link',reason:verdict.reason,databaseMatch:verdict.databaseMatch,matchedProvider:verdict.matchedProvider,reasonCodes:[]},dlVerdict:verdict.dlVerdict,behReasons:verdict.indicators})
 }
 foot.append(rep,detBtn)
 card.append(top,ttl,dom,desc)
 if(ul.childElementCount)card.append(ul)
 card.append(foot)
 root.append(st,card)
 document.documentElement.append(box)

 const rect=link.getBoundingClientRect()
 const cw=Math.min(305,innerWidth*0.9),ch=195
 const left=Math.max(12,Math.min(innerWidth-cw-12,rect.left))
 const placeBelow=rect.bottom+10+ch<innerHeight||rect.top-10-ch<8
 const topPx=placeBelow?Math.min(innerHeight-ch-8,rect.bottom+8):Math.max(8,rect.top-ch-8)
 box.style.left=Math.round(left)+'px'
 box.style.top=Math.round(topPx)+'px'
 hoverCard=box
}

function handleHoverTarget(link){
 if(closed||!link)return
 const rawHref=link.getAttribute('href')||link.getAttribute('data-href')||link.href||''
 if(!rawHref||rawHref.startsWith('#')||/^javascript:/i.test(rawHref))return
 let liveUrl=''
 try{liveUrl=new URL(rawHref,location.href).href}catch{return}
 if(!/^https?:/i.test(liveUrl))return
 const visTxt=(link.textContent||link.getAttribute('aria-label')||'').trim()
 const verdict=evalLinkCached(liveUrl,visTxt)
 if(verdict.risk!=='high'&&verdict.risk!=='suspicious'){
  if(hoveredEl&&hoveredEl!==link)hideHoverCard(true)
  return
 }
 if(hoveredEl!==link){
  restoreHoveredStyle()
  hoveredEl=link
  hoveredPrev={cursor:link.style.cursor,outline:link.style.outline,outlineOffset:link.style.outlineOffset,textDecorationColor:link.style.textDecorationColor}
  link.style.cursor=PROHIBITED_CURSOR
  if(verdict.risk==='high'){
   link.style.outline='1.5px dashed rgba(239,68,68,.8)'
   link.style.textDecorationColor='#ef4444'
  }else{
   link.style.outline='1.5px dashed rgba(245,158,11,.8)'
   link.style.textDecorationColor='#f59e0b'
  }
  link.style.outlineOffset='2px'
  const mk=document.createElement('span')
  mk.setAttribute('data-cs-hover-mark','')
  mk.style.cssText=`display:inline-flex;align-items:center;justify-content:center;width:15px;height:15px;margin-left:5px;border-radius:999px;font:700 10px/1 system-ui,sans-serif;vertical-align:middle;pointer-events:none;background:${verdict.risk==='high'?'#FF365F':'#F59E0B'};color:#080F1C`
  mk.textContent=verdict.risk==='high'?'✕':'!'
  link.append(mk)
  hoverMark=mk
 }
 showHoverCard(link,verdict)
}

const onLinkHoverIn=e=>{
 const t=e.target
 if(!t||typeof t.closest!=='function')return
 if(t.closest('[data-cs-hover-card],[data-cs-alert],[data-cs-guard],[data-cs-badge]'))return
 const link=t.closest('a[href],area[href],[role="link"][data-href]')
 if(link)handleHoverTarget(link)
}
const onLinkHoverOut=e=>{
 if(!hoveredEl)return
 const rel=e.relatedTarget
 if(rel&&(hoveredEl.contains(rel)||rel.closest?.('[data-cs-hover-card]')))return
 hideHoverCard(false)
}
const onLinkFocusIn=e=>{
 const t=e.target
 const link=t?.closest?.('a[href],area[href],[role="link"][data-href]')
 if(link)handleHoverTarget(link)
}
const onLinkFocusOut=e=>{
 if(hoveredEl&&(!e.relatedTarget||!hoveredEl.contains(e.relatedTarget)))hideHoverCard(false)
}

function scanSearchResults(){
 if(!isSearchEngineHost(location.hostname)||!document.body)return
 const links=document.querySelectorAll('#search a[href], div.g a[href], li.b_algo h2 a[href], article a[data-testid="result-title-a"], main a[href]')
 for(let i=0;i<Math.min(links.length,60);i++){
  const a=links[i]
  if(decoratedSearchLinks.has(a)||a.closest('[data-cs-badge],[data-cs-hover-card],[data-cs-guard]'))continue
  const hasHeading=Boolean(a.querySelector('h3,h2')||a.closest('h2,h3')||a.matches('[data-testid="result-title-a"]'))
  if(!hasHeading)continue
  const href=a.href||a.getAttribute('href')||''
  if(!/^https?:/i.test(href))continue
  let h=''
  try{h=new URL(unwrapGmailUrl(href)).hostname.toLowerCase()}catch{continue}
  if(isSearchEngineHost(h))continue
  decoratedSearchLinks.add(a)
  const v=evalLinkCached(href,a.textContent||'')
  const color=v.risk==='high'?'#FF365F':(v.risk==='suspicious'?'#F59E0B':(v.risk==='safe'?'#10B981':'#94A3B8'))
  const tip=v.risk==='high'?'High-risk or confirmed malicious destination':(v.risk==='suspicious'?'Suspicious indicators detected':(v.risk==='safe'?'No identified threat based on available checks':'Insufficient reputation information'))
  const badgeEl=document.createElement('span')
  badgeEl.setAttribute('data-cs-sr-shield',v.risk)
  badgeEl.title='CyberShield: '+tip
  badgeEl.style.cssText=`display:inline-flex;align-items:center;justify-content:center;margin-left:6px;vertical-align:middle;color:${color};pointer-events:auto;cursor:help`
  const svg=document.createElementNS(svgNS,'svg')
  svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('width','14');svg.setAttribute('height','14')
  svg.setAttribute('fill','none');svg.setAttribute('stroke','currentColor');svg.setAttribute('stroke-width','2.2')
  const p=document.createElementNS(svgNS,'path')
  p.setAttribute('d','M12 2 20 5.5v6.2c0 5.1-3.4 9.6-8 10.8-4.6-1.2-8-5.7-8-10.8V5.5L12 2z')
  const p2=document.createElementNS(svgNS,'path')
  p2.setAttribute('d',v.risk==='high'?'m9 9 6 6m0-6-6 6':(v.risk==='safe'?'m9 12 2 2 4-4':'M12 8v5m0 3h.01'))
  svg.append(p,p2)
  badgeEl.append(svg)
  a.after(badgeEl)
 }
}

const decoratedAttachments=new WeakSet()
let docAlertBox=null

function showDocWarning(res){
 if(docAlertBox){docAlertBox.remove();docAlertBox=null}
 const isHigh=res.riskScore>=70||res.indicators?.some(i=>['OTP / credential request','Advance-fee recruitment fraud','Brand impersonation domain'].includes(i))
 const box=document.createElement('div')
 box.setAttribute('data-cs-doc-alert','')
 box.style.cssText='all:initial!important;display:block!important;position:fixed!important;bottom:20px!important;right:20px!important;z-index:2147483647!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'
 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`@keyframes csDocIn{from{opacity:0;transform:translateX(28px) scale(.96)}to{opacity:1;transform:none}}
 .c{width:min(345px,92vw);background:#080F1C;color:#F8FAFC;border:1px solid ${isHigh?'rgba(255,54,95,.65)':'rgba(245,158,11,.65)'};border-radius:14px;padding:15px;box-shadow:0 22px 50px rgba(0,0,0,.62);animation:csDocIn .26s cubic-bezier(.16,1,.3,1)}
 .top{display:flex;align-items:center;justify-content:space-between;font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.06em;color:${isHigh?'#FF365F':'#F59E0B'};margin-bottom:6px}
 h3{margin:0 0 6px;font:700 15px/1.25 system-ui,sans-serif;color:#F8FAFC}
 .fn{font:600 12px/1.35 ui-monospace,monospace;background:#111C30;border-radius:6px;padding:6px 8px;color:#22D3EE;margin-bottom:8px;word-break:break-all}
 ul{margin:0 0 8px;padding-left:16px;font-size:12px;color:#E2E8F0}
 .ex{font:400 11.5px/1.4 system-ui,sans-serif;background:#0F172A;border-radius:8px;padding:7px 9px;color:#CBD5E1;margin-bottom:8px;max-height:76px;overflow:hidden}
 .acts{display:flex;flex-wrap:wrap;gap:6px}
 button{cursor:pointer;border-radius:8px;padding:7px 10px;font:600 12px/1.2 system-ui,sans-serif;border:1px solid rgba(148,163,184,.28);background:#111C30;color:#E2E8F0}
 .pri{background:#2DD4BF;color:#080F1C;border-color:transparent;flex:1}`
 const c=document.createElement('div');c.className='c'
 const top=document.createElement('div');top.className='top'
 top.textContent=`CYBERSHIELD DOCUMENT · ${res.riskScore||75}/100`
 const clsBtn=document.createElement('button');clsBtn.type='button';clsBtn.textContent='×';clsBtn.style.padding='2px 7px'
 clsBtn.onclick=()=>{box.remove();if(docAlertBox===box)docAlertBox=null}
 top.append(clsBtn)
 const h3=document.createElement('h3');h3.textContent='Suspicious Document Detected'
 const fn=document.createElement('div');fn.className='fn'
 const flaggedPages=(res.pages||[]).filter(p=>p.status==='SUSPICIOUS').map(p=>'Page '+p.page).join(', ')
 fn.textContent=`Filename: ${res.filename}${flaggedPages?' · '+flaggedPages:''}`
 const ul=document.createElement('ul')
 for(const ind of (res.indicators||[]).slice(0,5)){const li=document.createElement('li');li.textContent=ind;ul.append(li)}
 const ex=document.createElement('div');ex.className='ex'
 ex.textContent=redactSensitive(res.excerpt||res.reason||'')
 const det=document.createElement('details');det.style.marginBottom='8px';det.style.fontSize='11.5px';det.style.color='#94A3B8'
 const sum=document.createElement('summary');sum.textContent='View analysis';sum.style.cursor='pointer';sum.style.color='#22D3EE'
 const dp=document.createElement('div');dp.style.marginTop='4px'
 dp.textContent=`Extracted ${res.pages?.length||1} page(s) locally · Embedded links: ${res.links?.length||0} · Zero uploads`
 det.append(sum,dp)
 const acts=document.createElement('div');acts.className='acts'
 const ok=document.createElement('button');ok.className='pri';ok.type='button';ok.textContent='Close'
 ok.onclick=()=>{box.remove();if(docAlertBox===box)docAlertBox=null}
 const rep=document.createElement('button');rep.type='button';rep.textContent='Report'
 rep.onclick=()=>api.sendMessage('report').catch(()=>{})
 const fb=document.createElement('button');fb.type='button';fb.textContent='Feedback'
 fb.onclick=()=>api.sendMessage('feedback').catch(()=>{})
 acts.append(ok,rep,fb)
 c.append(top,h3,fn,ul,ex,det,acts)
 root.append(st,c)
 document.documentElement.append(box)
 docAlertBox=box
 makeDraggable(box,top,'docAlert',box)
}

async function analyzeAttachmentBytes(bytes,filename,statusEl,reopenBtn,pillEl){
 statusEl.textContent='Scanning'
 statusEl.style.color='#22D3EE'
 try{
  if(bytes.byteLength>15*1024*1024){statusEl.textContent='Content unavailable';statusEl.style.color='#94A3B8';return}
  const pdf=await extractPdfContent(bytes)
  if(pdf.encrypted){statusEl.textContent='Content unavailable';statusEl.style.color='#94A3B8';return}
  if(pdf.corrupted){statusEl.textContent='Scan incomplete';statusEl.style.color='#F59E0B';return}
  const res=analyzeDocumentContext(pdf.text,{filename,links:pdf.links,threatHashes})
  const pageFindings=(pdf.pages||[]).map(pg=>{
   const pa=analyzeDocumentContext(pg.text,{filename,links:pdf.links,threatHashes})
   return {page:pg.page,status:pa.status,indicators:pa.indicators||[]}
  })
  const full={...res,filename,pages:pageFindings,links:pdf.links}
  if(full.status==='SUSPICIOUS'){
   const high=full.riskScore>=70
   statusEl.textContent=high?'High-risk document':'Suspicious document'
   statusEl.style.color=high?'#FF365F':'#F59E0B'
   if(pillEl)pillEl.style.borderColor=high?'rgba(255,54,95,.6)':'rgba(245,158,11,.6)'
   if(reopenBtn){reopenBtn.hidden=false;reopenBtn.style.display='inline';reopenBtn.onclick=e=>{e.preventDefault();e.stopPropagation();showDocWarning(full)}}
   showDocWarning(full)
  }else if(full.status==='UNCERTAIN'){
   statusEl.textContent='Scan incomplete'
   statusEl.style.color='#94A3B8'
  }else if(full.privacySensitivity==='sensitive_personal_document'){
   statusEl.textContent='Sensitive document'
   statusEl.style.color='#22D3EE'
  }else{
   statusEl.textContent='No scam indicators found'
   statusEl.style.color='#10B981'
  }
 }catch{
  statusEl.textContent='Content unavailable'
  statusEl.style.color='#94A3B8'
 }
}

function scanAttachments(){
 if(!document.body)return
 const sel='a[download$=".pdf" i],a[href$=".pdf" i],a[href^="data:application/pdf"],[data-testid*="document"],[download_url],[data-attachment-id],.aQH .aZo,a[href*="disp=attd"]'
 const nodes=document.querySelectorAll(sel)
 const seenRoots=new Set()
 for(let i=0;i<Math.min(nodes.length,30);i++){
  const raw=nodes[i]
  if(raw.closest('[data-cs-badge],[data-cs-alert],[data-cs-guard],[data-cs-doc-alert],[data-cs-att-badge]'))continue
  // Normalize nested WhatsApp/Gmail attachment elements to one canonical logical attachment container
  const msgRoot=raw.closest('[data-id],[data-message-id],.aQH .aZo')
  let el=raw
  if(msgRoot){
   const outerDoc=msgRoot.querySelector('[data-testid*="document"],[data-attachment-id],a[download$=".pdf" i],a[href$=".pdf" i],a[href^="data:application/pdf"]')
   if(outerDoc&&outerDoc.contains(raw))el=outerDoc
  }
  if(seenRoots.has(el)||decoratedAttachments.has(el)||el.hasAttribute('data-cs-att-id'))continue
  if(msgRoot&&(msgRoot.querySelector('[data-cs-att-badge]')||msgRoot.parentElement?.querySelector(':scope > [data-cs-att-badge]')))continue
  if(el.nextElementSibling?.hasAttribute?.('data-cs-att-badge')||el.querySelector?.('[data-cs-att-badge]'))continue
  seenRoots.add(el)
  decoratedAttachments.add(el)
  const linkEl=el.querySelector?.('a[href]')
  const href=el.getAttribute('href')||linkEl?.getAttribute('href')||''
  const rawName=el.getAttribute('download')||linkEl?.getAttribute('download')||el.getAttribute('title')||el.getAttribute('aria-label')||(!href.startsWith('data:')?href.split('/').pop()?.split('?')[0]:'')||''
  const dlName=rawName||'attachment.pdf'
  el.setAttribute('data-cs-att-id',dlName.slice(0,40))
  const bar=document.createElement('span')
  bar.setAttribute('data-cs-att-badge','')
  bar.style.cssText='display:inline-flex;align-items:center;gap:5px;margin-left:6px;padding:2px 7px;border-radius:999px;background:#080F1C;border:1px solid rgba(34,211,238,.4);font:600 10.5px/1.2 system-ui,sans-serif;color:#CBD5E1;vertical-align:middle;white-space:nowrap'
  const dot=document.createElement('span')
  dot.style.cssText='width:6px;height:6px;border-radius:50%;background:#22D3EE;flex:0 0 auto'
  const stEl=document.createElement('span');stEl.textContent='Content unavailable'
  const act=document.createElement('button');act.type='button';act.textContent='Scan PDF'
  act.title='Select local PDF to scan on-device'
  act.style.cssText='all:unset;cursor:pointer;padding:1px 5px;border-radius:999px;background:rgba(45,212,191,.16);color:#2DD4BF;font-weight:700;font-size:10px'
  const reopen=document.createElement('button');reopen.type='button';reopen.textContent='Details';reopen.hidden=true
  reopen.style.cssText='all:unset;display:none;cursor:pointer;color:#22D3EE;text-decoration:underline;font-size:10px'
  const inp=document.createElement('input');inp.type='file';inp.accept='.pdf';inp.hidden=true
  inp.onchange=async()=>{
   const f=inp.files?.[0];if(!f)return
   act.hidden=true;act.style.display='none'
   const buf=new Uint8Array(await f.arrayBuffer())
   await analyzeAttachmentBytes(buf,f.name,stEl,reopen,bar)
  }
  act.onclick=e=>{e.preventDefault();e.stopPropagation();inp.click()}
  bar.append(dot,stEl,act,reopen,inp)
  el.after(bar)
  if(href.startsWith('data:application/pdf;base64,')){
   try{
    act.hidden=true;act.style.display='none'
    const bin=atob(href.slice('data:application/pdf;base64,'.length))
    const bytes=new Uint8Array(bin.length)
    for(let k=0;k<bin.length;k++)bytes[k]=bin.charCodeAt(k)
    analyzeAttachmentBytes(bytes,dlName,stEl,reopen,bar)
   }catch{}
  }
 }
}

const onLinkClick=e=>{if(e.button===0)handleLinkEvent(e,false)}
const onLinkAux=e=>{if(e.button===1)handleLinkEvent(e,true)}
const onLinkKey=e=>{if(e.key==='Enter'||e.key===' ')handleLinkEvent(e,false)}

function stop(){
 closed=true;clearTimeout(timer);clearTimeout(flushTimer);clearTimeout(redirToastTimer);hideHoverCard(true);scanDocument('stop',session,visit);clear();closeGuard();if(siteWarnBox){siteWarnBox.remove();siteWarnBox=null};if(redirToastBox){redirToastBox.remove();redirToastBox=null};if(docAlertBox){docAlertBox.remove();docAlertBox=null};classified.clear();confirmedNavigations.clear();convAutoPopups.clear();linkCache.clear();dragPositions.clear();activeDraggables.clear()
 removeEventListener('resize',onDragResize)
 if(badge){badge.remove();badge=badgeCard=badgeDot=badgeTitle=badgeMeta=badgeScanned=badgeActive=badgeScam=badgeSusp=badgeLink=badgeRep=badgeRedir=badgePopup=badgeDl=badgeLast=badgeList=badgeHost=badgeMode=badgeIcon=null}
 removeEventListener('keydown',escape,true)
 document.removeEventListener('click',onLinkClick,true)
 document.removeEventListener('auxclick',onLinkAux,true)
 document.removeEventListener('keydown',onLinkKey,true)
 document.removeEventListener('submit',onFormSubmit,true)
 document.removeEventListener('pointerover',onLinkHoverIn,true)
 document.removeEventListener('pointerout',onLinkHoverOut,true)
 document.removeEventListener('focusin',onLinkFocusIn,true)
 document.removeEventListener('focusout',onLinkFocusOut,true)
 document.removeEventListener('visibilitychange',onVisible)
 removeEventListener('focus',onFocus)
 removeEventListener('pageshow',onPageShow)
 removeEventListener('pagehide',onPageHide)
 removeEventListener('hashchange',recoverAndFlush)
 removeEventListener('popstate',recoverAndFlush)
 try{api.onMessage.removeListener(message)}catch{}
 delete globalThis.__shieldMonitor
}

function message(m,s,reply){
 if(s.id!==api.id)return
 if(m?.stop===true){stop();return}
 if(m?.threatFeed){
  threatHashes=Array.isArray(m.threatFeed.hashes)?new Set(m.threatFeed.hashes):null
  threatState=m.threatFeed.provider&&m.threatFeed.version?(m.threatFeed.provider+' · v'+m.threatFeed.version):'Offline · Local rules'
  return
 }
 if(m?.reputationDb&&repStore){
  try{repStore.install(m.reputationDb)}catch{}
  linkCache.clear()
  repScanned=false
  if(!special&&document.body){repScanned=true;scanPageReputation()}
  return
 }
 if(m?.strictPolicy){
  strictMode=Boolean(m.strictPolicy.strictMode)
  trustedExceptions=new Set(Array.isArray(m.strictPolicy.trustedExceptions)?m.strictPolicy.trustedExceptions:[])
  return
 }
 if(m?.popupClosed){
  popupsBlocked++
  const evObj={kind:'popup',title:'Unauthorized Popup Blocked',srcHost:location.hostname,dstHost:m.popupClosed.dstHost,reason:m.popupClosed.reason,actionTaken:'Unwanted tab closed after creation'}
  recordSecurityEvent(evObj)
  showRedirectNotice(evObj)
  return
 }
 if(s.tab&&s.url!==api.getURL('dashboard.html'))return
 if(m==='reset'){total=alerts=duplicates=0;for(const k in categories)delete categories[k]}
 if(m==='status'||m==='reset')reply({ready,total,alerts,duplicates,active:instances.size,categories})
 if(m==='diagnostics'){
  const diag=scanDocument('diag',session)
  const sorted=[...scanLatencies].sort((a,b)=>a-b)
  const p95=sorted.length?sorted[Math.min(sorted.length-1,Math.floor(0.95*(sorted.length-1)))]:0
  reply({ready,total,alerts,duplicates,active:instances.size,lastScanMs:Math.round(lastScanMs*100)/100,p95ScanMs:Math.round(p95*100)/100,lastScanAt,runtimeErrors,threatState,adapter:diag})
 }
}

function prune(){
 for(const [el] of [...instances]){
  if(!el.isConnected||el.closest('[hidden],[aria-hidden=true]'))remove(el)
 }
 for(const [el,item] of [...cards]){
  if(!el.isConnected||!item.box.isConnected||el.closest('[hidden],[aria-hidden=true]'))removeCard(el)
 }
 updateBadge()
}

function scheduleFlush(){
 if(closed)return
 if(!flushing&&Date.now()<leaseOkUntil){
  if(!flushScheduled){flushScheduled=true;queueMicrotask(()=>{flushScheduled=false;flush()})}
  return
 }
 if(flushTimer)return
 flushTimer=setTimeout(()=>{flushTimer=null;flush()},8)
}

async function flush(){
 if(closed||flushing)return
 flushing=true
 try{
  const now=Date.now()
  if(now>=leaseOkUntil){
   reconnecting=true;updateBadge()
   if(!await api.sendMessage('lease')){reconnecting=false;stop();return}
   leaseOkUntil=now+2000
   reconnecting=false
  }
  if(closed)return
  if(!document.hidden&&document.body){
   if(!ready){margin('health check');ready=true}
   const urlCheck=inspectUrl(location.href,threatHashes)
   pageThreat=(urlCheck.risk==='high'||urlCheck.risk==='suspicious')?urlCheck:null
   if(!globalThis.__csAutomatic){scanDocument('start',session,visit,scheduleFlush)}
   prune()
   for(const [el,inst] of instances){
    if(el.isConnected&&(!inst.info?.pill?.isConnected||!el.style.outline)){
     inst.info?.pill?.remove()
     inst.info=highlight(el,inst.result.family,()=>show(el,inst.result,true,inst.text||'',{manual:true}),Boolean(inst.links?.length))
    }
   }
   const t0=performance.now()
   let batch=scanDocument('read',session,visit,scheduleFlush)
   if(batch===null){
    scanDocument('start',session,visit,scheduleFlush)
    batch=scanDocument('read',session,visit,scheduleFlush)
   }
   lastScanMs=performance.now()-t0
   lastScanAt=Date.now()
   if(scanLatencies.length>=64)scanLatencies.shift()
   scanLatencies.push(lastScanMs)
   if(!special&&(!repScanned||batch?.length)){repScanned=true;scanPageReputation()}
   scanSearchResults()
   scanAttachments()
   updateBadge()
   next()
   if(batch?.length===12||globalThis.__csAutomatic?.dirty)scheduleFlush()
   else if(location.origin==='https://mail.google.com'&&/#[^/]+\/[^/]+/.test(location.hash)&&!document.querySelector('[role="main"] .a3s')&&gmailRetry<3){
    gmailRetry++
    setTimeout(()=>recoverAndFlush(),160*gmailRetry)
   }else{
    gmailRetry=0
   }
  }
 }catch{runtimeErrors++;reconnecting=false;stop()}
 finally{flushing=false}
}

function recoverAndFlush(){
 if(closed||document.hidden)return
 leaseOkUntil=0
 reconnecting=true
 updateBadge()
 // Reconnect adapter observer in case container or observer was dropped while inactive.
 scanDocument('start',session,visit,scheduleFlush)
 if(globalThis.__csAutomatic)globalThis.__csAutomatic.dirty=true
 scheduleFlush()
}

const onVisible=()=>{if(!document.hidden)recoverAndFlush()}
const onFocus=()=>{if(!document.hidden)recoverAndFlush()}
const onPageShow=e=>{if(e.persisted||!document.hidden)recoverAndFlush()}
const onPageHide=e=>{if(!e.persisted)stop();else{clearTimeout(timer);clearTimeout(flushTimer)}}

async function tick(){
 await flush()
 if(!closed)timer=setTimeout(tick,document.hidden?2500:2000)
}
globalThis.__shieldMonitor=true
api.onMessage.addListener(message)
addEventListener('pagehide',onPageHide)
addEventListener('pageshow',onPageShow)
addEventListener('focus',onFocus)
addEventListener('resize',onDragResize)
addEventListener('hashchange',recoverAndFlush)
addEventListener('popstate',recoverAndFlush)
document.addEventListener('visibilitychange',onVisible)
addEventListener('keydown',escape,true)
document.addEventListener('click',onLinkClick,true)
document.addEventListener('auxclick',onLinkAux,true)
document.addEventListener('keydown',onLinkKey,true)
document.addEventListener('submit',onFormSubmit,true)
document.addEventListener('pointerover',onLinkHoverIn,true)
document.addEventListener('pointerout',onLinkHoverOut,true)
document.addEventListener('focusin',onLinkFocusIn,true)
document.addEventListener('focusout',onLinkFocusOut,true)
tick()
})()
