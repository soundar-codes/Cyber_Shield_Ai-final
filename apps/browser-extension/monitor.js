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
let closed=false,timer=null,flushTimer=null,ready=false,total=0,alerts=0,duplicates=0,modal=null,badgeHidden=false,threatHashes=null,threatState='Offline · Local rules',pageThreat=null,leaseOkUntil=0,flushing=false,lastActiveCount=0,lastScanMs=0,lastScanAt=0,runtimeErrors=0
const scanLatencies=[]
let badge=null,badgeCard=null,badgeDot=null,badgeTitle=null,badgeMeta=null,badgeScanned=null,badgeActive=null,badgeHost=null,badgeMode=null,badgeIcon=null
const categories={},classified=new Map(),instances=new Map(),activePopupHashes=new Set(),cards=new Map(),closingBoxes=new Set(),pending=[]
const seen=new WeakMap()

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
  if(badge){badge.remove();badge=badgeCard=badgeDot=badgeTitle=badgeMeta=badgeScanned=badgeActive=badgeHost=badgeMode=badgeIcon=null}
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
 badgeScanned=addRow('Scanned')
 badgeActive=addRow('Active threats')
 const priv=document.createElement('div')
 priv.className='priv'
 priv.textContent='On-device AI · Zero uploads · '+threatState
 panel.append(priv)

 det.append(sum,panel)
 badgeCard=det
 root.append(st,det)
 document.documentElement.append(badge)
}

function updateBadge(){
 ensureBadge()
 if(!badgeCard)return
 const count=instances.size+(pageThreat?1:0)
 let top=pageThreat,red=pageThreat?.risk==='high'
 for(const item of instances.values()){
  top=item.result
  if(highRisk.has(item.result.family))red=true
 }
 badgeCard.className='wrap'+(count>0?(red?' danger':' warn'):'')
 badgeIcon.replaceChildren(icon(count>0?'warn':'ok'))
 if(count>0){
  badgeTitle.textContent=(red?'High Risk · ':'Suspicious · ')+(titles[top?.family]||'Threat')
  badgeMeta.textContent=count+' active '+(count===1?'threat':'threats')+' · '+total+' scanned'
  badgeMode.textContent=red?'High-risk threat':'Suspicious content'
  badgeActive.style.color=red?'#fda4af':'#fcd34d'
 }else if(total===0){
  badgeTitle.textContent='CyberShield AI · No scannable text'
  badgeMeta.textContent='0 scanned · Use Scan selection'
  badgeMode.textContent='Active (0 scannable blocks)'
  badgeActive.style.color='#94a3b8'
 }else{
  badgeTitle.textContent='CyberShield AI · ACTIVATED'
  badgeMeta.textContent=total+' scanned · 0 threats'
  badgeMode.textContent='Active · On-device'
  badgeActive.style.color='#34d399'
 }
 badgeHost.textContent=location.hostname||'Local page'
 badgeScanned.textContent=String(total)
 badgeActive.textContent=String(count)
 if(count!==lastActiveCount&&!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches){
  lastActiveCount=count
  badgeActive.animate?.([{transform:'scale(1)'},{transform:'scale(1.28)'},{transform:'scale(1)'}],{duration:280,easing:'cubic-bezier(.22,1,.36,1)'})
  if(count>0)badgeIcon.animate?.([{transform:'scale(1)'},{transform:'scale(1.16)'},{transform:'scale(1)'}],{duration:360,easing:'ease-out'})
 }
}

function highlight(el,family){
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
 pill.style.cssText='all:initial!important;display:block!important;margin:4px 0 6px!important;pointer-events:none!important'
 const root=pill.attachShadow({mode:'closed'})
 const pst=document.createElement('style')
 pst.textContent='@keyframes csPillIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}@media(prefers-reduced-motion:reduce){*{animation:none!important}}.t{display:inline-flex;align-items:center;gap:5px;font:700 10.5px/1.2 system-ui,-apple-system,sans-serif;letter-spacing:.04em;text-transform:uppercase;padding:3px 9px;border-radius:999px;direction:ltr;animation:csPillIn .2s cubic-bezier(.16,1,.3,1);'+(high?'background:#7f1d1d;color:#fecaca;border:1px solid #ef4444':'background:#78350f;color:#fde68a;border:1px solid #f59e0b')+'}'
 const tag=document.createElement('span')
 tag.className='t'
 tag.textContent=(high?'HIGH RISK · ':'SUSPICIOUS · ')+(titles[family]||'Warning')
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

function removeInstance(el){
 const inst=instances.get(el)
 if(!inst)return
 unhighlight(el,inst.info)
 instances.delete(el)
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

function show(el,a,big,rawText=''){
 if(cards.size>=12)removeCard(cards.keys().next().value)
 const box=document.createElement('div')
 box.dataset.csAlert=''
 box.style.cssText='all:initial!important;display:block!important;position:relative!important;max-width:100%!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'
 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`
  @keyframes csShadeIn{from{opacity:0}to{opacity:1}}
  @keyframes csShadeOut{from{opacity:1}to{opacity:0}}
  @keyframes csCinemaIn{0%{opacity:0;transform:translateX(420px) scale(.92)}72%{opacity:1;transform:translateX(-4px) scale(1.01)}100%{opacity:1;transform:translateX(0) scale(1)}}
  @keyframes csCinemaOut{from{opacity:1;transform:translateX(0) scale(1)}to{opacity:0;transform:translateX(420px) scale(.92)}}
  @keyframes csRiskBar{from{width:0}to{width:var(--risk,75%)}}
  @keyframes csBorderSweep{0%{background-position:-120% 0}100%{background-position:220% 0}}
  @keyframes csStrokeDraw{from{stroke-dashoffset:80}to{stroke-dashoffset:0}}
  @keyframes csInnerDraw{from{stroke-dashoffset:24}to{stroke-dashoffset:0}}
  @keyframes csScanSweep{0%{transform:translateX(-120%);opacity:0}40%{opacity:.75}100%{transform:translateX(140%);opacity:0}}
  @keyframes csShieldPop{0%{transform:scale(.8);opacity:0}65%{transform:scale(1.08);opacity:1}100%{transform:scale(1)}}
  @keyframes csRipple{0%{transform:scale(.9);opacity:.6}100%{transform:scale(1.85);opacity:0}}
  @keyframes csChipIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
  @keyframes csFadeUp{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:none}}
  @media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
  .shade{position:fixed;inset:0;display:grid;justify-items:end;align-items:end;padding:22px;background:rgba(4,9,20,.18);z-index:2147483647;pointer-events:none;animation:csShadeIn .28s ease-out}
  .shade.out{animation:csShadeOut .2s ease-in forwards}
  .modal{position:relative;overflow-x:hidden;pointer-events:auto;font:400 13.5px/1.48 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e2e8f0;background:linear-gradient(160deg,rgba(6,14,30,.98) 0%,rgba(9,18,40,.98) 100%);backdrop-filter:blur(22px);border:1.5px solid rgba(244,63,94,.75);border-radius:16px;padding:18px 20px;width:min(385px,92vw);max-height:86vh;overflow-y:auto;box-shadow:0 20px 60px rgba(0,0,0,.7),0 0 32px rgba(244,63,94,.24);animation:csCinemaIn .42s cubic-bezier(.22,1,.36,1);direction:ltr;box-sizing:border-box}
  .modal::before{content:'';position:absolute;top:0;left:0;right:0;height:4px;background:linear-gradient(90deg,#ff304f,#7b2ff7,#00b8ff,#ff304f);background-size:200% 100%;animation:csBorderSweep 2.2s linear infinite;pointer-events:none}
  .modal.out,.inline.out{animation:csCinemaOut .2s cubic-bezier(.4,0,1,1) forwards}
  .risk-wrap{margin:10px 0 12px}
  .risk-hdr{display:flex;justify-content:space-between;align-items:center;font-size:10.5px;color:#94a3b8;letter-spacing:.08em;text-transform:uppercase;margin-bottom:5px}
  .risk-val{font:800 13px/1 system-ui,sans-serif;color:#fb7185}
  .risk-track{height:7px;background:rgba(255,255,255,.08);border-radius:99px;overflow:hidden}
  .risk-fill{height:100%;width:var(--risk,75%);background:linear-gradient(90deg,#ff7700,#ff4444,#ff0055);border-radius:99px;box-shadow:0 0 10px #f43f5e;animation:csRiskBar .95s cubic-bezier(.22,1,.36,1) forwards}
  .inline{font:400 13.5px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e2e8f0;background:linear-gradient(165deg,#0c162b 0%,#13203b 100%);border:1px solid rgba(245,158,11,.42);border-inline-start:4px solid #f59e0b;border-radius:14px;padding:12px 15px;margin:6px 0;box-shadow:0 10px 26px rgba(0,0,0,.32),0 0 22px rgba(245,158,11,.14);animation:csCinemaIn .36s cubic-bezier(.22,1,.36,1);direction:ltr;box-sizing:border-box;overflow-wrap:anywhere}
  .hdr{display:flex;align-items:center;justify-content:space-between;gap:10px;color:#2dd4bf;font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.12em;text-transform:uppercase}
  .hdr-l{display:flex;align-items:center;gap:10px}
  .shield-wrap{position:relative;overflow:hidden;display:grid;place-items:center;width:30px;height:30px;border-radius:9px;background:rgba(244,63,94,.16);color:#fb7185;box-shadow:0 0 16px rgba(244,63,94,.32);animation:csShieldPop .38s cubic-bezier(.22,1,.36,1)}
  .shield-wrap::before{content:'';position:absolute;inset:0;background:linear-gradient(110deg,transparent,rgba(255,255,255,.38),transparent);animation:csScanSweep .65s ease-out .15s 1 both;pointer-events:none}
  .shield-wrap::after{content:'';position:absolute;inset:0;border-radius:9px;border:1.5px solid rgba(244,63,94,.58);animation:csRipple 1.6s ease-out 2 forwards;pointer-events:none}
  .shield-wrap .sh-outline{stroke-dasharray:80;stroke-dashoffset:80;animation:csStrokeDraw .4s ease-out forwards}
  .shield-wrap .sh-inner{stroke-dasharray:24;stroke-dashoffset:24;animation:csInnerDraw .22s ease-out .18s forwards}
  .inline .shield-wrap{width:26px;height:26px;background:rgba(245,158,11,.16);color:#fbbf24;box-shadow:0 0 14px rgba(245,158,11,.26)}
  .inline .shield-wrap::after{border-color:rgba(245,158,11,.55)}
  .x{display:grid;place-items:center;width:24px;height:24px;border-radius:7px;color:#94a3b8;font:600 16px/1 system-ui,sans-serif;cursor:pointer;text-transform:none;letter-spacing:0;transition:background-color .15s ease,color .15s ease,transform .14s ease}
  .x:hover{background:rgba(148,163,184,.2);color:#f8fafc;transform:scale(1.08)}
  .x:active{transform:scale(.92)}
  .inline .hdr{text-transform:none;letter-spacing:.01em;font-size:13px;justify-content:flex-start}
  .pill{display:inline-flex;align-items:center;gap:6px;margin-top:12px;padding:4px 10px;border-radius:999px;font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.04em;text-transform:uppercase;background:rgba(244,63,94,.16);color:#fda4af;border:1px solid rgba(244,63,94,.35)}
  h2{margin:10px 0 6px;font:700 22px/1.2 system-ui,sans-serif;color:#f8fafc;letter-spacing:-.02em}
  p{margin:8px 0;color:#cbd5e1}
  .beh{margin:10px 0;padding:10px 12px;border-radius:10px;background:rgba(15,23,42,.82);border:1px solid rgba(56,189,248,.22);animation:csFadeUp .28s cubic-bezier(.16,1,.3,1) .08s both}
  .beh-t{font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.06em;text-transform:uppercase;color:#38bdf8;margin-bottom:6px}
  .chips{display:flex;flex-wrap:wrap;gap:6px}
  .chip{font:600 11px/1.2 system-ui,sans-serif;padding:4px 8px;border-radius:999px;background:rgba(244,63,94,.14);color:#fecdd3;border:1px solid rgba(244,63,94,.3);animation:csChipIn .24s cubic-bezier(.16,1,.3,1) both;animation-delay:calc(120ms + var(--i,0) * 50ms)}
  .inline .chip{background:rgba(245,158,11,.14);color:#fde68a;border-color:rgba(245,158,11,.3)}
  .tip{margin:10px 0;padding:10px 12px;border-radius:10px;background:rgba(15,23,42,.75);border:1px solid rgba(148,163,184,.18);font-size:13px;color:#cbd5e1}
  details{margin:10px 0;border-radius:10px;background:rgba(15,23,42,.6);border:1px solid rgba(148,163,184,.18);padding:8px 12px;transition:border-color .18s ease}
  details[open]{border-color:rgba(56,189,248,.35)}
  details[open] .help{animation:csFadeUp .22s cubic-bezier(.16,1,.3,1)}
  summary{cursor:pointer;font:600 12.5px/1.3 system-ui,sans-serif;color:#38bdf8;user-select:none}
  .preview{margin-top:8px;font:500 12.5px/1.45 ui-monospace,SFMono-Regular,monospace;color:#f8fafc;background:rgba(2,6,23,.65);padding:8px 10px;border-radius:8px;overflow-wrap:anywhere}
  .help{margin-top:10px;font-size:12px;color:#94a3b8}
  .actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
  button{font:600 13.5px/1 system-ui,sans-serif;padding:10px 15px;border:0;border-radius:10px;cursor:pointer;transition:transform .14s ease,filter .14s ease,box-shadow .14s ease,background-position .25s ease}
  button:hover{filter:brightness(1.08);transform:translateY(-1px);box-shadow:0 6px 16px rgba(0,0,0,.3)}
  button:active{transform:scale(.97)}
  button:focus-visible{outline:2px solid #22d3ee;outline-offset:2px}
  .pri{background:linear-gradient(135deg,#2dd4bf,#06b6d4,#2dd4bf);background-size:200% 100%;color:#042f2e}
  .pri:hover{background-position:100% 0}
  .sec{background:#1e293b;color:#f1f5f9;border:1px solid rgba(148,163,184,.25)}
 `
 root.append(st)
 const panel=document.createElement('section')
 panel.setAttribute('role',big?'alertdialog':'alert')
 panel.setAttribute('aria-label',big?'Potential Scam Detected':'CyberShield warning')
 let shade=null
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
 const inds=Array.isArray(a.indicators)?a.indicators:[]
 if(big){
  modal=el
  shade=document.createElement('div');shade.className='shade'
  panel.className='modal'
  const hdr=document.createElement('div');hdr.className='hdr'
  const hl=document.createElement('div');hl.className='hdr-l'
  const sw=document.createElement('span');sw.className='shield-wrap';sw.append(icon('warn'))
  hl.append(sw,document.createTextNode('CYBERSHIELD AI · LOCAL THREAT GUARD'))
  const x=document.createElement('span');x.className='x';x.tabIndex=0;x.setAttribute('aria-label','Close warning');x.textContent='×'
  x.onclick=e=>{if(e.isTrusted)dismiss()}
  x.onkeydown=e=>{if(e.isTrusted&&(e.key==='Enter'||e.key===' '))dismiss()}
  hdr.append(hl,x)
  const cat=document.createElement('span');cat.className='pill';cat.textContent='SCAM DETECTED · '+(titles[a.family]||'Scam')
  const h2=document.createElement('h2');h2.textContent='Potential Scam Detected'
  const scoreVal=Number.isFinite(a.riskScore)&&a.riskScore>0?a.riskScore:75
  const rWrap=document.createElement('div');rWrap.className='risk-wrap'
  const rHdr=document.createElement('div');rHdr.className='risk-hdr'
  const rLbl=document.createElement('span');rLbl.textContent='Heuristic Risk Score'
  const rNum=document.createElement('span');rNum.className='risk-val';rNum.textContent=scoreVal+'/100'
  rHdr.append(rLbl,rNum)
  const rTrk=document.createElement('div');rTrk.className='risk-track'
  const rFil=document.createElement('div');rFil.className='risk-fill';rFil.style.setProperty('--risk',scoreVal+'%')
  rTrk.append(rFil);rWrap.append(rHdr,rTrk)
  const reason=document.createElement('p');reason.textContent=a.reason
  const snippet=String(rawText||'').trim()
  const prevBox=document.createElement('div');prevBox.className='preview'
  prevBox.textContent=snippet.length>220?snippet.slice(0,217)+'…':snippet
  panel.append(hdr,cat,h2,rWrap,reason)
  if(snippet)panel.append(prevBox)
  if(inds.length){
   const beh=document.createElement('div');beh.className='beh'
   const bt=document.createElement('div');bt.className='beh-t';bt.textContent='Detected Signals · Behavior Analysis'
   const chips=document.createElement('div');chips.className='chips'
   inds.forEach((ind,idx)=>{const c=document.createElement('span');c.className='chip';c.style.setProperty('--i',idx);c.textContent=ind;chips.append(c)})
   beh.append(bt,chips);panel.append(beh)
  }
  const tip=document.createElement('div');tip.className='tip';tip.textContent='What To Do Now: '+(advice[a.family]||'Verify the request independently before acting.')
  const det=document.createElement('details')
  const sum=document.createElement('summary');sum.textContent='Technical details'
  const tech=document.createElement('div');tech.className='help';tech.style.marginTop='6px'
  tech.textContent='Category: '+(titles[a.family]||'Threat')+' · Engine: On-device rules & URL checks · '+threatState
  det.append(sum,tech)
  const help=document.createElement('div');help.className='help'
  help.textContent='India Cyber Helpline: 1930 · Report Crime opens cybercrime.gov.in. Nothing is submitted automatically.'
  const act=document.createElement('div');act.className='actions'
  const ok=action('Okay',dismiss,true)
  act.append(ok,action('Report Crime',()=>api.sendMessage('report')),action('Feedback',()=>api.sendMessage('feedback')))
  panel.append(tip,det,help,act)
  shade.append(panel);root.append(shade)
  document.documentElement.append(box)
  ok.focus({preventScroll:true})
 }else{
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
 cards.set(el,{box,previous,delay:big?205:75,fadeOut:()=>{panel.classList.add('out');shade?.classList.add('out')}})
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
 if(seen.get(el)===h)return
 seen.set(el,h)
 remove(el)
 total++
 const a=classify(h,text,links,linkPairs)
 if(a.status!=='SUSPICIOUS')return
 const info=highlight(el,a.family)
 instances.set(el,{hash:h,result:a,info})
 updateBadge()
 if(activePopupHashes.has(h)){duplicates++;return}
 activePopupHashes.add(h)
 alerts++
 categories[a.family]=(categories[a.family]||0)+1
 const isHigh=highRisk.has(a.family)||a.indicators?.some(i=>['OTP / credential request','Advance-fee recruitment fraud','Known phishing database match','Brand impersonation domain'].includes(i))
 const big=special&&isHigh
 if(big&&modal&&pending.length<8)pending.push([el,a,h,text])
 else show(el,a,big&&!modal,text)
}

function escape(e){
 if(e.isTrusted&&e.key==='Escape'&&modal){removeCard(modal,true);next()}
}

function stop(){
 closed=true;clearTimeout(timer);clearTimeout(flushTimer);scanDocument('stop',session,visit);clear()
 if(badge){badge.remove();badge=badgeCard=badgeDot=badgeTitle=badgeMeta=badgeScanned=badgeActive=badgeHost=badgeMode=badgeIcon=null}
 removeEventListener('keydown',escape,true)
 removeEventListener('pagehide',stop)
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
 if(closed||flushTimer)return
 flushTimer=setTimeout(()=>{flushTimer=null;flush()},8)
}

async function flush(){
 if(closed||flushing)return
 flushing=true
 try{
  const now=Date.now()
  if(now>=leaseOkUntil){
   if(!await api.sendMessage('lease')){stop();return}
   leaseOkUntil=now+2000
  }
  if(closed)return
  if(!document.hidden&&document.body){
   if(!ready){margin('health check');ready=true}
   const urlCheck=inspectUrl(location.href,threatHashes)
   pageThreat=(urlCheck.risk==='high'||urlCheck.risk==='suspicious')?urlCheck:null
   if(!globalThis.__csAutomatic){clear();scanDocument('start',session,visit,scheduleFlush)}
   prune()
   const t0=performance.now()
   const batch=scanDocument('read',session,visit,scheduleFlush)
   lastScanMs=performance.now()-t0
   lastScanAt=Date.now()
   if(scanLatencies.length>=64)scanLatencies.shift()
   scanLatencies.push(lastScanMs)
   next()
   if(batch?.length===12||globalThis.__csAutomatic?.dirty)scheduleFlush()
  }
 }catch{runtimeErrors++;stop()}
 finally{flushing=false}
}

async function tick(){
 await flush()
 if(!closed)timer=setTimeout(tick,document.hidden?2500:2000)
}
globalThis.__shieldMonitor=true
api.onMessage.addListener(message)
addEventListener('pagehide',stop,{once:true})
addEventListener('keydown',escape,true)
tick()
})()
