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
 const p2=document.createElementNS(svgNS,'path')
 p2.setAttribute('d',kind==='ok'?'m9 12 2 2 4-4':'M12 8v5m0 3.5h.01')
 s.append(p1,p2)
 return s
}
let closed=false,timer,ready=false,total=0,alerts=0,duplicates=0,modal=null,badgeHidden=false,threatHashes=null,threatState='Offline · Local rules',pageThreat=null
let badge=null,badgeCard=null,badgeDot=null,badgeTitle=null,badgeMeta=null,badgeScanned=null,badgeActive=null,badgeHost=null,badgeMode=null,badgeIcon=null,styleTag=null
const categories={},classified=new Map(),instances=new Map(),activePopupHashes=new Set(),cards=new Map(),pending=[]
const seen=new WeakMap()

function ensureHighlightStyles(){
 if(styleTag?.isConnected||!document.head)return
 styleTag=document.createElement('style')
 styleTag.dataset.csStyle=''
 styleTag.textContent=`[data-cs-threat]{position:relative!important;border-radius:10px!important;transition:box-shadow .2s ease,outline-color .2s ease!important}
[data-cs-threat]::after{content:attr(data-cs-threat);position:absolute;top:-10px;right:10px;font:700 10px/1 system-ui,-apple-system,sans-serif;letter-spacing:.05em;text-transform:uppercase;padding:3px 9px;border-radius:999px;pointer-events:none;z-index:2147483646;box-shadow:0 3px 10px rgba(0,0,0,.35)}
[data-cs-threat^="High Risk"]::after{background:#dc2626;color:#fff;border:1px solid #fca5a5}
[data-cs-threat^="Suspicious"]::after{background:#d97706;color:#fff;border:1px solid #fde68a}`
 document.head.append(styleTag)
}

function ensureBadge(){
 if(badgeHidden||badge?.isConnected||!document.body)return
 badge=document.createElement('div')
 badge.dataset.csBadge=''
 badge.style.cssText='all:initial!important;position:fixed!important;top:14px!important;right:14px!important;z-index:2147483647!important;pointer-events:auto!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'
 const root=badge.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`
  @keyframes csPulse{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.35);opacity:.55}}
  @media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
  .wrap{font:500 12px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e2e8f0;background:rgba(10,17,32,.92);backdrop-filter:blur(14px);border:1px solid rgba(45,212,191,.35);border-radius:14px;box-shadow:0 14px 36px rgba(0,0,0,.45);min-width:210px;max-width:290px;overflow:hidden;direction:ltr;transition:border-color .2s ease}
  .wrap.warn{border-color:rgba(245,158,11,.55);background:rgba(26,20,12,.94)}
  .wrap.danger{border-color:rgba(244,63,94,.65);background:rgba(28,12,20,.95)}
  summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:9px;padding:8px 12px;user-select:none;outline:none}
  summary::-webkit-details-marker{display:none}
  summary:focus-visible{box-shadow:inset 0 0 0 2px #22d3ee;border-radius:13px}
  .ico{display:grid;place-items:center;width:26px;height:26px;border-radius:8px;background:rgba(20,184,166,.16);color:#2dd4bf;flex-shrink:0}
  .warn .ico{background:rgba(245,158,11,.18);color:#fbbf24}
  .danger .ico{background:rgba(244,63,94,.2);color:#fb7185}
  .meta{display:flex;flex-direction:column;min-width:0;flex:1}
  .title{font:700 12px/1.2 system-ui,sans-serif;color:#f8fafc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .sub{font:500 11px/1.25 system-ui,sans-serif;color:#94a3b8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .dot{width:8px;height:8px;border-radius:999px;background:#10b981;box-shadow:0 0 8px #10b981;animation:csPulse 2.2s infinite;flex-shrink:0}
  .warn .dot{background:#f59e0b;box-shadow:0 0 8px #f59e0b}
  .danger .dot{background:#f43f5e;box-shadow:0 0 8px #f43f5e}
  .cls{display:grid;place-items:center;width:20px;height:20px;border-radius:6px;color:#94a3b8;font:600 14px/1 system-ui,sans-serif;cursor:pointer;flex-shrink:0;transition:background .15s ease,color .15s ease}
  .cls:hover{background:rgba(148,163,184,.22);color:#f8fafc}
  .cls:focus-visible{outline:2px solid #22d3ee;outline-offset:1px}
  .panel{border-top:1px solid rgba(148,163,184,.16);padding:10px 12px;display:grid;gap:6px;background:rgba(7,12,24,.55)}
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
  badgeTitle.textContent='CyberShield AI · Protected'
  badgeMeta.textContent=total+' scanned · 0 threats'
  badgeMode.textContent='Active · On-device'
  badgeActive.style.color='#34d399'
 }
 badgeHost.textContent=location.hostname||'Local page'
 badgeScanned.textContent=String(total)
 badgeActive.textContent=String(count)
}

function highlight(el,family){
 ensureHighlightStyles()
 const prev={outline:el.style.outline,outlineOffset:el.style.outlineOffset,backgroundColor:el.style.backgroundColor,boxShadow:el.style.boxShadow}
 const high=highRisk.has(family)
 const color=high?'#ef4444':'#f59e0b'
 const tint=high?'rgba(239, 68, 68, 0.14)':'rgba(245, 158, 11, 0.14)'
 const ring=high?'rgba(239, 68, 68, 0.22)':'rgba(245, 158, 11, 0.22)'
 el.style.outline='2px solid '+color
 el.style.outlineOffset='2px'
 el.style.backgroundColor=tint
 el.style.boxShadow='0 0 0 4px '+ring
 el.dataset.csThreat=(high?'High Risk · ':'Suspicious · ')+(titles[family]||'Warning')
 return prev
}

function unhighlight(el,prev){
 if(!prev)return
 el.style.outline=prev.outline
 el.style.outlineOffset=prev.outlineOffset
 el.style.backgroundColor=prev.backgroundColor
 el.style.boxShadow=prev.boxShadow
 delete el.dataset.csThreat
}

function removeCard(el){
 const item=cards.get(el)
 if(!item)return
 item.box.remove()
 cards.delete(el)
 if(modal===el){
  modal=null
  if(item.previous?.isConnected)item.previous.focus({preventScroll:true})
 }
}

function removeInstance(el){
 const inst=instances.get(el)
 if(!inst)return
 unhighlight(el,inst.prev)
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
  @keyframes csSlide{from{opacity:0;transform:translateY(8px) scale(.98)}to{opacity:1;transform:none}}
  @media(prefers-reduced-motion:reduce){*{animation:none!important}}
  .shade{position:fixed;inset:0;display:grid;place-items:center;background:rgba(4,9,20,.72);backdrop-filter:blur(6px);z-index:2147483647;padding:16px;pointer-events:none}
  .modal{pointer-events:auto;font:400 14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e2e8f0;background:linear-gradient(165deg,#0b1324 0%,#111c33 100%);border:1px solid rgba(244,63,94,.45);border-top:4px solid #f43f5e;border-radius:18px;padding:24px;width:min(470px,94vw);max-height:90vh;overflow:auto;box-shadow:0 24px 64px rgba(0,0,0,.6);animation:csSlide .18s ease-out;direction:ltr;box-sizing:border-box}
  .inline{font:400 13.5px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e2e8f0;background:linear-gradient(165deg,#0c162b 0%,#13203b 100%);border:1px solid rgba(245,158,11,.42);border-inline-start:4px solid #f59e0b;border-radius:14px;padding:13px 16px;margin:8px 0;box-shadow:0 10px 26px rgba(0,0,0,.32);animation:csSlide .16s ease-out;direction:ltr;box-sizing:border-box;overflow-wrap:anywhere}
  .hdr{display:flex;align-items:center;gap:10px;color:#2dd4bf;font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.12em;text-transform:uppercase}
  .pill{display:inline-flex;align-items:center;gap:6px;margin-top:12px;padding:4px 10px;border-radius:999px;font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.04em;text-transform:uppercase;background:rgba(244,63,94,.16);color:#fda4af;border:1px solid rgba(244,63,94,.35)}
  .inline .hdr{text-transform:none;letter-spacing:.01em;font-size:13px}
  .inline .pill{margin-top:0;background:rgba(245,158,11,.16);color:#fcd34d;border-color:rgba(245,158,11,.35)}
  h2{margin:10px 0 6px;font:700 22px/1.2 system-ui,sans-serif;color:#f8fafc;letter-spacing:-.02em}
  p{margin:8px 0;color:#cbd5e1}
  .tip{margin:12px 0;padding:10px 12px;border-radius:10px;background:rgba(15,23,42,.75);border:1px solid rgba(148,163,184,.18);font-size:13px;color:#cbd5e1}
  details{margin:10px 0;border-radius:10px;background:rgba(15,23,42,.6);border:1px solid rgba(148,163,184,.18);padding:8px 12px}
  summary{cursor:pointer;font:600 12.5px/1.3 system-ui,sans-serif;color:#38bdf8;user-select:none}
  .preview{margin-top:8px;font:500 12.5px/1.45 ui-monospace,SFMono-Regular,monospace;color:#f8fafc;background:rgba(2,6,23,.65);padding:8px 10px;border-radius:8px;overflow-wrap:anywhere}
  .help{margin-top:10px;font-size:12px;color:#94a3b8}
  .actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}
  button{font:600 13.5px/1 system-ui,sans-serif;padding:10px 15px;border:0;border-radius:10px;cursor:pointer;transition:filter .15s ease}
  button:hover{filter:brightness(1.08)}
  button:focus-visible{outline:2px solid #22d3ee;outline-offset:2px}
  .pri{background:linear-gradient(135deg,#2dd4bf,#06b6d4);color:#042f2e}
  .sec{background:#1e293b;color:#f1f5f9;border:1px solid rgba(148,163,184,.25)}
 `
 root.append(st)
 const panel=document.createElement('section')
 panel.setAttribute('role',big?'alertdialog':'alert')
 panel.setAttribute('aria-label',big?'Potential Scam Detected':'CyberShield warning')
 const dismiss=()=>{removeCard(el);next()}
 function action(text,fn,primary=false){
  const b=document.createElement('button')
  b.type='button'
  b.className=primary?'pri':'sec'
  b.textContent=text
  b.onclick=e=>{if(e.isTrusted)fn()}
  return b
 }
 const previous=document.activeElement
 if(big){
  modal=el
  const shade=document.createElement('div');shade.className='shade'
  panel.className='modal'
  const hdr=document.createElement('div');hdr.className='hdr'
  hdr.append(icon('warn'),document.createTextNode('CYBERSHIELD AI · LOCAL THREAT GUARD'))
  const cat=document.createElement('span');cat.className='pill';cat.textContent='High Risk · '+(titles[a.family]||'Scam')
  const h2=document.createElement('h2');h2.textContent='Potential Scam Detected'
  const reason=document.createElement('p');reason.textContent=a.reason
  const tip=document.createElement('div');tip.className='tip';tip.textContent='Safety advice: '+(advice[a.family]||'Verify the request independently before acting.')
  const det=document.createElement('details')
  const sum=document.createElement('summary');sum.textContent='View details'
  const prev=document.createElement('div');prev.className='preview'
  const snippet=String(rawText||'').trim()
  prev.textContent=snippet.length>160?snippet.slice(0,157)+'…':snippet
  det.append(sum,prev)
  const help=document.createElement('div');help.className='help'
  help.textContent='India Cyber Helpline: 1930 · Report Crime opens cybercrime.gov.in. Nothing is submitted automatically.'
  const act=document.createElement('div');act.className='actions'
  const ok=action('Okay',dismiss,true)
  act.append(ok,action('Report Crime',()=>api.sendMessage('report')),action('Feedback',()=>api.sendMessage('feedback')))
  panel.append(hdr,cat,h2,reason,tip,det,help,act)
  shade.append(panel);root.append(shade)
  document.documentElement.append(box)
  ok.focus({preventScroll:true})
 }else{
  panel.className='inline'
  const hdr=document.createElement('div');hdr.className='hdr';hdr.style.marginBottom='6px'
  const ttl=document.createElement('strong');ttl.textContent='CyberShield · '+(titles[a.family]||'Check unavailable')
  hdr.append(icon('warn'),ttl)
  const reason=document.createElement('p');reason.style.margin='4px 0 8px';reason.textContent=a.reason
  const act=document.createElement('div');act.className='actions';act.style.marginTop='8px'
  act.append(action('Dismiss',dismiss))
  panel.append(hdr,reason,act)
  root.append(panel)
  el.after(box)
 }
 cards.set(el,{box,previous})
}

function classify(h,text,links){
 if(!links?.length&&classified.has(h))return classified.get(h)
 const result=review(text,undefined,{links,threatHashes})
 if(!links?.length){
  if(classified.size>=256)classified.delete(classified.keys().next().value)
  classified.set(h,result)
 }
 return result
}

function visit(el,text,links=[]){
 const sig=links.length?text+'\0'+links.join('\0'):text
 let h=2166136261
 for(let i=0;i<sig.length;i++)h=Math.imul(h^sig.charCodeAt(i),16777619)
 if(seen.get(el)===h)return
 seen.set(el,h)
 remove(el)
 total++
 const a=classify(h,text,links)
 if(a.status!=='SUSPICIOUS')return
 const prev=highlight(el,a.family)
 instances.set(el,{hash:h,result:a,prev})
 updateBadge()
 if(activePopupHashes.has(h)){duplicates++;return}
 activePopupHashes.add(h)
 alerts++
 categories[a.family]=(categories[a.family]||0)+1
 const big=special&&highRisk.has(a.family)
 if(big&&modal&&pending.length<8)pending.push([el,a,h,text])
 else show(el,a,big&&!modal,text)
}

function escape(e){
 if(e.isTrusted&&e.key==='Escape'&&modal){removeCard(modal);next()}
}

function stop(){
 closed=true;clearTimeout(timer);scanDocument('stop',session,visit);clear()
 if(badge){badge.remove();badge=badgeCard=badgeDot=badgeTitle=badgeMeta=badgeScanned=badgeActive=badgeHost=badgeMode=badgeIcon=null}
 if(styleTag){styleTag.remove();styleTag=null}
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

async function tick(){
 try{
  if(closed)return
  if(!await api.sendMessage('lease')){stop();return}
  if(closed)return
  if(!document.hidden&&document.body){
   margin('health check')
   ready=true
   const urlCheck=inspectUrl(location.href,threatHashes)
   pageThreat=(urlCheck.risk==='high'||urlCheck.risk==='suspicious')?urlCheck:null
   if(!globalThis.__csAutomatic){clear();scanDocument('start',session,visit)}
   prune()
   scanDocument('read',session,visit)
   next()
  }
  timer=setTimeout(tick,document.hidden?2500:600)
 }catch{stop()}
}
globalThis.__shieldMonitor=true
api.onMessage.addListener(message)
addEventListener('pagehide',stop,{once:true})
addEventListener('keydown',escape,true)
tick()
})()
