;(()=>{
if(window!==top||globalThis.__shieldMonitor||!['http:','https:'].includes(location.protocol))return
const api=chrome.runtime
const session=Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-')
const special=['https://web.whatsapp.com','https://mail.google.com'].includes(location.origin)
const titles={credentials:'Credential theft',payment:'Payment pressure',remote:'Remote access',recruitment:'Recruitment fee',investment:'Investment offer',reward:'Prize claim',download:'File download',link:'Suspicious link'}
let closed=false,timer,ready=false,total=0,alerts=0,duplicates=0,modal=null,badge=null,badgeText=null,badgeSub=null,badgePanel=null,lastAlert=null
const categories={},recent=new Set(),cards=new Map(),pending=[]
const seen=new WeakMap()
function ensureBadge(){
 if(badge?.isConnected||!document.body)return
 badge=document.createElement('div')
 badge.dataset.csBadge=''
 badge.style.cssText='all:initial!important;position:fixed!important;top:14px!important;right:14px!important;z-index:2147483647!important;pointer-events:none!important'
 const root=badge.attachShadow({mode:'closed'})
 badgePanel=document.createElement('div')
 badgePanel.setAttribute('role','status')
 badgePanel.style.cssText='font:600 12px/1.35 system-ui;color:#e6f6f2;background:#0d2238ee;border:1px solid #2b6a68;border-radius:999px;padding:7px 13px;box-shadow:0 8px 24px #0004;display:flex;align-items:center;gap:8px;direction:ltr;backdrop-filter:blur(6px)'
 badgeText=document.createElement('span')
 badgeSub=document.createElement('span')
 badgeSub.style.cssText='font-weight:400;color:#9fc5d6'
 badgePanel.append(badgeText,badgeSub)
 root.append(badgePanel)
 document.documentElement.append(badge)
}
function updateBadge(){
 ensureBadge()
 if(!badgePanel)return
 if(cards.size>0&&lastAlert){
  badgePanel.style.borderColor=modal?'#ff7279':'#ffb568'
  badgePanel.style.background='#241322f2'
  badgeText.style.color=modal?'#ff9ca1':'#ffd296'
  badgeText.textContent='⚠ CyberShield · '+(titles[lastAlert.family]||'Warning')
  badgeSub.textContent=cards.size+' active'
 }else{
  badgePanel.style.borderColor='#2b6a68'
  badgePanel.style.background='#0d2238ee'
  badgeText.style.color='#74e5cf'
  badgeText.textContent='◈ CyberShield · Protected'
  badgeSub.textContent=total?total+' checked':'On-device'
 }
}
function remove(el){
 const item=cards.get(el)
 if(!item)return
 item.box.remove()
 cards.delete(el)
 if(modal===el){
  modal=null
  if(item.previous?.isConnected)item.previous.focus({preventScroll:true})
 }
 if(!cards.size)lastAlert=null
 updateBadge()
}
function clear(){
 pending.length=0
 for(const el of cards.keys())remove(el)
}
function next(){
 if(modal||closed)return
 while(pending.length){
  const [el,a,h]=pending.shift()
  if(el.isConnected&&seen.get(el)===h){show(el,a,true);break}
 }
}
function show(el,a,big){
 if(cards.size>=12)remove(cards.keys().next().value)
 const box=document.createElement('div')
 box.dataset.csAlert=''
 box.style.cssText='all:initial!important;display:block!important;position:relative!important;max-width:100%!important'
 const root=box.attachShadow({mode:'closed'})
 const panel=document.createElement('section')
 panel.setAttribute('role',big?'alertdialog':'alert')
 panel.setAttribute('aria-label',big?'Potential Scam Detected':'CyberShield warning')
 panel.style.cssText='font:14px/1.45 system-ui;text-align:left;color:#f4f8ff;background:#102035;border:1px solid #425976;border-inline-start:4px solid #ffb568;border-radius:14px;padding:12px 15px;margin:6px 0;box-sizing:border-box;overflow-wrap:anywhere;direction:ltr'
 const add=(tag,text,style='')=>{
  const n=document.createElement(tag);n.textContent=text;n.style.cssText=style;panel.append(n);return n
 }
 const dismiss=()=>{remove(el);next()}
 function action(text,fn,primary=false){
  const b=add('button',text,'font:600 14px system-ui;padding:9px 13px;border:0;border-radius:9px;margin:10px 6px 0 0;cursor:pointer;'+(primary?'background:#6ce7ce;color:#081928':'color:#fff;background:#2a415b'))
  b.type='button'
  b.onclick=e=>{if(e.isTrusted)fn()}
  return b
 }
 const previous=document.activeElement
 if(big){
  modal=el
  const shade=document.createElement('div')
  shade.style.cssText='position:fixed;inset:0;display:grid;place-items:center;background:#06122488;z-index:2147483647;pointer-events:none'
  panel.style.cssText+=';pointer-events:auto;padding:26px;width:min(460px,94vw);max-height:90vh;overflow:auto;box-shadow:0 20px 60px #0015;border-top:4px solid #ff7279'
  shade.append(panel);root.append(shade)
  add('div','◈   CYBERSHIELD   /   LOCAL CHECK','font-weight:bold;letter-spacing:2px;color:#74e5cf')
  add('h2','Potential Scam Detected','font-size:26px;margin:12px 0 4px')
  add('strong',titles[a.family],'color:#ffbd94')
  add('p',a.reason)
  add('div','India · 1930   /   Report Crime opens cybercrime.gov.in. Nothing is submitted automatically.','color:#c1d1e4')
  const ok=action('Okay',dismiss,true)
  action('Report Crime',()=>api.sendMessage('report'))
  action('Feedback',()=>api.sendMessage('feedback'))
  document.documentElement.append(box)
  ok.focus({preventScroll:true})
 }else{
  root.append(panel)
  add('strong','CyberShield · '+(titles[a.family]||'Check unavailable'),'color:#ffca83')
  add('div',a.reason)
  action('Dismiss',dismiss)
  el.after(box)
 }
 cards.set(el,{box,previous})
 lastAlert=a
 updateBadge()
}
function visit(el,text){
 let h=2166136261
 for(let i=0;i<text.length;i++)h=Math.imul(h^text.charCodeAt(i),16777619)
 if(seen.get(el)===h)return
 seen.set(el,h)
 remove(el)
 total++
 if(recent.has(h)){duplicates++;return}
 if(recent.size>=256)recent.delete(recent.values().next().value)
 recent.add(h)
 const a=review(text)
 if(a.status!=='SUSPICIOUS')return
 alerts++
 categories[a.family]=(categories[a.family]||0)+1
 const big=special&&['credentials','payment','remote','recruitment','investment'].includes(a.family)
 if(big&&modal&&pending.length<8)pending.push([el,a,h])
 else show(el,a,big&&!modal)
}
function escape(e){
 if(e.isTrusted&&e.key==='Escape'&&modal){remove(modal);next()}
}
function stop(){
 closed=true;clearTimeout(timer);scanDocument('stop',session,visit);clear()
 if(badge){badge.remove();badge=badgePanel=badgeText=badgeSub=null}
 removeEventListener('keydown',escape,true)
 removeEventListener('pagehide',stop)
 try{api.onMessage.removeListener(message)}catch{}
 delete globalThis.__shieldMonitor
}
function message(m,s,reply){
 if(s.id!==api.id)return
 if(m?.stop===true){stop();return}
 if(s.tab&&s.url!==api.getURL('dashboard.html'))return
 if(m==='reset'){total=alerts=duplicates=0;for(const k in categories)delete categories[k]}
 if(m==='status'||m==='reset')reply({ready,total,alerts,duplicates,categories})
}
async function tick(){
 try{
  if(closed)return
  if(!await api.sendMessage('lease')){stop();return}
  if(closed)return
  if(!document.hidden&&document.body){
   margin('health check')
   ready=true
   updateBadge()
   if(!globalThis.__csAutomatic){clear();scanDocument('start',session,visit)}
   for(const [el,item] of cards)if(!el.isConnected||!item.box.isConnected||el.closest('[hidden],[aria-hidden=true]'))remove(el)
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
