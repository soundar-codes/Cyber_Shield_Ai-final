;(()=>{
// Executed in the isolated world. No page messages, remote assets or stored text.
if(window!==top || globalThis.__shieldMonitor || !(
 (location.protocol==='https:'&&!location.port)||location.origin==='http://127.0.0.1:8080'))return
const match=location.protocol+'//'+location.hostname+'/*'
const api=chrome.runtime
const id=crypto.randomUUID()
let closed=false,timer,host,root,anchor,ready=false,total=0,alerts=0,ignored=0,card
const categories={}, recent=new Set()
const titles={credentials:'Possible credential theft',recruitment:'Possible recruitment scam',payment:'Check this payment request',remote:'Remote access request',investment:'Possible investment scam',reward:'Check this prize',download:'Check this download',link:'Check this link'}
function clear(){card?.remove();card=anchor=null}
function place(){
 if(!anchor)return
 const r=anchor.getBoundingClientRect()
 if(!anchor.isConnected||r.bottom<=0||r.top>=innerHeight){clear();return}
 card.style.top=Math.max(6,Math.min(innerHeight-card.offsetHeight-8,r.bottom+6))+'px'
 card.style.left=Math.max(6,Math.min(innerWidth-card.offsetWidth-8,r.left))+'px'
}
function show(el,answer){
 clear()
 anchor=el
 card=document.createElement('aside')
 card.setAttribute('role','alert')
 card.style.cssText='position:fixed;pointer-events:auto;box-sizing:border-box;width:min(340px,94vw);max-height:45vh;overflow:auto;background:#0d1b2b;color:#f2f8ff;border:1px solid #52667e;border-left:5px solid #ffad66;border-radius:14px;box-shadow:0 8px 28px #0004;padding:15px;font:14px/1.45 system-ui;text-align:left;direction:ltr'
 function add(tag,text,action){
  const n=document.createElement(tag)
  n.textContent=text
  if(action){
   n.type='button'
   n.style.cssText='border:0;border-radius:8px;background:#203951;color:#a5f8ed;padding:9px;margin:8px 8px 0 0;cursor:pointer;font:600 13px system-ui'
   n.onclick=e=>{if(e.isTrusted)action()}
  }
  card.append(n)
  return n
 }
 add('div','CYBERSHIELD   /   ON DEVICE').style.cssText='font-size:11px;color:#70e8cf;letter-spacing:1.6px'
 add('h3',titles[answer.family]||'Local check unavailable').style.cssText='margin:6px 0;font-size:17px;color:#ffd09c'
 add('div',answer.reason)
 add('button','Dismiss',clear)
 if(answer.family)add('button','False alarm',()=>{ignored++;clear()})
 root.append(card)
 place()
}
function visit(el,text){
 // Session-only bounded fingerprints. Never attach user text to DOM or messages.
 let h=2166136261
 for(let i=0;i<text.length;i++)h=Math.imul(h^text.charCodeAt(i),16777619)
 if(recent.has(h))return
 if(recent.size>=256)recent.delete(recent.values().next().value)
 recent.add(h)
 total++
 const a=review(text)
 if(a.status!=='SUSPICIOUS')return
 alerts++
 categories[a.family]=(categories[a.family]||0)+1
 show(el,a)
}
function stop(){
 closed=true
 clearTimeout(timer)
 scanDocument('stop',id,visit)
 clear()
 host?.remove()
 removeEventListener('pagehide',stop)
 removeEventListener('scroll',place,true)
 removeEventListener('resize',place)
 document.removeEventListener('visibilitychange',hide)
 try{api.onMessage.removeListener(message)}catch{}
 delete globalThis.__shieldMonitor
}
function message(m,s,reply){
 if(s.id!==api.id)return
 if(m?.stop===match){stop();return}
 if(s.tab && s.url!==api.getURL('dashboard.html'))return
 if(m==='reset'){total=alerts=ignored=0;for(const k in categories)delete categories[k]}
 if(m==='status'||m==='reset')reply({ready,total,alerts,ignored,categories})
}
function hide(){if(document.hidden)clear()}
async function tick(){
 try{
  if(closed)return
  if(!await api.sendMessage('lease')){stop();return}
  if(closed)return
  if(!document.hidden && document.body){
   if(!host){
    host=document.createElement('div')
    host.style.cssText='all:initial!important;position:fixed!important;inset:0!important;pointer-events:none!important;z-index:2147483647!important'
    root=host.attachShadow({mode:'closed'})
    document.documentElement.append(host)
   }
   if(!host.isConnected)throw Error()
   try{margin('health check')}catch{
    ready=false
    show(document.body,{reason:'Automatic checks paused. Reload or reinstall the local package.'})
    return
   }
   ready=true
   if(anchor && !anchor.isConnected)clear()
   if(!globalThis.__csAutomatic){
    clear()
    scanDocument('start',id,visit)
   }
   scanDocument('read',id,visit)
  }
  timer=setTimeout(tick,document.hidden?2000:750)
 }catch{
  stop()
 }
}
globalThis.__shieldMonitor=true
api.onMessage.addListener(message)
addEventListener('pagehide',stop,{once:true})
addEventListener('scroll',place,true)
addEventListener('resize',place)
document.addEventListener('visibilitychange',hide)
tick()
})()
