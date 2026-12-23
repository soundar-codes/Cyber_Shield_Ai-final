// Isolated main-frame function. No observers survive the session timeout.
// Each invocation must still be authorized by activeTab and the open panel.
export function scanDocument(action,session){
 const rules=new Map([
 ['web.whatsapp.com',['WhatsApp','[data-pre-plain-text] span.selectable-text']],
 ['mail.google.com',['Gmail','[role="main"] .a3s div']],
 ['www.instagram.com',['Instagram','[role="main"] [role="row"] span[dir="auto"]']],
 ['www.linkedin.com',['LinkedIn','.msg-s-event-listitem__body']],
 ['www.facebook.com',['Facebook','[data-ad-preview="message"] div[dir="auto"]']],
 ['www.messenger.com',['Messenger','[role="grid"] [role="row"] div[dir="auto"]']],
 ['web.telegram.org',['Telegram','.bubble-content .message']],
 ['discord.com',['Discord','[id^="message-content-"]']],
 ['outlook.live.com',['Outlook','[role="document"] p']],
 ['outlook.office.com',['Outlook','[role="document"] p']],
 ['x.com',['X','[data-testid="tweetText"] span']],
 ['www.reddit.com',['Reddit','shreddit-post [slot="text-body"] p']]
 ])
 const [site,selector]=rules.get(location.hostname)??['Generic article','article p']
 const old=globalThis.__csSession
 if(action==='stop'){
   if(old?.session===session)old.stop()
   return
 }
 if(location.protocol!=='https:'||window!==top||document.visibilityState!=='visible')return null
 if(action==='identify')return site
 if(action==='start'){
   old?.stop()
   const state={session,dirty:true,seen:new WeakSet(),cursor:0}
   const observer=new MutationObserver(changes=>{
     state.dirty=true
     if(changes.length>128)state.seen=new WeakSet()
     else for(const m of changes) state.seen.delete(m.target.nodeType===3?m.target.parentElement:m.target)
   })
   const refresh=()=>{state.dirty=true}
   state.stop=()=>{
     observer.disconnect()
     removeEventListener('scroll',refresh,true)
     removeEventListener('pagehide',state.stop)
     clearTimeout(state.timer)
     if(globalThis.__csSession===state)delete globalThis.__csSession
   }
   state.renew=()=>{clearTimeout(state.timer);state.timer=setTimeout(state.stop,5000)}
   globalThis.__csSession=state
   observer.observe(document.body,{subtree:true,childList:true,characterData:true})
   addEventListener('scroll',refresh,true)
   addEventListener('pagehide',state.stop,{once:true})
   state.renew()
   return site
 }
 if(action!=='read'||old?.session!==session)return null
 old.renew()
 if(!old.dirty)return []
 old.dirty=false
 const denied='input,textarea,select,option,form,[contenteditable],[role="textbox"],[hidden],[inert],[aria-hidden="true"],[autocomplete],code,pre,script,style,[data-private]'
 if(document.activeElement?.closest(denied)) {old.dirty=true;return []}
 const results=[]
 // Probe a fixed viewport grid instead of traversing an arbitrarily large DOM.
 const candidates=new Set()
 for(let i=0;i<48;i++){
   const el=document.elementFromPoint(innerWidth*((i%3)+.5)/3,innerHeight*(Math.floor(i/3)+.5)/16)?.closest(selector)
   if(el)candidates.add(el)
 }
 for(const el of candidates){
   if(results.length===8){old.dirty=true;break}
   if(old.seen.has(el)||el.closest(denied)||el.isContentEditable||el.childNodes.length!==1||
      el.firstChild.nodeType!==3||el.firstChild.length>1024||
      !el.checkVisibility?.({opacityProperty:true,visibilityProperty:true,contentVisibilityAuto:true}))continue
   const r=document.createRange()
   r.selectNodeContents(el.firstChild)
   const boxes=Array.from(r.getClientRects())
   if(!boxes.length||boxes.some(b=>b.width<2||b.height<6||b.left<0||b.top<0||
      b.right>innerWidth||b.bottom>innerHeight||document.elementFromPoint((b.left+b.right)/2,(b.top+b.bottom)/2)!==el))continue
   old.seen.add(el)
   const text=el.firstChild.data
   if(!text.trim()||/(?:bearer\s|[a-z0-9_-]{24,}|[?&](?:token|session|auth|key)=)/i.test(text))continue
   results.push(text)
 }
 return results
}
