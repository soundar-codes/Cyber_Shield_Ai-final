// Isolated main-frame function. No observers survive the session timeout.
// Explicit panel scans use activeTab. Automatic scans require a current site lease.
export function scanDocument(action,session,visit,onMutation){
 const auto=typeof visit==="function"
 const key=auto?"__csAutomatic":"__csSession"
 const rules=new Map([
 ['web.whatsapp.com',['WhatsApp','[data-pre-plain-text] span.selectable-text, [data-id] span.selectable-text, span.selectable-text.copyable-text']],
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
 const [site,selector]=rules.get(location.hostname)??['Generic article',auto?'article p,main p,section p,[role=article] p,[role=listitem],.message,.msg,[data-message],.comment,.post-content,body > p,body > div':'article p']
 const old=globalThis[key]
 if(action==='stop'){
   if(old?.session===session)old.stop()
   return
 }
 if((location.protocol!=='https:'&&!(auto&&location.protocol==='http:'))||window!==top||document.visibilityState!=='visible')return null
 if(action==='identify')return site
 if(action==='start'){
   old?.stop()
   const state={walker:null,session,dirty:true,seen:new WeakSet(),entry:globalThis.navigation?.currentEntry?.key}
   const isCs=n=>n?.nodeType===1&&(n.hasAttribute?.('data-cs-alert')||n.hasAttribute?.('data-cs-badge')||n.hasAttribute?.('data-cs-pill')||n.closest?.('[data-cs-alert],[data-cs-badge],[data-cs-pill]'))
   const observer=new MutationObserver(changes=>{
     let relevant=false
     for(const m of changes){
       if(isCs(m.target))continue
       if(m.type==='childList'){
         const nodes=[...m.addedNodes,...m.removedNodes]
         if(nodes.length&&nodes.every(isCs))continue
       }
       relevant=true
       let el=m.target.nodeType===3?m.target.parentElement:m.target
       for(let i=0;i<8 && el;i++,el=el.parentElement)state.seen.delete(el)
     }
     if(!relevant)return
     state.dirty=true;state.walker=null
     if(changes.length>128)state.seen=new WeakSet()
     onMutation?.()
   })
   const resize=()=>{state.dirty=true;state.walker=null}
   addEventListener('resize',resize)
   const refresh=()=>{state.dirty=true;state.walker=null}
   state.stop=()=>{
     observer.disconnect()
     removeEventListener('resize',resize)
     removeEventListener('scroll',refresh,true)
     removeEventListener('pagehide',state.stop)
     state.stopNav?.()
     globalThis.navigation?.removeEventListener('currententrychange',state.stop)
     clearTimeout(state.timer)
     if(globalThis[key]===state)delete globalThis[key]
   }
   state.renew=()=>{clearTimeout(state.timer);state.timer=setTimeout(state.stop,5000)}
   globalThis[key]=state
   observer.observe(document.body,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:["hidden","aria-hidden","inert","style","class","contenteditable","role","data-private","data-sensitive","autocomplete"]})
   addEventListener('scroll',refresh,true)
   addEventListener('pagehide',state.stop,{once:true})
   const nav=()=>{state.stop();onMutation?.()}
   addEventListener('popstate',nav)
   addEventListener('hashchange',nav)
   globalThis.navigation?.addEventListener('currententrychange',nav,{once:true})
   state.stopNav=()=>{removeEventListener('popstate',nav);removeEventListener('hashchange',nav)}
   state.renew()
   return site
 }
 if(action!=='read'||old?.session!==session)return null
 if(old.entry!==globalThis.navigation?.currentEntry?.key){old.stop();return null}
 old.renew()
 if(!old.dirty)return []
 old.dirty=false
 const denied='[data-cs-alert],[data-cs-badge],[data-cs-pill],input,textarea,select,option,form,[contenteditable],[role="textbox"],[hidden],[inert],[aria-hidden="true"],[autocomplete],code,pre,script,style,[data-private],[role="searchbox"],[role="combobox"],[data-sensitive],template,noscript'
 if(document.activeElement?.closest('input,textarea,select,option,form,[contenteditable],[role="textbox"],[role="searchbox"],[role="combobox"]')) {old.dirty=true;return []}
 const results=[]
 // Probe a fixed viewport grid instead of traversing an arbitrarily large DOM.
 const candidates=new Set()
 for(let i=0;i<48;i++){
   const el=document.elementFromPoint(innerWidth*((i%3)+.5)/3,innerHeight*(Math.floor(i/3)+.5)/16)?.closest(selector)
   if(el)candidates.add(el)
 }
 if(auto){
   // Resume bounded discovery between grid points. Never read text here.
   old.walker??=document.createTreeWalker(document.body,NodeFilter.SHOW_ELEMENT)
   for(let i=0;i<320;i++){
     const n=old.walker.nextNode()
     if(!n){old.walker=null;break}
     if(n.matches(selector)&&!old.seen.has(n)){
       const b=n.getBoundingClientRect()
       if(b.bottom>0&&b.top<innerHeight)candidates.add(n)
     }
   }
   if(old.walker)old.dirty=true
   // Fixed probes at the left edge also catch narrow, short message bubbles.
   for(let y=9;y<Math.min(1600,innerHeight);y+=18){
     const el=document.elementFromPoint(Math.min(48,innerWidth/4),y)?.closest(selector)
     if(el)candidates.add(el)
   }
 }
 for(const el of candidates){
   if(results.length===8){old.dirty=true;old.walker=null;break}
   if(old.seen.has(el)||el.closest(denied)||el.isContentEditable)continue
   // Validate the entire bounded subtree before reading even one value.
   const nodes=[],stack=[[el,0]]
   let remaining=1024,budget=40,ok=true
   while(stack.length&&ok){
     const [node,depth]=stack.pop()
     if(--budget<0||depth>6){ok=false;break}
     if(node.nodeType===1){
       if(node!==el&&!node.matches('div,p,span,b,strong,i,em,u,s,small,mark,br,bdi,a,ul,ol,li,blockquote,font,img')){ok=false;break}
       if(node.matches(denied)||node.isContentEditable||node.childNodes.length>budget||
          !node.checkVisibility?.({opacityProperty:true,visibilityProperty:true,contentVisibilityAuto:true})){ok=false;break}
       if(node.tagName==='BR'){nodes.push(null);continue}
       if(node.tagName==='IMG'){if(node.alt)nodes.push({data:node.alt});continue}
       for(let i=node.childNodes.length-1;i>=0;i--)stack.push([node.childNodes[i],depth+1])
     }else if(node.nodeType===3){
       remaining-=node.length
       if(remaining<0){ok=false;break}
       const r=document.createRange()
       r.selectNodeContents(node)
       const boxes=Array.from(r.getClientRects()).filter(b=>b.width>=1&&b.height>=6&&b.right>0&&b.left<innerWidth&&b.bottom>0&&b.top<innerHeight)
       if(!boxes.length||!boxes.some(b=>{
          const x=Math.min(innerWidth-1,Math.max(0,(Math.max(0,b.left)+Math.min(innerWidth,b.right))/2))
          const y=Math.min(innerHeight-1,Math.max(0,(Math.max(0,b.top)+Math.min(innerHeight,b.bottom))/2))
          const hit=document.elementFromPoint(x,y)
          return hit&&(el.contains(hit)||hit.contains(el))&&!hit.closest(denied)
       })){
          ok=false;break
       }
       nodes.push(node)
     }else{ok=false;break}
   }
   if(!ok||!nodes.length)continue
   old.seen.add(el)
   const text=nodes.map(node=>node?node.data:' ').join('')
   if(!text.trim()||/(?:bearer\s|[a-z0-9_-]{24,}|[?&](?:token|session|auth|key)=)/i.test(text))continue
   const linkPairs=auto?Array.from(el.querySelectorAll('a[href]')).map(a=>({href:a.href,text:a.textContent||''})).filter(x=>/^https?:\/\//i.test(x.href)):[]
   const links=linkPairs.map(x=>x.href)
   if(auto)visit(el,text,links,linkPairs)
   results.push(auto?1:text)
 }
 return results
}
