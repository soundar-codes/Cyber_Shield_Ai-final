// Isolated main-frame function. No observers survive the session timeout.
// Explicit panel scans use activeTab. Automatic scans require a current site lease.
export function scanDocument(action,session,visit,onMutation){
 const auto=typeof visit==="function"
 const key=auto?"__csAutomatic":"__csSession"
 const rules=new Map([
 ['web.whatsapp.com',['WhatsApp','[data-pre-plain-text] span.selectable-text, [data-id] span.selectable-text, span.selectable-text.copyable-text, #main [role="row"] span[dir="auto"]']],
 ['mail.google.com',['Gmail','[role="main"] .a3s, [role="main"] .ii.gt:not(:has(.a3s))']],
 ['www.instagram.com',['Instagram','[role="main"] [role="row"] span[dir="auto"]']],
 ['www.linkedin.com',['LinkedIn','.msg-s-event-listitem__body']],
 ['www.facebook.com',['Facebook','[data-ad-preview="message"] div[dir="auto"]']],
 ['www.messenger.com',['Messenger','[role="grid"] [role="row"] div[dir="auto"]']],
 ['web.telegram.org',['Telegram','.bubble-content .message']],
 ['discord.com',['Discord','[id^="message-content-"]']],
 ['outlook.live.com',['Outlook','[role="document"] p']],
 ['outlook.office.com',['Outlook','[role="document"] p']],
 ['x.com',['X','[data-testid="tweetText"] span']],
 ['www.reddit.com',['Reddit','shreddit-post [slot="text-body"] p']],
 ['chatgpt.com',['ChatGPT','[data-message-author-role] .markdown, [data-message-author-role] .whitespace-pre-wrap, main article']],
 ['chat.openai.com',['ChatGPT','[data-message-author-role] .markdown, [data-message-author-role] .whitespace-pre-wrap, main article']]
 ])
 const [site,selector]=rules.get(location.hostname)??['Generic article',auto?'article p,main p,section p,[role=article] p,[role=listitem],.message,.msg,[data-message],.comment,.post-content,body > p,body > div':'article p']
 const old=globalThis[key]
 if(action==='stop'){
   if(old?.session===session)old.stop()
   return
 }
 if(action==='diag'){
   const cur=globalThis.__csAutomatic
   return cur?{site:cur.site,observerConnected:cur.observerConnected,candidates:cur.lastCandidates,extracted:cur.lastExtracted,urls:cur.lastUrls,rejections:cur.rejections,container:Boolean(document.querySelector('#main,[role="main"],main'))}:null
 }
 if((location.protocol!=='https:'&&!(auto&&location.protocol==='http:'))||window!==top||document.visibilityState!=='visible')return null
 if(action==='identify')return site
 if(action==='start'){
   old?.stop()
   const state={site,walker:null,session,dirty:true,seen:new WeakSet(),entry:globalThis.navigation?.currentEntry?.key,observerConnected:false,lastCandidates:0,lastExtracted:0,lastUrls:0,rejections:{denied:0,invisible:0,budget:0,empty:0}}
   const isCs=n=>n?.nodeType===1&&(n.hasAttribute?.('data-cs-alert')||n.hasAttribute?.('data-cs-badge')||n.hasAttribute?.('data-cs-pill')||n.closest?.('[data-cs-alert],[data-cs-badge],[data-cs-pill]'))
   const isInput=n=>{const el=n?.nodeType===3?n.parentElement:n;return Boolean(el?.closest?.('input,textarea,select,option,form,[contenteditable],[role="textbox"],[role="searchbox"],[role="combobox"]'))}
   const observer=new MutationObserver(changes=>{
     let relevant=false
     for(const m of changes){
       if(isCs(m.target)||isInput(m.target))continue
       if(m.type==='childList'){
         const nodes=[...m.addedNodes,...m.removedNodes]
         if(nodes.length&&nodes.every(n=>isCs(n)||isInput(n)))continue
         if(m.removedNodes.length>4)state.seen=new WeakSet()
       }
       relevant=true
       let el=m.target.nodeType===3?m.target.parentElement:m.target
       for(let i=0;i<10 && el;i++,el=el.parentElement)state.seen.delete(el)
     }
     if(!relevant)return
     state.dirty=true;state.walker=null
     if(changes.length>128)state.seen=new WeakSet()
     onMutation?.()
   })
   const resize=()=>{state.dirty=true;state.walker=null;onMutation?.()}
   addEventListener('resize',resize)
   const refresh=()=>{state.dirty=true;state.walker=null;onMutation?.()}
   state.stop=()=>{
     observer.disconnect()
     state.observerConnected=false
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
   state.observerConnected=true
   addEventListener('scroll',refresh,true)
   addEventListener('pagehide',state.stop,{once:true})
   const nav=()=>{state.dirty=true;state.seen=new WeakSet();state.entry=globalThis.navigation?.currentEntry?.key;state.stop();onMutation?.()}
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
 if(/^(?:www\.|encrypted\.)?google\.[a-z.]{2,}$|^(?:www\.)?(?:bing\.com|duckduckgo\.com|search\.yahoo\.com|search\.brave\.com|ecosia\.org|startpage\.com)$/i.test(location.hostname))return []
 const isGmailBody=location.hostname==='mail.google.com'
 const denied=isGmailBody
  ?'[data-cs-alert],[data-cs-badge],[data-cs-pill],input,textarea,select,option,form,[contenteditable],[role="textbox"],[hidden],[inert],[aria-hidden="true"],[autocomplete],code,script,style,[data-private],[role="searchbox"],[role="combobox"],[data-sensitive],template,noscript'
  :'[data-cs-alert],[data-cs-badge],[data-cs-pill],input,textarea,select,option,form,[contenteditable],[role="textbox"],[hidden],[inert],[aria-hidden="true"],[autocomplete],code,pre,script,style,[data-private],[role="searchbox"],[role="combobox"],[data-sensitive],template,noscript'
 const results=[]
 const candidates=new Set()
 // Fast scoped selector discovery avoids TreeWalker starvation on large SPAs (e.g. WhatsApp Web sidebar).
 const scope=(location.hostname==='web.whatsapp.com'&&document.querySelector('#main'))||document.body
 if(scope){
   const matched=scope.querySelectorAll(selector)
   for(let i=0;i<matched.length;i++){
     const n=matched[i]
     if(old.seen.has(n))continue
     let dupAncestor=false
     for(let p=n.parentElement;p;p=p.parentElement){
       if(candidates.has(p)||old.seen.has(p)){dupAncestor=true;break}
     }
     if(!dupAncestor&&isGmailBody){
       for(const c of candidates){if(n.contains(c)||c.contains(n)){dupAncestor=true;break}}
     }
     if(dupAncestor)continue
     const b=n.getBoundingClientRect()
     if(b.width>0&&b.height>0&&b.bottom>-120&&b.top<innerHeight+120)candidates.add(n)
   }
 }
 if(!candidates.size){
   for(let i=0;i<48;i++){
     const el=document.elementFromPoint(innerWidth*((i%3)+.5)/3,innerHeight*(Math.floor(i/3)+.5)/16)?.closest(selector)
     if(el)candidates.add(el)
   }
 }
 old.lastCandidates=candidates.size
 let extractedCount=0,urlCount=0
 for(const el of candidates){
   if(results.length===12){old.dirty=true;break}
   if(old.seen.has(el))continue
   if(el.closest(denied)||el.isContentEditable){old.rejections.denied++;continue}
   const eb=el.getBoundingClientRect()
   if(eb.width<1||eb.height<4||el.checkVisibility?.({opacityProperty:true,visibilityProperty:true,contentVisibilityAuto:true})===false){
     old.rejections.invisible++;continue
   }
   const nodes=[],stack=[[el,0]]
   let remaining=2048,budget=96,ok=true
   while(stack.length&&ok){
     const [node,depth]=stack.pop()
     if(--budget<0||depth>10){old.rejections.budget++;break}
     if(node.nodeType===1){
       if(node.matches(denied)||node.isContentEditable||
          node.checkVisibility?.({opacityProperty:true,visibilityProperty:true,contentVisibilityAuto:true})===false){ok=false;old.rejections.invisible++;break}
       if(node!==el&&!node.matches('div,p,span,b,strong,i,em,u,s,small,mark,br,bdi,a,ul,ol,li,blockquote,font,img,wbr,pre,table,tbody,thead,tr,td,th,h1,h2,h3,h4')){continue}
       if(node!==el&&(node.tagName==='BR'||node.tagName==='P'||node.tagName==='DIV'||node.tagName==='TR')&&nodes.length&&nodes[nodes.length-1]!==null){nodes.push(null)}
       if(node.tagName==='IMG'){if(node.alt)nodes.push({data:node.alt});continue}
       for(let i=node.childNodes.length-1;i>=0;i--)stack.push([node.childNodes[i],depth+1])
     }else if(node.nodeType===3){
       if(remaining<=0)continue
       const slice=node.data.length>remaining?node.data.slice(0,remaining):node.data
       remaining-=slice.length
       if(slice.trim()){
         const r=document.createRange()
         r.selectNodeContents(node)
         const boxes=Array.from(r.getClientRects()).filter(b=>b.width>=1&&b.height>=4)
         if(!boxes.length){ok=false;old.rejections.invisible++;break}
       }
       nodes.push({data:slice})
     }
   }
   if(!ok||!nodes.length)continue
   old.seen.add(el)
   const text=nodes.map(node=>node?node.data:' ').join('')
   if(!text.trim()||/(?:bearer\s|[a-z0-9_-]{24,}|[?&](?:token|session|auth|key)=)/i.test(text)){old.rejections.empty++;continue}
   const linkPairs=auto?Array.from(el.querySelectorAll('a[href]')).map(a=>({href:a.href,text:a.textContent||''})).filter(x=>/^https?:\/\//i.test(x.href)):[]
   const links=linkPairs.map(x=>x.href)
   urlCount+=links.length
   extractedCount++
   if(auto)visit(el,text,links,linkPairs)
   results.push(auto?1:text)
 }
 old.lastExtracted=extractedCount
 old.lastUrls=urlCount
 return results
}
