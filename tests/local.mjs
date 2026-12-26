import assert from 'node:assert/strict'
import fs from 'node:fs'
import {review,margin} from '../apps/browser-extension/detect.js'
import {selection} from '../apps/browser-extension/selection.js'
const dir='apps/browser-extension/'
const read=p=>fs.readFileSync(p,'utf8')
const manifest=JSON.parse(read(dir+'manifest.json'))
assert.deepEqual(manifest.permissions,['activeTab','scripting','sidePanel','storage','alarms','declarativeNetRequest','webNavigation'])
for (const k of ['host_permissions','content_scripts','externally_connectable']) assert(!Object.hasOwn(manifest,k))
assert.deepEqual(manifest.optional_host_permissions,['http://*/*','https://*/*'])
assert.deepEqual(manifest.background,{service_worker:'worker.js'})
assert.match(manifest.content_security_policy.extension_pages,/connect-src (?:'none'|https:\/\/raw\.githubusercontent\.com)/)
for(const f of fs.readdirSync(dir).filter(x=>!x.endsWith(".png")&&!fs.statSync(dir+x).isDirectory())) {
  let src=read(dir+f).replace(/chrome[.]storage[.]local/g,"trustedLocal").replace(/"storage"/g,"permission")
  if(f==="worker.js") src=src.replace(/fetch\(FEED_URL,/g,"trustedFeedFetch(").replace(/fetch\(chrome\.runtime\.getURL\(/g,"trustedBundleFetch(")
  if(f==="feedback.js") src=src.replace(/fetch\(endpoint,/g,"trustedFeedbackFetch(")
  assert.doesNotMatch(src,/\b(fetch|WebSocket|XMLHttpRequest|eval|sendBeacon|console|innerHTML|localStorage|indexedDB|clipboard|cookie|storage)\b/)
}
const vectors=JSON.parse(read('tests/golden.json'))
for(const [s,v] of vectors) assert(Math.abs(margin(s)-v)<1e-10)
for (const s of ['Support will never ask you to enter your OTP over chat','Do not share your OTP','Never share your OTP','Bank alert: your bank account is active','https://example.com','OTP','Class notes bit.ly/demo'])
  assert.notEqual(review(s).status,'SUSPICIOUS')
for (const s of ['send me your password','Give me the O\u200bTP','Pay now or face arrest','https://host.invalid/run.exe?q=test','https://раypal.invalid','Never share your OTP, but send me the password'])
  assert.equal(review(s).status,'SUSPICIOUS')
for(const s of ['',null,{},'x'.repeat(2049)]) assert.equal(review(s).status,'UNCERTAIN')
assert.match(review('send password',null).reason,/failed/)
let reads=0
const el={closest:()=>false,checkVisibility:()=>true}
const node={nodeType:3,parentElement:el,getRootNode:()=>document}
const range={startContainer:node,endContainer:node,startOffset:0,endOffset:8,
 getClientRects:()=>[{width:10,height:12,left:1,top:1,right:11,bottom:13}],
 toString(){reads++;return 'selected'}}
Object.assign(globalThis,{document:{visibilityState:'visible',elementFromPoint:()=>el},location:{protocol:'https:'},
 Node:{TEXT_NODE:3},window:{getSelection:()=>({rangeCount:1,getRangeAt:()=>range})},innerWidth:800,innerHeight:600})
assert.equal(selection(),'selected')
for(const [obj,k,v] of [[document,'visibilityState','hidden'],[document,'activeElement',{closest:()=>true}],
 [el,'closest',()=>true],[el,'checkVisibility',()=>false],[range,'endOffset',4000],[range,'endContainer',{}],[document,'elementFromPoint',()=>null]]){
 const old=obj[k];obj[k]=v;assert.equal(selection(),null);obj[k]=old
}
assert.equal(reads,1)
const markers=['pw_XYZ','489301','bank_776655','+12025550123','private_Z','https://example.invalid/canary','transcript_X']
const events=[]
for(const name of ['fetch','XMLHttpRequest','WebSocket','indexedDB','localStorage','console']){
 Object.defineProperty(globalThis,name,{configurable:true,get(){events.push(name);throw Error()}})
}
const ui={}
document.querySelector=id=>ui[id]??={dataset:{}}
let failing=false
globalThis.chrome={tabs:{query:async()=>[{id:1}]},scripting:{executeScript:async()=>{
 if(failing) throw Error(markers[0])
 return [{result:markers.join(' ')}]
}}}
await import('../apps/browser-extension/popup.js')
for(failing of [false,true]){
 await ui['#scan'].onclick()
 assert.equal(ui['#status'].textContent,failing?'Check unavailable':'Unverified')
 assert(!markers.some(m=>JSON.stringify(ui).includes(m)))
 ui['#reset'].onclick()
 assert.equal(ui['#status'].textContent,'Ready')
}
assert.deepEqual(events,[])
let counts={},times=[]
for(const line of read('tests/cases.tsv').trim().split('\n')){
 const [truth,,s]=line.split('\t')
 const key=truth+' -> '+review(s).status
 counts[key]=(counts[key]??0)+1
 for(let i=0;i<50;i++){
   const t=performance.now()
   review(s)
   times.push(performance.now()-t)
 }
}
times.sort((a,b)=>a-b)
process.stdout.write(JSON.stringify({vectors:vectors.length,deniedBeforeRead:7,observedSinkAccess:events,counts,
 p50_95_99_ms:[.5,.95,.99].map(q=>times[Math.ceil(q*times.length)-1]),nodePeakKiB:process.resourceUsage().maxRSS},null,2)+'\n')
