import {execFileSync} from 'node:child_process'
import vm from 'node:vm'
import assert from 'node:assert/strict'
import fs from 'node:fs'
const get = name => execFileSync('git',['show','f100e5392eb3af82350801c909f4b43307f3dc90:extension/'+name+'.js'],{encoding:'utf8'})
const bg=get('background'), cs=get('content')
const section=(s,a,b)=>s.slice(s.indexOf(a),b?s.indexOf(b,s.indexOf(a)):undefined)
const probe='synthetic-canary-000'
let requestCount=0, logHit=false
const box=vm.createContext({
 URL, backendStatus:'online', detectionEnabled:true, API_ENDPOINT:'https://example.invalid/detect',
 console:{log:(...args)=>{logHit ||= args.join(' ').includes(probe)},error:()=>{}},
 fetch:async (url,req)=>{
   assert.equal(req.method,'POST')
   assert.equal(JSON.parse(req.body).message,probe)
   requestCount++
   return {ok:true,json:async()=>({risk_level:'safe'})}
 }
},{codeGeneration:{strings:false,wasm:false}})
vm.runInContext([section(cs,'const INSTANT_TRIGGERS','function analyzeMessage('),
 section(cs,'async function analyzeContentSafely','function displayDeepAnalysisResults'),
 section(bg,'async function handleScamCheck')].join('\n'),box,{timeout:1000})
await box.handleScamCheck({text:probe},{},()=>{})
assert.equal(requestCount,1)
assert(logHit)
const url=await box.analyzeContentSafely('https://example.com/about')
assert(url.maliciousIndicators.some(v=>v.includes('.com')))
const rows=fs.readFileSync('tests/cases.tsv','utf8').trim().split('\n').map(x=>x.split('\t')[2])
const out={mockPost:requestCount,excerptLogged:logHit,comFalseIndicator:true}
for(const [key,fn] of Object.entries({instant:box.instantKeywordCheck,fallback:x=>box.fallbackDetection(x).status})){
 const times=[]
 for(let i=0;i<30;i++)for(const x of rows){
   let t=performance.now(); fn(x); times.push(performance.now()-t)
 }
 times.sort((a,b)=>a-b)
 out[key]={pred:rows.map(fn),ms:[.5,.95,.99].map(p=>times[Math.ceil(p*times.length)-1])}
}
out.nodePeakKiB=process.resourceUsage().maxRSS
console.log(JSON.stringify(out))
