import {AutoTokenizer,env} from './transformers.min.js'
import * as ort from './ort.wasm.min.mjs'
env.allowRemoteModels=false
env.allowLocalModels=true
env.localModelPath='/'
env.useBrowserCache=false
ort.env.wasm.numThreads=1
ort.env.wasm.wasmPaths=location.origin+'/'
const clean=x=>x.normalize('NFKC').replace(/https?:\/\/\S+|www\.\S+|\S+@\S+|\b\w+[.](?:in|com|org|net|xyz)\S*/gi,' link ').replace(/\p{Nd}+(?:[ -]\p{Nd}+)*/gu,' number ').trim().replace(/\s+/gu,' ')
window.setup=async precision=>{
 const start=performance.now()
 const tok=await AutoTokenizer.from_pretrained('model',{local_files_only:true})
 const vectors=await (await fetch('/vectors.json')).json()
 const session=await ort.InferenceSession.create('/'+precision+'.onnx',{executionProviders:['wasm']})
 const elapsed=performance.now()-start
 window.bench=async()=>{
   const delta=[],times=[]
   let flips=0,lag=0,last=performance.now()
   const timer=setInterval(()=>{const t=performance.now();lag=Math.max(lag,t-last-10);last=t},10)
   for(let round=0;round<4;round++)for(const v of vectors){
     const t=performance.now()
     const s=clean(v.text)
     const batch=tok(s,{truncation:false})
     if(batch.input_ids.data.length>96){
       // BERT-style inputs retain the final separator after right truncation.
       for(const k of session.inputNames){
         const raw=batch[k].data,short=raw.slice(0,96)
         short[95]=raw[raw.length-1]
         batch[k]={data:short,dims:[1,96]}
       }
     }
     const ids=Array.from(batch.input_ids.data,Number)
     if(s!==v.clean||JSON.stringify(ids)!==JSON.stringify(v.ids))throw Error('token mismatch '+vectors.indexOf(v))
     const inputs={}
     for(const k of session.inputNames)inputs[k]=new ort.Tensor('int64',batch[k].data,batch[k].dims)
     const score=(await session.run(inputs)).score.data[0]
     if((score>=.5)!==(v.fp>=.5))flips++
     delta.push(Math.abs(score-v[precision+'_ort']))
     times.push(performance.now()-t)
     await new Promise(r=>setTimeout(r,15))
   }
   clearInterval(timer)
   const first=times.shift()
   times.sort((a,b)=>a-b)
   await session.release()
   return {flips,loadMs:elapsed,firstMs:first,warmP50:times[15],warmP95:times[29],maxTimerDriftMs:lag,delta:Math.max(...delta),vectors:vectors.length}
 }
}
