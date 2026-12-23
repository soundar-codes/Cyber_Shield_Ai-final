import {verify} from './verify.js'
// Single-process staging store. No client network. Sequence survives expiry in this instance.
export function channel(trustedPins,initial=0){
 const pins=new Map(trustedPins)
 let high=initial,current=null,previous=null,lastTime=0
 function clock(now){
   if(!Number.isSafeInteger(now)||now<lastTime)throw Error('Clock regression')
   lastTime=now
 }
 async function apply(raw,asset,now,rollback=false){
   clock(now)
   const next=await verify(raw,asset,pins,high,now)
   if(next.version<=high || next.expires<=lastTime)throw Error('Stale update')
   if(rollback && (!previous || JSON.stringify(previous.values)!==asset))throw Error('Not previous data')
   previous=current
   current=next
   high=next.version
   return high
 }
 return Object.freeze({
   install:(r,a,n)=>apply(r,a,n),
   restore:(r,a,n)=>apply(r,a,n,true),
   active(now){clock(now);return current?.expires>now?current:null},
   highest:()=>high
 })
}
