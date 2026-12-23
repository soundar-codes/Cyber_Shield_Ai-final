// Staging ticket from a private MFA broker. Never accept client-supplied keys or identity headers.
// Domain-specific ES256 JWS, distinct from OAuth access tokens.
const enc=new TextEncoder()
function bytes(s){
 if(!/^[a-zA-Z0-9_-]+$/.test(s))throw Error()
 const raw=atob(s.replaceAll('-','+').replaceAll('_','/'))
 if(btoa(raw).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')!==s)throw Error()
 return Uint8Array.from(raw,x=>x.charCodeAt(0))
}
function parse(s){
 const json=new TextDecoder('utf-8',{fatal:true}).decode(bytes(s))
 const obj=JSON.parse(json)
 if(JSON.stringify(obj)!==json)throw Error()
 return obj
}
export function identity({pins,issuer,nonceStore,requirePrincipal=false,clock=()=>Math.floor(Date.now()/1000)}){
 const keys=new Map(pins)
 if(typeof issuer!=='string'||!issuer.startsWith('https://'))throw Error()
 return {async consume(ticket){
   try{
     if(typeof ticket!=='string'||ticket.length>2048)return null
     const parts=ticket.split('.')
     if(parts.length!==3)return null
     const [a,b,c]=parts
     const h=parse(a)
     if(Object.keys(h).sort().join()!=='alg,kid,typ'||h.alg!=='ES256'||h.typ!=='cs-admin+jwt')return null
     const key=keys.get(h.kid)
     if(!key||key.algorithm.namedCurve!=='P-256'||key.type!=='public')return null
     if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,bytes(c),enc.encode(a+'.'+b)))return null
     const t=parse(b),now=clock()
     if(requirePrincipal && (typeof t.sub!=="string"||!/^[a-z0-9]{24}$/.test(t.sub)))return null
     const schema=requirePrincipal?"aud,exp,iat,iss,jti,mfa,role,sub,tenant":"aud,exp,iat,iss,jti,mfa,role,tenant"
     if(Object.keys(t).sort().join()!==schema||
       t.iss!==issuer||t.aud!=='cybershield-staging-status'||t.tenant!=='lab'||t.mfa!==true||
       !['owner','analyst','support','approver'].includes(t.role)||
       ![t.iat,t.exp,now].every(Number.isSafeInteger)||t.iat>now||t.exp<=now||t.exp-t.iat>60||
       typeof t.jti!=='string'||!/^[A-Za-z0-9_-]{22,64}$/.test(t.jti))return null
     if(await nonceStore.insertOnce(t.jti,t.exp,t.sub,t.role)!==true)return null
     return {role:t.role,tenant:'lab',mfa:true}
   }catch{return null}
 }}
}
// Per-instance budget only. A shared edge quota remains necessary.
export function limiter(clock=()=>Date.now()){
 let start=clock(),requests=0
 return {allow(action){
   const now=clock()
   if(action!=='status'||!Number.isSafeInteger(now)||now<start)return false
   if(now-start>=60000){start=now;requests=0}
   return ++requests<=60
 }}
}
