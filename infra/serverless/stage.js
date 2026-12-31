import {identity} from './identity.js'
import worker from './worker.js'
// All calls must share one authoritative SQL service. No browser or mobile event endpoint.
export function stage(db,pins,issuer,clock=()=>Math.floor(Date.now()/1000)){
 const sql=(s,...params)=>db.prepare(s).bind(...params).run()
 const nonceStore={async insertOnce(nonce,exp,principal,role){
   const now=clock()
   if(!Number.isSafeInteger(now)||now>=exp)return false
   await sql('DELETE FROM used_ticket WHERE expires<=?',now)
   const result=await sql('INSERT OR IGNORE INTO used_ticket(nonce,expires) SELECT ?,? FROM admins WHERE principal=? AND role=? AND active=1',nonce,exp,principal,role)
   return result.meta.changes===1
 }}
 const bindings={
   STAGE:'staging',
   IDENTITY:identity({pins,issuer,nonceStore,clock,requirePrincipal:true}),
   RATE:{async allow(action){
     if(action!=='status')return false
     const bucket=Math.floor(clock()/60)
     await sql('DELETE FROM quota WHERE bucket<?',bucket-1)
     const r=await sql('INSERT INTO quota(bucket,hits) VALUES(?,1) ON CONFLICT(bucket) DO UPDATE SET hits=hits+1 WHERE hits<60',bucket)
     return r.meta.changes===1
   }},
   AUDIT:{async record({action,role}){
      const day=Math.floor(clock()/86400)
      await sql('DELETE FROM audit WHERE day<=?',day-30)
      const r=await sql('INSERT INTO audit(day,role,action) VALUES(?,?,?)',day,role,action)
      return r.meta.changes===1
   }}
 }
 return req=>worker.fetch(req,bindings)
}
