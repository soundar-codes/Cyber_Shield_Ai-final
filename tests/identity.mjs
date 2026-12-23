import {identity,limiter} from '../infra/serverless/identity.js'
import worker from '../infra/serverless/worker.js'
import assert from 'node:assert/strict'
const {publicKey,privateKey}=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
const issuer='https://issuer.invalid'
const used=new Set()
const service=identity({issuer,pins:[['k',publicKey]],clock:()=>200,nonceStore:{insertOnce(k){
 if(used.has(k))return false
 used.add(k)
 return true
}}})
const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url')
async function sign(patch={},header={}){
 const body=enc({typ:'cs-admin+jwt',alg:'ES256',kid:'k',...header})+'.'+enc({
   iss:issuer,aud:'cybershield-staging-status',tenant:'lab',role:'analyst',mfa:true,iat:180,exp:235,jti:'A'.repeat(24),...patch})
 return body+'.'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},privateKey,Buffer.from(body))).toString('base64url')
}
for(const patch of [{mfa:false},{iss:'bad'},{aud:'bad'},{tenant:'other'},{role:'root'},{iat:210},{exp:200},{exp:241},{text:'forbidden'}])assert.equal(await service.consume(await sign(patch)),null)
for(const patch of [{alg:'none'},{kid:'other'},{jku:'bad'},{typ:'JWT'}])assert.equal(await service.consume(await sign({},patch)),null)
const ticket=await sign()
assert.equal(await service.consume(ticket.slice(0,-5)+'aaaaa'),null)
const log=[]
const env={STAGE:'staging',IDENTITY:service,RATE:limiter(),AUDIT:{record:e=>!!log.push(e)}}
const request=()=>worker.fetch(new Request('https://admin.example.invalid/api/status',{headers:{Authorization:'Bearer '+ticket}}),env)
assert.deepEqual((await Promise.all([request(),request()])).map(r=>r.status).sort(),[200,403])
assert.deepEqual(log,[{role:'analyst',action:'status.read'}])
let t=0
const limit=limiter(()=>t)
for(let i=0;i<60;i++)assert(limit.allow('status'))
assert(!limit.allow('status'))
t=60000
assert(limit.allow('status'))
console.log('Signed staging tickets, MFA claim, concurrent replay, audit fields and quota passed')
import {DatabaseSync} from 'node:sqlite'
import {readFileSync,mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {stage} from '../infra/serverless/stage.js'
const dir=mkdtempSync(tmpdir()+'/cs-')
const path=dir+'/staging.sqlite'
function connect(){
 const db=new DatabaseSync(path)
 db.exec(readFileSync('infra/serverless/lab.sql','utf8'))
 const adapter={prepare:s=>({bind:(...args)=>({run:()=>({meta:db.prepare(s).run(...args)})})})}
 const app=stage(adapter,[['k',publicKey]],issuer,()=>200)
 return {db,run:v=>app(new Request('https://admin.example.invalid/api/status',{headers:{Authorization:'Bearer '+v}}))}
}
const sub='x'.repeat(24),first=connect(),second=connect()
const signed=await sign({sub})
assert.equal((await first.run(signed)).status,403)
first.db.prepare("INSERT INTO admins VALUES(?,'analyst',1)").run(sub)
assert.equal((await first.run(await sign({sub,role:'owner'}))).status,403)
assert.equal((await first.run(signed)).status,200)
first.db.close()
assert.equal((await second.run(signed)).status,403)
second.db.exec('UPDATE admins SET active=0')
assert.equal((await second.run(await sign({sub,jti:'B'.repeat(24)}))).status,403)
assert.equal(second.db.prepare('SELECT COUNT(*) n FROM audit').get().n,1)
for(let i=5;i<60;i++)assert.equal((await second.run('bad')).status,401)
assert.equal((await second.run(signed)).status,429)
second.db.close()
rmSync(dir,{recursive:true})
console.log('SQL role revocation, nonce persistence, audit and cross-connection quota passed')
