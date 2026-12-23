import worker from '../infra/serverless/worker.js'
import assert from 'node:assert/strict'
const url='https://admin.example.invalid/api/status'
const token='Bearer '+'a'.repeat(32)
const events=[]
let id={tenant:'lab',role:'analyst',mfa:true}
let consumed=false
const env={STAGE:'staging',RATE:{allow:()=>true},IDENTITY:{consume:()=>{
 if(consumed)return null
 consumed=true
 return id
}},AUDIT:{record:v=>{events.push(v);return true}}}
const run=(path=url,headers={Authorization:token},opts={},bindings=env)=>worker.fetch(new Request(path,{headers,...opts}),bindings)
assert.equal((await run(url,{}, {},{})).status,503)
assert.equal((await run(url,{'X-Role':'owner'})).status,401)
assert.equal((await run(url+'?content=synthetic')).status,404)
assert.equal((await run(url,{}, {method:'POST',body:'synthetic'})).status,400)
assert.equal((await run(url,{Origin:'https://bad.invalid'})).status,400)
assert.equal((await run(url,{}, {},{...env,RATE:{allow:()=>false}})).status,429)
for(const patch of [{role:'root'},{mfa:false},{tenant:'other'}]){
 const old=id; id={...id,...patch}; consumed=false
 assert.equal((await run()).status,403)
 id=old
}
consumed=false
assert.deepEqual(await (await run()).json(),{release:'blocked',telemetry:false,channel:'staging'})
assert.equal((await run()).status,403)
assert.deepEqual(events,[{action:'status.read',role:'analyst'}])
console.log('Read-only API contract passed with mock bindings')
