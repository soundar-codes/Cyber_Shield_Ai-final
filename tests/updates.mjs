import {verify} from '../packages/threat-intelligence/verify.js'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
const {privateKey,publicKey}=await crypto.subtle.generateKey('Ed25519',false,['sign','verify'])
const pins=new Map([['lab',publicKey]])
async function sign(asset,patch={}){
 const m={format:1,channel:'staging',key:'lab',version:4,issued:90,expires:110,
  sha256:createHash('sha256').update(asset).digest('hex'),...patch}
 const bytes=await crypto.subtle.sign('Ed25519',privateKey,Buffer.from(JSON.stringify(m)))
 return JSON.stringify({...m,signature:Buffer.from(bytes).toString('hex')})
}
const data=JSON.stringify(['a'.repeat(64)])
const raw=await sign(data)
const run=(m=raw,a=data,p=pins,h=3,t=100)=>verify(m,a,p,h,t)
assert.equal((await run()).version,4)
for(const args of [[raw,'[]'],[raw.replace('"version":4','"version":5')],[raw,data,new Map()],
 [raw,data,pins,4],[raw,data,pins,3,110],[raw,data,pins,3,89],[raw+' '],
 [await sign(data,{channel:'prod'})],[await sign(data,{command:'x'})],[raw,'a'.repeat(65537)]]){
 await assert.rejects(run(...args))
}
for (const a of ['["script"]','{"command":1}',JSON.stringify(['a'.repeat(64),'a'.repeat(64)])])
 await assert.rejects(run(await sign(a),a))
console.log('Verified one staging fixture and rejected 13 invalid updates')
import {channel} from '../packages/threat-intelligence/channel.js'
const c=channel(pins,3)
await c.install(raw,data,100)
await c.install(await sign('[]',{version:5}),'[]',101)
await assert.rejects(c.restore(raw,data,102))
await assert.rejects(c.restore(await sign('[]',{version:6}),'[]',102))
assert.equal(c.active(102).version,5)
await c.restore(await sign(data,{version:6}),data,103)
assert.equal(c.active(104).values[0],'a'.repeat(64))
assert.equal(c.active(110),null)
assert.throws(()=>c.active(109))
assert.equal(c.highest(),6)
console.log('Staging rollback, expiry and clock checks passed')
