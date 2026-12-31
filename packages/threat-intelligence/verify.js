// Staging experiment only. Pinned keys and high-water mark supplied by trusted host.
const utf8 = new TextEncoder()
const hashPattern = /^[0-9a-f]{64}$/
function check(ok) { if (!ok) throw new Error('Rejected update') }
export async function verify(raw,asset,pins,highest,now) {
  check(typeof raw==='string' && raw.length<=1024 && typeof asset==='string' && asset.length<=65536)
  check([highest,now].every(v=>Number.isSafeInteger(v)&&v>=0))
  const {key,version,issued,expires,sha256,signature}=JSON.parse(raw)
  check(typeof key==='string' && /^[a-z0-9-]{1,32}$/.test(key) && pins.has(key))
  check([version,issued,expires].every(Number.isSafeInteger) && version>highest &&
    issued>=0 && issued<=now && now<expires && expires-issued<=604800)
  check(typeof sha256==='string' && hashPattern.test(sha256))
  check(typeof signature==='string' && /^[0-9a-f]{128}$/.test(signature))
  const manifest={format:1,channel:'staging',key,version,issued,expires,sha256}
  check(raw===JSON.stringify({...manifest,signature}))
  const sig=Uint8Array.from(signature.match(/../g),x=>parseInt(x,16))
  check(await crypto.subtle.verify('Ed25519',pins.get(key),sig,utf8.encode(JSON.stringify(manifest))))
  const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',utf8.encode(asset)))
  check(Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('')===sha256)
  const values=JSON.parse(asset)
  check(Array.isArray(values) && values.length<=950 &&
    values.every((v,i)=>typeof v==='string' && hashPattern.test(v) && (!i || v>values[i-1])) &&
    JSON.stringify(values)===asset)
  return Object.freeze({version,expires,values:Object.freeze(values)})
}
