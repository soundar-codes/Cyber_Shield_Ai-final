import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { inspectUrl, sha256Hex } from '../apps/browser-extension/context.js'
import { review } from '../apps/browser-extension/detect.js'
import { createThreatFeed } from '../packages/threat-intelligence/feed.js'

// 1. SHA-256 parity
for (const s of ['', 'https://evil.invalid/phish', 'paypa1-secure.com']) {
  assert.equal(sha256Hex(s), createHash('sha256').update(s).digest('hex'))
}

// 2. URL intelligence checks
const knownHash = sha256Hex('https://evil-campaign.invalid/claim')
const hashes = new Set([knownHash])
assert.equal(inspectUrl('https://evil-campaign.invalid/claim', hashes).risk, 'high')
assert.equal(inspectUrl('https://example.org/docs', hashes).risk, 'unknown') // never 'safe' by absence
assert.equal(inspectUrl('https://paypa1-secure.com/login').risk, 'high')
assert.equal(inspectUrl('https://sbi-kyc-update.xyz/verify').risk, 'high')
assert.equal(inspectUrl('https://xn--pypal-4ve.com/').risk, 'high')
assert.equal(inspectUrl('https://bit.ly/3abc').risk, 'suspicious')
assert.equal(inspectUrl('https://good.example/go?redirect=https://evil.invalid/steal').risk, 'suspicious')
assert.equal(inspectUrl('http://198.51.100.12/login').risk, 'suspicious')
assert.equal(inspectUrl('https://example.invalid/update.apk').risk, 'high')

// 3. Combined message + link review
assert.equal(review('Check this link', undefined, { links: ['https://paypa1-secure.com/login'] }).status, 'SUSPICIOUS')
assert.equal(review('Visit https://evil-campaign.invalid/claim', undefined, { threatHashes: hashes }).status, 'SUSPICIOUS')

// 4. Signed threat-feed refresh, rate-limit backoff, expiry, and offline fallback
const { privateKey, publicKey } = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
const pins = new Map([['lab', publicKey]])
async function makeSigned(list, version, issued = 100, expires = 200) {
  const asset = JSON.stringify([...list].sort())
  const m = { format: 1, channel: 'staging', key: 'lab', version, issued, expires, sha256: createHash('sha256').update(asset).digest('hex') }
  const sig = Buffer.from(await crypto.subtle.sign('Ed25519', privateKey, Buffer.from(JSON.stringify(m)))).toString('hex')
  return { ok: true, status: 200, manifest: JSON.stringify({ ...m, signature: sig }), asset }
}

let mode = 'ok'
const feed = createThreatFeed({
  pins,
  fetchFeed: async () => {
    if (mode === '429') return { ok: false, status: 429, retryAfterSeconds: 60 }
    if (mode === 'fail') throw new Error('network down')
    return makeSigned([knownHash], 1, 100, 200)
  }
})

const s1 = await feed.refresh(110_000)
assert.equal(s1.state, 'fresh')
assert.equal(s1.version, 1)
assert.equal(feed.lookup(knownHash, 110_000), 'matched')
assert.equal(feed.lookup(sha256Hex('https://unknown.invalid/'), 110_000), 'unknown')

mode = '429'
const s2 = await feed.refresh(120_000)
assert.equal(s2.failures, 1)
assert.ok(s2.nextRetryAt >= 180_000)
assert.equal(feed.lookup(knownHash, 120_000), 'matched') // offline/cached fallback preserved

const s3 = feed.status(250_000, false)
assert.equal(s3.state, 'stale')
assert.equal(feed.lookup(knownHash, 250_000), 'matched_stale')
assert.equal(feed.status(250_000, true).state, 'offline_cached')

console.log('Threat intelligence URL engine, hash parity, backoff, and offline fallback passed')
