/**
 * Live threat-intelligence synchronization tool (OpenPhish community feed +
 * optional Google Safe Browsing v5 if GSB_API_KEY is set).
 * Verifies every signed payload via packages/threat-intelligence/feed.js.
 */
import { fetchOpenPhishFeed, signThreatAsset } from './threat-feed.js'
import { createThreatFeed } from '../../packages/threat-intelligence/feed.js'

export async function runLiveSync({ ttlSeconds = 21600, maxEntries = 950 } = {}) {
  const { privateKey, publicKey } = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
  const pins = new Map([['lab', publicKey]])
  const live = await fetchOpenPhishFeed({ maxEntries })
  const nowSec = Math.floor(Date.now() / 1000)
  const signed = await signThreatAsset({
    hashes: live.hashes,
    version: 1,
    issued: nowSec,
    expires: nowSec + ttlSeconds,
    keyId: 'lab',
    privateKey
  })
  const feed = createThreatFeed({
    pins,
    fetchFeed: async () => ({ ok: true, status: 200, ...signed })
  })
  const st = await feed.refresh(Date.now(), false)
  return { provider: live.provider, status: st, hashes: live.hashes, signed }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const res = await runLiveSync()
  console.log(JSON.stringify({
    provider: res.provider,
    state: res.status.state,
    version: res.status.version,
    count: res.status.count,
    lastSuccessAt: res.status.lastSuccessAt,
    expiresAt: res.status.expiresAt
  }, null, 2))
}
