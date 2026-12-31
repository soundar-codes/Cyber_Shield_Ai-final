import { createHash } from 'node:crypto'

/**
 * Server-side-only threat intelligence client & signed feed builder.
 * API keys (GSB_API_KEY, VT_API_KEY, PHISHTANK_KEY) live strictly in server
 * environment variables and are NEVER bundled into apps/browser-extension.
 */
export const PROVIDERS = Object.freeze({
  openphish: {
    endpoint: 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt',
    auth: 'none',
    license: 'free-noncommercial',
    operational: true
  },
  gsb_v5: {
    endpoint: 'https://safebrowsing.googleapis.com/v5/hashes:search',
    auth: 'env:GSB_API_KEY',
    license: 'noncommercial-api-key-hash-prefix',
    operational: true
  },
  urlhaus: {
    endpoint: 'https://urlhaus.abuse.ch/downloads/text_online/',
    auth: 'retired-410-requires-auth-key',
    license: 'free-noncommercial',
    operational: false
  },
  phishtank: {
    endpoint: 'https://data.phishtank.com/data/online-valid.json',
    auth: 'env:PHISHTANK_KEY',
    license: 'community-rate-limited',
    operational: false
  },
  virustotal: {
    endpoint: 'https://www.virustotal.com/api/v3/urls',
    auth: 'env:VT_API_KEY',
    license: 'noncommercial-4rpm-500rpd',
    operational: false
  },
  webrisk: {
    endpoint: 'https://webrisk.googleapis.com/v1/uris:search',
    auth: 'env:WEBRISK_API_KEY',
    license: 'commercial-billed',
    operational: false
  }
})

const sha256 = s => createHash('sha256').update(s).digest('hex')

export function normalizeFeedUrl(raw) {
  const u = new URL(raw.trim())
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Non-HTTP URL')
  return u.origin.toLowerCase() + u.pathname
}

/**
 * Fetch and SHA-256 hash URLs from OpenPhish public community feed.
 * Never visits or executes any URL in the feed.
 */
export async function fetchOpenPhishFeed({ fetchImpl = fetch, maxEntries = 950, timeoutMs = 10000 } = {}) {
  const res = await fetchImpl(PROVIDERS.openphish.endpoint, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: { 'user-agent': 'CyberShield-AI-Research-Lab/0.7' }
  })
  if (!res.ok) throw new Error(`OpenPhish HTTP ${res.status}`)
  const text = await res.text()
  const set = new Set()
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    try {
      set.add(sha256(normalizeFeedUrl(trimmed)))
    } catch {}
    if (set.size >= maxEntries) break
  }
  const hashes = [...set].sort()
  return { provider: 'openphish', hashes, fetchedAt: Date.now() }
}

/**
 * Query Google Safe Browsing v5 using 4-byte SHA-256 hash prefixes only.
 * Never sends raw URLs or private messages.
 */
export async function querySafeBrowsingV5(urls, apiKey = process.env.GSB_API_KEY, fetchImpl = fetch) {
  if (!apiKey) throw new Error('GSB_API_KEY not configured')
  const prefixes = new Set()
  const fullByUrl = new Map()
  for (const raw of urls) {
    const digest = createHash('sha256').update(normalizeFeedUrl(raw)).digest()
    fullByUrl.set(raw, digest.toString('hex'))
    prefixes.add(digest.subarray(0, 4).toString('base64'))
  }
  const q = new URLSearchParams({ key: apiKey })
  for (const p of prefixes) q.append('hashPrefixes', p)
  const res = await fetchImpl(`${PROVIDERS.gsb_v5.endpoint}?${q.toString()}`, {
    method: 'GET',
    signal: AbortSignal.timeout(10000)
  })
  if (!res.ok) throw new Error(`Safe Browsing v5 HTTP ${res.status}`)
  const data = await res.json()
  const matchedFull = new Set((data.fullHashes || []).map(x => Buffer.from(x.fullHash, 'base64').toString('hex')))
  return {
    provider: 'gsb_v5',
    matches: [...fullByUrl.entries()].filter(([, hex]) => matchedFull.has(hex)).map(([url, hex]) => ({ url, sha256: hex })),
    cacheDuration: data.cacheDuration || null
  }
}

/**
 * Sign a sorted SHA-256 hash list in packages/threat-intelligence/verify.js format.
 */
export async function signThreatAsset({ hashes, version, issued, expires, keyId = 'lab', privateKey }) {
  const sorted = [...new Set(hashes)].sort().slice(0, 950)
  const asset = JSON.stringify(sorted)
  const manifest = {
    format: 1,
    channel: 'staging',
    key: keyId,
    version,
    issued,
    expires,
    sha256: sha256(asset)
  }
  const sig = await crypto.subtle.sign('Ed25519', privateKey, new TextEncoder().encode(JSON.stringify(manifest)))
  return {
    manifest: JSON.stringify({ ...manifest, signature: Buffer.from(sig).toString('hex') }),
    asset
  }
}

export function buildSignedFeedHeaders() {
  return {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'public, max-age=300',
    'x-content-type-options': 'nosniff'
  }
}
