import { verify } from './verify.js'

/**
 * Privacy-preserving threat intelligence feed manager with signed updates,
 * local caching, expiration, exponential backoff, and offline fallback.
 */
export function createThreatFeed({
  pins,
  fetchFeed,
  storage = null,
  ttlMs = 6 * 3600 * 1000,
  baseBackoffMs = 30 * 1000,
  maxBackoffMs = 6 * 3600 * 1000,
  initialHighest = 0
}) {
  let highest = initialHighest
  let cache = storage?.get?.() ?? null
  let failures = 0
  let nextRetryAt = 0

  async function refresh(nowMs = Date.now(), offlineMode = false) {
    if (offlineMode) return status(nowMs, true)
    if (nowMs < nextRetryAt) return status(nowMs, false)
    try {
      const res = await fetchFeed()
      if (res?.status === 429) {
        const retrySec = Number(res.retryAfterSeconds || 60)
        failures++
        nextRetryAt = nowMs + Math.min(maxBackoffMs, Math.max(1000, retrySec * 1000))
        return status(nowMs, false)
      }
      if (!res || !res.ok) throw new Error(`HTTP ${res?.status ?? 'error'}`)
      const nowSec = Math.floor(nowMs / 1000)
      const verified = await verify(res.manifest, res.asset, pins, highest, nowSec)
      highest = verified.version
      cache = {
        version: verified.version,
        expiresMs: verified.expires * 1000,
        lastSuccessAt: nowMs,
        nextRefreshAt: nowMs + ttlMs,
        hashes: new Set(verified.values)
      }
      failures = 0
      nextRetryAt = 0
      await storage?.set?.({
        version: cache.version,
        expires: cache.expiresMs,
        lastSuccessAt: cache.lastSuccessAt,
        hashes: [...cache.hashes]
      })
      return status(nowMs, false)
    } catch {
      failures++
      const delay = Math.min(maxBackoffMs, baseBackoffMs * (2 ** Math.min(failures - 1, 8)))
      nextRetryAt = nowMs + delay
      return status(nowMs, false)
    }
  }

  function lookup(hashHex, nowMs = Date.now()) {
    if (!cache || !cache.hashes?.has(hashHex)) return 'unknown'
    return cache.expiresMs > nowMs ? 'matched' : 'matched_stale'
  }

  function status(nowMs = Date.now(), offlineMode = false) {
    if (!cache) {
      return {
        state: offlineMode ? 'offline' : (failures ? 'unavailable' : 'empty'),
        version: 0,
        count: 0,
        lastSuccessAt: 0,
        expiresAt: 0,
        nextRetryAt,
        failures
      }
    }
    const fresh = cache.expiresMs > nowMs
    return {
      state: offlineMode ? 'offline_cached' : (fresh ? 'fresh' : 'stale'),
      version: cache.version,
      count: cache.hashes.size,
      lastSuccessAt: cache.lastSuccessAt,
      expiresAt: cache.expiresMs,
      nextRetryAt,
      failures
    }
  }

  return Object.freeze({ refresh, lookup, status })
}
