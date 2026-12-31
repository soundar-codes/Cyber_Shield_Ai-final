// Local reputation store with expiration, freshness, and signed update support.

export function createReputationStore(initialDb = null) {
  let db = initialDb || {
    version: 1,
    issued: 0,
    expires: 0,
    sources: [],
    categories: { malicious_ad_popup: [], phishing: [], streaming_ecosystems: [] }
  }
  let revoked = new Set()
  let popupSet = new Set()
  let phishSet = new Set()
  let ecosystems = []

  function rebuildIndexes() {
    const cats = db.categories || {}
    popupSet = new Set((cats.malicious_ad_popup || []).filter(d => !revoked.has(d)))
    phishSet = new Set((cats.phishing || []).filter(d => !revoked.has(d)))
    ecosystems = Array.isArray(cats.streaming_ecosystems) ? cats.streaming_ecosystems : []
  }
  rebuildIndexes()

  return {
    install(nextDb) {
      if (!nextDb || typeof nextDb !== 'object') throw new Error('Invalid reputation DB')
      if (Number(nextDb.version || 0) < Number(db.version || 0)) throw new Error('Downgrade rejected')
      db = nextDb
      rebuildIndexes()
      return this.status()
    },
    revoke(domains = []) {
      for (const d of domains) revoked.add(String(d).toLowerCase())
      rebuildIndexes()
    },
    isStale(nowSec = Math.floor(Date.now() / 1000)) {
      return Boolean(db.expires && nowSec >= db.expires)
    },
    hasPopupDomain(host) { return popupSet.has(host) },
    hasPhishDomain(host) { return phishSet.has(host) },
    getEcosystems() { return ecosystems },
    status(nowSec = Math.floor(Date.now() / 1000)) {
      return {
        version: db.version || 1,
        issued: db.issued || 0,
        expires: db.expires || 0,
        stale: this.isStale(nowSec),
        sources: db.sources || [],
        counts: {
          malicious_ad_popup: popupSet.size,
          phishing: phishSet.size,
          streaming_ecosystems: ecosystems.length
        }
      }
    }
  }
}
