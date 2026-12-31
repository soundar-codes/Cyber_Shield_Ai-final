// Domain intelligence: normalized hostname, parent-domain, subdomain, and ecosystem lookup.

export function normalizeHost(raw) {
  let h = String(raw || '').trim().toLowerCase()
  if (h.includes('://')) {
    try { h = new URL(h).hostname.toLowerCase() } catch { return '' }
  }
  return h.replace(/\.$/, '')
}

export function hostCandidates(host) {
  const parts = normalizeHost(host).split('.').filter(Boolean)
  const out = []
  for (let i = 0; i <= Math.max(0, parts.length - 2); i++) {
    out.push(parts.slice(i).join('.'))
  }
  return out
}

export function lookupDomainReputation(rawHost, store) {
  const host = normalizeHost(rawHost)
  if (!host || !store) {
    return { host, matched: false, kind: 'uncategorized', category: 'Uncategorized website', source: null, alias: null }
  }
  const cands = hostCandidates(host)
  for (const c of cands) {
    if (store.hasPhishDomain(c)) {
      return { host, matched: true, kind: 'phishing', category: 'Phishing website', source: 'OpenPhish Community Feed', matchedDomain: c }
    }
  }
  for (const c of cands) {
    if (store.hasPopupDomain(c)) {
      return { host, matched: true, kind: 'malicious_ad_popup', category: 'Malicious advertising network', source: 'EasyList / HaGeZi Popup Ads', matchedDomain: c }
    }
  }
  const parts = host.split('.')
  for (const eco of store.getEcosystems()) {
    if (eco.revoked) continue
    const aliases = eco.aliases || []
    const hit = aliases.some(a => {
      const esc = a.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      const re = new RegExp(`(?:^|-)${esc}(?:\\d*(?:-|$))`)
      return parts.some(part => part === a || re.test(part))
    })
    if (hit) {
      return {
        host,
        matched: true,
        kind: 'streaming_ecosystem',
        category: eco.category || 'Suspected unauthorized movie streaming',
        source: eco.source || 'Reviewed local registry',
        alias: eco.brand
      }
    }
  }
  return { host, matched: false, kind: 'uncategorized', category: 'Uncategorized website', source: null }
}
