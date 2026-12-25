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
  const label = host.split('.')[0] || host
  for (const eco of store.getEcosystems()) {
    const aliases = eco.aliases || []
    if (aliases.some(a => host.includes(a) || label === a)) {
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
