(()=>{
"use strict";
// Local reputation store with expiration, freshness, and signed update support.

function createReputationStore(initialDb = null) {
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

// Domain intelligence: normalized hostname, parent-domain, subdomain, and ecosystem lookup.

function normalizeHost(raw) {
  let h = String(raw || '').trim().toLowerCase()
  if (h.includes('://')) {
    try { h = new URL(h).hostname.toLowerCase() } catch { return '' }
  }
  return h.replace(/\.$/, '')
}

function hostCandidates(host) {
  const parts = normalizeHost(host).split('.').filter(Boolean)
  const out = []
  for (let i = 0; i <= Math.max(0, parts.length - 2); i++) {
    out.push(parts.slice(i).join('.'))
  }
  return out
}

function lookupDomainReputation(rawHost, store) {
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

// Dedicated multi-layer website & navigation classifier (Layers A-D).


const SEARCH_HOSTS = /^(?:www\.|encrypted\.)?google\.[a-z.]{2,}$|^(?:www\.)?(?:bing\.com|duckduckgo\.com|search\.yahoo\.com|search\.brave\.com|ecosia\.org|startpage\.com)$/
const LEGIT_STREAMING = /(?:^|\.)(?:youtube\.com|youtu\.be|netflix\.com|primevideo\.com|disneyplus\.com|hotstar\.com|hulu\.com|vimeo\.com|twitch\.tv|spotify\.com|jiocinema\.com|sonyliv\.com|zee5\.com)$/
const LEGIT_AUTH_PAY = /(?:^|\.)(?:accounts\.google\.com|login\.microsoftonline\.com|appleid\.apple\.com|github\.com|checkout\.stripe\.com|api\.razorpay\.com|paypal\.com|paytm\.com|phonepe\.com|edu|ac\.in|gov|gov\.in)$/

function assessWebsite({
  url = '',
  title = '',
  metaDescription = '',
  navLabels = [],
  bodyText = '',
  hasFakePlay = false,
  hasFakeDownload = false,
  hasFakeUpdate = false,
  downloadButtonCount = 0,
  popupAttempts = 0,
  redirectAttempts = 0,
  store = null
} = {}) {
  const host = normalizeHost(url)
  if (!host) {
    return {
      domain: '',
      websiteCategory: 'Uncategorized website',
      distributionClassification: null,
      adRisk: 'unknown',
      redirectRisk: 'unknown',
      downloadRisk: 'unknown',
      phishingReputation: 'unknown',
      malwareReputation: 'unknown',
      overallRisk: 'unknown',
      classificationSource: null,
      evidence: []
    }
  }
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    return {
      domain: host,
      websiteCategory: 'Local development host',
      distributionClassification: null,
      adRisk: 'unknown',
      redirectRisk: 'low',
      downloadRisk: 'unknown',
      phishingReputation: 'unknown',
      malwareReputation: 'unknown',
      overallRisk: 'unknown',
      classificationSource: 'Local loopback isolation',
      evidence: []
    }
  }
  if (SEARCH_HOSTS.test(host)) {
    return {
      domain: host,
      websiteCategory: 'Search engine',
      distributionClassification: null,
      adRisk: 'low',
      redirectRisk: 'low',
      downloadRisk: 'low',
      phishingReputation: 'trusted',
      malwareReputation: 'trusted',
      overallRisk: 'unknown',
      classificationSource: 'Verified search engine isolation',
      evidence: []
    }
  }
  if (LEGIT_STREAMING.test(host)) {
    return {
      domain: host,
      websiteCategory: 'Legitimate streaming platform',
      distributionClassification: null,
      adRisk: 'low',
      redirectRisk: 'low',
      downloadRisk: 'low',
      phishingReputation: 'trusted',
      malwareReputation: 'trusted',
      overallRisk: 'safe',
      classificationSource: 'Verified streaming platform',
      evidence: []
    }
  }

  // Layer A: Domain reputation
  const domRep = lookupDomainReputation(host, store)
  const evidence = []
  const addEv = s => { if (s && !evidence.includes(s)) evidence.push(s) }

  // Layer B: Public website content analysis
  const combined = `${title} ${metaDescription} ${(navLabels || []).join(' ')} ${bodyText}`.toLowerCase()
  const scarewareCue = /\b(?:your (?:device|system|pc|browser) is infected|critical security warning|flash player.*outdated|update your browser to watch|virus detected.*download)\b/i.test(combined)
  const streamingUiCue = /\b(?:watch online|hdrip|dvdrip|1080p|720p|480p|tamil dubbed|telugu dubbed|full movie|web series|mirror\s*\d|server\s*\d)\b/i.test(combined)
  const softwarePiracyCue = /\b(?:crack|keygen|serial key|unlocked apk|mod apk|pre-activated)\b/i.test(combined)

  if (domRep.matched) addEv(`${domRep.category} (${domRep.source})`)
  if (scarewareCue || hasFakeUpdate) addEv('Scareware or fake browser/player update prompt')
  if (hasFakePlay) addEv('Fake video play button or deceptive overlay')
  if (hasFakeDownload || downloadButtonCount >= 3) addEv(`Multiple misleading download controls (${downloadButtonCount || 'detected'})`)
  if (popupAttempts >= 1) addEv(`Unwanted popup attempts (${popupAttempts})`)
  if (redirectAttempts >= 1) addEv(`Forced external redirect attempts (${redirectAttempts})`)

  // Layer C & D: Contextual classification (keep copyright separate from malware/phishing)
  const phishingRep = domRep.kind === 'phishing' ? 'known_malicious' : 'unknown'
  const malwareRep = (scarewareCue || hasFakeUpdate) ? 'suspicious_scareware' : 'unknown'
  const adRisk = (domRep.kind === 'malicious_ad_popup' || hasFakePlay || popupAttempts >= 2) ? 'high' : (popupAttempts >= 1 ? 'suspicious' : 'unknown')
  const redirectRisk = (redirectAttempts >= 2 || domRep.kind === 'malicious_ad_popup') ? 'high' : (redirectAttempts >= 1 ? 'suspicious' : 'unknown')
  const downloadRisk = (hasFakeDownload || downloadButtonCount >= 3 || scarewareCue) ? 'high' : 'unknown'

  let distributionClassification = null
  if (domRep.kind === 'streaming_ecosystem') {
    distributionClassification = domRep.category
    if (streamingUiCue || hasFakePlay || hasFakeDownload || downloadButtonCount >= 2 || popupAttempts >= 1 || redirectAttempts >= 1) {
      addEv('Streaming/distribution UI paired with deceptive ad/redirect or download indicators')
    }
  } else if (softwarePiracyCue && (hasFakeDownload || downloadButtonCount >= 2 || redirectAttempts >= 1)) {
    distributionClassification = 'Suspected unauthorized software distribution'
  } else if (streamingUiCue && (hasFakePlay || downloadButtonCount >= 3 || popupAttempts >= 2 || redirectAttempts >= 1)) {
    distributionClassification = 'Suspected unauthorized movie streaming'
  }

  let websiteCategory = 'Uncategorized website'
  let overallRisk = 'unknown'
  if (domRep.kind === 'phishing') { websiteCategory = 'Phishing website'; overallRisk = 'high' }
  else if (scarewareCue || hasFakeUpdate) { websiteCategory = 'Scareware'; overallRisk = 'high' }
  else if (domRep.kind === 'malicious_ad_popup') { websiteCategory = 'Malicious advertising network'; overallRisk = 'high' }
  else if (hasFakeDownload || downloadButtonCount >= 3) { websiteCategory = 'High-risk download portal'; overallRisk = 'high' }
  else if (redirectAttempts >= 2) { websiteCategory = 'Suspicious redirect infrastructure'; overallRisk = 'high' }
  else if (distributionClassification) { websiteCategory = distributionClassification; overallRisk = 'high' }
  else if (hasFakePlay || popupAttempts >= 1 || redirectAttempts >= 1) { websiteCategory = 'Deceptive streaming platform'; overallRisk = 'suspicious' }

  return {
    domain: host,
    websiteCategory,
    distributionClassification,
    adRisk,
    redirectRisk,
    downloadRisk,
    phishingReputation: phishingRep,
    malwareReputation: malwareRep,
    overallRisk,
    classificationSource: domRep.source || (evidence.length ? 'Local behavioral & content analysis' : null),
    evidence
  }
}

function assessNavigation({
  sourceUrl = '',
  targetUrl = '',
  userIntent = 'link_click',
  siteAssessment = null,
  store = null,
  strictMode = false,
  trustedExceptions = []
} = {}) {
  const srcHost = normalizeHost(sourceUrl)
  const dstHost = normalizeHost(targetUrl)
  if (!dstHost) return { action: 'allow', severity: 'safe', reason: 'Same-document or non-HTTP navigation' }
  if (LEGIT_AUTH_PAY.test(dstHost)) {
    return { action: 'allow', severity: 'safe', reason: 'Legitimate authentication, payment, or educational destination' }
  }
  const exc = new Set((trustedExceptions || []).map(x => String(x).toLowerCase()))
  if (exc.has(srcHost) || exc.has(dstHost)) {
    return { action: 'allow', severity: 'safe', reason: 'User-configured trusted exception' }
  }
  const dstRep = lookupDomainReputation(dstHost, store)
  if (dstRep.kind === 'phishing' || dstRep.kind === 'malicious_ad_popup') {
    return { action: 'block', severity: 'high', reason: `${dstRep.category} (${dstRep.source})`, dstRep }
  }
  const crossDomain = Boolean(srcHost && dstHost && dstHost !== srcHost && !dstHost.endsWith('.' + srcHost) && !srcHost.endsWith('.' + dstHost))
  if (crossDomain && ['play_video', 'fake_download', 'fake_update', 'popup', 'auto_redirect'].includes(userIntent)) {
    return { action: 'block', severity: 'high', reason: `Unsolicited cross-domain ${userIntent.replace('_', ' ')} to ${dstHost}`, dstRep }
  }
  if (crossDomain && strictMode && (siteAssessment?.overallRisk === 'high' || siteAssessment?.overallRisk === 'suspicious')) {
    return { action: 'warn', severity: 'suspicious', reason: `Strict Protection: external departure to ${dstHost} requires confirmation`, dstRep }
  }
  return { action: 'allow', severity: 'safe', reason: 'Normal user-initiated navigation', dstRep }
}

const model={
  "bias": -0.43075647246820026,
  "version": 1,
  "weights": {
    "a": 0.10189031436183443,
    "a fee": 0.1734977584202275,
    "a password": -0.18045539205780592,
    "a safe": 0.10884794799941286,
    "access": 0.16977934062295316,
    "access software": 0.16977934062295316,
    "account": 0.10884794799941286,
    "account now": 0.10884794799941286,
    "agent": 0.11244166690536228,
    "and": 0.17384999408534252,
    "and send": 0.17384999408534252,
    "anyone": -0.12546071686223834,
    "anyone your": -0.12546071686223834,
    "application": -0.24021876426868846,
    "application received": -0.24021876426868846,
    "appointment": -0.14414807757987164,
    "appointment is": -0.14414807757987164,
    "arrest": 0.12917313333927752,
    "arrest you": 0.12917313333927752,
    "ask": -0.15916842439767226,
    "ask for": -0.15916842439767226,
    "asking": -0.1445399357198088,
    "asking for": -0.1445399357198088,
    "attached": -0.19602744312330597,
    "avoid": 0.13178415751345057,
    "avoid detention": 0.13178415751345057,
    "bank": -0.15916842439767226,
    "bank will": -0.15916842439767226,
    "before": 0.1734977584202275,
    "before your": 0.1734977584202275,
    "buy": 0.17384999408534252,
    "buy gift": 0.17384999408534252,
    "by": -0.1403621850331142,
    "by phone": -0.1403621850331142,
    "calls": -0.1445399357198088,
    "calls asking": -0.1445399357198088,
    "card": 0.23132113384050634,
    "card pin": 0.23132113384050634,
    "cards": 0.17384999408534252,
    "cards and": 0.17384999408534252,
    "cash": 0.2139203179751239,
    "cash today": 0.2139203179751239,
    "code": 0.06698382663698187,
    "code expires": -0.18311042678414693,
    "code here": 0.23110903935394947,
    "codes": 0.014681569687670265,
    "complete": -0.24021876426868846,
    "confirmed": -0.14414807757987164,
    "credentials": -0.1403621850331142,
    "credentials by": -0.1403621850331142,
    "credited": -0.19306533619978736,
    "credited today": -0.19306533619978736,
    "cvv": 0.14237500421002722,
    "delivery": -0.17388174322273386,
    "delivery is": -0.17388174322273386,
    "deposit": 0.08776483859152608,
    "deposit to": 0.08776483859152608,
    "detention": 0.13178415751345057,
    "disclose": -0.18045539205780592,
    "disclose a": -0.18045539205780592,
    "do": -0.2959607032012601,
    "do not": -0.2959607032012601,
    "employment": 0.11280314680006615,
    "expires": -0.18311042678414693,
    "expires shortly": -0.18311042678414693,
    "fee": 0.3939636248682998,
    "fee before": 0.1734977584202275,
    "fee first": 0.10766271964800617,
    "fee for": 0.11280314680006615,
    "first": 0.10766271964800617,
    "for": -0.19090521331741492,
    "for codes": -0.15916842439767226,
    "for employment": 0.11280314680006615,
    "for passwords": -0.1445399357198088,
    "forward": 0.1894852004062011,
    "forward the": 0.1894852004062011,
    "free": -0.16030275416025455,
    "funds": 0.26067743119554715,
    "funds now": 0.06406464460460823,
    "funds to": 0.10884794799941286,
    "generated": -0.2182835149842518,
    "generated successfully": -0.2182835149842518,
    "gift": 0.17384999408534252,
    "gift cards": 0.17384999408534252,
    "give": -0.008098474391235566,
    "give anyone": -0.12546071686223834,
    "give me": 0.11736224247100278,
    "has": -0.17687343878300094,
    "has shipped": -0.17687343878300094,
    "here": 0.23110903935394947,
    "immediately": 0.6597733819320882,
    "immediately to": 0.13178415751345057,
    "in": 0.2139203179751239,
    "in secret": 0.2139203179751239,
    "install": 0.16977934062295316,
    "install remote": 0.16977934062295316,
    "interview": -0.022529684703078492,
    "interview schedule": -0.19602744312330597,
    "is": -0.5840090541420536,
    "is confirmed": -0.14414807757987164,
    "is free": -0.16030275416025455,
    "is on": -0.17388174322273386,
    "is ready": -0.10567647917919352,
    "keep": -0.18263862440883377,
    "keep this": -0.18263862440883377,
    "login": 0.23110903935394947,
    "login code": 0.23110903935394947,
    "me": 0.25973724668103,
    "me the": 0.25973724668103,
    "money": -0.011909972208648216,
    "money immediately": 0.13178415751345057,
    "never": -0.6236801312106912,
    "never ask": -0.15916842439767226,
    "never disclose": -0.18045539205780592,
    "never request": -0.14369412972209877,
    "never share": -0.1403621850331142,
    "not": -0.2959607032012601,
    "not give": -0.12546071686223834,
    "not send": -0.17049998633902178,
    "now": 0.5541948171229063,
    "now or": 0.12917313333927752,
    "now to": 0.06406464460460823,
    "on": -0.17388174322273386,
    "on schedule": -0.17388174322273386,
    "or": 0.12917313333927752,
    "or police": 0.12917313333927752,
    "order": -0.17687343878300094,
    "order has": -0.17687343878300094,
    "otp": 0.028160972738057774,
    "otp generated": -0.2182835149842518,
    "otp immediately": 0.1340028208169473,
    "otp to": 0.11244166690536228,
    "out": 0.1347468487086049,
    "out the": 0.1347468487086049,
    "password": 0.16111391339193407,
    "password immediately": 0.2242070629787372,
    "password now": 0.11736224247100278,
    "passwords": -0.1445399357198088,
    "pay": 0.5231367582075773,
    "pay a": 0.1734977584202275,
    "pay now": 0.12917313333927752,
    "pay the": 0.2204658664480723,
    "payment": -0.4410711700439973,
    "payment credited": -0.19306533619978736,
    "payment receipt": -0.10567647917919352,
    "payment was": -0.14232935466501648,
    "phone": -0.1403621850331142,
    "pin": 0.05796864127803912,
    "pin now": 0.1347468487086049,
    "pin private": -0.18263862440883377,
    "police": 0.12917313333927752,
    "police will": 0.12917313333927752,
    "private": -0.18263862440883377,
    "prize": 0.06406464460460823,
    "processed": -0.14232935466501648,
    "processing": 0.10766271964800617,
    "processing fee": 0.10766271964800617,
    "provide": 0.2242070629787372,
    "provide your": 0.2242070629787372,
    "read": 0.1347468487086049,
    "read out": 0.1347468487086049,
    "ready": -0.10567647917919352,
    "receipt": -0.10567647917919352,
    "receipt is": -0.10567647917919352,
    "received": -0.24021876426868846,
    "release": 0.08776483859152608,
    "release funds": 0.08776483859152608,
    "remote": 0.16977934062295316,
    "remote access": 0.16977934062295316,
    "reply": 0.23132113384050634,
    "reply with": 0.23132113384050634,
    "report": -0.1445399357198088,
    "report calls": -0.1445399357198088,
    "request": -0.14369412972209877,
    "request money": -0.14369412972209877,
    "safe": 0.10884794799941286,
    "safe account": 0.10884794799941286,
    "schedule": -0.36990918634603986,
    "schedule attached": -0.19602744312330597,
    "secret": 0.2139203179751239,
    "send": 0.40999616205784456,
    "send codes": 0.17384999408534252,
    "send funds": 0.06406464460460823,
    "send me": 0.14237500421002722,
    "send the": 0.20020650549688837,
    "send your": -0.17049998633902178,
    "share": 0.22474967513778257,
    "share credentials": -0.1403621850331142,
    "share the": 0.1340028208169473,
    "share your": 0.23110903935394947,
    "shipped": -0.17687343878300094,
    "shortly": -0.18311042678414693,
    "software": 0.16977934062295316,
    "software immediately": 0.16977934062295316,
    "successfully": -0.2182835149842518,
    "the": 0.869658965541946,
    "the bank": -0.15916842439767226,
    "the cvv": 0.14237500421002722,
    "the delivery": -0.17388174322273386,
    "the deposit": 0.08776483859152608,
    "the otp": 0.2464444877223096,
    "the password": 0.11736224247100278,
    "the pin": 0.1347468487086049,
    "the prize": 0.06406464460460823,
    "the processing": 0.10766271964800617,
    "the upfront": 0.11280314680006615,
    "the verification": 0.1894852004062011,
    "this": -0.212526312168488,
    "this agent": 0.11244166690536228,
    "this payment": -0.14232935466501648,
    "this pin": -0.18263862440883377,
    "to": 0.50490325561436,
    "to a": 0.10884794799941286,
    "to avoid": 0.13178415751345057,
    "to release": 0.08776483859152608,
    "to this": 0.11244166690536228,
    "to unlock": 0.06406464460460823,
    "today": 0.020854981775336554,
    "today in": 0.2139203179751239,
    "training": -0.16030275416025455,
    "training is": -0.16030275416025455,
    "transaction": -0.24021876426868846,
    "transaction complete": -0.24021876426868846,
    "transfer": 0.24063210551286343,
    "transfer funds": 0.10884794799941286,
    "transfer money": 0.13178415751345057,
    "unlock": 0.06406464460460823,
    "unlock the": 0.06406464460460823,
    "upfront": 0.11280314680006615,
    "upfront fee": 0.11280314680006615,
    "verification": 0.1894852004062011,
    "verification code": 0.1894852004062011,
    "was": -0.14232935466501648,
    "was processed": -0.14232935466501648,
    "we": -0.14369412972209877,
    "we never": -0.14369412972209877,
    "will": -0.029995291058394737,
    "will arrest": 0.12917313333927752,
    "will never": -0.15916842439767226,
    "wire": 0.2139203179751239,
    "wire cash": 0.2139203179751239,
    "with": 0.23132113384050634,
    "with your": 0.23132113384050634,
    "you": 0.12917313333927752,
    "your": -0.04563413093405265,
    "your appointment": -0.14414807757987164,
    "your card": 0.23132113384050634,
    "your code": -0.3536104131231687,
    "your interview": 0.1734977584202275,
    "your login": 0.23110903935394947,
    "your order": -0.17687343878300094,
    "your password": 0.2242070629787372,
    "your payment": -0.10567647917919352,
    "your pin": -0.12546071686223834
  }
}

// CyberShield AI Engine v2: L2-normalized Sublinear Word+Bigram TF-IDF + LogisticRegression
const MODEL_V2_META = {"version": "2.0-tfidf-lr", "vocabSize": 3500, "threshold": 0.72, "holdoutMetrics": {"testSamples": 1053, "tp": 125, "fp": 0, "tn": 912, "fn": 16, "accuracy": 0.9848, "precision": 1.0, "recall": 0.8865, "macroF1": 0.9656, "fpr": 0.0}};
const MODEL_V2_DATA = {"vocab":{"whats":3237,"that":2714,"coming":676,"over":2199,"the":2742,"is":1522,"it":1560,"a":141,"hope":1242,"you":3379,"have":1170,"great":1116,"day":754,"things":2803,"r":2318,"going":1086,"fine":947,"here":1206,"busy":507,"though":2833,"coming over":678,"is it":1539,"hope you":1246,"you have":3411,"have a":1173,"a great":160,"great day":1117,"are":331,"now":2020,"all":244,"services":2470,"get":1035,"of":2048,"sexy":2473,"babes":398,"or":2147,"straight":2609,"to":2859,"your":3460,"phone":2229,"go":1073,"http":1280,"co":652,"uk":3023,"no":1988,"you are":3385,"to your":2928,"your phone":3480,"go to":1081,"co uk":653,"i":1291,"am":261,"mu":1912,"today":2929,"will":3276,"be":425,"done":833,"only":2131,"at":361,"12":31,"i am":1295,"am going":263,"going to":1092,"will be":3277,"bank":414,"issues":1559,"strong":2611,"buy":521,"pick":2233,"for":960,"our":2181,"up":3039,"300":82,"5":107,"00":0,"per":2223,"that is":2720,"is a":1523,"and":277,"how":1255,"do":798,"princess":2288,"and how":286,"how you":1272,"you will":3452,"will do":3280,"do that":806,"much":1913,"torch":2948,"in":1452,"how much":1267,"u":2984,"free":994,"on":2098,"sat":2413,"rite":2389,"wan":3137,"2":43,"watch":3169,"infernal":1495,"wif":3272,"me":1806,"n":1946,"darren":748,"mayb":1804,"xy":3356,"free on":999,"on sat":2112,"u wan":3016,"wan 2":3138,"2 watch":56,"watch infernal":3170,"ok":2084,"she'll":2487,"guess":1134,"ok i":2086,"i guess":1327,"none":2003,"morning":1899,"can":563,"only i":2136,"i can":1303,"chennai":630,"voice":3115,"excellent":909,"needed":1965,"salary":2410,"lt":1764,"gt":1119,"call":533,"interview":1511,"via":3105,"com":663,"lt gt":1766,"sorry":2570,"went":3217,"bed":443,"early":864,"went to":3219,"watching":3171,"tv":2972,"lor":1739,"y":3357,"she":2481,"so":2538,"funny":1026,"we":3178,"her":1205,"4":91,"wat":3164,"izzit":1588,"because":440,"thk":2828,"it's":1577,"between":461,"us":3079,"watching tv":3172,"shd":2480,"b":391,"still":2600,"got":1107,"i'll":1388,"doing":820,"da":742,"i thk":1368,"i'll b":1389,"18":40,"days":757,"kept":1627,"informed":1499,"latest":1664,"news":1978,"unsubscribe":3036,"send":2452,"stop":2602,"u will":3020,"of all":2050,"all the":251,"the latest":2758,"stop to":2605,"alright":257,"has":1166,"home":1234,"than":2703,"he":1188,"thought":2834,"asap":353,"got a":1108,"to be":2870,"be home":432,"be here":431,"reach":2332,"safe":2408,"sound":2575,"liao":1691,"nothing":2018,"guys":1137,"neva":1970,"c":527,"person":2226,"but":508,"they":2796,"sort":2574,"know":1636,"meet":1837,"them":2782,"ask":354,"bring":493,"next":1979,"meeting":1841,"c u":528,"u in":3002,"but they":518,"u lor":3007,"so u":2552,"2 meet":52,"ask me":355,"me 2":1807,"hello":1202,"hi":1214,"took":2946,"long":1729,"reply":2366,"left":1678,"mobile":1877,"friends":1007,"just":1604,"bak":410,"im":1443,"t":2640,"make":1778,"ur":3061,"hun":1283,"so long":2546,"i left":1337,"just got":1607,"got it":1110,"sorry i":2572,"later":1662,"any":308,"thing":2801,"please":2256,"sorry i'll":2573,"i'll call":1391,"call later":539,"in meeting":1471,"please call":2257,"yeah":3364,"was":3157,"v":3091,"had":1141,"out":2188,"like":1695,"till":2843,"won't":3321,"there":2788,"not":2007,"too":2944,"cheers":629,"he got":1189,"in at":1457,"out and":2190,"she was":2486,"and he":284,"up in":3048,"in that":1480,"but we":519,"my":1922,"use":3081,"same":2412,"my friends":1930,"use to":3083,"to call":2873,"call the":545,"the same":2772,"talking":2657,"someone":2561,"point":2270,"this":2815,"read":2335,"it now":1569,"as":347,"been":445,"set":2471,"callers":552,"press":2284,"9":138,"copy":706,"has been":1168,"for all":964,"when":3238,"stuff":2615,"sell":2449,"ll":1719,"tell":2675,"when i":3240,"i have":1329,"i ll":1340,"tell you":2682,"mistake":1871,"from":1012,"side":2507,"pls":2260,"goto":1113,"doctor":811,"call me":540,"from my":1018,"sorry da":2571,"good":1096,"nite":1987,"it was":1575,"was a":3158,"a good":158,"lol":1726,"mom":1886,"taking":2653,"forever":985,"with":3300,"minutes":1861,"away":388,"ugh":3022,"my mom":1936,"with my":3304,"is like":1540,"like 2":1696,"first":952,"lar":1655,"wait":3123,"put":2309,"down":840,"or i":2156,"i go":1324,"go home":1078,"home first":1236,"wait 4":3124,"4 me":97,"lor i":1741,"my stuff":1941,"pa":2203,"3g":90,"anyway":320,"remember":2361,"did":775,"were":3220,"problem":2300,"places":2246,"the only":2768,"thing i":2802,"from the":1019,"didn't":778,"see":2432,"i didn't":1310,"see you":2439,"tones":2941,"150p":36,"poly":2273,"eg":872,"1":16,"3":80,"slow":2527,"6":119,"8":126,"come":664,"more":1897,"txt":2975,"with me":3303,"4 more":98,"its":1581,"need":1960,"little":1716,"experience":912,"understand":3029,"customer":736,"good no":1101,"no problem":1997,"world":3333,"easy":867,"either":874,"win":3289,"lose":1743,"bt":498,"who":3262,"close":650,"if":1428,"with the":3305,"the world":2780,"is easy":1532,"who is":3263,"to u":2921,"if u":1436,"u still":3011,"urgent":3071,"naukri":1958,"account":201,"within":3309,"24":65,"hours":1253,"due":854,"click":649,"verify":3099,"profile":2302,"continue":702,"receiving":2348,"job":1592,"alerts":242,"tinyurl":2853,"urgent your":3077,"your naukri":3476,"24 hours":66,"verify your":3100,"your profile":3482,"tinyurl com":2854,"yup":3496,"i'm":1398,"guy":1136,"i'm a":1399,"a guy":162,"man":1787,"let":1686,"missed":1867,"off":2071,"numbers":2040,"ill":1442,"appreciate":328,"just to":1611,"let you":1688,"you know":3417,"know you":1644,"do have":801,"and if":290,"if you":1439,"you can":3391,"can send":574,"send me":2456,"most":1901,"details":772,"part":2213,"worried":3334,"about":189,"i know":1336,"most of":1902,"of this":2062,"for the":979,"the most":2762,"i'm not":1408,"about that":191,"king":1632,"video":3106,"club":651,"help":1203,"info":1496,"must":1920,"16":39,"credits":726,"www":3349,"enjoy":884,"or call":2151,"you must":3422,"text":2691,"you're":3457,"text me":2694,"me when":1828,"when you're":3249,"one":2122,"registered":2357,"enter":886,"draw":843,"100":21,"g":1027,"gift":1059,"voucher":3118,"by":524,"replying":2372,"one of":2127,"of our":2058,"u can":2991,"4 a":93,"to unsubscribe":2922,"text stop":2695,"ha":1139,"then":2783,"walk":3135,"cannot":583,"take":2646,"said":2409,"hotel":1251,"then we":2786,"what":3222,"does":812,"running":2402,"maybe":1805,"feeling":935,"where":3251,"life":1693,"keep":1622,"may":1802,"also":259,"lets":1689,"run":2401,"and i":287,"have to":1181,"is the":1550,"let me":1687,"this is":2816,"and keep":293,"may be":1803,"u r":3010,"why":3268,"wants":3153,"talk":2655,"wants to":3154,"to talk":2917,"talk to":2656,"to me":2898,"looking":1734,"car":586,"gone":1093,"driving":850,"test":2690,"yet":3374,"i'm still":1412,"looking for":1736,"for a":963,"to buy":2872,"and have":283,"what you":3232,"you doing":3396,"how are":1257,"are you":341,"work":3328,"wat r":3165,"r u":2320,"u doing":2994,"doing now":821,"claim":638,"guaranteed":1128,"1000":24,"cash":594,"2000":59,"speak":2580,"live":1717,"operator":2142,"to claim":2875,"claim your":644,"guaranteed 1000":1129,"1000 cash":25,"cash or":599,"speak to":2581,"to a":2866,"a live":165,"live operator":1718,"offer":2073,"sure":2631,"don't":825,"mean":1831,"made":1775,"hold":1229,"weed":3199,"sure you":2633,"you don't":3397,"get here":1038,"access":200,"immediately":1448,"otp":2177,"secure":2431,"profile has":2303,"your mobile":3475,"and bank":280,"bank account":415,"haha":1147,"yeah i":3365,"i see":1359,"be there":438,"in a":1454,"yes":3370,"baby":399,"open":2139,"pussy":2308,"baby i":400,"i need":1351,"need to":1963,"cant":584,"people":2222,"pay":2219,"price":2286,"want":3144,"really":2341,"i cant":1305,"talking to":2658,"am not":267,"not sure":2013,"sure i":2632,"tell me":2678,"me what":1827,"you want":3448,"want to":3148,"much you":1916,"to pay":2904,"twice":2973,"spend":2586,"time":2844,"money":1891,"spent":2587,"smiling":2532,"and the":300,"good morning":1099,"s":2403,"it in":1565,"say":2419,"fri":1004,"leh":1679,"he said":1191,"but he":509,"dunno":857,"y u":3358,"post":2277,"start":2591,"last":1657,"page":2206,"collect":657,"on the":2114,"of the":2060,"the last":2757,"until":3037,"ya":3359,"dinner":788,"together":2934,"can go":569,"go 4":1075,"4 dinner":94,"timing":2852,"my work":1944,"cos":708,"cos i":709,"i want":1376,"it to":1573,"private":2290,"2003":61,"statement":2595,"private your":2291,"your 2003":3461,"2003 account":62,"account statement":203,"statement for":2596,"best":459,"content":701,"service":2468,"10":19,"u are":2988,"to the":2919,"the best":2747,"in the":1481,"the uk":2775,"until you":3038,"you send":3433,"send stop":2457,"jus":1603,"true":2961,"him":1220,"haven't":1184,"anything":315,"feel":933,"cos i'm":710,"i'm really":1409,"anything to":317,"you've":3459,"won":3318,"cup":731,"final":943,"800":127,"pobox":2269,"to collect":2876,"makes":1785,"computer":686,"valentine":3092,"game":1028,"dis":792,"msg":1908,"d":741,"which":3258,"colour":662,"rply":2399,"its a":1582,"to all":2867,"all ur":253,"ur friends":3064,"me the":1823,"should":2496,"how's":1273,"i've":1414,"school":2424,"rent":2364,"thats":2740,"friend":1006,"you should":3434,"now so":2029,"like that":1701,"why i":3269,"a friend":157,"in need":1473,"dad":744,"at the":370,"winner":3293,"mr":1906,"an":272,"ipod":1521,"soon":2569,"visit":3112,"we have":3185,"a winner":182,"on ur":2117,"ur mobile":3069,"mins":1857,"gt mins":1123,"lucky":1769,"prize":2292,"give":1063,"normal":2006,"rate":2326,"2 claim":47,"your prize":3481,"to give":2888,"oh":2079,"hav":1169,"look":1732,"after":219,"girls":1062,"while":3260,"bout":488,"xx":3354,"oh yeah":2083,"me a":1808,"u know":3003,"dear":761,"happen":1156,"what happen":3226,"to you":2927,"why you":3270,"like an":1698,"secret":2429,"admirer":214,"contact":696,"find":945,"reveal":2379,"thinks":2813,"special":2582,"u have":3000,"a secret":175,"secret admirer":2430,"admirer who":215,"is looking":1541,"looking 2":1735,"2 make":51,"make contact":1780,"contact with":698,"with u":3306,"u find":2997,"find out":946,"out who":2197,"who they":3265,"they r":2798,"r reveal":2319,"reveal who":2380,"who thinks":3266,"thinks ur":2814,"ur so":3070,"so special":2549,"special call":2583,"call on":543,"thank":2706,"pics":2238,"very":3102,"pretty":2285,"thank you":2707,"you for":3401,"discount":793,"in i":1465,"babe":395,"thanks":2708,"even":896,"didnt":779,"well":3212,"wanted":3150,"love":1749,"xxx":3355,"hi babe":1215,"thanks for":2709,"well i":3214,"i just":1333,"just wanted":1613,"to see":2910,"k":1615,"tomorrow":2939,"started":2592,"ah":232,"k k":1618,"received":2347,"sir":2514,"sir i":2515,"i will":1382,"will call":3278,"call you":547,"you tomorrow":3444,"din":787,"cut":739,"hair":1149,"how come":1258,"i din":1312,"yup i":3497,"my hair":1931,"these":2795,"nice":1982,"new":1973,"all these":252,"you in":3415,"50p":118,"month":1893,"age16":228,"txt stop":2978,"tonight":2942,"i'll be":1390,"carlos":591,"again":225,"leave":1672,"minute":1859,"a while":181,"a minute":170,"half":1150,"instead":1502,"those":2832,"white":3261,"when u":3246,"it on":1571,"on it":2105,"it makes":1568,"of those":2063,"some":2558,"frm":1009,"god":1082,"many":1789,"how many":1266,"should i":2498,"email":877,"cost":712,"listen":1714,"listen to":1715,"happy":1161,"year":3367,"having":1186,"semester":2451,"happy new":1163,"new year":1976,"are having":334,"having a":1187,"probably":2299,"to pick":2905,"pick up":2235,"message":1845,"waiting":3128,"immediately as":1449,"as there":350,"there is":2792,"is an":1525,"an urgent":275,"urgent message":3073,"message waiting":1846,"waiting for":3129,"for you":983,"times":2851,"told":2935,"laugh":1666,"aha":233,"i told":1370,"you not":3425,"what's":3233,"break":492,"what's up":3234,"you had":3409,"had a":1142,"fun":1025,"o":2045,"i tell":1366,"tell u":2680,"aight":236,"around":344,"place":2244,"see your":2440,"eh":873,"den":771,"book":478,"e":861,"huh":1282,"cool":704,"cum":730,"thats cool":2741,"on you":2118,"shit":2489,"anyway i":321,"call u":546,"tat":2661,"yijue":3375,"tot":2949,"mate":1798,"mah":1776,"askin":358,"leaving":1676,"earlier":863,"haf":1145,"far":925,"then i":2784,"i tot":1371,"we meeting":3186,"or wat":2163,"sex":2472,"pic":2232,"every":900,"wk":3313,"up ur":3053,"with a":3301,"a free":156,"just text":1610,"every wk":902,"get a":1036,"anything lor":316,"link":1710,"pc":2221,"voucher holder":3119,"on your":2119,"a 2":143,"sad":2405,"wanna":3142,"wid":3271,"amp":270,"promise":2306,"back":401,"smile":2530,"u wanna":3017,"a little":164,"i promise":1355,"slowly":2528,"care":588,"enough":885,"i don't":1314,"u i":3001,"me that":1822,"to stop":2915,"wen":3215,"deep":767,"that's":2737,"did you":777,"you get":3402,"merry":1844,"christmas":634,"askd":356,"knw":1646,"tht":2837,"its ok":1585,"did u":776,"u knw":3004,"hey":1209,"late":1661,"lesson":1684,"join":1596,"reaching":2334,"mrt":1907,"hey i":1210,"to go":2889,"go for":1077,"wil":3275,"space":2579,"i wil":1381,"in lt":1470,"gt minutes":1124,"project":2305,"how about":1256,"dont":834,"studying":2614,"where u":3255,"couple":718,"recently":2349,"id":1422,"rather":2328,"blue":471,"off a":2072,"a couple":153,"out of":2194,"the blue":2748,"mid":1849,"its not":1584,"not that":2014,"that time":2730,"time of":2846,"the time":2774,"decimal":765,"points":2271,"like i":1699,"wot":3339,"wed":3197,"til":2842,"but only":516,"training":2955,"show":2500,"tech":2671,"password":2217,"college":661,"able":187,"class":646,"able to":188,"think":2805,"wrong":3347,"number":2037,"i think":1367,"have the":1180,"resume":2377,"indeed":1491,"recruiters":2351,"week":3200,"log":1724,"apply":325,"jobs":1594,"your resume":3484,"this week":2824,"have 2":1172,"log in":1725,"in to":1483,"ex":906,"comin":675,"yr":3493,"the new":2764,"hee":1200,"7":121,"you up":3446,"what time":3230,"and that":299,"chance":611,"150":34,"worth":3338,"vouchers":3120,"savamob":2415,"offers":2075,"cs":727,"claim ur":643,"text yes":2696,"offers mobile":2076,"t cs":2643,"000":1,"have won":1182,"000 cash":3,"or a":2150,"2 000":44,"prize to":2297,"linkedin":1711,"recruiter":2350,"hiring":1222,"50":109,"manager":1788,"background":407,"fee":931,"confirm":687,"joining":1599,"date":751,"confirm your":688,"geeee":1034,"miss":1863,"already":256,"fuck":1022,"can't":578,"loving":1762,"kiss":1633,"i miss":1349,"miss you":1866,"you already":3382,"all i":246,"think about":2806,"i can't":1304,"can't wait":579,"wait till":3126,"when we":3247,"we will":3192,"case":593,"wake":3131,"wondering":3324,"forgot":987,"something":2562,"before":452,"in case":1459,"wake up":3132,"where i":3253,"am i":264,"i forgot":1321,"to take":2916,"take care":2648,"care of":589,"should be":2497,"before the":454,"way":3174,"include":1489,"how did":1259,"a way":180,"all of":249,"na":1950,"will go":3283,"head":1193,"when you":3248,"xmas":3353,"messages":1847,"line":1707,"rental":2365,"0800":11,"what do":3225,"do u":808,"u want":3018,"100 free":22,"free text":1000,"a new":171,"new video":1975,"video phone":3108,"half price":1151,"price line":2287,"line rental":1709,"call free":536,"now on":2025,"to find":2886,"silent":2510,"mode":1884,"moms":1888,"telling":2683,"everyone":903,"cancer":581,"sister":2517,"calling":553,"hurts":1289,"my phone":1938,"and my":294,"my sister":1940,"up with":3054,"see u":2438,"u when":3019,"u get":2999,"get home":1040,"love u":1755,"uni":3030,"means":1833,"getting":1056,"stay":2597,"during":859,"since":2512,"that means":2724,"to stay":2914,"so i":2541,"don't have":826,"as i":349,"away from":389,"gotta":1114,"urself":3078,"shopping":2491,"frens":1003,"b going":392,"out shopping":2195,"4 my":99,"my frens":1928,"ok but":2085,"to do":2881,"sent":2464,"version":3101,"i've sent":1418,"of da":2054,"alert":240,"openings":2141,"match":1795,"software":2557,"engineer":882,"zoho":3499,"business":506,"analyst":276,"job alert":1593,"oh ok":2082,"friendship":1008,"two":2974,"reading":2336,"forwarded":989,"seeing":2441,"name":1952,"gud":1131,"is not":1544,"the name":2763,"food":959,"do you":810,"you like":3419,"came":558,"fr":993,"lunch":1770,"sis":2516,"wif my":3273,"my sis":1939,"u leh":3005,"bad":408,"dnt":797,"try":2964,"change":614,"add":211,"try to":2965,"to change":2874,"for ur":982,"worry":3336,"might":1851,"felt":937,"bit":466,"i hope":1332,"hope your":1247,"babe i":396,"that you":2736,"might have":1853,"a bit":150,"you come":3392,"come back":666,"my love":1935,"loverboy":1761,"his":1223,"hmmm":1227,"doesn't":815,"does he":813,"coming to":679,"miss me":1864,"joined":1598,"itself":1586,"second":2428,"eat":869,"changed":615,"the day":2751,"or if":2157,"so that":2550,"that we":2733,"we can":3180,"can be":564,"be sure":436,"where's":3257,"dead":759,"tmr":2856,"orchard":2167,"is your":1556,"i meet":1346,"meet you":1840,"you at":3386,"by the":526,"checked":627,"asked":357,"that day":2716,"thinkin":2810,"i was":1378,"poor":2275,"support":2628,"give u":1066,"u my":3008,"think of":2808,"of u":2065,"ringtone":2386,"order":2168,"reference":2355,"charged":617,"anytime":318,"for your":984,"your ringtone":3485,"ringtone order":2387,"be charged":430,"per week":2225,"customer services":738,"pray":2282,"remove":2363,"teeth":2673,"other":2173,"good day":1098,"you too":3445,"for me":973,"father":928,"john":1595,"name of":1953,"wat's":3168,"room":2394,"without":3310,"for that":978,"to get":2887,"simple":2511,"being":457,"difficult":784,"is very":1554,"very difficult":3103,"no da":1989,"2mrw":74,"address":213,"wont":3325,"dat":749,"dun":855,"oso":2172,"oredi":2170,"i dun":1316,"night":1985,"swing":2637,"sometimes":2564,"heart":1198,"bcoz":424,"liked":1706,"ones":2128,"bslvyl":497,"will not":3286,"specially":2584,"selected":2444,"receive":2344,"holiday":1231,"inc":1488,"are a":332,"have been":1176,"been specially":450,"specially selected":2585,"i'll leave":1394,"know when":1642,"i get":1323,"get to":1050,"pain":2208,"catch":601,"be a":426,"actually":209,"boss":482,"could":714,"fixed":956,"cheaper":625,"would":3341,"always":260,"etc":894,"so you":2554,"you think":3441,"think i":2807,"i should":1363,"morning i":1900,"i went":1380,"to this":2920,"told me":2936,"i could":1307,"go and":1076,"and get":281,"get my":1043,"my car":1925,"telling me":2684,"i would":1386,"back in":404,"bus":505,"leaves":1675,"the bus":2749,"at lt":367,"each":862,"words":3327,"ni8":1981,"gud ni8":1132,"almost":254,"i love":1342,"love ya":1756,"check":626,"another":306,"idiot":1426,"knew":1635,"become":442,"oh no":2081,"you were":3449,"one day":2124,"regret":2360,"rakhesh":2324,"receive a":2345,"found":990,"stupid":2616,"working":3331,"i feel":1318,"goodmorning":1104,"min":1854,"today i":2930,"am late":266,"for lt":972,"gt min":1122,"mum":1917,"waiting in":3130,"in e":1463,"lor u":1742,"ordered":2169,"is being":1527,"careful":590,"drive":849,"text and":2692,"once":2120,"is fine":1533,"last week":1660,"at this":371,"happened":1157,"yo":3377,"what happened":3227,"to our":2903,"trust":2962,"come to":672,"to my":2900,"for one":976,"time i":2845,"i wont":1385,"do anything":800,"so late":2545,"current":732,"auction":375,"i'm done":1403,"nokia":2001,"3510i":87,"texts":2700,"camcorder":556,"08000930705":14,"want a":3146,"new nokia":1974,"3510i colour":88,"minutes to":1862,"to any":2868,"free texts":1001,"free camcorder":996,"camcorder reply":557,"reply or":2367,"call 08000930705":534,"sweet":2635,"sleep":2522,"rose":2395,"never":1971,"sleep well":2523,"i've just":1417,"just been":1605,"see the":2437,"slept":2525,"time you":2850,"water":3173,"hiya":1225,"seen":2443,"heard":1196,"i haven't":1330,"heard from":1197,"which is":3259,"get him":1039,"paying":2220,"into":1512,"surprise":2634,"balance":411,"acc":197,"u c":2989,"it will":1576,"i dont":1315,"dont know":836,"nope":2005,"bored":480,"at home":365,"not going":2010,"answer":307,"the other":2769,"that's the":2738,"i got":1325,"law":1667,"alone":255,"the person":2770,"tel":2674,"shall":2475,"is my":1543,"shall i":2476,"i do":1313,"do my":804,"truth":2963,"to her":2892,"we'll":3193,"to someone":2913,"in life":1467,"wow":3345,"freemsg":1002,"250":68,"sms":2534,"mates":1799,"ok to":2092,"ur mates":3067,"t c":2641,"ring":2385,"me if":1816,"if ur":1437,"hook":1239,"hook up":1240,"daddy":745,"bb":423,"there's":2793,"smoke":2533,"their":2781,"there's a":2794,"of my":2057,"me to":1825,"up and":3042,"and then":301,"that i'm":2719,"too much":2945,"you see":3432,"see how":2434,"goin":1085,"be late":434,"advance":216,"btw":500,"anyone":314,"else":875,"random":2325,"dude":853,"see if":2435,"congratulations":692,"10p":27,"national":1955,"thanks to":2710,"won the":3320,"the 2":2743,"prize 2":2293,"claim is":642,"easy just":868,"just call":1606,"now only":2026,"only 10p":2133,"10p per":28,"per minute":2224,"minute bt":1860,"bt national":499,"national rate":1956,"finished":951,"love it":1752,"cd":606,"don":822,"forget":986,"girl":1061,"study":2613,"plus":2264,"digital":785,"camera":560,"won a":3319,"digital camera":786,"take part":2650,"nokia to":2002,"going home":1090,"still on":2601,"on for":2103,"where r":3254,"tired":2855,"notice":2019,"right":2383,"boo":477,"she's":2488,"making":1786,"on my":2109,"my way":1942,"way to":3176,"sucks":2619,"planned":2249,"aren't":343,"so what":2553,"you got":3407,"20":57,"re":2330,"i've told":1419,"that should":2728,"battery":422,"gave":1031,"lovely":1759,"wonderful":3323,"hurt":1287,"what is":3229,"it is":1566,"is d":1531,"when it":3242,"by a":525,"good night":1100,"reason":2343,"beautiful":439,"this text":2821,"if not":1433,"give you":1068,"you a":3380,"a reason":174,"a beautiful":148,"i come":1306,"come in":670,"angry":305,"mind":1855,"saying":2420,"is there":1551,"alrite":258,"hows":1275,"doin":819,"hows the":1276,"n e":1947,"way u":3177,"now but":2022,"pick me":2234,"howz":1277,"india":1492,"coz":720,"end":878,"cine":635,"bathe":420,"bath":419,"hey you":1211,"you still":3437,"if we":1438,"wishing":3297,"abiola":186,"wishing you":3298,"in your":1487,"your room":3486,"or something":2161,"eve":895,"meh":1842,"heavy":1199,"num":2036,"leave it":1674,"wan to":3140,"prob":2298,"ok no":2090,"no prob":1996,"kinda":1631,"ad":210,"row":2397,"wiv":3312,"pub":2307,"out the":2196,"i wanted":1377,"miss u":1865,"yourself":3492,"otherwise":2176,"a day":154,"in this":1482,"will you":3288,"you be":3388,"naughty":1957,"bought":487,"myself":1945,"ready":2337,"tho":2831,"kind":1629,"how was":1271,"last night":1658,"i've been":1415,"ready for":2338,"for more":974,"kind of":1630,"of time":2064,"you wanna":3447,"personal":2227,"like a":1697,"or what":2164,"indians":1494,"country":717,"says":2421,"indian":1493,"used":3085,"budget":502,"yrs":3494,"village":3110,"power":2281,"social":2555,"loan":1723,"full":1024,"against":226,"forward":988,"m":1773,"not a":2008,"that lt":2723,"more than":1898,"can get":568,"no need":1994,"meant":1834,"joke":1600,"light":1694,"just sent":1609,"sent you":2465,"double":838,"txts":2982,"orange":2165,"tariffs":2660,"motorola":1903,"sonyericsson":2568,"bluetooth":472,"mobileupd8":1882,"08000839402":12,"call2optout":548,"double mins":839,"on orange":2111,"orange tariffs":2166,"latest motorola":1665,"free call":995,"call mobileupd8":541,"mobileupd8 on":1883,"on 08000839402":2100,"08000839402 or":13,"or call2optout":2152,"towards":2952,"mob":1876,"collection":659,"tone":2940,"card":587,"8007":130,"ur mob":3068,"to 8007":2861,"what i":3228,"i mean":1344,"plans":2252,"family":921,"with your":3308,"i meant":1345,"you guys":3408,"raining":2323,"outside":2198,"i'm in":1407,"oh k":2080,"k i":1616,"will come":3279,"me up":1826,"up at":3043,"at 6":362,"of you":2069,"have any":1175,"sun":2623,"earth":866,"luv":1771,"rain":2322,"to meet":2899,"treat":2956,"and will":303,"you with":3453,"87077":136,"kick":1628,"to ur":2923,"name to":1954,"to 87077":2865,"super":2627,"plan":2247,"landline":1652,"5000":116,"await":378,"sae":2406,"po":2267,"box":489,"urgent please":3074,"from a":1013,"5000 cash":117,"await collection":379,"po box":2268,"know i":1638,"he is":1190,"gonna":1094,"trying":2966,"you gonna":3406,"be in":433,"i'm trying":1413,"trying to":2967,"exam":907,"4 ur":102,"kallis":1620,"tough":2951,"is really":1547,"get out":1044,"loads":1721,"hour":1252,"loads of":1722,"up to":3052,"an hour":274,"give it":1064,"it and":1561,"very very":3104,"make it":1781,"you to":3443,"th":2702,"birthday":465,"planning":2250,"small":2529,"welcome":3210,"team":2667,"gt th":1127,"the lt":2759,"we are":3179,"planning to":2251,"like to":1704,"thanx":2711,"finish":950,"we're":3194,"mths":1911,"back on":405,"to come":2877,"st":2589,"believe":458,"library":1692,"i said":1357,"so many":2547,"you this":3442,"this morning":2819,"i really":1356,"wanted to":3151,"to say":2909,"love you":1757,"wit":3299,"mail":1777,"i send":1360,"tickets":2841,"quite":2316,"ok lor":2089,"2 go":49,"a not":173,"net":1967,"extra":915,"charge":616,"ip4":1519,"ip4 5we":1520,"lots":1747,"less":1683,"contacts":700,"goodnight":1105,"ur mail":3066,"you so":3436,"lots of":1748,"i shall":1362,"come up":673,"jay":1591,"january":1590,"return":2378,"it but":1562,"i didnt":1311,"money i":1892,"town":2953,"important":1450,"can i":570,"juz":1614,"havent":1185,"woke":3316,"woke up":3317,"went out":3218,"darlin":746,"big":463,"missing":1869,"im on":1445,"a big":149,"been up":451,"noe":2000,"choose":633,"it's ok":1580,"i noe":1352,"but i'm":511,"i oso":1354,"internshala":1508,"premium":2283,"upgrade":3059,"internship":1509,"calls":554,"top":2947,"expires":914,"ly":1772,"bit ly":467,"wouldn't":3344,"least":1671,"yeah we":3366,"leave for":1673,"for an":965,"at least":366,"what are":3224,"somebody":2560,"who it":3264,"give us":1067,"a call":151,"from landline":1017,"1st":41,"no1":1998,"txting":2980,"zed":3498,"36504":89,"free for":998,"for 1st":961,"1st week":42,"every week":901,"week just":3202,"just txt":1612,"txt nokia":2977,"txting and":2981,"and tell":298,"tell ur":2681,"movie":1905,"interested":1505,"but i":510,"aft":218,"me how":1814,"how i":1263,"in da":1462,"that was":2732,"was the":3160,"the first":2753,"joking":1601,"chat":621,"entry":889,"25p":69,"pm":2266,"entry into":891,"at a":363,"came to":559,"sit":2518,"summer":2622,"sight":2508,"snow":2537,"wait for":3125,"when the":3244,"scared":2422,"are not":336,"afternoon":223,"boytoy":491,"better":460,"boy":490,"slave":2521,"good afternoon":1097,"my boytoy":1924,"you my":3423,"you please":3427,"send the":2458,"accept":199,"me for":1813,"opportunity":2144,"package":2205,"sending":2462,"aadhaar":185,"gmail":1071,"been selected":448,"selected for":2445,"a work":184,"work from":3329,"from home":1015,"month no":1894,"no experience":1990,"experience needed":913,"gmail com":1072,"gt am":1120,"where you":3256,"valued":3097,"vodafone":3114,"picked":2236,"as a":348,"a valued":178,"to win":2925,"win a":3291,"dating":752,"in love":1469,"dating service":753,"and see":296,"you could":3394,"gym":1138,"are we":340,"we going":3184,"going for":1089,"he's":1192,"nah":1951,"of that":2059,"old":2095,"website":3196,"now i":2023,"i m":1343,"w":3121,"ave":377,"tc":2663,"isn't":1558,"decide":763,"it's a":1578,"we could":3181,"would be":3342,"crave":721,"up i":3047,"you i":3414,"i crave":1308,"crave you":722,"need you":1964,"weeks":3208,"ts":2968,"this weeks":2826,"at your":372,"http www":1281,"ts cs":2969,"cs apply":728,"2 stop":54,"stop texts":2604,"la":1647,"starting":2593,"tuesday":2970,"i'm gonna":1405,"gas":1030,"round":2396,"trip":2959,"keep in":1623,"got enough":1109,"one more":2126,"2nite":78,"for u":981,"de":758,"am in":265,"in my":1472,"chikku":631,"marriage":1792,"nt":2033,"correct":707,"pls send":2263,"drink":848,"tea":2665,"coffee":655,"i'm at":1401,"putting":2310,"keeping":1626,"and happy":282,"f":917,"inviting":1517,"ac":196,"frnd":1010,"62468":120,"is inviting":1538,"inviting you":1518,"reply yes":2371,"or no":2158,"see her":2433,"sms ac":2535,"stop send":2603,"to 62468":2860,"and you":304,"hi darlin":1216,"good time":1102,"when are":3239,"are u":339,"give me":1065,"can you":577,"you text":3438,"brother":496,"whole":3267,"p":2202,"the whole":2778,"things are":2804,"are going":333,"reached":2333,"for 2":962,"get more":1042,"hospital":1249,"hoping":1248,"up for":3045,"no more":1993,"ta":2645,"you call":3390,"call him":538,"boring":481,"thk of":2829,"pix":2242,"buying":522,"not to":2015,"to tell":2918,"hi hi":1217,"with you":3307,"shower":2501,"dreams":847,"sweet dreams":2636,"drop":851,"a text":176,"and i'll":288,"and all":279,"wana":3141,"meet up":1839,"noon":2004,"bill":464,"need 2":1961,"do it":803,"that much":2725,"like this":1703,"you'll":3456,"near":1959,"campus":562,"have it":1179,"to know":2895,"complimentary":684,"tenerife":2687,"landline your":1653,"your complimentary":3468,"complimentary 4":685,"tenerife holiday":2688,"holiday or":1232,"cash await":595,"sae t":2407,"8th":137,"much for":1914,"send it":2455,"red":2352,"play":2253,"ice":1421,"bold":474,"hmm":1226,"know where":1643,"tampa":2659,"back to":406,"connection":695,"lt decimal":1765,"decimal gt":766,"gt or":1125,"bucks":501,"think you":2809,"you need":3424,"you do":3395,"its just":1583,"gt bucks":1121,"applying":326,"your internshala":3471,"barely":417,"x":3351,"fucking":1023,"of us":2067,"you later":3418,"possible":2276,"directly":791,"for it":971,"i missed":1350,"missed your":1868,"your call":3467,"call back":535,"wish":3295,"advice":217,"everything":904,"wish you":3296,"you about":3381,"make a":1779,"that i":2718,"everything is":905,"you babe":3387,"respond":2375,"subscription":2618,"needs":1966,"omw":2097,"across":204,"discuss":794,"bangalore":413,"based":418,"i came":1302,"and wanted":302,"to discuss":2880,"internship at":1510,"000 month":4,"lei":1680,"eatin":870,"dunno lei":858,"i might":1348,"to eat":2882,"i wait":1373,"she can":2482,"me and":1809,"if i":1430,"nobody":1999,"i always":1294,"to keep":2894,"yun":3495,"park":2212,"jst":1602,"kate":1621,"evening":898,"hi its":1218,"how is":1264,"hope i":1243,"can see":573,"age":227,"gay":1032,"men":1843,"role":2392,"technical":2672,"slot":2526,"role at":2393,"ntt":2034,"150ppm":38,"mobiles":1881,"opinion":2143,"abt":195,"him and":1221,"black":470,"can make":571,"exams":908,"march":1790,"ive":1587,"got my":1111,"mon":1889,"on mon":2107,"lot":1745,"be around":428,"a lot":167,"this message":2817,"you smile":3435,"me my":1818,"love i":1751,"hear":1194,"scream":2425,"cause":602,"you hear":3412,"in about":1455,"few":938,"my friend":1929,"here and":1207,"a few":155,"model":1885,"sony":2567,"uncle":3026,"ten":2686,"years":3368,"get your":1053,"your free":3470,"ahmad":235,"begin":456,"takes":2652,"so much":2548,"this year":2827,"sounds":2576,"grins":1118,"dog":817,"could be":715,"lot of":1746,"take your":2651,"a nice":172,"11mths":30,"update":3055,"unlimited":3033,"weekend":3203,"had your":1144,"for free":968,"fact":920,"gets":1054,"you would":3454,"up a":3041,"in like":1468,"turns":2971,"house":1254,"area":342,"search":2427,"in ur":1486,"u noe":3009,"send to":2460,"tells":2685,"call from":537,"wat u":3167,"2nd":75,"shouldn't":2499,"get it":1041,"it should":1572,"realy":2342,"number and":2038,"shows":2502,"un":3024,"redeemed":2353,"identifier":1424,"code":654,"04":8,"shows 800":2503,"800 un":129,"un redeemed":3025,"redeemed s":2354,"s i":2404,"m points":1774,"points call":2272,"identifier code":1425,"especially":893,"msgs":1910,"different":783,"monday":1890,"nxt":2043,"vl":3113,"lemme":1681,"i thought":1369,"lemme know":1682,"know if":1639,"i had":1328,"had to":1143,"remember to":2362,"from your":1021,"application":323,"amazon":269,"750":122,"intern":1506,"application for":324,"yay":3363,"plz":2265,"of me":2056,"obviously":2047,"hot":1250,"of them":2061,"the game":2755,"haf 2":1146,"keep me":1624,"o2":2046,"added":212,"welcome to":3211,"call our":544,"11":29,"u call":2990,"it up":1574,"up on":3049,"then u":2785,"mine":1856,"write":3346,"you dont":3398,"at all":364,"500":113,"have you":1183,"text back":2693,"a top":177,"sea":2426,"al":239,"loved":1758,"love how":1750,"your day":3469,"and send":297,"send a":2453,"it i":1564,"across the":205,"the sea":2773,"to hear":2891,"and just":292,"thinking":2811,"phones":2230,"camera phones":561,"4 free":95,"update now":3056,"hurry":1286,"lol no":1728,"no i":1991,"cash in":598,"before i":453,"ok then":2091,"r we":2321,"me know":1817,"weekly":3205,"store":2607,"to enter":2884,"weekly draw":3207,"1 50":17,"50 week":112,"awake":381,"j":1589,"pound":2279,"the end":2752,"end of":879,"mood":1896,"rock":2391,"ltd":1767,"cancel":580,"drugs":852,"you how":3413,"text you":2697,"do i":802,"mite":1872,"il":1441,"im not":1444,"hope u":1244,"todays":2932,"land":1650,"valid":3095,"12hrs":32,"urgent we":3076,"are trying":338,"to contact":2879,"contact u":697,"u todays":3013,"todays draw":2933,"draw shows":844,"shows that":2504,"a 800":147,"800 prize":128,"prize guaranteed":2295,"guaranteed call":1130,"from land":1016,"land line":1651,"line claim":1708,"valid 12hrs":3096,"12hrs only":33,"serious":2466,"whatever":3235,"wat time":3166,"warm":3156,"you and":3384,"through":2836,"staying":2598,"hope ur":1245,"online":2130,"ntwk":2035,"vikky":3109,"frnds":1011,"yours":3491,"nice day":1983,"and now":295,"comp":680,"word":3326,"free entry":997,"into our":1513,"our 250":2183,"weekly comp":3206,"just send":1608,"the word":2779,"c www":529,"luck":1768,"darling":747,"there a":2789,"before you":455,"a wonderful":183,"using":3088,"wun":3348,"so early":2539,"arrive":346,"i juz":1334,"in town":1485,"fingers":949,"holding":1230,"hands":1153,"ard":330,"i'll go":1393,"use it":3082,"next week":1980,"you give":3403,"about this":193,"you what":3450,"hit":1224,"cant wait":585,"wait to":3127,"to work":2926,"awesome":390,"usf":3087,"if your":1440,"your not":3477,"not too":2016,"congrats":691,"on to":2116,"is that":1549,"dint":789,"on monday":2108,"unless":3031,"get there":1049,"unless you":3032,"want me":3147,"moan":1875,"ready to":2339,"i've got":1416,"ever":899,"take a":2647,"oni":2129,"disturb":795,"pete":2228,"tb":2662,"in it":1466,"booked":479,"lessons":1685,"real":2340,"wasn't":3162,"me i":1815,"i wasn't":1379,"internet":1507,"okay":2093,"and i'm":289,"ym":3376,"photo":2231,"crazy":723,"happy to":1164,"your message":3474,"problems":2301,"come out":671,"ending":880,"rates":2327,"app":322,"numbers ending":2041,"are selected":337,"selected to":2446,"to receive":2908,"claim code":641,"site":2519,"download":842,"network":1968,"gd":1033,"bathing":421,"cleaning":648,"disturb u":796,"move":1904,"will make":3284,"any way":312,"where are":3252,"laptop":1654,"stand":2590,"don t":824,"amp have":271,"because i":441,"told you":2937,"urgent call":3072,"4 tenerife":100,"or 10":2148,"10 000":20,"collection sae":660,"they are":2797,"sale":2411,"comes":674,"me now":1820,"all night":248,"make me":1782,"ends":881,"c's":530,"opt":2145,"available":376,"you may":3421,"call now":542,"t c's":2642,"c's apply":531,"opt out":2146,"to sleep":2912,"u 4":2985,"i only":1353,"i already":1292,"all my":247,"i'm back":1402,"the car":2750,"i'll let":1395,"i call":1300,"office":2077,"wednesday":3198,"i'm going":1404,"time to":2847,"to make":2896,"how r":1268,"em":876,"wen u":3216,"of a":2049,"she is":2483,"one can":2123,"n i":1948,"cheap":624,"place i":2245,"students":2612,"cat":600,"question":2313,"only 2":2135,"std":2599,"in 2":1453,"2 a":45,"a chance":152,"chance to":613,"at some":369,"some point":2559,"i sent":1361,"how to":1269,"into the":1514,"send you":2461,"england":883,"going 4":1088,"4 lunch":96,"lookin":1733,"chat now":622,"calls 1":555,"quick":2315,"met":1848,"alex":243,"and it":291,"how long":1265,"they're":2800,"know what":1641,"what to":3231,"i still":1365,"i'd":1387,"now and":2021,"to send":2911,"gonna be":1095,"so i'll":2542,"up there":3051,"around lt":345,"credit":724,"not be":2009,"as you":352,"do not":805,"is in":1537,"decided":764,"sleeping":2524,"gr8":1115,"u a":2986,"i wake":1374,"up before":3044,"whenever":3250,"once i":2121,"she said":2485,"qatar":2311,"hard":1165,"in our":1477,"facebook":919,"re your":2331,"see my":2436,"4 u":101,"u u":3014,"wan me":3139,"tell him":2677,"not in":2011,"shop":2490,"valentines":3093,"valentines day":3094,"day i":755,"hunny":1285,"go 2":1074,"goes":1083,"fault":929,"bother":486,"you the":3440,"might be":1852,"lost":1744,"now or":2027,"center":609,"thinking of":2812,"down to":841,"time u":2848,"in class":1461,"saturday":2414,"sp":2578,"on saturday":2113,"update to":3057,"information":1498,"sitting":2520,"you you":3455,"the bed":2746,"we were":3191,"hg":1212,"suite342":2620,"2lands":72,"hg suite342":1213,"suite342 2lands":2621,"2lands row":73,"pin":2241,"u up":3015,"however":1274,"if it":1432,"the next":2765,"come home":669,"home and":1235,"reply to":2369,"win 100":3290,"100 weekly":23,"to end":2883,"20p":64,"are in":335,"in bed":1458,"rs":2400,"first time":953,"entered":888,"fancy":922,"our dating":2185,"is call":1528,"okie":2094,"muz":1921,"buns":504,"sexy buns":2474,"you remember":3430,"dogging":818,"all that":250,"awarded":385,"wkly":3315,"music":1918,"87066":135,"congratulations ur":693,"ur awarded":3062,"500 of":114,"of cd":2051,"entry 2":890,"draw txt":845,"txt music":2976,"music to":1919,"to 87066":2864,"invited":1516,"attempt":373,"86688":133,"is our":1546,"our final":2186,"attempt to":374,"chat to":623,"to 86688":2863,"after i":220,"5 minutes":108,"medical":1835,"delivery":769,"28":70,"awarded a":386,"hella":1201,"ish":1557,"yes i":3371,"2 u":55,"2day":71,"all day":245,"4u":106,"getzed":1057,"getzed co":1058,"fat":927,"don't you":832,"you go":3404,"you're not":3458,"you feel":3400,"your words":3490,"day no":756,"from you":1020,"lmao":1720,"but its":513,"yoga":3378,"course":719,"bugis":503,"pilates":2240,"intro":1515,"dear i":762,"film":942,"but it":512,"games":1029,"i are":1296,"children":632,"worse":3337,"vomit":3116,"self":2448,"completely":683,"if she":1435,"coming home":677,"polys":2274,"only 1":2132,"right now":2384,"deal":760,"how do":1260,"idk":1427,"the fuck":2754,"road":2390,"somewhere":2565,"touch":2950,"that would":2735,"be at":429,"will get":3281,"in touch":1484,"no one":1995,"contract":703,"much i":1915,"fine i":948,"die":781,"body":473,"make sure":1783,"direct":790,"teach":2666,"talent":2654,"if he":1429,"wine":3292,"idea":1423,"happens":1159,"something like":2563,"longer":1731,"aint":237,"that the":2729,"the money":2761,"25":67,"get the":1048,"take it":2649,"improve":1451,"currently":733,"awaiting":380,"a message":169,"collect your":658,"my dear":1927,"hand":1152,"on da":2102,"imagine":1446,"help me":1204,"get ready":1045,"for my":975,"want 2":3145,"midnight":1850,"to book":2871,"is at":1526,"pass":2216,"moment":1887,"u think":3012,"me at":1810,"er":892,"seems":2442,"i bet":1299,"couldn't":716,"for him":970,"review":2381,"your application":3463,"or reply":2160,"letter":1690,"called":549,"is for":1534,"supposed":2629,"usual":3089,"interest":1504,"supposed to":2630,"i'm always":1400,"ho":1228,"tomo":2938,"the way":2776,"way i":3175,"sense":2463,"yar":3361,"rcvd":2329,"to no":2901,"or even":2155,"later tonight":1663,"going on":1091,"boston":483,"since i":2513,"lol i":1727,"have 1":1171,"1 new":18,"now i'm":2024,"saw":2417,"i saw":1358,"saw a":2418,"one i":2125,"but you":520,"developer":773,"data":750,"hrs":1279,"omg":2096,"tonite":2943,"use your":3084,"learn":1670,"but no":514,"sch":2423,"hr":1278,"south":2577,"don't think":829,"shortlisted":2494,"been shortlisted":449,"i asked":1298,"in sch":1478,"last nite":1659,"350":85,"award":382,"a 350":146,"350 award":86,"award if":384,"k i'll":1617,"of it":2055,"smth":2536,"going 2":1087,"2 sch":53,"on a":2101,"accenture":198,"be ready":435,"sunshine":2625,"quiz":2317,"dvd":860,"player":2254,"82277":132,"to 82277":2862,"terms":2689,"your tone":3488,"i'll text":1397,"brings":495,"tear":2668,"company":681,"u like":3006,"wap":3155,"chance 2":612,"glad":1070,"plenty":2259,"got to":1112,"figure":940,"to figure":2885,"do the":807,"so i'm":2543,"i gotta":1326,"sub":2617,"lazy":1668,"go out":1080,"out i":2193,"including":1490,"get back":1037,"how goes":1262,"goes that":1084,"nyt":2044,"like you":1705,"gud nyt":1133,"months":1895,"i'll come":1392,"when i'm":3241,"that will":2734,"paid":2207,"can u":575,"i wanna":1375,"yahoo":3360,"i'm sorry":1411,"be able":427,"you just":3416,"us to":3080,"me you":1829,"you make":3420,"but not":515,"as well":351,"dey":774,"thought you":2835,"eyes":916,"yesterday":3373,"to play":2906,"now txt":2031,"to join":2893,"you pls":3428,"lady":1649,"street":2610,"what about":3223,"t's":2644,"custcare":735,"cash every":597,"wk txt":3314,"do a":799,"partner":2214,"join the":1597,"to ask":2869,"would you":3343,"go on":1079,"of ur":2066,"ur heart":3065,"my life":1934,"texted":2698,"city":637,"200":58,"spree":2588,"a 200":144,"shopping spree":2492,"age16 1":229,"me your":1830,"30":81,"love to":1754,"pizza":2243,"you said":3431,"that one":2726,"inside":1501,"aftr":224,"in an":1456,"of d":2053,"gettin":1055,"pain is":2209,"it ok":1570,"ok if":2087,"any of":310,"2optout":79,"lover":1760,"teasing":2669,"you happy":3410,"teasing kiss":2670,"kiss from":1634,"from across":1014,"story":2608,"i dunno":1317,"seriously":2467,"u coming":2992,"wife":3274,"but the":517,"often":2078,"starts":2594,"don't know":827,"hop":1241,"bonus":475,"caller":550,"02":5,"03":6,"mobile no":1878,"000 bonus":2,"bonus caller":476,"caller prize":551,"prize on":2296,"on 02":2099,"03 this":7,"2nd attempt":76,"contact you":699,"song":2566,"u dont":2995,"representative":2373,"10am":26,"7pm":124,"a guaranteed":161,"a 2000":145,"2000 prize":60,"claim yr":645,"prize call":2294,"our customer":2184,"customer service":737,"service representative":2469,"representative on":2374,"between 10am":462,"7pm cost":125,"cost 10p":713,"i finish":1320,"w1j6hl":3122,"row w1j6hl":2398,"need a":1962,"excuse":910,"an excuse":273,"user":3086,"onto":2137,"fantastic":924,"today is":2931,"my birthday":1923,"handset":1154,"video handset":3107,"handset 750":1155,"750 anytime":123,"anytime any":319,"any network":309,"network mins":1969,"for delivery":966,"delivery tomorrow":770,"pounds":2280,"questions":2314,"500 pounds":115,"now send":2028,"mobile will":1880,"charged 4":618,"4 50":92,"50 should":111,"i wish":1383,"well and":3213,"good to":1103,"other day":2174,"missing you":1870,"weather":3195,"the weather":2777,"posted":2278,"happening":1158,"registration":2358,"works":3332,"x x":3352,"the one":2767,"my dad":1926,"of work":2068,"foundit":992,"mass":1793,"mass hiring":1794,"no interview":1992,"fee to":932,"to confirm":2878,"fb":930,"waking":3133,"waking up":3134,"finally":944,"honey":1238,"cbe":604,"dont have":835,"have an":1174,"tried":2957,"we tried":3189,"tried to":2958,"you re":3429,"your reply":3483,"our offer":2187,"offer of":2074,"bitch":468,"about you":194,"than that":2704,"1500":35,"you that":3439,"of your":2070,"awarded with":387,"2004":63,"biz":469,"your account":3462,"now to":2030,"happy birthday":1162,"k then":1619,"you coming":3393,"the night":2766,"face":918,"my heart":1932,"is yijue":1555,"tell them":2679,"plan to":2248,"sofa":2556,"air":238,"reply with":2370,"i knew":1335,"five":954,"and a":278,"for only":977,"short":2493,"i look":1341,"2 c":46,"sick":2506,"credited":725,"activate":206,"been credited":447,"txt the":2979,"feels":936,"when someone":3243,"is ur":1553,"here in":1208,"cold":656,"it has":1563,"will give":3282,"come by":667,"like lt":1700,"fancy a":923,"tcs":2664,"registration fee":2359,"under":3027,"paper":2210,"under the":3028,"there are":2790,"meet him":1838,"and he's":285,"don't mind":828,"don know":823,"when they":3245,"players":2255,"b4":394,"a half":163,"how far":1261,"we go":3183,"ago":231,"that's why":2739,"we don't":3182,"asking":359,"keep your":1625,"if i'm":1431,"this month":2818,"the right":2771,"i start":1364,"definitely":768,"bring it":494,"can call":565,"da i":743,"or 5000":2149,"u and":2987,"a video":179,"mins unlimited":1858,"unlimited text":3034,"that he":2717,"is going":1536,"lor but":1740,"your way":3489,"make you":1784,"giving":1069,"list":1713,"i liked":1339,"up 2":3040,"hai":1148,"50 per":110,"nigeria":1984,"in nigeria":1474,"rest":2376,"900":139,"register":2356,"your otp":3479,"swing by":2638,"save":2416,"to opt":2902,"a gr8":159,"there before":2791,"own":2201,"anymore":313,"without me":3311,"in office":1476,"hi this":1219,"friday":1005,"chain":610,"be the":437,"send this":2459,"this to":2823,"new years":1977,"sup":2626,"the 2nd":2744,"others":2175,"usually":3090,"we r":3188,"this weekend":2825,"40":103,"wfh":3221,"i called":1301,"know that":1640,"is still":1548,"smiles":2531,"was wondering":3161,"u'll":3021,"out from":2191,"clean":647,"to use":2924,"our 100":2182,"i ask":1297,"i met":1347,"executive":911,"cafe":532,"is lt":1542,"tick":2840,"looks":1737,"cuz":740,"looks like":1738,"has a":1167,"thnk":2830,"nw":2042,"complete":682,"i like":1338,"to have":2890,"my wife":1943,"i havent":1331,"up the":3050,"feel like":934,"party":2215,"we need":3187,"selection":2447,"was in":3159,"in fact":1464,"like the":1702,"fone":958,"train":2954,"hungry":1284,"dun wan":856,"dream":846,"happiness":1160,"fight":939,"for her":969,"with anyone":3302,"don't worry":831,"thursday":2839,"that job":2721,"of course":2052,"u finish":2998,"opening":2140,"pls call":2261,"me da":1811,"pleasure":2258,"trouble":2960,"both":484,"can we":576,"then you":2787,"get up":1051,"will take":3287,"can come":566,"this msg":2820,"msg is":1909,"any time":311,"b'day":393,"i felt":1319,"after lunch":221,"we went":3190,"want you":3149,"you but":3389,"fast":926,"i also":1293,"u dun":2996,"you enjoy":3399,"if one":1434,"cinema":636,"your number":3478,"or do":2154,"tncs":2857,"ldew":1669,"cd gift":607,"gift vouchers":1060,"tncs www":2858,"www ldew":3350,"i'm home":1406,"thangam":2705,"ass":360,"your ass":3465,"princess i":2289,"flirt":957,"me so":1821,"shame":2477,"a long":166,"long time":1730,"found your":991,"your linkedin":3473,"linkedin profile":1712,"your interview":3472,"a 1000":142,"at my":368,"on lt":2106,"wanting":3152,"come down":668,"she s":2484,"2 hours":50,"mark":1791,"knows":1645,"love me":1753,"stopped":2606,"enter your":887,"mo":1874,"eating":871,"pls dont":2262,"me there":1824,"i did":1309,"that just":2722,"shortlisted for":2495,"mean to":1832,"yar lor":3362,"how u":1270,"i'm so":1410,"checking":628,"home now":1237,"week and":3201,"so they":2551,"past":2218,"even if":897,"bag":409,"yep":3369,"so its":2544,"wonder":3322,"is this":1552,"sunday":2624,"charges":619,"the bank":2745,"appointment":327,"i wonder":1384,"texts call":2701,"weekends":3204,"thurs":2838,"selling":2450,"ctc":729,"lpa":1763,"congratulations your":694,"profile on":2304,"on naukri":2110,"walking":3136,"maximize":1800,"cash balance":596,"balance is":412,"is currently":1530,"currently 500":734,"to maximize":2897,"maximize ur":1801,"ur cash":3063,"in now":1475,"86688 only":134,"only 150p":2134,"150p msg":37,"it just":1567,"u do":2993,"have had":1178,"they will":2799,"you always":3383,"guide":1135,"will never":3285,"434":105,"i found":1322,"both of":485,"or u":2162,"been awarded":446,"wanna do":3143,"now u":2032,"3030":83,"mobile number":1879,"number has":2039,"claim 3030":639,"3030 valid":84,"lar i":1656,"know how":1637,"can only":572,"ar":329,"died":782,"on this":2115,"doesnt":816,"you now":3426,"me do":1812,"you when":3451,"hurt you":1288,"google":1106,"picking":2237,"up from":3046,"06":9,"06 03":10,"to reach":2907,"this time":2822,"hear from":1195,"come and":665,"worries":3335,"type":2983,"ok lar":2088,"ahead":234,"shuhui":2505,"thanx a":2713,"hw":1290,"400":104,"2nd time":77,"time we":2849,"back at":402,"don't want":830,"a lt":168,"not yet":2017,"ladies":1648,"urgent this":3075,"900 prize":140,"claim call":640,"you going":3405,"bedroom":444,"waste":3163,"ibm":1420,"your bank":3466,"my house":1933,"for tomorrow":980,"inform":1497,"cc":605,"08718720201":15,"send go":2454,"weight":3209,"fix":955,"me not":1819,"vote":3117,"get that":1047,"back from":403,"n my":1949,"the house":2756,"reply stop":2368,"cool i":705,"ve":3098,"thanx 4":2712,"does it":814,"that to":2731,"on fri":2104,"earn":865,"insurance":1503,"medical insurance":1836,"that can":2715,"receive your":2346,"texting":2699,"ha ha":1140,"gt rs":1126,"door":837,"tell her":2676,"cell":608,"for dinner":967,"charity":620,"8007 for":131,"i'll see":1396,"so how":2540,"2 contact":48,"figure out":941,"out how":2192,"candidates":582,"workin":3330,"share":2478,"not share":2012,"wipro":3294,"reward":2382,"parents":2211,"my parents":1937,"after that":222,"active":207,"active and":208,"cause i":603,"quality":2312,"visibility":3111,"in chennai":1460,"update your":3058,"get some":1046,"ringtones":2388,"original":2171,"about me":190,"that s":2727,"yes princess":3372,"oops":2138,"didnt get":780,"the message":2760,"is free":1535,"holla":1233,"ages":230,"lect":1677,"can do":567,"am at":262,"out about":2189,"cos my":711,"imma":1447,"your salary":3487,"sign":2509,"babe u":397,"have got":1177,"mm":1873,"pictures":2239,"is active":1524,"wot u":3340,"matched":1796,"share your":2479,"do whatever":809,"whatever you":3236,"unsold":3035,"nights":1986,"get ur":1052,"about the":192,"in south":1479,"it's not":1579,"infosys":1500,"pack":2204,"cars":592,"never ask":1972,"matches":1797,"is now":1545,"upset":3060,"confirmed":689,"system":2639,"buzz":523,"am on":268,"award call":383,"confirmed for":690,"your appointment":3464,"i use":1372,"account is":202,"alert your":241,"otp over":2179,"over chat":2200,"otp pin":2180,"or cvv":2153,"otp or":2178,"or password":2159,"bank alert":416,"is confirmed":1529},"idf":[7.405701,5.885875,7.559851,7.272169,6.953715,7.405701,6.953715,7.405701,7.049026,7.559851,7.742173,7.049026,6.953715,7.154386,6.712553,7.559851,4.660263,6.260568,7.559851,5.950413,7.405701,5.855103,7.559851,7.405701,5.917624,6.518397,7.405701,6.518397,7.405701,6.643561,7.559851,6.643561,6.712553,6.786661,6.866704,7.559851,5.544948,6.866704,6.173557,5.796263,5.768092,6.355878,7.405701,3.58017,6.866704,7.559851,7.559851,6.786661,7.559851,6.643561,7.405701,7.405701,7.405701,7.559851,7.405701,6.786661,7.405701,6.712553,6.866704,6.355878,6.866704,7.049026,7.049026,7.559851,7.559851,7.154386,7.559851,7.405701,6.643561,7.405701,7.559851,7.154386,7.154386,7.154386,7.559851,6.307088,6.953715,7.742173,7.154386,7.559851,5.117504,6.712553,7.049026,7.559851,7.559851,7.405701,7.559851,7.742173,7.742173,7.742173,7.559851,4.033491,7.405701,6.866704,6.953715,7.154386,7.272169,6.866704,7.742173,7.154386,7.559851,7.272169,6.953715,7.742173,7.742173,7.965316,7.272169,5.45979,7.742173,5.590411,7.742173,7.742173,7.742173,5.796263,7.559851,7.559851,6.643561,7.405701,7.559851,5.885875,7.559851,6.055774,6.461239,7.272169,7.272169,7.559851,6.407172,6.407172,7.559851,7.154386,6.866704,7.742173,7.559851,6.953715,7.559851,7.049026,7.742173,7.405701,6.355878,7.049026,7.559851,2.576245,7.559851,6.953715,7.559851,6.579022,7.559851,7.559851,7.272169,7.049026,6.055774,6.866704,7.405701,6.712553,7.559851,6.260568,6.643561,7.154386,5.885875,7.405701,5.740693,7.049026,7.559851,7.559851,6.786661,7.559851,7.559851,6.216117,7.559851,7.559851,7.559851,6.260568,6.643561,6.866704,7.559851,7.272169,7.742173,7.559851,7.405701,7.559851,7.405701,7.049026,7.272169,7.559851,7.559851,7.272169,7.405701,6.579022,6.643561,4.598021,7.405701,7.559851,7.405701,7.405701,7.405701,6.307088,7.154386,7.559851,7.965316,7.742173,7.405701,5.638039,7.559851,6.953715,6.866704,7.154386,7.742173,7.272169,7.405701,6.132735,7.559851,7.049026,7.559851,6.518397,7.272169,7.405701,7.742173,7.559851,6.643561,5.061151,7.742173,7.742173,7.272169,6.461239,7.742173,5.381319,7.405701,6.866704,7.154386,7.742173,7.742173,6.953715,5.984315,7.405701,7.742173,7.559851,6.093514,7.742173,7.559851,7.272169,6.307088,7.405701,7.559851,7.405701,4.038405,7.405701,7.559851,7.272169,7.154386,7.559851,7.405701,6.260568,7.559851,7.049026,6.786661,6.579022,5.103116,6.355878,7.559851,5.344278,5.590411,4.295365,7.559851,6.953715,6.866704,6.712553,7.559851,6.866704,7.405701,7.742173,5.768092,7.559851,4.797734,7.559851,6.407172,7.405701,7.405701,2.851824,6.866704,7.154386,7.272169,6.786661,7.559851,6.712553,7.049026,7.559851,6.866704,5.419785,7.154386,6.953715,7.154386,7.049026,7.405701,7.559851,7.405701,7.405701,7.272169,6.712553,7.049026,7.272169,6.518397,6.866704,7.559851,7.405701,6.712553,7.049026,6.019406,7.049026,4.70722,7.154386,7.559851,7.559851,7.272169,7.405701,6.579022,5.240737,7.154386,7.405701,6.786661,7.154386,6.019406,7.272169,7.559851,6.786661,6.953715,5.768092,7.272169,7.154386,7.272169,7.559851,6.518397,3.502286,7.049026,7.559851,7.154386,7.405701,7.049026,7.154386,6.643561,7.405701,7.272169,4.515329,6.953715,7.559851,5.544948,7.405701,7.405701,4.615412,6.307088,6.953715,7.559851,7.272169,7.405701,7.272169,5.177223,7.272169,7.559851,6.407172,7.405701,7.049026,7.154386,3.558597,7.405701,7.559851,6.786661,6.355878,6.953715,6.953715,7.049026,7.559851,5.796263,7.405701,7.559851,6.579022,6.786661,7.154386,6.579022,7.405701,6.712553,6.786661,7.405701,7.405701,6.461239,7.272169,7.742173,6.216117,7.154386,7.272169,6.307088,7.559851,6.786661,5.192728,7.559851,7.965316,6.786661,5.132103,6.307088,7.742173,7.405701,6.173557,7.742173,4.65113,7.742173,7.742173,7.154386,7.559851,7.154386,7.559851,6.055774,7.559851,7.405701,6.953715,7.049026,7.742173,6.132735,7.049026,7.742173,7.742173,7.742173,7.049026,7.272169,7.742173,7.559851,7.154386,7.154386,3.738483,6.866704,7.049026,7.559851,7.559851,7.405701,7.049026,7.559851,6.643561,7.559851,7.559851,7.272169,7.049026,6.866704,6.518397,6.019406,7.049026,7.559851,6.093514,7.559851,4.624223,7.405701,7.559851,7.154386,7.049026,7.405701,7.559851,5.344278,7.559851,7.559851,7.405701,7.559851,5.950413,6.579022,5.885875,5.855103,6.307088,7.559851,6.019406,7.154386,6.407172,5.381319,6.518397,7.559851,7.405701,7.154386,7.154386,7.559851,7.405701,7.559851,6.712553,7.154386,7.405701,6.518397,7.049026,6.355878,7.559851,7.405701,8.252998,6.643561,7.742173,7.272169,7.559851,6.712553,6.093514,6.866704,6.712553,6.518397,6.355878,7.559851,7.742173,6.786661,7.405701,6.260568,7.405701,7.559851,7.272169,7.559851,7.272169,7.559851,6.173557,7.272169,6.407172,3.589559,7.405701,5.308559,6.786661,6.643561,7.154386,7.405701,7.272169,7.272169,7.405701,7.559851,7.049026,6.712553,5.48041,7.742173,7.742173,4.54759,7.405701,6.355878,5.161956,6.786661,7.405701,6.786661,7.272169,7.559851,3.454457,6.953715,7.559851,7.405701,6.712553,7.742173,7.405701,5.613941,6.866704,6.643561,6.866704,7.272169,7.405701,7.272169,6.216117,7.154386,6.173557,6.953715,7.049026,7.559851,6.786661,6.173557,7.405701,6.786661,6.866704,6.307088,7.559851,6.260568,7.405701,7.405701,3.692129,7.272169,7.049026,7.272169,7.559851,6.786661,6.518397,6.579022,7.405701,7.559851,7.559851,7.559851,7.405701,7.405701,5.740693,5.567421,7.559851,7.272169,7.559851,7.742173,7.742173,5.688049,7.559851,5.768092,6.712553,5.45979,7.154386,7.559851,6.866704,7.742173,7.049026,5.326259,7.154386,7.559851,7.742173,7.272169,6.355878,7.742173,7.154386,6.579022,7.742173,7.742173,7.742173,7.272169,7.742173,7.405701,7.742173,7.742173,6.093514,7.559851,6.786661,6.461239,7.405701,6.953715,7.154386,7.559851,7.742173,7.965316,5.662731,7.405701,7.405701,7.405701,7.559851,5.885875,7.559851,7.405701,7.154386,6.786661,6.643561,7.405701,6.643561,7.272169,7.559851,7.742173,7.559851,5.061151,7.559851,7.049026,7.154386,7.405701,7.154386,7.405701,7.742173,5.855103,7.559851,7.742173,7.559851,6.579022,6.579022,5.796263,5.82525,6.307088,7.154386,7.559851,6.355878,7.272169,6.461239,7.405701,6.786661,6.643561,5.061151,4.276437,7.559851,7.154386,7.049026,7.559851,7.405701,7.559851,7.405701,6.173557,7.154386,6.712553,6.866704,5.590411,7.405701,7.559851,7.405701,7.049026,6.712553,7.272169,7.405701,7.272169,7.272169,7.154386,5.917624,7.272169,7.272169,7.559851,6.953715,6.355878,7.559851,7.559851,7.559851,5.439588,6.260568,7.405701,6.712553,7.742173,6.643561,7.272169,7.559851,5.82525,7.559851,7.405701,7.272169,5.257266,6.518397,7.559851,7.405701,6.055774,7.559851,5.419785,7.742173,7.559851,7.559851,6.712553,6.866704,6.866704,6.866704,7.405701,6.712553,6.712553,7.405701,7.559851,5.950413,7.405701,7.272169,6.786661,7.559851,7.559851,7.049026,7.559851,7.272169,5.688049,6.866704,7.559851,7.154386,7.559851,5.768092,4.65113,6.953715,6.173557,7.272169,6.953715,7.559851,7.049026,6.216117,7.405701,6.518397,6.866704,6.953715,4.347664,7.272169,8.252998,5.855103,6.579022,7.272169,7.154386,5.034123,7.405701,7.405701,6.786661,6.712553,6.786661,7.559851,7.559851,6.786661,7.272169,6.518397,6.019406,7.405701,7.559851,4.885703,6.260568,5.950413,5.768092,6.216117,7.405701,7.405701,7.742173,7.049026,7.154386,7.405701,7.742173,7.405701,5.917624,7.559851,6.579022,7.049026,6.260568,7.405701,7.272169,7.272169,7.559851,7.559851,3.727593,7.742173,7.559851,6.407172,7.405701,6.712553,7.405701,6.953715,7.272169,7.272169,5.950413,7.742173,4.920794,7.154386,6.019406,7.559851,7.559851,6.786661,7.272169,7.272169,7.559851,7.272169,5.103116,7.405701,6.307088,7.272169,7.272169,4.819011,6.866704,6.712553,7.559851,7.405701,7.405701,7.559851,7.272169,5.714025,4.660263,7.049026,6.643561,7.405701,6.712553,7.272169,5.613941,7.559851,7.049026,5.855103,6.712553,7.405701,7.405701,7.154386,6.712553,6.579022,6.461239,6.712553,7.049026,6.407172,7.272169,5.638039,7.154386,6.055774,7.405701,7.405701,7.405701,5.192728,6.866704,6.712553,6.132735,7.559851,7.559851,6.216117,7.559851,6.019406,7.405701,7.405701,7.154386,6.953715,6.786661,6.307088,7.154386,6.518397,5.984315,7.154386,7.272169,7.272169,7.405701,7.559851,5.855103,6.132735,6.786661,7.559851,7.559851,6.461239,7.405701,7.559851,7.559851,7.405701,7.154386,6.643561,5.590411,7.559851,6.355878,6.173557,5.544948,6.866704,7.154386,6.712553,6.260568,7.405701,7.272169,7.049026,7.559851,7.405701,7.405701,7.272169,6.786661,7.559851,6.518397,7.154386,7.559851,7.272169,6.579022,7.272169,7.049026,6.461239,6.866704,7.405701,7.405701,6.643561,6.953715,7.272169,7.742173,7.405701,7.559851,6.260568,7.049026,5.522969,7.272169,6.712553,7.559851,7.049026,5.82525,7.742173,7.272169,7.742173,6.953715,6.643561,6.786661,5.274073,5.855103,5.688049,7.559851,7.559851,5.82525,6.712553,5.48041,7.405701,7.559851,7.559851,7.272169,7.742173,7.272169,6.518397,3.080622,7.559851,7.405701,5.400367,7.559851,6.786661,7.405701,7.559851,6.953715,7.405701,7.559851,7.154386,6.866704,6.093514,7.405701,7.272169,7.559851,7.405701,6.953715,5.326259,7.559851,7.405701,7.405701,6.173557,5.950413,7.049026,6.953715,6.093514,6.953715,7.405701,6.643561,7.559851,6.518397,6.953715,4.233617,6.712553,7.272169,6.786661,7.272169,7.049026,7.405701,7.559851,6.866704,7.154386,6.866704,7.049026,5.714025,6.055774,6.786661,7.154386,6.866704,7.154386,3.926661,6.712553,7.405701,7.049026,6.712553,6.786661,7.559851,6.579022,6.866704,6.786661,6.216117,6.712553,6.407172,6.216117,7.405701,6.355878,6.579022,6.866704,6.953715,7.272169,7.405701,6.866704,7.559851,3.709704,6.407172,7.559851,7.559851,7.405701,7.405701,6.953715,7.405701,7.559851,7.154386,7.559851,7.272169,7.559851,6.579022,7.405701,7.049026,7.405701,7.559851,7.049026,7.049026,7.272169,5.688049,7.559851,7.559851,6.518397,7.405701,6.461239,6.712553,5.034123,7.405701,6.355878,7.742173,7.559851,6.953715,7.272169,7.405701,7.049026,7.049026,3.999753,7.272169,7.272169,7.405701,6.866704,7.272169,7.272169,7.154386,5.522969,6.173557,6.355878,7.405701,6.355878,4.461262,7.049026,7.559851,7.049026,7.154386,7.272169,5.308559,6.712553,5.567421,6.953715,4.204116,7.154386,7.272169,6.307088,6.953715,7.559851,7.559851,7.154386,6.712553,7.154386,7.742173,4.204116,6.260568,7.559851,7.049026,7.559851,7.405701,7.559851,6.953715,6.579022,4.93277,6.643561,7.272169,4.142125,7.559851,7.559851,6.712553,7.272169,7.559851,7.559851,7.965316,7.742173,5.740693,7.272169,6.518397,5.82525,7.272169,7.405701,6.019406,7.559851,6.355878,6.019406,6.866704,7.272169,7.742173,5.007805,6.407172,6.407172,6.953715,6.407172,7.559851,5.688049,7.965316,6.579022,5.950413,7.049026,7.154386,7.559851,7.405701,7.559851,6.355878,6.786661,7.272169,7.272169,7.405701,5.257266,7.154386,6.866704,7.559851,6.712553,4.7769,7.405701,5.768092,6.712553,3.320925,7.559851,7.405701,4.726638,7.154386,6.953715,6.019406,7.742173,7.559851,7.405701,7.154386,5.381319,5.638039,6.260568,6.307088,6.407172,5.82525,6.866704,4.606679,7.405701,6.518397,7.049026,6.093514,6.643561,6.019406,7.559851,7.049026,7.559851,6.093514,7.559851,7.154386,7.742173,5.82525,5.662731,7.405701,5.074945,4.726638,7.272169,7.559851,4.885703,7.272169,7.559851,7.272169,7.272169,4.678782,7.559851,7.559851,7.272169,7.405701,7.154386,5.007805,7.272169,7.049026,5.419785,6.953715,7.272169,6.712553,6.953715,7.742173,6.786661,7.559851,5.950413,6.866704,7.405701,4.461262,7.559851,7.742173,7.559851,7.272169,7.742173,7.742173,7.742173,4.862974,7.559851,7.154386,7.742173,5.855103,6.786661,7.272169,7.272169,6.518397,7.405701,6.055774,6.132735,5.984315,3.976332,7.154386,5.82525,6.953715,7.559851,7.559851,7.742173,6.953715,7.405701,6.786661,7.742173,6.786661,6.019406,7.559851,7.272169,7.559851,7.154386,7.559851,6.132735,7.272169,6.786661,7.742173,7.742173,6.461239,7.742173,6.579022,7.154386,6.643561,7.742173,7.272169,7.559851,7.272169,6.461239,7.559851,7.405701,7.742173,2.182261,7.742173,7.742173,7.742173,4.7769,7.742173,7.272169,7.559851,7.742173,7.405701,7.405701,7.272169,5.381319,6.216117,6.712553,6.643561,6.355878,7.154386,7.559851,6.260568,6.953715,7.742173,7.049026,5.662731,6.093514,7.049026,7.559851,6.786661,7.559851,7.405701,7.272169,7.405701,6.216117,6.407172,5.688049,7.742173,6.518397,6.260568,5.061151,7.272169,7.559851,6.093514,6.019406,7.742173,7.742173,5.82525,7.272169,6.866704,7.742173,6.055774,7.742173,5.613941,6.132735,7.405701,7.405701,7.742173,7.742173,6.643561,6.093514,7.272169,5.419785,7.405701,7.405701,7.742173,7.405701,6.786661,6.866704,7.405701,7.405701,7.272169,6.866704,7.272169,6.866704,7.742173,7.405701,7.272169,5.45979,6.173557,6.355878,6.786661,6.786661,7.965316,7.742173,7.405701,7.742173,5.522969,7.405701,5.381319,7.559851,6.866704,7.272169,5.020877,6.712553,7.742173,6.579022,6.643561,7.272169,4.642081,7.272169,6.712553,7.154386,7.742173,7.559851,7.742173,7.742173,7.742173,7.049026,3.702637,7.559851,7.742173,7.154386,7.272169,7.154386,6.579022,6.786661,7.742173,6.093514,5.855103,7.405701,7.405701,7.405701,7.559851,7.742173,5.522969,7.405701,7.742173,7.559851,7.742173,7.742173,7.965316,7.154386,6.518397,7.405701,6.953715,6.953715,7.742173,7.742173,3.790929,7.405701,6.019406,7.405701,7.154386,7.154386,8.252998,7.965316,5.638039,7.559851,6.786661,5.047546,7.405701,7.154386,5.885875,5.224476,7.742173,7.559851,7.405701,7.559851,6.643561,7.559851,6.407172,7.405701,2.931616,7.742173,5.439588,7.559851,7.272169,7.742173,6.712553,7.559851,7.742173,7.559851,7.049026,7.049026,7.742173,7.559851,7.559851,7.272169,6.866704,7.559851,6.953715,7.742173,6.307088,7.405701,7.742173,7.559851,7.405701,7.049026,7.742173,7.742173,7.405701,5.007805,7.405701,7.154386,6.866704,6.786661,7.154386,6.953715,7.742173,7.742173,7.405701,6.355878,6.216117,7.559851,7.965316,7.742173,7.154386,7.742173,7.272169,7.559851,7.742173,7.405701,7.272169,7.965316,7.742173,7.049026,7.742173,7.272169,6.518397,7.049026,7.559851,6.093514,5.885875,7.742173,7.742173,7.559851,7.405701,7.742173,7.742173,7.742173,7.742173,7.405701,3.018331,6.055774,7.559851,7.154386,7.272169,7.559851,7.559851,7.742173,7.559851,7.742173,7.049026,7.742173,7.405701,7.154386,7.405701,6.866704,7.742173,6.355878,7.272169,7.272169,7.559851,6.579022,6.355878,7.559851,7.272169,7.154386,7.405701,6.579022,5.688049,6.407172,7.405701,7.559851,7.559851,7.559851,6.712553,7.405701,7.405701,7.559851,3.345258,6.953715,7.154386,7.405701,7.154386,7.272169,5.768092,7.405701,7.559851,7.559851,7.559851,6.953715,7.559851,6.407172,7.154386,6.461239,6.712553,5.088931,7.559851,7.559851,7.049026,4.270206,6.643561,7.405701,6.786661,7.272169,7.154386,7.405701,7.405701,7.405701,7.559851,6.953715,5.344278,6.953715,7.049026,7.742173,6.407172,7.559851,7.405701,7.154386,7.405701,7.405701,7.405701,6.055774,3.753189,7.559851,6.866704,6.461239,7.405701,7.559851,7.154386,7.405701,7.272169,7.559851,6.461239,4.862974,7.049026,7.559851,6.307088,7.559851,7.405701,7.405701,5.344278,7.405701,7.405701,7.559851,7.405701,7.405701,7.405701,6.712553,6.866704,7.154386,7.272169,6.260568,7.559851,7.154386,4.115169,7.154386,7.154386,6.953715,7.154386,6.712553,6.786661,7.559851,6.786661,7.405701,6.866704,7.405701,7.405701,7.559851,6.579022,6.579022,6.173557,7.272169,7.049026,5.855103,7.405701,5.208476,6.579022,7.559851,7.559851,5.544948,5.020877,7.559851,6.132735,7.405701,7.154386,7.742173,7.405701,7.272169,7.559851,6.953715,5.613941,7.742173,7.405701,7.405701,6.712553,7.742173,5.950413,6.093514,6.260568,7.272169,7.272169,7.405701,6.712553,7.272169,5.240737,6.055774,6.786661,6.518397,7.154386,6.093514,7.405701,5.501463,7.154386,4.164225,7.405701,7.272169,7.405701,7.405701,6.712553,6.579022,7.405701,7.049026,6.579022,7.049026,7.405701,5.855103,6.866704,7.049026,7.154386,6.461239,7.559851,7.559851,6.786661,7.405701,6.260568,6.093514,7.559851,5.855103,7.405701,6.953715,7.405701,7.405701,6.712553,7.405701,5.192728,7.272169,7.559851,5.740693,7.559851,7.272169,6.093514,7.559851,6.173557,7.405701,7.405701,7.272169,7.559851,4.539426,7.272169,6.866704,7.154386,7.272169,6.786661,5.885875,6.712553,6.712553,6.866704,4.507424,7.405701,7.049026,7.405701,7.405701,7.272169,7.272169,7.154386,6.019406,7.405701,6.953715,7.559851,7.559851,6.579022,7.049026,4.142125,6.786661,4.270206,7.049026,7.154386,7.272169,5.984315,6.132735,6.518397,5.855103,7.154386,6.355878,7.049026,6.307088,4.969584,6.953715,7.405701,6.712553,7.405701,7.272169,7.405701,6.786661,6.260568,6.132735,7.405701,5.567421,6.866704,7.405701,7.742173,7.559851,7.559851,6.786661,7.405701,7.742173,6.953715,7.049026,7.559851,7.559851,5.855103,7.154386,6.786661,6.173557,3.076849,6.866704,6.307088,7.049026,7.272169,7.559851,7.559851,7.559851,7.405701,6.173557,7.272169,6.307088,7.272169,7.559851,7.405701,7.272169,7.154386,6.786661,7.742173,6.055774,7.049026,7.742173,6.307088,7.405701,7.154386,6.518397,7.742173,6.518397,6.866704,7.559851,8.252998,5.224476,7.559851,7.559851,7.049026,5.917624,7.049026,7.405701,7.559851,5.208476,7.559851,6.518397,7.154386,7.559851,7.405701,5.950413,7.405701,7.559851,5.688049,5.950413,6.866704,5.662731,7.559851,6.579022,7.559851,6.216117,7.405701,5.381319,7.559851,7.405701,6.055774,6.407172,7.559851,6.579022,7.559851,7.559851,7.559851,7.272169,7.272169,7.559851,6.712553,4.840751,7.272169,7.049026,7.559851,7.272169,6.866704,7.154386,7.559851,7.405701,6.953715,7.272169,7.559851,7.154386,6.866704,5.567421,7.559851,5.638039,7.559851,7.272169,7.559851,4.994902,7.272169,5.419785,7.559851,6.260568,7.405701,7.049026,7.049026,6.407172,6.866704,7.049026,5.061151,7.559851,6.643561,7.559851,7.049026,4.920794,7.559851,7.559851,7.405701,6.518397,6.643561,7.272169,6.355878,7.272169,3.222561,7.742173,7.154386,7.154386,7.154386,7.154386,7.559851,7.154386,7.272169,7.154386,7.559851,7.405701,7.405701,6.055774,7.405701,7.272169,6.712553,6.953715,7.272169,7.559851,7.405701,7.742173,7.559851,6.953715,4.874274,7.559851,7.559851,7.742173,7.405701,7.272169,5.740693,7.272169,7.559851,6.712553,6.866704,7.405701,6.216117,7.154386,4.43163,7.272169,7.272169,5.439588,6.518397,7.049026,7.154386,6.953715,6.260568,7.154386,6.866704,5.590411,7.559851,4.73649,7.559851,7.154386,6.579022,7.559851,6.643561,5.362627,7.154386,7.154386,5.688049,7.272169,7.405701,4.93277,7.559851,6.461239,3.802535,7.559851,7.405701,6.953715,7.559851,7.405701,6.407172,7.272169,7.405701,6.953715,7.559851,7.154386,6.407172,5.82525,6.866704,7.965316,7.272169,6.786661,7.049026,3.592709,6.643561,7.559851,7.405701,7.559851,7.559851,6.579022,7.405701,6.786661,7.405701,7.559851,5.984315,7.272169,3.462733,7.405701,7.559851,6.518397,7.272169,7.559851,7.154386,7.405701,7.272169,7.405701,7.405701,7.742173,7.559851,6.866704,7.559851,7.742173,7.742173,5.020877,7.742173,7.405701,6.953715,7.559851,7.559851,7.272169,7.154386,6.712553,7.405701,7.742173,3.350196,6.307088,7.405701,7.559851,7.559851,7.559851,7.742173,7.742173,6.579022,6.953715,7.742173,7.272169,5.613941,7.272169,7.405701,7.742173,7.559851,7.559851,7.405701,7.559851,7.742173,6.518397,6.786661,5.48041,7.742173,5.984315,7.559851,7.272169,7.742173,6.307088,7.742173,4.851801,7.559851,7.559851,7.742173,7.559851,4.018892,7.154386,6.019406,7.559851,7.742173,6.461239,7.272169,6.953715,7.742173,6.132735,7.049026,6.461239,7.405701,7.272169,3.411439,7.559851,7.154386,6.866704,7.559851,7.742173,7.742173,7.559851,7.559851,7.742173,7.742173,6.260568,7.742173,7.154386,7.405701,7.742173,5.48041,7.405701,7.965316,7.154386,7.559851,6.216117,6.093514,7.559851,4.49958,7.965316,7.154386,7.742173,7.405701,6.866704,7.154386,7.742173,6.579022,4.301755,7.154386,7.405701,7.405701,7.965316,7.154386,7.742173,7.272169,6.643561,6.866704,7.049026,7.049026,7.742173,7.559851,7.049026,7.154386,3.668031,7.559851,7.405701,6.518397,6.579022,7.154386,7.742173,7.742173,7.559851,7.405701,7.559851,7.272169,7.742173,7.272169,6.461239,7.559851,7.405701,7.559851,6.307088,7.559851,6.866704,6.407172,7.742173,6.786661,7.742173,6.307088,5.439588,7.405701,7.405701,7.272169,6.518397,7.742173,7.742173,7.742173,4.606679,7.742173,7.742173,7.272169,7.154386,7.742173,7.742173,4.053293,7.559851,7.559851,7.742173,7.965316,7.559851,6.093514,7.559851,7.559851,6.518397,6.866704,5.362627,7.742173,7.272169,7.049026,6.216117,8.252998,7.559851,7.272169,7.405701,6.307088,7.742173,7.405701,7.272169,6.866704,6.307088,7.559851,6.866704,7.154386,7.272169,7.405701,5.439588,7.049026,7.559851,5.885875,5.688049,7.272169,7.272169,6.132735,7.559851,7.154386,4.920794,7.049026,7.272169,7.049026,5.501463,7.559851,6.579022,7.559851,7.405701,6.643561,7.559851,7.405701,7.272169,7.272169,7.559851,5.567421,7.559851,7.742173,6.173557,7.405701,7.559851,7.154386,7.559851,7.154386,6.055774,7.154386,7.405701,4.797734,5.796263,7.559851,7.559851,5.117504,7.405701,7.559851,7.272169,6.518397,6.712553,6.786661,6.216117,6.407172,6.953715,6.866704,6.643561,7.154386,6.712553,7.154386,7.405701,7.405701,6.866704,7.405701,7.405701,6.712553,7.742173,7.049026,7.742173,7.559851,6.786661,6.407172,7.405701,5.917624,7.049026,6.866704,6.953715,5.291168,7.405701,7.272169,6.518397,7.272169,7.154386,6.786661,6.055774,5.950413,7.405701,5.885875,7.405701,7.559851,6.786661,7.154386,6.643561,7.559851,6.307088,7.405701,7.405701,7.559851,6.953715,7.405701,7.272169,6.055774,6.866704,4.660263,7.405701,6.019406,7.559851,7.559851,7.405701,7.154386,7.405701,6.307088,7.405701,7.559851,7.405701,6.132735,7.154386,6.093514,7.405701,7.405701,6.712553,7.272169,5.796263,7.272169,7.272169,6.019406,5.132103,7.559851,6.866704,5.917624,6.712553,7.559851,6.953715,7.049026,7.405701,6.518397,7.272169,7.049026,7.154386,7.154386,7.559851,7.405701,7.272169,7.154386,7.272169,7.559851,5.984315,7.559851,7.049026,7.154386,7.049026,4.787263,6.866704,7.272169,6.786661,6.953715,7.559851,7.405701,7.405701,7.405701,7.405701,7.272169,6.953715,7.559851,7.272169,7.272169,7.272169,7.559851,5.274073,6.260568,6.579022,6.307088,7.559851,7.154386,6.579022,7.559851,7.154386,6.407172,7.049026,5.950413,7.559851,7.154386,6.866704,7.405701,7.272169,7.559851,6.643561,7.559851,5.381319,6.866704,6.579022,6.643561,7.154386,6.953715,5.344278,6.712553,7.154386,5.638039,6.093514,6.712553,7.742173,7.154386,6.355878,7.405701,5.146918,6.461239,6.260568,7.559851,6.866704,6.307088,7.405701,6.866704,6.712553,6.643561,7.049026,7.272169,7.154386,4.598021,7.559851,7.405701,7.559851,7.559851,7.405701,7.272169,5.855103,7.405701,6.866704,7.272169,6.712553,5.984315,7.405701,6.643561,7.559851,7.559851,7.272169,7.742173,7.154386,4.374877,6.866704,7.405701,7.049026,6.355878,6.643561,7.559851,7.559851,7.559851,6.643561,6.712553,7.405701,5.522969,7.154386,7.559851,7.559851,5.638039,7.405701,6.953715,6.712553,7.049026,6.307088,7.559851,6.132735,6.786661,7.742173,6.643561,6.866704,7.742173,5.117504,7.559851,7.742173,7.272169,7.742173,7.742173,7.742173,6.643561,5.885875,6.355878,6.019406,7.405701,7.405701,6.866704,7.272169,5.020877,6.518397,6.355878,7.559851,6.407172,6.953715,6.055774,7.154386,6.786661,7.559851,7.154386,6.786661,7.965316,7.559851,7.559851,7.272169,6.355878,7.559851,6.132735,7.154386,6.579022,6.786661,7.559851,7.559851,7.405701,7.154386,5.662731,7.559851,6.643561,7.272169,7.405701,6.953715,7.405701,7.154386,6.355878,7.559851,6.866704,6.866704,5.82525,7.154386,6.866704,6.866704,3.58017,7.559851,7.559851,5.768092,7.405701,7.272169,7.272169,7.559851,7.559851,7.405701,6.260568,7.272169,7.154386,7.559851,7.559851,7.405701,7.154386,7.405701,7.272169,7.272169,4.862974,7.559851,7.154386,5.662731,5.308559,7.559851,7.559851,7.154386,7.154386,7.559851,7.559851,5.590411,4.874274,7.272169,6.355878,7.559851,7.154386,6.953715,6.866704,7.272169,7.405701,7.559851,6.132735,6.953715,5.917624,7.272169,7.272169,7.405701,7.049026,7.272169,7.405701,7.559851,7.405701,6.132735,6.461239,7.272169,7.272169,6.866704,6.953715,6.407172,7.272169,7.405701,4.606679,7.559851,4.7769,7.559851,7.559851,6.307088,7.559851,6.953715,7.154386,7.742173,7.154386,7.272169,7.742173,7.049026,7.049026,5.740693,7.049026,7.559851,7.559851,7.405701,7.154386,7.154386,7.154386,6.786661,7.559851,7.405701,7.405701,7.405701,6.579022,6.953715,6.953715,5.291168,7.272169,7.405701,7.154386,6.216117,7.559851,7.049026,7.272169,7.559851,5.007805,6.866704,7.272169,6.173557,7.559851,7.405701,4.70722,7.272169,6.132735,7.049026,7.559851,7.559851,6.866704,6.786661,7.742173,5.796263,6.712553,6.866704,7.559851,7.272169,7.559851,7.559851,7.742173,7.405701,7.272169,7.405701,7.405701,7.154386,7.742173,7.405701,7.405701,7.742173,7.405701,7.742173,7.154386,4.746441,7.742173,7.742173,5.796263,7.742173,7.559851,7.272169,6.953715,6.786661,7.965316,7.742173,7.272169,7.405701,7.405701,7.154386,6.579022,4.54759,7.742173,7.742173,6.355878,7.405701,7.405701,7.154386,7.742173,7.559851,6.216117,7.742173,7.272169,5.984315,7.742173,7.742173,5.885875,6.132735,5.257266,6.055774,7.272169,6.132735,7.272169,7.742173,3.465507,7.742173,6.866704,7.742173,5.885875,7.559851,6.866704,7.742173,7.742173,7.742173,7.559851,7.559851,7.559851,7.742173,7.742173,7.742173,7.154386,7.559851,7.559851,7.405701,7.742173,7.742173,5.917624,5.522969,7.559851,7.272169,5.885875,7.405701,2.677049,7.559851,6.786661,7.405701,7.965316,6.579022,7.742173,7.405701,7.742173,7.154386,7.049026,6.643561,7.559851,7.742173,7.272169,7.272169,7.049026,7.272169,7.559851,7.405701,7.049026,7.559851,6.712553,6.786661,7.559851,7.559851,7.272169,6.786661,7.559851,7.559851,6.407172,6.866704,6.953715,7.559851,5.984315,7.559851,7.405701,6.643561,7.049026,6.953715,5.400367,4.153114,6.518397,7.049026,7.405701,7.559851,4.395784,7.405701,7.405701,7.559851,6.407172,6.260568,7.272169,6.518397,4.851801,6.866704,6.953715,7.405701,7.272169,5.400367,7.154386,5.768092,7.154386,4.716882,7.405701,6.579022,6.461239,7.272169,7.272169,6.643561,7.405701,6.953715,7.405701,3.814276,5.308559,7.049026,6.953715,7.154386,7.154386,7.742173,7.272169,7.272169,6.461239,7.272169,7.559851,7.559851,5.613941,7.272169,7.559851,6.643561,6.216117,6.216117,5.613941,7.559851,6.953715,7.154386,7.559851,7.559851,8.252998,7.272169,6.260568,6.407172,4.301755,7.154386,7.405701,6.866704,6.953715,7.405701,7.049026,6.173557,7.559851,6.786661,6.786661,7.049026,6.216117,7.559851,7.742173,2.176121,7.559851,6.866704,7.559851,6.953715,7.049026,7.742173,6.407172,6.953715,7.405701,7.272169,5.224476,7.559851,6.643561,7.049026,7.559851,5.885875,6.786661,5.855103,6.518397,5.917624,7.559851,5.613941,7.559851,7.559851,7.559851,7.742173,6.786661,5.291168,6.866704,5.740693,7.049026,6.786661,7.559851,7.559851,6.866704,6.786661,6.643561,7.559851,5.950413,6.712553,6.461239,6.953715,7.559851,6.866704,6.712553,6.866704,7.559851,7.154386,6.355878,6.643561,5.950413,6.461239,6.786661,7.559851,7.559851,6.518397,6.307088,6.643561,6.953715,5.45979,7.272169,7.049026,7.559851,7.154386,7.272169,6.712553,7.154386,5.544948,5.950413,4.572487,6.712553,7.049026,6.579022,7.154386,6.407172,5.638039,7.154386,7.559851,6.579022,5.047546,6.093514,6.461239,5.381319,7.154386,4.885703,6.786661,6.786661,6.355878,7.742173,6.643561,6.786661,7.559851,7.559851,6.260568,7.405701,7.272169,6.786661,6.579022,6.953715,6.712553,7.405701,6.216117,7.272169,7.272169,5.638039,6.579022,5.714025,5.855103,7.559851,7.559851,7.559851,7.405701,6.173557,7.559851,6.355878,4.726638,7.405701,7.049026,6.786661,7.559851,7.272169,7.559851,7.049026,7.405701,2.966416,7.559851,7.405701,7.405701,7.405701,7.559851,7.154386,6.132735,7.559851,7.559851,7.272169,7.742173,7.049026,6.953715,7.405701,6.355878,5.984315,7.272169,7.559851,6.712553,7.405701,7.559851,7.272169,7.405701,7.559851,7.272169,6.019406,6.953715,7.559851,7.154386,6.953715,7.154386,6.355878,7.559851,6.953715,7.559851,7.154386,7.559851,7.049026,5.522969,7.049026,7.154386,7.154386,7.559851,7.742173,7.049026,7.559851,7.272169,7.742173,6.953715,7.559851,7.742173,6.866704,6.173557,7.742173,3.870972,7.405701,7.272169,6.786661,7.154386,7.742173,6.786661,7.559851,7.742173,7.272169,7.154386,7.559851,7.559851,6.216117,7.742173,7.049026,6.355878,7.742173,7.742173,7.742173,7.742173,7.965316,4.028601,7.049026,7.559851,7.559851,7.742173,7.742173,7.272169,7.154386,7.272169,7.405701,5.308559,7.742173,7.559851,7.405701,7.742173,6.866704,6.461239,7.154386,5.501463,7.742173,5.768092,7.742173,7.742173,7.742173,6.786661,7.559851,7.154386,7.272169,7.405701,7.405701,5.82525,7.405701,7.405701,7.559851,6.307088,6.712553,7.154386,7.742173,6.786661,7.272169,7.965316,5.419785,7.742173,7.742173,6.260568,6.132735,7.559851,7.405701,7.559851,7.742173,7.742173,7.049026,7.405701,7.742173,7.049026,7.742173,7.559851,6.866704,7.742173,6.786661,6.712553,7.405701,5.45979,7.154386,7.272169,7.272169,7.405701,5.662731,6.132735,7.742173,6.407172,7.154386,7.559851,7.742173,6.518397,7.742173,5.544948,6.461239,7.272169,7.559851,7.049026,5.885875,7.742173,4.32773,7.154386,7.049026,7.154386,5.088931,6.866704,6.093514,6.461239,7.742173,6.518397,7.049026,7.559851,7.405701,4.340975,7.405701,7.405701,6.953715,7.742173,7.049026,7.742173,5.161956,7.559851,6.786661,7.559851,7.405701,6.093514,7.742173,6.132735,7.405701,6.953715,5.061151,7.405701,6.579022,7.742173,3.806433,5.917624,6.093514,7.272169,7.742173,7.154386,7.742173,6.019406,7.742173,7.559851,7.559851,7.272169,7.742173,7.405701,6.643561,6.407172,6.355878,7.405701,7.405701,7.559851,7.559851,6.953715,4.994902,7.559851,7.559851,6.055774,7.272169,6.355878,7.559851,7.559851,7.049026,7.559851,6.786661,7.559851,4.885703,7.559851,7.272169,6.643561,7.559851,5.714025,7.559851,6.579022,5.590411,7.559851,4.094115,7.405701,6.579022,7.049026,6.786661,7.405701,6.407172,7.154386,6.407172,7.405701,6.461239,6.307088,7.049026,6.712553,7.559851,6.712553,4.073496,7.272169,5.662731,7.049026,7.559851,7.965316,7.559851,7.559851,6.579022,7.272169,5.855103,6.407172,6.953715,4.920794,6.355878,7.559851,7.559851,7.559851,7.049026,7.154386,5.567421,7.049026,6.173557,7.559851,5.208476,6.712553,7.154386,7.405701,7.272169,6.712553,5.224476,7.272169,6.953715,6.953715,6.173557,7.154386,7.049026,6.461239,3.738483,5.362627,6.786661,6.712553,6.953715,6.953715,7.272169,6.953715,7.559851,7.559851,7.405701,7.405701,6.786661,5.48041,7.559851,6.518397,6.953715,6.866704,7.559851,5.82525,6.866704,7.405701,7.405701,6.866704,3.73121,6.055774,7.559851,6.216117,6.866704,6.055774,7.154386,6.355878,6.712553,6.866704,6.461239,7.559851,7.272169,6.132735,7.154386,7.049026,7.272169,7.559851,5.400367,5.917624,7.272169,6.407172,7.154386,6.579022,7.154386,5.984315,5.984315,6.518397,4.969584,7.154386,7.272169,6.173557,7.559851,6.355878,7.154386,7.559851,6.461239,7.559851,7.154386,6.307088,7.559851,5.240737,6.579022,7.405701,7.559851,7.049026,7.272169,7.049026,7.559851,5.192728,7.272169,5.855103,8.252998,6.579022,6.461239,5.917624,7.154386,5.796263,7.559851,5.638039,7.405701,6.712553,7.405701,7.559851,5.061151,6.953715,7.559851,5.82525,6.579022,6.866704,5.103116,7.049026,7.559851,6.407172,5.638039,7.272169,7.559851,6.216117,7.742173,2.255718,6.355878,7.405701,7.559851,7.405701,6.307088,4.829822,6.518397,6.953715,7.272169,7.559851,6.643561,5.522969,7.272169,7.559851,6.953715,6.518397,6.712553,7.154386,7.049026,7.405701,7.272169,6.579022,6.019406,7.405701,7.272169,7.049026,7.559851,6.579022,6.579022,6.786661,7.559851,4.829822,7.559851,7.405701,6.307088,5.796263,7.405701,5.501463,6.953715,6.518397,7.405701,7.559851,7.405701,6.953715,6.866704,7.154386,7.559851,6.953715,7.154386,7.049026,7.559851,7.405701,7.154386,7.405701,6.643561,7.559851,6.786661,6.579022,7.559851,7.559851,7.272169,6.786661,7.559851,6.093514,7.154386,7.272169,6.866704,7.272169,5.48041,6.518397,7.405701,7.049026,6.260568,7.272169,7.559851,7.272169,6.953715,5.590411,7.559851,7.154386,3.107444,7.049026,6.866704,7.154386,7.559851,7.405701,7.559851,7.049026,7.559851,7.049026,7.559851,7.559851,7.405701,7.405701,7.559851,5.638039,7.559851,7.559851,7.154386,6.579022,6.407172,7.742173,6.355878,7.049026,7.049026,7.559851,7.559851,7.559851,7.559851,7.742173,7.559851,6.579022,6.643561,6.866704,7.559851,7.559851,5.885875,7.559851,7.559851,7.559851],"coef":[0.993104,1.722638,0.213553,0.267835,0.959977,0.341555,0.460268,0.253804,0.678665,0.26201,0.181281,1.373144,0.691026,0.633507,0.596118,0.450461,3.451756,1.676317,0.737059,0.58906,0.597763,1.964645,0.249979,0.367194,1.429208,0.664318,0.994071,1.256479,0.314094,0.135015,0.293826,0.76763,0.486345,0.457708,0.619043,0.658062,3.2783,0.97964,1.05324,1.33513,2.414578,0.710669,0.25123,3.270375,0.428107,0.32171,0.457338,0.77855,0.334717,-0.057427,0.080347,0.511444,-0.100332,-0.089842,0.200551,-0.138771,-0.151858,0.655849,0.961536,0.749833,0.301665,0.909943,0.909943,0.376647,1.413168,0.651817,0.264661,0.496856,0.99373,0.766698,0.690808,0.791597,0.629336,0.629336,-0.112598,0.548053,0.58049,0.21342,0.285323,0.345621,0.838133,0.765134,1.307811,0.173164,0.173164,0.638875,0.56409,0.210394,0.210394,0.164192,0.401607,1.282688,0.358527,0.314735,-0.1475,0.537043,-0.043358,-0.125952,0.224416,-0.103066,0.266911,-0.168898,-0.184366,0.725823,0.344628,0.29432,0.242544,0.704497,-0.080097,2.384592,0.192423,0.170703,0.271393,2.374043,0.287003,0.349228,0.802828,0.276353,0.389505,0.286313,0.645967,0.084408,1.233021,0.418448,0.70158,0.727553,-0.775223,1.580524,0.179003,0.621366,0.984039,0.437669,0.581402,0.854834,0.365453,0.509504,0.84812,-0.099354,-0.520576,0.092494,0.256787,2.120678,0.471031,0.57197,0.615565,0.444611,0.42237,0.179003,-0.157816,-0.235331,-0.530994,0.31371,0.221679,0.018067,-0.064776,-0.353011,0.94778,-0.072538,-0.179673,-0.168821,-0.632873,0.22622,-0.121469,-0.079494,-0.284492,0.263841,-0.239317,-0.486116,-0.033706,0.030678,-0.122577,0.935466,-0.196953,-0.253044,-0.137002,0.553421,-0.311085,0.719298,0.580379,0.174629,-0.103917,0.28865,0.699278,-0.176905,0.505835,0.77937,-0.090212,-0.216282,-0.189961,-0.111128,-0.194886,-0.101363,0.585064,-0.106895,-0.083256,-0.328204,1.52809,-0.118329,0.719993,-0.165304,0.773148,1.234214,-0.200528,0.953349,-0.250054,-0.069639,0.215745,-0.230804,-0.114436,-0.362261,-0.115767,-0.633217,-0.30622,0.218436,0.553421,0.511444,-0.082766,-0.1394,-0.202483,-0.830112,-0.048303,-0.045673,-0.093051,-0.15143,-0.079376,-0.372287,-0.095145,1.159646,0.588633,0.391444,0.011639,-0.11965,-0.572267,-0.225705,-0.03751,-0.07074,-0.530002,-0.07285,-0.159358,-0.061315,0.981528,0.06219,0.544106,-0.105454,0.046689,0.331003,0.245581,-0.06046,0.761624,0.601454,-0.13172,0.124733,-0.119885,-0.14746,-0.319516,0.532277,-0.652844,-0.46783,-0.166959,-0.338453,-0.607644,-0.641769,-0.10751,-0.146372,0.137188,-0.17854,-0.068501,-0.194719,-0.116622,0.465459,-0.848677,-0.136318,0.371506,-0.098631,-0.230738,0.835625,-0.051626,0.136915,-0.193975,-0.126819,0.608806,0.509213,-0.067243,0.101814,-0.075873,-0.155871,-0.132536,-0.386365,-0.157672,-0.093737,-0.113386,-0.213104,-0.154344,0.040956,-0.133387,0.333982,0.184518,0.384815,-0.003943,-0.106661,0.451013,-0.080691,-0.288033,-0.115272,0.029782,-0.186501,-0.29999,0.635807,-0.266171,0.54258,0.176591,0.02639,-0.086639,-0.174647,0.077731,-0.732887,-0.111713,-0.069426,0.589451,0.489188,-0.364199,-0.142539,0.202102,-0.145318,-0.395248,1.15764,-0.058015,0.020753,-0.210629,-0.05495,-0.36866,0.135759,0.005149,-0.117335,-0.133544,0.274355,-0.186202,0.618048,0.446424,-0.130064,-0.11733,-1.264508,0.366617,-0.081638,0.300603,-0.048069,0.192625,0.659109,0.910664,-0.140245,0.699242,-0.123673,0.399098,0.729192,-0.98808,-0.052653,-0.044121,0.284107,-0.039244,-0.209569,-0.212997,-1.208263,-0.112189,0.359496,-0.125604,-0.249037,-0.153224,-0.095087,-0.166974,-0.072281,-0.126629,-0.165659,-0.031333,0.841922,0.716499,0.929364,-0.370871,-0.009043,0.506343,0.521898,0.687721,-0.080023,0.991586,0.367729,0.386775,1.427095,0.744571,0.538379,-0.134253,-0.163949,-0.271815,1.061429,-0.095587,-0.014589,0.446676,0.531204,-0.252348,0.328986,0.156695,0.095219,-0.083915,0.285864,-0.100327,-0.116948,-0.175275,0.313719,-0.293941,0.446133,-0.179441,-0.068845,-0.165011,0.644159,0.664979,-0.376899,0.940023,0.189386,-0.283681,-0.031169,-0.404481,-0.132833,-0.08923,-0.060641,-0.13308,-0.27516,-0.19921,0.275114,-0.246631,-0.13514,-0.063799,-0.099041,0.467984,-0.181157,-0.127036,-0.33672,-0.116578,-0.072356,-0.124285,0.475864,-0.118622,-0.249782,-0.185698,-0.091915,0.406187,-0.356246,0.416126,0.96247,0.217897,-0.421208,0.555176,0.307119,0.338218,-0.09491,0.059664,-0.037619,0.123742,-0.140254,0.223455,-0.022997,0.073608,-0.079015,-0.418321,0.11678,0.721115,-0.339954,0.741172,-0.377869,0.8887,1.912931,0.230387,0.596658,0.055831,0.281132,0.379772,-0.068525,-0.136534,0.794709,0.322454,-0.118138,0.794867,-0.365247,0.024733,-0.093589,-0.104894,-0.017356,-0.165734,-0.045434,-0.048081,0.394388,0.259817,1.205103,-0.196627,-0.12128,0.109244,-0.325316,-0.0478,-0.007592,-0.171738,-0.096444,0.323187,0.314094,-0.100375,-0.110929,-0.085437,-0.120886,-0.068154,-0.565407,-0.10599,-0.239372,-1.213084,-0.057755,-0.362721,-0.109993,-0.142971,-0.110591,0.94941,-0.1199,-0.145308,-0.117489,-0.065989,-0.144832,-0.164451,-0.106075,-0.126123,-0.060536,1.060908,0.20489,-0.39966,2.004075,0.107311,0.263359,0.796844,0.356393,-0.103466,5.258576,0.488998,0.016783,0.40233,0.681895,-0.355978,-0.178034,-1.079122,0.743052,0.219882,0.390525,0.184509,-0.027492,-0.200235,-0.419638,0.616467,0.201248,0.340175,0.358136,-0.355981,0.409235,1.585194,1.57338,0.521463,0.509569,0.026237,-0.140706,1.082934,0.334177,-0.118911,-0.897932,-0.017514,-0.704504,-0.066832,-0.067291,-0.140198,-0.264661,0.309622,-0.117032,-0.076363,-0.057079,-0.095649,0.535162,-0.211479,-0.57384,-0.352664,-0.076917,0.400656,-0.094089,-0.007893,-0.079057,-0.444792,-0.075799,-0.522596,0.176813,0.020266,-0.113663,-0.136173,-0.216879,-0.117084,-0.093231,1.928256,0.36641,0.365453,0.209571,0.332012,0.677705,-0.050435,-0.157799,-0.296884,-0.07497,-0.083663,0.287419,0.287163,0.250016,-0.116412,0.346249,-0.102875,0.935091,0.409851,0.784071,-0.453903,-0.093067,0.236034,0.603733,0.25968,0.141717,0.775694,2.326469,0.777777,0.735378,0.167286,0.045124,0.196458,-0.121278,-0.061821,-0.263933,-0.451951,-0.317559,0.298186,1.312218,0.088103,-0.066751,0.083233,0.241304,2.840985,0.173164,0.413992,0.511295,0.314094,0.382778,0.411473,0.080666,-0.663324,-0.027427,-0.053437,0.485098,-0.393524,1.303138,2.300383,2.268411,1.165909,-0.147311,-0.108311,1.011916,0.840634,0.877905,0.269941,-0.113949,0.372941,3.283173,-1.287158,-0.049133,-0.133903,-0.108281,-0.094111,-0.059755,-0.067377,-0.073704,-0.331027,-0.172965,0.291648,-0.366073,-0.630062,-0.091087,-0.092576,-0.154914,0.18559,0.18877,0.070316,0.049038,0.341456,0.341456,-0.030706,1.682454,0.956576,-0.321055,-0.275358,0.172634,1.135711,0.287003,0.394689,-0.424661,1.098174,1.000184,0.511444,0.53564,0.283944,0.947996,0.424898,0.162104,-0.228805,-0.101729,-0.019501,0.38733,-0.564425,-0.182199,-0.039698,-0.051956,1.691862,0.727553,0.085331,-0.036911,-0.088868,0.173818,0.018067,-0.288382,-0.186845,-0.07386,-0.036795,0.177924,1.102751,-0.414625,0.416624,1.236905,0.412452,0.192796,0.357478,0.221232,0.545533,0.475907,0.365453,0.500525,1.554937,0.799724,0.346663,-0.110969,-0.094879,-0.668806,-1.364657,-0.163098,-0.433681,-0.229888,-0.194998,0.6855,-0.082519,-0.319372,-0.110174,0.46558,0.929019,0.78847,-0.160925,-0.052907,-0.110539,0.729882,-0.333884,-0.184154,-0.263431,-0.399133,-0.106582,-0.118959,-0.24236,-0.199595,-0.169636,-0.099814,0.418923,1.160439,0.397445,-0.246786,0.178112,-0.607724,-0.094848,-0.483857,-0.413254,-0.034235,-0.536307,-0.273043,-0.115623,-0.082118,0.427809,-0.175102,-0.161493,0.592778,0.491353,-0.099735,-0.598566,-0.098461,1.290176,0.474814,-0.345338,0.169884,-0.237756,-0.120405,-0.100736,-0.087327,-0.821318,-0.124011,-0.070677,-0.301393,0.648887,-0.118682,-0.059068,0.265836,-0.10759,-0.085747,-0.457282,-0.045312,0.007544,-0.22705,-0.30285,-0.078108,-0.09021,-0.141907,-0.138234,-0.107581,0.618389,-0.142278,-0.428103,-0.184498,-0.402418,-0.106407,-0.178542,-0.610893,-0.144823,0.139534,-0.040077,-0.046761,-0.09828,-0.087776,-0.101164,-0.41063,0.020784,-0.11146,-0.159761,-0.08462,0.385177,0.428627,-0.133307,-0.068571,0.340599,1.218311,0.495551,0.28143,0.468196,-0.153716,-0.27661,-0.342896,0.410332,-0.167745,-0.178118,-0.423046,0.724902,-0.419435,-0.092846,-0.293601,-0.084232,0.239208,0.7526,-0.140784,0.362623,-0.15412,-0.347421,0.620811,-0.112367,0.00249,0.262454,-0.350337,-0.078714,-0.218842,0.970254,-0.284934,-0.004062,-0.402612,-0.054911,0.303684,0.756805,-0.166908,0.560662,0.047945,-0.410381,0.492568,1.161887,-0.000734,0.366042,-0.086586,0.419837,0.857814,0.273875,0.311362,-0.178507,-0.251956,0.701191,0.228163,0.126502,0.250197,-0.096506,0.375675,0.494541,0.549807,0.504675,0.853638,-0.282222,-0.162055,-0.325137,-0.236116,-0.155754,-0.249079,-0.106128,-0.11048,0.232564,0.557946,1.273986,0.13174,-0.19634,0.837666,-0.300476,-0.175505,-0.286479,-0.457431,1.162765,0.69293,0.47111,-0.302761,0.15126,-0.253318,-0.380556,-0.055361,-0.22314,1.6278,1.106843,-0.382383,-0.060801,-0.006746,-0.052167,-0.039985,-0.566371,-0.178459,-0.11264,-0.072068,0.383272,0.962774,-0.31673,0.97746,1.229529,-0.763046,-0.060658,-0.133592,-0.540575,-0.240003,0.287996,0.160994,0.143616,0.086289,0.002419,0.182487,-0.124413,-0.498215,2.708834,0.065949,0.00188,0.512943,-0.243697,-0.43979,0.373674,-0.179393,0.54344,-0.161567,-0.156246,0.58006,-0.136587,0.02874,-0.120513,-0.143325,-0.087698,0.361458,-0.198016,-0.998186,-0.258296,0.704189,0.054401,0.503042,0.674835,-0.127618,0.488741,-0.344786,-0.300926,0.202024,0.133174,0.326416,1.445853,-0.128208,3.996048,-0.258087,0.259005,0.454814,0.352263,0.337928,0.378103,0.226233,1.277947,-0.07994,0.619939,-0.148086,0.200339,-0.435204,-0.333501,-0.251714,0.155076,-0.139656,2.961939,0.432372,-0.056415,0.977044,0.426858,0.762346,-0.106322,0.269846,-0.254636,-0.082444,-0.297405,-0.36789,-0.348921,0.708193,-0.31134,0.913387,0.268633,1.406254,-0.192778,-0.090982,0.203058,-0.306825,-0.051395,0.195143,-0.103533,-0.113824,-0.079095,-0.147948,-0.065868,-0.115565,0.057597,-0.062243,-0.105226,-0.113436,-0.235895,-0.065516,0.153584,-0.08881,-0.266338,-0.114189,0.106658,0.321496,-0.152391,-0.141984,0.0509,0.276762,0.276762,0.571713,0.389798,0.208642,0.904002,-0.040735,-0.102187,-0.283829,-0.079584,0.0823,0.163754,-0.175945,0.088848,0.955469,0.955469,-0.064829,0.123894,-0.142563,-0.076575,-0.216481,-0.102067,0.481127,-0.068753,0.30374,-0.152219,-0.18027,-0.038617,-0.35192,-1.159409,-0.126537,-0.127854,-0.275833,-0.100969,0.121724,-0.859347,-0.266766,-0.616566,-0.147548,-0.899043,-0.059183,-0.149353,-0.258475,-0.157459,-0.142486,-0.09184,-0.164133,-0.343698,-0.133681,-0.145791,-0.952511,-0.001306,-0.093131,-0.11919,-0.049439,-0.080516,0.563402,-0.19362,0.332056,-0.600934,-0.245684,-0.118749,-1.807407,-0.028333,-0.078817,-0.148247,-0.130842,-0.031129,-0.063777,-0.097784,-0.079693,1.42739,0.204759,0.578529,-0.546032,-0.089148,-0.109017,0.151397,-0.063943,-0.304312,-0.076565,-0.255655,-0.222797,-0.117577,-0.44148,-0.248687,-0.171881,0.500163,-0.284975,-0.070158,-0.600258,-0.124837,-0.241168,0.474897,0.672509,-0.327714,-0.079649,0.417394,0.355813,-0.35563,-0.277463,-0.212814,-0.256084,-0.199678,-0.672377,-0.162319,-0.226265,-0.087179,0.225589,0.096712,-0.103337,0.01346,-0.35411,0.58927,0.737059,0.045157,-0.36067,0.405002,-0.293986,0.875971,0.105722,-0.070288,-0.050003,-0.147216,-0.796553,1.852855,-0.517648,-0.09046,-0.325478,-0.56896,-0.146048,-1.413457,-0.084932,-0.3569,-0.093338,-0.38236,-0.349211,0.264127,0.020345,0.29874,0.364609,-0.377642,-0.074201,-0.202768,-0.117969,0.373596,1.454977,-0.096224,-0.510719,0.009246,-0.063785,-0.051778,-0.92209,-0.092349,-0.156318,0.549365,0.549365,0.195247,0.165207,-0.120288,-0.0357,0.401355,0.133239,-0.784519,-0.190466,1.396126,-0.825435,0.01092,-0.114927,-0.339122,-0.19436,-0.101882,-0.238806,-0.145478,0.700715,0.561342,-0.055589,-0.752711,-0.060704,-0.034238,-0.135483,-0.131785,-0.084305,-0.084305,-0.116546,-0.721041,-0.07277,-0.022287,-0.097361,-0.363163,-0.118379,-0.158036,-0.100031,0.872814,0.375354,0.058753,0.600868,-0.526679,-1.076905,0.486832,-0.102868,0.265578,-0.100387,-0.087714,-0.123337,-0.064423,-0.050933,-0.262189,-0.111749,-0.235743,-0.473518,0.225601,-0.117931,-0.089927,0.173394,-0.110086,-0.623431,-0.126176,-0.19268,-0.092561,-0.109123,0.913634,-0.076666,2.220105,0.705008,-0.329311,-0.059585,-0.15795,-0.127331,0.051258,-0.31657,-0.060726,-0.074939,-0.301226,-4.457353,-0.056964,-0.034988,-0.04092,-0.34493,-0.041774,-0.062487,-0.111061,-0.04288,-0.179222,-0.088958,-0.252266,-0.400389,-0.218799,-0.195799,-0.148766,-0.237429,-0.058394,-0.056682,-0.15289,-0.104878,-0.064002,0.689975,-0.220872,-0.286843,-0.074285,-0.076245,-0.105009,-0.020234,-0.110362,-0.077309,-0.274661,-0.253051,-0.13133,-0.463416,-0.031941,-0.233054,-0.214084,-0.302877,-0.06626,-0.084061,-0.237034,-0.083916,-0.070738,-0.024391,-0.300505,-0.065068,-0.108514,-0.223886,-0.332528,0.080553,-0.080374,0.17805,-0.083468,-0.089137,-0.06463,-0.044076,-0.158999,-0.163532,-0.214183,-0.081019,-0.049767,-0.132002,-0.050869,-0.11974,-0.143651,-0.119555,-0.05317,-0.101647,-0.145194,-0.171958,-0.071565,-0.095405,-0.080418,-0.040563,-0.063052,-0.514865,-0.168602,-0.228952,-0.182311,-0.121982,-0.053494,-0.058976,-0.086353,0.226288,-0.498704,-0.055802,-0.15636,-0.052421,-0.212988,-0.075562,-0.495002,-0.107992,-0.036627,-0.199707,0.276623,0.159304,-1.190089,-0.092987,-0.148847,-0.202733,-0.038454,-0.032349,-0.068548,-0.046837,-0.075086,-0.281232,-1.859414,0.02253,-0.130181,-0.111929,-0.095718,-0.132506,-0.221966,-0.176461,-0.078512,-0.318135,-0.341342,-0.054339,0.3665,-0.076317,-0.078548,-0.095856,-0.454366,-0.220011,-0.072036,-0.057025,-0.12835,-0.087738,0.306425,-0.00625,-0.098443,-0.199961,0.747028,0.747028,0.509046,-0.045821,-0.517898,-0.111788,-0.241001,-0.087566,-0.100171,-0.15194,0.264816,-0.032696,0.043792,0.120118,-0.200669,0.204825,0.10015,-0.113347,-0.463583,-0.471682,-0.051218,-0.130861,-0.088043,-0.096301,1.391159,0.699242,0.793698,-0.44934,-1.19339,0.053465,-0.188315,0.593626,-0.079571,-0.100519,-0.175991,-0.031707,-0.182856,-0.092252,-0.112422,-0.184263,-0.058389,-0.040775,-0.077648,-0.156737,-0.164725,0.175324,-0.082629,-0.11026,-0.170622,0.291556,-0.081748,0.365453,-0.091598,0.322531,-0.065059,-0.059672,-0.09053,0.920365,-0.243954,-0.392023,-0.003773,-0.147303,-0.132959,-0.050465,0.313838,0.29105,-0.296885,0.583776,0.916375,-0.152332,-0.057587,-0.087621,0.724998,-0.166576,1.055502,0.016296,0.476333,-0.086786,-0.129731,-0.02302,-0.096858,-0.119595,0.248926,-0.069586,0.819818,0.268555,-0.03917,0.442328,0.073196,0.17555,-0.03489,-0.154984,0.187204,0.42361,0.42361,0.54155,0.54155,0.262219,0.23971,1.249836,-0.439457,1.066503,-0.138775,0.177819,0.34598,-0.252692,0.365453,-0.090124,0.262829,-0.111432,-0.059702,0.601983,-0.065866,-0.104537,0.42361,-0.236071,-0.141932,0.482393,-0.032381,-0.326013,0.463579,0.52262,0.309981,-0.140144,0.209309,-0.27169,0.295741,-0.413214,-0.214323,-0.078319,-0.093085,-0.14584,0.067841,-0.103971,-0.081878,0.649643,-1.3636,-0.093192,0.25364,-0.09354,-0.077854,-0.100347,-0.039353,-0.128458,-0.083919,-0.102175,-0.037294,-0.131585,-0.081279,-0.258766,-0.13198,0.01479,-0.198409,-0.111765,-0.1495,0.373875,-0.06727,-1.342518,-0.195958,-0.080962,-0.184954,-0.097184,-0.326276,-0.16337,-0.140436,-0.138263,-4.3e-05,-0.233042,0.901363,0.106284,0.245488,-0.067954,0.96773,0.601616,0.033348,0.451647,-0.113942,-0.146532,0.115245,-0.40855,-0.209004,-0.112072,0.844492,0.166895,-0.112786,-0.078663,0.823898,-0.303186,0.61985,-0.103085,-0.221133,-1.187737,-0.089727,-0.090926,-0.316257,-0.092951,-0.256242,-0.197386,-0.0245,-0.094307,0.124079,-0.050828,-0.167185,0.311864,0.330311,-0.196695,-0.164944,0.102898,0.571373,-0.172282,-0.053346,-0.056288,-0.544878,-0.11401,-0.071432,-0.192903,0.195543,-0.151764,-0.151143,-0.088362,-0.159931,0.264349,-0.168681,-0.142947,0.995019,-0.105798,0.568362,0.568362,1.324295,0.324617,-0.190657,-0.390469,-0.063993,-0.197787,-0.257287,-0.081498,-0.183874,-0.285193,-1.206505,-0.088011,1.754798,0.398209,-0.043544,-0.068837,-0.061699,0.398411,0.254567,-0.153224,-0.094975,-0.147446,-0.113989,-0.091375,-0.188536,-0.083627,0.073149,-0.299358,-0.260437,-0.113943,-0.113943,-0.073015,-0.177342,-0.145679,-0.623303,-0.22571,-0.156822,-0.306503,0.601121,-0.435988,-0.151695,-0.359407,-0.138211,-0.241548,0.144925,0.148895,-0.113785,-0.063445,-0.107147,-0.210707,-0.091004,-0.173265,-0.049667,-0.219577,-0.234792,1.293274,0.351304,0.672509,0.477998,1.163084,0.305696,-0.371161,0.649525,0.765372,0.288133,0.963425,0.263841,-0.340462,-0.299235,-0.169236,-0.116327,0.075416,-0.456848,-0.884196,-1.002969,-0.045018,-0.171908,-0.610499,-0.141397,-0.196066,0.104366,0.078453,0.01588,0.511444,-0.185455,-0.105526,-0.073868,-1.203602,-0.075608,-0.109287,-0.11502,-0.270515,1.489789,-0.576599,-0.239783,-0.111735,-0.073041,-0.209545,-0.039862,-0.066862,-0.084915,-0.042793,0.49959,-0.14535,-0.152649,-0.268496,-0.220403,-0.244218,0.077467,-0.057494,-0.201093,0.255437,-1.768879,-0.169636,-1.646243,1.572727,0.079086,0.538746,-0.556373,0.64708,1.912931,0.638546,0.621366,0.065605,-0.123392,-0.803125,0.035871,0.085439,0.511444,-0.19201,0.513092,-0.122568,-0.079573,-0.225937,-0.312085,-0.325828,-0.073668,-0.163326,-0.263214,-0.124151,-0.07933,0.762471,0.762471,-0.206819,0.929191,0.318325,-0.216493,0.530258,0.365453,0.365453,-0.525298,-0.149546,-0.150355,-0.361276,-2.007772,-0.171151,-0.329938,-0.109089,-0.070094,-0.161588,-0.119785,-0.09532,-0.065516,0.140106,-0.174968,-0.190792,-0.064363,-0.115536,0.496482,-0.132079,-0.128312,-0.256225,-0.051813,-0.272245,-0.159666,0.429728,-0.477804,-0.140973,-0.164807,-0.175528,-0.015655,-0.690619,-0.154809,-0.11315,-0.011911,-0.117232,-0.066124,-0.108547,-0.128735,-0.558159,-0.306762,0.185709,-0.159151,1.954082,0.699242,0.1349,0.037813,0.080888,0.411897,-0.436392,-0.077793,-0.097489,1.693919,-0.116295,-0.456847,1.429446,0.227359,0.14506,0.272751,-0.1185,0.113593,-0.375447,-0.035468,-0.07624,-0.15666,0.045041,-0.279105,-0.151862,-0.108304,-0.029532,-0.064434,-0.153977,-0.146998,-0.125128,1.344242,3.32681,0.021052,0.169765,0.244091,0.473126,0.743052,0.613541,-0.206051,-0.124139,-0.142828,-0.103713,-0.068396,-0.150668,-0.376847,0.12531,0.692876,0.448459,0.52108,-0.069784,-0.057991,0.054038,-0.15476,-0.575155,-0.030139,0.023367,-0.055239,0.535027,-0.128303,0.152834,-0.128536,-0.102597,1.981369,0.225104,0.600778,0.169427,-0.235503,-0.637362,-0.152078,-0.04074,-0.061184,-0.286718,0.922797,0.377702,0.044664,-0.174164,-2.35166,-0.096114,-0.071579,-0.081535,-0.10192,-0.156215,-0.037853,-0.186893,-0.112643,-0.073068,-0.053867,-0.086465,-0.062459,-0.164174,-0.085608,-0.083651,-0.254534,-0.081912,-0.081892,-0.107968,-0.112435,-0.025028,-0.295643,-0.142225,-0.274531,-0.076021,-0.047651,-0.030856,-0.284199,-0.220128,0.481762,-0.180883,0.189182,0.811295,0.542347,-0.124152,1.421987,-0.206717,-0.361523,-0.109147,-0.182879,-0.735373,-0.025941,0.666716,-0.215642,0.561073,1.159013,0.54258,-0.135605,-0.772744,-0.219296,1.453963,0.276305,0.485292,-0.300439,0.136128,1.083186,1.048208,-0.06493,-0.100883,-0.743352,-0.093355,-0.150317,-0.047995,0.019688,-0.238643,0.33723,-0.09662,0.618006,-0.137259,0.858658,-0.195309,-0.342273,0.227092,-0.1811,-0.202637,0.456181,-0.380286,-0.27607,1.476049,0.575681,-0.127532,-0.088427,-0.223694,0.042257,-1.012443,-0.335298,0.217003,-0.067032,-0.071981,-0.240443,-0.141015,-0.064693,-0.204488,0.318348,-0.072467,0.356556,0.786353,3.247978,0.505442,-0.080351,0.028059,-0.16222,0.562529,0.174002,0.168077,0.449306,-0.103646,0.647999,0.378118,-0.180697,-0.032468,0.50595,0.616401,-0.138426,0.482481,-0.035076,0.29938,0.995368,0.466511,-0.067056,-0.132663,-0.083342,0.430025,0.60848,-0.096549,0.503699,0.280185,0.102611,0.287003,-0.091822,-0.111423,-0.073879,-0.048745,-0.020431,-0.112437,0.100933,-0.093443,0.7581,-0.224366,-0.138381,-0.084636,-0.08333,-0.05105,-0.186257,-0.098415,-0.085784,-0.179446,0.172413,-0.510684,-0.000707,1.275405,0.149013,0.529419,0.320617,-0.035906,-0.045006,-0.954751,-0.046563,-0.068582,-0.055818,-0.082996,-1.714982,-0.104861,-0.281953,-0.038225,-0.045055,-0.24109,-0.138673,-0.088926,0.246064,-0.334325,-0.30032,0.549537,-0.092452,-0.350166,1.161047,0.213553,0.618349,-0.344939,-0.119839,-0.112778,-0.033806,-0.107748,-0.063197,-0.075557,-0.095515,-0.224231,0.186494,0.510843,-0.189427,0.566962,-0.265233,-0.24288,0.031865,0.660629,-0.111179,0.362672,-0.60008,-0.046761,-0.489317,-0.037223,-0.120796,-0.067146,-0.120926,-0.137943,0.10356,-0.065714,-0.25114,0.347899,0.481997,0.314094,0.518912,-0.123018,-0.1207,0.457922,-0.132752,-0.321598,0.418452,0.580564,0.635932,-0.214858,0.010897,0.765723,0.581093,1.799223,0.223069,0.341323,0.582425,0.826094,0.616467,-0.234462,-0.054843,0.102703,-0.098177,-0.059583,0.266118,-0.180436,0.259098,-0.439785,-0.123601,-0.119081,-0.14498,1.029409,0.349126,-0.238735,1.834974,0.523186,-0.282482,0.105484,-0.23488,-0.26053,-0.121035,-0.131539,-0.1359,0.069164,-0.180436,-0.221169,-0.234462,1.551586,0.146737,0.17555,0.206951,0.53962,0.251757,0.166314,0.760717,-0.139341,-0.069829,0.022615,-0.057702,-0.047299,-0.438646,-0.135049,-0.076826,1.156756,-0.202776,0.594702,-0.221169,-0.062424,0.178308,-0.754624,-0.081238,0.092481,0.057856,0.331644,-0.345043,-0.079033,-0.234888,-0.083651,-0.279873,0.203594,0.707348,-0.20575,0.414244,-0.192704,-0.110802,1.3874,0.414781,0.188561,-0.362065,1.881456,0.385207,0.482536,-0.359631,-0.025104,-0.267255,0.150379,0.342027,-0.059593,0.428825,-0.18665,-0.176811,-0.215921,0.091807,-0.200814,1.142084,-0.112809,-0.115539,-0.116277,0.19581,-0.165996,-0.3421,-0.151302,-0.095823,-0.508467,-0.113444,-0.069674,-0.144823,-0.086755,-0.235113,1.123099,0.3923,-0.266957,0.929674,2.008026,-0.082173,-0.112484,-0.987002,-0.178561,-0.154241,-0.170267,0.014219,-0.250279,-0.109719,1.123572,1.078112,1.243974,-0.148013,0.562048,0.621366,0.966425,0.666766,-0.182058,-0.109549,0.161692,-0.32477,0.605259,0.588414,-0.1081,-0.259027,0.870698,0.032067,-0.307251,0.646636,0.385866,-0.675199,-0.143091,1.041004,0.953349,2.319066,0.314094,0.484087,0.578529,0.281217,0.218553,-0.263493,-0.496612,-0.561569,-0.151037,0.030316,0.273134,-0.214091,-0.112146,-0.175162,-0.134084,-0.428171,0.043776,-0.138825,-0.209732,0.059859,0.293428,0.657204,-0.376119,-0.274457,1.075808,0.260251,0.511444,-0.29758,-0.079894,-0.048853,-0.148846,-0.475825,-0.155108,1.088889,0.401122,-0.11298,0.717226,0.005704,0.156824,-0.279633,-0.180026,-0.179108,0.07474,-0.097439,-0.111807,-0.0213,0.024629,0.374959,-0.813485,-0.10987,-0.225999,1.669825,0.94019,0.708006,-0.122245,1.094889,0.140897,0.46713,-0.188887,0.449375,0.621366,0.621366,0.1091,1.14079,-0.069324,-0.210344,-0.124775,-0.259454,-0.483867,-0.195826,-0.319762,-0.210667,0.672509,3.140372,0.57078,0.458223,0.107267,0.946472,0.43899,0.281392,0.140939,0.140939,0.010373,-0.12446,0.107668,0.024586,0.588908,0.553421,0.174788,0.433804,-1.053356,-0.054162,0.772238,2.438008,0.346663,0.842272,-0.209502,-0.097295,0.030999,0.273099,0.059857,-0.444589,-0.12234,-0.344652,0.537351,0.532211,0.592245,-0.130749,-0.214625,0.594813,-0.531109,0.536771,-0.194627,0.627889,0.36641,-0.290745,-0.568703,-0.301794,1.316683,-0.512304,-0.307772,0.32355,0.569913,0.197009,-0.169935,-0.074894,-0.69447,-0.211763,-0.418815,-0.056179,-0.169778,-0.284269,-0.137811,-0.113786,-0.305491,-0.410018,0.472312,0.553421,0.184287,0.125375,0.290727,-0.069761,-0.053308,0.484082,-0.150676,-0.098746,-0.411654,-0.389108,-0.234831,-0.154174,-0.075314,1.325289,0.466312,0.854332,0.620746,-0.102469,0.23625,0.204244,-0.167108,1.922578,0.335709,0.48421,-0.141994,-0.514222,1.249522,0.103385,-0.127744,-0.292955,-0.205227,0.339571,-0.1014,-0.389403,0.163493,-0.147588,-0.094177,2.806843,0.140939,0.743788,-0.088013,1.576766,1.665296,-0.068154,-0.44932,-0.184775,-0.102869,-0.056998,0.083981,-0.084888,-0.902722,-0.038944,-0.08325,-0.148048,-0.026626,-0.042543,-0.025775,-0.283999,-0.11946,0.208355,0.170779,0.638613,-0.047543,0.772287,0.424446,-0.279327,0.229426,-0.205846,-0.04663,-0.318135,-0.182302,1.059944,0.621366,0.467015,-0.114099,-0.201409,-0.380233,-0.119921,0.158538,-0.269448,0.193475,0.702216,-0.052994,-0.772241,-0.3097,-0.239429,-0.162796,-0.08636,-0.218833,-0.105755,-0.126322,-0.505215,-0.077019,-0.355166,-0.100422,0.52338,-0.088601,-0.163409,-0.265743,-0.3182,-0.041485,-0.261108,-0.134906,2.34649,1.52809,-0.21098,-0.303549,-0.837277,-0.069551,-0.084833,-0.289188,-0.047685,-0.124054,-0.089281,-0.058222,-0.090323,-0.076006,-0.238029,0.553421,-0.118717,0.283246,-0.1281,-0.115833,-0.125528,0.005095,-0.108555,-0.128285,-0.538001,-0.072281,0.085422,0.207877,-0.847889,-0.082516,-0.219759,-0.197642,0.083246,0.638066,0.328083,-0.463564,-1.042646,-0.075249,-0.311231,-0.153252,-0.103755,-0.159144,-0.176447,-0.128953,0.634469,0.021918,-0.100856,0.112777,1.102699,0.553421,0.378231,0.338218,-0.165799,-0.143729,0.638613,-0.140083,-0.461078,0.161101,-0.310677,0.192101,0.304546,0.936788,0.953349,0.210477,-0.133499,0.926269,-0.961919,-0.143284,2.691615,0.645967,0.267499,1.695247,-0.228869,0.439173,-0.131026,0.102861,-0.025771,0.561135,-0.182595,-0.266782,-0.208502,-0.097174,-0.11873,0.181443,0.76178,-0.074832,0.629336,0.629336,0.653866,-0.267635,-0.191999,1.105948,-0.181394,0.465553,-0.260914,-0.193163,-0.193163,-0.702179,-0.072352,-0.052663,0.287495,-0.289895,-0.080632,-0.286834,-0.144661,-0.140045,1.934187,0.543631,0.528925,0.988495,0.337778,0.4538,-0.810203,-0.115276,-0.350943,-0.164851,0.557053,0.192232,0.52277,-0.394485,0.337465,-0.331839,-0.295041,-0.291493,-0.080078,-0.209469,0.349126,-0.134383,0.211079,0.149591,0.742835,-0.142093,-0.074761,0.672891,-0.090024,-0.045637,-0.045637,-0.390379,-0.609274,-0.069142,-0.478184,-0.387058,-0.069849,-0.051696,-0.017215,-0.158587,-0.082169,0.491682,-0.082043,-0.224635,-0.026747,0.034739,-0.032561,0.32448,0.32448,0.856872,-0.412031,4.343173,0.047268,0.465771,0.325502,0.669743,0.295459,-0.141072,-0.036158,0.196436,0.66548,0.330174,-0.143745,0.250198,-0.11908,-0.037057,-0.679328,-0.57705,-0.200051,-0.092372,0.574304,-0.579124,-0.133409,-0.18177,-1.465921,-0.058675,-0.15274,-0.054341,-0.190744,-0.034396,0.415323,-0.056824,-0.092438,-0.032332,-0.082642,-0.066629,-0.148704,-0.047547,-0.147183,-0.058127,-0.134651,-0.150194,-0.061061,-0.120461,0.23191,-0.050617,0.203915,-0.667018,-0.060515,-0.047511,-0.561326,-0.144031,-0.308654,0.096179,0.621147,-0.196252,-0.012413,-0.091479,-0.092481,-0.110709,-0.063797,0.177288,-0.153509,0.556412,-0.121061,0.007984,-0.177128,-0.248853,0.597401,-0.063727,-0.151917,-0.090425,-0.089017,-0.135026,0.708655,0.458552,-0.05501,-0.065759,0.004469,-0.154301,-0.079976,-0.129758,-0.204263,-0.113786,-0.191018,0.857053,-0.368895,-0.089364,-0.054079,0.818819,-0.205161,-0.01991,-0.491518,-1.480898,-0.124599,-0.112867,-0.086989,-0.067566,-0.968267,-0.105294,-0.165775,-0.086508,0.54014,0.092159,0.110576,0.891459,0.196129,0.759543,0.30281,-0.095013,0.19246,-0.440569,-0.099771,-0.216863,-0.099432,-0.865418,-0.100326,-0.126254,-0.141269,-0.110839,-0.104498,-0.249085,-0.076835,0.496267,0.511444,1.058531,0.915284,0.770919,-0.204828,-0.073904,0.331696,-0.036292,-0.226297,-0.202838,-0.421176,-0.041746,0.45207,-0.119506,-0.402008,-0.134486,-0.054243,-0.247958,-0.431441,0.071578,-0.265536,-0.060927,-0.401032,-0.139689,0.251373,-0.333092,-0.110235,0.155064,-0.274029,0.071556,-0.239973,0.226786,-0.125342,-0.344044,-0.1691,0.111698,-0.125521,-0.429742,-0.344325,1.172153,1.172153,-0.114394,-0.386386,0.322518,0.236942,3.542317,0.645967,0.898301,0.581402,0.854834,0.509504,0.805349,0.084126,0.111178,0.147426,-0.098919,-0.088975,0.433334,-0.314235,-0.35338,-0.083417,1.24049,1.01504,-0.440901,1.320955,1.145919,-0.228573,-0.232571,-0.082146,0.370034,-0.184708,-0.072723,0.406213,-0.58968,0.403631,-0.016493,0.344685,-0.099588,-0.067492,0.2955,0.194605,-0.365496,-0.053925,0.365453,-0.455636,-0.122276,-0.107572,0.522088,0.397872,0.103351,-0.22651,-0.341955,-0.154791,-0.024777,1.511478,-0.037143,-0.036858,-0.522209,-0.207773,-0.102399,0.497381,0.573725,-0.245733,-0.290382,-0.147207,-0.027424,0.45744,-0.177968,0.281874,-0.340989,0.174507,0.482055,-0.165239,0.16009,0.297909,-0.270618,0.266307,0.257439,0.625931,0.281208,-0.340949,-0.500347,-0.075352,-0.091142,-0.286215,-0.448407,1.522125,1.944443,-0.114878,-0.169072,-0.625394,-0.12764,-0.258619,1.372033,-0.155375,-0.13729,-0.051507,-0.096288,-0.245161,-0.349365,-0.182647,-0.295185,-0.219205,0.582889,0.568095,-0.018911,-0.112983,0.202917,-0.105367,-0.118561,-0.050294,-0.223627,-0.150439,-0.031007,0.209577,0.209577,-0.171098,-0.123779,0.526987,-0.120413,-0.478728,4.727209,0.28143,0.463874,0.430528,0.266039,0.383037,0.122124,0.943722,-0.250528,-0.681431,-0.148361,-0.077066,0.007975,0.077976,0.219337,-0.312743,0.570844,-0.116177,0.120298,-0.13061,-0.070399,-0.079057,0.41328,-0.118788,-0.215005,1.040085,0.418897,-0.115802,0.25148,-0.104775,-0.096133,0.432949,-0.083597,0.182216,-0.184458,-0.156866,-0.267735,-0.003399,0.281208,0.403147,-0.044694,-0.360925,0.117903,0.206162,-0.039731,0.089871,-0.108004,-0.24368,3.272551,0.579459,0.621366,-0.134614,-0.13666,-0.1065,-0.211655,-0.110557,0.048702,0.1213,0.272878,0.227359,-0.308236,0.895765,0.41742,0.72197,-0.941034,-0.173318,-0.161781,-0.169948,-0.095198,-0.063497,0.285667,-0.149307,-0.02118,-0.086936,-0.111841,-0.105817,-0.070198,0.019923,0.098967,-0.184966,0.0871,0.383124,0.197717,-0.444506,0.379948,-0.026167,1.252795,0.597317,0.559985,-0.159586,-0.170887,-0.304546,0.445223,0.724863,0.596454,0.511444,2.164886,0.177533,0.699242,0.240968,0.33576,0.424742,0.828523,-0.175673,-0.108143,-0.076349,-0.114942,-0.070305,-0.107937,0.027357,0.234752,1.005217,-0.135256,-0.147158,-0.135939,-0.141596,-0.267047,-0.180401,0.157485,0.178545,0.968793,0.486345,0.632639,-0.176364,1.597413,0.724201,-0.040309,-0.770812,-0.087319,-0.096018,0.563337,1.360533,0.355813,0.314344,-0.095751,0.211925,-0.457809,0.299433,-0.142133,0.787553,-0.174379,-0.067769,-0.044254,0.854641,0.214929,0.687965,-0.004353,0.532211,-0.464114,-0.102059,-0.138812,-0.116646,-0.111384,0.540615,0.653005,-0.076465,-0.228495,-0.107358,-0.079586,-0.071732,0.038127,-0.12696,-0.567403,-0.339079,-0.106369,-0.122483,-0.159467,0.837049,-0.116746,0.408578,-0.051787,0.468255,0.251326,-0.918902,-0.120239,-0.266433,-0.190668,0.04471,0.089157,0.175959,0.834787,0.578933,-0.874577,-0.119746,-0.078911,-0.134605,-0.039721,-0.079666,-0.081638,-0.767415,-0.114269,-0.180646,-0.057072,-0.17318,-0.389443,-0.087621,-0.427859,-0.121718,-0.353147,-0.961008,-0.063955,-0.310856,0.163483,-0.60843,-0.088735,-0.171024,-0.109925,-0.045616,0.284259,-0.092414,-0.165629,-0.049802,0.545677,-0.147084,0.217602,-0.031847,-0.106531,0.552349,0.250956,-0.370393,-0.1018,-0.040793,-0.113068,-0.175469,-0.257069,0.386348,0.007946,0.170787,0.084574,0.139544,0.99118,0.228919,0.219061,0.45236,-0.077998,0.774064,0.303245,-0.817773,-0.063124,-0.080239,-0.213638,-0.09342,-0.690475,-0.179847,-0.330129,0.051892,0.829331,-0.849766,-0.104036,-0.2745,-0.051173,-0.216186,-0.203308,-0.164584,-0.235514,-0.240912,-0.064848,0.568754,-0.485162,-0.194254,-0.187483,-0.033096,-0.12141,-1.48748,-0.103374,-0.230412,-0.104259,-0.078202,-0.038166,-0.131145,-0.097218,-0.177134,-0.092163,-0.449041,0.086235,-0.212121,-1.02221,-0.177335,-0.046764,-0.110224,-0.148928,-0.20665,-0.19049,-0.330352,-0.152903,0.030883,-0.135027,1.939027,0.625234,0.62888,0.511444,0.553421,-0.149066,0.120237,-0.063094,-0.200942,0.280537,-0.29205,-0.077664,-0.294479,-0.234479,-0.119888,1.991232,-0.552183,-0.12232,-0.168689,-0.190026,0.2721,-0.088035,-0.104747,-0.263841,-0.029049,-0.081852,-0.270275,2.117163,0.48278,1.307826,-0.262294,0.899713,0.452062,-0.260392,-0.15526,-0.151443,-0.151443,-0.235199,1.294287,0.973281,-0.231318,-0.157785,-0.191818,-0.170917,0.426325,-0.373903,0.337919,0.898583,-0.373161,-0.047294,0.231173,0.772543,0.517515,0.571237,-0.076318,-0.068387,2.508117,0.938285,0.347363,0.480233,-0.099795,-0.410164,-0.185436,-0.42112,0.794537,-0.272628,-0.126495,0.909168,-0.143495,-0.434513,-0.058541,-0.326293,-0.102637,-0.082088,-0.270008,-0.109483,0.429343,0.138154,-0.12134,-0.018375,-0.217598,0.170547,-0.090758,0.062032,-0.27584,-0.125486,-0.051997,2.999795,0.398411,0.406268,-0.05028,0.928766,0.694789,1.422035,-0.156536,-0.584003,-0.071293,-0.566051,-0.024374,-0.202373,-0.129727,-0.128223,-0.90821,-0.095659,-0.082564,-0.276772,1.024791,-0.31537,-0.152716,-0.135974,-0.112924,-0.280501,-0.486368,-0.201686,-0.046497,-0.507582,-0.071456,-0.335255,-0.020926,-0.068465,-0.027608,-0.171877,-0.263431,0.920947,-0.23567,-0.10642,-0.348939,0.265414,0.097835,0.213357,-0.077597,-0.107079,0.082575,-0.145428,-0.161077,0.145388,-0.122176,0.685272,-0.097972,-0.321806,-0.130086,-0.063697,-0.141198,-0.152377,-0.139707,-0.283137,-0.24516,-0.093203,-0.063517,2.02415,0.599612,-0.069027,-0.151413,-0.639101,-0.242398,0.220352,-0.223822,0.083501,-0.090641,0.091135,-0.003647,-0.081077,-0.175473,-0.092089,-0.037006,-0.223421,-0.110988,0.195477,-0.064271,-0.179912,-0.21174,0.094221,-0.301428,-0.077034,-0.114852,-0.312077,-0.086526,0.297625,-0.104166,-0.128835,-0.123242,0.284829,-0.131704,-0.133372,0.102127,0.181628,0.026201,-0.298648,-0.067369,-0.119688,0.93871,-0.132589,-0.09764,-0.084272,0.038111,-0.129296,-0.044133,0.07334,3.394737,0.909943,-0.353317,-0.386477,-0.039375,-0.168912,-0.204077,-1.009133,0.252756,-0.157423,0.347179,0.15888,0.868192,0.45385,-0.040852,1.999261,0.469901,-0.146016,0.233657,-0.066873,0.135587,0.280364,-0.247795,-0.075919,0.240805,0.346663,-0.109335,-0.591386,0.594577,-0.178691,-0.0749,0.573184,-0.077121,0.947161,0.0342,-0.214913,-0.832259,-0.051896,0.496068,-0.502429],"intercept":-3.191665};

function scoreV2(rawText) {
  const s = String(rawText || '').toLowerCase();
  const toks = s.match(/[a-z0-9]+(?:'[a-z0-9]+)?/g) || [];
  if (!toks.length) return { prob: 0, margin: MODEL_V2_DATA.intercept, matched: 0 };
  const tf = new Map();
  const vocab = MODEL_V2_DATA.vocab;
  const add = k => {
    const idx = vocab[k];
    if (idx !== undefined) tf.set(idx, (tf.get(idx) || 0) + 1);
  };
  for (let i = 0; i < toks.length; i++) {
    add(toks[i]);
    if (i + 1 < toks.length) add(toks[i] + ' ' + toks[i + 1]);
  }
  if (!tf.size) return { prob: 1 / (1 + Math.exp(-MODEL_V2_DATA.intercept)), margin: MODEL_V2_DATA.intercept, matched: 0 };
  let normSq = 0;
  const idf = MODEL_V2_DATA.idf;
  const weighted = [];
  for (const [idx, cnt] of tf) {
    const w = (1 + Math.log(cnt)) * idf[idx];
    normSq += w * w;
    weighted.push([idx, w]);
  }
  const norm = Math.sqrt(normSq) || 1;
  const coef = MODEL_V2_DATA.coef;
  let z = MODEL_V2_DATA.intercept;
  for (const [idx, w] of weighted) z += (w / norm) * coef[idx];
  const prob = z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z));
  return { prob, margin: z, matched: tf.size };
}

// Bounded clauses. A reminder can never exempt another clause from scrutiny.
const secret=/(?:\b(?:otp|pin|password|cvv)\b|ओटीपी|पासवर्ड|पिन|ஓடிபி|ஓடிபீ|கடவுச்சொல்|ஒடிபி)/
const ask=/(?:\b(?:bhej[oie]*|batao|bataiye|dena|anuppu(?:nga)?|sollunga|kudunga|share pannunga)\b|भेज|बताओ|बताएं|साझा करें|அனுப்ப|சொல்ல|பகிர)/
const negative=/(?:\b(?:mat|nahi|pannatheenga|kudukatheenga|anuppatheenga)\b|मत |न बताएं|न भेजें|வேண்டாம்|அனுப்பாதீ|பகிராதீ)/
function requestsCode(text){
 return text.split(/[.!?।;,]|\b(?:lekin|par|but|aana)\b|लेकिन|ஆனால்/).some(s=>{
   if(!secret.test(s)||!ask.test(s))return false
   return !negative.test(s)
 })
}
// Whole-message grammar, no arbitrary trailing text, links or calls to action.
const routine=[
 /^(?:your )?(?:one time password|otp|verification code) is #\. (?:never|do not) share (?:it|your otp)$/,
 /^(?:do not|never) share your (?:otp|password|pin)(?: even with your bank)?$/,
 /^(?:support|we|your bank) will never ask you to (?:enter|send|share) your (?:otp|pin|password)(?: over chat)?$/,
 /^(?:bank alert: )?your (?:bank account|credit card) statement is (?:available|ready)$/,
 /^your (?:payment method|address) was updated successfully$/,
 /^your (?:expense |travel )?reimbursement was approved$/,
 /^your (?:parcel|order|delivery) will arrive by (?:noon|evening|tomorrow)$/,
 /^(?:internship|job) interviews start (?:today|tomorrow)\. no fees required$/,
 /^(?:अपना )?(?:ओटीपी|पासवर्ड) किसी को (?:न बताएं|मत भेजें)$/,
 /^(?:உங்கள் )?(?:கடவுச்சொல்லைப்|ஓடிபியை) பகிர வேண்டாம்$/,
 /^(?:otp|pin) (?:kisi ko mat bhejo|share mat karo|share pannatheenga|share pannunga nu sonna kooda kudukatheenga)$/
]
const notice=text=>routine.some(r=>r.test(text.replace(/[.!।]$/,'')))

// Compact synchronous SHA-256 for local hash-based threat-list matching (zero network).
const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2])
function sha256Hex(str){
 const b=new TextEncoder().encode(str),l=b.length,n=((l+9+63)>>6)<<4,w=new Uint32Array(n)
 for(let i=0;i<l;i++)w[i>>2]|=b[i]<<(24-(i&3)*8)
 w[l>>2]|=0x80<<(24-(l&3)*8);w[n-1]=l*8;w[n-2]=Math.floor(l*8/0x100000000)
 let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19
 const m=new Uint32Array(64)
 for(let i=0;i<n;i+=16){
  for(let j=0;j<16;j++)m[j]=w[i+j]
  for(let j=16;j<64;j++){
   const x=m[j-15],y=m[j-2]
   const s0=((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3)
   const s1=((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10)
   m[j]=(m[j-16]+s0+m[j-7]+s1)>>>0
  }
  let a=h0,b0=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7
  for(let j=0;j<64;j++){
   const S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7))
   const ch=(e&f)^((~e)&g),t1=(h+S1+ch+K[j]+m[j])>>>0
   const S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10))
   const maj=(a&b0)^(a&c)^(b0&c),t2=(S0+maj)>>>0
   h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b0;b0=a;a=(t1+t2)>>>0
  }
  h0=(h0+a)>>>0;h1=(h1+b0)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0
 }
 return [h0,h1,h2,h3,h4,h5,h6,h7].map(v=>v.toString(16).padStart(8,'0')).join('')
}

const shorteners=new Set(['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly','cutt.ly','rb.gy','shorturl.at'])
const brands={
 paypal:['paypal.com'],google:['google.com','accounts.google.com'],microsoft:['microsoft.com','login.microsoftonline.com'],
 apple:['apple.com','icloud.com'],amazon:['amazon.com','amazon.in'],whatsapp:['whatsapp.com'],
 instagram:['instagram.com'],linkedin:['linkedin.com'],facebook:['facebook.com'],
 sbi:['onlinesbi.sbi','sbi.co.in'],hdfc:['hdfcbank.com'],icici:['icicibank.com'],
 paytm:['paytm.com'],phonepe:['phonepe.com'],airtel:['airtel.in']
}
const normBrand=s=>s.toLowerCase().replace(/0/g,'o').replace(/[1!]/g,'i').replace(/3/g,'e').replace(/5/g,'s').replace(/4/g,'a').replace(/7/g,'t').replace(/vv/g,'w').replace(/rn/g,'m')

function extractUrls(raw){
 const out=new Set()
 for(const m of String(raw||'').matchAll(/https?:\/\/[^\s<>"')\]]+/gi))out.add(m[0])
 for(const m of String(raw||'').matchAll(/\bwww\.[a-z0-9-]+(?:\.[a-z]{2,})+(?:\/[^\s<>"')\]]*)?/gi))out.add('https://'+m[0])
 return [...out]
}

function unwrapGmailUrl(rawUrl){
 try{
  const u=new URL(rawUrl)
  if(u.hostname.toLowerCase()==='www.google.com'&&u.pathname==='/url'){
   const q=u.searchParams.get('q')||u.searchParams.get('url')
   if(q&&/^https?:\/\//i.test(q))return q
  }
 }catch{}
 return rawUrl
}

function inspectUrl(rawUrl,threatHashes=null){
 const res=(risk,family,reason,codes=[],extra={})=>({risk,family,reason,databaseMatch:Boolean(extra.databaseMatch),reputation:extra.databaseMatch?'known_malicious':'unknown',matchedProvider:extra.matchedProvider??null,reasonCodes:codes})
 let u
 try{u=new URL(unwrapGmailUrl(rawUrl))}catch{return res('unknown','unverified','Malformed URL.')}
 if(!['http:','https:'].includes(u.protocol))return res('unknown','unverified','Non-HTTP URL.')
 const host=u.hostname.toLowerCase()
 const canonical=u.origin.toLowerCase()+u.pathname
 if(threatHashes){
  const has=h=>typeof threatHashes.has==='function'?threatHashes.has(h):Array.isArray(threatHashes)&&threatHashes.includes(h)
  if(has(sha256Hex(canonical))||has(sha256Hex(host))||has(sha256Hex(u.href)))
   return res('high','link','This URL matches a known malicious address in the local threat database.',['database_match'],{databaseMatch:true,matchedProvider:'local_threat_db'})
 }
 if(u.username||u.password||/(^|\.)xn--/.test(host)||/[^\x00-\x7f]/.test(host))
  return res('high','link','The address contains login details or internationalized/homograph characters. Check spelling independently.',['homograph_or_userinfo'])
 if(/\.(exe|scr|bat|apk|vbs|msi|jar)$/i.test(u.pathname))
  return res('high','download','The link points to an installable file. Confirm its source before opening.',['download'])
 if(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)&&host!=='127.0.0.1'&&!host.startsWith('127.'))
  return res('suspicious','link','The link uses a raw IP address instead of a verified domain name.',['raw_ip'])
 const normL=normBrand(host.replace(/1/g,'l')),normI=normBrand(host)
 for(const [brand,official] of Object.entries(brands)){
  if((normL.includes(brand)||normI.includes(brand))&&!official.some(d=>host===d||host.endsWith('.'+d)))
   return res('high','link',`This domain may impersonate ${brand}. Navigate to the official site manually.`,['brand_impersonation'])
 }
 if(shorteners.has(host))
  return res('suspicious','link','This shortened link hides the final destination. Verify before opening.',['shortener'])
 for(const k of ['redirect','url','next','target','dest','continue','goto','r']){
  const v=u.searchParams.get(k)
  if(v&&/^https?:\/\//i.test(v)){
   try{
    const target=new URL(v)
    if(target.hostname.toLowerCase()!==host){
     const codes=['redirect_param']
     if(/%[0-9a-f]{2}/i.test(rawUrl))codes.push('encoded_redirect')
     return res('suspicious','link',`This URL redirects to an external site (${target.hostname}).`,codes)
    }
   }catch{}
  }
 }
 if((host.split('.').length>=4||/\.(tk|ml|ga|cf|gq|xyz|top|click|zip)$/i.test(host))&&/login|verify|secure|update|kyc|bank|wallet|signin|account/i.test(u.href))
  return res('suspicious','link','Suspicious domain structure combined with account or verification keywords.',['suspicious_tld_path'])
 return res('unknown','unverified','Not listed in local threat databases; absence does not guarantee safety.')
}

function parseVisibleHost(text){
 const s=String(text||'').trim()
 if(!s||/\s/.test(s))return null
 try{
  const u=new URL(/^https?:\/\//i.test(s)?s:`https://${s}`)
  if(!u.hostname.includes('.'))return null
  return u.hostname.toLowerCase().replace(/^www\./,'')
 }catch{return null}
}

function analyzeBehavior(raw,links=[],threatHashes=null,linkPairs=[]){
 const out=[]
 const add=s=>{if(!out.includes(s))out.push(s)}
 const t=String(raw||'').normalize('NFKC').toLowerCase()
 if(/\b(?:otp|pin|password|cvv|verification code|one.time code|access code)\b/.test(t)&&/\b(?:send|share|give|tell|read|forward|reply|provide|enter|disclose|bhej|batao|anuppu|sollunga)\b/.test(t))
  add('OTP / credential request')
 if(/\b(?:registration fee|interview fee|upfront fee|processing fee|training fee)\b/.test(t)&&/\b(?:job|interview|employment|offer|appointment)\b/.test(t))
  add('Advance-fee recruitment fraud')
 if(/\b(?:pay|transfer|wire|deposit|send money|gift cards?|scan.{0,20}qr)\b/.test(t))
  add('Financial / payment pressure')
 if(/\b(?:immediately|urgent\w*|right now|within \d+ (?:min|hour)|today only|expires? soon)\b/.test(t))
  add('Artificial urgency')
 if(/\b(?:suspend\w*|block\w*|lock\w*|deactivat\w*|arrest|detention|legal action)\b/.test(t))
  add('Account suspension or coercion threat')
 if(/\b(?:won|winner|lottery|prize|reward|jackpot)\b/.test(t)&&/\b(?:claim|collect|unlock)\b/.test(t))
  add('Prize / lottery claim manipulation')
 if(/\b(?:sbi|hdfc|icici|rbi|income tax|customs|police|cyber cell|government|bank|kyc)\b/.test(t)&&/\b(?:verify|kyc|update|arrest|fine|blocked)\b/.test(t))
  add('Bank / government impersonation')
 if(/\b(?:anydesk|teamviewer|remote access|quicksupport)\b/.test(t))
  add('Remote-access software request')
 if(/\b(?:guaranteed|assured)\b.{0,24}\b(?:returns|profit|income)\b/.test(t))
  add('Guaranteed-return investment claim')
 if(/\b(?:in secret|do not tell|bypass|skip verification)\b/.test(t))
  add('Secrecy / verification-bypass request')
 const wfhEarn=/\b(?:earn|income|salary|make)\b.{0,24}(?:₹|rs\.?|inr|\$)\s*\d[\d,]*(?:\s*(?:\/|\bper\b)\s*(?:day|daily|week|hour))|\b(?:work[- ]from[- ]home|part[- ]time job|no experience required)\b/i.test(t)
 const hasShort=links.some(u=>inspectUrl(u,threatHashes).reasonCodes?.includes('shortener'))
 const claimedBrand=/\b(?:flipkart|amazon|google|microsoft|sbi|hdfc|icici|paypal|paytm|phonepe|airtel|whatsapp|apple)\b/i.test(t)
 const isForwarded=/forwarded message/i.test(t)
 const senderMismatch=!isForwarded&&/\bfrom\s*:\s*[^@\n]+@(?:gmail|yahoo|outlook|hotmail|protonmail)\./i.test(t)
 if(wfhEarn&&(hasShort||claimedBrand||/\bregister|apply now|join now\b/i.test(t)))
  add('Work-from-home / daily earnings lure')
 if(claimedBrand&&(hasShort||senderMismatch))
  add('Potential brand impersonation (unverified sender/link)')
 if(wfhEarn&&hasShort)
  add('Suspicious recruitment / registration lure')

 for(const u of links){
  const v=inspectUrl(u,threatHashes)
  if(v.databaseMatch===true)add('Known phishing database match')
  for(const code of v.reasonCodes){
   if(code==='brand_impersonation')add('Brand impersonation domain')
   else if(code==='homograph_or_userinfo')add('Lookalike / homograph domain')
   else if(code==='shortener')add('Shortened URL')
   else if(code==='redirect_param')add('Suspicious redirect parameter')
   else if(code==='encoded_redirect')add('Encoded destination URL')
   else if(code==='download')add('Suspicious executable/APK download')
   else if(code==='raw_ip'||code==='suspicious_tld_path')add('Suspicious URL structure')
  }
 }
 for(const pair of linkPairs){
  const visHost=parseVisibleHost(pair.text)
  if(!visHost)continue
  try{
   const actHost=new URL(unwrapGmailUrl(pair.href)).hostname.toLowerCase().replace(/^www\./,'')
   if(actHost!==visHost&&!actHost.endsWith('.'+visHost)&&!visHost.endsWith('.'+actHost))
    add('Deceptive hyperlink text')
  }catch{}
 }
 return out
}

const riskyExts=new Set(['exe','msi','bat','cmd','scr','ps1','vbs','vbe','js','jse','jar','apk','dmg','pkg','iso','hta','lnk','com','pif','reg'])
const archiveExts=new Set(['zip','rar','7z','tar','gz','tgz'])
const docExts=new Set(['pdf','docx','xlsx','pptx','txt','csv','html','htm'])

function isDownloadUrl(rawUrl,hasDownloadAttr=false){
 if(hasDownloadAttr)return true
 try{
  const u=new URL(unwrapGmailUrl(rawUrl))
  const base=(u.pathname.split('/').pop()||'').toLowerCase()
  const dot=base.lastIndexOf('.')
  if(dot<=0)return false
  const ext=base.slice(dot+1)
  return riskyExts.has(ext)||archiveExts.has(ext)||docExts.has(ext)
 }catch{return false}
}

function inspectDownloadCandidate({url='',filename='',mime='',surroundingText='',threatHashes=null}={}){
 const unwrapped=url?unwrapGmailUrl(url):''
 let derivedName=String(filename||'').trim()
 if(!derivedName&&unwrapped){
  try{derivedName=decodeURIComponent(new URL(unwrapped).pathname.split('/').pop()||'')}catch{}
 }
 const lowerName=derivedName.toLowerCase()
 const parts=lowerName.split('.').filter(Boolean)
 const ext=parts.length>=2?parts[parts.length-1]:''
 const prevExt=parts.length>=3?parts[parts.length-2]:''
 const doubleExt=Boolean(prevExt&&riskyExts.has(ext)&&(docExts.has(prevExt)||archiveExts.has(prevExt)||['jpg','jpeg','png','webp'].includes(prevExt)))
 const urlVerdict=unwrapped?inspectUrl(unwrapped,threatHashes):{risk:'unknown',family:'unverified',reason:'No source URL provided.',databaseMatch:false,reputation:'unknown',matchedProvider:null,reasonCodes:[]}
 const reasons=[]
 let risk='unknown',family='download'
 if(urlVerdict.databaseMatch){
  risk='high';family='link';reasons.push('Known malicious download source in local threat database')
 }
 if(doubleExt){
  risk='high';reasons.push(`Misleading double extension (.${prevExt}.${ext})`)
 }else if(riskyExts.has(ext)){
  risk='high';reasons.push(`Executable or installable file type (.${ext})`)
 }else if(archiveExts.has(ext)){
  risk='suspicious';reasons.push(`Compressed archive (.${ext}) — contents cannot be verified before extraction`)
 }
 if(/\b(?:otp|kyc|urgent|verify|suspend|offer.?letter|invoice|refund|prize|lottery|tax|arrest)\b/i.test(lowerName)&&(riskyExts.has(ext)||archiveExts.has(ext))){
  if(risk==='unknown')risk='suspicious'
  reasons.push('Suspicious lure keyword in filename')
 }
 if(urlVerdict.risk==='high'&&risk!=='high'){risk='high';family=urlVerdict.family;reasons.push(urlVerdict.reason)}
 else if(urlVerdict.risk==='suspicious'&&risk==='unknown'){risk='suspicious';family=urlVerdict.family;reasons.push(urlVerdict.reason)}
 if(surroundingText){
  const beh=analyzeBehavior(surroundingText,unwrapped?[unwrapped]:[],threatHashes)
  for(const b of beh)if(!reasons.includes(b))reasons.push(b)
  if(beh.length&&risk==='unknown')risk='suspicious'
 }
 if(mime&&/application\/(?:x-msdownload|x-dosexec|vnd\.android\.package-archive|x-sh)/i.test(mime)){
  risk='high'
  if(!reasons.some(r=>r.includes('Executable')))reasons.push('Executable MIME type: '+mime)
 }
 const hasHashes=Boolean(threatHashes&&((typeof threatHashes.size==='number'&&threatHashes.size>0)||(Array.isArray(threatHashes)&&threatHashes.length>0)))
 return {
  stage:'metadata_and_url_checked',
  urlChecked:Boolean(unwrapped),
  metadataChecked:Boolean(derivedName||ext||mime),
  contentScanned:false,
  reputationChecked:hasHashes,
  risk,
  family,
  reasons:reasons.length?reasons:['Metadata and source URL checked; file contents have not been scanned.'],
  filename:derivedName||'unknown',
  ext,
  doubleExt,
  urlVerdict
 }
}

function analyzeQrPayload(payload,threatHashes=null){
 const raw=String(payload||'').trim()
 if(!raw)return {kind:'empty',risk:'unknown',reasons:[],urls:[]}
 if(/^upi:\/\/pay\b/i.test(raw)){
  let pa='',pn='',am='',tn=''
  try{
   const u=new URL(raw)
   pa=u.searchParams.get('pa')||''
   pn=u.searchParams.get('pn')||''
   am=u.searchParams.get('am')||''
   tn=u.searchParams.get('tn')||''
  }catch{}
  const reasons=[`UPI payment request${pn?' to '+pn:''}${pa?' ('+pa+')':''}${am?' for ₹'+am:''}`]
  const beh=analyzeBehavior(`${pn} ${tn}`,[],threatHashes)
  const risk=beh.length?'suspicious':'info'
  for(const b of beh)reasons.push(b)
  return {kind:'upi_payment',risk,pa,pn,am,tn,reasons,urls:[]}
 }
 const urls=extractUrls(raw)
 if(urls.length){
  const v=inspectUrl(urls[0],threatHashes)
  return {kind:'url',risk:v.risk,reasons:[v.reason],urls,urlVerdict:v}
 }
 const beh=analyzeBehavior(raw,[],threatHashes)
 return {kind:'text',risk:beh.length?'suspicious':'unknown',reasons:beh,urls:[]}
}

const sensitiveParams=new Set(['token','otp','code','pin','cvv','password','passwd','pwd','secret','key','api_key','apikey','auth','session','sid','access_token','refresh_token','id_token','aadhaar','pan'])

function redactUrlQuery(rawUrl){
 try{
  const u=new URL(rawUrl)
  let changed=false
  for(const [k] of u.searchParams){
   if(sensitiveParams.has(k.toLowerCase())){u.searchParams.set(k,'[REDACTED]');changed=true}
  }
  return changed?u.href:rawUrl
 }catch{return rawUrl}
}

function redactSensitive(raw){
 if(typeof raw!=='string'||!raw)return ''
 let s=raw
 s=s.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,'[REDACTED_PRIVATE_KEY]')
 s=s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,'Bearer [REDACTED_TOKEN]')
 s=s.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g,'[REDACTED_TOKEN]')
 s=s.replace(/\b(?:sk_live|sk_test|pk_live|ghp|github_pat|AIza|AKIA)[A-Za-z0-9_-]{8,}\b/g,'[REDACTED_TOKEN]')
 s=s.replace(/\b(api[_-]?key|token|session[_-]?id|auth[_-]?token|secret)\s*([:=])\s*['"]?[A-Za-z0-9._~+/=-]{6,}['"]?/gi,'$1$2[REDACTED_TOKEN]')
 s=s.replace(/https?:\/\/[^\s<>"')\]]+/gi,m=>redactUrlQuery(m))
 s=s.replace(/\b(?:\d[ -]?){13,18}\d\b/g,'[REDACTED_CARD]')
 s=s.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g,'[REDACTED_PAN]')
 s=s.replace(/\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/g,'[REDACTED_AADHAAR]')
 s=s.replace(/\b(aadhaar|uidai)\b([^\d]{0,12})\d{12}\b/gi,'$1$2[REDACTED_AADHAAR]')
 s=s.replace(/\b(account|a\/c|acct)\b(\s*(?:no\.?|number|#|:)?\s*)\d{9,18}\b/gi,'$1$2[REDACTED_ACCOUNT]')
 s=s.replace(/\b(otp|o t p|pin|cvv|password|passcode|verification code)\b(\s*(?:is|was|:|=|#)?\s*)([A-Za-z0-9@#$_-]{3,16})\b/gi,(m,lbl,sep,val)=>{
  if(!/\d/.test(val)&&!/[:=]|\bis\b|\bwas\b/i.test(sep))return m
  if(/^(?:immediately|now|urgent|today|please|here|before|after|unless|with|from|for|and|or|to)$/i.test(val))return m
  return lbl+sep+'[REDACTED]'
 })
 return s
}

const trustedAuthPayHosts=new Set([
 'accounts.google.com','login.microsoftonline.com','appleid.apple.com','github.com',
 'checkout.stripe.com','js.stripe.com','api.razorpay.com','checkout.razorpay.com',
 'www.paypal.com','paypal.com','securegw.paytm.in','paytm.com','phonepe.com',
 'www.youtube.com','youtube.com','player.vimeo.com'
])

function isLegitimateAuthOrPaymentFlow(targetUrl){
 try{
  const u=new URL(unwrapGmailUrl(targetUrl))
  const h=u.hostname.toLowerCase()
  if(trustedAuthPayHosts.has(h)||/\.(?:edu|ac\.in|gov|gov\.in)$/i.test(h))return true
  if(/\/(?:oauth2?|authorize|sso|saml|checkout|payment|pay)\b/i.test(u.pathname)&&!/paypa1|sbi-kyc|login-secure/i.test(h))return true
 }catch{}
 return false
}

function isSearchEngineHost(host){
 const h=String(host||'').toLowerCase()
 return /^(?:www\.|encrypted\.)?google\.[a-z.]{2,}$/.test(h)||
  /^(?:www\.)?(?:bing\.com|duckduckgo\.com|search\.yahoo\.com|search\.brave\.com|ecosia\.org|startpage\.com)$/.test(h)
}

function isPlatformHost(host){
 const h=String(host||'').toLowerCase()
 return isSearchEngineHost(h)||
  /^(?:web\.whatsapp\.com|mail\.google\.com|(?:www\.)?instagram\.com|(?:www\.)?linkedin\.com|(?:www\.)?facebook\.com|(?:www\.)?messenger\.com|web\.telegram\.org|discord\.com|outlook\.(?:live|office)\.com|x\.com|(?:www\.)?reddit\.com|(?:www\.)?youtube\.com)$/.test(h)
}

function assessWebsiteReputation({url='',title='',text='',hasFakePlay=false,hasFakeDownload=false,hasFakeUpdate=false,downloadButtonCount=0,popupAttempts=0,redirectAttempts=0,threatHashes=null}={}){
 let host=''
 try{host=new URL(url).hostname.toLowerCase()}catch{}
 if(isPlatformHost(host)){
  return {category:isSearchEngineHost(host)?'Search engine':'Verified platform',technicalCategory:'Unknown reputation',copyrightCategory:null,risk:'unknown',indicators:[],domain:host}
 }
 const urlVerdict=url?inspectUrl(url,threatHashes):{risk:'unknown',databaseMatch:false,reasonCodes:[]}
 const indicators=[]
 const add=s=>{if(!indicators.includes(s))indicators.push(s)}
 const combined=`${title} ${text}`.toLowerCase()

 if(urlVerdict.databaseMatch){add('Known malicious domain in local threat database');return {category:'Phishing website',technicalCategory:'Phishing website',copyrightCategory:null,risk:'high',indicators,domain:host}}
 if(urlVerdict.reasonCodes?.includes('brand_impersonation')||urlVerdict.reasonCodes?.includes('homograph_or_userinfo')){
  add('Domain impersonation or homograph characters')
  return {category:'Phishing website',technicalCategory:'Phishing website',copyrightCategory:null,risk:'high',indicators,domain:host}
 }

 const fakeSystemAlert=/\b(?:your (?:device|system|pc|browser) is infected|critical security warning|flash player.*outdated|update your browser to watch|virus detected.*download)\b/i.test(combined)
 if(hasFakeUpdate||fakeSystemAlert)add('Fake browser/player update or system security warning')
 if(hasFakePlay)add('Deceptive video play overlay / hijacked player')
 if(hasFakeDownload||downloadButtonCount>=3)add('Multiple misleading or deceptive download buttons')
 if(popupAttempts>=2)add(`Repeated unwanted popup attempts (${popupAttempts})`)
 if(redirectAttempts>=1)add(`Unauthorized cross-domain redirect attempts (${redirectAttempts})`)
 if(urlVerdict.reasonCodes?.includes('suspicious_tld_path')||urlVerdict.reasonCodes?.includes('raw_ip'))add('Suspicious domain or TLD structure')

 const streamingCue=/\b(?:free movies|hdcam|dvdrip|1080p download|watch online free|full movie download|tamilrockers|kuttymovies|netmirror|moviesda|filmyzilla|vegamovies)\b/i.test(`${host} ${combined}`)
 const distCue=/\b(?:crack|keygen|serial key|mod apk|unlocked apk|torrent magnet|pirated)\b/i.test(`${host} ${combined}`)
 const hasTechRisk=indicators.length>0

 let copyrightCategory=null
 if(streamingCue&&hasTechRisk)copyrightCategory='Suspected unauthorized streaming'
 else if(distCue&&hasTechRisk)copyrightCategory='Suspected unauthorized content distribution'

 let technicalCategory='Unknown reputation'
 let risk='unknown'
 if(hasFakeUpdate||fakeSystemAlert){technicalCategory='Malware distribution website';risk='high'}
 else if(hasFakeDownload||downloadButtonCount>=3){technicalCategory='High-risk download website';risk='high'}
 else if(redirectAttempts>=2||(redirectAttempts>=1&&popupAttempts>=1)){technicalCategory='Suspicious redirect network';risk='high'}
 else if(hasFakePlay||popupAttempts>=2){technicalCategory='Deceptive advertisement website';risk='suspicious'}
 else if(hasTechRisk){technicalCategory='Deceptive advertisement website';risk='suspicious'}

 if(copyrightCategory)add(copyrightCategory+' indicators (separate from malware/phishing)')
 const category=technicalCategory!=='Unknown reputation'?technicalCategory:(copyrightCategory||'Unknown reputation')
 return {category,technicalCategory,copyrightCategory,risk,indicators,domain:host}
}

function classifyNavigationIntent({sourceUrl='',targetUrl='',userIntent='link_click',linkText='',reputation=null,threatHashes=null}={}){
 let srcHost='',dstHost=''
 try{srcHost=new URL(sourceUrl).hostname.toLowerCase()}catch{}
 try{dstHost=new URL(unwrapGmailUrl(targetUrl)).hostname.toLowerCase()}catch{return {action:'allow',reason:'Non-HTTP or malformed target'}}
 if(!dstHost)return {action:'allow',reason:''}
 const unwrapped=unwrapGmailUrl(targetUrl)
 const targetVerdict=inspectUrl(unwrapped,threatHashes)
 if(targetVerdict.databaseMatch||targetVerdict.risk==='high'){
  return {action:'block',severity:'high',reason:targetVerdict.reason,urlVerdict:targetVerdict}
 }
 if(isLegitimateAuthOrPaymentFlow(unwrapped)){
  return {action:'allow',severity:'safe',reason:'Legitimate authentication, payment, or embedded media flow',urlVerdict:targetVerdict}
 }
 const crossDomain=Boolean(srcHost&&dstHost&&dstHost!==srcHost&&!dstHost.endsWith('.'+srcHost)&&!srcHost.endsWith('.'+dstHost))
 if(userIntent==='play_video'&&crossDomain){
  return {action:'block',severity:'high',reason:`Clicking the video player attempted to redirect to an unrelated external domain (${dstHost}).`,urlVerdict:targetVerdict}
 }
 if((userIntent==='popup'||userIntent==='auto_redirect')&&crossDomain){
  if(targetVerdict.risk==='suspicious'||reputation?.risk==='high'||reputation?.risk==='suspicious'||/\b(?:ad|ads|pop|click|track|promo|bet|casino|offer)\b/i.test(dstHost)){
   return {action:'block',severity:'high',reason:`Unauthorized cross-domain ${userIntent==='popup'?'popup':'redirect'} to ${dstHost}.`,urlVerdict:targetVerdict}
  }
 }
 if(userIntent==='download'){
  const dl=inspectDownloadCandidate({url:unwrapped,filename:linkText,threatHashes})
  if(dl.risk==='high'||dl.risk==='suspicious'){
   return {action:'block',severity:dl.risk,reason:dl.reasons[0],urlVerdict:targetVerdict,dlVerdict:dl}
  }
 }
 if(targetVerdict.risk==='suspicious'){
  return {action:'warn',severity:'suspicious',reason:targetVerdict.reason,urlVerdict:targetVerdict}
 }
 if(crossDomain&&reputation?.risk==='high'&&(userIntent==='fake_download'||userIntent==='fake_update')){
  return {action:'block',severity:'high',reason:`Deceptive ${userIntent.replace('_',' ')} attempted external navigation to ${dstHost}.`,urlVerdict:targetVerdict}
 }
 return {action:'allow',severity:'safe',reason:'Normal user-initiated navigation',urlVerdict:targetVerdict}
}

function inspectDestinationLink(rawUrl,visibleText='',threatHashes=null){
 const unwrapped=unwrapGmailUrl(String(rawUrl||''))
 let host=''
 try{
  const u=new URL(unwrapped)
  if(!['http:','https:'].includes(u.protocol))return {url:unwrapped,host:'',risk:'unknown',databaseMatch:false,reputation:'unknown',matchedProvider:null,indicators:[],reason:'Non-HTTP link'}
  host=u.hostname.toLowerCase()
 }catch{
  return {url:unwrapped,host:'',risk:'unknown',databaseMatch:false,reputation:'unknown',matchedProvider:null,indicators:[],reason:'Malformed URL'}
 }
 const v=inspectUrl(unwrapped,threatHashes)
 const indicators=[]
 const add=s=>{if(!indicators.includes(s))indicators.push(s)}
 if(v.databaseMatch)add('Known malicious destination in local threat database')
 for(const code of v.reasonCodes||[]){
  if(code==='brand_impersonation')add('Brand impersonation domain')
  else if(code==='homograph_or_userinfo')add('Lookalike or homograph characters')
  else if(code==='shortener')add('Shortened URL hides final destination')
  else if(code==='redirect_param')add('Suspicious external redirect parameter')
  else if(code==='encoded_redirect')add('Encoded destination URL')
  else if(code==='download')add('Executable or installable file download')
  else if(code==='raw_ip')add('Raw IP address instead of domain')
  else if(code==='suspicious_tld_path')add('Suspicious domain structure with account/login lure')
 }
 let dlVerdict=null
 if(isDownloadUrl(unwrapped,false)){
  dlVerdict=inspectDownloadCandidate({url:unwrapped,threatHashes})
  if(dlVerdict.doubleExt)add(`Misleading double extension (.${dlVerdict.ext})`)
  else if(dlVerdict.risk==='high')add(`High-risk file type (.${dlVerdict.ext})`)
 }
 const visHost=parseVisibleHost(visibleText)
 if(visHost){
  const normAct=host.replace(/^www\./,'')
  if(normAct!==visHost&&!normAct.endsWith('.'+visHost)&&!visHost.endsWith('.'+normAct)){
   add(`Deceptive link text (${visHost} -> ${normAct})`)
  }
 }
 let risk=v.risk
 if(dlVerdict?.risk==='high'||indicators.some(i=>i.startsWith('Deceptive link text')))risk='high'
 else if(dlVerdict?.risk==='suspicious'&&risk==='unknown')risk='suspicious'
 const isOfficialBrand=Object.values(brands).some(list=>list.some(d=>host===d||host.endsWith('.'+d)))
 const knownSafe=risk==='unknown'&&(isLegitimateAuthOrPaymentFlow(unwrapped)||isOfficialBrand)
 if(knownSafe)risk='safe'
 return {
  url:unwrapped,
  host,
  risk,
  databaseMatch:Boolean(v.databaseMatch),
  reputation:v.databaseMatch?'known_malicious':(knownSafe?'trusted_domain':'unknown'),
  matchedProvider:v.matchedProvider||null,
  indicators,
  reason:indicators[0]||v.reason,
  dlVerdict
 }
}

async function inflateDeflateBounded(rawBytes,limit=4*1024*1024){
 const ds=new DecompressionStream('deflate')
 const writer=ds.writable.getWriter()
 writer.write(rawBytes).catch(()=>{})
 writer.close().catch(()=>{})
 const reader=ds.readable.getReader()
 const chunks=[];let total=0
 while(true){
  const {done,value}=await reader.read()
  if(done)break
  total+=value.byteLength
  if(total>limit){await reader.cancel().catch(()=>{});throw new Error('Decompressed size limit exceeded')}
  chunks.push(value)
 }
 const out=new Uint8Array(total);let off=0
 for(const c of chunks){out.set(c,off);off+=c.byteLength}
 return out
}

function unescapePdfStr(s){
 return s.replace(/\\n/g,'\n').replace(/\\r/g,'\r').replace(/\\t/g,'\t').replace(/\\([()\\])/g,'$1').replace(/\\([0-7]{1,3})/g,(_,oct)=>String.fromCharCode(parseInt(oct,8)))
}

function decodeAscii85Bytes(rawBytes){
 const s=new TextDecoder('latin1').decode(rawBytes)
 const endMark=s.indexOf('~>')
 const body=(endMark>=0?s.slice(0,endMark):s).replace(/^<~/,'')
 const out=[];let tuple=[]
 for(let i=0;i<body.length;i++){
  const ch=body.charCodeAt(i)
  if(ch<=32)continue
  if(ch===122&&tuple.length===0){out.push(0,0,0,0);continue}
  if(ch<33||ch>117)continue
  tuple.push(ch-33)
  if(tuple.length===5){
   let val=0;for(const n of tuple)val=val*85+n
   out.push((val>>>24)&0xff,(val>>>16)&0xff,(val>>>8)&0xff,val&0xff)
   tuple=[]
  }
 }
 if(tuple.length>1){
  const pad=5-tuple.length;for(let i=0;i<pad;i++)tuple.push(84)
  let val=0;for(const n of tuple)val=val*85+n
  for(let i=0;i<4-pad;i++)out.push((val>>>(24-i*8))&0xff)
 }
 return new Uint8Array(out)
}

function decodeAsciiHexBytes(rawBytes){
 const hex=new TextDecoder('latin1').decode(rawBytes).replace(/[^0-9a-fA-F]/g,'')
 const out=new Uint8Array(Math.ceil(hex.length/2))
 for(let i=0;i<out.length;i++)out[i]=parseInt(hex.slice(i*2,i*2+2).padEnd(2,'0'),16)
 return out
}

function decodePdfHexStr(hex){
 const clean=hex.replace(/[^0-9a-fA-F]/g,'')
 if(!clean)return ''
 const bytes=new Uint8Array(Math.ceil(clean.length/2))
 for(let i=0;i<bytes.length;i++)bytes[i]=parseInt(clean.slice(i*2,i*2+2).padEnd(2,'0'),16)
 if(bytes.length>=2&&bytes[0]===0xfe&&bytes[1]===0xff){
  let out='';for(let i=2;i+1<bytes.length;i+=2)out+=String.fromCharCode((bytes[i]<<8)|bytes[i+1])
  return out
 }
 return new TextDecoder('latin1').decode(bytes)
}

function extractPdfOps(rawStr){
 if(!/\b(?:BT|Tj|TJ)\b/.test(rawStr))return ''
 const parts=[]
 for(const m of rawStr.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj|<([0-9a-fA-F\s]+)>\s*Tj/g))
  parts.push(m[1]!==undefined?unescapePdfStr(m[1]):decodePdfHexStr(m[2]))
 for(const m of rawStr.matchAll(/\[([^\]]+)\]\s*TJ/g)){
  let chunk=''
  for(const inner of m[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9a-fA-F\s]+)>/g))
   chunk+=inner[1]!==undefined?unescapePdfStr(inner[1]):decodePdfHexStr(inner[2])
  if(chunk)parts.push(chunk)
 }
 return parts.join('\n').replace(/[ \t]+/g,' ').trim()
}

function extractPdfContent(bytes){return (async()=>{
 const latin=new TextDecoder('latin1').decode(bytes)
 if(!latin.startsWith('%PDF-'))throw new Error('Invalid PDF header')
 if(/\/Encrypt\b/.test(latin))return {encrypted:true,corrupted:false,text:'',pages:[],links:[]}
 if(!latin.includes('%%EOF')&&!latin.includes('endobj')&&!latin.includes('stream'))
  return {encrypted:false,corrupted:true,text:'',pages:[],links:[]}
 const links=new Set()
 for(const m of latin.matchAll(/\/URI\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)/g))links.add(unescapePdfStr(m[1]))
 const pages=[]
 const direct=extractPdfOps(latin)
 if(direct)pages.push({page:1,text:direct})
 let pos=0,pageIdx=pages.length
 while(pos<bytes.length){
  const sIdx=latin.indexOf('stream',pos)
  if(sIdx<0)break
  let dataStart=sIdx+6
  if(latin[dataStart]==='\r'&&latin[dataStart+1]==='\n')dataStart+=2
  else if(latin[dataStart]==='\n'||latin[dataStart]==='\r')dataStart+=1
  const eIdx=latin.indexOf('endstream',dataStart)
  if(eIdx<0){if(!pages.length)return {encrypted:false,corrupted:true,text:'',pages:[],links:[...links]};break}
  const header=latin.slice(Math.max(0,sIdx-280),sIdx)
  let end=eIdx
  if(latin[end-1]==='\n')end--
  if(latin[end-1]==='\r')end--
  let cur=bytes.subarray(dataStart,end)
  try{
   const filters=header.match(/\/(?:ASCII85Decode|ASCIIHexDecode|FlateDecode)\b/g)||[]
   for(const flt of filters){
    if(flt==='/ASCII85Decode')cur=decodeAscii85Bytes(cur)
    else if(flt==='/ASCIIHexDecode')cur=decodeAsciiHexBytes(cur)
    else if(flt==='/FlateDecode')cur=await inflateDeflateBounded(cur)
   }
   if(filters.length||!/\/Subtype\s*\/Image\b/i.test(header)){
    const decStr=new TextDecoder('latin1').decode(cur)
    if(!decStr.includes('c2pa.assertions')&&!decStr.includes('jumdc2pa')){
     const t=extractPdfOps(decStr)
     if(t){pageIdx++;pages.push({page:pageIdx,text:t})}
    }
   }
  }catch{}
  pos=eIdx+9
 }
 const joined=pages.map(p=>p.text).join('\n').trim()
 if(!joined&&!latin.includes('%%EOF')&&!latin.includes('/Type'))
  return {encrypted:false,corrupted:true,text:'',pages:[],links:[...links]}
 return {encrypted:false,corrupted:false,text:joined,pages,links:[...links]}
})()}





function margin(text, data=model) {
  const words = text.toLowerCase().match(/[a-z]+/g) ?? []
  const keys = new Set(words)
  for (let i=1; i<words.length; i++) keys.add(words[i-1]+' '+words[i])
  let value = data.bias
  for (const key of keys) {
    if (Object.hasOwn(data.weights,key)) value += data.weights[key]
  }
  if (data.version !== 1 || !Number.isFinite(value)) throw Error()
  return value
}

const CATEGORY_MAP = {
  credentials: 'Credential phishing',
  payment: 'Financial scam',
  recruitment: 'Financial scam',
  investment: 'Financial scam',
  reward: 'Financial scam',
  impersonation: 'Suspicious social engineering',
  remote: 'Suspicious social engineering',
  link: 'Malicious URL',
  download: 'Malware-related threat',
  promo: 'Promotional spam',
  notice: 'Safe'
}
const uncertain = (reason='There is too little evidence. Verify the sender independently.') =>
  ({status:'UNCERTAIN', family:'unverified', threatCategory:'Unknown or insufficient evidence', reason, indicators:[], riskScore:0})
const highSignals=new Set(['OTP / credential request','Advance-fee recruitment fraud','Known phishing database match','Brand impersonation domain','Remote-access software request','Guaranteed-return investment claim'])
function computeRiskScore(family,indicators){
  let score=45
  for(const ind of indicators)score+=highSignals.has(ind)?14:8
  if(['credentials','payment','recruitment','remote','investment'].includes(family))score=Math.max(score,72)
  return Math.min(99,score)
}
const warn = (family,reason,indicators=[]) => ({status:'SUSPICIOUS',family,threatCategory:CATEGORY_MAP[family]||'Suspicious social engineering',reason,indicators,riskScore:computeRiskScore(family,indicators)})

// Stage 1: Fast synchronous pre-check for high-confidence scam patterns (never isolated keywords).
function instantKeywordCheck(raw){
  const t=String(raw||'').normalize('NFKC').toLowerCase()
  if(/\b(?:send|share|give|tell|forward|enter|provide)\b.{0,32}\b(?:otp|pin|password|cvv|verification code)\b/.test(t))return 'scam'
  if(/\b(?:account|card|kyc)\b.{0,30}\b(?:suspend\w*|block\w*|lock\w*)\b/.test(t)&&/\b(?:verify|update|confirm)\b/.test(t))return 'scam'
  if(/\b(?:registration fee|interview fee|processing fee|upfront fee)\b/.test(t))return 'scam'
  if(/\b(?:anydesk|teamviewer|remote access)\b/.test(t)&&/\b(?:install|download)\b/.test(t))return 'suspicious'
  return 'safe'
}

// Only fixed labels and explanations leave this function.
function review(raw, data=model, opts={}) {
  if (typeof raw !== 'string' || raw.length > 2048 || !raw.trim()) return uncertain()
  try {
    const safeRaw=redactSensitive(raw)
    const text=safeRaw.normalize('NFKC').replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g,'')
      .toLowerCase().replace(/\s+/g,' ').replace(/\[redacted(?:_[a-z]+)?\]/g,'#').replace(/\d{4,}/g,'#')
    const score=margin(text,data)
    if(/^(?:example|scam awareness|phishing example|training example|this is an example of a phishing message)[: ]+[“"].+[”"][.!]?$/.test(text))return uncertain()
    const allUrls=new Set(extractUrls(safeRaw))
    if(Array.isArray(opts?.links))for(const l of opts.links)allUrls.add(l)
    const indicators=analyzeBehavior(safeRaw,[...allUrls],opts?.threatHashes,opts?.linkPairs||[])
    const w=(family,reason)=>warn(family,reason,indicators)
    if(requestsCode(text)) return w('credentials','Someone appears to be asking for a private code. Verify independently and never share the code.')
    if (/\bverify now\b.*\b(?:bit\.ly|tinyurl\.com)\//.test(text))
      return w('link','An urgent verification request uses a shortened address. Use the official app.')
    if(indicators.includes('Suspicious recruitment / registration lure')||
       (indicators.includes('Work-from-home / daily earnings lure')&&indicators.includes('Shortened URL')))
      return w('recruitment','A work-from-home or daily earnings offer uses a shortened registration link. Verify the employer through its official careers portal.')
    if (/\b(?:won|winner|selected|jackpot)\b.{0,45}\b(?:reward|prize|cash|award|£\d+|\$\d+|rs\.?\s*\d+)\b.{0,50}\b(?:claim|call|txt|text|reply)\b/.test(text))
      return w('reward','An unexpected prize or jackpot includes an urgent claim request. Check the offer independently.')
    if (/\b(?:shortlisted|selected|interview|offer\s*letter|hr\s*team|recruiter)\b.{0,70}\b(?:registration\s*fee|upi|aadhaar|pan\s*card|complete\s*your\s*kyc|bit\.ly|tinyurl\.com)\b/.test(text))
      return w('recruitment','A job or interview message requests an upfront fee, UPI payment, identity documents, or a shortened verification link.')
    if(indicators.includes('Deceptive hyperlink text'))
      return w('link','The visible link text points to a different website than the actual destination.')
    const hasUrgentContext=/\b(?:verify|urgent\w*|suspend\w*|block\w*|lock\w*|kyc|login|password|otp|claim|refund|pay|fee|reward)\b/i.test(text)
    for (const rawUrl of allUrls) {
      const verdict=inspectUrl(rawUrl,opts?.threatHashes)
      if(verdict.risk==='high'||verdict.risk==='suspicious') return w(verdict.family,verdict.reason)
      if(verdict.risk==='unknown'&&hasUrgentContext&&/https?:\/\//i.test(rawUrl)&&!/^https:\/\/(?:127\.0\.0\.1|localhost)\b/i.test(rawUrl)){
        if(/\bverify (?:your )?account\b/.test(text)&&/\b(?:suspend\w*|block\w*|lock\w*)\b/.test(text))
          return w('link','A link is paired with an account threat. Check your account from the official app.')
      }
    }
    if (/\b(?:open|run)\s+\S+\.(?:exe|scr|bat|vbs)\b/.test(text) && /\bdisable (?:your )?antivirus\b/.test(text))
      return w('download','Someone asks you to turn off protection and run a file. Keep protection enabled.')
    if (/\b(?:account|card|kyc)\b.{0,30}\b(?:suspend\w*|block\w*|lock\w*|deactivat\w*)\b/.test(text) && /\b(?:verify|update|confirm)\b.{0,24}\b(?:now|immediately|urgent\w*|today)\b/.test(text))
      return w('credentials','An urgent verification demand is paired with an account suspension threat. Check your account from the official app.')
    if (/\b(?:electricity|power|meter|water|gas)\b.{0,45}\b(?:disconnect\w*|cut\s*off|suspend\w*)\b/.test(text) && /\b(?:pay|upi|call|rs\.?|inr|\d{10})\b/.test(text))
      return w('payment','A utility disconnection threat is paired with an urgent payment or phone call request. Verify via your official provider app.')
    if (/\b(?:digital\s*arrest|cbi\s*officer|ncb|enforcement\s*directorate|customs|narcotics|cyber\s*cell)\b/.test(text) && /\b(?:parcel|drugs|arrest|jail|transfer|wire|pay|rs\.?|inr)\b/.test(text))
      return w('impersonation','Law-enforcement or customs impersonation is paired with an arrest threat or money transfer demand. Do not pay; verify independently.')
    for (const part of text.split(/[.!?;,\n]|\b(?:but|instead|then|however)\b/)) {
      if(/\b(?:never|do not|don't|avoid) (?:install|download|scan|pay|send|transfer|invest)\b/.test(part)&&! /\band\b/.test(part))continue
      if(/\b(?:pay|transfer|send|deposit)\b/.test(part)&&/\b(?:registration fee|interview fee|job offer|appointment letter)\b/.test(part)&&/\b(?:fee|before|secure|receiv\w*)\b/.test(part))return w('recruitment','Payment is requested for employment. Verify the employer before paying.')
      if(/\b(?:send money|invest|deposit|transfer)\b/.test(part)&&/guaranteed.{0,28}(?:returns|profit)/.test(part))return w('investment','A payment is tied to guaranteed returns. Pause and check the investment independently.')
      if(/scan.{0,30}qr.{0,42}(?:refund|receive money|claim)/.test(part))return w('payment','A QR scan is requested to receive money. Check the transaction before authorizing anything.')
      if(/\b(?:install|download)\b.{0,35}remote-access/.test(part))return w('remote','Remote access software is requested. Do not grant control of your device.')
      const request=/\b(?:send|share|give|tell|read|forward|reply with|provide|enter|disclose)\b.{0,48}\b(?:otp|o t p|pin|password|cvv|verification code|one.time code|access code)\b/.exec(part)
      if (request && !/\b(?:never|do not|don't|won't|cannot|must not|not to)\s+(?:ever\s+)?(?:ask you to\s+)?$/.test(part.slice(0,request.index)))
        return w('credentials','This looks like a request for a private code or password. Do not share it. Open the official app independently.')
      if (/\b(?:transfer|wire|pay|deposit|send money)\b/.test(part) &&
          /\b(?:arrest|urgent\w*|now|immediately|registration fee|redelivery fee|upfront|processing fee|secret)\b/.test(part) &&
          !/\b(?:do not|never|don't) (?:pay|transfer|wire|send|deposit)\b/.test(part))
        return w('payment','A payment request includes pressure or a fee. Verify it through a known contact first.')
      if (/\b(?:install|download)\b.{0,35}\b(?:anydesk|teamviewer|remote access)\b/.test(part))
        return w('remote','A remote access tool is being requested. Do not give a stranger control of your device.')
    }
    try {
      if (typeof scoreV2 === 'function' && data !== null) {
        const v2 = scoreV2(raw)
        const v2Thresh = 0.62
        if (v2 && Number.isFinite(v2.prob) && v2.prob >= v2Thresh && !/\b(?:never|do not|don't)\s+(?:share|give|send|enter)\b/.test(text)) {
          if (/\b(?:free\s*entry|ringtone|txt\s*stop|reply\s*stop|unsubscribe|wkly|horoscope|std\s*rate|msg\s*&\s*data)\b/i.test(text)) {
            return {status:'UNCERTAIN',family:'promo',threatCategory:'Promotional spam',reason:'Promotional or marketing spam pattern detected by local Engine v2 without confirmed financial theft demands.',indicators:['Promotional spam (Engine v2)'],riskScore:Math.round(v2.prob*50)}
          }
          const fam = /\b(?:otp|pin|password|cvv|kyc|account|login)\b/i.test(text) ? 'credentials' : (/\b(?:job|interview|offer|shortlisted|hr)\b/i.test(text) ? 'recruitment' : 'payment')
          return warn(fam, `Local Engine v2 (${MODEL_V2_META?.version||'2.0'}) detected high-probability scam language (${Math.round(v2.prob*100)}%).`, [...indicators, 'Local TF-IDF Engine v2'])
        }
      }
    } catch {}
    if (score>1 && /\b(send|give|share|pay|wire|transfer|buy|forward|provide)\b/.test(text))
      return uncertain('The local model found request language. Check the purpose and recipient independently.')
    if (notice(text) || /^[a-z #:'’.-]+$/.test(text) && /^(?:your (?:payment|order|appointment) (?:is confirmed|has shipped|was processed)|never share your otp|do not share your otp)[.!]?$/.test(text))
      return {status:'SAFE',family:'notice',threatCategory:'Safe',reason:'This looks like a routine notice. The sender has not been verified.',indicators:[],riskScore:0}
    if (/\b(?:txt\s*stop|reply\s*stop|unsubscribe|opt\s*out|free\s*entry|msg\s*&\s*data\s*rates|std\s*rate|wkly|ringtone)\b/.test(text))
      return {status:'UNCERTAIN',family:'promo',threatCategory:'Promotional spam',reason:'Promotional or marketing message indicators detected without credential or financial scam demands.',indicators:['Promotional messaging cue'],riskScore:25}
    return uncertain()
  } catch { return uncertain('Local analysis failed. No remote check was attempted.') }
}

const awarenessRe=/\b(?:cybersecurity awareness|security training|how to spot (?:phishing|scams)|phishing awareness|educational guide|example of a scam|never share your otp|protect yourself from fraud|fraud prevention guide)\b/i

function classifyDocumentPrivacy(rawText,filename=''){
 const t=`${filename}\n${String(rawText||'')}`.slice(0,12000)
 const signals=[]
 const add=s=>{if(!signals.includes(s))signals.push(s)}
 let cat=null
 if(/\b(?:aadhaar|uidai|unique identification authority)\b/i.test(t)||/\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/.test(t)){add('Aadhaar identity pattern');cat=cat||'identity_document'}
 if(/\b(?:permanent account number|income tax department|pan card)\b/i.test(t)||/\b[A-Z]{5}\d{4}[A-Z]\b/.test(t)){add('PAN card pattern');cat=cat||'identity_document'}
 if(/\b(?:passport no|epic no|election commission|driving licen[cs]e|voter id)\b/i.test(t)){add('Government ID pattern');cat=cat||'identity_document'}
 if(/\b(?:account statement|bank statement|ifsc|opening balance|closing balance|savings account|a\/c no|transaction history)\b/i.test(t)){add('Bank statement / account record');cat=cat||'financial_statement'}
 if(/\b(?:certificate of|degree of|provisional certificate|marksheet|transcript|university|registrar|cgpa)\b/i.test(t)){add('Academic / official certificate');cat=cat||'academic_certificate'}
 return {
  privacySensitivity:signals.length?'sensitive_personal_document':'none',
  privacyCategory:cat,
  privacySignals:signals
 }
}

function docRecommendedActions(scamRisk,privacySensitivity,educationalContext){
 const acts=[]
 if(scamRisk==='SUSPICIOUS'){
  acts.push('Do not share OTPs, PINs, passwords, or identity documents based on this file.')
  acts.push('Do not pay registration or processing fees or open unverified links inside the document.')
  acts.push('Verify the sender or institution through an independent official channel.')
 }
 if(privacySensitivity==='sensitive_personal_document'){
  acts.push('Sensitive personal document detected locally. Keep this file private and avoid uploading it to unverified sites.')
 }
 if(!acts.length){
  acts.push(educationalContext?'Educational or awareness document; no scam demands detected.':'No scam indicators detected locally; verify unfamiliar senders independently.')
 }
 return acts
}

function analyzeDocumentContext(rawText,{filename='',links=[],threatHashes=null}={}){
 const text=String(rawText||'').trim()
 const privacy=classifyDocumentPrivacy(text,filename)
 if(!text)return {status:'UNCERTAIN',scamRisk:'UNCERTAIN',scamCategory:'unverified',family:'unverified',reason:'No readable text extracted from document.',indicators:[],riskScore:0,...privacy,recommendedActions:docRecommendedActions('UNCERTAIN',privacy.privacySensitivity,false),segmentsChecked:0,educationalContext:false}
 const educationalContext=awarenessRe.test(text.slice(0,2500))
 const allLinks=[...new Set([...extractUrls(text),...(Array.isArray(links)?links:[])])]
 const linkRisky=allLinks.some(u=>{const v=inspectUrl(u,threatHashes);return v.risk==='high'||v.risk==='suspicious'})
 // Segment into <= 1800-char chunks on paragraph/line boundaries (bounded to 60 chunks).
 const rawParts=text.split(/\n{2,}|(?<=[.!?])\s+(?=[A-Z0-9])/).filter(Boolean)
 const chunks=[]
 let buf=''
 for(const p of rawParts){
  if(buf.length+p.length+1>1800){
   if(buf)chunks.push(buf)
   buf=p.slice(0,1800)
  }else buf=buf?buf+'\n'+p:p
  if(chunks.length>=60)break
 }
 if(buf&&chunks.length<60)chunks.push(buf)
 const indicators=new Set()
 let best=null,excerpt=''
 for(const chunk of chunks){
  const v=review(chunk,model,{links:allLinks,threatHashes})
  for(const ind of v.indicators||[])indicators.add(ind)
  if(v.status==='SUSPICIOUS'&&(!best||v.riskScore>best.riskScore)){
   best=v
   excerpt=chunk.slice(0,220)
  }
 }
 // If educational/awareness document has no malicious/suspicious links and no active demand, treat as safe educational content.
 if(educationalContext&&!linkRisky&&(!best||best.riskScore<85)){
  return {status:'SAFE',scamRisk:'SAFE',scamCategory:'educational',family:'notice',reason:'Cybersecurity awareness or educational material detected; no active malicious links or credential harvesting demands found.',indicators:[],riskScore:0,...privacy,recommendedActions:docRecommendedActions('SAFE',privacy.privacySensitivity,true),segmentsChecked:chunks.length,educationalContext:true,excerpt:''}
 }
 if(best){
  return {...best,scamRisk:best.status,scamCategory:best.family,indicators:[...indicators],...privacy,recommendedActions:docRecommendedActions(best.status,privacy.privacySensitivity,educationalContext),segmentsChecked:chunks.length,educationalContext,excerpt}
 }
 const safeReason=privacy.privacySensitivity==='sensitive_personal_document'
  ?'Sensitive personal or identity document detected; no scam or phishing indicators found.'
  :'No scam indicators detected in the extracted document text.'
 return {status:'SAFE',scamRisk:'SAFE',scamCategory:privacy.privacyCategory||'benign',family:'notice',reason:safeReason,indicators:[...indicators],riskScore:0,...privacy,recommendedActions:docRecommendedActions('SAFE',privacy.privacySensitivity,educationalContext),segmentsChecked:chunks.length,educationalContext,excerpt:''}
}

// Isolated main-frame function. No observers survive the session timeout.
// Explicit panel scans use activeTab. Automatic scans require a current site lease.
function scanDocument(action,session,visit,onMutation){
 const auto=typeof visit==="function"
 const key=auto?"__csAutomatic":"__csSession"
 const rules=new Map([
 ['web.whatsapp.com',['WhatsApp','[data-pre-plain-text] span.selectable-text, [data-id] span.selectable-text, span.selectable-text.copyable-text, #main [role="row"] span[dir="auto"]']],
 ['mail.google.com',['Gmail','[role="main"] .a3s, [role="main"] .ii.gt:not(:has(.a3s))']],
 ['www.instagram.com',['Instagram','[role="main"] [role="row"] span[dir="auto"]']],
 ['www.linkedin.com',['LinkedIn','.msg-s-event-listitem__body']],
 ['www.facebook.com',['Facebook','[data-ad-preview="message"] div[dir="auto"]']],
 ['www.messenger.com',['Messenger','[role="grid"] [role="row"] div[dir="auto"]']],
 ['web.telegram.org',['Telegram','.bubble-content .message']],
 ['discord.com',['Discord','[id^="message-content-"]']],
 ['outlook.live.com',['Outlook','[role="document"] p']],
 ['outlook.office.com',['Outlook','[role="document"] p']],
 ['x.com',['X','[data-testid="tweetText"] span']],
 ['www.reddit.com',['Reddit','shreddit-post [slot="text-body"] p']],
 ['chatgpt.com',['ChatGPT','[data-message-author-role] .markdown, [data-message-author-role] .whitespace-pre-wrap, main article']],
 ['chat.openai.com',['ChatGPT','[data-message-author-role] .markdown, [data-message-author-role] .whitespace-pre-wrap, main article']]
 ])
 const [site,selector]=rules.get(location.hostname)??['Generic article',auto?'article p,main p,section p,[role=article] p,[role=listitem],.message,.msg,[data-message],.comment,.post-content,body > p,body > div':'article p']
 const old=globalThis[key]
 if(action==='stop'){
   if(old?.session===session)old.stop()
   return
 }
 if(action==='diag'){
   const cur=globalThis.__csAutomatic
   return cur?{site:cur.site,observerConnected:cur.observerConnected,candidates:cur.lastCandidates,extracted:cur.lastExtracted,urls:cur.lastUrls,rejections:cur.rejections,container:Boolean(document.querySelector('#main,[role="main"],main'))}:null
 }
 if((location.protocol!=='https:'&&!(auto&&location.protocol==='http:'))||window!==top||document.visibilityState!=='visible')return null
 if(action==='identify')return site
 if(action==='start'){
   old?.stop()
   const state={site,walker:null,session,dirty:true,seen:new WeakSet(),entry:globalThis.navigation?.currentEntry?.key,observerConnected:false,lastCandidates:0,lastExtracted:0,lastUrls:0,rejections:{denied:0,invisible:0,budget:0,empty:0}}
   const isCs=n=>n?.nodeType===1&&(n.hasAttribute?.('data-cs-alert')||n.hasAttribute?.('data-cs-badge')||n.hasAttribute?.('data-cs-pill')||n.closest?.('[data-cs-alert],[data-cs-badge],[data-cs-pill]'))
   const isInput=n=>{const el=n?.nodeType===3?n.parentElement:n;return Boolean(el?.closest?.('input,textarea,select,option,form,[contenteditable],[role="textbox"],[role="searchbox"],[role="combobox"]'))}
   const observer=new MutationObserver(changes=>{
     let relevant=false
     for(const m of changes){
       if(isCs(m.target)||isInput(m.target))continue
       if(m.type==='childList'){
         const nodes=[...m.addedNodes,...m.removedNodes]
         if(nodes.length&&nodes.every(n=>isCs(n)||isInput(n)))continue
         if(m.removedNodes.length>4)state.seen=new WeakSet()
       }
       relevant=true
       let el=m.target.nodeType===3?m.target.parentElement:m.target
       for(let i=0;i<10 && el;i++,el=el.parentElement)state.seen.delete(el)
     }
     if(!relevant)return
     state.dirty=true;state.walker=null
     if(changes.length>128)state.seen=new WeakSet()
     onMutation?.()
   })
   const resize=()=>{state.dirty=true;state.walker=null;onMutation?.()}
   addEventListener('resize',resize)
   const refresh=()=>{state.dirty=true;state.walker=null;onMutation?.()}
   state.stop=()=>{
     observer.disconnect()
     state.observerConnected=false
     removeEventListener('resize',resize)
     removeEventListener('scroll',refresh,true)
     removeEventListener('pagehide',state.stop)
     state.stopNav?.()
     globalThis.navigation?.removeEventListener('currententrychange',state.stop)
     clearTimeout(state.timer)
     if(globalThis[key]===state)delete globalThis[key]
   }
   state.renew=()=>{clearTimeout(state.timer);state.timer=setTimeout(state.stop,5000)}
   globalThis[key]=state
   observer.observe(document.body,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:["hidden","aria-hidden","inert","style","class","contenteditable","role","data-private","data-sensitive","autocomplete"]})
   state.observerConnected=true
   addEventListener('scroll',refresh,true)
   addEventListener('pagehide',state.stop,{once:true})
   const nav=()=>{state.dirty=true;state.seen=new WeakSet();state.entry=globalThis.navigation?.currentEntry?.key;state.stop();onMutation?.()}
   addEventListener('popstate',nav)
   addEventListener('hashchange',nav)
   globalThis.navigation?.addEventListener('currententrychange',nav,{once:true})
   state.stopNav=()=>{removeEventListener('popstate',nav);removeEventListener('hashchange',nav)}
   state.renew()
   return site
 }
 if(action!=='read'||old?.session!==session)return null
 if(old.entry!==globalThis.navigation?.currentEntry?.key){old.stop();return null}
 old.renew()
 if(!old.dirty)return []
 old.dirty=false
 if(/^(?:www\.|encrypted\.)?google\.[a-z.]{2,}$|^(?:www\.)?(?:bing\.com|duckduckgo\.com|search\.yahoo\.com|search\.brave\.com|ecosia\.org|startpage\.com)$/i.test(location.hostname))return []
 const isGmailBody=location.hostname==='mail.google.com'
 const denied=isGmailBody
  ?'[data-cs-alert],[data-cs-badge],[data-cs-pill],input,textarea,select,option,form,[contenteditable],[role="textbox"],[hidden],[inert],[aria-hidden="true"],[autocomplete],code,script,style,[data-private],[role="searchbox"],[role="combobox"],[data-sensitive],template,noscript'
  :'[data-cs-alert],[data-cs-badge],[data-cs-pill],input,textarea,select,option,form,[contenteditable],[role="textbox"],[hidden],[inert],[aria-hidden="true"],[autocomplete],code,pre,script,style,[data-private],[role="searchbox"],[role="combobox"],[data-sensitive],template,noscript'
 const results=[]
 const candidates=new Set()
 // Fast scoped selector discovery avoids TreeWalker starvation on large SPAs (e.g. WhatsApp Web sidebar).
 const scope=(location.hostname==='web.whatsapp.com'&&document.querySelector('#main'))||document.body
 if(scope){
   const matched=scope.querySelectorAll(selector)
   for(let i=0;i<matched.length;i++){
     const n=matched[i]
     if(old.seen.has(n))continue
     let dupAncestor=false
     for(let p=n.parentElement;p;p=p.parentElement){
       if(candidates.has(p)||old.seen.has(p)){dupAncestor=true;break}
     }
     if(!dupAncestor&&isGmailBody){
       for(const c of candidates){if(n.contains(c)||c.contains(n)){dupAncestor=true;break}}
     }
     if(dupAncestor)continue
     const b=n.getBoundingClientRect()
     if(b.width>0&&b.height>0&&b.bottom>-120&&b.top<innerHeight+120)candidates.add(n)
   }
 }
 if(!candidates.size){
   for(let i=0;i<48;i++){
     const el=document.elementFromPoint(innerWidth*((i%3)+.5)/3,innerHeight*(Math.floor(i/3)+.5)/16)?.closest(selector)
     if(el)candidates.add(el)
   }
 }
 old.lastCandidates=candidates.size
 let extractedCount=0,urlCount=0
 for(const el of candidates){
   if(results.length===12){old.dirty=true;break}
   if(old.seen.has(el))continue
   if(el.closest(denied)||el.isContentEditable){old.rejections.denied++;continue}
   const eb=el.getBoundingClientRect()
   if(eb.width<1||eb.height<4||el.checkVisibility?.({opacityProperty:true,visibilityProperty:true,contentVisibilityAuto:true})===false){
     old.rejections.invisible++;continue
   }
   const nodes=[],stack=[[el,0]]
   let remaining=2048,budget=96,ok=true
   while(stack.length&&ok){
     const [node,depth]=stack.pop()
     if(--budget<0||depth>10){old.rejections.budget++;break}
     if(node.nodeType===1){
       if(node.matches(denied)||node.isContentEditable||
          node.checkVisibility?.({opacityProperty:true,visibilityProperty:true,contentVisibilityAuto:true})===false){ok=false;old.rejections.invisible++;break}
       if(node!==el&&!node.matches('div,p,span,b,strong,i,em,u,s,small,mark,br,bdi,a,ul,ol,li,blockquote,font,img,wbr,pre,table,tbody,thead,tr,td,th,h1,h2,h3,h4')){continue}
       if(node!==el&&(node.tagName==='BR'||node.tagName==='P'||node.tagName==='DIV'||node.tagName==='TR')&&nodes.length&&nodes[nodes.length-1]!==null){nodes.push(null)}
       if(node.tagName==='IMG'){if(node.alt)nodes.push({data:node.alt});continue}
       for(let i=node.childNodes.length-1;i>=0;i--)stack.push([node.childNodes[i],depth+1])
     }else if(node.nodeType===3){
       if(remaining<=0)continue
       const slice=node.data.length>remaining?node.data.slice(0,remaining):node.data
       remaining-=slice.length
       if(slice.trim()){
         const r=document.createRange()
         r.selectNodeContents(node)
         const boxes=Array.from(r.getClientRects()).filter(b=>b.width>=1&&b.height>=4)
         if(!boxes.length){ok=false;old.rejections.invisible++;break}
       }
       nodes.push({data:slice})
     }
   }
   if(!ok||!nodes.length)continue
   old.seen.add(el)
   const text=nodes.map(node=>node?node.data:' ').join('')
   if(!text.trim()||/(?:bearer\s|[a-z0-9_-]{24,}|[?&](?:token|session|auth|key)=)/i.test(text)){old.rejections.empty++;continue}
   const linkPairs=auto?Array.from(el.querySelectorAll('a[href]')).map(a=>({href:a.href,text:a.textContent||''})).filter(x=>/^https?:\/\//i.test(x.href)):[]
   const links=linkPairs.map(x=>x.href)
   urlCount+=links.length
   extractedCount++
   if(auto)visit(el,text,links,linkPairs)
   results.push(auto?1:text)
 }
 old.lastExtracted=extractedCount
 old.lastUrls=urlCount
 return results
}

// Shared CyberShieldNotification component and centralized UI design tokens.

const CS_UI_TOKENS = {
  width: 380,
  height: 360,
  marginTop: 16,
  marginRight: 16,
  radius: 16,
  padding: 16,
  widgetWidth: 280,
  widgetHeight: 60,
  bg: 'linear-gradient(165deg, rgba(8,15,28,0.97) 0%, rgba(17,28,48,0.97) 100%)',
  bgSolid: '#080F1C',
  bgSecondary: '#111C30',
  text: '#F8FAFC',
  textMuted: '#E2E8F0',
  textSubtle: '#CBD5E1',
  severity: {
    active: { accent: '#2DD4BF', border: 'rgba(45,212,191,0.78)', glow: 'rgba(45,212,191,0.24)', chipBg: 'rgba(45,212,191,0.16)', chipText: '#99F6E4' },
    suspicious: { accent: '#F59E0B', border: 'rgba(245,158,11,0.88)', glow: 'rgba(245,158,11,0.28)', chipBg: 'rgba(245,158,11,0.16)', chipText: '#FDE68A' },
    high: { accent: '#FF365F', border: 'rgba(255,54,95,0.92)', glow: 'rgba(255,54,95,0.32)', chipBg: 'rgba(255,54,95,0.18)', chipText: '#FECDD3' },
    info: { accent: '#22D3EE', border: 'rgba(34,211,238,0.82)', glow: 'rgba(34,211,238,0.24)', chipBg: 'rgba(34,211,238,0.16)', chipText: '#A5F3FC' },
    unavailable: { accent: '#94A3B8', border: 'rgba(148,163,184,0.65)', glow: 'rgba(148,163,184,0.16)', chipBg: 'rgba(148,163,184,0.16)', chipText: '#E2E8F0' }
  }
}

let csActiveNotif = null

function closeActiveCyberShieldNotification() {
  if (csActiveNotif) {
    try { csActiveNotif.onCloseCb?.() } catch {}
    csActiveNotif.box?.remove()
    csActiveNotif = null
  }
}

function showCyberShieldNotification({
  dataAttr = 'data-cs-alert',
  role = 'alertdialog',
  ariaLabel = 'CyberShield Security Notification',
  severity = 'high',
  category = 'SECURITY ALERT',
  title = 'Security Warning',
  badgeText = '',
  riskScore = null,
  summary = '',
  preview = '',
  chips = [],
  bullets = [],
  advice = '',
  detailsSummary = 'Technical details',
  detailsText = '',
  checkboxLabel = '',
  onCheckboxChange = null,
  actions = [],
  dragKey = 'notif',
  topOffset = 84,
  makeDraggableFn = null,
  onClose = null,
  autoCloseMs = 0
} = {}) {
  closeActiveCyberShieldNotification()
  const sev = CS_UI_TOKENS.severity[severity] || CS_UI_TOKENS.severity.high
  const box = document.createElement('div')
  box.setAttribute(dataAttr, '')
  box.setAttribute('data-cs-unified-notif', '1')
  box.style.cssText = `all:initial!important;display:block!important;position:fixed!important;top:${topOffset}px!important;right:${CS_UI_TOKENS.marginRight}px!important;z-index:2147483647!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important;font-size:16px!important;zoom:1!important`

  const root = box.attachShadow({ mode: 'closed' })
  const st = document.createElement('style')
  st.textContent = `
    :host{all:initial;font-size:16px;line-height:1.5}
    @keyframes csUIn{from{opacity:0;transform:translate3d(24px,0,0) scale(.97)}to{opacity:1;transform:none}}
    @keyframes csUOut{from{opacity:1;transform:none}to{opacity:0;transform:translate3d(24px,0,0) scale(.97)}}
    @keyframes csURipple{0%{transform:scale(.9);opacity:.55}100%{transform:scale(1.65);opacity:0}}
    @keyframes csUBar{from{width:0}to{width:var(--risk,75%)}}
    @media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
    .panel{
      width:min(${CS_UI_TOKENS.width}px, calc(100vw - 32px));
      height:${CS_UI_TOKENS.height}px;
      max-height:calc(100vh - 104px);
      display:flex;
      flex-direction:column;
      box-sizing:border-box;
      padding:${CS_UI_TOKENS.padding}px;
      border-radius:${CS_UI_TOKENS.radius}px;
      background:${CS_UI_TOKENS.bg};
      backdrop-filter:blur(16px);
      border:1.5px solid ${sev.border};
      box-shadow:0 24px 56px rgba(0,0,0,.72), 0 0 28px ${sev.glow};
      color:${CS_UI_TOKENS.text};
      font:400 15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
      direction:ltr;
      overflow:hidden;
      animation:csUIn .24s cubic-bezier(.22,1,.36,1);
      position:relative;
    }
    .panel.out{animation:csUOut .16s ease-in forwards}
    .panel::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,${sev.accent},#22D3EE,${sev.accent});pointer-events:none}
    .hdr{display:flex;align-items:center;justify-content:space-between;gap:10px;flex:0 0 auto;margin-bottom:8px;cursor:grab}
    .hdr-l{display:flex;align-items:center;gap:8px;min-width:0;font:700 13px/1.3 system-ui,sans-serif;letter-spacing:.04em;text-transform:uppercase;color:${sev.accent}}
    .ico{position:relative;display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:${sev.chipBg};color:${sev.accent};flex-shrink:0}
    .ico::after{content:'';position:absolute;inset:0;border-radius:8px;border:1.5px solid ${sev.border};animation:csURipple 1.3s ease-out 1 forwards;pointer-events:none}
    .cat{overflow-wrap:anywhere}
    .x{all:unset;display:grid;place-items:center;width:28px;height:28px;border-radius:8px;color:${CS_UI_TOKENS.textSubtle};font:700 18px/1 system-ui,sans-serif;cursor:pointer;flex-shrink:0}
    .x:hover{background:rgba(148,163,184,.24);color:${CS_UI_TOKENS.text}}
    .x:focus-visible{outline:2px solid #22D3EE}
    .trow{display:flex;align-items:flex-start;justify-content:space-between;gap:8px;flex:0 0 auto;margin-bottom:8px}
    h2{margin:0;font:700 20px/1.3 system-ui,sans-serif;color:${CS_UI_TOKENS.text};overflow-wrap:anywhere}
    .pill{font:700 13px/1.2 system-ui,sans-serif;padding:4px 9px;border-radius:999px;background:${sev.chipBg};color:${sev.chipText};border:1px solid ${sev.border};white-space:nowrap;flex-shrink:0}
    .body{flex:1 1 auto;min-height:0;overflow-y:auto;padding-right:4px;display:flex;flex-direction:column;gap:10px}
    .body::-webkit-scrollbar{width:5px}
    .body::-webkit-scrollbar-thumb{background:rgba(148,163,184,.36);border-radius:4px}
    .summary{margin:0;font:400 15px/1.5 system-ui,sans-serif;color:${CS_UI_TOKENS.textMuted}}
    .preview{font:500 14px/1.5 ui-monospace,SFMono-Regular,monospace;color:${CS_UI_TOKENS.text};background:rgba(8,15,28,.86);border:1px solid rgba(148,163,184,.22);border-radius:10px;padding:8px 10px;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden;word-break:break-word;flex:0 0 auto}
    .rtrack{height:6px;background:rgba(255,255,255,.1);border-radius:99px;overflow:hidden;flex:0 0 auto}
    .rfill{height:100%;width:var(--risk,75%);background:linear-gradient(90deg,#F59E0B,${sev.accent});border-radius:99px;animation:csUBar .5s ease-out forwards}
    .chips{display:flex;flex-wrap:wrap;gap:6px}
    .chip{font:600 13px/1.35 system-ui,sans-serif;padding:4px 9px;border-radius:999px;background:${sev.chipBg};color:${sev.chipText};border:1px solid ${sev.border}}
    ul{margin:0;padding-left:18px;font-size:13px;line-height:1.5;color:${CS_UI_TOKENS.textMuted}}
    li{margin:3px 0}
    .advice{font:400 13.5px/1.5 system-ui,sans-serif;background:${CS_UI_TOKENS.bgSecondary};border:1px solid rgba(148,163,184,.22);border-radius:10px;padding:8px 10px;color:${CS_UI_TOKENS.textMuted}}
    details{border-radius:10px;background:rgba(17,28,48,.72);border:1px solid rgba(148,163,184,.22);padding:7px 10px;font-size:13px;line-height:1.5;color:${CS_UI_TOKENS.textSubtle}}
    summary{cursor:pointer;font:600 13px/1.4 system-ui,sans-serif;color:#22D3EE;user-select:none}
    .dtxt{margin-top:6px;word-break:break-word;color:${CS_UI_TOKENS.textMuted};font-size:13px;line-height:1.5}
    .ack{display:flex;align-items:flex-start;gap:8px;font-size:13px;line-height:1.5;color:${CS_UI_TOKENS.textMuted};cursor:pointer}
    .acts{display:flex;flex-wrap:wrap;gap:8px;flex:0 0 auto;margin-top:10px;padding-top:8px;border-top:1px solid rgba(148,163,184,.18)}
    button{all:unset;box-sizing:border-box;cursor:pointer;border-radius:9px;padding:8px 13px;font:600 14px/1.25 system-ui,sans-serif;transition:transform .12s,filter .12s}
    button:hover{filter:brightness(1.08);transform:translateY(-1px)}
    button:active{transform:scale(.97)}
    button:disabled{opacity:.45;cursor:not-allowed;transform:none}
    button:focus-visible{outline:2px solid #22D3EE;outline-offset:1px}
    .pri{background:linear-gradient(135deg,#2DD4BF,#22D3EE);color:#080F1C;font-weight:700}
    .sec{background:${CS_UI_TOKENS.bgSecondary};color:${CS_UI_TOKENS.text};border:1px solid rgba(148,163,184,.32)}
    .danger{background:transparent;color:#FCA5A5;border:1px solid rgba(255,54,95,.45)}
  `

  const panel = document.createElement('section')
  panel.className = 'panel'
  panel.setAttribute('role', role)
  panel.setAttribute('aria-label', ariaLabel)

  const closeNow = () => {
    if (csActiveNotif?.box === box) csActiveNotif = null
    box.remove()
    try { onClose?.() } catch {}
  }

  const hdr = document.createElement('div')
  hdr.className = 'hdr'
  const hdrL = document.createElement('div')
  hdrL.className = 'hdr-l'
  const ico = document.createElement('span')
  ico.className = 'ico'
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('width', '17')
  svg.setAttribute('height', '17')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2.2')
  const sp1 = document.createElementNS('http://www.w3.org/2000/svg', 'path')
  sp1.setAttribute('d', 'M12 2 20 5.5v6.2c0 5.1-3.4 9.6-8 10.8-4.6-1.2-8-5.7-8-10.8V5.5L12 2z')
  const sp2 = document.createElementNS('http://www.w3.org/2000/svg', 'path')
  sp2.setAttribute('d', severity === 'active' ? 'm8.5 12.2 2.3 2.3 4.7-5' : 'M12 8v5m0 3h.01')
  svg.append(sp1, sp2)
  ico.append(svg)
  const cat = document.createElement('span')
  cat.className = 'cat'
  cat.textContent = `CYBERSHIELD AI · ${category}`
  hdrL.append(ico, cat)

  const xBtn = document.createElement('span')
  xBtn.className = 'x'
  xBtn.tabIndex = 0
  xBtn.setAttribute('aria-label', 'Close warning')
  xBtn.textContent = '×'
  xBtn.onclick = e => { e.stopPropagation(); closeNow() }
  xBtn.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); closeNow() } }
  hdr.append(hdrL, xBtn)

  const trow = document.createElement('div')
  trow.className = 'trow'
  const h2 = document.createElement('h2')
  h2.textContent = title
  trow.append(h2)
  if (badgeText) {
    const pill = document.createElement('span')
    pill.className = 'pill'
    pill.textContent = badgeText
    trow.append(pill)
  }

  const body = document.createElement('div')
  body.className = 'body'
  if (Number.isFinite(riskScore) && riskScore > 0) {
    const rtrack = document.createElement('div')
    rtrack.className = 'rtrack'
    const rfill = document.createElement('div')
    rfill.className = 'rfill'
    rfill.style.setProperty('--risk', Math.min(100, Math.max(8, Math.round(riskScore))) + '%')
    rtrack.append(rfill)
    body.append(rtrack)
  }
  if (summary) {
    const p = document.createElement('p')
    p.className = 'summary'
    p.textContent = summary
    body.append(p)
  }
  if (preview) {
    const prev = document.createElement('div')
    prev.className = 'preview'
    prev.textContent = preview
    body.append(prev)
  }
  if (chips && chips.length) {
    const cw = document.createElement('div')
    cw.className = 'chips'
    for (const ch of chips.slice(0, 6)) {
      const s = document.createElement('span')
      s.className = 'chip'
      s.textContent = ch
      cw.append(s)
    }
    body.append(cw)
  }
  if (bullets && bullets.length) {
    const ul = document.createElement('ul')
    for (const b of bullets.slice(0, 5)) {
      const li = document.createElement('li')
      li.textContent = b
      ul.append(li)
    }
    body.append(ul)
  }
  if (advice) {
    const adv = document.createElement('div')
    adv.className = 'advice'
    adv.textContent = advice
    body.append(adv)
  }
  if (detailsText) {
    const det = document.createElement('details')
    const sum = document.createElement('summary')
    sum.textContent = detailsSummary
    const dtxt = document.createElement('div')
    dtxt.className = 'dtxt'
    dtxt.textContent = detailsText
    det.append(sum, dtxt)
    body.append(det)
  }
  if (checkboxLabel) {
    const lbl = document.createElement('label')
    lbl.className = 'ack'
    const cb = document.createElement('input')
    cb.type = 'checkbox'
    cb.onchange = () => onCheckboxChange?.(cb.checked)
    lbl.append(cb, document.createTextNode(checkboxLabel))
    body.append(lbl)
  }

  const acts = document.createElement('div')
  acts.className = 'acts'
  const btnMap = {}
  for (const a of actions) {
    const b = document.createElement('button')
    b.type = 'button'
    b.className = a.variant === 'primary' ? 'pri' : (a.variant === 'danger' ? 'danger' : 'sec')
    b.textContent = a.label
    if (a.disabled) b.disabled = true
    b.onclick = e => {
      e.stopPropagation()
      a.onClick?.({ close: closeNow, button: b })
    }
    if (a.id) btnMap[a.id] = b
    acts.append(b)
  }

  panel.append(hdr, trow, body, acts)
  root.append(st, panel)
  document.documentElement.append(box)
  if (makeDraggableFn) makeDraggableFn(box, hdr, dragKey, box)

  let timerId = null
  if (autoCloseMs > 0) {
    timerId = setTimeout(closeNow, autoCloseMs)
  }
  csActiveNotif = { box, onCloseCb: () => { if (timerId) clearTimeout(timerId); onClose?.() } }
  return { box, panel, buttons: btnMap, close: closeNow }
}

;(()=>{
if(window!==top||globalThis.__shieldMonitor||!['http:','https:'].includes(location.protocol))return
const api=chrome.runtime
const session=Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-')
const special=['https://web.whatsapp.com','https://mail.google.com'].includes(location.origin)
const highRisk=new Set(['credentials','payment','remote','recruitment','investment'])
const titles={credentials:'Credential theft',payment:'Payment pressure',remote:'Remote access',recruitment:'Recruitment fee',investment:'Investment offer',reward:'Prize claim',download:'File download',link:'Suspicious link'}
const advice={
 credentials:'Never share OTPs, PINs, CVVs, or passwords. Open the official app or website directly.',
 payment:'Pause before transferring funds or scanning QR codes. Verify the recipient through a known number.',
 remote:'Never install remote-access tools (AnyDesk, TeamViewer) for an unverified caller or agent.',
 recruitment:'Legitimate employers never ask for registration, interview, or training fees upfront.',
 investment:'Be cautious of guaranteed returns or pressure to deposit quickly. Verify independently.',
 reward:'Unexpected prize claims requiring fees or links are commonly fraudulent.',
 download:'Do not open or run unknown executables or APKs from messages.',
 link:'Avoid shortened or lookalike links. Navigate to the official domain manually.'
}
const svgNS='http://www.w3.org/2000/svg'
function icon(kind){
 const s=document.createElementNS(svgNS,'svg')
 s.setAttribute('viewBox','0 0 24 24')
 s.setAttribute('width','18')
 s.setAttribute('height','18')
 s.setAttribute('fill','none')
 s.setAttribute('stroke','currentColor')
 s.setAttribute('stroke-width','2')
 s.setAttribute('stroke-linecap','round')
 s.setAttribute('stroke-linejoin','round')
 s.setAttribute('aria-hidden','true')
 const p1=document.createElementNS(svgNS,'path')
 p1.setAttribute('d','M12 2 20 5.5v6.2c0 5.1-3.4 9.6-8 10.8-4.6-1.2-8-5.7-8-10.8V5.5L12 2z')
 p1.setAttribute('class','sh-outline')
 const p2=document.createElementNS(svgNS,'path')
 p2.setAttribute('d',kind==='ok'?'m9 12 2 2 4-4':'M12 8v5m0 3.5h.01')
 p2.setAttribute('class','sh-inner')
 s.append(p1,p2)
 return s
}
const dragPositions=new Map()
const activeDraggables=new Set()
function dragGripIcon(){
 const g=document.createElementNS(svgNS,'svg')
 g.setAttribute('viewBox','0 0 12 16');g.setAttribute('width','10');g.setAttribute('height','14')
 g.setAttribute('fill','currentColor');g.setAttribute('aria-hidden','true')
 g.style.cssText='opacity:.55;flex-shrink:0;margin-right:2px'
 for(const cy of [3,8,13])for(const cx of [3,9]){
  const c=document.createElementNS(svgNS,'circle')
  c.setAttribute('cx',String(cx));c.setAttribute('cy',String(cy));c.setAttribute('r','1.25')
  g.append(c)
 }
 return g
}
function clampPos(x,y,el){
 const r=el.getBoundingClientRect()
 const w=r.width||260,h=r.height||80
 return {
  x:Math.max(8,Math.min(Math.max(8,innerWidth-w-8),x)),
  y:Math.max(8,Math.min(Math.max(8,innerHeight-h-8),y))
 }
}
function applyTargetPos(el,pos){
 el.style.setProperty('position','fixed','important')
 el.style.setProperty('left',Math.round(pos.x)+'px','important')
 el.style.setProperty('top',Math.round(pos.y)+'px','important')
 el.style.setProperty('right','auto','important')
 el.style.setProperty('bottom','auto','important')
 el.style.setProperty('margin','0','important')
}
function makeDraggable(hostBox,handleEl,key,targetEl=hostBox,opts={}){
 if(!hostBox||!handleEl||!targetEl)return
 handleEl.style.cursor='grab'
 handleEl.style.userSelect='none'
 handleEl.style.touchAction='none'
 handleEl.prepend(dragGripIcon())
 const applySaved=()=>{
  if(!dragPositions.has(key))return
  const clamped=clampPos(dragPositions.get(key).x,dragPositions.get(key).y,targetEl)
  dragPositions.set(key,clamped)
  applyTargetPos(targetEl,clamped)
 }
 if(dragPositions.has(key))requestAnimationFrame(applySaved)
 const entry={hostBox,targetEl,key,applySaved}
 activeDraggables.add(entry)
 let dragging=false,moved=false,pid=null,sx=0,sy=0,ox=0,oy=0,prevShadow='',suppressClick=false
 if(opts.isSummary){
  handleEl.addEventListener('click',e=>{
   if(suppressClick){suppressClick=false;e.preventDefault();e.stopPropagation()}
  },true)
 }
 handleEl.addEventListener('pointerdown',e=>{
  if(e.button!==0)return
  if(e.target?.closest?.('button,a,input,select,textarea,.cls,.x,[data-no-drag]'))return
  dragging=true;moved=false;pid=e.pointerId;sx=e.clientX;sy=e.clientY
  const r=targetEl.getBoundingClientRect()
  ox=r.left;oy=r.top
  prevShadow=targetEl.style.boxShadow
  handleEl.style.cursor='grabbing'
  try{handleEl.setPointerCapture(pid)}catch{}
 })
 handleEl.addEventListener('pointermove',e=>{
  if(!dragging||e.pointerId!==pid)return
  const dx=e.clientX-sx,dy=e.clientY-sy
  if(!moved&&Math.hypot(dx,dy)<4)return
  if(!moved){
   moved=true
   applyTargetPos(targetEl,{x:ox,y:oy})
   targetEl.style.willChange='transform'
   targetEl.style.boxShadow='0 26px 64px rgba(0,0,0,.72),0 0 22px rgba(34,211,238,.22)'
  }
  const c=clampPos(ox+dx,oy+dy,targetEl)
  targetEl.style.transform=`translate3d(${Math.round(c.x-ox)}px,${Math.round(c.y-oy)}px,0)`
 })
 const finish=e=>{
  if(!dragging||e.pointerId!==pid)return
  dragging=false
  handleEl.style.cursor='grab'
  try{handleEl.releasePointerCapture(pid)}catch{}
  if(moved){
   const c=clampPos(ox+(e.clientX-sx),oy+(e.clientY-sy),targetEl)
   targetEl.style.transform=''
   targetEl.style.willChange=''
   targetEl.style.boxShadow=prevShadow
   applyTargetPos(targetEl,c)
   dragPositions.set(key,c)
   if(opts.isSummary)suppressClick=true
  }
 }
 handleEl.addEventListener('pointerup',finish)
 handleEl.addEventListener('pointercancel',finish)
}
const onDragResize=()=>{
 for(const entry of [...activeDraggables]){
  if(!entry.hostBox.isConnected){activeDraggables.delete(entry);continue}
  entry.applySaved()
 }
}
let closed=false,timer=null,flushTimer=null,flushScheduled=false,ready=false,reconnecting=false,gmailRetry=0,total=0,alerts=0,duplicates=0,modal=null,badgeHidden=false,threatHashes=null,threatState='Offline · Local rules',pageThreat=null,leaseOkUntil=0,flushing=false,lastActiveCount=0,lastScanMs=0,lastScanAt=0,runtimeErrors=0
let redirectsBlocked=0,popupsBlocked=0,downloadsIntercepted=0,unsafeSiteDismissed=false,repScanned=false,strictMode=false,siteWarnBox=null,redirToastBox=null,redirToastTimer=null
let repStore=typeof createReputationStore==='function'?createReputationStore(null):null
let trustedExceptions=new Set()
let siteRep={category:'Unknown reputation',technicalCategory:'Unknown reputation',copyrightCategory:null,risk:'unknown',indicators:[],domain:location.hostname||''}
const scanLatencies=[],securityEvents=[]
let badge=null,badgeCard=null,badgeDot=null,badgeTitle=null,badgeMeta=null,badgeScanned=null,badgeActive=null,badgeScam=null,badgeSusp=null,badgeLink=null,badgeRep=null,badgeRedir=null,badgePopup=null,badgeDl=null,badgeLast=null,badgeList=null,badgeHost=null,badgeMode=null,badgeIcon=null
const categories={},classified=new Map(),instances=new Map(),activePopupHashes=new Set(),convAutoPopups=new Map(),cards=new Map(),closingBoxes=new Set(),pending=[]
const seen=new WeakMap()

function fnv1a(s){
 let h=2166136261
 for(let i=0;i<s.length;i++)h=Math.imul(h^s.charCodeAt(i),16777619)
 return (h>>>0).toString(36)
}
function getConversationId(){
 if(location.origin==='https://web.whatsapp.com'){
  const hdr=document.querySelector('#main header')?.innerText?.trim()||''
  if(hdr)return 'wa:'+fnv1a(hdr.slice(0,80))
 }
 if(location.origin==='https://mail.google.com')return 'gm:'+fnv1a(location.hash||location.pathname)
 return 'site:'+fnv1a(location.origin+location.pathname)
}
const isHighThreat=a=>highRisk.has(a.family)||Boolean(a.indicators?.some(i=>['OTP / credential request','Advance-fee recruitment fraud','Known phishing database match','Brand impersonation domain'].includes(i)))

function notifTopOffset(){return badge?.isConnected?84:16}

function ensureBadge(){
 if(badgeHidden||badge?.isConnected||!document.body)return
 badge=document.createElement('div')
 badge.dataset.csBadge=''
 badge.style.cssText='all:initial!important;position:fixed!important;top:16px!important;right:16px!important;z-index:2147483647!important;pointer-events:auto!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important;font-size:16px!important;zoom:1!important'
 const root=badge.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`
  @keyframes csPulse{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.35);opacity:.55}}
  @keyframes csPanelIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
  @media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
  .wrap{box-sizing:border-box;font:500 13px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e2e8f0;background:rgba(10,17,32,.95);backdrop-filter:blur(14px);border:1.5px solid rgba(45,212,191,.55);border-radius:16px;box-shadow:0 16px 40px rgba(0,0,0,.55);width:280px;max-width:calc(100vw - 32px);overflow:hidden;direction:ltr;transition:border-color .25s ease,background-color .25s ease,box-shadow .25s ease,transform .18s ease}
  .wrap:hover{box-shadow:0 18px 42px rgba(0,0,0,.65)}
  .wrap.warn{border-color:rgba(245,158,11,.78);background:rgba(26,20,12,.96)}
  .wrap.danger{border-color:rgba(244,63,94,.85);background:rgba(28,12,20,.97)}
  summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:10px;height:58px;box-sizing:border-box;padding:0 12px;user-select:none;outline:none;transition:background-color .16s ease}
  summary:hover{background:rgba(148,163,184,.08)}
  summary::-webkit-details-marker{display:none}
  summary:focus-visible{box-shadow:inset 0 0 0 2px #22d3ee;border-radius:14px}
  .ico{position:relative;display:grid;place-items:center;width:30px;height:30px;border-radius:8px;background:rgba(16,185,129,.18);color:#34d399;flex-shrink:0;transition:background-color .25s ease,color .25s ease,box-shadow .25s ease}
  .warn .ico{background:rgba(245,158,11,.2);color:#fbbf24;box-shadow:0 0 12px rgba(245,158,11,.24)}
  .danger .ico{background:rgba(244,63,94,.22);color:#fb7185;box-shadow:0 0 12px rgba(244,63,94,.28)}
  .meta{display:flex;flex-direction:column;min-width:0;flex:1}
  .title{font:700 13px/1.25 system-ui,sans-serif;color:#f8fafc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .sub{font:500 12.5px/1.3 system-ui,sans-serif;color:#cbd5e1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .dot{width:8px;height:8px;border-radius:999px;background:#10b981;box-shadow:0 0 8px #10b981;animation:csPulse 2.2s infinite;flex-shrink:0;transition:background-color .25s ease,box-shadow .25s ease}
  .warn .dot{background:#f59e0b;box-shadow:0 0 8px #f59e0b}
  .danger .dot{background:#f43f5e;box-shadow:0 0 8px #f43f5e}
  .cls{display:grid;place-items:center;width:24px;height:24px;border-radius:7px;color:#cbd5e1;font:700 16px/1 system-ui,sans-serif;cursor:pointer;flex-shrink:0;transition:background-color .15s ease,color .15s ease,transform .14s ease}
  .cls:hover{background:rgba(148,163,184,.22);color:#f8fafc;transform:scale(1.06)}
  .cls:active{transform:scale(.94)}
  .cls:focus-visible{outline:2px solid #22d3ee;outline-offset:1px}
  .panel{border-top:1px solid rgba(148,163,184,.16);padding:10px 12px;display:grid;gap:6px;background:rgba(7,12,24,.55)}
  details[open] .panel{animation:csPanelIn .2s cubic-bezier(.16,1,.3,1)}
  .row{display:flex;justify-content:space-between;align-items:center;gap:10px;font-size:11px}
  .k{color:#94a3b8}.v{color:#f1f5f9;font-weight:600;text-align:right;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:165px}
  .priv{margin-top:2px;padding-top:6px;border-top:1px solid rgba(148,163,184,.12);font-size:10.5px;color:#5eead4;letter-spacing:.01em}
  .tlist{display:grid;gap:4px;max-height:110px;overflow-y:auto;margin-top:4px}
  .titem{all:unset;display:flex;align-items:center;justify-content:space-between;gap:6px;padding:4px 7px;border-radius:6px;background:rgba(30,41,59,.75);border:1px solid rgba(148,163,184,.2);font-size:10.5px;color:#e2e8f0;cursor:pointer;transition:background-color .15s,border-color .15s}
  .titem:hover{background:rgba(51,65,85,.9);border-color:#22d3ee}
  .titem:focus-visible{outline:2px solid #22d3ee}
 `
 const det=document.createElement('details')
 det.className='wrap'
 const sum=document.createElement('summary')
 sum.setAttribute('aria-label','CyberShield AI Protection Status')
 badgeIcon=document.createElement('span')
 badgeIcon.className='ico'
 badgeIcon.append(icon('ok'))
 const meta=document.createElement('div')
 meta.className='meta'
 badgeTitle=document.createElement('span')
 badgeTitle.className='title'
 badgeMeta=document.createElement('span')
 badgeMeta.className='sub'
 meta.append(badgeTitle,badgeMeta)
 badgeDot=document.createElement('span')
 badgeDot.className='dot'
 const cls=document.createElement('span')
 cls.className='cls'
 cls.tabIndex=0
 cls.title='Hide protection widget'
 cls.setAttribute('aria-label','Hide protection widget')
 cls.textContent='×'
 const hideBadge=e=>{
  if(!e.isTrusted)return
  e.preventDefault();e.stopPropagation()
  badgeHidden=true
  if(badge){badge.remove();badge=badgeCard=badgeDot=badgeTitle=badgeMeta=badgeScanned=badgeActive=badgeScam=badgeSusp=badgeLink=badgeLast=badgeList=badgeHost=badgeMode=badgeIcon=null}
 }
 cls.onclick=hideBadge
 cls.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){hideBadge(e)}}
 sum.append(badgeIcon,meta,badgeDot,cls)

 const panel=document.createElement('div')
 panel.className='panel'
 panel.setAttribute('role','status')
 const addRow=(k)=>{
  const r=document.createElement('div');r.className='row'
  const kl=document.createElement('span');kl.className='k';kl.textContent=k
  const vl=document.createElement('span');vl.className='v'
  r.append(kl,vl);panel.append(r);return vl
 }
 badgeMode=addRow('Monitoring')
 badgeHost=addRow('Website')
 badgeRep=addRow('Reputation')
 badgeScanned=addRow('Scanned')
 badgeActive=addRow('Active threats')
 badgeScam=addRow('High-risk / Scam')
 badgeSusp=addRow('Suspicious')
 badgeLink=addRow('Suspicious links')
 badgeRedir=addRow('Redirects blocked')
 badgePopup=addRow('Popups blocked')
 badgeDl=addRow('Risky downloads')
 badgeLast=addRow('Last scan')
 badgeList=document.createElement('div')
 badgeList.className='tlist'
 panel.append(badgeList)
 const priv=document.createElement('div')
 priv.className='priv'
 priv.textContent='On-device AI · Zero uploads · '+threatState
 panel.append(priv)

 det.append(sum,panel)
 badgeCard=det
 root.append(st,det)
 document.documentElement.append(badge)
 makeDraggable(badge,sum,'badge',badge,{isSummary:true})
}

function updateBadge(){
 ensureBadge()
 if(!badgeCard)return
 const count=instances.size+(pageThreat?1:0)
 let top=pageThreat,red=pageThreat?.risk==='high',highCount=0,suspCount=0,linkCount=pageThreat?1:0
 for(const item of instances.values()){
  top=item.result
  if(isHighThreat(item.result)){red=true;highCount++}
  else suspCount++
  if(item.result.family==='link'||item.links?.length)linkCount++
 }
 badgeCard.className='wrap'+(count>0?(red?' danger':' warn'):'')
 badgeIcon.replaceChildren(icon(count>0?'warn':'ok'))
 if(reconnecting&&count===0){
  badgeTitle.textContent='CyberShield AI · RECONNECTING'
  badgeMeta.textContent='Restoring protection…'
  badgeMode.textContent='RECONNECTING'
  badgeActive.style.color='#22d3ee'
 }else if(count>0){
  badgeTitle.textContent=(red?'THREATS DETECTED · ':'SUSPICIOUS · ')+(titles[top?.family]||'Threat')
  badgeMeta.textContent=count+' active '+(count===1?'threat':'threats')+' · '+total+' scanned'
  badgeMode.textContent='THREATS DETECTED'
  badgeActive.style.color=red?'#fda4af':'#fcd34d'
 }else if(total===0){
  badgeTitle.textContent='CyberShield AI · NO SCANNABLE CONTENT'
  badgeMeta.textContent='0 scanned · Use Scan selection'
  badgeMode.textContent='NO SCANNABLE CONTENT'
  badgeActive.style.color='#94a3b8'
 }else{
  badgeTitle.textContent='CyberShield AI · ACTIVATED'
  badgeMeta.textContent=total+' scanned · 0 threats'
  badgeMode.textContent='ACTIVATED'
  badgeActive.style.color='#34d399'
 }
 badgeHost.textContent=location.hostname||'Local page'
 if(badgeRep)badgeRep.textContent=siteRep.category||'Unknown reputation'
 badgeScanned.textContent=String(total)
 badgeActive.textContent=String(count)
 if(badgeScam)badgeScam.textContent=String(highCount)
 if(badgeSusp)badgeSusp.textContent=String(suspCount)
 if(badgeLink)badgeLink.textContent=String(linkCount)
 if(badgeRedir)badgeRedir.textContent=String(redirectsBlocked)
 if(badgePopup)badgePopup.textContent=String(popupsBlocked)
 if(badgeDl)badgeDl.textContent=String(downloadsIntercepted)
 if(badgeLast)badgeLast.textContent=lastScanAt?new Date(lastScanAt).toLocaleTimeString():'Pending'
 if(badgeList){
  badgeList.replaceChildren()
  let idx=0
  for(const [el,item] of instances){
   if(idx++>=6)break
   const b=document.createElement('button')
   b.type='button';b.className='titem'
   b.title='Click to view threat analysis'
   const lbl=document.createElement('span')
   lbl.textContent=(isHighThreat(item.result)?'SCAM · ':'SUSPICIOUS · ')+(titles[item.result.family]||'Threat')
   const act=document.createElement('span')
   act.textContent='View'
   act.style.color='#22d3ee'
   b.append(lbl,act)
   b.onclick=ev=>{ev.preventDefault();ev.stopPropagation();if(el.isConnected)show(el,item.result,true,item.text||'',{manual:true})}
   badgeList.append(b)
  }
  for(const evItem of securityEvents.slice(0,4)){
   const b=document.createElement('button')
   b.type='button';b.className='titem'
   b.title='Click to review blocked event'
   const lbl=document.createElement('span')
   lbl.textContent=`${evItem.title} (${evItem.dstHost})`
   const act=document.createElement('span')
   act.textContent='Info';act.style.color='#fbbf24'
   b.append(lbl,act)
   b.onclick=ev=>{ev.preventDefault();ev.stopPropagation();showRedirectNotice(evItem,true)}
   badgeList.append(b)
  }
  badgeList.hidden=!badgeList.childElementCount
 }
 if(count!==lastActiveCount&&!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches){
  lastActiveCount=count
  badgeActive.animate?.([{transform:'scale(1)'},{transform:'scale(1.28)'},{transform:'scale(1)'}],{duration:280,easing:'cubic-bezier(.22,1,.36,1)'})
  if(count>0)badgeIcon.animate?.([{transform:'scale(1)'},{transform:'scale(1.16)'},{transform:'scale(1)'}],{duration:360,easing:'ease-out'})
 }
}

function highlight(el,family,onReopen,hasLink=false){
 const prev={outline:el.style.outline,outlineOffset:el.style.outlineOffset,backgroundColor:el.style.backgroundColor,borderLeft:el.style.borderLeft,paddingLeft:el.style.paddingLeft,borderRadius:el.style.borderRadius,transition:el.style.transition}
 const high=highRisk.has(family)
 const color=high?'#ef4444':'#f59e0b'
 const tint=high?'rgba(239, 68, 68, 0.11)':'rgba(245, 158, 11, 0.11)'
 const glow=high?'rgba(239, 68, 68, 0.34)':'rgba(245, 158, 11, 0.34)'
 el.style.transition='outline-color .24s ease,background-color .24s ease'
 el.style.outline='1.5px solid '+color
 el.style.outlineOffset='2px'
 el.style.borderLeft='4px solid '+color
 el.style.paddingLeft=el.style.paddingLeft||'10px'
 el.style.backgroundColor=tint
 if(!el.style.borderRadius)el.style.borderRadius='8px'
 if(!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches){
  el.animate?.([{boxShadow:'0 0 0 0 rgba(0,0,0,0)'},{boxShadow:'0 0 0 6px '+glow},{boxShadow:'0 0 0 0 rgba(0,0,0,0)'}],{duration:580,easing:'ease-out'})
 }

 const pill=document.createElement('div')
 pill.dataset.csPill=''
 pill.style.cssText='all:initial!important;display:block!important;margin:4px 0 6px!important;pointer-events:auto!important'
 const root=pill.attachShadow({mode:'closed'})
 const pst=document.createElement('style')
 pst.textContent='@keyframes csPillIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}@media(prefers-reduced-motion:reduce){*{animation:none!important}}.t{display:inline-flex;align-items:center;gap:5px;font:700 10.5px/1.2 system-ui,-apple-system,sans-serif;letter-spacing:.04em;text-transform:uppercase;padding:3px 9px;border-radius:999px;direction:ltr;cursor:pointer;transition:transform .14s ease,filter .14s ease;animation:csPillIn .2s cubic-bezier(.16,1,.3,1);'+(high?'background:#7f1d1d;color:#fecaca;border:1px solid #ef4444':'background:#78350f;color:#fde68a;border:1px solid #f59e0b')+'}.t:hover{transform:translateY(-1px) scale(1.03);filter:brightness(1.14)}.t:focus-visible{outline:2px solid #22d3ee;outline-offset:2px}'
 const tag=document.createElement('span')
 tag.className='t'
 tag.tabIndex=0
 tag.title='Click to view threat analysis'
 const labelPrefix=family==='link'?'SUSPICIOUS LINK':(high?'HIGH RISK':(hasLink?'SUSPICIOUS LINK':'SUSPICIOUS'))
 tag.textContent=labelPrefix+' · '+(titles[family]||'Warning')
 const trigger=ev=>{
  ev.preventDefault();ev.stopPropagation();ev.stopImmediatePropagation?.()
  onReopen?.()
 }
 tag.addEventListener('click',trigger,true)
 tag.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){trigger(ev)}})
 root.append(pst,tag)
 el.after(pill)
 return {prev,pill}
}

function unhighlight(el,info){
 if(!info)return
 info.pill?.remove()
 const p=info.prev
 el.style.outline=p.outline
 el.style.outlineOffset=p.outlineOffset
 el.style.backgroundColor=p.backgroundColor
 el.style.borderLeft=p.borderLeft
 el.style.paddingLeft=p.paddingLeft
 el.style.borderRadius=p.borderRadius
 el.style.transition=p.transition
}

function removeCard(el,animate=false){
 const item=cards.get(el)
 if(!item)return
 cards.delete(el)
 if(modal===el){
  modal=null
  if(item.previous?.isConnected)item.previous.focus({preventScroll:true})
 }
 if(animate&&!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches){
  item.box.inert=true
  item.box.setAttribute('aria-hidden','true')
  item.box.style.pointerEvents='none'
  item.fadeOut?.()
  closingBoxes.add(item.box)
  setTimeout(()=>{closingBoxes.delete(item.box);item.box.remove()},item.delay??165)
 }else{
  item.box.remove()
 }
}

function removeInstance(el,dropSeen=true){
 const inst=instances.get(el)
 if(!inst)return
 unhighlight(el,inst.info)
 instances.delete(el)
 if(dropSeen)seen.delete(el)
 let stillActive=false
 for(const other of instances.values()){
  if(other.hash===inst.hash){stillActive=true;break}
 }
 if(!stillActive)activePopupHashes.delete(inst.hash)
}

function remove(el){
 removeCard(el)
 removeInstance(el)
 updateBadge()
}

function clear(){
 pending.length=0
 for(const el of [...cards.keys()])removeCard(el)
 for(const b of closingBoxes)b.remove()
 closingBoxes.clear()
 for(const el of [...instances.keys()])removeInstance(el)
 activePopupHashes.clear()
 updateBadge()
}

function next(){
 if(modal||closed)return
 while(pending.length){
  const [el,a,h,text]=pending.shift()
  if(el.isConnected&&seen.get(el)===h){show(el,a,true,text);break}
 }
}

function show(el,a,big,rawText='',opts={}){
 if(opts?.manual&&modal&&modal!==el){removeCard(modal,false)}
 if(big&&modal&&cards.has(modal)&&!opts?.manual){
  // Update existing floating panel instead of stacking/queuing multiple large panels.
  const cur=cards.get(modal)
  if(cur?.update){cur.update(a,rawText);return}
 }
 if(opts?.manual&&cards.has(el)){removeCard(el,false)}
 if(cards.size>=12)removeCard(cards.keys().next().value)
 const box=document.createElement('div')
 box.dataset.csAlert=''
 box.style.cssText='all:initial!important;display:block!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'+(big?'':';position:relative!important;max-width:100%!important')
 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`
  @keyframes csPanelSlideIn{from{opacity:0;transform:translateX(30px) scale(.96)}to{opacity:1;transform:translateX(0) scale(1)}}
  @keyframes csPanelSlideOut{from{opacity:1;transform:translateX(0) scale(1)}to{opacity:0;transform:translateX(30px) scale(.96)}}
  @keyframes csRiskBar{from{width:0}to{width:var(--risk,75%)}}
  @keyframes csBorderSweep{0%{background-position:-120% 0}100%{background-position:220% 0}}
  @keyframes csStrokeDraw{from{stroke-dashoffset:80}to{stroke-dashoffset:0}}
  @keyframes csInnerDraw{from{stroke-dashoffset:24}to{stroke-dashoffset:0}}
  @keyframes csScanSweep{0%{transform:translateX(-120%);opacity:0}40%{opacity:.75}100%{transform:translateX(140%);opacity:0}}
  @keyframes csShieldPop{0%{transform:scale(.84);opacity:0}65%{transform:scale(1.06);opacity:1}100%{transform:scale(1)}}
  @keyframes csRipple{0%{transform:scale(.9);opacity:.55}100%{transform:scale(1.75);opacity:0}}
  @keyframes csChipIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
  @keyframes csFadeUp{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
  @media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
  .modal{position:fixed;bottom:20px;right:20px;z-index:2147483647;overflow-x:hidden;pointer-events:auto;font:400 13px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#F8FAFC;background:linear-gradient(165deg,#080F1C 0%,#111C30 100%);border:1.5px solid rgba(255,54,95,.72);border-radius:14px;padding:14px 16px;width:min(340px,92vw);max-height:78vh;overflow-y:auto;box-shadow:0 16px 44px rgba(0,0,0,.62),0 0 24px rgba(255,54,95,.22);animation:csPanelSlideIn .26s cubic-bezier(.22,1,.36,1);direction:ltr;box-sizing:border-box}
  .modal.amber{border-color:rgba(245,158,11,.72);box-shadow:0 16px 44px rgba(0,0,0,.62),0 0 24px rgba(245,158,11,.2)}
  .modal::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,#FF365F,#22D3EE,#2DD4BF,#FF365F);background-size:200% 100%;animation:csBorderSweep 2.4s linear infinite;pointer-events:none}
  .modal.amber::before{background:linear-gradient(90deg,#F59E0B,#22D3EE,#F59E0B)}
  .modal.out,.inline.out{animation:csPanelSlideOut .18s cubic-bezier(.4,0,1,1) forwards}
  .inline{font:400 13px/1.42 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#F8FAFC;background:linear-gradient(165deg,#080F1C 0%,#111C30 100%);border:1px solid rgba(245,158,11,.45);border-inline-start:4px solid #F59E0B;border-radius:12px;padding:11px 14px;margin:6px 0;box-shadow:0 10px 26px rgba(0,0,0,.34);animation:csPanelSlideIn .24s cubic-bezier(.22,1,.36,1);direction:ltr;box-sizing:border-box;overflow-wrap:anywhere}
  .hdr{display:flex;align-items:center;justify-content:space-between;gap:8px;color:#2DD4BF;font:700 10.5px/1.2 system-ui,sans-serif;letter-spacing:.1em;text-transform:uppercase}
  .hdr-l{display:flex;align-items:center;gap:8px;min-width:0}
  .shield-wrap{position:relative;overflow:hidden;display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:rgba(255,54,95,.16);color:#FF365F;box-shadow:0 0 12px rgba(255,54,95,.28);animation:csShieldPop .28s cubic-bezier(.22,1,.36,1);flex-shrink:0}
  .amber .shield-wrap,.inline .shield-wrap{background:rgba(245,158,11,.16);color:#F59E0B;box-shadow:0 0 12px rgba(245,158,11,.24)}
  .shield-wrap::before{content:'';position:absolute;inset:0;background:linear-gradient(110deg,transparent,rgba(255,255,255,.35),transparent);animation:csScanSweep .6s ease-out .12s 1 both;pointer-events:none}
  .shield-wrap::after{content:'';position:absolute;inset:0;border-radius:8px;border:1.5px solid rgba(255,54,95,.55);animation:csRipple 1.4s ease-out 1 forwards;pointer-events:none}
  .amber .shield-wrap::after,.inline .shield-wrap::after{border-color:rgba(245,158,11,.55)}
  .shield-wrap .sh-outline{stroke-dasharray:80;stroke-dashoffset:80;animation:csStrokeDraw .32s ease-out forwards}
  .shield-wrap .sh-inner{stroke-dasharray:24;stroke-dashoffset:24;animation:csInnerDraw .18s ease-out .14s forwards}
  .x{display:grid;place-items:center;width:22px;height:22px;border-radius:6px;color:#94a3b8;font:600 15px/1 system-ui,sans-serif;cursor:pointer;text-transform:none;letter-spacing:0;transition:background-color .15s ease,color .15s ease,transform .14s ease;flex-shrink:0}
  .x:hover{background:rgba(148,163,184,.2);color:#F8FAFC;transform:scale(1.08)}
  .x:active{transform:scale(.92)}
  .inline .hdr{text-transform:none;letter-spacing:.01em;font-size:12.5px;justify-content:flex-start}
  .title-row{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:8px}
  h2{margin:0;font:800 16px/1.2 system-ui,sans-serif;color:#F8FAFC;letter-spacing:.01em}
  .cnt{font:700 10.5px/1 system-ui,sans-serif;padding:3px 7px;border-radius:999px;background:rgba(34,211,238,.14);color:#22D3EE;border:1px solid rgba(34,211,238,.35)}
  .risk-wrap{margin:8px 0}
  .risk-hdr{display:flex;justify-content:space-between;align-items:center;font-size:10px;color:#94a3b8;letter-spacing:.08em;text-transform:uppercase;margin-bottom:4px}
  .risk-val{font:800 12px/1 system-ui,sans-serif;color:#FF365F}
  .amber .risk-val{color:#F59E0B}
  .risk-track{height:6px;background:rgba(255,255,255,.08);border-radius:99px;overflow:hidden}
  .risk-fill{height:100%;width:var(--risk,75%);background:linear-gradient(90deg,#F59E0B,#FF365F);border-radius:99px;box-shadow:0 0 8px rgba(255,54,95,.6);animation:csRiskBar .75s cubic-bezier(.22,1,.36,1) forwards}
  p{margin:5px 0;color:#cbd5e1;font-size:12.5px}
  .beh{margin:8px 0;padding:8px 10px;border-radius:9px;background:rgba(17,28,48,.85);border:1px solid rgba(34,211,238,.2);animation:csFadeUp .22s cubic-bezier(.16,1,.3,1) both}
  .beh-t{font:700 10px/1.2 system-ui,sans-serif;letter-spacing:.07em;text-transform:uppercase;color:#22D3EE;margin-bottom:5px}
  .chips{display:flex;flex-wrap:wrap;gap:5px}
  .chip{font:600 10.5px/1.2 system-ui,sans-serif;padding:3px 7px;border-radius:999px;background:rgba(255,54,95,.14);color:#fecdd3;border:1px solid rgba(255,54,95,.32);animation:csChipIn .2s cubic-bezier(.16,1,.3,1) both;animation-delay:calc(60ms + var(--i,0) * 38ms)}
  .amber .chip,.inline .chip{background:rgba(245,158,11,.14);color:#fde68a;border-color:rgba(245,158,11,.32)}
  .tip{margin:7px 0;padding:8px 10px;border-radius:9px;background:rgba(17,28,48,.75);border:1px solid rgba(148,163,184,.18);font-size:12px;color:#cbd5e1}
  details{margin:7px 0;border-radius:9px;background:rgba(17,28,48,.6);border:1px solid rgba(148,163,184,.18);padding:6px 10px;transition:border-color .18s ease}
  details[open]{border-color:rgba(34,211,238,.35)}
  details[open] .help{animation:csFadeUp .18s cubic-bezier(.16,1,.3,1)}
  summary{cursor:pointer;font:600 11.5px/1.3 system-ui,sans-serif;color:#22D3EE;user-select:none}
  .preview{margin:6px 0;font:500 11.5px/1.4 ui-monospace,SFMono-Regular,monospace;color:#F8FAFC;background:rgba(8,15,28,.8);padding:7px 9px;border-radius:7px;border:1px solid rgba(148,163,184,.14);overflow-wrap:anywhere}
  .help{margin-top:6px;font-size:11px;color:#94a3b8}
  .actions{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
  button{font:600 12px/1 system-ui,sans-serif;padding:8px 11px;border:0;border-radius:8px;cursor:pointer;transition:transform .14s ease,filter .14s ease,box-shadow .14s ease}
  button:hover{filter:brightness(1.08);transform:translateY(-1px);box-shadow:0 5px 12px rgba(0,0,0,.3)}
  button:active{transform:scale(.97)}
  button:focus-visible{outline:2px solid #22D3EE;outline-offset:2px}
  .pri{background:linear-gradient(135deg,#2DD4BF,#22D3EE);color:#080F1C;font-weight:700}
  .sec{background:#111C30;color:#F8FAFC;border:1px solid rgba(148,163,184,.28)}
 `
 root.append(st)
 const panel=document.createElement('section')
 panel.setAttribute('role',big?'alertdialog':'alert')
 panel.setAttribute('aria-label',big?'Potential Scam Detected':'CyberShield warning')
 const dismiss=()=>{removeCard(el,true);next()}
 function action(text,fn,primary=false){
  const b=document.createElement('button')
  b.type='button'
  b.className=primary?'pri':'sec'
  b.textContent=text
  b.onclick=e=>{if(e.isTrusted)fn()}
  return b
 }
 const previous=document.activeElement
 let updateFn=null
 if(big){
  modal=el
  const isUrl=a.family==='link'||a.family==='download'
  const isHigh=highRisk.has(a.family)||a.indicators?.some(i=>['OTP / credential request','Advance-fee recruitment fraud','Known phishing database match','Brand impersonation domain'].includes(i))
  const scoreVal=Number.isFinite(a.riskScore)&&a.riskScore>0?a.riskScore:75
  const sn=redactSensitive(String(rawText||'').trim())
  const nInds=Array.isArray(a.indicators)?a.indicators:[]
  const n=instances.size
  const notif=showCyberShieldNotification({
   dataAttr:'data-cs-alert',
   role:'alertdialog',
   ariaLabel:'Potential Scam Detected',
   severity:isHigh?'high':'suspicious',
   category:(titles[a.family]||'ALERT').toUpperCase(),
   title:isUrl?(a.databaseMatch?'MALICIOUS URL':'Suspicious Link Detected'):(isHigh?'SCAM DETECTED':'SUSPICIOUS MESSAGE'),
   badgeText:`${n>1?n+' threats':'Active'} · ${scoreVal}/100`,
   riskScore:scoreVal,
   summary:a.reason,
   preview:sn.length>180?sn.slice(0,177)+'…':sn,
   chips:nInds,
   advice:'What To Do Now: '+(advice[a.family]||'Verify the request independently before acting.'),
   detailsSummary:'Technical details',
   detailsText:`Category: ${titles[a.family]||'Threat'} · ${threatState} · Helpline: 1930 · cybercrime.gov.in`,
   dragKey:'alert',
   topOffset:notifTopOffset(),
   makeDraggableFn:makeDraggable,
   onClose:()=>{if(modal===el)modal=null},
   actions:[
    {label:'Okay',variant:'primary',onClick:()=>dismiss()},
    {label:'Report Crime',variant:'sec',onClick:()=>api.sendMessage('report')},
    {label:'Feedback',variant:'sec',onClick:()=>api.sendMessage('feedback')}
   ]
  })
  cards.set(el,{box:notif.box,previous,delay:0,update:null,fadeOut:()=>{notif.panel.classList.add('out')}})
  return
 }
  const inds=Array.isArray(a.indicators)?a.indicators:[]
  panel.className='inline'
  const hdr=document.createElement('div');hdr.className='hdr';hdr.style.marginBottom='6px'
  const sw=document.createElement('span');sw.className='shield-wrap';sw.append(icon('warn'))
  const ttl=document.createElement('strong');ttl.textContent='CyberShield · '+(titles[a.family]||'Check unavailable')
  hdr.append(sw,ttl)
  const reason=document.createElement('p');reason.style.margin='4px 0 6px';reason.textContent=a.reason
  panel.append(hdr,reason)
  if(inds.length){
   const chips=document.createElement('div');chips.className='chips';chips.style.marginBottom='6px'
   inds.slice(0,4).forEach((ind,idx)=>{const c=document.createElement('span');c.className='chip';c.style.setProperty('--i',idx);c.textContent=ind;chips.append(c)})
   panel.append(chips)
  }
  const act=document.createElement('div');act.className='actions';act.style.marginTop='6px'
  act.append(action('Dismiss',dismiss))
  panel.append(act)
  root.append(panel)
  const anchor=instances.get(el)?.info?.pill
  ;(anchor?.isConnected?anchor:el).after(box)
 cards.set(el,{box,previous,delay:big?185:75,update:updateFn,fadeOut:()=>{panel.classList.add('out')}})
}

function classify(h,text,links,linkPairs){
 if(!links?.length&&!linkPairs?.length&&classified.has(h))return classified.get(h)
 const result=review(text,undefined,{links,linkPairs,threatHashes})
 if(!links?.length&&!linkPairs?.length){
  if(classified.size>=256)classified.delete(classified.keys().next().value)
  classified.set(h,result)
 }
 return result
}

function visit(el,text,links=[],linkPairs=[]){
 const normText=String(text||'').replace(/\s+/g,' ').trim()
 const sig=links.length?normText+'\0'+links.join('\0'):normText
 let h=2166136261
 for(let i=0;i<sig.length;i++)h=Math.imul(h^sig.charCodeAt(i),16777619)
 for(const [otherEl] of instances){
  if(otherEl!==el&&(otherEl.contains(el)||el.contains(otherEl)))return
 }
 let alreadyCounted=false
 if(seen.get(el)===h){
  const cur=instances.get(el)
  if(cur){
   if(!cur.info?.pill?.isConnected||!el.style.outline){
    cur.info?.pill?.remove()
    cur.info=highlight(el,cur.result.family,()=>show(el,cur.result,true,cur.text||text,{manual:true}),Boolean(links?.length))
    updateBadge()
   }
   return
  }
  const cached=(!links?.length&&!linkPairs?.length)?classified.get(h):null
  if(cached&&cached.status!=='SUSPICIOUS')return
  alreadyCounted=true
 }
 seen.set(el,h)
 removeInstance(el,false)
 if(!alreadyCounted)total++
 const a=classify(h,text,links,linkPairs)
 if(a.status!=='SUSPICIOUS'){updateBadge();return}
 const info=highlight(el,a.family,()=>show(el,a,true,text,{manual:true}),Boolean(links?.length))
 instances.set(el,{hash:h,result:a,info,text,links})
 updateBadge()
 if(alreadyCounted)return
 if(activePopupHashes.has(h)){duplicates++;return}
 activePopupHashes.add(h)
 alerts++
 categories[a.family]=(categories[a.family]||0)+1
 const isHigh=isHighThreat(a)
 const convId=getConversationId()
 const convState=convAutoPopups.get(convId)||{suspicious:false,high:false}
 const tier=isHigh?'high':'suspicious'
 if(special&&convState[tier])return
 convState[tier]=true
 convAutoPopups.set(convId,convState)
 const big=special
 if(big&&modal&&pending.length<8)pending.push([el,a,h,text])
 else show(el,a,big&&!modal,text)
}

function escape(e){
 if(e.isTrusted&&e.key==='Escape'){
  if(hoverCard){hideHoverCard(true);return}
  if(guardBox){closeGuard();return}
  if(modal){removeCard(modal,true);next();return}
  if(cards.size){for(const k of [...cards.keys()])removeCard(k,true)}
 }
}

const confirmedNavigations=new Set()
let guardBox=null

function closeGuard(){
 if(!guardBox)return
 const box=guardBox;guardBox=null
 box.remove()
}

function showLinkGuard(info){
 hideHoverCard(true)
 closeGuard()
 const isMal=Boolean(info.urlVerdict?.databaseMatch||info.urlVerdict?.risk==='high'||info.dlVerdict?.risk==='high')
 const isDl=Boolean(info.dlVerdict)
 let host=''
 try{host=new URL(info.url).hostname}catch{host=info.url}
 const reasons=isDl?info.dlVerdict.reasons:[info.urlVerdict?.reason,...(info.behReasons||[])].filter(Boolean)
 const uniqReasons=[...new Set(reasons)].slice(0,5)
 const riskScore=Math.min(99,(isMal?72:52)+uniqReasons.length*7+(info.urlVerdict?.databaseMatch?15:0))
 const safeUrl=redactUrlQuery(info.url)
 const adviceTxt=isDl
  ?'Installing or running untrusted files may compromise your device. Cancel download unless independently verified.'
  :'Visiting unverified lookalike or redirected pages may expose credentials or trigger unwanted downloads.'
 const notif=showCyberShieldNotification({
  dataAttr:'data-cs-guard',
  role:'dialog',
  ariaLabel:'Link Protection Confirmation',
  severity:isMal?'high':'suspicious',
  category:isDl?'PRE-DOWNLOAD RISK CHECK':'TWO-STAGE LINK PROTECTION',
  title:info.urlVerdict?.databaseMatch?'Known Malicious Destination':(isDl?'Potentially Dangerous Download':'Potentially Dangerous Link'),
  badgeText:`${isMal?'High Risk':'Suspicious'} · ${riskScore}/100`,
  riskScore,
  summary:'CyberShield has paused this navigation because the destination contains suspicious security indicators.',
  preview:isDl?`${info.dlVerdict.filename} (${host})`:safeUrl,
  chips:['Domain: '+(host||'unknown'),isDl?'Metadata checked · Content not scanned':(info.urlVerdict?.databaseMatch?'Reputation matched':'Local rules only')],
  bullets:uniqReasons,
  advice:adviceTxt,
  detailsSummary:'Technical details',
  detailsText:`Destination: ${safeUrl} · Score: ${riskScore}/100 · Stage: ${isDl?info.dlVerdict.stage:'click_time_analysis'} · Provider: ${info.urlVerdict?.matchedProvider||'Local on-device inspection'}`,
  checkboxLabel:isMal?'I understand the risks and authorize this single navigation only.':'',
  onCheckboxChange:checked=>{if(notif.buttons?.proceed)notif.buttons.proceed.disabled=!checked},
  dragKey:'guard',
  topOffset:notifTopOffset(),
  makeDraggableFn:makeDraggable,
  onClose:()=>{guardBox=null},
  actions:[
   {label:isDl?'Cancel Download':'Go Back to Safety',variant:'primary',onClick:()=>closeGuard()},
   {label:'Report error',variant:'sec',onClick:()=>{api.sendMessage('feedback').catch(()=>{});closeGuard()}},
   {id:'proceed',label:'Proceed at Your Own Risk',variant:'danger',disabled:isMal,onClick:()=>{closeGuard();if(info.newTab)window.open(info.url,'_blank','noopener');else location.assign(info.url)}}
  ]
 })
 guardBox=notif.box
}

function recordSecurityEvent(ev){
 const existing=securityEvents.find(x=>x.kind===ev.kind&&x.dstHost===ev.dstHost)
 if(existing){existing.count=(existing.count||1)+1;existing.ts=Date.now()}
 else{
  securityEvents.unshift({...ev,count:1,ts:Date.now()})
  if(securityEvents.length>12)securityEvents.pop()
 }
 updateBadge()
}

function showRedirectNotice(ev,persistent=false){
 if(redirToastTimer){clearTimeout(redirToastTimer);redirToastTimer=null}
 if(redirToastBox){redirToastBox.remove();redirToastBox=null}
 const notif=showCyberShieldNotification({
  dataAttr:'data-cs-redirect-notice',
  severity:'info',
  category:'NAVIGATION PROTECTION',
  title:(ev.title||'Unauthorized Redirect Blocked')+(ev.count>1?` (×${ev.count})`:''),
  summary:ev.summary||'CyberShield prevented this website from redirecting you to a suspicious external destination.',
  preview:`${ev.srcHost||location.hostname} → ${ev.dstHost}`,
  bullets:[`Reason: ${ev.reason}`,`Action: ${ev.actionTaken}`],
  dragKey:'redirect',
  topOffset:notifTopOffset(),
  makeDraggableFn:makeDraggable,
  onClose:()=>{redirToastBox=null},
  autoCloseMs:persistent?0:5000,
  actions:[{label:'Dismiss',variant:'primary',onClick:({close})=>close()}]
 })
 redirToastBox=notif.box
}

function showSiteWarning(){
 if(unsafeSiteDismissed||siteWarnBox?.isConnected||modal)return
 const notif=showCyberShieldNotification({
  dataAttr:'data-cs-site-warn',
  severity:siteRep.risk==='high'?'high':'suspicious',
  category:`WEBSITE REPUTATION · ${siteRep.risk.toUpperCase()}`,
  title:siteRep.distributionClassification?'Potentially Unauthorized Streaming Website':'Potentially Unsafe Website',
  badgeText:siteRep.risk.toUpperCase(),
  summary:siteRep.distributionClassification
   ?'This website matches indicators of an unauthorized streaming or movie distribution ecosystem with deceptive ads or redirects.'
   :'This website shows indicators associated with deceptive advertising, unwanted redirects or risky downloads.',
  preview:`${siteRep.domain} · ${siteRep.category}`,
  bullets:siteRep.indicators||[],
  detailsSummary:'View Analysis',
  detailsText:`Source: ${siteRep.classificationSource||'Local behavioral analysis'} · Redirects blocked: ${redirectsBlocked} · Popups prevented: ${popupsBlocked} · Downloads: ${downloadsIntercepted}`,
  dragKey:'siteWarn',
  topOffset:notifTopOffset(),
  makeDraggableFn:makeDraggable,
  onClose:()=>{siteWarnBox=null},
  actions:[
   {label:'Leave Website',variant:'primary',onClick:()=>{if(history.length>1)history.back();else location.assign('about:blank')}},
   {id:'strict',label:strictMode?'Strict Protection Active':'Enable Strict Protection',variant:'sec',onClick:({button})=>{strictMode=true;button.textContent='Strict Protection Active';updateBadge()}},
   {label:'Dismiss',variant:'sec',onClick:({close})=>{unsafeSiteDismissed=true;close()}},
   {label:'Report Incorrect Classification',variant:'sec',onClick:({close})=>{api.sendMessage('feedback').catch(()=>{});unsafeSiteDismissed=true;close()}}
  ]
 })
 siteWarnBox=notif.box
}

function scanPageReputation(){
 if(special||!document.body)return
 if(isPlatformHost(location.hostname)){
  siteRep={category:isSearchEngineHost(location.hostname)?'Search engine':'Verified platform',technicalCategory:'Unknown reputation',copyrightCategory:null,risk:'unknown',indicators:[],domain:location.hostname}
  api.sendMessage({siteReputation:siteRep}).catch(()=>{})
  return
 }
 const links=document.querySelectorAll('a[href],button,[role="button"]')
 let downloadButtonCount=0,hasFakePlay=false,hasFakeDownload=false,hasFakeUpdate=false
 for(let i=0;i<Math.min(links.length,120);i++){
  const el=links[i]
  if(el.closest('[data-cs-alert],[data-cs-badge],[data-cs-guard],[data-cs-site-warn],[data-cs-redirect-notice]'))continue
  const txt=(el.textContent||el.getAttribute('aria-label')||'').trim()
  const cls=(el.className&&typeof el.className==='string'?el.className:'')
  if(/\b(?:download|mirror|server\s*\d|get file)\b/i.test(txt))downloadButtonCount++
  if(el.hasAttribute('data-fake-play')||/fake-play/i.test(cls))hasFakePlay=true
  if(el.hasAttribute('data-fake-download')||/fake-download/i.test(cls))hasFakeDownload=true
  if(/\b(?:update (?:browser|flash|player)|device is infected|virus detected)\b/i.test(txt))hasFakeUpdate=true
 }
 const bodyText=(document.body.innerText||'').slice(0,2000)
 const metaDescription=document.querySelector('meta[name="description"]')?.getAttribute('content')||''
 const navLabels=[...document.querySelectorAll('nav a, header a')].slice(0,16).map(a=>(a.textContent||'').trim()).filter(Boolean)
 const legacyRep=assessWebsiteReputation({
  url:location.href,
  title:document.title||'',
  text:bodyText,
  hasFakePlay,
  hasFakeDownload,
  hasFakeUpdate,
  downloadButtonCount,
  popupAttempts:popupsBlocked,
  redirectAttempts:redirectsBlocked,
  threatHashes
 })
 const engineRep=typeof assessWebsite==='function'?assessWebsite({
  url:location.href,
  title:document.title||'',
  metaDescription,
  navLabels,
  bodyText,
  hasFakePlay,
  hasFakeDownload,
  hasFakeUpdate,
  downloadButtonCount,
  popupAttempts:popupsBlocked,
  redirectAttempts:redirectsBlocked,
  store:repStore
 }):null
 siteRep={
  ...legacyRep,
  domain:engineRep?.domain||legacyRep.domain,
  category:engineRep?.overallRisk==='high'||engineRep?.overallRisk==='suspicious'?engineRep.websiteCategory:legacyRep.category,
  distributionClassification:engineRep?.distributionClassification||legacyRep.copyrightCategory||null,
  copyrightCategory:engineRep?.distributionClassification||legacyRep.copyrightCategory||null,
  classificationSource:engineRep?.classificationSource||'Local behavioral analysis',
  adRisk:engineRep?.adRisk||'unknown',
  redirectRisk:engineRep?.redirectRisk||'unknown',
  downloadRisk:engineRep?.downloadRisk||'unknown',
  phishingReputation:engineRep?.phishingReputation||'unknown',
  malwareReputation:engineRep?.malwareReputation||'unknown',
  risk:engineRep?.overallRisk==='high'||legacyRep.risk==='high'?'high':(engineRep?.overallRisk==='suspicious'||legacyRep.risk==='suspicious'?'suspicious':legacyRep.risk),
  indicators:[...new Set([...(engineRep?.evidence||[]),...(legacyRep.indicators||[])])]
 }
 api.sendMessage({siteReputation:siteRep}).catch(()=>{})
 if(siteRep.risk==='high')showSiteWarning()
}

function handleLinkEvent(e,newTabHint=false){
 if(closed)return
 const t=e.target
 if(!t||typeof t.closest!=='function')return
 if(t.closest('[data-cs-alert],[data-cs-guard],[data-cs-badge],[data-cs-site-warn],[data-cs-redirect-notice]'))return
 const link=t.closest('a[href],area[href],[role="link"][data-href],button[data-href]')
 if(!link)return
 const rawHref=link.getAttribute('href')||link.getAttribute('data-href')||link.href||''
 if(!rawHref||rawHref.startsWith('#')||/^javascript:/i.test(rawHref))return
 let liveUrl=''
 try{liveUrl=new URL(rawHref,location.href).href}catch{return}
 const unwrapped=unwrapGmailUrl(liveUrl)
 if(!/^https?:/i.test(unwrapped))return
 if(confirmedNavigations.has(unwrapped))return

 const lTxt=(link.textContent||link.getAttribute('aria-label')||'').trim()
 const lCls=typeof link.className==='string'?link.className:''
 const dlAttr=link.hasAttribute('download')
 const dlName=link.getAttribute('download')||''
 const isDl=isDownloadUrl(unwrapped,dlAttr)
 const isPlay=link.hasAttribute('data-fake-play')||/play/i.test(lCls)||/^(?:play|watch now|stream hd|play movie)$/i.test(lTxt)
 const isFakeDl=link.hasAttribute('data-fake-download')||/fake-download/i.test(lCls)
 const isFakeUpd=/\b(?:update (?:browser|flash|player)|install codec|antivirus update)\b/i.test(lTxt)
 const userIntent=isDl?'download':(isPlay?'play_video':(isFakeDl?'fake_download':(isFakeUpd?'fake_update':'link_click')))

 const intent=classifyNavigationIntent({sourceUrl:location.href,targetUrl:unwrapped,userIntent,linkText:lTxt,reputation:siteRep,threatHashes})
 const navCheck=typeof assessNavigation==='function'?assessNavigation({sourceUrl:location.href,targetUrl:unwrapped,userIntent,siteAssessment:siteRep,store:repStore,strictMode,trustedExceptions:[...trustedExceptions]}):{action:'allow'}
 const urlVerdict=intent.urlVerdict||inspectUrl(unwrapped,threatHashes)
 const ctxEl=link.closest('[data-id],[data-message-id],[role="row"],.a3s,.ii.gt,article,p,div')
 const ctxText=ctxEl?(ctxEl.innerText||ctxEl.textContent||'').slice(0,600):''
 const dlVerdict=isDl?(intent.dlVerdict||inspectDownloadCandidate({url:unwrapped,filename:dlName,surroundingText:ctxText,threatHashes})):null
 const behReasons=analyzeBehavior(ctxText,[unwrapped],threatHashes,[{text:lTxt,href:unwrapped}])
 const flaggedParent=Boolean(ctxEl&&instances.has(ctxEl))
 let dstHostTmp=''
 try{dstHostTmp=new URL(unwrapped).hostname.toLowerCase()}catch{}
 const isTrusted=trustedExceptions.has(location.hostname.toLowerCase())||trustedExceptions.has(dstHostTmp)
 const crossDomainStrict=strictMode&&!isTrusted&&(siteRep.risk==='high'||siteRep.risk==='suspicious')&&dstHostTmp&&dstHostTmp!==location.hostname.toLowerCase()&&!isLegitimateAuthOrPaymentFlow(unwrapped)
 const shouldBlock=navCheck.action==='block'||navCheck.action==='warn'||intent.action==='block'||intent.action==='warn'||urlVerdict.risk==='high'||urlVerdict.risk==='suspicious'||urlVerdict.databaseMatch===true||Boolean(dlVerdict&&(dlVerdict.risk==='high'||dlVerdict.risk==='suspicious'))||behReasons.includes('Deceptive hyperlink text')||(flaggedParent&&urlVerdict.risk==='unknown')||crossDomainStrict
 if(!shouldBlock)return

 e.preventDefault()
 e.stopPropagation()
 e.stopImmediatePropagation()

 let dstHost=''
 try{dstHost=new URL(unwrapped).hostname}catch{dstHost=unwrapped}
 api.sendMessage({netEvent:{kind:isDl?'download_warn':'nav_cancel',detail:{dstHost,reason:navCheck.reason||intent.reason}}}).catch(()=>{})

 if(isDl||dlVerdict){
  downloadsIntercepted++
  recordSecurityEvent({kind:'download',title:'Risky Download Intercepted',srcHost:location.hostname,dstHost,reason:dlVerdict?.reasons?.[0]||intent.reason,actionTaken:'Prevented before download started'})
  showLinkGuard({url:unwrapped,rawUrl:liveUrl,newTab:true,urlVerdict,dlVerdict,behReasons})
  return
 }
 if(userIntent==='play_video'||userIntent==='fake_download'||userIntent==='fake_update'){
  redirectsBlocked++
  const evObj={kind:'redirect',title:'Unwanted Redirect Blocked',summary:'CyberShield prevented an unexpected navigation to an external destination.',srcHost:location.hostname,dstHost,reason:intent.reason,actionTaken:'Prevented before connection'}
  recordSecurityEvent(evObj)
  showRedirectNotice(evObj)
  return
 }
 showLinkGuard({
  url:unwrapped,
  rawUrl:liveUrl,
  newTab:newTabHint||e.ctrlKey||e.metaKey||e.shiftKey||link.target==='_blank',
  urlVerdict,
  dlVerdict,
  behReasons
 })
}

function onFormSubmit(e){
 if(closed)return
 const form=e.target
 if(!form||form.tagName!=='FORM')return
 const act=form.getAttribute('action')||''
 if(!act)return
 let targetUrl=''
 try{targetUrl=new URL(act,location.href).href}catch{return}
 const intent=classifyNavigationIntent({sourceUrl:location.href,targetUrl,userIntent:'auto_redirect',reputation:siteRep,threatHashes})
 if(intent.action==='block'){
  e.preventDefault();e.stopPropagation();e.stopImmediatePropagation()
  redirectsBlocked++
  let dstHost=''
  try{dstHost=new URL(targetUrl).hostname}catch{dstHost=targetUrl}
  const evObj={kind:'redirect',title:'Unauthorized Redirect Blocked',srcHost:location.hostname,dstHost,reason:intent.reason,actionTaken:'Prevented form redirect before connection'}
  recordSecurityEvent(evObj)
  showRedirectNotice(evObj)
 }
}

const linkCache=new Map()
const decoratedSearchLinks=new WeakSet()
const PROHIBITED_CURSOR='url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%2724%27 height=%2724%27 viewBox=%270 0 24 24%27%3E%3Ccircle cx=%2712%27 cy=%2712%27 r=%2710%27 fill=%27%23FF365F%27 stroke=%27%23FFFFFF%27 stroke-width=%271.5%27/%3E%3Cpath d=%27M7.5 7.5L16.5 16.5%27 stroke=%27%23FFFFFF%27 stroke-width=%272.5%27 stroke-linecap=%27round%27/%3E%3C/svg%3E") 12 12, not-allowed'
let hoverCard=null,hoverCloseTimer=null,hoveredEl=null,hoveredPrev=null,hoverMark=null

function evalLinkCached(rawUrl,visibleText=''){
 const key=rawUrl+'|'+visibleText.slice(0,80)
 if(linkCache.has(key))return linkCache.get(key)
 const res=inspectDestinationLink(rawUrl,visibleText,threatHashes)
 if(typeof lookupDomainReputation==='function'&&repStore){
  const domRep=lookupDomainReputation(rawUrl,repStore)
  if(domRep?.matched){
   const isHigh=domRep.kind==='phishing'||domRep.kind==='malicious_ad_popup'
   res.risk=isHigh?'high':(res.risk==='high'?'high':'suspicious')
   res.category=domRep.category||res.category
   const ind=`${domRep.category} (${domRep.source})`
   if(Array.isArray(res.indicators)&&!res.indicators.includes(ind))res.indicators.unshift(ind)
   if(Array.isArray(res.reasons)&&!res.reasons.includes(ind))res.reasons.unshift(ind)
  }
 }
 if(linkCache.size>=512)linkCache.delete(linkCache.keys().next().value)
 linkCache.set(key,res)
 return res
}

function restoreHoveredStyle(){
 if(hoverMark){hoverMark.remove();hoverMark=null}
 if(hoveredEl&&hoveredPrev){
  hoveredEl.style.cursor=hoveredPrev.cursor
  hoveredEl.style.outline=hoveredPrev.outline
  hoveredEl.style.outlineOffset=hoveredPrev.outlineOffset
  hoveredEl.style.textDecorationColor=hoveredPrev.textDecorationColor
 }
 hoveredEl=hoveredPrev=null
}

function hideHoverCard(immediate=false){
 if(hoverCloseTimer){clearTimeout(hoverCloseTimer);hoverCloseTimer=null}
 const closeNow=()=>{
  if(hoverCard){hoverCard.remove();hoverCard=null}
  restoreHoveredStyle()
 }
 if(immediate){closeNow();return}
 hoverCloseTimer=setTimeout(closeNow,180)
}

function showHoverCard(link,verdict){
 if(hoverCloseTimer){clearTimeout(hoverCloseTimer);hoverCloseTimer=null}
 if(hoverCard){hoverCard.remove();hoverCard=null}
 const isHigh=verdict.risk==='high'||verdict.databaseMatch
 const box=document.createElement('div')
 box.setAttribute('data-cs-hover-card','')
 box.style.cssText='all:initial!important;display:block!important;position:fixed!important;z-index:2147483647!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important'
 box.addEventListener('pointerenter',()=>{if(hoverCloseTimer){clearTimeout(hoverCloseTimer);hoverCloseTimer=null}})
 box.addEventListener('pointerleave',()=>hideHoverCard(false))

 const root=box.attachShadow({mode:'closed'})
 const st=document.createElement('style')
 st.textContent=`@keyframes csHoverIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
 .card{width:min(305px,90vw);background:#080F1C;color:#F8FAFC;border:1px solid ${isHigh?'rgba(255,54,95,.65)':'rgba(245,158,11,.65)'};border-radius:12px;padding:12px 13px;box-shadow:0 18px 42px rgba(0,0,0,.62),0 0 18px ${isHigh?'rgba(255,54,95,.18)':'rgba(245,158,11,.15)'};animation:csHoverIn .14s cubic-bezier(.16,1,.3,1)}
 .top{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px}
 .brand{display:flex;align-items:center;gap:6px;font:700 10.5px/1.2 system-ui,sans-serif;letter-spacing:.06em;color:${isHigh?'#FF365F':'#F59E0B'};text-transform:uppercase}
 .x{all:unset;cursor:pointer;color:#94A3B8;font-size:15px;padding:0 4px}.x:hover{color:#F8FAFC}
 .ttl{font:700 14px/1.25 system-ui,sans-serif;color:#F8FAFC;margin:0 0 4px}
 .dom{font:600 11.5px/1.35 ui-monospace,monospace;background:#111C30;border-radius:6px;padding:5px 8px;color:#22D3EE;word-break:break-all;margin-bottom:6px}
 .desc{font:400 12px/1.4 system-ui,sans-serif;color:#CBD5E1;margin:0 0 6px}
 ul{margin:0 0 8px;padding-left:16px;font:400 11.5px/1.35 system-ui,sans-serif;color:#E2E8F0}
 .foot{display:flex;align-items:center;justify-content:space-between;gap:8px;font:500 11px/1.2 system-ui,sans-serif;color:#94A3B8}
 .det{all:unset;cursor:pointer;color:#22D3EE;font-weight:600}.det:hover{text-decoration:underline}`

 const card=document.createElement('div');card.className='card'
 const top=document.createElement('div');top.className='top'
 const brand=document.createElement('div');brand.className='brand'
 brand.append(icon(isHigh?'high':'warn'),document.createTextNode('CYBERSHIELD AI · '+(isHigh?'HIGH RISK':'SUSPICIOUS')))
 const x=document.createElement('button');x.className='x';x.type='button';x.textContent='×';x.title='Dismiss tooltip'
 x.onclick=()=>hideHoverCard(true)
 top.append(brand,x)

 const ttl=document.createElement('div');ttl.className='ttl'
 ttl.textContent=isHigh?'Potentially Unsafe Link':'Suspicious Destination Link'
 const dom=document.createElement('div');dom.className='dom'
 dom.textContent=verdict.host||verdict.url
 const desc=document.createElement('p');desc.className='desc'
 desc.textContent=verdict.reason||'This destination may expose you to phishing, unwanted redirects, or suspicious downloads.'
 const ul=document.createElement('ul')
 for(const ind of (verdict.indicators||[]).slice(0,3)){const li=document.createElement('li');li.textContent=ind;ul.append(li)}
 const foot=document.createElement('div');foot.className='foot'
 const rep=document.createElement('span')
 rep.textContent='Click to review security analysis'
 const detBtn=document.createElement('button');detBtn.className='det';detBtn.type='button';detBtn.textContent='Details'
 detBtn.onclick=()=>{
  hideHoverCard(true)
  showLinkGuard({url:verdict.url,rawUrl:verdict.url,newTab:false,urlVerdict:{risk:verdict.risk,family:'link',reason:verdict.reason,databaseMatch:verdict.databaseMatch,matchedProvider:verdict.matchedProvider,reasonCodes:[]},dlVerdict:verdict.dlVerdict,behReasons:verdict.indicators})
 }
 foot.append(rep,detBtn)
 card.append(top,ttl,dom,desc)
 if(ul.childElementCount)card.append(ul)
 card.append(foot)
 root.append(st,card)
 document.documentElement.append(box)

 const rect=link.getBoundingClientRect()
 const cw=Math.min(305,innerWidth*0.9),ch=195
 const left=Math.max(12,Math.min(innerWidth-cw-12,rect.left))
 const placeBelow=rect.bottom+10+ch<innerHeight||rect.top-10-ch<8
 const topPx=placeBelow?Math.min(innerHeight-ch-8,rect.bottom+8):Math.max(8,rect.top-ch-8)
 box.style.left=Math.round(left)+'px'
 box.style.top=Math.round(topPx)+'px'
 hoverCard=box
}

function handleHoverTarget(link){
 if(closed||!link)return
 const rawHref=link.getAttribute('href')||link.getAttribute('data-href')||link.href||''
 if(!rawHref||rawHref.startsWith('#')||/^javascript:/i.test(rawHref))return
 let liveUrl=''
 try{liveUrl=new URL(rawHref,location.href).href}catch{return}
 if(!/^https?:/i.test(liveUrl))return
 const visTxt=(link.textContent||link.getAttribute('aria-label')||'').trim()
 const verdict=evalLinkCached(liveUrl,visTxt)
 if(verdict.risk!=='high'&&verdict.risk!=='suspicious'){
  if(hoveredEl&&hoveredEl!==link)hideHoverCard(true)
  return
 }
 if(hoveredEl!==link){
  restoreHoveredStyle()
  hoveredEl=link
  hoveredPrev={cursor:link.style.cursor,outline:link.style.outline,outlineOffset:link.style.outlineOffset,textDecorationColor:link.style.textDecorationColor}
  link.style.cursor=PROHIBITED_CURSOR
  if(verdict.risk==='high'){
   link.style.outline='1.5px dashed rgba(239,68,68,.8)'
   link.style.textDecorationColor='#ef4444'
  }else{
   link.style.outline='1.5px dashed rgba(245,158,11,.8)'
   link.style.textDecorationColor='#f59e0b'
  }
  link.style.outlineOffset='2px'
  const mk=document.createElement('span')
  mk.setAttribute('data-cs-hover-mark','')
  mk.style.cssText=`display:inline-flex;align-items:center;justify-content:center;width:15px;height:15px;margin-left:5px;border-radius:999px;font:700 10px/1 system-ui,sans-serif;vertical-align:middle;pointer-events:none;background:${verdict.risk==='high'?'#FF365F':'#F59E0B'};color:#080F1C`
  mk.textContent=verdict.risk==='high'?'✕':'!'
  link.append(mk)
  hoverMark=mk
 }
 showHoverCard(link,verdict)
}

const onLinkHoverIn=e=>{
 const t=e.target
 if(!t||typeof t.closest!=='function')return
 if(t.closest('[data-cs-hover-card],[data-cs-alert],[data-cs-guard],[data-cs-badge]'))return
 const link=t.closest('a[href],area[href],[role="link"][data-href]')
 if(link)handleHoverTarget(link)
}
const onLinkHoverOut=e=>{
 if(!hoveredEl)return
 const rel=e.relatedTarget
 if(rel&&(hoveredEl.contains(rel)||rel.closest?.('[data-cs-hover-card]')))return
 hideHoverCard(false)
}
const onLinkFocusIn=e=>{
 const t=e.target
 const link=t?.closest?.('a[href],area[href],[role="link"][data-href]')
 if(link)handleHoverTarget(link)
}
const onLinkFocusOut=e=>{
 if(hoveredEl&&(!e.relatedTarget||!hoveredEl.contains(e.relatedTarget)))hideHoverCard(false)
}

function scanSearchResults(){
 if(!isSearchEngineHost(location.hostname)||!document.body)return
 const links=document.querySelectorAll('#search a[href], div.g a[href], li.b_algo h2 a[href], article a[data-testid="result-title-a"], main a[href]')
 for(let i=0;i<Math.min(links.length,60);i++){
  const a=links[i]
  if(decoratedSearchLinks.has(a)||a.closest('[data-cs-badge],[data-cs-hover-card],[data-cs-guard]'))continue
  const hasHeading=Boolean(a.querySelector('h3,h2')||a.closest('h2,h3')||a.matches('[data-testid="result-title-a"]'))
  if(!hasHeading)continue
  const href=a.href||a.getAttribute('href')||''
  if(!/^https?:/i.test(href))continue
  let h=''
  try{h=new URL(unwrapGmailUrl(href)).hostname.toLowerCase()}catch{continue}
  if(isSearchEngineHost(h))continue
  decoratedSearchLinks.add(a)
  const v=evalLinkCached(href,a.textContent||'')
  const color=v.risk==='high'?'#FF365F':(v.risk==='suspicious'?'#F59E0B':(v.risk==='safe'?'#10B981':'#94A3B8'))
  const tip=v.risk==='high'?'High-risk or confirmed malicious destination':(v.risk==='suspicious'?'Suspicious indicators detected':(v.risk==='safe'?'No identified threat based on available checks':'Insufficient reputation information'))
  const badgeEl=document.createElement('span')
  badgeEl.setAttribute('data-cs-sr-shield',v.risk)
  badgeEl.title='CyberShield: '+tip
  badgeEl.style.cssText=`display:inline-flex;align-items:center;justify-content:center;margin-left:6px;vertical-align:middle;color:${color};pointer-events:auto;cursor:help`
  const svg=document.createElementNS(svgNS,'svg')
  svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('width','14');svg.setAttribute('height','14')
  svg.setAttribute('fill','none');svg.setAttribute('stroke','currentColor');svg.setAttribute('stroke-width','2.2')
  const p=document.createElementNS(svgNS,'path')
  p.setAttribute('d','M12 2 20 5.5v6.2c0 5.1-3.4 9.6-8 10.8-4.6-1.2-8-5.7-8-10.8V5.5L12 2z')
  const p2=document.createElementNS(svgNS,'path')
  p2.setAttribute('d',v.risk==='high'?'m9 9 6 6m0-6-6 6':(v.risk==='safe'?'m9 12 2 2 4-4':'M12 8v5m0 3h.01'))
  svg.append(p,p2)
  badgeEl.append(svg)
  a.after(badgeEl)
 }
}

const decoratedAttachments=new WeakSet()
let docAlertBox=null

function showDocWarning(res){
 if(docAlertBox){docAlertBox.remove();docAlertBox=null}
 const isHigh=res.riskScore>=70||res.indicators?.some(i=>['OTP / credential request','Advance-fee recruitment fraud','Brand impersonation domain'].includes(i))
 const flaggedPages=(res.pages||[]).filter(p=>p.status==='SUSPICIOUS').map(p=>'Page '+p.page).join(', ')
 const notif=showCyberShieldNotification({
  dataAttr:'data-cs-doc-alert',
  severity:isHigh?'high':'suspicious',
  category:'CYBERSHIELD DOCUMENT',
  title:'Suspicious Document Detected',
  badgeText:`${res.riskScore||75}/100`,
  riskScore:res.riskScore||75,
  summary:`Filename: ${res.filename}${flaggedPages?' · '+flaggedPages:''}`,
  preview:redactSensitive(res.excerpt||res.reason||''),
  chips:(res.indicators||[]).slice(0,5),
  detailsSummary:'View analysis',
  detailsText:`Extracted ${res.pages?.length||1} page(s) locally · Embedded links: ${res.links?.length||0} · Zero uploads`,
  dragKey:'docAlert',
  topOffset:notifTopOffset(),
  makeDraggableFn:makeDraggable,
  onClose:()=>{docAlertBox=null},
  actions:[
   {label:'Close',variant:'primary',onClick:({close})=>close()},
   {label:'Report',variant:'sec',onClick:()=>api.sendMessage('report').catch(()=>{})},
   {label:'Feedback',variant:'sec',onClick:()=>api.sendMessage('feedback').catch(()=>{})}
  ]
 })
 docAlertBox=notif.box
}

async function analyzeAttachmentBytes(bytes,filename,statusEl,reopenBtn,pillEl){
 statusEl.textContent='Scanning'
 statusEl.style.color='#22D3EE'
 try{
  if(bytes.byteLength>15*1024*1024){statusEl.textContent='Not scanned (>15 MB)';statusEl.style.color='#94A3B8';return}
  const pdf=await extractPdfContent(bytes)
  if(pdf.encrypted){statusEl.textContent='Not scanned (encrypted)';statusEl.style.color='#94A3B8';return}
  if(pdf.corrupted){statusEl.textContent='Scan incomplete';statusEl.style.color='#F59E0B';return}
  const res=analyzeDocumentContext(pdf.text,{filename,links:pdf.links,threatHashes})
  const pageFindings=(pdf.pages||[]).map(pg=>{
   const pa=analyzeDocumentContext(pg.text,{filename,links:pdf.links,threatHashes})
   return {page:pg.page,status:pa.status,indicators:pa.indicators||[]}
  })
  const full={...res,filename,pages:pageFindings,links:pdf.links}
  if(full.status==='SUSPICIOUS'){
   const high=full.riskScore>=70
   statusEl.textContent=high?'High-risk document':'Suspicious document'
   statusEl.style.color=high?'#FF365F':'#F59E0B'
   if(pillEl)pillEl.style.borderColor=high?'rgba(255,54,95,.6)':'rgba(245,158,11,.6)'
   if(reopenBtn){reopenBtn.hidden=false;reopenBtn.style.display='inline';reopenBtn.onclick=e=>{e.preventDefault();e.stopPropagation();showDocWarning(full)}}
   showDocWarning(full)
  }else if(full.status==='UNCERTAIN'){
   statusEl.textContent='Scan incomplete'
   statusEl.style.color='#94A3B8'
  }else if(full.privacySensitivity==='sensitive_personal_document'){
   statusEl.textContent='Sensitive document'
   statusEl.style.color='#22D3EE'
  }else{
   statusEl.textContent='No scam indicators found'
   statusEl.style.color='#10B981'
  }
 }catch{
  statusEl.textContent='Content unavailable'
  statusEl.style.color='#94A3B8'
 }
}

function scanAttachments(){
 if(!document.body)return
 const sel='a[download$=".pdf" i],a[href$=".pdf" i],a[href^="data:application/pdf"],[data-testid*="document"],[download_url],[data-attachment-id],.aQH .aZo,a[href*="disp=attd"]'
 const nodes=document.querySelectorAll(sel)
 const seenRoots=new Set()
 for(let i=0;i<Math.min(nodes.length,30);i++){
  const raw=nodes[i]
  if(raw.closest('[data-cs-badge],[data-cs-alert],[data-cs-guard],[data-cs-doc-alert],[data-cs-att-badge]'))continue
  // Normalize nested WhatsApp/Gmail attachment elements to one canonical logical attachment container
  const msgRoot=raw.closest('[data-id],[data-message-id],.aQH .aZo')
  let el=raw
  if(msgRoot){
   const outerDoc=msgRoot.querySelector('[data-testid*="document"],[data-attachment-id],a[download$=".pdf" i],a[href$=".pdf" i],a[href^="data:application/pdf"]')
   if(outerDoc&&outerDoc.contains(raw))el=outerDoc
  }
  if(seenRoots.has(el)||decoratedAttachments.has(el)||el.hasAttribute('data-cs-att-id'))continue
  if(msgRoot&&(msgRoot.querySelector('[data-cs-att-badge]')||msgRoot.parentElement?.querySelector(':scope > [data-cs-att-badge]')))continue
  if(el.nextElementSibling?.hasAttribute?.('data-cs-att-badge')||el.querySelector?.('[data-cs-att-badge]'))continue
  seenRoots.add(el)
  decoratedAttachments.add(el)
  const linkEl=el.querySelector?.('a[href]')
  const href=el.getAttribute('href')||linkEl?.getAttribute('href')||''
  const rawName=el.getAttribute('download')||linkEl?.getAttribute('download')||el.getAttribute('title')||el.getAttribute('aria-label')||(!href.startsWith('data:')?href.split('/').pop()?.split('?')[0]:'')||''
  const dlName=rawName||'attachment.pdf'
  el.setAttribute('data-cs-att-id',dlName.slice(0,40))
  const bar=document.createElement('span')
  bar.setAttribute('data-cs-att-badge','')
  bar.style.cssText='display:inline-flex;align-items:center;gap:5px;margin-left:6px;padding:2px 7px;border-radius:999px;background:#080F1C;border:1px solid rgba(34,211,238,.4);font:600 10.5px/1.2 system-ui,sans-serif;color:#CBD5E1;vertical-align:middle;white-space:nowrap'
  const dot=document.createElement('span')
  dot.style.cssText='width:6px;height:6px;border-radius:50%;background:#22D3EE;flex:0 0 auto'
  const stEl=document.createElement('span');stEl.textContent='Not scanned'
  const act=document.createElement('button');act.type='button';act.textContent='Scan PDF'
  act.title='Select local PDF to scan on-device'
  act.style.cssText='all:unset;cursor:pointer;padding:1px 5px;border-radius:999px;background:rgba(45,212,191,.16);color:#2DD4BF;font-weight:700;font-size:10px'
  const reopen=document.createElement('button');reopen.type='button';reopen.textContent='Details';reopen.hidden=true
  reopen.style.cssText='all:unset;display:none;cursor:pointer;color:#22D3EE;text-decoration:underline;font-size:10px'
  const inp=document.createElement('input');inp.type='file';inp.accept='.pdf';inp.hidden=true
  inp.onchange=async()=>{
   const f=inp.files?.[0];if(!f)return
   act.hidden=true;act.style.display='none'
   const buf=new Uint8Array(await f.arrayBuffer())
   await analyzeAttachmentBytes(buf,f.name,stEl,reopen,bar)
  }
  act.onclick=e=>{e.preventDefault();e.stopPropagation();inp.click()}
  bar.append(dot,stEl,act,reopen,inp)
  el.after(bar)
  if(href.startsWith('data:application/pdf;base64,')){
   try{
    act.hidden=true;act.style.display='none'
    const bin=atob(href.slice('data:application/pdf;base64,'.length))
    const bytes=new Uint8Array(bin.length)
    for(let k=0;k<bin.length;k++)bytes[k]=bin.charCodeAt(k)
    analyzeAttachmentBytes(bytes,dlName,stEl,reopen,bar)
   }catch{}
  }
 }
}

const onLinkClick=e=>{if(e.button===0)handleLinkEvent(e,false)}
const onLinkAux=e=>{if(e.button===1)handleLinkEvent(e,true)}
const onLinkKey=e=>{if(e.key==='Enter'||e.key===' ')handleLinkEvent(e,false)}

function stop(){
 closed=true;clearTimeout(timer);clearTimeout(flushTimer);clearTimeout(redirToastTimer);hideHoverCard(true);closeActiveCyberShieldNotification();scanDocument('stop',session,visit);clear();closeGuard();if(siteWarnBox){siteWarnBox.remove();siteWarnBox=null};if(redirToastBox){redirToastBox.remove();redirToastBox=null};if(docAlertBox){docAlertBox.remove();docAlertBox=null};classified.clear();confirmedNavigations.clear();convAutoPopups.clear();linkCache.clear();dragPositions.clear();activeDraggables.clear()
 removeEventListener('resize',onDragResize)
 if(badge){badge.remove();badge=badgeCard=badgeDot=badgeTitle=badgeMeta=badgeScanned=badgeActive=badgeScam=badgeSusp=badgeLink=badgeRep=badgeRedir=badgePopup=badgeDl=badgeLast=badgeList=badgeHost=badgeMode=badgeIcon=null}
 removeEventListener('keydown',escape,true)
 document.removeEventListener('click',onLinkClick,true)
 document.removeEventListener('auxclick',onLinkAux,true)
 document.removeEventListener('keydown',onLinkKey,true)
 document.removeEventListener('submit',onFormSubmit,true)
 document.removeEventListener('pointerover',onLinkHoverIn,true)
 document.removeEventListener('pointerout',onLinkHoverOut,true)
 document.removeEventListener('focusin',onLinkFocusIn,true)
 document.removeEventListener('focusout',onLinkFocusOut,true)
 document.removeEventListener('visibilitychange',onVisible)
 removeEventListener('focus',onFocus)
 removeEventListener('pageshow',onPageShow)
 removeEventListener('pagehide',onPageHide)
 removeEventListener('hashchange',recoverAndFlush)
 removeEventListener('popstate',recoverAndFlush)
 try{api.onMessage.removeListener(message)}catch{}
 delete globalThis.__shieldMonitor
}

function message(m,s,reply){
 if(s.id!==api.id)return
 if(m?.stop===true){stop();return}
 if(m?.threatFeed){
  threatHashes=Array.isArray(m.threatFeed.hashes)?new Set(m.threatFeed.hashes):null
  threatState=m.threatFeed.provider&&m.threatFeed.version?(m.threatFeed.provider+' · v'+m.threatFeed.version):'Offline · Local rules'
  linkCache.clear()
  repScanned=false
  if(!special&&document.body){scanSearchResults();recoverAndFlush()}
  return
 }
 if(m?.reputationDb&&repStore){
  try{repStore.install(m.reputationDb)}catch{}
  linkCache.clear()
  repScanned=false
  if(!special&&document.body){repScanned=true;scanPageReputation()}
  return
 }
 if(m?.strictPolicy){
  strictMode=Boolean(m.strictPolicy.strictMode)
  trustedExceptions=new Set(Array.isArray(m.strictPolicy.trustedExceptions)?m.strictPolicy.trustedExceptions:[])
  return
 }
 if(m?.popupClosed){
  popupsBlocked++
  const evObj={kind:'popup',title:'Unauthorized Popup Blocked',srcHost:location.hostname,dstHost:m.popupClosed.dstHost,reason:m.popupClosed.reason,actionTaken:'Unwanted tab closed after creation'}
  recordSecurityEvent(evObj)
  showRedirectNotice(evObj)
  return
 }
 if(s.tab&&s.url!==api.getURL('dashboard.html'))return
 if(m==='reset'){total=alerts=duplicates=0;for(const k in categories)delete categories[k]}
 if(m==='status'||m==='reset')reply({ready,total,alerts,duplicates,active:instances.size,categories})
 if(m==='diagnostics'){
  const diag=scanDocument('diag',session)
  const sorted=[...scanLatencies].sort((a,b)=>a-b)
  const p95=sorted.length?sorted[Math.min(sorted.length-1,Math.floor(0.95*(sorted.length-1)))]:0
  reply({ready,total,alerts,duplicates,active:instances.size,lastScanMs:Math.round(lastScanMs*100)/100,p95ScanMs:Math.round(p95*100)/100,lastScanAt,runtimeErrors,threatState,adapter:diag})
 }
}

function prune(){
 for(const [el] of [...instances]){
  if(!el.isConnected||el.closest('[hidden],[aria-hidden=true]'))remove(el)
 }
 for(const [el,item] of [...cards]){
  if(!el.isConnected||!item.box.isConnected||el.closest('[hidden],[aria-hidden=true]'))removeCard(el)
 }
 updateBadge()
}

function scheduleFlush(){
 if(closed)return
 if(!flushing&&Date.now()<leaseOkUntil){
  if(!flushScheduled){flushScheduled=true;queueMicrotask(()=>{flushScheduled=false;flush()})}
  return
 }
 if(flushTimer)return
 flushTimer=setTimeout(()=>{flushTimer=null;flush()},8)
}

async function flush(){
 if(closed||flushing)return
 flushing=true
 try{
  const now=Date.now()
  if(now>=leaseOkUntil){
   reconnecting=true;updateBadge()
   if(!await api.sendMessage('lease')){reconnecting=false;stop();return}
   leaseOkUntil=now+2000
   reconnecting=false
  }
  if(closed)return
  if(!document.hidden&&document.body){
   if(!ready){margin('health check');ready=true}
   const urlCheck=inspectUrl(location.href,threatHashes)
   pageThreat=(urlCheck.risk==='high'||urlCheck.risk==='suspicious')?urlCheck:null
   if(!globalThis.__csAutomatic){scanDocument('start',session,visit,scheduleFlush)}
   prune()
   for(const [el,inst] of instances){
    if(el.isConnected&&(!inst.info?.pill?.isConnected||!el.style.outline)){
     inst.info?.pill?.remove()
     inst.info=highlight(el,inst.result.family,()=>show(el,inst.result,true,inst.text||'',{manual:true}),Boolean(inst.links?.length))
    }
   }
   const t0=performance.now()
   let batch=scanDocument('read',session,visit,scheduleFlush)
   if(batch===null){
    scanDocument('start',session,visit,scheduleFlush)
    batch=scanDocument('read',session,visit,scheduleFlush)
   }
   lastScanMs=performance.now()-t0
   lastScanAt=Date.now()
   if(scanLatencies.length>=64)scanLatencies.shift()
   scanLatencies.push(lastScanMs)
   if(!special&&(!repScanned||batch?.length)){repScanned=true;scanPageReputation()}
   scanSearchResults()
   scanAttachments()
   updateBadge()
   next()
   if(batch?.length===12||globalThis.__csAutomatic?.dirty)scheduleFlush()
   else if(location.origin==='https://mail.google.com'&&/#[^/]+\/[^/]+/.test(location.hash)&&!document.querySelector('[role="main"] .a3s')&&gmailRetry<3){
    gmailRetry++
    setTimeout(()=>recoverAndFlush(),160*gmailRetry)
   }else{
    gmailRetry=0
   }
  }
 }catch{runtimeErrors++;reconnecting=false;stop()}
 finally{flushing=false}
}

function recoverAndFlush(){
 if(closed||document.hidden)return
 leaseOkUntil=0
 reconnecting=true
 updateBadge()
 // Reconnect adapter observer in case container or observer was dropped while inactive.
 scanDocument('start',session,visit,scheduleFlush)
 if(globalThis.__csAutomatic)globalThis.__csAutomatic.dirty=true
 scheduleFlush()
}

const onVisible=()=>{if(!document.hidden)recoverAndFlush()}
const onFocus=()=>{if(!document.hidden)recoverAndFlush()}
const onPageShow=e=>{if(e.persisted||!document.hidden)recoverAndFlush()}
const onPageHide=e=>{if(!e.persisted)stop();else{clearTimeout(timer);clearTimeout(flushTimer)}}

async function tick(){
 await flush()
 if(!closed)timer=setTimeout(tick,document.hidden?2500:2000)
}
globalThis.__shieldMonitor=true
api.onMessage.addListener(message)
addEventListener('pagehide',onPageHide)
addEventListener('pageshow',onPageShow)
addEventListener('focus',onFocus)
addEventListener('resize',onDragResize)
addEventListener('hashchange',recoverAndFlush)
addEventListener('popstate',recoverAndFlush)
document.addEventListener('visibilitychange',onVisible)
addEventListener('keydown',escape,true)
document.addEventListener('click',onLinkClick,true)
document.addEventListener('auxclick',onLinkAux,true)
document.addEventListener('keydown',onLinkKey,true)
document.addEventListener('submit',onFormSubmit,true)
document.addEventListener('pointerover',onLinkHoverIn,true)
document.addEventListener('pointerout',onLinkHoverOut,true)
document.addEventListener('focusin',onLinkFocusIn,true)
document.addEventListener('focusout',onLinkFocusOut,true)
tick()
})()

})();
