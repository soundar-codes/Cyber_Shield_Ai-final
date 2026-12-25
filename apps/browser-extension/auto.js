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
  if (domRep.kind === 'streaming_ecosystem' && (streamingUiCue || hasFakePlay || hasFakeDownload || downloadButtonCount >= 2 || popupAttempts >= 1 || redirectAttempts >= 1)) {
    distributionClassification = domRep.category
    addEv('Streaming/distribution UI paired with deceptive ad/redirect or download indicators')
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
 ['www.reddit.com',['Reddit','shreddit-post [slot="text-body"] p']]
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
  if(bytes.byteLength>15*1024*1024){statusEl.textContent='Content unavailable';statusEl.style.color='#94A3B8';return}
  const pdf=await extractPdfContent(bytes)
  if(pdf.encrypted){statusEl.textContent='Content unavailable';statusEl.style.color='#94A3B8';return}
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
  const stEl=document.createElement('span');stEl.textContent='Content unavailable'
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
