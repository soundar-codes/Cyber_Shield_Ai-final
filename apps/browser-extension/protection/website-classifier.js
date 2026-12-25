// Dedicated multi-layer website & navigation classifier (Layers A-D).
import { lookupDomainReputation, normalizeHost } from './domain-intelligence.js'

const SEARCH_HOSTS = /^(?:www\.|encrypted\.)?google\.[a-z.]{2,}$|^(?:www\.)?(?:bing\.com|duckduckgo\.com|search\.yahoo\.com|search\.brave\.com|ecosia\.org|startpage\.com)$/
const LEGIT_STREAMING = /(?:^|\.)(?:youtube\.com|youtu\.be|netflix\.com|primevideo\.com|disneyplus\.com|hotstar\.com|hulu\.com|vimeo\.com|twitch\.tv|spotify\.com|jiocinema\.com|sonyliv\.com|zee5\.com)$/
const LEGIT_AUTH_PAY = /(?:^|\.)(?:accounts\.google\.com|login\.microsoftonline\.com|appleid\.apple\.com|github\.com|checkout\.stripe\.com|api\.razorpay\.com|paypal\.com|paytm\.com|phonepe\.com|edu|ac\.in|gov|gov\.in)$/

export function assessWebsite({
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

export function assessNavigation({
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
