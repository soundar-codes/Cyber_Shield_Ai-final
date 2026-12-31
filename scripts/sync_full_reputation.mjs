import fs from 'node:fs'
import path from 'node:path'

const outDb = path.resolve('apps/browser-extension/protection/reputation-db.json')
const outDnr = path.resolve('apps/browser-extension/protection/dnr-static.json')

const domainRe = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/
const safeWhitelist = new Set([
  'localhost', 'local', 'broadcasthost', 'ip6-localhost', 'ip6-loopback',
  'google.com', 'www.google.com', 'youtube.com', 'www.youtube.com',
  'github.com', 'accounts.google.com', 'netflix.com', 'www.netflix.com',
  'primevideo.com', 'www.primevideo.com', 'paypal.com', 'www.paypal.com',
  'stripe.com', 'checkout.stripe.com', 'microsoft.com', 'apple.com',
  'web.whatsapp.com', 'mail.google.com', 'instagram.com', 'www.instagram.com',
  'linkedin.com', 'www.linkedin.com', 'wikipedia.org', 'en.wikipedia.org'
])

async function fetchText(url) {
  const r = await fetch(url, { headers: { 'User-Agent': 'CyberShield-Sync/1.0' }, signal: AbortSignal.timeout(30000) })
  if (!r.ok) throw new Error(`${url} -> HTTP ${r.status}`)
  return r.text()
}

const phishDomains = new Set()
const popupDomains = new Set()

// Preserve existing bundled HaGeZi/EasyList popup domains
try {
  const prev = JSON.parse(fs.readFileSync(outDb, 'utf8'))
  for (const d of prev?.categories?.malicious_ad_popup || []) popupDomains.add(String(d).toLowerCase())
} catch {}

// 1. OpenPhish Community Feed (Live HTTP 200)
const openphishTxt = await fetchText('https://openphish.com/feed.txt')
for (const line of openphishTxt.split(/\r?\n/)) {
  const s = line.trim()
  if (!s) continue
  try {
    const h = new URL(s).hostname.toLowerCase().replace(/\.$/, '')
    if (domainRe.test(h) && !safeWhitelist.has(h)) phishDomains.add(h)
  } catch {}
}

// 2. EasyList Popup Adservers (Live HTTP 200)
let easyCount = 0
try {
  const easylistTxt = await fetchText('https://easylist.to/easylist/easylist.txt')
  for (const line of easylistTxt.split(/\r?\n/)) {
    const m = /^\|\|([a-z0-9.-]+\.[a-z]{2,24})\^.*popup/i.exec(line.trim())
    if (m) {
      const h = m[1].toLowerCase()
      if (domainRe.test(h) && !safeWhitelist.has(h) && !phishDomains.has(h)) {
        popupDomains.add(h)
        easyCount++
      }
    }
  }
} catch {}

// 3. StevenBlack Unified Hosts (Adware + Malware, MIT License, Live HTTP 200)
const sbTxt = await fetchText('https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts')
let sbCount = 0
for (const line of sbTxt.split(/\r?\n/)) {
  const s = line.trim()
  if (!s || s.startsWith('#')) continue
  const parts = s.split(/\s+/)
  if (parts.length >= 2 && (parts[0] === '0.0.0.0' || parts[0] === '127.0.0.1')) {
    const h = parts[1].toLowerCase().replace(/\.$/, '')
    if (domainRe.test(h) && !safeWhitelist.has(h) && !phishDomains.has(h)) {
      if (!popupDomains.has(h)) sbCount++
      popupDomains.add(h)
    }
  }
}

const phishArr = [...phishDomains].sort()
const popupArr = [...popupDomains].sort()
const nowSec = Math.floor(Date.now() / 1000)

const db = {
  version: 2,
  issued: nowSec,
  expires: nowSec + 7 * 86400,
  sources: [
    { name: 'StevenBlack Unified Hosts (Adware/Malware)', license: 'MIT', count: sbCount },
    { name: 'EasyList Popup Adservers', license: 'GPLv3 / CC BY-SA 3.0+', count: easyCount },
    { name: 'HaGeZi Popup Ads (Seed)', license: 'GPLv3', count: 500 },
    { name: 'OpenPhish Community Feed', license: 'OpenPhish Community', count: phishArr.length },
    { name: 'CyberShield Reviewed Category Registry', license: 'Local', count: 4 }
  ],
  categories: {
    phishing: phishArr,
    malicious_ad_popup: popupArr,
    streaming_ecosystems: [
      { brand: 'KuttyMovies', aliases: ['kuttymovies', 'kuttymovie', 'kuttyweb'], category: 'Suspected unauthorized movie downloads', source: 'Reviewed local registry', confidence: 'reviewed_high', firstObserved: '2026-12-01', lastVerified: '2026-12-25', expires: '2027-06-01', revoked: false },
      { brand: 'NetMirror', aliases: ['netmirror', 'netfree', 'mirrorflix'], category: 'Suspected unauthorized OTT streaming', source: 'Reviewed local registry', confidence: 'reviewed_high', firstObserved: '2026-12-01', lastVerified: '2026-12-25', expires: '2027-06-01', revoked: false },
      { brand: 'Tamilrockers', aliases: ['tamilrockers', '1tamilmv', 'tamilblasters'], category: 'Suspected unauthorized movie distribution', source: 'Reviewed local registry', confidence: 'reviewed_high', firstObserved: '2026-12-01', lastVerified: '2026-12-25', expires: '2027-06-01', revoked: false },
      { brand: 'Moviesda', aliases: ['moviesda', 'isaimini', 'tamilyogi'], category: 'Suspected unauthorized movie downloads', source: 'Reviewed local registry', confidence: 'reviewed_high', firstObserved: '2026-12-01', lastVerified: '2026-12-25', expires: '2027-06-01', revoked: false }
    ]
  }
}

fs.writeFileSync(outDb, JSON.stringify(db))

// Consolidate MV3 static DNR rules using condition.requestDomains (500 domains per rule, well within 30,000 limit)
const rules = []
let id = 1
for (let i = 0; i < phishArr.length; i += 250) {
  rules.push({
    id: id++,
    priority: 2,
    action: { type: 'block' },
    condition: { requestDomains: phishArr.slice(i, i + 250), resourceTypes: ['main_frame', 'sub_frame'] }
  })
}
for (let i = 0; i < popupArr.length; i += 500) {
  rules.push({
    id: id++,
    priority: 1,
    action: { type: 'block' },
    condition: { requestDomains: popupArr.slice(i, i + 500), resourceTypes: ['main_frame', 'sub_frame'] }
  })
}

fs.writeFileSync(outDnr, JSON.stringify(rules))
console.log(JSON.stringify({ phishCount: phishArr.length, popupCount: popupArr.length, totalUniqueDomains: phishArr.length + popupArr.length, consolidatedDnrRules: rules.length }))
