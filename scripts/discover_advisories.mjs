import fs from 'node:fs'
import path from 'node:path'
import { review } from '../apps/browser-extension/detect.js'

const OUT = path.resolve('apps/browser-extension/protection/advisory-candidates.json')
const benignChecks = [
  'Never share your OTP with anyone.',
  'RBI advises citizens to verify bank alerts through official channels.',
  'CERT-In advisory on updating your browser safely.',
  'Your salary has been credited.'
]

const sources = [
  { name: 'CERT-In Vulnerability Notes', url: 'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01' },
  { name: 'RBI Press Releases', url: 'https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx' },
  { name: 'RBI Against Frauds', url: 'https://www.rbi.org.in/commonman/English/Scripts/AgainstFrauds.aspx' }
]

const candidates = []
const probeResults = []

for (const src of sources) {
  try {
    const r = await fetch(src.url, { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; CyberShield-Advisory/1.0)' }, signal: AbortSignal.timeout(15000) })
    const html = await r.text()
    const links = [...html.matchAll(/<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)]
    const uniq = new Set()
    for (const m of links) {
      const text = m[2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
      if (text.length < 18 || text.length > 180) continue
      if (/\b(?:fraud|scam|phishing|alert|caution|cyber|kyc|upi|digital|vulnerability|advisory|security|payment|bank)\b/i.test(text)) {
        if (!uniq.has(text)) {
          uniq.add(text)
          const href = m[1].startsWith('http') ? m[1] : new URL(m[1], src.url).href
          candidates.push({
            source: src.name,
            sourceUrl: href,
            excerpt: text,
            discoveredAt: new Date().toISOString().slice(0, 10),
            status: 'pending_human_review',
            autoActivated: false,
            benignRegressionPassed: benignChecks.every(b => review(b).status !== 'SUSPICIOUS')
          })
          if (uniq.size >= 10) break
        }
      }
    }
    probeResults.push({ source: src.name, url: src.url, httpStatus: r.status, extractedCandidates: uniq.size })
  } catch (e) {
    probeResults.push({ source: src.name, url: src.url, httpStatus: 0, error: String(e.message || e), extractedCandidates: 0 })
  }
}

fs.mkdirSync(path.dirname(OUT), { recursive: true })
fs.writeFileSync(OUT, JSON.stringify({
  generatedAt: new Date().toISOString(),
  policy: 'Automatic advisory discovery extracts candidate phrases for human review only; no candidate is auto-activated or used for automatic model retraining.',
  sources: probeResults,
  candidates
}, null, 2))

console.log(JSON.stringify({ sources: probeResults, candidateCount: candidates.length }))
