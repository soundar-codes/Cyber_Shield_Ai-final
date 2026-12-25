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
  { name: 'CERT-In', url: 'https://www.cert-in.org.in/' },
  { name: 'RBI', url: 'https://www.rbi.org.in/' }
]

const candidates = []
const probeResults = []

for (const src of sources) {
  try {
    const r = await fetch(src.url, { headers: { 'User-Agent': 'CyberShield-Advisory-Discovery/1.0' }, signal: AbortSignal.timeout(12000) })
    const html = await r.text()
    const clean = html.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')
    const matches = clean.match(/(?:[^.!?]{0,80}\b(?:phishing|scam|fraud|otp|upi|kyc|ransomware|malware|digital arrest|advisory)\b[^.!?]{0,80})/gi) || []
    const uniq = [...new Set(matches.map(m => m.trim()).filter(m => m.length >= 25 && m.length <= 180))].slice(0, 8)
    for (const phrase of uniq) {
      const benignPass = benignChecks.every(b => review(b).status !== 'SUSPICIOUS')
      candidates.push({
        source: src.name,
        excerpt: phrase,
        status: 'pending_human_review',
        autoActivated: false,
        benignRegressionPassed: benignPass
      })
    }
    probeResults.push({ source: src.name, url: src.url, httpStatus: r.status, extractedCandidates: uniq.length })
  } catch (e) {
    probeResults.push({ source: src.name, url: src.url, httpStatus: 0, error: String(e.message || e), extractedCandidates: 0 })
  }
}

fs.writeFileSync(OUT, JSON.stringify({
  generatedAt: new Date().toISOString(),
  policy: 'Automatic advisory discovery extracts candidate phrases for human review only; no candidate is auto-activated or used for automatic model retraining.',
  sources: probeResults,
  candidates
}, null, 2))

console.log(JSON.stringify({ sources: probeResults, candidateCount: candidates.length }))
