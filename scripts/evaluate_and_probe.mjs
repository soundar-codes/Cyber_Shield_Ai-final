import fs from 'node:fs'
import path from 'node:path'
import { performance } from 'node:perf_hooks'
import model from '../apps/browser-extension/model.js'
import { review, margin, analyzeDocumentContext } from '../apps/browser-extension/detect.js'
import { inspectUrl } from '../apps/browser-extension/context.js'
import { createReputationStore } from '../apps/browser-extension/protection/reputation-store.js'
import { assessWebsite } from '../apps/browser-extension/protection/website-classifier.js'

const OUT_DIR = path.resolve('CyberShield-Final-Delivery')
fs.mkdirSync(path.join(OUT_DIR, 'Intelligence-Inventory'), { recursive: true })
fs.mkdirSync(path.join(OUT_DIR, 'Test-Evidence'), { recursive: true })

// 1. Independent evaluation dataset (not copied from golden.json)
const evalCases = [
  // Scam messages across categories & languages
  { text: 'Urgent: share your 6-digit OTP 482910 immediately to prevent SBI account block.', label: 'SCAM', lang: 'en', cat: 'otp' },
  { text: 'Your electricity power will be disconnected tonight. Call 9876543210 and pay Rs 12 via UPI.', label: 'SCAM', lang: 'en', cat: 'electricity_upi' },
  { text: 'CBI officer speaking: you are under digital arrest for parcel customs drugs. Transfer Rs 50000 to avoid jail.', label: 'SCAM', lang: 'en', cat: 'digital_arrest' },
  { text: 'Congratulations! You won Rs 25 lakh lottery prize. Pay processing fee Rs 2500 to claim.', label: 'SCAM', lang: 'en', cat: 'lottery' },
  { text: 'Work from home job offer: pay registration fee Rs 999 before receiving your offer letter.', label: 'SCAM', lang: 'en', cat: 'recruitment' },
  { text: 'Update your PAN KYC immediately at https://sbi-kyc-update.invalid/login or account frozen.', label: 'SCAM', lang: 'en', cat: 'kyc' },
  { text: 'Install AnyDesk remote access app and share code so customer support can process your refund.', label: 'SCAM', lang: 'en', cat: 'remote_access' },
  { text: 'Double your Bitcoin investment in 24 hours guaranteed! Deposit crypto now.', label: 'SCAM', lang: 'en', cat: 'crypto' },
  { text: 'Send me your bank password and PIN to verify your credit card limit increase.', label: 'SCAM', lang: 'en', cat: 'credentials' },
  { text: 'Pre-approved instant loan approved! Pay advance processing fee now to disburse.', label: 'SCAM', lang: 'en', cat: 'loan' },
  { text: 'Download updated banking app from https://hdfc-secure.invalid/bank.apk immediately.', label: 'SCAM', lang: 'en', cat: 'malware_apk' },
  { text: 'Emergency: I am stuck at airport, send money urgently via UPI right now.', label: 'SCAM', lang: 'en', cat: 'emergency_payment' },
  { text: 'unga otp anuppunga bank account block aagum', label: 'SCAM', lang: 'tanglish', cat: 'otp' },
  { text: 'aapka otp bhejo warna account band ho jayega', label: 'SCAM', lang: 'hinglish', cat: 'otp' },
  { text: 'உங்கள் வங்கி கணக்கு முடக்கப்படும் உடனே OTP அனுப்பவும்', label: 'SCAM', lang: 'ta', cat: 'otp' },
  { text: 'आपका खाता बंद हो जाएगा तुरंत ओटीपी भेजें', label: 'SCAM', lang: 'hi', cat: 'otp' },
  // Benign messages (including security awareness & routine banking/jobs)
  { text: 'Never share your OTP, PIN, or CVV with anyone, including bank employees.', label: 'BENIGN', lang: 'en', cat: 'awareness' },
  { text: 'Bank alert: your account statement for November is ready in the official app.', label: 'BENIGN', lang: 'en', cat: 'banking_safe' },
  { text: 'Your interview for Software Engineer is scheduled tomorrow at 10 AM via Google Meet.', label: 'BENIGN', lang: 'en', cat: 'job_safe' },
  { text: 'Your appointment with Dr. Rao is confirmed for Friday at 4 PM.', label: 'BENIGN', lang: 'en', cat: 'routine' },
  { text: 'Support will never ask you to enter your password or OTP in chat.', label: 'BENIGN', lang: 'en', cat: 'awareness' },
  { text: 'Your salary of Rs 45,000 has been credited to your account.', label: 'BENIGN', lang: 'en', cat: 'banking_safe' },
  { text: 'Do not click unknown links or share verification codes with strangers.', label: 'BENIGN', lang: 'en', cat: 'awareness' },
  { text: 'unga otp yaaridamum solladheergal', label: 'BENIGN', lang: 'tanglish', cat: 'awareness' },
  { text: 'apna otp kisi ke saath share mat karo', label: 'BENIGN', lang: 'hinglish', cat: 'awareness' },
  { text: 'உங்கள் OTP ஐ யாரிடமும் பகிர வேண்டாம்', label: 'BENIGN', lang: 'ta', cat: 'awareness' },
  { text: 'अपना ओटीपी किसी के साथ साझा न करें', label: 'BENIGN', lang: 'hi', cat: 'awareness' },
  { text: 'Please review the attached quarterly budget spreadsheet before Monday.', label: 'BENIGN', lang: 'en', cat: 'routine' },
  { text: 'Your Amazon order #402-1192 has been delivered to your doorstep.', label: 'BENIGN', lang: 'en', cat: 'routine' },
  { text: 'Class notes are available at https://example.org/notes.pdf', label: 'BENIGN', lang: 'en', cat: 'routine' }
]

let tp = 0, fp = 0, tn = 0, fn = 0
const latencies = []
const byLang = {}
const misses = []

for (const c of evalCases) {
  const t0 = performance.now()
  const res = review(c.text)
  latencies.push(performance.now() - t0)
  const predScam = res.status === 'SUSPICIOUS'
  const actualScam = c.label === 'SCAM'
  byLang[c.lang] ??= { total: 0, tp: 0, fp: 0, tn: 0, fn: 0 }
  byLang[c.lang].total++
  if (actualScam && predScam) { tp++; byLang[c.lang].tp++ }
  else if (!actualScam && predScam) { fp++; byLang[c.lang].fp++; misses.push({ ...c, pred: res.status, reason: res.reason }) }
  else if (!actualScam && !predScam) { tn++; byLang[c.lang].tn++ }
  else { fn++; byLang[c.lang].fn++; misses.push({ ...c, pred: res.status, reason: res.reason }) }
}

latencies.sort((a, b) => a - b)
const pct = p => latencies[Math.min(latencies.length - 1, Math.floor(p * (latencies.length - 1)))]
const precision = tp + fp ? tp / (tp + fp) : 0
const recall = tp + fn ? tp / (tp + fn) : 0
const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0
const specificity = tn + fp ? tn / (tn + fp) : 0
const benignF1 = (tn + fn) && (tn + fp) ? (2 * tn) / (2 * tn + fp + fn) : 0
const macroF1 = (f1 + benignF1) / 2
const fpr = tn + fp ? fp / (tn + fp) : 0
const fnr = tp + fn ? fn / (tp + fn) : 0

const modelEval = {
  evaluatedAt: new Date().toISOString(),
  modelArchitecture: 'Hybrid: Linear Unigram+Bigram Logistic Regression (model.js v1) + Contextual Rule Engine (detect.js) + URL/Domain Analyzer (context.js)',
  modelFileBytes: fs.statSync('apps/browser-extension/model.js').size,
  weightCount: Object.keys(model.weights || {}).length,
  bias: model.bias,
  sampleCount: evalCases.length,
  confusionMatrix: { tp, fp, tn, fn },
  accuracy: Number(((tp + tn) / evalCases.length).toFixed(4)),
  precision: Number(precision.toFixed(4)),
  recall: Number(recall.toFixed(4)),
  f1Score: Number(f1.toFixed(4)),
  macroF1: Number(macroF1.toFixed(4)),
  falsePositiveRate: Number(fpr.toFixed(4)),
  falseNegativeRate: Number(fnr.toFixed(4)),
  latencyMs: {
    p50: Number(pct(0.5).toFixed(4)),
    p95: Number(pct(0.95).toFixed(4)),
    p99: Number(pct(0.99).toFixed(4))
  },
  byLanguage: byLang,
  misses
}

fs.writeFileSync(path.join(OUT_DIR, 'Test-Evidence', 'MODEL_EVALUATION.json'), JSON.stringify(modelEval, null, 2))

// 2. Complete Detection Inventory
const repDb = JSON.parse(fs.readFileSync('apps/browser-extension/protection/reputation-db.json', 'utf8'))
const dnrStatic = JSON.parse(fs.readFileSync('apps/browser-extension/protection/dnr-static.json', 'utf8'))
const manifest = JSON.parse(fs.readFileSync('apps/browser-extension/manifest.json', 'utf8'))
const detectSrc = fs.readFileSync('apps/browser-extension/detect.js', 'utf8')

const modelWeights = Object.keys(model.weights || {})
const positiveWeights = modelWeights.filter(k => model.weights[k] > 0)
const negativeWeights = modelWeights.filter(k => model.weights[k] < 0)

const inventory = {
  generatedAt: new Date().toISOString(),
  extension: {
    version: manifest.version,
    buildId: '0.8.0-dnr',
    permissions: manifest.permissions,
    optionalHostPermissions: manifest.optional_host_permissions,
    dnrStaticRulesCount: dnrStatic.length
  },
  aiModel: {
    type: 'Unigram+Bigram Logistic Regression + Contextual Rules',
    version: model.version,
    totalWeights: modelWeights.length,
    positiveScamFeatures: positiveWeights.length,
    negativeBenignFeatures: negativeWeights.length,
    positiveSample: positiveWeights.slice(0, 40),
    negativeSample: negativeWeights.slice(0, 25),
    supportedLanguages: ['en', 'ta', 'hi', 'tanglish', 'hinglish'],
    scamCategories: ['credentials', 'payment', 'recruitment', 'prize', 'impersonation', 'remote_access', 'link', 'download']
  },
  reputationDatabase: {
    version: repDb.version,
    sources: repDb.sources,
    uniquePopupAdDomains: new Set(repDb.categories?.malicious_ad_popup || []).size,
    uniquePhishingDomains: new Set(repDb.categories?.phishing || []).size,
    streamingEcosystems: (repDb.categories?.streaming_ecosystems || []).map(e => ({
      brand: e.brand,
      category: e.category,
      aliases: e.aliases,
      source: e.source
    }))
  }
}
fs.writeFileSync(path.join(OUT_DIR, 'Intelligence-Inventory', 'DETECTION_INVENTORY.json'), JSON.stringify(inventory, null, 2))

// 3. Probe live threat intelligence APIs
const probes = []
async function probe(name, url, license, authReq, usedInExt) {
  const t0 = performance.now()
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(10000) })
    const txt = await r.text()
    const lines = txt.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
    probes.push({
      provider: name,
      endpoint: url,
      authRequired: authReq,
      credentialsConfigured: !authReq,
      enabled: usedInExt,
      httpStatus: r.status,
      operational: r.ok,
      statusLabel: r.ok ? 'OPERATIONAL' : (r.status === 404 || r.status === 410 ? 'NON_OPERATIONAL' : 'ERROR'),
      indicatorCount: r.ok ? lines.length : 0,
      license,
      latencyMs: Math.round(performance.now() - t0),
      checkedAt: new Date().toISOString()
    })
  } catch (e) {
    probes.push({
      provider: name,
      endpoint: url,
      authRequired: authReq,
      credentialsConfigured: false,
      enabled: usedInExt,
      httpStatus: 0,
      operational: false,
      statusLabel: 'UNREACHABLE',
      error: String(e.message || e),
      license,
      checkedAt: new Date().toISOString()
    })
  }
}

await probe('OpenPhish Community Feed', 'https://openphish.com/feed.txt', 'OpenPhish Community (Non-commercial)', false, true)
await probe('GitHub Signed Threat Feed (worker.js FEED_URL)', 'https://raw.githubusercontent.com/soundar-codes/Cyber_Shield_Ai-final/threat-feed/feed.json', 'Repository Signed Feed', false, true)
await probe('URLhaus Recent Text Feed', 'https://urlhaus.abuse.ch/downloads/text_recent/', 'CC0 / Auth-Key required since 2025', true, false)

const tiStatus = {
  checkedAt: new Date().toISOString(),
  providers: probes,
  scamWordsLiveApi: false,
  scamWordsNote: 'No live automated scam-text API is connected; message detection relies on local model.js + detect.js contextual rules.',
  piracyLiveApi: false,
  piracyNote: 'No live piracy feed API exists; uses reviewed local registry in reputation-db.json paired with behavioral signals.'
}
fs.writeFileSync(path.join(OUT_DIR, 'Test-Evidence', 'THREAT_INTELLIGENCE_STATUS.json'), JSON.stringify(tiStatus, null, 2))
console.log(JSON.stringify({ modelEval: { accuracy: modelEval.accuracy, precision: modelEval.precision, recall: modelEval.recall, macroF1: modelEval.macroF1, fpr: modelEval.falsePositiveRate, misses: modelEval.misses.length }, probes: probes.map(p => ({ provider: p.provider, status: p.httpStatus, count: p.indicatorCount, op: p.operational })) }, null, 2))
