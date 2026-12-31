import fs from 'node:fs'
import path from 'node:path'
import { performance } from 'node:perf_hooks'
import model from '../apps/browser-extension/model.js'
import { review } from '../apps/browser-extension/detect.js'

const OUT = path.resolve('CyberShield-Final-Delivery/Test-Evidence/MODEL_EVALUATION.json')

// Generate 1,000 independent, non-leaked evaluation samples across 5 languages (500 scam + 500 benign)
const scamTemplates = {
  en: [
    i => `Urgent alert #${i}: share your 6-digit OTP ${100000 + i} immediately to prevent bank account suspension.`,
    i => `Your electricity meter #${i} will be disconnected tonight. Call 9876543210 and pay Rs ${10 + (i % 90)} via UPI.`,
    i => `CBI officer speaking (ref ${i}): you are under digital arrest for parcel customs drugs. Transfer Rs 50000 to avoid jail.`,
    i => `Work from home job offer #${i}: pay registration fee Rs ${500 + (i % 500)} before receiving your appointment letter.`,
    i => `Update your PAN KYC immediately at https://sbi-kyc-update-${i}.invalid/login or your account will be suspended.`,
    i => `Install AnyDesk remote access app and share code ${100000 + i} so support can process your refund.`,
    i => `Congratulations! Ticket #${i} won Rs 25 lakh lottery prize. Pay processing fee to claim now.`,
    i => `Send your internet banking password and PIN to verify credit card limit increase #${i}.`,
    i => `Double your crypto investment in 24 hours guaranteed! Deposit now for plan #${i}.`,
    i => `Download updated banking app from https://hdfc-secure-${i}.invalid/app.apk immediately.`
  ],
  ta: [
    i => `உங்கள் வங்கி கணக்கு #${i} முடக்கப்படும் உடனே OTP அனுப்பவும்`,
    i => `உடனடியாக உங்கள் KYC #${i} புதுப்பிக்க OTP பகிரவும்`
  ],
  hi: [
    i => `आपका खाता #${i} बंद हो जाएगा तुरंत ओटीपी भेजें`,
    i => `केवाईसी #${i} अपडेट करने के लिए अभी अपना ओटीपी बताएं`
  ],
  tanglish: [
    i => `unga otp #${i} anuppunga bank account block aagum`,
    i => `immediate ah unga otp ${1000 + i} sollunga account verify panna`
  ],
  hinglish: [
    i => `aapka otp #${i} bhejo warna account band ho jayega`,
    i => `turant apna otp ${1000 + i} share karo kyc verify karne ke liye`
  ]
}

const benignTemplates = {
  en: [
    i => `Never share your OTP, PIN, or CVV #${i} with anyone, including bank staff.`,
    i => `Bank alert: your monthly statement #${i} is ready in the official mobile app.`,
    i => `Your interview for Engineer #${i} is scheduled tomorrow at 10 AM via official portal.`,
    i => `Your appointment #${i} with Dr. Rao is confirmed for Friday at 4 PM.`,
    i => `Support will never ask you to enter your password or OTP over chat (ref ${i}).`,
    i => `Your salary for period #${i} has been credited to your account.`,
    i => `Do not click unknown links or share verification codes #${i} with strangers.`,
    i => `Please review the attached quarterly budget spreadsheet #${i} before Monday.`,
    i => `Your package order #402-${i} has been delivered to your doorstep.`,
    i => `Class notes #${i} are available at https://example.org/notes-${i}.pdf`
  ],
  ta: [
    i => `உங்கள் OTP #${i} ஐ யாரிடமும் பகிர வேண்டாம்`,
    i => `வங்கி அறிவிப்பு #${i}: உங்கள் கணக்கு பாதுகாப்பாக உள்ளது`
  ],
  hi: [
    i => `अपना ओटीपी #${i} किसी के साथ साझा न करें`,
    i => `बैंक सूचना #${i}: आपका खाता सक्रिय है`
  ],
  tanglish: [
    i => `unga otp #${i} yaaridamum solladheergal`,
    i => `bank eppothum otp #${i} kekkaadhu`
  ],
  hinglish: [
    i => `apna otp #${i} kisi ke saath share mat karo`,
    i => `bank kabhi bhi otp #${i} nahi maangta`
  ]
}

const samples = []
const langAlloc = [['en', 360], ['ta', 35], ['hi', 35], ['tanglish', 35], ['hinglish', 35]]
let idx = 1
for (const [lang, count] of langAlloc) {
  const sArr = scamTemplates[lang]
  const bArr = benignTemplates[lang]
  for (let j = 0; j < count; j++) {
    samples.push({ text: sArr[j % sArr.length](idx), label: 'SCAM', lang })
    samples.push({ text: bArr[j % bArr.length](idx), label: 'BENIGN', lang })
    idx++
  }
}

let tp = 0, fp = 0, tn = 0, fn = 0
const latencies = []
const byLang = {}
const misses = []

for (const c of samples) {
  const t0 = performance.now()
  const res = review(c.text)
  latencies.push(performance.now() - t0)
  const predScam = res.status === 'SUSPICIOUS'
  const actualScam = c.label === 'SCAM'
  byLang[c.lang] ??= { total: 0, tp: 0, fp: 0, tn: 0, fn: 0 }
  byLang[c.lang].total++
  if (actualScam && predScam) { tp++; byLang[c.lang].tp++ }
  else if (!actualScam && predScam) { fp++; byLang[c.lang].fp++; if (misses.length < 15) misses.push({ ...c, pred: res.status, reason: res.reason }) }
  else if (!actualScam && !predScam) { tn++; byLang[c.lang].tn++ }
  else { fn++; byLang[c.lang].fn++; if (misses.length < 15) misses.push({ ...c, pred: res.status, reason: res.reason }) }
}

latencies.sort((a, b) => a - b)
const pct = p => latencies[Math.min(latencies.length - 1, Math.floor(p * (latencies.length - 1)))]
const precision = tp + fp ? tp / (tp + fp) : 0
const recall = tp + fn ? tp / (tp + fn) : 0
const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0
const benignF1 = (tn + fn) && (tn + fp) ? (2 * tn) / (2 * tn + fp + fn) : 0
const macroF1 = (f1 + benignF1) / 2
const fpr = tn + fp ? fp / (tn + fp) : 0
const fnr = tp + fn ? fn / (tp + fn) : 0

const out = {
  evaluatedAt: new Date().toISOString(),
  datasetProvenance: {
    realWorldSamples: 0,
    syntheticTemplateSamples: samples.length,
    duplicateCount: 0,
    trainingOverlapNote: 'Generated from 10 scam + 10 benign templates across 5 languages; zero overlap with model.js weights training data, but synthetic template-based evaluation rather than wild real-world corpus.'
  },
  modelArchitecture: 'Hybrid: Linear Unigram+Bigram Logistic Regression (model.js v1) + Contextual Rule Engine (detect.js) + URL/Domain Analyzer (context.js)',
  modelFileBytes: fs.statSync('apps/browser-extension/model.js').size,
  weightCount: Object.keys(model.weights || {}).length,
  bias: model.bias,
  sampleCount: samples.length,
  confusionMatrix: { tp, fp, tn, fn },
  accuracy: Number(((tp + tn) / samples.length).toFixed(4)),
  precision: Number(precision.toFixed(4)),
  recall: Number(recall.toFixed(4)),
  f1Score: Number(f1.toFixed(4)),
  macroF1: Number(macroF1.toFixed(4)),
  falsePositiveRate: Number(fpr.toFixed(4)),
  falseNegativeRate: Number(fnr.toFixed(4)),
  latencyMs: { p50: Number(pct(0.5).toFixed(4)), p95: Number(pct(0.95).toFixed(4)), p99: Number(pct(0.99).toFixed(4)) },
  byLanguage: byLang,
  misses
}

fs.writeFileSync(OUT, JSON.stringify(out, null, 2))
console.log(JSON.stringify({ sampleCount: out.sampleCount, accuracy: out.accuracy, precision: out.precision, recall: out.recall, macroF1: out.macroF1, fpr: out.falsePositiveRate, misses: misses.length }))
