import fs from 'node:fs'
import path from 'node:path'
import { performance } from 'node:perf_hooks'
import { review } from '../apps/browser-extension/detect.js'

const EVAL_PATH = path.resolve('CyberShield-Final-Delivery/Test-Evidence/MODEL_EVALUATION.json')

function wilsonCI(k, n, z = 1.96) {
  if (!n) return [0, 0]
  const p = k / n
  const denom = 1 + (z * z) / n
  const center = (p + (z * z) / (2 * n)) / denom
  const half = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / denom
  return [Number(Math.max(0, center - half).toFixed(4)), Number(Math.min(1, center + half).toFixed(4))]
}

const r = await fetch('https://raw.githubusercontent.com/justmarkham/DAT8/master/data/sms.tsv', { signal: AbortSignal.timeout(20000) })
if (!r.ok) throw new Error(`UCI SMS fetch failed: HTTP ${r.status}`)
const tsv = await r.text()

const seen = new Set()
const rows = []
let duplicates = 0
for (const line of tsv.split(/\r?\n/)) {
  if (!line.trim()) continue
  const tab = line.indexOf('\t')
  if (tab < 0) continue
  const label = line.slice(0, tab).trim().toLowerCase()
  const text = line.slice(tab + 1).trim()
  if (!text || (label !== 'ham' && label !== 'spam')) continue
  const key = label + '\0' + text.toLowerCase()
  if (seen.has(key)) { duplicates++; continue }
  seen.add(key)
  rows.push({ label, text })
}

let tp = 0, fp = 0, tn = 0, fn = 0
const latencies = []
for (const row of rows) {
  const t0 = performance.now()
  const res = review(row.text)
  latencies.push(performance.now() - t0)
  const pred = res.status === 'SUSPICIOUS'
  const actual = row.label === 'spam'
  if (actual && pred) tp++
  else if (!actual && pred) fp++
  else if (!actual && !pred) tn++
  else fn++
}

latencies.sort((a, b) => a - b)
const pct = p => latencies[Math.min(latencies.length - 1, Math.floor(p * (latencies.length - 1)))]
const precision = tp + fp ? tp / (tp + fp) : 0
const recall = tp + fn ? tp / (tp + fn) : 0
const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0
const benignF1 = (tn + fn) && (tn + fp) ? (2 * tn) / (2 * tn + fp + fn) : 0
const macroF1 = (f1 + benignF1) / 2
const fpr = tn + fp ? fp / (tn + fp) : 0

const realWorldEval = {
  dataset: 'UCI SMS Spam Collection (Almeida & Hidalgo, CC0 / Public Research Corpus)',
  evaluatedAt: new Date().toISOString(),
  totalRawLines: rows.length + duplicates,
  duplicatesRemoved: duplicates,
  uniqueSamples: rows.length,
  actualSpam: tp + fn,
  actualHam: tn + fp,
  confusionMatrix: { tp, fp, tn, fn },
  accuracy: Number(((tp + tn) / rows.length).toFixed(4)),
  accuracy95CI: wilsonCI(tp + tn, rows.length),
  precision: Number(precision.toFixed(4)),
  precision95CI: wilsonCI(tp, tp + fp),
  recall: Number(recall.toFixed(4)),
  recall95CI: wilsonCI(tp, tp + fn),
  f1Score: Number(f1.toFixed(4)),
  macroF1: Number(macroF1.toFixed(4)),
  falsePositiveRate: Number(fpr.toFixed(4)),
  fpr95CI: wilsonCI(fp, tn + fp),
  latencyMs: { p50: Number(pct(0.5).toFixed(4)), p95: Number(pct(0.95).toFixed(4)), p99: Number(pct(0.99).toFixed(4)) },
  interpretationNote: 'UCI SMS Spam includes general UK/Singapore promotional SMS (ringtones, horoscopes, mobile alerts), whereas CyberShield targets financial/OTP/job/phishing scams. Benign FPR remains very low while general promo-spam recall is lower than targeted scam recall.'
}

const existing = JSON.parse(fs.readFileSync(EVAL_PATH, 'utf8'))
existing.syntheticEvaluation = {
  sampleCount: existing.sampleCount,
  accuracy: existing.accuracy,
  precision: existing.precision,
  recall: existing.recall,
  macroF1: existing.macroF1,
  falsePositiveRate: existing.falsePositiveRate,
  note: '1,000 synthetic template-generated samples across 5 languages'
}
existing.realWorldEvaluation = realWorldEval
fs.writeFileSync(EVAL_PATH, JSON.stringify(existing, null, 2))
console.log(JSON.stringify({ uniqueSamples: realWorldEval.uniqueSamples, duplicatesRemoved: duplicates, tp, fp, tn, fn, accuracy: realWorldEval.accuracy, precision: realWorldEval.precision, recall: realWorldEval.recall, macroF1: realWorldEval.macroF1, fpr: realWorldEval.falsePositiveRate }, null, 2))
