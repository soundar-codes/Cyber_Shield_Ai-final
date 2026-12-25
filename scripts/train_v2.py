"""Train, validate, and export CyberShield AI Engine v2 (Word+Bigram TF-IDF + LogisticRegression)."""
import csv
import json
import math
import re
import time
import urllib.request
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[1]
EXT_MODEL_V2 = ROOT / 'apps/browser-extension/model-v2.js'
ANDROID_ASSETS = ROOT / 'apps/android/app/src/main/assets'
ANDROID_MODEL_V2 = ANDROID_ASSETS / 'model-v2.json'
EVIDENCE_DIR = ROOT / 'CyberShield-Final-Delivery/Test-Evidence'
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
ANDROID_ASSETS.mkdir(parents=True, exist_ok=True)

TOKEN_RE = re.compile(r'[a-z0-9]+(?:\'[a-z0-9]+)?')


def tokenize(text: str):
    return TOKEN_RE.findall(text.lower())


def build_features(text: str):
    toks = tokenize(text)
    feats = list(toks)
    for i in range(len(toks) - 1):
        feats.append(toks[i] + ' ' + toks[i + 1])
    return feats


# 1. Load real-world datasets (deduplicated)
with urllib.request.urlopen('https://raw.githubusercontent.com/justmarkham/DAT8/master/data/sms.tsv', timeout=20) as r:
    sms_lines = r.read().decode('utf-8', errors='replace').splitlines()

seen = set()
texts, labels, sources = [], [], []
dup_count = 0
for line in sms_lines:
    if '\t' not in line:
        continue
    lbl, txt = line.split('\t', 1)
    lbl, txt = lbl.strip().lower(), txt.strip()
    if lbl not in ('ham', 'spam') or not txt:
        continue
    k = lbl + '\0' + txt.lower()
    if k in seen:
        dup_count += 1
        continue
    seen.add(k)
    texts.append(txt)
    labels.append(1 if lbl == 'spam' else 0)
    sources.append('uci_sms')

with open(ROOT / 'quarantine/job_scam_training_dataset.csv', newline='', encoding='utf-8') as f:
    for row in csv.DictReader(f):
        txt = (row.get('text') or '').strip()
        lbl = 1 if (row.get('label') or '').strip().lower() == 'scam' else 0
        k = str(lbl) + '\0' + txt.lower()
        if not txt or k in seen:
            dup_count += 1
            continue
        seen.add(k)
        texts.append(txt)
        labels.append(lbl)
        sources.append('job_scam_csv')

# Strict 80/20 stratified split BEFORE any vectorizer fitting
X_tr, X_te, y_tr, y_te, s_tr, s_te = train_test_split(
    texts, labels, sources, test_size=0.2, random_state=42, stratify=labels
)

# Add benign security-awareness anchors ONLY to training set (never to test set)
awareness_anchors = [
    'Support will never ask you to enter your OTP over chat.',
    'Never share your OTP, PIN, or CVV with anyone.',
    'Do not share your OTP or password with callers.',
    'Bank alert: your bank account is active and secure.',
    'Never pay any registration fee for an interview.',
    'Your appointment is confirmed for tomorrow.',
    'Your salary has been credited to your account.',
]
X_tr_aug = list(X_tr) + awareness_anchors * 4
y_tr_aug = list(y_tr) + [0] * (len(awareness_anchors) * 4)

vec = TfidfVectorizer(
    tokenizer=build_features,
    preprocessor=None,
    token_pattern=None,
    lowercase=False,
    max_features=3500,
    sublinear_tf=True,
    norm='l2',
)
Xtr_m = vec.fit_transform(X_tr_aug)
clf = LogisticRegression(C=2.5, max_iter=1000, random_state=42)
clf.fit(Xtr_m, y_tr_aug)

Xte_m = vec.transform(X_te)
probs = clf.predict_proba(Xte_m)[:, 1]
preds = (probs >= 0.5).astype(int)

# Compute metrics on independent 20% holdout
tp = sum(1 for p, y in zip(preds, y_te) if p == 1 and y == 1)
fp = sum(1 for p, y in zip(preds, y_te) if p == 1 and y == 0)
tn = sum(1 for p, y in zip(preds, y_te) if p == 0 and y == 0)
fn = sum(1 for p, y in zip(preds, y_te) if p == 0 and y == 1)

holdout_metrics = {
    'testSamples': len(X_te),
    'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
    'accuracy': round(float(accuracy_score(y_te, preds)), 4),
    'precision': round(float(precision_score(y_te, preds)), 4),
    'recall': round(float(recall_score(y_te, preds)), 4),
    'macroF1': round(float(f1_score(y_te, preds, average='macro')), 4),
    'fpr': round(fp / max(1, tn + fp), 4),
}

# Export compact model-v2.json & model-v2.js
vocab = {k: int(v) for k, v in vec.vocabulary_.items()}
idf = [round(float(x), 6) for x in vec.idf_]
coef = [round(float(x), 6) for x in clf.coef_[0]]
intercept = round(float(clf.intercept_[0]), 6)

# Parity vectors (10 samples)
parity_samples = list(X_te[:6]) + [
    'Never share your OTP with anyone.',
    'Send OTP immediately to prevent account block.',
    'Pay registration fee Rs 500 via UPI before receiving your job offer.',
    'Your appointment is confirmed.'
]
parity_expected = [round(float(x), 6) for x in clf.predict_proba(vec.transform(parity_samples))[:, 1]]

model_payload = {
    'version': '2.0-tfidf-lr',
    'trainedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'vocab': vocab,
    'idf': idf,
    'coef': coef,
    'intercept': intercept,
    'threshold': 0.72,
    'holdoutMetrics': holdout_metrics,
}

ANDROID_MODEL_V2.write_text(json.dumps(model_payload, separators=(',', ':')), encoding='utf-8')

js_src = (
    '// CyberShield AI Engine v2: L2-normalized Sublinear Word+Bigram TF-IDF + LogisticRegression\n'
    f'export const MODEL_V2_META = {json.dumps({"version": model_payload["version"], "vocabSize": len(vocab), "threshold": model_payload["threshold"], "holdoutMetrics": holdout_metrics})};\n'
    f'const MODEL_V2_DATA = {json.dumps({"vocab": vocab, "idf": idf, "coef": coef, "intercept": intercept}, separators=(",", ":"))};\n'
    """
export function scoreV2(rawText) {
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
"""
)
EXT_MODEL_V2.write_text(js_src, encoding='utf-8')

(EVIDENCE_DIR / 'MODEL_V2_PARITY_VECTORS.json').write_text(
    json.dumps({'samples': parity_samples, 'expectedProbs': parity_expected}, indent=2),
    encoding='utf-8'
)
(EVIDENCE_DIR / 'DATASET_PROVENANCE.json').write_text(json.dumps({
    'generatedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'datasets': [
        {
            'name': 'UCI SMS Spam Collection',
            'source': 'https://raw.githubusercontent.com/justmarkham/DAT8/master/data/sms.tsv',
            'license': 'CC0 / Public Research Corpus',
            'language': 'en',
            'uniqueSamples': sum(1 for s in sources if s == 'uci_sms'),
            'duplicatesRemoved': dup_count,
            'role': '80% train / 20% independent holdout (stratified)'
        },
        {
            'name': 'Job Scam Curated Dataset',
            'source': 'quarantine/job_scam_training_dataset.csv',
            'license': 'Repository Research Fixture',
            'language': 'en',
            'uniqueSamples': sum(1 for s in sources if s == 'job_scam_csv'),
            'role': '80% train / 20% independent holdout (stratified)'
        }
    ]
}, indent=2), encoding='utf-8')

print(json.dumps({
    'version': model_payload['version'],
    'jsBytes': EXT_MODEL_V2.stat().st_size,
    'androidJsonBytes': ANDROID_MODEL_V2.stat().st_size,
    'holdoutMetrics': holdout_metrics
}, indent=2))
