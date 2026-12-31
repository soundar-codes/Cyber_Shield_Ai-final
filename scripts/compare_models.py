"""Benchmark lightweight sklearn classifiers on deduplicated UCI SMS + job_scam_training_dataset.csv."""
import csv
import json
import time
import urllib.request
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'CyberShield-Final-Delivery/Test-Evidence/MODEL_COMPARISON.json'

# Load UCI SMS Spam Collection (deduplicated)
with urllib.request.urlopen('https://raw.githubusercontent.com/justmarkham/DAT8/master/data/sms.tsv', timeout=20) as r:
    lines = r.read().decode('utf-8', errors='replace').splitlines()

seen = set()
texts, labels = [], []
for line in lines:
    if '\t' not in line:
        continue
    lbl, txt = line.split('\t', 1)
    lbl = lbl.strip().lower()
    txt = txt.strip()
    if lbl not in ('ham', 'spam') or not txt:
        continue
    key = lbl + '\0' + txt.lower()
    if key in seen:
        continue
    seen.add(key)
    texts.append(txt)
    labels.append(1 if lbl == 'spam' else 0)

# Load quarantine/job_scam_training_dataset.csv (deduplicated)
with open(ROOT / 'quarantine/job_scam_training_dataset.csv', newline='', encoding='utf-8') as f:
    for row in csv.DictReader(f):
        txt = (row.get('text') or '').strip()
        lbl = 1 if (row.get('label') or '').strip().lower() == 'scam' else 0
        key = str(lbl) + '\0' + txt.lower()
        if txt and key not in seen:
            seen.add(key)
            texts.append(txt)
            labels.append(lbl)

X_tr, X_te, y_tr, y_te = train_test_split(texts, labels, test_size=0.2, random_state=42, stratify=labels)

configs = [
    ('Word TF-IDF (1,2) + LogisticRegression', TfidfVectorizer(ngram_range=(1, 2), max_features=8000), LogisticRegression(max_iter=1000)),
    ('Char TF-IDF (3,5) + LogisticRegression', TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5), max_features=12000), LogisticRegression(max_iter=1000)),
    ('Word TF-IDF (1,2) + LinearSVC', TfidfVectorizer(ngram_range=(1, 2), max_features=8000), LinearSVC()),
]

results = []
for name, vec, clf in configs:
    t0 = time.perf_counter()
    Xtr_v = vec.fit_transform(X_tr)
    clf.fit(Xtr_v, y_tr)
    Xte_v = vec.transform(X_te)
    t_inf0 = time.perf_counter()
    preds = clf.predict(Xte_v)
    inf_ms = ((time.perf_counter() - t_inf0) * 1000) / len(X_te)
    results.append({
        'model': name,
        'trainSamples': len(X_tr),
        'testSamples': len(X_te),
        'accuracy': round(float(accuracy_score(y_te, preds)), 4),
        'precision': round(float(precision_score(y_te, preds)), 4),
        'recall': round(float(recall_score(y_te, preds)), 4),
        'macroF1': round(float(f1_score(y_te, preds, average='macro')), 4),
        'avgInferenceMsPerSample': round(inf_ms, 4),
        'vocabSize': len(vec.vocabulary_),
    })

OUT.write_text(json.dumps({'evaluatedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'totalUniqueSamples': len(texts), 'models': results}, indent=2))
print(json.dumps(results, indent=2))
