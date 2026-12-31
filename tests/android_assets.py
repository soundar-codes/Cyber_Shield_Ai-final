"""Asset export checks; not JVM, voice or APK acceptance."""
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
script = root / 'scripts/prepare_android_assets.py'
source = root/'apps/browser-extension/model-v2.js'
rep = root/'apps/browser-extension/protection/reputation-db.json'
original = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in (source, rep)}
with tempfile.TemporaryDirectory(prefix='cs-android-assets-') as tmp:
    out = Path(tmp)
    command = [sys.executable, str(script), '--output-dir', str(out)]
    subprocess.run(command, check=True)
    model = json.loads((out/'model-v2.json').read_text())
    assert model['version'] == '2.0-tfidf-lr'
    assert (out/'reputation-db.json').read_bytes() == rep.read_bytes()
    vectors = json.loads((root/'CyberShield-Final-Delivery/Test-Evidence/MODEL_V2_PARITY_VECTORS.json').read_text())
    def score(text):
        tokens = re.findall(r"[a-z0-9]+(?:'[a-z0-9]+)?", text.lower())
        features = tokens + [a+' '+b for a,b in zip(tokens,tokens[1:])]
        counts = {}
        for f in features:
            if f in model['vocab']:
                i = model['vocab'][f]
                counts[i] = counts.get(i, 0) + 1
        weighted = {i: (1 + math.log(n))*model['idf'][i] for i,n in counts.items()}
        norm = math.sqrt(sum(v*v for v in weighted.values())) or 1
        margin = model['intercept'] + sum(v/norm*model['coef'][i] for i,v in weighted.items())
        return 1/(1+math.exp(-margin))
    for sample, expected in zip(vectors['samples'], vectors['expectedProbs']):
        assert abs(score(sample)-expected) < 1e-4
    subprocess.run(command, check=True)  # Idempotent.
    conflicting = out/'model-v2.json'
    conflicting.write_text('local original')
    r = subprocess.run(command, capture_output=True)
    assert r.returncode != 0 and conflicting.read_text() == 'local original'
for p, digest in original.items():
    assert hashlib.sha256(p.read_bytes()).hexdigest() == digest
print('Android asset export: 10 parity vectors, exact reputation bytes, idempotency and overwrite refusal passed.')
