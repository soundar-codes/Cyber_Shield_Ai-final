#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
git diff --check f100e5392eb3af82350801c909f4b43307f3dc90 HEAD
for f in apps/browser-extension/*.js infra/serverless/*.js packages/threat-intelligence/*.js; do node --check "$f"; done
node tests/legacy.mjs >/dev/null
node tests/local.mjs
python tests/build_auto.py --check
node tests/worker.mjs
node tests/english.mjs
node tests/hard-negatives.mjs
node tests/locales.mjs
node tests/url.mjs
node tests/updates.mjs
node tests/admin.mjs
node tests/identity.mjs
python tests/data_gate.py
python tests/intake.py
python tests/approval.py
python tests/android.py
python ml/pilot.py
git diff --exit-code -- apps/browser-extension/model.js tests/golden.json
python apps/admin-dashboard/report.py
python - <<'PY'
from pathlib import Path
import subprocess,json
assert not Path('extension/manifest.json').exists()
assert json.load(open('firebase.json'))['hosting']['public']=='public'
assert json.load(open('vercel.json'))['outputDirectory']=='public'
assert 'if true' not in Path('firestore.rules').read_text()
r=subprocess.run(['python','security/release.py'],capture_output=True,text=True)
assert r.returncode==1 and r.stderr.startswith('BLOCKED:')
print(r.stderr.strip())
PY
