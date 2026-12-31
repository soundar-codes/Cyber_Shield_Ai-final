#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-$(command -v python || (test -x .venv/bin/python && echo .venv/bin/python) || command -v python3)}"
git diff --check f100e5392eb3af82350801c909f4b43307f3dc90 HEAD
for f in apps/browser-extension/*.js infra/serverless/*.js packages/threat-intelligence/*.js; do node --check "$f"; done
node tests/legacy.mjs >/dev/null
node tests/local.mjs
"$PYTHON" tests/build_auto.py --check
node tests/worker.mjs
node tests/english.mjs
node tests/hard-negatives.mjs
node tests/locales.mjs
node tests/url.mjs
node tests/updates.mjs
node tests/admin.mjs
node tests/identity.mjs
"$PYTHON" tests/data_gate.py
"$PYTHON" tests/intake.py
"$PYTHON" tests/approval.py
"$PYTHON" tests/android.py
"$PYTHON" tests/android_assets.py
"$PYTHON" tests/model_repro.py
git diff --exit-code -- apps/browser-extension/model.js tests/golden.json
"$PYTHON" apps/admin-dashboard/report.py
"$PYTHON" - <<'PY'
from pathlib import Path
import subprocess,json,sys
assert not Path('extension/manifest.json').exists()
assert json.load(open('firebase.json'))['hosting']['public']=='public'
assert json.load(open('vercel.json'))['outputDirectory']=='public'
assert 'if true' not in Path('firestore.rules').read_text()
r=subprocess.run([sys.executable,'security/release.py'],capture_output=True,text=True)
assert r.returncode==1 and r.stderr.startswith('BLOCKED:')
print(r.stderr.strip())
PY
