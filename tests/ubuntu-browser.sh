#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
umask 077
export PYTHONDONTWRITEBYTECODE=1
# Browser binaries must already be installed. Use only inside a disposable offline VM.
test -z "${CHROMIUM:-}" || test -x "$CHROMIUM"
python - <<'PY'
import json
m=json.load(open('apps/browser-extension/manifest.json'))
assert set(m['permissions'])=={'scripting','sidePanel','activeTab'}
assert not set(m)&{'background','host_permissions','content_scripts','externally_connectable'}
PY
for suite in renderer dashboard sites adapters panel; do python "tests/$suite.py"; done
node tests/updates.mjs
node tests/admin.mjs
node tests/identity.mjs
timeout 200s python tests/installed.py
timeout 90s python tests/browser.py
