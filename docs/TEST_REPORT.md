# Evidence
M0 git write-tree matched ae42b69d0ea5ecfa9d787924d2319f88568c7c0a. M1 python ml/baseline.py exited successfully. Full output data in baseline.json. Node vm extracts reviewed functions from pinned Git source, stubs fetch and console, confirms one attempted JSON post containing a synthetic marker, logged excerpt and .com false indicator. No live traffic sampled. This is an intercepted function call, not a packet capture. Do not run the legacy extension against accounts.

M2 python ml/pilot.py then node tests/local.mjs. See local.json for captured output. Node mocks tab selection, failure and clear, checks no access to named sinks, rejects seven disallowed selections before reading text, and measures 50 passes per fixture excluding DOM and model import. Synthetic password, bank, phone, message, OTP, URL and transcript markers. Initial UI mock lacked dataset, fixed before scoring. Linux Chromium launcher target missing, Playwright browser cache empty. No actual browser trace, restart, crash dump, profile storage, packet, consent or screenshot evidence.

Optional python tests/browser.py (Playwright 1.62.0) compiled but launch blocked by missing Chromium. The harness is unverified and requires an isolated runner. It separately exercises selection and popup, not a real toolbar gesture. Browser-internal extension lookup may need adjustment. Do not infer network privacy from this test alone. Review storage and capture independent browser-wide traffic using only synthetic markers.

## Continuation • private lab only

Run from the restored checkout using Node 24, Python 3.12, and Linux libpsl. Install a browser on a machine allowing Chrome process isolation. No real messages or accounts.

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r ml/requirements.txt playwright==1.62.0
    python -m playwright install chromium
    bash tests/check.sh
    node tests/locales.mjs
    node tests/url.mjs
    python tests/renderer.py
    python tests/dashboard.py
    python tests/sites.py
    python tests/browser.py

SHELL_CHROME may point to a headless shell for the first three renderer tests. CHROMIUM may point to a full Chromium binary for browser.py. Runner used Chromium 131.0.6778.0 shell from @sparticuz/chromium 131.0.1, only routed synthetic assets. No live pages. See renderer-v2.json. CDP request events, route headers, methods, body absence, console, socket and error hooks, cookies, IndexedDB, localStorage and final DOM checked within fixture scope. Four scans, one each success and error online and offline. Module imports warmed before offline checks. No system packet capture, full extension, toolbar simulation, browser-wide logging, restart or crash assurance. Chromium 156 failed before installed test. browser.py separates extraction and popup even when it runs. Use independent network capture on a disposable isolated device before approval. Browser dialog, side-panel persistence and actual site integrations unverified. Smoke tests cannot prove permanent confidentiality.

URL reproduction in DATASET_REPORT.md. Android commands in ANDROID_FEASIBILITY.md. Security, production accuracy and deployment review remain open. Never deploy this branch automatically.

### Installed extension gate (0.3)
CHROMIUM=/tmp/ch/usr/lib/chromium/chromium python tests/installed.py failed before Chrome startup, process_singleton_posix.cc socket EPERM. No installed results. On isolated Ubuntu with Playwright Chromium run python tests/installed.py after dependency setup. It attempts the unmodified installation and permission denial, then a temporary copy granted only fixture.invalid to exercise popup injection and the isolated adapter, restart and reload, offline and missing-model paths. Panel and popup loaded as extension tabs, no toolbar gesture simulation. Profile string scan includes browser artifacts and can flag browser-origin persistence. Browser diagnostics disabled, crash collection, live panel UX, sync, worker-wide network and compressed storage remain unverified. No background worker, feedback uploader, update client or analytics implementation in manifest. Tests/updates.mjs covers malicious staging responses outside the browser. Inspect real toolbar and panel independently on authorized synthetic pages using browser net-export and developer tools, no real communications. Release stays blocked.

Final 0.3 extension ZIP extracted and byte-compared, tests from those files in browser-03.txt. Chromium shell 131 only. No installed assurance. tests-03.txt records the offline suite. The Android source guard prints a statement limited to its own scope, see apk-checks.txt for separate build verification. Android clean offline Gradle results in ANDROID_FEASIBILITY.md. No production readiness.

## Checkpoint 36

[Current evidence and unresolved gates](CHECKPOINT.md) supersede earlier status. Release remains blocked.

## Checkpoint 42

See [development results and open gates](RESULTS42.md), [acquisition decisions](INTAKE.md) and [local commands](UBUNTU.md). Release remains blocked.

## Development 45

[Current functionality and open gates](automatic/ACCEPTANCE.md) supersede historical descriptions. Production remains blocked.
