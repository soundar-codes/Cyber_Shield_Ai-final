# Browser Extension Engineering Handoff (`HANDOFF_BROWSER.md`)

**Branch:** `feat/browser-realtime-reliability`
**Owner:** Browser Extension Engineering (coordinating with Astra on ML & Threat Intelligence)
**Updated:** 2026-12-24

## 1. Root Causes Fixed for Real WhatsApp Web Reliability

1. **TreeWalker Starvation on Large SPAs (`apps/browser-extension/adapters.js`):**
   - `MutationObserver` previously reset `old.walker` to `document.body` on every sidebar mutation (typing indicators, contact timestamps), causing 320-node walks to restart repeatedly before reaching `#main`.
   - **Fix:** Replaced `TreeWalker` sidebar traversal with native `scope.querySelectorAll(selector)` scoped to `#main` on `web.whatsapp.com` (falling back to `document.body`), skipping nested inline `SPAN`s that match the outer selector.
2. **Selector & Emoji `<img>` Gaps (`apps/browser-extension/adapters.js`):**
   - Expanded WhatsApp Web selector to `[data-pre-plain-text] span.selectable-text, [data-id] span.selectable-text, span.selectable-text.copyable-text, #main [role="row"] span[dir="auto"]`.
   - Allowed inline `img` (WhatsApp emoji `<img alt="...">`) and skipped whitespace-only text node rect checks so trailing spaces/newlines never abort message extraction.
3. **Widget Focus & Batch Flushing (`apps/browser-extension/adapters.js`, `monitor.js`):**
   - Narrowed `document.activeElement` scan-pause check to form/editor controls so focusing `[data-cs-badge]` no longer pauses detection.
   - `flush()` now immediately schedules `scheduleFlush()` (8 ms) when a 12-item batch or `dirty` state remains.
4. **Missing Detection Rules (`apps/browser-extension/detect.js`):**
   - Added urgent account-suspension/lock verification rule (`Your account will be suspended unless you verify now.`) and `receiv\w*` matching for recruitment fee fraud.

## 2. Measured Performance & Acceptance Results (Post-Final Edit)

- **WhatsApp Web Synthetic Acceptance (`ACCEPTANCE_PASS` in sandboxed Brave, 400-contact mutating sidebar):**
  - Initial scan after navigation: **264.0 ms** (target `< 500 ms`)
  - Conversation switching recovery (`#main` DOM replacement without `pushState`): **67.8 ms** (target `< 500 ms`)
  - Incremental scan latency: **1.3 ms** (`p95 15.6 ms`)
  - Mandatory test sentences: **5/5** scam sentences detected, **2/2** safe sentences ignored, **0** runtime errors.
- **Scale Latency (`performance.now()` in sandboxed Chrome 159, 10 insertions per workload):**
  - `n = 10`: p50 `29.60 ms`, p95 `36.86 ms`, p99 `47.40 ms`
  - `n = 100`: p50 `27.57 ms`, p95 `48.11 ms`, p99 `55.07 ms`
  - `n = 500`: p50 `42.93 ms`, p95 `70.76 ms`, p99 `70.81 ms`
  - `n = 1,000`: p50 `51.71 ms`, p95 `73.11 ms`, p99 `87.69 ms`
- **Note on Live Authenticated WhatsApp Web:** No live personal WhatsApp account was connected in this headless sandbox; real-account verification requires loading `apps/browser-extension` in an authorized browser session.

## 3. Integration Interface for Astra (AI Model & Threat Intelligence)

- **Text & URL Classification Entrypoint (`apps/browser-extension/detect.js`):**
  - `review(rawText, modelData, { links, linkPairs, threatHashes })`
  - Returns `{ status: 'SAFE' | 'UNCERTAIN' | 'SUSPICIOUS', family, reason, indicators: string[] }`.
  - Astra may update `apps/browser-extension/model.js` or supply calibrated model weights/rules compatible with `review()` without modifying `adapters.js` or `monitor.js`.
- **Threat-Feed Contract (`apps/browser-extension/worker.js` <-> `monitor.js`):**
  - `worker.js` stores `threatFeed` in `chrome.storage.local` (`{ provider, version, hashes: string[], lastSuccessAt, nextRefreshAt, expires, autoUpdate, offlineMode, state, failures }`) and pushes `{ threatFeed }` to active tabs via `chrome.tabs.sendMessage`.
  - `hashes` must be sorted lowercase 64-char SHA-256 hex digests of normalized `origin + pathname` or `hostname`, verified against Ed25519 `PINNED_JWK`.
- **Local Diagnostics (`dashboard.html` -> `08 / DIAGNOSTICS`):**
  - `chrome.tabs.sendMessage(tab.id, 'diagnostics')` returns `{ ready, total, alerts, duplicates, active, lastScanMs, p95ScanMs, lastScanAt, runtimeErrors, threatState, adapter: { site, observerConnected, candidates, extracted, urls, rejections, container } }` with zero raw message text.

## 4. Original (`legacy/v3`) vs Upgraded (`apps/browser-extension`) Comparison

|Capability|Original (`legacy/v3/extension/content.js`)|Upgraded (`apps/browser-extension/`, `feat/browser-realtime-reliability`)|
|---|---|---|
|Network privacy|Sent raw message text to remote backend (`fetch`)|On-device inference + CSP-restricted signed SHA-256 threat feed (`connect-src https://raw.githubusercontent.com`), zero message uploads|
|Gmail extraction|`.a3s, .ii.gt` + `2000 ms` initial delay|`[role="main"] .a3s, [role="main"] .ii.gt` + `<pre>`/tables/links + ancestor dedup; **`284.6 ms`** end-to-end detection on full test email|
|WhatsApp extraction|`TreeWalker` / `scanChatHistory` polling|Scoped `#main` `querySelectorAll` + `MutationObserver` (ignores composer typing, **`81.1 ms`** for 5 messages while typing)|
|Warning UI|Right-side dark navy panel + risk bar + `Detected Signals` + `What To Do Now`|Restored right-side panel (`385px`, smooth slide-in/out, animated SVG shield, explainable **Heuristic Risk Score** bar, staggered **Detected Signals · Behavior Analysis**, `Okay`/`Report Crime`/`Feedback`)|
|Message highlighting|Left border + tint + overlapping `position: absolute` top-right badge|Left border + tint + non-overlapping `data-cs-pill` below message (zero overlap with text/timestamps/ticks)|
|URL & DB safety|`.com` false indicator; string checks|Structured `{ databaseMatch, reputation, matchedProvider, reasonCodes }`, Gmail `/url?q=` unwrap, zero false DB matches on empty DB|
