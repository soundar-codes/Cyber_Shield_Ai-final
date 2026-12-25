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

## 5. Compact Bottom-Right Warning Panel & Microtask Flush Update

- **Non-Blocking Floating Panel (`apps/browser-extension/monitor.js`):**
  - Removed full-screen `.shade` backdrop/blur and `ok.focus()` focus stealing.
  - Positioned compact warning card at bottom-right (`min(340px, 92vw)`, `max-height: 78vh`) with `#080F1C`/`#111C30`/`#22D3EE`/`#2DD4BF`/`#FF365F`/`#F59E0B`/`#F8FAFC` palette, `260 ms` slide-in (`translateX(30px) scale(0.96)` -> `1`), `180 ms` slide-out, 1-cycle shield ripple, and `updateFn` so simultaneous threats update the existing panel instead of stacking.
- **0 ms Microtask Flush (`scheduleFlush()`):**
  - Replaced `8 ms` timer delay with `queueMicrotask` when `!flushing && Date.now() < leaseOkUntil`.
- **Visible Warning Latency Benchmark (`performance.now()` to `[data-cs-alert]` first animation frame in Chrome 159, 5 trials per workload, 0 missed):**
  - `n = 10`: p50 `18.0 ms`, p95 `61.8 ms`, p99 `61.8 ms`
  - `n = 100`: p50 `20.8 ms`, p95 `58.8 ms`, p99 `58.8 ms`
  - `n = 500`: p50 `19.2 ms`, p95 `72.4 ms`, p99 `72.4 ms`
  - `n = 1,000`: p50 `23.2 ms`, p95 `87.1 ms`, p99 `87.1 ms`
- **Verified Regression & Installed-Extension Checks:**
  - `npm test`, `node tests/threat-intel.mjs`, `tests/adapters.py`, `tests/dashboard.py`, `tests/automatic.py`, `tests/alerts.py` (13/13 platforms), and `tests/lifecycle.py` (Tests A–J in Brave) all passed after the final edit.
  - Brave installed-extension verification confirmed `activeIdWhileAlertVisible: "composer"`, uninterrupted typing (`"Checking the schedule now"`), clickable page controls (`"Clicked!"`), single consolidated panel (`alertCountAfterSecondThreat: 1`), and captured `whatsapp-compact-right-panel.png` + WebM recording.

## 6. Active Link Protection, Pre-Download & Local File/QR Inspector

- **Real-Time Click Interception (`apps/browser-extension/monitor.js`):**
  - Capturing-phase `click`, `auxclick` (middle-click), and `keydown` (`Enter`/`Space`) listeners re-evaluate the live `href` (`unwrapGmailUrl`), surrounding context, and download metadata at activation time.
  - Dismissing an earlier message warning never authorizes a future risky navigation; `confirmedNavigations` only records explicit per-URL overrides from the protective guard dialog (`[data-cs-guard]`).
- **Pre-Download File Risk Analysis (`apps/browser-extension/context.js`):**
  - `inspectDownloadCandidate()` checks filename, extension, double extensions (e.g. `.pdf.exe`), risky executable/archive types, source URL reputation, and surrounding text while reporting exact provenance (`urlChecked`, `metadataChecked`, `contentScanned: false`).
- **Isolated Local Document & QR Inspector (`apps/browser-extension/docscan.js`, `qr.js`, `docworker.js`, `dashboard.html`, `dashboard.js`):**
  - Runs in a CSP-isolated Web Worker (`worker-src 'self'`) with `15 MB` file-size limit, `20 MB` archive decompression limit, `100` entry limit, `8 s` timeout, and user cancellation (`Cancel scan`).
  - Supports PDF (`/FlateDecode`, `/Encrypt`, corrupted PDF detection, `/URI` links), DOCX/XLSX/PPTX/ZIP (encrypted archive & `vbaProject.bin` macro flags without executing), TXT/CSV/HTML (tag/script stripped without loading external resources), PNG/JPEG metadata, and pure-JS QR code decoding (`qr.js` Versions 1–6 + `BarcodeDetector` fast path) + UPI payload parsing (`upi://pay`).
  - Opt-in SHA-256 hash reputation check is disabled by default; zero file bytes or filenames are uploaded.
- **Measured Acceptance Results (`tests/active_protection.py`, 15/15 PASS, 0 outbound requests):**
  - PDF recruitment scam: `3.8 ms`, DOCX OTP scam: `1.3 ms`, QR code (`https://paypa1-secure.example/login`): `14.7 ms`, Educational cybersecurity PDF: `0.9 ms` (`SAFE`), Real Brave Web Worker PDF scan: `8.1 ms`.
- **Remaining Limitations:**
  - **System-wide file opening / native download manager:** Within the strict MV3 permission boundary (`activeTab`, `scripting`, `sidePanel`, `storage`, `alarms`; no `downloads`/`nativeMessaging` permission), CyberShield intercepts in-page download/navigation links and inspects user-selected files locally. Protecting files opened directly from the OS file manager requires a separate desktop companion service.
  - **Offline raster OCR:** `BarcodeDetector` is unavailable on Linux headless Chromium; `qr.js` handles QR codes offline, while raster pixel OCR for English/Tamil requires bundling local `tesseract` / `eng`+`tam` traineddata (not bundled to keep extension size small; `ocrStatus: 'unavailable_offline'` is reported honestly when no local OCR hook is present).


## 7. Privacy-Preserving AI Architecture & Canary Verification

- **Sensitive Information Redaction (`apps/browser-extension/context.js`, `detect.js`, `monitor.js`, `docscan.js`):**
  - `redactSensitive()` and `redactUrlQuery()` redact OTPs, PINs, CVVs, passwords, bank account numbers, card numbers, Aadhaar, PAN, private keys, Bearer/JWT/API tokens, and sensitive URL query parameters (`token`, `otp`, `password`, `secret`, etc.) **before** classification, warning previews, link-guard dialogs, and document excerpts while preserving surrounding scam context (`"Share your OTP 929182 immediately."` → `"Share your OTP [REDACTED] immediately."`, still classified `SUSPICIOUS` / `credentials`).
- **Memory & Storage Protection (`apps/browser-extension/monitor.js`):**
  - Transient in-memory classification cache (`classified`) is bounded to 256 entries and cleared alongside `confirmedNavigations` on `stop()`. Zero raw messages are persisted to `chrome.storage`, `localStorage`, `sessionStorage`, `indexedDB`, or `console.log`.
- **Privacy Dashboard (`apps/browser-extension/dashboard.html`, `dashboard.js`):**
  - `03 / PRIVACY` displays live on-device AI status, local processing status, sensitive redaction status, and accurate external communication status (`None (offline / local seed)` vs `Signed threat-feed sync only (raw.githubusercontent.com) · no message/file egress`).
- **Canary Verification (`tests/privacy_e2e.py` in installed Brave):**
  - Tested 7 synthetic canaries (`929182`, `ABCDE1234F`, `4321 8765 1234`, `sk_live_canary998877`, `secretCanaryXYZ`, `884422`, `CS_DRAFT_CANARY_7766` in password/draft fields) across offline mode, `threatRefresh` failure, and page reload: **0 outbound leaks, 0 storage leaks, 0 console leaks, 0 diagnostic leaks**.

## 8. Persistent Tab Recovery, Smart Popup Limit & Interactive Threat Pills

- **Root Causes Fixed (`apps/browser-extension/monitor.js`):**
  - `prune()` previously removed `instances` when a container became temporarily `[hidden]` / `[aria-hidden=true]` in backgrounded React SPAs while leaving `seen.get(el)` set, causing `visit()` to skip re-highlighting on tab return (`98 scanned · 0 threats`).
  - Added `visibilitychange`, `focus`, `pageshow`, and `bfcache`-aware `pagehide` handlers calling `recoverAndFlush()` to verify lease, reconnect `scanDocument('start', ...)`, restore stripped highlights/pills without re-counting `total`, and recalculate widget counts.
- **Smart Automatic Popup Limit & Interactive Pills (`apps/browser-extension/monitor.js`):**
  - Per-conversation `convAutoPopups` limits ordinary automatic popups to at most **1 `SUSPICIOUS`** and **1 `HIGH RISK/SCAM`** per logical conversation (`getConversationId()`), without suppressing detection, highlighting, or active link-guard interception.
  - Every `[data-cs-pill]` is now keyboard/click interactive (`Click to view threat analysis`) to reopen any threat's warning popup an unlimited number of times without activating underlying links.
  - Persistent top-right widget displays accurate states (`RECONNECTING`, `THREATS DETECTED`, `ACTIVATED`, `NO SCANNABLE CONTENT`), high-risk/suspicious/link counts, last scan timestamp, and clickable threat items.
- **Regression Suite (`tests/tab_recovery.py`, Tests A–L in installed Brave):**
  - `testsAtoL: "PASS"`, `initialDetectMs: 262.2 ms`, `maxTabRecoveryMs: 42.5 ms` across 20 consecutive tab switches, `pillsOn22Threats: 22` with `<= 2` automatic popups, plus verified manual pill reopening, conversation switching, active link interception after popup limit, and video evidence.

## 9. Gmail SPA Navigation, Duplicate Border Fix & Flipkart Recruitment Context

- **Root Causes Fixed (`apps/browser-extension/adapters.js`, `monitor.js`):**
  - Gmail's `.ii.gt` wraps `.a3s`, so `[role="main"] .a3s, [role="main"] .ii.gt` previously caused parent + child containers to both highlight (`duplicate borders`, `duplicate pills`, `2 active threats`). Scoped Gmail selector to `[role="main"] .a3s, [role="main"] .ii.gt:not(:has(.a3s))` and added ancestor/descendant guards in both `adapters.js` and `monitor.js`.
  - Fixed SPA navigation lifecycle: `nav()` no longer permanently disconnects without rescanning, `flush()` immediately restarts `scanDocument('start', ...)` if `read` returns `null` on `navigation.currentEntry` change, `hashchange`/`popstate` trigger `recoverAndFlush()`, and bounded async Gmail retries (`160ms * retry`, up to 3x) catch delayed `.a3s` rendering.
  - Restored compact bottom-right floating panel (`big = special`) for all Gmail/WhatsApp warnings (removing the oversized inline horizontal panel on non-high-risk links).
- **Contextual Behavior Analysis (`apps/browser-extension/context.js`, `detect.js`):**
  - Combined daily earnings / WFH / no-experience lures with claimed brands and shortened URLs / non-official sender domains (distinguishing `Forwarded message` headers) to surface `Work-from-home / daily earnings lure`, `Potential brand impersonation (unverified sender/link)`, `Suspicious recruitment / registration lure`, and `Shortened URL`.
- **20-Email Gmail SPA Acceptance (`tests/gmail_spa.py` in installed Brave):**
  - `gmail20SpaEmails: "PASS"` across 20 consecutive inbox/search/sent/spam/forwarded/plain-text/HTML emails without `page.reload()`, with `#search` focused and private drafts excluded; `maxDetectionMsIncluding90msAsyncRender: 133.0 ms`, `p95DetectionMsIncluding90msAsyncRender: 110.1 ms`, `duplicatePillsObserved: 0`.

## 10. Website Reputation & Unauthorized Redirect Protection

- **Website Reputation & Category Engine (`apps/browser-extension/context.js`):**
  - `assessWebsiteReputation()` classifies websites using evidence-based indicators (`Phishing website`, `Malware distribution website`, `High-risk download website`, `Deceptive advertisement website`, `Suspicious redirect network`, `Unknown reputation`) and separates copyright/streaming suspicion (`Suspected unauthorized streaming`, `Suspected unauthorized content distribution`) from technical malware/phishing.
  - `classifyNavigationIntent()` & `isLegitimateAuthOrPaymentFlow()` preserve legitimate OAuth, banking, payment, educational, and embedded media flows while blocking fake play-button hijacks, deceptive download buttons, fake browser/player updates, and ad-redirect chains.
- **Proactive Interception & Popup Tab Protection (`apps/browser-extension/monitor.js`, `worker.js`):**
  - Content-script capturing listeners (`click`, `auxclick`, `keydown`, `submit`) prevent risky navigations and deceptive downloads **before connection**.
  - `worker.js` uses existing `chrome.tabs.onCreated` / `chrome.tabs.onUpdated` APIs (zero new manifest permissions) to close unwanted cross-domain ad/popup/pop-under tabs (`popupClosed`) and notify the opener tab.
  - Displays **"Potentially Unsafe Website"** (`Leave Website`, `View Analysis`, `Dismiss`, `Report Incorrect Classification`) and auto-collapsing (`5s`), grouped **"Unauthorized Redirect Blocked"** notifications stacked cleanly above any active site warning, plus expanded widget counters (`Reputation`, `Redirects blocked`, `Popups blocked`, `Risky downloads`, and clickable security events).
- **14-Scenario Automated Acceptance (`tests/redirect_protection.py` in installed Brave):**
  - `redirectProtection14Scenarios: "PASS"`, `preventedBeforeConnection: 4`, `detectedAfterNavigation: 0`, `unwantedTabsClosed: 3`, `legitimateAllowed: 4`, `falsePositives: 0`.
  - Documented limitation: `page_script_location_replace_without_dnr` (direct same-tab `window.location.replace(...)` from page JS without a click/submit or `declarativeNetRequest` permission cannot be blocked before connection under the strict MV3 permission set).

## 11. Real-Time Link Hover Protection, Search Engine Isolation & Search Shields

- **Search Engine & Platform Reputation Isolation (`apps/browser-extension/context.js`, `monitor.js`):**
  - `isSearchEngineHost()` and `isPlatformHost()` prevent Google, Bing, DuckDuckGo, WhatsApp, Gmail, and social platforms from being flagged as `High-risk download website` or `Potentially Unsafe Website` based on user search queries or external result snippets.
  - `inspectDestinationLink()` evaluates each destination URL independently (DB match, brand impersonation, homograph, raw IP, shortener, redirect params, double-extension/executable downloads, deceptive visible-vs-actual host mismatch) without flagging benign streaming/movie keywords alone.
- **Delegated Hover Protection, Custom Prohibited Cursor & Hover Card (`apps/browser-extension/monitor.js`):**
  - Delegated `pointerover`/`pointerout` and `focusin`/`focusout` handlers evaluate links via a bounded 512-entry `linkCache`.
  - High-risk links transform the cursor to a locally bundled red prohibited SVG (`PROHIBITED_CURSOR`, `not-allowed` fallback) with a red outline and `✕` mark; suspicious links show an amber outline and `!` mark; pointer exit immediately restores original styles.
  - Compact floating `[data-cs-hover-card]` tooltip (`305px`, `#080F1C` dark navy, red/amber border, viewport-aware above/below placement, anti-flicker grace timer, `View detailed analysis` button) opens without covering the link; `showLinkGuard()` auto-closes any open hover card.
- **Search Result Reputation Shields (`apps/browser-extension/monitor.js`):**
  - `scanSearchResults()` adds non-duplicate inline SVG shields (`[data-cs-sr-shield]`: green `safe`, amber `suspicious`, red `high`, gray `unknown`) beside search results without altering ranking or text.
- **12-Scenario Acceptance (`tests/link_hover.py` in installed Brave):**
  - `linkHover12Scenarios: "PASS"`, `googleSiteFlagged: false`, `hoverVisibleMs: 122.6`, `outboundRequests: 0`, all 9 unique search shields verified, dynamic destination change and image-link interception verified, plus screenshot and WebM recording.

## 12. Two-Stage Interactive Link Protection (Hover + Click Confirmation)

- **Stage 1 & Stage 2–3 Refinements (`apps/browser-extension/monitor.js`):**
  - Applied `PROHIBITED_CURSOR` (red circle/X SVG + `not-allowed` fallback) to both `suspicious` and `high` links on hover, with `"Click to review security analysis"` in the hover tooltip.
  - Upgraded `showLinkGuard()` to **"Potentially Dangerous Link"** (`"CyberShield has paused this navigation because the destination contains suspicious security indicators."`), displaying evidence-based heuristic risk score, Behavioral Analysis, potential consequences, **"Go Back to Safety"** (primary), **"Proceed at Your Own Risk"** (secondary, **one-time navigation only** — no persistent domain/URL whitelisting), and backdrop-click/Escape cancellation.
- **15-Step Verification (`tests/two_stage_link.py` in installed Brave):**
  - `twoStage15Steps: "PASS"`, `unintendedContactsBeforeConfirm: 0`, verified hover cursor + tooltip, click pause, `Go Back to Safety`, re-click protection, destination-change invalidation, dismissed-message-warning independence, legitimate link passthrough, and continuous WebM recording.

## 13. PDF Content Extraction & Attachment Scanning (`CyberShield-Test.pdf`)

- **PDF Extraction Pipeline (`apps/browser-extension/context.js`, `docscan.js`):**
  - Added `extractPdfContent()` supporting ReportLab/Adobe `/ASCII85Decode`, `/ASCIIHexDecode`, `/FlateDecode` filter pipelines, UTF-16BE/hex `Tj`/`TJ` operators, `/URI (...)` link extraction, C2PA metadata stream filtering, and **page-by-page** findings (`pages: [{ page, status, indicators, excerpt }]`).
- **Popup, Dashboard & Attachment Protection (`popup.html`, `popup.js`, `dashboard.html`, `dashboard.js`, `monitor.js`):**
  - Added **Scan File** (choose file + drag-and-drop) to `popup.html`/`popup.js` and drag-and-drop + page-level breakdown to `dashboard.html`/`dashboard.js`.
  - Added `scanAttachments()` (`[data-cs-att-badge]`) for WhatsApp Web, Gmail, Telegram, Outlook, and generic `.pdf` links: auto-scans accessible `data:application/pdf;base64,...` attachments locally and provides `"Scan with CyberShield"` local file picker when cross-origin/authenticated attachment bytes are restricted (never labeling unscanned attachments as safe).
  - Displays the compact animated right-side **`HIGH-RISK DOCUMENT DETECTED`** panel (`[data-cs-doc-alert]`) with filename, page numbers, signals, sanitized excerpts, `View analysis`, `Close`, `Report`, `Feedback`, and reopen button.
- **Actual `CyberShield-Test.pdf` Verification (`tests/pdf_attachment.py` in installed Brave):**
  - `pdfAttachmentAcceptance: "PASS"`, `popupStatus: "CyberShield-Test.pdf · SUSPICIOUS (99/100)"`, `dashboardStatus: "Analysis completed · SUSPICIOUS (99/100) (27.7 ms)"`, `outboundRequests: 0`; detected all 5 indicators (`OTP / credential request`, `Advance-fee recruitment fraud`, `Financial / payment pressure`, `Artificial urgency`, `Brand impersonation domain`) on Page 1 across Popup, Dashboard Web Worker, WhatsApp, and Gmail attachment cards.

## 14. Universal Draggable Popups (`makeDraggable`)

- **Shared Draggable Component (`apps/browser-extension/monitor.js`):**
  - Implemented `makeDraggable(hostBox, handleEl, key, targetEl, opts)` using Pointer Events + `setPointerCapture`, `translate3d` GPU transforms during drag, `grab`/`grabbing` cursors, 6-dot SVG grip handles, and viewport-bound clamping (including `resize` re-clamping via `onDragResize`).
  - Attached to all 6 floating popup types: top-right protection widget (`'badge'`), scam/suspicious warning panel (`'alert'`), link/download confirmation guard (`'guard'`), redirect blocked notice (`'redirect'`), website reputation warning (`'siteWarn'`), and document scan warning (`'docAlert'`).
  - Positions are stored only in transient in-memory `dragPositions` `Map` (never in `localStorage`/`chrome.storage`), preserving positions across scrolling, tab switching, and popup reopening while resetting to defaults on full page refresh.
- **Verification (`tests/draggable_popups.py` in installed Brave):**
  - `draggablePopups: "PASS"`, `defaultBadge: {x: 974, y: 14}`, `draggedCenter: {x: 500, y: 342}`, `resetAfterRefresh: {x: 974, y: 14}`, verified scroll/tab/reopen retention.

## 15. Privacy Sensitivity vs. Scam Risk Document Intelligence

- **Separation of Privacy Sensitivity & Scam Risk (`apps/browser-extension/detect.js`, `docscan.js`):**
  - Added `classifyDocumentPrivacy()` detecting `Aadhaar identity pattern`, `PAN card pattern`, `Government ID pattern`, `Bank statement / account record`, and `Academic / official certificate` (`privacySensitivity: 'sensitive_personal_document' | 'none'`).
  - `analyzeDocumentContext()` and `inspectFileBuffer()` now evaluate `privacySensitivity` independently from `scamRisk` (`SAFE` | `SUSPICIOUS` | `UNCERTAIN`), include `scanCompleteness` (`complete` | `partial` | `unable_to_inspect` | `scan_incomplete`), page-level evidence, sanitized excerpts (`redactSensitive()`), `scamCategory`, and `recommendedActions`.
  - Genuine identity documents (Aadhaar, PAN, bank statements, certificates) are classified `scamRisk: 'SAFE'` with privacy-protection guidance rather than falsely flagged as fraudulent.
- **Verification (`tests/doc_intelligence.py`):**
  - `docIntelligenceTests: "PASS"` across synthetic Aadhaar (`SAFE` / `sensitive_personal_document`), Bank Statement + PAN (`SAFE` / `sensitive_personal_document`), Degree Certificate (`SAFE` / `sensitive_personal_document`), and Fraudulent KYC PDF (`SUSPICIOUS` / `sensitive_personal_document`), with zero raw Aadhaar/PAN/account numbers exposed in excerpts.

---

## Website Classification, Piracy Detection & MV3 Redirect Prevention (`0.8.0-dnr`)

- **Root Causes Resolved:**
  1. Astra's external `~/Downloads/CyberShield-Reputation.zip`, `CyberShield-Navigation.zip`, `Reputation-integration.md`, and `Navigation-integration.md` were absent from disk, so `apps/browser-extension/protection/` was built natively and wired directly into `worker.js`, `manifest.json`, `build_auto.py`, `monitor.js`, and `dashboard.html`/`dashboard.js`.
  2. `manifest.json` previously lacked `declarativeNetRequest` and `webNavigation` permissions and static rule resources (`protection/dnr-static.json` with 250 rules), so network-level pre-request blocking could not execute before connections left the browser.
  3. `worker.js` previously held only 1 `SEED_HASHES` entry and lacked `protection/reputation-db.json` (500 EasyList/HaGeZi popup/ad domains, 250 OpenPhish phishing domains, 4 reviewed streaming ecosystems).

- **Verified Network-Level Proof (`tests/website_protection_e2e.py` in Brave `159.0.8154.112` against `ThreadingHTTPServer`):**
  - Extension disabled: `GET /ad-redirect` -> `1` server hit; `GET /phish-portal` -> `1` server hit.
  - Extension enabled + Ed25519-signed `repDbInstallSigned` update: `GET /ad-redirect` -> `0` server hits; `GET /phish-portal` -> `0` server hits (blocked pre-request by MV3 `declarativeNetRequest`).
  - Tampered signed update rejected (`false`); expired DB flagged `stale: true`.
  - Legitimate routes (`/legit-oauth`, `/legit-stream`, YouTube, Google search) allowed without false positives; `kuttymovies.test` triggered `"Potentially Unauthorized Streaming Website"`, fake play interception, and automatic popup tab closure (`1 tabs closed` in dashboard section `10 / WEBSITE PROTECTION & DIAGNOSTICS`).
- **Remaining Limitations:** Only the first 500 EasyList/HaGeZi popup domains and 250 OpenPhish domains are bundled locally in `reputation-db.json` (250 static DNR rules + up to 50 dynamic `blocked_url_patterns`); full feed coverage requires signed `repDbInstallSigned` updates.

---

## 16. Browser Reliability & Security Stabilization (`feat/final-product-validation`)

- **Root Causes Fixed:**
  1. **ChatGPT Support (`apps/browser-extension/adapters.js`):** Added `'chatgpt.com'` and `'chat.openai.com'` adapter rules targeting `[data-message-author-role] .markdown, [data-message-author-role] .whitespace-pre-wrap, main article` while preserving `#prompt-textarea` and editable-field exclusions.
  2. **Streaming Alias Substring False Positives & Immediate Warnings (`apps/browser-extension/protection/domain-intelligence.js`, `website-classifier.js`):** Replaced `host.includes(a)` with hostname-part/hyphen-boundary matching `(?:^|-)${esc}(?:\d*(?:-|$))` and `if (eco.revoked) continue`, preventing benign domains like `planetfree.com` from matching `netfree`. Triggered `distributionClassification = domRep.category` immediately when `domRep.kind === 'streaming_ecosystem'` even on minimal-text pages.
  3. **Repeated Signed-Feed Version Bug (`apps/browser-extension/worker.js`):** `refreshThreatFeed()` previously passed `cur.version` as `minVersion` to `verifySignedFeed()`, causing an identical unexpired signed feed to throw `'Invalid feed window'` on the second sync. Fixed by passing `Math.max(0, (cur.version || 0) - 1)` and explicitly rejecting `verified.version < (cur.version || 0)` (`Rollback rejected`), keeping identical unexpired feeds `fresh` (`failures: 0`).
  4. **Stale Link Cache on Feed Refresh & Attachment Inaccessible State (`apps/browser-extension/monitor.js`, `auto.js`):** Cleared `linkCache` and reset `repScanned = false` on `threatFeed` push so visible links are immediately re-evaluated; updated inaccessible attachment badge text from `'Content unavailable'` to `'Not scanned'` (`'Not scanned (>15 MB)'`, `'Not scanned (encrypted)'`).
  5. **Build & Test Alignment (`tests/build_auto.py`, `tests/website_protection_e2e.py`, `tests/pdf_attachment.py`, `tests/regression_fixes_e2e.py`, `tests/stabilization_e2e.py`):** Rebuilt `auto.js` cleanly (`--check` passes) and aligned `website_protection_e2e.py` T03 with `prod-2026` key pinning via `repDbInstall`.

- **Verified Browser & Automated Test Evidence (Brave `/usr/bin/brave-browser-stable`):**
  - `node tests/worker.mjs` & `node tests/local.mjs` & `npm test`: PASS
  - `tests/build_auto.py --check`: PASS
  - `tests/stabilization_e2e.py`: PASS (`repeatedFeedRefresh` `state: "fresh"`, `failures: 0`; ChatGPT `pills: 1`, `p95ScanMs: 0.9`, `#prompt-textarea` excluded; `streamingAliasesVerified: 12`; `substringFalsePositivePrevented: true` on `planetfree.com`; screenshot `stabilization-chatgpt.png`)
  - `tests/pdf_attachment.py` & `tests/regression_fixes_e2e.py`: PASS (`"Not scanned"` badge verified)
  - `tests/website_protection_e2e.py`: PASS (T01–T16 including 0 pre-request server hits under DNR, Google Search isolation, streaming ecosystem detection, popup tab closure, and expired DB stale check)
  - `tests/unified_popup_e2e.py`: PASS (`280x60` badge, `380x360` warning panel across WhatsApp, Gmail, Instagram, LinkedIn, piracy site, 10 zoom/viewport matrix checks)
  - `tests/live_feed_sync_e2e.py`: PASS (`OpenPhish Community (Signed)` `version: 1798187309`, `state: "fresh"`, `hashCount: 300`, live hash match & offline fallback verified)
