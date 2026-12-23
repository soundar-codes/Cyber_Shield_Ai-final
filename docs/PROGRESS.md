**Current experimental build 0.7.0** · See [results and limitations](global/REPORT.md) and [Ubuntu commands](UBUNTU.md). Older procedures below are historical. Release remains blocked.

M0 snapshot verified. Release blocked. Next reproduce scoring and attempted egress using isolated fixtures.
M1 diagnostic complete. Next isolate a manual browser client. Independent test, representative licensed data and runtime parity still required.
M2 Node pilot only. Next require real browser canary trace, controlled adapter tests, and representative independent data. No expansion to automatic monitoring yet.
M5 isolated verifier only. node tests/updates.mjs verified one staging fixture and rejected 13 invalid updates. No real trust anchor or delivery. Next require key custody and policy review.
M6 development only. node tests/admin.mjs returned Read-only API contract passed with mock bindings. python apps/admin-dashboard/report.py rendered the local report. No provider auth or UI screenshot verification. Next implement and independently validate private bindings.
M7 allow-only Kotlin source. python tests/android.py passed static guards only. Next compile, inspect merged permissions and exercise role changes. M8 blocked on source consent and local ASR evaluation.

Legacy quarantine and hard release stop applied locally. No deployment. M3/M4 and M8–10 still incomplete. See KNOWN_LIMITATIONS.md. GitHub create-reference returned 403, so DRAFT_PR.md is local review text only.

M2 follow-up • Chromium 131 headless shell, Playwright 1.62, tests/renderer.py. See renderer.json. Routed HTTPS fixtures and CDP capture, four success/error cycles including offline, reset, console and web storage check. No unexpected requests observed. Chrome APIs simulated. No claims about browser-wide traffic, OS logs, crashes, sync, restart or installed toolbar. Full Debian Chromium 156 exited before launch (process_singleton_posix socket EPERM). Still HOLD.
M3 URL research only. 64 numerical parity checks passed. See url.json. No runtime integration.

M3 follow-up • tests/locales.mjs and local.mjs passed. Original English-only tokenizer and request-before-secret logic missed postposed requests and Indic scripts. Bounded rules now warn on all four observed misses. Whole-message routine patterns recognize 11/17 benign fixtures. Six abstentions. No safe inference for shortened URLs. See local-v2.json and locales.json. Additional paired synthetic checks include Hinglish benign. Rules tuned on these cases, no independent or semantic multilingual validation. Indic negation and transliteration remain fragile.

M4/M9 • Popup, shared panel and dashboard. sidePanel permission enables opening the local UI only. No additional host rights. Generic selection passed visible, form exclusion and opacity checks across 11 fixture origins with identical structure. Named app adapters and actual Chrome grants remain unverified. Dashboard settings volatile.
M5 • In-memory single-process channel passed signed higher-version restoration of previous content, replay, invalid target, expiry and clock checks. Volatile state. Production persistence, key custody, distribution and approval pending.
M6 • Offline report updated. Synthetic one-use consent batch tested, isolated from API. Provider and auth still blocked.
M7–8 • No APK. sdkmanager manifest download failed. Isolated PCM component passed synthetic host JVM tests. No user recordings, speech inference or caller risk classification.

M9/10 • Dashboard renderer checked in dark and light modes. See TEST_REPORT.md. Private review archives only. All release gates remain closed. Next required evidence includes an installed-browser network trace and independently curated language and campaign holdouts.
M3 re-audit • All 2464 previous URL misses reproduced via original trees. 2443 have the same structural vector as at least one training legitimate. See misses.json. Old test is diagnostic only.
M3 comparison • 6 candidates. External evaluation failed. No classifier promoted. See comparison.json and MODEL_EVALUATION.md.

M4 follow-up • 0.3.0 adds 11 named services (two Outlook origins) and a generic article reader. tests/adapters.py passed 13 distinct host/selector fixtures, with no external navigation. Gmail fixture nesting corrected before pass. No live site claim. UI integration, activeTab and real panel permission tests pending.
M7 • Corrected previous SDK blocker. A debug APK was compiled and signature checked. No installation/device evidence. See ANDROID_FEASIBILITY.md.

## Checkpoint 26 • blocked
Original 16 preserved. See UBUNTU.md and KNOWN_LIMITATIONS.md. Signed broker and quota tests passed for staging only. No telemetry. Dashboard appearance control and experimental panel added. Chromium shell fixture tests from extracted ZIP passed including mocked panel lifecycle. Full browser failed at OS socket startup. No installed or live-site guarantee. Transformer input checks passed, weights and real corpus unavailable. No remote changes.

## Checkpoint 36

[Current evidence and unresolved gates](CHECKPOINT.md) supersede earlier status. Release remains blocked.

## Checkpoint 42

See [development results and open gates](RESULTS42.md), [acquisition decisions](INTAKE.md) and [local commands](UBUNTU.md). Release remains blocked.

## Development 45

[Current functionality and open gates](automatic/ACCEPTANCE.md) supersede historical descriptions. Production remains blocked.
