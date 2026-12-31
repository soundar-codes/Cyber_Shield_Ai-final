# CyberShield AI • private engineering acceptance 49

**Production release blocked.** Four local commits extend c6d7e82 on feat/cybershield-ecosystem. No deployment, store submission, cloud deletion, merge or GitHub push. Use docs/UBUNTU.md for this build. Historical guides describe earlier versions.

## Evidence

28 suite commands passed, zero failed and one was blocked. See docs/global/results.json for individual durations and exit codes. The combined run returns 2 for missing coverage. Commands include grouped tests and some overlap. Screens in the source ZIP are rendered synthetic fixtures and the actual local admin page. There is no installed toolbar or phone screenshot.

| Surface | Observed | Pending |
|---|---|---|
| WhatsApp Web and Gmail | Large warning in both fixtures. Okay, Report Crime and Feedback were clicked. Escape checked on Gmail. | Live layout, focus, browser tab creation |
| Instagram, LinkedIn, Facebook, Messenger, Telegram Web, Discord, Outlook Live, Outlook Office, X, Reddit, generic article | Inline placement before following message and dismiss passed in each synthetic layout | Authorized account tests for every platform |
| Popup, panel, settings | Renderer and permission simulation | Real grant, revocation, browser restart, conflicting extensions |
| Feedback | Category and rating stored locally, duplicates, erase and storage failure tested | No server delivery or admin access to local feedback |
| Admin | Loopback HTTP metadata, navigation and error state tested | Production identity, MFA, persistent roles, distributed limits and publication |
| Android | Debug assembly, lint, five JVM cases, APK v2 signature and manifest inspection | Emulator, physical phone, audio reliability, microphone indicators, power and RAM |

### Architecture and privacy review

The worker checks optional HTTP and HTTPS permissions plus local consent before enabling persistent automatic scripts. A 15-minute pause, exclusions and revocation are separate controls. The top-frame reader checks authorization and bounds visible text work. An earlier sampling gap missed the middle OTP request. The regression now counts three of three blocks. Counts reflect eligible elements and edits, not unique people or confirmed scams. Virtualized lists, unusual layouts and fast navigation may still cause misses. Pages can observe or disrupt inserted UI.

Report Crime requests a fixed external portal with no message parameter. Feedback opens an extension page. Local settings include excluded hostnames. Extension page CSP denies connections. Seven synthetic denial vectors passed in the local harness. This does not verify installed content scripts, browser diagnostics, profile storage, crash logs or operating system traffic. Chromium could not create its process singleton socket here. The required offline VM was unavailable. Run both supervised and instrumented Ubuntu checks, then a separate controlled network-enabled canary review with synthetic data before acceptance. Never share captured logs.

The admin HTTP server allows only named assets and a read-only summary on loopback. No production secrets or access to Firebase were supplied. Existing server data, deployed rules and retention remain unverified. The obsolete Firebase admin dependency was removed from the root lab package. Keep old code out of deployments. Telemetry and remote feedback remain off. Update and approval unit tests do not prove production key custody, end-to-end signed publication or rollback recovery.

### Data and AI

102 unique legacy job records (60 labelled scam, 42 ham) were moved to quarantine. Zero normalized duplicates, near pairs or label conflicts found by the inventory check. No approved entries from that file. Rights and language unverified. See inventory.json, docs/DATASET_REPORT.md and docs/RESULTS42.md. No new verified real-world conversational corpus. Preserve modality boundaries and keep spam separate from fraud.

New character TF-IDF experiments used 316 synthetic training, 62 calibration and 115 job-offer validation rows. A logistic mapping was fitted on calibration scores. Binary threshold 0.5. Results are development diagnostics only.

| Candidate | True negatives | False positives | False negatives | True positives | Macro F1 |
|---|---:|---:|---:|---:|---:|
| Linear SVM | 52 | 3 | 15 | 45 | 84.29% |
| Random forest | 54 | 1 | 33 | 27 | 68.71% |
| Gradient boosting | 44 | 11 | 25 | 35 | 68.50% |

Some language slices lack an entire class. No valid five-language comparison or new independent accuracy estimate. No promotion or retuning on the retired URL or message tests. See classical.json and docs/lab for research evidence. Earlier transformer parameters and notebook are preserved. INT8 parity, fresh source and campaign holdouts and deployment thresholds remain open.

The separate 39-item local detector regression gave SAFE on 11 benign messages and UNCERTAIN on six. All 16 scam examples returned SUSPICIOUS. Three suspicious and three uncertain examples retained their categories. Node p50/p95/p99 were 0.0055/0.0124/0.0711 ms with 43,844 KiB peak process memory. These timings exclude browser rendering and transformer execution. See performance.json.

### Android and release checks

The 0.6-lab APK has no Internet permission. It allows all calls. Unknown callers are not automatically flagged. Local English recording import and consent-based nearby microphone checks are experimental. The microphone session is bounded to 180 seconds with an input watchdog. No cellular-call interception or automatic blocking. Lint flagged dependency currency for AGP and Compose. See android.txt. The new emulator startup script passed syntax and refused to run outside the isolated environment. Actual device behavior remains untested.

Before release require independent accuracy and performance gates, installed and live tests, privacy and security sign-off, device evidence, production admin and signed update verification, and owner approval. Do not grant broad site access in a personal profile.
