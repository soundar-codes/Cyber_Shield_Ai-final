# CyberShield AI — Android Production Protection Handoff (`feat/android-production-protection`)

## 1. Root-Cause Analysis (Why Previous APK Failed Physical-Device Tests)
1. **Incoming Calls Not Detected in Background (`Screen.kt`, `Home.kt`):**
   - `Home.onPause()` set `NumberSignal.visible = false` and cleared state; `Screen.onScreenCall()` gated its work on `NumberSignal.visible`, so minimized, closed, or lock-screen calls produced zero alerts or logs.
2. **Suspicious/Malicious Websites Not Detected System-Wide (`NavigationGuard.kt`, `AndroidManifest.xml`):**
   - `NavigationGuard.assessUrl()` only ran on manual paste or `ACTION_SEND` share inside `Home.kt`. There was no `VpnService`, no DNS packet inspector, and no bundled `reputation-db.json` in Android `assets/`.
3. **Malicious Redirections Not Prevented:**
   - There was no CyberShield-controlled `WebView` pre-navigation interceptor (`shouldOverrideUrlLoading`) or device-wide DNS sinkhole.
4. **No System-Wide Background Service Lifecycle:**
   - Missing `BIND_VPN_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `INTERNET`, `ACCESS_NETWORK_STATE`, `RECEIVE_BOOT_COMPLETED`, and `BootReceiver`.

## 2. Implemented Architecture (`org.cybershield.lab`, `minSdk 29`, `targetSdk 35`)
- **Background Call Screening (`Screen.kt`, `CallReputation.kt`):**
  - Responds immediately (`setDisallowCall(false)`) so ringtone/UI is never delayed.
  - Runs local `CallReputation.assessIncoming()` (STIR/SHAKEN verification status, `140`/`160` telemarketer prefixes, repeated-digit spoofing patterns) even when `Home` is closed or the screen is locked.
  - Posts lock-screen-visible `IMPORTANCE_HIGH` notifications (`call_alerts`) and logs masked events (`***XXXX`) to `RecentDetectionsStore`.
- **System-Wide Local DNS Protection (`ShieldVpnService.kt`, `DnsPacketInspector.kt`, `BootReceiver.kt`):**
  - Routes **only** virtual DNS (`10.215.173.2:53`) through the TUN interface (`10.215.173.1/32`), leaving normal TCP/QUIC/IPv6 web traffic direct over the device's network with zero HTTPS interception or root certificate installation.
  - Parses IPv4 UDP DNS queries (`DnsPacketInspector`), blocks `HIGH`-risk phishing/malicious ad domains locally via synthetic `NXDOMAIN` responses, forwards safe queries via `protect(DatagramSocket)` to `1.1.1.1`/`8.8.8.8`, and deduplicates notifications (60s cooldown).
  - `BootReceiver` auto-resumes VPN on `BOOT_COMPLETED` when `VpnService.prepare(context) == null` and `isProtectionDesired(context)` is true (or posts a tap-to-resume notification if VPN consent is needed).
- **Layered Redirection & Intelligence (`SafeBrowserActivity.kt`, `NavigationGuard.kt`, `ThreatIntelStore.kt`):**
  - Bundles `reputation-db.json` (phishing, malicious ad/popup, streaming ecosystems) + `model-v2.json` (`2.0-tfidf-lr`) in `assets/`.
  - `SafeBrowserActivity` provides `shouldOverrideUrlLoading` pre-navigation checks, redirect-chain tracking, Risk/Domain/Reason warning overlay, `Go Back / Close`, and `Proceed with Risk` (for `SUSPICIOUS`).
  - `ThreatIntelStore` supports signed feed verification (`prod-2026`, rollback/expiry/digest checks) and offline fallback.
- **Live OS-Backed Dashboard (`Home.kt`):**
  - Displays real OS/service state for Call Protection, Website & DNS Protection, Redirection Guard, AI Model, Threat DB version/sync time, Permissions, Battery Optimization shortcut, and Recent Local Detections. Never shows `ACTIVE` when disabled.

## 3. Supported vs. Unsupported Feature Matrix
| Feature | Status | Technical Boundary |
|---|---|---|
| Background incoming call screening (`CallScreeningService`) | **Supported** | Number reputation & carrier verification work while app is minimized/closed/locked (unless force-stopped by user in Settings). |
| Dual-sided cellular call audio capture | **Unsupported** | Ordinary Android apps cannot capture `VOICE_CALL` audio. Microphone-only `Listen.kt` requires foreground UI + explicit consent. |
| System-wide domain blocking across Chrome/Brave/Firefox/Edge | **Supported** | Local DNS `VpnService` blocks malicious domains at DNS resolution time without root cert or MITM. |
| Encrypted URL path / page body inspection in 3rd-party browsers | **Unsupported** | Local DNS VPN sees domain names (`QNAME`), not HTTPS URL paths or HTML bodies; DoH/DoT Private DNS can bypass port 53. |
| Full URL & redirect-chain pre-navigation interception | **Supported (Safe Browser)** | Enforced inside `SafeBrowserActivity` and shared-link `NavigationGuard`. |

## 4. Verification & QA Results
- **Gradle Unit Tests (`:app:testDebugUnitTest`):** **PASS** (12 tests across `ProductionProtectionTest`, `ModelV2ParityTest`, `NavigationGuardTest`, `RequestCueTest`, `AudioConsentTest`).
- **Debug APK Build (`:app:assembleDebug`):** **PASS** (`apps/android/app/build/outputs/apk/debug/app-debug.apk`, `60M`, SHA-256 `6d01166a07c7edd2f1f39d0c9211947ce7f43386f29dd6956fecbcd310d3bab6`).
- **`lintDebug`:** **BLOCKED** offline (`androidx.core:core:1.13.0` androidTest lint artifact not cached for `--offline`).
- **Physical Device ADB Suite (all 16 physical-device checks):** **BLOCKED** (`adb devices -l` reported zero attached devices).

## 5. Exact Installation & Physical-Device Testing Commands
```bash
ADB=/home/soundar/.local/android-tools/platform-tools/adb
APK=/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/debug/app-debug.apk

$ADB devices -l
$ADB install -r "$APK"
$ADB shell am start -W -n org.cybershield.lab/.Home
# Verify CallScreeningService & VpnService state after granting roles in UI:
$ADB shell dumpsys role | grep -A3 CALL_SCREENING
$ADB shell dumpsys activity services org.cybershield.lab
```

---

## 6. Post-Audit Hardening & `lintDebug` Resolution (`feat/android-production-protection`)

- **Resolved `lintDebug` Dependency:** Ran online Gradle build (`:app:testDebugUnitTest :app:lintDebug :app:assembleDebug`), resolving `androidx.core:core:1.13.0` androidTest lint artifacts — all 3 tasks passed (`BUILD SUCCESSFUL`).
- **IPv6, Private DNS & Cache Bypass Hardening (`ShieldVpnService.kt`, `DnsPacketInspector.kt`, `Home.kt`):**
  - Added IPv6 virtual DNS routing (`fd00:10:215:173::1/128`, `fd00:10:215:173::2/128`) and IPv6 UDP DNS parsing / `NXDOMAIN` builder in `DnsPacketInspector.kt` so dual-stack IPv6 networks do not bypass IPv4 DNS filtering.
  - Added live Private DNS (`ConnectivityManager.getLinkProperties(...).isPrivateDnsActive`) detection in `Home.kt` warning the user when DoT/Private DNS bypasses port-53 filtering.
- **Legitimate Indian Number & Website Accuracy (`CallReputation.kt`, `ProductionProtectionTest.java`):**
  - Fixed `CallReputation.assessIncoming()` so standard Indian numbers without carrier STIR/SHAKEN (`VERIFICATION_STATUS_NOT_VERIFIED`, e.g. `+919876543210`) return `SAFE` instead of `SUSPICIOUS`, while `140`/`160` telemarketer prefixes, repeated-digit spoofs, and `VERIFICATION_STATUS_FAILED` remain flagged.
  - Verified `onlinesbi.sbi`, `hdfcbank.com`, `uidai.gov.in`, and `cybercrime.gov.in` are not false-positived.
- **Updated APK:** `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/debug/app-debug.apk` (`60M`, SHA-256: `e88373dfc16d1a59749cae95f29c9c40071edcf726f98958fe17bc2bf12f92bb`).
- **ADB Physical-Device Validation Monitor:** Added `tests/android_device_monitor.sh` (`adb devices -l` currently shows 0 attached devices, so all physical-device tests remain `BLOCKED` until a device is connected).

---

## 7. Startup Black-Screen Root Cause & Emulator Validation (`feat/android-production-protection`)

- **Root Cause Reproduced on Android 15 Emulator (`emulator-5554`, `google_apis/x86_64`, KVM):**
  - Installing and launching the `d9723d3` APK timed out (`am start -W` -> `Status: timeout`, `LaunchState: UNKNOWN (-1)`, `WaitTime: 11403 ms`, `uiautomator dump` failed, stuck on splash/black screen).
  - `Home.onCreate()` previously executed `ThreatIntelStore.ensureLoaded(this)` (regex `DOT_MATCHES_ALL` + `findAll` over `2.1 MB` `reputation-db.json` / ~95,000 domains) and `ScamModelV2.fromStream()` synchronously on the main UI thread before `setContent()`, blocking the first frame.
- **Fixes Applied (`ThreatIntelStore.kt`, `Home.kt`):**
  1. Replaced `Regex(..., DOT_MATCHES_ALL)` in `ThreatIntelStore.parseReputationDb()` with a single-pass `O(N)` string-array scanner.
  2. Updated `Home.onCreate()` to call `setContent()` immediately with a visible `LinearProgressIndicator` (`"Initializing local AI model & threat intelligence…"`), loading `ThreatIntelStore` and `ScamModelV2` asynchronously on `Dispatchers.IO` with error handling.
  3. Guarded `WindowManager.LayoutParams.FLAG_SECURE` with `FLAG_DEBUGGABLE == 0` so release builds remain protected while debug QA builds allow ADB screenshot verification.
  4. Balanced `Update DB` and `Battery` buttons (`Modifier.weight(1f)`) so neither wraps awkwardly on narrow screens.
- **Emulator Runtime Verification (`cs-api35`, Android 15, KVM):**
  - Cold/warm/repeated launches (3x): `Status: ok` (`3543 ms` – `4132 ms`, zero timeouts, zero ANRs, zero `FATAL EXCEPTION`).
  - Offline launch (`svc wifi disable; svc data disable`): `Status: ok` (`3449 ms`), `AI Model: 2.0-tfidf-lr`, `Threat DB v2 (offline_cached)` (`261 phishing · 94653 ad/redirect · 12 streaming`).
  - Memory (`dumpsys meminfo`): `TOTAL PSS: 79,399 KB` (~77.5 MB).
  - Screenshots: `android-before-fix.png`, `android-dashboard-top.png`.
- **Final APK:** `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/debug/app-debug.apk` (SHA-256: `456ff1a43d5b9b79d31de17cbe52808e9c56d89792e1eba234904295deead39c`).

---

## 8. Behavioral Redirection & App-Launch Protection (`feat/android-production-protection`)

- **Why DNS VPN Alone Could Not Block Kuttymovies -> YouTube:**
  - `youtube.com` / `m.youtube.com` are legitimate domains; blocking them at DNS level would break user-requested YouTube. Third-party browsers execute internal JS/HTTP redirects and `ACTION_VIEW` / `intent://` launches inside their own process.
- **Behavioral Navigation Guard (`NavigationGuard.kt`, `SafeBrowserActivity.kt`, `AndroidManifest.xml`):**
  - Added `assessNavigation(NavContext)` evaluating `sourceUrl`, `targetUrl`, `redirectChain`, `isRedirect`, `isUserGesture`, `isNewWindow`, `isDownload`, and `recentNavCount`.
  - Intercepts `intent://`, `vnd.youtube://`, `market://`, `tg://`, `whatsapp://` app launches, JS `window.location` / `onPageStarted` redirects, HTTP `302` chains, `WebChromeClient.onCreateWindow` popups, and automatic `.apk`/executable downloads.
  - Recognizes same-site mobile subdomains (`baseSite()` so `www.youtube.com` -> `m.youtube.com` works when user-requested) while blocking cross-domain hijacks (`kuttymovies.test` -> `youtube.com`).
  - Exported `SafeBrowserActivity` with `ACTION_VIEW` + `CATEGORY_BROWSABLE` + `CATEGORY_APP_BROWSER` (`http`/`https`) so links from WhatsApp/Telegram/Gmail can open directly in CyberShield Safe Browser when chosen as default browser or via chooser.
  - Added `network_security_config.xml` permitting cleartext only for `10.0.2.2` / `127.0.0.1` / `localhost`.
- **Per-Application Capability Matrix:**
  - **CyberShield Safe Browser:** Prevented before navigation (JS/HTTP redirects, popups, `intent://` app launches, automatic `.apk` downloads, multi-hop loops).
  - **Chrome / Brave / Firefox / Edge / WhatsApp / Telegram / Gmail (when Safe Browser is NOT used):** Malicious ad/redirect/phishing intermediary domains **Blocked at DNS level** via `ShieldVpnService`; internal JS redirects to legitimate domains (`youtube.com`) and third-party `startActivity` app links are **Unsupported by Android** without root unless opened in CyberShield Safe Browser.
- **Emulator Verification (`cs-api35`, Android 15):**
  - Unit tests (`:app:testDebugUnitTest`), `lintDebug`, and `assembleDebug`: **PASS**.
  - Emulator E2E (`/tmp/android_redirection_e2e.py`): **PASS** (`jsRedirectToYouTubePrevented`, `intentAppLaunchPrevented`, `httpChainToYouTubePrevented`, `directYouTubeAllowed`, `zeroCrashesZeroAnrs`).
  - Final APK: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/debug/app-debug.apk` (SHA-256: `f2547a8d04dd2d0954ae3e91a47feb8c5c04f693eeca13ca4cd49cc3281e7ee4`).

---

## 9. Universal Mobile Scam Intelligence & Automatic Protection (`feat/android-production-protection`)

- **Automatic Scam Message & SMS Protection (`MessageClassifier.kt`, `NotificationShieldService.kt`, `AndroidManifest.xml`):**
  - Implemented `NotificationListenerService` (`BIND_NOTIFICATION_LISTENER_SERVICE`) monitoring accessible incoming notifications from WhatsApp, WhatsApp Business, Telegram, Gmail, Outlook, Instagram, Messenger, Discord, LinkedIn, Google Messages, and SMS Messages.
  - Excludes pure OTP/2FA login codes (`isAuthenticationOtpNotification`), redacts OTPs/bank IDs/PANs locally, combines `ScamModelV2` + `RequestCue` + multilingual/Tamil/Tanglish/Hindi/Hinglish scam cues, preserves legitimate awareness messages (`"Never share your OTP"`), and posts compact `VISIBILITY_PRIVATE` notifications with 60s deduplication and zero raw message retention.
- **PDF, Office & QR Document Intelligence (`DocumentScanner.kt`, `Home.kt`):**
  - Implemented local Storage Access Framework scanning (`OpenDocument`) for PDF (including `ASCII85Decode` + `FlateDecode` streams with `15 MB` cap and encrypted-PDF detection), DOCX/XLSX/PPTX (`ZipInputStream` XML), TXT/CSV, and `upi://pay` QR payloads.
  - Verified against `/home/soundar/Downloads/CyberShield-Test.pdf` (`complete`, flagged non-`SAFE`) and synthetic Aadhaar text (`sensitive_personal_document`, `scamRisk: SAFE`).
- **Emulator Verification (`cs-api35`, Android 15):**
  - `:app:testDebugUnitTest` (14 tests), `:app:lintDebug`, and `:app:assembleDebug`: **PASS**.
  - Emulator E2E: `Status: ok`, `Messages: ACTIVE` (`MsgListener=OK`), `ANDROID_REDIRECTION_E2E_PASS`, `TOTAL PSS: 170,950 KB` (while running WebView + SafeBrowser), `zeroCrashesZeroAnrs`.
  - Final APK: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/debug/app-debug.apk` (SHA-256: `7cb754828921898e6aefc32be9a1c8a3666b337a655dbe1a36a42187d637e030`).

---

## 10. Play Protect Remediation & Signed Release Build (`0.7-play-safe`)

- **Root Cause of India Play Protect Block (`b21bfb9` vs `c24ed41`):**
  - `c24ed41` added `NotificationShieldService` declaring `android.permission.BIND_NOTIFICATION_LISTENER_SERVICE` in `AndroidManifest.xml`.
  - Under Google Play Protect's Enhanced Fraud Protection in India, sideloaded APKs declaring `BIND_NOTIFICATION_LISTENER_SERVICE` (alongside `READ_SMS`/`RECEIVE_SMS`/`BIND_ACCESSIBILITY_SERVICE`/`REQUEST_INSTALL_PACKAGES`) are blocked at install time because notification listeners can read OTPs and banking alerts across all apps.
- **Play-Safe Architecture Changes:**
  - Removed `NotificationShieldService` (`BIND_NOTIFICATION_LISTENER_SERVICE`) from `AndroidManifest.xml` (while keeping `MessageClassifier.kt` locally for `ACTION_SEND` Share-to-Scan and paste-to-scan in `Home.kt`).
  - Added strict release `src/release/res/xml/network_security_config.xml` (`cleartextTrafficPermitted="false"` for all domains) and configured environment-variable-driven release signing (`CS_KEYSTORE_PATH`, `CS_KEYSTORE_PASS`, `CS_KEY_ALIAS`, `CS_KEY_PASS`) in `app/build.gradle.kts` (`versionCode 7`, `versionName "0.7-play-safe"`, `isDebuggable = false`).
- **Before vs. After Services/Permissions (`apkanalyzer manifest print`):**
  - Preserved: `RECORD_AUDIO` (consent-gated foreground only), `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_MICROPHONE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `INTERNET`, `ACCESS_NETWORK_STATE`, `RECEIVE_BOOT_COMPLETED`, `BIND_SCREENING_SERVICE`, `BIND_VPN_SERVICE`.
  - Removed: `BIND_NOTIFICATION_LISTENER_SERVICE`.
- **Verification:**
  - `:app:testDebugUnitTest`, `:app:lintDebug`, `:app:lintVitalRelease`, `:app:assembleRelease`, `:app:assembleDebug`: **PASS**.
  - `apksigner verify --print-certs` on `app-release.apk`: **PASS** (`Signer #1 certificate SHA-256 digest: dc60a8ad1c553382f65bb9c8ced5ef02e4332733a3df76c6de42971696355a6b`).
  - Emulator `cs-api35`: Signed `app-release.apk` cold-started in `2191 ms` (`Status: ok`, `RELEASE_ZERO_CRASHES_ZERO_ANRS`), `app-debug.apk` passed `ANDROID_REDIRECTION_E2E_PASS`.
  - **Signed Release APK:** `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/release/app-release.apk` (SHA-256: `40ffb213eee601030b54b3b2b3258b7fb8df4e41d6b9fde6ba1aaf002b09b4dd`).
  - **Debug APK:** `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/debug/app-debug.apk` (SHA-256: `09a407c96b82fa8f11eda43267991fc8882cc933b5dae7e779246388636ecf45`).

---

## 11. Desktop-to-Mobile Parity, Two-Variant Build & Latency Benchmarks (`feat/android-production-protection`)

- **Shared Intelligence & Performance (`IntelligenceEngine.kt`, `LatencyAndEvalBenchmarkTest.java`):**
  - Implemented persistent singleton `IntelligenceEngine` with bounded `ThreadPoolExecutor(1, 2)` queue (cap 32, `DiscardOldestPolicy`) and `LruCache` caches (`128` messages, `256` URLs) — zero per-message model/DB reloads.
  - **Measured Latencies (JVM Unit Benchmark on `model-v2.json` + 95k-entry `reputation-db.json` + `CyberShield-Test.pdf`):**
    - Message classification: `p50 = 1.122 ms`, `p95 = 2.448 ms`, `p99 = 61.493 ms` (target `< 1000 ms`)
    - Domain reputation lookup (95k entries): `p95 = 0.296 ms` (target `< 100 ms`)
    - URL analysis: `p95 = 0.616 ms` (target `< 500 ms`)
    - `CyberShield-Test.pdf` parsing + classification: `16.53 ms` (target `1–3 s`)
  - **Held-Out Multilingual Evaluation (12 controlled English/Tamil/Tanglish/Hindi/Hinglish/Safe fixtures):**
    - `TP = 7, FP = 0, TN = 5, FN = 0` -> `Precision = 1.000`, `Recall = 1.000`, `F1 = 1.000` (small synthetic fixture set; never claimed as universal real-world accuracy).
- **Two-Variant Architecture (`app/build.gradle.kts`, `src/advanced/AndroidManifest.xml`):**
  1. **`standard` (`versionCode 8`, `0.8-standard`):** Play-Safe sideloadable APK without `BIND_NOTIFICATION_LISTENER_SERVICE`; includes Share-to-Scan, Paste-to-Scan, PDF/Office/QR Scanner, Local DNS VPN, Safe Browser, and Background Call Screening.
     - **Signed Release APK:** `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/standard/release/app-standard-release.apk`
     - **SHA-256:** `5a95d670ce6b65ec156ea006c5ba3e17b7e9cfee5e98a5e0f8b0a4688768bcf4`
  2. **`advanced` (`versionCode 8`, `0.8-advanced`):** Google Play Console Internal/Closed Testing bundle declaring `NotificationShieldService` (`BIND_NOTIFICATION_LISTENER_SERVICE`) for automatic WhatsApp/Telegram/Gmail/SMS notification classification with compact `SCAM DETECTED` / `SUSPICIOUS` / `UNSAFE LINK` indications.
     - **Signed Release AAB:** `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/bundle/advancedRelease/app-advanced-release.aab`
     - **SHA-256:** `5b50c4b7b42e64edfb52cfe4fe671499ed8e3be67ba9475d279a6ee393cfbfce`
- **Emulator Runtime Verification (`cs-api35`, Android 15):**
  - `app-standard-release.apk`: `Status: ok` (`2076 ms`), `Messages: Share/Paste (Play-Safe)`.
  - `app-advanced-debug.apk`: `Status: ok` (`3737 ms`), `ANDROID_REDIRECTION_E2E_PASS`, `android-advanced-dashboard.png` captured.
  - **Chrome vs. Safe Browser Boundary:** Safe Browser (`PASS`) prevents JS redirects, HTTP chains, `intent://` launches, popups, and `.apk` downloads before navigation; Chrome (`PARTIAL` / `UNSUPPORTED` for internal JS/App-Link redirects to legitimate `youtube.com`) relies on `ShieldVpnService` DNS-level blocking of malicious ad/redirect intermediary domains.

---

## 12. Final Runtime Verification, Bounded Queue & UCI SMS Audit (`feat/android-production-protection`)

- **Bounded Security Event Queue & Zero-Retention Cache (`IntelligenceEngine.kt`, `ProductionProtectionTest.java`):**
  - Replaced `DiscardOldestPolicy` with a bounded `overflowPool` (`LinkedBlockingQueue(64)`) and `AtomicLong` counters (`enqueued`, `completed`, `saturatedFallbacks`, `dropped`, `highWaterMark`).
  - `intelligenceEngineQueueNeverDropsEventsUnderBurst()` verified 100 concurrent tasks with `dropped == 0`.
  - `msgCache` stores verdicts with `redactedPreview = ""` so raw messages, OTPs, and banking details are never retained in memory caches.
- **Document Completeness & On-Device OCR (`DocumentScanner.kt`):**
  - Unreadable, encrypted, or oversized documents return `UNVERIFIED` (never `SAFE`), and `ocrScannedPdf()` returns `partially_scanned` when OCR coverage is incomplete.
  - On `cs-api35` emulator (`app-advanced-debug.apk`), `cs_scanned_scam.pdf` (image-only PDF) triggered ML Kit on-device OCR (`com.google.mlkit.dynamite.text.latin`, `libmlkit_google_ocr_pipeline.so`, `tflite_model_pooled_runner` loading `line_splitting_custom_ops/model.tflite`, `line_clustering_custom_ops/model.tflite`, `conv_model.fb`, `lstm_model.fb`).
- **Live Notification E2E Latency (`cs-api35` Emulator + `org.cybershield.testnotifier`):**
  - Tested with CyberShield in the background (`NotificationShieldService` bound) and controlled test app `org.cybershield.testnotifier` posting 1 legitimate bank alert (`HDFC Bank`) + 9 scam notifications (`2002`–`2010`):
  - Legitimate alert: `0` false-positive CyberShield alerts.
  - Triggered 5 compact alerts (`CS_NOTIF_E2E_LATENCY_MS`): `23 ms` (`amaz0n-refund.xyz`), `25 ms` (`BESCOM` utility scam), `41 ms` (`bit.ly`), `56 ms` (Tamil/Tanglish KYC/OTP), `63 ms` (`Crypto VIP`).
  - **Measured E2E Notification Latency:** `p50 = 41 ms`, `p95 = 63 ms`, `p99 = 63 ms` (target `< 1000 ms`). Note: 4 of 9 scam messages without suspicious URLs or containing a 6-digit OTP token (`isAuthenticationOtpNotification`) did not emit alerts.
  - Screenshot: `screenshots/android-testnotifier-alert.png`.
- **Unit Tests, Benchmarks & 5,159-Sample UCI SMS Audit (`:app:testStandardDebugUnitTest`):**
  - `16` unit tests (`AudioConsentTest`, `LatencyAndEvalBenchmarkTest`, `ModelV2ParityTest`, `NavigationGuardTest`, `ProductionProtectionTest`, `RequestCueTest`): `16` passed, `0` skipped, `0` failures.
  - `ANDROID_BENCHMARK`: `msg_p50=1.516ms msg_p95=4.316ms msg_p99=96.306ms dom_p95=0.570ms url_p95=0.865ms pdf_ms=17.16ms eval_tp=7 fp=0 tn=5 fn=0 prec=1.000 rec=1.000 f1=1.000`.
  - `UCI_SMS_5K_EVAL`: `total=5159 tp=492 fp=0 tn=4517 fn=150 prec=1.0000 rec=0.7664 f1=0.8677 fpr=0.0000`. Audit of the `642` unique spam samples showed `485` financial/phishing/claim-like vs. `157` general promotional/ringtone/dating SMS.
- **Final Signed Artifacts:**
  - `app-standard-release.apk`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/standard/release/app-standard-release.apk` (SHA-256: `bf671ede08091f2153ebaa0dcc716de711a0e81f5c653139180d742f6cd3247b`, `apksigner verify` PASS)
  - `app-advanced-release.aab`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/bundle/advancedRelease/app-advanced-release.aab` (SHA-256: `4d7415b1382454b1b8dc05904a66735b9f50c769de240304cf1b3033a2dc74cf`, `jarsigner -verify` PASS)
  - `app-advanced-debug.apk`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/advanced/debug/app-advanced-debug.apk` (SHA-256: `09a407c96b82fa8f11eda43267991fc8882cc933b5dae7e779246388636ecf45`)
- **Physical Device Acceptance:** **BLOCKED** (no physical Android device attached via ADB in this environment).

---

## 13. Missed Detection Root-Cause, 200-Fixture Notification E2E, OCR/QR UI & Clean Build Provenance

- **Root Causes of Previous 4/9 Missed Scam Notifications:**
  1. **Test Harness Delivery (`cs-test-notifier`):** `MainActivity` lacked `android:launchMode="singleTop"`, causing back-to-back `am start` calls to drop/ignore subsequent intents after the first launch.
  2. **Android 15 OS-Level Sensitive Notification Redaction (`SensitiveContentProtectionManagerService`):** On Android 15 (API 35), `NotificationManagerService` replaces `EXTRA_TEXT` / `EXTRA_BIG_TEXT` with `"Sensitive notification content hidden"` (`len=37`) for third-party `NotificationListenerService` apps when an incoming notification contains OTP/verification-like numeric patterns. `NotificationShieldService` now explicitly logs `CS_NOTIF_OS_REDACTED` rather than misreporting `safe_verdict`.
  3. **Auth-OTP Filtering (`MessageClassifier.isAuthenticationOtpNotification`):** Previously excluded any message matching `pureOtpAlertRegex` without a URL. Updated to suppress *only* genuine authentication codes (e.g. `"Your OTP for HDFC NetBanking login is 482910. Do not share it with anyone."`) while never excluding messages that contain disclosure demands, urgency/suspension threats, fees, UPI/call demands, or URLs.
  4. **Text-Only Scam & Multilingual Coverage (`MessageClassifier.kt`):** Added parity rules aligned with desktop `detect.js` for fake jobs/registration fees, UPI QR/PIN fraud, banking/KYC/PAN impersonation, OTP disclosure requests, digital arrest/TRAI/CBI/NCB/ED/Customs, fake refunds, emergency payments, and Tamil/Tanglish social engineering, while preserving `awarenessRegex` suppression.
- **Controlled 200-Fixture Evaluation (`ControlledNotificationEval200Test.java`):**
  - `CTRL_200_EVAL`: `total=200 tp=100 fp=0 tn=100 fn=0 prec=1.0000 rec=1.0000 f1=1.0000` (includes all 9 original scam notifications + auth-OTP boundary checks).
  - `ANDROID_BENCHMARK`: `msg_p50=0.213ms msg_p95=0.430ms msg_p99=0.657ms dom_p95=0.166ms url_p95=0.259ms pdf_ms=5.44ms eval_tp=7 fp=0 tn=5 fn=0 prec=1.000 rec=1.000 f1=1.000`.
  - `UCI_SMS_5K_EVAL`: `total=5159 tp=492 fp=1 tn=4516 fn=150 prec=0.9980 rec=0.7664 f1=0.8670 fpr=0.0002`.
  - Total unit tests (`:app:testStandardDebugUnitTest`): `18` passed, `0` skipped, `0` failures.
- **Live 200-Notification OS Benchmark (`cs-api35` Emulator + `org.cybershield.testnotifier`):**
  - `LIVE_200_V2`: `alerts=32 safe=57 os_redacted=106 dedup=0 err=0 p50=17ms p95=36ms p99=37ms max=37ms`.
  - On all `89` unredacted notifications delivered by Android 15 (`32` scam + `57` legitimate), recall was `32/32` (`100%`) and false positives were `0/57` (`0%`), with `p95 = 36 ms` (< 1,000 ms). The remaining `106` notifications containing OTP/verification-like digits were redacted at the OS level by Android 15 (`"Sensitive notification content hidden"`).
- **Document OCR & QR Runtime Screenshots (`cs-api35`):**
  - `android-qr-scan.png`: `HIGH · SUSPICIOUS DOCUMENT · Suspicious Payment QR (cs_test_qr.png)` (`Completeness: ocr_complete`).
  - `android-doc-scan.png`: `HIGH · SUSPICIOUS DOCUMENT · Credential / OTP theft request (cs_scanned_scam.pdf)` (`Completeness: ocr_complete`, `Credential / OTP theft request`, `High-risk link (sbi-kyc-verify.top)`) after fixing aspect-ratio scaling in `DocumentScanner.ocrScannedPdf()`.
  - `android-doc-legit.png`: `SAFE · Sensitive Personal Document (No scam indicators) (cs_legit_doc.pdf)` (`Privacy: sensitive_personal_document`).
  - `android-doc-unverified.png`: `UNVERIFIED · UNVERIFIED (No extractable text) (cs_corrupt.pdf)` (`Completeness: unable_to_inspect`).
- **Clean-Build Artifacts & Provenance (`:app:clean`):**
  - Earlier `09a01036...` (`app-advanced-debug.apk`) and `09a407c9...` (`50d3288` `app-debug.apk`) were distinct hashes; after `:app:clean`, fresh hashes are:
  - `app-standard-release.apk`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/standard/release/app-standard-release.apk` (`SHA-256: 1d902e1074ff34f54e88bd9db18c69ec3343766521e3cca1305f4bd3aa57a99a`, `apksigner verify` PASS)
  - `app-advanced-release.aab`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/bundle/advancedRelease/app-advanced-release.aab` (`SHA-256: 29c1f0785f093d7f242e7bd31bbab202d061436a218d830ae81b489830c83acf`, `jarsigner -verify` PASS)
  - `app-advanced-debug.apk`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/advanced/debug/app-advanced-debug.apk` (`SHA-256: 2e4155e2ceff07b3330bb7bd87958d68c2074d0c6789879b95d2ed6387328e21`)
- **Physical Device Acceptance:** **BLOCKED** (no physical Android device attached via ADB; production readiness is not declared until physical-device testing is completed).

---

## 14. 200/200 Coverage Accounting, `UNABLE TO VERIFY`, Log Audit & Physical-Device Runner

- **Investigation of the 5 Missing Notifications (`195/200` -> `200/200`):**
  - Root cause: `cs-test-notifier` reused 20 rolling IDs (`3000 + idx % 20`) with `nm.cancel(slotId)` + `nm.notify(slotId, n)` at 150 ms spacing, causing Android's `NotificationManagerService` to coalesce 5 rapid same-ID updates.
  - Using unique IDs (`4000..4199`, `250 ms` interval, cancelling `idx - 20` after 20 active):
    `LIVE_200_V3 total_seen=200 unique_ids=200 alerts=32 safe=60 os_redacted=108 dedup=0 err=0 missing_count=0 p50=17ms p95=41ms p99=59ms max=59ms`.
- **`UNABLE TO VERIFY` Handling for OS-Redacted Notifications:**
  - `NotificationShieldService` never classifies `"Sensitive notification content hidden"` as `SAFE`. Instead, it records `UNVERIFIED` (`"OS-redacted notification — use Share-to-Scan"`) in `RecentDetectionsStore` and posts a compact rate-limited notification (`"UNABLE TO VERIFY · <App>"` with a `"Share to Scan"` action opening `Home`) without bypassing Android sensitive notification protection.
- **Production Log Audit (`grep -rn "Log\." apps/android/app/src/main/`):**
  - Verified zero notification body, prefix, or OTP values are logged anywhere. Diagnostic `Log.d` tags (`CS_NOTIF_OS_REDACTED`, `CS_NOTIF_SAFE`, `CS_NOTIF_DEDUP`) are gated by `if (isDebug)` (`FLAG_DEBUGGABLE != 0`).
- **Component Verification (`cs-api35` Emulator):**
  - `CallScreeningService` (`Screen`), `ShieldVpnService` (`BIND_VPN_SERVICE`), `NotificationShieldService` (`BIND_NOTIFICATION_LISTENER_SERVICE`), and `SafeBrowserActivity` (`https://kuttymovies.com/` launch `Status: ok`, `146 ms`) verified via `dumpsys package` / `am start -W`. `com.android.chrome` present; Chrome-internal JS/App-Link redirects remain unsupported (`ShieldVpnService` provides DNS-level intermediary blocking).
- **Physical-Device ADB Acceptance Script:**
  - Added `/home/soundar/CyberShield-wt-android/scripts/android_physical_acceptance.sh` (waits for authorized physical device, installs APK, tests `Home`, `SafeBrowserActivity`, `CallScreeningService`/`NotificationListenerService` bindings, Chrome comparison, and streams `logcat`).
- **Clean-Build Artifacts (`:app:clean`):**
  - `app-standard-release.apk`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/standard/release/app-standard-release.apk` (`SHA-256: dda54268a6b0da4196b5b1076908235b00e0714f403422ecfd279ed4ecfd332b`, `apksigner verify` PASS)
  - `app-advanced-release.aab`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/bundle/advancedRelease/app-advanced-release.aab` (`SHA-256: 2b1419adaf33821b260e0959587831fe9be1a26fe9cce38cd6d7b0a6fde621fe`, `jarsigner -verify` PASS)
  - `app-advanced-debug.apk`: `/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/advanced/debug/app-advanced-debug.apk` (`SHA-256: 95cd8d1936291565bd1906c44c45a20ec42f2df8206259db9d37218e7262af9d`)
- **Physical Device Acceptance:** **BLOCKED** (no physical device connected via ADB during this run; live WhatsApp notification testing on a real phone awaits device connection).

---

## 15. Pre-Acceptance Hardening (`MessagingStyle`, `IMPORTANCE_DEFAULT`, Safe Fixtures & Clean Build)

- **`NotificationShieldService.kt` Improvements:**
  - Added `extractNotificationBody()` supporting Android `MessagingStyle` (`Notification.EXTRA_MESSAGES`), `InboxStyle` / grouped summaries (`Notification.EXTRA_TEXT_LINES`), `EXTRA_BIG_TEXT`, and `EXTRA_TEXT`, ignoring empty group summaries without lines.
  - Reduced minimum message length from `8` to `4` characters so short phishing links/demands are not skipped.
  - Added `isOsRedactedNotification()` to handle English and localized Android 15 redaction strings safely without bypassing OS protection.
  - Switched notification channel to `msg_alerts_compact` with `NotificationManager.IMPORTANCE_DEFAULT`, silent sound, no vibration, and `setOnlyAlertOnce(true)` so alerts appear as compact non-intrusive notifications without heads-up popups.
- **`scripts/android_physical_acceptance.sh` Hardening:**
  - Replaced live `kuttymovies.com` URL with controlled non-routable RFC 2606 fixture `https://sbi-kyc-fixture.invalid/verify`.
  - Prefers `app-advanced-debug.apk` when permitted by Android/Play Protect and falls back to `app-standard-release.apk` if blocked.
  - Filters `logcat` strictly to `CyberShieldNotif:I CyberShieldVpn:I CyberShieldCall:I SafeBrowser:I DocumentScanner:I` so confidential messages, OTPs, private URLs, and unrelated app logs are excluded.
- **Clean-Build Artifacts (`:app:clean`):**
  - `app-standard-release.apk`: `SHA-256: ffcd72e0bdeec52f5aaff84cb736684a97eec909f58c0609a2d37b6f4c31cb61` (`apksigner verify` PASS)
  - `app-advanced-release.aab`: `SHA-256: 39ad7c77156f01c414679118100307d2aa7fc934d7fa0565` (`jarsigner -verify` PASS)
  - `app-advanced-debug.apk`: `SHA-256: 63be3120e0a14a3231dd5a28dcbee8b3225c4be4032093335652f1ffe395768b`
- **Physical-Device Status:** **WAITING FOR DEVICE** (`adb devices -l` returned `List of devices attached`).

---

## 16. Physical-Device Acceptance Results (`V2336`, Android 16 / API 36, Serial `10BE7G2CXX00178`)

- **Installation & Play Protect:**
  - `app-advanced-debug.apk` installed via `adb install -r` with Google Play Protect enabled (`Success`).
  - `Home` launched (`Status: ok`, `2537 ms`), `NotificationShieldService` bound (`INotificationListener$Stub$Proxy@dcecbfb`), `Messages: ACTIVE (Auto)` (`phys-home-top.png`).
- **Safe Browser Redirection Prevention (`phys-safebrowser-block.png`):**
  - `https://sbi-kyc-fixture.invalid/verify` intercepted in `SafeBrowserActivity` (`166 ms`, `HIGH · High-Risk Destination / Blocked Redirect`, `Brand impersonation / lookalike domain pattern`).
- **Document OCR & QR Scanning (`V2336`):**
  - `cs_test_qr.png` (`phys-qr-scan.png`): `HIGH · SUSPICIOUS DOCUMENT · Suspicious Payment QR`.
  - `cs_scanned_scam.pdf` (`phys-doc-scan.png`): `HIGH · SUSPICIOUS DOCUMENT · Credential / OTP theft request` + `High-risk link (sbi-kyc-verify.top)` via ML Kit on-device OCR.
- **Minimized & Locked-Screen Notification Detection (`org.cybershield.testnotifier`, privacy-filtered `logcat`):**
  - Minimized (`KEYCODE_HOME`):
    - `7001` (OTP + `sbi-kyc-verify.top`): `CS_NOTIF_E2E_LATENCY_MS=66` (`HIGH`, `Credential / OTP theft request`)
    - `7002` (Fake job + registration fee): `CS_NOTIF_E2E_LATENCY_MS=31` (`SUSPICIOUS`, `Fake job / advance-fee scam`)
    - `7003` (Tamil/Tanglish KYC/OTP): `CS_NOTIF_E2E_LATENCY_MS=28` (`HIGH`, `Banking / KYC impersonation`)
  - Locked Screen (`KEYCODE_SLEEP`):
    - `7004` (BESCOM utility scam): `CS_NOTIF_E2E_LATENCY_MS=30` (`SUSPICIOUS`, `Utility disconnection scam`)
    - `7005` (HDFC legitimate awareness): `0` false-positive alerts.
  - Channel verified in `dumpsys notification`: `msg_alerts_compact`, `mImportance=3` (`IMPORTANCE_DEFAULT`), `mSound=null`, `mVibrationEnabled=false`, `ONLY_ALERT_ONCE`.
- **Remaining Interactive Phone Checks (User Action Required):**
  - **Call Screening (`Call=Off`) & Local VPN (`VPN=Off`):** Requires interactive user approval of Android's OS `RoleManager` and `VpnService` consent dialogs via **Enable Protection** in CyberShield.
  - **Live WhatsApp Notification:** `com.whatsapp` is installed; requires an actual incoming WhatsApp message from a contact while `CyberShieldNotif:I` is monitored.

---

## 17. Final Physical-Device Acceptance Report (`V2336`, Android 16 / API 36, `10BE7G2CXX00178`)

- **All Protection Services Active (`phys-home-enabled.png`):**
  - `SYSTEM PROTECTION ACTIVE`: `Call: ACTIVE`, `Messages: ACTIVE (Auto)`, `VPN/DNS: ACTIVE`, `Redirection: DNS + Safe Browser`.
  - `Required Permissions`: `Call=OK` (`android.app.role.CALL_SCREENING` holder `org.cybershield.lab`), `MsgListener=OK` (`NotificationShieldService` bound), `Notif=OK`, `VPN=Ready` (`tun0` UP at `10.215.173.1/32`).
- **Live VPN DNS Domain Blocking (`tun0`):**
  - Blocked ad/redirect domain: `ping -c 1 -W 2 doubleclick.net` -> `ping: unknown host doubleclick.net`.
  - Legitimate domain: `ping -c 1 -W 2 example.com` -> `64 bytes from 104.20.23.154: icmp_seq=1 ttl=54 time=73.3 ms`.
- **Safe Browser vs. Chrome Comparison:**
  - `SafeBrowserActivity` (`https://sbi-kyc-fixture.invalid/verify`): `Status: ok` (`201 ms`), blocked pre-navigation (`phys-safebrowser-block.png`).
  - `com.android.chrome` (`https://example.com/`): `Status: ok` (`1504 ms`); Chrome relies on `ShieldVpnService` DNS-level intermediary blocking and cannot block internal JS/App-Link redirects to legitimate domains (`youtube.com`).
- **Minimized, Locked-Screen, PDF OCR & QR Verification:**
  - Minimized (`7001`–`7003`) + Locked-screen (`7004`–`7005`): `4/4` scam alerts in `28–66 ms` (`q_sat=0, q_drop=0`), `0` false positives, compact `IMPORTANCE_DEFAULT` notifications (`msg_alerts_compact`, `mImportance=3`, no sound/vibration/heads-up).
  - Physical-device PDF OCR (`cs_scanned_scam.pdf`) & QR (`cs_test_qr.png`) verified (`phys-doc-scan.png`, `phys-qr-scan.png`).
- **Untested / Live External-Traffic Items:**
  - No external WhatsApp message from a live third-party contact or live incoming carrier spam call arrived during the ADB capture window (`pkg=com.whatsapp` and `CallScreeningService` role bindings are verified active; end-to-end WhatsApp notification extraction was exercised via `NotificationShieldService` + `org.cybershield.testnotifier`, and `CallScreeningService` role assignment is active).

---

## 18. Complete Physical-Device Acceptance Matrix (`V2336`, Android 16 / API 36)

- **Physical-Device Performance & Reliability (`V2336`):**
  - Repeated cold launches (5x `am start -W`): `3077 ms`, `3067 ms`, `2922 ms`, `2998 ms`, `3098 ms` (`Status: ok`, `0` crashes).
  - Memory (`dumpsys meminfo`): `TOTAL PSS: 86,196 KB` (~84.2 MB), `Native Heap: 17,056 KB`, `Dalvik Heap: 17,784 KB`.
  - Controlled Safe Browser redirect fixtures (`http-redirect`, `js-redirect`, `meta-refresh`, `popup`, `intent-link`, `apk-download`): intercepted pre-navigation; `https://www.youtube.com/` loaded normally (`m.youtube.com`).
  - Document & QR matrix (14 synthetic formats): `cs_text_scam.pdf`, `cs_scanned_scam.pdf`, `cs_scam.docx`, `cs_scam.xlsx`, `cs_scam.pptx`, `cs_scam.txt`, `cs_scam.csv`, `cs_qr_upi.png`, `cs_qr_url.jpg`, `cs_qr_legit.webp`, `cs_encrypted.pdf`, `cs_large_16mb.pdf`, `cs_aadhaar_legit.pdf` verified on `V2336`; `cs_corrupt.pdf` verified on `cs-api35`.
- **Acceptance Matrix Summary:**
  - `PASS`: Synthetic Notification Listener (minimized & locked, `28–66 ms`), OS-Redacted `UNABLE TO VERIFY` safety, Local VPN DNS Blocking (`139+` blocked, `example.com` HTTP 200 OK), Safe Browser Redirect Prevention (`youtube.com` allowed), Document & QR Intelligence (`14` formats), Signed Threat Intel & Offline Cache, Compact UI & Privacy Logs.
  - `PASS (ROLE)`: `CallScreeningService` active (`holders=org.cybershield.lab`).
  - `NOT TESTED`: Live third-party WhatsApp / Gmail / Discord / LinkedIn / Messages traffic, uninstalled apps (WhatsApp Business, Telegram, Outlook, Instagram, Messenger), live incoming carrier spam call, physical Wi-Fi switch & physical device reboot.
  - `UNSUPPORTED`: Carrier call conversation audio interception; Chrome-internal JS/App-Link redirect blocking to legitimate domains.
- **PDF Report:** `docs/CyberShield-Android-Physical-Acceptance-Report.pdf` (also copied to `/home/soundar/CyberShield-lab/CyberShield-Android-Physical-Acceptance-Report.pdf`).

---

## 19. Browser Redirection Root-Cause Fix & Physical-Device Verification (`V2336`)

- **Root Cause of Physical-Device Kuttymovies Failure:**
  - `ThreatIntelStore.checkDomain("kuttymovies.com")` returned `matched=true, risk="SUSPICIOUS"` (`Suspected Unauthorized Streaming / Redirect Risk`), whereas `ShieldVpnService.runDnsLoop()` previously only blocked/notified when `match.risk == "HIGH"`. As a result, `kuttymovies.com` resolved normally (`74.206.228.78`) and fired zero CyberShield alerts.
  - Additionally, Chrome Secure DNS (DoH over HTTPS port 443) and Android Private DNS can bypass UDP port 53 VPN sinkholes when enabled, and Chrome's internal JS/App-Link redirects cannot be intercepted by third-party Android apps without root/accessibility abuse.
- **Targeted Fix (`ShieldVpnService.kt`):**
  - Updated `ShieldVpnService.runDnsLoop()` to block (`NXDOMAIN`), record (`VPN_DNS`), and log (`CS_VPN_DNS_BLOCK`) for both `HIGH` and `SUSPICIOUS` matched domains.
  - Replaced intrusive `threat_blocks` (`IMPORTANCE_HIGH`) with compact `threat_blocks_compact` (`IMPORTANCE_DEFAULT`, silent, no vibration, `ONLY_ALERT_ONCE`) displaying `REDIRECTION BLOCKED · <domain>`, `UNSAFE LINK · <domain>`, or `SUSPICIOUS WEBSITE · <domain>` with a `"Safe Browser"` action button.
- **Physical-Device Verification (`V2336`, Android 16):**
  - `ping kuttymovies.com` -> `ping: unknown host kuttymovies.com` (`CS_VPN_DNS_BLOCK risk=SUSPICIOUS domain=kuttymovies.com`).
  - `ping doubleclick.net` -> `ping: unknown host doubleclick.net` (`CS_VPN_DNS_BLOCK risk=HIGH domain=doubleclick.net`, `phys-vpn-kuttymovies-notif.png` showing `REDIRECTION BLOCKED · doubleclick.net` on `threat_blocks_compact`, `mImportance=3`).
  - `ping example.com` -> `64 bytes from 172.66.147.243: icmp_seq=1 ttl=54 time=50.3 ms`.
  - Safe Browser APK download fixture (`/apk-download` via `adb reverse`): blocked with `Automatic executable / APK download destination`.
- **Clean-Build Artifacts (`:app:clean`):**
  - `app-standard-release.apk`: `SHA-256: 4ab4313a81e56e43e05005c04b9af22c6983447e48c03fc0556f131c81253093` (`apksigner verify` PASS)
  - `app-advanced-release.aab`: `SHA-256: 5c1d5f53aba0c96bbe663c13ce3cb67c201d3a3c05e0301b1d56a1932a1c5766` (`jarsigner -verify` PASS)
  - `app-advanced-debug.apk`: `SHA-256: 6975d99724be0a26a69cbbc1e7c0e7d16fffab5132b0eac1294726c000012ea9`
