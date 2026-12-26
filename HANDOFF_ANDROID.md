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
