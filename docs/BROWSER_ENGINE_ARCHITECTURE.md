# CyberShield AI Mobile Browser — Architecture, Security, Licensing & User Guide

**Branch:** `feat/cybershield-premium-mobile-browser`  
**Selected Engine:** Hardened Android System WebView (Chromium-backed, Play-updated) + CyberShield Kotlin/Compose Multi-Tab Browser Shell

## 1. Engine Evaluation & Selection
| Criterion | Android System WebView (Selected) | Custom Chromium Fork (Rejected) | Mozilla GeckoView (Rejected) |
|---|---|---|---|
| **Security Updates** | Automatic via Google Play / Android OS | Manual rebase & multi-hour C++ builds | Manual AAR dependency bumps |
| **APK Size & Build** | ~60–110 MB, builds offline in ~2 min | >100 GB source, >250 MB APK | +45–60 MB/ABI, requires external Maven |
| **Ad & Tracker Blocking** | `shouldInterceptRequest` + cosmetic CSS | Native C++ subresource filter | WebExtension / `ContentBlocking` |
| **Redirection Shield** | `shouldOverrideUrlLoading`, `onPageStarted`, `onCreateWindow`, `setDownloadListener` | Native navigation throttle | `NavigationDelegate` |
| **AI Webpage Protection** | Read-only DOM extraction (`evaluateJavascript`) excluding passwords/OTP/composers | Native renderer | WebExtension content script |
| **Video / DRM / Auth** | Full Chromium Widevine/EME & OAuth compatibility | Full | Full |

## 2. Open-Source Licensing & Attribution
- **Android Jetpack / Compose / Material 3 / AndroidX:** Apache License 2.0.
- **Vosk Android (`com.alphacephei:vosk-android`):** Apache License 2.0 (foreground consent-gated speech cues).
- **ZXing Core (`com.google.zxing:core:3.5.3`):** Apache License 2.0 (on-device QR decoding).
- **Google ML Kit Text Recognition (`com.google.mlkit:text-recognition:16.0.1`):** Google APIs Terms / bundled on-device Latin OCR.
- **Community Filter & Intelligence Design:** `ContentBlocker.kt` implements EasyList / EasyPrivacy-compatible network and cosmetic rule evaluation (`ThreatIntelStore.kt` bundles OpenPhish, StevenBlack/HaGeZi-derived ad/redirect domains, and reviewed streaming indicators). No proprietary Brave code or branding is used.

## 3. Privacy & Security Audit Summary
- **Sandboxing & Origin Isolation:** `allowFileAccess = false`, `allowContentAccess = false`, `mixedContentMode = MIXED_CONTENT_NEVER_ALLOW`, `javaScriptCanOpenWindowsAutomatically = false`.
- **TLS Integrity:** `onReceivedSslError` always calls `handler?.cancel()` (never `handler.proceed()`).
- **Secret Exclusion:** `WebpageAiAnalyzer.DOM_EXTRACTION_JS` explicitly skips `input`, `textarea`, `select`, and `[contenteditable]`; `MessageClassifier.redactSensitive` scrubs OTPs, PANs, account IDs, and tokens.
- **Private Tabs:** `domStorageEnabled = false`, third-party cookies disabled, and visited URLs are never written to `BrowserStore` history.
- **Play Protect Compatibility:** Standard release APK omits `BIND_NOTIFICATION_LISTENER_SERVICE`; Advanced QA/Play variant keeps it strictly for consented local notification screening.

## 4. Known Limitations & Maintenance Plan
- **Third-Party Browsers (Chrome):** External apps cannot intercept Chrome-internal JavaScript or App-Link redirects without root/accessibility abuse; CyberShield protects Chrome at the DNS level via `ShieldVpnService` (subject to Chrome Secure DNS / Private DNS) and provides full pre-navigation protection inside CyberShield AI Browser.
- **YouTube Ad Filtering:** Best-effort (`ytd-ad-slot-renderer`, `.ytp-ad-overlay-container`, `/youtubei/v1/player/ad`); never bypasses DRM, login, or YouTube Premium, and can be toggled per site in Shields.
- **Android 15+ OS Redaction:** When the OS hides OTP-like notifications (`Sensitive notification content hidden`), CyberShield marks them `UNABLE TO VERIFY` with a `Share to Scan` action rather than bypassing OS protection.
