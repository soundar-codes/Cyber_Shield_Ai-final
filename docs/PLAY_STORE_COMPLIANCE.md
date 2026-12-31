# CyberShield AI Android — Google Play Policy, Privacy & Data Safety Disclosure

## 1. Two-Variant Distribution Model
- **`standard` (`0.8-standard`, APK):** Designed for direct/sideloaded installation without triggering Google Play Protect India Enhanced Fraud Protection (`BIND_NOTIFICATION_LISTENER_SERVICE` is excluded). Provides Share-to-Scan, Paste-to-Scan, Storage Access Framework Document/QR/OCR Scan, Local DNS `VpnService`, `SafeBrowserActivity`, and `CallScreeningService`.
- **`advanced` (`0.8-advanced`, Signed AAB):** Designed exclusively for **Google Play Console Internal / Closed Testing & Review**, declaring `BIND_NOTIFICATION_LISTENER_SERVICE` (`NotificationShieldService`) for automatic local classification of accessible incoming messaging notifications.

## 2. Prominent Permission Disclosures
- **`BIND_SCREENING_SERVICE` (`Screen.kt`):** Screens incoming calls locally using carrier verification status and local prefix/spoofing heuristics. Phone numbers are masked (`***XXXX`) and never uploaded.
- **`BIND_VPN_SERVICE` (`ShieldVpnService.kt`):** Establishes a local-only DNS sinkhole (`10.215.173.2` / `fd00:10:215:173::2`) to block known phishing and malicious ad/redirect domains (`reputation-db.json` + signed OpenPhish feed). Normal web traffic bypasses the TUN interface; no root certificate or HTTPS interception is used.
- **`BIND_NOTIFICATION_LISTENER_SERVICE` (`advanced` variant only, `NotificationShieldService.kt`):** Analyses accessible incoming notification text strictly on-device (`ScamModelV2` + `MessageClassifier`). Pure OTP/2FA login codes are excluded. Raw notification text is never retained in cache/storage or uploaded.
- **Storage Access Framework (`OpenDocument`):** Used for user-selected PDF, DOCX, XLSX, PPTX, TXT, and image/QR files. No broad `MANAGE_EXTERNAL_STORAGE` or `READ_MEDIA_*` permissions are requested.

## 3. Google Play Data Safety Summary
- **Data collected:** None (all message, URL, PDF, OCR, QR, and call checks run 100% locally on-device).
- **Data shared with third parties:** None.
- **Network connections:** Optional user-triggered or scheduled download of the signed OpenPhish public threat-hash feed (`feed.json` via HTTPS) and DNS forwarding of allowed queries to `1.1.1.1`/`8.8.8.8` when local VPN is active.
- **Encryption in transit:** `cleartextTrafficPermitted="false"` enforced in `src/release/res/xml/network_security_config.xml`.
