#!/usr/bin/env bash
set -euo pipefail

ADB="${ADB:-/home/soundar/.local/android-tools/platform-tools/adb}"
APK="${APK:-/home/soundar/CyberShield-wt-android/apps/android/app/build/outputs/apk/debug/app-debug.apk}"
PKG="org.cybershield.lab"

echo "=== CyberShield AI Android Physical-Device Validation Monitor ==="
$ADB devices -l

if ! $ADB get-state >/dev/null 2>&1; then
  echo "BLOCKED: No physical Android device attached or USB debugging unauthorized."
  echo "Connect device via USB -> Enable Developer Options -> Enable USB Debugging -> Accept RSA prompt."
  exit 2
fi

echo "1. Installing APK: $APK"
$ADB install -r "$APK"

echo "2. Launching CyberShield AI Dashboard"
$ADB shell am start -W -n "$PKG/.Home"

echo "3. Checking CallScreeningService Role & Active Services"
$ADB shell dumpsys role | grep -A4 CALL_SCREENING || true
$ADB shell dumpsys activity services "$PKG" || true

echo "4. Checking Private DNS (DoT) setting"
$ADB shell settings get global private_dns_mode || true

echo "5. Safe Test Fixtures for Manual Verification:"
echo "   - Safe Indian Bank URL: https://onlinesbi.sbi"
echo "   - Safe Search URL:      https://www.google.com"
echo "   - Lookalike Phish Test: https://paypa1-secure.example/login"
echo "   - Risky APK Test:       https://untrusted.example/update.apk"
echo "   - Suspicious Telemarketer Number: 1409123456"
echo "   - Legitimate Indian Mobile:       +919876543210"

echo "6. Streaming live CyberShield logcat (Ctrl+C to stop)..."
$ADB logcat -v time | grep -iE "cybershield|ShieldVpn|CallScreening|NavigationGuard"
