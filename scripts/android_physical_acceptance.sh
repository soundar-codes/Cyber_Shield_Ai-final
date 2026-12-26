#!/usr/bin/env bash
set -euo pipefail

ADB="${ADB:-/home/soundar/.local/android-tools/platform-tools/adb}"
MODE="${1:-standard}" # "standard" or "--advanced"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STD_APK="$ROOT_DIR/apps/android/app/build/outputs/apk/standard/release/app-standard-release.apk"
ADV_APK="$ROOT_DIR/apps/android/app/build/outputs/apk/advanced/debug/app-advanced-debug.apk"
LOG_FILE="/tmp/cybershield_physical_acceptance_$(date +%Y%m%d_%H%M%S).log"

echo "=== CyberShield AI Physical-Device Acceptance Runner ==="
echo "Waiting for an authorized physical Android device via ADB (USB debugging enabled)..."

while true; do
  SERIAL="$("$ADB" devices -l | awk 'NR>1 && $2=="device" && $1 !~ /^emulator-/ {print $1; exit}')"
  if [[ -n "$SERIAL" ]]; then
    break
  fi
  sleep 2
done

echo "Connected physical device: $SERIAL"
MODEL="$("$ADB" -s "$SERIAL" shell getprop ro.product.model | tr -d '\r')"
REL="$("$ADB" -s "$SERIAL" shell getprop ro.build.version.release | tr -d '\r')"
SDK="$("$ADB" -s "$SERIAL" shell getprop ro.build.version.sdk | tr -d '\r')"
echo "Device: $MODEL (Android $REL, API $SDK)"

if [[ "$MODE" == "--advanced" ]]; then
  APK="$ADV_APK"
else
  APK="$STD_APK"
fi

echo "[1/6] Installing $APK..."
"$ADB" -s "$SERIAL" install -r "$APK"

echo "[2/6] Cold-launching CyberShield Home..."
"$ADB" -s "$SERIAL" logcat -c
"$ADB" -s "$SERIAL" shell am start -W -n org.cybershield.lab/.Home

echo "[3/6] Verifying Safe Browser pre-navigation block (kuttymovies.com)..."
"$ADB" -s "$SERIAL" shell am start -W -n org.cybershield.lab/.SafeBrowserActivity -d "https://kuttymovies.com/"
sleep 2

echo "[4/6] Checking CallScreeningService, VpnService & NotificationListenerService bindings..."
"$ADB" -s "$SERIAL" shell dumpsys role | grep -E "CALL_SCREENING|org.cybershield.lab" || true
"$ADB" -s "$SERIAL" shell dumpsys notification | grep -E "NotificationShieldService|org.cybershield.lab" || true

echo "[5/6] Triggering Chrome link test (OS/browser boundary comparison)..."
"$ADB" -s "$SERIAL" shell am start -a android.intent.action.VIEW -d "https://example.com/" com.android.chrome || echo "Chrome not installed or restricted"

echo "[6/6] Monitoring live CyberShield logcat (Ctrl+C to stop)..."
echo "Perform manual checks now:"
echo "  - Send a test WhatsApp message (advanced variant with Notification Access enabled)"
echo "  - Share/scan a PDF or QR image in CyberShield Document & PDF Intelligence"
echo "  - Enable Local DNS VPN and place a test call"
echo "Saving logs to $LOG_FILE"
"$ADB" -s "$SERIAL" logcat -v time | grep --line-buffered -E "CyberShield|CS_NOTIF_|NotificationShield|ShieldVpn|SafeBrowser|CallReputation" | tee "$LOG_FILE"
