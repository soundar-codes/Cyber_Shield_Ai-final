#!/usr/bin/env bash
set -euo pipefail

ADB="${ADB:-/home/soundar/.local/android-tools/platform-tools/adb}"
MODE="${1:-auto}" # "auto" (prefers advanced if permitted, falls back to standard), "standard", or "advanced"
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

INSTALLED_VARIANT=""
if [[ "$MODE" == "standard" ]]; then
  "$ADB" -s "$SERIAL" install -r "$STD_APK"
  INSTALLED_VARIANT="standard"
elif [[ "$MODE" == "advanced" ]]; then
  "$ADB" -s "$SERIAL" install -r "$ADV_APK"
  INSTALLED_VARIANT="advanced"
else
  if "$ADB" -s "$SERIAL" install -r "$ADV_APK"; then
    INSTALLED_VARIANT="advanced"
  else
    echo "Advanced variant install blocked/rejected by device policy; falling back to Play-Safe standard release APK..."
    "$ADB" -s "$SERIAL" install -r "$STD_APK"
    INSTALLED_VARIANT="standard"
  fi
fi
echo "Installed variant: $INSTALLED_VARIANT"

echo "[1/6] Cold-launching CyberShield Home..."
"$ADB" -s "$SERIAL" logcat -c
"$ADB" -s "$SERIAL" shell am start -W -n org.cybershield.lab/.Home
sleep 2

echo "[2/6] Testing minimized & locked-screen state..."
"$ADB" -s "$SERIAL" shell input keyevent KEYCODE_HOME
sleep 1
"$ADB" -s "$SERIAL" shell input keyevent KEYCODE_SLEEP || true
sleep 1

echo "[3/6] Verifying Safe Browser with controlled non-routable redirect fixture..."
"$ADB" -s "$SERIAL" shell am start -W -n org.cybershield.lab/.SafeBrowserActivity -d "https://sbi-kyc-fixture.invalid/verify"
sleep 2

echo "[4/6] Checking CallScreeningService, VpnService & NotificationListenerService bindings..."
"$ADB" -s "$SERIAL" shell dumpsys role | grep -E "CALL_SCREENING|org.cybershield.lab" || true
"$ADB" -s "$SERIAL" shell dumpsys notification | grep -E "NotificationShieldService|org.cybershield.lab" || true

echo "[5/6] Checking Chrome availability (OS browser boundary comparison)..."
"$ADB" -s "$SERIAL" shell pm list packages com.android.chrome || echo "Chrome not installed"

echo "[6/6] Streaming privacy-filtered CyberShield logs (no message bodies, OTPs, or unrelated apps)..."
echo "Manual device tests to perform now:"
echo "  1. Enable Notification Access (advanced) + Local DNS VPN + Call Screening in CyberShield"
echo "  2. Send a test WhatsApp message while CyberShield is minimized and while screen is locked"
echo "  3. Scan a test PDF & QR image in Document & PDF Intelligence"
echo "  4. Place a test call while CyberShield is in background"
echo "Saving filtered logs to $LOG_FILE (Ctrl+C to stop)"
"$ADB" -s "$SERIAL" logcat -v time -s CyberShieldNotif:I CyberShieldVpn:I CyberShieldCall:I SafeBrowser:I DocumentScanner:I | tee "$LOG_FILE"
