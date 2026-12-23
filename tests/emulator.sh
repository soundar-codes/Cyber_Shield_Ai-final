#!/usr/bin/env bash
# Explicitly limited to an offline disposable emulator. No role or microphone grants.
set -euo pipefail
umask 077
apk=${1:?Pass the debug APK path}
[[ ${CS_OFFLINE_VM:-} == 1 ]] || { echo "BLOCKED — disposable offline VM required"; exit 2; }
tools="${ANDROID_HOME:?Set ANDROID_HOME}/build-tools/35.0.0"
"$tools/apksigner" verify "$apk"
permissions=$("$tools/aapt" dump permissions "$apk")
grep -Fxq 'package: org.cybershield.lab' <<< "$permissions"
if grep -Fq android.permission.INTERNET <<< "$permissions"; then exit 1; fi
[[ $(adb -e shell getprop ro.kernel.qemu | tr -d '\r') == 1 ]]
[[ $(adb -e shell getprop sys.boot_completed | tr -d '\r') == 1 ]]
out=$(mktemp -d)
echo "$out"
adb -e install -r "$apk"
adb -e shell am start -W -n org.cybershield.lab/.Home | grep -F 'Status: ok'
sleep 3
adb -e shell pidof org.cybershield.lab >/dev/null
adb -e shell dumpsys activity activities | grep -E 'ResumedActivity.*org.cybershield.lab/.Home' >/dev/null
adb -e exec-out screencap -p > "$out/home.png"
test -s "$out/home.png"
adb -e shell dumpsys meminfo org.cybershield.lab > "$out/memory.txt"
ffmpeg -loglevel error -f lavfi -i 'flite=text=never share your password:voice=slt' -af 'apad=whole_len=64000' -ar 16000 -ac 1 -t 4 -bitexact -c:a pcm_s16le "$out/control.wav"
adb -e push "$out/control.wav" /sdcard/Download/cs-control.wav
echo "PASS — emulator startup only. Use the picker to check the synthetic control."
