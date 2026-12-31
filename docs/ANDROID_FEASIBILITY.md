# CyberShield • isolated test devices only

| Function | Capability | Branch state |
|---|---|---|
| Pre-ring screening | User selects screening role where available. Incoming response required within five seconds. | Immediate allow, no number processing. May replace existing screening. |
| Unknown or spoofed caller | Identity and intent unverified | Always allow. No silent termination. |
| Reputation and opt-in rejection | Needs verified offline data, expiry, emergency safeguards, review, allowlist and undo | Disabled |
| Carrier speech | Screening supplies call details, no ordinary cellular audio stream | Unsupported, no workarounds |
| Imported recording | Require lawful source and participant consent, visible local-only mode, bounded decoder, stop and discard | No decoder, speech model, WER or battery evidence |
| VoIP or OEM | Separate owned call stack with consent or formal privileged integration | Research only. No autonomous hangup |

References https://developer.android.com/reference/android/telecom/CallScreeningService and https://developer.android.com/media/platform/sharing-audio-input

Build candidate on Ubuntu with JDK 17, Gradle 8.11.1, Android SDK 35 and reviewed dependency access. Set ANDROID_HOME, then from apps/android run gradle --no-daemon :app:assembleDebug :app:lintDebug :app:bundleRelease . Configured min 29, target 35. Confirm store target policy before distribution. Release signing absent. This runner has no Gradle, Android SDK or emulator. No builds verified. Inspect merged manifests, test denial, revocation, reboot, unknown and emergency fixtures on emulator, inspect storage and measure cold start against five seconds before widening access. Never exercise real emergency calls.

Follow-up • sdkmanager could not retrieve repository manifests or install platforms;android-35. No accepted SDK licenses supplied. Java 21 runtime only, no Gradle or emulator here. Host Java test via ECJ 3.40.0 targeting Java 17. AudioWindow is an isolated, unwired PCM energy counter, not voice identification, ASR or fraud detection. Requires a trusted consent predicate and a bounded local stream closed by caller on cancel. Never route a live call or arbitrary external provider into it. No input picker enabled.

Ubuntu shell with JDK 17, Gradle 8.11.1 and Android command-line tools installed, from repository root, review licenses interactively:

    export ANDROID_HOME="$HOME/Android/Sdk"
    export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"
    sdkmanager --licenses
    sdkmanager "platforms;android-35" "build-tools;35.0.0" "platform-tools"
    out=$(mktemp -d)
    javac --release 17 -d "$out" apps/android/app/src/main/java/org/cybershield/lab/AudioWindow.java tests/AudioTest.java
    java -cp "$out" AudioTest
    cd apps/android
    gradle --no-daemon :app:assembleDebug :app:lintDebug :app:testDebugUnitTest
    apk=app/build/outputs/apk/debug/app-debug.apk
    "$ANDROID_HOME/build-tools/35.0.0/apksigner" verify --verbose "$apk"
    apkanalyzer manifest permissions "$apk"
    adb -e install -r "$apk"
    adb -e shell am start -n org.cybershield.lab/.Home

Use a disposable API 35 emulator only. Test role denial, granting and revocation. Verify normal incoming synthetic calls ring with and without the role. No automated device tests yet. Gradle test task alone is not evidence of device coverage.

### 0.2 lab supersedes prior build status
Built in this environment using verified Gradle 8.11.1 distribution, Corretto 17, Android platform 35 r02 and build tools 35.0.0 matched to repository checksums. Initial SDK manager failed to fetch manifests. Direct official archives and the session's configured network proxy resolved the build. Online lint reported dependency versions and backup configuration. Added explicit pre-31 and post-31 backup exclusions and icon. Final clean offline Gradle assembleDebug, lintDebug and testDebugUnitTest successful (52 tasks, offline lint no issues, two host tests passed). Offline lint does not clear dependency advisories. APK v2 signature and metadata in apk-checks.txt. Only package-specific internal dynamic receiver permission. No device tests, emulator, verified risk list, blocking, ASR or audio picker. No production signing.
On API 30+ the app can display the platform number-verification status while Home is resumed, clears on pause or after 15 seconds, and always allows incoming calls. It may be hidden by the incoming call UI. No retained number or call history. No inference about intent. Reference https://developer.android.com/reference/android/telecom/Call.Details#getCallerNumberVerificationStatus()

## Version 0.3 speech lab
Build Android with the speech download and extraction step in RUN.md first. Public model assets excluded from Git. Debug APK is independently signed by the generated test key. Three JVM unit tests and a clean offline Gradle build. No KVM, emulator or paired device. Install on disposable device only. Deny, allow and revoke role. Use only synthetic recordings, select a supported Android local document provider and explicitly confirm consent. Data stays in app memory except bundled public model copied to noBackupFilesDir. The system picker can retain recent items independently. No persistent URI grants. Cancel closes stream and suppresses results, native initialization or recognition in progress can delay resource release. No audio transmission. Public Vosk API model small-en-in 0.4, 16kHz mono signed PCM, exact 44-byte header, up to 30 seconds, multiples of 20 ms. No transcript display or retention, counts only. Not a fraud signal. Number verification remains ephemeral. Unknown calls allowed. No reputation, microphone, intercept, auto hangup or blocking.
Host-only voice-smoke.json used six synthetic flite clips. No Android language, privacy, power, pause/resume, native library or device evidence. Official Vosk model catalog https://alphacephei.com/vosk/models and whisper.cpp https://github.com/ggml-org/whisper.cpp are starting points. Chose Vosk for small Indian English mobile model and streaming API. No claims about other languages or Whisper accuracy. Check debug dependency notices, signed distribution licensing and consent before further use.

## Development 45

[Current functionality and open gates](automatic/ACCEPTANCE.md) supersede historical descriptions. Production remains blocked.
