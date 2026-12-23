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
