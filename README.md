# CyberShield AI • development only

Current checkpoint 26 • Start with docs/UBUNTU.md. The optional watch panel supports a temporary, permission-scoped document session on synthetic fixtures. No continuous protection after closing. See docs/KNOWN_LIMITATIONS.md.

**Release blocked.** Do not deploy any root services, run legacy code, or use real private communications. Historical setup guides refer to v3.2 only. Read docs/PROGRESS.md and docs/audits/BASELINE_AUDIT.md first.

Use a clean checkout with Git history including f100e53. Node 24 and a Python virtual environment with ml/requirements.txt are needed. No external inference or credentials.

    python ml/baseline.py
    python tests/model_repro.py
    node tests/local.mjs
    node tests/updates.mjs
    node tests/admin.mjs
    python tests/android.py
    python apps/admin-dashboard/report.py
    python security/release.py

The final command intentionally exits nonzero. Baseline regenerates timing data. The model reproduction test trains only in a temporary directory and checks against the committed model without overwriting it. The dashboard reads committed pilot measurements in docs/local-v2.json. To refresh those numbers capture successful local.mjs output into that file first. Open apps/admin-dashboard/index.html locally. No live identity integration.

For isolated manual review only, use a fresh Chromium profile without sync. Load unpacked apps/browser-extension. Select a short, visible single text node on a controlled HTTPS fixture, click the extension and Scan selection. Try “Never share your OTP” and “Send me your password now”. Clear the result. No continuous protection. See docs/ANDROID_FEASIBILITY.md for Android setup.

Legacy sources are isolated for compatibility work. Legacy manifest and web pages have disabled extensions. Git history retains original paths. Root hosting configs are restricted to public/ and Firestore client access is denied in source only. A deployment would change existing behavior and requires owner review. Branch pushes could trigger external preview integrations. Disable those before remote review.
Run bash tests/check.sh for the offline regression suite and expected release refusal.

## Unified integration validation

Run `npm test` for offline source/model checks. For a clean Android checkout, export the existing committed browser weights and reputation database without retraining:

```bash
python scripts/prepare_android_assets.py --output-dir apps/android/app/src/main/assets
npm run test:android
```

The export refuses to overwrite a differing local asset. The optional Vosk voice model (`voice04`) is not tracked and needs separate licensed asset provisioning and device validation. Android requires a configured SDK 35 and compatible Gradle/JDK 17; both product flavors must be tested. The static source and export checks do not prove that Android builds or runs. The browser suites additionally need Playwright Chromium and an isolated browser profile. Release remains blocked until the existing checklist is independently signed off.
