# Unified integration validation — 2026-12-31

Status: offline validation passed; release remains on hold. No main merge or deployment authorized.

Base: integration commit `f8c9290` (includes `main` at `14f63fa`, browser validation at `a24cb9e`, and Android at `1d18af5`).

## Fresh evidence

- `npm test`: PASS (including JS syntax, local privacy guards, worker, signed update, data and approval checks, model reproduction, Android static policy and asset export). The release refusal inside this suite is intentional.
- Security, AI, dataset commands: 3/3 each; performance: 1/1; threat-intelligence mock checks passed.
- Android permission/manifest/TLS/consent source guards: PASS. Five temporary negative mutations (backup enabled, cleartext enabled, default high-risk call blocking enabled, TLS error bypass, unprotected notification service) were rejected.
- Model reproduction: max weight/bias delta 1.67e-16; maximum golden margin delta 4.44e-16; tolerance 1e-12. Committed model and golden vectors unchanged. The reproduced model is written only to a temporary directory. The original model SHA-256 is `7422d4049b81d73d21f171f55181e5788296a8e0ae6e6c645f49afdb253a6ec9`.
- Android asset export: 10/10 committed probability vectors within 1e-4, byte-exact reputation data, idempotent generation, refusal to overwrite different existing assets. No retraining. The two generated assets remain local build inputs, not new model commits.
- Android Gradle JVM tests, lint and APK build: BLOCKED (Gradle/SDK unavailable in this workspace).
- Browser renderer and installed browser E2E: BLOCKED (Chromium executable missing; Playwright download rejected with HTTP 403).
- Full live Firebase, independent offline network canary audit, actual phone notifications/DNS/voice tests and device-specific performance: NOT VERIFIED.
- `security/release.py`: intentionally BLOCKED, six review checklist groups remain open.

## Reproduce runtime checks on a configured isolated host

Use a fresh checkout of the integration branch; don't run against personal messages or deploy.

```bash
npm test
npm run test:security
npm run test:ai
npm run test:datasets
python scripts/prepare_android_assets.py --output-dir apps/android/app/src/main/assets
npm run test:android
python -m playwright install chromium
npm run test:browser
npm run test:warnings
npm run test:feedback
npm run test:admin
```

Android needs compatible Gradle, JDK 17, SDK 35, cached Gradle dependencies for offline mode, and authorized emulator/physical-device checks. The two exported assets come directly from committed browser data. If existing assets differ, use a separate clean checkout and investigate rather than overwriting them. The licensed Vosk voice assets are not in Git and must be provisioned separately before voice acceptance. Follow the existing release checklist and obtain owner/independent reviewer approval before a main merge or production deployment.
