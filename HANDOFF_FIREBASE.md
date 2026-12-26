# CyberShield AI — Firebase, User Feedback & Admin Dashboard Handoff

## 1. Architecture & Privacy Guarantees
- **Firebase Project:** `cyber-shield-2026` · **Firestore Database:** `(default)` · **Region:** `asia-south1` · **Plan:** Spark free plan.
- **Direct Public Firestore Access Denied:** `firestore.rules` keeps all client-side reads/writes blocked (`allow read, write: if false;`).
- **Server-Side Admin SDK (`api/_lib/firebase.js`):**
  - Uses `firebase-admin` with `CS_FIREBASE_JSON` (least-privilege service account JSON) in production and `FIRESTORE_EMULATOR_HOST` automatically in local emulator testing.
  - Protects admin routes via `CS_REVIEW_TOKEN` (`crypto.timingSafeEqual`) and HMAC-SHA256 `HttpOnly; SameSite=Strict` session cookies (`cs_admin_session`).
- **Collections:**
  - `extensionFeedback`: Stores ONLY sanitized feedback metadata (`receiptId`, `category`, `rating`, `status`, `platform`, `clientVersion`, `submissionHash`, `createdAt`, `createdAtMs`, `reviewedAt`, `reviewNote`, `legacy: false`).
  - `extensionFeedbackLimits`: Enforces per-client rate limiting (`20` submissions/hour) and `submissionHash` / `receiptId` duplicate prevention via Firestore transactions.
  - `feedback_submissions`: Legacy records kept strictly read-only and isolated (`Show Legacy (Separate)`), never mixed into `extensionFeedback` analytics or used for automatic AI training.

## 2. Files Added / Modified
- Server-side Vercel / Firebase integration:
  - `api/_lib/firebase.js`
  - `api/feedback.js` (`POST /api/feedback` strict allowlist rejecting any PII/content fields)
  - `api/admin/auth.js` (`GET`/`POST /api/admin/auth` login, logout, session check)
  - `api/admin/feedback.js` (`GET` analytics, filters, pagination, separate legacy view; `PATCH` `mark_reviewed` / `reopen`)
  - `firebase.json`, `vercel.json`
- Admin Dashboard (`https://cybershield-admin-view.vercel.app/cybershield-premium.html`):
  - `public/cybershield-premium.html`
  - `public/cybershield-premium.js`
- Browser Extension Feedback UI (`apps/browser-extension/`):
  - `apps/browser-extension/manifest.json` (updated `connect-src` CSP)
  - `apps/browser-extension/feedback.html`
  - `apps/browser-extension/feedback.js` (9 categories, optional 1–5 rating, `Send to admin` + `Save locally only`, duplicate prevention, offline retry queue)
  - `apps/browser-extension/worker.js`
- Tests:
  - `tests/firebase_feedback_e2e.py`
  - `tests/local.mjs`

## 3. Verified Test Results (Firestore Emulator + Brave)
- `npm test` (`tests/check.sh`): **PASS** (including `tests/local.mjs` privacy sink guards).
- `tests/feedback.py` (Brave): **PASS** (local save, invalid category, duplicate, reset, error handling).
- `tests/firebase_feedback_e2e.py` (Firestore Emulator `127.0.0.1:8085` + Brave `/usr/bin/brave-browser-stable`): **PASS**
  - Direct unauthenticated Firestore read/write: `403 PERMISSION_DENIED`.
  - Unauthenticated `/api/admin/feedback` and wrong-token `/api/admin/auth`: `401 Unauthorized`.
  - Disallowed PII field (`message`) on `POST /api/feedback`: `400 Bad Request`.
  - Extension `Save locally only`: `0` server records created.
  - Extension `Send to admin`: `1` record created (`receiptId: cs_...`), duplicate submission blocked.
  - Offline retry queue: queued while unreachable, flushed on recovery (`totalCount: 2`).
  - Admin Dashboard (`cybershield-premium.html`): login, KPI cards, category analytics, `Mark reviewed`, `Reopen feedback`, and `Logout` verified.

## 4. Remaining Configuration & Deployment Steps (Owner Action Required)
1. **Vercel Environment Variables (Production):**
   - Set `CS_FIREBASE_JSON` in Vercel Project Settings -> Environment Variables (least-privilege service account JSON for `cyber-shield-2026`).
   - Set `CS_REVIEW_TOKEN` in Vercel Project Settings -> Environment Variables (strong random admin secret).
2. **Firebase Auth / Rules Deployment (Optional, if deploying rules):**
   - `gcloud auth login` / `firebase login` is required for live CLI access to `cyber-shield-2026`.
   - `firestore.rules` already denies all public access (`allow read, write: if false;`).
3. **Production Deployment:**
   - Merge `feat/final-product-validation` into `main` (or deploy preview/prod via `vercel --prod`) after your explicit approval.
