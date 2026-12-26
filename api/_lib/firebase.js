import crypto from 'node:crypto';
import { getApps, initializeApp, cert } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';

export const PROJECT_ID = 'cyber-shield-2026';
export const FEEDBACK_COLLECTION = 'extensionFeedback';
export const LIMITS_COLLECTION = 'extensionFeedbackLimits';
export const LEGACY_COLLECTION = 'feedback_submissions';
export const SESSION_COOKIE_NAME = 'cs_admin_session';

export const ALLOWED_CATEGORIES = [
  'Incorrect scam detection',
  'Missed scam detection',
  'Suspicious link incorrectly classified',
  'Website compatibility',
  'Document detection problem',
  'Performance problem',
  'UI problem',
  'Feature suggestion',
  'General feedback',
];

function parseServiceAccount(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    try {
      const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
      return JSON.parse(decoded);
    } catch {
      throw new Error('Invalid CS_FIREBASE_JSON format');
    }
  }
}

export function getAdminFirestore() {
  const emulatorHost = process.env.FIRESTORE_EMULATOR_HOST;
  if (!getApps().length) {
    if (emulatorHost) {
      initializeApp({ projectId: PROJECT_ID });
    } else {
      const creds = parseServiceAccount(process.env.CS_FIREBASE_JSON);
      if (!creds || !creds.private_key || !creds.client_email) {
        const err = new Error('CS_FIREBASE_JSON is not configured');
        err.code = 'MISSING_FIREBASE_CREDS';
        throw err;
      }
      initializeApp({
        credential: cert(creds),
        projectId: creds.project_id || PROJECT_ID,
      });
    }
  }
  return getFirestore();
}

export function getReviewToken() {
  return String(process.env.CS_REVIEW_TOKEN || '').trim();
}

export function timingSafeMatch(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (!bufA.length || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function hmacSign(payload, secret) {
  return crypto.createHmac('sha256', secret).update(payload).digest('base64url');
}

export function createSessionCookieValue(ttlSeconds = 3600 * 8) {
  const secret = getReviewToken();
  if (!secret) throw new Error('CS_REVIEW_TOKEN is not configured');
  const exp = Date.now() + ttlSeconds * 1000;
  const nonce = crypto.randomBytes(12).toString('hex');
  const payload = `${exp}.${nonce}`;
  const sig = hmacSign(payload, secret);
  return `${payload}.${sig}`;
}

export function verifySessionCookieValue(cookieVal) {
  const secret = getReviewToken();
  if (!secret || !cookieVal) return false;
  const parts = String(cookieVal).split('.');
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Date.now() || !nonce) return false;
  const expected = hmacSign(`${expStr}.${nonce}`, secret);
  return timingSafeMatch(sig, expected);
}

export function parseCookies(req) {
  const header = req.headers?.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

export function verifyAdminRequest(req) {
  const secret = getReviewToken();
  if (!secret) return { ok: false, reason: 'CS_REVIEW_TOKEN_UNCONFIGURED' };
  const auth = String(req.headers?.authorization || '');
  if (auth.startsWith('Bearer ')) {
    const token = auth.slice(7).trim();
    if (timingSafeMatch(token, secret)) return { ok: true, via: 'bearer' };
  }
  const cookies = parseCookies(req);
  if (verifySessionCookieValue(cookies[SESSION_COOKIE_NAME])) {
    return { ok: true, via: 'cookie' };
  }
  return { ok: false, reason: 'UNAUTHORIZED' };
}

export function setSessionCookie(req, res, value, maxAgeSeconds) {
  const isSecure = Boolean(
    req.headers?.['x-forwarded-proto'] === 'https' ||
    (process.env.VERCEL && !process.env.FIRESTORE_EMULATOR_HOST)
  );
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (isSecure) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

export function applySecurityHeaders(req, res, methods = 'GET,POST,OPTIONS') {
  const origin = String(req.headers?.origin || '');
  const isAllowedOrigin =
    origin === 'https://cybershield-admin-view.vercel.app' ||
    origin.startsWith('chrome-extension://') ||
    /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin);
  if (isAllowedOrigin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', methods);
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') return JSON.parse(req.body || '{}');
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 16384) throw new Error('Payload too large');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

export function sendJson(res, statusCode, payload) {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(payload));
}
