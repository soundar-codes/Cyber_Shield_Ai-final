import crypto from 'node:crypto';
import {
  ALLOWED_CATEGORIES,
  FEEDBACK_COLLECTION,
  LIMITS_COLLECTION,
  PROJECT_ID,
  applySecurityHeaders,
  getAdminFirestore,
  readJsonBody,
  sendJson,
} from './_lib/firebase.js';

const ALLOWED_KEYS = new Set([
  'category',
  'rating',
  'receiptId',
  'submissionHash',
  'clientVersion',
  'platform',
]);

const RATE_WINDOW_MS = 60 * 60 * 1000;
const MAX_PER_WINDOW = 20;

function getClientBucketKey(req) {
  const fwd = String(req.headers?.['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = fwd || req.socket?.remoteAddress || 'unknown';
  return crypto.createHash('sha256').update(`cs-limit:${ip}`).digest('hex').slice(0, 24);
}

export default async function handler(req, res) {
  applySecurityHeaders(req, res, 'POST,OPTIONS');
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }
  if (req.method !== 'POST') {
    return sendJson(res, 405, { ok: false, error: 'Method not allowed' });
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    return sendJson(res, 400, { ok: false, error: 'Invalid JSON payload' });
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return sendJson(res, 400, { ok: false, error: 'Invalid payload object' });
  }

  // Reject any unexpected keys so private messages, URLs, OTPs, or documents can never be accepted.
  const keys = Object.keys(body);
  for (const k of keys) {
    if (!ALLOWED_KEYS.has(k)) {
      return sendJson(res, 400, {
        ok: false,
        error: `Disallowed field: ${k}. Only approved feedback metadata is permitted.`,
      });
    }
  }

  const category = String(body.category || '').trim();
  if (!ALLOWED_CATEGORIES.includes(category)) {
    return sendJson(res, 400, { ok: false, error: 'Invalid feedback category' });
  }

  let rating = null;
  if (body.rating !== undefined && body.rating !== null && body.rating !== '' && body.rating !== 0 && body.rating !== '0') {
    const parsed = Number(body.rating);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 5) {
      return sendJson(res, 400, { ok: false, error: 'Rating must be an integer between 1 and 5' });
    }
    rating = parsed;
  }

  const receiptId = String(body.receiptId || '').trim();
  if (!/^[a-zA-Z0-9_-]{12,64}$/.test(receiptId)) {
    return sendJson(res, 400, { ok: false, error: 'Valid random receiptId is required' });
  }

  const submissionHash = String(body.submissionHash || '').trim();
  if (submissionHash && !/^[a-fA-F0-9]{16,64}$/.test(submissionHash)) {
    return sendJson(res, 400, { ok: false, error: 'Invalid submissionHash' });
  }

  const clientVersion = String(body.clientVersion || 'unknown').slice(0, 32).replace(/[^a-zA-Z0-9._-]/g, '');
  const platform = String(body.platform || 'browser-extension').slice(0, 32).replace(/[^a-zA-Z0-9._-]/g, '');

  let db;
  try {
    db = getAdminFirestore();
  } catch (err) {
    return sendJson(res, 503, { ok: false, error: err.message || 'Database unavailable' });
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const bucketId = getClientBucketKey(req);
  const dedupKey = submissionHash ? `dedup_${submissionHash}` : `receipt_${receiptId}`;

  const feedbackRef = db.collection(FEEDBACK_COLLECTION).doc(receiptId);
  const limitRef = db.collection(LIMITS_COLLECTION).doc(bucketId);
  const dedupRef = db.collection(LIMITS_COLLECTION).doc(dedupKey);

  try {
    const outcome = await db.runTransaction(async (tx) => {
      const [existingDoc, dedupDoc, limitDoc] = await Promise.all([
        tx.get(feedbackRef),
        tx.get(dedupRef),
        tx.get(limitRef),
      ]);

      if (existingDoc.exists || dedupDoc.exists) {
        return { duplicate: true, receiptId: existingDoc.exists ? receiptId : (dedupDoc.data()?.receiptId || receiptId) };
      }

      const limitData = limitDoc.exists ? limitDoc.data() : null;
      const windowStart = limitData?.windowStartMs && (nowMs - limitData.windowStartMs) < RATE_WINDOW_MS
        ? limitData.windowStartMs
        : nowMs;
      const count = windowStart === limitData?.windowStartMs ? (Number(limitData.count) || 0) : 0;

      if (count >= MAX_PER_WINDOW) {
        return { rateLimited: true };
      }

      tx.set(feedbackRef, {
        receiptId,
        category,
        rating,
        status: 'pending',
        source: 'extension',
        platform,
        clientVersion,
        submissionHash: submissionHash || null,
        legacy: false,
        projectId: PROJECT_ID,
        createdAt: nowIso,
        createdAtMs: nowMs,
        reviewedAt: null,
      });

      tx.set(dedupRef, {
        receiptId,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + 24 * 60 * 60 * 1000,
      });

      tx.set(limitRef, {
        windowStartMs: windowStart,
        count: count + 1,
        updatedAtMs: nowMs,
      });

      return { created: true, receiptId };
    });

    if (outcome.duplicate) {
      return sendJson(res, 409, {
        ok: false,
        duplicate: true,
        receiptId: outcome.receiptId,
        error: 'Duplicate feedback submission prevented',
      });
    }

    if (outcome.rateLimited) {
      return sendJson(res, 429, {
        ok: false,
        error: 'Rate limit exceeded. Please try again later.',
      });
    }

    return sendJson(res, 201, {
      ok: true,
      receiptId: outcome.receiptId,
      status: 'pending',
      createdAt: nowIso,
    });
  } catch (err) {
    return sendJson(res, 500, { ok: false, error: 'Failed to store feedback' });
  }
}
