import {
  ALLOWED_CATEGORIES,
  FEEDBACK_COLLECTION,
  LEGACY_COLLECTION,
  PROJECT_ID,
  applySecurityHeaders,
  getAdminFirestore,
  readJsonBody,
  sendJson,
  verifyAdminRequest,
} from '../_lib/firebase.js';

function toIsoDateMs(dateStr, endOfDay = false) {
  if (!dateStr) return null;
  const suffix = endOfDay ? 'T23:59:59.999Z' : 'T00:00:00.000Z';
  const ms = Date.parse(dateStr.includes('T') ? dateStr : `${dateStr}${suffix}`);
  return Number.isFinite(ms) ? ms : null;
}

export default async function handler(req, res) {
  applySecurityHeaders(req, res, 'GET,PATCH,OPTIONS');
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }

  const auth = verifyAdminRequest(req);
  if (!auth.ok) {
    return sendJson(res, 401, { ok: false, error: 'Unauthorized', reason: auth.reason });
  }

  let db;
  try {
    db = getAdminFirestore();
  } catch (err) {
    return sendJson(res, 503, { ok: false, error: err.message || 'Database unavailable' });
  }

  if (req.method === 'GET') {
    try {
      const url = new URL(req.url, 'http://localhost');
      const statusFilter = url.searchParams.get('status') || 'all';
      const categoryFilter = url.searchParams.get('category') || 'all';
      const fromMs = toIsoDateMs(url.searchParams.get('from'), false);
      const toMs = toIsoDateMs(url.searchParams.get('to'), true);
      const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10) || 1);
      const pageSize = Math.min(50, Math.max(1, parseInt(url.searchParams.get('pageSize') || '10', 10) || 10));
      const includeLegacy = url.searchParams.get('includeLegacy') === '1';

      const snap = await db.collection(FEEDBACK_COLLECTION).orderBy('createdAtMs', 'desc').limit(500).get();
      const allRecords = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));

      const categoryCounts = Object.fromEntries(ALLOWED_CATEGORIES.map((c) => [c, 0]));
      let pendingCount = 0;
      let reviewedCount = 0;
      let falsePositiveCount = 0;
      let missedScamCount = 0;
      let ratingSum = 0;
      let ratingCount = 0;

      for (const rec of allRecords) {
        if (rec.status === 'reviewed') reviewedCount++;
        else pendingCount++;
        if (rec.category === 'Incorrect scam detection' || rec.category === 'Suspicious link incorrectly classified') {
          falsePositiveCount++;
        }
        if (rec.category === 'Missed scam detection') {
          missedScamCount++;
        }
        if (rec.category && Object.prototype.hasOwnProperty.call(categoryCounts, rec.category)) {
          categoryCounts[rec.category]++;
        }
        if (typeof rec.rating === 'number' && rec.rating >= 1 && rec.rating <= 5) {
          ratingSum += rec.rating;
          ratingCount++;
        }
      }

      const filtered = allRecords.filter((rec) => {
        if (statusFilter !== 'all' && rec.status !== statusFilter) return false;
        if (categoryFilter !== 'all' && rec.category !== categoryFilter) return false;
        const ts = Number(rec.createdAtMs || Date.parse(rec.createdAt || '') || 0);
        if (fromMs !== null && ts < fromMs) return false;
        if (toMs !== null && ts > toMs) return false;
        return true;
      });

      const totalFiltered = filtered.length;
      const totalPages = Math.max(1, Math.ceil(totalFiltered / pageSize));
      const safePage = Math.min(page, totalPages);
      const startIdx = (safePage - 1) * pageSize;
      const items = filtered.slice(startIdx, startIdx + pageSize).map((rec) => ({
        id: rec.id,
        receiptId: rec.receiptId || rec.id,
        category: rec.category,
        rating: rec.rating ?? null,
        status: rec.status || 'pending',
        platform: rec.platform || 'browser-extension',
        clientVersion: rec.clientVersion || 'unknown',
        createdAt: rec.createdAt || null,
        reviewedAt: rec.reviewedAt || null,
        reviewNote: rec.reviewNote || null,
      }));

      let legacyRecords = [];
      if (includeLegacy) {
        const legSnap = await db.collection(LEGACY_COLLECTION).limit(50).get();
        legacyRecords = legSnap.docs.map((d) => ({
          id: d.id,
          type: d.data()?.type || 'LEGACY',
          verificationStatus: d.data()?.verificationStatus || 'LEGACY_READONLY',
          timestamp: d.data()?.timestamp || null,
          legacy: true,
        }));
      }

      return sendJson(res, 200, {
        ok: true,
        projectId: PROJECT_ID,
        database: '(default)',
        firebaseConnected: true,
        analytics: {
          totalCount: allRecords.length,
          pendingCount,
          reviewedCount,
          falsePositiveCount,
          missedScamCount,
          averageRating: ratingCount ? Number((ratingSum / ratingCount).toFixed(2)) : null,
          ratingCount,
          categoryCounts,
        },
        pagination: {
          page: safePage,
          pageSize,
          totalFiltered,
          totalPages,
        },
        items,
        legacyRecords,
      });
    } catch (err) {
      return sendJson(res, 500, { ok: false, error: 'Failed to load feedback records' });
    }
  }

  if (req.method === 'PATCH') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Invalid JSON payload' });
    }

    const id = String(body?.id || '').trim();
    const action = String(body?.action || '').trim();
    if (!/^[a-zA-Z0-9_-]{8,64}$/.test(id)) {
      return sendJson(res, 400, { ok: false, error: 'Invalid feedback id' });
    }
    if (!['mark_reviewed', 'reopen'].includes(action)) {
      return sendJson(res, 400, { ok: false, error: 'Action must be mark_reviewed or reopen' });
    }

    const reviewNote = body?.reviewNote ? String(body.reviewNote).slice(0, 160) : null;
    const ref = db.collection(FEEDBACK_COLLECTION).doc(id);
    try {
      const snap = await ref.get();
      if (!snap.exists) {
        return sendJson(res, 404, { ok: false, error: 'Feedback record not found' });
      }
      const nextStatus = action === 'mark_reviewed' ? 'reviewed' : 'pending';
      const reviewedAt = action === 'mark_reviewed' ? new Date().toISOString() : null;
      await ref.update({
        status: nextStatus,
        reviewedAt,
        reviewNote,
      });
      return sendJson(res, 200, {
        ok: true,
        id,
        status: nextStatus,
        reviewedAt,
      });
    } catch {
      return sendJson(res, 500, { ok: false, error: 'Failed to update feedback status' });
    }
  }

  return sendJson(res, 405, { ok: false, error: 'Method not allowed' });
}
