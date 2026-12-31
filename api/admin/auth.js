import {
  applySecurityHeaders,
  createSessionCookieValue,
  getReviewToken,
  readJsonBody,
  sendJson,
  setSessionCookie,
  timingSafeMatch,
  verifyAdminRequest,
} from '../_lib/firebase.js';

export default async function handler(req, res) {
  applySecurityHeaders(req, res, 'GET,POST,OPTIONS');
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }

  if (req.method === 'GET') {
    const auth = verifyAdminRequest(req);
    return sendJson(res, auth.ok ? 200 : 401, {
      ok: auth.ok,
      authenticated: auth.ok,
      via: auth.via || null,
    });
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

  const action = String(body?.action || 'login');
  if (action === 'logout') {
    setSessionCookie(req, res, '', 0);
    return sendJson(res, 200, { ok: true, authenticated: false });
  }

  const configuredToken = getReviewToken();
  if (!configuredToken) {
    return sendJson(res, 503, { ok: false, error: 'CS_REVIEW_TOKEN is not configured' });
  }

  const provided = String(body?.token || '').trim();
  if (!timingSafeMatch(provided, configuredToken)) {
    return sendJson(res, 401, { ok: false, authenticated: false, error: 'Invalid admin token' });
  }

  const cookieVal = createSessionCookieValue();
  setSessionCookie(req, res, cookieVal, 3600 * 8);
  return sendJson(res, 200, { ok: true, authenticated: true });
}
