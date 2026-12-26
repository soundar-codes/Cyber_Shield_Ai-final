const CATEGORIES = [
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

const $ = (id) => document.getElementById(id);

const state = {
  authenticated: false,
  page: 1,
  pageSize: 10,
  totalPages: 1,
  showLegacy: false,
  timer: null,
};

CATEGORIES.forEach((cat) => {
  const opt = document.createElement('option');
  opt.value = cat;
  opt.textContent = cat;
  $('categoryFilter').appendChild(opt);
});

function esc(v) {
  return String(v ?? '').replace(/[&<>'"]/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    "'": '&#39;',
    '"': '&quot;',
  }[c]));
}

function setAuthUI(isAuthed, connText = '') {
  state.authenticated = isAuthed;
  $('loginView').classList.toggle('hidden', isAuthed);
  $('dashboardView').classList.toggle('hidden', !isAuthed);
  $('refreshBtn').classList.toggle('hidden', !isAuthed);
  $('logoutBtn').classList.toggle('hidden', !isAuthed);
  const badge = $('connBadge');
  badge.textContent = connText || (isAuthed ? 'Firestore Connected · cyber-shield-2026' : 'Authentication Required');
  badge.className = 'pill ' + (isAuthed ? 'ok' : 'err');
}

async function checkSession() {
  try {
    const res = await fetch('/api/admin/auth', { credentials: 'include' });
    if (res.ok) {
      setAuthUI(true);
      await loadFeedback();
      startAutoRefresh();
      return;
    }
  } catch {}
  setAuthUI(false);
}

async function loadFeedback() {
  if (!state.authenticated) return;
  const params = new URLSearchParams({
    status: $('statusFilter').value || 'all',
    category: $('categoryFilter').value || 'all',
    page: String(state.page),
    pageSize: String(state.pageSize),
    includeLegacy: state.showLegacy ? '1' : '0',
  });
  if ($('fromDate').value) params.set('from', $('fromDate').value);
  if ($('toDate').value) params.set('to', $('toDate').value);

  const res = await fetch(`/api/admin/feedback?${params.toString()}`, { credentials: 'include' });
  if (res.status === 401) {
    stopAutoRefresh();
    setAuthUI(false, 'Session Expired');
    return;
  }
  const data = await res.json().catch(() => null);
  if (!res.ok || !data?.ok) {
    $('connBadge').textContent = 'Database Error';
    $('connBadge').className = 'pill err';
    return;
  }

  $('connBadge').textContent = `Connected · ${data.projectId} ${data.database}`;
  $('connBadge').className = 'pill ok';

  const a = data.analytics || {};
  $('kpiTotal').textContent = String(a.totalCount ?? 0);
  $('kpiPending').textContent = String(a.pendingCount ?? 0);
  $('kpiReviewed').textContent = String(a.reviewedCount ?? 0);
  $('kpiFalsePositive').textContent = String(a.falsePositiveCount ?? 0);
  $('kpiMissedScam').textContent = String(a.missedScamCount ?? 0);
  $('kpiAvgRating').textContent = a.averageRating != null ? `${a.averageRating} / 5` : '—';

  const cats = a.categoryCounts || {};
  $('categoryAnalytics').innerHTML = CATEGORIES.map((c) => `
    <div class="cat-item"><span>${esc(c)}</span><strong>${Number(cats[c] || 0)}</strong></div>
  `).join('');

  state.page = data.pagination?.page || 1;
  state.totalPages = data.pagination?.totalPages || 1;
  $('pageInfo').textContent = `Page ${state.page} of ${state.totalPages} (${data.pagination?.totalFiltered ?? 0} matching)`;
  $('prevPage').disabled = state.page <= 1;
  $('nextPage').disabled = state.page >= state.totalPages;

  const items = data.items || [];
  if (!items.length) {
    $('feedbackList').innerHTML = '<div style="padding:18px;color:var(--muted);text-align:center">No feedback records match the current filters.</div>';
  } else {
    $('feedbackList').innerHTML = items.map((item) => {
      const isReviewed = item.status === 'reviewed';
      const ratingText = item.rating ? `Rating: ${item.rating}/5` : 'No rating';
      const dateStr = item.createdAt ? new Date(item.createdAt).toLocaleString() : 'Unknown';
      const actionBtn = isReviewed
        ? `<button type="button" class="warn" data-action="reopen" data-id="${esc(item.id)}">Reopen feedback</button>`
        : `<button type="button" class="good" data-action="mark_reviewed" data-id="${esc(item.id)}">Mark reviewed</button>`;
      return `
        <article class="fb-row">
          <div>
            <strong>${esc(item.category)}</strong>
            <div class="fb-meta">
              <span class="badge ${isReviewed ? 'reviewed' : 'pending'}">${esc(item.status)}</span>
              <span>Receipt: <code>${esc(item.receiptId)}</code></span>
              <span>${esc(ratingText)}</span>
              <span>v${esc(item.clientVersion)}</span>
              <span>${esc(dateStr)}</span>
            </div>
          </div>
          <div>${actionBtn}</div>
        </article>
      `;
    }).join('');
  }

  $('legacySection').classList.toggle('hidden', !state.showLegacy);
  if (state.showLegacy) {
    const leg = data.legacyRecords || [];
    $('legacyList').innerHTML = leg.length
      ? leg.map((r) => `
        <article class="fb-row">
          <div>
            <strong>${esc(r.type)}</strong>
            <div class="fb-meta">
              <span class="badge legacy">LEGACY</span>
              <span>ID: <code>${esc(r.id)}</code></span>
              <span>${esc(r.verificationStatus)}</span>
            </div>
          </div>
        </article>
      `).join('')
      : '<div style="padding:14px;color:var(--muted)">No legacy records found.</div>';
  }
}

$('feedbackList').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-action][data-id]');
  if (!btn) return;
  btn.disabled = true;
  try {
    const res = await fetch('/api/admin/feedback', {
      method: 'PATCH',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: btn.dataset.id, action: btn.dataset.action }),
    });
    if (res.ok) await loadFeedback();
  } finally {
    btn.disabled = false;
  }
});

$('loginForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('loginStatus').textContent = '';
  $('loginBtn').disabled = true;
  try {
    const res = await fetch('/api/admin/auth', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'login', token: $('adminToken').value }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      $('loginStatus').textContent = data.error || 'Authentication failed';
      return;
    }
    $('adminToken').value = '';
    setAuthUI(true);
    await loadFeedback();
    startAutoRefresh();
  } catch {
    $('loginStatus').textContent = 'Network error while signing in';
  } finally {
    $('loginBtn').disabled = false;
  }
});

$('logoutBtn').addEventListener('click', async () => {
  stopAutoRefresh();
  await fetch('/api/admin/auth', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'logout' }),
  }).catch(() => {});
  setAuthUI(false, 'Signed Out');
});

$('applyFilters').addEventListener('click', () => { state.page = 1; loadFeedback(); });
$('refreshBtn').addEventListener('click', () => { loadFeedback(); });
$('prevPage').addEventListener('click', () => { if (state.page > 1) { state.page--; loadFeedback(); } });
$('nextPage').addEventListener('click', () => { if (state.page < state.totalPages) { state.page++; loadFeedback(); } });
$('toggleLegacy').addEventListener('click', () => {
  state.showLegacy = !state.showLegacy;
  $('toggleLegacy').textContent = state.showLegacy ? 'Hide Legacy' : 'Show Legacy (Separate)';
  loadFeedback();
});

function startAutoRefresh() {
  stopAutoRefresh();
  if ($('autoRefresh').checked && state.authenticated) {
    state.timer = setInterval(() => { if (state.authenticated) loadFeedback(); }, 15000);
  }
}
function stopAutoRefresh() {
  if (state.timer) { clearInterval(state.timer); state.timer = null; }
}
$('autoRefresh').addEventListener('change', () => {
  if ($('autoRefresh').checked) startAutoRefresh();
  else stopAutoRefresh();
});

checkSession();
