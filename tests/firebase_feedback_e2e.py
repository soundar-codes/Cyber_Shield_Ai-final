"""End-to-end Firestore Emulator + Vercel API + Extension + Admin Dashboard test."""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ADMIN_ROOT = Path('/home/soundar/CyberShield-wt-admin').resolve()
EXT_ROOT = Path('/home/soundar/CyberShield-wt-extension/apps/browser-extension').resolve()
MAIN_ROOT = Path('/home/soundar/CyberShield-lab').resolve()
CHROMIUM = os.getenv('CHROMIUM', '/usr/bin/brave-browser-stable')
SHOT_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/screenshots')
SHOT_DIR.mkdir(parents=True, exist_ok=True)

SERVER_JS = r"""
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import feedbackHandler from './api/feedback.js';
import authHandler from './api/admin/auth.js';
import adminFeedbackHandler from './api/admin/feedback.js';

const PUBLIC_DIR = path.resolve('./public');
const PORT = Number(process.env.TEST_API_PORT || 8787);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  if (url.pathname === '/api/feedback') return feedbackHandler(req, res);
  if (url.pathname === '/api/admin/auth') return authHandler(req, res);
  if (url.pathname === '/api/admin/feedback') return adminFeedbackHandler(req, res);

  let rel = url.pathname === '/' ? 'cybershield-premium.html' : url.pathname.replace(/^\/+/, '');
  const full = path.resolve(PUBLIC_DIR, rel);
  if (!full.startsWith(PUBLIC_DIR) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
    res.statusCode = 404;
    return res.end('Not found');
  }
  const ext = path.extname(full);
  res.setHeader('Content-Type', ext === '.js' ? 'application/javascript; charset=utf-8' : 'text/html; charset=utf-8');
  res.end(fs.readFileSync(full));
});

server.listen(PORT, '127.0.0.1', () => {
  console.log('TEST_SERVER_READY', PORT);
});
"""


def http_req(url, method='GET', body=None, headers=None):
    data = json.dumps(body).encode('utf-8') if body is not None else None
    hdrs = {'Content-Type': 'application/json'}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        raw = e.read().decode('utf-8')
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def main():
    port = 8789
    env = os.environ.copy()
    env['NODE_PATH'] = str(MAIN_ROOT / 'node_modules')
    env['CS_REVIEW_TOKEN'] = 'cs-test-review-token-2026'
    env['TEST_API_PORT'] = str(port)
    assert env.get('FIRESTORE_EMULATOR_HOST'), 'FIRESTORE_EMULATOR_HOST must be set'

    server_script = ADMIN_ROOT / '.cs_admin_test_server.mjs'
    server_script.write_text(SERVER_JS)

    # Link node_modules temporarily into ADMIN_ROOT if missing for ESM resolution
    nm_link = ADMIN_ROOT / 'node_modules'
    created_link = False
    if not nm_link.exists():
        nm_link.symlink_to(MAIN_ROOT / 'node_modules')
        created_link = True

    srv = subprocess.Popen(
        ['node', str(server_script)],
        cwd=str(ADMIN_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.time() + 10
        ready = False
        logs = []
        while time.time() < deadline:
            line = srv.stdout.readline()
            if line:
                logs.append(line.strip())
                if 'TEST_SERVER_READY' in line:
                    ready = True
                    break
            elif srv.poll() is not None:
                break
        assert ready, f'Local API server failed to start: {logs}'

        base = f'http://127.0.0.1:{port}'
        emu_host = env['FIRESTORE_EMULATOR_HOST']

        # 1. Direct public Firestore access must be denied
        st_pub_read, _ = http_req(
            f'http://{emu_host}/v1/projects/cyber-shield-2026/databases/(default)/documents/extensionFeedback'
        )
        assert st_pub_read == 403, f'Expected 403 on public Firestore read, got {st_pub_read}'

        st_pub_write, _ = http_req(
            f'http://{emu_host}/v1/projects/cyber-shield-2026/databases/(default)/documents/extensionFeedback/public_probe',
            method='PATCH',
            body={'fields': {'category': {'stringValue': 'General feedback'}}},
        )
        assert st_pub_write == 403, f'Expected 403 on public Firestore write, got {st_pub_write}'

        # 2. Unauthorized admin API access rejected
        st_unauth, _ = http_req(f'{base}/api/admin/feedback')
        assert st_unauth == 401, f'Expected 401 unauthenticated, got {st_unauth}'

        st_bad_login, _ = http_req(f'{base}/api/admin/auth', method='POST', body={'action': 'login', 'token': 'wrong'})
        assert st_bad_login == 401, f'Expected 401 bad login, got {st_bad_login}'

        # 3. Privacy check: reject disallowed PII fields
        st_pii, pii_body = http_req(
            f'{base}/api/feedback',
            method='POST',
            body={
                'category': 'Incorrect scam detection',
                'rating': 4,
                'receiptId': 'cs_pii_test_123456',
                'message': 'OTP 123456',
            },
        )
        assert st_pii == 400 and 'Disallowed field' in pii_body.get('error', ''), (st_pii, pii_body)

        # 4-6. Installed extension + Admin Dashboard in Brave
        with tempfile.TemporaryDirectory() as profile_dir, sync_playwright() as pw:
            ctx = pw.chromium.launch_persistent_context(
                profile_dir,
                executable_path=CHROMIUM,
                headless=False,
                args=[
                    '--headless=new',
                    f'--disable-extensions-except={EXT_ROOT}',
                    f'--load-extension={EXT_ROOT}',
                ],
            )
            sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event('serviceworker', timeout=10000)
            ext_id = sw.url.split('/')[2]

            # 4. Save locally only -> zero server records
            fb_page = ctx.new_page()
            fb_page.goto(f'chrome-extension://{ext_id}/feedback.html')
            fb_page.evaluate(
                """(ep) => chrome.storage.local.set({ feedbackEndpoint: ep })""",
                f'{base}/api/feedback',
            )
            fb_page.select_option('#category', '0')
            fb_page.select_option('#rating', '5')
            fb_page.click('#save')
            fb_page.wait_for_function("() => document.getElementById('result').textContent.includes('Nothing was sent')")

            st_check0, data0 = http_req(
                f'{base}/api/admin/feedback',
                headers={'Authorization': f"Bearer {env['CS_REVIEW_TOKEN']}"},
            )
            assert st_check0 == 200 and data0['analytics']['totalCount'] == 0, data0

            # 5. Send to admin + duplicate prevention
            fb_page.select_option('#category', '0')  # Incorrect scam detection
            fb_page.select_option('#rating', '4')
            fb_page.click('#send')
            fb_page.wait_for_function("() => document.getElementById('result').textContent.includes('Sent to admin. Receipt ID:')")
            sent_text = fb_page.inner_text('#result')
            receipt1 = sent_text.split('Receipt ID: ')[1].strip()

            # Duplicate attempt
            fb_page.click('#send')
            fb_page.wait_for_function("() => document.getElementById('result').textContent.includes('Duplicate feedback prevented')")

            # Offline queue + retry
            fb_page.evaluate("() => chrome.storage.local.set({ feedbackEndpoint: 'http://127.0.0.1:59999/api/feedback' })")
            fb_page.select_option('#category', '1')  # Missed scam detection
            fb_page.select_option('#rating', '2')
            fb_page.click('#send')
            fb_page.wait_for_function("() => document.getElementById('result').textContent.includes('queued for automatic retry')")

            fb_page.evaluate(
                """async (ep) => {
                    await chrome.storage.local.set({ feedbackEndpoint: ep });
                    return chrome.runtime.sendMessage({ action: 'flushFeedbackQueue' });
                }""",
                f'{base}/api/feedback',
            )

            st_check2, data2 = http_req(
                f'{base}/api/admin/feedback',
                headers={'Authorization': f"Bearer {env['CS_REVIEW_TOKEN']}"},
            )
            assert st_check2 == 200 and data2['analytics']['totalCount'] == 2, data2

            # 6. Admin Dashboard UI in Brave
            adm = ctx.new_page()
            adm.set_viewport_size({'width': 1366, 'height': 860})
            adm.goto(f'{base}/cybershield-premium.html')
            adm.wait_for_selector('#loginForm')
            adm.screenshot(path=str(SHOT_DIR / 'admin-login.png'))

            adm.fill('#adminToken', env['CS_REVIEW_TOKEN'])
            adm.click('#loginBtn')
            adm.wait_for_selector('#dashboardView:not(.hidden)')
            adm.wait_for_function("() => document.getElementById('kpiTotal').textContent === '2'")
            adm.screenshot(path=str(SHOT_DIR / 'admin-dashboard.png'))

            assert adm.inner_text('#kpiPending') == '2'
            assert adm.inner_text('#kpiFalsePositive') == '1'
            assert adm.inner_text('#kpiMissedScam') == '1'
            assert adm.inner_text('#kpiAvgRating') == '3 / 5'

            # Mark reviewed & reopen
            adm.click('button[data-action="mark_reviewed"]')
            adm.wait_for_function("() => document.getElementById('kpiReviewed').textContent === '1'")
            adm.click('button[data-action="reopen"]')
            adm.wait_for_function("() => document.getElementById('kpiPending').textContent === '2'")

            # Logout
            adm.click('#logoutBtn')
            adm.wait_for_selector('#loginView:not(.hidden)')

            ctx.close()

        print(json.dumps({
            'firebaseFeedbackE2E': 'PASS',
            'publicFirestoreDenied': True,
            'unauthAdminRejected': True,
            'piiRejected': True,
            'saveLocalZeroServerRecords': True,
            'receipt1': receipt1,
            'offlineRetryFlushedTotal': 2,
            'dashboardReviewedAndReopened': True,
            'screenshots': [
                str(SHOT_DIR / 'admin-login.png'),
                str(SHOT_DIR / 'admin-dashboard.png'),
            ],
        }, indent=2))
    finally:
        srv.terminate()
        srv.wait(timeout=5)
        if created_link and nm_link.is_symlink():
            nm_link.unlink()
        if server_script.exists():
            server_script.unlink()


if __name__ == '__main__':
    main()
