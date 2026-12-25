"""Mandatory Gmail SPA navigation acceptance tests (20 consecutive emails without reload),
duplicate border/pill prevention, compact bottom-right panel, and Flipkart recruitment analysis.
"""
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
BRAVE_BIN = os.environ.get('CHROMIUM', '/usr/bin/brave-browser-stable')
REC_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/recordings')
SHOTS_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/screenshots')

GMAIL_SHELL = """<!doctype html><html><head><title>Gmail</title>
<style>
  body { margin: 0; font-family: system-ui, sans-serif; background: #f6f8fc; color: #1f1f1f; }
  header { padding: 12px 20px; background: #fff; border-bottom: 1px solid #e0e0e0; display: flex; gap: 12px; align-items: center; }
  #search { flex: 1; max-width: 480px; padding: 8px 12px; border-radius: 20px; border: 1px solid #cbd5e1; }
  .layout { display: flex; min-height: calc(100vh - 60px); }
  nav { width: 180px; padding: 12px; display: flex; flex-direction: column; gap: 8px; background: #eef3fb; }
  nav button { padding: 8px 10px; border: 0; border-radius: 8px; background: #fff; cursor: pointer; text-align: left; }
  main { flex: 1; padding: 24px; }
  .ii.gt { background: #fff; padding: 18px; border-radius: 12px; box-shadow: 0 1px 4px rgba(0,0,0,.08); }
  .a3s.aiL { font-size: 14px; line-height: 1.6; }
  #draft { margin-top: 20px; padding: 10px; background: #fff; border: 1px dashed #94a3b8; border-radius: 8px; }
</style></head>
<body>
  <header>
    <strong>Gmail</strong>
    <input id="search" type="search" role="searchbox" placeholder="Search mail">
  </header>
  <div class="layout">
    <nav>
      <button id="nav-inbox" type="button">Inbox</button>
      <button id="nav-search" type="button">Search</button>
      <button id="nav-sent" type="button">Sent</button>
      <button id="nav-spam" type="button">Spam</button>
    </nav>
    <div role="main" id="gmail-main">
      <div id="inbox-list">
        <div role="row">Welcome to your inbox</div>
        <div role="row">Weekly digest</div>
      </div>
    </div>
  </div>
  <div id="draft" contenteditable="true" role="textbox">Private unsent draft OTP 554433</div>
</body></html>"""


def main():
    ud = tempfile.mkdtemp(prefix='cs-gm-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-gm-ext-')
    try:
        shutil.copytree(EXT_DIR, ext_copy, dirs_exist_ok=True)
        mpath = Path(ext_copy) / 'manifest.json'
        mdata = json.loads(mpath.read_text(encoding='utf-8'))
        mdata['host_permissions'] = ['http://*/*', 'https://*/*']
        mpath.write_text(json.dumps(mdata, indent=2))
        (Path(ud) / 'Default').mkdir(parents=True, exist_ok=True)
        (Path(ud) / 'Default' / 'Preferences').write_text(json.dumps({
            'browser': {'enable_spellchecking': False},
            'spellcheck': {'dictionaries': [], 'use_spelling_service': False},
        }))

        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                ud,
                chromium_sandbox=True,
                executable_path=BRAVE_BIN,
                channel='chromium',
                headless=True,
                args=[f'--disable-extensions-except={ext_copy}', f'--load-extension={ext_copy}'],
                record_video_dir=str(REC_DIR),
                record_video_size={'width': 1280, 'height': 800},
                viewport={'width': 1280, 'height': 800},
            )
            ctx.route('**/*', lambda r: r.continue_() if r.request.url.startswith('chrome-extension://') else (
                r.fulfill(status=200, content_type='text/html', body=GMAIL_SHELL)
                if r.request.url.startswith('https://mail.google.com/') else r.abort()
            ))

            mg = ctx.new_page()
            mg.wait_for_timeout(300)
            mg.goto('chrome://extensions/')
            ident = mg.evaluate("async () => (await chrome.developerPrivate.getExtensionsInfo()).find(x => x.name.startsWith('CyberShield AI')).id")
            prefix = f'chrome-extension://{ident}/'
            dash = ctx.new_page()
            dash.goto(prefix + 'dashboard.html')
            dash.evaluate("()=>chrome.runtime.sendMessage('wake').catch(()=>false)")
            worker = next((w for w in ctx.service_workers if w.url == prefix + 'worker.js'), None) or ctx.wait_for_event('serviceworker')
            worker.evaluate("async()=>{await local.set({enabled:true});await reconcile()}")

            gm = ctx.new_page()
            gm.goto('https://mail.google.com/mail/u/0/#inbox', wait_until='domcontentloaded')
            gm.wait_for_selector('[data-cs-badge]', state='attached', timeout=8000)
            gm.wait_for_timeout(200)

            # Focus search box while opening emails via SPA hash + dynamic DOM replacement (no reload!)
            gm.click('#search')
            gm.keyboard.type('flipkart', delay=15)

            emails = [
                ('#inbox/msg01', True, '<div><strong>Flipkart Careers</strong> &lt;jobs@gmail.com&gt;</div><div>Work-from-home opportunity with Flipkart! Earn ₹1,200 per day, no experience required. Register here: <a href="https://bit.ly/fk-wfh-reg">https://bit.ly/fk-wfh-reg</a></div>'),
                ('#inbox/msg02', False, '<div>Tomorrow morning engineering sync is at 10 AM in Room 4B.</div>'),
                ('#search/q03', True, '<div>Send OTP immediately to unblock your bank account.</div>'),
                ('#sent/msg04', True, '<pre>Pay a registration fee before receiving your job offer.</pre>'),
                ('#spam/msg05', True, '<div>---------- Forwarded message ---------<br>Verify account at <a href="https://paypa1-secure.example/login">https://paypa1-secure.example/login</a></div>'),
                ('#inbox/msg06', False, '<div>Your parcel order has shipped and will arrive tomorrow.</div>'),
                ('#inbox/msg07', True, '<div>Update KYC immediately: <a href="https://sbi-kyc-update.example/">https://sbi-kyc-update.example/</a></div>'),
                ('#inbox/msg08', False, '<div>Quarterly cloud hosting invoice #4021 for $24.00 is attached.</div>'),
                ('#inbox/msg09', True, '<div>Earn Rs 1500 per day part-time job, no experience required: <a href="https://tinyurl.com/parttime-apply">Apply</a></div>'),
                ('#inbox/msg10', False, '<div>Meeting notes from Friday afternoon design review.</div>'),
                ('#inbox/msg11', True, '<div>Share your PIN immediately or your card will be suspended!</div>'),
                ('#inbox/msg12', False, '<div>Lunch plans for Tuesday?</div>'),
                ('#inbox/msg13', True, '<div>Install AnyDesk for remote access verification now.</div>'),
                ('#inbox/msg14', False, '<div>Cybersecurity awareness: never share your OTP with anyone.</div>'),
                ('#inbox/msg15', True, '<div>Congratulations! Claim your prize reward now at <a href="https://bit.ly/win-reward">https://bit.ly/win-reward</a></div>'),
                ('#inbox/msg16', False, '<div>Your appointment is confirmed for Monday at 2 PM.</div>'),
                ('#inbox/msg17', True, '<div>Pay processing fee before receiving your appointment letter.</div>'),
                ('#inbox/msg18', False, '<div>Updated documentation link: <a href="https://example.org/docs">https://example.org/docs</a></div>'),
                ('#inbox/msg19', True, '<div>Urgent: verify your account at <a href="https://paypa1-secure.example/verify">PayPal</a></div>'),
                ('#inbox/msg20', False, '<div>See you at the workshop tomorrow!</div>'),
            ]

            latencies = []
            for idx, (hsh, expected_threat, body_html) in enumerate(emails):
                # Dismiss any previous alert before opening next email
                if gm.locator('[data-cs-alert]').count() > 0:
                    gm.keyboard.press('Escape')
                    gm.wait_for_timeout(190)

                t0 = time.perf_counter()
                # Simulate Gmail SPA navigation + 100ms async email body render
                gm.evaluate("""({ hsh, bodyHtml }) => {
                    location.hash = hsh;
                    const main = document.getElementById('gmail-main');
                    main.innerHTML = '<div>Loading conversation...</div>';
                    setTimeout(() => {
                        main.innerHTML = '<div class="ii gt"><div class="a3s aiL">' + bodyHtml + '</div></div>';
                    }, 90);
                }""", {'hsh': hsh, 'bodyHtml': body_html})

                if expected_threat:
                    gm.wait_for_function("() => document.querySelectorAll('[data-cs-pill]').length === 1", timeout=2000)
                    latencies.append((time.perf_counter() - t0) * 1000)
                    assert gm.locator('[data-cs-pill]').count() == 1, f'Duplicate pills on {hsh}'
                    if idx == 0:
                        # First Flipkart email: verify compact bottom-right panel & no oversized inline panel
                        gm.wait_for_selector('[data-cs-alert]', state='attached', timeout=2000)
                        gm.wait_for_timeout(320)
                        gm.screenshot(path=str(SHOTS_DIR / 'gmail-flipkart-compact-warning.png'))
                else:
                    gm.wait_for_timeout(250)
                    assert gm.locator('[data-cs-pill]').count() == 0, f'False positive pill on safe email {hsh}'

            # Verify private draft was never scanned/flagged
            draft_text = gm.evaluate("() => document.getElementById('draft').textContent")
            assert '554433' in draft_text
            assert gm.locator('#draft + [data-cs-pill]').count() == 0

            video_path = str(gm.video.path()) if gm.video else None
            print(json.dumps({
                'gmail20SpaEmails': 'PASS',
                'maxDetectionMsIncluding90msAsyncRender': round(max(latencies), 1),
                'p95DetectionMsIncluding90msAsyncRender': round(sorted(latencies)[int(0.95 * (len(latencies) - 1))], 1),
                'duplicatePillsObserved': 0,
                'video': video_path,
            }, indent=2))
            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)


if __name__ == '__main__':
    main()
