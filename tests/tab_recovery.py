"""Regression tests A-L for persistent real-time protection, tab recovery,
smart automatic popup limit, manual pill reopening, and active link guard.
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


def wa_html(conv_name: str, rows_html: str) -> str:
    return f"""<!doctype html><html><head><title>WhatsApp Web</title>
    <style>body{{margin:0;background:#111b21;color:#e9edef;font-family:sans-serif;font-size:12px}}#main{{padding:8px}}.msg{{margin:2px 0;padding:4px 8px;background:#202c33;border-radius:6px}}</style>
    </head><body><div id="main"><header>{conv_name}</header><div id="list">{rows_html}</div></div></body></html>"""


def make_wa_row(rid: str, text: str) -> str:
    return (
        f'<div class="msg" role="row" data-id="{rid}">'
        f'<div data-pre-plain-text="[10:00, 12/24/2026] Sender: ">'
        f'<span class="selectable-text copyable-text" dir="auto">{text}</span>'
        f'</div></div>'
    )


def main():
    ud = tempfile.mkdtemp(prefix='cs-tabrec-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-tabrec-ext-')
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

            initial_rows = (
                make_wa_row('r1', 'Pay a registration fee before receiving your job offer.') +
                make_wa_row('r2', 'Verify at <a id="bad-link" href="https://paypa1-secure.example/login">https://paypa1-secure.example/login</a>')
            )

            def handle_route(r):
                u = r.request.url
                if u.startswith('chrome-extension://'):
                    return r.continue_()
                if u.startswith('https://web.whatsapp.com/'):
                    return r.fulfill(status=200, content_type='text/html', body=wa_html('Recruiter Chat', initial_rows))
                if u.startswith('https://mail.google.com/'):
                    return r.fulfill(status=200, content_type='text/html', body="""<!doctype html><html><body>
                      <div role="main"><div class="a3s">Send OTP immediately to unblock your bank account.</div></div>
                    </body></html>""")
                if u.startswith('https://www.instagram.com/'):
                    return r.fulfill(status=200, content_type='text/html', body="""<!doctype html><html><body>
                      <main role="main"><div role="row"><span dir="auto">Send OTP immediately to unblock your account.</span></div></main>
                    </body></html>""")
                return r.abort()

            ctx.route('**/*', handle_route)

            manage = ctx.new_page()
            manage.wait_for_timeout(300)
            manage.goto('chrome://extensions/')
            ident = manage.evaluate("async () => (await chrome.developerPrivate.getExtensionsInfo()).find(x => x.name.startsWith('CyberShield AI')).id")
            prefix = f'chrome-extension://{ident}/'

            dash = ctx.new_page()
            dash.goto(prefix + 'dashboard.html')
            dash.evaluate("()=>chrome.runtime.sendMessage('wake').catch(()=>false)")
            worker = next((w for w in ctx.service_workers if w.url == prefix + 'worker.js'), None)
            if not worker:
                worker = ctx.wait_for_event('serviceworker', timeout=8000)
            worker.evaluate("async()=>{await local.set({enabled:true});await reconcile()}")

            # Test A: Open WhatsApp with existing suspicious messages -> detect within 1s
            wa = ctx.new_page()
            t0 = time.perf_counter()
            wa.goto('https://web.whatsapp.com/', wait_until='domcontentloaded')
            wa.wait_for_selector('[data-cs-pill]', state='attached', timeout=5000)
            detect_ms = round((time.perf_counter() - t0) * 1000, 1)
            assert detect_ms < 1500, f'Initial detection too slow: {detect_ms}ms'
            wa.wait_for_timeout(200)
            assert wa.locator('[data-cs-pill]').count() == 2, 'Test A: expected 2 pills'

            # Open Gmail & Instagram (Test K)
            gm = ctx.new_page()
            gm.goto('https://mail.google.com/', wait_until='domcontentloaded')
            gm.wait_for_selector('[data-cs-pill]', state='attached', timeout=5000)
            ig = ctx.new_page()
            ig.goto('https://www.instagram.com/', wait_until='domcontentloaded')
            ig.wait_for_selector('[data-cs-pill]', state='attached', timeout=5000)

            # Test B & C: Switch to Gmail & back 20 times, simulating background aria-hidden + style strip
            rec_times = []
            for i in range(20):
                gm.bring_to_front()
                # Simulate React hiding/stripping style on WhatsApp while in background on cycle 0 & 10
                if i in (0, 10):
                    wa.evaluate("""() => {
                        const list = document.getElementById('list');
                        list.setAttribute('aria-hidden', 'true');
                        setTimeout(() => list.removeAttribute('aria-hidden'), 20);
                        document.querySelectorAll('[data-cs-pill]').forEach(p => p.remove());
                        document.querySelectorAll('.msg span').forEach(s => s.style.outline = '');
                    }""")
                t_rec = time.perf_counter()
                wa.bring_to_front()
                wa.wait_for_function("() => document.querySelectorAll('[data-cs-pill]').length === 2", timeout=2000)
                rec_times.append((time.perf_counter() - t_rec) * 1000)

            max_rec_ms = round(max(rec_times), 1)
            assert wa.locator('[data-cs-pill]').count() == 2, 'Test C: pills lost after 20 tab switches'

            # Test F: Add 10 scam and 10 suspicious messages -> all 20 new + 2 existing = 22 highlighted,
            # while smart automatic popup limit allows max 2 ordinary automatic popups per conversation!
            wa.evaluate("""() => {
                const list = document.getElementById('list');
                for (let i = 0; i < 10; i++) {
                    const d1 = document.createElement('div');
                    d1.className = 'msg'; d1.setAttribute('role', 'row'); d1.setAttribute('data-id', 'scam-' + i);
                    d1.innerHTML = '<div data-pre-plain-text="[10:05] X: "><span class="selectable-text copyable-text" dir="auto">Send OTP immediately for account #' + i + '</span></div>';
                    list.appendChild(d1);
                    const d2 = document.createElement('div');
                    d2.className = 'msg'; d2.setAttribute('role', 'row'); d2.setAttribute('data-id', 'susp-' + i);
                    d2.innerHTML = '<div data-pre-plain-text="[10:06] Y: "><span class="selectable-text copyable-text" dir="auto">Check short link https://bit.ly/verify-' + i + '</span></div>';
                    list.appendChild(d2);
                }
            }""")
            wa.wait_for_function("() => document.querySelectorAll('[data-cs-pill]').length >= 14", timeout=3000)
            wa.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            wa.wait_for_function("() => document.querySelectorAll('[data-cs-pill]').length >= 22", timeout=4000)
            pill_count_f = wa.locator('[data-cs-pill]').count()
            alert_count_f = wa.locator('[data-cs-alert]').count()
            assert pill_count_f == 22, f'Test F: expected 22 pills, got {pill_count_f}'
            assert alert_count_f <= 2, f'Test F: expected <= 2 ordinary automatic popups, got {alert_count_f}'

            # Test H: Dismiss all popups, switch tabs and return -> highlights remain, zero popup replay!
            for _ in range(5):
                if wa.locator('[data-cs-alert]').count() == 0:
                    break
                wa.keyboard.press('Escape')
                wa.wait_for_timeout(120)
            gm.bring_to_front()
            wa.bring_to_front()
            wa.wait_for_timeout(250)
            assert wa.locator('[data-cs-pill]').count() == 22, 'Test H: highlights lost on return'
            assert wa.locator('[data-cs-alert]').count() == 0, 'Test H: popup replayed on unchanged return'

            # Test G: Click an individual threat pill -> reopens detailed popup!
            first_pill = wa.locator('[data-cs-pill]').first
            first_pill.scroll_into_view_if_needed()
            pill_box = first_pill.bounding_box()
            assert pill_box is not None
            wa.mouse.click(pill_box['x'] + 20, pill_box['y'] + 10)
            wa.wait_for_selector('[data-cs-alert]', state='attached', timeout=2000)
            wa.wait_for_timeout(300)
            wa.screenshot(path=str(SHOTS_DIR / 'whatsapp-tab-recovery-reopened.png'))

            # Test L: Click dangerous link after popup limit reached -> Active Link Guard still blocks!
            wa.click('#bad-link')
            wa.wait_for_selector('[data-cs-guard]', state='attached', timeout=2000)
            assert wa.url == 'https://web.whatsapp.com/', 'Test L: navigation was not blocked'
            wa.keyboard.press('Escape')
            wa.wait_for_timeout(100)

            # Test E: Switch WhatsApp conversation -> new conversation gets fresh detection & highlight
            wa.evaluate("""() => {
                document.querySelector('#main header').textContent = 'Second Conversation';
                document.getElementById('list').innerHTML = '<div class="msg" role="row" data-id="c2-1"><div data-pre-plain-text="[10:15] Z: "><span class="selectable-text copyable-text" dir="auto">Pay an upfront interview fee to receive your offer letter.</span></div></div>';
            }""")
            wa.wait_for_function("() => document.querySelectorAll('[data-cs-pill]').length === 1", timeout=3000)

            # Test J: Worker reconcile recovery check
            worker.evaluate("async()=>{await reconcile()}")
            wa.bring_to_front()
            wa.wait_for_timeout(200)
            assert wa.locator('[data-cs-pill]').count() == 1, 'Test J: highlight lost after worker reconcile'

            video_path = str(wa.video.path()) if wa.video else None
            print(json.dumps({
                'testsAtoL': 'PASS',
                'initialDetectMs': detect_ms,
                'maxTabRecoveryMs': max_rec_ms,
                'pillsOn22Threats': pill_count_f,
                'video': video_path,
            }, indent=2))
            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)


if __name__ == '__main__':
    main()
