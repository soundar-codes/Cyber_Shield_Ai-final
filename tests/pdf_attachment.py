"""Acceptance tests for PDF & Attachment Scanning using the actual CyberShield-Test.pdf
in the installed Brave extension (Popup, Dashboard Worker, WhatsApp & Gmail attachments).
"""
import base64
import json
import os
import shutil
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
TEST_PDF = Path('/home/soundar/Downloads/CyberShield-Test.pdf')
BRAVE_BIN = os.environ.get('CHROMIUM', '/usr/bin/brave-browser-stable')
REC_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/recordings')
SHOTS_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/screenshots')


def main():
    assert TEST_PDF.exists(), f'Missing {TEST_PDF}'
    pdf_bytes = TEST_PDF.read_bytes()
    pdf_b64 = base64.b64encode(pdf_bytes).decode('ascii')

    ud = tempfile.mkdtemp(prefix='cs-pdf-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-pdf-ext-')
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

        outbound = []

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

            def handle_route(r):
                u = r.request.url
                if u.startswith('chrome-extension://') or u.startswith('data:'):
                    return r.continue_()
                if u.startswith('https://web.whatsapp.com/'):
                    return r.fulfill(status=200, content_type='text/html', body=f"""<!doctype html><html><head><title>WhatsApp Web</title>
                    <style>body{{margin:0;padding:24px;background:#111b21;color:#e9edef;font-family:system-ui,sans-serif}}.att{{padding:12px;background:#202c33;border-radius:10px;margin:12px 0}}</style>
                    </head><body>
                      <div id="main">
                        <div class="att"><div data-testid="document-thumb" title="CyberShield-Test.pdf">CyberShield-Test.pdf (WhatsApp attachment)</div></div>
                        <div class="att"><a id="auto-pdf" download="CyberShield-Test.pdf" href="data:application/pdf;base64,{pdf_b64}">CyberShield-Test.pdf (accessible bytes)</a></div>
                      </div>
                    </body></html>""")
                if u.startswith('https://mail.google.com/'):
                    return r.fulfill(status=200, content_type='text/html', body="""<!doctype html><html><head><title>Gmail</title>
                    <style>body{margin:0;padding:24px;background:#f6f8fc;color:#1f1f1f;font-family:system-ui,sans-serif}</style>
                    </head><body>
                      <div role="main"><div class="aQH"><a class="aZo" href="https://mail.google.com/att/CyberShield-Test.pdf?disp=attd" download="CyberShield-Test.pdf">CyberShield-Test.pdf</a></div></div>
                    </body></html>""")
                outbound.append(u)
                return r.abort()

            ctx.route('**/*', handle_route)

            mg = ctx.new_page()
            mg.wait_for_timeout(300)
            mg.goto('chrome://extensions/')
            ident = mg.evaluate("async () => (await chrome.developerPrivate.getExtensionsInfo()).find(x => x.name.startsWith('CyberShield AI')).id")
            prefix = f'chrome-extension://{ident}/'

            dash = ctx.new_page()
            dash.goto(prefix + 'dashboard.html')
            dash.evaluate("()=>chrome.runtime.sendMessage('wake').catch(()=>false)")
            w = next((x for x in ctx.service_workers if x.url == prefix + 'worker.js'), None) or ctx.wait_for_event('serviceworker')
            w.evaluate("async()=>{await local.set({enabled:true});await reconcile()}")

            # 1. Popup Scan File with actual CyberShield-Test.pdf
            pop = ctx.new_page()
            pop.goto(prefix + 'popup.html', wait_until='domcontentloaded')
            pop.set_input_files('#popup-file', str(TEST_PDF))
            pop.wait_for_function("() => document.getElementById('popup-file-status').textContent.includes('SUSPICIOUS')", timeout=5000)
            pop_res = pop.inner_text('#popup-file-result')
            assert 'OTP / credential request' in pop_res
            assert 'Advance-fee recruitment fraud' in pop_res
            assert 'Brand impersonation domain' in pop_res
            assert 'Page 1 (SUSPICIOUS)' in pop_res

            # 2. Dashboard Web Worker Scan File with actual CyberShield-Test.pdf
            dash.locator('#file-inspector').scroll_into_view_if_needed()
            dash.set_input_files('#file-input', str(TEST_PDF))
            dash.wait_for_function("() => document.getElementById('file-status').textContent.includes('Analysis completed · SUSPICIOUS')", timeout=5000)
            dash_res = dash.inner_text('#file-result')
            assert 'Page 1 (SUSPICIOUS)' in dash_res

            # 3. WhatsApp attachment cards: auto-scan on accessible data: PDF + manual picker on restricted card
            wa = ctx.new_page()
            wa.goto('https://web.whatsapp.com/', wait_until='domcontentloaded')
            wa.wait_for_selector('[data-cs-att-badge]', state='attached', timeout=8000)
            wa.wait_for_selector('[data-cs-doc-alert]', state='attached', timeout=5000)
            wa.wait_for_timeout(300)
            wa.screenshot(path=str(SHOTS_DIR / 'whatsapp-pdf-document-warning.png'))

            # Verify first WhatsApp attachment card can also scan via file picker
            att_badges = wa.locator('[data-cs-att-badge]')
            assert att_badges.count() == 2
            att_badges.nth(0).locator('input[type="file"]').set_input_files(str(TEST_PDF))
            wa.wait_for_function("() => document.querySelectorAll('[data-cs-att-badge]')[0].textContent.includes('High-risk document')", timeout=5000)

            # 4. Gmail attachment card: shows "Scan available" (never labels unscanned as safe), then scans CyberShield-Test.pdf
            gm = ctx.new_page()
            gm.goto('https://mail.google.com/', wait_until='domcontentloaded')
            gm.wait_for_selector('[data-cs-att-badge]', state='attached', timeout=8000)
            assert 'Content unavailable' in gm.locator('[data-cs-att-badge]').first.inner_text()
            gm.locator('[data-cs-att-badge] input[type="file"]').set_input_files(str(TEST_PDF))
            gm.wait_for_selector('[data-cs-doc-alert]', state='attached', timeout=5000)

            assert len(outbound) == 0, f'Unexpected outbound requests: {outbound}'
            video_path = str(wa.video.path()) if wa.video else None
            print(json.dumps({
                'pdfAttachmentAcceptance': 'PASS',
                'popupStatus': pop.inner_text('#popup-file-status'),
                'dashboardStatus': dash.inner_text('#file-status'),
                'outboundRequests': len(outbound),
                'video': video_path,
            }, indent=2))
            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)


if __name__ == '__main__':
    main()
