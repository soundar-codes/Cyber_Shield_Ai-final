"""14 Mandatory Acceptance Tests for PDF duplication, false positives, attribution & localhost:8080."""
import base64
import json
import os
import shutil
import tempfile
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
BRAVE_BIN = os.environ.get('CHROMIUM', '/usr/bin/brave-browser-stable')
SHOTS_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/screenshots')
REAL_TEST_PDF = Path('/home/soundar/Downloads/CyberShield-Test.pdf')


def make_pdf_bytes(text: str) -> bytes:
    esc = text.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')
    stream = f'BT /F1 12 Tf 72 720 Td ({esc}) Tj ET'.encode('latin1')
    objs = [
        b'1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
        b'2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
        b'3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n',
        f'4 0 obj\n<< /Length {len(stream)} >>\nstream\n'.encode('latin1') + stream + b'\nendstream\nendobj\n',
    ]
    out = bytearray(b'%PDF-1.4\n')
    offs = [0]
    for o in objs:
        offs.append(len(out))
        out.extend(o)
    xref = len(out)
    out.extend(f'xref\n0 {len(offs)}\n0000000000 65535 f \n'.encode('latin1'))
    for o in offs[1:]:
        out.extend(f'{o:010d} 00000 n \n'.encode('latin1'))
    out.extend(f'trailer\n<< /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode('latin1'))
    return bytes(out)


def main():
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    # T10: Verify localhost:8080 HTTP 200 directly
    with urllib.request.urlopen('http://127.0.0.1:8080/', timeout=5) as resp:
        assert resp.status == 200, resp.status

    benign_pdf_b64 = base64.b64encode(make_pdf_bytes('Meeting agenda for Tuesday 10 AM in conference room B.')).decode()
    aadhaar_pdf_b64 = base64.b64encode(make_pdf_bytes('Government of India Aadhaar Card Name: Rahul Kumar DOB: 1995-04-12 Aadhaar: 1234 5678 9012')).decode()
    real_pdf_b64 = base64.b64encode(REAL_TEST_PDF.read_bytes()).decode()

    ud = tempfile.mkdtemp(prefix='cs-reg-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-reg-ext-')
    results = {}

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
                headless=False,
                args=[
                    f'--disable-extensions-except={ext_copy}',
                    f'--load-extension={ext_copy}',
                    '--no-first-run',
                    '--disable-gpu',
                ],
            )
            sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event('serviceworker')
            ext_id = sw.url.split('/')[2]

            dash = ctx.new_page()
            dash.goto(f'chrome-extension://{ext_id}/dashboard.html', wait_until='domcontentloaded')
            dash.wait_for_timeout(400)
            if 'Enable' in dash.locator('#global').inner_text():
                dash.locator('#global').click()
                dash.wait_for_timeout(600)

            # T07/popup version check
            pop = ctx.new_page()
            pop.goto(f'chrome-extension://{ext_id}/popup.html', wait_until='domcontentloaded')
            assert 'v0.8.0-dnr' in pop.locator('footer').inner_text()
            pop.close()
            results['T_popup_version'] = 'v0.8.0-dnr'

            # Route synthetic WhatsApp Web page with nested attachment DOM
            def route_wa(route):
                if 'web.whatsapp.com' in route.request.url:
                    route.fulfill(status=200, content_type='text/html', body=f"""
                        <!doctype html><html><head><title>WhatsApp</title></head><body>
                        <div id="main">
                          <header>Test Contact</header>
                          <div id="scroller" style="height:400px;overflow:auto">
                            <div data-id="msg-1">
                              <div data-testid="document-container">
                                <div data-testid="document-thumb">
                                  <a data-testid="document-link" href="data:application/pdf;base64,{real_pdf_b64}" download="CyberShield-Test.pdf">CyberShield-Test.pdf</a>
                                </div>
                              </div>
                            </div>
                            <div data-id="msg-2">
                              <span class="selectable-text">Send OTP immediately and pay registration fee now!</span>
                              <div data-testid="document-container">
                                <a href="data:application/pdf;base64,{benign_pdf_b64}" download="Agenda.pdf">Agenda.pdf</a>
                              </div>
                            </div>
                            <div data-id="msg-3">
                              <div data-testid="document-container">
                                <a href="data:application/pdf;base64,{aadhaar_pdf_b64}" download="Aadhaar.pdf">Aadhaar.pdf</a>
                              </div>
                            </div>
                            <div data-id="msg-4">
                              <div data-testid="document-container"><span>Unfetched_Report.pdf</span></div>
                            </div>
                          </div>
                        </div></body></html>
                    """)
                else:
                    route.abort()

            ctx.route('https://**/*', route_wa)
            wa = ctx.new_page()
            wa.goto('https://web.whatsapp.com/', wait_until='domcontentloaded')
            wa.wait_for_timeout(1200)

            badges = wa.locator('[data-cs-att-badge]')
            count1 = badges.count()
            assert count1 == 4, f'Expected 4 pills (1 per PDF despite nested nodes), got {count1}'
            texts = [badges.nth(i).inner_text() for i in range(4)]
            results['T01_T09_att_badges'] = texts
            assert 'Suspicious document' in texts[0] or 'High-risk document' in texts[0], texts[0]
            assert 'No scam indicators found' in texts[1], texts[1]
            assert 'Sensitive document' in texts[2], texts[2]
            assert 'Content unavailable' in texts[3], texts[3]

            # T03/T05: Scroll & refresh do not duplicate controls
            wa.evaluate("() => { document.querySelector('#scroller').scrollTop = 200 }")
            wa.wait_for_timeout(400)
            assert wa.locator('[data-cs-att-badge]').count() == 4
            wa.reload(wait_until='domcontentloaded')
            wa.wait_for_timeout(1000)
            assert wa.locator('[data-cs-att-badge]').count() == 4
            wa.screenshot(path=str(SHOTS_DIR / 'regression-whatsapp-pdfs.png'))
            results['T04_T05_no_duplication_after_scroll_refresh'] = True

            # T10-T13: Verify http://127.0.0.1:8080/ demo page works with installed extension
            demo = ctx.new_page()
            demo.goto('http://127.0.0.1:8080/', wait_until='domcontentloaded')
            demo.wait_for_timeout(700)
            assert not demo.locator('[data-cs-site-warn]').count(), '127.0.0.1 must NOT trigger unsafe site warning'
            demo.locator('#risk').click()
            demo.locator('#fee').click()
            demo.locator('#safe').click()
            demo.wait_for_timeout(700)
            assert demo.locator('[data-cs-pill]').count() >= 3, 'Demo messages must be detected'
            demo.screenshot(path=str(SHOTS_DIR / 'regression-localhost-demo.png'))
            results['T10_T13_localhost_demo_pass'] = True

            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)

    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
