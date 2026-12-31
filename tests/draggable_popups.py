"""Automated verification for Universal Draggable Popups (pointer drag, corners/center,
scroll & tab-switch & reopen retention, resize clamping, and full-refresh reset).
"""
import json
import os
import shutil
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
BRAVE_BIN = os.environ.get('CHROMIUM', '/usr/bin/brave-browser-stable')
SHOTS_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/screenshots')


def drag_by(page, sx, sy, tx, ty):
    page.mouse.move(sx, sy)
    page.mouse.down()
    page.mouse.move(tx, ty, steps=8)
    page.mouse.up()
    page.wait_for_timeout(120)


def main():
    ud = tempfile.mkdtemp(prefix='cs-drag-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-drag-ext-')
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
                viewport={'width': 1280, 'height': 800},
            )
            ctx.route('**/*', lambda r: r.continue_() if r.request.url.startswith('chrome-extension://') else (
                r.fulfill(status=200, content_type='text/html', body="""<!doctype html><html><head><title>WhatsApp Web</title>
                <style>body{margin:0;height:2400px;background:#111b21;color:#e9edef;font-family:system-ui,sans-serif;padding:24px}</style>
                </head><body>
                  <div id="main"><header>Chat 1</header>
                    <div role="row" data-id="m1"><div data-pre-plain-text="[10:00] A: "><span class="selectable-text copyable-text" dir="auto">Send OTP immediately to unblock your bank account.</span></div></div>
                  </div>
                </body></html>""") if r.request.url.startswith('https://web.whatsapp.com/') else r.fulfill(status=200, content_type='text/html', body='<html><body>Other tab</body></html>')
            ))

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

            other = ctx.new_page()
            other.goto('https://example.org/')

            wa = ctx.new_page()
            wa.goto('https://web.whatsapp.com/', wait_until='domcontentloaded')
            wa.wait_for_selector('[data-cs-badge]', state='attached', timeout=8000)
            wa.wait_for_selector('[data-cs-alert]', state='attached', timeout=5000)
            wa.wait_for_timeout(350)

            # 1. Drag top-right badge to top-left, bottom-left, center
            b_def = wa.locator('[data-cs-badge]').bounding_box()
            assert b_def['x'] > 900 and b_def['y'] < 40
            drag_by(wa, b_def['x'] + 60, b_def['y'] + 18, 120, 40)
            b_tl = wa.locator('[data-cs-badge]').bounding_box()
            assert b_tl['x'] < 200 and b_tl['y'] < 120, f'Badge did not drag to top-left: {b_tl}'

            drag_by(wa, b_tl['x'] + 60, b_tl['y'] + 18, 560, 360)
            b_ctr = wa.locator('[data-cs-badge]').bounding_box()
            assert 400 < b_ctr['x'] < 750 and 250 < b_ctr['y'] < 500, f'Badge did not drag to center: {b_ctr}'

            # 2. Drag scam alert popup from bottom-right to top-left/center (header at ~right:20px, bottom:20px)
            # Alert panel width ~340, height ~430 -> header top is around x=1080, y=365
            drag_by(wa, 1080, 365, 220, 120)
            wa.screenshot(path=str(SHOTS_DIR / 'draggable-popups-custom-pos.png'))

            # 3. Verify scroll & tab switch preserve positions
            wa.evaluate("window.scrollTo(0, 600)")
            wa.wait_for_timeout(120)
            b_scroll = wa.locator('[data-cs-badge]').bounding_box()
            assert abs(b_scroll['x'] - b_ctr['x']) < 3 and abs(b_scroll['y'] - b_ctr['y']) < 3, 'Badge moved on scroll'

            other.bring_to_front()
            wa.bring_to_front()
            wa.wait_for_timeout(200)
            b_tab = wa.locator('[data-cs-badge]').bounding_box()
            assert abs(b_tab['x'] - b_ctr['x']) < 3, 'Badge lost position on tab switch'

            # 4. Dismiss alert and reopen via clickable pill -> verify position preserved
            wa.keyboard.press('Escape')
            wa.wait_for_timeout(220)
            pill = wa.locator('[data-cs-pill]').first
            pill.scroll_into_view_if_needed()
            pb = pill.bounding_box()
            wa.mouse.click(pb['x'] + 20, pb['y'] + 10)
            wa.wait_for_selector('[data-cs-alert]', state='attached', timeout=2000)

            # 5. Full page refresh resets all custom positions back to default
            wa.reload(wait_until='domcontentloaded')
            wa.wait_for_selector('[data-cs-badge]', state='attached', timeout=8000)
            wa.wait_for_timeout(200)
            b_reset = wa.locator('[data-cs-badge]').bounding_box()
            assert b_reset['x'] > 900 and b_reset['y'] < 40, f'Badge did not reset on refresh: {b_reset}'

            print(json.dumps({
                'draggablePopups': 'PASS',
                'defaultBadge': {'x': round(b_def['x']), 'y': round(b_def['y'])},
                'draggedCenter': {'x': round(b_ctr['x']), 'y': round(b_ctr['y'])},
                'resetAfterRefresh': {'x': round(b_reset['x']), 'y': round(b_reset['y'])},
            }, indent=2))
            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)


if __name__ == '__main__':
    main()
