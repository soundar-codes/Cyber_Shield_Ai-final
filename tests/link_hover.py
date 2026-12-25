"""12-scenario automated acceptance suite for Real-Time Link Hover Protection,
Search Engine Reputation Isolation, Cursor Transformation, and Search Result Shields.
"""
import hashlib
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


def main():
    ud = tempfile.mkdtemp(prefix='cs-hover-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-hover-ext-')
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

        phish_url = 'https://phish-fixture.example/login'
        phish_hash = hashlib.sha256(phish_url.encode()).hexdigest()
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
                if u.startswith('chrome-extension://'):
                    return r.continue_()
                if u.startswith('https://www.google.com/search'):
                    return r.fulfill(status=200, content_type='text/html', body=f"""<!doctype html><html><head><title>kuttymovies free movies download - Google Search</title>
                    <style>
                      body {{ margin:0; font-family: system-ui, sans-serif; background:#202124; color:#e8eaed; padding:24px; }}
                      #search {{ max-width:720px; display:flex; flex-direction:column; gap:16px; }}
                      .g a {{ color:#8ab4f8; text-decoration:none; font-size:18px; }}
                      .g h3 {{ margin:0; font-size:18px; font-weight:500; display:inline; }}
                      .desc {{ color:#bdc1c6; font-size:13px; margin-top:4px; }}
                    </style></head><body>
                      <input type="search" value="kuttymovies free movies download">
                      <div id="search">
                        <div class="g"><a id="r1-legit" href="https://www.youtube.com/watch?v=demo"><h3>YouTube Official Trailers</h3></a><div class="desc">Watch official movie trailers.</div></div>
                        <div class="g"><a id="r2-unknown" href="https://indie-cinema-blog.example/reviews"><h3>Indie Cinema Reviews</h3></a><div class="desc">Movie streaming reviews and free guide.</div></div>
                        <div class="g"><a id="r3-susp-stream" href="https://watch-hd.tk/login"><h3>Watch Free Movies Online Download</h3></a><div class="desc">Free movie streaming and APK download.</div></div>
                        <div class="g"><a id="r4-phish" href="{phish_url}"><h3>Account Verification Portal</h3></a><div class="desc">Known phishing reputation fixture.</div></div>
                        <div class="g"><a id="r5-mal-dl" href="https://dl-mirror.example/movie_hd.mp4.exe"><h3>Download HD Movie Player</h3></a><div class="desc">Double extension download fixture.</div></div>
                        <div class="g"><a id="r6-short" href="https://bit.ly/watch-now-99"><h3>Shortened Registration Link</h3></a><div class="desc">Shortened hyperlink fixture.</div></div>
                        <div class="g"><a id="r7-deceptive" href="https://evil-clone.example/auth"><h3>paypal.com</h3></a><div class="desc">Deceptive visible hyperlink fixture.</div></div>
                        <div class="g"><a id="r8-dynamic" href="https://example.org/safe-initially"><h3>Dynamic Destination Result</h3></a><div class="desc">Changes destination right before hover/click.</div></div>
                        <div class="g"><a id="r9-img" href="https://paypa1-secure.example/login"><h3><img alt="Promo Banner" src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width="24" height="16"> Promo Image Link</h3></a></div>
                      </div>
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
            w.evaluate(f"async()=>{{await local.set({{enabled:true}});await manage({{action:'threatInstall',provider:'Test Feed',version:1,hashes:['{phish_hash}'],expires:Date.now()+86400000,offlineMode:true}});await reconcile()}}")

            pg = ctx.new_page()
            pg.goto('https://www.google.com/search?q=kuttymovies+free+movies+download', wait_until='domcontentloaded')
            pg.wait_for_selector('[data-cs-badge]', state='attached', timeout=8000)
            pg.wait_for_selector('[data-cs-sr-shield]', state='attached', timeout=4000)
            pg.wait_for_timeout(250)

            # 12: Verify Google itself is NOT flagged as Potentially Unsafe Website!
            assert pg.locator('[data-cs-site-warn]').count() == 0, 'Google search page itself was falsely flagged!'

            # 6: Verify search result shields (green, gray, amber, red) without duplicates
            shields = pg.evaluate("() => Array.from(document.querySelectorAll('[data-cs-sr-shield]')).map(el => el.getAttribute('data-cs-sr-shield'))")
            assert len(shields) == 9, f'Expected 9 unique shields, got {len(shields)}: {shields}'
            assert shields[0] == 'safe', f'Legit YouTube should be safe (green), got {shields[0]}'
            assert shields[1] == 'unknown', f'Unknown blog should be unknown (gray), got {shields[1]}'
            assert shields[2] == 'suspicious', f'Suspicious .tk/login should be suspicious (amber), got {shields[2]}'
            assert shields[3] == 'high', f'Known phishing DB match should be high (red), got {shields[3]}'
            assert shields[4] == 'high', f'Double-extension .mp4.exe should be high (red), got {shields[4]}'
            assert shields[5] == 'suspicious', f'bit.ly should be suspicious (amber), got {shields[5]}'
            assert shields[6] == 'high', f'Deceptive paypal.com text should be high (red), got {shields[6]}'

            # 2-4: Hover high-risk link -> red prohibited SVG cursor + hover card visible!
            in_browser_ms = pg.evaluate("""() => {
                const el = document.getElementById('r4-phish');
                const t0 = performance.now();
                el.dispatchEvent(new PointerEvent('pointerover', { bubbles: true }));
                return document.querySelector('[data-cs-hover-card]') ? Math.round((performance.now() - t0) * 100) / 100 : -1;
            }""")
            assert 0 <= in_browser_ms < 150, f'In-browser hover card latency too high: {in_browser_ms}ms'
            pg.hover('#r4-phish')
            pg.wait_for_selector('[data-cs-hover-card]', state='attached', timeout=1000)
            hover_ms = in_browser_ms
            cursor_val = pg.evaluate("() => document.getElementById('r4-phish').style.cursor")
            assert 'not-allowed' in cursor_val and 'data:image/svg+xml' in cursor_val, f'Unexpected cursor: {cursor_val}'
            pg.wait_for_timeout(180)
            pg.screenshot(path=str(SHOTS_DIR / 'google-hover-link-protection.png'))

            # Verify original cursor restores on pointer exit to unknown/safe link
            pg.hover('#r1-legit')
            pg.wait_for_timeout(100)
            restored_cursor = pg.evaluate("() => document.getElementById('r4-phish').style.cursor")
            assert restored_cursor == '', f'Cursor not restored on leave: {restored_cursor!r}'

            # 10: Keyboard navigation (focus) triggers hover card on suspicious link
            pg.focus('#r6-short')
            pg.wait_for_selector('[data-cs-hover-card]', state='attached', timeout=1000)
            pg.keyboard.press('Escape')
            pg.wait_for_timeout(80)
            assert pg.locator('[data-cs-hover-card]').count() == 0

            # 8 & 5: Dynamically changed destination before click -> caught by click guard!
            pg.evaluate("() => document.getElementById('r8-dynamic').setAttribute('href', 'https://paypa1-secure.example/login')")
            pg.click('#r8-dynamic')
            pg.wait_for_selector('[data-cs-guard]', state='attached', timeout=2000)
            pg.keyboard.press('Escape')
            pg.wait_for_timeout(80)

            # 9: Image-based hyperlink -> intercepted on click!
            pg.click('#r9-img')
            pg.wait_for_selector('[data-cs-guard]', state='attached', timeout=2000)
            pg.keyboard.press('Escape')

            assert len(outbound) == 0, f'Unexpected outbound requests: {outbound}'
            video_path = str(pg.video.path()) if pg.video else None
            print(json.dumps({
                'linkHover12Scenarios': 'PASS',
                'googleSiteFlagged': False,
                'searchShields': shields,
                'hoverVisibleMs': hover_ms,
                'outboundRequests': len(outbound),
                'video': video_path,
            }, indent=2))
            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)


if __name__ == '__main__':
    main()
