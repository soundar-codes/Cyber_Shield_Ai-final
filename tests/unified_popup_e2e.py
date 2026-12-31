"""Cross-site E2E verification for CyberShieldNotification (340x300) & compact widget (240x52)."""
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


def measure_ui(page):
    return page.evaluate("""() => {
        const b = document.querySelector('[data-cs-badge]');
        const n = document.querySelector('[data-cs-unified-notif]');
        const br = b ? b.getBoundingClientRect() : null;
        const nr = n ? n.getBoundingClientRect() : null;
        return {
            badge: br ? { w: Math.round(br.width), h: Math.round(br.height), top: Math.round(br.top), right: Math.round(window.innerWidth - br.right) } : null,
            notif: nr ? { w: Math.round(nr.width), h: Math.round(nr.height), top: Math.round(nr.top), right: Math.round(window.innerWidth - nr.right) } : null,
            noOverlap: (br && nr) ? (nr.top >= br.bottom) : true,
            notifCount: document.querySelectorAll('[data-cs-unified-notif]').length
        };
    }""")


def main():
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    ud = tempfile.mkdtemp(prefix='cs-uni-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-uni-ext-')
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

        long_scam = (
            "URGENT: Send OTP immediately to avoid account suspension! "
            "Pay a registration fee before receiving your job offer. "
            + ("Additional long verification instructions and repeated details. " * 12)
        )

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

            def route_sites(route):
                u = route.request.url
                if 'web.whatsapp.com' in u:
                    route.fulfill(status=200, content_type='text/html', body=f"""
                        <!doctype html><html><head><title>WhatsApp</title></head><body>
                        <div id="main"><header>Chat</header><div data-id="m1"><span class="selectable-text">{long_scam}</span></div></div>
                        </body></html>""")
                elif 'mail.google.com' in u:
                    route.fulfill(status=200, content_type='text/html', body=f"""
                        <!doctype html><html><head><title>Gmail</title></head><body>
                        <div role="main"><div class="a3s"><p>{long_scam}</p></div></div>
                        </body></html>""")
                elif 'www.instagram.com' in u:
                    route.fulfill(status=200, content_type='text/html', body=f"""
                        <!doctype html><html><head><title>Instagram</title></head><body>
                        <div role="main"><div role="row"><span dir="auto" style="display:block">{long_scam}</span></div></div>
                        </body></html>""")
                elif 'www.linkedin.com' in u:
                    route.fulfill(status=200, content_type='text/html', body=f"""
                        <!doctype html><html><head><title>LinkedIn</title></head><body>
                        <main><div class="msg-s-event-listitem__body"><p>{long_scam}</p></div></main>
                        </body></html>""")
                elif 'kuttymovies.test' in u:
                    route.fulfill(status=200, content_type='text/html', body="""
                        <!doctype html><html><head><title>KuttyMovies Tamil Dubbed HD</title></head><body>
                        <button data-fake-play="1">Play HD</button><a href="https://example.invalid/a" data-fake-download="1">Download Server 1</a>
                        <p>Watch online 1080p full movie</p></body></html>""")
                else:
                    route.abort()

            ctx.route('https://**/*', route_sites)

            sites = [
                ('whatsapp', 'https://web.whatsapp.com/', 'unified-whatsapp.png'),
                ('gmail', 'https://mail.google.com/mail/u/0/#inbox/FMfcgz', 'unified-gmail.png'),
                ('instagram', 'https://www.instagram.com/direct/t/123/', None),
                ('linkedin', 'https://www.linkedin.com/messaging/thread/123/', 'unified-linkedin.png'),
                ('piracy_site', 'https://kuttymovies.test/', 'unified-generic.png'),
            ]

            for name, url, shot in sites:
                pg = ctx.new_page()
                pg.set_viewport_size({'width': 1280, 'height': 720})
                pg.bring_to_front()
                pg.goto(url, wait_until='domcontentloaded')
                pg.wait_for_timeout(1200)
                m = measure_ui(pg)
                if m['notif'] is None and pg.locator('[data-cs-pill]').count() > 0:
                    pg.locator('[data-cs-pill]').first.click(position={'x': 40, 'y': 10})
                    pg.wait_for_timeout(300)
                    m = measure_ui(pg)
                assert m['badge'] == {'w': 280, 'h': 60, 'top': 16, 'right': 16}, f'{name} badge: {m}'
                assert m['notif'] == {'w': 380, 'h': 360, 'top': 84, 'right': 16}, f'{name} notif: {m}'
                assert m['noOverlap'] is True, f'{name} overlap: {m}'
                assert m['notifCount'] == 1, f'{name} count: {m}'
                if shot:
                    pg.screenshot(path=str(SHOTS_DIR / shot))
                pg.close()
                results[name] = m

            # Verify zoom levels (75%, 90%, 100%, 110%, 125%) on 1366x768 and 1920x1080
            zoom_checks = []
            pg_z = ctx.new_page()
            for vp in ({'width': 1366, 'height': 768}, {'width': 1920, 'height': 1080}):
                pg_z.set_viewport_size(vp)
                pg_z.goto('https://web.whatsapp.com/', wait_until='domcontentloaded')
                pg_z.wait_for_timeout(700)
                for z in (0.75, 0.9, 1.0, 1.1, 1.25):
                    pg_z.evaluate(f"() => {{ document.documentElement.style.zoom = '{z}'; }}")
                    pg_z.wait_for_timeout(120)
                    mz = measure_ui(pg_z)
                    assert mz['noOverlap'] is True, (vp, z, mz)
                    assert mz['notif'] is not None and mz['notif']['w'] <= vp['width'], (vp, z, mz)
                    zoom_checks.append({'vp': f"{vp['width']}x{vp['height']}", 'zoom': z, 'notif': mz['notif']})
            pg_z.close()
            results['zoom_matrix_count'] = len(zoom_checks)

            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)

    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
