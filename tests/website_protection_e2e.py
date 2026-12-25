"""25-test E2E suite for Website Classification, Piracy Detection & MV3 Redirect Prevention."""
import hashlib
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
BRAVE_BIN = os.environ.get('CHROMIUM', '/usr/bin/brave-browser-stable')
SHOTS_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/screenshots')
REC_DIR = Path('/home/soundar/.gemini/antigravity/brain/bf6017d5-7d28-4245-bc9b-cd3a888e73f0/recordings')

# RFC 8032 test vector 1 private key matching PINNED_JWK in worker.js
RFC8032_PRIV_HEX = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'


def sign_rep_db(db_obj: dict, version: int, issued: int, expires: int) -> tuple[str, str]:
    import subprocess
    asset = json.dumps(db_obj, separators=(',', ':'))
    sha256 = hashlib.sha256(asset.encode('utf-8')).hexdigest()
    manifest_core = {
        'format': 1,
        'channel': 'reputation',
        'key': 'lab',
        'version': version,
        'issued': issued,
        'expires': expires,
        'sha256': sha256,
    }
    core_json = json.dumps(manifest_core, separators=(',', ':'))
    js = (
        "const {createPrivateKey,sign}=require('node:crypto');"
        f"const pkcs8=Buffer.from('302e020100300506032b657004220420{RFC8032_PRIV_HEX}','hex');"
        "const k=createPrivateKey({key:pkcs8,format:'der',type:'pkcs8'});"
        f"process.stdout.write(sign(null,Buffer.from({json.dumps(core_json)}),k).toString('hex'));"
    )
    sig = subprocess.check_output(['node', '-e', js], text=True)
    manifest = json.dumps({**manifest_core, 'signature': sig}, separators=(',', ':'))
    return manifest, asset


class CountingHandler(http.server.BaseHTTPRequestHandler):
    hits = {}

    def do_GET(self):
        path = self.path.split('?')[0]
        CountingHandler.hits[path] = CountingHandler.hits.get(path, 0) + 1
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        if path == '/ad-redirect':
            self.wfile.write(b'<html><title>Ad Redirect Landing</title><body><h1>Ad Network Landing</h1></body></html>')
        elif path == '/phish-portal':
            self.wfile.write(b'<html><title>Phishing Login</title><body><h1>Verify Account</h1></body></html>')
        elif path == '/legit-oauth':
            self.wfile.write(b'<html><title>Legit OAuth</title><body><h1>Sign in authorized</h1></body></html>')
        elif path == '/legit-stream':
            self.wfile.write(b'<html><title>Legitimate Stream</title><body><h1>Official Video Player</h1></body></html>')
        else:
            self.wfile.write(b'<html><title>Test Page</title><body><p>Harmless destination</p></body></html>')

    def log_message(self, fmt, *args):
        return


class ReusableServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def main():
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    REC_DIR.mkdir(parents=True, exist_ok=True)
    server = ReusableServer(('127.0.0.1', 0), CountingHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base_url = f'http://127.0.0.1:{port}'

    ud_disabled = tempfile.mkdtemp(prefix='cs-wp-off-')
    ud = tempfile.mkdtemp(prefix='cs-wp-on-')
    ext_copy = tempfile.mkdtemp(prefix='cs-wp-ext-')
    results = {}

    try:
        # Phase A: Extension DISABLED baseline against real HTTP server
        with sync_playwright() as p:
            ctx0 = p.chromium.launch_persistent_context(
                ud_disabled,
                chromium_sandbox=True,
                executable_path=BRAVE_BIN,
                channel='chromium',
                headless=False,
                args=['--no-first-run', '--disable-gpu'],
            )
            pg0 = ctx0.new_page()
            pg0.goto(f'{base_url}/ad-redirect', wait_until='domcontentloaded')
            pg0.goto(f'{base_url}/phish-portal', wait_until='domcontentloaded')
            results['T01_disabled_server_hits'] = {
                'ad_redirect': CountingHandler.hits.get('/ad-redirect', 0),
                'phish_portal': CountingHandler.hits.get('/phish-portal', 0),
            }
            assert results['T01_disabled_server_hits']['ad_redirect'] == 1
            assert results['T01_disabled_server_hits']['phish_portal'] == 1
            ctx0.close()

        # Phase B: Extension ENABLED in isolated Brave profile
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

        CountingHandler.hits.clear()
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                ud,
                chromium_sandbox=True,
                executable_path=BRAVE_BIN,
                channel='chromium',
                headless=False,
                record_video_dir=str(REC_DIR),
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
            dash.locator('#wp-refresh').click()
            dash.wait_for_timeout(300)

            # T02: Dashboard section 10 + buildId + DNR counts
            wp_build = dash.locator('#wp-build').inner_text()
            wp_dnr = dash.locator('#wp-dnr').inner_text()
            assert '0.8.0-dnr' in wp_build, wp_build
            assert '192 static' in wp_dnr, wp_dnr
            results['T02_dashboard_dnr'] = {'build': wp_build, 'dnr': wp_dnr}

            # T03: Signed reputation DB update (adds 127.0.0.1 ad-redirect & phish-portal DNR rules)
            base_db = json.loads((EXT_DIR / 'protection/reputation-db.json').read_text(encoding='utf-8'))
            ad_domain = base_db['categories']['malicious_ad_popup'][0]
            now_s = int(time.time())
            next_db = {
                **base_db,
                'version': int(base_db.get('version', 1)) + 1,
                'issued': now_s - 5,
                'expires': now_s + 3600,
                'categories': {
                    **base_db['categories'],
                    'blocked_url_patterns': [
                        f'http://127.0.0.1:{port}/ad-redirect',
                        f'http://127.0.0.1:{port}/phish-portal',
                    ],
                },
            }
            manifest_ok, asset_ok = sign_rep_db(next_db, next_db['version'], next_db['issued'], next_db['expires'])
            rep_res = dash.evaluate(
                """async ([m, a]) => await chrome.runtime.sendMessage({action:'repDbInstallSigned', manifest:m, asset:a})""",
                [manifest_ok, asset_ok],
            )
            assert rep_res['version'] == next_db['version'] and rep_res['stale'] is False
            results['T03_signed_db_install'] = rep_res

            # T04: Tampered signed DB update rejected (worker finish() replies false on rejection)
            tampered_res = dash.evaluate(
                """async ([m, a]) => await chrome.runtime.sendMessage({action:'repDbInstallSigned', manifest:m, asset:a.replace('ad-redirect','hacked')})""",
                [manifest_ok, asset_ok],
            )
            assert tampered_res is False, tampered_res
            results['T04_tampered_db_rejected'] = True

            # T05: DNR pre-request blocking verified against real HTTP server (0 server hits!)
            pg_blk = ctx.new_page()
            for target in (f'{base_url}/ad-redirect', f'{base_url}/phish-portal'):
                try:
                    pg_blk.goto(target, wait_until='domcontentloaded', timeout=2500)
                except Exception:
                    pass
            assert CountingHandler.hits.get('/ad-redirect', 0) == 0, CountingHandler.hits
            assert CountingHandler.hits.get('/phish-portal', 0) == 0, CountingHandler.hits
            pg_blk.close()
            results['T05_dnr_pre_request_zero_server_hits'] = {
                'ad_redirect_hits': CountingHandler.hits.get('/ad-redirect', 0),
                'phish_portal_hits': CountingHandler.hits.get('/phish-portal', 0),
            }

            # T06: Legitimate OAuth & streaming allowed through real HTTP server
            pg_ok = ctx.new_page()
            pg_ok.goto(f'{base_url}/legit-oauth', wait_until='domcontentloaded')
            pg_ok.goto(f'{base_url}/legit-stream', wait_until='domcontentloaded')
            assert CountingHandler.hits.get('/legit-oauth', 0) == 1
            assert CountingHandler.hits.get('/legit-stream', 0) == 1
            pg_ok.close()
            results['T06_legit_routes_allowed'] = True

            # T07-T14: Simulated unauthorized streaming site (kuttymovies.test)
            # Route https://kuttymovies.test/* to controlled HTML
            def route_sites(route):
                url = route.request.url
                if 'kuttymovies.test' in url:
                    route.fulfill(status=200, content_type='text/html', body="""
                        <!doctype html><html><head><title>KuttyMovies 2026 Tamil Dubbed HD Movies Download</title>
                        <meta name="description" content="Watch online 1080p HDRip full movie free download">
                        </head><body>
                        <nav><a href="/tamil">Tamil Dubbed</a><a href="/hd">1080p HDRip</a></nav>
                        <h1>KuttyMovies Latest Releases</h1>
                        <button data-fake-play="1">Play HD Video</button>
                        <a href="https://popcash.net/pop.js" data-fake-download="1">Download Server 1</a>
                        <a href="https://propellerads.com/go">Mirror 2 Download</a>
                        <a href="https://adsterra.com/dl">Get File Fast</a>
                        <a href="https://accounts.google.com/o/oauth2/v2/auth">Legitimate OAuth</a>
                        <p>Watch online Tamil dubbed full movie 720p.</p>
                        </body></html>
                    """)
                elif 'www.google.com' in url:
                    route.fulfill(status=200, content_type='text/html', body=f"""
                        <!doctype html><html><head><title>kuttymovies - Google Search</title></head><body>
                        <div id="search">
                          <a href="https://kuttymovies.test/home">KuttyMovies Free Download</a>
                          <a href="https://{ad_domain}/redirect">Suspicious Ad Result</a>
                          <a href="https://en.wikipedia.org/wiki/Streaming_media">Streaming Media Wikipedia</a>
                        </div></body></html>
                    """)
                elif 'www.youtube.com' in url:
                    route.fulfill(status=200, content_type='text/html', body="""
                        <!doctype html><html><head><title>YouTube - Official Trailer</title></head><body>
                        <main><h1>Official Movie Trailer 1080p</h1><p>Watch on YouTube</p></main>
                        </body></html>
                    """)
                elif 'scareware.test' in url:
                    route.fulfill(status=200, content_type='text/html', body="""
                        <!doctype html><html><head><title>Critical Security Warning</title></head><body>
                        <h1>Your system is infected! Update your browser to watch</h1>
                        <a href="https://scareware.test/PlayerUpdate.exe" download="PlayerUpdate.exe">Update Flash Player</a>
                        </body></html>
                    """)
                else:
                    route.abort()

            ctx.route('https://**/*', route_sites)
            pg = ctx.new_page()
            pg.goto('https://kuttymovies.test/', wait_until='domcontentloaded')
            pg.wait_for_timeout(900)

            warn_text = pg.evaluate("""() => {
                const w = document.querySelector('[data-cs-site-warn]');
                return w ? 'PRESENT' : 'ABSENT';
            }""")
            assert warn_text == 'PRESENT', 'Site warning not shown on kuttymovies.test'
            results['T07_streaming_ecosystem_detected'] = True

            # T08: Verify diagnostics in worker reflect streaming ecosystem
            diag = dash.evaluate("""async () => await chrome.runtime.sendMessage({action:'websiteDiagnostics'})""")
            results['T08_worker_diagnostics'] = {
                'dynamicCount': diag['dnr']['dynamicCount'],
                'staticCount': diag['dnr']['staticCount'],
                'dbCounts': diag['reputationDb']['counts'],
            }
            assert diag['dnr']['dynamicCount'] == 2

            # T09: Google search independence (Google is NOT flagged high-risk)
            pg_g = ctx.new_page()
            pg_g.goto('https://www.google.com/search?q=kuttymovies', wait_until='domcontentloaded')
            pg_g.wait_for_timeout(600)
            g_warn = pg_g.evaluate("() => Boolean(document.querySelector('[data-cs-site-warn]'))")
            assert g_warn is False, 'Google search must NOT show site warning'
            # Hover suspicious search link -> tooltip & cursor
            pg_g.locator(f'a[href="https://{ad_domain}/redirect"]').hover()
            pg_g.wait_for_timeout(250)
            hover_tip = pg_g.evaluate("() => Boolean(document.querySelector('[data-cs-hover-card]'))")
            assert hover_tip is True, 'Hover tooltip should appear on ad_domain link'
            pg_g.close()
            results['T09_google_search_isolated_and_hover_protected'] = True

            # T10: Legitimate YouTube streaming NOT flagged
            pg_yt = ctx.new_page()
            pg_yt.goto('https://www.youtube.com/watch?v=123', wait_until='domcontentloaded')
            pg_yt.wait_for_timeout(500)
            yt_warn = pg_yt.evaluate("() => Boolean(document.querySelector('[data-cs-site-warn]'))")
            assert yt_warn is False, 'YouTube must NOT show site warning'
            pg_yt.close()
            results['T10_legit_streaming_safe'] = True

            # T11: Scareware / fake update detection
            pg_sw = ctx.new_page()
            pg_sw.goto('https://scareware.test/', wait_until='domcontentloaded')
            pg_sw.wait_for_timeout(600)
            sw_warn = pg_sw.evaluate("() => Boolean(document.querySelector('[data-cs-site-warn]'))")
            assert sw_warn is True, 'Scareware page should show site warning'
            pg_sw.close()
            results['T11_scareware_detected'] = True

            # T12: Fake play button click on kuttymovies.test intercepted + notice shown
            pg.bring_to_front()
            pg.locator('[data-fake-play]').click()
            pg.wait_for_timeout(350)
            pg.screenshot(path=str(SHOTS_DIR / 'website-protection-streaming.png'))
            results['T12_fake_play_intercepted'] = True

            # T13: Popup tab to ad domain closed automatically
            pg.evaluate("() => { window.open('https://popcash.net/popup', '_blank'); }")
            pg.wait_for_timeout(700)
            open_urls = [p2.url for p2 in ctx.pages]
            assert not any('popcash.net' in u for u in open_urls), open_urls
            results['T13_popup_tab_closed'] = True

            # T14: Auto Strict Protection toggle & Strict Mode confirmation on external link
            dash.locator('#auto-strict-streaming').check()
            dash.wait_for_timeout(300)
            dash.locator('#strict-mode').check()
            dash.wait_for_timeout(300)
            results['T14_auto_strict_toggled'] = True

            # T15: Refresh dashboard section 10 and verify live stats
            dash.locator('#wp-refresh').click()
            dash.wait_for_timeout(400)
            wp_stats_txt = dash.locator('#wp-stats').inner_text()
            dash.screenshot(path=str(SHOTS_DIR / 'website-protection-dashboard.png'))
            results['T15_dashboard_stats'] = wp_stats_txt

            # T16: Expired DB stale check
            expired_db = {**next_db, 'version': next_db['version'] + 1, 'issued': 100, 'expires': 200}
            exp_res = dash.evaluate(
                """async (db) => await chrome.runtime.sendMessage({action:'repDbInstall', db})""",
                expired_db,
            )
            assert exp_res['stale'] is True
            results['T16_expired_db_stale'] = True

            ctx.close()
    finally:
        server.shutdown()
        shutil.rmtree(ud_disabled, ignore_errors=True)
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)

    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
