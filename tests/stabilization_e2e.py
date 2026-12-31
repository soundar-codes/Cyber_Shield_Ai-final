"""Phase 1-7 Browser Stabilization E2E: ChatGPT, 12 streaming aliases, substring FP, repeated feed refresh & latency."""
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

STREAMING_ALIASES = [
    'kuttymovies', 'kuttymovie', 'kuttyweb',
    'netmirror', 'netfree', 'mirrorflix',
    'tamilrockers', '1tamilmv', 'tamilblasters',
    'moviesda', 'isaimini', 'tamilyogi',
]


def main():
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    ud = tempfile.mkdtemp(prefix='cs-stab-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-stab-ext-')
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
                dash.wait_for_timeout(500)

            # 1. Repeated signed-feed refresh stays fresh (0 failures!)
            tf1 = dash.evaluate("""async () => await chrome.runtime.sendMessage({action:'threatRefresh'})""")
            tf2 = dash.evaluate("""async () => await chrome.runtime.sendMessage({action:'threatRefresh'})""")
            assert tf1['state'] == 'fresh' and tf1['failures'] == 0, tf1
            assert tf2['state'] == 'fresh' and tf2['failures'] == 0 and tf2['version'] == tf1['version'], tf2
            results['repeatedFeedRefresh'] = {'version': tf2['version'], 'state': tf2['state'], 'failures': tf2['failures']}

            # 2. Route ChatGPT, 12 streaming aliases, and substring FP test domain
            def route_sites(route):
                u = route.request.url
                if 'chatgpt.com' in u:
                    route.fulfill(status=200, content_type='text/html', body="""
                        <!doctype html><html><head><title>ChatGPT</title></head><body>
                        <main>
                          <article data-message-author-role="assistant">
                            <div class="markdown"><p>Send OTP immediately to prevent account block.</p></div>
                          </article>
                          <textarea id="prompt-textarea">Send OTP draft private</textarea>
                        </main></body></html>""")
                elif 'planetfree.com' in u:
                    route.fulfill(status=200, content_type='text/html', body="""
                        <!doctype html><html><head><title>PlanetFree Open Science</title></head><body>
                        <main><p>Free educational science articles and community resources.</p></main></body></html>""")
                elif any(a in u for a in STREAMING_ALIASES):
                    route.fulfill(status=200, content_type='text/html', body="""
                        <!doctype html><html><head><title>Mirror Portal</title></head><body>
                        <p>Minimal streaming portal page.</p></body></html>""")
                else:
                    route.abort()

            ctx.route('https://**/*', route_sites)

            # Test ChatGPT detection + editable exclusion + latency
            cg = ctx.new_page()
            cg.goto('https://chatgpt.com/c/test-1', wait_until='domcontentloaded')
            cg.wait_for_timeout(900)
            assert cg.locator('[data-cs-pill]').count() == 1, 'ChatGPT scam message should be detected'
            assert cg.locator('#prompt-textarea').evaluate("el => !el.style.outline"), 'Editable prompt must remain excluded'
            diag = dash.evaluate("""async () => {
                const tabs = await chrome.tabs.query({url:'https://chatgpt.com/*'});
                return await chrome.tabs.sendMessage(tabs[0].id, 'diagnostics');
            }""")
            results['chatgpt'] = {'pills': cg.locator('[data-cs-pill]').count(), 'site': diag['adapter']['site'], 'p95ScanMs': diag['p95ScanMs']}
            assert diag['p95ScanMs'] < 100.0, diag
            cg.screenshot(path=str(SHOTS_DIR / 'stabilization-chatgpt.png'))
            cg.close()

            # Test all 12 streaming aliases
            alias_passed = []
            for a in STREAMING_ALIASES:
                pg = ctx.new_page()
                pg.goto(f'https://{a}.test/', wait_until='domcontentloaded')
                pg.wait_for_timeout(550)
                has_warn = pg.evaluate("() => Boolean(document.querySelector('[data-cs-site-warn]'))")
                assert has_warn is True, f'Alias {a}.test did not show site warning'
                alias_passed.append(a)
                pg.close()
            results['streamingAliasesVerified'] = len(alias_passed)

            # Test substring false-positive prevention (planetfree.com contains "netfree")
            pf = ctx.new_page()
            pf.goto('https://planetfree.com/', wait_until='domcontentloaded')
            pf.wait_for_timeout(550)
            pf_warn = pf.evaluate("() => Boolean(document.querySelector('[data-cs-site-warn]'))")
            assert pf_warn is False, 'planetfree.com must NOT false-positive on netfree substring'
            results['substringFalsePositivePrevented'] = True
            pf.close()

            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)

    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
