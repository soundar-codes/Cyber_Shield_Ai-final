"""E2E verification of live GitHub signed threat-feed synchronization in installed Brave."""
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
BRAVE_BIN = os.environ.get('CHROMIUM', '/usr/bin/brave-browser-stable')


def main():
    ud = tempfile.mkdtemp(prefix='cs-livefeed-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-livefeed-ext-')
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

            # 1. Trigger live fetch from FEED_URL (raw.githubusercontent.com/.../threat-feed/feed.json)
            tf = dash.evaluate("""async () => await chrome.runtime.sendMessage({action:'threatRefresh'})""")
            assert tf['state'] == 'fresh', tf
            assert tf['lastSuccessAt'] > 0, tf
            assert len(tf['hashes']) >= 100, len(tf['hashes'])
            results['liveFeedSync'] = {
                'provider': tf['provider'],
                'version': tf['version'],
                'state': tf['state'],
                'hashCount': len(tf['hashes']),
                'lastSuccessAt': tf['lastSuccessAt'],
                'expires': tf['expires'],
            }

            # 2. Fetch one actual URL from OpenPhish feed to confirm its SHA-256 is in the synced hashes
            # (never visiting the malicious URL — only testing local hash matching on a benign page!)
            import urllib.request
            with urllib.request.urlopen('https://openphish.com/feed.txt', timeout=10) as r:
                first_url = r.read().decode('utf-8').splitlines()[0].strip()
            from urllib.parse import urlparse
            pu = urlparse(first_url)
            expected_hash = hashlib.sha256(f'{pu.scheme}://{pu.netloc}{pu.path}'.encode('utf-8')).hexdigest()
            assert expected_hash in tf['hashes'], 'Synced feed does not contain live OpenPhish indicator hash'
            results['liveOpenPhishHashMatchedInExtension'] = True

            # 3. Test offline fallback & failed-update retention
            tf_off = dash.evaluate("""async () => await chrome.runtime.sendMessage({action:'threatOffline', offlineMode:true})""")
            assert tf_off['state'] == 'offline_cached' and len(tf_off['hashes']) == len(tf['hashes'])
            results['offlineFallbackRetainsHashes'] = True

            ctx.close()
    finally:
        shutil.rmtree(ud, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)

    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
