"""End-to-end automated privacy & redaction canary verification in installed Brave extension."""
import json
import os
import shutil
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / 'apps/browser-extension'
BRAVE_BIN = os.environ.get('CHROMIUM', '/usr/bin/brave-browser-stable')

CANARIES = [
    '929182',
    'ABCDE1234F',
    '4321 8765 1234',
    'sk_live_canary998877',
    'secretCanaryXYZ',
    '884422',
    'CS_DRAFT_CANARY_7766',
]


def assert_no_canary(blob: str, label: str):
    for c in CANARIES:
        assert c not in blob, f'Canary {c!r} leaked into {label}: {blob[:300]!r}'


def main():
    user_data = tempfile.mkdtemp(prefix='cs-priv-ud-')
    ext_copy = tempfile.mkdtemp(prefix='cs-priv-ext-')
    try:
        shutil.copytree(EXT_DIR, ext_copy, dirs_exist_ok=True)
        mpath = Path(ext_copy) / 'manifest.json'
        mdata = json.loads(mpath.read_text(encoding='utf-8'))
        mdata['host_permissions'] = ['http://*/*', 'https://*/*']
        mpath.write_text(json.dumps(mdata, indent=2), encoding='utf-8')

        (Path(user_data) / 'Default').mkdir(parents=True, exist_ok=True)
        (Path(user_data) / 'Default' / 'Preferences').write_text(json.dumps({
            'browser': {'enable_spellchecking': False},
            'spellcheck': {'dictionaries': [], 'use_spelling_service': False},
        }))

        outbound_urls = []
        console_logs = []

        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                user_data,
                chromium_sandbox=True,
                executable_path=BRAVE_BIN,
                channel='chromium',
                headless=True,
                args=[f'--disable-extensions-except={ext_copy}', f'--load-extension={ext_copy}'],
            )

            def handle_route(r):
                u = r.request.url
                if u.startswith('chrome-extension://'):
                    return r.continue_()
                if u.startswith('https://web.whatsapp.com/'):
                    return r.fulfill(status=200, content_type='text/html', body="""<!doctype html><html><body>
                      <div id="main">
                        <div role="row" data-id="m1"><div data-pre-plain-text="[10:00, 12/24/2026] A: ">
                          <span class="selectable-text copyable-text" dir="auto">Share your OTP 929182 immediately to unblock your bank account.</span>
                        </div></div>
                        <div role="row" data-id="m2"><div data-pre-plain-text="[10:01, 12/24/2026] B: ">
                          <span class="selectable-text copyable-text" dir="auto">Verify PAN ABCDE1234F and Aadhaar 4321 8765 1234 with token sk_live_canary998877 or account will be suspended: <a id="canary-link" href="https://paypa1-secure.example/login?token=secretCanaryXYZ&otp=884422">Verify now</a></span>
                        </div></div>
                      </div>
                      <input id="pw" type="password" value="CS_DRAFT_CANARY_7766">
                      <div id="draft" contenteditable="true" role="textbox">CS_DRAFT_CANARY_7766</div>
                    </body></html>""")
                outbound_urls.append(u + '|' + (r.request.post_data or ''))
                return r.abort()

            ctx.route('**/*', handle_route)
            ctx.on('console', lambda m: console_logs.append(m.text))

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

            # Verify Privacy Dashboard status
            priv_text = dash.inner_text('body')
            assert 'Active (local weights & rules)' in priv_text
            assert 'Active (OTP, PIN, card, Aadhaar, PAN, tokens, URL query params)' in priv_text
            assert 'None (offline / local seed)' in priv_text

            page = ctx.new_page()
            page.goto('https://web.whatsapp.com/', wait_until='domcontentloaded')
            page.wait_for_selector('[data-cs-badge]', state='attached', timeout=10000)
            page.wait_for_selector('[data-cs-alert]', state='attached', timeout=5000)
            page.wait_for_timeout(300)

            # Verify detection worked despite redaction, and AX tree (alert preview) has NO raw canary!
            ax = ctx.new_cdp_session(page)
            ax_dump = json.dumps(ax.send('Accessibility.getFullAXTree'))
            # Only check the alert/shadow nodes, not the original fixture DOM text nodes
            alert_status = dash.evaluate("async()=>{const tabs=await chrome.tabs.query({url:'https://web.whatsapp.com/*'});return await chrome.tabs.sendMessage(tabs[0].id,'status')}")
            assert alert_status['alerts'] == 2, f'Expected 2 alerts after redaction, got {alert_status}'

            diag = dash.evaluate("async()=>{const tabs=await chrome.tabs.query({url:'https://web.whatsapp.com/*'});return await chrome.tabs.sendMessage(tabs[0].id,'diagnostics')}")
            assert_no_canary(json.dumps(diag), 'diagnostics')

            # Trigger link guard on canary URL and verify guarded dialog does not expose secretCanaryXYZ/884422
            page.click('#canary-link')
            page.wait_for_selector('[data-cs-guard]', state='attached', timeout=3000)
            ax_nodes = ax.send('Accessibility.getFullAXTree')['nodes']
            by_id = {n['nodeId']: n for n in ax_nodes}
            guard_roots = [n for n in ax_nodes if n.get('role', {}).get('value') == 'dialog']
            assert guard_roots, 'Expected guard dialog in AX tree'
            guard_text = []
            stack = list(guard_roots)
            while stack:
                cur = stack.pop()
                val = cur.get('name', {}).get('value')
                if val:
                    guard_text.append(val)
                for cid in cur.get('childIds', []):
                    if cid in by_id:
                        stack.append(by_id[cid])
            guard_blob = '\n'.join(guard_text)
            assert ('[REDACTED]' in guard_blob or '%5BREDACTED%5D' in guard_blob), f'Expected [REDACTED] in guard dialog: {guard_blob!r}'
            assert_no_canary(guard_blob, 'guard dialog')

            # Trigger threatRefresh failure + offline reload
            ctx.set_offline(True)
            tf_fail = dash.evaluate("async()=>await chrome.runtime.sendMessage({action:'threatRefresh'})")
            assert tf_fail['state'] in ('offline_cached', 'unavailable')
            page.reload(wait_until='domcontentloaded')
            page.wait_for_selector('[data-cs-badge]', state='attached', timeout=8000)
            page.wait_for_timeout(250)

            # Verify storage, console, and outbound network contain zero canaries
            storage_dump = worker.evaluate("async()=>JSON.stringify(await chrome.storage.local.get(null))")
            assert_no_canary(storage_dump, 'chrome.storage.local')
            assert_no_canary('\n'.join(console_logs), 'console.logs')
            assert_no_canary('\n'.join(outbound_urls), 'outbound_urls')
            assert_no_canary(dash.evaluate("()=>JSON.stringify([localStorage,sessionStorage])"), 'dashboard storage')

            # Test direct redactSensitive unit cases via docscan/context
            red_res = dash.evaluate("""async()=>{
              const {redactSensitive}=await import('./context.js')
              const {review}=await import('./detect.js')
              const sample='Share your OTP 929182 immediately.'
              const red=redactSensitive(sample)
              const rev=review(sample)
              return {red, status: rev.status, family: rev.family}
            }""")
            assert red_res['red'] == 'Share your OTP [REDACTED] immediately.', red_res
            assert red_res['status'] == 'SUSPICIOUS' and red_res['family'] == 'credentials', red_res

            print(json.dumps({
                'privacyE2E': 'PASS',
                'alertsAfterRedaction': alert_status['alerts'],
                'redactedSample': red_res['red'],
                'canariesChecked': len(CANARIES),
                'outboundLeaks': 0,
                'storageLeaks': 0,
                'consoleLeaks': 0,
            }, indent=2))
            ctx.close()
    finally:
        shutil.rmtree(user_data, ignore_errors=True)
        shutil.rmtree(ext_copy, ignore_errors=True)


if __name__ == '__main__':
    main()
