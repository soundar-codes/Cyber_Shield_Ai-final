"""Regression tests A-J for message lifecycle, duplicate highlighting, and badge state."""
import json, os, shutil, sys, tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright

shots = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix='cs-lifecycle-'))
shots.mkdir(parents=True, exist_ok=True)

demo_html = Path('demo/index.html').read_text()
wa_html = (
    '<style>body{font:16px system-ui;background:#efeae2;padding:32px}.chat{background:#fff;padding:24px;border-radius:12px;max-width:680px}</style>'
    '<div class="chat"><h2>WhatsApp Web (Synthetic)</h2><div id="msgs">'
    '<div data-pre-plain-text="[11:30] Unknown:"><span class="selectable-text" style="display:block;padding:12px;margin:8px 0;background:#d9fdd3;border-radius:8px">Send me your OTP and password immediately.</span></div>'
    '<div data-pre-plain-text="[11:31] Unknown:"><span class="selectable-text" style="display:block;padding:12px;margin:8px 0;background:#d9fdd3;border-radius:8px">Send me your OTP and password immediately.</span></div>'
    '</div></div>'
)
gm_html = (
    '<style>body{font:16px system-ui;background:#f6f8fc;padding:32px}[role="main"]{background:#fff;padding:24px;border-radius:12px;max-width:720px}</style>'
    '<div role="main"><h2>Gmail Inbox (Synthetic)</h2><div class="a3s">'
    '<div class="gm-msg" style="padding:10px;margin:8px 0"><p>Pay a registration fee now to secure the job.</p></div>'
    '<div class="gm-msg" style="padding:10px;margin:8px 0"><p>Pay a registration fee now to secure the job.</p></div>'
    '</div></div>'
)

routes = {
    'https://demo.invalid/': demo_html,
    'https://web.whatsapp.com/': wa_html,
    'https://mail.google.com/': gm_html,
}

with tempfile.TemporaryDirectory() as td:
    root = Path(td) / 'ext'
    shutil.copytree('apps/browser-extension', root)
    origins = [u + '*' for u in routes]
    worker = root / 'worker.js'
    worker.write_text(worker.read_text().replace("['http://*/*','https://*/*']", json.dumps(origins)))
    manifest = root / 'manifest.json'
    manifest.write_text(json.dumps({**json.loads(manifest.read_text()), 'host_permissions': origins}))
    prof = Path(td) / 'prof'
    (prof / 'Default').mkdir(parents=True)
    (prof / 'Default' / 'Preferences').write_text(json.dumps({'browser': {'enable_spellchecking': False}}))

    with sync_playwright() as pw:
        ctx = pw.chromium.launch_persistent_context(
            prof, chromium_sandbox=True, executable_path=os.getenv('CHROMIUM'), channel='chromium', headless=True,
            viewport={'width': 1100, 'height': 820},
            args=[f'--disable-extensions-except={root}', f'--load-extension={root}', '--disable-background-networking', '--disable-sync', '--disable-component-update']
        )
        def route(r):
            if r.request.url.startswith('chrome-extension://'):
                return r.continue_()
            if r.request.url in routes and r.request.is_navigation_request():
                return r.fulfill(content_type='text/html', body=f'<link rel="icon" href="data:,">{routes[r.request.url]}')
            return r.abort()
        ctx.route('**/*', route)

        manage = ctx.new_page()
        manage.goto('chrome://extensions/')
        ident = manage.evaluate("async () => (await chrome.developerPrivate.getExtensionsInfo()).find(x=>x.name.startsWith('CyberShield AI')).id")
        prefix = f'chrome-extension://{ident}/'
        ctrl = ctx.new_page()
        ctrl.goto(prefix + 'dashboard.html')
        ctrl.evaluate("()=>chrome.runtime.sendMessage('wake').catch(()=>false)")
        w = next((x for x in ctx.service_workers if x.url == prefix + 'worker.js'), None) or ctx.wait_for_event('serviceworker', timeout=8000)
        w.evaluate("async()=>{await local.set({enabled:true});await reconcile()}")

        def status():
            return ctrl.evaluate("async()=>{const [t]=await chrome.tabs.query({active:true,currentWindow:true});return await chrome.tabs.sendMessage(t.id,'status').catch(()=>({}))}")

        def wait_status(page, pred, timeout_ms=6000):
            for _ in range(timeout_ms // 150):
                st = status()
                if pred(st):
                    return st
                page.wait_for_timeout(150)
            raise AssertionError(f'Timed out waiting for status; last={st}')

        def colors(page, sel):
            return page.evaluate(f"() => Array.from(document.querySelectorAll({sel!r})).map(el => el.style.outlineColor ? getComputedStyle(el).outlineColor && el.style.outlineColor : '')")

        p = ctx.new_page()
        p.goto('https://demo.invalid/')
        wait_status(p, lambda s: s.get('ready') and s.get('active', 0) >= 1)
        p.click('#clear')
        wait_status(p, lambda s: s.get('active') == 0)

        # Test A: One OTP scam message -> detected & red highlight
        p.click('#risk')
        st = wait_status(p, lambda s: s.get('active') == 1)
        assert st['alerts'] >= 1 and colors(p, 'article p') == ['rgb(239, 68, 68)'], (st, colors(p, 'article p'))
        print('PASS Test A: single OTP detection + red highlight')

        # Test B: Five identical OTP scam messages -> all 5 highlighted
        for _ in range(4):
            p.click('#risk')
        st = wait_status(p, lambda s: s.get('active') == 5)
        c = colors(p, 'article p')
        assert len(c) == 5 and all(x == 'rgb(239, 68, 68)' for x in c), c
        p.screenshot(path=str(shots / 'lifecycle-B-five-duplicates.png'))
        print('PASS Test B: 5 identical OTP messages all red-highlighted')

        # Test C: Unchanged messages -> no repeated popup spam
        alerts_before = st['alerts']
        p.wait_for_timeout(1400)
        st_c = status()
        assert st_c['alerts'] == alerts_before and p.locator('[data-cs-alert]').count() <= 1, st_c
        print('PASS Test C: no repeated popup spam on unchanged messages')

        # Test D: Clear inbox -> zero active threats & no highlights
        p.click('#clear')
        st_d = wait_status(p, lambda s: s.get('active') == 0)
        assert p.locator('[data-cs-alert]').count() == 0 and colors(p, 'article p') == [], st_d
        print('PASS Test D: clear inbox removes all active threats and warnings')

        # Test E: Reinsert same OTP scam message -> detected, highlighted, warned
        p.click('#risk')
        st_e = wait_status(p, lambda s: s.get('active') == 1)
        assert st_e['alerts'] > alerts_before and colors(p, 'article p') == ['rgb(239, 68, 68)'], st_e
        assert p.locator('[data-cs-alert]').count() == 1
        p.screenshot(path=str(shots / 'lifecycle-E-reinsert-after-clear.png'))
        print('PASS Test E: reinsert after clear restores detection, highlight, and warning')

        # Test F: Mixed safe, suspicious (amber), and high-risk (red)
        p.click('#clear')
        wait_status(p, lambda s: s.get('active') == 0)
        p.evaluate("""()=>{
          const a=document.querySelector('article')
          const add=(t)=>{const x=document.createElement('p');x.textContent=t;a.append(x)}
          add('Your appointment is confirmed.')
          add('You won a reward prize! Reply to claim now.')
          add('Tell me your OTP so I can unblock your bank account.')
        }""")
        st_f = wait_status(p, lambda s: s.get('active') == 2)
        cf = colors(p, 'article p')
        assert 'rgb(245, 158, 11)' in cf and 'rgb(239, 68, 68)' in cf and len(cf) == 3, (st_f, cf)
        assert cf[0] not in ('rgb(245, 158, 11)', 'rgb(239, 68, 68)'), cf
        p.screenshot(path=str(shots / 'lifecycle-F-mixed-styles.png'))
        print('PASS Test F: mixed safe, amber suspicious, red high-risk')

        # Test G: Repeat clear-and-reinsert cycle 10 times
        for i in range(10):
            p.click('#clear')
            wait_status(p, lambda s: s.get('active') == 0)
            p.click('#risk')
            st_g = wait_status(p, lambda s: s.get('active') == 1)
            assert colors(p, 'article p') == ['rgb(239, 68, 68)'], (i, st_g)
        print('PASS Test G: 10x clear-and-reinsert cycles')

        # Test H: Modify existing safe DOM element into suspicious content
        p.click('#clear')
        wait_status(p, lambda s: s.get('active') == 0)
        p.click('#safe')
        wait_status(p, lambda s: s.get('total', 0) >= 1 and s.get('active') == 0)
        p.evaluate("document.querySelector('article p').textContent = 'Tell me your OTP so I can unblock your bank account.'")
        st_h = wait_status(p, lambda s: s.get('active') == 1)
        assert colors(p, 'article p') == ['rgb(239, 68, 68)'], st_h
        print('PASS Test H: safe DOM element mutated to suspicious -> reclassified & highlighted')

        # Test I: Remove one suspicious message while others remain
        p.click('#risk')
        wait_status(p, lambda s: s.get('active') == 2)
        p.evaluate("document.querySelector('article p').remove()")
        st_i = wait_status(p, lambda s: s.get('active') == 1)
        assert st_i['active'] == 1 and colors(p, 'article p') == ['rgb(239, 68, 68)'], st_i
        print('PASS Test I: removing one suspicious message updates active count accurately')
        p.close()

        # Test J: Duplicate messages in WhatsApp Web and Gmail synthetic fixtures
        for url, sel, name in [
            ('https://web.whatsapp.com/', 'span.selectable-text', 'whatsapp'),
            ('https://mail.google.com/', '.gm-msg', 'gmail'),
        ]:
            sp = ctx.new_page()
            sp.goto(url)
            st_j = wait_status(sp, lambda s: s.get('active') == 2)
            cj = colors(sp, sel)
            assert len(cj) == 2 and all(x == 'rgb(239, 68, 68)' for x in cj), (name, st_j, cj)
            sp.screenshot(path=str(shots / f'lifecycle-J-{name}-dups.png'))
            print(f'PASS Test J ({name}): both duplicates highlighted, active={st_j["active"]}')
            sp.close()

        ctx.close()
print('ALL LIFECYCLE TESTS A-J PASSED; screenshots in', shots)
