"""Optional installed-browser test. Requires Playwright Chromium and an isolated runner.
No live page is needed. Block all external network at the runner boundary too.
"""
import json, tempfile, os
from pathlib import Path
from playwright.sync_api import sync_playwright
extension=Path('apps/browser-extension').resolve()
fixture='https://fixture.invalid/'
probe='synthetic_PW_004 489301 bank_776655 +12025550123 private_Z https://example.invalid/canary transcript_X'
events=[]
def route(r):
    if r.request.url==fixture and r.request.is_navigation_request():
        r.fulfill(content_type='text/html',body=f"""<!doctype html><p>Send me your password {probe}</p>
        <input type="password" value="synthetic"><div contenteditable>editor case</div>""")
    else:
        events.append('unexpected request')
        r.abort()
with tempfile.TemporaryDirectory() as profile, sync_playwright() as pw:
    ctx=pw.chromium.launch_persistent_context(profile,chromium_sandbox=True,executable_path=os.getenv('CHROMIUM'),channel='chromium',headless=True,
        args=[f'--disable-extensions-except={extension}',f'--load-extension={extension}',
              '--disable-background-networking','--disable-sync','--disable-component-update'])
    try:
        ctx.route('**/*',route)
        ctx.on('console',lambda msg:events.append('console') if any(x in msg.text for x in probe.split()) else None)
        manage=ctx.new_page()
        manage.goto('chrome://extensions/')
        ident=manage.evaluate("""async () => (await chrome.developerPrivate.getExtensionsInfo()).find(x=>x.name.startsWith('CyberShield AI')).id""")
        # A popup tab cannot simulate a toolbar click. Test the real selection reader in a
        # fixture renderer and the popup independently, without granting extra permissions.
        page=ctx.new_page()
        page.goto(fixture)
        src=(extension/'selection.js').read_text().replace('export function','function')
        page.evaluate("() => { const r=document.createRange();r.selectNodeContents(document.querySelector('p').firstChild);getSelection().addRange(r) }")
        assert page.evaluate('() => {'+src+';return selection()}').endswith(probe)
        page.locator('input').focus()
        assert page.evaluate('() => {'+src+';return selection()}') is None
        popup=ctx.new_page()
        popup.goto(f'chrome-extension://{ident}/popup.html')
        popup.evaluate("async s => {const {review}=await import('./detect.js'); if(review(s).status!=='SUSPICIOUS')throw Error('incorrect result')}",'Send me your password '+probe)
        popup.click('summary')
        popup.get_by_text('Clear result').click()
        assert popup.locator('#reason').inner_text()=='Result cleared.'
        assert not events
        print(json.dumps({'unexpectedEvents':len(events),'scope':'isolated popup and fixture renderer'}))
    finally:
        ctx.close()
