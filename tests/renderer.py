"""Real Chromium renderer. Extension APIs mocked. Only in-memory fixture requests allowed."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import json,os
root=Path('apps/browser-extension')
origin='https://lab.invalid/'
probe='CS_78459 password_demo 489301 bank_776655 +12025550123 private_Z https://example.invalid/canary transcript_X'
events=[]
assets=[]
def route(r):
 q=r.request
 name=q.url.removeprefix(origin)
 if q.method!='GET' or q.post_data_buffer or not q.url.startswith(origin) or name not in ['popup.html','ui.css','popup.js','selection.js','model.js','context.js','detect.js'] or any(x in str(q.all_headers()) for x in probe.split()):
    events.append('request')
    return r.abort()
 assets.append(name)
 r.fulfill(path=root/name,headers={'Content-Security-Policy':json.loads((root/'manifest.json').read_text())['content_security_policy']['extension_pages'],'Cache-Control':'no-store'})
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'),args=['--disable-background-networking','--disable-sync','--disable-component-update'])
 c=b.new_context(service_workers='block')
 c.route('**/*',route)
 c.on('console',lambda m:events.append('console'))
 p=c.new_page()
 p.on('pageerror',lambda e:events.append('error'))
 p.on('websocket',lambda e:events.append('socket'))
 session=c.new_cdp_session(p)
 session.send('Network.enable')
 seen=[]
 session.on('Network.requestWillBeSent',lambda e:seen.append(e['request']))
 p.goto(origin+'popup.html')
 p.click('summary')
 p.evaluate("""probe=>{
 window.chrome=window.chrome||{}
 chrome.tabs={query:async()=>[{id:1}]}
 chrome.scripting={executeScript:async()=>{
 if(window.fail) throw Error(probe)
 return [{result:'Send me your password '+probe}]
 }}
 }""",probe)
 for offline in [False,True]:
    c.set_offline(offline)
    for fail in [False,True]:
        p.evaluate('v=>window.fail=v',fail)
        await_result=p.evaluate("async()=>{await document.querySelector('#scan').onclick();return document.querySelector('#status').textContent}")
        assert await_result==('Check unavailable' if fail else 'Review carefully'),await_result
        p.click('#reset')
        assert p.inner_text('#status')=='Ready'
 p.wait_for_timeout(500)
 assert not events and len(seen)==len(assets)==7 and len(set(assets))==7
 assert not any(x in json.dumps(seen)+json.dumps(c.storage_state(indexed_db=True))+p.content() for x in probe.split())
 print(json.dumps(dict(browser=b.version,assets=assets,unexpected=events,cycles=4,scope='renderer only, mocked Chrome APIs')))
 b.close()
