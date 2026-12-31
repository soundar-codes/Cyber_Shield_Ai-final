"""Panel state machine in Chromium with simulated API boundaries."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright
root=Path('apps/browser-extension')
events=[]
def route(r):
 name=r.request.url.removeprefix('https://lab.invalid/')
 if name not in ['panel.html','ui.css','panel.js','adapters.js','model.js','detect.js','context.js']:
    events.append(1)
    return r.abort()
 r.fulfill(path=root/name)
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page()
 p.route('**/*',route)
 p.goto('https://lab.invalid/panel.html')
 p.evaluate("""()=>{
   window.chrome=window.chrome||{}
   window.actions=[]
   window.tab=4
   chrome.tabs={query:async()=>[{id:window.tab}]}
   chrome.scripting={executeScript:async({target,args})=>{
     const action=args[0]
     actions.push(action)
     if(action!=='identify'&&target.documentIds[0]!=='doc')throw Error()
     return [{documentId:'doc',result:action==='read'?Array(8).fill('Share your OTP now CSprivate007'):'Gmail'}]
   }}
 }""")
 assert p.is_disabled('#enable')
 p.click('#inspect')
 assert p.evaluate('actions')==['identify']
 p.click('#enable')
 p.wait_for_function("document.querySelectorAll('li').length===5")
 assert '8 warnings' in p.inner_text('#summary') and 'CSprivate007' not in p.content()
 p.evaluate('window.tab=5')
 p.wait_for_function("document.querySelector('#summary').textContent.startsWith('Stopped')",timeout=3500)
 assert not p.locator('li').count() and p.evaluate('actions.at(-1)')=='stop'
 assert not events
 b.close()
 print('Panel opt-in, document targeting, history cap and tab-change stop passed with mocks')
