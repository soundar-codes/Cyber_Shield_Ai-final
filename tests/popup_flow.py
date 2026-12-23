"""Sandboxed popup with explicit mocked permission and worker bindings."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page()
 p.route('**/*',lambda r:r.fulfill(path=Path('apps/browser-extension')/r.request.url.split('/')[-1]))
 p.add_init_script("""window.chrome=window.chrome||{}
 let ok=false,origin='http://*/*'
 chrome.runtime={sendMessage:async m=>{if(m.action==="off")ok=false;return {granted:ok,enabled:ok,excluded:[],until:0}}};chrome.tabs={query:async()=>[{url:'http://127.0.0.1:8080',id:1}],sendMessage:async()=>({ready:ok,total:1,alerts:1,ignored:0,categories:{payment:1}})}
 chrome.permissions={getAll:async()=>({origins:ok?[origin]:[]}),request:async x=>ok=x.origins[0]===origin,remove:async()=>ok=false}
""")
 p.goto('https://fixture.invalid/popup.html')
 p.get_by_text('Permission required').wait_for(timeout=2000)
 p.click('#toggle')
 p.get_by_text('Active · Local pilot',exact=False).wait_for(timeout=2000)
 assert 'payment 1' in p.inner_text('#categories') and '1 checked' in p.inner_text('#numbers')
 p.click('#toggle')
 p.get_by_text('Permission required').wait_for(timeout=2000)
 print('Popup grant, status, counters and revoke passed with mocks')
 b.close()
