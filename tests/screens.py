from pathlib import Path
import os,sys
from playwright.sync_api import sync_playwright
out=Path(sys.argv[1])
out.mkdir(exist_ok=True,parents=True)
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 for page,width in [('popup',370),('panel',380),('dashboard',1200)]:
    root=Path('apps/admin-dashboard' if page=='index' else 'apps/browser-extension')
    p=b.new_page(viewport={'width':width,'height':760},color_scheme='dark')
    errors=[]
    p.on('pageerror',lambda e:errors.append('error'))
    def route(r):
        name=r.request.url.removeprefix('https://fixture.invalid/')
        if '/' in name or not (root/name).is_file():
            errors.append('external');return r.abort()
        r.fulfill(path=root/name)
    if page=='popup':
        p.add_init_script("""window.chrome=window.chrome||{};chrome.tabs={query:async()=>[{id:1,url:'http://127.0.0.1:8080/'}]};chrome.runtime={sendMessage:async()=>({granted:false,enabled:false,excluded:[],until:0})}""")
    p.route('**/*',route)
    p.goto('https://fixture.invalid/'+page+'.html')
    if page=='dashboard':p.select_option('#sample',index=1)
    assert not errors and p.evaluate('document.documentElement.scrollWidth<=innerWidth')
    p.screenshot(path=out/(page+'.png'),full_page=True)
    p.close()
 b.close()
