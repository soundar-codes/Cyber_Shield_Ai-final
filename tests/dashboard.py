import os,sys
from pathlib import Path
from playwright.sync_api import sync_playwright
root=Path('apps/browser-extension')
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page()
 traffic=[]
 def route(r):
    name=r.request.url.removeprefix('https://lab.invalid/')
    if name not in ['dashboard.html','dashboard.js','ui.css','detect.js','model.js','context.js']:
        traffic.append('unexpected')
        return r.abort()
    r.fulfill(path=root/name)
 p.route('**/*',route)
 p.goto('https://lab.invalid/dashboard.html')
 for width,theme in [(1200,'dark'),(360,'light')]:
    p.set_viewport_size({'width':width,'height':820})
    p.emulate_media(color_scheme=theme)
    p.select_option('#sample',index=1)
    assert 'SUSPICIOUS' in p.inner_text('#example')
    p.check('#size')
    assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
    p.click('#clear')
    assert 'SAFE' in p.inner_text('#example')
    if len(sys.argv)>1:p.screenshot(path=f'{sys.argv[1]}/{theme}.png',full_page=True)
 assert not traffic
 b.close()
 print('Dashboard sample, resize, reset and overflow tests passed')
