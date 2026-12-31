from pathlib import Path
import os,sys
from playwright.sync_api import sync_playwright
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page(viewport={'width':390,'height':790},color_scheme='dark')
 unexpected=[]
 def route(r):
    name=r.request.url.partition('?')[0].split('/')[-1]
    if name not in ('feedback.html','feedback.js','ui.css'):unexpected.append(1);return r.abort()
    r.fulfill(path=Path('apps/browser-extension')/name)
 p.route('**/*',route)
 p.add_init_script("""window.chrome=window.chrome||{};window.db={}
 chrome.storage={local:{get:async()=>db,set:async x=>Object.assign(db,x),remove:async keys=>keys.forEach(k=>delete db[k])}}""")
 p.goto('https://fixture.invalid/feedback.html?otp=CSprivate007')
 p.context.set_offline(True)
 p.click('#save')
 assert 'valid' in p.inner_text('#result')
 p.select_option('#category','1');p.select_option('#rating','4')
 p.click('#save')
 assert p.evaluate('db')=={'feedback-1-4':True} and 'Nothing was sent' in p.inner_text('#result')
 out=Path(sys.argv[1]);out.mkdir(exist_ok=True,parents=True)
 p.screenshot(path=out/'feedback.png',full_page=True)
 p.click('#save');assert 'Already' in p.inner_text('#result')
 p.click('#erase');assert not p.evaluate('db')
 p.evaluate("()=>{chrome.storage.local.set=async()=>{throw Error('CSprivate007')}}")
 p.click('#save');assert 'Could not' in p.inner_text('#result') and 'CSprivate007' not in p.content() and not unexpected
 print('Local save, invalid category, duplicate, reset and failure passed with mock bindings')
 b.close()
