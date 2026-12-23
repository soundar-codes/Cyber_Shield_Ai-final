import subprocess,time,sys,os,urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright
srv=subprocess.Popen([sys.executable,'apps/admin-dashboard/server.py'])
try:
 time.sleep(.5)
 assert srv.poll() is None
 url='http://127.0.0.1:8765/'
 with sync_playwright() as pw:
    b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
    p=b.new_page(viewport={'width':1360,'height':880},color_scheme='dark')
    p.goto(url)
    p.wait_for_function("document.querySelector('#counts').textContent.includes('102 quarantined')",timeout=3000)
    assert p.inner_text('#extension')=='0.7.0'
    p.click('#menu');assert not p.is_visible('nav')
    p.click('#menu');p.click('#refresh');p.wait_for_timeout(200)
    out=Path(sys.argv[1]);out.mkdir(exist_ok=True,parents=True)
    p.screenshot(path=out/'admin.png')
    p.set_viewport_size({'width':390,'height':810})
    assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
    p.route('**/overview',lambda r:r.fulfill(status=503))
    p.click('#refresh')
    p.get_by_text('Local API unavailable',exact=False).wait_for(timeout=3000)
    print('Admin read-only API, counts, menu, refresh, mobile and error handling passed')
    b.close()
finally:srv.terminate();srv.wait()
