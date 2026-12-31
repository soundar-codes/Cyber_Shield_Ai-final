"""Visible installed-extension acceptance run. Disposable offline Ubuntu VM only."""
from pathlib import Path
import tempfile,time,os,json
from playwright.sync_api import sync_playwright
if os.getenv('CS_OFFLINE_VM')!='1' or not __debug__:raise SystemExit('Use an isolated VM with networking detached and Python assertions enabled.')
os.umask(0o077)
root=Path('apps/browser-extension').resolve()
out=Path(tempfile.mkdtemp(prefix='cs-watch-',dir=Path.home()))
print('Sanitized results',out,flush=True)
results={'release':'BLOCKED','installed':'NOT TESTED'}
url='http://127.0.0.1:8080/'
def save():
 (out/'watch.json').write_text(json.dumps(results,indent=2))
 (out/'watch.md').write_text('# Synthetic browser session\n\n'+'\n'.join('- '+k+' — '+v for k,v in results.items()))
save()
stage='launch'
try:
 with tempfile.TemporaryDirectory() as folder,sync_playwright() as pw:
    for cycle in (1,2):
        stage='launch '+str(cycle)
        ctx=pw.chromium.launch_persistent_context(folder,channel='chromium',chromium_sandbox=True,headless=False,args=[f'--disable-extensions-except={root}',f'--load-extension={root}','--disable-sync','--disable-background-networking','--disable-component-update'])
        try:
            unexpected=[]
            def route(r):
                if r.request.url==url and r.request.is_navigation_request() and r.request.method=='GET':
                    return r.fulfill(path='demo/index.html',headers={'Cache-Control':'no-store','Content-Type':'text/html'})
                unexpected.append(1);r.abort()
            ctx.route('**/*',route)
            p=ctx.new_page()
            p.goto('chrome://extensions/')
            p.wait_for_timeout(1200)
            p.goto(url)
            p.bring_to_front()
            ax=ctx.new_cdp_session(p)
            def visible(label):
                return any(n.get('name',{}).get('value')==label for n in ax.send('Accessibility.getFullAXTree')['nodes'])
            def wait(label,seconds=8):
                deadline=time.monotonic()+seconds
                while not visible(label):
                    if time.monotonic()>deadline:raise RuntimeError('Warning not observed')
                    p.wait_for_timeout(200)
                p.wait_for_timeout(800)
            stage='grant' if cycle==1 else 'restart'
            if cycle==1:
                print('Open Extensions → CyberShield AI → Allow all sites. Approve only in this disposable profile and close the popup.',flush=True)
            wait('CyberShield · Payment pressure',150 if cycle==1 else 12)
            results[stage]='PASS';results['installed']='PASS';save()
            stage='dynamic '+str(cycle)
            p.click('#risk')
            wait('CyberShield · Credential theft')
            p.screenshot(path=out/f'otp-{cycle}.png')
            p.evaluate("history.pushState({},'', '/other');document.querySelector('#clear').click()")
            p.click('#fee')
            wait('CyberShield · Recruitment fee')
            results[stage]='PASS';save()
            if cycle==2:
                stage='global disable'
                print('Open CyberShield → Turn off. Close popup.',flush=True)
                for i in range(600):
                    if not visible('CyberShield · Recruitment fee'):break
                    p.wait_for_timeout(200)
                assert not visible('CyberShield · Recruitment fee')
                p.goto(url);p.wait_for_timeout(2800)
                assert not visible('CyberShield · Payment pressure')
                results[stage]='PASS'
            assert not unexpected
        finally:ctx.close()
except Exception:
 results[stage]='BLOCKED' if stage.startswith('launch') else 'FAIL'
 save()
 raise SystemExit('Stopped at '+stage+'. Check browser setup, permission and site access. No raw logs saved.')
save()
print('Observed page warnings, restart and global disable. Separate privacy checks are required.')
