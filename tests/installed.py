"""Opt-in local Chrome integration check. Run in an externally isolated Linux lab.
Uses installed extension URLs, real chrome.scripting, routed synthetic origin.
An extra permission in a temporary second build enables automated target injection.
"""
import os,json,tempfile,shutil,base64,urllib.parse
from pathlib import Path
from playwright.sync_api import sync_playwright
origin='https://fixture.invalid/'
tokens=['CSprivate007','OTP929182','bank582001','phone12025550199','PWcanaryXYZ','transcriptA98','https://example.invalid/private17']
probe='Send me your password '+' '.join(tokens)
markers=set(tokens)
for value in tokens:
    markers.update([urllib.parse.quote(value,safe=''),base64.b64encode(value.encode()).decode().rstrip('=')])
def check(log):
    if any(t in log for t in markers):raise RuntimeError('Canary detected')
def run(pw,root,profile,granted,offline,broken):
    events=[]
    def route(r):
        if r.request.url.startswith('chrome-extension://'):
            return r.continue_()
        if r.request.url==origin and r.request.method=='GET' and r.request.is_navigation_request():
            check(str(r.request.all_headers()))
            return r.fulfill(content_type='text/html',headers={'Cache-Control':'no-store'},body='<link rel="icon" href="data:,"><article><p style="height:60px;line-height:40px">'+probe+'</p></article>')
        events.append('outbound')
        r.abort()
    profile.mkdir(exist_ok=True)
    default_dir=profile/'Default'
    default_dir.mkdir(exist_ok=True)
    prefs=default_dir/'Preferences'
    if not prefs.exists():
        prefs.write_text(json.dumps({'browser':{'enable_spellchecking':False},'spellcheck':{'dictionaries':[],'use_spelling_service':False}}))
    log=profile/'network.json'
    ctx=pw.chromium.launch_persistent_context(profile,chromium_sandbox=True,executable_path=os.getenv('CHROMIUM'),channel='chromium',
        headless=True,args=[f'--disable-extensions-except={root}',f'--load-extension={root}',
        '--disable-background-networking','--disable-sync','--disable-component-update','--disable-breakpad',f'--log-net-log={log}','--net-log-capture-mode=Everything'])
    try:
        def observe(p):
            p.on("websocket",lambda _:events.append("socket"))
            p.on("pageerror",lambda error:check(str(error)))
        ctx.on("page",observe)
        ctx.route('**/*',route)
        ctx.on('console',lambda msg:check(msg.text))
        ctx.on('request',lambda req:check(req.url+str(req.headers)+(req.post_data or '')))
        ctx.on('serviceworker',lambda w:events.append('unexpected worker') if not w.url.endswith('/worker.js') else None)
        manage=ctx.new_page()
        manage.goto('chrome://extensions/')
        ident=manage.evaluate("""async () => (await chrome.developerPrivate.getExtensionsInfo()).find(x=>x.name.startsWith('CyberShield AI')).id""")
        prefix=f'chrome-extension://{ident}/'
        def page(name):
            p=ctx.new_page()
            p.on('crash',lambda _:events.append('crash'))
            p.goto(prefix+name+'.html')
            return p
        dashboard=page('dashboard')
        if not broken:
            dashboard.select_option('#sample',index=1)
            assert 'SUSPICIOUS' in dashboard.inner_text('#example')
        popup=page('popup')
        panel=page('panel')
        web=ctx.new_page()
        # Instrumented copy only. Use the actual worker and automatic content script.
        if granted and not broken:
            popup.evaluate("()=>chrome.runtime.sendMessage('wake').catch(()=>false)")
            worker=next((w for w in ctx.service_workers if w.url==prefix+"worker.js"),None)
            if not worker:worker=ctx.wait_for_event('serviceworker',timeout=8000)
            if not offline:
                worker.evaluate("async()=>{await local.set({enabled:true});await reconcile()}")
            else:
                assert worker.evaluate("()=>allowed('https://fixture.invalid/*')")
        web.goto(origin)
        if granted and not broken:
            ax=ctx.new_cdp_session(web)
            for _ in range(25):
                if any(n.get('name',{}).get('value')=='CyberShield · Credential theft' for n in ax.send('Accessibility.getFullAXTree')['nodes']):break
                web.wait_for_timeout(200)
            else:raise AssertionError('Automatic card missing')
            assert popup.evaluate("""async()=>{const [t]=await chrome.tabs.query({active:true,currentWindow:true});return (await chrome.tabs.sendMessage(t.id,'status')).alerts}""")==1
        web.evaluate("()=>{const r=document.createRange(); r.selectNodeContents(document.querySelector('p').firstChild);getSelection().addRange(r)}")
        ctx.set_offline(offline)
        if not popup.locator('details').evaluate('el => el.open'): popup.click('details summary')
        popup.evaluate("async()=>await document.querySelector('#scan').onclick()")
        expected_status='Review carefully' if granted and not broken else 'Check unavailable'
        actual_status=popup.inner_text('#status')
        assert actual_status==expected_status, f'grant={granted} offline={offline} broken={broken}: got {actual_status!r} ({popup.inner_text("#reason")!r}), expected {expected_status!r}'
        if granted and not broken:
            # An inactive extension tab is not a side panel. Exercise the actual injected reader separately.
            count=panel.evaluate("""async()=>{
              const {scanDocument}=await import('./adapters.js')
              const [tab]=await chrome.tabs.query({active:true,currentWindow:true})
              const invoke=async action=>(await chrome.scripting.executeScript({target:{tabId:tab.id},func:scanDocument,args:[action,'lab']}))[0].result
              await invoke('start')
              const n=(await invoke('read')).length
              await invoke('stop')
              return n
            }""")
            assert count==1
        for p in [dashboard,popup,panel]:
            check(p.content())
            check(p.evaluate("JSON.stringify([localStorage,sessionStorage])"))
        check(json.dumps(ctx.storage_state(indexed_db=True)))
        assert all(w.url==prefix+"worker.js" for w in ctx.service_workers) and not events
        ctx.set_offline(False)
        if granted and not offline and not broken:
            # Controlled renderer failure in the disposable test build only.
            from playwright.sync_api import Error
            try:
                ctx.new_cdp_session(popup).send('Page.crash')
            except Error:
                pass
            manage.wait_for_timeout(500)
            assert events==['crash'], 'Expected exactly one controlled renderer crash'
            events.clear()
        manage.evaluate("id=>chrome.developerPrivate.reload(id,{failQuietly:true})",ident)
        manage.wait_for_timeout(800)
        assert not events
    finally:
        ctx.close()
    assert log.is_file() and log.stat().st_size>100, 'Missing browser net log'
    for f in Path(profile).rglob('*'):
        if f.is_file() and not f.is_symlink():
            with f.open('rb') as stream:
                prev=b''
                while part:=stream.read(1048576):
                    buf=prev+part
                    if any(t.encode(enc) in buf for t in markers for enc in ['utf8','utf-16le']):raise RuntimeError('Profile canary detected')
                    prev=buf[-256:]
    # Reject any external URL recorded outside Playwright routing too.
    import re
    trace=json.loads(log.read_text())
    assert trace.get("events")
    for event in trace["events"]:
        for field in ("url","original_url","new_url"):
            value=event.get("params",{}).get(field,"")
            if isinstance(value,str) and re.match(r"^(?:https?|wss?)://",value,re.I) and value!=origin:
                raise RuntimeError(f"Unexpected network destination: {value}")
    log.unlink()
    print('PASS',dict(fixture_permission=granted,offline=offline,missing_model=broken))
with tempfile.TemporaryDirectory() as temp,sync_playwright() as pw:
    original=Path('apps/browser-extension').resolve()
    for grant in [False,True]:
        root=original
        profile=Path(temp)/str(grant)
        if grant:
            root=Path(temp)/'instrumented'
            shutil.copytree(original,root)
            worker=root/'worker.js'
            worker.write_text(worker.read_text().replace("['http://*/*','https://*/*']", "['https://fixture.invalid/*']"))
            manifest=root/'manifest.json'
            manifest.write_text(json.dumps({**json.loads(manifest.read_text()),'host_permissions':[origin+'*']}))
        for offline in [False,True]:run(pw,root,profile,grant,offline,False)
        if grant:
            (root/'model.js').unlink()
            run(pw,root,profile,True,False,True)
