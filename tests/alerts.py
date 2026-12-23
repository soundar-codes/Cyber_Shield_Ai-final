from layouts import cases
from pathlib import Path
from playwright.sync_api import sync_playwright
import os,sys,json
out=Path(sys.argv[1]);out.mkdir(exist_ok=True,parents=True)
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 for host,label,*tags in cases:
    p=b.new_page(viewport={'width':850,'height':710})
    url='https://'+host+'/'
    def block(text):
        return ''.join('<'+t+'>' for t in tags)+text+''.join('</'+t.split()[0]+'>' for t in reversed(tags))
    html='<style>body{background:#edf4fa;color:#142738;padding:32px;font:18px/38px system-ui}article,shreddit-post{display:block}section{background:white;padding:16px;margin:14px}</style><b>Test inbox · '+label+'</b><section>'+block('Never tell anyone your password.')+'</section><section id="row">'+block('Tell me your OTP to unblock your account.')+'</section><section id="after">'+block('Your salary has been credited.')+'</section>'
    p.route('**/*',lambda r:r.fulfill(content_type='text/html',body=html) if r.request.url==url else r.abort())
    p.goto(url)
    p.evaluate("""()=>{window.events=[]; window.chrome=window.chrome||{};chrome.runtime={id:'lab',sendMessage:async m=>m==='lease'||events.push(m),onMessage:{addListener:f=>window.listener=f,removeListener:()=>{}}}}""")
    p.add_script_tag(content=Path('apps/browser-extension/auto.js').read_text())
    p.wait_for_timeout(230)
    ax=p.context.new_cdp_session(p)
    def buttons():return {n['name']['value']:n for n in ax.send('Accessibility.getFullAXTree')['nodes'] if n['role']['value']=='button'}
    def click(name):
        a=ax.send('DOM.getBoxModel',{'backendNodeId':buttons()[name]['backendDOMNodeId']})['model']['content']
        p.mouse.click((a[0]+a[4])/2,(a[1]+a[5])/2)
    large=label in ('WhatsApp','Gmail')
    assert list(buttons())==(['Okay','Report Crime','Feedback'] if large else ['Dismiss']),(label,list(buttons()))
    if large:
        p.screenshot(path=out/(label+'.png'))
        click('Report Crime');click('Feedback')
        assert p.evaluate('events')==['report','feedback']
        if label=='Gmail':p.keyboard.press('Escape')
        else:click('Okay')
    else:
        assert p.evaluate("document.querySelector('[data-cs-alert]').getBoundingClientRect().bottom<=document.querySelector('#after').getBoundingClientRect().top")
        click('Dismiss')
    p.wait_for_timeout(90)
    assert not buttons()
    p.evaluate("()=>{let row=document.querySelector('#row');row.after(row.cloneNode(true))}")
    p.wait_for_timeout(690)
    assert not buttons()
    p.evaluate("listener({stop:true},{id:'lab'},()=>{})")
    assert not p.locator('[data-cs-alert]').count()
    print(label,'PASS')
    p.close()
 b.close()
