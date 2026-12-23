"""Sandboxed renderer with stubbed permission transport. The detector and DOM renderer run unmodified."""
from pathlib import Path
import os,json,time,sys
from playwright.sync_api import sync_playwright
out=Path(sys.argv[1]);out.mkdir(exist_ok=True,parents=True)
url='http://127.0.0.1:8080/'
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page(viewport={'width':1000,'height':750})
 errors=[]
 p.on('pageerror',lambda e:errors.append(str(e)))
 p.route('**/*',lambda r:r.fulfill(path='demo/index.html') if r.request.url==url else (errors.append('traffic'),r.abort())[-1])
 p.goto(url)
 p.evaluate("""()=>{
 window.chrome=window.chrome||{}
 window.enabled=true
 chrome.runtime={id:'lab',sendMessage:async m=>m==='lease'&&enabled,onMessage:{addListener:f=>window.listener=f,removeListener:()=>{}}}
 window.state=()=>new Promise(resolve=>listener('status',{id:'lab'},resolve))
 }""")
 p.add_script_tag(content=Path('apps/browser-extension/auto.js').read_text())
 p.wait_for_timeout(1000); assert p.evaluate('state()')['alerts']==1
 def warning():
    return p.evaluate("""()=>Array.from(document.querySelectorAll('[data-cs-alert]')).length""")
 # Chromium accessibility tree sees the closed shadow root without exposing it to page JS.
 cdp=p.context.new_cdp_session(p)
 def labels():
    return [n.get('name',{}).get('value','') for n in cdp.send('Accessibility.getFullAXTree')['nodes']]
 assert 'CyberShield · Payment pressure' in labels()
 p.screenshot(path=out/'existing.png')
 p.click('#risk')

 p.wait_for_timeout(1050);assert p.evaluate('state()')['alerts']==2
 assert 'CyberShield · Credential theft' in labels()
 p.screenshot(path=out/'incoming.png')
 # Reject content echoed in warnings and check real pointer dismissal.
 assert p.evaluate("document.querySelector('[data-cs-alert]').shadowRoot===null")
 buttons=cdp.send('Accessibility.getFullAXTree')['nodes']
 target=next(n for n in buttons if n.get('name',{}).get('value')=='Dismiss' and n['role']['value']=='button')
 box=cdp.send('DOM.getBoxModel',{'backendNodeId':target['backendDOMNodeId']})['model']['content']
 p.mouse.click((box[0]+box[4])/2,(box[1]+box[5])/2)
 p.wait_for_timeout(200)
 assert 'CyberShield · Credential theft' not in labels()
 p.click('#risk');p.click('#safe')
 p.wait_for_timeout(1000)
 assert p.evaluate('state()')['alerts']==2
 p.evaluate("history.pushState({},'', '/switch'); document.querySelector('article').replaceChildren();document.querySelector('#fee').click()")
 p.wait_for_timeout(1100)
 assert 'CyberShield · Recruitment fee' in labels()
 p.evaluate("""()=>{for(let i=0;i<100;i++)add('Your appointment is confirmed.'); document.querySelector('article').insertAdjacentHTML('afterbegin','<form><p>Send your password now</p></form><p hidden>Send your OTP</p>')}""")
 p.wait_for_timeout(1000)
 counts=p.evaluate('state()')
 assert counts['alerts']==3 and not errors, (counts,errors)
 p.evaluate("enabled=false;listener({stop:true},{id:'lab'},()=>{});document.querySelector('#risk').click()")
 p.wait_for_timeout(900)
 assert not warning() and 'CyberShield · Credential theft' not in labels()
 print(json.dumps(dict(scope='sandboxed renderer, stub permission transport',counts=counts,errors=errors,browser=b.version)))
 b.close()
