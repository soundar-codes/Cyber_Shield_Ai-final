"""Distinct offline shapes. Route all requests before contacting any origin."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import os
fn=(Path('apps/browser-extension/adapters.js').read_text().replace('export function','function'))
cases=[
('web.whatsapp.com','WhatsApp','div data-pre-plain-text','span class="selectable-text"'),
('mail.google.com','Gmail','div role="main"','div class="a3s"','div'),
('www.instagram.com','Instagram','main role="main"','div role="row"','span dir="auto"'),
('www.linkedin.com','LinkedIn','p class="msg-s-event-listitem__body"'),
('www.facebook.com','Facebook','div data-ad-preview="message"','div dir="auto"'),
('www.messenger.com','Messenger','div role="grid"','div role="row"','div dir="auto"'),
('web.telegram.org','Telegram','div class="bubble-content"','div class="message"'),
('discord.com','Discord','div id="message-content-99"'),
('outlook.live.com','Outlook','div role="document"','p'),
('outlook.office.com','Outlook','div role="document"','p'),
('x.com','X','div data-testid="tweetText"','span'),
('www.reddit.com','Reddit','shreddit-post','div slot="text-body"','p'),
('fixture.invalid','Generic article','article','p')]
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page(viewport={'width':900,'height':640})
 p.route('**/*',lambda r:r.fulfill(content_type='text/html',body=html) if r.request.url==url else r.abort())
 def call(action):
    return p.evaluate('action=>{'+fn+';return scanDocument(action,"test")}',action)
 for host,label,*tags in cases:
    url='https://'+host+'/'
    def block(text):
        return ''.join('<'+t+'>' for t in tags)+text+''.join('</'+t.split()[0]+'>' for t in reversed(tags))
    html='<style>*{display:block;margin:0;font:18px/40px sans-serif}head,style{display:none}</style><div id="allowed">'+block('sample')+'</div><form>'+block('private')+'</form><aside style="opacity:0">'+block('hidden')+'</aside>'+block('Bearer secret')+'<section contenteditable>'+block('editor')+'</section>'
    p.goto(url)
    assert call('read') is None and call('identify')==label
    assert call('start')==label
    assert call('read')==['sample'],label
    assert call('read')==[]
    p.evaluate("document.querySelector('#allowed').querySelectorAll('*')[%d].firstChild.data='edited'"%(len(tags)-1))
    assert call('read')==['edited']
    p.evaluate('''n=>{
      const node=document.querySelector('#allowed').querySelectorAll('*')[n]
      const span=document.createElement('span'),b=document.createElement('b')
      span.style.display=b.style.display='inline'
      span.textContent='Send your '
      b.textContent='OTP'
      node.replaceChildren(span,b)
    }''',len(tags)-1)
    assert call('read')==['Send your OTP'],label
    p.evaluate("document.querySelector('#allowed b').firstChild.data='PIN'")
    assert call('read')==['Send your PIN']
    p.evaluate("document.querySelector('#allowed b').setAttribute('data-private','')")
    assert call('read')==[]
    p.evaluate("document.querySelector('#allowed b').removeAttribute('data-private')")
    assert call('read')==['Send your PIN']
    p.evaluate("document.querySelector('#allowed b').hidden=true")
    assert call('read')==[]
    p.evaluate("history.pushState({},'', '/new-chat')")
    assert call('read') is None
    assert call('start')==label
    call('stop')
    assert call('read') is None
    print(label,'fixture passed')
 b.close()
