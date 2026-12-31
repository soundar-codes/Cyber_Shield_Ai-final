import os,json
from pathlib import Path
from playwright.sync_api import sync_playwright
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page(viewport={'width':1000,'height':750})
 p.route('**/*',lambda r:r.fulfill(content_type='text/html',body='<style>p{position:absolute;margin:0;left:290px;width:260px;font:14px/17px sans-serif}</style><article><p style="top:18px">Invoice</p><p style="top:42px">Send your OTP</p><p style="top:110px">Salary credited</p></article>'))
 p.goto('https://fixture.invalid')
 p.evaluate('()=>{'+Path('apps/browser-extension/adapters.js').read_text().replace('export function','function')+';window.scan=scanDocument}')
 assert 3==p.evaluate("""()=>{const emit=()=>{};scan('start','s',emit);return scan('read','s',emit).length}""")
 b.close()
