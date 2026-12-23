"""Synthetic layouts, never navigate to a real service."""
from playwright.sync_api import sync_playwright
import os
from pathlib import Path
root=Path('apps/browser-extension')
reader='()=>{'+(root/'selection.js').read_text().replace('export function','function')+';return selection()}'
with sync_playwright() as pw:
 b=pw.chromium.launch(chromium_sandbox=True,executable_path=os.getenv('SHELL_CHROME'))
 p=b.new_page()
 def mock(r):
    r.fulfill(content_type='text/html',body='<article><span>visible sample</span><form><span>excluded</span></form><span style="opacity:0">hidden</span></article>')
 p.route('**/*',mock)
 for site in ['instagram','linkedin','facebook','telegram','discord','outlook','generic','whatsapp','gmail','x','reddit']:
    p.goto('https://'+site+'.invalid/')
    for n in range(3):
        p.evaluate("""i=>{const s=getSelection();s.removeAllRanges();const r=document.createRange();r.selectNodeContents(document.querySelectorAll('span')[i].firstChild);s.addRange(r)}""",n)
        assert p.evaluate(reader)==('visible sample' if n==0 else None)
 print('Generic reader passed 11 synthetic origins, same layout. No live platform verification.')
 b.close()
