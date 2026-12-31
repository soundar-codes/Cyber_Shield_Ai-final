"""Local read-only engineering metadata. Never serve arbitrary repository files."""
from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
import json,sqlite3,re,os
base=Path(__file__).resolve().parent
root=base.parents[1]
def overview():
 def read(f):return json.loads((root/f).read_text())
 x=read('docs/global/inventory.json')
 m=read('docs/lab/external.json')
 data=dict(extension=read('apps/browser-extension/manifest.json')['version'],android=re.search(r'versionName = "([^"]+)"',(root/'apps/android/app/build.gradle.kts').read_text())[1],unique=x['unique'],quarantine=x['quarantined'],labels=x['labels'],approved=len(x['approved']),text=m['matrix'],audit=None,roles=None,approvedVersion=None)
 db=os.environ.get('CS_STAGING_DB')
 if db:
    c=sqlite3.connect(Path(db).resolve().as_uri()+'?mode=ro',uri=True,timeout=1)
    try:
        data.update(audit=c.execute('SELECT COUNT(*) FROM audit').fetchone()[0],roles=c.execute('SELECT COUNT(*) FROM admins WHERE active=1').fetchone()[0],approvedVersion=c.execute('SELECT MAX(version) FROM approvals').fetchone()[0])
    finally:c.close()
 return data
class Admin(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
    if self.headers.get('Host')!='127.0.0.1:8765' or self.headers.get('Sec-Fetch-Site','none') not in ['none','same-origin'] or self.headers.get('Content-Length') or self.headers.get('Transfer-Encoding'):
        self.send_error(403);return
    types={'/':'text/html','/index.html':'text/html','/admin.css':'text/css','/nav.js':'text/javascript','/overview':'application/json'}
    if self.path not in types:self.send_error(404);return
    try:data=json.dumps(overview()).encode() if self.path=='/overview' else (base/(self.path[1:] or 'index.html')).read_bytes()
    except Exception:self.send_error(503);return
    self.send_response(200)
    self.send_header('Content-Type',types[self.path]+'; charset=utf-8')
    self.send_header('Cache-Control','no-store')
    self.send_header('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
    self.send_header('X-Content-Type-Options','nosniff')
    self.end_headers();self.wfile.write(data)
if __name__=='__main__':HTTPServer(('127.0.0.1',8765),Admin).serve_forever()
