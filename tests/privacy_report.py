"""Run only in a disposable VM without egress. Retain no raw logs or profile paths."""
import hashlib,json,os,shutil,sys,tempfile,subprocess,time
from pathlib import Path
os.umask(0o077)
os.chdir(Path(__file__).resolve().parents[1])
out=Path(tempfile.mkdtemp(prefix='cs-evidence-',dir=Path.home()))
ext=Path('apps/browser-extension')
h=hashlib.sha256()
for f in sorted(ext.iterdir()):
 if f.is_file():h.update(f.name.encode()+b'\0'+hashlib.sha256(f.read_bytes()).digest())
report=dict(extension_tree_sha256=h.hexdigest(),release='BLOCKED',scope='Synthetic pages only. Toolbar gesture and native panel require manual review.',checks={})
def record(k,status):
 report['checks'][k]=status
 (out/'summary.json').write_text(json.dumps(report,indent=2))
 (out/'summary.md').write_text('# CyberShield privacy evidence\n\nRelease blocked. '+report['scope']+'\n\n'+'\n'.join('- '+k+' — '+v for k,v in report['checks'].items()))
 print(k,status,flush=True)
print(out,flush=True)
def run(name,cmd,limit=90):
 try:
    proc=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=limit,env={**os.environ,'PYTHONOPTIMIZE':'','PYTHONDONTWRITEBYTECODE':'1'})
    ok=proc.returncode==0
    if name=='installed':
        ok=ok and proc.stdout.count(b'PASS {')==5
    record(name,'PASS' if ok else 'FAIL exit '+str(proc.returncode))
    return ok
 except (OSError,subprocess.TimeoutExpired):
    record(name,'BLOCKED dependency or timeout')
    return False
py=sys.executable
record('worker declaration','PASS' if json.loads((ext/'manifest.json').read_text()).get('background')=={'service_worker':'worker.js'} else 'FAIL')
if '--preflight' not in sys.argv and os.getenv('CS_OFFLINE_VM')!='1':
 record('environment','BLOCKED confirm isolated offline VM')
 sys.exit(1)
run('manifest',[py,'-c',"""import json
m=json.load(open('apps/browser-extension/manifest.json'))
assert m['optional_host_permissions']==['http://*/*','https://*/*']
assert set(m['permissions'])=={'activeTab','scripting','sidePanel','storage','alarms','declarativeNetRequest','webNavigation'}
assert not set(m)&{'host_permissions','externally_connectable','content_scripts','optional_permissions'}
assert "connect-src https://raw.githubusercontent.com" in m['content_security_policy']['extension_pages']"""])
run('node',['node','-e','if(+process.versions.node.split(".")[0]<24)process.exit(1)'])
for t in ('updates','admin','identity'):run(t,['node','tests/'+t+'.mjs'])
for t in ('renderer','dashboard','panel','sites','adapters','popup_flow'):run(t,[py,'tests/'+t+'.py'])
run('automatic renderer',[py,'tests/automatic.py',str(out)])
if '--preflight' in sys.argv:
 record('installed','NOT RUN')
else:
 if run('Playwright Chromium',[py,'-c',"""from playwright.sync_api import sync_playwright
import os
with sync_playwright() as p:assert os.access(os.getenv('CHROMIUM') or p.chromium.executable_path,os.X_OK)"""]):
    run('installed',[py,'tests/installed.py'],300)
    run('selection',[py,'tests/browser.py'])
 else:record('installed','BLOCKED')
for key in ('popup and panel pages','controlled injection','restart and offline','renderer crash','missing model','canaries in netlog, logs and storage'):
 record(key,'PASS' if report['checks']['installed']=='PASS' else 'UNVERIFIED')
sys.exit(int(any(x not in ('PASS','ABSENT') for x in report['checks'].values())))
