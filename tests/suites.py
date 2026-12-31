"""Run isolated labs. No uploads or interaction with personal profiles."""
from pathlib import Path
import os,sys,subprocess,tempfile,json,time,platform,shutil
os.umask(0o077)
os.chdir(Path(__file__).resolve().parents[1])
out=Path(tempfile.mkdtemp(prefix='cybershield-'))
print(out,flush=True)
groups={'unit':['bash tests/check.sh'],'datasets':['python tests/inventory_check.py','python tests/intake.py','python tests/data_gate.py'],
'browser':['python tests/'+x+'.py' for x in ('renderer','dashboard','sites','panel','adapters','grid','popup_flow')]+['python tests/screens.py OUT'],
'warnings':['python tests/automatic.py OUT','python tests/alerts.py OUT'],
'feedback':['python tests/feedback.py OUT'],
'admin':['python tests/admin_ui.py OUT','node tests/admin.mjs','node tests/identity.mjs','python tests/approval.py'],
'security':['node tests/worker.mjs','node tests/updates.mjs','node tests/legacy.mjs'],
'performance':['node tests/local.mjs'],
'android':['python tests/android.py','python tests/android_assets.py','gradle --offline --no-daemon :app:testStandardDebugUnitTest :app:testAdvancedDebugUnitTest :app:lintStandardDebug :app:lintAdvancedDebug :app:assembleStandardDebug :app:assembleAdvancedDebug'],
'ai':['node tests/english.mjs','node tests/hard-negatives.mjs','node tests/url.mjs'],
'privacy':['bash tests/ubuntu-browser.sh']}
results=[]
target=sys.argv[1]
for group,commands in groups.items():
 if target not in (group,'all'):continue
 for cmd in commands:
    args=cmd.replace('OUT',str(out)).split()
    if args[0]=='python':args[0]=sys.executable
    if args[0]=='gradle':args[0]=os.getenv('GRADLE','gradle')
    start=time.monotonic()
    exitcode=None
    detail=None
    if group=='privacy' and os.getenv('CS_OFFLINE_VM')!='1':status='BLOCKED';detail='Requires isolated offline VM'
    elif not shutil.which(args[0]):status='BLOCKED';detail=f'Missing executable: {args[0]}'
    elif cmd.startswith('gradle') and not all((Path('apps/android/app/src/main/assets')/name).is_file() for name in ('model-v2.json','reputation-db.json')):
        status='BLOCKED';detail='Run scripts/prepare_android_assets.py into Android assets; preserve any differing existing files'
    else:
        try:
            r=subprocess.run(args,cwd='apps/android' if cmd.startswith('gradle') else '.',capture_output=True,timeout=600,env={**os.environ,'PYTHONOPTIMIZE':''})
            exitcode=r.returncode
            status='PASS' if not exitcode else 'FAIL'
            if status=='PASS' and group=='performance':
                metrics=json.loads(r.stdout)
                (out/'performance.json').write_text(json.dumps(metrics,indent=2))
            if group=='privacy' and r.stdout:
                summary=Path(r.stdout.decode().splitlines()[0])/'summary.json'
                if summary.is_file():shutil.copy(summary,out/'privacy.json')
        except (OSError,subprocess.TimeoutExpired) as err:status='BLOCKED';detail=type(err).__name__
    results.append(dict(group=group,command=cmd,status=status,code=exitcode,seconds=round(time.monotonic()-start,3),detail=detail))
    print(status,cmd,('- '+detail) if detail else '',flush=True)
assert results
counts={s:sum(x['status']==s for x in results) for s in ['PASS','FAIL','BLOCKED']}
(out/'results.json').write_text(json.dumps(dict(environment=platform.system(),python=platform.python_version(),counts=counts,commands=results),indent=2))
(out/'results.md').write_text('# Local suite commands\n\n'+'\n'.join('- '+r['status']+' · '+r['command'] for r in results))
sys.exit(1 if counts['FAIL'] else 2 if counts['BLOCKED'] else 0)
