import json,sys,subprocess
from pathlib import Path
r=json.loads(subprocess.check_output([sys.executable,'ml/inventory.py']))
assert r==json.loads(Path('docs/global/inventory.json').read_text())
assert r['unique']+r['exact_duplicates']==r['rows']==sum(r['labels'].values())
assert not r['approved'] and r['decision']=='QUARANTINED'
for root in ('apps/browser-extension','apps/android/app/src/main'):
 assert not any(p.suffix in ('.csv','.parquet','.safetensors','.onnx','.pt','.npz') for p in Path(root).rglob('*'))
print('Inventory counts, checksum and client exclusions verified')
