from pathlib import Path
import csv,json,hashlib,collections,unicodedata,difflib
p=Path('quarantine/job_scam_training_dataset.csv')
rows=list(csv.DictReader(p.open(encoding='utf-8-sig')))
assert all(set(r)=={'text','label','platform','category'} and r['text'] for r in rows)
groups=collections.defaultdict(set)
for r in rows:groups[' '.join(unicodedata.normalize('NFKC',r['text']).casefold().split())].add(r['label'])
keys=sorted(groups)
near=sum(difflib.SequenceMatcher(None,a,b).ratio()>=.9 for i,a in enumerate(keys) for b in keys[:i])
report=dict(path=str(p),bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest(),source='legacy, license and language unverified',decision='QUARANTINED',reason='No rights or provenance evidence. No active client dependency.',rows=len(rows),unique=len(groups),exact_duplicates=len(rows)-len(groups),near_pairs=near,conflicts=sum(len(v)>1 for v in groups.values()),labels=dict(collections.Counter(r['label'] for r in rows)),approved=[],quarantined=len(rows),deleted=0,bytes_saved=0)
print(json.dumps(report,indent=2))
