"""Fail closed on mixed provenance. For authorized pre-redacted public data only."""
import json,re,sys,hashlib,unicodedata,collections
from pathlib import Path
def validate(records):
 owners={}
 labels={}
 counts=collections.Counter()
 duplicate=0
 for r in records:
    def require(ok):
        if not ok:raise ValueError('Quarantine batch')
    split=r['split']
    require(split in ('train','cal','val','test') and r['reviewed'] is True and r['rights_verified'] is True and r['language_verified'] is True)
    require(r['channel'] in ('sms','email','conversation') and r['locale'] in ('hi','en','ta','hinglish','tanglish'))
    require(r['label'] in ('routine','fraud') and r['license'] and r['source_sha256'] and re.fullmatch('[a-f0-9]{64}',r['source_sha256']))
    text=unicodedata.normalize('NFKC',r['text']).casefold().strip()
    require(0<len(text)<=2048 and not re.search(r'@|https?://|www\.|bearer |[a-z0-9_-]{24,}|[\u200b-\u200f]',text))
    text=' '.join(re.sub(r'\d+(?:[ .-]+\d+)*','<number>',text).split())
    script={'hi':'[\u0900-\u097f]','ta':'[\u0b80-\u0bff]'}.get(r['locale'],'[a-z]')
    require(re.search(script,text))
    for field in ('channel','source','source_sha256','campaign','template','semantic_cluster','domain_group'):
        val=r[field]
        require(isinstance(val,str) and val.strip()==val and val and len(val)<129)
        if field=='channel':
            require(owners.setdefault(field,val)==val)
        elif field!='domain_group' or val!='absent':
            require(owners.setdefault((field,val.casefold()),split)==split)
    key=hashlib.sha256(text.encode()).digest()
    if key in labels:
        require(labels[key]==(split,r['label']))
        duplicate+=1
        continue
    labels[key]=(split,r['label'])
    counts[split+'/'+r['label']]+=1
 for split in ('train','cal','val','test'):
    if any(not counts[split+'/'+k] for k in ['routine','fraud']):raise ValueError('Missing class')
 return dict(counts=counts,exact_duplicates=duplicate,unique=len(labels),release=False)
if __name__=='__main__':
 try:
    with Path(sys.argv[1]).open() as src:print(json.dumps(validate(json.loads(line) for line in src)))
 except Exception:raise SystemExit('Batch blocked. Check schema, conflicts, provenance and isolation.') from None
