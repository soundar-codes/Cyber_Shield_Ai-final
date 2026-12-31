from pathlib import Path
import sys,tempfile,json
sys.path.insert(0,'ml')
from transformers_lab import read
with tempfile.TemporaryDirectory() as d:
 p=Path(d)/'test.jsonl'
 rows=[dict(text=t,label=l,locale='en',source=s,license='synthetic',campaign=s,split=s,reviewed=True)
       for s,pairs in [('train',['Sample reminder','Synthetic pressure']),('validation',['Sample receipt','Artificial threat'])]
       for t,l in zip(pairs,['routine','risk'])]
 def check(r):
    p.write_text('\n'.join(map(json.dumps,r)))
    return read(p)
 assert len(check(rows)['train'])==2
 for bad in [dict(text='Sample reminder'),dict(source='train'),dict(campaign='train'),dict(reviewed=False),dict(text='https://example.invalid')]:
    try:check(rows[:-1]+[{**rows[-1],**bad}])
    except ValueError:continue
    raise AssertionError()
print('Optional trainer data-gate fixtures passed')
