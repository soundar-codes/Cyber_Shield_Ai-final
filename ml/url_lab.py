"""PhiUSIIL offline research. No site lookups, URL exports or page-derived features."""
import csv,ctypes as c,hashlib,json,re,sys,collections
from urllib.parse import urlsplit
from pathlib import Path
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix,average_precision_score,f1_score,brier_score_loss
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
psl=c.CDLL('libpsl.so.5')
psl.psl_builtin.restype=c.c_void_p
psl.psl_registrable_domain.argtypes=[c.c_void_p,c.c_char_p]
psl.psl_registrable_domain.restype=c.c_char_p
ctx=psl.psl_builtin()
file=Path(sys.argv[1])
digest=hashlib.sha256(file.read_bytes()).hexdigest()
if digest!='a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6': raise ValueError('review source change')
groups={}
counts=collections.Counter()
with file.open(encoding='utf-8-sig',newline='') as f:
 for row in csv.reader(f):
    if row[-1]=='label': continue
    counts['rows']+=1
    try:
        s=row[1]
        if len(s)>2048 or not s.isascii() or re.search(r'[\s\\\x00-\x1f]',s): raise ValueError()
        u=urlsplit(s)
        h=u.hostname or ''
        if u.scheme not in ('http','https') or u.username!=None or u.port!=None or len(h)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',h): raise ValueError()
        key=psl.psl_registrable_domain(ctx,h.encode())
        if not key or row[-1] not in ('1','0'): raise ValueError()
    except ValueError:
        counts['excluded']+=1
        continue
    y=int(row[-1]=='0')
    features=[len(h),h.count('.'),h.count('-'),sum(i.isdigit() for i in h),max(map(len,h.split('.'))),len(u.path),u.path.count('/'),u.path.count('%'),len(u.query)]
    if key in groups:
        if groups[key] and groups[key][0]!=y: groups[key]=None
        continue
    groups[key]=(y,features)
sets=[[],[],[]]
for k,item in groups.items():
 if item is None:
    counts['conflicting_groups']+=1
    continue
 bucket=hashlib.sha256(k).digest()[0]%10
 sets[min(2,max(0,bucket-7))].append(item)
def arrays(rows):
 y,x=zip(*rows)
 return np.array(x),np.array(y)
x,y=arrays(sets[0])
v,w=arrays(sets[1])
t,z=arrays(sets[2])
out=dict(sha256=digest,counts=counts,unique_groups=sum(map(len,sets)),split=list(map(len,sets)),phishing=list(map(int,[y.sum(),w.sum(),z.sum()])),scope='single source grouped URL diagnostic')
models=[make_pipeline(StandardScaler(),LogisticRegression(max_iter=500)),HistGradientBoostingClassifier(random_state=42,max_iter=80,early_stopping=False)]
def metrics(y,p):
 return dict(matrix=confusion_matrix(y,p>=.5).tolist(),macro_f1=float(f1_score(y,p>=.5,average='macro')),ap=float(average_precision_score(y,p)),brier=float(brier_score_loss(y,p)))
for m in models: m.fit(x,y)
out['validation']=[metrics(w,m.predict_proba(v)[:,1]) for m in models]
i=int(np.argmax([r['macro_f1'] for r in out['validation']]))
out['winner']=['logistic','histogram_boosting'][i]
out['test']=metrics(z,models[i].predict_proba(t)[:,1])
print(json.dumps(out,indent=2))
# Research export outside any application. Fail on schema changes.
if i==1:
 m=models[i]
 trees=[[[int(n['feature_idx']),float(n['num_threshold']),int(n['left']),int(n['right']),float(n['value']) if n['is_leaf'] else None] for n in stage[0].nodes] for stage in m._predictors]
 dest=Path('ml/url-research.json')
 dest.write_text(json.dumps(dict(bias=float(m._baseline_prediction[0,0]),trees=trees),allow_nan=False,separators=(',',':')))
 # Aggregate feature vectors only
 Path('tests/url-vectors.json').write_text(json.dumps(list(zip(t[:64].tolist(),m.predict_proba(t[:64])[:,1].tolist()))))
