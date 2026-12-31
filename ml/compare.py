"""Domain-only research. Fit on original train. Calibrate, choose and tune on separate validation slices."""
import sys,hashlib,json,re,math,collections
from pathlib import Path
import numpy as np,pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import confusion_matrix,average_precision_score,f1_score,brier_score_loss,precision_recall_curve
from domain_data import load,psl,ctx,urlsplit

def structural(k):
 a=k.split('.')[0]
 counts=collections.Counter(a)
 return [len(k),len(a),len(k.split('.')[-1]),a.count('-'),sum(i.isdigit() for i in a),len(counts),max(counts.values()),sum(c in 'aeiou' for c in a)/len(a),-sum(v/len(a)*math.log2(v/len(a)) for v in counts.values()),len(re.findall('[a-z]+|[0-9]+',a))]
def fresh(path,used):
 assert hashlib.sha256(Path(path).read_bytes()).hexdigest()=='8131f6e48b58136dac0222b419104d19d7d47938483d0a458403113750222a07'
 groups={}
 audit=collections.Counter()
 for row in pq.read_table(path,columns=['url','status']).to_pylist():
    audit['source']+=1
    try:
        u=urlsplit(row['url'])
        h=u.hostname or ''
        if u.scheme not in ['http','https'] or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',h): raise ValueError()
        k=psl.psl_registrable_domain(ctx,h.encode())
        if not k: raise ValueError()
    except ValueError:
        audit['unsupported']+=1
        continue
    if k in used:
        audit['overlap']+=1
        continue
    y={'legitimate':0,'phishing':1}[row['status']]
    groups.setdefault(k,set()).add(y)
 data=[(k.decode(),next(iter(v))) for k,v in groups.items() if len(v)==1]
 audit['retained']=len(data)
 return [k for k,y in data],np.array([y for k,y in data]),audit
def report(y,p,t):
 tn,fp,fn,tp=map(int,confusion_matrix(y,p>=t).ravel())
 return dict(tn=tn,fp=fp,fn=fn,tp=tp,precision=tp/max(1,tp+fp),recall=tp/(tp+fn),fpr=fp/(fp+tn),macro_f1=float(f1_score(y,p>=t,average='macro')),ap=float(average_precision_score(y,p)),brier=float(brier_score_loss(y,p)))
sets,used=load(sys.argv[1])
train,val,_=sets
keys=[r[2] for r in train+val]
labels=np.array([r[0] for r in train+val])
n=len(train)
a=n+len(val)//3
b=n+2*len(val)//3
models=[]
scores=[]
def append(name,transform,model):
 model.fit(transform(keys[:n]),labels[:n])
 def predict(domains):
    x=transform(domains)
    return model.decision_function(x)
 models.append((name,predict))
 scores.append(predict(keys[n:]))
for mode in ['char','word']:
 vec=TfidfVectorizer(analyzer=mode,ngram_range=(2,5) if mode=='char' else (1,2),min_df=4,max_features=80000,sublinear_tf=True)
 vec.fit(keys[:n])
 append(mode+'_lr',vec.transform,LogisticRegression(C=3,max_iter=300,random_state=42))
 append(mode+'_svm',vec.transform,LinearSVC(dual='auto',random_state=42))
append('boost',lambda ds:np.array([structural(k) for k in ds]),HistGradientBoostingClassifier(max_iter=130,random_state=42))
X=np.array(scores).T
names=[m[0] for m in models]+['stack']
res={'validation':{},'validation_slices':[a-n,b-a,len(keys)-b]}
fits=[]
for j,name in enumerate(names):
 x=X if name=='stack' else X[:,[j]]
 cal=LogisticRegression(random_state=42).fit(x[:a-n],labels[n:a])
 p=cal.predict_proba(x)[:,1]
 pr,rc,ts=precision_recall_curve(labels[a:b],p[a-n:b-n])
 f=2*pr[:-1]*rc[:-1]/np.maximum(1e-12,pr[:-1]+rc[:-1])
 threshold=float(ts[f.argmax()])
 res['validation'][name]={'threshold':threshold,**report(labels[b:],p[b-n:],threshold)}
 fits.append((cal,threshold))
winner=max(names,key=lambda k:res['validation'][k]['macro_f1'])
res['winner']=winner
# First external evaluation occurs only after freezing candidate and threshold.
domains,y,audit=fresh(sys.argv[2],used)
matrix=np.array([predict(domains) for _,predict in models]).T
j=names.index(winner)
cal,t=fits[j]
p=cal.predict_proba(matrix if winner=='stack' else matrix[:,[j]])[:,1]
res['source_filter']=audit
res['external']=report(y,p,t)
print(json.dumps(res,indent=2))
