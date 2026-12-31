"""No requests to sites. Read just URL and label fields from downloaded archives."""
import sys,hashlib,json,collections,re,math
from pathlib import Path
import pyarrow.parquet as pq
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix,average_precision_score,brier_score_loss,f1_score
from acquire import digest,manifest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from domain_data import load,psl,ctx,urlsplit
root=Path(sys.argv[1])
diagnose='--audit-retired' in sys.argv
out=root/('retired-audit.json' if diagnose else 'domain-result.json')
if out.exists():raise SystemExit('Holdout already consumed')
def file(name):
 p=root/name
 if digest(p)!=manifest[name]['sha256']:raise ValueError(name)
 return p
def domain(url):
 try:
    u=urlsplit(url)
    h=u.hostname or ''
    if u.scheme not in ('https','http') or len(h)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',h):return None
    k=psl.psl_registrable_domain(ctx,h.encode())
    return k.decode() if k else None
 except (ValueError,TypeError):return None
def template(k):
 return re.sub('[0-9]+','#',k)
sets,all_phi=load(file('phi.csv'))
prior={template(k.decode()) for k in all_phi}
for u in pq.read_table(file('old'),columns=['url'])['url'].to_pylist():
 k=domain(u)
 if k:prior.add(template(k))
banned=prior-{template(r[2]) for r in sets[0]}
banned.update(template(k) for k in filter(None,map(domain,pq.read_table(file('old'),columns=['url'])['url'].to_pylist())))
# Suppress cross-split numeric variants, including retired Phi test and validation.
banned.update(template(r[2]) for group in sets[1:] for r in group)
seen=set(prior)
def collect(source,paths,exclude):
 d=collections.defaultdict(set)
 audit=collections.Counter()
 for path in paths:
    field='status' if source=='pi' else 'label'
    for row in pq.read_table(file(path),columns=['url',field]).to_pylist():
        audit['rows']+=1
        k=domain(row['url'])
        if k is None:audit['unsupported']+=1;continue
        t=template(k)
        if t in exclude:audit['overlap']+=1;continue
        d[t].add({'legitimate':0,'phishing':1,'phish':1,'benign':0}[row[field]])
 seen.update(d)
 rows=[(k,next(iter(y)),source) for k,y in d.items() if len(y)==1]
 audit['retained']=len(rows)
 audit['conflicts']=sum(len(y)>1 for y in d.values())
 return rows,dict(audit)
phi=collections.defaultdict(set)
for y,x,k,*_ in sets[0]:
 if template(k) not in banned:phi[template(k)].add(y)
train=[(k,next(iter(y)),'phi') for k,y in phi.items() if len(y)==1]
pi,a=collect('pi',['pi'],seen)
pp,b=collect('pp',['train-%03d.parquet'%i for i in range(5)],seen)
rows=train+pi+pp
groups=[[],[],[]]
for k,y,s in rows:
 bucket=int.from_bytes(hashlib.sha256(k.encode()).digest()[:4],'big')%10
 groups[0 if bucket<8 else bucket-7].append((k,y,s))
def arrays(g):return [k for k,y,s in g],np.array([y for k,y,s in g])
x,y=arrays(groups[0])
counts=collections.Counter((s,v) for k,v,s in groups[0])
weights=np.array([len(y)/(6*counts[s,v]) for k,v,s in groups[0]])
vec=TfidfVectorizer(analyzer='char',ngram_range=(2,5),max_features=90000,min_df=3,sublinear_tf=True)
model=LogisticRegression(C=2,max_iter=400,random_state=47).fit(vec.fit_transform(x),y,sample_weight=weights)
def predict(x):return model.decision_function(vec.transform(x)).reshape(-1,1)
vx,vy=arrays(groups[1])
cal=LogisticRegression().fit(predict(vx),vy)
def report(rows):
 x,y=arrays(rows)
 p=cal.predict_proba(predict(x))[:,1]
 tn,fp,fn,tp=map(int,confusion_matrix(y,p>=.5,labels=[0,1]).ravel())
 return dict(n=len(y),matrix=[[tn,fp],[fn,tp]],precision=tp/max(1,tp+fp),recall=tp/max(1,tp+fn),fpr=fp/max(1,fp+tn),macro_f1=float(f1_score(y,p>=.5,average='macro')),ap=float(average_precision_score(y,p)),brier=float(brier_score_loss(y,p)))
result=dict(phi=len(train),pirocheto=a,phresh_train=b,splits=list(map(len,groups)),validation={s:report([r for r in groups[2] if r[2]==s]) for s in ['phi','pi','pp']})
test,c=collect('holdout',['test-%03d.parquet'%i for i in range(5)],seen)
result.update(phresh_test=c,holdout=report(test))
if diagnose:
 frozen=json.loads((Path(__file__).resolve().parents[2]/'docs/lab/domain-result.json').read_text())
 assert result['holdout']['matrix']==frozen['holdout']['matrix']
 scores=cal.predict_proba(predict(arrays(test)[0]))[:,1]
 stats=collections.defaultdict(collections.Counter)
 groups_by_key={}
 for (k,label,_),score in zip(test,scores):
    if not label:continue
    bucket='miss' if score<.5 else 'hit'
    groups_by_key[k]=bucket
    z=stats[bucket]
    z['total']+=1
    for feature,flag in [('short_first_label',len(k.split('.')[0])<=8),('digit','#' in k),('hyphen','-' in k),('com',k.endswith('.com')),('idn','xn--' in k),('middle_score',.4<=score<=.6)]:
        z[feature]+=int(flag)
 # Recover lost host/path evidence without storing original URLs.
 flags=collections.defaultdict(set)
 for i in range(5):
    for u in pq.read_table(file('test-%03d.parquet'%i),columns=['url'])['url'].to_pylist():
        k=domain(u)
        if not k or template(k) not in groups_by_key:continue
        t=template(k)
        parts=urlsplit(u)
        if parts.hostname!=k:flags[t].add('subdomain')
        if parts.path.strip('/'):flags[t].add('path')
        if parts.query:flags[t].add('query')
 for k,f in flags.items():stats[groups_by_key[k]].update(f)
 assert stats['miss']['total']==2754
 out.write_text(json.dumps(stats,indent=2))
 raise SystemExit()
out.write_text(json.dumps(result,indent=2))
print(result['holdout'])
