"""Paired development ablation. Never follow a URL or export a hostname."""
import sys,re,collections,hashlib,json,math
from pathlib import Path
import numpy as np
import pyarrow.parquet as pq
from scipy.sparse import hstack,csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix,f1_score
from acquire import manifest,digest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from domain_data import urlsplit,psl,ctx,load
root=Path(sys.argv[1])
def verified(name):
 p=root/name
 if digest(p)!=manifest[name]['sha256']:raise ValueError('digest')
 return p
def template(d):return re.sub('[0-9]+','#',d)
def parse(u):
 try:
    if len(u)>4096 or re.search(r'[\s\\]',u):return
    q=urlsplit(u)
    h=(q.hostname or '').encode('idna').decode()
    if q.scheme not in ('http','https') or not re.fullmatch(r'[a-z0-9.-]{1,253}',h):return
    k=psl.psl_registrable_domain(ctx,h.encode())
    if not k:return
    k=k.decode()
    # Approximate mixed-script evidence, deliberately no brand allow/deny decision.
    unicode_host=h.encode().decode('idna')
    mixed=any(re.search('[a-z]',l) and re.search('[^\\x00-\\x7f]',l) for l in unicode_host.split('.'))
    path=q.path
    return template(k),[len(h),len(k),h.count('-'),h.count('.')-k.count('.'),int('xn--' in h),int(mixed),int(q.username is not None),len(path),path.count('/'),path.count('%'),len(q.query),q.query.count('='),int(bool(re.search(r'login|verify|signin|account|password',path,re.I)))]
 except (ValueError,UnicodeError):return
def main():
 _,known=load(verified('phi.csv'))
 excluded={template(k.decode()) for k in known}
 for u in pq.read_table(verified('old'),columns=['url'])['url'].to_pylist():
    p=parse(u)
    if p:excluded.add(p[0])
 groups={}
 for name in ['pi']+['train-%03d.parquet'%i for i in range(5)]:
    field='status' if name=='pi' else 'label'
    for row in pq.read_table(verified(name),columns=['url',field]).to_pylist():
        p=parse(row['url'])
        if not p or p[0] in excluded:continue
        key,features=p
        labels,_,_=groups.setdefault(key,(set(),features,'pi' if name=='pi' else 'pp'))
        labels.add({'phishing':1,'phish':1,'benign':0,'legitimate':0}[row[field]])
 rows=[(k,next(iter(v)),f,s,int.from_bytes(hashlib.sha256(k.encode()).digest()[:4],'big')%10) for k,(v,f,s) in groups.items() if len(v)==1]
 keys,y,f,s,b=map(np.array,zip(*rows))
 train,cal,val=b<8,b==8,b==9
 vect=TfidfVectorizer(analyzer='char',ngram_range=(2,5),min_df=3).fit(keys[train])
 chars=vect.transform(keys)
 extra=StandardScaler().fit(f[train]).transform(f).clip(-5,5)
 result={'sizes':[int(t.sum()) for t in [train,cal,val]]}
 for tag,x in [('domain',chars),('hybrid',hstack([chars,extra]).tocsr())]:
    model=LogisticRegression(max_iter=500,class_weight='balanced').fit(x[train],y[train])
    z=model.decision_function(x).reshape(-1,1)
    scaler=LogisticRegression().fit(z[cal],y[cal])
    pred=scaler.predict(z)
    result[tag]={}
    for name,mask in [('all',val),('pi',val&(s=='pi')),('pp',val&(s=='pp'))]:
        a,c,d,e=map(int,confusion_matrix(y[mask],pred[mask]).ravel())
        result[tag][name]=dict(matrix=[[a,c],[d,e]],precision=e/(e+c),recall=e/(e+d),fpr=c/(a+c),macro_f1=float(f1_score(y[mask],pred[mask],average='macro')))
 with (root/'paired-url.json').open('x') as f:json.dump(result,f,indent=2)
if __name__=='__main__':main()
