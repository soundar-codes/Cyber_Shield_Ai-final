"""Development only. No use of retired labels for fitting or scoring."""
from train import *
from transformers import AutoModel
from scipy.sparse import hstack,csr_matrix
from sklearn.preprocessing import normalize
from sklearn.model_selection import StratifiedKFold,cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.linear_model import LogisticRegression as LR
root=Path(sys.argv[1])
out=root/'development.json'
if out.exists():raise SystemExit('Use saved development results')
data=prepare(root/'ind-data/synthetic_audited.csv')
del data['test']
rows=sum([data[k] for k in ['train','cal','val']],[])
texts=[r[0] for r in rows]
n=len(data['train']); m=n+len(data['cal'])
y=np.array([r[1] for r in rows])
def char():return TfidfVectorizer(analyzer='char_wb',ngram_range=(3,5),sublinear_tf=True,min_df=2)
def classify(c=1):return LR(C=c,class_weight='balanced',max_iter=500)
cv=StratifiedKFold(5,shuffle=True,random_state=47)
risk=cross_val_predict(make_pipeline(char(),classify()),texts[:n],y[:n],cv=cv,method='predict_proba')[:,1]
hard=(risk>=.5)&(y[:n]==0)
tokens=AutoTokenizer.from_pretrained(root/'multi-data',local_files_only=True)
encoder=AutoModel.from_pretrained(root/'multi-data',local_files_only=True,use_safetensors=True).eval()
emb=[]
with torch.inference_mode():
 for i in range(0,len(texts),16):
    batch=tokens(texts[i:i+16],padding=True,truncation=True,max_length=96,return_tensors='pt')
    mask=batch.attention_mask.unsqueeze(-1)
    emb.extend(((encoder(**batch).last_hidden_state*mask).sum(1)/mask.sum(1)).numpy())
sem=normalize(np.array(emb))
# Quarantine validation or calibration paraphrases of earlier partitions.
keep=np.ones(len(rows),dtype=bool)
for start,end in [(n,m),(m,len(rows))]:
 keep[start:end]=(sem[start:end]@sem[:start].T).max(1)<.92
cal=np.arange(n,m)[keep[n:m]]
val=np.arange(m,len(rows))[keep[m:]]
report=dict(hard_negatives=int(hard.sum()),semantic_exclusions=int((~keep).sum()),calibration=len(cal),validation=len(val),runs={})
vec=char().fit(texts[:n])
chars=vec.transform(texts)
for name,x in [('char',chars),('semantic',csr_matrix(sem)),('hybrid',hstack([chars,sem]).tocsr())]:
 for weight in [1,2]:
    model=classify(4).fit(x[:n],y[:n],sample_weight=np.where(hard,weight,1))
    margin=model.decision_function(x).reshape(-1,1)
    scaler=LR().fit(margin[cal],y[cal])
    p=scaler.predict_proba(margin[val])[:,1]
    score=metrics([rows[i] for i in val],p)
    score['uncertain_0.35_to_0.65']=int((abs(p-.5)<.15).sum())
    tag=name+str(weight)
    report['runs'][tag]=score
    print(tag,score['matrix'],score['macro_f1'])
    np.savez_compressed(root/(tag+'.npz'),coef=model.coef_,intercept=model.intercept_,scale=scaler.coef_,bias=scaler.intercept_,idf=vec.idf_,terms=vec.get_feature_names_out().astype(str))
out.write_text(json.dumps(report,indent=2))
