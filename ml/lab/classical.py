"""Fixed development comparison, no promotion or held-out generator evaluation."""
from train import prepare,metrics
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier,GradientBoostingClassifier
import sys,json,numpy as np
d=prepare(Path(sys.argv[1])/'ind-data/synthetic_audited.csv')
del d['test']
train,cal,val=(d[k] for k in ('train','cal','val'))
x=lambda rows:[r[0] for r in rows]
y=lambda rows:[r[1] for r in rows]
vec=TfidfVectorizer(analyzer='char_wb',ngram_range=(3,5),min_df=2,sublinear_tf=True).fit(x(train))
report={}
for name,m in [('svm',LinearSVC(random_state=47,class_weight='balanced')),('forest',RandomForestClassifier(n_estimators=150,class_weight='balanced',random_state=47)),('boost',GradientBoostingClassifier(n_estimators=80,random_state=47))]:
 m.fit(vec.transform(x(train)),y(train))
 def predict(rows):
    a=vec.transform(x(rows))
    return (m.decision_function(a) if hasattr(m,'decision_function') else m.predict_proba(a)[:,1]).reshape(-1,1)
 scaler=LogisticRegression().fit(predict(cal),y(cal))
 p=scaler.predict_proba(predict(val))[:,1]
 summary=metrics(val,p)
 summary.update(accuracy=float(np.mean((p>=.5)==y(val))),uncertain=int((abs(p-.5)<.15).sum()))
 report[name]=summary
print(json.dumps(report,indent=2))
