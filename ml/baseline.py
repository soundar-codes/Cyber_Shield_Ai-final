"""Run from repo root. No downloads or model deserialization."""
import ast, hashlib, json, pickle, platform, resource, subprocess, time
from pathlib import Path
from collections import Counter
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

data = Path('tests/cases.tsv').read_bytes()
truth, ids, examples = zip(*(row.split('\t') for row in data.decode().splitlines()))
labels = ['safe','suspicious','scam','uncertain']
report = json.loads(subprocess.check_output(['node','tests/legacy.mjs']))
report.update(python=platform.python_version(), machine=platform.machine(),
              node=subprocess.check_output(['node','-v'],text=True).strip(),
              fixtures=hashlib.sha256(data).hexdigest())
# Read authored literal lists only, never run backend scripts.
source = subprocess.check_output(['git','show','f100e5392eb3af82350801c909f4b43307f3dc90:backend/train_enhanced_model.py'])
func = next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='create_enhanced_training_data')
train, y = [], []
for label in labels[:3]:
    values = next(ast.literal_eval(n.value) for n in func.body if isinstance(n,ast.Assign) and n.targets[0].id==label+'_examples')
    train.extend(values)
    y.extend([label]*len(values))
norm = lambda s:' '.join(s.casefold().split())
assert not set(map(norm,train)).intersection(map(norm,examples))
report.update(training=Counter(y),train_source=hashlib.sha256(source).hexdigest(),
              duplicates=len(train)-len(set(map(norm,train))))
vec=TfidfVectorizer(max_features=2000,ngram_range=(1,3),stop_words='english',max_df=.9,sublinear_tf=True)
model=RandomForestClassifier(n_estimators=200,max_depth=15,random_state=42,n_jobs=1,class_weight='balanced')
model.fit(vec.fit_transform(train),[labels.index(item) for item in y])
times=[]
pred=[]
for text in examples*5:
    start=time.perf_counter()
    p=model.predict_proba(vec.transform([text]))[0]
    times.append(1000*(time.perf_counter()-start))
    pred.append(labels[p.argmax()] if sum(p[1:])>=.6 else 'safe')
report['forest_alert']=dict(pred=pred[:len(truth)],ms=np.percentile(times,[50,95,99]).tolist(),
                            serializedBytes=len(pickle.dumps((model,vec),protocol=5)))
report['pythonPeakKiB']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
for name in ('instant','fallback','forest_alert'):
    rec=report[name]
    got=rec.pop('pred')
    rec['confusion']=confusion_matrix(truth,got,labels=labels).tolist()
    rec['metrics']=classification_report(truth,got,labels=labels,output_dict=True,zero_division=0)
    rec['benignAlerts']=[i for i,t,g in zip(ids,truth,got) if t=='safe' and g!='safe']
    rec['missedScams']=[i for i,t,g in zip(ids,truth,got) if t=='scam' and g=='safe']
    rec['errors']=[[i,t,g] for i,t,g in zip(ids,truth,got) if t!=g]
    rec['fpr']=len(rec['benignAlerts'])/truth.count('safe')
    rec['warningRecall']=1-len(rec['missedScams'])/truth.count('scam')
    print(name,rec['confusion'],rec['ms'],rec['fpr'],rec['warningRecall'])
Path('docs/baseline.json').write_text(json.dumps(report,indent=2)+'\n')
