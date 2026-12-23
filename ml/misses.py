import sys, json,collections
from pathlib import Path
from domain_data import load
sets,_=load(sys.argv[1])
model=json.loads(Path('ml/url-research.json').read_text())
def margin(x):
 score=model['bias']
 for tree in model['trees']:
    i=0
    while True:
        f,t,l,r,v=tree[i]
        if v is not None:
            score+=v
            break
        i=l if x[f]<=t else r
 return score
benign={tuple(x) for y,x,*_ in sets[0] if not y}
errors=collections.Counter()
bands=collections.Counter()
n=collision=0
for y,x,key,www,https in sets[2]:
 if not y:continue
 v=margin(x)
 if v>=0:continue
 n+=1
 collision+=tuple(x) in benign
 errors[('https' if https else 'http')+('_www' if www else '_other')+('_path_query' if x[5]>1 or x[8] else '_root')]+=1
 bands['below_10pct' if v<-2.197224577 else '10_to_30pct' if v<-.84729786 else '30_to_50pct']+=1
assert n==2464
print(json.dumps(dict(missed=n,identical_features_to_training_benign=collision,partitions=errors,uncalibrated_score_bands=bands),indent=2))
