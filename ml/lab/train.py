"""Offline experiments only. No downloaded code or user data. Validation selects one final model."""
import argparse,os,sys
os.environ.update(HF_HUB_OFFLINE='1',HF_HUB_DISABLE_TELEMETRY='1',TRANSFORMERS_OFFLINE='1',TOKENIZERS_PARALLELISM='false')
import csv,json,hashlib,random,re,unicodedata,time,resource,collections
from pathlib import Path
import numpy as np, torch
from transformers import AutoTokenizer,AutoModelForSequenceClassification
from sklearn.metrics import confusion_matrix,f1_score,brier_score_loss
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer
torch.set_num_threads(3)
def clean(x):
 x=unicodedata.normalize('NFKC',x)
 x=re.sub(r'(?i)https?://\S+|www\.\S+|\S+@\S+|\b\w+[.](?:in|com|org|net|xyz)\S*',' link ',x)
 x=re.sub(r'\d+(?:[ -]\d+)*',' number ',x)
 return ' '.join(x.split())
def prepare(path):
 assert hashlib.sha256(path.read_bytes()).hexdigest()=='45bde5f156a1a42698bab209e32bcd41b3639013d772f644cc3208ed39fb61e2'
 rows=[]
 for r in csv.DictReader(path.open(encoding='utf-8-sig')):
    if r['language'] not in ('en','hi','ta_en','hinglish'):continue
    text=clean(r['text'])
    assert r['label'] in ('safe','scam') and 0<len(text)<=900
    split='test' if r['generator'].startswith('groq/') else {'job_offer':'val','lottery':'cal'}.get(r['topic'],'train')
    rows.append((text,int(r['label']=='scam'),r['language'],split,r['topic'],r['audit_action']))
 # Drop all members of exact/near-duplicate clusters. No labels used for filtering.
 a=TfidfVectorizer(analyzer='char',ngram_range=(3,4),binary=True,use_idf=False).fit_transform([r[0] for r in rows])
 sim=(a@a.T).toarray()
 np.fill_diagonal(sim,0)
 data={s:[r for i,r in enumerate(rows) if r[3]==s and sim[i].max()<.85] for s in ['train','cal','val','test']}
 return data
def metrics(rows,p):
 y=np.array([r[1] for r in rows])
 def summarize(y,p):
    tn,fp,fn,tp=map(int,confusion_matrix(y,p>=.5,labels=[0,1]).ravel())
    return dict(matrix=[[tn,fp],[fn,tp]],n=len(y),precision=tp/(tp+fp) if tp+fp else None,recall=tp/(tp+fn) if tp+fn else None,fpr=fp/(tn+fp) if tn+fp else None,macro_f1=float(f1_score(y,p>=.5,labels=[0,1],average='macro',zero_division=0)),brier=float(brier_score_loss(y,p, pos_label=1)))
 out=summarize(y,p)
 for idx,k in [(2,'language'),(4,'topic')]:
    out[k]={}
    for name in sorted({r[idx] for r in rows}):
        mask=np.array([r[idx]==name for r in rows])
        out[k][name]=summarize(y[mask],p[mask])
 return out
def main():
 ap=argparse.ArgumentParser()
 ap.add_argument('root',type=Path)
 ap.add_argument('name',choices=['mini','distil','multi'])
 ap.add_argument('--final',action='store_true')
 ap.add_argument('--epochs',type=int,default=3)
 args=ap.parse_args()
 root=args.root
 path=root/(args.name+'-data')
 out=root/(args.name+'-run')
 out.mkdir(exist_ok=True)
 seed=47
 torch.manual_seed(seed)
 device='cuda' if torch.cuda.is_available() else 'cpu'
 start=time.perf_counter()
 d=prepare(root/'ind-data/synthetic_audited.csv')
 print('split',[(s,len(rows)) for s,rows in d.items()],flush=True)
 tok=AutoTokenizer.from_pretrained(path,local_files_only=True)
 model=AutoModelForSequenceClassification.from_pretrained(path,use_safetensors=True,local_files_only=True).to(device)
 for p in model.base_model.parameters():p.requires_grad=False
 base=model.base_model
 layers=base.transformer.layer if hasattr(base,'transformer') else base.encoder.layer
 for p in layers[-1].parameters():p.requires_grad=True
 opt=torch.optim.AdamW([{'params':[p for n,p in model.named_parameters() if p.requires_grad and n.startswith(model.base_model_prefix+'.')],'lr':4e-5},{'params':[p for n,p in model.named_parameters() if p.requires_grad and not n.startswith(model.base_model_prefix+'.')],'lr':4e-4}])
 def encode(rows):
    return tok([r[0] for r in rows],return_tensors='pt',max_length=96,truncation=True,padding=True,return_token_type_ids=False).to(device)
 @torch.no_grad()
 def logits(rows):
    model.eval()
    return torch.cat([model(**encode(rows[i:i+16])).logits for i in range(0,len(rows),16)]).cpu().numpy()
 def gap(rows):
    x=logits(rows)
    return (x[:,1]-x[:,0]).reshape(-1,1)
 def save(obj,dest):
    temp=dest.with_suffix('.tmp')
    torch.save(obj,temp)
    os.replace(temp,dest)
 state=out/'resume.pt'
 if args.final:
    selected=json.loads((root/'selection.json').read_text())
    assert selected['name']==args.name and not (root/'external.json').exists()
    snapshot=torch.load(out/'best.pt',weights_only=True,map_location=device)
    model.load_state_dict(snapshot['params'],strict=False)
    p=1/(1+np.exp(-np.clip(gap(d['test']).ravel()*snapshot['scale']+snapshot['bias'],-60,60)))
    report=metrics(d['test'],p)
    (root/'external.json').write_text(json.dumps(report,indent=2))
    print(report['matrix'])
    return
 history=[]
 best=-1
 if state.exists():
    res=torch.load(state,weights_only=True,map_location=device)
    model.load_state_dict(res['params'],strict=False)
    opt.load_state_dict(res['optimizer'])
    history=res['history']
    best=res['best']
 for epoch in range(len(history),args.epochs):
    torch.manual_seed(seed+epoch)
    rows=d['train'].copy()
    random.Random(seed+epoch).shuffle(rows)
    model.train()
    losses=[]
    for i in range(0,len(rows),16):
        batch=rows[i:i+16]
        opt.zero_grad()
        loss=model(**encode(batch),labels=torch.tensor([r[1] for r in batch],device=device)).loss
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(),1.)
        opt.step()
        losses.append(loss.item())
    cal=LogisticRegression(random_state=seed).fit(gap(d['cal']),[r[1] for r in d['cal']])
    score=metrics(d['val'],cal.predict_proba(gap(d['val']))[:,1])
    history.append(dict(loss=float(np.mean(losses)),validation=score))
    print(args.name,epoch+1,history[-1]['loss'],score['macro_f1'],flush=True)
    params={n:p.detach().cpu() for n,p in model.named_parameters() if p.requires_grad}
    if score['macro_f1']>best:
        best=score['macro_f1']
        save(dict(params=params,epoch=epoch+1,scale=float(cal.coef_[0,0]),bias=float(cal.intercept_[0])),out/'best.pt')
    save(dict(params=params,optimizer=opt.state_dict(),history=history,best=best),state)
 snapshot=torch.load(out/'best.pt',map_location=device,weights_only=True)
 model.load_state_dict(snapshot['params'],strict=False)
 times=[]
 for row in d['val'][:31]:
    t=time.perf_counter()
    logits([row])
    times.append((time.perf_counter()-t)*1000)
 report=dict(name=args.name,device=device,epochs=history,selected_epoch=snapshot['epoch'],best_val=best,split={k:len(v) for k,v in d.items()},trainable=sum(p.numel() for p in model.parameters() if p.requires_grad),total=sum(p.numel() for p in model.parameters()),model_bytes=(path/'model.safetensors').stat().st_size,peak_process_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,warm_ms=np.percentile(times[1:],[50,95]).tolist(),elapsed_seconds=time.perf_counter()-start)
 (out/'report.json').write_text(json.dumps(report,indent=2))
if __name__=='__main__':main()
