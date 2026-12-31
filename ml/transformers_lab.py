"""Local-only optional research. No inference endpoints, model downloads or auto-publication.
Input is an independently reviewed JSONL of de-identified research text, never private messages.
"""
import argparse,os,json,random,unicodedata,hashlib,re
from pathlib import Path
os.environ.update(HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1',HF_HUB_DISABLE_TELEMETRY='1',WANDB_DISABLED='true')
def read(path):
    parts={'train':[],'validation':[]}
    seen=set()
    groups={}
    for line in path.open(encoding='utf8'):
        row=json.loads(line)
        if set(row)!={'text','label','locale','source','license','campaign','split','reviewed'}:raise ValueError('Invalid schema')
        if row['reviewed'] is not True or not all(isinstance(row[k],str) and row[k].strip() for k in ['source','license','campaign','text']):raise ValueError('Missing review')
        if row['locale'] not in ['en','ta','hi','tanglish','hinglish'] or row['label'] not in ['routine','risk']:raise ValueError('Bad label')
        text=unicodedata.normalize('NFKC',row['text']).strip()
        if len(text)>2048 or re.search(r'@|https?://|\d{5,}',text):raise ValueError('Needs further redaction')
        key=hashlib.sha256(' '.join(text.casefold().split()).encode()).digest()
        if key in seen:raise ValueError('Duplicate')
        seen.add(key)
        for g in ('campaign','source'):
            if groups.setdefault((g,row[g]),row['split'])!=row['split']:raise ValueError('Split leakage')
        parts[row['split']].append((text,int(row['label']=='risk'),row['locale']))
    if any(len({r[1] for r in rows})!=2 for rows in parts.values()):raise ValueError('Need both classes')
    return parts

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('data',type=Path)
    ap.add_argument('model',type=Path)
    ap.add_argument('output',type=Path)
    args=ap.parse_args()
    parts=read(args.data)
    if not args.model.is_dir() or args.output.exists():raise ValueError('Use a reviewed local model and new output path')
    import torch
    from transformers import AutoTokenizer,AutoModelForSequenceClassification
    from sklearn.metrics import confusion_matrix
    random.seed(42)
    torch.manual_seed(42)
    device='cuda' if torch.cuda.is_available() else 'cpu'
    tok=AutoTokenizer.from_pretrained(str(args.model),local_files_only=True,trust_remote_code=False)
    net=AutoModelForSequenceClassification.from_pretrained(str(args.model),num_labels=2,local_files_only=True,trust_remote_code=False,use_safetensors=True).to(device)
    opt=torch.optim.AdamW(net.parameters(),lr=2e-5)
    def batches(rows):
        for start in range(0,len(rows),8):
            subset=rows[start:start+8]
            encoded=tok([r[0] for r in subset],max_length=256,padding=True,truncation=True,return_tensors='pt').to(device)
            yield encoded,subset
    for epoch in range(2):
        net.train()
        random.shuffle(parts['train'])
        for batch,rows in batches(parts['train']):
            opt.zero_grad()
            loss=net(**batch,labels=torch.tensor([r[1] for r in rows],device=device)).loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(net.parameters(),1.)
            opt.step()
    net.eval()
    stats={}
    with torch.no_grad():
        for batch,rows in batches(parts['validation']):
            for row,p in zip(rows,net(**batch).logits.argmax(-1).tolist()):
                stats.setdefault(row[2],[]).append((row[1],p))
    args.output.mkdir(parents=True)
    net.save_pretrained(args.output,safe_serialization=True)
    tok.save_pretrained(args.output)
    print(json.dumps({k:confusion_matrix(*zip(*pairs),labels=[0,1]).tolist() for k,pairs in stats.items()}))
if __name__=='__main__':main()
