"""Build a self-contained lab notebook using the same code as the command-line experiments."""
import nbformat as nb
from pathlib import Path
import json
here=Path(__file__).parent
n=nb.v4.new_notebook(metadata={'kernelspec':{'display_name':'Python 3','language':'python','name':'python3'}})
def md(s):n.cells.append(nb.v4.new_markdown_cell(s))
def code(s):
 compile(s,'cell','exec')
 n.cells.append(nb.v4.new_code_cell(s))
md("""# CyberShield • offline transformer lab
This is a reproduction and development notebook. Do not upload real user data. CPU is supported. Use a fresh Python 3.12 Colab runtime with internet for setup and public assets only. Set CS_WORK to an authorized persistent directory before starting if you need to resume after runtime deletion. Each checkpoint resumes at the next epoch. Only load your own checkpoints. Never use this notebook for production inference.

Synthetic Indian SMS examples by Ridham115, CC BY 4.0, [source, project and limitations](https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited). Provider terms apply. Weak labels, no personal messages. The held-out generator results are already known. Default behavior shows the recorded evaluation without scoring it again. The controlled evaluation step is for a locked reproduction only. No claim of representative independent real-world validation. See the optional independent corpus gate at the end.""")
code("""from pathlib import Path
import os,sys,subprocess,json,shutil
root=Path(os.getenv('CS_WORK','./cs-experiment')).resolve()
root.mkdir(parents=True,exist_ok=True)
scripts=root/'scripts'
scripts.mkdir(exist_ok=True)
def run(*args,**kw):return subprocess.run([str(x) for x in args],check=True,**kw)
py=sys.executable
run(py,'-m','pip','install','-q','transformers==4.57.3','torch==2.8.0','safetensors==0.8.0','scikit-learn==1.8.0','onnx==1.24.0','onnxruntime==1.32.0','playwright==1.62.0','psutil==7.2.2','matplotlib')
run(py,'-m','playwright','install','--with-deps','chromium')
web=root/'web'
web.mkdir(exist_ok=True)
run('npm','install','--ignore-scripts','--no-audit','--no-fund','onnxruntime-web@1.22.0','@huggingface/transformers@3.7.2',cwd=web)""")
for group,files in [
 ('Pinned sources and integrity checks',['sources.json','acquire.py']),
 ('Redaction, near-duplicate checks, generator isolation, tokenization, three training epochs, epoch recovery and logistic calibration',['train.py','pick_model.py','compare_text.py']),
 ('Research export, quantization and browser comparison',['export_lab.py','bench.mjs','browser_lab.py'])]:
 md('## '+group)
 for file in files:
    s=(here/file).read_text()
    if file.endswith('.py'):compile(s,file,'exec')
    if "'''" in s:raise ValueError(file)
    code("(scripts/"+repr(file)+").write_text(r'''"+s+"''')")
md("""## Run the experiment
Only public, pinned inputs are downloaded. NFKC normalization and replacement of links and digit runs are minimization measures. They cannot guarantee anonymization. Do not substitute private data. A generator and topic are proxies for source and campaign. Real campaign IDs are absent. The three training candidates are MiniLM L6, DistilBERT uncased and multilingual MiniLM L12. CPU timing depends on the machine. No validation tuning against the held-out generator.""")
code("""run(py,scripts/'acquire.py',root,'text')
epochs=3
for name in ['mini','distil','multi']:
    report=root/(name+'-run/report.json')
    if not report.exists():run(py,scripts/'train.py',root,name,'--epochs',epochs)
    r=json.loads(report.read_text())
    print(name,r['split'],r['best_val'],r['warm_ms'],r['peak_process_kib'])
if not (root/'selection.json').exists():run(py,scripts/'pick_model.py',root)
winner=json.loads((root/'selection.json').read_text())['name']
print('Frozen candidate',winner)""")
md('## Development-only hard negatives and hybrid baselines')
code("""if not (root/'development.json').exists():
    run(py,scripts/'compare_text.py',root)
for name,r in json.loads((root/'development.json').read_text())['runs'].items():
    print(name,r['macro_f1'],r['matrix'])""")
md('## Generator holdout and per-language confusion matrices\nThe saved scores describe the checkpoint CPU run only. Rows are actual routine/risk and columns predicted. No Tamil or Tanglish holdout exists.')
code("""reproduce_locked_test=False
if reproduce_locked_test and not (root/'external.json').exists():
    run(py,scripts/'train.py',root,winner,'--final')
recorded="""+repr(json.loads((here.parent.parent/'docs/lab/external.json').read_text()))+"""
if (root/'external.json').exists():
    result=json.loads((root/'external.json').read_text())
    print('Reproduction only')
else:
    result=recorded
    print('Recorded DistilBERT result, not a score for this runtime')
from matplotlib import pyplot as plt
entries=[('all',result),*result['language'].items()]
fig,axes=plt.subplots(1,len(entries),figsize=(14,3))
for ax,(lang,r) in zip(axes,entries):
    ax.imshow(r['matrix'],cmap='Blues')
    ax.set_title(lang)
    for i,row in enumerate(r['matrix']):
        for j,v in enumerate(row):ax.text(j,i,str(v),ha='center',color='orange')
    print(lang,{k:r[k] for k in ['n','precision','recall','fpr','macro_f1','brier']})
plt.show()""")
md('## ONNX and WASM parity\nUses synthetic tokenizer probes and an isolated loopback server. Exit 2 indicates failed score parity. Do not integrate either graph. No remote model runtime.')
code("""run(py,scripts/'export_lab.py',root)
for precision in ['fp','int8']:
    p=subprocess.run([py,str(scripts/'browser_lab.py'),str(root),precision],capture_output=True,text=True)
    print(precision,p.stdout)
    if p.returncode==2:print('REJECTED: numerical mismatch')
    elif p.returncode:p.check_returncode()""")
md("""## Optional fresh independent corpus
Run locally only. Supply an externally reviewed public research JSONL with fields text, locale, label (0 or 1), reviewed (true), source, license and campaign, entirely separate from training generators. Check rights, release dates, near-duplicate clusters and PII manually before use. One invocation per dataset, no model tuning. An absent file produces no independent result.""")
code("""fresh=root/'independent.jsonl'
if not fresh.exists():print('Blocked pending an approved independent corpus')
elif (root/'independent-result.json').exists():print('Already consumed')
else:
    sys.path.insert(0,str(scripts))
    from train import clean,metrics,prepare
    from transformers import AutoTokenizer
    from sklearn.feature_extraction.text import TfidfVectorizer
    import onnxruntime as ort,numpy as np, re
    training=prepare(root/'ind-data/synthetic_audited.csv')
    ref=[x[0] for a in training.values() for x in a]
    rows=[]
    seen=set()
    for line in fresh.open():
        x=json.loads(line)
        assert x['reviewed'] is True and x['license'] and x['campaign'] and type(x['label']) is int and x['label'] in (0,1)
        assert not re.search('gemini|groq|gpt-oss|ridham',x['source'],re.I) and x['source']
        t=clean(x['text'])
        assert t and len(t)<=900 and t.casefold() not in seen
        seen.add(t.casefold())
        rows.append((t,x['label'],x['locale'],'test',x['campaign']))
    assert rows and len({r[1] for r in rows})==2
    vector=TfidfVectorizer(analyzer='char',ngram_range=(3,4),binary=True,use_idf=False)
    x=vector.fit_transform(ref+[r[0] for r in rows])
    for i in range(len(ref),x.shape[0]):
        assert (x[i]@x[:i].T).max()<.85
    tok=AutoTokenizer.from_pretrained(root/'research',local_files_only=True)
    engine=ort.InferenceSession(str(root/'research/fp.onnx'),providers=['CPUExecutionProvider'])
    scores=[float(engine.run(None,dict(tok(r[0],truncation=True,max_length=96,return_token_type_ids=False,return_tensors='np')))[0][0]) for r in rows]
    summary=metrics(rows,np.array(scores))
    summary.pop('topic')
    with (root/'independent-result.json').open('x') as f:json.dump(summary,f)
    print(summary)""")
nb.validate(n)
nb.write(n,here/'CyberShield-Lab.ipynb')
