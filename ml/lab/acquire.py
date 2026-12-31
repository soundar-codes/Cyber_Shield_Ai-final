"""Pinned public files only. Do not use a synced or source-controlled folder."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
manifest=json.loads(Path(__file__).with_name('sources.json').read_text())
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def acquire(root,mode):
 os.umask(0o077)
 for name,item in manifest.items():
    group='speech' if name=='voice.zip' else 'text' if '-data/' in name else 'urls'
    if group!=mode: continue
    path=root/name
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not path.exists():
        part=path.with_suffix(path.suffix+'.part')
        subprocess.run(['curl','--proto','=https','--proto-redir','=https','--fail','--silent','--show-error','--location','--retry','2','--max-time','900','--max-filesize','550000000',item['url'],'-o',str(part)],check=True)
        if digest(part)!=item['sha256']:raise ValueError('Digest mismatch '+name)
        part.replace(path)
    if digest(path)!=item['sha256']:raise ValueError('Digest mismatch '+name)
    print('Verified',name)
if __name__=='__main__':
 ap=argparse.ArgumentParser()
 ap.add_argument('root',type=Path)
 ap.add_argument('mode',choices=['text','urls','speech'])
 args=ap.parse_args()
 acquire(args.root,args.mode)
