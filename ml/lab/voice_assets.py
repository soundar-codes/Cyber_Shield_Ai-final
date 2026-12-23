"""Extract only pinned public model files to a generated, ignored Android assets folder."""
from pathlib import Path
import hashlib,zipfile,sys,shutil
src=Path(sys.argv[1])
if hashlib.sha256(src.read_bytes()).hexdigest()!='20663dcac4d5cb783a579c54d98339344a688e4ec6e1b4a4b059fd1235454cc7':raise SystemExit('Unexpected Vosk archive')
root=Path('apps/android/app/src/main/assets')
with zipfile.ZipFile(src) as z:
 for name in z.namelist():
    file=Path(name)
    if name.endswith('/'):continue
    if file.parts[0]!='vosk-model-small-en-in-0.4' or '..' in file.parts:raise ValueError()
    target=root/'voice04'/file.relative_to(file.parts[0])
    target.parent.mkdir(exist_ok=True,parents=True)
    with z.open(name) as a,target.open('wb') as b:shutil.copyfileobj(a,b)
shutil.copyfile('docs/VOSK-NOTICE.md',root/'NOTICE.txt')
shutil.copyfile('docs/Apache-2.0.txt',root/'LICENSE.txt')
