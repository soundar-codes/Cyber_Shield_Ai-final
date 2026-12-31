import csv,ctypes as c,hashlib,re,collections
from urllib.parse import urlsplit
from pathlib import Path
psl=c.CDLL('libpsl.so.5')
psl.psl_builtin.restype=c.c_void_p
psl.psl_registrable_domain.argtypes=[c.c_void_p,c.c_char_p]
psl.psl_registrable_domain.restype=c.c_char_p
ctx=psl.psl_builtin()
def load(file):
 file=Path(file)
 digest=hashlib.sha256(file.read_bytes()).hexdigest()
 if digest!='a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6': raise ValueError('review source change')
 groups={}
 counts=collections.Counter()
 with file.open(encoding='utf-8-sig',newline='') as f:
  for row in csv.reader(f):
     if row[-1]=='label': continue
     counts['rows']+=1
     try:
         s=row[1]
         if len(s)>2048 or not s.isascii() or re.search(r'[\s\\\x00-\x1f]',s): raise ValueError()
         u=urlsplit(s)
         h=u.hostname or ''
         if u.scheme not in ('http','https') or u.username!=None or u.port!=None or len(h)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',h): raise ValueError()
         key=psl.psl_registrable_domain(ctx,h.encode())
         if not key or row[-1] not in ('1','0'): raise ValueError()
     except ValueError:
         counts['excluded']+=1
         continue
     y=int(row[-1]=='0')
     features=[len(h),h.count('.'),h.count('-'),sum(i.isdigit() for i in h),max(map(len,h.split('.'))),len(u.path),u.path.count('/'),u.path.count('%'),len(u.query)]
     if key in groups:
         if groups[key] and groups[key][0]!=y: groups[key]=None
         continue
     groups[key]=(y,features,key.decode(),h.startswith("www."),u.scheme=="https")
 sets=[[],[],[]]
 for k,item in groups.items():
  if item is None:
     counts['conflicting_groups']+=1
     continue
  bucket=hashlib.sha256(k).digest()[0]%10
  sets[min(2,max(0,bucket-7))].append(item)
 return sets,set(groups)
