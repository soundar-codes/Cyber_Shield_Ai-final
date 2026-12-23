import sys
sys.path.insert(0,'ml/lab')
from intake import validate
rows=[]
for i,s in enumerate(['train','cal','val','test']):
 for k in ['routine','fraud']:
    rows.append(dict(channel='sms',license='fixture',source=s,source_sha256=str(i)*64,campaign=s,template=s,semantic_cluster=s,domain_group='absent',locale='en',split=s,reviewed=True,rights_verified=True,language_verified=True,text=s+' '+k,label=k))
assert validate(rows+rows[:1])['unique']==8
for field,v in [('source','train'),('campaign','train'),('template','train'),('semantic_cluster','train'),('source_sha256','0'*64),('text','train routine'),('text','test routine'),('text','a@b.invalid'),('reviewed',False),('locale','ta'),('label','spam')]:
 try:validate(rows[:-1]+[{**rows[-1],field:v}])
 except ValueError:continue
 raise AssertionError(field)
print('Intake deduplication and 11 quarantine cases passed')
