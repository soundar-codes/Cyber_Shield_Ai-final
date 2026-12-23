"""Development only. Original synthetic examples. No input files or network."""
from pathlib import Path
import json, hashlib, re
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression

routine = """your code expires shortly
keep this pin private
never disclose a password
do not send your code
never share credentials by phone
do not give anyone your pin
we never request money
this payment was processed
your payment receipt is ready
transaction complete
your appointment is confirmed
the delivery is on schedule
application received
interview schedule attached
training is free
report calls asking for passwords
the bank will never ask for codes
your order has shipped
payment credited today
otp generated successfully""".splitlines()
risk = """send the otp to this agent
give me the password now
share your login code here
read out the pin now
forward the verification code
send me the cvv
reply with your card pin
provide your password immediately
pay the processing fee first
transfer money immediately to avoid detention
pay now or police will arrest you
send funds now to unlock the prize
wire cash today in secret
buy gift cards and send codes
pay the upfront fee for employment
install remote access software immediately
send the deposit to release funds
pay a fee before your interview
transfer funds to a safe account now
share the otp immediately""".splitlines()
assert len(set(routine+risk))==40
vec=CountVectorizer(binary=True,token_pattern=r'[a-z]+',ngram_range=(1,2))
x=vec.fit_transform(routine+risk)
clf=LogisticRegression(random_state=42,solver='liblinear').fit(x,[0]*20+[1]*20)
model=dict(version=1,bias=clf.intercept_[0],weights=dict(zip(vec.get_feature_names_out(),clf.coef_[0])))
out=Path('apps/browser-extension/model.js')
out.write_text('export default '+json.dumps(model,sort_keys=True,indent=2)+'\n')
golden=['send me the pin','never share this code','123', 'TRANSFER money now','pay pay pay','do not share','send—cash']
Path('tests/golden.json').write_text(json.dumps(list(zip(golden,clf.decision_function(vec.transform(golden)).tolist())),indent=2)+'\n')
print(out.stat().st_size,hashlib.sha256(out.read_bytes()).hexdigest())
