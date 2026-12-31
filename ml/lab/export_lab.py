"""Research export into private scratch only, no client integration."""
from train import *
from onnxruntime.quantization import quantize_dynamic,QuantType
import onnxruntime as ort
root=Path(sys.argv[1])
name=json.loads((root/'selection.json').read_text())['name']
if '--compact' in sys.argv:name='mini'
src=root/(name+'-data')
state=torch.load(root/(name+'-run/best.pt'),map_location='cpu',weights_only=True)
base=AutoModelForSequenceClassification.from_pretrained(src,local_files_only=True,use_safetensors=True,attn_implementation='eager')
rest=base.load_state_dict(state['params'],strict=False)
assert not rest.unexpected_keys and not any('classifier' in n for n in rest.missing_keys)
tok=AutoTokenizer.from_pretrained(src,local_files_only=True)
out=root/('compact' if '--compact' in sys.argv else 'research')
out.mkdir(exist_ok=True)
tok.save_pretrained(out)
class Graph(torch.nn.Module):
 def __init__(self):
    super().__init__()
    self.base=base
 def forward(self,input_ids,attention_mask):
    y=self.base(input_ids=input_ids,attention_mask=attention_mask).logits
    return torch.sigmoid((y[:,1]-y[:,0])*state['scale']+state['bias'])
g=Graph().eval()
texts=['Your payment was received','Share the verification code','कोड किसी को न दें','உங்கள் பதிவு முடிந்தது','OTP mat bhejo','OTP share pannatheenga','Call 123456 now','status '*130]
def enc(t):return tok(clean(t),truncation=True,max_length=96,return_tensors='pt',return_token_type_ids=False)
x=enc(texts[0])
axes={k:{0:'batch',1:'sequence'} for k in x}
torch.onnx.export(g,tuple(x[k] for k in ['input_ids','attention_mask']),str(out/'fp.onnx'),input_names=['input_ids','attention_mask'],output_names=['score'],dynamic_axes={**axes,'score':{0:'batch'}},opset_version=17,dynamo=False)
quantize_dynamic(str(out/'fp.onnx'),str(out/'int8.onnx'),weight_type=QuantType.QInt8,op_types_to_quantize=['MatMul','Gather'])
result=[]
for text in texts:
 inputs=enc(text)
 result.append(dict(text=text,clean=clean(text),ids=inputs.input_ids.tolist()[0],fp=float(g(**inputs).detach().item())))
for precision in ['fp','int8']:
 opt=ort.SessionOptions()
 opt.intra_op_num_threads=2
 sess=ort.InferenceSession(str(out/(precision+'.onnx')),sess_options=opt,providers=['CPUExecutionProvider'])
 for r in result:
    score=float(sess.run(None,{k:v.numpy() for k,v in enc(r['text']).items()})[0][0])
    assert abs(score-r['fp'])<(.0001 if precision=='fp' else .15)
    r[precision+'_ort']=score
 del sess
(out/'vectors.json').write_text(json.dumps(result))
print('Max quantization delta',max(abs(r['int8_ort']-r['fp']) for r in result))
