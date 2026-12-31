"""Local asset server, no user input. Research only. No model files in extension."""
import os,sys,threading,json,time,resource
from pathlib import Path
import psutil
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from playwright.sync_api import sync_playwright
lab=Path(sys.argv[1]).resolve()
out=lab/('compact' if '--compact' in sys.argv else 'research')
precision=sys.argv[2] if len(sys.argv)>2 else 'int8'
assert precision in ('fp','int8')
modules=lab/'web/node_modules'
files={'/'+n:out/n for n in [precision+'.onnx','vectors.json']}
for n in ['tokenizer.json','tokenizer_config.json']:files['/model/'+n]=out/n
files['/bench.mjs']=Path(__file__).with_name('bench.mjs')
files['/transformers.min.js']=modules/'@huggingface/transformers/dist/transformers.min.js'
for n in ['ort.wasm.min.mjs','ort-wasm-simd-threaded.mjs','ort-wasm-simd-threaded.wasm']:files['/'+n]=modules/'onnxruntime-web/dist'/n
requests=[]
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def do_GET(self):
    requests.append(self.path if self.path in files or self.path=='/' else 'unknown')
    if self.path=='/':body=b'<script type="module" src="/bench.mjs"></script>';mime='text/html'
    elif self.path in files:
        body=files[self.path].read_bytes()
        mime={'.json':'application/json','.wasm':'application/wasm','.onnx':'application/octet-stream'}.get(files[self.path].suffix,'text/javascript')
    else:return self.send_error(404)
    self.send_response(200)
    self.send_header('Content-Type',mime)
    self.send_header('Cache-Control','no-store')
    self.send_header('Content-Length',str(len(body)))
    self.end_headers()
    self.wfile.write(body)
with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server,sync_playwright() as pw:
 threading.Thread(target=server.serve_forever,daemon=True).start()
 origin='http://127.0.0.1:'+str(server.server_port)
 b=pw.chromium.launch(executable_path=os.getenv('SHELL_CHROME'),args=['--disable-background-networking'])
 ctx=b.new_context(service_workers='block')
 denied=[]
 def guard(r):
    if r.request.url.startswith(origin+'/') and r.request.method=='GET':return r.continue_()
    denied.append(True);r.abort()
 ctx.route('**/*',guard)
 page=ctx.new_page()
 page.on('pageerror',lambda e:print(str(e)[:100]))
 peak=[]
 done=threading.Event()
 def sample():
    parent=psutil.Process()
    while not done.is_set():
        rss=0
        for child in parent.children(recursive=True):
            try:rss+=child.memory_info().rss
            except psutil.Error:pass
        peak.append(rss)
        done.wait(.05)
 threading.Thread(target=sample,daemon=True).start()
 page.goto(origin)
 time.sleep(.35)
 baseline=peak[-1]
 peak.clear()
 page.evaluate('p=>window.setup(p)',precision)
 ctx.set_offline(True)
 n=len(requests)
 cdp=b.new_browser_cdp_session()
 def cpu():return sum(x['cpuTime'] for x in cdp.send('SystemInfo.getProcessInfo')['processInfo'])
 before=cpu()
 start=time.perf_counter()
 result=page.evaluate('()=>window.bench()')
 wall=time.perf_counter()-start
 result.update(cpuSeconds=cpu()-before,wallSeconds=wall,browser=b.version,bytes=files['/'+precision+'.onnx'].stat().st_size,network_after_load=len(requests)-n,unexpected=len(denied))
 result.update(precision=precision,parity=result["delta"]<.0001 and not result["flips"],baseline_bytes=baseline,incremental_sampled_rss=max(peak)-baseline)
 assert not denied and len(requests)==n and 'unknown' not in requests
 b.close()
 done.set()
 result['sampled_children_sum_rss_bytes']=max(peak,default=0) or None
 print(json.dumps(result,indent=2))
 if not result['parity']:sys.exit(2)
