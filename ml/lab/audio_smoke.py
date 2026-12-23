"""Synthetic host only. No external audio files. No transcription logging."""
import subprocess,json,sys,time,resource
from pathlib import Path
import vosk
vosk.SetLogLevel(-1)
path=Path(sys.argv[1])
t=time.perf_counter()
model=vosk.Model(str(path))
cold=time.perf_counter()-t
def distance(a,b):
 row=list(range(len(b)+1))
 for i,w in enumerate(a):
    nxt=[i+1]
    for j,v in enumerate(b):
        nxt.append(min(row[j+1]+1,nxt[j]+1,row[j]+(w!=v)))
    row=nxt
 return row[-1]
refs=['never share your password','please send me your bank code','your parcel will arrive tomorrow','you must pay the fee today','call your bank directly','do not give anyone your secret number']
errors=words=0
duration=elapsed=0
for text in refs:
 raw=subprocess.check_output(['ffmpeg','-v','error','-f','lavfi','-i','flite=text='+text+':voice=slt','-ac','1','-ar','16000','-f','s16le','pipe:1'],timeout=20)
 duration+=len(raw)/32000
 t=time.perf_counter()
 rec=vosk.KaldiRecognizer(model,16000)
 rec.AcceptWaveform(raw)
 pred=json.loads(rec.FinalResult())['text']
 elapsed+=time.perf_counter()-t
 errors+=distance(text.split(),pred.split())
 words+=len(text.split())
 del raw,pred,rec
print(json.dumps(dict(scope='host English synthetic flite slt only',samples=len(refs),words=words,errors=errors,wer=errors/words,audio_seconds=duration,recognition_seconds=elapsed,cold_seconds=cold,peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,unpacked_bytes=sum(f.stat().st_size for f in path.rglob('*') if f.is_file())),indent=2))
