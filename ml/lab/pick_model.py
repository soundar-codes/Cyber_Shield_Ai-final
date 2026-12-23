from pathlib import Path
import sys,json
root=Path(sys.argv[1])
reports=[json.loads((root/(m+'-run/report.json')).read_text()) for m in ['mini','distil','multi']]
winner=min(reports,key=lambda r:(-r['best_val'],r['warm_ms'][1],r['peak_process_kib'],r['model_bytes']))
with (root/'selection.json').open('x') as f:json.dump({'name':winner['name'],'epoch':winner['selected_epoch']},f)
print(winner['name'])
