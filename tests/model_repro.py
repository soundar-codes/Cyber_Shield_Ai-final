"""Compare the synthetic pilot to committed artifacts without modifying them."""
from pathlib import Path
import hashlib
import json
import math
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
model_path = root / 'apps/browser-extension/model.js'
golden_path = root / 'tests/golden.json'
original = {p: p.read_bytes() for p in (model_path, golden_path)}
# Much tighter than the existing JS parity tolerance (1e-10).
tolerance = 1e-12

def model(path):
    return json.loads(path.read_text().removeprefix('export default '))

def compare(a, b):
    assert math.isfinite(a) and math.isfinite(b)
    delta = abs(a - b)
    assert delta <= tolerance, (a, b, delta)
    return delta

with tempfile.TemporaryDirectory(prefix='cs-model-repro-') as tmp:
    out = Path(tmp)
    subprocess.run([sys.executable, str(root/'ml/pilot.py'),
                    '--output-dir', str(out)], check=True, cwd=root)
    a, b = model(model_path), model(out/'model.js')
    assert a.keys() == b.keys() and a['version'] == b['version']
    assert a['weights'].keys() == b['weights'].keys()
    max_delta = max(compare(a['bias'], b['bias']),
                    *(compare(a['weights'][k], b['weights'][k]) for k in a['weights']))
    old = json.loads(golden_path.read_text())
    new = json.loads((out/'golden.json').read_text())
    assert len(old) == len(new)
    assert [v[0] for v in old] == [v[0] for v in new]
    margin_delta = max(compare(x[1], y[1]) for x, y in zip(old, new))
    assert all((x[1] > 0) == (y[1] > 0) for x,y in zip(old,new))

for p, data in original.items():
    assert p.read_bytes() == data, f'Tracked artifact unexpectedly changed: {p}'
print(f'Reproduction passed: max weight/bias delta {max_delta:.3g}, '
      f'max margin delta {margin_delta:.3g}; committed files unchanged.')
print('Committed model SHA-256:', hashlib.sha256(original[model_path]).hexdigest())
