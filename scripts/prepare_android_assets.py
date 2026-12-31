"""Export existing committed browser weights and reputation data, without retraining.

Never overwrite an existing differing asset. Voice-model files are not bundled
in Git and must be provisioned separately from a verified, licensed source.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'apps/browser-extension'


def payloads():
    source = (SOURCE / 'model-v2.js').read_text()
    def literal(prefix):
        matches = [line[len(prefix):-1] for line in source.splitlines()
                   if line.startswith(prefix) and line.endswith(';')]
        if len(matches) != 1:
            raise ValueError(f'Expected one JSON literal: {prefix}')
        return json.loads(matches[0])
    meta = literal('export const MODEL_V2_META = ')
    data = literal('const MODEL_V2_DATA = ')
    n = meta['vocabSize']
    if set(data) != {'vocab','idf','coef','intercept'}:
        raise ValueError('Unexpected model fields')
    if set(data['vocab'].values()) != set(range(n)) or len(data['vocab']) != n:
        raise ValueError('Invalid vocabulary mapping')
    if any(len(data[k]) != n for k in ('idf', 'coef')):
        raise ValueError('Invalid model array lengths')
    if not all(math.isfinite(v) for v in [data['intercept'], *data['idf'], *data['coef']]):
        raise ValueError('Non-finite model values')
    model = {'version': meta['version'], **data, 'threshold': meta['threshold'],
             'holdoutMetrics': meta['holdoutMetrics']}
    rep = (SOURCE / 'protection/reputation-db.json').read_bytes()
    json.loads(rep)
    return {'model-v2.json': json.dumps(model, separators=(',', ':')).encode(),
            'reputation-db.json': rep}


def prepare(destination):
    files = payloads()
    # Validate all existing files first, so a conflicting local asset is never replaced.
    for name, data in files.items():
        path = destination / name
        if path.exists() and path.read_bytes() != data:
            raise FileExistsError(f'Refusing to overwrite differing local asset: {path}')
    destination.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        path = destination / name
        if not path.exists():
            with path.open('xb') as handle:
                handle.write(data)
        print(f'{name}: sha256 {hashlib.sha256(data).hexdigest()}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', required=True, type=Path)
    prepare(parser.parse_args().output_dir)
