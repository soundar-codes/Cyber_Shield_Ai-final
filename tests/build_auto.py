"""Bundle only tracked local modules into the isolated content world."""
from pathlib import Path
import re,sys
d=Path('apps/browser-extension')
code='(()=>{\n"use strict";\n'
for name in ('protection/reputation-store','protection/domain-intelligence','protection/website-classifier','model','model-v2','context','detect','adapters','notification','monitor'):
 s=(d/(name+'.js')).read_text()
 code+=re.sub('^import .*$', '',s,flags=re.M).replace('export default ','const model=').replace('export function ','function ').replace('export const ','const ')+'\n'
code+='})();\n'
if '--check' in sys.argv:assert code==(d/'auto.js').read_text()
else:(d/'auto.js').write_text(code)
