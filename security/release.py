"""No publish action. Remove this hard stop only through reviewed gate implementation."""
import sys
from pathlib import Path
pending=[s for s in Path('docs/RELEASE_CHECKLIST.md').read_text().splitlines() if s.startswith('- [ ]')]
sys.exit(f'BLOCKED: {len(pending)} open checklist groups. Verified release attestations unavailable.')
