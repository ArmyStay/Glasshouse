"""Generate BiDi method lists from a checked-out W3C webdriver-bidi index.bs.

Usage: python tools/gen_bidi_protocol.py path/to/index.bs <git-commit>
Fetch and pin the specification separately; this script does not use network.
"""
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding='utf-8')
revision = sys.argv[2]
entries = re.findall(r'^#### The ([A-Za-z]+\.[A-Za-z]+) (Command|Event) ####', text, re.M)
if not entries:
    raise SystemExit('No methods found; inspect specification format')
output = ['"""Generated from W3C webdriver-bidi index.bs; see tools/gen_bidi_protocol.py.\n',
          f'Source revision: {revision}\n', '"""\n']
for name, kind in [('COMMANDS', 'Command'), ('EVENTS', 'Event')]:
    values = sorted({method for method, typ in entries if typ == kind})
    output.append(f'{name} = frozenset({values!r})\n')
Path('plugins/glasshouse/parsers/bidi_protocol.py').write_text(''.join(output), encoding='utf-8')
