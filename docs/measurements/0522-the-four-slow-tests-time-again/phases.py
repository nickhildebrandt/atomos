# SPDX-License-Identifier: Apache-2.0
# phases.py <record>...: the host's phases of each test (route, prober,
# asked-*, disturbed, broken ...) of 2 s or more, by its programs' timelines.
import json, os, sys
def tl(p):
    t = open(p).read().rstrip().rstrip(',')
    if not t.strip(): return []
    if not t.endswith(']'): t += ']'
    return [e for e in json.loads(t) if e.get('ph') == 'X']
for d in sys.argv[1:]:
    top = tl(os.path.join(d, 'timeline.json'))
    t0 = min(e['ts'] for e in top)
    total = max(e['ts'] + e['dur'] for e in top) - t0
    print('== %s  %.1f s' % (os.path.basename(d.rstrip('/'))[:60], total / 1e6))
    for p in sorted(os.listdir(os.path.join(d, 'programs')), key=lambda s: int(s.split('.')[0])):
        for e in sorted(tl(os.path.join(d, 'programs', p)), key=lambda e: e['ts']):
            if e['dur'] >= 2e6 and e.get('cat') not in ('step', 'fetch', 'pack', 'assemble', 'other'):
                print('  %7.1f %7.1f %-13s %s' % ((e['ts'] - t0) / 1e6, e['dur'] / 1e6, e.get('cat'), e['name'][:110]))
