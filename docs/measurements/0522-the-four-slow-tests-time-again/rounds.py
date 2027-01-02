# SPDX-License-Identifier: Apache-2.0
# rounds.py <console.gz>: each round of claims (ended by its TESTD summary
# line) of a machine: its span, the took= summed of the attacks
# (exhaustion:*, layers:lower_layers_serve) and of every other claim, and
# how many of the others there were -- so that the same claims' time can be
# compared between a round before the attacks and one after them.
import gzip, re, sys
took = re.compile(r'\ttook=([0-9]+)')
rows = []; cur = {'start': None, 'att': 0.0, 'oth': 0.0, 'n': 0, 'by': {}}
prev = None; boot = 0
for l in gzip.open(sys.argv[1], 'rt', errors='replace'):
    m = re.match(r'^\[\s*([0-9.]+)\]', l)
    if not m: continue
    t = float(m.group(1))
    if prev is not None and t < prev - 5: boot += 1
    prev = t
    if 'TESTD ' not in l: continue
    m2 = re.search(r'TESTD ok ([a-z_]+:[^ \t\[]+)', l)
    if m2:
        if cur['start'] is None: cur['start'] = t; cur['boot'] = boot
        k = took.search(l); s = int(k.group(1)) / 1000 if k else 0
        cid = m2.group(1)
        if cid.startswith('exhaustion:') or cid == 'layers:lower_layers_serve': cur['att'] += s
        else: cur['oth'] += s; cur['n'] += 1; cur['by'][cid] = s
    elif 'TESTD summary' in l and cur['start'] is not None:
        cur['end'] = t; rows.append(cur); cur = {'start': None, 'att': 0.0, 'oth': 0.0, 'n': 0, 'by': {}}
for i, r in enumerate(rows):
    print('round %d boot %d %7.1f..%7.1f span %6.1f attacks %6.1f others %6.1f (%d)' % (i, r['boot'], r['start'], r['end'], r['end'] - r['start'], r['att'], r['oth'], r['n']))
if len(rows) > 1:
    common = set(rows[0]['by'])
    for r in rows[1:]: common &= set(r['by'])
    print('the claims every round asked (%d), took summed per round:' % len(common))
    print('  ' + ' '.join('%.1f' % sum(r['by'][c] for c in common) for r in rows))
if len(rows) > 1 and '--diff' in sys.argv:
    a, b = int(sys.argv[sys.argv.index('--diff') + 1]), int(sys.argv[sys.argv.index('--diff') + 2])
    d = sorted(((rows[a]['by'].get(c, 0) - rows[b]['by'].get(c, 0), c) for c in set(rows[a]['by']) | set(rows[b]['by'])), reverse=True)
    for v, c in d[:15]: print('  %+6.2f %s (%.2f vs %.2f)' % (v, c, rows[a]['by'].get(c, 0), rows[b]['by'].get(c, 0)))
