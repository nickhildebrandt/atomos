# SPDX-License-Identifier: Apache-2.0
# claims2.py <console.gz> [top]: a machine's TESTD lines: its starts (the
# kernel's time beginning again), each claim's took= by size, and every gap
# of 2 s or more between two TESTD lines.
import gzip, re, sys
pat = re.compile(r'^\[\s*([0-9.]+)\].*?TESTD (\S+(?: \S+)?) ([a-z_]+:[^ \t\[]+)')
took = re.compile(r'\ttook=([0-9]+)')
top = int(sys.argv[2]) if len(sys.argv) > 2 else 25
rows = []; start = 0; prev = None
for l in gzip.open(sys.argv[1], 'rt', errors='replace'):
    m = re.match(r'^\[\s*([0-9.]+)\]', l)
    if not m: continue
    t = float(m.group(1))
    if prev is not None and t < prev - 5: start += 1
    prev = t
    if 'TESTD' not in l: continue
    m = pat.match(l)
    k = took.search(l)
    if m:
        rows.append((start, t, m.group(2), m.group(3), int(k.group(1)) / 1000 if k else None, l.strip()[:200]))
    else:
        rows.append((start, t, '-', l.split('TESTD', 1)[1].strip()[:80], None, l.strip()[:200]))
for s in sorted({r[0] for r in rows}):
    rs = [r for r in rows if r[0] == s]
    tot = sum(r[4] or 0 for r in rs)
    print('== start %d: first TESTD at %.1f, last at %.1f, %d lines, took summed %.1f' % (s, rs[0][1], rs[-1][1], len(rs), tot))
    for r in sorted([r for r in rs if r[4]], key=lambda r: -r[4])[:top]:
        print('  %7.1f took %6.1f %-14s %s' % (r[1], r[4], r[2], r[3]))
    print('  gaps >= 2 s:')
    for a, b in zip(rs, rs[1:]):
        if b[1] - a[1] >= 2:
            print('  %7.1f -> %7.1f gap %6.1f before %s %s (took %s)' % (a[1], b[1], b[1] - a[1], b[2], b[3], b[4]))
