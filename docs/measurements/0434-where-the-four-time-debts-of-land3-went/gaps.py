# SPDX-License-Identifier: Apache-2.0
import gzip, re, sys, collections
# per console: the seconds before each TESTD line since the previous TESTD line, attributed to the line's claim; summed by kind and verdict; top N
pat = re.compile(r'^\[\s*([0-9.]+)\].*?TESTD (.*?) ([a-z_]+:[^ \t]+) \[')
f = sys.argv[1]; start = float(sys.argv[2]) if len(sys.argv) > 2 else 0.0; top = int(sys.argv[3]) if len(sys.argv) > 3 else 15
prev = None; by = collections.Counter(); n = collections.Counter(); items = []
for l in gzip.open(f, 'rt', errors='replace'):
    m = pat.match(l)
    if not m: continue
    t = float(m.group(1))
    if t < start: prev = t; continue
    v = m.group(2).split()[0] + ('/' + m.group(2).split()[1] if len(m.group(2).split()) > 1 else '')
    cid = m.group(3)
    if prev is not None:
        g = t - prev
        by[(v, cid.split(':')[0])] += g; n[(v, cid.split(':')[0])] += 1
        items.append((g, v, cid, t))
    prev = t
print("total %.1f" % sum(by.values()))
for k, v in by.most_common(25): print("  %-30s %-14s %3d %7.1f" % (k[0], k[1], n[k], v))
for g, v, cid, t in sorted(items, reverse=True)[:top]: print("   %7.1f at %8.1f %s %s" % (g, t, v, cid))
