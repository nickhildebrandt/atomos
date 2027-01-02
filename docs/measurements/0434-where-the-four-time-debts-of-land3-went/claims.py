# SPDX-License-Identifier: Apache-2.0
import gzip, re, sys, os, collections
# usage: claims.py <test dir> ; prints per console: totals of attack/layers claims by verdict, and the top claims
pat = re.compile(r'^\[\s*([0-9.]+)\].*?TESTD (.*?) ([a-z_]+:[^ \t]+) \[[^\]]*\](.*)$')
for d in sys.argv[1:]:
    print("===", os.path.basename(d.rstrip('/')))
    for c in sorted(os.listdir(os.path.join(d, 'consoles'))):
        lines = gzip.open(os.path.join(d, 'consoles', c), 'rt', errors='replace').read().splitlines()
        tot = collections.Counter(); n = collections.Counter(); allt = 0.0; first=None; last=None
        for l in lines:
            m = pat.match(l)
            if not m: continue
            t = float(m.group(1)); first = first or t; last = t
            verdict, cid, rest = m.group(2), m.group(3), m.group(4)
            tk = re.search(r'took=([0-9]+)\s*$', rest)
            if not tk: continue
            s = int(tk.group(1))/1000
            allt += s
            kind = cid.split(':')[0]
            key = (verdict.split()[0], 'attack' if kind in ('exhaustion','layers') else 'other')
            tot[key] += s; n[key] += 1
        print("  %-60s span %s-%s claims %.1f s | %s" % (c[:60], first, last, allt, ", ".join("%s/%s %d=%.1f" % (k[0],k[1],n[k],v) for k,v in sorted(tot.items()))))
