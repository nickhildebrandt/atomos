# SPDX-License-Identifier: Apache-2.0
import re, sys, statistics
from collections import defaultdict
r = re.compile(r"storm: spawn storm-spawn-(?P<slice>[a-z-]+?)-\d+ storm (?P<storm>\d+) (?P<cond>\w+) total (?P<total>-?\d+) fork (?P<fork>-?\d+) to-ran (?P<toran>-?\d+) ran-to-returned (?P<back>-?\d+) rc (?P<rc>\d+)")
d = defaultdict(list); win = defaultdict(list)
for p in sys.argv[1:]:
    for line in open(p, errors="replace"):
        m = r.search(line)
        if m:
            g = {k: (int(v) if k not in ("slice","cond") else v) for k, v in m.groupdict().items()}
            d[(g["slice"], g["cond"])].append(g); win[(g["slice"], g["cond"], p, g["storm"])].append(g)
def q(v, p):
    v = sorted(v); return v[min(len(v)-1, int(round(p*(len(v)-1))))]
for key in sorted(d):
    rows = d[key]; t = [x["total"] for x in rows]
    print(key, "n", len(rows), "rc!=0", sum(x["rc"] != 0 for x in rows), "median %d p90 %d p99 %d max %d; >1s %d >2s %d >5s %d >10s %d >20s %d" % (statistics.median(t), q(t,.9), q(t,.99), max(t), sum(x>1000 for x in t), sum(x>2000 for x in t), sum(x>5000 for x in t), sum(x>10000 for x in t), sum(x>20000 for x in t)))
    slow = [x for x in rows if x["total"] > 2000 and x["toran"] >= 0]
    if slow:
        print("   slow: to-ran median %d max %d; ran-to-returned median %d max %d; to-ran larger in %d of %d" % (statistics.median(x["toran"] for x in slow), max(x["toran"] for x in slow), statistics.median(x["back"] for x in slow), max(x["back"] for x in slow), sum(x["toran"] > x["back"] for x in slow), len(slow)))
agg = defaultdict(lambda: [0,0,0])
for (s,c,p,st), rows in win.items():
    a = agg[(s,c)]; a[0]+=1; a[1]+= any(x["rc"]!=0 or x["total"]>2000 for x in rows); a[2]+= any(x["rc"]!=0 or x["total"]>20000 for x in rows)
for k in sorted(agg): print("windows", k, "n", agg[k][0], "red at 2 s", agg[k][1], "red at 20 s", agg[k][2])
