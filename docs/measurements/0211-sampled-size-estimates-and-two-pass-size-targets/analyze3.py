#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mean estimator against ratio estimator (source bytes as auxiliary) for part 3."""
import bisect, json, statistics, sys
from collections import defaultdict

rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
pk = json.load(open(sys.argv[2]))
CLIP = 180.0
prefix = {}
for name, packets in pk.items():
    packets.sort()
    t0 = packets[0][0]
    ts = [t - t0 for t, _ in packets]
    cum = [0]
    for _, sz in packets:
        cum.append(cum[-1] + sz)
    prefix[name] = (ts, cum)


def src_bytes(name, a, b):
    ts, cum = prefix[name]
    return cum[bisect.bisect_left(ts, b)] - cum[bisect.bisect_left(ts, a)]


res = defaultdict(list)
for r in rows:
    n, start, full = r["source"], r["clip_start"], r["full_bytes"]
    total_src = src_bytes(n, start, start + CLIP)
    for label, idx in (("k=12", range(12)), ("k=6", range(0, 12, 2)), ("k=4", range(0, 12, 3))):
        ss = [r["samples"][i] for i in idx]
        y = [s["bytes"] for s in ss]
        x = [src_bytes(n, s["at"], s["at"] + r["s"]) for s in ss]
        mean_est = statistics.mean(y) / r["s"] * CLIP
        ratio_est = total_src * sum(y) / sum(x)
        res[(label, "mean")].append((mean_est / full - 1, r))
        res[(label, "ratio")].append((ratio_est / full - 1, r))

print("estimator        n  median|err|  p90|err|  max|err|  bias")
for key in sorted(res):
    e = [x for x, _ in res[key]]
    a = sorted(abs(v) for v in e)
    p90 = a[min(len(a) - 1, int(0.9 * len(a)))]
    print(f"{key[0]:5s} {key[1]:6s} {len(e):3d}  {statistics.median(a)*100:9.1f}%  {p90*100:7.1f}%  {max(a)*100:7.1f}%  {statistics.mean(e)*100:+6.1f}%")

print("\nper setting, k=12: mean vs ratio, max |err|")
by = defaultdict(lambda: defaultdict(list))
for (lab, est), lst in res.items():
    if lab == "k=12":
        for e, r in lst:
            by[r["setting"]][est].append(abs(e))
for s in sorted(by):
    print(f"{s:18s} mean max {max(by[s]['mean'])*100:5.1f}% median {statistics.median(by[s]['mean'])*100:5.1f}%   ratio max {max(by[s]['ratio'])*100:5.1f}% median {statistics.median(by[s]['ratio'])*100:5.1f}%")
