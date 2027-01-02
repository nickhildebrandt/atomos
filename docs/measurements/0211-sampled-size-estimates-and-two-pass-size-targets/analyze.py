#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Summarise the convertdesign measurement (results.jsonl)."""
import json, statistics, sys
from collections import defaultdict

rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
cases = [r for r in rows if "plans" in r]
targets = [r for r in rows if "target_mb" in r]

print(f"cases {len(cases)}, target runs {len(targets)}")
print("\n## full encodes: bitrate per clip (kbit/s), by setting")
by_set = defaultdict(list)
for c in cases:
    by_set[c["setting"]].append(c)
for s, cs in sorted(by_set.items()):
    kb = [c["full_bytes"] * 8 / 180 / 1000 for c in cs]
    print(f"{s:18s} n={len(cs)} min {min(kb):7.0f} median {statistics.median(kb):7.0f} max {max(kb):7.0f}  spread x{max(kb)/min(kb):.1f}")

print("\n## sampled estimate error by plan (all settings and clips)")
plans = defaultdict(list)
for c in cases:
    for p in c["plans"]:
        plans[(p["k"], p["s"])].append((c, p))
print("plan        n  median|err|  p90|err|  max|err|  bias(mean err)  covered  sample/full time  time-pred median|err|")
for (k, s), ps in sorted(plans.items()):
    errs = [abs(p["err"]) for _, p in ps]
    bias = statistics.mean(p["err"] for _, p in ps)
    cov = sum(p["covered"] for _, p in ps) / len(ps)
    frac = statistics.median(p["sample_wall_s"] / c.get("full_wall_s", 1e9) for c, p in ps)
    tpe = statistics.median(abs(p["time_pred_err"]) for _, p in ps)
    errs.sort()
    p90 = errs[min(len(errs) - 1, int(0.9 * len(errs)))]
    print(f"k={k:2d} s={s:3.1f}  {len(ps):2d}  {statistics.median(errs)*100:9.1f}%  {p90*100:7.1f}%  {max(errs)*100:7.1f}%  {bias*100:+12.1f}%  {cov*100:6.0f}%  {frac*100:14.0f}%  {tpe*100:10.0f}%")

print("\n## per setting, plan k=8 s=2")
for s, cs in sorted(by_set.items()):
    e = [p["err"] for c in cs for p in c["plans"] if p["k"] == 8 and p["s"] == 2.0]
    print(f"{s:18s} errors: " + " ".join(f"{x*100:+.1f}%" for x in e))

print("\n## per clip, plan k=8 s=2 (error, half-width as % of truth)")
for c in sorted(cases, key=lambda c: (c["setting"], c["source"], c["clip_start"])):
    p = [p for p in c["plans"] if p["k"] == 8 and p["s"] == 2.0][0]
    print(f"{c['setting']:18s} {c['source']:6s} {c['clip_start']:4.0f}  err {p['err']*100:+6.1f}%  ±{p['half_width_bytes']/c['full_bytes']*100:5.1f}%  {'in' if p['covered'] else 'OUT'}")

print("\n## two-pass size targets (x264, 720p)")
for t in sorted(targets, key=lambda t: (t["target_mb"], t["source"], t["clip_start"])):
    print(f"target {t['target_mb']:4.0f} MB {t['source']:6s} {t['clip_start']:4.0f}: {t['bytes']/1e6:6.2f} MB  err {t['err']*100:+5.1f}%")
if targets:
    e = [t["err"] for t in targets]
    print(f"targets: n={len(e)} min {min(e)*100:+.1f}% max {max(e)*100:+.1f}% median {statistics.median(e)*100:+.1f}%  over target: {sum(x>0 for x in e)}")
