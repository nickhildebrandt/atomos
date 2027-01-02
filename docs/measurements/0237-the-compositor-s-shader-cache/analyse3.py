# SPDX-License-Identifier: Apache-2.0
import json, sys, os, re, random, statistics as st, collections
d = sys.argv[1]
runs = [l.split("\t") for l in open(os.path.join(d, "runs.tsv")).read().split("\n") if l]
pos = collections.Counter(); val = collections.defaultdict(list); bypos = collections.defaultdict(list)
longest = collections.defaultdict(list); cache = collections.defaultdict(collections.Counter)
last_round = None
for name, i, start, inv in runs:
    if i != last_round: p = 0; last_round = i
    p += 1
    s = int(start) / 1e6
    ev = []
    for l in open(os.path.join(d, f"{name}-{i}.trace")):
        m = re.search(r"\s(\d+\.\d+): drm_vblank_event_delivered: file=([0-9a-f]+)", l)
        if m: ev.append((float(m.group(1)), int(m.group(2), 16)))
    t = next((t for t, f in ev if t >= s and f != 0), None)
    ms = (t - s) * 1e3
    val[name].append(ms); bypos[p].append(ms)
    for l in open(os.path.join(d, f"{name}-{i}.journal.json")):
        j = json.loads(l); m = j.get("MESSAGE")
        if isinstance(m, list): m = bytes(m).decode("utf-8", "replace")
        m = m or ""
        fm = re.search(r"frames: (\d+) drawn.*p99 ([\d.]+) ms", m)
        if fm and int(fm.group(1)) < 100: longest[name].append(float(fm.group(2)))
        if "disk shader cache" in m: cache[name][m.strip()] += 1
        if "Failed to create" in m: cache[name]["failed-create line"] += 1
def perm(a, b, n=100000):
    random.seed(1); obs = abs(st.median(a) - st.median(b)); pool = a + b; c = 0
    for _ in range(n):
        random.shuffle(pool)
        if abs(st.median(pool[:len(a)]) - st.median(pool[len(a):])) >= obs: c += 1
    return c / n
hl = lambda a, b: st.median([x - y for x in a for y in b])
for name, v in val.items():
    print(f"{name:9s} n {len(v):2d} median {st.median(v):6.1f} q1 {st.quantiles(v,n=4)[0]:6.1f} q3 {st.quantiles(v,n=4)[2]:6.1f} min {min(v):6.1f} max {max(v):6.1f} | longest(n<100 runs) median {st.median(longest[name]) if longest[name] else float('nan'):.2f} ms ({len(longest[name])} runs) | {dict(cache[name])}")
    print("    ", " ".join(f"{x:.0f}" for x in v))
for a in ("warm", "cold", "disabled"):
    if a in val and "off" in val:
        print(f"{a} - off: HL {hl(val[a], val['off']):+.1f} ms, permutation p = {perm(val[a], val['off']):.3f}")
for p, v in sorted(bypos.items()):
    print(f"position {p}: n {len(v)} median {st.median(v):.1f}")
