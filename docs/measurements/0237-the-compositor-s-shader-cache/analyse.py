# SPDX-License-Identifier: Apache-2.0
import json, sys, glob, re, os, statistics as st
d = sys.argv[1]
runs = [l.split("\t") for l in open(os.path.join(d, "runs.tsv")).read().split("\n") if l]
rows = {}
for name, i, start, inv in runs:
    start_s = int(start) / 1e6
    ev = []
    for l in open(os.path.join(d, f"{name}-{i}.trace")):
        m = re.search(r"\s(\d+\.\d+): drm_vblank_event_delivered: file=([0-9a-f]+)", l)
        if m:
            ev.append((float(m.group(1)), m.group(2)))
    first_any = next((t for t, f in ev if t >= start_s), None)
    first_file = next((t for t, f in ev if t >= start_s and int(f, 16) != 0), None)
    stats = hits = None
    pid = None
    for l in open(os.path.join(d, f"{name}-{i}.journal.json")):
        j = json.loads(l)
        pid = j.get("_PID")
    rows.setdefault(name, []).append((int(i), (first_any - start_s) * 1e3 if first_any else None,
                                      (first_file - start_s) * 1e3 if first_file else None))
out = {}
for name, r in rows.items():
    a = [x[1] for x in r if x[1] is not None]
    b = [x[2] for x in r if x[2] is not None]
    print(name, "n", len(r), "first event ms: median %.1f min %.1f max %.1f" % (st.median(a), min(a), max(a)),
          "| first client event ms: median %.1f min %.1f max %.1f" % (st.median(b), min(b), max(b)))
    print("   ", " ".join("%.0f" % x for x in b))
# journal: frames line and cache stats per run
import collections
per = collections.defaultdict(list)
for name, i, start, inv in runs:
    frames = cache = None
    for l in open(os.path.join(d, f"{name}-{i}.journal.json")):
        j = json.loads(l); m = j.get("MESSAGE")
        if isinstance(m, list): m = bytes(m).decode("utf-8", "replace")
        m = m or ""
        if m.startswith("frames:"): frames = m
        if "disk shader cache" in m: cache = m
        if "shader cache" in m and "Failed" in m: cache = (cache or "") + " FAILED-CREATE"
    fm = re.search(r"frames: (\d+) drawn.*p50 ([\d.]+) ms, p99 ([\d.]+) ms", frames or "")
    per[name].append((int(i), fm.group(1) if fm else None, float(fm.group(3)) if fm else None, cache))
for name, r in per.items():
    p99 = [x[2] for x in r if x[2] is not None]
    print(name, "drawn", [x[1] for x in r], "p99(=longest, n<100) median %.2f min %.2f max %.2f" % (st.median(p99), min(p99), max(p99)))
    print("   cache:", collections.Counter(x[3] for x in r))
