#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# stormqueues experiment reader: the serial logs' "storm:" lines of every
# guest given, tabled by condition. Usage: analyse.py <serial.log>...
import re
import statistics
import sys
from collections import defaultdict

spawn_re = re.compile(
    r"storm: spawn storm-spawn-(?P<slice>[a-z-]+?)-\d+ storm (?P<storm>\d+) (?P<cond>\w+) total (?P<total>-?\d+) "
    r"fork (?P<fork>-?\d+) to-job (?P<tojob>-?\d+) job-to-exec (?P<jobexec>-?\d+) exec-to-ran (?P<ran>-?\d+) "
    r"ran-to-reaped (?P<reaped>-?\d+) reaped-to-returned (?P<returned>-?\d+) rc (?P<rc>\d+)"
)
census_task = re.compile(
    r"storm: census storm-\d+-(?P<cond>\w+) (?P<who>\w+): wait_sum \+(?P<ws>-?\d+) ms, ran \+(?P<ran>-?\d+) ms, "
    r"wait_max (?P<wm>[\d.]+) ms, R=(?P<R>\d+) S=(?P<S>\d+) D=(?P<D>\d+) \| (?P<wchan>.*)"
)
census_cpu = re.compile(
    r"storm: census storm-\d+-(?P<cond>\w+) (?P<g>[a-z.]+) usage \+(?P<u>-?\d+) ms, pressure some \+(?P<so>-?\d+) ms full \+(?P<fu>-?\d+) ms"
)
kids_re = re.compile(r"storm: census storm-\d+-(?P<cond>\w+) pid1 children at most (?P<n>\d+)")
result_re = re.compile(r"storm: result storm-\d+-(?P<cond>\w+) \([^)]*\) (?P<slice>\w+): dynamic n \d+ median [\d.]+ p99 [\d.]+ max (?P<dmax>[\d.]+); static n \d+ median [\d.]+ p99 [\d.]+ max (?P<smax>[\d.]+)")
blocked_re = re.compile(r"storm: blocked storm-\d+-(?P<cond>\w+): (?P<what>.*)")
head_re = re.compile(r"storm: kernel .*")

spawns = defaultdict(list)
tasks = defaultdict(list)
cpus = defaultdict(list)
kids = defaultdict(list)
results = defaultdict(list)
blocked = defaultdict(list)
heads = []
for path in sys.argv[1:]:
    for line in open(path, errors="replace"):
        if m := spawn_re.search(line):
            spawns[(m["slice"], m["cond"])].append({k: int(v) for k, v in m.groupdict().items() if k not in ("slice", "cond")})
        elif m := census_task.search(line):
            tasks[(m["who"], m["cond"])].append((int(m["ws"]), int(m["ran"]), float(m["wm"]), int(m["R"]), int(m["S"]), int(m["D"]), m["wchan"].strip()))
        elif m := census_cpu.search(line):
            cpus[(m["g"], m["cond"])].append((int(m["u"]), int(m["so"]), int(m["fu"])))
        elif m := kids_re.search(line):
            kids[m["cond"]].append(int(m["n"]))
        elif m := result_re.search(line):
            results[(m["slice"], m["cond"])].append((float(m["dmax"]), float(m["smax"])))
        elif m := blocked_re.search(line):
            blocked[m["cond"]].append(m["what"])
        elif m := head_re.search(line):
            heads.append(m[0][:300])


def q(values, p):
    values = sorted(values)
    if not values:
        return float("nan")
    return values[min(len(values) - 1, int(round(p * (len(values) - 1))))]


print("guests:", len(heads))
for h in heads[:2]:
    print(" ", h)
print("\n== the claim's start, ms (asked -> returned), by placement and condition")
print(f"{'slice':12} {'cond':12} {'n':>4} {'median':>8} {'p90':>8} {'max':>8} {'>2s':>5} {'>5s':>5} {'>20s':>5} {'rc!=0':>5}")
for key in sorted(spawns):
    v = [s["total"] for s in spawns[key]]
    rc = sum(1 for s in spawns[key] if s["rc"] != 0)
    print(f"{key[0]:12} {key[1]:12} {len(v):4} {statistics.median(v):8.0f} {q(v, .9):8.0f} {max(v):8.0f} {sum(x > 2000 for x in v):5} {sum(x > 5000 for x in v):5} {sum(x > 20000 for x in v):5} {rc:5}")
print("\n== where the slow starts' time went (starts over 2 s): median and max ms of each part")
parts = ["fork", "tojob", "jobexec", "ran", "reaped", "returned"]
for key in sorted(spawns):
    slow = [s for s in spawns[key] if s["total"] > 2000]
    if not slow:
        continue
    line = " ".join(f"{p}={statistics.median([s[p] for s in slow]):.0f}/{max(s[p] for s in slow):.0f}" for p in parts)
    longest = defaultdict(int)
    for s in slow:
        longest[max(parts, key=lambda p: s[p])] += 1
    print(f"{key[0]:12} {key[1]:12} n={len(slow)} {line} longest-part: {dict(longest)}")
print("\n== watched tasks per storm window: wait_sum growth, run growth (ms), wait_max (ms), states")
for key in sorted(tasks):
    rows = tasks[key]
    print(f"{key[0]:9} {key[1]:12} n={len(rows)} wait_sum med {statistics.median(r[0] for r in rows):.0f} max {max(r[0] for r in rows)}; ran med {statistics.median(r[1] for r in rows):.0f} max {max(r[1] for r in rows)}; wait_max med {statistics.median(r[2] for r in rows):.1f} max {max(r[2] for r in rows):.1f}; R {sum(r[3] for r in rows)} S {sum(r[4] for r in rows)} D {sum(r[5] for r in rows)}")
print("\n== wchans of PID 1 and the broker, summed over windows")
for key in sorted(tasks):
    if key[0] not in ("pid1", "broker", "logind"):
        continue
    w = defaultdict(int)
    for r in tasks[key]:
        for item in r[6].split():
            name, _, n = item.rpartition("=")
            w[name] += int(n or 0)
    print(f"{key[0]:9} {key[1]:12} {dict(sorted(w.items(), key=lambda x: -x[1])[:6])}")
print("\n== groups: usage growth and cpu.pressure growth per window (ms), median/max")
for key in sorted(cpus):
    rows = cpus[key]
    print(f"{key[0]:15} {key[1]:12} usage {statistics.median(r[0] for r in rows):.0f}/{max(r[0] for r in rows)} some {statistics.median(r[1] for r in rows):.0f}/{max(r[1] for r in rows)} full {statistics.median(r[2] for r in rows):.0f}/{max(r[2] for r in rows)}")
print("\n== PID 1's children at most per window")
for c in sorted(kids):
    print(f"{c:12} med {statistics.median(kids[c]):.0f} max {max(kids[c])}")
print("\n== 200 ms probes: per window the longest /bin/true (dynamic) and static start, ms")
for key in sorted(results):
    rows = results[key]
    print(f"{key[0]:9} {key[1]:12} n={len(rows)} dynamic max med {statistics.median(r[0] for r in rows):.0f} max {max(r[0] for r in rows):.0f}; windows with a dynamic over 2 s: {sum(r[0] > 2000 for r in rows)}; static max med {statistics.median(r[1] for r in rows):.0f} max {max(r[1] for r in rows):.0f}")
print("\n== blocked outside the workload (top per window)")
for c in sorted(blocked):
    print(c)
    for b in blocked[c][:6]:
        print("   ", b[:300])
