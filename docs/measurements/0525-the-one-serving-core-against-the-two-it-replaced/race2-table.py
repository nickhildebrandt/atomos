# SPDX-License-Identifier: Apache-2.0
"""Reads race logs of measure.sh and prints each run's figures and the medians."""
import re
import statistics
import sys

runs = []
for batch, path in enumerate(sys.argv[1:], 1):
    cur = None
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        m = re.match(r"^RACE-BEGIN (\d+) (\S+)$", line)
        if m:
            cur = {"run": f"{batch}.{m.group(1)}", "side": m.group(2), "loads": []}
            continue
        if cur is None:
            continue
        m = re.match(r"^load (start|end) \S+ \S+ (\S+) (\S+) (\S+) .* nproc (\d+) host (\S+)$", line)
        if m:
            cur["loads"].append((float(m.group(2)), int(m.group(5))))
            cur["host"] = m.group(6)
            continue
        m = re.match(r"^\| (epoll, level-triggered in|atomos-reactor) \| (\d+) \| ([\d.]+) \| (\d+) \|$", line)
        if m:
            key = "bare" if m.group(1).startswith("epoll") else "reactor"
            cur[key] = (int(m.group(2)), float(m.group(3)), int(m.group(4)))
            continue
        m = re.match(r"^the reactor against the bare loop: (\S+) %$", line)
        if m:
            cur["against"] = float(m.group(1))
            continue
        m = re.match(r"^exit (\d+)$", line)
        if m:
            cur["exit"] = int(m.group(1))
            continue
        if re.match(r"^RACE-END ", line):
            runs.append(cur)
            cur = None

print("| run | tree | load 1-min start-end (a core) | bare req/s | bare CPU s/100k | bare req/CPU s "
      "| reactor req/s | reactor CPU s/100k | reactor req/CPU s | against the bare loop | exit |")
for r in runs:
    (l0, n), (l1, _) = r["loads"][0], r["loads"][-1]
    b, x = r.get("bare", (0, 0, 0)), r.get("reactor", (0, 0, 0))
    print(f"| {r['run']} | {r['side']} | {l0:.1f}-{l1:.1f} ({l0/n:.2f}-{l1/n:.2f}) | {b[0]} | {b[1]:.4f} | {b[2]} "
          f"| {x[0]} | {x[1]:.4f} | {x[2]} | {r.get('against', float('nan')):+.2f} % | {r.get('exit')} |")

def summary(values, fmt):
    return f"{fmt(statistics.median(values))} ({fmt(min(values))} to {fmt(max(values))})"

print()
print("| tree | runs | reactor req/s | reactor CPU s/100k | reactor req/CPU s | bare req/s | bare CPU s/100k "
      "| bare req/CPU s | against the bare loop |")
sides = []
for r in runs:
    if r["side"] not in sides:
        sides.append(r["side"])
stats = {}
for side in sides:
    rs = [r for r in runs if r["side"] == side and "reactor" in r]
    cols = {
        "reactor req/s": [r["reactor"][0] for r in rs],
        "reactor CPU": [r["reactor"][1] for r in rs],
        "reactor req/CPU": [r["reactor"][2] for r in rs],
        "bare req/s": [r["bare"][0] for r in rs],
        "bare CPU": [r["bare"][1] for r in rs],
        "bare req/CPU": [r["bare"][2] for r in rs],
        "against": [r["against"] for r in rs],
    }
    stats[side] = cols
    i = lambda v: f"{v:,.0f}"
    f4 = lambda v: f"{v:.4f}"
    p = lambda v: f"{v:+.2f} %"
    print(f"| {side} | {len(rs)} | {summary(cols['reactor req/s'], i)} | {summary(cols['reactor CPU'], f4)} "
          f"| {summary(cols['reactor req/CPU'], i)} | {summary(cols['bare req/s'], i)} | {summary(cols['bare CPU'], f4)} "
          f"| {summary(cols['bare req/CPU'], i)} | {summary(cols['against'], p)} |")

if len(sides) == 2:
    a, b = sides
    print()
    for key in stats[a]:
        med = statistics.median(stats[b][key])
        lo, hi = min(stats[a][key]), max(stats[a][key])
        print(f"{b}'s median of {key} {med:g} inside {a}'s range [{lo:g}, {hi:g}]: {lo <= med <= hi}")
        med = statistics.median(stats[a][key])
        lo, hi = min(stats[b][key]), max(stats[b][key])
        print(f"{a}'s median of {key} {med:g} inside {b}'s range [{lo:g}, {hi:g}]: {lo <= med <= hi}")
