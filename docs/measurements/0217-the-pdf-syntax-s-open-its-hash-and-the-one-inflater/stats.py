#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Statistics of the lab's raw logs: per round (a fresh process) the median of
its passes; over rounds the median, the interquartile range (Q1..Q3, linear
interpolation) and n; ratios of medians with a 95 % percentile-bootstrap
interval over rounds (Kalibera and Jones 2013), 10,000 resamples, seed 1."""
import random, statistics, sys
from collections import defaultdict

def q(xs, p):
    xs = sorted(xs); k = (len(xs) - 1) * p; f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)

def summary(xs):
    return f"median {q(xs,.5):.4g}  IQR {q(xs,.25):.4g}..{q(xs,.75):.4g}  n={len(xs)}"

def ratio_ci(a, b, n=10000):
    rnd = random.Random(1); rs = []
    for _ in range(n):
        ra = [rnd.choice(a) for _ in a]; rb = [rnd.choice(b) for _ in b]
        rs.append(q(ra, .5) / q(rb, .5))
    return q(a, .5) / q(b, .5), q(rs, .025), q(rs, .975)

def fields(parts):
    d = {}
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1); d[k] = v
    return d

def inflate(path):
    per = defaultdict(lambda: defaultdict(list)); meta = {}
    for line in open(path):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4 or parts[0] not in ("pdf", "png"):
            continue
        sample, rnd, name = parts[0], int(parts[1].split("=")[1]), parts[2]
        d = fields(parts[3:])
        per[(sample, name)][rnd].append(float(d["MBps"]))
        meta[(sample, name)] = d
    out = []
    for sample in ("pdf", "png"):
        names = sorted({n for s, n in per if s == sample})
        if not names:
            continue
        d0 = meta[(sample, names[0])]
        out.append(f"\n### {sample} sample: {d0['streams']} streams, {int(d0['in'])/1e6:.1f} MB compressed, {int(d0['out'])/1e6:.1f} MB decoded\n")
        out.append("| candidate | MB/s of output: median | IQR | n rounds | ratio to flate2+libz [95 % CI] | decoder heap peak (B) | decoder stack state (B) | process VmHWM (KiB) |")
        out.append("|---|---|---|---|---|---|---|---|")
        rounds = {n: [statistics.median(v) for _, v in sorted(per[(sample, n)].items())] for n in names}
        base = rounds.get("flate2+libz")
        for n in sorted(names, key=lambda n: -q(rounds[n], .5)):
            xs = rounds[n]; m = meta[(sample, n)]
            r = ratio_ci(xs, base) if base else (float("nan"),) * 3
            out.append(f"| {n} | {q(xs,.5):.1f} | {q(xs,.25):.1f}..{q(xs,.75):.1f} | {len(xs)} | {r[0]:.3f} [{r[1]:.3f}, {r[2]:.3f}] | {m['state_peak_heap']} | {m['state_stack']} | {m['vmhwm_kib']} |")
    return "\n".join(out)

def parse(path):
    per = defaultdict(lambda: defaultdict(list)); pages = {}; size = {}
    for line in open(path):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 5 or parts[0] != "parse":
            continue
        rnd, name, f = int(parts[1].split("=")[1]), parts[2], parts[3]
        d = fields(parts[4:])
        per[(name, f)][rnd].append(float(d["secs"]))
        pages[(name, f)] = d.get("pages"); size[f] = d.get("bytes", size.get(f))
        if "peak_heap" in d:
            pages[(name, f, "heap")] = d["peak_heap"]
        if "rc" in d:
            pages[(name, f, "rc")] = d["rc"]
    names = sorted({n for n, _ in per}); files = []
    for n, f in per:
        if f not in files:
            files.append(f)
    rounds = {k: {r: statistics.median(v) for r, v in rs.items()} for k, rs in per.items()}
    base_file = "Simple PDF 2.0 file.pdf"
    out = ["| file | bytes | " + " | ".join(f"{n}: ms median (IQR) pages" for n in names) + " |", "|---" * (2 + len(names)) + "|"]
    for f in files:
        if f == base_file:
            continue
        cells = []
        for n in names:
            if (n, f) not in rounds:
                cells.append("-"); continue
            xs = [v * 1e3 for v in rounds[(n, f)].values()]
            cells.append(f"{q(xs,.5):.3f} ({q(xs,.25):.3f}..{q(xs,.75):.3f}) {pages[(n,f)]}")
        out.append(f"| {f} | {size.get(f) or ''} | " + " | ".join(cells) + " |")
    out.append("\nTotals over the 21 files (per round the sum of each file's round median; qpdf also net of its startup, the 1-page baseline file subtracted per file):\n")
    totals = {}
    for n in names:
        rs = sorted({r for (m, f) in rounds if m == n for r in rounds[(m, f)]})
        tot = [sum(rounds[(n, f)][r] for f in files if f != base_file and (n, f) in rounds and r in rounds[(n, f)]) * 1e3 for r in rs]
        totals[n] = tot
        out.append(f"- {n}: total ms {summary(tot)}")
        if (n, base_file) in rounds:
            net = [t - 21 * rounds[(n, base_file)][r] * 1e3 for t, r in zip(tot, rs)]
            totals[n + " (net of startup)"] = net
            out.append(f"- {n} net of startup: total ms {summary(net)}; startup baseline ms {summary([rounds[(n, base_file)][r]*1e3 for r in rs])}")
    out.append("\nRatios of total medians [95 % bootstrap CI]:\n")
    keys = list(totals)
    for a in keys:
        for b in keys:
            if a < b and "qpdf" not in a + b or (a != b and "net" in b and "qpdf" in b and "qpdf" not in a):
                r = ratio_ci(totals[a], totals[b])
                out.append(f"- {a} / {b}: {r[0]:.3f} [{r[1]:.3f}, {r[2]:.3f}]")
    heap = [f"- {n}, {f}: peak heap {pages[(n,f,'heap')]} B" for n in names for f in files if (n, f, "heap") in pages and f in ("PDF32000_2008.pdf",)]
    out.append("\nPeak heap of one open (bytes beyond the input copy), ISO 32000-1:\n"); out += heap
    rc = [f"- {f}: rc {pages[(n,f,'rc')]}" for n in names for f in files if (n, f, "rc") in pages and pages[(n,f,'rc')] != "0"]
    if rc:
        out.append("\nqpdf non-zero exits:\n"); out += rc
    return "\n".join(out)

if __name__ == "__main__":
    kind, path = sys.argv[1], sys.argv[2]
    print(inflate(path) if kind == "inflate" else parse(path))
