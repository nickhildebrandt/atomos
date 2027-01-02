#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tables of the encoding lab from results.jsonl (light; reads the JSONL only)."""
import json, math, statistics, sys

rows = [json.loads(l) for l in open(sys.argv[1] if len(sys.argv) > 1 else "results.jsonl")]
by = {}
for r in rows:
    by[r["key"]] = r
rows = list(by.values())
STEPS = ["Smallest", "Small", "Standard", "High", "Best"]
ANCHOR = {"Smallest": 33, "Small": 28, "Standard": 23, "High": 20, "Best": 17}
BIG = ["crowd_run", "ducks_take_off", "tos_040", "tos_360"]
SMALL = ["park_joy", "in_to_tree", "old_town_cross", "tos_240"]
CLIPS = BIG + SMALL
INF = float("inf")


def med(xs):
    xs = sorted(xs)
    m = statistics.median(xs)
    return m


def fmt(x, d=0):
    if x == INF:
        return "n/r"
    return f"{x:,.{d}f}"


def mmm(xs, d=0):
    return f"{fmt(med(xs), d)} [{fmt(min(xs), d)}-{fmt(max(xs), d)}]"


V = {(r["enc"], r["clip"], r["value"]): r for r in rows if r["kind"] == "video"}
V1 = {(r["enc"], r["clip"], r["step"]): r for r in rows if r["kind"] == "v1"}
V2 = {(r["enc"], r["clip"], r["step"]): r for r in rows if r["kind"] == "v2"}
CAM = {(r["enc"], r["clip"]): r for r in rows if r["kind"] == "camera"}

print("## V1 targets: XPSNR-Y of x264 medium at the anchor CRF, per clip")
print("| Step | CRF | " + " | ".join(CLIPS) + " | median |")
print("|---|---|" + "---|" * (len(CLIPS) + 1))
for s in STEPS:
    t = [V[("x264", c, ANCHOR[s])]["xpsnr_y"] for c in CLIPS if ("x264", c, ANCHOR[s]) in V]
    print(f"| {s} | {ANCHOR[s]} | " + " | ".join(f"{x:.2f}" for x in t) + f" | {med(t):.2f} |" if t else f"| {s} | - |")

print("\n## V1 CRF at equal XPSNR-Y: median [min-max] over clips; per clip")
print("| Step | x264 | x265 median [range] | SVT-AV1 median [range] | x265 per clip | SVT-AV1 per clip |")
print("|---|---|---|---|---|---|")
for s in STEPS:
    a = [V1[("x265", c, s)]["crf"] for c in CLIPS if ("x265", c, s) in V1]
    b = [V1[("svtav1", c, s)]["crf"] for c in CLIPS if ("svtav1", c, s) in V1]
    if a and b:
        print(f"| {s} | {ANCHOR[s]} | {mmm(a, 1)} | {mmm(b, 1)} | {' '.join(map(str, a))} | {' '.join(map(str, b))} |")

print("\n## V1 match error: |XPSNR-Y at the chosen CRF - target|, dB, max over clips")
for e in ("x265", "svtav1"):
    d = [abs(V1[(e, c, s)]["xpsnr_y"] - V1[(e, c, s)]["target"]) for c in CLIPS for s in STEPS if (e, c, s) in V1]
    if d:
        print(f"- {e}: median {med(d):.3f}, max {max(d):.3f} (n={len(d)})")

print("\n## V1 bit rate, kbit/s, median [min-max] over the 4 clips of each size class")
print("| Step | Size | x264 | x265 | SVT-AV1 |")
print("|---|---|---|---|---|")
for s in STEPS:
    for name, cl in (("1080 lines (1920 wide)", BIG), ("720 lines (1280 wide)", SMALL)):
        x = [V[("x264", c, ANCHOR[s])]["kbps"] for c in cl if ("x264", c, ANCHOR[s]) in V]
        a = [V1[("x265", c, s)]["kbps"] for c in cl if ("x265", c, s) in V1]
        b = [V1[("svtav1", c, s)]["kbps"] for c in cl if ("svtav1", c, s) in V1]
        if x and a and b:
            print(f"| {s} | {name} | {mmm(x)} | {mmm(a)} | {mmm(b)} |")

print("\n## V1 size against x264 (bit rate ratio per clip, median [min-max])")
for e in ("x265", "svtav1"):
    for s in STEPS:
        q = [V1[(e, c, s)]["kbps"] / V[("x264", c, ANCHOR[s])]["kbps"] for c in CLIPS if (e, c, s) in V1]
        if q:
            print(f"- {e} {s}: {mmm(q, 2)}")

print("\n## V2 bits per pixel and frame reaching the step's target: median [min-max] over clips (n/r = not reached at 2.0)")
print("| Step | VP9 rt | SVT-AV1 p11 | x264 veryfast zerolatency |")
print("|---|---|---|---|")
for s in STEPS:
    cols = []
    for e in ("vp9rt", "svtav1rt", "x264rt"):
        xs = [(V2[(e, c, s)]["bpp"] if V2[(e, c, s)]["reached"] else INF) for c in CLIPS if (e, c, s) in V2]
        cols.append(mmm(xs, 3) + (f" ({sum(x == INF for x in xs)} n/r)" if INF in xs else "") if xs else "-")
    print(f"| {s} | " + " | ".join(cols) + " |")
print("\n## V2 actual bits per pixel (file size) at the found rate: median [min-max] over reached clips")
for s in STEPS:
    cols = []
    for e in ("vp9rt", "svtav1rt", "x264rt"):
        xs = [V2[(e, c, s)]["actual_bpp"] for c in CLIPS if (e, c, s) in V2 and V2[(e, c, s)]["reached"]]
        cols.append(mmm(xs, 3) + f" (n={len(xs)})")
    print(f"| {s} | " + " | ".join(cols) + " |")
print("\n## V2 per clip bpp")
for e in ("vp9rt", "svtav1rt", "x264rt"):
    for s in STEPS:
        xs = [(f"{V2[(e, c, s)]['bpp']:.3f}" if V2[(e, c, s)]["reached"] else "n/r") for c in CLIPS if (e, c, s) in V2]
        print(f"- {e} {s}: {' '.join(xs)}")
print("\n## V2 actual bit rate against the target (actual/target at the found rate), median [min-max]")
for e in ("vp9rt", "svtav1rt", "x264rt"):
    q = [V2[(e, c, s)]["actual_kbps"] / V2[(e, c, s)]["target_kbps"] for c in CLIPS for s in STEPS
         if (e, c, s) in V2 and V2[(e, c, s)]["reached"]]
    if q:
        print(f"- {e}: {mmm(q, 2)} (n={len(q)})")

print("\n## Camera's current rates: XPSNR-Y per clip, and the highest step whose target it reaches")
for e, bpp in (("vp9rt", 0.1), ("x264rt", 0.15)):
    out, steps = [], []
    for c in CLIPS:
        r = CAM.get((e, c))
        if not r:
            continue
        reached = [s for s in STEPS if r["xpsnr_y"] >= V[("x264", c, ANCHOR[s])]["xpsnr_y"]]
        out.append(f"{c} {r['xpsnr_y']:.2f} ({reached[-1] if reached else 'below Smallest'}; actual {r['actual_kbps'] * 1000 / (r['width'] * r['height'] * (25 if not c.startswith('tos') else 24)):.3f} bpp)")
        steps.append(len(reached))
    print(f"- {e} at {bpp} bpp: " + "; ".join(out))
    if steps:
        print(f"  steps reached per clip (0=none..5=Best): {steps}, median {med(steps)}")

# pictures
J = {}
for r in rows:
    if r["kind"] == "jpeg":
        J.setdefault((r["path"], r["pic"]), {})[r["q"]] = r
PNG = {r["pic"]: r for r in rows if r["kind"] == "png"}
KOD = sorted(p for p in {k[1] for k in J} if p.startswith("kodak/"))
CAMF = [c for c in CLIPS]
TG = {"Smallest": 50, "Small": 60, "Standard": 70, "High": 80, "Best": 90}
for path in ("i420full", "i420", "rgb"):
    print(f"\n## P JPEG path {path}: smallest Q reaching SSIMULACRA2 target; bpp at that Q")
    print("| Step | Target | Kodak Q median [range] | Kodak bpp | reached | Camera frames Q | Camera bpp | reached |")
    print("|---|---|---|---|---|---|---|---|")
    for s in STEPS:
        cells = []
        for group in (KOD, CAMF):
            qs, bs, n = [], [], 0
            for p in group:
                d = J.get((path, p), {})
                hit = [q for q in sorted(d) if d[q]["ssimulacra2"] >= TG[s]]
                if hit:
                    qs.append(hit[0]); bs.append(d[hit[0]]["bpp"]); n += 1
                else:
                    qs.append(INF)
            cells += [mmm(qs, 1) if qs else "-", mmm(bs, 2) if bs else "-", f"{n}/{len(group)}"]
        print(f"| {s} | {TG[s]} | " + " | ".join(cells) + " |")
    for q in (95, 100):
        for name, group in (("Kodak", KOD), ("camera", CAMF)):
            ss = [J[(path, p)][q]["ssimulacra2"] for p in group if q in J.get((path, p), {})]
            bb = [J[(path, p)][q]["bpp"] for p in group if q in J.get((path, p), {})]
            if ss:
                print(f"- Q{q} {name}: SSIMULACRA2 {mmm(ss, 1)}, bpp {mmm(bb, 2)}")
print("\n## PNG (pngenc default level 6)")
for name, group in (("Kodak", KOD), ("camera", CAMF)):
    bb = [PNG[p]["bpp"] for p in group if p in PNG]
    ss = [PNG[p]["ssimulacra2"] for p in group if p in PNG]
    if bb:
        print(f"- {name}: bpp {mmm(bb, 2)}; SSIMULACRA2 min {min(ss):.2f}")
print("\n## counts", {k: sum(1 for r in rows if r['kind'] == k) for k in sorted({r['kind'] for r in rows})})
fr = [r for r in rows if r["kind"] == "video" and r["frames"] != r["frames_expected"]]
print("frame-count mismatches:", len(fr), [(r["enc"], r["clip"], r["value"], r["frames"]) for r in fr[:5]])
