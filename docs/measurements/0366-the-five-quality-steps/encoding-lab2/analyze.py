#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Upstream's XPSNR-Y per clip against 0366's step targets (x264 medium at CRF 33/28/23/20/17).
usage: analyze.py <0366 results.jsonl> <upstream.jsonl>"""
import json, statistics, sys
STEPS = ["Smallest", "Small", "Standard", "High", "Best"]
ANCHOR = [33, 28, 23, 20, 17]
CLIPS = ["crowd_run", "ducks_take_off", "tos_040", "tos_360", "park_joy", "in_to_tree", "old_town_cross", "tos_240"]
target = {}
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r.get("kind") == "video" and r["enc"] == "x264" and r["value"] in ANCHOR:
        target[(r["clip"], ANCHOR.index(r["value"]))] = r["xpsnr_y"]
up = [json.loads(l) for l in open(sys.argv[2])]
for enc in ("openh264", "x264", "vp8"):
    rows = {r["clip"]: r for r in up if r["enc"] == enc}
    print(f"## {enc}")
    print("| Clip | kbit/s | bpp | actual bpp | XPSNR-Y | highest step reached | lowest step at least it |")
    print("|---|---|---|---|---|---|---|")
    reached, atleast, xs = [], [], []
    for c in CLIPS:
        r = rows[c]
        if "error" in r:
            print(f"| {c} | error {r['error'][:80]} |"); continue
        x = r["xpsnr_y"]; xs.append(x)
        hi = max([i + 1 for i in range(5) if x >= target[(c, i)]], default=0)
        lo = min([i + 1 for i in range(5) if target[(c, i)] >= x], default=6)
        reached.append(hi); atleast.append(lo)
        name = lambda n: "below Smallest" if n == 0 else ("above Best" if n == 6 else STEPS[n - 1])
        assert r["frames"] == r["frames_expected"], c
        print(f"| {c} | {r['kbit']:,} | {r['bpp']:.3f} | {r['actual_bpp']:.3f} | {x:.2f} | {name(hi)} | {name(lo)} |")
    print(f"reached per clip {reached} median {statistics.median(reached)}; at-least per clip {atleast} median {statistics.median(atleast)}; XPSNR median {statistics.median(xs):.2f}")
med = [statistics.median([target[(c, i)] for c in CLIPS]) for i in range(5)]
print("target medians", [round(m, 2) for m in med])
