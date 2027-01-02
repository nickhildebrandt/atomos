#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""convertdesign measurement, part 2: sample encodes with a warm-up prefix.

Part 1 showed short samples over-estimate: each starts with a forced
keyframe and a cold rate control.  Here each sample is encoded from
`pre` seconds before its window, and only the packets inside the window
are counted (ffprobe's packet list).  Full sizes come from part 1.
"""
import json, os, statistics, subprocess, sys
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, "/mnt")
import measure as m  # same sources, settings, clip length, encoder call

PLANS = [(8, 2.0, 2.0), (6, 4.0, 2.0), (12, 2.0, 2.0), (4, 4.0, 2.0), (8, 1.0, 2.0)]  # (k, s, pre)


def window_bytes(path, pre):
    p = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries",
                        "packet=pts_time,size", "-of", "csv=p=0", path],
                       capture_output=True, text=True, check=True)
    total = 0
    for line in p.stdout.split():
        t, sz = line.split(",")[:2]
        if t != "N/A" and float(t) >= pre - 1e-6:
            total += int(sz)
    return total


def case(full):
    src = f"{m.LAB}/{m.SOURCES[full['source']][0]}"
    vargs = m.SETTINGS[full["setting"]]
    start = full["clip_start"]
    tag = f"p2-{full['source']}-{int(start)}-{full['setting']}"
    out = {"source": full["source"], "clip_start": start, "setting": full["setting"],
           "full_bytes": full["full_bytes"], "plans": []}
    for k, s, pre in PLANS:
        rates = []
        for i in range(k):
            at = start + (i + 0.5) * m.CLIP / k - s / 2
            o = f"{m.OUT}/{tag}-k{k}-s{s}-{i}.mkv"
            b0 = max(0.0, at - pre)
            m.enc(src, b0, (at - b0) + s, vargs, o)
            rates.append(window_bytes(o, at - b0) / s)
            os.remove(o)
        mean = statistics.mean(rates)
        sd = statistics.stdev(rates)
        pred = mean * m.CLIP
        half = 1.833 * sd / k ** 0.5 * m.CLIP
        out["plans"].append({"k": k, "s": s, "pre": pre, "pred_bytes": pred, "half_width_bytes": half,
                             "err": pred / full["full_bytes"] - 1.0,
                             "covered": abs(pred - full["full_bytes"]) <= half,
                             "sample_wall_s": 0.0, "time_pred_err": 0.0})
    return out


def main():
    fulls = [json.loads(l) for l in open(f"{m.LAB}/results.jsonl") if '"plans"' in l]
    with ThreadPoolExecutor(int(sys.argv[1]) if len(sys.argv) > 1 else 8) as ex:
        futs = [ex.submit(case, f) for f in fulls]
        for f in as_completed(futs):
            try:
                r = f.result()
                with open(f"{m.LAB}/results2.jsonl", "a") as fh:
                    fh.write(json.dumps(r) + "\n")
                print(json.dumps(r)[:200], flush=True)
            except Exception as e:
                print("ERROR", str(e)[:800], flush=True)


if __name__ == "__main__":
    main()
