#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""convertdesign measurement, part 3: keep every sample's bytes, and the
source's own packet sizes, so that the plain mean estimator and a ratio
estimator (the source's bytes as the auxiliary variable, known for the
whole clip from demuxing alone) can be compared on the same samples.
"""
import json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, "/mnt")
import measure as m
from measure2 import window_bytes

K, S, PRE = 12, 2.0, 2.0


def source_packets(name):
    path = f"{m.LAB}/{m.SOURCES[name][0]}"
    p = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries",
                        "packet=pts_time,size", "-of", "csv=p=0", path],
                       capture_output=True, text=True, check=True)
    out = []
    for line in p.stdout.split():
        t, sz = line.split(",")[:2]
        if t != "N/A":
            out.append((float(t), int(sz)))
    return out


def case(full):
    src = f"{m.LAB}/{m.SOURCES[full['source']][0]}"
    vargs = m.SETTINGS[full["setting"]]
    start = full["clip_start"]
    tag = f"p3-{full['source']}-{int(start)}-{full['setting']}"
    samples = []
    for i in range(K):
        at = start + (i + 0.5) * m.CLIP / K - S / 2
        o = f"{m.OUT}/{tag}-{i}.mkv"
        b0 = max(0.0, at - PRE)
        m.enc(src, b0, (at - b0) + S, vargs, o)
        samples.append({"at": at, "bytes": window_bytes(o, at - b0)})
        os.remove(o)
    return {"source": full["source"], "clip_start": start, "setting": full["setting"],
            "full_bytes": full["full_bytes"], "k": K, "s": S, "pre": PRE, "samples": samples}


def main():
    pk = {n: source_packets(n) for n in m.SOURCES}
    with open(f"{m.LAB}/source-packets.json", "w") as fh:
        json.dump(pk, fh)
    fulls = [json.loads(l) for l in open(f"{m.LAB}/results.jsonl") if '"plans"' in l]
    with ThreadPoolExecutor(int(sys.argv[1]) if len(sys.argv) > 1 else 8) as ex:
        futs = [ex.submit(case, f) for f in fulls]
        for f in as_completed(futs):
            try:
                r = f.result()
                with open(f"{m.LAB}/results3.jsonl", "a") as fh:
                    fh.write(json.dumps(r) + "\n")
                print(r["source"], r["clip_start"], r["setting"], flush=True)
            except Exception as e:
                print("ERROR", str(e)[:800], flush=True)


if __name__ == "__main__":
    main()
