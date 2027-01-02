#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""convertdesign measurement: how well does a sample encode predict the size
of a constant-quality video encode, and how close does a two-pass encode land
on a size target?  Runs inside the throwaway rootfs (run.sh), data under /lab.

Encoders are FFmpeg's wrappers of libx264 and SVT-AV1, the same libraries
GStreamer's x264enc and svtav1enc wrap; rate control is the library's.
"""
import json, os, statistics, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

LAB = "/mnt"
OUT = f"{LAB}/out"
THREADS = 8
SOURCES = {  # name: (file, clip starts in seconds); 180 s clips, past titles
    "tos": ("src/tos.mov", [60, 260, 460]),
    "bbb": ("src/bbb.mov", [40, 220, 400]),
    "sintel": ("src/sintel.mkv", [60, 240, 420]),
}
CLIP = 180.0
SETTINGS = {
    # name: ffmpeg video arguments (scale first)
    "h264-crf23-1080": ["-vf", "scale=-2:1080", "-c:v", "libx264", "-preset", "medium", "-crf", "23"],
    "h264-crf28-720": ["-vf", "scale=-2:720", "-c:v", "libx264", "-preset", "medium", "-crf", "28"],
    "h264-crf18-1080": ["-vf", "scale=-2:1080", "-c:v", "libx264", "-preset", "medium", "-crf", "18"],
    "av1-crf35-1080": ["-vf", "scale=-2:1080", "-c:v", "libsvtav1", "-preset", "8", "-crf", "35"],
}
PLANS = [(4, 2.0), (8, 1.0), (8, 2.0), (12, 2.0), (6, 4.0)]  # (segments, seconds each)
TARGETS_MB = [10.0, 25.0]  # two-pass size targets for a 180 s clip, video only


def enc(src, start, dur, vargs, out, extra=None):
    cmd = ["ffmpeg", "-nostdin", "-v", "error", "-y", "-threads", str(THREADS),
           "-ss", f"{start:.3f}", "-i", src, "-t", f"{dur:.3f}", "-an", "-sn", "-map", "0:v:0",
           *vargs, "-threads", str(THREADS), *(extra or []), out]
    t0 = time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True)
    wall = time.monotonic() - t0
    if p.returncode != 0:
        raise RuntimeError(f"{cmd}: {p.stderr[-2000:]}")
    return (os.path.getsize(out) if out != "/dev/null" else 0), wall


def case(src_name, clip_start, setting):
    src, _ = SOURCES[src_name]
    src = f"{LAB}/{src}"
    vargs = SETTINGS[setting]
    tag = f"{src_name}-{int(clip_start)}-{setting}"
    full_out = f"{OUT}/{tag}.mkv"
    full_size, full_wall = enc(src, clip_start, CLIP, vargs, full_out)
    os.remove(full_out)
    res = {"source": src_name, "clip_start": clip_start, "setting": setting,
           "full_bytes": full_size, "full_wall_s": full_wall, "plans": []}
    for k, s in PLANS:
        rates, wall = [], 0.0
        for i in range(k):
            # stratified: segment i placed at the middle of the i-th of k equal strata
            at = clip_start + (i + 0.5) * CLIP / k - s / 2
            o = f"{OUT}/{tag}-k{k}-s{s}-{i}.mkv"
            b, w = enc(src, at, s, vargs, o)
            os.remove(o)
            rates.append(b / s)
            wall += w
        m = statistics.mean(rates)
        sd = statistics.stdev(rates) if k > 1 else 0.0
        pred = m * CLIP
        half = 1.833 * sd / (k ** 0.5) * CLIP if k > 1 else 0.0  # t(0.95, ~9 df) rough
        res["plans"].append({"k": k, "s": s, "pred_bytes": pred, "half_width_bytes": half,
                             "err": pred / full_size - 1.0,
                             "covered": abs(pred - full_size) <= half,
                             "sample_wall_s": wall,
                             "time_pred_err": (wall / (k * s) * CLIP) / full_wall - 1.0})
    return res


def target_case(src_name, clip_start, target_mb, codec):
    src = f"{LAB}/{SOURCES[src_name][0]}"
    kbps = int(target_mb * 8e6 / CLIP / 1000)
    tag = f"{src_name}-{int(clip_start)}-{codec}-t{target_mb}"
    log = f"{OUT}/{tag}-2pass"
    if codec == "h264":
        base = ["-vf", "scale=-2:720", "-c:v", "libx264", "-preset", "medium", "-b:v", f"{kbps}k",
                "-passlogfile", log]
        enc(src, clip_start, CLIP, base, "/dev/null", ["-pass", "1", "-f", "matroska"])
        size, wall = enc(src, clip_start, CLIP, base, f"{OUT}/{tag}.mkv", ["-pass", "2"])
    else:
        base = ["-vf", "scale=-2:720", "-c:v", "libsvtav1", "-preset", "8", "-b:v", f"{kbps}k",
                "-svtav1-params", "rc=1", "-passlogfile", log]
        enc(src, clip_start, CLIP, base, "/dev/null", ["-pass", "1", "-f", "matroska"])
        size, wall = enc(src, clip_start, CLIP, base, f"{OUT}/{tag}.mkv", ["-pass", "2"])
    os.remove(f"{OUT}/{tag}.mkv")
    for f in os.listdir(OUT):
        if f.startswith(os.path.basename(log)):
            os.remove(f"{OUT}/{f}")
    return {"source": src_name, "clip_start": clip_start, "codec": codec, "target_mb": target_mb,
            "bytes": size, "err": size / (target_mb * 1e6) - 1.0, "wall_s": wall}


def main():
    os.makedirs(OUT, exist_ok=True)
    jobs = [(n, c, s) for n, (_, cs) in SOURCES.items() for c in cs for s in SETTINGS]
    tjobs = [(n, c, t, codec) for n, (_, cs) in SOURCES.items() for c in cs
             for t in TARGETS_MB for codec in ("h264",)]
    workers = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    results = {"cases": [], "targets": [], "errors": []}
    with ThreadPoolExecutor(workers) as ex:
        futs = [ex.submit(case, *j) for j in jobs] + [ex.submit(target_case, *j) for j in tjobs]
        from concurrent.futures import as_completed
        for f in as_completed(futs):
            try:
                r = f.result()
                with open(f"{LAB}/results.jsonl", "a") as fh:
                    fh.write(json.dumps(r) + "\n")
                (results["targets"] if "target_mb" in r else results["cases"]).append(r)
                print(json.dumps(r)[:300], flush=True)
            except Exception as e:  # recorded, never hidden
                results["errors"].append(str(e)[:3000])
                print("ERROR", str(e)[:500], flush=True)
    with open(f"{LAB}/results.json", "w") as fh:
        json.dump(results, fh, indent=1)


if __name__ == "__main__":
    main()
