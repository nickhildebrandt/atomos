#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""encoding lab: the five quality steps at equal perceived quality.

Runs inside the throwaway root (run.sh), data at /mnt. Every evaluation is
appended to /mnt/results.jsonl and read back on a rerun, so a run cut off by
its time limit continues where it stopped.

usage: lab.py <phase> [deadline_s]   phase: v1 | v2 | p | all
"""
import json, math, os, re, statistics, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed

LAB = "/mnt"
REF = f"{LAB}/ref"
OUT = f"{LAB}/out"
RES = f"{LAB}/results.jsonl"
SSIM = f"{LAB}/ssim-build/ssimulacra2-2.1/build/ssimulacra2"
T0 = time.monotonic()
DEADLINE = float(sys.argv[2]) if len(sys.argv) > 2 else 4800.0
STEPS = ["Smallest", "Small", "Standard", "High", "Best"]
ANCHOR = {"Smallest": 33, "Small": 28, "Standard": 23, "High": 20, "Best": 17}
CLIPS = json.load(open(f"{LAB}/clips.json"))
FPS = {c["clip"]: (25 if c["kind"] == "derf" else 24) for c in CLIPS}
SIZE = {c["clip"]: (c["width"], c["height"]) for c in CLIPS}
FRAMES = {c["clip"]: c["frames_expected"] for c in CLIPS}

lock = threading.Lock()
cache = {}
inflight = {}


def key(*parts):
    return json.dumps(parts)


def load():
    if os.path.exists(RES):
        for line in open(RES):
            r = json.loads(line)
            cache[r["key"]] = r


def record(r):
    with lock:
        cache[r["key"]] = r
        with open(RES, "a") as fh:
            fh.write(json.dumps(r) + "\n")


def late():
    return time.monotonic() - T0 > DEADLINE


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{p.stderr[-2500:]}")
    return p


VIDEO = {
    # V1, constant quality
    "x264": lambda v, g: ["-c:v", "libx264", "-preset", "medium", "-crf", str(v), "-threads", "4"],
    "x265": lambda v, g: ["-c:v", "libx265", "-preset", "medium", "-crf", str(v),
                       "-x265-params", "pools=4:log-level=error"],
    "svtav1": lambda v, g: ["-c:v", "libsvtav1", "-preset", "8", "-crf", str(v), "-pix_fmt", "yuv420p",
                         "-svtav1-params", "lp=4"],
    # V2, real time at a target bitrate (kbit/s)
    # with the Camera's key frame every 2 s (atomos-encoding recording::KEYFRAME_SECONDS): -g = 2 * fps
    "vp9rt": lambda v, g: ["-c:v", "libvpx-vp9", "-deadline", "realtime", "-cpu-used", "8", "-row-mt", "1",
                           "-b:v", f"{v}k", "-g", str(g), "-threads", "4"],
    "svtav1rt": lambda v, g: ["-c:v", "libsvtav1", "-preset", "11", "-b:v", f"{v}k", "-g", str(g),
                              "-pix_fmt", "yuv420p", "-svtav1-params", "rc=1:lp=4"],
    "x264rt": lambda v, g: ["-c:v", "libx264", "-preset", "veryfast", "-tune", "zerolatency",
                            "-b:v", f"{v}k", "-g", str(g), "-threads", "4"],
}
XP = re.compile(r"XPSNR average, (\d+) frames\s+y:\s*([\d.]+|inf)\s+u:\s*([\d.]+|inf)\s+v:\s*([\d.]+|inf)")


def video_eval(enc, clip, value):
    """Encode `clip` with `enc` at `value` (CRF or kbit/s), measure XPSNR against the reference."""
    k = key("video", enc, clip, value)
    with lock:
        if k in cache:
            return cache[k]
        ev = inflight.get(k)
        if ev is None:
            inflight[k] = threading.Event()
            mine = True
        else:
            mine = False
    if not mine:
        ev.wait()
        return cache[k]
    try:
        ref = f"{REF}/{clip}.y4m"
        tag = f"{enc}-{clip}-{value}"
        out = f"{OUT}/{tag}.mkv"
        stats = f"{OUT}/{tag}.xp"
        t = time.monotonic()
        run(["ffmpeg", "-nostdin", "-v", "error", "-y", "-i", ref, "-an", *VIDEO[enc](value, 2 * FPS[clip]), "-f", "matroska", out])
        enc_s = time.monotonic() - t
        size = os.path.getsize(out)
        f = FPS[clip]
        run(["ffmpeg", "-nostdin", "-v", "error", "-i", out, "-i", ref, "-lavfi",
             f"[0:v]settb=1/{f},setpts=N[a];[1:v]settb=1/{f},setpts=N[b];[a][b]xpsnr=stats_file={stats}",
             "-f", "null", "-"])
        m = XP.search(open(stats).read())
        if not m:
            raise RuntimeError(f"no XPSNR summary in {stats}")
        os.remove(out)
        os.remove(stats)
        w, h = SIZE[clip]
        n = int(m.group(1))
        dur = FRAMES[clip] / f
        r = {"key": k, "kind": "video", "enc": enc, "clip": clip, "value": value, "bytes": size,
             "kbps": size * 8 / dur / 1000, "frames": n, "frames_expected": FRAMES[clip],
             "xpsnr_y": float(m.group(2)), "xpsnr_u": float(m.group(3)), "xpsnr_v": float(m.group(4)),
             "width": w, "height": h, "fps": f, "enc_wall_s": round(enc_s, 2)}
        record(r)
        return r
    finally:
        with lock:
            inflight.pop(k).set()


def target(step, clip):
    return video_eval("x264", clip, ANCHOR[step])["xpsnr_y"]


def v1_search(enc, clip, step):
    """Integer CRF whose XPSNR-Y is closest to target(step, clip); XPSNR falls as CRF rises."""
    k = key("v1", enc, clip, step)
    if k in cache:
        return cache[k]
    tgt = target(step, clip)
    lo, hi = (0, 51) if enc == "x265" else (1, 63)
    m = lambda c: video_eval(enc, clip, c)["xpsnr_y"]
    # invariant: m(lo) >= tgt > m(hi), unless the target lies outside the range
    if m(lo) < tgt:
        best = lo
    elif m(hi) >= tgt:
        best = hi
    else:
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if m(mid) >= tgt:
                lo = mid
            else:
                hi = mid
        best = lo if abs(m(lo) - tgt) <= abs(m(hi) - tgt) else hi
    e = video_eval(enc, clip, best)
    r = {"key": k, "kind": "v1", "enc": enc, "clip": clip, "step": step, "target": tgt, "crf": best,
         "xpsnr_y": e["xpsnr_y"], "kbps": e["kbps"], "width": e["width"], "height": e["height"]}
    record(r)
    return r


BPP_LO, BPP_HI, BISECT = 0.004, 2.0, 7


def kbps_of(clip, bpp):
    w, h = SIZE[clip]
    return max(1, round(bpp * w * h * FPS[clip] / 1000))


def v2_search(enc, clip, step):
    """Smallest target bitrate (log bisection, 7 steps) whose XPSNR-Y reaches target(step, clip)."""
    k = key("v2", enc, clip, step)
    if k in cache:
        return cache[k]
    tgt = target(step, clip)
    w, h = SIZE[clip]
    f = FPS[clip]
    # SVT-AV1 takes at most 100,000 kbit/s ("The target bit rate must be between [0, 100000] kbps")
    bpp_hi = min(BPP_HI, 100000 * 1000 / (w * h * f)) if enc == "svtav1rt" else BPP_HI
    hi_e = video_eval(enc, clip, kbps_of(clip, bpp_hi))
    trail = [(bpp_hi, hi_e["xpsnr_y"])]
    if hi_e["xpsnr_y"] < tgt:
        r = {"key": k, "kind": "v2", "enc": enc, "clip": clip, "step": step, "target": tgt, "reached": False,
             "bpp": None, "bpp_hi": bpp_hi, "trail": trail}
        record(r)
        return r
    lo, hi = math.log(BPP_LO), math.log(bpp_hi)
    best = hi_e
    for _ in range(BISECT):
        mid = (lo + hi) / 2
        e = video_eval(enc, clip, kbps_of(clip, math.exp(mid)))
        trail.append((math.exp(mid), e["xpsnr_y"]))
        if e["xpsnr_y"] >= tgt:
            hi, best = mid, e
        else:
            lo = mid
    r = {"key": k, "kind": "v2", "enc": enc, "clip": clip, "step": step, "target": tgt, "reached": True,
         "target_kbps": best["value"], "bpp": best["value"] * 1000 / (w * h * f),
         "actual_kbps": best["kbps"], "actual_bpp": best["kbps"] * 1000 / (w * h * f),
         "xpsnr_y": best["xpsnr_y"], "lower_bpp": math.exp(lo), "trail": trail, "width": w, "height": h}
    record(r)
    return r


def camera_rate(enc, clip, bpp):
    e = video_eval(enc, clip, kbps_of(clip, bpp))
    w, h = SIZE[clip]
    k = key("camera", enc, clip, bpp)
    if k not in cache:
        record({"key": k, "kind": "camera", "enc": enc, "clip": clip, "bpp": bpp, "target_kbps": e["value"],
                "actual_kbps": e["kbps"], "xpsnr_y": e["xpsnr_y"], "width": w, "height": h})
    return cache[k]


# ---- pictures
PICS = [f"kodak/kodim{i:02d}" for i in range(1, 25)] + [c["clip"] for c in CLIPS]
QS = [30, 40] + list(range(50, 101))
JPEG_PATHS = {
    # the brief's pipeline: videoconvert chooses I420's colorimetry by itself
    "i420": "video/x-raw,format=I420",
    # the same, I420 asked for in JPEG's own colorimetry (full range, BT.601)
    "i420full": "video/x-raw,format=I420,colorimetry=1:4:0:0",
    # RGB to jpegenc, libjpeg converting
    "rgb": "video/x-raw,format=RGB",
}


def pic_src(p):
    return f"{LAB}/src/{p}.png" if p.startswith("kodak/") else f"{REF}/{p}.png"


def dims(path):
    with open(path, "rb") as fh:
        b = fh.read(24)
    return int.from_bytes(b[16:20], "big"), int.from_bytes(b[20:24], "big")


def jpeg_eval(path, pic, q):
    k = key("jpeg", path, pic, q)
    if k in cache:
        return cache[k]
    src = pic_src(pic)
    out = f"{OUT}/{path}-{pic.replace('/', '_')}-{q}.jpg"
    run(["gst-launch-1.0", "-q", "filesrc", f"location={src}", "!", "pngdec", "!", "videoconvert", "!",
         JPEG_PATHS[path], "!", "jpegenc", f"quality={q}", "idct-method=float", "!", "filesink", f"location={out}"])
    s = float(run([SSIM, src, out]).stdout.strip())
    size = os.path.getsize(out)
    os.remove(out)
    w, h = dims(src)
    r = {"key": k, "kind": "jpeg", "path": path, "pic": pic, "q": q, "bytes": size, "bpp": size * 8 / (w * h),
         "ssimulacra2": s, "width": w, "height": h}
    record(r)
    return r


def png_eval(pic):
    k = key("png", pic)
    if k in cache:
        return cache[k]
    src = pic_src(pic)
    out = f"{OUT}/png-{pic.replace('/', '_')}.png"
    run(["gst-launch-1.0", "-q", "filesrc", f"location={src}", "!", "pngdec", "!", "videoconvert", "!",
         "pngenc", "!", "filesink", f"location={out}"])
    s = float(run([SSIM, src, out]).stdout.strip())
    size = os.path.getsize(out)
    os.remove(out)
    w, h = dims(src)
    r = {"key": k, "kind": "png", "pic": pic, "bytes": size, "bpp": size * 8 / (w * h), "ssimulacra2": s,
         "width": w, "height": h}
    record(r)
    return r


def pool(workers, jobs):
    """Run (fn, args) jobs; stop submitting past the deadline; report errors, never hide them."""
    errors = 0
    done = 0
    with ThreadPoolExecutor(workers) as ex:
        futs = {}
        for fn, args in jobs:
            futs[ex.submit(lambda fn=fn, args=args: None if late() else fn(*args))] = (fn.__name__, args)
        for f in as_completed(futs):
            try:
                if f.result() is not None:
                    done += 1
            except Exception as e:
                errors += 1
                print("ERROR", futs[f], str(e)[:1500], flush=True)
    print(f"pool: {done} done, {errors} errors, {len(futs)} jobs, t={time.monotonic() - T0:.0f}s", flush=True)
    return errors


def main():
    os.makedirs(OUT, exist_ok=True)
    load()
    phase = sys.argv[1]
    clips = [c["clip"] for c in CLIPS]
    err = 0
    if phase in ("v1", "all"):
        err += pool(16, [(video_eval, ("x264", c, ANCHOR[s])) for c in clips for s in STEPS])
        err += pool(16, [(v1_search, (e, c, s)) for e in ("x265", "svtav1") for c in clips for s in STEPS])
    if phase in ("v2", "all"):
        err += pool(20, [(v2_search, (e, c, s)) for e in ("vp9rt", "svtav1rt", "x264rt") for c in clips for s in STEPS]
                    + [(camera_rate, ("vp9rt", c, 0.1)) for c in clips]
                    + [(camera_rate, ("x264rt", c, 0.15)) for c in clips])
    if phase in ("p", "all"):
        err += pool(48, [(png_eval, (p,)) for p in PICS]
                    + [(jpeg_eval, (path, p, q)) for path in JPEG_PATHS for p in PICS for q in QS])
    kinds = {}
    for r in cache.values():
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    print("cache:", json.dumps(kinds), "late:", late(), flush=True)
    sys.exit(1 if err else (2 if late() else 0))


main()
