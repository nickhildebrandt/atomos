#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""encoding lab 2: the quality upstream GNOME Camera (6a81ba8) records at.

Runs inside the throwaway root (run.sh), data at /mnt. Each of measurement
0366's eight references is encoded as upstream's encodebin does it --
`recording_bitrate` = width x height x fps x 0.1 / 1024 kbit/s, at least
DEFAULT_BITRATE 2048 (aperture/src/viewfinder.rs:908-987, utils.rs:157-172)
-- by its H.264 encoders openh264enc (bitrate x 1024 bit/s) and x264enc
(bitrate kbit/s, tune zerolatency, speed-preset faster), and by vp8enc
(its "Profile Realtime" preset's properties, target-bitrate as upstream
writes it), then measured by XPSNR against the reference as in 0366.

usage: upstream.py '<vp8 preset properties>' [encoders, comma-separated]
"""
import json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

LAB = "/mnt"
REF = f"{LAB}/ref"
OUT = f"{LAB}/out2"
RES = f"{LAB}/upstream.jsonl"
CLIPS = json.load(open(f"{LAB}/clips.json"))
VP8_PRESET = sys.argv[1].split() if len(sys.argv) > 1 else []
XP = re.compile(r"XPSNR average, (\d+) frames\s+y:\s*([\d.]+|inf)\s+u:\s*([\d.]+|inf)\s+v:\s*([\d.]+|inf)")


def kbit(c, fps):
    """aperture's recording_bitrate, then .max(DEFAULT_BITRATE)."""
    return max(round(c["width"] * c["height"] * fps * 0.1 / 1024.0), 2048)


ENCODERS = {
    "openh264": lambda b: ["openh264enc", f"bitrate={b * 1024}", "!", "h264parse"],
    "x264": lambda b: ["x264enc", f"bitrate={b}", "tune=zerolatency", "speed-preset=faster", "!", "h264parse"],
    "vp8": lambda b: ["vp8enc", *VP8_PRESET, f"target-bitrate={b}"],
    # the control: x264enc at constant rate factor 23, medium -- 0366's Standard anchor by FFmpeg's libx264;
    # in pass=qual x264enc caps the rate at `bitrate` (default 2048 kbit/s), so the cap is lifted to its maximum
    "x264crf23": lambda b: ["x264enc", "pass=qual", "quantizer=23", "bitrate=2048000", "speed-preset=medium", "!", "h264parse"],
}
ONLY = sys.argv[2].split(",") if len(sys.argv) > 2 else ["openh264", "x264", "vp8"]
RES = f"{LAB}/upstream-{'-'.join(ONLY)}.jsonl"


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{p.stderr[-2500:]}")
    return p


def one(enc, c):
    clip = c["clip"]
    fps = 25 if c["kind"] == "derf" else 24
    b = kbit(c, fps)
    ref = f"{REF}/{clip}.y4m"
    out = f"{OUT}/{enc}-{clip}.mkv"
    stats = f"{OUT}/{enc}-{clip}.xp"
    try:
        run(["gst-launch-1.0", "-q", "filesrc", f"location={ref}", "!", "y4mdec", "!",
             *ENCODERS[enc](b), "!", "matroskamux", "!", "filesink", f"location={out}"])
        size = os.path.getsize(out)
        # Decoded to raw pictures first: GStreamer's stream carries BT.709 colour tags (y4mdec's caps), the
        # reference none, and FFmpeg 7.1's filter graph then converts one to the other before xpsnr (diag4.sh:
        # 31.73 dB from the Matroska file, 38.08 from the same pictures raw, 38.11 for FFmpeg's own encode).
        raw = f"{OUT}/{enc}-{clip}.yuv"
        run(["ffmpeg", "-nostdin", "-v", "error", "-y", "-i", out, "-f", "rawvideo", "-pix_fmt", "yuv420p", raw])
        dims = f"{c['width']}x{c['height']}"
        run(["ffmpeg", "-nostdin", "-v", "error", "-f", "rawvideo", "-pix_fmt", "yuv420p", "-s", dims, "-r", str(fps),
             "-i", raw, "-i", ref, "-lavfi",
             f"[0:v]settb=1/{fps},setpts=N[a];[1:v]settb=1/{fps},setpts=N[b];[a][b]xpsnr=stats_file={stats}",
             "-f", "null", "-"])
        m = XP.search(open(stats).read())
        os.remove(out)
        os.remove(raw)
        os.remove(stats)
        frames = c["frames_expected"]
        r = {"enc": enc, "clip": clip, "kbit": b, "bpp": b * 1024 / (c["width"] * c["height"] * fps),
             "bytes": size, "actual_bpp": size * 8 / (frames * c["width"] * c["height"]),
             "frames": int(m.group(1)), "frames_expected": frames,
             "xpsnr_y": float(m.group(2)), "xpsnr_u": float(m.group(3)), "xpsnr_v": float(m.group(4))}
    except Exception as e:  # recorded, not hidden
        r = {"enc": enc, "clip": clip, "kbit": b, "error": str(e)[-1500:]}
    print(json.dumps(r), flush=True)
    return r


def main():
    os.makedirs(OUT, exist_ok=True)
    with ThreadPoolExecutor(8) as pool:
        rs = list(pool.map(lambda a: one(*a), [(e, c) for e in ONLY for c in CLIPS]))
    with open(RES, "w") as fh:
        for r in rs:
            fh.write(json.dumps(r) + "\n")
    sys.exit(1 if any("error" in r for r in rs) else 0)


main()
