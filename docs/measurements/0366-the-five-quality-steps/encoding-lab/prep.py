#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""encoding lab, preparation inside the throwaway root (run.sh): the eight
10 s video references (y4m, 8-bit 4:2:0) and one RGB PNG frame of each."""
import json, os, subprocess, sys

LAB = "/mnt"
REF = f"{LAB}/ref"
# name, source, start s, width, height, rate handling
CLIPS = [
    ("crowd_run", "src/crowd_run_1080p50.y4m", 0, 1920, 1080, "derf"),
    ("ducks_take_off", "src/ducks_take_off_1080p50.y4m", 0, 1920, 1080, "derf"),
    ("tos_040", "src/tos.mov", 40, 1920, 800, "tos"),
    ("tos_360", "src/tos.mov", 360, 1920, 800, "tos"),
    ("park_joy", "src/park_joy_1080p50.y4m", 0, 1280, 720, "derf"),
    ("in_to_tree", "src/in_to_tree_1080p50.y4m", 0, 1280, 720, "derf"),
    ("old_town_cross", "src/old_town_cross_1080p50.y4m", 0, 1280, 720, "derf"),
    ("tos_240", "src/tos.mov", 240, 1280, 534, "tos"),
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        print("FAILED", cmd, p.stderr[-3000:], flush=True)
        sys.exit(1)
    return p.stdout


def main():
    os.makedirs(REF, exist_ok=True)
    meta = []
    for name, src, start, w, h, kind in CLIPS:
        out = f"{REF}/{name}.y4m"
        scale = [] if (w, h) in ((1920, 1080), (1920, 800)) else [f"scale={w}:{h}:flags=lanczos"]
        if kind == "derf":
            # 50 fps -> 25 fps by keeping every second frame (frames 0, 2, 4, ...): 250 frames, 10 s
            vf = ",".join(["framestep=2"] + scale)
            cmd = ["ffmpeg", "-nostdin", "-v", "error", "-y", "-i", f"{LAB}/{src}", "-vf", vf,
                   "-frames:v", "250", "-pix_fmt", "yuv420p", "-f", "yuv4mpegpipe", out]
            frames, mid = 250, 125
        else:
            # Tears of Steel at its own 24 fps: 240 frames, 10 s from `start`
            vf = ",".join(scale) if scale else "null"
            cmd = ["ffmpeg", "-nostdin", "-v", "error", "-y", "-ss", str(start), "-i", f"{LAB}/{src}",
                   "-an", "-vf", vf, "-frames:v", "240", "-pix_fmt", "yuv420p", "-f", "yuv4mpegpipe", out]
            frames, mid = 240, 120
        if not (os.path.exists(out) and os.path.getsize(out) > 0):
            run(cmd)
        probe = run(["ffprobe", "-v", "error", "-count_frames", "-show_entries",
                     "stream=width,height,r_frame_rate,pix_fmt,nb_read_frames", "-of", "json", out])
        st = json.loads(probe)["streams"][0]
        png = f"{REF}/{name}.png"
        if not os.path.exists(png):
            run(["ffmpeg", "-nostdin", "-v", "error", "-y", "-i", out, "-vf",
                 f"select=eq(n\\,{mid}),scale=in_color_matrix=bt709:in_range=tv:out_range=pc,format=rgb24",
                 "-frames:v", "1", png])
        m = {"clip": name, "source": src, "start_s": start, "width": w, "height": h, "kind": kind,
             "frames_expected": frames, "picture_frame": mid, "probe": st,
             "y4m_bytes": os.path.getsize(out), "png_bytes": os.path.getsize(png)}
        print(json.dumps(m), flush=True)
        meta.append(m)
        if int(st["nb_read_frames"]) != frames or (int(st["width"]), int(st["height"])) != (w, h):
            print("MISMATCH", name, flush=True)
            sys.exit(1)
    with open(f"{LAB}/clips.json", "w") as fh:
        json.dump(meta, fh, indent=1)
    print(run(["sha256sum"] + [f"{REF}/{c[0]}.y4m" for c in CLIPS] + [f"{REF}/{c[0]}.png" for c in CLIPS]))


main()
