# 0366 -- The five quality steps at equal perceived quality

**Date:** 2026-12-25 · **Block:** encoding (roadmap M22.213)
**Question:** Which setting of each encoder gives each of
`atomos-encoding`'s five quality steps -- Smallest, Small, Standard, High,
Best -- so that a step looks the same whatever the encoder: a constant
rate factor for converting, bits per pixel and frame for recording, a
JPEG quality for pictures?
**Answer:** **Converting, at x264's XPSNR at CRF 33, 28, 23, 20 and 17:
x265 34/29/24/20/17, SVT-AV1 55/42/27/18/12. Recording, bits per pixel
and frame with a key frame every 2 s: VP9 (libvpx real time)
0.031/0.092/0.282/0.758/1.463, AV1 (SVT-AV1 preset 11)
0.035/0.106/0.332/0.745/1.817, H.264 (x264 veryfast zerolatency, the
card's stand-in) 0.048/0.099/0.211/0.426/0.861. JPEG at SSIMULACRA2 50
to 90: quality 40/52/72/89/98 -- fed I420 in full range, without which
every JPEG `jpegenc` writes from limited-range frames is washed out.** The
Camera's rates before (VP9 0.1, H.264 0.15 bpp) sit at Small; its JPEG
quality 95 between High and Best. Taken into `atomos_encoding::step`
(a median's half to the better picture); sound and the cards'
encoders unmeasured. Addendum: upstream's own recordings, by
`openh264enc` at 0.1 bpp, lie between Smallest and Small in the median
and at most at Small on any clip.
**Where:**
- the build VM atomos-build19 (AMD EPYC 9V45, 64 threads given to the VM,
  251 GiB memory, kernel 6.12.122+deb13-cloud-amd64), under the slot user
  lane41, in a throwaway Debian 13 root file system (mmdebstrap
  `--mode=unshare --variant=apt`, run under bwrap) at
  `/srv/work/slots/<slot>/encoding-lab`, removed after the run;
- harness and raw results (`results.jsonl.zst`, 6,334 records, and
  `tables.txt`, `analyze.py`'s reading of them) in
  [0366-the-five-quality-steps/encoding-lab/](0366-the-five-quality-steps/encoding-lab/),
  the lab's scripts as they ran with the repository's licence line added,
  their lab directory made `${TMPDIR:-/tmp}/encoding-lab` and their check
  for the slot's account left out; each step ran on the VM as lane41 as
  `bash -c "$(bash docs/measurements/0366-the-five-quality-steps/encoding-lab/ship.sh <step>.sh...)"`,
  the steps `mkroot.sh fetch.sh build_ssim.sh info.sh tosframes.sh`, then
  `mkroot.sh fetch.sh tosframes.sh probe2.sh`, `prep.sh`, `lab.sh` and
  `final.sh`.

The runs' logs -- among them the SHA-256 of every source and reference
(`step2.log`, `step3.log`) and the addendum's void first run (its
`step2.log`) -- are not in the repository, for they name the account
the runs were driven from.

Load average of the VM from other lanes: 33 to 140 on 64 threads during
the runs. **No time figure is claimed.**

## Question

atomos-encoding offers five quality steps -- Smallest, Small, Standard,
High, Best -- for converting (constant quality), for recording (a target
bit rate) and for pictures (JPEG quality). Which encoder setting gives
each step, so that a step looks the same whatever the encoder?

## Method

### Corpus

Video, eight clips of 10 s, 8-bit 4:2:0, kept as y4m references:

| Clip | Source | Start | Size | Rate, frames |
|---|---|---|---|---|
| crowd_run | Xiph derf `crowd_run_1080p50.y4m` | 0 s | 1920x1080 | 25 fps, 250 |
| ducks_take_off | Xiph derf `ducks_take_off_1080p50.y4m` | 0 s | 1920x1080 | 25 fps, 250 |
| tos_040 | Tears of Steel `tears_of_steel_1080p.mov` | 40 s | 1920x800 | 24 fps, 240 |
| tos_360 | Tears of Steel | 360 s | 1920x800 | 24 fps, 240 |
| park_joy | Xiph derf `park_joy_1080p50.y4m` | 0 s | 1280x720 | 25 fps, 250 |
| in_to_tree | Xiph derf `in_to_tree_1080p50.y4m` | 0 s | 1280x720 | 25 fps, 250 |
| old_town_cross | Xiph derf `old_town_cross_1080p50.y4m` | 0 s | 1280x720 | 25 fps, 250 |
| tos_240 | Tears of Steel | 240 s | 1280x534 | 24 fps, 240 |

- The derf sequences are 10 s at 50 fps; they were taken at 25 fps by
  dropping every second frame (FFmpeg `framestep=2`: frames 0, 2, 4, ...),
  not by blending.
- Tears of Steel (live action, CC-BY) is the Blender Foundation's 1080p
  master, H.264 1920x800 24 fps at 6.2 Mbit/s, so its clips carry that
  master's own compression; kept at 24 fps. The three starts were chosen
  from a contact sheet of 22 offsets as live-action scenes (Amsterdam
  bridge, the room, two people under trees).
- Scaling to 720 lines: `scale=W:H:flags=lanczos`.
- "1080 lines" below means the four 1920-wide clips (two of them 1920x800),
  "720 lines" the four 1280-wide ones (one of them 1280x534).

Pictures: the Kodak 24 (768x512 or 512x768 PNG, r0k.us) and one frame of
each clip at its full size (frame 125 of the derf clips, 120 of the Tears
of Steel clips), turned to RGB PNG with
`scale=in_color_matrix=bt709:in_range=tv:out_range=pc,format=rgb24`.
32 pictures. SHA-256 of every source and reference are in step2.log and
step3.log.

### Metrics

- **Video: XPSNR**, FFmpeg 7.1.6's built-in `xpsnr` filter, its luma value
  (XPSNR-Y, dB; u and v are recorded too). VMAF was not available: Debian
  13's FFmpeg (7:7.1.6-0+deb13u1) has no `libvmaf` filter (only
  `vmafmotion`) and Debian has no `vmaf` package (sources.debian.org
  knows neither `vmaf` nor `libvmaf`). Both inputs are put on frame
  indices before the filter (`settb=1/fps,setpts=N`), as Matroska's time
  base (1/1000) against y4m's made the filter warn "not matching
  timebases ... results may be incorrect" in the probe. All 998 encodes
  were measured over every frame (frame count = reference's, no mismatch).
- **Pictures: SSIMULACRA2**, cloudinary/ssimulacra2 tag v2.1 (tarball
  SHA-256 70eedc00b7f6a006d93c82dc10c72484e2bda91ed455f785e7fa7a3192a9e6d6),
  built in the root (CMake Release, libhwy 1.2.0, liblcms2, libjpeg-turbo
  2.1.5).

### Tools (all Debian 13 packages in the root)

FFmpeg 7:7.1.6-0+deb13u1 with libx264 0.164.3108 31e19f9
(libx264-164 2:0.164.3108+git31e19f9-2+b1), x265 4.1+1-1d117be
(libx265-215 4.1-2), SVT-AV1 v2.3.0 (libsvtav1enc2 2.3.0+dfsg-1), libvpx
v1.15.0 (libvpx9 1.15.0-2.1+deb13u1) -- the libraries GStreamer's
`x264enc`, `x265enc`, `svtav1enc` and `vp9enc` wrap. GStreamer 1.26.2
(gstreamer1.0-tools 1.26.2-2, gstreamer1.0-plugins-good
1.26.2-1+deb13u3: `jpegenc`, `pngenc`, `pngdec`), libjpeg62-turbo
1:2.1.5-4, libpng16-16t64 1.6.48-1+deb13u6.

### V1: constant quality (converting)

Encodes, video only, into Matroska (`ffmpeg -i ref.y4m -an <args> -f matroska`):

```text
x264   -c:v libx264 -preset medium -crf C -threads 4
x265   -c:v libx265 -preset medium -crf C -x265-params pools=4:log-level=error
SVT-AV1 -c:v libsvtav1 -preset 8 -crf C -pix_fmt yuv420p -svtav1-params lp=4
```

Key frames at each library's default. Targets: target(s,c) = XPSNR-Y of
x264 at CRF 33, 28, 23, 20, 17 on clip c. For x265 (CRF 0..51) and
SVT-AV1 (CRF 1..63) a bisection per clip and step found the integer CRF
pair around the target; the one closer to it was taken. Step value =
median over the eight clips. Bit rate = file bytes x 8 / clip duration
(Matroska overhead included).

### V2: target bit rate (recording)

```text
VP9     -c:v libvpx-vp9 -deadline realtime -cpu-used 8 -row-mt 1 -b:v Rk -g G -threads 4
SVT-AV1 -c:v libsvtav1 -preset 11 -b:v Rk -g G -pix_fmt yuv420p -svtav1-params rc=1:lp=4
x264    -c:v libx264 -preset veryfast -tune zerolatency -b:v Rk -g G -threads 4
```

- G = 2 x fps (50 or 48): the Camera's key frame every 2 s
  (atomos-encoding `recording::KEYFRAME_SECONDS`).
- VP9 is libvpx's VBR (its default end usage), SVT-AV1 `rc=1` (VBR),
  x264 its ABR at the bit rate.
- x264 at veryfast/zerolatency stands in for a graphics card's H.264
  encoder: no build VM has a card.
- Per clip and step: XPSNR-Y at 2.0 bit per pixel and frame first (for
  SVT-AV1 at most 100,000 kbit/s, its bound: 1.929 bpp on the two
  1920x1080 25 fps clips); if the target is not reached there, the case
  is "not reached" (n/r). Otherwise 7 bisection steps on log(bpp) between
  0.004 and that ceiling; the smallest tested rate reaching the target is
  reported (bracket width x1.05).
- bpp = target bit rate / (width x height x fps). The actual bit rate
  (file size) is reported beside it.
- The Camera's current rates: VP9 at 0.1 bpp and the H.264 stand-in at
  0.15 bpp, on every clip.

### P: pictures

```text
gst-launch-1.0 -q filesrc location=SRC.png ! pngdec ! videoconvert ! CAPS \
  ! jpegenc quality=Q idct-method=float ! filesink location=OUT.jpg
gst-launch-1.0 -q filesrc location=SRC.png ! pngdec ! videoconvert ! pngenc ! filesink location=OUT.png
ssimulacra2 SRC.png OUT.jpg
```

Q = 30, 40 and every value 50..100. Three CAPS:

| Path | CAPS | What `jpegenc` got (gst-launch -v) |
|---|---|---|
| i420 | `video/x-raw,format=I420` (the brief's) | I420, colorimetry 2:4:7:1 (BT.601, limited range) at 768x512, 2:3:7:1 (BT.709, limited range) at 1280 wide and above |
| i420full | `video/x-raw,format=I420,colorimetry=1:4:0:0` | I420 in JPEG's own colorimetry (full range, BT.601) |
| rgb | `video/x-raw,format=RGB` | RGB, sRGB |

The JPEG headers (kodim01, Q95): i420 and i420full write JFIF, 3
components, 2x2/1x1/1x1 sampling (4:2:0); rgb writes an Adobe APP14
marker with transform 0 and components R, G, B at 1x1 -- an RGB JPEG
without colour transform or subsampling.

Steps: SSIMULACRA2 50 (Smallest), 60 (Small), 70 (Standard), 80 (High),
90 (Best); per picture the smallest tested Q whose score reaches the
target; step value = median Q, Kodak and camera frames apart. bpp = file
bits / pixels. 5,088 JPEG and 32 PNG encodes, no error.

## Results

Medians over eight clips are the mean of the fourth and fifth value; a
case not reached counts as above every value, "n/r" where the median
itself is not reached.

### V1 targets: XPSNR-Y (dB) of x264 medium at the anchor CRF

| Step | CRF | crowd_run | ducks_take_off | tos_040 | tos_360 | park_joy | in_to_tree | old_town_cross | tos_240 | median |
|---|---|---|---|---|---|---|---|---|---|---|
| Smallest | 33 | 28.37 | 27.45 | 31.43 | 32.86 | 27.38 | 26.24 | 28.05 | 29.40 | 28.21 |
| Small | 28 | 31.47 | 30.59 | 34.67 | 34.99 | 31.23 | 29.47 | 29.82 | 32.42 | 31.35 |
| Standard | 23 | 34.34 | 33.67 | 38.11 | 37.05 | 35.15 | 33.05 | 31.05 | 35.21 | 34.74 |
| High | 20 | 37.14 | 35.96 | 40.11 | 38.51 | 37.52 | 36.59 | 34.40 | 36.77 | 36.95 |
| Best | 17 | 39.92 | 38.87 | 41.87 | 40.20 | 39.91 | 39.19 | 38.24 | 38.30 | 39.55 |

### V1 CRF at equal XPSNR-Y

Per clip in the order of the table above.

| Step | x264 | x265 median [min-max] | SVT-AV1 median [min-max] | x265 per clip | SVT-AV1 per clip |
|---|---|---|---|---|---|
| Smallest | 33 | 34.5 [34-35] | 55.0 [52-61] | 35 35 34 34 35 35 34 34 | 54 52 53 56 54 56 61 59 |
| Small | 28 | 29.0 [28-30] | 42.5 [38-48] | 29 30 28 29 29 29 29 29 | 43 42 38 42 43 40 48 47 |
| Standard | 23 | 24.0 [22-24] | 27.0 [22-34] | 24 24 22 23 24 24 23 24 | 30 33 24 24 34 25 22 29 |
| High | 20 | 20.0 [19-21] | 18.5 [12-28] | 20 20 19 19 21 20 19 20 | 20 27 14 12 28 19 14 18 |
| Best | 17 | 17.0 [15-17] | 12.0 [6-21] | 17 17 16 15 17 17 15 17 | 16 21 8 6 20 14 10 10 |

Distance of the chosen CRF's XPSNR-Y from the target: x265 median 0.122
dB, at most 0.345; SVT-AV1 median 0.074 dB, at most 0.514 (40 cases
each).

### V1 bit rate, kbit/s, median [min-max] over the four clips of a size

| Step | Size | x264 | x265 | SVT-AV1 |
|---|---|---|---|---|
| Smallest | 1080 lines | 3,411 [549-6,909] | 2,801 [281-5,490] | 2,513 [219-5,190] |
| Smallest | 720 lines | 652 [342-2,649] | 489 [228-2,501] | 378 [150-2,385] |
| Small | 1080 lines | 6,686 [960-15,808] | 6,757 [535-12,744] | 6,433 [465-13,668] |
| Small | 720 lines | 1,439 [616-6,294] | 1,399 [458-7,213] | 1,208 [327-6,706] |
| Standard | 1080 lines | 13,311 [1,995-33,635] | 13,795 [1,376-30,678] | 18,154 [1,571-31,266] |
| Standard | 720 lines | 3,670 [1,239-13,519] | 3,696 [977-14,690] | 5,533 [987-14,666] |
| High | 1080 lines | 20,875 [3,361-54,513] | 23,415 [2,838-55,870] | 32,314 [4,029-58,203] |
| High | 720 lines | 7,912 [1,979-20,373] | 8,390 [1,838-21,290] | 12,737 [1,995-22,339] |
| Best | 1080 lines | 33,795 [5,672-88,534] | 35,547 [5,938-85,747] | 46,988 [10,347-81,697] |
| Best | 720 lines | 17,576 [3,215-30,009] | 18,152 [2,963-33,281] | 22,198 [4,153-33,590] |

Bit rate against x264's on the same clip, median [min-max] over eight:

| Step | x265 | SVT-AV1 |
|---|---|---|
| Smallest | 0.75 [0.51-0.94] | 0.59 [0.40-0.90] |
| Small | 0.89 [0.56-1.15] | 0.84 [0.48-1.07] |
| Standard | 1.00 [0.69-1.09] | 1.17 [0.79-1.65] |
| High | 1.04 [0.84-1.15] | 1.19 [0.98-2.36] |
| Best | 1.04 [0.92-1.23] | 1.29 [0.92-2.05] |

### V2 bits per pixel and frame reaching the step's target

Target bit rate's bpp, median [min-max] over eight clips:

| Step | VP9 real time | SVT-AV1 preset 11 | x264 veryfast zerolatency |
|---|---|---|---|
| Smallest | 0.031 [0.017-0.204] | 0.035 [0.015-0.138] | 0.048 [0.027-0.185] |
| Small | 0.092 [0.036-0.466] | 0.106 [0.037-0.444] | 0.099 [0.048-0.403] |
| Standard | 0.282 [0.085-1.117] | 0.332 [0.132-0.965] | 0.211 [0.094-0.795] |
| High | 0.758 [0.160-1.729] | 0.745 [0.260-1.424] | 0.426 [0.145-1.231] |
| Best | 1.463 [0.332-n/r], 3 n/r | 1.817 [0.624-n/r], 2 n/r | 0.861 [0.236-1.905] |

Per clip (crowd_run, ducks_take_off, tos_040, tos_360, park_joy,
in_to_tree, old_town_cross, tos_240):

| Codec | Step | bpp per clip |
|---|---|---|
| VP9 | Smallest | 0.132 0.204 0.039 0.019 0.168 0.023 0.017 0.021 |
| VP9 | Small | 0.316 0.466 0.089 0.036 0.444 0.094 0.052 0.045 |
| VP9 | Standard | 0.795 1.064 0.248 0.085 1.117 0.316 0.168 0.120 |
| VP9 | High | 1.569 1.729 0.444 0.160 1.729 0.721 0.795 0.225 |
| VP9 | Best | n/r n/r 0.655 0.332 n/r 1.356 1.569 0.444 |
| SVT-AV1 | Smallest | 0.107 0.112 0.036 0.015 0.138 0.034 0.021 0.018 |
| SVT-AV1 | Small | 0.280 0.294 0.103 0.037 0.444 0.109 0.064 0.048 |
| SVT-AV1 | Standard | 0.667 0.735 0.332 0.132 0.965 0.332 0.214 0.153 |
| SVT-AV1 | High | 1.249 1.249 0.655 0.260 1.424 0.835 0.539 0.316 |
| SVT-AV1 | Best | n/r 1.929 n/r 0.721 1.905 1.569 1.729 0.624 |
| x264 | Smallest | 0.138 0.177 0.052 0.027 0.185 0.043 0.034 0.039 |
| x264 | Small | 0.273 0.384 0.099 0.048 0.403 0.099 0.061 0.070 |
| x264 | Standard | 0.466 0.795 0.185 0.094 0.795 0.236 0.109 0.145 |
| x264 | High | 0.757 1.231 0.273 0.145 1.117 0.566 0.287 0.214 |
| x264 | Best | 1.231 1.905 0.403 0.236 1.569 0.965 0.757 0.316 |

Not reached at the ceiling (XPSNR-Y there against the target): VP9 Best
on ducks_take_off 36.80 < 38.87, crowd_run 39.19 < 39.92, park_joy 38.43
< 39.91 (2.0 bpp); SVT-AV1 Best on tos_040 41.70 < 41.87 (2.0 bpp),
crowd_run 39.86 < 39.92 (1.929 bpp, 100,000 kbit/s).

Actual bpp (file size) at the found rate, median [min-max] over the
clips reached:

| Step | VP9 | SVT-AV1 | x264 |
|---|---|---|---|
| Smallest | 0.047 [0.027-0.224] | 0.031 [0.012-0.145] | 0.054 [0.030-0.181] |
| Small | 0.117 [0.049-0.458] | 0.101 [0.030-0.457] | 0.109 [0.052-0.396] |
| Standard | 0.309 [0.103-0.922] | 0.326 [0.097-1.005] | 0.220 [0.098-0.799] |
| High | 0.694 [0.184-1.305] | 0.738 [0.191-1.523] | 0.429 [0.148-1.234] |
| Best | 0.562 [0.330-1.169] (5) | 1.783 [0.443-2.143] (6) | 0.863 [0.235-1.917] |

Actual against target bit rate at the found rate: VP9 1.10
[0.73-1.64] (37 cases), SVT-AV1 1.00 [0.67-1.11] (38), x264 1.02
[0.97-1.14] (40). VP9 overshoots at low rates and undershoots at high
ones.

### The Camera's current rates

XPSNR-Y per clip and the highest step whose target it reaches:

| Clip | VP9 at 0.1 bpp | actual bpp | H.264 stand-in at 0.15 bpp | actual bpp |
|---|---|---|---|---|
| crowd_run | 27.44, below Smallest | 0.122 | 28.79, Smallest | 0.151 |
| ducks_take_off | 25.23, below Smallest | 0.123 | 26.77, below Smallest | 0.153 |
| tos_040 | 34.95, Small | 0.120 | 36.99, Small | 0.161 |
| tos_360 | 37.53, Standard | 0.118 | 38.70, High | 0.153 |
| park_joy | 25.85, below Smallest | 0.144 | 26.52, below Smallest | 0.146 |
| in_to_tree | 29.64, Small | 0.132 | 31.20, Small | 0.159 |
| old_town_cross | 30.51, Small | 0.120 | 32.23, Standard | 0.154 |
| tos_240 | 34.65, Small | 0.127 | 35.51, Standard | 0.153 |

Median step reached: Small for both (steps 0,0,2,3,0,2,2,2 for VP9 and
1,0,2,4,0,2,3,3 for H.264, 0 = below Smallest).

### P: JPEG, path i420full (I420 in colorimetry 1:4:0:0)

Smallest Q reaching the target, median [min-max]; bpp at that Q over the
pictures that reach it; pictures reaching it.

| Step | Target | Kodak Q | Kodak bpp | reached | Camera Q | Camera bpp | reached |
|---|---|---|---|---|---|---|---|
| Smallest | 50 | 40.0 [30-50] | 0.72 [0.47-1.32] | 24/24 | 40.0 [30-50] | 0.78 [0.36-1.28] | 8/8 |
| Small | 60 | 50.0 [40-61] | 0.85 [0.56-1.53] | 24/24 | 51.5 [40-60] | 0.89 [0.36-1.70] | 8/8 |
| Standard | 70 | 68.0 [61-77] | 1.15 [0.66-2.10] | 24/24 | 72.0 [58-79] | 1.32 [0.45-2.49] | 8/8 |
| High | 80 | 85.0 [81-90] | 1.89 [1.05-3.23] | 24/24 | 88.5 [78-93] | 2.41 [0.67-4.13] | 8/8 |
| Best | 90 | 98.0 [96-n/r] | 4.82 [3.45-6.96] | 22/24 | n/r [96-n/r] | 3.20 [2.77-3.63] | 2/8 |

A Q of 30 means "30 or lower" (the lowest tested).

At Q95: Kodak SSIMULACRA2 88.0 [85.9-89.2], 3.20 [2.35-5.21] bpp; camera
frames 85.5 [81.7-89.4], 3.69 [1.62-5.28] bpp. At Q100: Kodak 91.7
[89.5-93.5], 6.49 bpp; camera frames 88.8 [83.4-92.1], 7.49 bpp.

### P: JPEG, path i420 (the brief's caps; videoconvert's own colorimetry)

| Step | Target | Kodak Q | Kodak bpp | reached | Camera Q | Camera bpp | reached |
|---|---|---|---|---|---|---|---|
| Smallest | 50 | 78.0 [58-n/r] | 1.30 [0.67-5.25] | 23/24 | n/r [82-n/r] | 2.02 [1.10-2.37] | 4/8 |
| Small | 60 | n/r [84-n/r] | 3.34 [1.22-5.66] | 7/24 | n/r | - | 0/8 |
| Standard | 70 | n/r | - | 0/24 | n/r | - | 0/8 |
| High | 80 | n/r | - | 0/24 | n/r | - | 0/8 |
| Best | 90 | n/r | - | 0/24 | n/r | - | 0/8 |

At Q95: Kodak SSIMULACRA2 56.9 [46.4-64.5], 2.95 [2.17-4.90] bpp; camera
frames 47.4 [36.0-53.5], 3.40 [1.50-4.96] bpp. At Q100: Kodak 58.0
[47.5-66.0]; camera frames 48.2 [36.4-54.7].

### P: JPEG, path rgb (RGB JPEG, no transform, no subsampling)

| Step | Target | Kodak Q | Kodak bpp | reached | Camera Q | Camera bpp | reached |
|---|---|---|---|---|---|---|---|
| Smallest | 50 | 30.0 [30-30] | 1.61 [1.06-3.09] | 24/24 | 30.0 [30-30] | 1.59 [0.78-2.91] | 8/8 |
| Small | 60 | 30.0 [30-40] | 1.78 [1.06-3.72] | 24/24 | 30.0 [30-40] | 1.83 [0.78-3.51] | 8/8 |
| Standard | 70 | 50.0 [40-57] | 2.31 [1.25-4.74] | 24/24 | 50.0 [40-57] | 2.43 [0.91-4.17] | 8/8 |
| High | 80 | 74.0 [64-79] | 3.55 [1.74-7.23] | 24/24 | 72.5 [58-79] | 3.88 [1.17-6.46] | 8/8 |
| Best | 90 | 93.0 [90-94] | 7.19 [4.07-12.38] | 24/24 | 93.0 [88-95] | 9.44 [2.53-11.60] | 8/8 |

At Q95: Kodak 92.4 [90.9-93.3], 8.69 [6.23-14.39] bpp; camera frames 92.4
[90.7-93.4], 9.94 [4.31-13.59] bpp.

### P: PNG, `pngenc` at its default compression level (6)

| Pictures | bpp median [min-max] | SSIMULACRA2 |
|---|---|---|
| Kodak 24 | 14.63 [11.28-19.45] | 100.00 (lossless) |
| camera frames 8 | 17.21 [10.70-22.08] | 100.00 (lossless) |

## Conclusions

**V1, converting, CRF per step (Smallest, Small, Standard, High, Best),
median over eight clips at equal XPSNR-Y:**

| Encoder | Smallest | Small | Standard | High | Best |
|---|---|---|---|---|---|
| x264 medium (anchor) | 33 | 28 | 23 | 20 | 17 |
| x265 medium | 34.5 | 29 | 24 | 20 | 17 |
| SVT-AV1 preset 8 | 55 | 42.5 | 27 | 18.5 | 12 |

x265's per-clip values lie within 1 to 2 of the median; SVT-AV1's spread
widely (6 to 21 at Best). A median of .5 lies between two integer CRFs.

**V2, recording, bits per pixel and frame per step (target rate):**

| Codec | Smallest | Small | Standard | High | Best |
|---|---|---|---|---|---|
| VP9 real time | 0.031 | 0.092 | 0.282 | 0.758 | 1.463 (3 of 8 n/r) |
| SVT-AV1 preset 11 | 0.035 | 0.106 | 0.332 | 0.745 | 1.817 (2 of 8 n/r) |
| x264 veryfast zerolatency | 0.048 | 0.099 | 0.211 | 0.426 | 0.861 |

The Camera's current VP9 rate, 0.1 bpp, sits at Small in the median and
leaves three of eight clips below Smallest; the H.264 stand-in's 0.15 bpp
too, two of eight below Smallest.

**P, JPEG through `jpegenc` (I420 in colorimetry 1:4:0:0):**

| Pictures | Smallest | Small | Standard | High | Best |
|---|---|---|---|---|---|
| Kodak, Q | 40 | 50 | 68 | 85 | 98 (22 of 24) |
| Kodak, bpp | 0.72 | 0.85 | 1.15 | 1.89 | 4.82 |
| camera frames, Q | 40 | 51.5 | 72 | 88.5 | not reached (2 of 8) |
| camera frames, bpp | 0.78 | 0.89 | 1.32 | 2.41 | 3.20 (the 2) |

SSIMULACRA2 90 is beyond 4:2:0 JPEG for most camera frames: Q100 reaches
88.8 in the median. The Camera's Q95 gives 88.0 (Kodak) and 85.5 (camera
frames), between High and Best, at 3.20 and 3.69 bpp.

**PNG:** 14.63 bpp (Kodak) and 17.21 bpp (camera frames) in the median.

**Taken into `atomos_encoding::step`:** a median's half (34.5, 42.5,
18.5, 51.5, 88.5) to the better picture, so x265 34, SVT-AV1 42 and 18,
JPEG 52 and 89; JPEG's Best is the Kodak median, 98, which few camera
frames reach at all; its size at Best is the Kodak pictures' median bits
per pixel at quality 98, 4.64 (`results.jsonl`, the 24 pictures' records
with `path` `i420full` and `q` 98), since no camera frame was encoded
there.

**Oddities:**
- **The brief's JPEG pipeline loses its colours.** `videoconvert !
  video/x-raw,format=I420 ! jpegenc` hands `jpegenc` limited-range YUV
  (2:4:7:1 at 768x512, BT.709 2:3:7:1 at HD sizes), and `jpegenc` writes
  it as JFIF, which every decoder reads as full-range BT.601: SSIMULACRA2
  stays at or below 65.95 at any Q (kodim12 at Q100; 47.4 at Q95 for camera frames). With
  `colorimetry=1:4:0:0` in the caps Q95 scores 81.7 to 89.4. Whatever
  feeds the Camera's `jpegenc` should be asked for that colorimetry; what
  the Camera's own `videoconvert ! videoflip ! jpegenc` negotiates from a
  camera's frames was not measured here.
- `jpegenc` fed RGB writes an RGB JPEG (Adobe transform 0, no
  subsampling): 2.7 times the bytes of i420full at Q95.
- Under XPSNR-Y, SVT-AV1 at preset 8 needs more bits than x264 from
  Standard up (1.17 to 1.29 in the median) and x265 no fewer from Standard
  up. XPSNR is of the PSNR family and does not reward x265's and SVT-AV1's
  psycho-visual tuning; VMAF could rank them otherwise. The steps hold
  the metric equal, which is what was asked.
- SVT-AV1 refuses more than 100,000 kbit/s ("The target bit rate must be
  between [0, 100000] kbps"); its `lp=4` is read as `level_of_parallelism`
  ("logical_processors will be deprecated in v3.0").
- Five neighbouring pairs of SVT-AV1 real-time encodes lose up to 0.09 dB
  for a higher rate (not monotone); the bisection assumes monotony.
- The first run's mkroot step ended 1 only because `du` cannot read the
  root's 0700 directories (owned by the slot's subordinate ids); the root
  was complete. Tears of Steel's zip was unpacked inside the root (the VM
  has no `unzip`).

**Not measured:** hardware (graphics card) encoders -- the H.264 numbers
are x264's stand-in; sound; encoding times and processor load (the VM was
shared, load 33 to 140 on 64 threads); 10-bit; key-frame distances other
than the library defaults (V1) and 2 s (V2); VMAF.

## Addendum (2026-12-25, the block's review): upstream's own recording quality

**Question:** At which step does upstream GNOME Camera record, measured as
above, so that no step "Automatic" takes falls below it (the coordinator
on the block's review)?
**Answer:** **Upstream (6a81ba8) records H.264 at 0.1 bit a pixel and at
least 2,048 kbit/s by `openh264enc`, which it ranks first: XPSNR-Y 28.55
dB in the median, between Smallest (28.21) and Small (31.35); at most
Small on any clip, so Standard is the lowest step at least upstream's on
every clip. By `x264enc`, its fallback: 30.06 dB in the median, above
Standard on one clip (tos_360) and level with it on another (tos_240).
Its VP8 records below Smallest on every clip.**
**Where:** atomos-build19 as above, a new throwaway root at the same path
(Debian 13 with `gstreamer1.0-plugins-bad` 1.26.2-3+deb13u4,
`libopenh264-8` 2.6.0+dfsg-2, `gstreamer1.0-plugins-ugly`
1.26.3-4+deb13u1), removed after the run; the same eight references, made
anew by the same `prep.py` with the same SHA-256; harness and results
(`upstream.jsonl`) in
[0366-the-five-quality-steps/encoding-lab2/](0366-the-five-quality-steps/encoding-lab2/),
run as the first lab's, the steps `mkroot.sh fetch.sh prep.sh info.sh`,
then `upstream.sh` (with
`VP8_PRESET='deadline=1 cpu-used=4 lag-in-frames=0'`), `control.sh`,
`diag.sh` to `diag4.sh`, `upstream.sh` again and `final.sh`; upstream's
sources read are GNOME Camera's at 6a81ba8.

### Method

Upstream's encoding, from its sources at 6a81ba8
(`aperture/src/viewfinder.rs:908-1118`, `aperture/src/utils.rs:157-195`,
`src/widgets/camera.rs:283-290`): a video is H.264 in MP4 wherever
`openh264enc` or `x264enc` exists, else VP8 in `WebM`; hardware encoding
is off by default (`enable-hardware-encoding` false). The bit rate is
`recording_bitrate`, width x height x frame rate x 0.1 / 1024 kbit/s, at
least `DEFAULT_BITRATE` 2048; `openh264enc` (rank PRIMARY, set by
upstream) gets it times 1024 bit/s and its own defaults otherwise,
`x264enc` (PRIMARY - 1) it in kbit/s with `tune=zerolatency` and
`speed-preset=faster` (its default pass, `cbr`, holds the rate with a
600 ms buffer), `vp8enc` the preset "Profile Realtime" (`deadline=1
cpu-used=4 lag-in-frames=0`) and the same number as `target-bitrate`,
which `vp8enc` reads in bit/s. Each reference through `filesrc ! y4mdec
! <encoder> ! matroskamux` (an H.264 parser between), decoded to raw
pictures by FFmpeg, then XPSNR-Y against the reference as above. The
corpus' frame rates (25 and 24) stand in for a camera's 30.

**Control:** `x264enc pass=qual quantizer=23 bitrate=2048000
speed-preset=medium` through the same chain against FFmpeg's libx264 at
CRF 23 (the Standard anchor): -0.031 to +0.030 dB on the eight clips,
the same bytes within 0.8 %. Measured from the Matroska file instead, the
control lost up to 6.4 dB: GStreamer's stream carries `y4mdec`'s BT.709
colour tags and the reference none, and FFmpeg 7.1's filter graph
converts one to the other before `xpsnr` (the same pictures decoded raw
first score 38.08 against FFmpeg's own 38.11 dB on tos_040). The first
run, from the Matroska files, is void (`step2.log`). `x264enc` in
`pass=qual` caps the rate at its `bitrate` (2048 kbit/s by default),
hence the raised cap.

### Results

XPSNR-Y (dB) and the highest step whose target it reaches (0 = below
Smallest); bit rate asked, actual bits per pixel from the file:

| Clip | kbit/s asked | `openh264enc` | actual bpp | `x264enc` | actual bpp | `vp8enc` | actual bpp |
|---|---|---|---|---|---|---|---|
| crowd_run | 5,062 | 24.81, 0 | 0.103 | 26.59, 0 | 0.099 | 24.70, 0 | 0.064 |
| ducks_take_off | 5,062 | 25.23, 0 | 0.171 | 25.33, 0 | 0.100 | 25.10, 0 | 0.081 |
| tos_040 | 3,600 | 32.48, Smallest | 0.101 | 34.93, Small | 0.100 | 25.57, 0 | 0.021 |
| tos_360 | 3,600 | 35.97, Small | 0.100 | 37.55, Standard | 0.099 | 27.35, 0 | 0.013 |
| park_joy | 2,250 | 23.61, 0 | 0.135 | 24.56, 0 | 0.096 | 22.71, 0 | 0.065 |
| in_to_tree | 2,250 | 27.59, Smallest | 0.100 | 29.37, Smallest | 0.100 | 21.95, 0 | 0.013 |
| old_town_cross | 2,250 | 29.51, Smallest | 0.100 | 30.74, Small | 0.097 | 23.66, 0 | 0.012 |
| tos_240 | 2,048 (the floor, 0.128 bpp) | 33.09, Small | 0.128 | 35.21, Standard | 0.123 | 24.05, 0 | 0.010 |
| median | | 28.55, Smallest | | 30.06, Smallest-Small | | 24.38, 0 | |

The lowest step whose target is at least upstream's XPSNR-Y, per clip:
`openh264enc` Smallest, Smallest, Small, Standard, Smallest, Small, Small,
Standard; `x264enc` Smallest, Smallest, Standard, High, Smallest, Small,
Standard, High (tos_240 by 0.003 dB, 35.2112 against 35.2081, within the
control's own spread).

### Conclusions

- In the median both of upstream's H.264 encoders lie between Smallest
  and Small; Small is the lowest step at least upstream's there, and
  Standard the lowest at least `openh264enc`'s -- what upstream records
  with wherever it is installed, as on Debian 13 -- on every clip.
- Upstream's VP8 is asked for 2 to 5 kbit/s, as `vp8enc` reads the
  kilobit figure in bit/s, and records far below Smallest; libvpx spends
  more than asked (0.010 to 0.081 bpp).
- **Not measured:** upstream's VA-API path (off by default, and no build
  machine has a card); sound, which upstream leaves at each encoder's
  default (LAME V4, Vorbis 0.3).
