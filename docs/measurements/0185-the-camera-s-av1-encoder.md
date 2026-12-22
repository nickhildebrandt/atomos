# 0185 -- The Camera's AV1 encoder against VP9 in real time

**Date:** 2026-12-22
**Question:** Can the Camera offer AV1 as a video format a person chooses
(the owner, 2026-12-22: "the container and codec as the platform offers"),
which encoder and setting keep up in real time, and should AV1 replace VP9
as the default?
**Answer:** **SVT-AV1 (`svtav1enc`, GStreamer's "bad" plugins) at preset
11, the fastest that Debian 13's SVT-AV1 2.3.0 runs, keeps up: ten seconds
of 720p in 3.6 to 3.7 processor-seconds and of 1080p in 6.9 to 7.1, at
most 2.9 s of wall time -- 2.0 to 2.6 times VP9's processor time, with no
smaller file at the Camera's bit rate.** So VP9 stays the default
(measurement 0164) and AV1 is offered where the machine has the encoder;
preset 10 costs 2.4 to 3.6 times VP9's processor time.

---

## Input and hardware

The build VM atomos-build3: an AMD EPYC 9V45 (32 cores, 64 threads given
to the VM), Debian 13, GStreamer 1.26.2, `gstreamer1.0-plugins-bad`
1.26.2-3+deb13u4 and `gstreamer1.0-plugins-good` 1.26.2-1+deb13u3, with
Debian's SVT-AV1 2.3.0 (`libsvtav1enc2` 2.3.0+dfsg-1, AVX-512). Load
average 0.33 a thread before the series and 1.27 after it, from other
lanes; never measured on the workstation (the owner, 2026-12-22). An
earlier run of this record, one run each on the loaded workstation, is
replaced by this one.

Processor time is user plus system time of the whole process (GNU
`time`), wall time beside it. The VM has no `gst-launch-1.0`
(`gstreamer1.0-tools` is not installed, and no build VM installs a
package), so a short Python program runs the same description as
`gst-launch-1.0` does: `Gst.parse_launch`, playing until the end of the
stream, then stopped. The program alone, around `fakesrc ! fakesink`,
costs 0.05 s of processor time, which moves no ratio below by more than
0.06.

Each run encodes 300 frames -- ten seconds at 30 frames a second -- of
`videotestsrc` in I420 at 1280 by 720 or 1920 by 1080, at the Camera's 0.1
bit a pixel (2,764,800 and 6,220,800 bit/s; 2,700 and 6,075 kbit/s for
SVT-AV1, which takes kilobits), into WebM:

```text
videotestsrc pattern=<smpte|ball> num-buffers=300
  ! video/x-raw,width=<W>,height=<H>,framerate=30/1,format=I420
  ! vp9enc deadline=1 cpu-used=8 row-mt=true threads=4 target-bitrate=<bit/s> keyframe-max-dist=60
  | svtav1enc preset=<12|10> target-bitrate=<kbit/s>
  ! webmmux ! filesink location=o.webm
```

Seven repetitions of each of the twelve configurations, interleaved -- each
round runs every size, pattern and encoder once -- so that the other
lanes' load falls on all of them alike: 84 runs, all ending without an
error.

## Results

Median, and the least and most of the seven, in seconds; the file's bytes
are the median's.

| Size | Pattern | Encoder | Processor s | Wall s | File bytes |
|---|---|---|---|---|---|
| 720p | smpte | VP9 | 1.41 [1.14–2.45] | 0.85 [0.72–1.88] | 2,420,834 |
| 720p | smpte | SVT-AV1 preset 11 | 3.67 [3.61–4.56] | 0.87 [0.85–1.41] | 3,792,859 |
| 720p | smpte | SVT-AV1 preset 10 | 5.09 [4.88–6.14] | 1.05 [1.00–2.02] | 3,721,195 |
| 720p | ball | VP9 | 1.80 [1.55–2.97] | 1.23 [1.10–2.70] | 207,051 |
| 720p | ball | SVT-AV1 preset 11 | 3.62 [3.49–4.24] | 1.44 [1.36–2.23] | 262,247 |
| 720p | ball | SVT-AV1 preset 10 | 4.33 [4.19–5.64] | 1.48 [1.46–2.43] | 213,155 |
| 1080p | smpte | VP9 | 2.98 [2.32–4.80] | 1.63 [1.33–3.76] | 5,418,724 |
| 1080p | smpte | SVT-AV1 preset 11 | 6.92 [6.52–8.27] | 1.54 [1.50–2.49] | 8,542,744 |
| 1080p | smpte | SVT-AV1 preset 10 | 9.21 [8.99–11.57] | 1.67 [1.62–3.52] | 8,489,798 |
| 1080p | ball | VP9 | 3.28 [2.92–5.28] | 2.42 [2.23–4.60] | 208,792 |
| 1080p | ball | SVT-AV1 preset 11 | 7.12 [6.98–8.13] | 2.80 [2.68–4.13] | 334,975 |
| 1080p | ball | SVT-AV1 preset 10 | 8.73 [8.24–10.46] | 2.88 [2.71–4.52] | 221,957 |

The median processor time against VP9's:

| Size | Pattern | Preset 11 | Preset 10 |
|---|---|---|---|
| 720p | smpte | 2.60 | 3.61 |
| 720p | ball | 2.01 | 2.41 |
| 1080p | smpte | 2.32 | 3.09 |
| 1080p | ball | 2.17 | 2.66 |

## Reading

- **Preset 12 is preset 11.** SVT-AV1 2.3.0 said `Preset M12 is mapped to
  M11` in each of the 28 runs asked for 12: in its default mode, random
  access, 11 is its fastest. The Camera asks for 11, the preset it gets.
- Every configuration keeps up: ten seconds of 1080p take at most 4.6 s of
  wall time, on 6 of the VM's threads at most (SVT-AV1's own choice of
  parallelism).
- SVT-AV1 spends 2.0 to 2.6 times VP9's processor time at preset 11 and 2.4
  to 3.6 times at preset 10 -- on a laptop's battery the figure that
  counts. A sixth of SVT-AV1's time is the system's, against a twentieth of
  VP9's.
- At the Camera's bit rate AV1's files are not smaller: SVT-AV1's rate
  control overshoots the bit rate asked by about a tenth on the moving
  pattern, VP9 undershoots it by three tenths, and on still content both
  stay far below it. AV1's advantage is quality at a given rate, which a
  camera's 0.1 bit a pixel already spends generously.
- So VP9 stays the default; AV1 at preset 11 is a person's choice where the
  machine has `svtav1enc` (the "bad" plugins may leave the image's media set,
  roadmap M22.21, and the preferences then offer VP9 alone). The test
  laptop's processor, and hardware AV1 encoders, are measured with
  roadmap M22.33.
- SVT-AV1 ran in its default random-access mode (a group of 161 frames),
  not its low-delay one, and the Camera sets its key frames apart by its
  `intra-period-length`; a low-delay setting is not measured here.
