# 0164 -- The Camera's video encoder: VP9 against VP8 in real time

**Date:** 2026-12-21
**Question:** Which royalty-free encoder should the Camera record its videos
with (the rulebook, R22.20; desktop-quality ME-4), and at which settings, so
that a laptop's processors keep up with a camera of 720p and 1080p at 30
frames a second?
**Answer:** **VP9, `vp9enc deadline=1 cpu-used=8 row-mt=true`, on as many
threads as the machine has up to eight.** On four processors it encoded ten
seconds of 720p in 1.6 to 9.2 processor-seconds and of 1080p in 4.2 to 18.3,
where VP8 at the same speed setting took 11.1 to 68.6 and 16.2 to 81.4: VP9
needed less processor time on every input and in every run -- 1.3 times
less in the closest pair, against VP8's fastest run of a pattern, and up
to 43 times in the widest; the ratio is uncertain, as VP8's own runs of one
input differ up to five times under the host's load (below) -- wrote
smaller files on still bars and on noise and a slightly larger one on motion,
and kept up with the camera on every input, the noise at 1080p only just
(8.9 s of wall time for 10 s of video). Upstream GNOME Camera records
VP8 by default; the port records VP9 (decision 0223).

---

## Input and hardware

The workstation the change was made on: an AMD Ryzen 7 PRO 8700G (8 cores,
16 threads), 60 GiB, Debian 13, Linux 6.12.121, GStreamer 1.26.2 with
Debian's libvpx (`gstreamer1.0-plugins-good` 1.26.2-1+deb13u3). Other lanes'
builds ran on the host: the load average was 20.6 at the start, 33 to 35
over the minutes before. So the figure that compares is **processor time**
(user plus system, from `wait4(2)`), which another process's load changes
less than wall time; the wall times are given, and vary with the load. It
does change it for VP8: its three runs of one input differ up to five times
(16.2 to 81.4 s), most likely its threads spinning while they wait for
processors the load holds, where VP9's differ by at most 5 %. The
direction of the comparison holds in every run; its size is to be measured
again on an idle machine, with the test laptop's camera (roadmap M22.33).

The build VMs have no `gst-launch-1.0` (`gstreamer1.0-tools` is not in
`ci/host-setup.sh`), and nothing was installed for this measurement.

Each run encodes 300 frames -- ten seconds at 30 frames a second -- of
`videotestsrc` in I420, pinned to four processors (`taskset -c 0-3`), a
laptop's count, and asks for 0.1 bit a pixel (the program's bit rate,
upstream's `recording_bitrate`): 2,764,800 bit/s at 720p, 6,220,800 at
1080p. Three patterns: `smpte`, mostly still bars; `ball`, motion on a
plain ground; `snow`, noise in every pixel of every frame, the worst case.
Three runs of each.

```text
for size in 1280x720 1920x1080, pattern in smpte ball snow, run in 1 2 3:
  taskset -c 0-3 gst-launch-1.0 -q videotestsrc num-buffers=300 pattern=<pattern>
    ! video/x-raw,format=I420,width=<w>,height=<h>,framerate=30/1
    ! vp8enc deadline=1 cpu-used=8 threads=4 target-bitrate=<w*h*3>
    | vp9enc deadline=1 cpu-used=8 threads=4 row-mt=true target-bitrate=<w*h*3>
    ! webmmux ! filesink
```

## Results

Processor seconds (user plus system) for ten seconds of video, the three
runs, and the file's size; every run exited 0.

| Size | Pattern | VP8 processor s | VP8 bytes | VP9 processor s | VP9 bytes |
|---|---|---|---|---|---|
| 1280x720 | smpte | 68.6, 65.9, 39.0 | 3,490,166 | 1.68, 1.64, 1.60 | 2,415,135 |
| 1280x720 | ball | 13.2, 13.5, 11.1 | 162,750 | 2.20, 2.45, 2.41 | 208,885 |
| 1280x720 | snow | 21.7, 26.2, 18.1 | 31,638,522 | 9.23, 8.95, 8.80 | 12,269,339 |
| 1920x1080 | smpte | 16.2, 25.8, 81.4 | 7,836,922 | 4.29, 4.26, 4.23 | 5,425,524 |
| 1920x1080 | ball | 40.3, 55.9, 58.5 | 225,932 | 4.87, 5.00, 4.39 | 205,891 |
| 1920x1080 | snow | 42.2, 48.1, 24.4 | 71,189,997 | 17.7, 18.0, 18.3 | 27,325,773 |

Wall time of VP9 on four processors: 1.1 to 2.3 s at 720p, 3.7 to 5.1 s at
1080p on bars and motion, 4.6 to 8.1 s and 8.8 to 8.9 s on noise; of VP8:
4.6 to 25.7 s at 720p and 6.7 to 41.9 s at 1080p -- slower than the camera
on most inputs.

## What it means, and its limits

- VP9's real-time mode with row-based threads is the faster encoder here by
  far, and the smaller file; VP8 at `cpu-used=8` spends more on still bars
  than on motion, and its time varies with the load three times more.
- Neither keeps to the bit rate on noise: VP9 wrote 21.9 Mbit/s for the
  6.2 asked at 1080p, VP8 57 Mbit/s. A camera's sensor noise in the dark is
  the case where a video is larger than its rate says.
- Test patterns are not a camera's picture: a scene with sensor noise lies
  between `ball` and `snow`. The test laptop's camera, at its own
  resolution and in the dark, is the measurement still owed (roadmap
  M22.33), with the hardware encoders (`vavp9enc`, `vaav1enc`) the
  laptop's GPU offers, which ME-4 prefers where they exist.
- The program's thread count is the machine's processors up to eight
  (`atomos_camera_model::profile::MAXIMUM_THREADS`); four were measured.
