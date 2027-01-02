# 0211 -- Sampled size estimates and two-pass size targets on three open movies

**Date:** 2026-12-23 · **Block:** convertdesign (research) · **Decision:**
[0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
point 10 · **Where:**
- atomos-build and atomos-build2, each in a throwaway Debian 13 root file
  system (mmdebstrap `--mode=unshare`, run under bwrap), removed after
  the run;
- harness and raw results in
  [0211-sampled-size-estimates-and-two-pass-size-targets/](0211-sampled-size-estimates-and-two-pass-size-targets/),
  the lab's scripts as they ran, a licence line added, and its results
  byte for byte (part 1's compressed, `part1.jsonl.zst`); the sources'
  packet list `measure3.py` writes, `source-packets.json` (996,971 bytes,
  SHA-256 `9ceb6f85d11aff9e5289a8bafe52ebe5ccc269f1b5b3b1a31dfd44c7a913a98e`),
  is not in the repository.

## Question

How well does a sample encode predict the size of a constant-quality
video encode before it starts? And how close does a two-pass encode land
on a size target? The owner wants the size shown before converting
("total wichtig").

## Method

**Corpus:**
- three Blender Foundation open movies (CC-BY), all H.264 masters at
  24 fps: Tears of Steel 1920x800, Big Buck Bunny 1920x1080, Sintel
  1920x818;
- the files, from these archives on download.blender.org, each the
  first member of more than 10 MB in its archive (the harness's
  `fetch.sh`; the run recorded neither the member's name nor a checksum):

  | Movie | Archive |
  |---|---|
  | Tears of Steel | `https://download.blender.org/demo/movies/ToS/tears_of_steel_1080p.mov.zip` |
  | Big Buck Bunny | `https://download.blender.org/peach/bigbuckbunny_movies/big_buck_bunny_1080p_h264.mov.zip` |
  | Sintel | `https://download.blender.org/durian/movies/Sintel.2010.1080p.mkv.zip` |

- from each, three clips of 180 s at different places, past the titles;
- nine clips in all: live action with film grain, bright animation, and
  dark animation.

**Settings** (FFmpeg 7.1.5's wrappers of libx264 0.164 and SVT-AV1 2.3.0,
the libraries GStreamer's `x264enc` and `svtav1enc` wrap; rate control is
the library's, video only):

| Name | Encoder | Settings | Size |
|---|---|---|---|
| h264-crf23-1080 | x264 | medium, CRF 23 | 1080 lines |
| h264-crf28-720 | x264 | medium, CRF 28 | 720 lines |
| h264-crf18-1080 | x264 | medium, CRF 18 | 1080 lines |
| av1-crf35-1080 | SVT-AV1 | preset 8, CRF 35 | 1080 lines |

**Truth:** the whole 180 s clip encoded once. 36 cases.

**Estimators:** k windows of s seconds, one at the middle of each of k
equal strata of the clip, each encoded with the same settings; the size
extrapolated to 180 s.
- **Part 1, cold:** each window encoded on its own, so it starts with a
  forced keyframe and a cold rate control.
- **Part 2, warm-up:** each window encoded from 2 s before it, and only
  the packets inside the window counted (ffprobe's packet list).
- **Part 3:** warm-up with k = 12, s = 2. Every window's bytes are kept,
  so that the plain mean and a ratio estimator can be compared. The ratio
  estimator uses the source's own packet bytes in the window against the
  whole clip, an auxiliary variable known from demuxing alone.

**Size targets:** x264 two-pass (pass 1, then pass 2) at 720 lines to
10 MB and to 25 MB for the 180 s clip; 18 runs.

The VMs were shared, with load between 1.2 and 1.9 per core, so **wall
times are not usable**. No time figure is claimed.

## Hardware

Azure Spot VMs `atomos-build` (Standard_D64alds_v7, 125 GiB of memory)
and `atomos-build2` (Standard_D64ads_v7, 251 GiB): AMD EPYC 9V45, 64
vCPUs each, Debian 13 with its cloud kernel (the run recorded no kernel
version). The lab's files lay under `/var/tmp/convertdesign-lab`; no
figure here depends on storage, since no time is claimed. Parts 1 and 3
ran on atomos-build, part 2 on atomos-build2. Each encode ran with eight
threads; several encodes ran at once (the harness's pool of workers),
beside other lanes' gates.

## Command lines

Every encode, the truth and each window alike (`measure.py`'s `enc`):

```
ffmpeg -nostdin -v error -y -threads 8 -ss <start> -i <source> -t <duration> \
  -an -sn -map 0:v:0 <setting> -threads 8 <out>.mkv
```

with `<setting>` one of:

```
-vf scale=-2:1080 -c:v libx264 -preset medium -crf 23
-vf scale=-2:720  -c:v libx264 -preset medium -crf 28
-vf scale=-2:1080 -c:v libx264 -preset medium -crf 18
-vf scale=-2:1080 -c:v libsvtav1 -preset 8 -crf 35
```

A window i of k starts at `clip_start + (i + 0.5) * 180 / k - s / 2`; with
warm-up the encode starts 2 s earlier and only the packets from the
window's own start on are counted:

```
ffprobe -v error -select_streams v:0 -show_entries packet=pts_time,size -of csv=p=0 <out>.mkv
```

A size target of T MB (`<rate>` = T x 8,000 / 180 kbit/s):

```
ffmpeg ... -vf scale=-2:720 -c:v libx264 -preset medium -b:v <rate>k -passlogfile <log> -pass 1 -f matroska /dev/null
ffmpeg ... -vf scale=-2:720 -c:v libx264 -preset medium -b:v <rate>k -passlogfile <log> -pass 2 <out>.mkv
```

## Results

**The size a constant quality gives varies ×2.9 to ×3.3 between the nine
clips at the same setting** (kbit/s):

| Setting | Minimum | Median | Maximum |
|---|---|---|---|
| h264-crf23-1080 | 2,463 | 4,234 | 7,226 |
| h264-crf28-720 | 651 | 1,074 | 1,973 |
| h264-crf18-1080 | 4,562 | 8,877 | 13,825 |
| av1-crf35-1080 | 1,278 | 1,827 | 4,187 |

So a table of bitrates per setting, which is what HandBrake doesn't even
offer, would be off by up to three times. Sampling is needed.

**Estimate error |estimate / truth − 1|:**

| Plan | n | Median | p90 | Max | Bias | Encoded share of a 180 s clip |
|---|---|---|---|---|---|---|
| cold k=4 s=2 | 36 | 10.4 % | 66.0 % | 104.4 % | +13.0 % | 4 % |
| cold k=8 s=1 | 36 | 22.8 % | 47.1 % | 61.6 % | +20.0 % | 4 % |
| cold k=8 s=2 | 36 | 14.7 % | 31.1 % | 39.2 % | +11.1 % | 9 % |
| cold k=12 s=2 | 36 | 9.4 % | 28.8 % | 36.5 % | +13.1 % | 13 % |
| cold k=6 s=4 | 36 | 9.3 % | 19.5 % | 24.9 % | −6.3 % | 13 % |
| warm-up k=8 s=2 | 27 | 9.2 % | 29.7 % | 45.2 % | −10.6 % | 18 % |
| warm-up k=6 s=4 | 27 | 11.3 % | 31.4 % | 40.9 % | −12.7 % | 20 % |
| **warm-up k=12 s=2, mean** | 36 | **6.1 %** | **21.4 %** | **31.4 %** | −4.0 % | 27 % |
| warm-up k=12 s=2, ratio | 36 | 6.1 % | 22.2 % | 44.2 % | −6.9 % | 27 % |
| warm-up k=6 s=2, mean / ratio | 36 | 12.5 % / 7.6 % | 33.2 % / 31.0 % | 47.0 % / 42.4 % | | 13 % |
| warm-up k=4 s=2, mean / ratio | 36 | 23.9 % / 13.4 % | 42.3 % / 37.1 % | 59.6 % / 51.7 % | | 9 % |

The bias is the mean of the signed error. The encoded share counts warm-up
seconds; for a 30-minute video it is a tenth of these figures.

**By encoder** (warm-up k=12 s=2, mean, 9 clips each):

| Setting | Median | Maximum |
|---|---|---|
| H.264 CRF 18 | 6.5 % | 11.3 % |
| H.264 CRF 23 | 4.8 % | 8.9 % |
| H.264 CRF 28 at 720 | 2.1 % | 10.0 % |
| AV1 CRF 35 | 19.7 % | 31.4 % |

**Two-pass size targets** (x264, 720 lines): all 18 runs landed **above**
the target, by +0.0 % to +1.9 % (median +0.7 %). The 10 MB targets were
+0.4 % to +1.9 %, and the 25 MB targets +0.0 % to +1.2 %.

## Raw numbers

**The recommended estimator, case by case** (warm-up, k = 12, s = 2, the
plain mean; part 3's `part3.jsonl`, each case's twelve windows' bytes
there). A clip is named by its movie (tos, bbb, sintel) and its start in
the movie:

| Clip | Setting | Truth (bytes) | Estimate (bytes) | Error |
|---|---|---|---|---|
| tos 60 s | h264-crf18-1080 | 202,413,474 | 201,119,918 | −0.6 % |
| tos 60 s | h264-crf23-1080 | 95,271,480 | 93,688,178 | −1.7 % |
| tos 60 s | h264-crf28-720 | 24,168,554 | 22,603,830 | −6.5 % |
| tos 60 s | av1-crf35-1080 | 36,275,630 | 29,119,658 | −19.7 % |
| tos 260 s | h264-crf18-1080 | 224,287,171 | 238,940,812 | +6.5 % |
| tos 260 s | h264-crf23-1080 | 106,086,994 | 112,189,688 | +5.8 % |
| tos 260 s | h264-crf28-720 | 27,843,024 | 28,202,595 | +1.3 % |
| tos 260 s | av1-crf35-1080 | 41,904,114 | 33,655,718 | −19.7 % |
| tos 460 s | h264-crf18-1080 | 311,055,262 | 286,537,950 | −7.9 % |
| tos 460 s | h264-crf23-1080 | 162,587,122 | 154,863,638 | −4.8 % |
| tos 460 s | h264-crf28-720 | 44,394,576 | 44,593,770 | +0.4 % |
| tos 460 s | av1-crf35-1080 | 94,199,308 | 74,004,352 | −21.4 % |
| bbb 40 s | h264-crf18-1080 | 102,655,297 | 113,079,240 | +10.2 % |
| bbb 40 s | h264-crf23-1080 | 55,417,584 | 60,336,472 | +8.9 % |
| bbb 40 s | h264-crf28-720 | 14,651,557 | 16,121,010 | +10.0 % |
| bbb 40 s | av1-crf35-1080 | 28,751,686 | 21,339,045 | −25.8 % |
| bbb 220 s | h264-crf18-1080 | 136,759,724 | 152,191,958 | +11.3 % |
| bbb 220 s | h264-crf23-1080 | 74,856,694 | 79,842,788 | +6.7 % |
| bbb 220 s | h264-crf28-720 | 18,898,375 | 18,554,992 | −1.8 % |
| bbb 220 s | av1-crf35-1080 | 41,101,155 | 28,215,322 | −31.4 % |
| bbb 400 s | h264-crf18-1080 | 141,721,908 | 137,662,478 | −2.9 % |
| bbb 400 s | h264-crf23-1080 | 74,466,952 | 71,211,000 | −4.4 % |
| bbb 400 s | h264-crf28-720 | 19,292,245 | 18,675,735 | −3.2 % |
| bbb 400 s | av1-crf35-1080 | 32,008,509 | 26,214,022 | −18.1 % |
| sintel 60 s | h264-crf18-1080 | 196,362,297 | 213,631,028 | +8.8 % |
| sintel 60 s | h264-crf23-1080 | 92,941,093 | 98,242,462 | +5.7 % |
| sintel 60 s | h264-crf28-720 | 24,137,206 | 24,643,282 | +2.1 % |
| sintel 60 s | av1-crf35-1080 | 41,643,817 | 31,465,072 | −24.4 % |
| sintel 240 s | h264-crf18-1080 | 238,265,459 | 230,249,122 | −3.4 % |
| sintel 240 s | h264-crf23-1080 | 122,754,411 | 119,145,510 | −2.9 % |
| sintel 240 s | h264-crf28-720 | 35,184,920 | 34,446,900 | −2.1 % |
| sintel 240 s | av1-crf35-1080 | 53,469,600 | 44,484,495 | −16.8 % |
| sintel 420 s | h264-crf18-1080 | 199,736,424 | 206,914,050 | +3.6 % |
| sintel 420 s | h264-crf23-1080 | 97,703,051 | 100,218,120 | +2.6 % |
| sintel 420 s | h264-crf28-720 | 26,282,056 | 26,481,878 | +0.8 % |
| sintel 420 s | av1-crf35-1080 | 38,710,913 | 34,883,250 | −9.9 % |

**The two-pass targets, run by run** (part 1's `part1.jsonl`):

| Clip | Target | Result (bytes) | Over the target |
|---|---|---|---|
| tos 60 s | 10 MB | 10,144,601 | +1.4 % |
| tos 60 s | 25 MB | 25,209,179 | +0.8 % |
| tos 260 s | 10 MB | 10,064,278 | +0.6 % |
| tos 260 s | 25 MB | 25,036,293 | +0.1 % |
| tos 460 s | 10 MB | 10,064,368 | +0.6 % |
| tos 460 s | 25 MB | 25,021,185 | +0.1 % |
| bbb 40 s | 10 MB | 10,035,580 | +0.4 % |
| bbb 40 s | 25 MB | 25,002,319 | +0.0 % |
| bbb 220 s | 10 MB | 10,046,561 | +0.5 % |
| bbb 220 s | 25 MB | 25,064,264 | +0.3 % |
| bbb 400 s | 10 MB | 10,080,175 | +0.8 % |
| bbb 400 s | 25 MB | 25,174,222 | +0.7 % |
| sintel 60 s | 10 MB | 10,154,155 | +1.5 % |
| sintel 60 s | 25 MB | 25,215,707 | +0.9 % |
| sintel 240 s | 10 MB | 10,155,109 | +1.6 % |
| sintel 240 s | 25 MB | 25,289,045 | +1.2 % |
| sintel 420 s | 10 MB | 10,192,681 | +1.9 % |
| sintel 420 s | 25 MB | 25,292,609 | +1.2 % |

The other plans' cases are in `part1.jsonl` (cold) and `part2.jsonl`
(warm-up), their summaries in `part1-summary.txt` and
`part3-summary.txt`.

## Conclusions

1. **Short cold samples over-estimate.** Each starts with a forced
   keyframe and a cold rate control. Encoding each window from 2 s before
   it and counting only the window's packets removes that bias.
2. **With twelve warm windows, H.264 estimates fell within ±11.3 % of the
   truth on all 27 H.264 cases. AV1 estimates fell within ±31.4 %**
   (SVT-AV1's long-range rate decisions are not captured by 2 s windows).
   An honest display is therefore a range whose width is set per encoder
   family from such measurements, never a single number.
3. **The AV1 error was one-sided on this corpus** (read from the raw
   numbers above when the record was landed, 2026-12-24): all nine AV1
   estimates lay under the truth, by −9.9 % to −31.4 %, where H.264's
   fell on both sides (−7.9 % to +11.3 %). Nine clips are too few to
   correct the estimate by a factor; row M22.224 measures again.
4. **The ratio estimator** (the source's bytes as auxiliary) **halves the
   median error when only four to six windows are affordable,** and adds
   nothing at twelve. Use it for quick first figures, and the plain mean
   at twelve.
5. **A size target needs a margin:** x264's two passes overshoot by up to
   2 %. Aim 3 % under the target (Constrict uses 3.5 % for the container),
   then check the result and retry once if it is still over.
6. **Not measured here:**
   - times (shared VMs);
   - GStreamer's elements themselves, as opposed to the same libraries
     through FFmpeg;
   - hardware encoders;
   - phone footage with HDR.

   Row M22.224 repeats this on the test laptop with the GStreamer graph,
   with the card's encoders and with phone videos.
