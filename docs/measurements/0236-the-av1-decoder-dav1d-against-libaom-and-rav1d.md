# 0236 -- The AV1 decoder: dav1d's GStreamer element against libaom and rav1d, and its copy

**Date:** 2026-12-23 · **Blocks:** av1element (the element, its conformance,
the mutants, load and processor time, and the copy of atomos's adopted
element) and rav1d (rav1d against dav1d,
2026-12-22/23) · **Decision:**
[0272](../decisions/0272-playback-stays-with-gstreamer-in-an-explicit-graph.md),
point 5 · **Roadmap:** M22.85
**Question:** Which AV1 decoder does every player use, and how is it made:
does gst-plugins-rs's `dav1ddec` decode AV1 as AV1 defines its pictures,
what does it change against libaom's `av1dec` -- Debian 13's only AV1
decoder in GStreamer -- on measurement 0189's AV1 mutants, under 2:1 load
and in processor time, and does rav1d take dav1d's place under the owner's
rule (within about 5 %, conformant, maintained)? And what does atomos's
own element, `dav1ddec` adopted without its picture allocator, cost by
copying each picture, and how does it hand a picture on with the fewest
copies?
**Answer:** **dav1d, through `dav1ddec` made with AV1's in-loop filters
and film grain on.** As the element comes it runs neither, and 15 of 16 of
libaom's streams in the crate's test decode to other pictures; so made,
239 of libaom's 242 test vectors decode to the reference decoder's
pictures, sample for sample; the 3 left are two of spatial layers, of
which the element hands on every layer, and one monochrome stream of 10
bits, which it refuses. Against libaom: 0.73 times the processor time and
0.38 times the wall time on 20 s of 1080p60; at 2:1 load 1,198 to 1,200 of
1,200 frames shown (libaom 1,109 to 1,189), the latest 8 to 21 ms late
(libaom 99 to 180 ms); of 240 mutants 45 stalled (libaom 54). The 45 are
no fault of dav1d's: the element drops every frame of a broken stream
without an error -- `GstVideoDecoder`'s `max-errors` is -1 -- and a graph
of plain queues then never prerolls; with `max-errors` 10 none stalls, 164
end in a named error within 34 ms, 42 play whole (52 at -1). rav1d is not
taken: 7.8 % slower than Debian's dav1d (95 % interval 7.0 to 8.1), fully
conformant, without a release since 2025-05-06, and no shared library.
atomos's own element (decision 0272, point 5) decodes all of the crate's
19 vectors, the monochrome of 10 bits and the two of spatial layers
among them, to the published MD5s, lent or written. Copying each
picture into a frame of its own cost 8.7 % more processor time than the
project's element at 1080p, 13.4 % at 2160p 8 bits and 25.7 % at 2160p 10
bits (0.33, 1.22 and 2.77 ms a frame), on files light to decode. So it
hands a picture on with the fewest copies the graph allows (section 6):
lent in dav1d's memory where downstream offers no pool, at the project's
time within the noise; written straight into the pool downstream offers
where it does -- `glupload`'s, the player's, where that write is the
upload and lending costs 15 to 30 % more -- at the project's time at
1080p and 1.2 to 2.7 ms a frame above it at 2160p (open, with the real
card's figures, M22.360). It decodes one frame at a time, since dav1d
1.5.1's frame threading can wait forever at the end of a broken stream:
on a 2160p60 film faster than frame threads on 4 cores, 6.2 ms a frame,
and within 7 % on 8 and 16, with less processor time; on light
`testsrc2` files 1.2 to 2.0 times their wall time.

---

## Input and hardware

**The element's runs:** atomos-build5, an Azure Standard_D64ads_v7: AMD
EPYC 9V45 (Zen 5), 64 threads, 251 GiB, kernel 6.12.122+deb13-cloud-amd64,
shared with other lanes' gates (load average 20 to 42 on 64 threads at the
runs' end). Each run in a throwaway Debian 13 root made rootless by
`mmdebstrap --mode=unshare --variant=apt`, confined as measurement 0189's
were: `bwrap` with a read-only root, `--unshare-all`, a cleared
environment; a user scope with `MemoryMax=512M` (2G for the load and
processor-time runs) and `MemorySwapMax=0`; `timeout`; `taskset` to 2
cores (mutants) or 4 (load, processor time). Never on the workstation.

**Versions** (the root's packages): GStreamer 1.26.2 (`libgstreamer1.0-0`
1.26.2-2, bad 1.26.2-3+deb13u3, good 1.26.2-1+deb13u2), libaom 3.12.1
(`libaom3` 3.12.1-1+deb13u1), dav1d 1.5.1 (`libdav1d7` 1.5.1-1), SVT-AV1
2.3.0 and FFmpeg 7.1.5 for the files, stress-ng 0.19.02. `dav1ddec` is
`gst-plugin-dav1d` 0.15.4 from crates.io, built at the block's
`Cargo.lock` of 2026-12-23, which held it then and holds it no more
(`cargo build --release --locked -p gst-plugin-dav1d`, rustc 1.100.1), as
the crate's own `cdylib`, which Python's harness can load: the element
`atomos-av1-decoder` adopts (section 6); section 6's harness builds it
from crates.io beside atomos's. Made with
`inloop-filters=deblock+cdef+restoration` and `apply-grain=true` wherever
it ran.

**The files:**
- libaom's 242 AV1 test vectors (`test/test_vectors.cc` of libaom's main
  branch, 2026-12-23) with their published per-frame MD5s, from
  `storage.googleapis.com/aom-test-data`;
- two seeds as measurement 0189's `mkseeds.sh` makes them -- 320x240,
  2 s, `testsrc2`, SVT-AV1 preset 12 with Opus, in WebM (`g.webm`) and MP4
  (`h.mp4`) -- and 120 mutants of each by 0189's `mutate.py`, unchanged:
  `random.Random(f"{seed}-{i}")`, 1 to 3 of byte overwrites, an
  interesting value, a copied run and a cut;
- 0189's sync file: 1080p60, 20 s, `testsrc2`, SVT-AV1 preset 10 at
  6 Mbit/s with Opus, in WebM.

**The scripts** (kept with the block's logs, `av1element-measure/`):
`setup.sh` (the root, the element, the files), `run.sh` (the four runs),
`conf.py`, `eng_av1.py` (0189's explicit graph, its AV1 decoder named by
`DECODER`), 0189's `eng_gst.py` with `dav1ddec` made as above through
`playbin3`'s `element-setup`, 0189's `run.py` (the confinement),
`diag.sh` to `diag3.sh` (the stalls). One JSON line per run.

## 1. The element as it comes: no in-loop filters, no film grain

`gst-plugin-dav1d` 0.15.4 sets `DEFAULT_APPLY_GRAIN = false` and
`DEFAULT_INLOOP_FILTERS = empty()` (`src/dav1ddec/imp.rs:57-58`), and
hands both to dav1d's settings unchanged (`imp.rs:1258-1259`): dav1d then
runs no deblocking, no CDEF and no loop restoration. These are in-loop
filters -- their output is the reference the next frames are predicted
from -- so a decoder without them drifts from the encoder's pictures frame
after frame. The crate's conformance test, with the element as it comes,
against libaom's `av1dec`:

| | Streams decoded as the reference does |
| --- | --- |
| `dav1ddec` as it comes | 1 of 16: intra-only frames with intra block copy, where AV1 turns the loop filters off itself |
| `dav1ddec`, all in-loop filters and film grain on | 16 of 16 |

Samples of the first stream that differed, 16x16, frame 1, luma: the
element's `202 210 206 216`, libaom's `201 210 206 216`; of the 66x66
stream, 3,220 of 4,356 luma samples of the first frame differ.

## 2. Conformance: libaom's 242 test vectors

Each vector through `ivfparse` (Matroska: `matroskademux`) and `av1parse`
into each decoder, every frame read from an `appsink`, its MD5 made as
libaom's test makes it -- each component's visible rows, 16-bit
little-endian samples above 8 bits -- and held to the published MD5s and
to the other decoder's (`conf.py`):

| | Vectors |
| --- | --- |
| `dav1ddec` = published MD5s | 238 of 242 |
| `av1dec` = published MD5s | 241 of 242 |
| `dav1ddec` = `av1dec`, frame for frame | 239 of 242 |

The 4 where `dav1ddec` is not the published:
- `av1-1-b8-24-monochrome.ivf`: both decoders hand on `GRAY8`, and their
  frames are the same; libaom's MD5 hashes the two neutral chroma planes
  too, which `GRAY8` does not have. Conformant.
- `av1-1-b10-24-monochrome.ivf`: "No valid frames decoded before end of
  stream". The element maps monochrome of more than 8 bits to no video
  format (`imp.rs:162-168`: `GRAY10_LE32` is commented out) and refuses
  every frame, though dav1d decodes it (the Argon suite below). libaom
  hands it on as `I420_10LE`.
- `av1-1-b8-22-svc-L2T1-2.ivf`, `av1-1-b8-22-svc-L2T2-2.ivf`, two spatial
  layers: libaom hands on 8 frames of 1280x720, the highest layer of each
  temporal unit; the element 4 to 6 frames, of 640x360 and 1280x720 in
  turn, renegotiating its caps at each. It leaves dav1d's `all_layers` at
  dav1d's default, on, and has no property for it; FFmpeg's `libdav1d.c`
  turns it off by default.

Ten seconds of 4K film grain or of high profiles are not in libaom's set;
the Argon suite below covers them for dav1d itself.

## 3. Measurement 0189's AV1 mutants, before and after

240 mutants (120 of each seed) through `eng_av1.py` -- typefind, the
demuxer of its table, `queue ! av1parse ! <decoder> ! fakesink` and
`queue ! opusdec ! fakesink`, as 0189's explicit graph -- at 8 s each, on
2 cores (`TMO=20 run.py fuzz.jsonl jobs-fuzz.jsonl 8 2 0`):

| Decoder | Ended | Named error | Stalled | Played at least 1.9 of 2 s |
| --- | ---: | ---: | ---: | ---: |
| `av1dec` (libaom, before) | 123 | 63 | **54** | 30 |
| `dav1ddec` (after) | 133 | 62 | **45** | 52 |
| `dav1ddec`, `max-errors` 10 | 76 | 164 | **0** | 42 |
| `av1dec`, `max-errors` 10 | 123 | 63 | 54 | 30 |

libaom's 54 are 0189's 54, reproduced on new seeds; dav1d's 45 are 45 of
the same 54 files. **Where the 45 stall**
(`diag.sh`): the same 45 files end, all of them, with the demuxer's video
straight to the sink, and with `av1parse` before it; they stall with the
element and no audio decoder as well. The element logs "Retrieving decoded
picture failed (error code Invalid argument)" for every frame, hands none
on, and posts no error: `GstVideoDecoder`'s `max-errors`, "max consecutive
decoder errors before returning flow error", is -1 by default -- never.
The video sink then never prerolls, the audio branch's plain `queue`
fills to its one second, the demuxer blocks on it, and no end of stream
comes (`videodecoder:6`: "decoder frame list getting long: 32 frames" at
1.03 s of 2). With the element's threads and frame delay at 1 the 45 stall
alike, so it is no threading fault; with `max-errors` 0 all 45 end in
"Could not decode stream." (`diag2.sh`); with 10, consecutive, none
stalls, the 45 end in the error within 12 ms of wall time (every named
error within 34 ms), and 57 files that ended at the stream's end at -1
now end in an error, 10 of them files that had played whole (`diag3.sh`). libaom's `av1dec` heeds no
`max-errors`: its 54 stall at 10 as at -1.

## 4. 2:1 load and idle, through `playbin3`

0189's sync harness (`eng_gst.py sync`), the 1080p60 file on 4 cores,
`fakesink sync=true qos=true`, idle and with 8 `stress-ng` threads
(`LOAD=8`), each decoder chosen by ranking the other NONE beside R22.18's
four, three repetitions each:

| | Shown of 1,200 | Latest frame | Frames later than 20 ms | Processor-s |
| --- | --- | --- | --- | --- |
| `av1dec`, idle | 1,197, 1,197, 1,197 | 26.1, 28.2, 27.3 ms | 1, 1, 1 | 5.40, 4.40, 4.63 |
| `dav1ddec`, idle | 1,200, 1,200, 1,200 | 1.07, 1.31, 1.17 ms | 0, 0, 0 | 3.59, 3.84, 3.55 |
| `av1dec`, 2:1 | 1,109, 1,189, 1,125 | 180.2, 99.3, 116.0 ms | 7, 1, 10 | 5.61, 5.60, 5.77 |
| `dav1ddec`, 2:1 | 1,198, 1,199, 1,200 | 21.4, 13.8, 8.5 ms | 1, 0, 0 | 3.87, 3.69, 4.28 |

0189 had libaom at 947 of 1,200 under the same load on a VM busier then;
here libaom loses 11 to 91 frames and dav1d 0 to 2. 0272's "0 drops at
2:1" holds in one of three runs here; the VM's own load (20 to 42 on 64
threads) is in every figure.

## 5. Processor time, decoding alone

`eng_av1.py play sync/av1.webm`, no sync, 4 cores, five runs each:

| | Processor-s | Wall-s |
| --- | --- | --- |
| `av1dec` | 5.96, 6.69, 5.35, 4.54, 4.20 (median 5.35) | median 5.21 |
| `dav1ddec` | 4.05, 4.22, 3.91, 3.58, 3.48 (median 3.91) | median 1.99 |

dav1d: 0.73 times libaom's processor time, 0.38 times its wall time, with
every in-loop filter on (0189's 1.6 times was against FFmpeg's dav1d in
mpv, on 10 s of 1080p30).

## 6. atomos's element: its copy, its lent pictures and its rule

The elements of sections 1 to 5 are the project's `dav1ddec`. atomos
decodes with an element of its own, adopted from it without its picture
allocator (decision 0272, point 5): dav1d decodes into its own memory,
where the project's element has dav1d decode into GStreamer's buffers and
hands them on uncopied wherever the sink takes video meta or the strides
agree (`imp.rs:546`). Built first with each picture's planes copied into
the output frame (2026-12-23), then lending dav1d's own picture by the
owner's order of 2026-12-24 (~01:24) -- one read-only memory a plane, a
video meta with each plane's offset and stride -- it hands a picture on
by one rule since the coordinator's ruling of 08:47, made below: written
straight into a pool downstream offers, lent where it offers none, the
property `copied` counting the written.

**Conformance.** The crate's test (`tests/conformance.rs`) decodes 19 of
libaom's vectors -- the 16 of section 1, the 10-bit monochrome and the two
of spatial layers -- through `ivfparse` (Matroska: `matroskademux`) and
`av1parse` into atomos's element and holds every frame to the published
MD5: 19 of 19 equal, on atomos-build VMs (block av1element, 2026-12-23).
The two Matroska vectors also go from the demuxer straight into the
element, without `av1parse`, as a project without the consent has no bad
set: equal as well. Monochrome is handed on as the 4:2:0 format of its
depth with neutral chroma, which is what libaom's MD5 hashes; of spatial
layers the highest alone. Since the pictures are lent, the test decodes
the 19 twice: into `fakevideosink`, which reads a video meta -- dav1d's
strides and padding as dav1d left them, and offers no pool of its own, no
picture copied -- and into `fakesink`, which does not -- every picture
copied: 19 of 19 equal both ways (block av1element, fix rounds 2 and 3,
2026-12-24).

**The copy's cost.** A harness of the two elements, each made in one
process, `filesrc ! ivfparse ! av1parse ! <decoder> ! fakevideosink
sync=false` -- `fakevideosink` offers video meta, so the project's element
hands its own pictures on -- the project's made with every in-loop filter
and film grain, as atomos's always runs; `taskset` to 8 cores; six runs of
each file and element, interleaved; processor time from
`/proc/self/stat`, wall time from the state change to the end of stream.
atomos-build11, AMD EPYC 9V45, 64 threads, on the VM's own GStreamer
1.26.2 (bad 1.26.2-3+deb13u4) and dav1d 1.5.1-1. The files, made by FFmpeg
7.1.5 with SVT-AV1 2.3.0 preset 10 in a throwaway root: `testsrc2`, 1080p60
8 bits, 10 s at 6 Mbit/s (600 frames); 2160p60 8 and 10 bits, 5 s at
16 Mbit/s (300 frames each). Each figure a frame, the median of six (the
range):

| | Processor ms, project's | Processor ms, atomos's | More | Wall ms, project's | Wall ms, atomos's | More |
| --- | --- | --- | --- | --- | --- | --- |
| 1080p, 8 bits | 3.73 (3.68-3.78) | 4.06 (4.02-4.17) | 0.33 ms, 8.7 % | 2.03 (2.02-2.26) | 2.25 (2.09-2.40) | 0.22 ms, 10.8 % |
| 2160p, 8 bits | 9.05 (8.50-10.43) | 10.27 (9.63-12.20) | 1.22 ms, 13.4 % | 3.53 (3.34-4.57) | 3.87 (3.61-6.34) | 0.35 ms, 9.8 % |
| 2160p, 10 bits | 10.75 (10.57-12.20) | 13.52 (13.27-14.20) | 2.77 ms, 25.7 % | 3.94 (3.89-4.54) | 4.57 (4.50-4.98) | 0.63 ms, 15.9 % |

A 2160p picture of 10 bits is 24.9 MB to copy, of 8 bits 12.4 MB, a
1080p one 3.1 MB: the cost grows with the bytes, not with the decoding.
`testsrc2` decodes lightly, so the shares are high; on a film the
decoding takes more and the same milliseconds are a smaller part. At
60 frames a second a frame has 16.7 ms: the copy adds at most 0.63 ms of
wall time to it. The scripts are kept with the
block's logs (`av1element-measure/copy-scripts/`, one JSON line a run in
`copy.jsonl`).

**Lent, against the project's.** The same harness and files, atomos's
element now lending its pictures; atomos-build8, AMD EPYC 9V45, 64
threads, the same GStreamer and dav1d, 2026-12-24 ~02:20, the VM under
others' load (about 0.7 a thread), the two elements interleaved. Each
figure a frame, the median of six (the range); no picture copied:

| | Processor ms, project's | Processor ms, atomos's | Wall ms, project's | Wall ms, atomos's |
| --- | --- | --- | --- | --- |
| 1080p, 8 bits | 2.86 (2.78-3.12) | 2.78 (2.78-3.02) | 1.44 (1.13-1.94) | 1.16 (1.13-1.84) |
| 2160p, 8 bits | 8.92 (8.77-9.03) | 8.68 (8.50-9.17) | 5.65 (5.30-5.88) | 5.76 (5.28-6.32) |
| 2160p, 10 bits | 11.38 (11.23-11.43) | 11.35 (11.17-11.57) | 7.04 (6.25-7.44) | 6.69 (6.31-7.20) |

Into a sink that reads system memory, atomos's element now costs what the
project's does, within the noise.

**Into the player's upload.** atomos's player hands a software-decoded
picture to `glupload ! glcolorconvert ! gtk4paintablesink` (decision 0272,
point 2); GTK 4.18's sink takes RGB alone in system memory, so YUV goes
through `glupload`. `glupload` asks for a video meta, and a lent picture
takes its raw path: it wraps each plane in a new GL memory, and on a
context of GL or GLES 3 or later, whose memory is backed by a pixel buffer
object, copies the plane into that buffer with the processor
(`gstglmemorypbo.c:236-239` of GStreamer 1.26.2), a new texture and buffer
object every frame (`gstglupload.c:1991`, "FIXME Use a buffer pool to
cache the generated textures"). A copied picture is written by the
decoder straight into a buffer of `glupload`'s own pool, mapped from the
pixel buffer object, and needs no copy after. The project's element has
dav1d decode into that pool. Measured: `filesrc ! ivfparse ! av1parse !
<decoder> ! glupload ! fakesink sync=false` in a throwaway root of Debian
13 with `gstreamer1.0-gl` 1.26.2-1+deb13u2 and Mesa 25.0.7 (llvmpipe,
OpenGL ES 3.2, headless EGL: no graphics card on a build VM), atomos's
element lending, atomos's made to copy by taking the video meta out of
`glupload`'s allocation answer, and the project's; the same machine and
run; each figure a frame, the median of six (the range):

| | Processor ms, lent | Processor ms, copied | Processor ms, project's | Wall ms, lent | Wall ms, copied | Wall ms, project's |
| --- | --- | --- | --- | --- | --- | --- |
| 1080p, 8 bits | 4.18 (4.07-4.73) | 3.30 (3.17-3.50) | 3.24 (3.12-3.30) | 3.29 (2.92-3.51) | 2.77 (2.55-2.90) | 2.69 (2.44-2.99) |
| 2160p, 8 bits | 11.82 (10.97-13.27) | 10.27 (9.90-11.17) | 9.05 (8.63-10.13) | 7.88 (7.27-8.47) | 6.52 (6.31-6.85) | 6.70 (5.14-7.15) |
| 2160p, 10 bits | 20.75 (17.90-22.93) | 15.93 (14.00-16.47) | 13.23 (11.57-14.50) | 10.47 (7.73-12.42) | 6.33 (5.86-7.82) | 6.92 (5.33-8.64) |

In the player's graph a lent picture is copied all the same, by
`glupload`, and costs 0.88 to 4.82 ms of processor time a frame more than
one the decoder copies into `glupload`'s pool (+27 %, +15 %, +30 %).
llvmpipe does a card's work with the processor, alike for all three;
which of them a card's driver favours is not measured here.

**The rule taken** (the coordinator, 2026-12-24 08:47, form 2 of the
block's report). The order's aim, no copy, is reached by the form with the
fewest copies in the graph atomos ships: where downstream offers a pool of
its own, the decoder writes the picture straight into it, for that write
*is* the upload -- the copy column above; where it offers none, the
picture is lent -- the first table's atomos column, the project's time.
One rule, decided at each allocation query, the property `copied` saying
which. No `unsafe` and no allocator of the project's. **Open:** through
`glupload`, at 2160p, a frame costs 1.22 (8 bits) to 2.70 ms (10 bits) of
processor time above the project's element, which has dav1d decode into
the pool itself (10.27 against 9.05 ms, 15.93 against 13.23 ms; at 1080p
3.30 against 3.24 ms, within the noise); and on a real graphics card the
figures are taken once by this harness on the test laptop (roadmap
M22.360), since a build VM has none.

**Pictures held downstream.** dav1d's default allocator takes each
picture from a pool that allocates where it has none free and keeps what
comes back (`src/picture.c:46-83`, `src/mem.c:224-275` of dav1d 1.5.1): a
picture held downstream never stalls dav1d, it grows the pool. atomos's
element before `queue max-size-buffers=N` and a paused `fakevideosink`,
2160p in Matroska, the pictures held read from the element's `held`, the
memory from `/proc/self/status`:

| N | 8 bits: held, resident | after a flushing seek | stopped | 10 bits: held, resident | after a flushing seek | stopped |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 3, 246 MB | 3, 285 MB | 0, 21 MB | 3, 420 MB | 3, 495 MB | 0, 20 MB |
| 16 | 18, 427 MB | 18, 440 MB | 0, 21 MB | 18, 781 MB | 18, 805 MB | 0, 20 MB |
| 64 | 66, 1,002 MB | 66, 1,003 MB | 0, 21 MB | 66, 1,927 MB | 66, 1,928 MB | 0, 20 MB |

The queue holds N, the sink one, the decoder one it waits to push. A seek
lets every picture held go -- the count after it is the queue's again,
not twice -- and dav1d's pool hands their memory to the pictures after;
the pool goes back to the system when the element stops. The scripts and
the figures of this round are kept with the block's logs
(`av1element-measure/`, `fix2-run2.log`, `fix2-all.jsonl`).

**One frame at a time.** dav1d 1.5.1's frame threading can wait forever.
The crate's robustness test (`tests/robustness.rs`) hung in 2 of 40 runs,
on one mutant of `av1-1-b8-03-sizeup.mkv` read without `av1parse` (a run
of 1,733 bytes copied from 20139/65536 of the file to 43804/65536, and
the 32-bit edge `0x80000000` written at 6827/65536). The mutant hangs
within a decode or two, through a lent picture and a written one alike:
at the end of the stream the element asks dav1d for the pictures it
holds back, and `dav1d_get_picture` waits in `drain_picture`
(`src/lib.c:351-410`) for a frame whose tiles no thread takes -- its 64
threads idle, the demuxer's thread held, and the pipeline's stop waiting
on that thread, past every deadline (gdb on atomos-build, block
av1element, 2026-12-24). dav1d's own command-line tool, given the frames
the element was given as IVF, ends them 30 times of 30 with frame threads
(1.5.1, 1.5.5 and the main branch of 2026-12-24 built from source): the
hang needs the element's order of calls, and which change of dav1d's
mends it is not shown. The news of dav1d 1.6.0, written on the main
branch on 2026-12-22 and not yet released, says "Fix rare task scheduling
flaws that could stall or deadlock decoding". A frame delay of one decodes one
frame at a time, its threads sharing that frame's tiles and filters, and
never drains: the mutant ended whole 400 times of 400, and the
robustness test passed 200 runs of 200 (atomos-build20). Before it,
three runs of about 510 failed: two on a cause of the test's own, read
from their output -- a mutant of the same Matroska file with its codec ID
broken gave a pad no element could take, which the test's graph left
unlinked and waiting -- and one ended by its bound while proptest
shrank its case, unread. A video pad the chain cannot take now ends as
a player's graph ends it, refused by the demuxer. So atomos's element
holds one frame back, for every stream (`picture::FRAME_DELAY`; the
coordinator, 2026-12-24 17:20), until atomos builds dav1d 1.6 or newer,
when frame threading comes back with the same test as its proof.

Its price, measured with the copy's harness: the project's element, with
`max-frame-delay` 1 (one frame at a time) and with dav1d's own frame
delay (frame threads), `n-threads` and `taskset` to 1 to 16 cores, beside
atomos's on the same cores; the three files above and the first 300
frames of Netflix's *Sparks* (Open Content, CC BY 4.0: 2160p, 59.94
frames a second, 10 bits, film grain, 5.5 Mbit/s, the real 2160p60 file
of section 7). atomos-build20, AMD EPYC 9V45, 64 threads, GStreamer
1.26.2 and dav1d 1.5.1-1, 2026-12-24 ~16:40 UTC, the VM's load 12 to 66
of 64 threads; each figure a frame, the median of five, interleaved
(atomos's element in brackets; one frame at a time):

| | Threads | Wall ms, one at a time (atomos's) | Wall ms, frame threads | Processor ms, one at a time (atomos's) | Processor ms, frame threads |
| --- | --- | --- | --- | --- | --- |
| 1080p, 8 bits | 1 | 1.57 (1.55) | 1.57 | 1.58 (1.55) | 1.57 |
| | 2 | 1.72 (1.69) | 1.48 | 1.85 (1.85) | 2.28 |
| | 4 | 1.72 (1.73) | 1.35 | 1.95 (1.97) | 2.60 |
| | 8 | 1.76 (1.74) | 1.26 | 2.00 (1.93) | 3.18 |
| | 16 | 1.60 (1.71) | 1.17 | 1.82 (1.92) | 3.27 |
| 2160p, 8 bits | 1 | 5.47 (5.51) | 5.37 | 5.47 (5.50) | 5.33 |
| | 2 | 6.20 (6.37) | 5.00 | 6.60 (6.73) | 8.27 |
| | 4 | 6.08 (6.03) | 4.16 | 6.57 (6.60) | 8.13 |
| | 8 | 8.06 (7.30) | 5.94 | 8.30 (7.70) | 9.93 |
| | 16 | 7.37 (6.75) | 3.77 | 8.03 (7.37) | 10.40 |
| 2160p, 10 bits | 1 | 7.14 (7.20) | 7.17 | 7.13 (7.13) | 7.13 |
| | 2 | 9.85 (10.05) | 7.72 | 10.23 (10.37) | 12.17 |
| | 4 | 7.92 (8.02) | 5.54 | 8.60 (8.70) | 10.73 |
| | 8 | 8.14 (7.62) | 4.36 | 8.90 (8.23) | 12.10 |
| | 16 | 7.80 (8.19) | 3.96 | 8.50 (8.87) | 11.63 |
| *Sparks*, 2160p, 10 bits | 1 | 12.97 (13.16) | 14.88 | 12.97 (13.17) | 14.87 |
| | 2 | 10.63 (10.32) | 11.55 | 20.87 (19.90) | 22.93 |
| | 4 | 6.61 (6.20) | 6.57 | 23.57 (22.33) | 24.80 |
| | 8 | 4.34 (4.24) | 3.98 | 26.20 (26.13) | 29.80 |
| | 16 | 3.09 (3.05) | 2.87 | 32.63 (32.70) | 42.70 |

On `testsrc2`, which has little to share within a frame, one frame at a
time takes 1.2 to 2.0 times the wall time from 2 threads up and stops
gaining beyond 4; on *Sparks*, a film, it keeps gaining with every core:
atomos's element is faster than frame threads on 1 to 4 cores and within
7 % on 8 and 16 (the project's element so made within 10 %). One frame
at a time takes less processor time from 2 threads up, 5 to 44 % less.
**2160p60 is reached on 4 cores**: atomos's element decodes *Sparks* at
6.2 ms a frame (about 160 a second; 60 need 16.7 ms), `testsrc2`'s 10
bits at 8.0 ms.
On this Zen 5 processor with AVX-512; a laptop's processor without it is
slower, and its figures are the harness's on the test laptop (M22.360).
The scripts and figures are kept with the block's logs
(`av1element-measure/fix6-scripts/`, `fix6-threads.jsonl`); a first run on
atomos-build19 at a load of 110 to 243 of 64 threads is kept beside them
and not used.

## 7. rav1d against dav1d (the rav1d block)

The same `dav1d` command-line tool, rav1d's port of it for rav1d: Debian
13's dav1d 1.5.1-1, upstream dav1d 1.5.5 (meson release, static), rav1d's
main `1cdd0406` (2026-12-10) and its release v1.1.0, built with rustc
1.100.1, fat LTO, codegen-units 1. Netflix's Open Content AV1 (CC BY 4.0): Chimera 1080p 8
and 10 bits, 2160p 10 bits, Sparks 2160p 10 bits with film grain, and an
8-bit 2160p re-encode of Sparks. atomos-build5 and atomos-build13, AMD EPYC
9V45, every ratio within one VM; `avx512icl` assembly, and `--cpumask avx2`
for Intel clients from Alder Lake on, which have no AVX-512. Load-gated, paired rounds: each round waits until at most
24 tasks are runnable, runs every decoder back to back in a shuffled
order, and counts as clean if the load held; per round each decoder's time
over Debian's; the median of those ratios with a bootstrap 95 % interval
(2,000 resamples).

| | rav1d-main against Debian's 1.5.1 | dav1d 1.5.5 against Debian's 1.5.1 |
| --- | --- | --- |
| Pooled, 1 and 8 threads (157 clean rounds) | **+7.8 % [+7.0 .. +8.1]** | -1.6 % [-2.6 .. -0.4] |
| rav1d-main against dav1d 1.5.5, pooled | +9.5 % [+8.0 .. +10.6] | |
| Per cell, 1 and 8 threads, all features | +6.0 % to +11.0 % | -5.3 % to +8.8 % |
| AVX2, 1 and 8 threads | +7.5 % to +9.7 % | -4.7 % to +5.2 % |
| 64 threads (indicative only, shared VM) | +3.8 % and +23.4 % | -4.0 % and -2.1 % |

**Argon** (AOM's coverage streams v2.1.1, 7.0 GB: profiles 0 to 2, 8 to 12
bits, 4:0:0 to 4:4:4; `dav1d --verify` with film grain applied): Debian's dav1d and rav1d alike 2,763 of 2,763
bit-exact, with all features, AVX2 only, no assembly and one thread; 252
of 252 stress streams; 335 of 335 error streams end without a signal or
hang within 120 s.

**Memory** (peak resident, rav1d against Debian's): +1.1 % to +6.6 % at 1
and 8 threads, +13.0 % and +17.2 % on 1080p 8-bit at 8 and 64 threads.

**Maintenance** (read 2026-12-22): rav1d's last release v1.1.0 of
2025-05-06, 59 commits in 12 months against dav1d's 294, outside issues
answered after a median of 65 days and 13 of 18 never; not in OSS-Fuzz,
no audit; four dav1d releases behind (1.5.2 to 1.5.5, one an
out-of-bounds read in shared assembly). rav1d builds a static library
only: no shared library, no `dav1d.pc`, so no `dav1d-sys` finds it.

**By the owner's rule (2026-12-18):** within about 5 % -- no (7.8 %);
conformant -- yes; maintained -- no. rav1d is not taken.

## 8. The largest picture, and the code points AV1 reserves (block av1harden, 2026-12-26)

Neither element of sections 1 to 6 bounds a picture's size: dav1d's
`frame_size_limit` is 0, none, unless set, and so a file of a few
kilobytes that says pictures of 16,384 by 16,384 took 1,311 MB in
atomos's element and 4,847 MB in the project's (the study
adoptedoptimise, strand av1; 1,310 MB in atomos's element in measurement
0422's own run). atomos's element now sets it at AV1's largest level,
levels 6.0 to 6.3's `MaxPicSize`, **35,651,584 samples** (such as 8192 by
4352: every film of 8K plays; `picture::FRAME_SIZE_LIMIT`); a frame of
more is refused before a picture's memory is taken, such a file in under
10 ms at 29 MB. The element also takes the `dav1d` wrapper 0.12.1, which
reads every code point AV1 reserves in a sequence header's colour
description and chroma sample position as unspecified. 0.11.1 had no arm
for 15 of them (colour primaries 0, 3 and 13 to 21, transfer
characteristics 0 and 3, matrix coefficients 3, chroma sample position
3) and met each with `unreachable!()`, which a program built to abort on
a panic died of -- the chroma sample position from a change of two bits
of a file.
The figures, the element's processor time before and after, and the
breakers are [measurement 0422](0422-the-av1-element-hardened.md).

## Conclusion

- Every player decodes AV1 with dav1d, through atomos's own element
  adopted from `dav1ddec` (decision 0272, point 5), which always runs
  all three in-loop filters and film grain; the project's element, as it
  comes, does not decode AV1.
- The project's element refuses monochrome above 8 bits, and of spatial
  layers it hands on every layer: two faults said and reported upstream
  with the owner's yes. atomos's element has neither (section 6).
- The copy atomos's element makes in place of the project's allocator
  costs 0.33 ms a 1080p frame and 1.22 to 2.77 ms a 2160p frame in
  processor time, 8.7 to 25.7 % on light files (section 6).
- atomos's element decodes one frame at a time until atomos builds dav1d
  1.6 or newer: dav1d 1.5.1's frame threading hangs at the end of a broken
  stream the crate's robustness test finds. 2160p60 stays within reach on
  4 cores (section 6).
- Replacing libaom removes 9 of the 54 AV1 stalls of 0189's explicit graph,
  not 54: 0272's bar of 0.6 % "once dav1d replaces libaom" assumed the
  stalls were libaom's. The other 45 are a decoder that drops every frame
  silently in a graph that cannot preroll without it: the graph's to
  answer (M22.171) -- a bound on consecutive decoder errors, which here
  turns all 45 into a named error within 12 ms at the cost of 10 of 240
  files that played whole and now end in an error, and a `multiqueue`, which does not block one
  branch on another's preroll.
- rav1d stays out; the decoder is behind one crate, `atomos-av1-decoder`,
  should a later measurement change that.
